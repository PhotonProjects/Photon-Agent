#!/usr/bin/env python3
"""Photon Agent, FeatherTail and the Proxmox API, measured by the kernel.

Every figure comes from each service's own cgroup -- `cpu.stat` for CPU and
`memory.stat` for memory -- so a daemon that forks helper processes is
charged for them. That matters here: FeatherTail answers by running `pvesh`,
a Perl program, and counting only its own process would miss nearly all of
what it costs the node. It also matters for `pveproxy`, whose workers share
most of their pages with the parent: summing `RssAnon` across them counts
the same memory several times over, and the first run of this comparison did
exactly that, reporting 606 MiB where the kernel says 204.

The unit of work is one *inventory*: every guest on the node, listed. What
each side returns for it is NOT the same, and the comparison is worthless if
that is hidden:

  Photon Agent   GET /api/machines
                 every guest with its full specification -- processor model,
                 memory, every disk, every interface, cloud-init, boot order
  FeatherTail    GET /api/v1/servers + GET /api/v1/containers
                 a summary line per guest: id, name, node, status, memory
  Proxmox API    GET /cluster/resources + one config read per guest
                 the same full configuration the agent returns

Photon Agent and the Proxmox API do equivalent work. FeatherTail does
considerably less for its call, so its figures flatter it, not the reverse.

The load rate is deliberately one every two seconds: that is a rate all
three sustain without a queue building, which is what makes the CPU figures
comparable. Throughput is measured separately, where they differ sharply.

Run it on the node, as root, with both agents installed and running:

    BENCH_WINDOW=60 BENCH_RATE=0.5 python3 -I bench-agent.py

See bench-agent.md beside this file for the method and what the numbers do
and do not say.
"""
import json
import os
import re
import ssl
import threading
import time
import urllib.request

WINDOW = int(os.environ.get("BENCH_WINDOW", "60"))
RATE = float(os.environ.get("BENCH_RATE", "0.5"))
AGENT = os.environ.get("BENCH_AGENT", "http://127.0.0.1:8090")
TAIL = os.environ.get("BENCH_TAIL", "http://127.0.0.1:8686")
PVE = os.environ.get("BENCH_PVE", "https://127.0.0.1:8006/api2/json")
TAIL_TOKEN = os.environ.get("BENCH_TAIL_TOKEN", "photon-bench-token-0001")
OUT = os.environ.get("BENCH_OUT", "bench-agent.json")

UNITS = {
    "photon-agent": "photon-agent.service",
    "feathertail": "feathertail.service",
    "pveproxy": "pveproxy.service",
    "pvedaemon": "pvedaemon.service",
    "pvestatd": "pvestatd.service",
    "pmxcfs": "pve-cluster.service",
}
CG = "/sys/fs/cgroup/system.slice"
NOVERIFY = ssl._create_unverified_context()


def creds():
    """The hypervisor token out of the agent's own configuration.

    It appears twice in agent.yml -- the panel's token first, the
    hypervisor's second -- so the pattern is anchored on the `user@realm!id`
    shape rather than on the first match.
    """
    text = open("/etc/photon/agent.yml").read()
    tok = re.search(r"^\s*token_id:\s*(\S+@\S+!\S+)", text, re.M).group(1).strip("'\"")
    sec = re.search(r"^\s*token_secret:\s*(\S+)", text, re.M).group(1).strip("'\"")
    return tok, sec


PVE_TOKEN, PVE_SECRET = creds()
AGENT_TOKEN = os.popen("/usr/local/bin/photon-agent config get token").read().strip()
_PVE_HDR = {"Authorization": f"PVEAPIToken={PVE_TOKEN}={PVE_SECRET}"}
_TAIL_HDR = {"Authorization": f"Bearer {TAIL_TOKEN}"}


def cpu_usec(unit):
    try:
        for line in open(f"{CG}/{unit}/cpu.stat"):
            if line.startswith("usage_usec"):
                return int(line.split()[1])
    except OSError:
        pass
    return 0


def mem_now(unit):
    """(anonymous, total) in KiB. Anonymous is what was really allocated."""
    anon = 0
    try:
        for line in open(f"{CG}/{unit}/memory.stat"):
            if line.startswith("anon "):
                anon = int(line.split()[1])
                break
    except OSError:
        pass
    try:
        total = int(open(f"{CG}/{unit}/memory.current").read())
    except OSError:
        total = 0
    return anon // 1024, total // 1024


class Sampler(threading.Thread):
    """Peak memory every half second; CPU from the counters either side."""

    def __init__(self):
        super().__init__(daemon=True)
        self.stop = threading.Event()
        self.peak = {n: [0, 0] for n in UNITS}

    def run(self):
        self.cpu0 = {n: cpu_usec(u) for n, u in UNITS.items()}
        self.t0 = time.monotonic()
        while not self.stop.is_set():
            for n, u in UNITS.items():
                anon, total = mem_now(u)
                self.peak[n][0] = max(self.peak[n][0], anon)
                self.peak[n][1] = max(self.peak[n][1], total)
            self.stop.wait(0.5)
        self.elapsed = time.monotonic() - self.t0
        self.cpu1 = {n: cpu_usec(u) for n, u in UNITS.items()}

    def report(self):
        out = {}
        for n in UNITS:
            used_s = (self.cpu1[n] - self.cpu0[n]) / 1e6
            out[n] = {
                "peak_anon_mib": round(self.peak[n][0] / 1024, 2),
                "peak_total_mib": round(self.peak[n][1] / 1024, 2),
                "cpu_pct": round(100 * used_s / self.elapsed, 3),
                "cpu_s": round(used_s, 2),
            }
        return out


def get(url, headers):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=120, context=NOVERIFY) as r:
        return json.loads(r.read())


def photon_inventory():
    get(f"{AGENT}/api/machines", {"Authorization": f"Bearer {AGENT_TOKEN}"})


def tail_inventory():
    get(f"{TAIL}/api/v1/servers", _TAIL_HDR)
    get(f"{TAIL}/api/v1/containers", _TAIL_HDR)


def pve_inventory():
    for r in get(f"{PVE}/cluster/resources?type=vm", _PVE_HDR)["data"]:
        if r.get("type") in ("qemu", "lxc"):
            get(f"{PVE}/nodes/{r['node']}/{r['type']}/{r['vmid']}/config", _PVE_HDR)


def steady(fn, seconds, rate):
    """One call every 1/rate seconds, serially: no queue can build up."""
    done = failed = 0
    deadline = time.monotonic() + seconds
    nxt = time.monotonic()
    while time.monotonic() < deadline:
        try:
            fn()
            done += 1
        except Exception:
            failed += 1
        nxt += 1 / rate
        time.sleep(max(0, nxt - time.monotonic()))
    return done, failed


def saturate(fn, seconds, workers=4):
    """As many as it will take, to find what it can actually serve."""
    done = failed = 0
    lock = threading.Lock()
    deadline = time.monotonic() + seconds

    def worker():
        nonlocal done, failed
        while time.monotonic() < deadline:
            try:
                fn()
                with lock:
                    done += 1
            except Exception:
                with lock:
                    failed += 1

    threads = [threading.Thread(target=worker) for _ in range(workers)]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return done, failed, time.monotonic() - t0


def phase(name, fn, rate=RATE):
    s = Sampler()
    s.start()
    time.sleep(0.8)
    done = failed = 0
    if fn:
        done, failed = steady(fn, WINDOW, rate)
    else:
        time.sleep(WINDOW)
    s.stop.set()
    s.join()
    out = {"phase": name, "window_s": round(s.elapsed, 1), "daemons": s.report()}
    if fn:
        out["inventories"], out["failed"] = done, failed
    print(json.dumps(out), flush=True)
    return out


if __name__ == "__main__":
    # One of each first, so nothing in the measured windows is a cold start.
    photon_inventory()
    tail_inventory()
    pve_inventory()
    guests = len(get(f"{PVE}/cluster/resources?type=vm", _PVE_HDR)["data"])
    print(json.dumps({"guests": guests, "window_s": WINDOW, "rate_per_s": RATE}), flush=True)

    results = [
        phase("idle", None),
        phase("photon-load", photon_inventory),
        phase("feathertail-load", tail_inventory),
        phase("pve-load", pve_inventory),
    ]

    # What each can actually serve, which is where they part company.
    through = {}
    for label, fn in (("photon-agent", photon_inventory), ("feathertail", tail_inventory), ("pve", pve_inventory)):
        done, failed, took = saturate(fn, 30)
        through[label] = {"inventories": done, "failed": failed, "seconds": round(took, 1),
                          "per_s": round(done / took, 2)}
        print(json.dumps({"throughput": label, **through[label]}), flush=True)
        time.sleep(5)

    json.dump({"phases": results, "throughput": through}, open(OUT, "w"), indent=1)
    print(f"written {OUT}", flush=True)
