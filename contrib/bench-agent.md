# Measuring the agent against what else answers the same question

The numbers in the README's [comparison](../README.md#what-it-costs-beside-what-is-already-on-the-node)
come from this procedure. It is written down so that somebody who doubts them
can run it, and so that the next release is measured the same way rather than
a more flattering way.

## The unit of work

One **inventory**: every guest on the node, listed. It is a real thing a panel
asks for, every one of the three can answer it, and it is the only basis on
which their costs mean anything side by side.

| | Call | What comes back |
|---|---|---|
| Photon Agent | `GET /api/machines` | every guest in full — processor model, memory, every disk, every interface, cloud-init, boot order |
| Proxmox API | `GET /cluster/resources`, then one config read per guest | the same, in as many requests as there are guests |
| FeatherTail | `GET /api/v1/servers` and `GET /api/v1/containers` | a summary line per guest: id, name, node, status, memory |

Photon Agent and the Proxmox API do equivalent work. **FeatherTail does
considerably less for its call**, so wherever it costs more, it is costing more
for less — the asymmetry flatters it, not the other way round, and any reading
of the numbers has to carry that.

## Why control groups and not `/proc`

Each figure is read from the service's own cgroup: `cpu.stat` for processor
time and `memory.stat` for memory. Two reasons, both of which changed the
answer when this was first done the other way:

- **A daemon that forks is charged for what it forks.** FeatherTail answers by
  running `pvesh`, a Perl program, once per request. Counting only its own
  process missed nearly all of what it costs the node.
- **Shared pages are counted once.** Summing `RssAnon` across `pveproxy`'s four
  worker processes counted their copy-on-write pages four times and overstated
  it roughly threefold — 606 MiB where the kernel's own accounting says 204.

Memory is the cgroup's peak **anonymous** memory: what was really allocated,
not the file-backed pages of the executable, which the kernel shares between
processes and reclaims under pressure.

## Phases

| Phase | What happens |
|---|---|
| idle | 60 s, nothing asked of any of them. Each left on its **own default** poll interval: Photon Agent reads statistics every 5 s, FeatherTail every 15 s |
| load | 60 s, one inventory every 2 s, issued serially so no queue can build |
| throughput | 30 s, four clients asking as fast as they are answered |

The load rate is deliberately slow. It was chosen as a rate all three could
sustain, because a daemon falling behind makes a percentage meaningless. In the
event FeatherTail could not hold even that, and the phase records how many of
the thirty it actually served.

## Running it

The script is [`bench-agent.py`](bench-agent.py) beside this file. Run it on the
node, as root — it reads the control groups directly. It needs the Proxmox API
token from `/etc/photon/agent.yml`, the agent's own token from `photon-agent
config get token`, and a FeatherTail token, which it takes from
`$BENCH_TAIL_TOKEN`.

```bash
BENCH_WINDOW=60 BENCH_RATE=0.5 BENCH_TAIL_TOKEN=… python3 -I bench-agent.py
```

Run it at least twice and compare. The published figures are the mean of two
full runs that agreed closely; anything that does not reproduce should not be
published.

## What was on the node

- Proxmox VE 9.2.11, kernel 7.0.14-15-pve, 8 cores, 15.5 GiB
- 11 guests, 4 of them running
- `photon-agent` built from `095a3cb`, statistics interval 5 s
- `feathertail` 1.0.6 from the MythicalSystems apt repository, defaults but for
  its API token
- Nobody logged into the Proxmox web interface

## Honesty notes for whoever updates this

- Report what each side **returns**, not only what it costs. The moment that is
  dropped the table becomes dishonest.
- If a contender cannot sustain the load rate, say how much of it it served.
- Do not compare this agent with a game-server daemon. Supervising containers
  and driving a hypervisor's API are different jobs, and such a table only
  flatters whichever was asked to do less.
- Keep the figures here, the README's table and
  `Photon-Website/src/data/benchmarks.ts` in step with one another.
