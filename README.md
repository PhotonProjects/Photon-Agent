<br>
<p align="center">
  <img src="https://cdn.photonpanel.dev/logos/daemon.png" alt="Photon Agent logo" width="400">
</p>
<br>

Photon Agent is the hypervisor control plane of **Photon Panel**. It is
installed next to a hypervisor — Proxmox VE, Incus, libvirt or Virtualizor —
and gives the Panel one API to create, configure, power, snapshot, back up and
watch virtual machines and containers, with a console and a DHCP server for
the addresses it hands out.

It is written in **Rust** (tokio, axum, rustls). The agent is meant to be
unnoticeable on a node whose memory and CPU belong to the guests: a single
static binary, no runtime to install, no database, no OpenSSL.

The hypervisor is reached behind a `Hypervisor` trait. Nothing above the
driver knows which one is in use, so a second hypervisor is a new module and
a variant in the `driver` setting, not a rewrite.

## Contents

- [Supported hypervisors](#supported-hypervisors)
- [Features](#features)
- [Installation](#installation)
- [Command line](#command-line)
- [Configuration](#configuration)
- [API](#api)
- [Security](#security)
- [Performance](#performance)
- [Comparison with other agents](#comparison-with-other-agents)
- [Development and tests](#development-and-tests)
- [Releases](#releases)

## Supported hypervisors

A build carries one driver — see [One driver per build](#one-driver-per-build)
— and reports what it can do, so the Panel greys out what the node will never
accept instead of offering a button that always fails.

The **libvirt** driver is for a host that runs plain QEMU/KVM with no
management stack above it. libvirt manages domains and nothing else: there is
no node status, no backup catalogue and no cloud-init in it, so the agent reads
the host's own `/proc` for the first, says so plainly about the second, and
leaves seeding to the image.

The **Virtualizor** driver is the odd one out, because the thing it drives is
itself a control panel, with users, plans and IP pools of its own. The agent
uses none of that: it asks Virtualizor for the virtual servers and leaves the
panel's own bookkeeping to whoever runs it. Virtualizor has nowhere to put a
Panel identifier — no tags, no labels, no key/value store — so the agent writes
one line into the administrator's **notes** field and leaves everything else
that was written there untouched.

| | Proxmox VE | Incus / LXD | libvirt | Virtualizor |
|---|---|---|---|---|
| Virtual machines and containers | ✅ QEMU and LXC | ✅ QEMU and LXC | QEMU/KVM only | ✅ whatever the node runs |
| Reached over | `https` on the management port | the daemon's unix socket, or `https` | the daemon's unix socket, or `ssh` | `https` on the master's port 4085 |
| Authenticated by | API token or ticket | socket permissions, or a client certificate | socket permissions, or an SSH key | the admin API key and password |
| Identifier of a machine | guest number, reused | instance name | domain name | `vpsid`, a number |
| A Panel machine is marked with | the `photon` tag, and a line in its Notes | the `user.photon.uuid` key | an element in `<metadata>` | a line in the admin notes |
| Cloud-init | native settings plus raw documents | documents the agent renders | ✗ build it into the image | ✗ an OS template and a root password |
| Snapshots, live snapshots | ✅ | ✅ | ✅ | ✗ archives only |
| Backups | ✅ vzdump, and a Proxmox Backup Server | ✅ archives, no restore in place | ✗ no archive catalogue | ✅ per server, restored in place |
| Migration, live migration | ✅ | ✅ cluster members | ✅ to a named host | ✗ it asks for the node's root password |
| Console | VNC, SPICE, serial | SPICE, serial | VNC, SPICE, serial over a socket | VNC |
| Templates to clone from | ✅ | not needed: an instance is copied directly | ✅ marked by the agent | not needed: a server is copied directly |
| CPU model, per-interface firewall | ✅ | ✗ | CPU model only | ✗ |
| Moving one disk between storages | ✅ | ✗ whole instances only | ✗ | ✗ whole servers only |
| Linking a guest that already exists | ✅ | ✅ | ✅ | ✅ |

## Features

The details below are what the Proxmox driver does, since it is the one
most of these were built against; [Supported
hypervisors](#supported-hypervisors) says where the other three differ, and
the agent reports the difference to the Panel itself.

| Area | Details |
|---|---|
| Machines | Virtual machines (QEMU/KVM) and containers (LXC) behind one model. Creation from blank, from an ISO, from a container template, by cloning a template or by restoring a backup. Reconfiguration, deletion, suspension, protection. A machine is tied to its Panel identifier on the machine itself, so the node can be rediscovered after the local index is lost. |
| Existing guests | A node is never empty. Guests that belong to no Panel are listed as they are — processor, memory, disks, interfaces, cloud-init, snapshots, archives — and can be linked to the Panel one at a time. Linking writes one tag and one line: the machine is not restarted, renamed, moved or reconfigured, and releasing it later erases exactly those two and nothing else. |
| Processor | Core and socket layout, CPU model (`host` or a named model such as `x86-64-v2-AES` that keeps live migration possible), individual flags (`+aes`, `-pcid`), hard limit in fractional cores, relative weight, affinity to host cores, NUMA. |
| Memory | Size, ballooning floor, shares, and the huge pages a latency-sensitive guest wants. |
| Disks | IDE, SATA, SCSI, VirtIO and container mount points. Storage, size, format, cache mode, discard/TRIM, SSD emulation, I/O thread, read-only, per-disk read and write limits in bytes and in IOPS, and whether the disk is part of backups. Disks can be resized and moved to another storage without downtime. |
| Network | Interface model, bridge, VLAN tag, MAC, firewall, rate limit, MTU, multiqueue. Container interfaces are addressed directly, virtual machines through cloud-init. The addresses a guest ended up with are read back too: from its agent for a virtual machine, and from the host itself for a container, which needs none. |
| Boot | Boot order by slot, SeaBIOS or UEFI, `q35` or `i440fx`, secure boot, and a virtual TPM for the Windows releases that insist on one. |
| Cloud-init | User, hashed password, SSH keys, host name, nameservers, search domain, per-interface addressing, package upgrade on first boot. Raw `user-data`, `vendor-data` and `network-config` documents are written to a snippet storage and referenced with `cicustom`; they are rewritten when the machine is reconfigured and removed with the machine. |
| Power | start / shutdown / stop / reboot / reset / pause / resume / suspend, one lock per machine. A desired state recorded by the Panel is reconciled on every pass, so a machine that was meant to run is started again after the node reboots. |
| Snapshots | Taken with or without the memory of a running guest, listed as the tree they form, rolled back and deleted. |
| Backups | vzdump in `snapshot`, `suspend` or `stop` mode, zstd/lzo/gzip, bandwidth limit, retention left to the storage. A Proxmox Backup Server is just a storage here: its archives are listed with what it knows about them, whether verification passed and whether they are encrypted at rest. Backups can be protected from retention, restored over an existing machine or into a new one, and deleted. |
| Console | VNC, serial and SPICE. The agent proxies the websocket itself, so the hypervisor's ticket, API token and address never reach the browser. `noVNC` and `xterm.js` work unchanged. Tokens are single use. |
| Statistics | One collector polls `/cluster/resources`, which returns every machine of the cluster with its live usage in a single call, and fans the result out to every reader. Ten minutes of the node's own history are kept in memory for the Panel's graphs. |
| Network / IPAM | Address pools per bridge with ranges, exclusions, gateway, DNS, domain, VLAN and MTU. Addresses are bound to a machine when it is created and freed when it is deleted. |
| DHCP | A DHCPv4 server (RFC 2131/2132) that answers only on the bridges a pool names, with one socket per bridge. It can hand out only what the Panel allocated, or lend from a range. Allowlist and denylist by MAC or by machine. Leases survive a restart. |
| Node | Nodes, storages, volumes, bridges and the CPU models the host supports are reported to the Panel, along with the node's own load, memory, disk and uptime. |
| TLS | HTTPS with your own certificates, reloaded without a restart, or automatic certificates through ACME / Let's Encrypt (`--auto-tls`) renewed in the background. |

## Installation

### Requirements

- A Proxmox VE 7, 8 or 9 node, a host running Incus 6 (or LXD 5) or plain
  libvirt, or a Virtualizor master. The agent is installed **on the node**,
  next to the API it drives.
- Linux x86_64 or aarch64 with glibc 2.28 or newer, which every Proxmox
  release still supported satisfies. Alpine (musl) is not covered by the
  release binaries.
- On Proxmox: root, or a user that may read `/etc/pve/pve-root-ca.pem` and
  write the snippet storage when raw cloud-init documents are used.
- On Incus: a user that may open `/var/lib/incus/unix.socket` — root, or a
  member of the `incus-admin` group. A daemon on another host instead needs
  `core.https_address` set and the agent's certificate trusted once with
  `incus config trust add`; the agent generates that certificate itself and
  prints its fingerprint on first start.
- On Virtualizor: the **admin** API key and password from the master node's
  Server Info page. The end-user pair, which answers on port 4083, sees only
  one customer's servers and will not do.
- `ca-certificates`, for HTTPS to the Panel and to Let's Encrypt.
- Port 8090/tcp open (see [Firewall](#firewall)), and 67/udp when the DHCP
  server is enabled.

### Install a release

Each [release](https://github.com/PhotonProjects/Photon-Agent/releases)
provides one binary per architecture **and per hypervisor**. A node runs one
hypervisor, so its agent carries that driver and none of the others — see
[One driver per build](#one-driver-per-build).

```bash
ARCH=$([ "$(uname -m)" = "x86_64" ] && echo amd64 || echo arm64)
DRIVER=proxmox   # this node's hypervisor: proxmox, incus, libvirt or virtualizor
sudo curl -fL -o /usr/local/bin/photon-agent \
  "https://github.com/PhotonProjects/Photon-Agent/releases/latest/download/photon-agent_linux_${ARCH}_${DRIVER}"
sudo chmod 0755 /usr/local/bin/photon-agent
photon-agent version      # prints the drivers this build carries
```

To verify the download, compare it with the release's `SHA256SUMS`:

```bash
cd /usr/local/bin
curl -fsSL https://github.com/PhotonProjects/Photon-Agent/releases/latest/download/SHA256SUMS \
  | grep "photon-agent_linux_${ARCH}_${DRIVER}$" \
  | sed "s/photon-agent_linux_${ARCH}_${DRIVER}/photon-agent/" | sha256sum --check
```

Releases also contain `photon-agent_<version>_linux_<arch>_<driver>.tar.gz`
archives with the binary, the license, this README and the systemd unit. To
update, download the new binary the same way and restart the service.

### One driver per build

`hypervisor.driver` names the hypervisor to drive, and each driver sits behind
a cargo feature of the same name:

```bash
cargo build --release --no-default-features --features proxmox
cargo build --release --no-default-features --features incus
cargo build --release --no-default-features --features libvirt
cargo build --release --no-default-features --features virtualizor
cargo build --release --features all-drivers     # every driver, for development
```

A build refuses at startup, by name, a configuration that asks for a driver it
does not carry, and `photon-agent version` lists the ones it does. Carrying
only the driver the node uses keeps the binary, the download and the code that
can be reached as small as the node's actual job.

### Build from source

Building needs Rust 1.89 or newer and a C toolchain (`gcc` or `clang`): ring,
which provides the TLS primitives, compiles some C and assembly.

```bash
apt install -y build-essential curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"
```

Then, from the repository:

```bash
cargo build --release
sudo install -m 0755 target/release/photon-agent /usr/local/bin/photon-agent
```

The release profile enables fat LTO and `codegen-units = 1`, and strips
symbols. The C toolchain is only needed to build: the binary needs no system
library besides the C library. A binary built this way requires the glibc of
the machine that built it, or newer; release binaries are linked against
glibc 2.28 instead (see [Releases](#releases)).

### Hypervisor credentials

#### Proxmox VE

Give the agent an API token rather than a password: a token cannot open a web
session and its privileges can be narrowed per path. On the node:

```bash
pveum user add photon@pve
pveum aclmod / --users photon@pve --roles PVEAdmin
pveum user token add photon@pve agent --privsep 0
```

The command prints the secret once. Put both halves in the configuration:

```bash
sudo photon-agent config set hypervisor.proxmox.token_id 'photon@pve!agent'
sudo photon-agent config set hypervisor.proxmox.token_secret '<secret>'
```

`PVEAdmin` is a starting point, not a recommendation: narrow it to the
storages, pools and nodes the Panel is meant to touch.

The API certificate of a fresh node is issued by the cluster's own CA, which
no public root store knows. The agent checks, in this order, the
`fingerprint` when one is set, then `ca_file` when the file exists —
`/etc/pve/pve-root-ca.pem` is there on every node, so the default needs no
configuration — then the system root store. `insecure` turns all of it off and
is only meant for a throwaway lab.

#### Incus

There is nothing to configure for a daemon on the same host: the socket's own
permissions decide who may speak to it, so the agent only has to be allowed
to open it.

```bash
sudo photon-agent config set hypervisor.driver incus
# optional: keep the Panel's instances in a project of their own
incus project create panel
sudo photon-agent config set hypervisor.incus.project panel
```

A daemon on another machine authenticates its clients by certificate and
nothing else. The agent generates one on first start and writes its
fingerprint to the log; trust it once:

```bash
sudo photon-agent config set hypervisor.incus.endpoint 'https://incus-1.example.com:8443'
sudo photon-agent config set hypervisor.incus.fingerprint "$(incus info | awk '/[Ff]ingerprint/ {print $NF}')"
# on the Incus host, once the agent has started and written its certificate:
incus config trust add /var/lib/photon-agent/incus/client.crt
```

#### libvirt

Also nothing to configure for the host's own daemon, for the same reason: the
socket decides. The agent's user has to be in the group that may open it,
which on Debian is `libvirt`.

```bash
sudo photon-agent config set hypervisor.driver libvirt
sudo usermod -aG libvirt photon-agent
# where new disks are made and what new interfaces plug into
sudo photon-agent config set hypervisor.libvirt.pool default
sudo photon-agent config set hypervisor.libvirt.network default
```

A daemon on another machine is named the way `virsh -c` names one, and
authenticates over SSH with the key of the user the agent runs as:

```bash
sudo photon-agent config set hypervisor.libvirt.uri 'qemu+ssh://root@kvm-1.example.com/system'
```

#### Virtualizor

The admin API key and password are on the master node's **Server Info** page,
with the Master selected in the server dropdown. A Virtualizor master serves
its API with a self-signed certificate, so pin its fingerprint — that API
carries a credential which opens every virtual server on the node.

```bash
sudo photon-agent config set hypervisor.driver virtualizor
sudo photon-agent config set hypervisor.virtualizor.endpoint https://127.0.0.1:4085
sudo photon-agent config set hypervisor.virtualizor.api_key <admin API key>
sudo photon-agent config set hypervisor.virtualizor.api_password <admin API password>
# the fingerprint the master's certificate presents
sudo photon-agent config set hypervisor.virtualizor.fingerprint <sha256>
```

A new virtual server is created under a Virtualizor user and, optionally, from
one of its plans. Both are the panel's own bookkeeping, which the agent only
has to name:

```bash
sudo photon-agent config set hypervisor.virtualizor.user_id 1
sudo photon-agent config set hypervisor.virtualizor.plan_id 0
```

### Node configuration

Create the node in the Panel, then fetch its configuration:

```bash
sudo photon-agent configure --panel https://panel.example.com --token <API key> --node <id>
```

You can also write a default file and edit it:

```bash
sudo photon-agent config init
sudo photon-agent config edit
```

### Automatic TLS

```bash
sudo photon-agent --auto-tls --tls-hostname node.example.com [--acme-email admin@example.com]
```

Port 80 must be reachable from the internet while a certificate is issued or
renewed. A temporary HTTP listener answers the HTTP-01 challenge, then stops.
The certificate is cached in `<root_directory>/certificates/<hostname>.crt`
and its key beside it, both written with mode `0600`, and it is renewed
once less than a third of its lifetime remains. Use `--acme-directory` for
another ACME authority, such as the Let's Encrypt staging environment.

### systemd service

```bash
sudo cp contrib/photon-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now photon-agent
```

### Firewall

Browsers connect to the agent directly for the console websocket, so the API
port has to be open to them, not only to the Panel:

```bash
sudo ufw allow 8090/tcp   # API, console and event websockets (api.port)
```

When the DHCP server is enabled it needs 67/udp on the bridges its pools name.
It binds each bridge separately and never answers on another interface.

If the port is open and the console still does not connect, the agent logs
`refused a console from an origin that is not allowed`: the address in the
browser must match `remote` (scheme, host and port), or be added to
`allowed_origins`.

## Command line

```
photon-agent [OPTIONS] [COMMAND]

Commands:
  run          Start the agent (default)
  configure    Fetch this node's configuration from the Panel
  config       Inspect and edit the configuration
  status       Status of the running agent and its machines
  diagnostics  Check the configuration and the hypervisor without starting
  version      Version information

Global options:
  -c, --config <FILE>              Configuration file [default: /etc/photon/agent.yml] [env: PHOTON_AGENT_CONFIG]
      --debug                      Debug logging
      --ignore-certificate-errors  Accept invalid TLS certificates from the Panel
      --auto-tls                   Automatic TLS certificate (ACME)
      --tls-hostname <HOSTNAME>    Public hostname of the node, for --auto-tls
      --acme-email <EMAIL>         Contact of the ACME account
      --acme-directory <URL>       ACME directory [default: Let's Encrypt]
```

Examples:

```bash
photon-agent config show                     # configuration, secrets masked
photon-agent config show --reveal --format json
photon-agent config get api.port
photon-agent config set hypervisor.proxmox.cluster_wide true
photon-agent config validate
photon-agent config edit                     # open $EDITOR, then validate
photon-agent config init                     # write a default configuration
photon-agent config path

photon-agent status                          # agent status and machine table
photon-agent diagnostics                     # configuration and hypervisor checks
```

Logs are written to `<log_directory>/agent.log`, which defaults to
`/var/log/photon-agent/agent.log`. Set the level with `PHOTON_LOG` (or
`RUST_LOG`), for example `PHOTON_LOG=photon_agent=trace`.

## Configuration

`agent.yml` lives in `/etc/photon/agent.yml`, is written with mode `0600` and
holds the node token and the hypervisor credentials.

| Key | Default | Purpose |
|---|---|---|
| `uuid`, `token_id`, `token` | empty | Identity of this node on the Panel. The token also signs the short-lived console tokens. |
| `remote` | empty | Base URL of the Panel. Its origin may always open a console. |
| `remote_timeout` | `30` | Seconds one call to the Panel may take before it is retried. |
| `api.host`, `api.port` | `0.0.0.0`, `8090` | Listener of the agent's own API. |
| `api.ssl.enabled`, `api.ssl.cert`, `api.ssl.key` | off | HTTPS with your own certificate. Managed by ACME with `--auto-tls`. |
| `api.worker_threads` | `0` | Tokio worker threads; `0` picks between 2 and 4. |
| `api.trusted_proxies` | empty | Proxies allowed to set `X-Forwarded-For`. |
| `api.request_body_limit` | `4 MiB` | Largest JSON body accepted. |
| `system.root_directory` | `/var/lib/photon-agent` | Everything the agent owns, including the leases and the ACME cache. |
| `system.log_directory` | `/var/log/photon-agent` | |
| `system.sync_interval` | `60` | Seconds between two reconciliations with the hypervisor. |
| `system.stats_interval` | `5` | Seconds between two metric collections. |
| `hypervisor.driver` | `proxmox` | Which hypervisor to drive: `proxmox`, `incus`, `libvirt` or `virtualizor`. Only the block of that driver is read and validated. |
| `hypervisor.proxmox.endpoint` | `https://127.0.0.1:8006` | The API already listening on the node. |
| `hypervisor.proxmox.node` | host name | Name of this node as the cluster knows it. |
| `hypervisor.proxmox.token_id`, `token_secret` | empty | API token, `user@realm!tokenid`. |
| `hypervisor.proxmox.username`, `password` | empty | Used when no token is set; the agent opens a ticket and refreshes it. |
| `hypervisor.proxmox.ca_file` | `/etc/pve/pve-root-ca.pem` | Bundle the API certificate must chain to. |
| `hypervisor.proxmox.fingerprint` | empty | SHA-256 of the API certificate, checked instead of any chain. |
| `hypervisor.proxmox.cluster_wide` | `false` | Manage every node of the cluster rather than only the local one. |
| `hypervisor.incus.socket` | `/var/lib/incus/unix.socket` | The local daemon. Used unless an endpoint is set, and needs no credentials of any kind. |
| `hypervisor.incus.endpoint` | empty | `https://host:8443` of a daemon on another machine. |
| `hypervisor.incus.project` | `default` | The project the agent works in. It never sees outside it, which is how a Panel shares a daemon with its host. |
| `hypervisor.incus.node` | host name | Cluster member this agent is attached to. |
| `hypervisor.incus.client_certificate`, `client_key` | under `/var/lib/photon-agent/incus` | The certificate a remote daemon knows the agent by. Generated on first use; trust it with `incus config trust add`. |
| `hypervisor.incus.ca_file`, `fingerprint` | empty | How the daemon's own certificate is checked. The fingerprint is what `incus info` prints. |
| `hypervisor.incus.cluster_wide` | `false` | Manage every member of the cluster rather than only the local one. |
| `hypervisor.libvirt.uri` | `qemu:///system` | libvirt's own connection string. `qemu+ssh://root@host/system` for a daemon on another machine. |
| `hypervisor.libvirt.node` | host name | Name this node is known by. |
| `hypervisor.libvirt.pool` | `default` | Storage pool a new disk is created in. |
| `hypervisor.libvirt.network` | `default` | Network or bridge a new interface is attached to. |
| `hypervisor.virtualizor.endpoint` | `https://127.0.0.1:4085` | The master's admin API. A bare host name is given `https://` and nothing else. |
| `hypervisor.virtualizor.api_key`, `api_password` | empty | The **admin** pair from the master's Server Info page. Both are required. |
| `hypervisor.virtualizor.node`, `server_id` | host name, `0` | Name and Virtualizor number of the node this agent is attached to. `0` is the master. |
| `hypervisor.virtualizor.user_id`, `plan_id` | `0`, `0` | Virtualizor user and plan a new virtual server is created under. `0` leaves either to the panel. |
| `hypervisor.virtualizor.storage` | empty | `st_uuid` a new disk lands on. Empty uses the node's primary storage. |
| `hypervisor.virtualizor.ca_file`, `fingerprint` | empty | How the master's certificate is checked. It is self-signed, so pin the fingerprint. |
| `hypervisor.virtualizor.cluster_wide` | `false` | Manage the virtual servers of every node the master knows rather than only the local one. |
| `hypervisor.timeout`, `task_poll_interval`, `task_timeout` | `30`, `1000 ms`, `86400` | One API call, the poll interval of a running task, and how long a task may run before it is reported stuck. |
| `machines.id_range` | `[100, 999999999]` | Range free hypervisor IDs are picked from. Proxmox reserves everything below 100; Incus names its instances and libvirt and Virtualizor number theirs themselves, so all three ignore it. |
| `machines.storage`, `cloudinit_storage`, `bridge` | `local-lvm`, same, `vmbr0` | Defaults when a request names none. The Incus driver falls back to the `default` profile when the node has no storage pool or network by those names. |
| `machines.tag_prefix` | `photon` | The word that marks a machine as the Panel's. On Proxmox it is the tag itself, with the identifier on a `[photon] uuid=…` line in the machine's Notes; the tag stays short so the guest tree stays readable. Incus uses the `user.photon.uuid` key instead, libvirt an element in `<metadata>`, and Virtualizor the same line in the administrator's notes. |
| `machines.max_console_connections` | `4` | Console websockets open at once per machine. |
| `machines.shutdown_timeout` | `180` | Seconds a graceful shutdown is given. |
| `backups.storage`, `mode`, `compression` | `local`, `snapshot`, `zstd` | Defaults of a backup job. A PBS is a storage of type `pbs` here. |
| `backups.bandwidth_limit`, `max_concurrent` | `0`, `2` | Write speed in KiB/s and parallel jobs. |
| `backups.remove_on_machine_delete` | `false` | Deletes the backups with the machine unless the Panel passes `?keep_backups=true`. |
| `network.dhcp.enabled`, `policy` | `false`, `allocated` | `allocated` answers only clients the Panel gave an address; `dynamic` also lends from the ranges. |
| `network.dhcp.allowlist`, `denylist` | empty | By MAC or by machine identifier. |
| `network.pools` | empty | Pools per bridge: subnet, ranges, exclusions, gateway, DNS, domain, VLAN, MTU, lease time. |
| `allowed_origins` | empty | Extra browser origins allowed to open a console. `*` allows any. |
| `ignore_panel_config_updates` | `false` | Ignores configuration pushed through `POST /api/update`. |

## API

- System and node: `GET /api/system`, `/api/system/utilization`,
  `/api/system/history`, `/api/diagnostics`, `POST /api/update`,
  `POST /api/deauthorize-user`, `POST /api/revoke-token`.
- Inventory: `GET /api/nodes`, `/api/nodes/{node}/status`,
  `/api/nodes/{node}/storages`,
  `/api/nodes/{node}/storages/{storage}/volumes`,
  `/api/nodes/{node}/bridges`, `/api/nodes/{node}/cpu-models`.
- Machines: `GET|POST /api/machines`, and under `/api/machines/{machine}`:
  `GET`, `PATCH`, `DELETE`, `power`, `stats`, `interfaces`, `clone`,
  `template`, `migrate`, `disks/{slot}/resize`, `disks/{slot}/move`.
- Existing guests: `GET /api/machines/importable` lists the guests on the node
  that belong to no Panel, each one read in full; `POST /api/machines/import`
  (`{"uuid": …, "id": 110}`) links one and answers with its specification,
  snapshots, archives and reported addresses; `POST
  /api/machines/{machine}/release` hands it back. Importing writes a single
  tag and nothing else, so a guest that has been serving for years is linked
  without being restarted, moved or renamed.
- Snapshots: `GET|POST /api/machines/{machine}/snapshots`,
  `DELETE …/snapshots/{snapshot}`, `POST …/snapshots/{snapshot}/rollback`.
- Backups: `GET /api/backups`, `DELETE /api/backups/{backup}` (for an archive
  whose machine is gone), `GET|POST /api/machines/{machine}/backups`,
  `DELETE …/backups/{backup}`, `POST …/backups/{backup}/restore`,
  `POST …/backups/{backup}/protect`.
- Network: `GET /api/network/pools`,
  `GET|POST /api/network/bindings`, `DELETE /api/network/bindings/{mac}`.
- Websockets: `GET /api/machines/{machine}/console?token=…&kind=vnc|serial|spice`
  (binary, proxied to the hypervisor) and `GET /api/machines/{machine}/ws`
  (JSON: live statistics pushed as they are collected, and power actions sent
  back).

Every `/api/*` route except the two websockets requires
`Authorization: Bearer <token>`, the node token, compared in constant time.
In the other direction, the agent authenticates to the Panel with
`Bearer <token_id>.<token>`.

## Security

- **The hypervisor's credentials never leave the node.** The Panel and the
  browser talk to the agent; the agent talks to the hypervisor. A console
  websocket is proxied byte for byte rather than redirected, so the ticket and
  the API token stay here.
- **API certificate**: pinned by SHA-256 fingerprint, or chained to the
  cluster CA, or chained to the system store — in that order. Verification is
  never silently skipped.
- **JWT**:
  - Only HS256 is accepted, and `exp`/`nbf` are checked.
  - A console token is single use: its `jti` is remembered until it would have
    expired, so a URL out of a history file or a proxy log opens nothing.
  - A token is valid for one machine and carries its own permissions.
  - Tokens can be revoked by `jti` (`/api/revoke-token`), and
    `/api/deauthorize-user` refuses every token issued to a user up to that
    moment.
  - Tokens issued before the agent started are refused, because revocations do
    not survive a restart.
  - The event websocket rechecks its token every minute and closes the
    connection 30 seconds after it stops being valid.
- **Origins**: a console is refused before the token is read when the browser's
  origin is neither the Panel's nor in `allowed_origins`.
- **DHCP**: the server binds each bridge separately (`SO_BINDTODEVICE`) and
  never answers on an interface no pool names. In the default policy it only
  confirms addresses the Panel allocated.
- **Configuration**: written atomically with mode `0600`. Secrets are masked in
  `config show`, in diagnostics and in logs.
- **Destructive operations** refuse a protected machine, and refuse a machine
  that is running, unless the request is explicit about it.

## Performance

- The tokio runtime uses 2–4 worker threads by default. The agent spends its
  time waiting on the hypervisor's API, not on CPU.
- Live statistics come from one `/cluster/resources` call per interval, which
  returns every machine at once, rather than one call per machine. Readers are
  fanned out from a single collector, so ten open consoles cost the same as
  one.
- The system allocator is tuned: glibc gets 2 arenas instead of 8 per core,
  and freed memory is returned to the OS every 2 minutes. mimalloc is
  available with `--features mimalloc`, at about 10 MiB of extra RSS at idle.
- TLS uses rustls/ring; there is no OpenSSL, and no system library beyond the
  C library is needed at runtime.
- The release profile uses fat LTO, one codegen unit and stripped symbols. The
  amd64 binary is about 10 MiB, with nothing else to install beside it.
- Measured on the node it is developed against — Proxmox VE 9, ten guests,
  statistics every 5 s, idle API — the agent's own memory is **2.3 MiB**
  (`RssAnon`) freshly started and 2.8 MiB after a few hundred API calls. Its
  whole resident set is 13.0 MiB, but 10.2 of those are the memory-mapped
  executable: clean, file-backed pages the kernel reclaims under pressure and
  shares between processes. Both numbers are worth quoting; only the first is
  memory the agent is actually using, and a comparison that puts one against
  the other's opposite is meaningless. See
  [what it costs beside what is already on the node](#what-it-costs-beside-what-is-already-on-the-node).

## Comparison with other agents

The agent that Photon Agent is meant to replace is FeatherPanel's
[FeatherTail](https://github.com/MythicalLTD/FeatherTail). The difference that
matters is not a number in a table:

| | Photon Agent | Typical PHP or Node agent |
|---|---|---|
| Runtime on the node | none, one static binary | an interpreter and its extensions |
| Hypervisor credentials | stay on the node | often proxied or stored by the panel |
| Console | proxied by the agent, ticket never exposed | usually a redirect to the hypervisor |
| Second hypervisor | a module behind a trait | usually a fork of the request layer |

### What it costs beside what is already on the node

There is no honest way to benchmark this agent against a game-server daemon:
supervising containers from a panel and driving a hypervisor's API are not the
same job, and a table putting the two side by side would only flatter whichever
one was asked to do less.

What *can* be compared fairly is this agent against the daemons already
running next to it, which poll the same hypervisor on the same host. Below is
one 120-second window on the development node — Proxmox VE 9.2, eight cores,
ten guests, statistics every 5 s, nobody logged into the web interface. Every
figure is read from `/proc` by the same script in the same moment, so the
kernel, the hardware and the definition of "memory" are identical for all of
them.

| Daemon | Procs | `RssAnon` | RSS | CPU (of one core) |
|---|---|---|---|---|
| `pveproxy` | 4 | 606.3 MiB | 674.0 MiB | 0.40 % |
| `pvedaemon` | 4 | 140.8 MiB | 175.1 MiB | 0.22 % |
| `spiceproxy` | 2 | 102.2 MiB | 120.5 MiB | 0.00 % |
| `pvestatd` | 1 | 43.9 MiB | 55.3 MiB | 0.72 % |
| `pve-ha-crm` | 1 | 33.8 MiB | 39.7 MiB | 0.03 % |
| `pve-ha-lrm` | 1 | 31.9 MiB | 37.8 MiB | 0.07 % |
| `pve-firewall` | 1 | 31.3 MiB | 38.2 MiB | 0.32 % |
| `incusd` | 1 | 21.1 MiB | 51.3 MiB | 0.02 % |
| `pvescheduler` | 1 | 14.3 MiB | 17.5 MiB | 0.01 % |
| `pmxcfs` | 1 | 7.2 MiB | 38.0 MiB | 0.14 % |
| **`photon-agent`** | **1** | **2.8 MiB** | **13.0 MiB** | **0.02 %** |
| `rrdcached` | 1 | 1.4 MiB | 7.1 MiB | 0.02 % |

Read it as *what adding the agent costs*, not as a league table. The agent
does **not** replace any of these: `pveproxy` serves the entire web interface,
`pvedaemon` answers the whole API, `pve-firewall` writes the node's rules. The
node's management stack comes to about **1034 MiB** of anonymous memory before
the agent starts, and the agent adds **0.3 %** of that, and about 1 % of the
CPU the stack already spends idle.

The one line that is a like-for-like comparison is **`pvestatd`**: it is the
Proxmox daemon that wakes on a cycle and polls every guest's usage, which is
exactly what this agent's statistics loop does. It does that in 43.9 MiB and
0.72 % of a core; the agent does it in 2.8 MiB and 0.02 %. That gap is mostly
Perl against a compiled binary, and partly one `/cluster/resources` call per
interval against a per-guest walk — not cleverness.

Caveats, because they decide whether the numbers mean anything:

- **One host, one window.** This is a measurement, not a benchmark suite. It
  has not been repeated across hardware, guest counts or load.
- **`RssAnon` is summed across workers, RSS is not comparable that way.** The
  Perl daemons fork workers that share interpreter pages, so adding up their
  RSS double-counts; anonymous memory is private to each process, which is why
  it is the column to read.
- **The agent's own figure moves with recent work.** 2.3 MiB freshly started,
  2.8 MiB after a few hundred API calls and a round of end-to-end tests.

Published figures from outside this project agree on the order of magnitude
for the comparators, from operators' own reports rather than any vendor's
benchmark: Proxmox users report `pvestatd` at roughly
[88–149 MiB RSS](https://forum.proxmox.com/threads/pve-system-process-memory-usage.118659/)
and `pveproxy`/`pvedaemon` workers at 130–160 MiB each, and `libvirtd` is
reported at [about 20–25 MiB idle](https://bugs.launchpad.net/bugs/2024114)
— all well above what is measured here, and all for daemons doing a
comparable job.

For FeatherPanel's own agent there is nothing to cite: no independent
measurement of it has been published, and FeatherPanel's
[weekly benchmarks](https://featherpanel.com/benchmarks/) are of game-server
daemons, which is the comparison this section refuses to make. That row of the
table stays empty until somebody measures the two against the same hypervisor.

## Development and tests

```bash
cargo test                  # unit tests
cargo clippy --all-targets  # the release build refuses a warning
cargo fmt
```

The tests cover the parts that are worth being sure about without a
hypervisor in front of them: the property-string codec Proxmox configurations
are written in, the translation between the neutral machine model and QEMU or
LXC parameters, the DHCP packet codec and the server's decisions, the IPAM
allocator, JWT verification and revocation, the configuration (validation,
masking, dotted paths, round trips) and the reconcile loop's decisions.

Cross-compiling to the architectures a release ships is done with
[cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild):

```bash
cargo zigbuild --target x86_64-unknown-linux-gnu.2.28
```

## Releases

Pushing a version tag publishes a release: the
[Release workflow](.github/workflows/release.yml) checks the formatting, the
lints and the tests, builds the amd64 and arm64 binaries against glibc 2.28,
and attaches them to a GitHub release with their checksums.

```bash
# after setting the new version in Cargo.toml
git tag v0.2.0
git push origin v0.2.0
```

The tag must match the version in `Cargo.toml`. To build the same files
locally (zig and cargo-zigbuild installed):

```bash
cargo zigbuild --release --locked --target x86_64-unknown-linux-gnu.2.28
cargo zigbuild --release --locked --target aarch64-unknown-linux-gnu.2.28
contrib/package-release.sh v0.2.0 dist
```

## License

AGPL-3.0, see [LICENSE](LICENSE).

## Notice

<div align="center">
  <img src="https://cdn.photonpanel.dev/notice/dark-fox-no-ai-notice-transparent.png" alt="No AI Notice" width="600">
  <p><a href="https://eniko.itch.io/cute-fox-no-ai-notice" target="_blank"><strong>No AI Notice</strong></a> by Kitsune Games Team</p>

</div>
