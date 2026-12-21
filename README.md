# qnet

qnet connects a known set of Linux and macOS hosts into one private,
encrypted IPv4 network across the internet.

Each member has an ed25519 key and a fixed internal address on a TUN
interface (`qnet0`). You list the members of the network in each member's
config; members send IP packets to each other directly over QUIC, or
through a relay member you choose when two of them cannot reach each other,
and accept nobody else. There is no coordination server, no public directory and no
discovery: a member is reached only at the address written in the configs, or
at the address a relay you chose saw it at (see
[Hole punching](#hole-punching)).

What qnet does not do:

- It never carries traffic to the internet: no default route, no NAT out of
  the network. Every allowed address lies inside the network's own prefix.
- It does not forward between members, except on a member you make a
  relay (see [Relay](#relay)), and then only between members of the network.
- It carries IPv4 only (TCP, UDP, ICMP, anything else over IPv4).

Status: 1.2.0. Linux amd64 and arm64 (tested on Ubuntu 22.04 and 24.04)
and macOS on Apple silicon.

## Install

Every release on [GitHub Releases](https://github.com/quicknet-lab/quick-network/releases)
has:

- for Linux, amd64 and arm64: `qnet_X.Y.Z_<arch>.deb` (`/usr/bin/qnet`, the
  systemd unit `qnet@.service` and an empty `/etc/qnet/`, mode 0700, root)
  and `qnet_X.Y.Z_linux_<arch>.tar.gz` (the binary, the unit, `LICENSE` and
  this file);
- for macOS on Apple silicon: `qnet_X.Y.Z_darwin_arm64.tar.gz` (the binary,
  the launchd file `io.github.quicknet-lab.qnet.qnet0.plist`, `LICENSE` and this
  file), see [macOS](#macos);
- `SHA256SUMS`.

The binary is static and has no dependencies. Installing does not create keys
or enable anything.

### Check the download

Check the files against `SHA256SUMS` from the same release:

```sh
sha256sum --check --ignore-missing SHA256SUMS            # Linux
shasum -a 256 --check --ignore-missing SHA256SUMS        # macOS
```

Every file is also built by GitHub Actions from this repository and carries a
build provenance attestation. With the GitHub CLI:

```sh
gh attestation verify qnet_X.Y.Z_amd64.deb --repo quicknet-lab/quick-network
```

The releases are not signed with a key of their own: these two checks are how
you know a file came from this repository's release build.

### Install the package

```sh
sudo apt install ./qnet_X.Y.Z_amd64.deb
qnet version
```

Installing a newer package restarts the running `qnet@` interfaces on the
new version. `apt remove qnet` stops them and keeps `/etc/qnet`;
`apt purge qnet` also disables them at boot. Your configs and keys in
`/etc/qnet` are never deleted.

From the archive instead: copy `qnet` to `/usr/bin/`, `qnet@.service` to
`/usr/lib/systemd/system/`, run `systemctl daemon-reload`, and create
`/etc/qnet` with mode 0700.

### macOS

Apple silicon (M1 and later). The binary is not signed with an Apple
developer certificate, so download it with `curl` from the terminal: a file
downloaded with a web browser is marked as quarantined, and macOS refuses to
run it (if that happened, clear the mark with
`xattr -d com.apple.quarantine qnet`).

```sh
V=X.Y.Z
curl -fLO https://github.com/quicknet-lab/quick-network/releases/download/v$V/qnet_${V}_darwin_arm64.tar.gz
curl -fLO https://github.com/quicknet-lab/quick-network/releases/download/v$V/SHA256SUMS
shasum -a 256 --check --ignore-missing SHA256SUMS
tar -xzf qnet_${V}_darwin_arm64.tar.gz
sudo install -m 755 qnet /usr/local/bin/qnet
sudo install -d -m 700 /etc/qnet
qnet version
```

Then write `/etc/qnet/qnet0.conf` and its key as in the
[quick start](#quick-start), and start the service, which runs
`qnet up qnet0` now and at every boot and restarts it after a failure:

```sh
sudo install -m 644 io.github.quicknet-lab.qnet.qnet0.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/io.github.quicknet-lab.qnet.qnet0.plist
```

- **The interface.** macOS names it `utunN` itself; `qnet0` stays the name
  for the config file, the commands and the logs. `qnet show` prints the
  `utunN` as `device`.
- **Restart** (after a config change or an upgrade):
  `sudo launchctl kickstart -k system/io.github.quicknet-lab.qnet.qnet0`.
  `qnet down qnet0` stops it until the next restart or boot.
- **Logs** go to `/var/log/qnet-qnet0.log`.
- **Upgrade:** install the new `qnet` over the old one, then restart.
- **Remove:** `sudo launchctl bootout system/io.github.quicknet-lab.qnet.qnet0`,
  then delete the plist from `/Library/LaunchDaemons/` and
  `/usr/local/bin/qnet`. `/etc/qnet` is yours to keep or delete.
- **Another interface:** copy the plist and replace `qnet0` everywhere in it,
  file name included.
- **Firewall.** If the macOS firewall blocks all incoming connections, the
  Mac cannot take connections from other members: leave out `ListenPort` in
  its config, so it only dials out. That setting also keeps other members
  from reading its [metrics](#metrics).

## Quick start

A network of two members, `alpha` (public address `198.51.100.7`) and `beta`
(`203.0.113.9`), with internal addresses in `10.77.0.0/24`.

On each member, create its key and print its public key:

```sh
sudo sh -c 'umask 077; qnet genkey > /etc/qnet/qnet0.key'
sudo sh -c 'qnet pubkey < /etc/qnet/qnet0.key'
```

On `alpha`, `/etc/qnet/qnet0.conf` (mode 0600, owned by root):

```ini
[Interface]
PrivateKeyFile = qnet0.key
Address        = 10.77.0.1/24
ListenPort     = 443

[Peer]
Name       = beta
PublicKey  = <beta's public key>
Endpoint   = 203.0.113.9:443
AllowedIPs = 10.77.0.2/32
```

On `beta`, the mirror image:

```ini
[Interface]
PrivateKeyFile = qnet0.key
Address        = 10.77.0.2/24
ListenPort     = 443

[Peer]
Name       = alpha
PublicKey  = <alpha's public key>
Endpoint   = 198.51.100.7:443
AllowedIPs = 10.77.0.1/32
```

Make each config readable by root only (qnet refuses to start otherwise):

```sh
sudo chmod 600 /etc/qnet/qnet0.conf
```

Open UDP port 443 in each member's firewall. A member behind a home router
also needs UDP port 443 forwarded to it on the router. Then on both:

```sh
sudo systemctl enable --now qnet@qnet0     # on macOS: see the launchd steps above
sudo qnet show
ping 10.77.0.2   # from alpha
```

To add a member later, give it a key and a config listing the others, and add
a `[Peer]` section for it to every existing member's config; then restart
them (`systemctl restart qnet@qnet0`). Config changes take effect only on
restart.

A member behind NAT leaves out `ListenPort` and dials the others. Two such
members cannot dial each other: let them talk through a member that both can
reach, see [Relay](#relay). That member can also help them connect directly,
see [Hole punching](#hole-punching).

## The private key

The private key file is the member's identity. qnet has no passwords, no
accounts and no other check: whoever holds a member's private key **is** that
member for the whole network. With a copy of it, someone can:

- connect to every other member, which accepts the connection as genuine;
- send packets from that member's internal addresses and reach every service
  the other members expose on `qnet0`;
- receive traffic meant for that member, by connecting in its place or
  alongside it;
- do all this without a trace: to the others it looks like the member came
  back from a new IP address.

What a stolen key does not give: traffic recorded earlier stays unreadable.
The key only proves identity; each connection's encryption keys are
short-lived (TLS 1.3 forward secrecy).

So:

- Keep the key file mode 0600 and owned by root. qnet refuses to start
  otherwise, and the same for the config file.
- Never paste the key into chats, tickets, logs or bug reports, and keep it
  out of version control and of backups that others can read. Only the
  public key (`qnet pubkey`) goes into other members' configs. It is not
  secret.
- qnet itself never logs, prints or sends the private key; `qnet genkey` prints
  it once, when it is created.
- If a key leaks, or a host is lost or compromised: create a new key on that
  member and, on **every** other member, replace its `PublicKey` and restart.
  Until then the old key can still get in. qnet has no key rotation of its
  own yet.

## Configuration reference

One file per interface: `/etc/qnet/<ifname>.conf`. `qnet up qnet0` and
`qnet@qnet0` read `/etc/qnet/qnet0.conf`; `qnet up /path/to/name.conf` reads
that file and names the interface `name`. Interface names are 1–15
characters of `a-z A-Z 0-9 _ = + . -`.

Format: `[Section]` headers and `Key = Value` lines; `#` starts a comment
anywhere on a line. Keys and section names are case-sensitive. Any problem
(an unknown key or section, a key set twice in one section, a bad value)
stops qnet with a message naming the file and line.

The config file and the key file must be regular files owned by the user
running qnet (root for the service), with no permission bits for group or
others.

### `[Interface]` (exactly one)

| Key | Required | Meaning |
|---|---|---|
| `PrivateKeyFile` | yes | Path to this member's private key; relative paths are relative to the config file's directory. The file holds one line: the base64 key from `qnet genkey`. |
| `Address` | yes | This member's internal IPv4 address with the network prefix length, e.g. `10.77.0.1/24`. The prefix is the whole network; the kernel routes it to the interface. |
| `ListenPort` | no | UDP port to accept connections on, all local addresses, IPv4 and IPv6. Written without a value: 443. A web server on TCP 443 does not get in the way (TCP and UDP ports are separate); only one that serves HTTP/3 on UDP 443 does, and then choose another port. Left out: this member does not listen and only dials out (for hosts behind NAT). |
| `MTU` | no | Interface MTU, 576–1420. Default 1280. |
| `Relay` | no | `true` or `false` (default). `true`: this member forwards packets between its peers that cannot reach each other (see [Relay](#relay)). Needs `ListenPort`. |
| `Punch` | no | `true` or `false` (default). `true`: this relay tells two peers it forwards between each other's outer address, so they can try to connect directly (see [Hole punching](#hole-punching)). Needs `Relay = true`. |
| `MetricsPort` | no | TCP port, 1–65535, to serve Prometheus metrics on this member's internal address (see [Metrics](#metrics)). Left out: no metrics endpoint. |

### `[Peer]` (zero or more, one per other member)

| Key | Required | Meaning |
|---|---|---|
| `PublicKey` | yes | The peer's public key (`qnet pubkey`). Unique across peers and different from this member's own. |
| `AllowedIPs` | yes | Comma-separated IPv4 prefixes (usually the peer's one address, `/32`). Packets to these addresses go to this peer; packets from this peer are accepted only from these addresses. Every prefix lies inside the network prefix and has no host bits set; prefixes of different peers do not overlap, and none contains this member's own address. |
| `Endpoint` | no | Where to reach the peer: `IPv4:port`, `[IPv6]:port` or `hostname:port`. A hostname is resolved at start and again after each failed dial, and every address it returns is tried, so dynamic DNS works. Left out: the peer is reached only when it dials in, through a relay, or directly after a relay introduces the two (see [Hole punching](#hole-punching)). |
| `Name` | no | A label for `qnet show` and the logs, up to 64 printable characters. |
| `Relay` | no | `true` or `false` (default). `true`: this peer is a relay; peers this member has no connection to are reached through it (see [Relay](#relay)). It must have a direct connection of its own: an `Endpoint`, or a `ListenPort` on this member for the relay to dial in. |

A peer that can never connect is an error: it has no `Endpoint`, this
member has no `ListenPort`, and no peer is marked `Relay = true`. A config with no peers is valid (the first member
of a new network).

### Who connects to whom

Each pair of members keeps one QUIC connection. When both sides can reach
each other, one of them (chosen from the keys) dials and the other waits;
after 10 seconds without a connection the other dials too. A member without
`ListenPort` always dials, so it needs the peer's `Endpoint`; two members
without `ListenPort` cannot dial each other at a configured address, but they
can reach each other through a relay, and the relay can help them connect
directly.

Lost connections are retried after 1 s, then 2, 4, … up to every 30 s. Each
connection sends a keepalive every 5 s; a connection that hears nothing for
15 s is closed and a new one is started. A member that crashed and came back
resets its old connections as soon as their packets arrive, so its peers
reconnect at once. The keepalive also keeps NAT
mappings open for members behind NAT.

### Relay

Two members without `ListenPort` (a laptop in a café and a server at home,
each behind its own NAT) have no way to connect. A member with a public port
can carry their packets: make it a relay with `Relay = true` in its
`[Interface]`, and mark it `Relay = true` in the `[Peer]` section of every
member that should use it. Every member still lists every member it talks
to, with its key and `AllowedIPs`; a member reached through the relay needs
no `Endpoint`.

The relay, with a public address:

```ini
[Interface]
PrivateKeyFile = qnet0.key
Address        = 10.77.0.1/24
ListenPort     = 443
Relay          = true

[Peer]
Name       = laptop
PublicKey  = <laptop's public key>
AllowedIPs = 10.77.0.2/32

[Peer]
Name       = home
PublicKey  = <home server's public key>
AllowedIPs = 10.77.0.3/32
```

The laptop (the home server's config is the same with the roles swapped):

```ini
[Interface]
PrivateKeyFile = qnet0.key
Address        = 10.77.0.2/24

[Peer]
Name       = relay
PublicKey  = <relay's public key>
Endpoint   = 203.0.113.5:443
AllowedIPs = 10.77.0.1/32
Relay      = true

[Peer]
Name       = home
PublicKey  = <home server's public key>
AllowedIPs = 10.77.0.3/32
```

`ssh 10.77.0.3` on the laptop now goes laptop → relay → home server.

- A direct connection is always used first. Give a peer an `Endpoint` too
  (for example its LAN address) and the members talk directly whenever that
  address answers, through the relay otherwise. With several relay peers, the
  first one in the config that is connected is used.
- The relay forwards only between its own peers, only from a peer's own
  `AllowedIPs`, and only to a peer it is connected to directly: a packet is
  relayed at most once, never back to its sender and never out of the
  network. Without `Relay = true` in `[Interface]` a member forwards
  nothing (`not-for-us`).
- `qnet show` on the laptop prints the home server as `relayed`, endpoint
  `via relay`, with the traffic exchanged with it; the relay's own line
  counts that traffic apart as `relayed for other peers`. On the relay it
  prints `relay: on` with the number of forwarded packets, and per peer the
  traffic it forwarded from and to it.
- The relay only has to be reachable by the members that use it: a host
  with a public port, or a host on the same local network as them (its
  `ListenPort` then needs no port forwarding on the router).
- Through a relay the traffic takes a detour, and its speed is limited by
  the relay's connection. TCP inside also suffers more from packet loss on
  any part of the longer path (a weak Wi‑Fi link, for example) than on a
  direct one. See the security notes for what a relay can see.
- Other VPN software on a member: if it captures all of the member's
  traffic, qnet's UDP packets to the relay go through it too, and some such
  software does not pass UDP or blocks UDP port 443 on purpose. Then the
  member stays `connecting`; add an exception for the relay's address in that
  software.

A relay needs no public address of its own. It can dial the members that
have one, while the members that use it reach it on a network they share
with it. For example, member A has a public address; relay R has none and
dials A; member C shares a local network with R and dials R at its local
address. C and A then reach each other through R:

- A (`ListenPort`): a `[Peer]` for R with `Relay = true` and no `Endpoint`
  (R dials in), and a `[Peer]` for C with no `Endpoint`;
- R (`ListenPort` and `Relay = true` in `[Interface]`; no port forwarding,
  since C dials it on the local network): a `[Peer]` for A with A's
  `Endpoint`, and a `[Peer]` for C with no `Endpoint`;
- C (no `ListenPort`): a `[Peer]` for R with R's local address as
  `Endpoint` and `Relay = true`, and a `[Peer]` for A with no `Endpoint`.

C is in the network only while it can reach R.

### Hole punching

Two members behind NAT that talk through a relay can often connect directly:
each dials the other at the address the relay sees it at, both at the same
moment, and most home and office routers then let the other side's packets
in as replies. Turn it on at the relay, next to `Relay`:

```ini
[Interface]
PrivateKeyFile = qnet0.key
Address        = 10.77.0.1/24
ListenPort     = 443
Relay          = true
Punch          = true
```

The members need no change: a member running qnet 1.1.0 or newer tries a
direct connection whenever its relay peer introduces another member to it.
Members with qnet 1.0.0 drop introductions (counted as `malformed` in their
`qnet show`) and keep using the relay. The relay itself needs 1.1.0 or
newer before its config gets `Punch` (an older version refuses the unknown
key).

- **When.** The relay introduces two members only when it forwards traffic
  between them: it sends each one the other's outer address and port, as the
  relay sees them. Members that do not talk to each other never learn each
  other's address.
- **Then.** Both members dial each other at once. If a connection comes up
  within 5 seconds, their traffic goes direct and the relay stops carrying
  it. If not, the traffic stays on the relay, which tries again after 20 s,
  30 s, 30 s, 1, 2 and 4 minutes, then every 5 minutes, for as long as it
  still forwards their traffic.
- **When the direct path dies** (a network change, a router restart), the
  traffic is back on the relay within 15 seconds, and the relay introduces
  the two again.
- **A member without `ListenPort`** answers nobody until its relay first
  introduces someone to it. From then on it accepts a direct connection
  only from an address its relay named in the last 30 seconds; anyone else
  is refused before the handshake and does not even see the member's public
  key.

`qnet show` on a member prints a punched peer as
`endpoint: 198.51.100.20:40312, direct (punched)` and counts
`hole punching: 3 attempts, 1 succeeded`; on the relay,
`relay: on, 1520 packets forwarded, 4 introductions` (each time a pair is
introduced counts once).

It cannot work in these cases, and the two members simply stay on the relay:

- a router that picks a new outer port for every destination (symmetric
  NAT, found on some mobile and corporate networks);
- both members behind the same router that does not pass traffic sent to
  its own outer address back inside: give them each other's local address
  as `Endpoint` instead;
- UDP blocked between the two;
- one member reaching the relay over IPv4 and the other over IPv6.

The relay names the address it sees: a member it reaches over a local
network is named by its local address, which only members on that network
can reach.

## Metrics

A member serves its counters to Prometheus when its `[Interface]` has a
`MetricsPort`:

```ini
[Interface]
PrivateKeyFile = qnet0.key
Address        = 10.77.0.1/24
ListenPort     = 443
MetricsPort    = 9101
```

It then serves `http://10.77.0.1:9101/metrics` in the Prometheus text
format, on its internal address only, never on an outer one. Members of the
network can read it; a connection from any other address is closed
unanswered, also one that reaches the internal address through the host's
outer address. There is no password: firewall the port on `qnet0` if only
the member that runs Prometheus should read it. If the port cannot be opened,
qnet does not start. `qnet show` prints the address as `metrics:`.

What it holds:

- **The member:** `qnet_info` (interface, public key, address, version,
  whether it is a relay and punches), start time, dropped packets that
  belong to no peer by reason; on a relay the forwarded packets and
  introductions.
- **Each peer** (labels `peer`, its `Name` or else its key, and `peer_key`):
  `qnet_peer_info` (outer endpoint, the relay it is reached through, whether
  the direct connection was punched); `qnet_peer_state`, one series per
  state (`up`, `relayed`, `connecting`, `down`) with 1 for the current one;
  when the state changed and how many times the peer came up; round-trip
  time (smoothed, minimum, deviation), present only while there is a direct
  connection; bytes and packets sent and received, its own and those its
  connection carried for other peers; fragmented and congestion-marked
  packets; QUIC packets sent and lost; hole punching attempts and
  successes; drops by reason (as in `qnet show`); the send queue length.

Prometheus runs on a member, or on a host that reaches the network through
one, and scrapes every member at its internal address. Give each target a
`member` label: the dashboard below names members by it.

```yaml
scrape_configs:
  - job_name: qnet
    static_configs:
      - targets: ['10.77.0.1:9101']
        labels: {member: alpha}
      - targets: ['10.77.0.2:9101']
        labels: {member: beta}
      - targets: ['10.77.0.3:9101']
        labels: {member: gamma}
```

A Grafana dashboard is in
[`deploy/grafana/qnet.json`](deploy/grafana/qnet.json) (Grafana 11 or
newer): in Grafana, **Dashboards → New → Import**, upload the file and
choose the Prometheus data source. On top it draws the network: each member
with its peers, each link as direct (with its round-trip time), through a
relay or down, and a table of every member's peers; below, state over time,
round-trip time, QUIC loss, traffic, relay load, drops, send queues and hole
punching.

## Commands

| Command | Does |
|---|---|
| `qnet genkey` | Prints a new private key. |
| `qnet pubkey` | Reads a private key on stdin, prints its public key. |
| `qnet up [--debug] <ifname\|config path>` | Runs the interface in the foreground until SIGINT or SIGTERM, then removes it. `--debug` adds debug logs. |
| `qnet down <ifname>` | Stops a running interface and waits until it is removed. |
| `qnet show [ifname]` | Per interface: public key, address, port, metrics address, and on a relay the forwarded packets and introductions. Per peer: state (`up`, `relayed`, `connecting`, `down`), endpoint (or the relay it is reached through; `direct (punched)` after hole punching), round-trip time, hole punching attempts and successes, traffic with the peer itself, traffic its connection carried for other peers, fragmented packets, packets marked for congestion and dropped packets by reason. Without `ifname`: every running interface. |
| `qnet version` | Version, commit and build details. |

`down` and `show` talk to the running daemon over `/run/qnet/<ifname>.sock`
(`/var/run/qnet/<ifname>.sock` on macOS) and need root. Exit codes: 0 success, 1 runtime error, 2 usage or config
error.

The service: `systemctl enable --now qnet@<ifname>` runs `qnet up <ifname>`
at boot and restarts it after a failure; logs go to the journal
(`journalctl -u qnet@<ifname>`). On macOS the service is a launchd daemon,
see [macOS](#macos).

### Drop reasons in `qnet show`

| Reason | Meaning |
|---|---|
| `no-route` | Outgoing packet to an address in no peer's `AllowedIPs`. |
| `not-ipv4` | Not an IPv4 packet (e.g. IPv6 the kernel sends on the interface). |
| `not-connected` | Outgoing packet for a peer that is not connected right now and cannot be reached through a relay, or, on a relay, a packet for a peer the relay is not connected to. |
| `queue-full` | The peer's send queue was full. |
| `congestion` | The packet waited too long in the peer's send queue: the connection was slower than the traffic, so the queue was kept short (CoDel). TCP inside slows down and sends it again. |
| `too-large` | Outgoing packet too large to send even in fragments. |
| `send-error` | The connection refused the packet. |
| `malformed` | An incoming datagram that is not valid qnet data. |
| `fragment` | Incoming fragments that were broken, duplicated or never completed. |
| `bad-packet` | An incoming packet with a broken IPv4 header. |
| `spoofed-source` | An incoming packet from an address outside that peer's `AllowedIPs`. |
| `not-for-us` | An incoming packet addressed to someone other than this member, which this member does not forward. |
| `bad-intro` | An introduction from a peer that is not marked `Relay = true`, or about a key this member does not list. |

When the connection to a peer is slower than the traffic sent to it, qnet
keeps the peer's send queue short with CoDel (RFC 8289), as Linux does on
its own interfaces: a packet that waited too long is marked Congestion
Experienced if it is ECN-capable (`congestion marked packets` in
`qnet show`), else dropped (`congestion`). Either way TCP inside slows down,
and the latency of other traffic stays low under load.

A mark costs nothing, a drop costs a retransmission, so ECN is worth turning
on. A TCP connection uses ECN only when the side that opens it asks for it.
Linux by default only agrees when the other side asks
(`net.ipv4.tcp_ecn = 2`), so between two Linux members with default settings
CoDel drops instead of marking. To make Linux ask too, on the members that
open connections over qnet:

```sh
echo 'net.ipv4.tcp_ecn = 1' | sudo tee /etc/sysctl.d/90-ecn.conf
sudo sysctl --system
```

This applies to every TCP connection the host opens, not only over qnet; if a
server on the internet does not answer a connection that asks for ECN, Linux
retries without it (`net.ipv4.tcp_ecn_fallback`, on by default). Recent
macOS asks for ECN already: `sysctl net.inet.tcp.ecn` prints `1`.

## Security notes

- **Who gets in.** Connections are QUIC with TLS 1.3; each side proves it
  holds the private key of the public key it presents. Only keys listed as
  `[Peer]` in the config are accepted: any other key fails the handshake, so
  it never gets a connection and nothing it sends reaches the network or the
  interface. A member that dials checks that the other side holds exactly the
  key it expects. Under a flood of new connection attempts, qnet makes new
  clients prove their address first (a QUIC Retry), which costs a legitimate
  member one extra round trip.
- **Addresses are bound to keys.** A member can send only from its own
  `AllowedIPs`; packets from other addresses are dropped (`spoofed-source`).
  Packets are accepted only when addressed to this member itself.
- **What a relay can do.** A relay sees the packets it carries, as a router
  does, but not what the programs inside encrypt (SSH, HTTPS); it can drop or
  delay them. A member that marks a relay `Relay = true` accepts from it
  packets with the address of any peer in its own config, so a compromised
  relay could inject packets that claim to come from those peers. It cannot
  add anyone to your network: a member accepts only addresses of peers its
  own config lists. Make a relay only of a host you trust as much as the
  members it serves, and keep it updated. With `Punch = true` it also tells
  members the outer addresses of the members they talk to; a compromised
  relay could name a wrong address, and then the member sends a few
  handshake packets there that lead nowhere. A direct connection after hole
  punching is checked with the same keys as any other, so the relay cannot
  stand in for a member, and it no longer sees that pair's traffic.
- **A member can reach your services.** Every member can reach every service
  that listens on this host's `qnet0` address, or on all addresses. If one
  member is compromised, so is that reach. Firewall what each member may use,
  for example with nftables rules on `iifname "qnet0"` (on macOS, pf rules on
  its `utunN`), and bind services that should not be reached to other
  addresses.
- **What the network sees.** Anyone on the path sees that two IP addresses
  exchange QUIC over UDP, how much and when; not the contents. The QUIC
  handshake carries the ALPN `h3`, no server name, and shows that datagrams
  are enabled; the certificates travel encrypted. The listening port answers
  QUIC handshakes from anyone, but completing a session requires a
  configured key. A member without `ListenPort` answers nobody, or, once it
  takes part in hole punching, only the addresses its relay named.
- **Your addresses stay with your members.** No member's IP address is
  published anywhere: it is known only to the members whose configs list it,
  and to the networks on the path. With hole punching, a relay also tells a
  member the outer address of each member it exchanges traffic with through
  that relay. A member with `MetricsPort` shows its peers' outer addresses
  to every member that reads its [metrics](#metrics).
- **The control socket** `/run/qnet/<ifname>.sock` (`/var/run/qnet` on
  macOS) is for root only (mode 0600 in a 0700 directory, and the daemon
  checks the caller's user id).
- **Logs** hold connection events, peers going up and down, and config
  errors: never packet contents, never the private key.
- **The service is confined** by systemd on Linux: read-only system, no
  access to home directories, only the network capabilities it needs. launchd
  on macOS has no such confinement: there the daemon runs as plain root.

## Building from source

Go 1.26 or newer (the toolchain version pinned in `go.mod` is fetched
automatically):

```sh
git clone https://github.com/quicknet-lab/quick-network
cd quick-network
CGO_ENABLED=0 go build -trimpath -o qnet ./cmd/qnet
```

The same command builds for the system it runs on (Linux or macOS); set
`GOOS` and `GOARCH` to build for another (`GOOS=darwin GOARCH=arm64` for
Apple silicon).

## License and credits

qnet is released under the MIT license (see `LICENSE`).

It is built on [quic-go](https://github.com/quic-go/quic-go) (MIT).
