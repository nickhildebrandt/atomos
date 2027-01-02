# wireguard

## Summary

The devices that may join a network this machine runs from anywhere
([Q-017](../QUESTIONS.md#settled), [Q-132](../planning/decided.md#q-132--how-wireguard-and-the-exposure-block-are-written)). An access joins a
network and never creates one: the network is declared under
[`networks`](networks.md) like any other, and its peers become its clients —
its routes are theirs, and its limits.

An access is one of two kinds, by the network it names:

- **A network of the VPN's own** — a `provider` network with no `vlan`, no
  `dhcp` and no socket, which the access naming it makes a tunnel. The tunnel
  is that network's interface, named after it, with the machine's address on
  it.
- **A network with a wire** — one with its `vlan`, whose clients the peers
  become. The tunnel is an interface of its own beside the wire's,
  `<network>-wg`, with the machine's address on the network and no more (a
  `/32`): each peer is routed to through it, and the wire's interface answers
  for the peers' addresses (proxy ARP), so that a host on the wire reaches a
  peer as it reaches any neighbour. Whatever reaches the network's openings and
  routes from the wire reaches them from the tunnel.

A foreign device -- a phone, a sensor, a camera, a branch office's router --
is an entry of its network's `peers` in the project: its name, its address,
its public key and its `tunnel`, and nothing else
(D-20261229-2152-19). It is added, changed and
removed only as the project is changed, and reaches the router as every
version does: no act at run time, no register's admission and no directory
of devices lets one in. Its private half is its own: the device makes its
pair and its administrator writes the public half, or, where it cannot,
`atomos vpn add` makes the pair in memory, writes the public half and shows
the device's configuration once
([below](#a-foreign-devices-configuration)). No build makes or keeps a
device's pair, and `key: generate` is refused where it is written.

**The dynamic way is a person's own profile alone** (D-20261229-2152-19): a
VPN access given at run time exists only as a person's own profile of
Identity (46-runtimekinds), and a person sponsored into Identity (Q-587,
decision 0096) gets no network access by being sponsored, nor sponsors
another device's. The router's
access holds the project's `peers` (foreign devices by their public keys;
atomos machines by their link attestation), atomos devices' own profiles
proved by the link attestation, and persons' profiles of Identity: nothing
else admits a device.

**In a project** (round 15) the access is the network's, declared once with
it in `atomos.project.yaml` — `vpn:` with its `port` and `peers` under
the network, the noun of `atomos vpn add` and `remove` (the coordinator's
ruling of 2026-12-31 12:2x; `wireguard:`, its word before, is refused as a
key nobody knows) — and its end is the network's provider: that machine's build is
given the access as if its own file had a `wireguard` block naming the
network, and a machine's file may not declare one. Every line of it is the
project file's, and a refusal or a claim says so
(`atomos.project.yaml: networks.vpn.peers.address:14:20`). The server's key
is the project's secret, `wireguard_<network>`, which the provider's build
makes into the project's vault where it lacks it, and whose public half it
writes beside the project, `atomos.project.keys/wireguard-<network>.pub`
([the CLI](../../manual/src/concepts/what-a-build-delivers.md)); `atomos key rotate wireguard
--of <network>` makes it anew. The provider's own vault holds it, and no
other machine's. A tunnel no machine ends is refused:
a network with `vpn` that no machine of the project provides is a
contradiction at the tunnel's first line, below `vpn:` -- its peers
would reach nothing, and nothing would check them. Give the network a
provider, or take `vpn` out
([projects](../planning/projects.md#wireguard)).

**A link between two sites** (round 15, [Q-274](../QUESTIONS.md)) is the
project's too, `links:` with its name, its two ends, each the router of
its site, and the `networks` that cross it, of those its ends run -- one of
each end's at least, and nothing else crosses (realuse-r12-1): a tunnel of
its own on each end, whose one peer is the other end
([how a link is built](../planning/projects.md#how-a-link-is-built-in-order)).
The build of either end makes a pair for each end at once, where the
project's vault lacks them, and `atomos key rotate wireguard --of <link>`
makes both anew: the private halves into the project's vault as
`wireguard_<link>_<end>`, of which each end's own vault holds its own, and
the public halves beside the project as `wireguard-<link>-<end>.pub`, where
the other end's build reads them. Each end's profile is its tunnel,
`<link>`, at the end's own address on the first network of its own the link
names, in its file's order, as a `/32`, its private key the keyring's;
its one peer is the other end, let in from the networks the link names of
that end and no other (`allowed-ips`, which NetworkManager routes into the
tunnel as well), dialled at its `endpoint` -- its fixed public address, or the
domain it keeps pointing at itself -- where it has one, and kept open every
25 seconds by the end that has none. Both ends answer on one UDP port: the
link's `port:` where the project writes one, else the one its name leads
to, 62000 to 65535 -- a digest of the name, as an account's id is
([Q-125](../QUESTIONS.md)), so that no other link added, removed or renamed
moves it. Two links of one machine on one port are refused, naming both and
a port free at their ends to write on the one that is new; where both write
theirs, the person parts them. The range lies above Linux's ephemeral ports,
so that no socket of the machine holds one when the tunnel starts, and clear
of 51820, `WireGuard`'s own, which an access takes where it writes none and
the cluster's pods' tunnel takes: a router with any number of links, a
member of its site's cluster as well, answers each on a port of its own. A
router somebody else runs in front of the end that is dialled -- the one
with a fixed address, or the domain it keeps pointing at itself -- forwards
each of its links' ports to it, the number `atomos validate` says; in front
of the end that dials, nothing is opened, as its keepalive holds the way
back open. This module adds `ping` from `iputils-ping`, which the claim
that the link carries asks with; the firewall filters the tunnel's reverse
path loosely, as an access's, opens the link's port on the exposed network,
forwards each network the link names of this end to each it names of the
other and back, by address -- a connection opened either way, on every TCP
and UDP port and an echo, its answers by the connection table -- and no
other network of either end in either direction, and lets the other end ask
whether the link carries -- an echo from its address there to this end's,
and nothing else of the machine. `atomos validate` says, beside the end's
exposure, what crosses the link each way and on what. A test of an end
stops, saying so, until the project's test boots the other end beside it;
booted beside, the prober stands on each network the other end runs, as a
client there, and asks what crosses from there.

```text
networks:
  - name: vpn
    range: 10.99.0.0/24
    vpn:
      port: 51821
      peers:
        - name: sensor-hall
          address: 10.99.0.2
          key: UTxqslSIDar7BGF0jwxxIqSh23hvJ/xAESX4p0r+etU=
```

Three parts of the build make an access, and this module is the smallest:

- **The profile** is written by the profiles' maker beside every other
  network's: NetworkManager's `wireguard` connection, with the port, a peer
  section per peer and the machine's address. Its private key is flagged as an
  agent's (`private-key-flags=1`): `atomos-keyring` answers NetworkManager with
  it from the vault, as it answers for a PPPoE password, and no file on the
  machine holds it ([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md)).
- **The port** is opened by [`firewall`](firewall.md) on the exposed network.
- **This module** adds what the access needs of the machine itself: proxy ARP
  on each wire a tunnel is beside, in `/etc/sysctl.d/70-atomos-wireguard.conf`.
  A tunnel's reverse path is the firewall's to filter, loosely. No product
  image holds `wg`: what the kernel holds of a tunnel is read over its
  `wireguard` generic-netlink family by atomos's own codec (`atomos-netlink`'s
  `wireguard`), which the claims ask with. `wg` stays in the test world: the
  oracle that codec is held to, and the device the prober's image -- the one
  image that installs `wireguard-tools` -- joins a network with.

## Parameters

The block is the network's, in `atomos.project.yaml`
([WireGuard joins a network, it never makes one](../schema/README.md#wireguard-joins-a-network-it-never-makes-one)):
the network it is under is the one the peers join, and its provider is the
access's end. A machine's file declares none — a `wireguard` block there is
refused, as a tunnel the project's network does not say.

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `networks.vpn` | block | none | The access to the network it is under |
| `networks.vpn.port` | 1–65535 | 51820 | The UDP port it answers on from the exposed network |
| `networks.vpn.peers` | list, at least one | required | The devices that may join |
| `networks.vpn.peers.name` | `a-z`, `0-9`, `-`, 1–63, a letter first | required | What the device is called in what the machine says, in the claims and in its preshared key's vault entry |
| `networks.vpn.peers.address` | IPv4 address | required | Its one address on the network: the one it may send from, and the one the network's rules know it by |
| `networks.vpn.peers.key` | base64 public key | required | The device's public half as `wg pubkey` prints it: the one it made, or the one `atomos vpn add` made and wrote. `generate` is refused: no build makes a device's pair (D-20261229-2152-19, Q-487) |
| `networks.vpn.peers.tunnel` | `split` \| `full` | none: a choice | What the device sends through the tunnel: what its network reaches through the machine, or everything, the machine its way out (Q-197) -- which needs a route from its network to the public one it is let along, or is refused. The device's own configuration says it; the machine's side is the route. A choice written on every peer; `split` is recommended (decision 0100) |

The server's key is not a field. It is the project vault's entry
`wireguard_<network>`, made once by [the build](../../manual/src/concepts/what-a-build-delivers.md)
where the vault lacks it — the private half into the vault, the public half
beside the project as `atomos.project.keys/wireguard-<network>.pub`, where a
peer configured by hand finds it — and made anew by `atomos key rotate
wireguard --of <network>`.

### A foreign device's configuration

`atomos vpn add <name> --network <network> --address <address> --tunnel
split|full` writes the device into the project, through the one editor of
a project file (`atomos-yaml-edit`), and keeps the preshared key of its
pair of peers in the project's vault. With `--key <public>`, the public
half the device made itself, atomos sees no private half at all -- the way
to prefer. Without it, the command makes the pair in memory, with OpenSSL's
X25519 as `wg genkey` makes one, writes its public half, and shows the
device's whole configuration once on the terminal: as text, and as a QR
code a phone's WireGuard app reads (decision 0333, `atomos-qr`'s one
encoder). Its private half is written nowhere: not into the project, the
keys directory, the vault, a build's record, a log or a temporary file
(Q-487, Q-489).

```
[Interface]
PrivateKey = <the device's>
Address = <its address>/32

[Peer]
PublicKey = <the router's, the access's server key>
PresharedKey = <the pair's>
Endpoint = <the domain, else the exposed network's fixed address>:<port>
AllowedIPs = <the network>
PersistentKeepalive = 25
```

- **The preshared key** is made with the pair, or, for a device that made
  its own, made alone and shown once for the device's side; or the
  device's side -- a provider's router -- made it, and `--preshared-key
  <file>` reads it, `-` standard input, never an argument and never
  echoed. Either way it is kept in the project's vault under the device's
  name, `wireguard_preshared_<network>_<device>`, so that a router
  installed anew gets it back with the access's server key and no access
  given breaks (D-20261229-2152-19, D-20261229-2152-20 as amended
  2026-12-31). The router's profile names it as an agent's secret
  (`preshared-key-flags=1`), which the keyring answers NetworkManager with
  as it answers the private key (decision 0032): no file of the machine,
  no image and no build record holds it. Between two atomos devices no
  preshared key is in the vault: theirs is derived from the link
  attestation (D-20261222-2218). A device the project lets in already,
  named by its key again, keeps a preshared key anew: shown with its
  configuration where the command makes it, and nothing shown where its
  side made it (`--preshared-key`) -- the way a project written before
  the command gives its devices theirs, which every build refuses to go
  without, naming the command.
- **Where it reaches the machine**: the instance's `domain`, which
  [`dyndns`](dyndns.md) keeps pointing here, else the exposed network's fixed
  address. A domain under a name set aside for use inside a network --
  `home.arpa` (RFC 8375), `local` (RFC 6762), `internal`, `localhost`,
  `test`, `invalid`, `example` (RFC 6761, RFC 2606) -- is no way in, as
  nothing on the internet answers it, and counts as none. With neither,
  the command refuses before it makes anything: the configuration would
  lead nowhere. Where the router's line has no public IPv4 address -- an
  uplink behind the provider's carrier-grade NAT, DS-Lite (Q-570) -- the
  command says that no VPN access can reach it, before a configuration is
  shown.
- **Split**: the network the device joins goes through the tunnel, and every
  network a route takes it to but the internet -- what it reaches through the
  machine -- and nothing else (Q-158).
- **Whole**, where the peer says `tunnel: full` (Q-197): `AllowedIPs =
  0.0.0.0/0`, and `DNS =` the machine's address on the network, whose resolver
  answers there; refused where nothing routes the device to the exposed
  network.
- **Kept open**: a keepalive every 25 seconds, so that a device behind
  somebody else's NAT is still reached from the network.
- **The machine's public half** is the access's server key, derived from
  the project's vault, where the provider's first build or `atomos key
  rotate wireguard --of <network>` made it.
- **A device lost or stolen** is refused by the register's revoke of it, at
  once on every router of the project (D-20261224-0115; built with the table
  of standing every machine reads, 47-registeranswer), and its entry leaves
  the project by a version marked security-critical, whose restart is
  enforced within the standard time (D-20261229-2152-4). `atomos vpn remove
  <name> --network <network>` takes the entry out of the project's file and its preshared key
  out of the vault in one act (`-n` says what it would take out); the
  routers refuse the device once they run the version the next `atomos
  publish` hands out, its open tunnel ending with the version's restart
  and not coming back (M18.69; refused within about 10 s of the version's
  start on a test router, where the refusal's start is known to about
  5 s,
  [0611](../measurements/0611-a-device-taken-out-of-the-vpn-refused-once-the-pushed-version-starts.md)).
  No version is marked security-critical yet: until the mark and the
  register's revoke are built, the device is let in until that version
  runs.

Decided here and not offered:

- **The port is always set.** NetworkManager picks one at random when none is
  written; a peer has to be told where to knock, so the profile always says
  `listen-port`.
- **A peer sends from its own address and from nothing else**: `allowed-ips` is
  the peer's address as a `/32`. A peer that is a router for a network behind
  it is not something the block says, and nothing is let in for it.
- **No IPv6 on the tunnel**, as on every network atomos writes today.
- **No default route through a peer, and no route a peer names.** With
  `/32`s only, NetworkManager's `ip4-auto-default-route` stays off by its
  own rule; `peer-routes=false`, so the routes of the tunnel are the
  configuration's alone -- the network's prefix of its own, each peer's
  address beside a wire, a link's `carries` -- and never what a peer's
  `allowed-ips` adds.
- **What the tunnel carries is in a routing table of its own, asked before
  `main`** (TunnelVision, CVE-2024-3661): table 3000 and the tunnel's place
  among the machine's tunnels by name, its rule at 31000 and the same place,
  so that no route a DHCP server names on a way out -- by options 121, 249
  or 33, however narrow -- answers for those prefixes; while the tunnel is
  down, the firewall drops what would leave for them by another interface
  ([networks](networks.md#hardening)). A far end named by a domain is
  resolved at run time, and nothing in the configuration keeps the address
  outside what the tunnel carries: where it lands inside, the tunnel's own
  handshakes are routed into the tunnel, WireGuard refuses to send a
  datagram into its own device, and nothing of them leaves by a way out --
  measured with a real tunnel in a network namespace (2026-12-30): its
  uplink sent no datagram to that address until the tunnel's rule was
  taken away. The tunnel then stays down until the name resolves outside
  what it carries.
- **Beside a wire, the tunnel's interface is the network's name shortened to
  twelve characters and `-wg`** — fifteen is what the kernel takes, and a
  dash, which no network's name has, is never another network's. Two networks
  alike in their first twelve characters, each joined, are refused.
- **Peers reach each other as the network's clients do** (Q-492): the
  network's `isolation` says whether its clients — the wire's hosts and the
  peers alike — reach each other through this machine: kept apart, the
  standard, unless it says `none`. There is no rule of a VPN network's own.

## Prerequisites

- **Declares** [`system-file`](system-file.md) and [`apt`](apt.md): the sysctl
  file goes through the first, `iputils-ping` for an end of a link through the
  second.
- **Needs** a `internet: exposed` network to be reached over and a `vault:` holding
  the server's key and each device's preshared key; the check refuses an
  access without them. A peer is a device or a site — a sensor, a camera, a
  branch office's router — and never a person (Q-183): it names no account. A
  person's VPN access is their own profile of Identity, never a peer here
  (D-20261229-2152-19).
- **Nothing** without an access to a network the machine provides: no step,
  no package, no file.

## Declared ports

| Port | Opened on | Limit, per sender |
| --- | --- | --- |
| The access's `port`, UDP (51820 unless written) | The exposed network, and nowhere else | 60 handshakes a second with one address, a burst of 256: begun by it until WireGuard has answered it, answered to it after |

[`firewall`](firewall.md) derives the opening from the block and writes it with
the reason beside it — "WireGuard into vpn". The port is kept from the
connection tracker where the internet reaches it, so the ruleset counts the
handshakes one address begins by what each datagram carries -- an initiation's
message type and three reserved zeros -- and never what a tunnel carries: a
hub's 256 peers behind one translated address, beginning again every five
seconds while it is away and all at once when the line returns, stay under it
([`firewall`](firewall.md#declared-ports)). WireGuard's own limiter in the kernel
(`ratelimiter.c`) stays behind it, and a source that does not know the
server's public key cannot make a handshake's first MAC and is dropped
unanswered. Once WireGuard has answered an address -- or dialled it, as a
link's end does -- that address is counted on the responses WireGuard sends
it, never on what arrives in its name, so that nobody without a peer's key
spends a peer's ceiling (attack-r9-1;
[`firewall`](firewall.md#declared-ports)).

A network of the VPN's own is a network this machine runs, in the matrix as
any other: it is served DNS and the time on its own interface, and reaches
another network only where a route says so. Beside a wire, the tunnel is the
network's second interface: every opening of the network but DHCP — a peer's
address is in its file — and every route from it and to it are written for the
tunnel as for the wire, in the same sets and named limits, so that one ceiling
stays one; the tunnel and the wire are let through to each other both ways
where the network's clients are `together`, and not at all where they are
`isolated`. [`unbound`](unbound.md) answers the
peers too, which hold the network's addresses and ask at its address, and
[`kea`](kea.md) hands nothing out on the tunnel.

## Hardening

- **The private key and each preshared key are on no disk.** They reach
  NetworkManager from the vault through the keyring, at the moment the
  profile comes up.
- **No device's private half is atomos's.** A device's key is written as its
  public half; a pair `atomos vpn add` makes is shown once and stored
  nowhere (Q-487, Q-489).
- **Loose reverse-path filtering on the tunnel alone, by the firewall**
  ([master prompt §27](../planning/master-prompt.md#27-kernel-hardening)):
  what a tunnel carries beside an ordinary network is routed asymmetrically by
  its nature, so the [`firewall`](firewall.md#before-the-connection-tracker)'s
  early chain, before the connection tracker, asks only whether any route
  leads to a source arriving on the tunnel, by its interface's name, and
  filters every other interface strictly -- but a cluster member's pods' own
  interfaces, held to its pods' addresses instead. The kernel's own
  `rp_filter` is off on every interface ([`hardening`](hardening.md#hardening)),
  so this module writes nothing for it; `firewall:reverse_path/<tunnel>`
  claims it.
- **Proxy ARP on the wire, for the peers alone.** The kernel answers on the
  wire for an address whose route leaves through another interface; the peers'
  `/32`s are the only routes on the network's range that do, so it answers for
  them and for nothing else the network holds.
- **One port, from one network, rate limited.** WireGuard answers nothing to a
  packet that carries no peer's key, so a scan is told nothing; the firewall's
  ceiling is for what does arrive.

## Cut to atomos

**Checked:** 2026-10-18

No daemon of its own: the tunnel is the kernel's, driven by NetworkManager,
whose cut is [its own page's](networkmanager.md#cut-to-atomos). What was read:
the `wireguard` setting in `nm-settings-nmcli(5)` as Debian 13 ships it
(NetworkManager 1.52.1).

| For | Decision | Why |
| --- | --- | --- |
| Security | `private-key-flags=1`, the key the keyring's | No file holds it; NetworkManager asks for it when the profile comes up |
| Security | `allowed-ips` a `/32` per peer | A peer is one address, which the network's rules know it by |
| Stability | Beside a wire, the machine's address as a `/32` on the tunnel | The network's prefix stays the wire's route; the tunnel carries the peers' host routes and the address the machine answers them from. The kernel keeps the address local to one of the two interfaces alone, so the firewall asks the wire and the tunnel together whether a packet is for the network's address |
| Security | `peer-routes=false`, the routes `routeN=` in `route-table=` 3000 and its place, `routing-rule1=` at 31000 and its place | A lease's routes, in `main` or a table asked later, never answer for what the tunnel carries; a peer's `allowed-ips` routes nothing the configuration does not name |
| Stability | `listen-port` always written | Left out, the port is chosen at random when the interface comes up |
| Stability | `fwmark`, `ip4-auto-default-route`, `mtu` left as they are | Off, off by its own rule without a `/0` peer, and the kernel's default; nothing here routes by mark or changes the path's size |
| Security | A preshared key per foreign peer, `preshared-key-flags=1`, the key the keyring's | WireGuard agrees its keys over X25519 alone, which a quantum computer could read back from a recorded tunnel; a random preshared key per pair of peers closes that (decided 2026-12-13 under the owner's central cryptography policy, F34, "hybrid everywhere"; [decision 0066](../decisions/0066-post-quantum-key-exchange.md), roadmap M4.22). A foreign peer's is kept in the project's vault and served by the keyring as the private key is; two atomos devices derive theirs from the link attestation (D-20261222-2218) |
| Speed | Nothing to change | The kernel's WireGuard, with no process of its own |

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/wireguard.rs`:

| Assertion | Why it is there |
| --- | --- |
| An access asks for no `wireguard-tools`; the sysctl file answers on the wire beside a tunnel, sets no reverse-path filter (`rp_filter`) and names no other interface | What the machine needs of itself, and only where it is needed: `wg` is the test world's, and a tunnel's reverse path the firewall's |
| A machine with no access has no sysctl file | Nothing without the block |
| A step without its `proxied` input is refused | "Not even none of them" is not what the planner produces |

The profiles are tested where they are made (`crates/atomos-settings/tests/profiles.rs`),
and held to `nmcli --offline`, which reads them as NetworkManager does; the port
and the rules beside a wire in `crates/atomos-modules/tests/firewall.rs`, whose
rulesets `nft --check` accepts; the resolver on the tunnel in
`crates/atomos-modules/tests/networks.rs`, held to `unbound-checkconf`.

**Derived claims**, asked of the kernel on the tunnel's interface — the
network's, or `<network>-wg` beside a wire. What the tunnel holds the test
daemon reads over the `wireguard` family itself, the kinds
[`wireguard-listens`, `wireguard-keyed` and `wireguard-peer`](../boot/testd.md#the-file-it-reads),
each broken by the daemon as its kind is; a route is asked of the kernel's own
lookup (`RTM_GETROUTE`), [the kind `routed`](../boot/testd.md#the-file-it-reads):

| Claim | Level | What is asked |
| --- | --- | --- |
| `wireguard:listens/<network>` | L3 | The tunnel listens on the access's port. Broken by another port set on it |
| `wireguard:keyed/<network>` | L3 | The interface holds a private key — which only the keyring can have handed NetworkManager. Broken by the key taken away |
| `wireguard:peer/<network>/<name>` | L2 | The tunnel lets the peer's key in from exactly its address, and from nothing else. Broken by the peer taken off the tunnel |
| `wireguard:routed/<network>/<name>` | L2 | The kernel's lookup of the peer's address, as the machine sends to it, leaves through the tunnel |
| `wireguard:sealed/<network>` | L2 | A datagram to the first peer's address, sent by the first way out whatever the routes say, is refused by the firewall before it leaves: with the tunnel down, nothing it carries goes elsewhere. Sent by the way out, or, where it dials (PPPoE), by the device the dial runs over, which is there while the dial is not: a shut vault keeps the dial down, and the firewall's one rule for every way out answers on both. None for a machine with no way out. Broken by the firewall's rule of the tunnel taken out of `output` |
| `wireguard:test_peer/<network>` | L2 | A network of its own with room for a device of the test's own (Q-251): a peer of the tunnel may send from exactly the address set aside for it. Broken by taking the profile down; mended by starting it again, which sets the tunnel's peers from the profile, so that it holds again only where the profile itself names the device |
| `networks:up/<network>` | L3 | A network of its own: the tunnel came up, as every network's profile is asked |
| `wireguard:up/<network>` | L3 | Beside a wire: the tunnel has a carrier and the machine's address on the network as a `/32` |
| `wireguard:proxied/<network>` | L2 | Beside a wire: `/proc/sys/net/ipv4/conf/<network>/proxy_arp` is 1 |
| `wireguard:answered_for/<network>/<name>` | L4 | Beside a wire, asked on it by [the prober](../planning/the-prober.md) as a host there asks for a neighbour: the peer's address is answered with the hardware address the machine answers for its own |
| `wireguard:answers_for_peers_alone/<network>` | L4 | Beside a wire, asked on it: the lowest address nobody the configuration knows holds — not the machine's, a peer's or the pool's — is not answered by the machine |
| `wireguard:joined/<network>/<name>` | L4 | For a device whose written key is the test world's own pair for it (Q-251) -- a fixture names its public half, and only the test world makes its private one --, asked by [the prober](../planning/the-prober.md) as that device, from the internet, with its private half and the preshared key the test's copy of the vault keeps for it: a handshake with the machine is made, afresh each time it is asked -- the machine took its key and the pair's preshared key. A handshake rather than an echo, which the firewall does not answer. Broken by taking the device off the machine's tunnel |
| `wireguard:preshared_from_vault/<network>/<name>` | L3 | Where the vault opens at boot: NetworkManager was given the device's preshared key by the keyring, with the access's private key -- the keyring's journal names the tunnel and the peer's group, never the key, which no file of the machine holds (decision 0066, decision 0032). Unbreakable: what the journal said this boot |
| `wireguard:out/<network>/<name>` | L4 | For such a device that says `tunnel: full` (Q-197): the world answers through the tunnel, the machine its way out. Broken as above |

**A link's claims**, on each end, of the lines in the project file that
declare it (Q-274) -- `links:listens` of its `port`, `links:peer` and
`links:routed` of where `between` names the other end, the rest of its
`name` -- asked of two tunnels set up as the ends' profiles set
them, each in a network namespace of its own with the internet between
them, broken and mended, by
`a_link_s_claims_hold_of_two_tunnels_as_its_ends_are_and_fail_when_broken`
-- the route and the echo; the three the test daemon reads of the kernel are
held, broken and mended in network namespaces by its own tests
(`crates/atomos-testd/src/wireguard/tests.rs`):

| Claim | Level | What is asked |
| --- | --- | --- |
| `links:listens/<link>` | L3 | The tunnel listens on the link's port. Broken by another port set on it |
| `links:keyed/<link>` | L3 | The tunnel holds a private key -- which only the keyring can have handed NetworkManager. Broken by the key taken away |
| `links:peer/<link>` | L2 | The tunnel lets the other end's key in from each network the link names of it. Broken by the peer taken off the tunnel |
| `links:routed/<link>` | L2 | The kernel's lookup of the other end's address, and of the first and last host of every prefix the link carries -- sent by the machine and forwarded for a client of the first network it sends -- each leaves through the tunnel. Broken by the tunnel's profile taken down |
| `links:sealed/<link>` | L2 | A datagram to the other end's address, sent by the first way out whatever the routes say, is refused by the firewall before it leaves ([`sent-refused`](../boot/testd.md#the-file-it-reads)): with the tunnel down, nothing it carries goes elsewhere. Sent by the way out, or by the device a dial runs over, as `wireguard:sealed` is. Broken by the firewall's rule of the tunnel taken out of `output` |
| `links:tabled/<link>` | L2 | The same lookups, as the machine sends them, are answered by the link's own table -- 3000 and its place among the machine's tunnels -- whatever metric its writer gave the route. Broken by develop's form: the link's rule taken away and its prefixes routed in `main` at NetworkManager's metric, which the `routes` disturbance lays under each hostile lease |
| `links:allowed/<link>` | L2 | The other end is let in from exactly the networks the link names of it, and from none beside. Broken by the profile's peer let in from `10.123.0.0/24` too and the profile brought up again, under which the `routes` disturbance asks that the link still carries and that nothing of that prefix is routed into it (`peer-routes=false`) |
| `links:carries/<link>` | L4 | The other end answers an echo through the tunnel, from this end's address there to its own: the tunnel carries both ways. Broken by dropping what leaves through the tunnel |
| `links:crosses/<link>/<from>/<to>` | L4 | Of `links.networks`, for each network the link names of this end and each it names of the other, each way: asked by [the prober](../planning/the-prober.md) as a client of `from` -- of the other end's network, standing beside the other end booted in the project's test -- that what it starts reaches a host on `to` across the link. Broken by the firewall's forwarding rule of that way taken out |
| `links:apart/<link>/<from>/<to>` | L4 | Of `links.networks`, for each network of this end's the link does not name and each it names of the other, each way: nothing started on `from` reaches `to`. From this end's network toward the other end's: broken by that network let through into the tunnel toward it and its sources translated onto this end's address on the tunnel, which the other end admits -- the misconfiguration it stands against; mended by atomos's table put back. From the other end's toward this end's: the other end routes nothing of it into the tunnel, so no breaker of this end's undoes it, shown able to fail by the test that boots both ends with the network named |

**Where they stand today.** The QEMU acceptance test that boots a vaulted
machine (`a_virtual_machine_opens_its_vault_from_its_hypervisor`) has its
build make the server's keys, builds a network of its own and an
office network joined beside its wire, each with a peer, and answers every
claim above it can from inside on the running machine. The prober's gateway
(`a_prober_asks_a_gateway_what_only_its_networks_can_answer`) has an access
beside its private network's wire, and the prober asks the two L4 claims there.

**A network of its own none of whose devices the test world holds the pair
of** is stood on by the prober as a device of the test's own (Q-251): the build sets the
highest address nobody holds on the network aside for it -- the lowest is the
one the claims ask nobody answers for -- and a test image lets the device in,
its key made from the network's name, the same at every run. It does so in
the tunnel's profile: the build carries the profile it bound the machine with
in the image's world (its `tunnel` line), and the test's layer lays it over
the image's, byte for byte, with the device's peer group after it.
NetworkManager sets a tunnel's peers from its profile at every start of it,
so a breaker that starts the profile again keeps the device as it keeps every
peer the configuration names (`wireguard:test_peer/<network>`). The machine's
public key comes from the keys directory, where the build that made the key
wrote it. The image that ships has no such device. In the acceptance test,
the vaulted machine's lab, whose camera's key is its own, is asked from as it.

**A device's own file**, handed to `atomos test` with `--peer
<network>/<name>=<file>`, is stood on its network as instead (Q-251): the
key in it has to be the one the configuration lets in for that device, at
the address it lets it in at, or the test is refused before anything boots.
What the prober then asks from the network it asks as that device, which
also shows that the machine takes its key.

## Pitfalls

**A network the access names is a tunnel only without a `vlan`.** Give it one
and it is a network with a wire, which the peers join beside it.

**A peer beside a wire needs an address outside the pool**, as any host with a
fixed address does; the check refuses one inside it.

**The server's key is made once.** Every peer trusts its public half; making a
second one is refused, saying how to start again — and starting again means
telling every peer.

**A tunnel is on no socket.** A stateless image needs every other network bound;
the tunnel needs nothing, and a settings file that names it is refused.

**A device looks the machine's name up once.** `wg-quick` resolves the
`Endpoint` when the tunnel comes up and sends there from then on. A machine
whose address changes — a provider's session dialed again, which
[`dyndns`](dyndns.md) then names — is reached again only by a device that
looks the name up again: one that restarts its tunnel, or runs
`reresolve-dns.sh` from wireguard-tools' `contrib` on a timer. The machine
cannot tell the device: after a reboot it no longer knows where the device
was. `atomos test` stands as a device that looks the name up again
([disturbing it](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine)).

## Example

A network of the VPN's own, and a sensor that reaches it — in the project:

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
networks:
  - name: uplink
    internet: exposed
  - name: vpn
    range: 10.98.0.0/24
    vpn:
      peers:
        - name: sensor-hall
          address: 10.98.0.2
          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
machines:
  - name: gw01
    instances: one
```

and the router that runs it, the access's end:

```yaml
# gw01.atomos.yaml
networks:
  - network: uplink
    socket: pci-0000:00:10.0
    tagged: false
  - network: vpn
    role: provider

dns:
  upstream: [9.9.9.9, 149.112.112.112]

users:
  - name: nick
    service: false

vault:
  unlock: passphrase

acknowledge:
  - warning: state-in-memory
    digest: 74b471efd8e062b130bc0a18010dfe5a12905669271c2f355bda35a2c0642aa6
    because: what it keeps is fetched or handed out again at every start
```

The build makes the server's key, `wireguard_vpn`, into the project's vault
the first time.

A branch office's router joining the staff's network beside its wire, as one
of its clients:

```yaml
# atomos.project.yaml
name: office
organisation: Example Organisation
title: The office's machines
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
networks:
  - name: uplink
    internet: exposed
  - name: staff
    range: 192.168.50.0/24
    vlan: 50
    dhcp: 192.168.50.100-192.168.50.200
    vpn:
      port: 51821
      peers:
        - name: branch-office
          address: 192.168.50.20    # outside the pool
          key: +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=
machines:
  - name: gw01
    instances: one
```

```yaml
# gw01.atomos.yaml
networks:
  - network: uplink
    socket: pci-0000:00:10.0
    tagged: false
  - network: staff
    socket: pci-0000:00:11.0
    tagged: false
    role: provider

dns:
  upstream: [9.9.9.9, 149.112.112.112]

users:
  - name: nick
    service: false

vault:
  unlock: passphrase

acknowledge:
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
```

## See also

[`networks`](networks.md), [`firewall`](firewall.md), [`unbound`](unbound.md),
[`hardening`](hardening.md), [the plan](../planning/wireguard.md).
