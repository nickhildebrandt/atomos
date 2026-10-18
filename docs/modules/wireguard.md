# wireguard

## Summary

The devices that may join a network this machine runs from anywhere
([Q-017](../QUESTIONS.md#settled), [Q-132](../planning/decided.md#q-132--how-wireguard-and-the-exposure-block-are-written)). An access joins a
network and never creates one: the network is declared under
[`networks`](networks.md) like any other, and its peers become its clients —
its routes are theirs, and its limits.

What is built today is **a network of the VPN's own**: a `provider` network
with no `vlan`, no `dhcp` and no socket, which an access naming it makes a
tunnel. The tunnel is that network's interface, named after it, with the
machine's address on it. Joining a network with a wire, and a peer key the
build makes, come in the steps [the plan](../planning/wireguard.md) lists; until
then the check refuses them, saying so.

Three parts of the build make an access, and this module is the smallest:

- **The profile** is written by the profiles' maker beside every other
  network's: NetworkManager's `wireguard` connection, with the port, a peer
  section per peer and the machine's address. Its private key is flagged as an
  agent's (`private-key-flags=1`): `atomos-agent` answers NetworkManager with
  it from the vault, as it answers for a PPPoE password, and no file on the
  machine holds it ([decision 0032](../decisions/0032-networkmanager-asks-the-agent.md)).
- **The port** is opened by [`firewall`](firewall.md) on the public network.
- **This module** adds what the access needs of the machine itself: `wg`, from
  `wireguard-tools`, which shows what the kernel holds and which the claims ask
  with; and loose reverse-path filtering on each tunnel's interface, in
  `/etc/sysctl.d/70-atomos-wireguard.conf`.

## Parameters

The block is the schema's
([WireGuard joins a network, it never makes one](../schema/README.md#wireguard-joins-a-network-it-never-makes-one)):

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `wireguard` | list | none | One access per network |
| `wireguard.network` | string | required | The network the peers join, by its name under `networks` |
| `wireguard.port` | 1–65535 | 51820 | The UDP port it answers on from the public network |
| `wireguard.peers` | list, at least one | required | The devices that may join |
| `wireguard.peers.name` | `a-z`, `0-9`, `-`, 1–32, a letter first | required | What the device is called in the build's files and in the claims |
| `wireguard.peers.user` | string | required | Whose device it is: an account under `users` |
| `wireguard.peers.address` | IPv4 address | required | Its one address on the network: the one it may send from, and the one the network's rules know it by |
| `wireguard.peers.key` | base64 public key, or `generate` | required | The device's public half as `wg pubkey` prints it; `generate` is refused until the build makes keys (Q-158) |

The server's key is not a field. It is the vault's entry `wireguard_<network>`,
made once by [`atomos vault wireguard`](../cli.md) — the private half into the
vault, the public half into the keys directory as `wireguard-<network>.pub`,
where a peer configured by hand finds it. A build whose vault has no such entry
stops, naming the command.

Decided here and not offered:

- **The port is always set.** NetworkManager picks one at random when none is
  written; a peer has to be told where to knock, so the profile always says
  `listen-port`.
- **A peer sends from its own address and from nothing else**: `allowed-ips` is
  the peer's address as a `/32`. A peer that is a router for a network behind
  it is not something the block says, and nothing is let in for it.
- **No IPv6 on the tunnel**, as on every network atomos writes today.
- **No default route through a peer.** With `/32`s only, NetworkManager's
  `ip4-auto-default-route` stays off by its own rule, and its `peer-routes`
  add one host route per peer inside the network's own.

## Prerequisites

- **Declares** [`system-file`](system-file.md) and [`apt`](apt.md): the sysctl
  file goes through the first, `wireguard-tools` through the second.
- **Needs** a `public: true` network to be reached over, the `users` its peers
  belong to and a `vault:` holding the server's key; the check refuses an access
  without them.
- **Nothing** without a `wireguard` block: no step, no package, no file.

## Declared ports

| Port | Opened on | Limit, per sender |
| --- | --- | --- |
| The access's `port`, UDP (51820 unless written) | The public network, and nowhere else | 30 flows a minute started from one address |

[`firewall`](firewall.md) derives the opening from the block and writes it with
the reason beside it — "WireGuard into vpn". It counts the flows an address
starts, never what they carry: a peer starts one when it comes up, again when
its address or its port changes, and again after lying idle longer than the
kernel remembers the flow; its handshakes and everything its tunnel carries
ride the flow it started. Thirty a minute leaves room for several peers behind
one address coming up together.

The tunnel itself is a network this machine runs, in the matrix as any other:
it is served DNS and the time on its own interface, and reaches another network
only where a route says so.

## Hardening

- **The private key is on no disk.** It reaches NetworkManager from the vault
  through the agent, at the moment the profile comes up.
- **Loose reverse-path filtering on the tunnel alone**
  ([master prompt §27](../planning/master-prompt.md#27-kernel-hardening)):
  what a tunnel carries beside an ordinary network is routed asymmetrically by
  its nature, so its interface filters with `rp_filter = 2`; every other
  interface keeps [`hardening`](hardening.md)'s strict mode. The line is written
  for the interface by name, which systemd applies as the interface appears.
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
| Security | `private-key-flags=1`, the key the agent's | No file holds it; NetworkManager asks for it when the profile comes up |
| Security | `allowed-ips` a `/32` per peer | A peer is one address, which the network's rules know it by |
| Stability | `listen-port` always written | Left out, the port is chosen at random when the interface comes up |
| Stability | `fwmark`, `ip4-auto-default-route`, `mtu` left as they are | Off, off by its own rule without a `/0` peer, and the kernel's default; nothing here routes by mark or changes the path's size |
| Speed | Nothing to change | The kernel's WireGuard, with no process of its own |

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/wireguard.rs`:

| Assertion | Why it is there |
| --- | --- |
| An access asks for `wireguard-tools`, and the sysctl file filters loosely on each tunnel and names no other interface | What the machine needs of itself, and only where it is needed |
| A machine with no access has neither | Nothing without the block |
| A step without its `tunnels` input is refused | "Not even none of them" is not what the planner produces |

The profile is tested where it is made (`crates/atomos-settings/tests/profiles.rs`),
and held to `nmcli --offline`, which reads it as NetworkManager does; the port
in `crates/atomos-modules/tests/firewall.rs`, whose ruleset `nft --check`
accepts.

**Derived claims**, asked of the kernel with `wg`:

| Claim | Level | What is asked |
| --- | --- | --- |
| `wireguard:listens/<network>` | L3 | `wg show <network> listen-port` is the access's port |
| `wireguard:keyed/<network>` | L3 | The interface holds a key — which only the vault's agent can have handed NetworkManager |
| `wireguard:peer/<network>/<name>` | L2 | `wg show <network> allowed-ips` lets the peer's key in from exactly its address, as one whole line |
| `wireguard:loose/<network>` | L2 | `/proc/sys/net/ipv4/conf/<network>/rp_filter` is 2 |
| `networks:up/<network>` | L3 | The tunnel came up, as every network's profile is asked |

**Where they stand today.** The QEMU acceptance test that boots a vaulted
machine (`a_virtual_machine_opens_its_vault_from_its_hypervisor`) makes the
server's key with `atomos vault wireguard`, builds a tunnel with one peer, and
answers every claim above on the running machine.

What is not asked yet: that a peer gets through — a handshake from the public
network and a connection through the tunnel. That is the prober's, as a peer,
in step 6 of [the plan](../planning/wireguard.md); how it comes by a peer's
private key, which the image never holds, is asked in Q-159.

## Pitfalls

**A network the access names is a tunnel only without a `vlan`.** Give it one
and it is a network with a wire, which the check refuses for now.

**The server's key is made once.** Every peer trusts its public half; making a
second one is refused, saying how to start again — and starting again means
telling every peer.

**A tunnel is on no socket.** A stateless image needs every other network bound;
the tunnel needs nothing, and a settings file that names it is refused.

## Example

```yaml
name: gw

networks:
  - name: uplink
    role: consumer
    address: dhcp
    public: true
  - name: vpn
    role: provider
    address: 10.99.0.1/24

dns:
  upstream: [9.9.9.9, 149.112.112.112]

users:
  - name: nick

vault:
  unlock: passphrase

wireguard:
  - network: vpn
    peers:
      - name: nick-phone
        user: nick
        address: 10.99.0.2
        key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
```

Before the build: `atomos vault wireguard gw.atomos.yaml vpn`.

## See also

[`networks`](networks.md), [`firewall`](firewall.md),
[`hardening`](hardening.md), [the plan](../planning/wireguard.md).
