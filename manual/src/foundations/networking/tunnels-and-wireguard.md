---
type: explanation
---

# Tunnels and WireGuard

Two networks far apart, or a laptop away from its office, can only reach
each other through the internet, which reads, delays and sometimes changes
whatever crosses it, and which does not route private addresses. A tunnel
carries the packets of one network inside the packets of another, and a
virtual private network, a VPN, adds the cryptography that makes the
tunnel private and proves who is at each end. This page explains
encapsulation, the families of VPN, and WireGuard in detail: its keys, its
routing by key, its handshake, and what it leaves to the people who run
it.

This page builds on [TCP, UDP and ports](tcp-and-udp.md),
[Routing and gateways](routing.md) and
[NAT and connection tracking](nat-and-connection-tracking.md).

## Encapsulation

{{#diagram tunnels-and-wireguard-encapsulation}}

A *tunnel* takes a whole packet, headers and all, and sends it as the
payload of another packet. The outer packet travels between the two ends
of the tunnel by the ordinary internet; the inner packet keeps the
addresses of the networks it belongs to, private ones included. At the far
end the outer headers are taken off and the inner packet goes on as if it
had arrived on a wire. On each end the tunnel appears as an *interface*,
which the routing table can send packets to like any other.

Tunnels without cryptography are common. GRE and IP-in-IP connect routers;
VXLAN carries Ethernet frames between the machines of a data centre;
DS-Lite carries a customer's IPv4 inside the provider's IPv6, see
[Internet uplinks](internet-uplinks.md). None of them hides or protects
what it carries.

Every tunnel costs room. The outer headers take bytes from every packet,
so the tunnel's MTU is smaller than the link's, and a packet that does not
fit has to be cut or refused, see [TCP, UDP and ports](tcp-and-udp.md).

## Virtual private networks

A VPN is a tunnel whose payload is encrypted and authenticated: a reader
on the path sees only that two addresses exchange packets of some size, and
a packet changed or invented on the way is detected and dropped. Three
families are in use:

- **IPsec**, the IETF's standard since the 1990s, in the kernel of every
  major system, with the IKEv2 protocol to agree its keys. It is flexible
  and interoperable, and correspondingly large to configure and to audit.
- **TLS-based VPNs**, such as OpenVPN, which run a TLS session in a
  program and pass packets through it.
- **WireGuard**, designed by Jason A. Donenfeld and published in 2017, in
  the Linux kernel since version 5.6 in 2020: small, with one fixed set of
  algorithms and almost nothing to configure.

## WireGuard

### Peers and their keys

Each end of a WireGuard tunnel is a *peer* with a key pair on Curve25519.
Its public key is its identity: there are no user names, passwords or
certificates in the protocol. A WireGuard interface has its private key,
a UDP port it listens on, 51820 by convention, and a list of the peers it
talks to, each with:

- its **public key**;
- its **allowed IPs**, the addresses that may be inside packets to and from
  it;
- optionally an **endpoint**, the address and port where it can be
  reached, which WireGuard learns anew from every authenticated packet that
  arrives, so that a peer may move;
- optionally a **preshared key**, a 32-byte secret shared by the two peers
  and mixed into the handshake.

### Cryptokey routing

{{#diagram tunnels-and-wireguard-cryptokey-routing}}

The allowed IPs tie addresses to keys, in both directions:

- **Going out**, the interface looks up the packet's destination among all
  peers' allowed IPs, by the longest prefix as a routing table does, and
  encrypts the packet for the peer it finds. A packet for an address no peer
  has is dropped.
- **Coming in**, the interface decrypts the packet with the key of the peer
  that sent it, then checks that the inner packet's source is among that
  peer's allowed IPs. A packet from any other address is dropped.

So an inner source address can be trusted: it can only have come from the
peer that holds the key for it. A peer given `0.0.0.0/0` as its allowed IPs
may send from, and receive for, any address: that is how a laptop sends
all its traffic through a tunnel, a *full tunnel*. A peer given only the
office's networks receives only those, a *split tunnel*.

### The handshake

{{#diagram tunnels-and-wireguard-handshake}}

WireGuard agrees its session keys with a pattern of the Noise Protocol
Framework, *IKpsk2*: the initiator knows the responder's static public key
beforehand, and the exchange takes one round trip.

1. The **initiation** carries a fresh *ephemeral* public key, the
   initiator's static public key encrypted, and an encrypted timestamp.
2. The **response** carries the responder's fresh ephemeral key and an
   empty encrypted payload that proves it holds its private key.
3. Both sides now derive the same pair of session keys from four
   Diffie-Hellman results, between the static and ephemeral keys of both
   ends, and from the preshared key if there is one. The initiator's first
   data packet confirms the keys to the responder.

Data packets are encrypted with ChaCha20-Poly1305, each with a counter
that the receiver checks against replays. Every two minutes of use the
peers run a new handshake and switch to new keys; keys older than three
minutes are refused. Because the session keys come from ephemeral keys
that are thrown away, a recorded tunnel stays unreadable even if a peer's
static private key is stolen later: the protocol has *forward secrecy*.

### Silent to strangers

A WireGuard interface answers nothing that does not prove knowledge of its
public key: a scan of its port sees a closed port. Under load, it answers
an initiation only with a *cookie*, a value tied to the sender's address,
and processes the initiation only when it comes back with the cookie, so
that a flood from forged addresses costs it a cheap computation per
packet, not a full handshake. The timestamp in the initiation stops an
old initiation from being replayed.

### Behind a translator

WireGuard sends only when it has something to send. A peer behind a
translator that forgets quiet mappings after a minute or two cannot be
reached once its mapping is gone. A *persistent keepalive*, an empty
authenticated packet every 25 seconds or so, keeps the mapping alive. The
peer that has no public address has to set it; the other side cannot
reach it to start anything.

### Its size

WireGuard's outer headers take 60 bytes over IPv4, 20 of IP, 8 of UDP, 16
of WireGuard's own and 16 of the authentication tag, and 80 bytes over
IPv6. Its default MTU of 1420 leaves room for the larger of the two inside
an Ethernet link of 1500.

## Caveats

- **No post-quantum key exchange.** WireGuard's handshake rests on
  Curve25519 alone. A computer able to break it could decrypt tunnels
  recorded today. A preshared key per pair of peers, mixed into the
  handshake, closes that gap for as long as the preshared key stays secret;
  without it, the gap is open.
- **A key is an identity, with nothing around it.** WireGuard has no
  certificates, no expiry and no revocation. Removing a device means
  removing its public key from every peer that knows it; a stolen private
  key works until then.
- **Addresses are configured, not handed out.** Every peer's address is
  written in the other's configuration; there is no DHCP inside a tunnel.
- **UDP only.** A network that blocks UDP, as some guest and corporate
  networks do, blocks WireGuard.
- **A full tunnel can leak.** A more specific route, such as one a rogue
  DHCP server pushes, wins over the tunnel's default route and leads
  traffic around it, see [Routing and gateways](routing.md). So can name
  lookups that go to the local network's resolver instead of through the
  tunnel.
- **One end has to be reachable.** Two peers both behind translators
  without a public address cannot start a tunnel between them without a
  third machine that both can reach.

## Where atomos uses it

- A network can be joined from anywhere through WireGuard. The access
  joins a network declared like any other and never creates one: its peers
  become clients of that network, under its routes and its limits. The
  build makes the server's key in the project's vault and, for a device
  whose key is `generate`, a file the device joins with.
- Two sites are joined by a link, a tunnel of its own between their
  routers, whose keys the build makes for both ends. The end that has no
  fixed public address keeps the tunnel open every 25 seconds. Both ends
  answer on a port of the link's own: the one its `port:` writes, else the
  one its name leads to, from 62000 to 65535, which no other link added or
  removed moves. A router with several links answers each on its own port,
  and a router somebody else runs in front of the end that is dialled
  forwards each of them to it; `atomos validate` names the numbers. In
  front of the end that dials, nothing is opened: its keepalive holds the
  way back open.
- A link carries the networks it names and no other. Its `networks` lists,
  of the networks its two routers run, the ones that cross -- one of each
  router's at least; a connection may be opened from one named at one end
  toward one named at the other, either way, on every port. A network left
  out -- the administrators', the guests', a branch's desks -- crosses in
  neither direction, and its addresses are neither let in from the other
  end nor routed into the tunnel. A link that names none is refused; one
  that names a network neither router runs, or none of one router's, is
  refused saying which networks each end runs. `atomos validate` says what
  crosses each way.
- The firewall checks a packet's source loosely on a WireGuard tunnel,
  where cryptokey routing holds each inner source to its peer's key, and
  keeps forged datagrams to the
  WireGuard port out of the connection table, as
  [Floods and forged senders](../../concepts/floods-and-forgeries.md)
  explains for forged senders in general.
- atomos's cryptography policy asks for a preshared key per pair of peers
  against a future quantum computer: between two atomos devices derived
  anew at every attestation of their link and never stored, for a peer
  outside atomos entered once and kept in the project's vault. It is
  decided and not built yet.
- When a machine's vault does not open, WireGuard stays off while the
  network's other services go on. [Connect sites and devices with WireGuard](../../guides/networking/connect-with-wireguard.md)
  covers the configuration.

## Specifications

- [J. A. Donenfeld, *WireGuard, Next Generation Kernel Network
  Tunnel*](https://www.wireguard.com/papers/wireguard.pdf), NDSS 2017, the
  protocol's specification
- [T. Perrin, *The Noise Protocol Framework*](https://noiseprotocol.org/noise.html),
  revision 34, the handshake patterns WireGuard's is one of
- [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748), *Elliptic Curves for
  Security*, Curve25519 and X25519
- [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439), *ChaCha20 and
  Poly1305 for IETF Protocols*
- [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693), *The BLAKE2
  Cryptographic Hash and Message Authentication Code (MAC)*
- [RFC 4301](https://www.rfc-editor.org/rfc/rfc4301), *Security
  Architecture for the Internet Protocol*, for comparison with IPsec

## Related

- [Public keys and key agreement](../cryptography/key-agreement.md), what
  the handshake's Diffie-Hellman results are
- [Authenticated encryption](../cryptography/authenticated-encryption.md),
  what ChaCha20-Poly1305 gives
- [Post-quantum cryptography](../cryptography/post-quantum.md), why the
  preshared key matters
- [Internet uplinks](internet-uplinks.md), which decide whether an end can
  be reached
- [NAT and connection tracking](nat-and-connection-tracking.md), why the
  keepalive is needed
