# WireGuard — how it is built

What the owner decided — WireGuard joins a network and never creates one
(Q-017), the block, the exposure block and the server key as Q-132 writes them,
the server key in the vault (master prompt §26), loose reverse-path filtering on
its interfaces (§27) — and how it is built, step by step. Answered and built:
what a generated peer's configuration file says (Q-158); built next: how the
prober becomes a peer to ask what only a peer can (Q-159).

## The order it is built in

1. **The block and its check** — built. `wireguard:` as Q-132 writes it: a
   list of accesses, each joining one network, with its port and its peers —
   a name, an address on the network, and a key; a peer is a device or a
   site, never a person (Q-183). What the steps below have not built yet the check refuses, naming this
   page, rather than accepting a configuration it would build without its VPN.
2. **The server key** — built, with
   [decision 0040](../decisions/0040-openssl-everywhere.md), which
   superseded [decision 0035](../decisions/0035-x25519-dalek.md): OpenSSL
   makes the pair.
   `atomos vault wireguard <configuration> <network>` makes an X25519 pair: the
   private half into the vault as `wireguard_<network>`, the public half into
   the keys directory as `wireguard-<network>.pub` (decision 0013). A build
   whose vault has no such entry stops, naming the command.
3. **The machine's side.** NetworkManager's WireGuard profile, written by the
   profiles' maker beside every other network's: the port, a peer section per
   peer with its address as the one it may send from, and the private key
   flagged as an agent's (`private-key-flags=1`), which `atomos-keyring` hands
   over from the vault as it hands over a PPPoE password — a row in its table,
   `wireguard` and `private-key`, and nothing written to a disk.
   - **A network of the VPN's own** — built
     ([`wireguard`](../modules/wireguard.md)). A `provider` network with no
     `vlan`, no `dhcp` and no socket, which the check knows is a tunnel
     because an entry names it: the WireGuard interface is the network's,
     named after it, with the machine's address on it.
   - **A network the peers join** — built. One with a wire: an interface of
     its own beside the wire's, `<network>-wg`, carrying the machine's address
     there alone, a route per peer, and the wire's interface answering for the
     peers' addresses (proxy ARP), so that a host on the network reaches a
     peer as it reaches any other. The resolver answers on it as on the wire.
   - Reverse-path filtering loose on every WireGuard interface (§27): what
     arrives on it is routed asymmetrically by its nature — built.
4. **The firewall** — built. The port opened from the public network, with
   a ceiling per sender as every opening has; a VPN network of its own in the
   matrix as any network is; a joined network's openings, routes and limits
   written for its WireGuard interface as for its wire's, in the same sets and
   named limits, so that its limits are the peers' limits (Q-017), and the
   tunnel and the wire let through to each other. Whether peers reach each
   other through the tunnel is Q-160; until it is answered they do not.
5. **The peers' files** — built
   ([`wireguard`](../modules/wireguard.md#a-foreign-devices-configuration)).
   **Amended 2026-12-31** (01-wireguardpeers, D-20261229-2152-19): `generate`
   is refused and no build writes a device's pair or its file; `atomos vpn
   add` shows the file once. Built until then: for a peer whose key is `generate`, a pair in the keys directory, made
   before the configuration is bound so that the profile and the claims name
   its public half, and the file it is handed, `wireguard/<peer>/<network>.conf`:
   the machine at its `domain`, else its fixed public address, else refused;
   the network alone through the tunnel; a keepalive. WireGuard's own tools
   read it in an oracle: `wg-quick` strips it, the kernel's interface takes
   it, and says the keys, the endpoint and the network back. A split tunnel
   carries every network a route takes the device to; a whole one, with
   `tunnel: full`, everything, refused without a way out (Q-197).
6. **The claims.** The interface up, with its address and its port; each peer
   configured and routed to through the tunnel; beside a wire, the wire
   answering for the peers and for nothing else — built, asked on the machine
   and, as a host on the wire asks, by the prober. Asked by the prober
   as a peer from the public network: a handshake and a connection through the
   tunnel — built for each device whose pair the build made, with the file it
   was handed (Q-159, `wireguard:joined`, `wireguard:out`). A network is
   stood on as a device whose own file `--peer` hands the test, or else as a
   device of the test's own, which only a test image lets in (Q-251).

## Not here

The **exposure** block (Q-132 2a) names services the reverse proxy serves to
the outside; it comes with the proxy (Q-133), which is what it exposes.
