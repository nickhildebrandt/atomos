# WireGuard — how it is built

What the owner decided — WireGuard joins a network and never creates one
(Q-017), the block, the exposure block and the server key as Q-132 writes them,
the server key in the vault (master prompt §26), loose reverse-path filtering on
its interfaces (§27) — and how it is built, step by step. Asked and not yet
answered: what a generated peer's configuration file says (Q-158), and how
the prober becomes a peer to ask what only a peer can (Q-159).

## The order it is built in

1. **The block and its check** — built. `wireguard:` as Q-132 writes it: a
   list of accesses, each joining one network, with its port and its peers —
   a name, the person whose device it is, an address on the network, and a
   key. What the steps below have not built yet the check refuses, naming this
   page, rather than accepting a configuration it would build without its VPN.
2. **The server key** — built, with
   [decision 0035](../decisions/0035-x25519-dalek.md).
   `atomos vault wireguard <configuration> <network>` makes an X25519 pair: the
   private half into the vault as `wireguard_<network>`, the public half into
   the keys directory as `wireguard-<network>.pub` (decision 0013). A build
   whose vault has no such entry stops, naming the command.
3. **The machine's side.** NetworkManager's WireGuard profile, written by the
   profiles' maker beside every other network's: the port, a peer section per
   peer with its address as the one it may send from, and the private key
   flagged as an agent's (`private-key-flags=1`), which `atomos-agent` hands
   over from the vault as it hands over a PPPoE password — a row in its table,
   `wireguard` and `private-key`, and nothing written to a disk.
   - **A network of the VPN's own** — built
     ([`wireguard`](../modules/wireguard.md)). A `provider` network with no
     `vlan`, no `dhcp` and no socket, which the check knows is a tunnel
     because an entry names it: the WireGuard interface is the network's,
     named after it, with the machine's address on it.
   - **A network the peers join** — one with a wire: an interface of its own
     beside the wire's, `<network>-wg`, carrying the machine's address there
     alone, a route per peer, and the wire's interface answering for the
     peers' addresses (proxy ARP), so that a host on the network reaches a peer
     as it reaches any other.
   - Reverse-path filtering loose on every WireGuard interface (§27): what
     arrives on it is routed asymmetrically by its nature — built for a
     network of the VPN's own.
4. **The firewall.** The port opened from the public network, with a ceiling
   per sender as every opening has, and a VPN network of its own in the matrix
   as any network is — both built. A joined network's rules matching its
   WireGuard interface as well as its wire's, so that its limits are the
   peers' limits (Q-017), come with the joined network.
5. **The peers' files.** For a peer whose key is `generate`, a pair in the
   keys directory and a configuration file beside it — what it says is Q-158.
   The build then reads the server's public half as material a module sees
   (`Generated`), for the files to name it.
6. **The claims.** The interface up, with its address and its port; each peer
   configured — built, for a network of the VPN's own. Asked by the prober as
   a peer from the public network: a handshake and a connection through the
   tunnel — with which peer's key is Q-159.

## Not here

The **exposure** block (Q-132 2a) names services the reverse proxy serves to
the outside; it comes with the proxy (Q-133), which is what it exposes.
