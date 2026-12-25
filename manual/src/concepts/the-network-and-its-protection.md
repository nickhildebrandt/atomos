---
type: overview
---

# The network and its protection

How a machine keeps its links, addresses and routes, and how it protects the networks it serves: closed until opened, filtered before the kernel keeps a packet, limited per client and guarded at the resolver.

| Page | What it explains |
| --- | --- |
| [The network manager](the-network-manager.md) | how a machine keeps its links, addresses, routes and rules as declared |
| [Closed by default](closed-by-default.md) | what a machine lets in, and the guards atomos checks across a project |
| [Floods and forged senders](floods-and-forgeries.md) | the packets a machine drops before the kernel keeps any |
| [Rate limits and floods](rate-limits-and-floods.md) | how often a service answers each client, and why |
| [XDP before the network stack](xdp-before-the-stack.md) | the small program that meets every frame first |
| [DNS threat protection](dns-threat-protection.md) | how the resolver refuses names that serve an attack |
| [IP reputation and countries](ip-reputation-and-countries.md) | which addresses a gateway refuses, and from where the lists come |
| [How atomos protects each network](how-atomos-protects-each-network.md) | which layers act on each class of flow through each network, and the claim that proves each |
| [A protection stays on while the machine runs](protections-stay-on.md) | why nobody switches a protection off on a running machine, and what root can still do |
