# 0086 -- XDP, and the limit on a DHCP client

**Date:** 2026-12-14 · **Status:** accepted 2026-12-14, by the owner's voice
(Q-408 answered (c), extended; Q-444); not built (roadmap M5.49, M5.50) ·
**Amends:** roadmap M5.28 (its XDP part moved to M5.49) · **Research:**
atomos-coordination `research/atomos-as-a-switch.md` §3, §7,
`research/gateway-security.md` §1;
[measurement 0095](../measurements/0095-what-a-packet-socket-sees-before-the-filters.md)
· **Paragraphs:** §3, §12

## Context

CONTRIBUTING §12 says everything has a rate limit, and that one client
must never trigger a limit for everybody. Kea answers a client without an
address over a raw packet socket, which is handed every frame before
`tc` and nftables (measurement 0095), so the firewall's per-address DHCP
limit no longer limits Kea (Q-408). A DHCP starvation or flood therefore
reaches Kea unbounded on Debian 13, whose Kea 2.6 has no `limits`. XDP sees
a frame before any packet tap.

## Decision

**(c), extended: an XDP program on every interface Kea serves limits DHCP
per port and per MAC address, plus a total**, built with the XDP
foundation (roadmap M5.49). Until then there is none, and the `kea` page
says so. DHCP starvation and flooding are to be solved properly, not
approximated.

**XDP for security atomos-wide**, in the owner's words "get everything out
of it that there is", as long as speed and performance do not suffer:

- **The foundation**: programs in C compiled at build time by Debian's
  clang in the build sandbox and embedded in the program that loads them;
  the loader **aya**, pure Rust on stable over netlink (no libbpf, no
  external command); `CAP_BPF` held by `atomos-node` alone; native XDP
  where the driver has it, generic otherwise; a claim compares every loaded
  program's tag with the image's list; a breaker detaches. Kernel 6.12
  checks no BPF signature, so integrity rests on the verified image and on
  no other service holding `CAP_BPF`; signed BPF is revisited with forky.
- **What it does**: rates per port, per MAC and in total by traffic class
  (storm control in front of the nftables floor), DHCP per MAC on
  unbridged interfaces, and M5.28's drops of what the ruleset would drop
  anyway -- **only ever stricter than the ruleset, never a bypass** (Q-341).
- **SYN floods on exposed services**: nftables' synproxy, derived for every
  TCP service an `internet: exposed` network reaches, its MSS from the
  path's MTU; XDP SYN cookies only where stage 3 measures synproxy
  saturating.
- **Every program measured**: throughput, latency and power with and
  without, on the router hardware; `bpf_jit_harden=2` stays and its cost is
  measured.

On a bridged network the packet socket sits behind the bridge's hooks, so
there the ruleset's per-client limit applies again (decision
[0085](0085-atomos-as-a-switch.md)); XDP still bounds the port.

## Alternatives

- **(a) accept the gap until Kea 3.0** (forky): "no limit" is not a state
  atomos ships (§12).
- **(b) ISC's Kea packages**: a second package source and its key, against
  §12a.
- **(d) limit what Kea answers**: limits the wrong thing; the flood still
  costs Kea its work.
- **libbpf-rs, or programs in Rust (aya-ebpf)**: the first adds C libbpf
  for nothing aya lacks; the second needs nightly and `build-std`, which
  the toolchain rule forbids.
- **XDP SYN cookies first**: behind a 500 Mbit/s line nftables already
  drops everything the line can carry; XDP pays off on internal 10 GbE and
  for per-MAC limits.

## Consequences

- One mechanism for every early drop, with the ruleset still the one
  place that decides what passes.
- A card without native XDP gains little: generic XDP costs about what
  nftables costs, which the documentation says per driver.
- No setting on a router stops a volumetric attack above its line rate;
  only the provider can, and the documentation says so openly.
