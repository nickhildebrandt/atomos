# 0090 — `socket2` for a socket bound to its device

**Date:** 2026-12-15 · **Status:** superseded 2026-12-23 · **Paragraphs:**
§3, §4 · **Superseded by:** [0125](0125-atomos-syscall.md)

> **Superseded 2026-12-23** by [decision 0125](0125-atomos-syscall.md)
> (the owner's A-2 of 2026-12-18; roadmap M21.7): `SO_BINDTODEVICE` is
> `atomos-syscall`'s `net::sockopt::set_socket_bindtodevice`, which refuses
> a name the kernel would cut short, and `socket2` has left the workspace
> -- `atomos-testd`'s server and `atomos-dhcp`'s oracle bind through it.
> What this record says of the server -- one socket bound to its device,
> which hears and answers that network alone -- stands.

## Context

`atomos-testd serve-dhcp` is the DHCP server a test stands up: the prober's,
on a namespace of one wire, and a breaker's (`services:dhcp_closed/<network>`),
on a router of several networks. A client without an address asks the limited
broadcast address, which every device of a machine hears, and is answered at
it; the kernel sends a limited broadcast by the default route unless the
socket names a device. Stage 3 at 4ddb22d9 found the breaker's server
answering by the router's way out, and the review of its fix found the server
still hearing every network's clients. Both are one socket option,
`SO_BINDTODEVICE`: what arrives by the device alone is heard, and what is sent
leaves by it.

`rustix` 1.1, the workspace's syscall crate (decision 0011), has no call for
it, and every crate but `atomos-init` forbids `unsafe` (§3).

## Decision

**`socket2` 0.6, with its `all` feature, in `atomos-testd` alone**, for
`Socket::bind_device`. It is the socket crate the Rust project maintains
(`rust-lang/socket2`), beneath tokio, mio and hyper, so on nearly every
Linux host that runs networked Rust; MIT or Apache-2.0; and it adds no
library to the program's links, only `libc`, which is already in the tree.

## Alternatives

| | What it would have cost |
| --- | --- |
| **`unsafe` `setsockopt` in `atomos-init`** | A second caller of the one file with `unsafe` in it, from a test daemon, for a call a maintained crate makes safely |
| **`IP_PKTINFO` and `IP_UNICAST_IF`** | The arriving device read from every message and the leaving one named: neither has a call in `rustix` either |
| **An nftables rule in the breaker** | The breaker's server would still hear other networks wherever nothing else filters, and the prober's would differ from it |
| **`nix`** | A far larger surface for one option |

## Consequences

**One socket where there were two.** The server held a socket on every
address to hear and one on its own to answer from; bound to its device, one
does both. `serve-dhcp` is told the device, as the prober (`wire`) and the
breaker (the network's own device) know it.

**Cost of dropping it:** the one `bind_device` call, through whichever safe
wrapper `rustix` grows for it.
