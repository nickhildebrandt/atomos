# 0090 — `socket2` for a socket bound to its device

**Date:** 2026-12-15
**Status:** accepted; **amended 2026-12-24**: atomos-syscall in place of `socket2`
**Paragraphs:** §3, §4

> **Amended 2026-12-24** (dependency audit D1, accepted by the coordinator
> 2026-12-22; roadmap M3.236): **`socket2` is gone; the socket is bound
> through `atomos-syscall`**, the one system-call crate decision 0125 made
> after this record, which made its reason -- "rustix has no call for it,
> and every crate but atomos-init forbids `unsafe`" -- moot. Two calls
> were added to `atomos_syscall::net::sockopt`: `set_socket_broadcast`
> (`SO_BROADCAST`) and `set_socket_bindtoifindex` (`SO_BINDTOIFINDEX`,
> socket(7), Linux 5.0): the card named by its index, which
> `netdevice::name_to_index` gives, rather than by its name, so that the
> option is an `int` like every other the crate sets and no new `unsafe`
> code is needed for a name's buffer; the kernel binds by index exactly as
> it binds by name. `SO_REUSEADDR` was there already
> (`set_socket_reuseaddr`). Their callers: `atomos-testd serve-dhcp`'s one
> socket, as below, and the DHCP oracle's client socket and packet socket
> (`atomos-dhcp/tests/oracle.rs`), which had also named `socket2` --
> against "in `atomos-testd` alone" above. `deny.toml` refuses `socket2`
> to every crate of the workspace; the oracle in namespaces, which fails
> without the binding, still holds the effect, and the crate's tests read
> each option back from the kernel.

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
