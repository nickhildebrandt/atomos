---
type: explanation
---

# Packet filtering and nftables

A machine on a network receives packets from anyone who can reach it, and a
router passes packets between networks that should not all see each other.
A packet filter, the firewall, decides for every packet whether it may
reach a program on the machine, cross to another network, or leave. This
page explains the difference between stateless and stateful filtering, why
a filter should deny by default, where Linux's filter sits in the kernel,
and how nftables, its current language, writes the rules.

This page builds on [TCP, UDP and ports](tcp-and-udp.md) and
[NAT and connection tracking](nat-and-connection-tracking.md).

## What a filter decides

A filter looks at what a packet says about itself: its source and
destination addresses, its protocol, its ports, the interface it came in on
or leaves by, and for TCP its flags. It then gives a *verdict*:

- **accept**: the packet goes on;
- **drop**: the packet is thrown away, and the sender learns nothing;
- **reject**: the packet is thrown away, and the sender is told, by a TCP
  reset or an ICMP message.

Dropping is the usual answer to traffic from outside: it costs nothing and
tells a scanner nothing, while a rejection answers every forged sender too.
Inside a network a rejection is kinder, because a program that is refused
learns it at once instead of waiting for a timeout.

### Stateless and stateful

A *stateless* filter judges every packet by itself. It cannot tell an
answer the network asked for from an unsolicited packet that looks the
same, so it has to leave whole ranges of ports open for answers. A
*stateful* filter asks the connection table first (see
[NAT and connection tracking](nat-and-connection-tracking.md)): a packet of
a conversation the machine or the network started is let through, and only
a packet that starts something new is judged by the rules. Every
general-purpose firewall today is stateful.

### Deny by default

There are two ways to write a filter. *Default allow* lists what is
forbidden and lets everything else through; *default deny* lists what is
allowed and drops everything else. Default deny is the only one of the two
that stays safe as a system changes. A new service, a forgotten test
program or a package that opens a port is unreachable until somebody
decides it should be reachable. A list of what is forbidden is never
complete, because nobody can list what they do not know about. The
principle is old: J. H. Saltzer and M. D. Schroeder named it *fail-safe
defaults* in 1975.

## Where Linux filters: netfilter's hooks

{{#diagram packet-filtering-hooks}}

The Linux kernel's packet-filtering framework is *netfilter*. It offers
five *hooks*, points on a packet's path through the kernel where rules may
run:

| Hook | Which packets pass it |
| --- | --- |
| prerouting | every packet that arrives, before the kernel decides where it goes |
| input | packets addressed to this machine, before a program receives them |
| forward | packets the machine routes from one interface to another |
| output | packets a program on this machine sends |
| postrouting | every packet that leaves, after the kernel decided where |

A packet addressed to the machine passes prerouting and input. A packet the
machine routes passes prerouting, forward and postrouting, and never input
or output: a router's own rules for itself do not protect the networks
behind it, and the forward hook has to do that. Two more hooks exist for
frames that are not yet IP packets: *ingress*, on a device as early as
netfilter goes, and the hooks of a bridge.

At each hook, rules run in order of a *priority*. The connection tracker
itself runs at prerouting with priority -200, so a rule at -300, the
priority called `raw`, runs before the tracker has seen the packet: the
only place where a packet can be kept out of the connection table
altogether. Destination NAT runs at -100, ordinary filtering at 0, source
NAT at 100 in postrouting.

## The nftables language

Linux has had three packet-filter languages: ipchains in the 1990s,
iptables from 2001, and nftables, in the kernel since version 3.13 in 2014
and the default of Debian since release 10. nftables replaces the separate
tools for IPv4, IPv6, ARP and bridges with one, and its rules are compiled
into a small program for the kernel's own virtual machine.

### Tables, chains and rules

An nftables ruleset is made of:

- **Tables**, each of a *family*: `ip` for IPv4, `ip6` for IPv6, `inet` for
  both together, `arp`, `bridge` and `netdev`. A table is only a container
  and a namespace.
- **Chains** inside a table. A *base chain* is attached to a hook, with a
  type (`filter`, `nat`, `route`), a priority and a *policy*, the verdict
  for a packet no rule decided. A *regular chain* has no hook and is
  entered only by a `jump` or `goto` from another chain, which keeps a
  large ruleset readable.
- **Rules** inside a chain, tried from the top. Each has *expressions* that
  match, such as `tcp dport 22` or `ct state new`, and *statements* that
  act: a verdict, `counter`, `log`, `limit`, or a change to the packet.
- **Sets** and **maps**: named collections of addresses, ports or pairs of
  them, which one rule can look up in constant time instead of one rule a
  value. Sets can be filled at run time, by the ruleset itself or by a
  program, which is how per-client limits and lists of addresses work.

A small filter for a machine that offers SSH, written in nftables' own
syntax:

```text
table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;
        iif "lo" accept
        ct state established,related accept
        ct state invalid drop
        tcp dport 22 ct state new limit rate 10/minute accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
    }
    chain output {
        type filter hook output priority filter; policy accept;
    }
}
```

Read from the top: the machine may talk to itself, answers come back,
packets the tracker cannot place are dropped, and new SSH connections are
accepted at up to ten a minute. Everything else meets the policy and is
dropped. Nothing is forwarded.

### Loading a ruleset

`nft -f` reads a whole file and replaces the ruleset in one *transaction*:
the kernel switches from the old rules to the new ones at once, or keeps
the old ones if anything in the file is wrong. There is no moment in which
half the rules apply. A ruleset kept as one file, loaded whole, is
therefore easier to reason about than one built up rule by rule by
several programs.

## Caveats

- **An accept is final only in its own chain.** Two base chains on the
  same hook both run, in order of their priority, and a packet one of them
  accepts is still judged by the next. A drop anywhere is final. A rule
  meant to open something has to sit in every base chain on its way.
- **Order matters.** The first rule with a verdict decides. An `accept`
  before a narrower `drop` makes the `drop` unreachable, and nothing warns.
- **A filter cannot reduce what reaches the line.** A flood larger than the
  internet line fills the line before the filter sees a packet; only the
  provider can remove it. The filter protects the machine's memory and
  time, not the bandwidth.
- **Programs that read raw frames see before the filter.** A packet socket,
  which DHCP servers and capture tools use, receives a copy of a frame
  before prerouting, so a rule there does not keep the frame from it, as
  [How Linux receives a packet](how-linux-receives-a-packet.md) shows.
- **Rules naming devices.** A chain on the ingress hook names its devices,
  and on Linux 6.12 a ruleset naming a device that does not exist yet does
  not load at all.
- **IPv4 and IPv6 are separate unless written together.** A rule in an
  `ip` table does nothing for IPv6; an `inet` table covers both, but a rule
  that names an IPv4 address still matches IPv4 alone.
- **Until the ruleset is loaded, nothing filters.** A machine that brings
  its network up before its firewall is open for that moment.

## Where atomos uses it

- Every atomos machine has a firewall that no setting turns off: one
  nftables table, `inet atomos`, whose input and forward chains drop by
  policy, with every opening written beside the reason it exists.
  [Closed by default](../../concepts/closed-by-default.md), a page still
  planned, is to explain it.
  The whole ruleset is one file with one writer, derived from the
  configuration and loaded at boot.
- A route between two networks is a permission from one network to
  another, and nothing in the configuration denies, so there is no order of
  rules to get wrong.
- An early chain at the `raw` priority drops forged and impossible packets
  before the connection tracker sees them, and the SYN proxy answers floods
  there, as [Floods and forged senders](../../concepts/floods-and-forgeries.md)
  explains.
- Every opening has a ceiling per client, kept in sets, as
  [Rate limits and floods](../../concepts/rate-limits-and-floods.md)
  explains, and lists of known bad addresses are sets the firewall drops
  from, as [IP reputation and countries](../../concepts/ip-reputation-and-countries.md)
  explains.

## Specifications

- [nft(8)](https://www.netfilter.org/projects/nftables/manpage.html), the
  nftables language and its command
- [The nftables wiki](https://wiki.nftables.org/wiki-nftables/index.php/Main_Page),
  the netfilter project's reference for hooks, priorities, sets and
  families
- [The netfilter project](https://www.netfilter.org/documentation/), its
  documentation of the framework and the connection tracker
- [J. H. Saltzer and M. D. Schroeder, *The Protection of Information in
  Computer Systems*](https://web.mit.edu/Saltzer/www/publications/protection/),
  1975, which names fail-safe defaults

## Related

- [NAT and connection tracking](nat-and-connection-tracking.md), the table
  a stateful filter asks
- [How Linux receives a packet](how-linux-receives-a-packet.md), what comes
  before the first hook
- [TCP, UDP and ports](tcp-and-udp.md), what the rules match on
- [Routing and gateways](routing.md), which decides between input and
  forward
