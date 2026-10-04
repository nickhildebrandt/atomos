# time

## Summary

The clock, which nobody should have to configure. Every machine gets `chrony`,
started at boot and keeping time from the servers Debian's package already names.
A machine that runs a network also serves time on it, because the DHCP option
[`dnsmasq`](dnsmasq.md) hands out says "the clock is here", and something has to
be there.

It matters more than it sounds. A network of machines that disagree about the
time is one where every certificate is arguable, every log is unorderable and
every token expires at a moment nobody agrees on — a fault with a dozen symptoms
and no obvious cause.

What it writes is one file, `/etc/chrony/conf.d/atomos.conf`, in the directory
chrony reads, so that the distribution's own `chrony.conf` stays the
distribution's. It holds one `allow <subnet>` line per network this machine
provides, or — on a machine that provides none — a comment saying it answers
nobody. An absent file would be a question about whether anything was decided;
a file that says so is an answer.

## Parameters

None. Time is not a field, and the master prompt says it will not be one: time
is configured without anybody having to do anything for it. What the module does
is decided by one thing in the configuration:

| What decides | What follows |
| --- | --- |
| The `networks` with `role: provider`, through their `address` | One `allow` line each, naming the network around the address with the host part cleared: `192.168.10.1/24` becomes `allow 192.168.10.0/24`, and `10.20.30.1/20` becomes `allow 10.20.16.0/20` |
| No network with `role: provider` | No `allow` line: the machine keeps its own clock and answers nobody about it |

The build log says which of the two it is: `keep the clock`, or
`keep the clock, and serve it on 192.168.10.0/24 and 10.20.16.0/20`.

Two things are decided here and not offered:

- **The time comes from the distribution's pool.** chrony ships with one, and
  choosing somebody else's servers for every atomos machine is not this
  project's decision; nothing in the configuration asked for a time source.
  This module writes no `server` and no `pool` line.
- **A machine serves time exactly on the networks it runs.** `allow` is per
  network and names a range of addresses rather than an interface, so it needs
  nothing the hardware has not told us yet ([Q-034](../QUESTIONS.md#settled)).
  It is written once per served network and nowhere else, so a machine that
  serves no network answers no query about the time.

## Prerequisites

- **Runs after** [`system-file`](system-file.md),
  [`systemd-unit`](systemd-unit.md), [`apt`](apt.md), [`packages`](packages.md)
  and [`dnsmasq`](dnsmasq.md): the file goes through the first, the service is
  enabled through the second, and `chrony` is installed through the third.
- **Nothing to declare.** Every configuration gets this step, including one with
  nothing in it but `schema` and `name`.

## Declared ports

| Port | Opened on | Limit, per client |
| --- | --- | --- |
| 123/udp | The interface of each `provider` network, and nowhere else | 60 a minute, by source address, every packet counted |

This module declares nothing itself: [`firewall`](firewall.md) derives the
opening from `role: provider`, the same fact that decides the `allow` lines,
and writes it with the reason beside it — "the clock this machine keeps". A
client polls every sixty-four seconds at its most eager, so sixty a minute is
sixty times that. A machine that provides no network has no opening for 123.

## Hardening

- **Answers only where it serves**, said twice: chrony's `allow` names the
  served networks' ranges, and the firewall opens 123/udp only on their
  interfaces.
- **Rate limited per client**, by the firewall, without anybody asking
  ([§12](../../CONTRIBUTING.md#everything-has-a-rate-limit-and-nobody-has-to-switch-it-on)).
- **No servers of our choosing**, above.

What it does not do: `chrony.service` is Debian's unit and runs as Debian ships
it ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)). This
module writes no drop-in for it, so the unit baseline that
[`systemd-unit`](systemd-unit.md) builds into the units this project writes does
not reach it.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/time.rs` runs the planner and
the module against an in-memory image, with a stand-in sandbox that records what
it was asked to install:

| Assertion | Why it is there |
| --- | --- |
| A machine that only joins a network still asks for `chrony` | Every machine keeps time, without a field |
| `multi-user.target.wants/chrony.service` links to the packaged unit | What keeps the clock is started |
| The file has no `server ` and no `pool ` line | The time source is the distribution's |
| A gateway gets `allow 192.168.10.0/24` and `allow 10.20.16.0/20`, and never `192.168.10.1/24` | Served exactly where addresses are served, as the network and not the address |
| A machine that serves nothing has no `allow`, and a comment saying it answers nobody | An empty file would be something to interpret |
| The step's summary names which of the two it is | The build log says what was decided |
| A step without its `served` input is refused | "Not even none of them" is not what the planner produces |
| When the sandbox refuses to install anything, the step fails | A clock that could not be installed is not a clock |

**Derived claims.** Time has no field, so the claims about it come from the
roles, through [`firewall`](firewall.md)'s derivation, and are asked from the
networks:

| Claim | Level | What is asked |
| --- | --- | --- |
| `services:ntp/<network>` | L4 | Port 123 reachable from each `provider` network |
| `services:ntp_reachable/<network>/from/<other>` | L4 | Reachable from another declared network where a firewall route from it to the served network permits it |
| `services:ntp_closed/<network>/from/<other>` | L4 | Not reachable from another declared network where no route permits it |

**Where they stand today.** The QEMU acceptance test
(`crates/atomos-cli/tests/qemu.rs`) boots
[the office gateway](../../examples/office-gateway.atomos.yaml) and requires
`Started chrony.service` on the console. The port claims are answered from a
network rather than from inside the machine; the daemon in the image reports
them as asked elsewhere, and the harness boots with no network card.

What is not asked: no claim says the clock is synchronised, or that chrony
answers a query.

chrony itself is asked about the file, by
`chronyd_reads_the_file_this_build_writes_for_it`
([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
`chronyd -p` parses it and prints what it read, for a machine serving two
networks and for one serving none. A copy of the program is what is asked,
because Debian's `AppArmor` profile confines the installed one to its own
directories. The `mechanism` stage runs it.

## Pitfalls

**A network you run without a `dhcp` block is still served time.** The `allow`
line follows from the role, not from the pool; only the DHCP option that tells
clients about it needs a pool.

**The servers are not a setting.** There is no field for a time source, by
decision, and this module adds none to what the package ships.

**A machine booted today may have nobody to ask.** chrony starts on every
machine, but no network is brought up yet (see [`networks`](networks.md#pitfalls)),
and on a machine that provides a network the names of the pool are resolved by
its own dnsmasq, which does not start until the network devices exist.

**The address's host part does not matter, the prefix does.** `10.20.30.1/20`
opens `10.20.16.0/20`, all 4096 addresses of it — the whole network the address
is on.

## Example

The smallest configuration there is. It still keeps time; it answers nobody
about it.

```yaml
schema: 2
name: kiosk
```

A gateway with two networks it runs and one it joins. chrony allows
`192.168.10.0/24` and `10.20.16.0/20`, and the firewall opens 123/udp on
`private` and `guest` and not on `external`.

```yaml
schema: 2
name: office_gateway
system:
  hostname: gw01

networks:
  - name: private
    role: provider
    vlan: 10
    address: 192.168.10.1/24
    dhcp:
      range: 192.168.10.100-192.168.10.200

  - name: guest
    role: provider
    vlan: 20
    address: 10.20.30.1/20
    dhcp:
      range: 10.20.16.100-10.20.29.254

  - name: external
    role: consumer
    address: dhcp
    public: true

dns:
  upstream: [9.9.9.9, 149.112.112.112]

firewall:
  routes:
    - from: private
      to: external
    - from: guest
      to: external
```

## See also

- [`dnsmasq`](dnsmasq.md) — the DHCP option that tells clients the clock is
  here
- [`networks`](networks.md) — the roles that decide where time is served
- [`firewall`](firewall.md) — the opening for 123 and its limit
- [`timezone`](timezone.md) — which zone the clock is shown in, which is a
  different question
