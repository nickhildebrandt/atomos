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

The build says which of the two it is: `Configure time synchronisation
(chrony)`, or `Configure time synchronisation (chrony), serving
192.168.10.0/24, 10.20.16.0/20`.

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

- **Declares** [`system-file`](system-file.md), [`systemd-unit`](systemd-unit.md)
  and [`apt`](apt.md): the file goes through the first, the service is enabled
  through the second, and `chrony` is installed through the third. Where its
  step runs among the others is worked out from what each reads and writes
  (Q-106).
- **Nothing to declare.** Every configuration gets this step, including one with
  nothing in it but a `name`.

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
  ([§12](../../CONTRIBUTING.md#everything-has-a-rate-limit-and-nobody-has-to-switch-it-on)),
  and by chrony itself, at its own `ratelimit`.
- **No command port**: `cmdport 0`. `chronyc` as root reaches chronyd over its
  Unix socket; the UDP port on the loopback, which every account could reach,
  is not opened.
- **No servers of our choosing**, above.

**The daemon runs confined** (Q-091). Debian's unit already confines chrony —
`systemd-analyze security` scores it 3.5 — and a drop-in of atomos's,
`/etc/systemd/system/chrony.service.d/90-atomos-hardening.conf`, takes it the
rest of the way to the baseline every unit of atomos's carries: the unit stays
the package's ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)).
What chrony keeps is what keeping and serving the time takes, each named in the
drop-in:

- **`CAP_SYS_TIME`** and the `@clock` system calls, with `ProtectClock` lifted
  by name — setting the clock is what chrony is for — and the real-time clock as
  the one device it opens;
- **binding port 123**, then becoming `_chrony`;
- **`CAP_DAC_OVERRIDE`**, because Debian's unit starts it as root and it writes
  its pid file into `/run/chrony`, which belongs to `_chrony`: a boot found that
  out;
- **`AF_UNIX`, `AF_INET`, `AF_INET6`** — and not `AF_NETLINK`, which Debian's
  unit allows for sendmail, which the drop-in's `NoNewPrivileges` does not let
  chrony start. chrony resolves its servers without asking the kernel which
  address families it has.

That scores 2.9 under a ceiling of 3.2: room for a systemd update moving a
weight, and still under Debian's own 3.5, so that a drop-in that did not apply
fails. An oracle holds Debian's unit with the drop-in under it offline, and the
running machine is asked the same.

## Cut to atomos

**Checked:** 2026-10-17

What was read:

- chrony's [`chrony.conf(5)`](https://manpages.debian.org/trixie/chrony/chrony.conf.5.en.html)
  as Debian 13 ships it (chrony 4.6.1), and Debian's own `chrony.conf`;
- the [CIS Debian Linux 13 Benchmark](https://www.cisecurity.org/benchmark/debian_linux)
  1.0.0, sections 2.3.1.1 and 2.3.3.1 to 2.3.3.3, read through
  [ansible-lockdown's DEBIAN13-CIS](https://github.com/ansible-lockdown/DEBIAN13-CIS);
- RFC 8915, Network Time Security, and the servers that offer it — asked of
  the owner in Q-150.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | `cmdport 0` | The command port on the loopback lets every account drive the daemon that keeps the clock; root's `chronyc` needs only the Unix socket |
| Security | `ratelimit` where the machine serves time, beside the firewall's limit | A broken or hostile client is answered less, by the daemon as well as by the firewall |
| Security | One time daemon, a configured source, run as `_chrony`, enabled | CIS 2.3.1.1 and 2.3.3.1 to 2.3.3.3 — as Debian's package and this module already had it |
| Stability | `makestep 1 3`, `rtcsync`, the leap-second list, as Debian ships them | A clock far off at boot is stepped, three times at most, and the hardware clock follows |
| Speed | Nothing to change | chronyd's two processes hold 3.8 and 2.4 MB and wake when they poll |

Open, and asked rather than chosen: **authenticated time** (NTS). The pool
cannot offer it; servers that do are somebody's choice, which this module
decided not to make — Q-150.

The claim `time:command_closed` asks the kernel that no socket holds the
command port. What it costs: [measurement 0038](../measurements/0038-time.md).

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
| `services:ntp_closed/<network>/from/<other>` | L4 | The clock on one network's address does not answer from another network, whatever the routes |
| `time:kept` | L3 | `chronyc -n tracking` works: chrony runs under its drop-in and answers the program that drives it, over the socket it makes in `/run/chrony` |
| `time:command_closed` | L3 | No socket holds UDP 323, chrony's command port, in the kernel's own lists (`/proc/net/udp`, `udp6`) |
| `time:answers/<network>` | L3 | A time request sent to this machine's address on each `provider` network gets the clock's answer to it — asked by `atomos-testd` itself, the way a client asks ([`ntp-answers`](../boot/testd.md#the-file-it-reads)) |
| `hardening:confined/chrony.service` | L3 | `systemd-analyze security --threshold=32 chrony.service` passes on the running machine |
| `hardening:running/chrony.service` | L3 | `systemctl show --property=ActiveState` says `ActiveState=active` |

**Where they stand today.** The QEMU acceptance tests boot
[the office gateway](../../examples/office-gateway.atomos.yaml) and a router
with a client on a wire to it (`a_router_serves_its_network_to_a_machine_on_it`).
`time:kept` and chrony's confinement are answered on all three, and the
router's clock answers on the network it serves. The gateway is built without
its settings, so its served network's address is on no interface and
`time:answers/` is excused there by name, with the network claims. The port
claims are answered from a network rather than from inside the machine; the
daemon in the image reports them as asked elsewhere, and [the prober](../planning/the-prober.md) asks
them from a card on each network: on the gateway of its acceptance test, the
clock answers from the network it serves and from no other.

What is not asked: that the clock is synchronised, which depends on whether
the machine reaches the pool, and that a client takes the clock its network
hands it. Debian's chrony reads the servers DHCP names from `/run/chrony-dhcp`,
which NetworkManager's dispatcher fills: the dispatcher is enabled with the
package, but nothing on the client knows the router's address to ask about.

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

**A machine built without its wiring may have nobody to ask.** chrony starts on
every machine, but a network nothing bound is brought up nowhere (see
[`networks`](networks.md#pitfalls)), and a machine with no network up reaches
no pool. Where its networks are bound, chrony asks the pool through them — on a
machine that provides a network, by names its own dnsmasq resolves.

**The address's host part does not matter, the prefix does.** `10.20.30.1/20`
opens `10.20.16.0/20`, all 4096 addresses of it — the whole network the address
is on.

## Example

The smallest configuration there is. It still keeps time; it answers nobody
about it.

```yaml
name: kiosk
```

A gateway with two networks it runs and one it joins. chrony allows
`192.168.10.0/24` and `10.20.16.0/20`, and the firewall opens 123/udp on
`private` and `guest` and not on `external`.

```yaml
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
