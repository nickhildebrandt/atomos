# time

## Summary

The clock. Every machine gets `chrony`, started at boot and keeping time from
servers that prove who they are: over NTS (RFC 8915), which proves with TLS who
answered, from two servers each of PTB's, which keeps Germany's legal time,
and Netnod's, which keeps Sweden's ([Q-150](../QUESTIONS.md#settled)). A
machine that runs a network also serves time on it, because the DHCP option
[`kea`](kea.md) hands out says "the clock is here", and something has to
be there.

It matters more than it sounds. A network of machines that disagree about the
time is one where every certificate is arguable, every log is unorderable and
every token expires at a moment nobody agrees on — a fault with a dozen symptoms
and no obvious cause. And a clock anybody on the path can set is worse: set
back, it makes an expired or revoked certificate valid again.

What it writes is one file, `/etc/chrony/chrony.conf`, whole. Debian's names
its pool over plain NTP, and the servers each network names by DHCP, over plain
NTP too, read from the directory its NetworkManager script fills: a fragment
beside it could only add servers, never take those away, so the file is this
module's to write ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians),
a configuration file of our own). Debian's script still runs, and fills a
directory nothing reads. The file holds the servers, the rule that nothing
unproven sets the clock, what chrony keeps between starts, one `allow
<subnet>` line per network this machine provides — or, on a machine that
provides none, a comment saying it answers nobody — and, read last, the
directory a test image adds the authority of its world's clock to. On a
virtual machine it begins with the hypervisor's clock, included from where a
unit links it when the hypervisor is KVM (below).

## Parameters

```yaml
# atomos.project.yaml
name: office
time:
  servers: [clock1.example.net, clock2.example.net]
machines:
  - name: gw01
    instances: one
```

The block is the project's, a choice written where a machine of it goes
online (decision 0100), and atomos recommends these four, each asked over
NTS.

| Server | Whose | Where |
| --- | --- | --- |
| `ptbtime1.ptb.de` | PTB | Braunschweig |
| `ptbtime4.ptb.de` | PTB | Berlin |
| `sth1.nts.netnod.se` | Netnod | Stockholm |
| `sth2.nts.netnod.se` | Netnod | Stockholm |

Two of each, so that a server that lies is outvoted three to one, and an
operator whose servers both lie finds no majority — two against two, and chrony
sets nothing. Netnod's are the names Netnod gives for chrony; its NTS handshake
hands over another of its addresses for the time itself, which NTS allows.

| Field | What it says |
| --- | --- |
| `servers` | The time servers every machine of the project keeps time from, those four or others: names or IPv4 addresses, each once, at least one. A network with a clock of its own, or one that does not reach the internet, names it here. Each is asked over NTS; one named by its address needs a certificate that names the address |

Where the machine serves time is not a field, and is decided by one thing in
the configuration:

| What decides | What follows |
| --- | --- |
| The `networks` with `role: provider`, through their `address` | One `allow` line each, naming the network around the address with the host part cleared: `192.168.10.1/24` becomes `allow 192.168.10.0/24`, and `10.20.30.1/20` becomes `allow 10.20.16.0/20` |
| No network with `role: provider` | No `allow` line: the machine keeps its own clock and answers nobody about it |

There is no field for plain NTP: atomos keeps its own clock over NTS alone
(Q-243), since a clock anybody on the path can set decides which certificates
are valid. `nts:` is an unknown field.

The build says which it is: `Configure time synchronisation over NTS
(chrony)`, or `… over NTS (chrony), serving
192.168.10.0/24, 10.20.16.0/20`; and it prints, among the decisions, where the
clock comes from and why.

Decided here and not offered:

- **Nothing that has not proven who it is sets the clock**, whoever adds it:
  `authselectmode require` makes chrony refuse to select a source without NTS,
  one added by hand with `chronyc` included.
- **The clock of the machine that runs its network is asked first** (Q-243):
  on a machine of a project, each network another machine of the project
  runs and serves NTS on gives it one more server, before the others —
  `server <its name there> iburst nts prefer minpoll 4`, the name its
  certificate is for -- a router pair's name, where a pair runs it -- which
  its resolver answers, and asked from every
  sixteen seconds on: a router booted beside it answers unsynchronised at
  first. The servers every machine has stay
  behind it, for a router that is down. What a DHCP option names is not
  asked: no NetworkManager script hands it on (Q-243), and Debian's, which
  would hand it on for plain NTP, writes where nothing reads.
- **A virtual machine reads its hypervisor's clock, where that is KVM**
  (round 16, M5.7). The host keeps the guest's clock in its hands anyway —
  it pauses it, moves it and starts it again — so PTP-KVM is chrony's
  reference clock: `refclock PHC /dev/ptp_kvm poll 2 dpoll -2 prefer`, read
  four times a second and filtered into a sample every four, **preferred
  and not trusted**: the NTS servers still vote, so a host clock far from
  them is outvoted rather than followed blindly. `authselectmode require`
  holds for NTP sources alone (chrony.conf(5)), so the reference clock stays
  selectable. Which hypervisor runs the image only the running machine
  knows — the `vm` target's disks are for VMware and Hyper-V too — and
  chronyd refuses to start over a reference clock it cannot open, so the line
  is not in `chrony.conf` itself:
  - systemd's own `modprobe@ptp_kvm.service` loads the driver, asked by a
    drop-in only where `ConditionVirtualization=kvm` holds: on KVM the
    driver makes the PTP clock that systemd's own udev rule names
    `/dev/ptp_kvm`; anywhere else it refuses to load (`EOPNOTSUPP`), which
    from `/etc/modules-load.d` would be `systemd-modules-load.service`
    failed at every boot — the bench test found that;
  - `/etc/chrony/atomos-ptp-kvm.conf` holds the line, with why;
  - `atomos-ptp-kvm.service`, a unit of atomos's under the baseline, runs
    where `ConditionVirtualization=kvm` holds, before chrony and pulled in
    by it: it waits up to ten seconds for udev to name the clock, and links
    the line into its runtime directory, `/run/atomos-ptp-kvm/refclock.conf`.
    Where the clock never comes it fails, which systemd says, and links
    nothing;
  - `chrony.conf` begins with `include /run/atomos-ptp-kvm*/refclock.conf`.
    The wildcard is in the directory's name because chronyd refuses an
    `include` whose directory is missing, and reads nothing, quietly, where
    a wildcard matches nothing — on VMware, on Hyper-V, under QEMU without
    KVM.

  chrony's confinement grants it the PTP clocks to read, `char-ptp r`, on a
  virtual machine alone. The step says it: its input `hypervisor` is `kvm`
  for the `vm` target, so a virtual machine's step is not a real machine's.
- **A clock far behind at boot is set by its first update** (Q-244): that
  one checks each server's certificate in full but its dates —
  `nocerttimecheck 1` — since a clock years behind finds every certificate
  not valid yet. Every update after it checks the dates again.
- **A machine serves time exactly on the networks it runs.** `allow` is per
  network and names a range of addresses rather than an interface, so it needs
  nothing the hardware has not told us yet ([Q-034](../QUESTIONS.md#settled)).
  It is written once per served network and nowhere else, so a machine that
  serves no network answers no query about the time.
- **And it serves NTS there first, plain NTP beside it** (Q-263) for the
  devices that speak no NTS, where the instance has a domain: its keys agreed
  over TLS on 4460/tcp, with a certificate the [keyring](../boot/atomos-keyring.md)
  issues chrony at every start from the internal CA, for its name under the
  domain and under each subdomain of a network it runs -- on a member of a
  router pair, for the pair's name there as well as its own, since the
  network's clients ask the pair's virtual address by the pair's name and
  whichever member holds it answers
  ([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)) —
  `ntsserverkey` and `ntsservercert` read from chrony's own credential
  directory, which a drop-in has systemd fill from the keyring. The same
  drop-in points chrony's GnuTLS at a file of its own,
  `/etc/chrony/atomos-gnutls.conf`, that refuses `ffdhe2048` -- the one
  group its default takes under 128 bits, which the TLS audit of the port
  finds (Q-249); chrony has no word of its own for groups. Nor can it agree
  the post-quantum hybrid X25519MLKEM768: Debian 13's GnuTLS, 3.8.9, is
  built without an ML-KEM provider, so a client that offers the hybrid
  agrees X25519 with it, and the audit holds the port to that until a
  GnuTLS with one comes ([decision
  0066](../decisions/0066-post-quantum-key-exchange.md)) -- NTS
  authenticates the time, which is no secret, so a key recorded now and
  broken later reads nothing worth having. Such a
  machine needs the vault, and the CA's root in it, which the build makes
  where it lacks it; one without a vault is refused. Without a domain there is no root to issue
  from, and plain NTP is served alone (Q-278 asks what then); and where a
  TPM opens the vault, the installer that seals it is not built, and so is
  this.

## Prerequisites

- **Declares** [`system-file`](system-file.md), [`systemd-unit`](systemd-unit.md)
  and [`apt`](apt.md): the files go through the first, the service is enabled
  — and on a virtual machine the unit that hands chrony the hypervisor's
  clock written — through the second, and `chrony` is installed through the third — with
  `ca-certificates`, the authorities NTS checks a server's certificate
  against, which chrony does not depend on. Where its step runs among the
  others is worked out from what each reads and writes (Q-106).
- **Nothing to declare.** Every configuration gets this step, including one with
  nothing in it but a `name`.

## Declared ports

| Port | Opened on | Limit, per client |
| --- | --- | --- |
| 123/udp | The interface of each `provider` network, and nowhere else | 60 a minute, by source address, every packet counted |
| 4460/tcp | The same, where the machine serves NTS (below) | 30 a minute, by source address, each key exchange counted |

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
- **Authenticated time**: every server is asked over NTS, and chrony selects
  nothing that has not proven who it is (above).

**The daemon runs confined** (Q-091). Debian's unit already confines chrony —
`systemd-analyze security` scores it 3.5 — and a drop-in of atomos's,
`/etc/systemd/system/chrony.service.d/90-atomos-hardening.conf`, takes it the
rest of the way to the baseline every unit of atomos's carries: the unit stays
the package's ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)).
What chrony keeps is what keeping and serving the time takes, each named in the
drop-in:

- **`CAP_SYS_TIME`** and the `@clock` system calls, with `ProtectClock` lifted
  by name — setting the clock is what chrony is for — and the real-time clock as
  the one device it opens; on a virtual machine the PTP clocks too, to read
  alone (`char-ptp r`), as the hypervisor's is one;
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

**What waits for the clock waits until chrony has set it**
([decision 0255](../decisions/0255-the-journal-is-sealed-from-the-trusted-clock-on.md)).
Debian's own `chrony-wait.service` is enabled: it runs `chronyc waitsync`,
orders itself before `time-sync.target` and pulls the target in, so that the
target means the clock is set -- what the sealed journal begins on. Its
packaged command asks chrony over the UDP port this machine does not open, as
a dynamic account chrony's socket refuses; the drop-in
`/etc/systemd/system/chrony-wait.service.d/20-atomos-socket.conf` has it run
`chronyc -n waitsync 0 0.1 0.0 1` as `_chrony` (`DynamicUser=no`), over the
Unix socket root and `_chrony` alone may open, and the hardening drop-in
confines it to `AF_UNIX` and to `/run/chrony`, where `chronyc` binds its own
end, with no capability and no device: `systemd-analyze security` scores it
0.9, as Debian's unit with its dynamic account scores, where the account
alone would raise it to 1.5 (measured offline, 2026-12-22). It requires chrony by the name chrony's
unit is enabled under, `chronyd.service`, which the module links as
`systemctl enable` would. It waits three minutes at most, as Debian's unit
does: a machine that reaches no server in that time goes on, the target
reached, on the clock it has. It goes with chrony: the time service that
replaces it (roadmap M5.133) provides the target itself.

## Cut to atomos

**Checked:** 2026-10-20

What was read:

- chrony's [`chrony.conf(5)`](https://manpages.debian.org/trixie/chrony/chrony.conf.5.en.html)
  as Debian 13 ships it (chrony 4.6.1), and Debian's own `chrony.conf`;
- the [CIS Debian Linux 13 Benchmark](https://www.cisecurity.org/benchmark/debian_linux)
  1.0.0, sections 2.3.1.1 and 2.3.3.1 to 2.3.3.3, read through
  [ansible-lockdown's DEBIAN13-CIS](https://github.com/ansible-lockdown/DEBIAN13-CIS);
- RFC 8915, Network Time Security, and the servers that offer it: PTB's
  [list](https://time.ptb.de/) and Netnod's
  [how-to](https://www.netnod.se/netnod-time/how-to-use-nts) — asked of the
  owner in Q-150, and built as answered.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | `cmdport 0` | The command port on the loopback lets every account drive the daemon that keeps the clock; root's `chronyc` needs only the Unix socket |
| Security | `ratelimit` where the machine serves time, beside the firewall's limit | A broken or hostile client is answered less, by the daemon as well as by the firewall |
| Security | One time daemon, a configured source, run as `_chrony`, enabled | CIS 2.3.1.1 and 2.3.3.1 to 2.3.3.3 — as Debian's package and this module already had it |
| Stability | `makestep 1 3`, `rtcsync`, the leap-second list, as Debian ships them | A clock far off at boot is stepped, three times at most, and the hardware clock follows |
| Speed | Nothing to change | chronyd's two processes hold 3.8 and 2.4 MB and wake when they poll |
| Security | The NTS port's TLS: 1.3 alone, as chrony speaks it, and `ffdhe2048` refused through GnuTLS's own file, for chrony alone; its key agreed in X25519, as GnuTLS 3.8.9 has no post-quantum hybrid | Q-249: every TLS server of the machine's holds 128 bits at every step it chooses, which `time:nts_audited` asks from each network served; decision 0066, which holds the port to X25519 until Debian's GnuTLS has ML-KEM |
| Security | Every server over NTS, `authselectmode require` | Q-150: a clock anybody on the path can set decides which certificates are valid |
| Stability | On a virtual machine under KVM, the hypervisor's clock, `prefer` and not `trust` | Round 16: the host keeps the guest's clock anyway; the servers still vote, and a host far from them is outvoted |
| Stability | `ntsdumpdir /var/lib/chrony` | What NTS's handshake agreed on is kept, so that a restart asks for none again |

Debian's `keyfile`, `logdir` and `sourcedir` lines are not written: no
symmetric key, no log of chrony's own beside the journal, and no directory of
servers that a script fills for plain NTP.

The claim `time:command_closed` asks the kernel that no socket holds the
command port. What it costs: [measurement 0038](../measurements/0038-time.md);
what NTS costs against plain NTP from the same servers — two seconds to the
first source, the handshakes' 33 KB and five megabytes — is
[measurement 0065](../measurements/0065-what-nts-costs.md).

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/time.rs` runs the planner and
the module against an in-memory image, with a stand-in sandbox that records what
it was asked to install:

| Assertion | Why it is there |
| --- | --- |
| A machine that only joins a network still asks for `chrony`, and `ca-certificates` | Every machine keeps time, and NTS checks certificates against the authorities |
| `multi-user.target.wants/chrony.service` links to the packaged unit | What keeps the clock is started |
| `multi-user.target.wants/chrony-wait.service` and `chronyd.service` link to the packaged units; its drop-in runs `chronyc -n waitsync 0 0.1 0.0 1` as `_chrony`, and its hardening allows `AF_UNIX`, writes `/run/chrony`, keeps no capability and no device | `time-sync.target` means the clock is set, asked over the socket this machine's chrony answers on |
| The four servers, each `iburst nts`, `authselectmode require`, `nocerttimecheck 1`, and no `pool`, `sourcedir` or `keyfile` line | PTB's and Netnod's over NTS, and nothing that has not proven who it is |
| `time.servers` in their place, still `nts` | The configuration's own clock, over NTS as well |
| A gateway gets `allow 192.168.10.0/24` and `allow 10.20.16.0/20`, and never `192.168.10.1/24` | Served exactly where addresses are served, as the network and not the address |
| A machine that serves nothing has no `allow`, and a comment saying it answers nobody | No line at all would be something to interpret |
| The step's summary names how it keeps time and where it serves | The build log says what was decided |
| A step without its servers, how they are asked or its served networks is refused | Not what the planner produces |
| When the sandbox refuses to install anything, the step fails | A clock that could not be installed is not a clock |
| A virtual machine's `chrony.conf` begins with the include, whose wildcard stripped is the unit's link; the line it links is `refclock PHC /dev/ptp_kvm poll 2 dpoll -2 prefer`; `modprobe@ptp_kvm.service` is asked only where the hypervisor is KVM, and the unit wants it and starts after it; the unit asks `ConditionVirtualization=kvm`, starts before chrony and is pulled in by it, stands once it has linked, and waits ten seconds at most; chrony may read `char-ptp` | Round 16: the hypervisor's clock where it is KVM, and nothing anywhere else |
| A real machine has none of it | Nothing of a hypervisor's on hardware |
| The step's input `hypervisor` is `kvm` for the `vm` target, and absent otherwise | A virtual machine's step is not a real machine's |

**Derived claims.** Serving follows from the roles, through
[`firewall`](firewall.md)'s derivation, asked from the networks; what the clock
follows is asked of chrony on the machine:

| Claim | Level | What is asked |
| --- | --- | --- |
| `services:ntp/<network>` | L4 | Port 123 reachable from each `provider` network |
| `services:ntp_closed/<network>/from/<other>` | L4 | The clock on one network's address does not answer from another network, whatever the routes |
| `time:kept` | L3 | `chronyc -n tracking` works: chrony runs under its drop-in and answers the program that drives it, over the socket it makes in `/run/chrony` |
| `time:command_closed` | L3 | No socket holds UDP 323, chrony's command port, in the kernel's own lists (`/proc/net/udp`, `udp6`) |
| `time:authenticated` | L3 | Nothing that has not proven who it is may set the clock: in chrony's own list of what it may select from (`chronyc -c selectdata`), no unauthenticated source it would select — but, on a virtual machine where the unit linked it, the hypervisor's clock, by the name chrony gives it, `PHC0`: a reference clock, which chrony lists as unauthenticated and `authselectmode require` leaves selectable. Broken by a file read last that lets chrony select what it likes, and a server that proves nothing |
| `time:dates_after_the_first` | L1 | `chrony.conf` says `nocerttimecheck 1`: the first update checks each server's certificate in full but its dates, and every one after it whole (Q-244) |
| `time:nts/<network>` | L4 | Where the machine serves NTS: asked from the network, as a client there asks, 4460/tcp serves a certificate for the machine's name there that the instance's root vouches for (`tls`, [the daemon](../boot/testd.md#as-the-prober)). Broken by the port dropped on its way in |
| `time:nts_audited/<network>` | L4 | And what that port shows a client there, audited by the daemon's own TLS checker as every TLS server of the machine's is (Q-249): TLS 1.3 alone, the key agreed in X25519 with a client that offers the post-quantum hybrid -- what GnuTLS 3.8.9 can (decision 0066) -- no suite with a short tag nor a group under 128 bits, a certificate for the name within its lifetime and of a key strong enough, chained to the instance's root where the test was handed it (`tls-audited`, [the checks](../boot/testd.md#a-tls-server-audited)). Broken by the port dropped on its way in |
| `time:nts_given` | L1 | `chrony.conf` names the certificate chrony serves NTS with, from its credential directory |
| `time:router/<network>` | L1 | On a machine of a project, where the machine that runs the network serves NTS: `chrony.conf` asks its clock first, by its name there, `prefer` — from the project's entry of that machine. That the clock follows a source that proved who it is, `time:synchronised` asks |
| `time:router_reached/<network>` | L3 | And chrony has reached that clock over NTS: `chronyc -c -N sources` lists it by its name, with a stratum above 0 and a reach register that is not empty -- a synchronised answer to one of its last eight requests, which only an authenticated answer counts for. Which takes the router's certificate, checked against the instance's root the machine trusts ([`trust`](trust.md)). Whether chrony selects it at a moment is chrony's to weigh. Broken by deleting the source |
| `time:synchronised` | L4 | The clock follows a server that proved who it is: the source chrony selected, authenticated. On a machine with a way to its servers: for atomos's, on the internet, a network whose `internet` is `outbound` or `exposed`, which its default route is on; for those `time.servers` names, an address on any network, and a name through that way out too, as a name is asked of the world's resolvers, which only that network reaches. On a virtual machine where the unit linked it, the hypervisor's clock, `PHC0`, may be the one followed: preferred, it is, once the servers' votes agree with it. Broken by taking every source offline — and the hypervisor's clock out of the selection, `chronyc selectopts PHC0 +noselect`, where it was linked; a failure says each source's state, reach and the interval its offset lies in, and the frequency and skew of its samples: why none agree. Not claimed where there is no such way: and where there is no hypervisor's clock either, nothing can set the clock (`settable`), so the updater asks chrony once rather than waiting for it ([updates](updates.md)) |
| `time:hypervisor_clock` | L3 | On a virtual machine (from `target`): where the hypervisor is KVM, `chronyc -c -n sources` lists the reference clock `PHC0` with a reach register that is not empty — one of its last eight readings come; anywhere else, `atomos-ptp-kvm.service` skipped by its condition. Broken by a drop-in that clears the unit's condition and makes it fail, the unit and chrony started again: on KVM and anywhere else alike chrony then reads no clock of the hypervisor's |
| `time:answers/<network>` | L3 | A time request sent to this machine's address on each `provider` network gets the clock's answer to it — asked by `atomos-testd` itself, the way a client asks ([`ntp-answers`](../boot/testd.md#the-file-it-reads)) |
| `hardening:confined/chrony.service` | L3 | `systemd-analyze security --threshold=32 chrony.service` passes on the running machine |
| `hardening:running/chrony.service` | L3 | `systemctl show --property=ActiveState` says `ActiveState=active` |

**Where they stand today.** The QEMU acceptance tests boot
[the office gateway](../../examples/office/gw01.atomos.yaml) and a router
with a client on a wire to it (`a_router_serves_its_network_to_a_machine_on_it`).
`time:kept`, `time:authenticated` and chrony's confinement are answered on
all three, and the router's clock answers on the network it serves. The
gateway is built without its settings, so its served network's address is on
no interface and `time:answers/` is excused there by name, with the network
claims; and it boots with no network card, so `time:synchronised` is excused
there too. The router and its client and the kiosk reach the world through
QEMU's user network, on a network each says the internet is behind: their clocks follow PTB's
and Netnod's real servers, over NTS — a machine built so followed `ptbtime4`
9.3 seconds after it started, and one whose way out came up forty seconds
late found its servers 0.02 seconds after and followed one 4.5 seconds later.
The machines a login and a kept host key are tested on join their network
with no `internet` on it, so no default route leads anywhere, and claim no
server. A machine `atomos test` stands the
prober in front of follows the prober's: it serves the world's clock at the
time servers' addresses, over NTS, with a certificate for each the run's
world signs ([the world's clock](../boot/testd.md#the-worlds-clock)), and the
test image trusts the world's authority beside every other. The port claims
are answered from a network rather than from inside the machine; the daemon
in the image reports them as asked elsewhere, and
[the prober](../planning/the-prober.md) asks them from a card on each network:
on the gateway of its acceptance test, the clock answers from the network it
serves and from no other.

The hypervisor's clock is asked on both sides of its condition. On the
runner's bench (`a_virtual_machine_boots_from_the_disk_the_installer_wrote`), a
machine systemd takes for hardware, `atomos-ptp-kvm.service` and
`modprobe@ptp_kvm.service` are skipped by their conditions, nothing fails to
start, chrony starts without the clock, and `time:hypervisor_clock` holds as
skipped and fails when its breaker clears the condition. On KVM the
machines of every other test read it: the machine that dials
(`atomos_test_stands_a_provider_in_front_of_a_network_the_image_dials`) was
asked once with the skip taken out, and `systemd-detect-virt` said `kvm`
and chrony listed `PHC0` with a reach not empty; `time:authenticated` and
`time:synchronised` held beside it, and its breaking run broke and mended
each claim. The desk behind its router, and the router, hold every claim
of theirs about the clock with the hypervisor's in it.

chrony itself is asked about the file, by
`chronyd_reads_the_file_this_build_writes_for_it`
([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
`chronyd -p` parses it and prints what it read, for a machine serving two
networks and for one serving none — and for a virtual machine twice: with
nothing linked, where the include reads nothing and chronyd starts, and with
the hypervisor's line linked, which it reads. A copy of the
program is what is asked, because Debian's `AppArmor` profile confines the
installed one to its own directories. And chrony as machine and world, by
`chrony_keeps_time_only_from_a_server_that_proves_who_it_is`: in a namespace
of their own, the world's chronyd serves the time servers' addresses with the
certificate a test's world is handed, and the machine's chronyd reads the file
this build writes. Trusting the world's authority, the machine's clock follows
one of them within seven seconds and both claims hold; not trusting it, every
server answers and the clock follows none; told what the breaker tells it, the
claim that nothing unproven may set the clock fails. The `mechanism` stage
runs both.

## Pitfalls

**A network you run without a `dhcp` block is still served time.** The `allow`
line follows from the role, not from the pool; only the DHCP option that tells
clients about it needs a pool.

**A machine built without its wiring may have nobody to ask.** chrony starts on
every machine, but a network nothing bound is brought up nowhere (see
[`networks`](networks.md#pitfalls)), and a machine with no network up reaches
no server. Where its networks are bound, chrony asks its servers through them
— on a machine that provides a network, by names its own Unbound resolves.

**A network that keeps its clients from the internet keeps them from the
clock.** A machine on it asks PTB and Netnod and is answered by nobody: name the
network's own server in `time.servers`, over NTS.

**An NTS server named by its address needs a certificate that names the
address**, as an IP address in its subject alternative names; one that names
only the server's host name is refused.

**The address's host part does not matter, the prefix does.** `10.20.30.1/20`
opens `10.20.16.0/20`, all 4096 addresses of it — the whole network the address
is on.

## Example

The smallest configuration there is. It still keeps time, from PTB's and
Netnod's servers over NTS; it answers nobody about it.

```yaml
# kiosk01.atomos.yaml
```

A gateway with two networks it runs and one it joins. chrony allows
`192.168.10.0/24` and `192.168.20.0/24`, and the firewall opens 123/udp on
`private` and `guests` and not on `external`.

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    role: provider

  - network: guests
    role: provider

  - network: external

dns:
  upstream: [9.9.9.9, 149.112.112.112]

firewall:
  routes:
    - from: private
      to: external
    - from: guests
      to: external
vault:
  unlock: passphrase

acknowledge:
  - warning: state-in-memory
    because: what it keeps is fetched or handed out again at every start
```

A project on a network with a clock of its own, which speaks NTS:

```yaml
# atomos.project.yaml
name: lab
networks:
  - name: lab
    internet: outbound
time:
  servers: [clock.lab.example]
machines:
  - name: bench
    instances: one
```

```yaml
# bench.atomos.yaml
networks:
  - network: lab
```

## See also

- [`kea`](kea.md) — the DHCP option that tells clients the clock is here
- [`networks`](networks.md) — the roles that decide where time is served
- [`firewall`](firewall.md) — the opening for 123 and its limit
- [`timezone`](timezone.md) — which zone the clock is shown in, which is a
  different question
