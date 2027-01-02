# 0198 -- The program behaviour catalogue, generated

**Date:** 2026-12-22
**Question:** How large is the program behaviour catalogue of roadmap M3.165
point 5 (roadmap M3.165), and what does a generation cost: how many of
Debian's packages are selected, how long a package's root and its
observation take, how long a whole run takes at a raise of the lock, and how
large the table is? How alike are two runs? The conflict detection's lab ran
about 7 s per daemon and 67 to 169 s per root (a root of mmdebstrap's for
each package); a run over every selected package at those figures would
take days.
**Answer:** **1,706 of 1,807** candidate packages are selected. A package's
root takes **5.4 s** (median; 37.3 s at the 90th percentile), its
observation **3.8 s** (median; 19.2 s at the 90th percentile; 9.3 s per
program it started or tried to). The whole run, 12 packages at a time on a
shared 64-vCPU build VM, took **65 minutes**. The table holds **7,902
facts** of 2,789 programs -- 2,503 of them started or judged not to start --
in **902,391 bytes**. A root is twelve to thirty-one times as fast as the
lab's, because the base is laid once a run (7.9 s) and each package's root
is a reflink copy of it with the package installed by apt. Two consecutive
runs differ in **28 of the 1,706 packages** beyond the versions the archive
moved between them: names drawn at random, last words, and nine packages
whose facts depend on timing on a VM loaded to 334. **The table committed is
run 13**, of the same archive state, made after the review's round with the
settle following the load (six seconds up to 36): 7,898 facts in 902,269
bytes, 66 minutes; against run 12 it differs in 29 packages, of which seven
of the nine of timing are no longer among them, and four helpers that exit
when idle are newly so (below).

---

## Input and hardware

- **Hardware:** `atomos-build`, an Azure build VM: AMD EPYC 9V45, 64 vCPUs,
  125 GiB, Linux 6.12.122 (Debian 13's cloud kernel), `/srv/work` XFS on an
  NVMe RAID (`/dev/md127`). The VM ran other lanes' gates and QA's QEMU
  tier at the same time: load averages of 24 to 334 during the run.
- **Tools:** Python 3.13.5, strace 6.13, mmdebstrap 1.5.7, iproute2 6.15.0
  (ss, ip), D-Bus 1.16.6, systemd 257's `systemd-tmpfiles`.
- **Input:** Debian 13 at the archive state `46d7f60d...e92f66` --
  trixie of 2026-11-21 09:15, trixie-updates of 2026-12-22 14:10 and
  trixie-security of 2026-12-22 16:57 (UTC, the release files' dates) --
  which `cargo xtask oracles pin` pinned in `ci/oracles/packages.lock` at
  17:58 UTC. The pin moved no package of the oracles: against develop only
  the archive's, the release files' and the security index's lines.
- **The generator:** `crates/atomos-config/data/program-behaviour.py` as it
  is staged with this measurement (`21e0d3ec06df78a4`, the first 16 digits
  of its SHA-256, which the table's run line names), settle time 6 s,
  12 packages at a time.

## Command lines

On `atomos-build`, from the repository's root, as a user unit, so that a
dropped connection leaves it running:

```console
$ nice -n 19 timeout 1800 cargo xtask oracles pin
$ nice -n 19 timeout 18000 python3 -I crates/atomos-config/data/program-behaviour.py generate \
      --work /srv/work/vartmp/cc-gen/work --jobs 12 --all
```

The run went through in one session, 17:59:32 to 19:04:10 UTC, and stopped
at no fault. These figures are run 12's, by the generator named above; the
table committed is run 13's (below), whose run line names the generator it
was made by.

## The runs before it

Five runs of the same day, numbered as their user units were, are not the
table's; each was ended by what it or a review showed of the generator:

| Run | Packages | What it showed |
| --- | ---: | --- |
| 1, four sessions, 75 min | 1,706 | four faults of the generator, each fixed and resumed from the packages it had kept: a bus monitor started between the bus's bind(2) and listen(2), an environment file read on the host, `${USER%:*}` refused as an unknown specifier |
| 7 | 856, stopped | the third review: a socket a daemon's child holds was not recorded, and a bus name was attributed by a part of it (both now held by an oracle test that fails on that generator) |
| 8, 59 min | 1,706 | 17 packages "not installable" with apt's last line only, `dpkg returned an error code`; measured again (run 9) with the failing maintainer script named, 10 of them failed on `hostname --fqdn`: the install's namespace still had the build VM's name, which no file of the root knows |
| 10 | 330, lost | the Spot VM was taken back under the run, and `/srv/work` with it |
| 11, 59 min | 1,706 | against run 8, ports the kernel chose (`127.0.0.1:37759`, then `:37619`) and random names made most of the difference: a port the kernel chose is now said as `ephemeral` |

## Raw numbers

The phases (`measured.json` of the run):

| Phase | Seconds |
| --- | ---: |
| The archive's state, the release files checked by gpgv | under 1 |
| The base: mmdebstrap minbase and systemd, Recommends off | 7.9 |
| The Contents indexes of trixie and trixie-updates, read | 10.4 |
| The selection: 1,807 `.deb`s read (fetched in an earlier session) | 13.0 |
| The roots and the observations | 3,877.6 |
| The run | 3,909.2 |

Fetching and reading the 1,807 `.deb`s cold took 24.5 s in a trial of the
same day.

Per package, over the 1,706 selected:

| | Median | 90th percentile | Largest | Sum |
| --- | ---: | ---: | ---: | ---: |
| Root (copy and install), s | 5.4 | 37.3 | 229.9 (`sreview-web`) | 24,831 |
| Observation, s | 3.8 | 19.2 | 602.0 (`systemd`, 126 programs) | 19,965 |

The sums are 12 h 27 min of one job; 12 jobs at a time make that 62 min,
and the run took 65. The largest roots are those of hundreds of
dependencies; the largest observations are packages of many programs
(`snapd` 239.8 s, `podman` 228.7 s, `courier-mta` 165.2 s). The run before
it, at loads of 13 to 131, took 59 minutes, with `systemd`'s observation at
301.9 s: the load doubles a long observation.

The selection, by criterion (a package meets several):

| Criterion | Packages |
| --- | ---: |
| `root-unbounded` | 788 |
| `system-service` | 494 (416 by it alone) |
| `bus-name` | 444 |
| `capabilities` | 107 |
| `socket-unit` | 91 |
| `role-virtual` | 34 |

The 101 candidates selected by none ship no system service of their own:
user units and session-bus files only (`gpg-agent`, `pipewire`,
`fetchmail`), drop-ins for another package's unit (`cryptsetup-suspend`,
`iptables-persistent`), units masked as links to `/dev/null` (`sudo`,
`scsitools`, `live-tools`), or dracut's units of the initrd.

The table:

| Fact | Rows |
| --- | ---: |
| `selected` | 2,768 |
| `outcome` | 2,511 |
| `listen` | 932 (466 programs) |
| `bus-declared` | 760 |
| `bus` | 391 (none unattributed) |
| `attempt` | 216 |
| `listen-declared` | 159 |
| `unit-conflicts` | 96 |
| `role` | 69 |

The outcomes, of 2,503 programs and 8 packages: 888 running, 224
completed, 156 exited 0, 884 do not start, 351 not started (a condition, a
template, no ExecStart), and 8 packages whose maintainer scripts fail in a
root of Depends alone -- a database to reach (`diaspora-common`,
`gavodachs2-server`), the network (`crowdsec`), a configuration it reads
before it is written (`sympa`, `debian-edu-router-config` and its two
plugins), and `fai-nfsroot`, which refuses any root but FAI's. The
attempts, by the programs that made them: `sysctl` 22, `netfilter` 17,
`clock` 6, `rtnetlink` 6, `journal` 5, `rfkill` 5, `resolver` 4, `tpm` 3,
`link` 1 (connman's `SIOCSIFADDR` on `eth0`). Port 53 is held by 15
programs, on addresses from the wildcard (dnsmasq, nsd, gdnsd) to the
loopback only (stubby, dnsdist, pdns-recursor, connman's proxy) and
127.0.0.53 (systemd-resolved); lxc-net starts its own dnsmasq on the bridge
it makes, `10.0.3.1`. Unbound does not start without `dns-root-data`, which
it only recommends.

The control table holds 62 rows: 47 controls observed -- among them two the
first run had not shown, connman's `link@` and rtpengine's `netfilter` (it
writes its own nftables chain for its kernel forwarding) -- and 15 written
as unobservable, each with why and where the control is written down.

### Two runs compared

Runs 11 and 12 differ in the generator only in the ports the kernel chose,
which run 11's are read as here for the comparison. The archive moved
between them by one security update. Of the 31 packages whose rows differ:

| Why | Packages |
| --- | ---: |
| A version the security update moved (`lemonldap-ng`'s three) | 3 |
| A name drawn at random: a socket's (`incus`, `sddm`, `condor`, `ocserv`, `veyon-service`, `kylin-process-manager-daemon`, `mini-buildd`'s GnuPG), a temporary file's (`systemd-resolved`'s `.#resolv.conf…`, apt's for `fai-nfsroot`) | 9 |
| A port the program draws itself (`deluged`) | 1 |
| A last word with a number `stable()` does not take out, or another error first (`gnome-software`, `speech-dispatcher`, `urfkill`, `opensmtpd`, `oomd`, `multipath-tools`, `pcs`, `phosh`, `ceph-mon`) | 9 |
| A fact present in one run only: timing (`bind9`'s listener on `eth0`, `rabbitmq-server`'s listens, `suricata`'s, `bandwidthd`'s, `ironic-python-agent`'s address, `connman-wait-online`, the `sysctl` attempts of `arno-iptables-firewall`, `nfs-common` and `nfs-ganesha`) | 9 |

### Run 13: the settle following the load (the table as committed)

After the review of the block (2026-12-22, finding 3) the settle follows the
machine's load: six seconds where the load average is no more than the
processors, as many times longer as it is beyond them, up to 36 s; and every
run line names the generator's measurement, 1 (finding 2). Run 13 was made
by that generator (`f94a8c6ce80a87df`; the one staged since differs only in
what records nothing of a program -- a run's end, a refused `--only`, the
`measuring` line -- and is of the same measurement), at once after `cargo xtask oracles
pin`, which found the archive still at run 12's state `46d7f60d...e92f66`
(no package of the oracles moved), on `atomos-build` from 21:56:50 to 23:02
UTC at load averages of 27 to 125:

```console
$ nice -n 19 timeout 1800 cargo xtask oracles pin
$ python3 -I crates/atomos-config/data/program-behaviour.py generate \
      --work /var/tmp/cc-gen-work --jobs 12 --all
```

| | Run 12 | Run 13 |
| --- | ---: | ---: |
| Packages selected | 1,706 | 1,706 |
| Facts | 7,902 | 7,898 |
| Table, bytes | 902,391 | 902,269 |
| Root, median / 90th percentile, s | 5.4 / 37.3 | 6.0 / 35.1 |
| Observation, median / 90th percentile, s | 3.8 / 19.2 | 3.0 / 22.2 |
| `systemd`'s observation, s | 602.0 | 338.3 |
| The run, min | 65 | 66 |

The same archive state and the same versions make the two runs directly
comparable; they differ in 29 packages:

| Why | Packages |
| --- | ---: |
| A name drawn at random: a socket's (`incus-base`, `sddm`, `condor`, `ocserv`, `veyon-service`, `kylin-process-manager-daemon`, `mini-buildd`'s GnuPG), a temporary file's (`systemd-resolved`'s `.#resolv.conf…`, apt's for `fai-nfsroot`) | 9 |
| A port the program draws itself (`deluged`, `dleyna-renderer`, `dleyna-server`, `rygel`) | 4 |
| A last word with a number, another error first, or a crash (`ceph-mon`, `gnome-software`, `multipath-tools`, `oomd`, `pcs`, `speech-dispatcher`, `urfkill`, `openvpn3-client` killed by signal 11) | 8 |
| A D-Bus helper that exits when idle: running at six seconds, exited 0 at the longer settle (`kinfocenter`, `plasma-discover-backend-snap`, `plasma-disks`, `plasma-firewall`) | 4 |
| Timing still (`lxdm`, `ejabberd`'s listens, `ironic-python-agent`'s mDNS address) | 3 |
| A listener now seen that the shorter settle missed (`rabbitmq-server`'s `epmd` and distribution ports) | 1 |

Of run 12's nine packages of timing, `bind9`, `suricata`, `bandwidthd`,
`connman`, `arno-iptables-firewall`, `nfs-common` and `nfs-ganesha` measure
alike now. No difference touches a control: rule §13 holds the controls
both ways against run 13 as against run 12. The helpers that exit when idle
are a cost of a settle that varies: whether one is seen running follows the
load; their outcome is no claim of decision 0275's.

## Conclusion

- A generation at a raise of the lock costs about an hour of one build VM
  shared with other work, and needs no privilege of the machine. That is the
  cost of every raise as long as most packages' versions change; a raise
  that moves few versions measures few packages.
- A root per package is affordable once the base is laid once and copied by
  reflink: the lab's 67 to 169 s per root would have made the run 32 to 80
  hours of one job.
- The selection is nearly every package that ships a system unit (1,706 of
  1,807): `root-unbounded` alone selects 788, so the decision's criteria
  narrow little, and the 416 packages `system-service` adds are what a
  `listen:` claim of an unprivileged service needs.
- The table is not yet a clean diff at a raise: 28 packages of 1,706 differ
  between two runs of one generator. Random names and last words are the
  generator's to say alike (a name's random part, a millisecond after a
  time); the nine of timing were the settle's, six seconds on a VM loaded to
  five times its cores. With the settle following the load (run 13) seven
  of the nine measure alike; what is left is random names, drawn ports,
  last words, three of timing and the idle helpers' outcome, which a
  raise's review reads as noise (roadmap M3.165, left).
- The observation shows the clock's discipline as an attempt, not as a
  written fact: chrony, ntpsec, ntpd-rs, openntpd and fake-hwclock attempt
  to set the clock and are refused; systemd-timesyncd, which reaches no
  server, does not, and is written by hand.

## Amendment of 2026-12-24: the re-scoped run

**Date:** 2026-12-24 (block conflictrescope; roadmap M3.165, re-scoped by
modulearchitecture report §6 after the owner's decision of 2026-12-23 06:53
and the Debian exit).
**Question:** What does the catalogue cost, and how large is it, once it
measures only what atomos's example images install? How alike are two runs
now?
**Answer:** The 9 machines of `examples/` name 116 packages in their plans;
with what those install (apt's simulation in the base, Depends and
Pre-Depends only) and the base's own packages they are **660 candidates**,
of which **27 are selected**. The table holds **424 facts** of 182 programs
in **49,608 bytes**, at the archive state `1c6eeb8f` (trixie-security of
2026-12-24 08:49), to which `ci/oracles/packages.lock` was raised first
(`cargo xtask oracles pin`; its archive, trixie-updates' date and
trixie-security's main index moved, no package of the 267). **Two runs, on
two VMs, by two forms of the generator, measured the same 424 rows** (the
rows compared without their run): nothing of the 27 packages differs.

| Run | VM | Generator | Base | Resolution | Selection | Observation | Total |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | atomos-build2, load per core 0.42 at its start | `01c4134551ae6958` | 8.3 s | 11.3 s | 7.7 s | 304.7 s | **332.3 s** |
| 2 (committed) | atomos-build5, a load of about 150 on 64 cores at its end | `265fe13127fcf3e9` | 8.1 s | 30.1 s | 8.6 s | 362.6 s | **409.9 s** |

A package's root took 2.1 to 2.3 s (median; 4.6 s the most), its
observation 0.8 to 0.9 s (median). systemd's 107 programs, observed one
after another in one root, took 298.5 s and 356.3 s -- nearly all of a run
--, chrony 48 s and NetworkManager 46 s. Run 2's generator is run 1's with
the base mounted read-only and a /tmp of its own for apt's simulation, and
the candidates' rule a function of its own: it records nothing new, and
`MEASUREMENT` stays 1. Both under Python 3.13 on Debian 13, 12 packages at
a time.

Command lines, on the build machine from a checkout of the tree (the tree
staged; run 1's unit `atomos-conflictrescope-run-20261224T114315-1056408`,
run 2's `atomos-conflictrescope-run-20261224T121642-2448905`):

```console
$ cargo run --locked --quiet --profile tooling --package atomos-xtask -- oracles pin
$ nice -n 19 python3 -I crates/atomos-config/data/program-behaviour.py generate \
      --work /srv/work/slots/<slot>/catalogue --all
```

(run 2 without the pin, the lock already raised, and with `--table` in its
work directory, compared with run 1's.)

**Conclusion:** a generation is now six to seven minutes at any raise,
nearly all of it systemd's units, so the resumption of a stopped run (above,
kept for a 66-minute run) is gone with the archive's selection. The noise
between two runs of the archive's selection (above) did not show among the
images' 27 packages. Of the attempts, 7 controls are observed (chrony's
clock twice, NetworkManager's links and rfkill, nftables' netfilter,
journald's journal, systemd-rfkill's rfkill) and 9 are written as
unobservable (systemd-networkd's and pppd's and wg-quick's links,
wg-quick's netfilter, unbound-resolvconf's resolver, the three
wpa_supplicant units' wireless interface, the wired one's 802.1X). The desktop's session programs
(PipeWire, WirePlumber) ship user units only, which meet none of the
decision's criteria, and are not selected.
