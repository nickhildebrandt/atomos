# 0114 -- A router pair's DHCP failover: when the standby takes over, and when it must not

**Date:** 2026-12-20
**Question:** A router pair shares its leases through Kea's High Availability
hook in hot standby ([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)).
Which timings make the standby take over from a dead primary, and never
from a living one whose channel to it is lost? How long do the clients wait
in each case, and what is left uncovered?
**Answer:** **`heartbeat-delay` 2,000 ms, `max-response-delay` 10,000 ms,
`max-ack-delay` 30,000 ms, `max-unacked-clients` 1.** A dead primary: two
new clients served by the standby 34.5 s after the kill. A lost channel
between two living members: the standby never took over; the primary served
alone after 11 s. Without the client count (`max-unacked-clients` 0) a lost
channel made both serve the pool -- a split brain, refused. The oracles,
with the build's own configurations and the keyring's certificates, agree:
35 s to 38 s to the standby's answers after a kill, the client's old
address given back; 11 s to 12 s to the primary's alone after a cut, the
standby never taking over. Two cases stay open: one quiet client is never served by the standby,
and a member that never reaches its partner -- the channel broken at its
start, or the partner's certificate not the pair's -- goes partner-down
after 8 s to 12 s and serves alone. Measured in round two (runs 8 to 13):
two members started apart on a network split between them handed **one
address to two clients**, and once they met the clash stays until the
client asks again, up to six hours at its renewal; a member given no
certificate starts all the same, the primary serving alone and the standby
nothing; the failover lives within a ceiling of its own on 8001, 120
connections a minute with a burst of 30, and a third address holding a
pair certificate never reaches the handshake. A client that always sends
`secs` 0 is never counted by the standby: stated, not measured.

---

## Input

**The software.** Kea 2.6.3 as Debian 13 ships it, `isc-kea`
2.6.3-1+deb13u1 (`kea-dhcp4-server`, `kea-common` with
`libdhcp_ha.so` and `libdhcp_lease_cmds.so`); busybox 1.37.0-6's `udhcpc` as
the DHCP client; nftables 1.1.3-1 to break the channel. All from the pinned
packages the oracles run on ([decision 0077](../decisions/0077-oracles-from-pinned-debian-packages.md)),
laid over `/usr` by an overlay in a mount namespace of the run's own;
nothing installed on the host.

**The topology.** One user, mount and network namespace (`unshare -r -m -n
--propagation private`), a tmpfs on `/run`, and inside it five network
namespaces: `s` holds a bridge, and `a`, `b`, `c` and `d` each a veth whose
other end is on it -- one wire. `a` is the primary at 192.168.50.2/24, `b`
the standby at 192.168.50.3/24, `c` and `d` two clients with no address.

**The configuration.** Each member's Kea as the build writes it for a pair,
in its essentials: memfile leases, `authoritative`, one subnet
192.168.50.0/24 with the pool 192.168.50.100-200, a 60 s lease where a
renewal had to happen within the run; both hooks; `mode: hot-standby`, `a`
`primary`, `b` `standby`, `auto-failover` on both; the dedicated listener on
each member's own address and port 8001, with Kea's multi-threading
(`http-dedicated-listener`; these hand-written runs set two listener and
two client threads, where the build first left Kea's defaults and since
round two pins four of each, `kea::FAILOVER_THREADS`);
`require-client-certs`. The timings were the variables of the runs below.

**The certificates.** Made with `openssl` in the shape the keyring issues
them: a root, an intermediate (`CA:true`, `pathlen:0`, `serverAuth` and
`clientAuth`), and for each member a leaf (`CA:false`, `digitalSignature`,
`serverAuth` and `clientAuth`, its name as `subjectAltName`, a P-384 key);
the root the trust anchor of both.

**The breaks.** The primary killed with `SIGKILL`; or the channel cut in the
primary's namespace while both run, by an nftables table that drops TCP to
and from port 8001 on input -- a blackhole, no reset, as a lost link looks;
or that table loaded before either Kea starts.

## Hardware

An AMD Ryzen 7 PRO 8700G (8 cores, 16 threads) with 60 GB of memory;
Debian 13's kernel 6.12.121+deb13-amd64. The development machine, with other
work beside the runs.

## Method

Each run in its own namespaces, made anew:

```
timeout 300 unshare -r -m -n --propagation private \
    bash net.sh runN.sh
```

`net.sh` makes the topology above and runs the case's script; the case's
script writes both members' configurations with the timings it is given as
`HB`, `MRD`, `MAD` and `MUC` in its environment, starts `kea-dhcp4 -c` in
`a` and `b`, waits for both to reach hot standby (7 s to 12 s), breaks what
the case breaks, and starts the clients: `udhcpc -f -i eth0 -t 60 -T 3 -A 1`
in `c` and, where a case asks two clients, in `d`, each logging every event
with its time. The times below are read from Kea's own log lines
(`HA_STATE_TRANSITION`, `HA_COMMUNICATION_INTERRUPTED`) and the clients' logs,
counted from the break. `kea-dhcp4 -t` read every configuration first.

## Raw numbers

| Run | Timings (heartbeat / response / ack ms, unacked clients) | Break | What happened |
| --- | --- | --- | --- |
| 1 | 2,000 / 6,000 / 2,000, 0 | primary killed, one client holding a 60 s lease | The standby went to partner-down 5.3 s after the kill, and the client renewed the **same** address from the standby |
| 2 | 2,000 / 6,000 / 2,000, 0 | channel cut, both alive | **Both** went to partner-down and both served the pool: a split brain. Rejected |
| 3 | unacked clients 1 (the delays not kept) | primary killed, then **one** new client | The standby never served it, however long it asked: Kea takes over only when **more** than `max-unacked-clients` clients go unanswered, and one is not more than one |
| 4 | 2,000 / 10,000 / 30,000, 1 | primary killed, then two new clients | Communication interrupted at 9.4 s; both clients counted unanswered at 31 s; partner-down at 34.2 s; both clients served by the standby at **34.5 s** |
| 5 | 2,000 / 10,000 / 30,000, 1 | channel cut (blackholed), both alive, then two new clients | The standby **never** took over. The primary went to partner-down after 11 s and answered both clients alone: each waited about 11 s (first attempt failed after 9.5 s, bound at 10.9 s), served by 192.168.50.2 |
| 6 | 2,000 / 10,000 / 30,000, 1 | channel cut **before** both start | Both members went from waiting to partner-down 12.0 s after their start (`a` 07:23:13.852, `b` 07:23:13.848, started 07:23:01.8), and stayed there for the 100 s of the run: a split brain, had clients asked |
| 7 | -- | -- | Discarded: the whole namespace froze for five minutes (a hiccup of the host), every timer of both Kea's and the clients' with it |

The transitions are Kea's own lines, so a run's timing is what Kea's
timers did, not a sample of a distribution. The table holds each run as the
session read it; of the raw logs, run 5's clients' and run 6's Kea's were
kept, the others' overwritten by the next run. Run 5's client log:

```
07:21:42.711 [c] deconfig ip= server=
07:21:42.712 [d] deconfig ip= server=
07:21:52.257 [c] leasefail ip= server=
07:21:52.262 [d] leasefail ip= server=
07:21:53.597 [d] bound ip=192.168.50.100 server=192.168.50.2
07:21:53.630 [c] bound ip=192.168.50.101 server=192.168.50.2
```

## The oracles, on the build's own configurations

The same day, the first three oracles of `crates/atomos-modules/tests/pair.rs`
ran what the build writes: each member's Kea configuration as the `kea`
module renders it for a pair, its certificates as the keyring issues them
from a pair's authority made by `atomos_vault::authority`, two Kea 2.6.3
from the pinned packages in network namespaces on one wire, and busybox's
`udhcpc` as the clients --
`two_keas_of_a_pair_share_their_leases_and_the_standby_serves_once_the_primary_is_gone`,
`a_pair_whose_channel_is_cut_is_served_by_its_primary_alone` and the
stranger's certificate, now part of
`a_pair_s_kea_refuses_a_stranger_s_certificate_a_client_without_one_and_all_but_the_failover`
(run 12), in the mechanism stage.

| Case | Break | What happened |
| --- | --- | --- |
| Primary killed | `SIGKILL` to the primary's Kea once both were in hot standby and a client held a lease | The lease was in the standby's lease file as the primary handed it out. The standby answered both clients 35 s after the kill (35 s and 38 s in two later runs); the client that asked for its old address again was given it by the standby. Since round two the oracle asserts what the claims see: the standby's last state partner-down, so that `dhcp:failover/<network>` fails on it, and no handshake refused |
| Channel cut, both alive | nftables in the primary's namespace dropping TCP to and from port 8001 | The primary failed a lease update and went to partner-down about 10 s after the clients' first request; both clients were bound by the primary after 12 s (11 s in a later run). The standby did not go to partner-down in the 20 s after that |
| A stranger's certificate | the standby given a server certificate of the project's own CA for its own name, in place of the pair's | The primary logged `HTTP_CONNECTION_HANDSHAKE_FAILED` ... "certificate verify failed"; the two never reached hot standby. After about 8 s the primary went from waiting to partner-down and served alone: run 6's case, reached by a certificate rather than a cut |

## Round two: without a certificate, apart at the start, and within the firewall

The review of the block (2026-12-20) asked what a member serves when the
keyring cannot give it its certificate, what two members started apart do
to a network and how they recover, and whether the failover lives within
the firewall's ceiling on its port. Runs 8 to 14, the same day, on the same
host, Kea 2.6.3 from the same pinned packages; run 8 on the host's own
systemd, runs 9 to 12 by the oracles of `crates/atomos-modules/tests/pair.rs`
on the build's own configurations, run 14 by run 9's script outside them, the members at their derived addresses
on 192.168.10.0/24 (the primary at 192.168.10.202).

### Run 8: the default of a credential systemd cannot load

systemd 257, as Debian 13 ships it. A transient unit given a credential by
`LoadCredential=` from a socket that does not exist, beside
`SetCredential=failover.pem:` with nothing after the colon, **started**,
the credential's file present in its directory with 0 bytes. Without the
`SetCredential=` default the same unit failed with exit status 243
(`CREDENTIALS`). systemd documents `SetCredential=` as the default of a
`LoadCredential=` it cannot load from version 247 on. So a pair member's
Kea is given its three credentials empty where the keyring does not
answer, and its own start decides. **Amended 2026-12-24** (roadmap M7.34):
run 8 set the default on a transient unit (`systemd-run -p`); in a unit
file systemd 257 ignores `SetCredential=<name>:` with nothing after the
colon ("Invalid syntax, ignoring", read on the vaulted machine's boot in
QEMU) and fails the start with 243 as without it -- the default is words
since, which the member's script takes as no credential
([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md#decision)).

> **Amended 2026-12-27** (foldtraini): what this run measured holds for a
> transient unit alone, the one kind it started. systemd 257's reader of
> a transient unit's `SetCredential=` (`src/shared/bus-unit-util.c`)
> refuses only a line without a colon, and takes an empty value; the
> reader of a unit file (`config_parse_set_credential`,
> `src/core/load-fragment.c`) refuses an empty value as "Invalid syntax"
> and drops the line. A unit file's `LoadCredential=` from a path that
> does not answer then has no default to fall back on, and the unit fails
> with exit status 243 (`CREDENTIALS`) before its program runs
> (`load_credential`, `src/core/exec-credential.c`, forgives a missing
> source only where a `SetCredential=` of the same name was read). Every
> unit atomos writes is a unit file. A credential a program starts
> without has a default beside it that is not empty: the updater's units
> that ask a cluster's etcd load k3s's client from k3s's files by their
> paths, each with the one default every optional credential has
> (`atomos_secret::credential::NOT_GIVEN`), which their program judges
> before it parses anything. A credential loaded by its
> name alone would be looked up first in what the machine was handed at
> its start ([decision 0337](../decisions/0337-what-a-machine-takes-from-outside-its-image.md)),
> and the build's audit refuses one. A pair member's Kea is written with
> the same default, and so starts where the keyring does not answer.
>
> That a credential whose file does not exist is handed its default, and
> the program started, was read on a machine too: systemd
> 257.13-1~deb13u1, in QEMU, by the claim `updates:quorum_uncredentialed`
> (`uncredentialed::a_member_s_etcd_units_read_k3s_s_files_whatever_it_was_handed_and_a_default_is_named`,
> 2026-12-27), on a member handed a credential `atomos.etcd-client.key` of
> its own at its start. The claim starts a copy of the renewal's unit
> under `/run/systemd/system`, whose program reads every credential it is
> handed by its name and never what it holds; its breaker loads the last
> of them from a path that does not exist. Broken, systemd started the
> program, which said `read atomos.etcd-client.crt`, `atomos.etcd-client.key
> was handed its default, not its file`, then the third read and `2 of 3
> declared credentials read`, and ended with 1 -- no `243`; mended, it read
> all three, and the rejoin of the boot stood `whole`, which it is only
> with a client made of k3s's own key, not the one handed at the start.
> Two earlier forms of the claim, the same day, were withdrawn: one moved
> k3s's own three files aside in the guest, as a check on a person's
> machine moves no live key of the cluster; the other loaded each
> credential by its name through links in `/usr/lib/credstore` (its
> breaker read as `Couldn't read inherited credential
> 'atomos.etcd-client.key.absent', skipping`), which a credential of that
> name handed to the machine would have answered first. Laid over the
> renewal as a drop-in by the first form's breaker, the form this run
> measured was read as `Invalid syntax, ignoring:
> atomos.etcd-server-ca.crt:` for each empty `SetCredential=`, and the unit
> failed `at step CREDENTIALS spawning /usr/lib/atomos/atomos-update:
> Protocol error`, `status=243/CREDENTIALS`; the first of the two is what
> the oracle that hands the units to `systemd-analyze verify` holds of it.

### Run 9: a member given no certificate

`a_member_given_no_certificate_serves_alone_as_the_primary_and_not_at_all_as_the_standby`:
both members given their three credentials empty, as run 8's systemd gives
them, and started by the script their unit starts them with. The primary
logged its line at priority 2 ("gw-a is given no certificate for its
failover on lan, and serves it alone as the pair's primary") and ran the
configuration of no pair beside its own, `kea-dhcp4-lan-alone.conf`: no
`HA_` line, and `DHCP4_MULTI_THREADING_INFO enabled: yes, number of
threads: 16, queue size: 64` -- multi-threaded, as every Kea of atomos's
is. A client was leased 192.168.10.100 by the primary, 192.168.10.202. The
standby logged its own line ("... and as the pair's standby serves nothing
until it is") and exited 1, with no `DHCP4_` line: it handed nothing out.

### Run 10: a pair started apart

`a_pair_started_apart_serves_twice_and_comes_back_to_one_server_once_it_meets`:
both members started while TCP to and from 8001 is dropped in the
primary's namespace.

- **Apart.** Both went from waiting to partner-down, their partner's state
  `UNDEFINED`, 12 s after their start -- run 6 again, on the build's
  configurations.
- **The network split as well**, as a switch between the two routers
  splits it: a bridge filter both ways leaves client `c` hearing the
  primary alone and client `d` the standby alone. Both were handed
  **192.168.10.100**, `c` by the primary and `d` by the standby: one
  address, twice.
- **The network whole**, both members hearing both clients (a separate
  run beside the oracle): the two were handed different addresses, .100
  by the primary and .101 by the standby, as each server's iterative
  allocator moves past what it has offered.
- **Met.** The channel restored, both reached hot standby after 4 s to
  5 s. The primary's sync applied 1 lease received from the standby -- the
  newer lease of .100, `d`'s, which replaced `c`'s -- and the standby's
  applied 0. `c`, asking for .100 again, was handed .101 by the primary;
  `d` kept .100. One server again, and no address twice.
- **What it leaves in service.** `c` asked again at once because the
  oracle made it. A client in service asks again at its renewal, T1, half
  of the twelve-hour lease: up to **six hours** of two clients on one
  address after a split ends. Kea's ping check hook, which probes an
  address before handing it out, is not in Debian's Kea 2.6.3: the hooks
  present are `bootp`, `flex_option`, `ha`, `lease_cmds`, `mysql_cb`,
  `perfmon`, `pgsql_cb`, `run_script` and `stat_cmds`.

### Run 11: the firewall's ceiling on the failover's port

`the_failover_lives_within_the_firewall_s_ceiling_on_its_port`: each
member's own `/etc/nftables.conf`, as the build writes it, loaded in its
namespace, and every SYN to 8001 counted beside it, in a chain of its own
at priority -300, before the ruleset's.

| Moment | SYNs counted, primary / standby | What happened |
| --- | --- | --- |
| Hot standby reached | 2 / 2 | One connection each way, a lease shared |
| A storm: 24 clients at once, on top of the first | +0 / +3 | All 25 leases handed out by the primary, all 25 in both members' lease files: no update held back |
| The primary's Kea killed, started again 6 s later | 6 / 7 in all | Back in hot standby, its sync receiving 1 lease |

While a member's Kea is down, its partner's heartbeat begins a connection
anew every 2 s, each answered "Connection refused": thirty a minute, which
SSH's ceiling of thirty a minute with a burst of 5 would spend whole. Hence
the failover's own, `FAILOVER_RATE`, 120 a minute with a burst of 30, and
Kea's HA thread counts pinned to four each (`FAILOVER_THREADS`), where its
default is one for each of the sixteen cores here, each thread that asks
keeping a connection of its own. A third address on the network, holding a
certificate of the pair's own authority, reached **0** handshakes with the
primary; the partner's address, 1.

### Run 12: a stranger, a client without a certificate, and a third holder

`a_pair_s_kea_refuses_a_stranger_s_certificate_a_client_without_one_and_all_but_the_failover`,
with no ruleset loaded, so that what Kea itself refuses is seen. The
stranger's certificate of the oracles above was refused at the handshake.
From a third address, 192.168.10.250:

| Who asks | Answer |
| --- | --- |
| A client with no certificate | Refused at the handshake, "tlsv13 alert certificate required" (alert 116): `require-client-certs` |
| A certificate of the pair's own authority, `config-get` | HTTP 403 Forbidden, `{ "result": 403, "text": "Forbidden" }`: `restrict-commands` |
| The same certificate, `ha-heartbeat` | HTTP 200, result 0, the state `partner-down` |

A third holder of a pair certificate speaks the failover's own commands;
only the firewall's partner-address rule keeps it out (run 11).

### Run 13: a client that always sends `secs` 0

Not measured: no such client is among the oracles'. The mechanism, from run
4 and Kea's manual: the standby counts a client as unanswered only by the
`secs` field of its DHCPv4 request exceeding `max-ack-delay`. A client that
always sends 0 -- some embedded stacks, lwIP's among them -- is never
counted, so on a network of such clients alone the standby never takes
over from a dead primary. Open, and stated in decision 0128's limitations.

### Run 14: the primary given no certificate, the standby its own

A run outside the oracles, with run 9's script: the primary given its three
credentials empty, the standby its own, both started together on one wire.
The primary served alone, as in run 9. The standby, never reaching it --
the primary alone has no failover listener -- went from waiting to
partner-down after 11 s (`partner state is UNDEFINED`), and made offers of
its own: two `DHCPOFFER`s from each member to two clients, which took the
primary's (192.168.10.101 and .100 from 192.168.10.202). One pool, served
twice: the split at the start of run 10, which nothing in Kea prevents and
gating the failover on VRRP (roadmap M5.5) does.

## What the numbers say

- **How the standby decides** (Kea 2.6.3's HA hook, run 4): it counts the
  partner as unreachable once a heartbeat has gone `max-response-delay`
  without an answer -- each lost heartbeat waits for its own timeout, so
  the 10 s are reached at about 9.4 s to 11 s -- and from then on reads
  the clients' own `secs` field: a client that has asked for longer than
  `max-ack-delay` is one the partner did not answer. More than
  `max-unacked-clients` of them, and it goes to partner-down and serves.
- **Why the client count is on** (runs 2 and 5): at 0 the count is off, and
  the standby takes over as soon as the channel is lost, dead primary or
  not. At 1 the living primary, which also stops hearing its partner, holds
  its answers back for its own detection window -- about 11 s, measured --
  and then serves alone; its clients stop asking then, long before the
  standby counts them at 30 s. So `max-ack-delay` has to stay above the
  primary's window, with room: 30 s against 11 s.
- **What it costs** (runs 3 and 4): a dead primary is taken over only once
  clients ask. A busy network has them at once; a quiet one waits for its
  second client, and on a network where no client asks nothing is lost by
  the wait. One new client alone is never served by the standby. A client
  that holds a lease and renews it by broadcast is a client the standby
  counts -- but only by its `secs` field (run 13): a client that always
  sends 0 is never counted.
- **What it does not cover** (runs 6 and 10, and the stranger's
  certificate): in Kea's waiting state, which a member is in until it has
  reached its partner once, the client count is not applied; two members
  that start into a broken channel both go to partner-down after about
  12 s, and a primary whose partner's certificate fails the handshake goes
  there after about 8 s. A split brain follows, until the channel is back
  (run 10): where the network is split between the members, one address
  handed to two clients; once they meet, the clash lasts until the client
  that lost its lease asks again, up to six hours in service. Gating the
  failover on which member holds the VRRP addresses, a second way of
  telling the partner gone (Q-378, roadmap M5.5), removes the case where
  the channel alone is broken; a true split of the network between the
  two routers splits VRRP too, and both become its master.
- **Without a certificate** (runs 8 and 9): systemd starts a unit whose
  credential cannot be loaded where an empty default is set, and the
  member's own start serves the pool from the primary alone.
- **Within the firewall** (run 11): the failover begins few connections --
  2 per member to reach hot standby, 6 and 7 in all through a storm and a
  restart -- but a member's Kea down makes its partner begin thirty a
  minute; the ceiling is set above that, and a third address never
  reaches the handshake (run 12 shows what Kea would let it say).
- `delayed-updates-limit` is left at Kea's default, 0: it governs the
  communication-recovery state of load balancing alone, which a hot standby
  pair never enters.
- **The clock.** Kea's HA ends in its terminated state where the members'
  clocks differ by more than 60 s (Kea's manual); not measured here, as
  NTS keeps each member's clock.

## Evidence for a rejected alternative: keepalived

Kept as evidence for the alternative decision 0128 did not take, not as
what atomos runs. Before the coordinator's decision of 2026-12-20, the
branch held the pair's virtual addresses with Debian 13's keepalived 2.3.3
(unicast VRRP 3 to the partner, one synchronisation group, both members
`BACKUP` and `nopreempt`, priorities 200 and 100, one advertisement a
second). Its oracle ran both members' keepalived in network namespaces on
one wire, from the same pinned packages:

- the address moved to the member left **0.6 s** after a clean stop of the
  other (which sends a priority-0 advertisement as it goes), and **2.7 s to
  2.9 s** after the other was cut off without a word -- under RFC 9568's
  3.6 s for priority 100, since the interval runs from the last
  advertisement heard, up to a second before the cut;
- `keepalived -t` refused a keyword the module wrote, `use_pid_dir`, which
  keepalived 2.3.3 does not know: what the tool that reads a file says
  about it (CONTRIBUTING §7) found what no review had.

keepalived was not taken: the owner's own VRRP engine (roadmap M21.11)
replaces it, and its package pulls `libsnmp` and `libperl5.40` into a
router's image, against the rule that no Perl is in a finished image.

## Conclusion

The build writes `heartbeat-delay` 2,000, `max-response-delay` 10,000,
`max-ack-delay` 30,000 and `max-unacked-clients` 1
(`atomos_modules::kea::{HEARTBEAT, UNANSWERED, UNACKNOWLEDGED,
UNANSWERED_CLIENTS}`). A dead primary is replaced for DHCP in 35 s to 38 s
once two clients ask; a lost channel between two living members leaves the
primary the one server, its clients waiting 11 s to 12 s once. Since round
two it also writes four HA client and four listener threads
(`kea::FAILOVER_THREADS`), and the firewall admits the partner's failover at
120 new connections a minute with a burst of 30 (`firewall::FAILOVER_RATE`).
Two members started apart serve one pool twice, and the pair is refused
where it would be built until VRRP gates the failover (roadmap M5.5);
after a split the clash of one address can last six hours, with no ping
check in Debian's Kea to find it. Re-measure when Kea's version changes,
when a timing, a thread count or the ceiling changes, and when the second
way of detection is built.
