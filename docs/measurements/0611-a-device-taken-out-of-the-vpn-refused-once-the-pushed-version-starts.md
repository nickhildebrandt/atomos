# 0611 -- A device taken out of the VPN, refused once the pushed version starts

**Date:** 2027-01-01
**Question:** How long after the version a running router was pushed
starts -- the version built after `atomos vpn remove` took a device out
of its VPN -- is the device's first handshake refused, while the device
left in joins again? And what does a ping kept running over the removed
device's open tunnel meet across it (roadmap M18.69; wireguardpeers'
review, finding 5 (b))?
**Answer:** The access answered the device left in 7.3 to 10.6 s after
the version's start, in six starts of three runs, and from then on at
the latest the removed device is refused: its handshake, asked after
that, was answered by nothing within the prober's 10 s each time. Its
open tunnel carried nothing after the start -- in the third run though
awaited 30 s past the device left in joining, where the version that
kept its key had answered its echoes again by the time the device left
in joined, 10.4 s after the start. The time is
said with no bound, as asked: where the refusal begins within it is
known to about 5 s, WireGuard's wait before it sends an unanswered
initiation again (below).

## Input

The QEMU scenario
`vpn_removed::a_device_taken_out_of_the_vpn_is_refused_once_the_router_runs_the_next_version`
(`crates/atomos-cli/tests/qemu/vpn_removed.rs`):

- the router: the flipped fixture as the router of a VPN's access, the
  slots form `ACCESS` (`crates/atomos-cli/tests/acceptance/slotted.rs`,
  `fixtures::flipped_access`): on `lan`, where its receiver answers, and
  on `external`, exposed, where the access `vpn` (10.99.0.0/24) is
  reached; its vault opened by its hypervisor, holding the access's key
  and each device's preshared key; two devices, `sensor-hall` and
  `sensor-yard`, each let in by the test world's pair for it;
- the prober: atomos-testd standing as the world the router reaches the
  internet on, holding each device's configuration as the project let it
  in -- its private half, the router's public half, the port, its
  preshared key -- and joining as each at its start;
- the chain: version 1 running; version 2, whose project kept both
  devices, pushed by `atomos publish` (the breaker's round); then
  `atomos vpn remove sensor-hall --network vpn` on the project, version 3
  built from it and pushed the same way (the measured round).

In each round a ping runs over `sensor-hall`'s open tunnel from before
the push (the prober's `flow`, one echo a second, docs/boot/testd.md);
once `atomos-init` says the version started, `sensor-yard`'s handshake is
asked until it is made, each ask a handshake of its own with 10 s to be
answered; then the ping is stopped and read (`flowed`), and
`sensor-hall`'s handshake is asked once. In the third run, before the
ping is stopped, an answer to one of its echoes sent after the start is
awaited (`awaited`): in the kept round for 5 minutes at most, in the
taken-out round for 30 s. The prober hands on each answer as the ping
says it and says the first one awaited once it is asked, after
`sensor-yard` joined: an answer it had already is said then, so the
test knows when an echo came back only to within the span from its
sending to that moment.

The tree: feat/removedpeer on dddff306ab7 (wireguardpeers' lay,
refs/qa/foldtrainb79-wireguardpeers-dddff306a), with the block's staged
change.

## Hardware

Two QEMU/KVM guests of a build machine of 64 cores, atomos-build13 for
the first two runs and atomos-build19 for the third: the router with the
memory `atomos test` gives an image, the prober with its own. The host's
load per core was 0.99, 3.05 and 3.42 at the start of the three runs.

## Command lines

`cargo test -p atomos-cli --features qemu --test qemu -- vpn_removed::
--nocapture`, through `vm-qemu.sh`. The test prints each round's record
(`Across`) and, for the measured round, one line; the second run's:

```
vpn/sensor-hall taken out: the version 20270101t1832z started; sensor-yard joined again 10.4 s after, asked from 10.3 s; sensor-hall's first refused handshake sent 10.4 s after it started; of 47 echoes over its open tunnel, 29 answered before the start and none after
```

and the third's, which says the same of the time it awaited the echoes:

```
vpn/sensor-hall taken out: the version 20270101t2143z started; sensor-yard joined again 10.6 s after, asked from 10.3 s; sensor-hall's first refused handshake sent 40.6 s after it started; of 62 echoes over its open tunnel, 13 answered before the start and none after, awaited 30.0 s once sensor-yard joined -- where the version that kept its key answered them again 0.0 s after sensor-yard joined it
```

(The third run's line called the handshake asked after the awaited time
the first refused, and the moment the prober said the kept round's
answer the moment it came back; the test says them since as what they
are: refused from when `sensor-yard` joined at the latest, and the echo
answered between its sending and the prober's word.)

## Results

Seconds after the version's start, as the test's clock saw `atomos-init`
say it:

| Run | Round | `sensor-yard` asked from | answered | `sensor-hall` asked | `sensor-hall` | Echoes sent | answered before | answered after |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | kept (version 2) | 0.0 | 7.3 | 7.3 | joined | 24 | 10 | none |
| 1 | taken out (version 3) | 10.3 | 10.4 | 10.4 | no handshake in 10 s | 27 | 11 | none |
| 2 | kept (version 2) | 0.0 | 10.3 | 10.3 | joined | 28 | 11 | 27 |
| 2 | taken out (version 3) | 10.3 | 10.4 | 10.4 | no handshake in 10 s | 47 | 29 | none |
| 3 | kept (version 2) | 10.3 | 10.4 | 10.4 | joined | 27 | 10 | 26, by 10.4 s |
| 3 | taken out (version 3) | 10.3 | 10.6 | 40.6 | no handshake in 10 s | 62 | 13 | none in 30 s awaited |

In both taken-out rounds the first ask of `sensor-yard`, from 0.0 s, was
answered by nothing within its 10 s, and the second, from 10.3 s, in
about 0.1 s. The first run's test read the prober's answer of
`sensor-hall` by the start of its reason, which held the host's steal
first (180 ms); its claim held as the second run's and it stopped there,
its measurements whole. The second and third runs passed.

## Reading

The access answers once the router's WireGuard is up with the version's
peers, which happens after `atomos-init` says the version: 7.3 s and
10.3 s in the kept rounds, between the first ask's last initiation (at
about 5 s, its second) and 10.3 s in the taken-out rounds. From then on
the router holds no peer for `sensor-hall`'s key, so its first initiation
after that is refused: the one the prober's ask sent at 10.4 s is the
first the test knows to be refused rather than unheard. The client's own
initiations, sent while its ping went unanswered, reached the router
from the moment its network came up, some of them perhaps after the
access was up and before 10.4 s: the first refused handshake lies
between the access's start and 10.4 s, about 5 s wide.

No echo over the removed device's open tunnel was answered after the
version started, in the three runs; before it, 11, 29 and 13 were. A
restart ends every session, the kept device's too: its echoes came back
only once it made its own next handshake, at the flow's last echo in
the second run, not before the flow was stopped in the first, and in the
third, which awaited them, by the time `sensor-yard` joined, 10.4 s
after the start: the prober said the answer 0.03 s after it was asked,
having had it since some moment after the start that the test does not
know. The removed device's echoes, awaited 30 s after `sensor-yard`
joined, did not come back: its own
next handshakes, every 5 s while its data goes unanswered, were refused.
So its tunnel ended with the version and was not let back in at its next
handshake; whether a router that took a version without a restart would
cut it before that handshake is no question while every version
restarts the router.
