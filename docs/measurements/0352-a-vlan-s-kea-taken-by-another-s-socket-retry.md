# 0352 -- A VLAN's Kea taken by another network's socket retry

**Date:** 2026-12-24
**Question:** On the gateway, once the Kea of `voice` (a VLAN on
`private`'s card) stops, `voice`'s Kea fails "failed to bind fallback
socket to address 10.30.0.1, port 67" until a later claim starts both Keas
again (classtestcost, question 2). What holds the port, why, and does each
Kea opening its sockets once, as it starts (keavlan), end it -- and what
does the gateway's inside round gain?
**Answer:** **The Kea of `private` holds it: Kea 2.6.3, trying its sockets
again, opens every interface made since it started as its own.** Shown
deterministically with Kea 2.6.3 itself in a namespace, and in four of five
gateway boots of develop; with each Kea opening its sockets once, no Kea
holds another's port in any run, and `ingress:dhcp_held_back/voice` is
answered in 5.3 to 5.6 s (two boots) instead of 87 to 98 s. **The round itself ends no
earlier in the prober's test:** it is bound by `updates:floor` and the
memory claims, which wait to about 104 s and 124 s of the boot whatever
`voice` does.

All runs on the Azure build VMs (Standard_D64ads_v7 and D64alds_v7, 64
vCPU), beside the other lanes' gates, on develop 247899385a and on the
keavlan tree above it.

## 1. The cause, read in Kea's source

Kea 2.6.3 (Debian's `isc-kea` 2.6.3-1+deb13u1), `src/lib/dhcpsrv/cfg_iface.cc`:
`CfgIface::openSockets` marks every interface inactive but the ones the
configuration names (`setState`) once, at configuration; each retry,
`openSocketsWithRetry` -> `openSocketsForFamily`, first calls
`IfaceMgr::detectIfaces(true)` (`iface_mgr_linux.cc`), which adds an
interface it has not seen as a new `Iface` -- whose `inactive4_` is `false`
by its constructor (`iface_mgr.cc`) -- and `openSockets4` opens every
interface not inactive. The retry runs for as long as any socket failed
(`service-sockets-max-retries`, which atomos set to 2^32-1 so that an
interface whose address came late was served). ISC moved the detection and
the `setState` together into the retry in 3.1.5 and 3.0.3 (its ChangeLog,
entry 2440: "kea-dhcp servers bind on other interfaces while retrying to
open sockets on configured interfaces", GitLab #3062, #3134); Debian 13
ships 2.6.3.

On the gateway, `private`'s Kea starts as `private` appears, before
NetworkManager gave it its address (6.4 s against 8.7 s in classtestcost's
capture), and so retries; `voice` is made at 7.8 s, inside that window, and
`private`'s Kea opens it at its next try -- failing while `voice`'s own Kea
holds the port, and so retrying for good. Once `voice`'s Kea stops, the
next try of `private`'s takes `voice`'s fallback socket and packet socket;
`voice`'s Kea, started again, fails on the port, and `voice` is served by
nobody (`private`'s Kea has no subnet for it) until both are started again.

## 2. Shown with Kea itself

`atomos-modules` `each_network_s_kea_holds_its_own_interface_s_port_and_no_other_s`
(ignored oracle, `ci/oracles.tsv`): Kea 2.6.3 from the pinned packages, on
what the build writes for a router of `lan` and `guests`, in a network
namespace of its own; who holds a port is `ss -lunp`'s process. On
atomos-build, with the oracles laid out (`cargo xtask oracles lay`):

| Step | develop's configuration | keavlan's |
| --- | --- | --- |
| `lan`'s Kea started, `lan` without its address | ran on (`unaddressed=ran-on`) | ended, failing (`unaddressed=ended-failing`) |
| `guests` made with its address, then `lan` given its own; `lan`'s Kea (started again where it ended) | holds `lan`'s port | holds `lan`'s port |
| six seconds later, `guests`' port | held by `lan`'s Kea (`made-after=lan`) | held by nobody |
| `guests`' Kea started | the port stays `lan`'s Kea's (`guests=lan`) | holds it |
| `guests`' Kea stopped, six seconds | `lan`'s (`stopped=lan`) | nobody |
| `guests`' Kea started again | -- (the run's 120 s were up) | holds it |

develop's configuration: the test failed after 120.1 s on its first
difference; keavlan's: passed in 12.6 s.

## 3. On the gateway: `ingress:dhcp_held_back/voice`

The claim stops `voice`'s Kea (its unit held), releases it and waits up to a
minute for it to hold its socket again; on develop it waits until another
claim (`ingress:late_port/private`) starts both Keas again. Read from each
boot's serial console: when `voice`'s Kea first stopped, when the claim was
answered, how many times a Kea failed on 10.30.0.1:67, and the round's end
(`TESTD summary`).

| Run | Tree | `voice`'s Kea stopped | held back answered | span | fallback failures | round's end |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| classtestcost m1, answers test | develop | 29.8 s | 117.1 s | 87.4 s | 16 | 117.2 s |
| classtestcost m1, threat test | develop | 125.5 s | 223.1 s | 97.5 s | 35 | 270.8 s |
| classtestcost m2, answers test | develop | 31.6 s | 127.3 s | 95.7 s | 16 | 127.4 s |
| classtestcost m2, its breaking boot | develop | 28.2 s | 32.2 s | 4.0 s | 4 | 76.3 s |
| prober test, atomos-build18 | develop | 32.2 s | 123.8 s | 91.6 s | 16 | 124.0 s |
| prober test, atomos-build15 | keavlan (first form) | 39.0 s | 44.6 s | 5.6 s | 0 | 125.4 s |
| prober test, atomos-build21 | keavlan | 41.1 s | 46.4 s | 5.3 s | 0 | 119.3 s |

keavlan's first form already opened each Kea's sockets once; its unit's
recovery still waited up to a minute (§ 4), and its new claim neither waited
for the Keas to settle before the stop nor asked for `voice`'s Kea back in
a new start. The last row is the staged tree.

The breaking boot of m2 lost the race (`private`'s Kea had opened `voice`
before `voice`'s own Kea started, and was started again by a breaker before
the hold): four of five develop boots lost it. The `took=` the daemon
prints for the claim (4.0 to 4.7 s) counts its own work, not its waits.

**What the round gains.** In the prober's test the claims after the hold
ran 43 s earlier (`ingress:late_port/private` at 54.6 s against 97.6 s),
and then `updates:floor` waited 44.9 s, to 103.7 s, where on develop it was
asked at 100.0 s and took 0.16 s; the memory claims end at 118 to 124 s in
both (119.1 s on the staged tree, `ingress:late_port/private` at 56.3 s,
`updates:floor` at 95.2 s after 35.0 s). So that test's round ends at about
the same time (124.0 s; 125.4 s and 119.3 s): its
end is bound by those claims, which wait for the boot's own clock, not by
`voice`. classtestcost's "about 60 s a boot" is the hold's span, which on
these boots runs beside them; the round gains it only where nothing later
waits longer.

**What the new claim costs.** `ingress:dhcp_restarted/voice` took 7.2 s
in the first form and 8.3 s in the form that makes its own state (§6: six
seconds stopped, the port beside held 7.2 s, both Keas started again),
once a machine; it runs beside the same waits.

## 4. What changed with it

- Each Kea's sockets opened once, as it starts, all or it ends:
  `"service-sockets-require-all": true, "service-sockets-max-retries": 0`.
  In the keavlan boot `private`'s Kea, started before its address, said
  `DHCP4_OPEN_SOCKETS_FAILED`, ended (status 1, 2.0 s later as Kea shut
  down) and was started again by its unit 0.8 s after that, then held its
  port; on the staged tree it ended at 13.7 s and its unit's restart came
  at 16.5 s.
- The unit's recovery waits 1 s, then up to 5 s (it waited up to a minute):
  a network whose address or carrier comes late is served within five
  seconds of it, as Kea's own retry served it, and inside the minute the
  boot's assessment gives a network's Kea.
- **A departure, accepted as the interim** (the coordinator, 2026-12-24,
  at the review of keavlan): the unit's restart stands in for the
  address's arrival, a wait by retry where an event exists, as Kea's own
  retry was -- the polling moved from Kea to systemd, the defect gone with
  Kea's retry. A network whose address comes late is served up to about
  five seconds, and Kea's shutdown, after it. The roadmap's change of
  2026-12-20 on M5.4 asks for the event. **What ends it:**
  `wait-online@<network>` (roadmap M21.20) starting Kea on the address's
  event, or atomos's own DHCPv4 server (brief 47-dhcpserver, item 6)
  started on it; with either, `KEA_SOCKETS`, the unit's five-second
  recovery and its reason go.

## 5. The claim `ingress:dhcp_restarted/voice` asked of a broken gateway

The review of keavlan asked for the claim shown failing on a VM. The
prober test's gateway was booted twice on atomos-build15 and -build18,
2026-12-24 ~20:00:

- **With develop's Kea configuration** (kea.rs as on develop, the rest
  keavlan's): the claim was answered `ok` at 124.5 s. The serial console
  shows why. `private`'s Kea, trying its sockets since its start, held
  `voice` from 29.6 s, when `ingress:dhcp_held_back/voice` stopped
  `voice`'s Kea. Every asking of the claim before 93.6 s stopped nothing
  (the units' timeline shows no stop of `voice`'s Kea between 33.5 s and
  93.6 s), as its check refuses before a stop where a Kea holds another's
  interface; testd prints no failing answer it asks again, so these are
  read from the units, not from the claim. At 93.6 s
  `ingress:late_port/private` stopped and started both Keas. Started again with their addresses there,
  neither Kea tries its sockets again, and the defect is gone from the
  machine; asked again, as testd asks a failing claim of what the machine
  does until it holds, the claim held at 124.5 s. **The claim's verdict
  did not go red**: within one boot of the test another claim mends the
  state it is to find.
- **With its breaker** (the breaker's command run before the stop):
  `TESTD failed ingress:dhcp_restarted/voice ... before the Kea of voice
  is stopped: the Kea of private holds a packet socket on the interface of
  index 5, which is not its network's`, and, as nothing mended it,
  `ingress:late_port/private` and `ingress:vlan_remade/voice` failed with
  `voice`'s Kea unable to run. The test exited 101.

So the claim sees the symptom where it stands at its asking, but on
develop's configuration nothing makes it stand at the claim's last
asking. A claim that goes red there makes its own precondition: a Kea
trying its sockets while the interface is made anew. The serial consoles
are kept with the lane's evidence (keavlan-evidence/fix1).

## 6. The claim that makes its own state, asked three times

So the claim was rebuilt (the coordinator's form A, 2026-12-24): it makes
the state itself and puts it back, whether it held or not. It stops
`private`'s Kea and holds its DHCP port; takes `voice` down; starts
`private`'s Kea and waits for its journal to say `DHCPSRV_OPEN_SOCKET_FAIL`
-- it has looked for its interfaces without `voice`; brings `voice` up
again, an interface made after that look; stops `voice`'s Kea and watches
for six seconds. Its first form made the VLAN again in one step and stayed
green on develop's configuration: whether Kea 2.6.3's retry takes an
interface of a name it knows from before turns on whether the interface
was gone when the Kea looked, a race the second step settles. The prober
test's gateway, booted on the final tree, 2026-12-24 ~22:00:

- **On keavlan's tree** (atomos-build18): `TESTD ok
  ingress:dhcp_restarted/voice` at 103.0 s, at its first asking
  (`took=8279`). `private`'s Kea stopped and its port held at 94.6 s,
  `voice` down at 94.6 s; `private`'s Kea started at 94.8 s and said
  `DHCPSRV_OPEN_SOCKET_FAIL` at 95.1 s and ended, its unit starting it
  again at 96.0 s and 98.5 s, each time failing the same way; `voice` up at
  95.3 s, its Kea started at 95.4 s and stopped at 95.7 s; no Kea held a
  socket on `voice` for six seconds; both put back from 101.7 s. The port
  was held 7.2 s, `private` without DHCP about eight seconds. The test
  passed. (`ingress:dhcp_held_back/voice` was answered at 94.4 s in this
  boot because the whole boot was late -- Kea's first start at 69.6 s --
  the hold itself running from 89.7 s to 94.0 s.)
- **With develop's Kea configuration** (kea.rs as on develop, atomos-build3):
  red. Asked nine times from 126.0 s to 179.5 s, about every 6.7 s, the
  claim failed each time in the same way: `private`'s Kea, retrying its
  sockets every five seconds, opened `voice` at its next try after
  `voice`'s Kea stopped (at 132.7 s `voice` down, at 133.2 s its Kea
  stopped, at 137.9 s the failing answer and both put back).
  `TESTD failed ingress:dhcp_restarted/voice ... the Kea of private holds
  a packet socket on voice while the Kea of voice is stopped: it takes the
  interface as its own`, at 185.1 s; the test exited 101 with this claim
  alone false.
- **With its breaker** (the breaker's command run before the stop of
  `private`'s Kea, atomos-build13): red. The first asking, at 31.2 s,
  made nothing it expected: `private`'s Kea, configured for `voice` while
  `voice` was down, refused its configuration ("interface 'voice' doesn't
  exist in the system", `DHCP4_CONFIG_LOAD_FAIL`) at each start and never
  tried its sockets, so after twenty seconds the claim failed and put both
  back (51.5 s); every later asking found `private`'s Kea, started beside
  `voice`'s with `voice` there, holding a packet socket on `voice` before
  it made anything: `TESTD failed ingress:dhcp_restarted/voice ... before
  the Kea of private is kept trying: the Kea of private holds a packet
  socket on the interface of index 11, which is not its network's`, at
  143.2 s. Index 11 is `voice`, unnamed because no Kea of `voice` ran:
  from 105.0 s to the boot's end `voice`'s own Kea failed "failed to bind
  fallback socket to address 10.30.0.1, port 67 ... Address already in
  use" 93 times, `private`'s Kea holding the port -- classtestcost's
  symptom, made by the breaker. The test exited 101 with this claim alone
  false.

The serial consoles are kept with the lane's evidence
(keavlan-evidence/fix2).
