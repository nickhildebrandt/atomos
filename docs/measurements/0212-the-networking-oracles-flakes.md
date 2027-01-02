# 0212 -- The networking oracles' flakes: what each waited for

**Date:** 2026-12-23
**Question:** Six oracle tests of atomos-modules' networking -- the lease
name's breaker, the two SYN-proxy tests, the two router-pair tests and the
reputation test -- failed 35 times in 2 to 9 lanes each over 2026-12-21/22,
in lanes that did not touch them (archreview-r11 R11-9), and three more
failed beside them: atomos-notifications' `sigterm_right_after_a_burst_leaves_every_notification_on_disk`,
the coverage of atomos-scand's `src/service.rs`, and atomos-dyndns'
`namespace_changes_within_a_minute_are_kept_once_when_it_is_over`. What did each wait
for that it did not see, and does a wait for that event make each pass in
every run, at the build machines' own load?
**Answer:** **Every cause was read from the failing runs' captures, or from
a capture made for it; none was the load itself, and none is mended by a
retry or a wider bound.** Three are fixed pauses standing for an event
(a namespace made, a server listening, a daemon ended); one is a probe of
the SYN proxy that could be sent when the flood had paused; one is a bus
taken for ready by its socket's file; one is a coverage line reached by
the scheduler's choice; one waited out a real minute of the service's. The two pair tests were mended already, by
9f622d68c (the namespace wait), before this round: all eight of their
captures are on trees without it.

**Not reproducible:** the captures of §1, the logs of the lanes' gate runs on
the build machines of 2026-12-21 to 2026-12-23, were kept outside the
repository and are not in it; the counts are as read from them.

All runs are on the Azure build VMs (Standard_D64ads_v7 and D64alds_v7, 64
vCPU, AMD EPYC 9V45, Debian 13's kernel), beside the other lanes' gates,
with no load added for a count.

## 1. The captures

`grep -l -- '---- <test> stdout ----'` over those runs' logs, each log's
tree read from its `revision.py:` line, and each tree asked whether it holds
the namespace wait (`namespaced_own` in `tests/common/oracle.rs`) and the
flake hunt's flood probe (measurement 0154, `flake hunt` in `packets.py`):

| test | failing runs | on trees without the fix named | signature |
| --- | --- | --- | --- |
| networks: the lease name's breaker | 24 logs | -- | `mail-broken=` empty, `wpad-broken=` given; every time the same |
| filtering: window scale without timestamps | 7 | 1 without 0154's probe | `flooded options: timestamps 0 sack 1 wscale 1` (6); `RTNETLINK answers: File exists` (1) |
| filtering: a flood of forged SYNs | 4 | 3 without 0154's probe | `flooded synack: ... window 65160` (2), `connected: 9 of 10` (1); `File exists` (1) |
| reputation: a listed address dropped | 6 | -- | `listed connected: 0 of 1` and `unlisted connected: 0 of 1` together (5); `Cannot find device "wire0"` (1) |
| pair: the failover's ceiling | 4 | 4 without the namespace wait | `Cannot find device "lan"` / `"eth0"` |
| pair: started apart | 4 | 4 without the namespace wait | as above |
| notifications: SIGTERM after a burst | 3 | -- | `the bus at unix:path=.../bus could not be connected to: Connection refused (os error 111)` |
| dyndns: changes within a minute | 1 (localupdate, stage 2, 2026-12-23 00:08) | -- | the program said and the provider was asked all that was asserted; the script's `timeout 120` ended it, 160.25 s for the test |

## 2. The lease name's breaker: a Kea that outlived its sandbox

The test breaks the claim that a client is named under its network's
subdomain: the breaker edits Kea's subnet file and restarts Kea's unit,
which the test's `systemctl` stands in for. Then a client leases with
busybox's `udhcpc -t 5 -T 1` -- five discovers a second apart -- and asks
the router for the name.

- **Timed** (atomos-build, the networks oracle group, four copies at
  once, the stand-in instrumented to log each restart and each lease):
  of 56 leases right after a restart, **12 came in 0.25 to 0.34 s and 44 in
  4.54 to 4.86 s**. Nothing between: two states, not load. The client gives
  up at 5 s; `mail-broken=` empty is that client giving up, its `&&` list
  then asking at once.
- **Kea's own log** of the restarts (atomos-build, the test alone):

  ```
  23:04:16.288 DHCP4_STARTING Kea DHCPv4 server version 2.6.3 (stable) starting
  23:04:16.292 DHCPSRV_OPEN_SOCKET_FAIL failed to open socket: Failed to open socket on interface lan,
               reason: failed to bind fallback socket to address 192.168.10.1, port 67, reason: Address already in use
  23:04:16.292 DHCPSRV_NO_SOCKETS_OPEN no interface configured to listen to DHCP traffic
  23:04:16.294 DHCP4_STARTED Kea DHCPv4 server version 2.6.3 started
  ```

  and its sockets opened only at the next try, `service-sockets-retry-wait-time`
  (5000 ms) later, which the configuration sets for an interface that
  appears late.
- **Cause:** the stand-in killed the process it had started, which is
  bubblewrap (`atomos_testkit::oracle::confined`, `--die-with-parent`).
  Bubblewrap ended at once; Kea, its child, ended only when the kernel
  delivered the parent-death signal, and still held port 67 when the next
  Kea bound it. systemd stops a unit's processes and waits for them before
  it starts the unit again, so the machine never meets this.
- **Fix:** the stand-in stops Kea itself (bubblewrap's one child,
  `/proc/<bwrap>/task/<bwrap>/children`) and waits for bubblewrap, which
  ends with it; a Kea started is one whose socket at 192.168.10.1:67 the
  namespace's `/proc/net/udp` lists. Unbound's restart in the sibling test
  (`unbound-control stop`, then a 0.5 s pause) and the naming service's
  stop (a 0.2 s pause) wait for their processes the same way, and that
  test's naming service starts again once Kea's file says the lease
  released, not a second after the release: under load the service could
  have read the release as it came, which the claim "taken back though the
  service was not running" does not ask. The breaker
  keeps Kea's and the naming service's logs for its failure message.

## 3. The SYN proxy's probe: under the flood by the flood's own clock

The proxy answers a SYN for the public port once SYNs come faster than the
port's threshold, an nftables `limit` of 68 a second with its default burst
of 5: a token bucket. A token comes every 14.7 ms; a SYN that finds one is
the listener's, as below the threshold.

- `a_client_without_timestamps_keeps_its_window_scale_until_a_flood_comes`
  connected from a process of its own once the flood had said it was under
  way: on a loaded machine the flood was off its processor for longer than
  14.7 ms around that moment, and the listener answered (6 captures). The
  flake hunt (measurement 0154) had moved the other test's probe into the
  flood for this reason, which narrowed the window and left it.
- **Fix:** the flood sends every probe -- a raw SYN, a connection the
  kernel makes, and `a_flood_opens_no_way_to_an_address_of_another_network`'s
  connection to the router's address on `private`, which had not failed in
  a capture but met the same window -- and a probe is under the flood only
  where it can be nothing else: the probe and the burst + 1 SYNs before it sent within one
  token's time, 1 / rate, timed by the flood. Over that span the bucket
  gained less than one token and the SYNs took every one it held, so none
  is left for the probe. A probe the scheduler stopped is not under the
  flood and is sent again once the flood is. The answer itself never
  decides anything: the proxy's or the listener's, it is said as it is, so
  that a ruleset whose proxy does not answer fails (a retry until the proxy
  answered, the first version of this fix, would have proved only "one
  probe of twenty met the proxy": the self-review's M1).
  **Amended 2026-12-24** ([measurement
  0354](0354-the-syn-proxy-s-probe-judged-by-the-tracker.md)): the flood's
  clock was not enough. The router judges each SYN when it takes it in,
  after the wire's softirq, and a probe the flood timed under its burst
  still found a token (four gates on 2026-12-24; in every run of 0354's
  loops whose probe the listener answered, the tracker had taken the
  probe's SYN). The probe is now judged by what the router's tracker did
  with its SYN, and no longer by the flood's clock.
- **The table's bound.** "Fewer than 1,000 entries for 30,000 SYNs" held
  for a flood of under about 14 s. The flood now says how long it lasted,
  and the test holds the tracker to rate x seconds + burst + the client's
  own connections and probes.

## 4. The behaviour oracle's pauses

`tests/fixtures/filtering/behaviour.sh`, which the filtering and reputation
tests run:

- It moved cards into namespaces 0.5 s after starting their holders: the
  holder had not unshared yet, the card landed in the router's own
  namespace, and every test of the run failed at once with `RTNETLINK
  answers: File exists` (openssladopt's run of 2026-12-22 09:45, ten
  tests). The script now makes them with the oracles' `namespaced`
  (9f622d68c), which `behaviour()` defines for it.
- It started each listener and paused 0.3 s: a listener not yet bound
  refused the client, `listed connected: 0 of 1` and `unlisted connected:
  0 of 1` in the same run (5 captures). `listen.py` and `packets.py`'s
  `await` and `hold` now say when they listen or hold, and the script waits
  for that; the idle connections' counts are waited for until the router
  counted both packets of each.

## 5. The notifications bus

The test's own `Bus` took `dbus-daemon` for ready once its socket's file
existed, which `bind(2)` makes before `listen(2)`: refused under load, the
race measurement 0170 found in atomos-keyring. QA's line G mends it by
construction (ea4b69939, every D-Bus test on its own private bus): the test
kit binds and listens on the socket itself and hands it to the broker, so
there is no moment the socket refuses. This block, rebased onto line G,
keeps that mend and drops its own (the test kit's bus of the time, ready
once the daemon said its address).

## 6. The coverage lines

- **atomos-scand `src/service.rs`**, the arm `Some(Stopped::Cancelled) =>
  Refusal::Cancelled` of `streamed`: `an_app_that_closes_a_page_ends_the_scan_and_the_job`
  closed the page's pipe while the service was writing it. Closed between
  the service's `poll(2)` and its `write(2)`, the write failed with `EPIPE`
  and another arm answered the same `Cancelled`. The test now closes the
  pipe once it is full -- no `POLLOUT` to a writing end of the same pipe,
  the condition the service's own poll waits on -- so the service is in
  that poll and wakes with `POLLERR`, the arm the line is. *(Since
  2026-12-23 the arm is gone: roadmap M0.261 tells a closed page in one
  place, the sink's error, and the test no longer fills the pipe first.)*
- **atomos-secret-service `src/unlock.rs`**, the key file's `AlreadyExists`
  arm: mended by standardstests' 8d40c67d2
  (`a_start_that_links_second_takes_the_first_start_s_key`), which has not
  landed; not built twice here.

## 7. The dyndns minute

`namespace_changes_within_a_minute_are_kept_once_when_it_is_over` ran the
program in a network of its own and waited for the record to be kept a
minute after the last update -- the service's own minute, `SPACING`, what a
record lives -- and asserted 59 s <= that time < 65 s.

- **The capture** (localupdate's stage 2 of 2026-12-23): the program said
  every line the claim asks, `office.example.com is 192.0.2.44` the last,
  and the provider was asked for exactly the two updates. The run ended
  with a failed status and nothing on standard error -- `timeout`'s, as
  nothing else in the script ends without saying so -- and the test took
  160.25 s. The script wrote no times, so where the 120 s went is not in the
  capture; what is: the minute itself took 59 s or more of them.
- **The runs that passed:** 642 in the recorded gates' logs, a median of
  62.1 s, 64.7 s at the 90th percentile, 69.9 s the longest. Every run
  waited a real minute and spent half its bound on it, leaving the rest to
  Python's start, a TLS handshake, a flood of 6,000 address changes and the
  final update, on a machine running a gate's other stages beside it.
- **Fix:** the loop (`serve` in `src/main.rs`) is timed by a clock it is
  handed: the machine's monotonic clock in the service, and in the test a
  clock of the test's own that stands still until the test moves it. The
  test is now one of the program's unit tests, which reach the loop: it
  runs itself again inside the namespace, and waits only on what the loop
  and the provider say -- the update, the address the loop holds back
  "60 seconds from now" (exact, as the clock stood still), the last address
  learned after the flood. Before the last change it sets the clock 2 s
  short of the spacing's end; once the loop has said it learned the last
  address, it sets the clock running from there and announces nothing, and
  asserts the update came no sooner than 2 s later: only the loop's own
  wait ending can make it, which is what the old 65 s bound stood for. A
  first version jumped the clock to the end instead, and the independent
  review saw why that proved less: a change landing after the loop read
  the kernel's announcements and before it looked at the addresses leaves
  an announcement unread, the next wait returns at once, and that look,
  after the jump, makes the update. A breaker proved it -- the loop made to
  wait ten minutes whatever falls due, with a pause where the change lands
  between the read and the look -- which that version passed 5 times of 5,
  the update 0.6 s after the last address was learned; the running clock
  fails it. The minute is the product's own, not a test's shorter one:
  the service's pace is asserted on its own
  (`the_pace_is_a_minute_between_updates_and_ten_between_looks`), and the
  wait's length (`Record::patience`) in the record's unit tests. A loop
  that ends is said in the test's log rather than waited for. The
  integration test keeps the program's own run -- its settings in
  `/etc/atomos/dyndns`, its secret from systemd's credentials, the
  provider's certificate trusted -- until the first update. Measurement
  0170's table had asked for the 65 s to go.
- **The loop covered.** `serve` runs in two unit tests of its first look
  (`a_loop_on_an_interface_not_there_says_it_has_no_address_yet`,
  `a_loop_whose_address_cannot_be_asked_says_so_and_keeps_the_record`), so
  the coverage stage reaches it without the namespace: `src/main.rs`'s
  uncovered lines went from 116 to 69 on `ci/coverage-gaps.tsv`, and
  `src/address.rs`'s from 8 to 7 (an interface the network does not have).
- **A defect the extraction showed** (the self-review): a time to keep the
  record at that had passed with nothing kept -- the address back to the
  record's within the spacing -- stayed the loop's wait, zero: a look every
  second at an interface, and `address_from` asked without a pause. A past
  time now waits for the next look
  (`an_address_back_to_the_record_s_within_the_spacing_leaves_no_wait_behind`).

## 8. Counts

Each target's oracle group (or the named tests), 30 rounds in a row on one
build VM (64 vCPU), at that VM's load from the other lanes' work (the
command lines below). The atomos-modules targets ran on the tree before its
move onto QA's line G, whose changes to them were only the test kit's
`run::command` in place of `Command::new`; atomos-scand and atomos-dyndns
on the moved tree.

| target | VM | rounds | failed | the VM's load before each round (1 min): range, median | a round took |
| --- | --- | --- | --- | --- | --- |
| atomos-modules networks (its 9 oracles) | atomos-build5 | 30 | 0 | 34 to 183, 99 | 37 to 38 s |
| atomos-modules filtering (its 11 oracles) | atomos-build | 30 | 0 | 18 to 115, 75 | 14 to 15 s |
| atomos-modules reputation (its 2 oracles) | atomos-build | 30 | 0 | 4 to 105, 46 | 22 to 24 s |
| atomos-modules pair (the two tests) | atomos-build | 30 | 0 | 28 to 321, 91 | 20 to 26 s |
| atomos-scand service | atomos-build3 | 30 | 0 | 115 to 138, 122 | under 2 s |
| atomos-dyndns, the loop's namespace test (`--bin atomos-dyndns`) | atomos-build3 | 30 | 0 | 132 to 183, 168 | 2.39 to 2.49 s to the last update, the 2 s the loop waits by itself among them |
| atomos-dyndns announced (the program's start) | atomos-build3 | 30 | 0 | 146 to 166, 156 | under 8 s |

After the independent review's round -- the dyndns test's running clock,
the filtering burst read from the ruleset, the networks release wait --
on QA's line I, atomos-build: the dyndns namespace test 30 of 30 at loads
81 to 116 (2.33 to 2.54 s to the last update), networks 30 of 30 at 9 to
110, filtering 30 of 30 at 23 to 102.

A first filtering loop failed all 30 rounds with `THRESHOLD: parameter not
set or null`: the VM's test binary was one cargo had built from an earlier
sync of the sources, whose times were older than that build, so it did not
build it again -- the old test against the new script. The counts above are
from binaries built after every changed file was touched.

Before the fix, the networks group passed 13 of 13 rounds alone at loads
17 to 120, and 28 of 28 runs as four copies at once over 7 rounds: the
breaker's 4.5 to 4.9 s leaves 0.1 to 0.5 s to the client's 5 s, which the
stage's other work beside it took now and then.

The loop, run on the build machine from the block's tree, once per target:

```sh
laid=$(cargo xtask oracles lay)
binary=$(cargo test -p <crate> --test <target> --no-run --message-format=json \
    | python3 -I -c '<the executable of the target named>')
for round in $(seq 1 30); do
    cut -d' ' -f1-3 /proc/loadavg
    ATOMOS_ORACLES=$laid timeout 900 "$binary" --ignored [<test>...] || echo FAIL
done
```

with `--bin atomos-dyndns` for the program's own test, `--ignored` for
every target but atomos-scand's, and
`the_failover_lives_within_the_firewall_s_ceiling_on_its_port
a_pair_started_apart_serves_twice_and_comes_back_to_one_server_once_it_meets`
named for `pair`. The timings of §2 came from the same loop with four
copies of the binary started at once, `--nocapture`, and the breaker's
script writing the time of each restart and lease.

## 9. What is left

- `atomos_testkit::oracle::confined` says a script that stops the daemon
  by the process it started stops the daemon. True, but not at once: a
  script that starts the daemon again on what it held must stop the
  daemon itself, as §2 does.
