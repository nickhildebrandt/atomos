# 0176 -- DNS over TLS to the real Quad9, and a gate that never asks it

**Date:** 2026-12-22
**Question:** Does an atomos router whose way out is the real world --
QEMU's user network -- reach the real Quad9 over TLS (RFC 7858) under the
name the product pins, `dns.quad9.net`, from the host it runs on? And is
its acceptance test, once its way out is a wire to the prober standing as
the world, independent of anything outside that host?
**Answer:** **Yes, from the four hosts measured; and yes.** From
atomos-build3 (Azure, Sweden Central), atomos-build8 (Italy North),
atomos-build4 and atomos-build the router reached both of Quad9's addresses on
port 853, its certificate checked for `dns.quad9.net` against the trust
store the image ships, and resolved through them; `dns:validates` and
`dns:refuses_forgeries` failed as `IN_THE_REAL_WORLD` says they must,
since the real world signs no `a.root-servers.net` and forges no
`bogus.example`. Whether this holds depends on how Quad9 judges the address
the host goes out by: on 2026-12-21 Quad9 answered every query from
atomos-build7's (France Central) address with `REFUSED`, plain and over
TLS, and the router's acceptance test failed there alone. That test now
asks a world the test serves: no card of its three machines is on QEMU's
user network, and it passed on two build machines, every claim of the
router's held but the one about its bond's partner -- among them the two
the real world cannot hold. The real Quad9 is this measurement's alone,
an ignored test behind the `real-world` feature, which no gating stage
runs: stage 3's `measurements` stage runs it, records it and never fails
on it (CONTRIBUTING.md §10).

---

## Input and hardware

Develop at `f5c315f82` with this block's diff (roadmap M0.117), and then,
for the final runs, develop at `5c1f10b82` (the CI driver of decision
0200) with it, the release programs built on the build machine as a QEMU
test's are or by the stage itself. Azure Standard_D64ads_v7 Spot machines,
64 vCPUs, Debian 13, Linux 6.12.122; QEMU with KVM.

- **The measurement:** `cargo test --locked -p atomos-cli --features
  real-world --test qemu -- real_world::a_router_asks_the_real_quad9_over_tls
  --exact --ignored --nocapture`, run [as a QEMU test is
  run](README.md#running-a-records-commands), on atomos-build3 and
  atomos-build8 (`crates/atomos-cli/tests/qemu/real_world.rs`): the router
  of the `wired` project (`crates/atomos-cli/data/machines/wired`), built
  alone for a test, its way out on QEMU's user network, its two private
  cards on wires nobody connects to. `dns.upstream: [9.9.9.9,
  149.112.112.112]`, the name derived (`dns.quad9.net`, roadmap M3.55).
  Told that the claims `IN_THE_REAL_WORLD` names fail where it boots.
- **The gate:** `routed::a_router_serves_its_network_to_a_machine_on_it`,
  the same project's router and client and the prober as the router's
  world, on atomos-build8 (Italy North) and atomos-build3, chosen apart
  from the two machines kept for QA's landing gates.
- **The stage:** `cargo xtask ci --tier release measurements`, the release
  tier's `measurements` stage (CONTRIBUTING §10): on atomos-build4 with a
  first version that built the shipped programs alone, and on atomos-build
  with the final one, which builds them with the effect stage's command.
- **atomos-build4 and GTK:** run as a QEMU test then was, the whole
  workspace's programs built first, atomos-build4 could not build it: `vte-2.91-gtk4` (Debian's
  `libvte-2.91-gtk4-dev`) is not installed there, and `vte4-sys`'s build
  script refused (`cargo test` exit 101 before any test ran). The
  measurement itself needs no GTK -- `atomos-cli`'s test target and the
  shipped programs link none, and the stage's first version ran there
  (below). But built with fewer packages than the effect stage builds,
  cargo unifies other features of the crates they share (`serde_json`'s
  `float_roundtrip`, `tracing`'s, `memchr`'s), and the programs in
  `target/release` are other bytes: the release step, which requires that
  cargo compile nothing anew of what the effect stage tested
  (`ci/release-package.sh`), would refuse them. So the stage builds them
  as the effect stage does, and run alone it needs GTK as that stage
  does; a host's packages are the declared tools' to provision.

## Results

**The real world.** The record the test prints, verbatim, from
atomos-build8 (217 s, the test passed); the failures' details are `dig`'s
script, its error output empty:

```
TESTD ok dns:reaches/9.9.9.9 [dns.upstream:22]
TESTD ok dns:reaches/149.112.112.112 [dns.upstream:22]
TESTD ok dns:over_tls [dns.upstream:22]
TESTD ok dns:tls_protocol [dns.upstream:22]
TESTD ok dns:refuses_rebinding [dns.upstream:22]
TESTD ok dns:answers_for_the_world [dns.upstream:22]
TESTD failed dns:validates [dns.upstream:22]
TESTD failed dns:refuses_forgeries [dns.upstream:22]
TESTD ok dns:threats/fetched/feodo [atomos.project.yaml: threats.feed:42]
TESTD ok time:synchronised [atomos.project.yaml: time.servers:40]
TESTD ok firewall:blocked/feodo [firewall.routes:26]
TESTD ok firewall:blocked/feodo/dropped [firewall.routes:26]
TESTD ok firewall:blocked/drop [firewall.routes:26]
TESTD ok firewall:blocked/drop/dropped [firewall.routes:26]
```

From atomos-build3 (190 s, passed, a first version of the test that
printed every `dns:` and `time:` claim): the same verdicts, and every
other claim of the two held -- `dns:asks_nowhere_else`, the threat zone's
own (`dns:threats/feodo`, its version, the request taken, the retry),
`time:authenticated` and `time:nts_given` among them. `dns:reaches/` asks
`dig +tls +tls-ca +tls-hostname=dns.quad9.net @<address>`: a certificate
for that name, checked against the trust store the image ships, on port
853. `dns:refuses_rebinding` holds in the real world as the claim allows:
the name does not exist there, which is an answer from the world too.

**The stage.** On atomos-build4, its first version: the shipped programs
built alone, the measurement run with `--ignored` and passed in 185 s, the
stage 326 s, with no GTK installed. On atomos-build, the final one: the
programs built with the effect stage's command, the measurement passed in
287 s and the stage in 644 s, the record above printed into the stage's
log verbatim -- the same fourteen lines, the same verdicts -- and its time
kept in the history (`measurements-atomos-cli-qemu.tsv`). A measurement
that fails is said there and fails nothing.

**The world the test serves**, the gate test on atomos-build8 (653 s,
passed) and atomos-build3 (682 s, passed). The QEMU command lines of the three
machines on atomos-build3, read from `/proc` while they ran, hold no
`user` network -- each card is one end of a Unix stream socket:

```
prober  card0  stream,server=on,  .../built-router-world/wire0.sock
router  card0  stream,server=off, .../built-router-world/wire0.sock
router  card1  stream,server=on,  .../built-router/wire0.sock
router  card2  stream,server=on,  .../built-router/wire1.sock
client  card0  stream,server=off, .../built-router/wire0.sock
client  card1  stream,server=off, .../built-router/wire1.sock
```

The router's first round there: **278 answered, 1 failed**, the failure
`networks:aggregated/private` (its bond's partner boots after it,
`ROUTER_NOT_BUILT_YET`; since 2026-12-28 the router's round is deferred
until the client stands (roadmap M0.541), the claim holds in it, and the
list is gone; the minute it cost each round is measured in
[measurement 0499](0499-the-routed-round-and-a-guest-s-memory.md)).
Every DNS claim held, `dns:reaches/` for both addresses over TLS,
`dns:validates` and `dns:refuses_forgeries` among them
-- which no resolver outside can make true, so the answers were the
prober's; the feeds fetched and their zone and sets loaded
(`dns:threats/fetched/feodo`, `firewall:blocked/feodo`,
`firewall:blocked/drop` and their `dropped`); the clock synchronised over
NTS with a certificate only a test image trusts. The prober said `TESTD
probed summary 0 answered, 0 failed`: it asked nothing, and stood.

**Cost.** The test before held the router and the client, 600.6 s and
5.9 GiB at its peak ([measurement
0075](0075-what-each-acceptance-test-holds.md)); now the prober's image is
built beside the two others and boots with 1.5 GiB more configured for
it (its peak not measured here): 653 s on atomos-build8.

**The final runs of the gate test.** Every run passed; its time is the
test's, `cargo test`'s `finished in`, and the machine was shared with
other lanes' builds and tests, its load (`/proc/loadavg`, the minute's
average over 64 processors) read before or during the run:

| Tree | Machine | Load | Seconds |
| --- | --- | --- | --- |
| before the rebase, a first version | atomos-build8 | -- | 653 |
| before the rebase, a first version | atomos-build3 | -- | 682 |
| before the rebase, near-final | atomos-build8 | 74--94 | 1605 |
| final, on `5c1f10b82` | atomos-build8 | 50--90 | 1545 |
| final, on `5c1f10b82` | atomos-build3 | 59--101 | 1674 |

In both final runs the router's first round was **278 answered, 1
failed** -- `networks:aggregated/private`, its bond's partner booting
after it, as before -- its later rounds 279 answered and none failed, and
the round with its cables pulled 273 answered and 6 failed, which the test
pulled them to see; the client 156 and 199 answered, none failed; the
prober `TESTD probed summary 0 answered, 0 failed`. The final tree's
runs took about 2.5 times the first ones' on machines loaded beyond their
processors; the first runs' load was not read, so how much of that is the
load is not measured here.

## Oddities in the logs

Read from the machines' consoles, first on atomos-build3 and then, with
the final tree, on atomos-build3 and atomos-build8, copied from the test's
directory while the test ran. None failed the test:

- `atomos-ingress@guests.service` was stopped and started at 27.6 s as the
  bond's VLAN was made again, its new process killed by `SIGTERM` at
  31.0 s ("Failed with result 'signal'"), and started a third time; Kea
  logged `DHCP4_BUFFER_RECEIVE_FAIL` beside it -- on both machines again
  with the final tree (at 35.8 s and 30.1 s). The test's own check looks
  for "Failed to start" alone and does not see a unit that failed this
  way. Roadmap M21.36 (the order of the VLAN and its unit) and M0.120 (the
  check).
- `sh: ledger: 3: Syntax error: Unterminated quoted string`, four times
  between 64 and 67 s, each just after `atomos-update-hardware.service`
  finished, as the hardware's claims start the velocity brake's clock
  unit. Not a file run as a script: `atomos-update-brake-clock.service`'s
  second `ExecStart=-/bin/sh -c '...'` held the message "the velocity
  brake's ledger anchor" inside its single-quoted script, and systemd
  ended the quoted word at that apostrophe, so `sh` was handed the
  script's first half, `ledger` as its `$0` and the rest as arguments: the
  ledger's anchor was never kept (decision 0097), and the leading `-`
  hid the failure. Fixed in this block: every script a unit of the
  updater hands `sh -c` is written with its quotes and backslashes
  escaped and its dollars doubled (`build::updater_units::in_unit`), and
  a test reads every such line back as systemd splits it and requires
  three words (`systemd_hands_every_shell_of_the_updater_s_units_its_script_as_one_word`),
  which the brake's unit failed before the fix. The final tree's
  consoles hold no such line. That three escapers of a systemd command
  line exist in the workspace is roadmap M0.122.
- `setfont: ERROR kdfontop.c:212 put_font_kdfontop: Unable to load such
  font with such kernel version`, at boot on all three machines. Roadmap
  M0.121.
- `Supervising process <pid> which is not our child. We'll most likely
  not notice when it exits.`, once a start for every unit of the updater
  with `PrivatePIDs=yes` -- the floor, the raise, the hardware, the
  receivers and the brake's clock: systemd 257's word for a service whose
  process runs as the first of a PID namespace of its own. Each unit
  finished successfully.

## What follows

- `a_router_serves_its_network_to_a_machine_on_it` is a gate whose verdict
  depends on nothing outside the host; CONTRIBUTING §7 says it as a rule
  ("The world of a gate test is the test's own").
- This measurement is the release tier's `measurements` stage
  (CONTRIBUTING §10): run with `--ignored`, recorded, never gating; see
  "The stage" above.
- The kiosk's test still follows the real world's clocks through QEMU's
  user network, and the other tests on one are to be read for what they
  claim of the world (roadmap M0.118).
