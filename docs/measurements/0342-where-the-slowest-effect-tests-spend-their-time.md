# 0342 — Where the slowest effect tests spend their time

**Date:** 2026-12-24
**Question:** The effect stage's wall clock is two tests -- the threat feed's
router test, 2,531.8 s, and `atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one`,
2,400.7 s; the next is 1,557.1 s -- and the project test of two machines,
`atomos_test_boots_a_project_s_machines_beside_each_other`, went from 786 to
878 s to 1,440 s with the disturbances of its machines (M3.175) and to
1,168 s with M3.197. Each runs in every effect run, three times a landing.
Where does each spend its time -- what is asked in turn that could be asked
together, what is built twice, what waits for a time and not for an event --
and what can be mended with no claim, no disturbance and no breaker dropped
and no bound loosened?
**Answer:** **The threat test asked the firewall's ruleset whole, its
177,000 prefixes printed back for every claim, and broke every claim the
gateway as it ships makes again; the answers test asked every claim of its
tampered copy again. Both are mended, and the two tests share the floods,
the lease names and the scans, each still broken once a run: three at a
time on one build machine, the means of three runs before and four after,
the threat test 2,984 s and 1,623 s, the answers test 2,486 s and 1,587 s --
the three tests' wall clock 2,987 s and 1,637 s, some 22 minutes shorter.** The project test's time is its
router's rounds -- some 60 s each, ten of them, each the floods, the names
refused within their 15 s and the scan, one after another as the prober's
reasons say -- and its two machines tested one after the other; neither is
mended here (below, "What is left").

---

## Input

The three tests of `crates/atomos-cli/tests/qemu.rs` as the effect stage runs
them -- `ATOMOS_TIER=commit`, so that `--leave-out` and `--unbroken` hold --
three at a time on `atomos-build14` (Azure Spot D64alds_v7: 32 cores, 128 GiB,
local NVMe; Debian 13, kernel 6.12), with:

- every `atomos` command a test starts writing its timeline
  (`ATOMOS_TIMINGS`, roadmap M15.49) -- since this change the effect stage
  does so for every test (`ATOMOS_CI_TIMELINES`, docs/ci.md "The effect
  stage's timelines");
- a copy every twenty seconds of each serial console the tests wrote, whose
  run folder goes when a test passes: the daemon says a line for each claim
  it answers, breaks or mends, and the prober one for each it asks, each
  stamped by the guest's kernel and with what it took (measurement 0073's
  method);
- for the learning run only, a temporary wrapper of `atomos_test_run` that
  kept each `atomos test`'s output and a CTRF report of it.

The before runs are develop at `247899385a`; the after runs that tree with
this change.

## Results

### The threat feed's router test (before: 2,837 s in the learning run)

| Part | Seconds |
| --- | ---: |
| Its gateway built | 73 |
| First boot: the prober started | 42 |
| ... the daemon's answers from inside | **385** |
| ... the operator's tests | 63 |
| Breaking boot: prober and answers again | 375 |
| ... the prober breaking what it asks | **1,230** |
| ... the daemon breaking what it answers | **589** |

The inside round took 385 s where the gateway as it ships takes 130 s: every
claim that reads the firewall's ruleset -- the limits (24 claims, 148 s
against 2 s on the plain gateway), isolation, ceilings, the counted peers, the
countries -- ran `nft list ruleset`, which prints every element of every
named set: on this gateway the floor's 177,000 prefixes, 1.13 to 1.20 s a
listing on the build machine, more on the test machine's one processor.
`nft -t list ruleset` (`--terse`) prints the same ruleset without the sets'
elements: 0.005 s. With the office gateway's golden ruleset and a set of
20,000 prefixes loaded in a namespace, the terse listing is byte for byte the
full listing with each named set's `elements = { ... }` taken out (nftables
1.1.3; 110 ms against 8 ms). No such claim asks for an element: each asks for
a rule, or for no `@blocked.` reference. They ask the terse listing now; the
breakers still save and load the full ruleset, which must hold the elements.

The breaking boot broke every claim, those the threat protection adds and
some 400 with a breaker the gateway as it ships makes alike -- the same id,
level, check and breaker, and carried by the image -- which the answers test
breaks on the gateway as it ships in the same run. Those are answered and
left unbroken now (`--unbroken`, by id), as measurement 0073 left the
costliest alike claim unbroken in every breaking test but one; the release
tier breaks every one of them everywhere (`leaving_nothing_out`). Not alike,
and still broken here: a claim no breaker can break, the built image's own
file (answered by the build), and three families moved from the answers test
to this one to share the two tests' time -- the DHCP floods, the lease names
and the scans of every port (`BROKEN_WITH_THE_FEEDS`, below). The test
asserts the set it left unbroken is exactly the alike claims, and breaks a
claim of each moved family.

That showed `--unbroken` half built since measurement 0073: the prober left
the claims it asks unbroken, but the image's daemon, which reads the ids from
the system credential `atomos.unbroken`, was never handed it, and broke every
claim it answers. It is handed now, beside `atomos.left-out`. (Ported onto
the line of 2026-12-30, the credential fell away: `atomos test` breaks a
claim at a time itself there and reads `--unbroken` where it breaks, so
that no daemon is handed the ids.) With it, the
pool test's router
(`a_router_on_a_pool_keeps_its_leases_and_its_threat_zones_through_a_reboot`,
1,533 s in the same effect run), which leaves every kind but the state
model's unbroken, breaks only those: 1,133 s alone on `atomos-build10`.

### The answers test (before: 2,418 s)

| Part | Seconds |
| --- | ---: |
| The gateway built | 75 |
| `atomos test`: the prober built | 65 |
| First boot: prober 41, inside 130, outside 182, operator 63 | 415 |
| Breaking boot: prober 32, inside 119, operator 63 | 214 |
| ... the prober breaking what it asks | 1,057 |
| ... the daemon breaking what it answers | 318 |
| The tampered copy: prober 31, inside 125, outside 168 | **332** |

The tampered copy differs from the image in one claim, SSH said to answer on
a port it does not; its run asked every claim of the machine again, but the
operator's tests and the scans. It asks the untrue claim's kind alone now,
outside the release tier: the others were answered by the same machine above.

The prober's breaking is the claims themselves: five DHCP floods some 65 s
each (a flood is ten seconds and two more for its answers, asked broken and
mended), six lease names some 33 s each (a name refused is waited for its
fifteen seconds), four scans of every port some 100 s. With the threat test
mended, the answers test was the longest, 2,398 s, beside the threat test's
1,097 s: its floods, lease names and scans, 650 s of its prober's breaking,
are broken by the threat test now, the answers test answering them and
leaving them unbroken outside the release tier (`--unbroken` with the
families, asserted on its output) -- each family still broken once in every
effect run.

### The project test (before: 1,173 s)

| Part | Seconds |
| --- | ---: |
| Builds: router 75, desk 45, prober 7, one after another | 127 |
| Router's test: prober 29, inside 85 | 114 |
| ... delay 130, loss 123, cables 94, reset 117, reboot 119 | **583** |
| Desk's test: prober 30, inside 78 | 108 |
| ... delay 29, loss 34, cables 31, reset 43, reboot 43 | 180 |

A round of the router's prober, from its serial console (14 claims, every
round alike within 3 s):

| Lane | Seconds |
| --- | ---: |
| The client and the scanner beside each other: echo, SSH, resolver, NTP 5; every port scanned 10 to 11 | 11 |
| The four lease names beside each other, the flooded client made known beside them | 17 to 19.5 |
| The rest one by one: NTS 0.9, NTS audited 4, the two DHCP floods 13.4 each | 33 |

Each lane waits for the one before by the reasons `answered_beside_each_other`
gives: a flood beside the names would starve the clients that ask for them,
and the names' clients take leases on the wire the scan is sent on. A round is
some 60 s; a disturbance asks one while degraded and one once clear, or one
after the machine is back.

The scan beside the names, 11 s a round, was built and taken back in this
change. Their packets do not disturb each other -- a name is asked by a
client of its own, in a namespace of its own on a card of its own, a sender
of its own to every limit the firewall counts by address and the ingress
program by card, and the resolver allows a client 200 questions a second --
but a name refused is proven by a time: not given within the fifteen seconds
the service that names the leases takes. A scan of every port beside it
loads the machine that service runs on, one emulated processor, and a name
given late would read as refused -- a claim passing for the wrong reason.
Asked beside the scan, a name refused would need the service's own word
that it named every lease it was given, which it does not say.

## Before and after

On `atomos-build14`, the three tests three at a time, each run's times from
the moment the test harness started them to its `ok`:

| Run | Threat feed's router | Answers | Project | All three |
| --- | ---: | ---: | ---: | ---: |
| Before 1 (the learning run) | 2,837 | 2,418 | 1,173 | 2,847 |
| Before 2 | 2,953 | 2,532 | 1,217 | 2,953 |
| Before 3 | 3,161 | 2,509 | 1,166 | 3,161 |
| **Before, the mean** | **2,984** | **2,486** | **1,185** | **2,987** |
| After 1 | 1,730 | 1,705 | 1,244 | 1,730 |
| After 2 | 1,677 | 1,732 | 1,169 | 1,732 |
| After 3 | 1,547 | 1,491 | 1,039 | 1,547 |
| After 4 | 1,539 | 1,421 | 1,023 | 1,539 |
| **After, the mean** | **1,623** | **1,587** | **1,119** | **1,637** |

The before runs are develop at `247899385a`, the learning run with a wrapper
that kept each `atomos test`'s output; the after runs that tree with this
change, the four the same code for these tests -- what changed between them
is the tests' assertions and what they do not run (the recipes job, the
timelines' directory). The runs move with the build machine's load, the
threat test's before runs by 324 s; the project test, unchanged but for its
firewall claims' listing, by 221 s.

## What is left

- **The project's machines tested one after the other.** The desk's test,
  289 s, waits for the router's; tested beside each other -- each with the
  others booted beside it, as now -- the project test would take the
  router's 700 s and its builds. That is M0.146 (`atomos test` sizes its own
  parallelism: a project's machines among the boots it runs at once, the
  degree from the host's memory and cores), decided by rule 3.3 and not
  built, 1.5 days, the next block: outside this one's brief, which asked
  for no claim dropped and no bound loosened, and nothing more built.
- **The builds one after the other**, 45 s of the desk's beside the
  router's: the same item.
- **A router's round, some 60 s**: its floods and refused names are what
  the claims are; the scan beside the names would want the naming service to
  say when it has named a lease (above).
- **The recipes job, 61 to 77 s a run with every recipe kept** (on
  `atomos-build10`): `atomos build --recipes-only` lays every step before
  the last one that builds from source, each kept step's result restored
  into the tree -- the resolver reads the tree's packages for the next step's
  key -- some 2 s a step, 11 to 13 steps a machine: 25 s for the office's and
  the studio's routers, 13 to 18 s for their servers, 9 s for the runner,
  1 to 4 s for the kiosk, the laptop and the desk. A project's machines are
  built one after another, so the job is the studio's four, 60 s. The
  timeline showed only the resolver's spans of it; `--recipes-only` says
  each step on its route now, as a build does -- run, or taken from the cache
  with the time its result took to be laid into the tree -- and so in the
  timeline of `recipes.<project>.json`. Each machine its own
  `atomos build --recipes-only`, beside the others, would make the job the
  slowest machine's, 25 s.
- **Kea of a network beside a VLAN on its port** (found here, not mended;
  roadmap M0.389): every gateway boot's inside round loses some 60 s on
  `ingress:dhcp_held_back/voice`. Kea of `private` -- untagged on the port
  that carries `voice` as VLAN 30 -- started before its network was up,
  retries its sockets every five seconds, and in its retries opens one on
  `voice` too, which its configuration does not name; once the claim's hold
  stops Kea of `voice`, Kea of `private` takes the voice address's fallback
  socket, and Kea of `voice` fails "failed to bind fallback socket to address
  10.30.0.1, port 67" until a later claim restarts both. A VLAN whose Kea
  restarts on a running gateway serves no DHCP until then. And Kea of
  `private`'s packet socket on the port hears the `voice` clients'
  discoveries: the serial console shows it offering one an address of
  `private`. Why the retry takes an interface it was not given is Kea's own
  (2.6's source, not read here); how the untagged network's server is kept
  from a VLAN's traffic is a design of its own.
