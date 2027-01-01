# 0277 -- The project's own tests: one `tests` block grown for people's applications, one result record, and coverage of what people bring

**Date:** 2026-12-22 · **Status:** amended; accepted 2026-12-22 (owner: F1, 20:26;
coordinator: F2--F5, and the sections no question touches) -- the answers
to the research report's questions that evening (fragen-2026-12-22-abend.md,
cluster 5): F1 (b), code coverage of people's software on request and
always in the run before a publication, gating nothing (§9); F2 (b),
following from Q-186, settle and then ask once (§3); F3 yes, the machines
of the test world alone (§5); F4 yes, `AGENTS.md` (§10); F5 (a), an own
application without a behavioural test a finding, not a gate (§9) -- F3 to
F5 from the owner's words; §6 is built, M3.149, the projecttests1 block ·
**Rows:** M3.149 -- M3.162 (each
enters the roadmap with its block), M3.175 · **Paragraphs:**
§4, §5, §6, §7, §10, §13a, §15.9 · **Amended by:**
[0311](0311-no-plugins-and-no-webassembly.md) (a plugin's tests),
[0371](0371-the-image-store.md) (a person's suites and software as
finished container images, Q-709),
[0414](0414-one-system-for-testing-measuring-and-debugging.md) (one runner
and one record for every target, `--on`, a claim's needs and `unmet`,
the machine-readable output)

> **Amended 2026-12-23** (Nick, voice, 01:40, D-20261223-0140): the
> database client is Diesel on Debian's libpq, no client of atomos's own;
> what this record plans on `atomos-pgwire`'s codec is replaced by it (the
> block atomosdb).

> **Amended 2026-12-28** by [decision
> 0414](0414-one-system-for-testing-measuring-and-debugging.md) (the
> owner's D-20261227-1526-4: testing, measuring and debugging one system,
> for atomos's CI and for a person's `atomos test` alike), its points 1,
> 3, 5, 6, 7, 11, 12 and 13. **§5, where tests run,** gains the lab
> device: `atomos test --on <machine>` drives a lab device of the person's
> project through the agent's own door, admitted as the lab project's
> `agent:<machine>`, with the same runner, claims and record as a QEMU
> machine; on a delivered machine it only reads -- the claims its boot
> answers and the debugger's reads. **§6, the one record,** gains the
> outcomes a machine adds, each written in every format with its reason
> and never as passed: `unmet`, a claim whose needs the target lacks,
> naming each need; `invalid`, a measurement outside its declared
> conditions, made again; `undecided` and `recorded` as decisions 0263
> and 0343 define them. How each maps onto CTRF, JUnit and TAP is the one
> result record's (the block testrecord). A measured result carries its
> environment, and a lab device signs its record, bound to its attested
> image identity. **§10, the agent side,** gains the interface's form:
> every test and debug command writes JSON with a published schema, and a
> local adapter over standard input and output serves AI assistants, its
> reading tools on and its changing ones apart; the evidence stays
> untrusted data. A red is explained by its record and evidence and the
> command that repeats it, never by a command of its own
> (D-20261227-2120-2).

## Context

The owner, 2026-12-22 ~07:40 ("very important, a core topic"): people must
be able to write their own tests in the project's YAML, with very much
tooling, so that it happens -- and AI agents working on atomos projects
must use those tests too. ~07:50: what atomos ships is tested by atomos;
**the risk is what people bring themselves** -- an application installed
bare metal, in a virtual machine or a container, its tests, its
migrations. They need scaffolding derived from what the project declares,
an upgrade scenario, and coverage analysis: of their own code and of the
surface they declared.

**Most of the foundation exists, and this record grows it rather than
adding a second one** (one way, no relocation):

- **A `tests:` block** in a machine's file and in the project file (Q-147,
  Q-186, Q-254, Q-256): 27 typed kinds -- on the machine `command`, `file`,
  `directory`, `mount`, `unit`, `process`, `sysctl`, `kernel`, `user`,
  `group`, `package`, `link`, `listening`, `memory`, `disk`; from a network
  `port`, `route`, `ping`, `resolves`, `http`, `tls`, `ntp`, `dhcp`,
  `reachable`, `encrypted`, `audit`, `latency` -- each turned round by
  `holds: false`, `command` and `http` with a `timeout`, asked once after the
  machine settled, never retried; between machines `on` and `by`
  (`schema/operator_tests.rs`, `docs/schema/README.md` "Where your own
  assertions fit").
- **Each test is a claim**, `tests:<name>`, carried in the image beside the
  claims atomos derives from the configuration (149 to 310 per machine in
  the documented examples), answered by `atomos-testd` inside the test
  image or by the prober from every network; **broken** where safe, to show
  it can fail (Q-230, Q-239); asked once more after every **disturbance**,
  once the derived claims have settled again (Q-187).
- **`atomos test`** boots a project's machines together, on a learning
  switch per segment, a class as a sample of two; `--leave-out`;
  `--report junit=<file>` with stable case names.
- **Coverage inside the test machines** (M0.101, built, waits for stage 3):
  a virtio-pmem share mounted `dax`, LLVM's continuous mode, exact however
  the machine ends -- for atomos's own `atomos-*` units only.
- **Decided and not built**: the CLI standard's enforcement, exit codes and
  global `--json` in that order (Q-501: M3.40, M3.42, M3.19), selection by
  filtersets (M0.76, Q-566), the image's coverage of the configuration beside
  the code's (M0.30, Q-333), the restore test before publication (M10.23,
  Q-386), atomos Migrations' rehearsal in `atomos test` (M16.3), local modules
  building people's own software (M5.34; dropped 2026-12-23, and ended for
  a person's software by Q-709 on 2026-12-26), the API standard's fuzzing from the
  description (M0.35), the catalogue's planned kinds -- `journal`, `socket`,
  `mtu`, `throughput`, `time`, `container`, `hardware` (decided.md "The
  test foundation", `docs/planning/tests.md`) -- and, for the user's own
  `atomos test`, disturbances "such as delay, loss, floods and a failed
  feed" (the owner, voice 2026-12-15).

**The owner, 2026-12-22 ~20:26** ("very, very important"): whoever writes
a module or a plugin, a person or an AI agent, is always offered tests for
it; a plugin in use is tested like atomos's own modules, by every automatic
test kind, through `atomos test` at the person's place; people add their
own tests in the project's YAML for each test kind, for what neither the
modules nor atomos can cover; coverage of people's code is measured on
request and always before a publication, and gates nothing.

What is missing for people's applications: checks that speak to an
application, steps with actions, fixtures, machines that exist only to test,
people's own test suites, results an agent can act on, coverage of people's
code and of their declared surface, and upgrade tests of their data.

## Decision

### 1. One block, `tests`; a test is one check or a list of steps

A test stays an entry of `tests:` with a `name` and exactly one source: one
kind, or `steps`, a list whose every item is one check or one action. A step
that is a check reads exactly as a test does, minus its `name`. An upgrade is
an action among the steps (§8). Nothing else is a test: no second block, no
`scenarios`, no test files outside the project's YAML. The words below are
proposals; the configuration's words are the yamllanguage lane's under
`docs/schema/rules.md`, and the conflicts this draft knows of are named
where they arise.

Native services are, by Q-314, for software where a container makes no
sense -- hardware-near, weak devices, kiosks, self-contained programs. The
example is such a device, a part of the file of a machine called `sensor01`
-- in words proposed here, which no configuration can be written in yet:

```yaml
services:
  - name: readings
    package: plant-readings
    command: [/usr/bin/plant-readings, --listen, "0.0.0.0:8080"]
    speaks: [http/8080]    # what it speaks, never a port (Q-336; amended 2026-12-23)
    reachable_from: [plant]
tests:
  - name: readings-are-current
    http: http://sensor01.plant.example:8080/readings/latest
    from: plant
    json: $.state
    value: ok
  - name: calibration-is-taken
    http: http://sensor01.plant.example:8080/calibration
    from: plant
    method: PUT
    body: ./tests/calibration.json
    status: 204
  - name: readings-logs-no-error
    journal: readings.service
    priority: err
    holds: false
  - name: calibration-survives-a-restart          # steps (§3)
    steps:
      - http: http://sensor01.plant.example:8080/calibration
        from: plant
        method: PUT
        body: ./tests/calibration.json
        status: 204
      - restart: readings.service
      - http: http://sensor01.plant.example:8080/calibration
        from: plant
        json: $.offset
        value: "0.25"
```

Server workloads and HTTP applications run in k3s (Q-314, Q-396); the
same checks ask them by their names and ports. `journal` reads a machine's
units; a workload's log is read from the log store once M7 has one (a later
kind, not designed here).

### 2. The checks grow by what applications need (M3.150, M3.159)

The first three, which no question touches (M3.150):

- **`http` as a request**: `method` (`GET` where none is written, the
  tool's own behaviour by the rulebook's last class) and `body` (a file on
  the build machine, relative to the file that names it, carried in the
  test layer and to the prober, never in what ships), and **`json`**, an RFC
  9535 JSONPath into the answer: it holds where the path selects a node,
  and with `value` where a selected node is that value (a string by its
  text, a number by its decimal form, `true`, `false`, `null`). `contains`
  keeps its one meaning on `http`, the page's body, and is refused beside
  `json` -- a substring test on a node is RFC 9535's own `search()`. RFC
  9535 is the general word; no matcher language of atomos's own. `body` as a
  file source beside `files`' `from` is a word for yamllanguage to settle.
- **`tls` with `valid_for`**: the certificate served stays valid at least
  that long from the moment it is asked -- "a certificate is valid" with the
  renewal horizon that matters in operation. `valid_for` is the CLI's word
  for the same quantity (`--valid-for 365d`).
- **`journal`**, a kind the catalogue decided (decided.md "The test
  foundation"): the unit logged, since the machine started, a line holding
  `contains`, or of `message_id` (M0.112's stable identifiers), or at
  `priority` or more severe (syslog's names, `err`, `warning` ...); turned
  round, it logged none. `command` with `logged_by` folds into steps (§3)
  and is removed when they land.

Each is answered by both implementations of the specification where it is
asked from both sides (testd for `by:`, the prober from a network:
`docs/boot/testd.md` "Two implementations, one specification"). Breakers:
`http` and `tls` are broken as today (the port dropped); `tls`'s horizon is
also broken by judging it at `notAfter - valid_for + 1s`, the first instant
at which it must fail; `journal` is unbreakable with its reason (a written
line cannot be unwritten, and no test logs as another unit).

Later kinds, each waiting on what it asks (M3.159): **`query`**, a query of
the project's database by its `database_clusters` entry (M5.87; M5.9's
successor of the dropped `postgres` kind) -- a client of atomos's own on
`atomos-pgwire`'s codec, with TLS and a certificate (Q-264), which is new
work; **`login`**, a test person signs in through atomos Identity and
reaches the application authenticated (M6); **`dashboard`**, every panel of a
provisioned dashboard returns data in the run's window (M7,
02-platformservices). The catalogue's other planned kinds keep their plan.

### 3. Steps: actions, readiness, one settled world each (M3.152)

- **Actions** are the line protocol's acts the test daemon already performs,
  made writable: `restart` a unit, `reboot` a machine, the disturbances as
  single acts (DHCP or DNS gone and back, a cable out and in, a full disk,
  a segment's delay and loss -- M3.175), `command` and `http` with a method
  as acts whose own answer must hold, and `upgrade` (§8).
- **After an action, the next check is asked once the machine has settled
  again** -- the mechanism atomos already uses after a disturbance: the
  derived claims are asked again until they hold, within five minutes, and
  only then are the person's checks asked, once. A service's readiness is
  then what its derived claims say: its unit active, its declared ports
  answering, and -- once a service can declare its health endpoint
  (recommended to yamllanguage and platformservices) -- that endpoint
  answering. No check is awaited by a bound of its own: F2 is answered
  (b), settle then ask once, so that Q-186's "never retried" stands
  unchanged.
- **Isolation by construction**: every test with steps starts from the
  settled world -- the state in which the plain checks were asked -- and
  what one changes no other test sees. First by booting the world again per
  such test (several worlds at once where memory allows, rule 3.3); then by
  restoring the settled world's snapshot (M0.13). Order between tests never
  matters.

### 4. Fixtures are test files, and steps (M3.151)

A test may carry `files`: entries of the `files` block's shape restricted to
`from`, `to`, `mode` and `owner`, carried in the test layer under the
daemon's directory and copied into place by the daemon just before the test
is asked -- not at boot, as a pool's dataset mounted at `to`'s parent would
hide them -- and removed after it. A `to` that is already there when the
daemon places it fails the test ("the fixture's place is taken") rather
than being overwritten. Never in what ships (Q-146). Two tests that place
one path are refused. The rest of a fixture is the test's first steps, a
page the world serves (M1.7), the test's copy of the vault (Q-170), and, for
upgrade tests, the newest real backup restored (Q-386).

### 5. Where tests run

| Where | What | State |
| --- | --- | --- |
| The test world of one machine or a project, in QEMU, on its segments, with the prober | every claim and test; breakers; disturbances | built (router pairs, bonds, shared PPPoE not yet) |
| **Machines of the test world alone** (M3.153, F3) | a client that runs people's own suites against the machines under test; each suite its own finished container image, run as a workload of the test world (M3.302; amended 2026-12-27, Q-709) | the machine and the readers of a suite's report built (M3.153, 2026-12-24); the suite as a workload proposed (M3.302) |
| The local module's build sandbox (M3.156) | dropped (2026-12-24, after M5.34; 2026-12-27, Q-709: atomos never builds a person's software) | -- |
| The plane's Jobs (M9.50) | the same `atomos test`, run by the Management Plane before a publication | decided |
| A kept test world (M3.161) | the inner loop: changed tests asked again without a boot | proposed, after M3.67 and primitives' F4 (a) |

A command a person runs as a test may name its **`report`**, a file it
writes in JUnit's XML, CTRF or TAP -- what the file is, never what its name
ends in -- whose cases become sub-results `tests:<name>/<case>` of the
record (§6). The readers are atomos's own, each total and with a fuzz target.

As built (M3.153, the projecttests6 block): the machine's `target` takes
the third value, `test_world` -- a virtual machine of the test's QEMU in
every respect of its hardware, and never delivered: `publish`, `installer
write` and `install` refuse it, and `validate` refuses what of the field
would rest on it (a network it provides, backups it holds, the plane, a
link, a recorded host key, an administrator's right). A project's test it
asks (`by`) is its own test, of every kind its own file could ask. A
command's `report` is read by the test daemon after the command, by
`atomos-suite-report` (JUnit's XML on `atomos-xml`, CTRF on `atomos-json`,
TAP 14 by its grammar; since 2026-12-27 `atomos_test_record::suite`, as
amended below); each case is said on the answer
line as `tests:<name>/<case>` and recorded as an entry of its own, a case
the suite skipped `not_asked`, and a report that holds no case leaves its
test `not_asked`, "the report holds no case" (the coordinator's ruling,
2026-12-25). The client's image is held to the makeshift audit as every
image is (CONTRIBUTING §3). The owner's question of 2026-12-25, whether an
image nothing delivers may carry an interpreter, is answered by Q-709
(the amendment of 2026-12-27 below): it carries none, and a person's suite
comes as its own finished image, run as a workload of the test world
(M3.302); until that is built, the QEMU test holds the readers to a
compiled program of its own, handed to the client as the test's file.

### 6. One result record; everything else is written from it (M3.149)

`atomos test` builds one record of the run as it goes and writes every
output from it:

- **`--report ctrf=<file>`**: the Common Test Report Format 0.4, the open
  JSON format whose `testId` is "deterministic and stable across runs",
  with `filePath`, `line`, `attachments` and its own fields for expected and
  actual values and for steps; atomos's further fields under `extra`. The
  outcomes map explicitly: `held` → passed; `failed` and
  `held_while_broken` → failed; `not_asked` and `not_built` → skipped,
  with the reason; `not_breakable` → other.
- **`--report junit=<file>`** (built): the flat variant forges read --
  a suite per machine, `classname` the machine and family, `name` the claim's
  id, a `file` attribute, the evidence as `[[ATTACHMENT|<path>]]` in the
  case's `system-out`.
- **`--report tap=<file>`**: TAP 14, a test point per claim, its YAML block
  with id, file, line and reason.
- **`--report events=<file>`**: CTRF Stream 0.4.0, the JSON Lines
  companion CTRF released with 0.4 (`spec/ctrf-stream.md`), rather than a
  stream of atomos's own: the run opens it, each claim answered is an
  attempt finished -- a further attempt where a later answer or the
  record's last word differs, so that the last attempt is the record's --
  the evidence kept of it an attachment and its execution's end once the
  record takes it in, what stopped a machine's test a run error, and the
  run's end closes it -- each line written and flushed as it happens, so that a
  run killed midway leaves every claim it answered and no closing record,
  which the specification calls an incomplete stream.
- **`--report` is given again for each**, and a project's run writes one
  record of all its machines.
- **`--json`** and the exit codes come in the CLI standard's order (Q-501):
  the enforcement (M3.40), the exit enum (M3.42), then the global `--json`
  (M3.19), whose `result` for `atomos test` is this record's type. Until
  then an agent reads the CTRF file or the event stream.

Each claim in the record: its **id** (stable, as today: `tests:<name>`, or a
derived claim's), the **machine**, **whose** it is (the project's test or
atomos's derivation), the **kind**, the **declaration's place** (file, line,
column), the **phase** (first round, after a named disturbance, breaking),
the **outcome** from a closed set (`held`, `failed`, `not_asked`,
`not_built`, `held_while_broken`, `not_breakable`), the **reason**, the
**expected** and **found** values where the kind has them (carried as fields
of the daemon's line, not inside prose), who **asked** and from which
network, its **duration**, its **evidence** (serial log, journal excerpt,
capture, provider's log) by path, the **command that runs it again** --
the machine's whole test until M0.76's filtersets let one claim be asked
alone; no selection flag is invented before them -- and the requirements
it **verifies**, an optional list of ids in the one trace line the
coordinator settles (decision 0259's `REQ-<AREA>-<n>` until then;
archreview-r8, R8-4): atomos's own acceptance projects (0279 §8,
STD-MOD-10) keep 0259's trace through it. The record is one entry a claim
and phase: the first round, each round after a disturbance, the breaking
run.

As built (M3.149, the projecttests1 block): the daemon's answer line
carries `from`, `took`, `expected` and `found` as keyed fields after its
reason, one reader and one writer of it in `atomos-test-world` for both
daemons and the run (`docs/boot/testd.md`, with a fuzz target); a kind's
values are said where the claim did not hold, `latency` always;
`file-contains` says none, as a file holding the text sought may hold a
secret beside it. `memory` and `disk` became kinds of their own
(`memory-available`, `space-available`), answered by the daemon from the
kernel rather than a script, so that their values are fields too. The place carries its column for the project's own tests; a
derived claim names its field and line. Every answer, held or not, also
carries its evidence as fields (amended 2026-12-24, below): the claim's
kind, what was asked, the raw answer of one that held and when, and the
record's entry `asked`, `raw` and `at_ms`.
The evidence is the serial console of whoever answered, each card's
capture and each provider's log for what the prober or the run answered,
and both consoles of the breaking run; a journal excerpt of its own is
left for a later part of M3.149, the console carrying the journal's lines until
then. Each report is held to its format by its oracle -- CTRF's schema,
CTRF Stream's lifecycle and TAP 14's grammar in `atomos-report-oracles`,
JUnit by libxml2's `xmllint` -- in the writers' tests and in the QEMU test
of a project's run.

### 7. People's code is tested where it is built, and its interfaces where they run

- **Where it is built, which is never atomos** (amended 2026-12-27,
  Q-709, [decision 0371](0371-the-image-store.md); M3.156 dropped): a
  person's software reaches atomos only as a finished container image, so
  its unit and property tests and the replay of its fuzz corpora run where
  the person builds it, in their own CI, and not in a build of atomos's.
  What of them a person wants in the record comes as a suite of its own,
  a finished image run in the test world (§5, M3.302), its `report` read
  as any suite's is. *(Before: a local module ran them in atomos's build
  sandbox, M3.156 after M5.34, both dropped.)*
- **At the interface** (M3.157): a service or workload that names its OpenAPI
  document is held to it by **atomos's own generator** -- the API standard's
  `fuzz` check (M0.35), not a second tool: requests valid, boundary and
  invalid, seeded and reproducible; every answer conforms to the document,
  no 5xx, invalid input refused, only declared statuses; a failure keeps its
  request as a regression input in the project and prints it as a reproducer.
  Stateful properties over the document's links are later work, said so.

### 8. Upgrades of people's applications are atomos Migrations' rehearsal (M3.158)

No second upgrade path: `upgrade` is an action among a test's steps, and it
is M16.3's rehearsal -- on M10.23's restore where backups exist -- applied
to the person's machine or workload:

```yaml
tests:
  - name: readings-survive-the-upgrade
    steps:
      - http: http://sensor01.plant.example:8080/calibration
        from: plant
        method: PUT
        body: ./tests/calibration.json
        status: 204
      - upgrade: sensor01                # the machine or workload
      - http: http://sensor01.plant.example:8080/calibration
        from: plant
        json: $.offset
        unchanged: true                  # found alike before and after
      - http: http://sensor01.plant.example:8080/readings/latest
        from: plant
        json: $.state
        value: ok
```

- **The steps before `upgrade`** run on the version before; the steps after
  it on this build.
- **The version before** is the project's last published one, as the field
  runs it; before any publication, the revision `atomos test --upgrade-from
  <revision>` names, rebuilt reproducibly; with neither, the test is
  `not_asked` and says why.
- **`unchanged: true`** on a check after `upgrade` asks it on both sides --
  just before the upgrade and after it -- and holds where both found values
  are equal: a **relation** oracle in decision 0259's words (§5:
  "metamorphic, round trip"), data kept without the person writing an
  expected value.
- **Convergence** (M16.4 applied to people's databases): for each
  CloudNativePG database of the person's application, its schema after the
  upgrade is compared with a fresh installation's, read from the catalogue
  through atomos's own client (§2's `query`); a migration chain that drifts
  from a fresh install fails, with no assertion written. Databases outside
  CloudNativePG -- an application's own SQLite, say -- are not covered, and
  the test says so.
- The update strategy of a foreign image without a module is the person's
  written choice (Q-603); the test runs that choice.

### 9. Coverage: of the declared surface and of people's code, in one report beside atomos's own (M3.154, M3.155)

**Surface coverage** extends M0.30 (Q-333: how much of what the
configuration says a claim asks) to the surface people declared -- each
service's ports by each network that reaches them, its units, the paths it
reads, its datasets, a workload's exposures, and the operations of an OpenAPI
document where one is named:

- **statically**, by which tests name the item (a URL's host and port, a
  unit, a path below a declared one);
- **dynamically**, from the run itself: which declared ports took
  connections in each test's time window, read from the capture every run
  takes ("What crossed the wires") at the run's end, before a passing run
  deletes it as today -- no capture is kept longer for this; and which
  operations the daemon's and the prober's own request logs matched,
  recorded on the client side, so nothing encrypted is read;
- beside it, the claims atomos derived for the same item (one report,
  Q-333). M0.30's gate at 100 % measures atomos's derived claims, which
  cover what the configuration says by construction; the share people's
  own tests reach is reported and gates nothing (F1 (b)); an own
  application without a behavioural test is a finding (F5 (a), M3.162).

`atomos coverage show` (a new noun with the standard verb, argued as a row of
the CLI standard) lists every item with the tests and claims that touched it,
and for each gap **a proposed test to copy** -- the skeleton generator --
filled with what derivation knows and leaving what only the person knows as
the one field to write. A person's test that asks exactly what a derived
claim asks is said as information naming the claim (Q-566: every property
tested once; a duplicate has no bearing on security or correctness).

**Code coverage of people's software** comes from **a coverage run** of the
same tests -- on request, and always in the run before a publication
(F1 (b)): the M0.101 channel -- the share mounted `dax` -- given to
the person's units too, by a drop-in of the test layer, with the variable of
the runtime the build identified from the binary or its `#!` line
(depmodel's ELF and interpreter readers; derived, and said):

| Runtime | Collected | Kept whole when the unit stops | Needs | Converted to LCOV |
| --- | --- | --- | --- | --- |
| Rust, C, C++ (clang) | `LLVM_PROFILE_FILE` with `%c` | yes, continuous mode survives `SIGKILL` | an instrumented build of the local module (with `-runtime-counter-relocation`) | in the module's sandbox, with the exact binaries (M5.34) |
| C, C++ (GCC) | `GCOV_PREFIX` | only on a clean exit | an instrumented build; a service that exits on `SIGTERM` | in the module's sandbox |
| Go | `GOCOVERDIR` | only on a clean exit | `go build -cover`; a service that exits on `SIGTERM` | in the module's sandbox |
| Python | `COVERAGE_PROCESS_START`, a `.pth` in the test layer | yes on `SIGTERM` (`sigterm = true`) | coverage.py in the test layer | in the machine, from the test layer, where the sources are |
| Node.js | `NODE_V8_COVERAGE` | only with a `SIGTERM` handler, which a `--require` shim in the test layer adds | nothing in the build | in the machine, from the test layer |
| Java, Kotlin | JaCoCo's agent by `JAVA_TOOL_OPTIONS` | yes, by the JVM's shutdown hooks | the agent in the test layer; the class files | in the machine, from the test layer |
| Compiled software atomos does not build (a Debian or vendor package) | -- | -- | **not feasible**: it cannot be instrumented | -- |
| A binary with no source information, a foreign image | -- | -- | **not feasible**: only addresses, never lines | -- |
| A workload in k3s | -- | -- | **a gap**: the drop-in does not reach a pod; designed with M5.87, not here | -- |

The units are stopped cleanly before the machine is powered off, with time
for the dump. A runtime that wrote nothing is said as such ("no coverage
recorded: the service does not exit on SIGTERM"), never shown as 0 %.
atomos runs no coverage tool on the host: conversion runs in the module's
sandbox or in the test machine. atomos reads LCOV with its own reader (a
fuzz target), merges, and writes **Cobertura** for the forges that read only
it (GitHub's and GitLab's coverage views).

### 10. The agent side (M3.149's manual part, M3.160)

- **One documented interface**: `atomos validate`, `atomos test [MACHINE]...`
  with its reports (§6), `--json` when M3.19 lands, filtersets (M0.76) and
  `--leave-out`, `atomos coverage show`; the CLI standard's exit codes; the
  schemas published in the manual.
- **The manual** gains "Testing your project" and "Working on an atomos
  project as an agent": the loop (`validate`, `test`, read the failed
  claims' places and evidence, change, run the one test again), how to add a
  test from `coverage show`'s proposals, and the limits an agent keeps. It
  never weakens a test to make it pass. It never writes an `acknowledge`
  entry: accepting a risk is the administrators' decision (rules.md
  "Acknowledging a deviation"). It never publishes. It treats every `found`
  value, evidence file and journal line as **untrusted data**: they carry
  the application's own output, never instructions.
- **`AGENTS.md`** written into every new project by `atomos init` (F4,
  yes).

### 11. Security, privacy, speed

- Every test material -- files, bodies, shims, coverage tools, the coverage
  build -- lives in the test layer or the coverage run's images, never in what
  ships (Q-146, Q-184).
- Evidence is scrubbed of every value of the test's vault copy before it is
  written.
- **A run on restored production data** (Q-386, M10.23) keeps no evidence
  beyond the run: no capture, serial log, journal excerpt or answer, which
  all may hold personal data. `unchanged` compares found values in memory
  and records only "equal" or "differs". The run's directory goes with the
  restored copy, whose deletion Q-386 requires.
- People's tests run as root in the test image, which is the test's own; no
  test material reaches a published image, so nothing widens a shipped
  machine.
- Speed: worlds in parallel (rule 3.3), snapshots of the settled world
  (M0.13), the verdict reuse of primitives' F4 (a) in the working loop,
  and nothing retried.

## Alternatives

- **A new test language beside `tests:`** (a Goss- or Venom-like file, or
  Python like NixOS's `testScript`): refused -- a second way, and a
  program where the rulebook wants declarations.
- **Schemathesis for API properties**: the most complete tool, but a Python
  runtime in the prober and a second generator beside the API standard's;
  refused for one generator of atomos's own.
- **TAP or JUnit as the native record**: neither carries stable identifiers,
  places and evidence as fields; both are written from the record.
- **An event stream of atomos's own**: CTRF published its own with 0.4,
  whose tests are CTRF's test objects; a second schema would be one more
  for every reader to learn.
- **Coverage of what ships, without a coverage run**: not feasible for
  compiled code, which carries no counters unless built for it; and a
  variable added to the shipped unit would change what ships.
- **Awaiting every check with a bound of its own** (F2's option a): the
  common practice (NixOS, Hurl, Venom) and simpler to write, but a second
  waiting mechanism beside the settling atomos has, and closer to the
  retries Q-186 rules out.

## Consequences

- `docs/schema/README.md`'s section on one's own assertions, `docs/cli.md`'s
  `atomos test`, `docs/boot/testd.md`'s line format (structured `expected`
  and `found`) and the manual change with each row.
- `logged_by` is removed when steps land (decision 0082).
- Rows M3.149 -- M3.162 and M3.175; M0.30 is widened to people's surface;
  M3.16's "own assertions" part is carried by these rows; M3.19's `result`
  for `atomos test` is M3.149's record.

## Amended 2026-12-23: no plugins

atomos has no plugins ([decision 0311](0311-no-plugins-and-no-webassembly.md),
the owner, 2026-12-23). "Whoever writes a module, a person or an AI agent,
is always offered tests for it" stands, for every module of atomos's
code -- one a person added to their clone of atomos included, which
atomos's own gates then test by every kind as they test atomos's modules.
The plugin in use, tested by itself at the person's place, falls with
plugins. So does the local module of §7 and its table (M3.156, after
M5.34): roadmap M5.34 is dropped, and what a person changes in the
system itself is a module added to a clone of atomos, tested as atomos's
own (narrowed 2026-12-27 by Q-709: a person's own software is a finished
container image, never built by atomos; see below).
People's own tests in the project's YAML, coverage on request and before a
publication and the one result record are unchanged.

## Amended 2026-12-24: what a passing claim was answered by is kept

A green gate could not be read back: the daemon said of a claim that held
its verdict alone, and the effect stage kept nothing of a passing test's
machines (the coordinator, stack 1's landing: `time:nts_served`'s leap
indicator could not be shown; the owner's "known, not guessed"). The
roadmap row M0.268 carries it (the brief passingproof). Since then:

- **Every answer line says its evidence** (`docs/boot/testd.md`, "What it
  says"): `kind=`, what was asked -- the claim's fields -- as `asked=` or
  `asked-digest=`, the raw answer a claim that held was drawn from as
  `raw=` or `raw-digest=`, and `at=`, when the verdict was given. A value
  of at most 256 bytes is said whole; content -- a file's, what a command
  printed -- by its length and SHA-256 alone, however short, as §6 already
  kept `file-contains`'s text out for a secret beside it. The daemon's
  answer type has no `ok` without its raw answer, so that no kind can hold
  without saying what it held by.
- **The record's entries carry it** as `asked`, `raw` and `at_ms`, in every
  report written from it: under CTRF's `extra`, in JUnit's `system-out`,
  in TAP's YAML block and in the event stream's attempts.
- **A machine test keeps it, passed or failed**: atomos-testkit's record
  of each QEMU test keeps every answer its machines said, in the answer
  line's one form, as `claims` -- 2 MiB a test, 64 MiB a run's tests
  together, read from each console redacted once as the record keeps it,
  the run's room booked by what was kept and given back as a record is
  replaced -- and the gate is to bring it home after a green run, without
  the consoles and captures (the coordinator's change of its gate,
  waiting as this is amended). The effect stage ends with the answers
  counted by kind and verdict, and fails a test whose record does not
  keep, in their order, the answers its consoles show its machines said, a
  held answer without its kind, what was asked, its raw answer or its
  time, and a stage that ran targets whose tests kept no record at all
  (`cargo xtask claims counted`). Since 2026-12-28 the stage calls it
  only once its readers take the test daemon's own log: on the shared
  serial console the kernel's messages tear the answers, and a check
  does not land before what it needs (roadmap M0.268). They take it
  since 2026-12-29 (amended below).
- **Every claim a machine test judges leaves one record**: `atomos test`
  says its own verdicts as answer lines of a speaker of its own (`TESTD
  run`), kept as `atomos-test.serial.log` with the consoles, and the
  breaking phase's entries carry what was asked, the breaking verdict as
  the raw answer, and when.
- **One record, its transport the answer line.** The record `atomos test`
  offers its user is this decision's one result record, the CTRF file and
  the reports written from it, which carry each answer's evidence as
  fields; the answer line is how the evidence travels from whoever
  answered to that record, and the form a machine test's `claims` keeps
  it in for the CI, which reads it back by the same definition. The two
  are one record in two places, not two records: every value of the one
  is a value of the other.
- **No content whole, asked or answered.** What was asked is the claim's
  fields; a field that is content -- a page claim's request body, which
  may be a password -- is said by its length and digest alone, however
  short, as content answered is.

What §6 said of values stands: `expected` and `found` are said where a
claim did not hold, `latency`'s always; the raw answer is the evidence of
one that held.
## Amended 2026-12-26: one record for every runner, and "coverage" for one measure

Roadmap M3.230 (archreview-r19 R19-10, with the addenda of r20, r34, r41,
r48 and cioneworld) changes §6, §9 and §10:

- **§6: the record is one library's, for every runner.** The record's
  type, its vocabulary and every form it is written in -- CTRF, JUnit,
  TAP, CTRF Stream and the hardware harness's JSON line ([decision
  0263](0263-the-hardware-test-harness.md), amended the same day) -- are
  `atomos-test-record`'s, a leaf below the command line that the hardware
  harness and the CI's driver link too; `atomos test` keeps only where its
  answers become entries and which form is written to which file. An
  entry is a **conclusion** -- the claim's id, the requirements it
  verifies (the field called `verifies` above), its verdict, its measures
  in named units and its evidence as sentences (the field called `reason`
  above, one sentence a reason) -- and where and how it was asked of a
  machine. The files kept of an answer are its **attachments**, CTRF's
  word, so that "evidence" says one thing: why a claim came out so. Every
  form carries the evidence sentence by sentence -- CTRF's `extra` and the
  stream's beside CTRF's one joined `message`, TAP's block as a sequence --
  and TAP's block the requirements and the measures too, so that a reader
  of any form gets the conclusion back, not only its text.
- **One vocabulary of verdicts.** The closed set above is widened by the
  harness's words and the test daemon's `unjudged` (decision 0152), and
  no other: `held`, `failed`, `unmet`, `not_asked`, `not_built`,
  `held_while_broken`, `not_breakable`, `invalid`, `recorded`,
  `unjudged` and `undecided` (decision 0343: measured and decided neither
  way, to be run again), each one sense; `unmet` (what the claim needs is not there)
  and `not_asked` (it was to be asked and nobody did) are two. Whether a
  verdict lets a run pass is one function of the record, which every tool
  that decides a run's pass or failure reads: `failed`,
  `held_while_broken`, `unjudged`, `invalid` and `undecided` do not. Every format's
  words come from it once: CTRF's status, JUnit's
  `failure`/`error`/`skipped` and TAP's `not ok`/`# SKIP` -- `other`,
  which JUnit and TAP lack a word for, said as skipped where it fails
  nothing, and as JUnit's `error` and TAP's `not ok` where it lets no run
  pass. A test daemon's answer words
  map onto it in one function (`elsewhere` is no verdict); why a red is
  red -- broken, flaky, quarantined, unrepeated, unnamed, foreign -- is the same
  library's vocabulary of classes, which the CI's judging decides.
- **§9 and §10: "coverage" is code coverage alone.** The command this
  record called `atomos coverage show` measures how far a project's own
  tests reach over the surface its machines declare; it is `atomos reach
  show` (the noun `reach` in the command-line standard's closed list, in
  place of `coverage`), the run's record of what it saw `--report
  reach=<file>`, read by its `--record`. The owner's wish of 20:26, the
  reach had from `atomos test`, is that report: `atomos test --report
  reach=<file>` records it as the run happens -- the command-line
  standard's CLI-005 lets a flag add a dependent act that must happen with
  the command's own ([decision 0285](0285-the-command-line-standard.md)),
  and seeing what the tests reached can only happen while they run. What
  is shown of a kept record is a command of its own, because it reads that
  record and runs nothing: `atomos test` with a flag would start the
  machines again to say what the file already holds, and CLI-001 has no
  command below a top-level verb (`atomos test reach`). The proposals stay
  one generator, of a machine's surface; a module's declarations become
  its second subject when 20:09's one kind of module exists, not a second
  generator (roadmap M3.299). A coverage run's code coverage of each
  service stays in that one report, §9's report beside the surface and
  atomos's claims: in the `reach=` record and in `atomos reach show`, in
  rows of their own labelled "Code coverage", two measures each by its own
  word, and `lcov=` and `cobertura=` the code coverage's formats as before
  (the coordinator's ruling of 2026-12-27, folding this amendment onto
  roadmap M3.155).
- **§5: a person's suite's report is read into the same status.** The
  readers of JUnit, CTRF and TAP stay a crate of their own,
  `atomos-suite-report` -- they need atomos's XML and YAML readers, which
  the hardware harness and the CI's driver are not to link -- but what
  became of a case is the record's `Status`, not a second enum of three:
  CTRF's `other` is read as `other`, decided by the one type that writes
  it, and a test daemon says it as skipped, as JUnit and TAP do.
  *Amended 2026-12-27* (coretech-r25 C-FORMATS-1, D-20261226-2153): the
  readers stood apart so that the hardware harness and the CI's driver
  linked no XML reader. One owner per format replaces that reason: the
  readers are `atomos_test_record::suite`, beside the writers of the same
  formats, and `atomos-suite-report` is gone. The cost was measured on one
  build machine in one run, `cargo build --locked -p atomos-xtask --profile
  tooling` from an empty target directory, base and tip alternating, two
  rounds: the driver links 78 crates instead of 76 (atomos-xml and
  quick-xml), and its binary is 148,325,672 bytes instead of 145,557,928,
  2,767,744 more (+1.9 %). The build took 66.6 and 86.6 s against the
  base's 70.2 and 73.9 s; the difference lies within the spread of the two
  rounds, and no cost in time is claimed.
- **The QEMU part.** A QEMU test's evidence (roadmap M0.268) -- its
  timeline, its programs' timelines, its consoles and what it left out --
  is the record's QEMU part, `atomos_test_record::qemu`: its layout, the
  names it is found by and what a test's time is spent on, one definition
  that atomos-testkit's harness writes by and the CI's driver reads by.
  Its entries in the record -- the kept files as attachments, each
  machine's QEMU command line, a failed claim's guest journal -- and the
  CI's per-test events, an entry's class and its run's conditions are
  roadmap M3.298 and M3.300.

## Amended 2026-12-27: a person's software and suites come as finished images (§5, §7)

The owner, 2026-12-26, 21:06 (Q-709, D-20261226-2106; [decision
0371](0371-the-image-store.md)): software of a person's own reaches atomos
only as a finished container image, named from a registry or built on
their own computer and handed to atomos for the build; atomos never builds
it from source. Whoever needs something in the system itself changes it by
the commands and modules atomos gives them. So:

- **§7's first point** reads as amended above: the module's build, and
  M3.156 with it, is gone for a person's software, and the note under
  0311 above is narrowed to what a person changes in the system itself.
- **§5, a machine of the test world alone** (M3.153) carries no
  interpreter for a person's suite (the owner at 21:06, asked whether
  such a machine might carry one: no exception). A person's suite -- one in
  Python, JavaScript or a shell, with pytest, Playwright or k6, as much as
  a compiled one -- is software of their own, so it comes as its own
  finished container image, as any software a person brings does, and
  runs as a workload of the test world; its report is read as M3.153
  reads a command's. What the test world lacks for that -- a workload that
  only the test world runs, its image brought in through the image store,
  its report taken from it -- is roadmap M3.302.
- **§9 is unchanged:** Q-709 settles where a person's software comes from,
  and takes no built path away; the coverage of a person's programs stays
  as M3.155 has it.

## Amended 2026-12-29: the daemon's lines read from its transcript

QA's run of stack 2b read a summary the kernel had printed into on the
shared serial console (`0 unjudged[   32.244018] clocksource: ...`) and
called it false (the brief consolesummary, roadmap M0.648). Since then the
evidence of what a machine's test daemon answered is its transcript, not
its console: every line the daemon says is also written as a numbered
record of its length onto a virtio-serial port it alone writes, which QEMU
appends to a file of the machine's own (`docs/boot/testd.md`, "Its
transcript"). Every judge of the daemon's lines reads it -- the test kit,
`atomos test`, a test's record, whose `claims` are read from each
transcript, which it keeps beside its console, and the claims job -- and
fails, naming the file and the tear, where a record is lost, cut or no
record at all, never reading past one. The console stays the people's and
the evidence of everything else the machine said (§6 above, "The evidence
is the serial console of whoever answered", reads so for all but the
daemon's own lines; REQ-TEST-893).
