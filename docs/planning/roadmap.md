# Roadmap to 1.0

Every planned item, from round 15 ([V0 ... V12](round-15.md)), round 14's
leftovers, the old status page, and [round 16](round-16.md), in one place.
1.0 ships when every row is done (round 16): nothing is cut to meet a date.

- **Days** are the builder's estimate of autonomous work; **done** is the
  share finished, committed and merge-green on `main`.
- An item that is dropped or changed keeps its row with the reason, so
  nothing planned disappears.
- The status page is generated from this file: the total is the
  days-weighted share done, a milestone's bar likewise, and the end date is
  the days left divided by the measured pace.

Order (round 16, the builder's call): the foundation first, because every
later block runs through its gates; then the language and releases every
module is written against; then the cluster core and what stands on it;
the installer and the build service; the rest as dependencies fall.
Blocked items are interleaved while a block waits.

## M0 -- Foundation: gates, tests, process

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M0.1 | `develop` branch, feature branches, worktrees, CONTRIBUTING synced (§9: main, develop and `feat/<block>`, rebased, never merged) | 0.5 | 100 | round 16 |
| M0.2 | Rule registry: every checkable rule a gate, unmapped rules fail | 3 | 0 | round 16 principle 7 |
| M0.3 | The sandbox's NoNewPrivs blocker resolved (tests need newuidmap). **Reversed 2026-12-12** (Q-375, decision 0055): package steps need `newuidmap` again, and where `no_new_privs` is set a build succeeds from cache hits alone | 0.5 | 100 | 2026-12-05 finding |
| M0.4 | Per-checkout acceptance workspaces and a memory reserve. Done: each test's directory named for its checkout too (`atomos-qemu-<6 hex>-<test>`); `ATOMOS_ACCEPTANCE_RESERVE` for the megabytes a gate keeps; the effect stage says when machines another run started were booted beside it, looked for every half minute. The merge tier still boots alone: separate directories end the collisions, not the contention | 1 | 100 | round 16 |
| M0.5 | Gate runner: merge tier in the background on develop, main fast-forwarded on green | 1 | 0 | round 16 |
| M0.6 | Split the slowest acceptance tests, run in parallel, faster without dropping checks. Done: the three slowest read for where their time goes (2026-12-07: the breaking boot, the disturbances' full rounds, a second build); the containers test's second build gone; the gateway's tampered image asked only what it tampers with; the vaulted machine built once; the router and its client built at once; each network's ports asked beside the others'; a claim a test says fails where it runs not waited for; a broken page or handshake refused with a reset rather than dropped; coverage built once. The merge tier 3574 s -> 3198 s (effect 2446 s, peak memory 35.8 -> 30.7 GiB; the router 844 -> 525 s, the vaulted machine 1271 -> 1041 s). Read again (2026-12-07): the gateway's test is its breaking round, 84 claims of the prober's in 422 s one after another -- six scans of every port 27.5 s each; the containers test is its six full rounds after the disturbances, about 480 s, each scanning every port again (Q-187). Left: breaking the claims of different networks beside each other (a line that carries several asks, a table per claim, the breakers that swap the whole ruleset alone; about a day, 10 to 15 % of the test-seconds); the WLAN test (822 s) read | 3 | 60 | round 16 |
| M0.7 | Coverage measured once per run; one rule, 100 %, exceptions documented. Done: every line of a crate's own source, by fixed tests, in one run (the workspace's second run gone, 96 s); `ci/coverage-exceptions.tsv` (atomos-init's main, sys and machine_id, each with what, why and how instead) and `ci/coverage-gaps.tsv` (each file short when the rule came in, only ever lowered) | 1 | 100 | round 16 |
| M0.8 | Coverage gap closed to 100 %. Measured 2026-12-07: 12,933 lines in 199 files (engine, testd and cli the most); 10,458 on 2026-12-08, each line closed by a test that claims it; the list of gaps empty when done, lines a test reaches only by its timing (watchdog, log) made certain | 6 | 20 | round 16 |
| M0.9 | Mutation testing over the whole workspace, 7 nightly shards. **Changed 2026-12-12** ([decision 0059](../decisions/0059-the-test-strategy.md)): no nightly shards in any stage; the server runs the mutants of all the code round after round, the crates changed since the last round first (M0.28) | 1 | 0 | round 16, 0059 |
| M0.10 | Every surviving mutant closed | 6 | 0 | round 16 |
| M0.11 | The release tier's runner on the dedicated test laptop (Q-326; formerly the nightly run, Q-313): `--tier release` started there, at night where it suits, its results analysed, failures turned into tasks; long fuzzing and the mutants of all the code moved to the router's VM (M0.28). **Changed 2026-12-12** ([decision 0059](../decisions/0059-the-test-strategy.md)): stage 3 runs continuously against the newest `develop`, one to two days a run, every green run a release candidate; the release agent's | 2 | 0 | round 16, Q-313, Q-326, 0059 |
| M0.12 | Build caching regression found and fixed; cache-hit gate with a time bound. Done: the gate (the flagship built again where it was built: every step from the cache, within a minute, the same bytes); on develop the regression is not reproduced (2026-12-07: `ci` 16 of 16 steps from the cache in 4.3 s, the office gateway 28 of 28 in 1.4 s); settled by the owner (Q-312) | 2 | 100 | round 16 (owner's finding) |
| M0.13 | Booted-cluster snapshots for tests, readiness gates, one cold boot kept | 4 | 0 | analysis point 3 |
| M0.14 | Fresh-agent review per block | 0.5 | 0 | round 16 |
| M0.15 | Status page (German, Gantt, realistic date) and its phone artifact | 1 | 50 | round 16 |
| M0.16 | Each test shown as it passes, never in waves; test runs parallelized further | 1 | 50 | 2026-12-06 |
| M0.17 | Every test kind on both sides (atomos, and the images it builds) inventoried; hard gates that every component has its required kinds and each passes. Done: the inventory; the core list fails on a path that is not there; the image reader fuzzed (a bug found and fixed); property tests for pppoe, keyring, https; the installer stub tested; unbroken claims only of a fixed list of kinds; each module names its claims, and every claim is a module's, read from the derivation as Rust and from every configuration's derived claims (two claims found nobody's); each crate's test kinds a table held to the tree. Readers of foreign input made core: the PPPoE frames, the DNS messages, the disk images, the ESP and modules.dep, the package indexes, the registry conversation (against a registry the tests stand up); the HTTP head, the vault file, the systemd name and the control group read to the line, beside glue that is not. Mutants: frame.rs 114, none surviving. The core held to fixed tests, measured without the property tests. The distro release stage, its first run passing (M15.8). Left: mutants for the other readers | 4 | 92 | owner's rule 2026-12-06 |
| M0.18 | The codebase kept tidy: dead and outdated code removed whenever a decision changes | 1 | 0 | owner's rule 2026-12-06 |
| M0.19 | The build report names, for each step not taken from the cache, why: atomos changed, the archive moved, `--fresh` -- and the step changed, a step before it changed, its result let go, no build before | 0.5 | 100 | Q-312 |
| M0.20 | Exactly three CI stages (Q-326, replacing Q-313's nightly): CONTRIBUTING §10 and the CI docs rewritten; stage 1 the fast stages and the tests of the changed crates and their dependents, in 1-3 min; stage 2 per finished feature with fuzz runs of two minutes a target; stage 3 per release on the laptop, ageing and the mutants of what changed since the last release in it; `outstanding` down to three gaps (Q-322); every check placed, none dropped; each stage's time measured and an overrun reported. **Changed 2026-12-12** ([decision 0059](../decisions/0059-the-test-strategy.md)): Q-326's tiers give way to the three stages of 2026-12-12 -- stage 1 compiles nothing, stage 2 boots no VM and fuzzes nothing, stage 3 runs continuously on the laptop; CONTRIBUTING §9 and §10 rewritten to them, the script's rework is M0.38 | 3 | 70 | Q-313, Q-326, 0059 |
| M0.21 | The test laptop's image, built with atomos: booted from a USB disk, SSH by key alone, firewall, the toolchains and QEMU/KVM, Linux 6.6 or newer, lid closed without sleep, no secrets; a short guide. Done (2026-12-08, outside the repository, ~/tcc/nightly-laptop): the image built with atomos and the guide; `atomos test` holds all 225 of its claims since stand-in disks (M3.24, 2026-12-09), disturbed and broken alike. Left: the owner writes it onto the SSD (D2), then the toolchains on its work disk | 1.5 | 80 | Q-313 |
| M0.22 | The QEMU acceptance runs instrumented, their coverage merged with stage 1's (Q-316); `qemu.rs` and the host parts of the CLI off the list of gaps; a measurement of the code in the guest (testd) | 2 | 0 | Q-316 |
| M0.23 | Fault injection for every error branch (Q-315): data and security first (vault, keys, image writing, permissions), seams in test builds only, exceptions single and justified per line | 8 | 0 | Q-315 |
| M0.24 | The test kinds placed in the stages, with each one's duration, and the coverage matrix of kind against crate and module, as a page for the owner's acceptance | 0.5 | 80 | owner, 2026-12-08 |
| M0.25 | Ageing tests in the release tier (Q-326; the long run of the virtual clock first): hundreds of reboots and resets, clock jumps across expiries, the new year and a leap day, disks and logs filled and emptied many times, growing data, ZFS over time (Q-367), updates and rollbacks once V7 exists; every claim still holds and growth stays bounded | 3 | 0 | owner, 2026-12-08 |
| M0.26 | 100 % coverage and mutation testing for all code, the 80 % bound an intermediate state; the test-kind gates (M0.17) raised to it; modules without fault injection or with the boot test alone closed (Q-318) | 4 | 0 | Q-318 |
| M0.27 | The commit tier's three minutes for a change outside crates/: ci/affected.py reads the paths each crate's sources name outside it, resolved as the compiler and the tests resolve them, and gives a change to the documentation or an example only the crates that read it -- a test's read its crate's alone, a library's or a build script's its dependents' too; a crate that names the repository's root is refused (measured 2026-12-08: 538 s where a change reaches every crate). Done: the reads, the refusal, the four root reads named; a module's page now tests atomos-config alone, and another crate's fixtures test the crates that read them, which no change to them did before. Left: CONTRIBUTING's sentence (F18) | 1.5 | 90 | F11 measurement |
| M0.28 | The router's VM for long fuzzing and the mutants of all the code, a development aid and no stage (Q-327): QEMU/KVM on the router, a Debian 13 VM on a fixed 50G zvol, its own network 192.168.3.0/24 (out to the internet, in from the LAN by SSH alone), core 0 left to the router, starting and stopping with it (2026-12-09); the runners in it and the daily collection, the QA agent's. **Changed 2026-12-12** ([decision 0059](../decisions/0059-the-test-strategy.md)): permanent, not a development aid -- the one place for fuzzing and mutation, around the clock, the targets rebuilt at a new `develop` state, the changed crates first, results mirrored into the dashboard | 1.5 | 50 | Q-327, 0059 |
| M0.29 | The overview of every test: each with its duration and the stages it runs in, each stage's total and what it holds, and the router's VM -- an HTML page for the owner, its durations measured on this machine | 0.5 | 60 | owner, 2026-12-08/09 |
| M0.30 | Coverage for every kind of test, of atomos and of the images (Q-333): for an image, the share of the configuration's statements and of what the build puts into it that a claim asks, and the share of claims a breaker shows can fail, each a number with a gate at 100 % and named exceptions; the programs in the image measured during the acceptance tests (F14); one report beside the code's coverage | 4 | 0 | Q-333 |
| M0.31 | Power-loss tests: a machine cut off hard in an update, a backup, a vault write, a filesystem write, and coming up whole with every claim holding (Q-335) | 3 | 0 | Q-335 |
| M0.32 | State-model tests for every critical aspect -- update, fallback, installer, vault, backup: random sequences of power loss, restart, abort, full disk, full memory and an overloaded processor held to a model (Q-335) | 4 | 0 | Q-335 |
| M0.33 | Upgrade paths across several versions with data in them, in the release tier (Q-335; M9, V12) | 2 | 0 | Q-335 |
| M0.34 | The vulnerability scan after every build, its findings in the build's summary, and every build ending with the hint to test its image with `atomos test` (Q-335; M4.3) | 1 | 0 | Q-335 |
| M0.35 | The atomos API Standard (Q-355), before the first API: the written standard in `docs/api/standard.md` -- Microsoft's, Google's AIP and Zalando's guidelines merged, IETF RFCs normative, the precedence and the table of conflicts, the dialects' rules; a lint in Rust (`xtask`), a diff for breaking changes against the last release, fuzzing from the specification; every rule with its check | 7 | 0 | Q-355 |
| M0.36 | The gate "no persistent local action" (Q-354): every verb of the CLI run on a device in a VM test, its state compared before and after | 1.5 | 0 | Q-354 |
| M0.37 | Example holders for every role, edge cases for every kind of runtime data, a Management Server in the test project, claims on them | 4 | 0 | Q-356 |
| M0.38 | The pipeline reworked to decision 0059's three stages: stage 1 compiles nothing (`commit`, `format`, `lint`, `unsafe`, `deps`, secrets, the docs' structure) within three minutes; stage 2 per finished block over what it changed and its dependents, no VM, no fuzzing, no mutation; stage 3 continuous on the laptop over everything; the docs check built out in every commit | 3 | 0 | 0059 |
| M0.39 | The secrets scan in stage 1: keys, passwords and tokens by pattern and entropy, vault files only encrypted, with a breaker each | 1 | 0 | 0059 |
| M0.40 | Stage 3 finds its cause itself: on a red run the failed test alone on halved ranges of history, to the block and then the commit as far as it builds; changed modules tested first; a flaky test the next task | 1.5 | 0 | 0059 |
| M0.41 | Fuzz finds become regression tests run in stages 2 and 3; finds and surviving mutants become plan tasks per crate, mirrored from the server into the dashboard | 1 | 0 | 0059 |
| M0.42 | The command line end to end in stage 3: every option of every command, without a person, once in full | 3 | 0 | 0059 |
| M0.43 | The performance of atomos in stage 3: build time cold and warm by phase and module, the cache's hit rate, the algorithms' benchmarks, compile time; the release before and the candidate measured in turn in the same run, repeated, only significant differences reported, the host's load named | 3 | 0 | 0059 |
| M0.44 | The performance of the images in stage 3: start time, memory, size, databases, web services, input and output, network, against baselines, measured as M0.43 is | 4 | 0 | 0059 |
| M0.45 | `atomos test`'s full arsenal in stage 3 against every image of the example library: function, the security analysis, penetration tests, the migration from the last release, the restore from a backup | 6 | 0 | 0059 |
| M0.46 | The example library: projects from an embedded device through a router pair, a workshop and a desktop to a cluster over several sites, each built and started by every release | 5 | 0 | 0059 |

## M1 -- Bookkeeping and the brain

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M1.1 | Round 16 recorded: decisions 0045-0049, questions settled, this roadmap | 1 | 100 | round 16 |
| M1.2 | decided.md's stale "Left:" entries, rows marked not built that are built, projects.md. Done: three stale entries (WireGuard's peers and prober, the image's half of the CA with client certificates, PPPoE and `build --test`); projects.md says atomos reads a project file, its example declares both gateways | 1 | 100 | V0 |
| M1.3 | CONTRIBUTING: round 15's rules (3.1, 3.4, 3.5, the ninth exception) and round 16's | 1 | 0 | V0, round 16 |
| M1.4 | Superseded docs and modules marked (Podman, Caddy, dnsmasq, apps, SPDX). Done: the containers, caddy, dnsmasq and apps pages and the containers, reverse-proxy and apps plans each say what replaces them; the last SPDX mentions say CycloneDX | 1 | 100 | round 16 |
| M1.5 | Architecture review of the crate structure, refactored where sensible | 4 | 0 | round 16 |
| M1.6 | The apps module, Podman and Caddy removed with their tests, now and without rewriting (Q-314). Done (F12, develop ba7d66ec): the apps, caddy and containers modules with Quadlet, the container realm, the just-in-time exception and the runtimes; ACME, `exposure`, `served`, `public` and nine warnings; a database test in place of the containers'; a class refused a database of the internal CA, as it was a site; the probe's verdict on a port by the handshake OpenSSL established, a closed or reset hello no evidence | 1.5 | 100 | 2026-12-06, Q-314 |
| M1.7 | F12's follow-ups: a claim that the internal CA's root lasts, held by what holds the root now that no site serves it; a QEMU target for the `http` test kind; `audit:` beyond 443 for targets without SSH; testd's settling time measured again without Caddy. Done: `trust:root_lasts` on every machine that trusts the root, sixty days held equal to the keyring's watch; `audit: <name>:<port>`, met as a page on 443, as PostgreSQL on 5432 and bare elsewhere, the vaulted machine's clock audited on 4460; the settling time measured (0084), sixty seconds for the daemon and the prober; `http` asked from a machine served by the world in a test, the behind desk asking a page through its router (6c3ef6c5) | 1.5 | 100 | F12 |

## M2 -- Releases

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M2.1 | Host CLI static for musl, libraries vendored | 2 | 0 | 0045 |
| M2.2 | Clean trixie chroot builder in a user namespace for the image programs | 3 | 0 | 0045 |
| M2.3 | xtask crate: build everything, `dist` | 2 | 0 | 0045 |
| M2.4 | Archive and one-command installer, README, JSON Schema in the release | 2 | 0 | 0045 |
| M2.5 | Nightly releases to ~/atomos-releases, SemVer nightly tags | 1 | 0 | round 16 |
| M2.6 | CycloneDX writer replaces SPDX (image, atomos, containers) | 2 | 50 | 0046 |
| M2.7 | A build from a record (Q-328): `atomos build` given an earlier build's record takes exactly its inputs -- the base image by digest, every package by version and SHA-256, the archive's state -- from the cache or from snapshot.debian.org at the archive's moment, never the archive as it is now, and refuses where an input cannot be had as recorded. Done: `atomos build --from-record <record>`; the record is the lock list, carrying each release file with its date and every index by hash and size, the state their digest; the atomos's version, the configuration's name, every variable and every step's key held to the record before anything is fetched; the base image by digest; each release file from the first import of snapshot.debian.org after it was signed (`/mr/timestamp`), verified as of that import and held to the recorded state line by line; indexes and packages from the cache, else from those imports, a package only where the record names it; the finished image's packages and rescue shell held to the record; every refusal named and tested without the network, and checked once by hand against the live archive and snapshot.debian.org. Left: the toolchain and the source state in the record (Q-328 names both; how the source state is named is open); a variable from a command is refused when it answers otherwise rather than taken from the record; a base image the registry no longer serves is refused in the registry's words; a build from a record in an acceptance run | 3 | 70 | Q-328 |
| M2.8 | Reproducibility in full (Q-328), the release tier's check: the second build in a fresh sandbox with no cache, its path, user, time, time zone, locale and number of cores changed on purpose; the images and the atomos programs compared byte for byte; a difference named by file and cause (diffoscope) | 3 | 10 | Q-328 |
| M2.9 | Signed release artefacts: binaries for every target, signed, each with its CycloneDX bill of materials and a record of provenance (SLSA) | 2 | 0 | 0059 |
| M2.10 | Reproducibility across two machines: the laptop and the development machine build the same image and the same programs, compared byte for byte | 1 | 0 | 0059 |

## M3 -- The language and the command line

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M3.1 | Jinja out of the YAML, `${name}` substitution, Jinja in templates only; `atomos-template`'s `yaml.rs` and the YAML half of the fuzz target `render_operator_template` go with it | 2 | 0 | Q-270 |
| M3.2 | JSON Schema of the configuration, published | 2 | 0 | Q-270 |
| M3.3 | `atomos init` interactive, domain asked, project layout, git | 2 | 0 | Q-271, Q-278 |
| M3.4 | Commands: render gone, settings check into validate, scan/failover names, vault verbs | 1.5 | 0 | round 16 |
| M3.5 | Keys derived by the build (CA, WireGuard), rotation verb. Done: the build makes what the machine needs and the project's vault lacks -- the internal CA's root, each access's server key, both ends' keys of a link -- once, a step of the route and a row each under "Made by this build"; `atomos test` builds the same way; `vault ca` and `vault wireguard` gone, `atomos vault rotate <entry>` makes a derived entry anew, names the machines to build again and refuses an entry a person put in. Left: `vault postgres`, which the decision also takes away, stays until the owner says how a client outside the project gets its certificate | 1.5 | 90 | round 16 |
| M3.6 | Three finding tiers; the 37 warnings audited, merged, one tier each. Done: acknowledged findings said grey with their reason; the three tiers written in the warnings overview; the catalogue, 29 entries now, audited (2026-12-11) -- overlaps removed with the services and apps and by M3.28, the look-alikes answering exclusive situations | 3 | 100 | round 16 |
| M3.7 | Rulebook: services never programs, uniform structure rules, checked | 2 | 0 | round 16 |
| M3.8 | Reference configuration with every field; multi-machine example | 2 | 0 | V1 |
| M3.9 | Class rule 4 (nothing unique in a class image); rule 5. Done: a class's vault reached only through a wireless network's passphrase and the backup's two keys, each a reference that cannot name an entry atomos keeps for one machine (the backup's held to it now too); no tunnel, link, CA key or fixed address for a class; its host name filled at boot, and a `hostname` in its settings refused at its line, the rest of them its device's wiring and disks; machine ID and host keys made at boot, refused in any image by its audit; each refusal a test of its own; rule 5: each device backs up to a repository of its own, under the name it made at boot. Left, with the installer: the runtime vault's key, which a class's devices derive from the one vault their image carries | 2 | 85 | V2 |
| M3.10 | Display names per device. **Changed 2026-12-12** (Q-380): runtime data, an attribute of the device record, never in the project file or the image | 1 | 0 | Q-273, Q-380 |
| M3.11 | Domain required wherever networks are served | 0.5 | 100 | Q-278 |
| M3.12 | `SOURCE_DATE_EPOCH` image date: from the release's own suite (trixie's `InRelease`), in the archive's state and the record; every account a package makes is dated so, held at L3 (2026-12-09) | 1 | 100 | Q-277 |
| M3.13 | Base image upgraded from verified indexes, cached per archive state. Built: the apt module's upgrade step, first of every package step, kept under the archive's state; the record's `upgraded` and the summary's count | 1 | 100 | Q-284 |
| M3.14 | Minimum requirements (boot and run) in every build's summary. Built: the build summary's Memory row, the amount every acceptance test boots in; a run need per module waits for the modules that need more (k3s, Ceph, monitoring), and the installer's refusal for the installer | 1.5 | 50 | Q-289 |
| M3.15 | Bounded service areas | 2 | 0 | Q-229 |
| M3.16 | Test kinds: trunks, scanner, own assertions, permutations | 4 | 60 | W12, old page |
| M3.17 | Device certificates from the vault, a certificate per service. **Replaced 2026-12-12** by M18.10-M18.12: atomos CA issues them (Q-345) | 0 | 30 | V3, old page |
| M3.18 | Module scope widened: a far more complete OS-level surface | 8 | 0 | round 16 |
| M3.19 | `--json` on every command: a versioned schema, documented exit codes | 3 | 0 | 2026-12-06 |
| M3.20 | Everything interactive in the TUI, easy to navigate; every action also a command | 4 | 0 | 2026-12-06 |
| M3.21 | `atomos doctor`: every requirement and its state; checked by capability before every build and command that needs it, the version in the message; one place in the code, the docs generated from it (Q-318) | 2 | 0 | Q-318 |
| M3.22 | Native services (Q-314): software brought in with a checksum or signature, its own systemd units under safe defaults, device access without root, data by subvolume name, logs into the pipeline, updates the atomos way, dependencies between services; a guide with a web service, a kiosk with a desktop application and an IoT device on GPIO. Done (2026-12-09, first slice): the `services` block -- `name`, `package`, `command`, `ports`, `reachable_from`, `reads` -- and the module that writes each unit under the baseline (a user systemd makes up for it, a `/dev` of its own, the one capability that binds a port below 1024), takes back the units its package enables, and opens its ports through the one list of openings; the refusals in the schema and the coherence check (an exposed network, a port another service or atomos's own answers on, the package said twice, a name an account has); claims at L2-L4 with breakers, the oracles `systemd-analyze verify` and `security` under 2.0; [the module page](../modules/services.md) with the release page of Q-332. Left: an acceptance test that boots a service, its faults; software with a checksum or signature; device access; data by subvolume name; dependencies; updates; the guide | 5 | 30 | Q-314, Q-332 |
| M3.23 | `atomos doc` with the target hardware and its changes over time; the actual state from fleet management (scoped in a question of its own) | 3 | 0 | owner, 2026-12-08 |
| M3.24 | `atomos test` stands in a blank disk for every mount by label or UUID, of the file system it names, so a test answers the mount claims too (the laptop image's three unanswered ones, 2026-12-08). Done (2026-12-08): a `mount` line in the world, a sparse disk per file system holding the empty Btrfs atomos writes for a pool (no host program, §3), with its label or UUID and every subvolume its mounts name, handed to the image after its cards; `a_build_with_test_places_what_ships_and_then_tests_it` holds two subvolumes of one label and a mount by UUID. A FAT serial and a nested subvolume are not stood in and their claims said not asked (M3.25) | 1 | 100 | 2026-12-08 finding |
| M3.25 | `atomos test` stands in what M3.24 leaves unasked: a FAT volume for a mount by a FAT serial (the FAT writer given a volume serial), and a subvolume below another (atomos_image::btrfs writing the directories between, checked against `mkfs.btrfs --rootdir` as the rest is). **Dropped 2026-12-12** (Q-367, Q-370): no Btrfs; the test world's stand-in pools are created at the first start, M19.5 | 0 | 0 | 2026-12-08 QA review of M3.24 |
| M3.26 | What the internet is to a network, in named values (Q-330): `internet: none | outbound | exposed` on the project's and the machine's networks, `public` read as the old spelling; an outbound network gives the default route and takes inward services from its own subnet alone (IPv4 range, IPv6 link-local), its subnet from `range` -- now writable on a network somebody else runs -- or a fixed address; `validate` refuses an inward service on an outbound network whose subnet nothing says; a desk's derived way out is outbound | 3 | 100 | Q-330 |
| M3.27 | The configuration's principles written down (Q-331) -- semantic names and values, defaults, one spelling for one thing, translation of old spellings, guards checked across the project -- and every module held to them, the deviations found and mended; written in the rulebook (2026-12-09), each translation said as the warning `former-spelling`; the audit of every block done (22 findings, 2026-12-09), a route from an exposed network refused; the network guards checked across the project -- each fixed address one host's and outside the run handed out, ranges and subdomains one network's, a VLAN id one network's per site; a fixed address told its resolvers; four spellings aligned (2026-12-09) -- a subvolume's `mount` now `path`, as a mount's; `backup.every` a duration in whole days, 1d to 30d, as `dyndns.every` is; the references named for what they refer to, an SSH grant's `user`, a client's `database`, a machine's `network` in its file; a project test's asking machine `machine`, `from` a network alone -- each former spelling translated by one reader, and a machine and a network of one name refused; a single machine's address on a network the project provides derived from its name (2026-12-09), outside the run handed out and past every host held, the names in their order, said among the decisions and answered by the provider's resolver; a tunnel no machine ends refused; two more spellings aligned (2026-12-10) -- PostgreSQL's connections said as a firewall group's, `concurrent`, and a test's `dhcp` a run of addresses or `any`, a network's range read as its run -- PostgreSQL's `timeout` found a duration already; backup.to a project target only; no machine without a project, said anywhere; the other findings left | 4 | 70 | Q-331 |
| M3.28 | A service the internet reaches (Q-336): `reachable_from` names the internet like any network, no acknowledgement; warned, with the reason, only for services that have no business there (DHCP, DNS, NTP, databases, administration); a limit per sender by default where it fits; services, never ports, throughout; the build report and `atomos doc` list every public service of the project. Built: the refusals gone, `reached-from-the-internet`, a per-sender limit on every opening (IPv6 by the /64 from the internet), the `exposure` decision service by service, and `atomos validate`'s list across the project; `atomos doc` lists it once M3.23 builds the command | 3 | 100 | Q-336 |
| M3.29 | Six former spellings aligned, each translated (Q-337): `mirrored`, `mode` as quoted octal and `owner` as a name, `wlan`, `holds`, `dyndns2`/`rfc2136`, pools encrypted by default once the vault opens by itself ; five done (2026-12-11): `holds` (758aaec2), `wifi` and its claims (68eb035d, 6676ee4d), `dyndns2:`/`rfc2136:` (6bd1d44a), `mirrored` (d85863bb), quoted octal modes and named owners (7a26cc4c), each former spelling read and said. The sixth, pools encrypted by default, waits for M8.4: no pool is encrypted yet (Q-131 is decided, not built), so a default of `encrypted` would promise what no build keeps; it moves there | 2 | 100 | Q-337 |
| M3.30 | Warnings and acknowledgements weighed by the risk analysis (Q-338): every deviation's severity from the machine's role, services, reachability and data, each warning saying why here; built on M5.16's per-machine analysis. Built: each weakening warning weighed by the factors on its own path (`risk::Weighed`), required from two, said with its factors; an acknowledgement no longer needed said so | 3 | 100 | Q-338 |
| M3.31 | The codebase held to one written structure (Q-339): an audit of the workspace, crates, modules, files, names and ways of writing and testing against established enterprise Rust practice; the rules written into CONTRIBUTING where none rules, each deviation mended; a guard in CI wherever a rule can be checked; audited (2026-12-10, 33 findings, [code-structure.md](code-structure.md)), the rules written as CONTRIBUTING §5d, 23 slices to mend; slice 1 done (2026-12-10): the lints that were free at `deny`, every suppression an `expect` with its reason, the `test_` names, the public structs of mixed fields, `foo/mod.rs` throughout; slice 2 done (2026-12-10): every dependency versioned once in `[workspace.dependencies]`, one manifest shape, each description its sentence in §5, the duplicate testkit edge and the musl target gone, held by the `deps` stage; slice 3 done (2026-12-10): QMP and the paths of QEMU and OVMF in the product, a crate of their own (`atomos-qemu`) that `atomos test` and the harness both use, the testkit a development dependency only and starting QEMU by its absolute path, held by the `contract` stage's direction table; slice 4 done (2026-12-10): every error says its cause once, a daemon's journal line with each cause under it, a module's main error `Error`, the errors derived with `thiserror` but the template engine's, which waits for the owner, held by the `contract` stage; slice 5 done (2026-12-10): the libraries' string errors listed in `ci/string-errors.tsv`, which only shrinks, and the engine's typed, one enum a module, with the error of its fetch callbacks, held by the `contract` stage; slices 6 and 7 done (2026-12-10): every other library's string errors typed -- atomos-image's, its `squashfs::Compressor` trait's with them, and the smaller crates' -- and the list empty; slice 8 done (2026-12-10): every test's directory a `tempfile::TempDir`, under `CARGO_TARGET_TMPDIR` in an integration test, no drop guard written by hand, `tempfile` a development dependency with its decision record (0052), held by `disallowed-methods` in `clippy.toml`; slice 9 done (2026-12-10): a helper two test files of a crate need in its `tests/common/`, two meanings under one name named apart, held by the `contract` stage; slice 10 done (2026-12-10): one `#[cfg(test)] mod tests` a file, last, imported by name; the name `tests` the test module's alone; every test named as a sentence; one ignore reason for an oracle, oracle tests with their topic, a feature gate once per file or target; a case count a test sets itself in one spelling and with its reason, held by the `contract` stage; slice 11 done (2026-12-10): names -- a variant's word `word()`, a value's text its `Display` and its sentence `said()`; an error bound as `error`, never `e` or `err`; identifiers in British English, no abbreviation the glossary does not list; a configuration block's module named for its key under `coherence/` as under `schema/`, and no two sibling modules apart only by inflection -- held by the `contract` stage; slice 12 done (2026-12-10): parsers -- every parser `read`, pure, returning a typed `Result`, its input `&str` for a format that is text by its own definition and `&[u8]` for the rest (§7 amended); a conversion that fails only by not being one of its kind `FromStr`; the fuzz target `parse_config` renamed `read_config`, held by the `contract` stage; slice 13 done (2026-12-10): format scripts -- every derive in one order, std's traits as std documents them, serde's, any other crate's by name, the error derive last; a scope's imports one run of std, external and workspace crates, the crate's own, and re-exports, a blank line between groups -- mended once by `ci/source-order.py --fix` and held by the `format` stage; slice 14 done (2026-12-10): every file of a crate's `src/` with its `//!`, every item visible beyond its module with its `///`, atomos-jinja's 23 files and 66 items among them, held by the `contract` stage; slice 15 done (2026-12-10): atomos-jinja's names -- its abbreviations and American spellings gone but the filters a template writes, its compiler's parser `read`, its `utils` four modules named for what they hold, its re-exports written as every crate's -- held by the `contract` stage; slice 16 done (2026-12-10): no `#[non_exhaustive]` and no `#[macro_use]` in the workspace, every `unreachable!` saying why, held by the `contract` stage; slices 17-19 done (2026-12-10): no file over 3,000 lines -- config's four test files a module a block, testd's prober a file a kind of check, the sandbox's owners a file a family of system calls, the cli's testing and acceptance helpers apart from the tests -- held by the `contract` stage's `ci/long-files.tsv`, which only shrinks; slices 20-23 done (2026-12-11): one public path an item and no crate's items re-exported by another; data in `data/`, fixtures by topic, no crate reading another's tests; hex through the `hex` crate (0053), the mount table, the build scripts' epoch code and the journal's lines each in a crate of their own (`atomos-mounts`, `atomos-epoch`, `atomos-journal`); a test's timeout one of the testkit's four categories -- each held by the `contract` stage. What the slices left: abbreviations the word guard does not yet list (`args`, `ctx`, `expr` and the like), the fields rule 13 does not count, atomos-jinja's hand-written error (the owner's), and the daemons' main paths (M3.32) | 23 | 100 | Q-339 |
| M3.32 | A daemon's `main` a function of its journal and its environment, so that unit tests reach the paths only the effect stage reaches today (QA, 2026-12-11: the say! lines of dyndns and the keyring, eight-odd uncovered lines a daemon). Done (2026-12-11): dyndns's loop body takes the clock, its keeper and a journal (00583a9e, 170 to 118 uncovered lines); the keyring's hand-over, the runtime vault's place and its tables take their socket, pool test and directory (8bcee79d, 192 to 147). What is left uncovered is the wiring to systemd, the vault's opening and the threads, which the effect stage drives | 1 | 100 | QA finding, 2026-12-11 |
| M3.33 | Configuration, runtime data and observed state written down (Q-356): the names, the criterion, the invariants, role and group, the boundary of local actions, client PCs as runtime data (Q-357); the rules in `docs/schema/rules.md`, each with its gate; the runtime vault renamed the device vault | 2 | 0 | Q-356, Q-357 |
| M3.34 | `roles` and what refers to them -- SSH, elevation, WireGuard profiles, the firewall, printing, views -- checked at build time, in the JSON Schema, documented with examples | 3 | 0 | Q-356 |
| M3.35 | `users[]` for service accounts alone, people out of the configuration; old projects translated; the account, users and ssh modules and their claims. **Changed 2026-12-12** (Q-349): the project's administrators are listed in the configuration with their public keys -- the control plane's, not people of the organisation, who stay runtime data (Q-392) | 2.5 | 0 | Q-356, Q-357, Q-349 |
| M3.36 | run0 with polkit rules generated from the administrative roles (Q-364): all machines or named ones, an optional expiry and no prompt, every call logged; no sudo, root login closed | 1.5 | 0 | Q-364 |
| M3.37 | The domain rule (Q-365): one project domain wherever networks are managed or certificates issued; networks its subdomains, machines `<name>.<network>.<domain>`, the CA's name constraints and the SPIFFE trust domain from it, checked across the project; `home.arpa` warned by the risk analysis (builder's estimate) | 1.5 | 0 | Q-365 |
| M3.38 | External interfaces (Q-354): SCIM, ACME, OIDC, RADIUS and the like declared, off without a declaration, scoped and audited, weighed by the risk analysis | 3 | 0 | Q-354 |

## M4 -- Security

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M4.1 | Supply-chain policy: pins, signatures, trust roots in code, abort on failure | 3 | 30 | round 16 |
| M4.2 | Quarantine for upstream versions, fast lane for security fixes | 1.5 | 0 | round 16 |
| M4.3 | `atomos scan`: Debian CVEs from the tracker, OSV, NVD, KEV, EPSS | 4 | 0 | round 16 |
| M4.4 | Scan: container images, RustSec, firmware | 3 | 0 | round 16 |
| M4.5 | Scan: configuration findings and best practice, acknowledged grey | 2 | 0 | round 16 |
| M4.6 | Risk in context, table, JSON, CycloneDX, VEX, exit codes | 3 | 0 | round 16 |
| M4.7 | Pen test in the scan: attacker prober (ports, TLS, SSH, credentials) | 4 | 20 | round 16 |
| M4.8 | ISO 27001 / IEC 62443 mapping, EU CRA, threat model, reporting process | 3 | 0 | round 16 |
| M4.9 | AppArmor enforcing on every image: Debian's profiles extended, profiles generated from the YAML, graded by role | 5 | 0 | 2026-12-06 |
| M4.10 | Signed provenance per image (SLSA, in-toto) | 2 | 0 | 2026-12-06 |

## M5 -- Cluster core

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M5.1 | k3s module, upstream binary verified, only where containers run | 4 | 0 | 0047 |
| M5.2 | Podman module retired, its tests moved to k3s | 2 | 0 | 0047 |
| M5.3 | Traefik ingress and cert-manager (ACME and the project CA); Caddy retired | 4 | 0 | 0047 |
| M5.3a | Client certificates per site through Traefik, with tests (Q-314) | 1 | 0 | Q-314 |
| M5.4 | Kea DHCP and Unbound DNS; dnsmasq retired | 4 | 0 | 0047 |
| M5.5 | keepalived VIPs: the cluster entry, and the router pair (Q-378, **widened 2026-12-12**): `instances: pair`, members `-a` and `-b`, a VRRP sync group, Kea's HA, PPPoE and the tunnel following the master, one link key per logical end of a link, split brain detected, tests in the project test | 6 | 0 | 0047, Q-378 |
| M5.6 | Bonding; multi-WAN with priorities, failover and failback. Built: bonding (Q-116); `priority` on each of several ways out, ordered and refused at its lines, a default route each at the metric its place derives, a way out whose link is down left aside, routes and openings by every way out, the claims, and `atomos test`'s `uplink` disturbance -- the first's cable pulled, traffic over the next within 30 s and back within a minute (`a_router_goes_out_by_its_next_way_when_the_first_fails_and_by_the_first_again`). Open: a provider whose line stays up and carries nothing (owner), the domain following the way out -- both moved to M5.31 and M5.32 (Q-379, 2026-12-12) | 3 | 75 | Q-272 |
| M5.7 | chrony with several sources; PTP-KVM in VMs, where the hypervisor is KVM | 1 | 100 | round 16 |
| M5.8 | Site links following the VIP and the uplinks. Built: the dialling end's link follows it to its next way out and back by WireGuard's roaming, nothing dialled again (`a_link_follows_the_dialling_end_to_its_next_way_out_and_back`). Open: the VIP (M5.5), a dialled end with several ways out (the domain following the way out) | 1.5 | 80 | Q-274 |
| M5.9 | CloudNativePG; the native postgres module reworked. **Specified 2026-12-12** (Q-362): one cluster per project, on local disks and never Ceph, three instances with quorum synchronous replication and anti-affinity from three servers on, data checksums on, the WAL archived to the backup hub, tuning derived from the hardware | 5 | 0 | 0047, Q-362 |
| M5.10 | Rook/Ceph, three machines or more | 5 | 0 | 0047 |
| M5.11 | Automatic tiers by machine count, growth migrates data; **widened 2026-12-12** (Q-361): atomos CA, Identity, the project database, the Management Server, the backup hubs, monitoring and the cluster's entry grow with the hardware, with no switches. **Changed 2026-12-12** (Q-394): the Management Server is not among what grows by itself; it is a role assigned explicitly, recommended by the risk analysis | 5 | 0 | analysis point 2, Q-361, Q-394 |
| M5.12 | Replication settings, spread, disruption budgets. **Changed 2026-12-12** (Q-361): no replication settings for atomos's own services; spread and disruption budgets derived, the user's workloads from M5.23's goals | 3 | 0 | round 16, Q-361 |
| M5.13 | NetworkPolicies from the firewall; Multus into atomos networks | 3 | 0 | round 16 |
| M5.14 | Quorum and the witness image | 3 | 0 | round 16 |
| M5.15 | UPS: every NUT model, wiring in the YAML, shutdown order, simulated | 4 | 0 | round 16 |
| M5.16 | Risk score per machine, recommendations. Built: `atomos_config::risk`, a level from reach, traffic and data with each reason, backup and redundancy recommended, shown by `atomos validate`; `atomos failover` and the build report follow with their items | 2 | 100 | round 16 |
| M5.17 | `atomos failover`: single points of failure, real failover tests, JSON; failure of several machines simulated whole -- a cluster, clusters at several sites of one project (Q-335) | 4 | 0 | round 16 |
| M5.18 | Tuning to our environment, measured (pgbench, fio) | 3 | 0 | round 16 |
| M5.19 | Upgrade paths: k3s, Ceph, PostgreSQL majors, Kanidm; tested | 5 | 0 | analysis point 4, V12 |
| M5.20 | Data across versions: vault, journal, pools | 2 | 45 | V12 |
| M5.21 | Network roles (management, cluster, storage, replication, migration, public) over NICs, bonds and VLANs | 3 | 0 | 2026-12-06 |
| M5.22 | Pod network against host network measured (throughput, p99 small writes, migration); the result decides | 1 | 0 | 2026-12-06 |
| M5.23 | Redundancy across sites from recovery objectives: a project declares a recovery time and a recovery point objective (RTO, RPO) where it is meant -- for a service or a class, to be settled -- and atomos derives and recommends from them: replicas spread over sites, backup frequency held to the RPO, failover held to the RTO; `validate` says where a declaration cannot be met by what the project has, and `atomos failover` proves it in VMs. **Specified 2026-12-12** (Q-361): a workload names what it must survive (`survives:` a crash, an update, a server, a site), `replicas`, `recovery_point`, `recovery_time`, `runs_at`, `stays_in`; atomos derives and refuses with the reason; several replicas on one node said to be no high availability | 5 | 0 | owner, voice 2026-12-09; Q-361 |
| M5.24 | Risk analysis per site, beside M5.16's per machine: a site's single points of failure (its uplinks, power, the machines only it has), what losing the site costs against the declared objectives, recommendations | 2 | 0 | owner, voice 2026-12-09 |
| M5.25 | One time across sites: sites in different time zones build machines each in its own (`sites[].timezone`, built), while everything across sites -- backup schedules, maintenance windows, update waves, log timestamps -- runs on UTC inside and shows local time for display alone; a project of two sites in two zones held to it by test | 1 | 30 | owner, voice 2026-12-09 |
| M5.26 | Performance and power tuned per image (Q-340): what each role runs configured for throughput, latency and power -- the kernel's command line and sysctls, the queueing discipline, the services' own settings and how they work together -- each choice measured and said among the decisions, none weakening security | 3 | 0 | Q-340 |
| M5.27 | Tuned to the hardware at boot (Q-340): the machine's processor and network cards found and set -- power governor and energy preference, idle states, PCIe power management, interrupt coalescing, receive queues and their interrupts spread over the cores, GRO forwarding -- by atomos's own code before services start, each setting read back and claimed; measured on router hardware (the owner's EPYC 3151 with Intel I350 and 82571 ports) for latency, throughput and watts | 4 | 0 | Q-340 |
| M5.28 | Low latency on a router (Q-340): the internet uplink shaped against bufferbloat (CAKE, or fq_codel under a rate) from the speed the network declares, measured under load; an XDP program that drops what the firewall would drop anyway before the stack sees it, where the card supports it -- only ever stricter than the ruleset, never a bypass of it | 3 | 0 | Q-340 |
| M5.29 | `atomos-db` and the one CloudNativePG cluster (Q-362): a database and a least-privilege role per service, client certificates from atomos CA, tokio-postgres with postgres-openssl, Diesel with diesel-async, migrations bound to M16, a checked layer for `jsonb`, the ledger's table append-only, each service's pool sized from the derived `max_connections` | 4 | 0 | Q-362 |
| M5.30 | The primary site: `atomos site promote`, an automatic switch from three sites on by majority; a cluster never spanning sites (Q-361) | 3 | 0 | Q-361 |
| M5.31 | The dead uplink (Q-379): a probe per way out, a routing table each, the DNS servers in use and the links' far ends asked, a differential verdict, the way penalised through NetworkManager; on by default with two ways out or more, targets of the project's own optional; claims, the disturbance `uplink-silent` | 4 | 0 | Q-379 |
| M5.32 | The domain following the way out; keepalives at the called end of a link with several ways out | 1 | 0 | Q-379 |
| M5.33 | Workloads declared in the project (Q-396): a pod from a finished image and what it needs -- instances, storage, reach, secrets, backup; manifests, volumes, Caddy and firewall exposure, vault secrets, backup and monitoring derived; no hand-written manifests | 6 | 0 | Q-396 |
| M5.34 | Local modules: a module kept in the project's own repository, building the project's own images in the build sandbox, reproducible and signed (Q-396) | 2 | 0 | Q-396 |
| M5.35 | Foreign images as packages: pinned by digest in the lock list, `atomos.project.lock`, signatures checked where present, vulnerabilities checked by `atomos test`, raised by the daily update check (Q-396) | 3 | 0 | Q-396 |

## M6 -- Identity

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M6.1 | Kanidm built from source in the chroot, pinned. **Replaced 2026-12-12** by M6.5-M6.24: Kanidm forked as atomos Identity (Q-346, Q-347) | 0 | 0 | 0048 |
| M6.2 | Kanidm servers, two for HA. **Replaced 2026-12-12** by M6.5-M6.24: Kanidm forked as atomos Identity (Q-346, Q-347) | 0 | 0 | 0048 |
| M6.3 | Clients: unixd, PAM/NSS, offline cache bounded. **Replaced 2026-12-12** by M6.5-M6.24: Kanidm forked as atomos Identity (Q-346, Q-347) | 0 | 0 | 0048 |
| M6.4 | OIDC for every application; Grafana roles from groups. **Replaced 2026-12-12** by M6.5-M6.24: Kanidm forked as atomos Identity (Q-346, Q-347) | 0 | 0 | 0048 |
| M6.5 | atomos Identity's cut (Q-346): a map of what is taken from Kanidm -- the core, OAuth2 and OIDC, WebAuthn, the Unix client -- and what is not: replication, the SQLite backend, LDAP, the web interface beyond the login and passkey pages; the crates laid out by Q-339 | 2 | 0 | Q-346 |
| M6.6 | The core taken into atomos's crates: errors without `unwrap`, pedantic Clippy, the `atomos-service` frame | 13 | 0 | Q-346 |
| M6.7 | Its cryptography on OpenSSL (Q-363): `atomos-crypto` in place of Kanidm's, a spike first on a facade for webauthn-rs | 6 | 0 | Q-363 |
| M6.8 | 100 % coverage and mutation testing of the code taken in, fault injection | 18 | 0 | Q-346 |
| M6.9 | Identity on PostgreSQL (Q-347): the backend moved from SQLite, replication removed, one writer by an advisory lock, the cache invalidated by `LISTEN`/`NOTIFY`, a cut-off site logging in from its replica | 8 | 0 | Q-347 |
| M6.10 | Identity the owner of `person`, `group`, `device` and `assignment`: the role catalogue, referential integrity, names that images use for system accounts refused | 5 | 0 | Q-346, Q-356 |
| M6.11 | Devices as directory objects: the register with asset data and life cycle, the compliance status from atomos CA, registration and approvals as signed statements | 5 | 0 | Q-345, Q-346 |
| M6.12 | OAuth2 and OIDC: device flow, `private_key_jwt`, RFC 8705, logout, DPoP, PAR | 8 | 0 | Q-346 |
| M6.13 | Conditional access: a login required from a compliant device | 4 | 0 | Q-346 |
| M6.14 | The Unix client: the desktop login with single sign-on into web applications, its keys in the TPM, a bounded offline cache; accounts resolved as M18.22 settles | 4.5 | 0 | Q-346 |
| M6.15 | Forward authentication for Traefik; OIDC for Grafana and the k3s API server | 3 | 0 | Q-346 |
| M6.16 | Every operation audited through `atomos-ledger`, exported | 3 | 0 | Q-346 |
| M6.17 | Delegated administration per site, access reviews, hooks for the life cycle | 5 | 0 | Q-346 |
| M6.18 | SCIM 2.0 as a dialect on the management API: kinds mapped, ownership per attribute, a brake on mass changes with quarantine, bulk, RFC 9865 | 6 | 0 | Q-354 |
| M6.19 | The CLI for runtime data: `atomos login`, verbs generated from the OpenAPI description, `atomos ledger`, results shown | 4 | 0 | Q-354 |
| M6.20 | Enforcement in `atomos-node`: the stream from a position, WireGuard profiles over netlink, nftables sets, a bound offline, latencies measured | 5 | 0 | Q-354, Q-356 |
| M6.21 | The ledger and personal data: pseudonyms, crypto-shredding, retention | 2 | 0 | Q-356 |
| M6.22 | Scale: hundreds of thousands of records, measured | 3 | 0 | Q-356 |
| M6.23 | Backup and restore through CloudNativePG's point-in-time recovery, the ledger replayed per owner, the upgrade path and its migration rules | 4 | 0 | Q-347 |
| M6.24 | Identity's container image built by atomos, hardened, placed in the cluster, load-tested | 3 | 0 | Q-346, Q-377 |

## M7 -- Observability and long operation

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M7.1 | OpenTelemetry Collector on every host, buffering. **Changed 2026-12-12** (Q-366): telemetry in `atomos-node` -- the journal, pod logs and metrics over OTLP/HTTP, a buffer on disk -- measured against the Collector, which no host runs | 8 | 0 | 0047, Q-366 |
| M7.2 | atomos's own metrics from its programs | 2 | 0 | round 16 |
| M7.3 | Hardware health: SMART/NVMe, EDAC and machine checks, IPMI sensors | 2 | 50 | V5, Q-294 |
| M7.4 | Services failed, crashed, restarted; coredumps | 1 | 0 | round 16 |
| M7.5 | Logs: journal and pod logs, mTLS, clients filtered, retention in YAML | 3 | 0 | round 16 |
| M7.6 | VictoriaMetrics, VictoriaLogs, Grafana with dashboards | 4 | 0 | round 16 |
| M7.7 | Alerts with thresholds derived from the configuration | 2 | 0 | round 16 |
| M7.8 | External targets; none for a kiosk | 1 | 0 | round 16 |
| M7.9 | `atomos logs` | 1 | 0 | round 16 |
| M7.10 | Kanidm security events as metrics. **Replaced 2026-12-12** by M6.16, Identity's audit through `atomos-ledger` | 0 | 0 | round 16 |
| M7.11 | The journal outliving a full pool | 1.5 | 0 | Q-287 |
| M7.12 | Timers' records across boots; pool room, kernel panic | 1 | 70 | V5, Q-293, Q-296 |
| M7.13 | The owner's baseline in every dashboard where the machine has the area, nothing shown twice ([monitoring-baseline.md](monitoring-baseline.md)): BERT reports, power-on policy, BMC log, PPPoE reconnections, DNS cache and DHCP pool use, NTP clients, failed SSH logins, timers' next run, UPS battery age, end of security support, devices behind a port | 2 | 0 | owner, 2026-12-07 |
| M7.14 | The dashboard's home page (Q-388): every sub-dashboard aggregated -- the current state, problems, unhealthy nodes and services, concrete action items, or that all is well; the sub-dashboards adapting to what the project configures, nothing shown twice | 3 | 0 | Q-388 |
| M7.15 | SMART wear as a metric with action items and alerts; SSDs of the same model and batch in one mirror shown as information, where it can be read, never a warning (Q-391) | 1.5 | 0 | Q-388, Q-391 |

## M8 -- The installer

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M8.1 | btrfs writer of several disks: raid1 at install. **Dropped 2026-12-12** (Q-367, Q-370): the pool is ZFS, created on the machine at its first start (M19.5) | 0 | 0 | Q-290 |
| M8.2 | The binding on the ESP | 1.5 | 0 | Q-291 |
| M8.3 | The live installer, the project's: every installable image of the project in its newest build, and their large artifacts, on a partition beside the live system's ESP; made at any time | 3 | 0 | Q-292, Q-324 |
| M8.4 | TPM vault at install; encryption of pools -- ZFS's own since 2026-12-12 (Q-369), each pool's key derived from the vault -- and a pool encrypted by default once the vault opens by itself at boot, `encrypted: false` warned as the risk analysis says (Q-337 (f), from M3.29) | 3 | 0 | V4, Q-131 |
| M8.5 | Secure Boot keys (`atomos keys secure-boot`), systemd-boot, enrolment of the operator's own keys; no shim and no MOK (Q-323) | 3.5 | 20 | V4, Q-163, Q-323 |
| M8.6 | The interactive installer (screens), its steps 6 and 7 | 5 | 30 | V4 |
| M8.7 | Pools for large artifacts (VM and container images) | 1.5 | 0 | round 16 |
| M8.8 | Installer refuses below the boot memory | 0.5 | 0 | Q-289 |
| M8.9 | The installer's tests, its check of the image's hardware requirements before it installs included (Q-318) | 1.5 | 0 | Q-318 |
| M8.10 | Every medium carries the db certificate on its ESP beside the UKI -- `.cer`, `.crt` and how to enrol it in the firmware, BitLocker's recovery key named -- boot disks, live and installer sticks, installed machines | 0.5 | 0 | Q-323 |
| M8.11 | One command writes a target of the project onto a medium: partitions, the ESP with the UKI and the certificate, the file systems the configuration mounts; a TUI choosing machine and device where none is given, `--yes` and every argument for no interaction; in Rust with no host tool; `write-image` and `atomos install` become this one way; it writes a target's boot disk, a live image or the live installer, and builds first what is not built or has changed since | 3 | 0 | Q-323, Q-324 |
| M8.12 | The hardware floor (Q-343): the build and the installer refuse a target without TPM 2.0, UEFI and Secure Boot, a VM's vTPM accepted; `atomos doctor` says it; the cloud providers that qualify measured and listed (builder's estimate) | 2 | 0 | Q-343 |
| M8.13 | The signed PCR policy in the build, the vault sealed to it and to PCR 7; TPM and PIN where the risk analysis asks | 2.5 | 0 | Q-343, Q-345 |
| M8.14 | Enrolment in the installer: the device's TPM identity, its approval (known, announced, a check number, a token), provisional without a reachable CA | 3 | 0 | Q-345 |

## M9 -- The management service: building, publishing, updates (Q-319)

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M9.1 | Slots, several versions on disk, automatic rollback (systemd-boot's boot counting), the version command; a version is its build's moment, UTC to the minute, never a number and never in the image's bytes (Q-325) | 4 | 0 | V7, master prompt 19 |
| M9.2 | The management service's role (it replaces the build service, Q-319), set up at install (project, TPM vault and key); updates work without it, straight from the signed images. **Changed 2026-12-12** (Q-351): the atomos Management Server, in every project with a server, in the cluster only. **Changed 2026-12-12** again (Q-394): the Management Server is a role assigned explicitly, never automatic, recommended from a certain size; a project without one works | 3 | 0 | V11, round 16, Q-351, Q-394 |
| M9.3 | `atomos publish`: login, plan, confirm. **Changed 2026-12-12**: the login is the administrator's security key at atomos CA (Q-349), not Kanidm; widened by M9.16. **Changed 2026-12-12** again (Q-349): the administrator signs with the personal key, no security key required | 3 | 0 | round 16, Q-349 |
| M9.4 | The chain: trigger, build, test, scan, sign, publish; daily rescans | 3 | 0 | round 16 |
| M9.5 | Machines pull and verify; waves, canary, maintenance windows, health gates | 5 | 0 | round 16 |
| M9.6 | Transparency log; key revocation and rollover | 2 | 0 | analysis point 5 |
| M9.7 | Local registry for container images | 2 | 0 | analysis point 6 |
| M9.8 | Remote attestation. **Replaced 2026-12-12** by M18.9: a quote at every daily renewal (Q-345) | 0 | 0 | analysis point 7 |
| M9.9 | Firmware updates via fwupd, a canary per model | 2 | 0 | analysis point 9 |
| M9.10 | Restore drills. **Replaced 2026-12-12** by M10.23 (Q-386): no drills in operation; a restore test from the newest real backup in `atomos test` before every publish | 0 | 0 | analysis point 8, Q-386 |
| M9.11 | Automatic rotation of certificates, keys, passwords | 3 | 30 | analysis point 12 |
| M9.12 | PXE: Kea and UEFI HTTP boot | 3 | 0 | V11 |
| M9.13 | Distributed building with a shared cache | 4 | 0 | round 16 |
| M9.14 | The atomos CLI on a machine as a YAML switch | 0.5 | 0 | round 16 |
| M9.15 | CVE watch: the SBOMs checked daily, rebuilt, tested and rolled out by the project's policy | 2 | 0 | 2026-12-06 |
| M9.16 | Publishing for teams (Q-358): a plan per machine and service, overviews, the risk analysis of the change, its effect on runtime data, approvals as signatures over the plan's hash, the published line fast-forwarded, stored plans and their ageing, `plan --upgrade`, nothing untested published (widens M9.3) | 6 | 0 | Q-358 |
| M9.17 | The management API by the atomos API Standard (Q-354): OpenAPI 3.1, the register of kinds, forwarding to each kind's owner, session certificates with fresh signatures and client credentials with scopes, a restricted tier from a foreign machine, the ledger in the same transaction, the general record store, replicas | 8 | 0 | Q-354, Q-355 |
| M9.18 | The event stream: Server-Sent Events, CloudEvents, the ledger's position as `Last-Event-ID`, epochs, scopes | 2 | 0 | Q-354 |
| M9.19 | Boot assessment and rollback protection (Q-383): systemd's boot counting, `boot-complete.target` and `systemd-bless-boot`; the boot-critical checks derived from the role, of the device alone; counting for a new image's first starts only, an alert on an ordinary reboot; the TPM-anchored minimum version raised when an image is marked good, an older image refused | 4 | 0 | Q-383 |
| M9.20 | Update waves, orchestrated (Q-385): a representative canary, online and in use; every role covered, a cluster's majority kept, sites in order, an observation window, an automatic halt; tested in a VM test with a faulty update | 5 | 0 | Q-385 |
| M9.21 | The project's Git repository on the Management Server (Q-382): Git over SSH with the SSH CA's certificates, a push accepted only with every commit signed by a registered administrator or the machine key in its scope, publishing from there, the automatic updates committed there; the same commits by the build host where there is no Management Server | 3 | 0 | Q-382 |

## M10 -- Backup

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M10.1 | Backup host pools, snapshot, PostgreSQL checkpoint | 3 | 100 | V6 steps 1-3 |
| M10.2 | Syntax to the uniform rules: "backup on" and a target. **Replaced 2026-12-12** by M10.9, the backup role's schema (Q-360) | 0 | 0 | Q-297 |
| M10.3 | The atomos target; its confinement; target-side snapshots. **Changed 2026-12-12** (Q-360): the target becomes the hub's `backupd` (M10.8), its confinement and snapshots carried there | 2 | 30 | V6 step 4, Q-298 |
| M10.4 | Pruning by the backing-up machine, shrink alarm. **Dropped 2026-12-12** (Q-360): the Management Server's maintenance prunes, by signed deletion markers (M10.12) | 0 | 0 | Q-299 |
| M10.5 | CloudNativePG's continuous backup. **Changed 2026-12-12** (Q-360): to the hub through `backupd`'s S3 subset, encrypted on the way (M10.15), not by restic | 2 | 0 | round 16, Q-360 |
| M10.6 | Volumes in k3s backed up | 2 | 0 | round 16 |
| M10.7 | `atomos restore`, from the admin or the build service; **widened 2026-12-12** (Q-360): a file, a dataset or a device, from any copy -- the hub, a remote hub, the external copy -- without a cluster | 3 | 25 | Q-300, Q-360 |
| M10.8 | `backupd`, the hub's service: restic's REST protocol v2 over mTLS, a repository per device, append-only, quarantine, a floor for deletion, quotas, metrics; the restic client as its oracle | 6 | 0 | Q-360 |
| M10.9 | The backup role in the schema (Q-360): `backup` in the project (`copies`, `keep`, `external`), `holds` on a pool, the old fields translated or refused clearly; hubs, members, homes and the copy plan derived, capacity reckoned, shown in the plan; laptops through their VPN profile | 4 | 0 | Q-360 |
| M10.10 | Within a site: an object manifest, a Merkle tree, the synchronous write quorum of two in three, hinted handoff, anti-entropy | 6 | 0 | Q-360 |
| M10.11 | Copies across sites: pulled, their hashes checked, the backlog, a device falling back to a remote copy, copies placed again after a hub is lost | 4 | 0 | Q-360 |
| M10.12 | Maintenance in the Management Server, which alone decrypts (Q-351): forget, prune, rotating checks; deletion by markers it signs into the ledger, each copy's grace period, floor and brake enforced by the copy itself; legal hold. **Changed 2026-12-12** (Q-394, decision 0058): as written where a Management Server exists; without one the backup role maintains itself with a prune-only key (M10.21) | 5.5 | 0 | Q-351, Q-360, Q-394 |
| M10.13 | A hub on ZFS: a dataset per repository, encrypted with the hub's escrowed key, host snapshots, filling and moving by `zfs send -w`, a fast copy of large datasets | 4 | 0 | Q-360, Q-367 |
| M10.14 | The external copy: an S3 subset with Object Lock in `backupd`, no rclone; the risk analysis's warning for business data without one, and its acknowledgement under a retention duty. **Changed 2026-12-12** (Q-360): the immutable external copy is recommended and optional, advised with its reason; no warning and no acknowledgement | 4 | 0 | Q-360 |
| M10.15 | An encryption layer for CloudNativePG's archives before the hub: the S3 subset in a sidecar, AEAD per object, the key escrowed; a spike first | 3 | 0 | Q-360, Q-362 |
| M10.16 | A device's own repository key and its vault's master key escrowed at enrolment | 2.5 | 0 | Q-360 |
| M10.17 | Integrity: copies compared, ciphertext scrubbed, the semantic check at the home copy, restore drills in turn over every copy. **Changed 2026-12-12** (Q-386): no restore drills in operation; every backup's integrity verified constantly, the restore tested before each publish (M10.23) | 2 | 0 | Q-360, Q-386 |
| M10.18 | The risk analysis of the backup role | 2 | 0 | Q-360 |
| M10.19 | A VM test: three sites, a hub member gone, a site gone, the WAN parted, a compromised hub's objects refused, a compromised maintenance braked, a restore from every copy without a cluster | 4 | 0 | Q-360, Q-361 |
| M10.20 | Ceph's data backed up (Q-387): RBD snapshots and `export-diff` for block devices, CephFS snapshots for files, into the one catalogue; a cluster with Ceph alone covered; `atomos restore` for both | 5 | 0 | Q-387 |
| M10.21 | Backup without a Management Server (Q-394, decision 0058): the backup role maintains itself with a prune-only key that reads nothing; only administrators decrypt | 2 | 0 | Q-394 |
| M10.22 | The standby site (Q-361): declared in the configuration, backups and PostgreSQL's WAL replicated to its hub continuously, the failover plan built, tested and published with the configuration; carried out by majority from three sites, by an administrator's command with two, without the failed site's Management Server; never new configuration in an emergency | 6 | 0 | Q-361 |
| M10.23 | The restore test before publish (Q-386): `atomos test` restores the newest real backup into its simulation, runs the new images on that data and tests a cluster's migration; `atomos publish` refuses without it where backups exist; the test machine encrypted, the copy deleted, every run logged | 5 | 0 | Q-386 |

## M11 -- Virtual machines

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M11.1 | KubeVirt in k3s, verified images | 3 | 0 | round 16 |
| M11.2 | atomos guests as machines of the project; user images | 3 | 0 | round 16 |
| M11.3 | VM target optimized to the bone | 2 | 0 | round 16 |
| M11.4 | Live migration in waves; restart elsewhere on failure | 2 | 0 | round 16 |
| M11.5 | atomos guests from the UKI as a containerDisk, data by virtiofs: prototype and measurements | 3 | 0 | 2026-12-06 |

## M12 -- Desktop, printing, Chromium

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M12.1 | Desktop: minimal GNOME, Wayland only, no Xorg; kiosk autologin | 4 | 10 | V8, Q-301 |
| M12.2 | Printing: client and server, IPPS only. **Changed 2026-12-12** (Q-366): a print service of atomos's own replaces CUPS, configured in the project, authenticated, its jobs logged to Grafana; print rights runtime data | 5 | 0 | V9, Q-366 |
| M12.3 | Chromium module, its JIT measured first | 4 | 0 | V10 |
| M12.4 | A provider of the freedesktop Secret Service API of atomos's own in place of GNOME Keyring: assessed first (builder's estimate of the assessment) | 1 | 0 | Q-366 |
| M12.5 | The first kinds of runtime data outside Identity, proving the mechanism general: `wireguard.profile`, `print.permission`, `backup.hold` | 3 | 0 | Q-356 |

## M13 -- Modules as WebAssembly components

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M13.1 | WIT interface v1 on atomos-modulekit | 3 | 0 | 0049 |
| M13.2 | wasmtime host, sandboxed, hash-pinned modules from `modules/` | 3 | 0 | 0049 |
| M13.3 | atomos-module-sdk: template, harness, schema and doc generation | 4 | 0 | 0049 |
| M13.4 | Built-in modules on the SDK | 5 | 0 | 0049 |

## M14 -- Documentation

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M14.1 | `atomos docs`: the project's state as JSON; its documentation generated (cover, contents, steps, checklists, records), Typst PDF, the ISO/IEC mapping | 5 | 0 | analysis point 11, 2026-12-06 |
| M14.2 | The brain complete: every module, the SDK, the API, interlinked | 3 | 40 | round 16 |
| M14.3 | `atomos docs` from the same sources as Grafana: roles and kinds with their records at the signed head of the ledger, changes by channel, emergency acknowledgements, interfaces and scopes | 2 | 0 | Q-346, Q-356 |

## M15 -- The build sandbox: emulation, integrity, speed

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M15.1 | Owners kept as data; a build needs no newuidmap (decision 0050). **Superseded 2026-12-12** by M15.20-M15.23 (Q-375, decision 0055): dpkg runs under subordinate ids, and the emulation goes | 6 | 100 | Q-302 |
| M15.2 | The emulation completed: SO_PEERCRED, CLONE_PARENT, O_TMPFILE in a set-group-ID directory, securebits, buffers the program cannot write or read (reads through `process_vm_readv`, Q-304). Each answer is a claim of the networked package test, which the mechanism stage runs. **Superseded 2026-12-12** with the emulation (Q-375) | 2 | 100 | 2026-12-06 |
| M15.3 | No ACL in an image (Q-305): answered `EOPNOTSUPP`, each refused attempt logged with package and path, the journal's ACL tested after boot. Left: the boot claim seen to hold in the merge tier | 1 | 90 | Q-305 |
| M15.4 | Provenance check: a build that meets a known residual is invalid, by name | 1 | 100 | 2026-12-06 |
| M15.5 | Security analysis of the sandbox, every residual assessed | 2 | 100 | 2026-12-06 |
| M15.6 | Integrity after every sandbox run: the packages' tar headers, statoverride, ids, no record attribute, the lower layer, two builds one result. Done: every owner defined and no record attribute (the finished image's audit); the layer below fingerprinted before and after each run, its root too; the .deb reader (xz, gz, none; fuzzed); each path a package installed held to its .deb's header, statoverride and diversions, the .deb to its verified SHA-256, measured on 46 of Debian's packages, none unlike; two builds one result, the standing effect test of the office gateway built twice. Left: the sandbox recording what each program asked for (chmod answered, as chown is), a file held to its header or to that, and the check run after every step; taken out of the steps on 2026-12-07, since openssh-client's postinst sets ssh-agent's group and mode itself (owner's question F9, answered: Q-311). **Changed 2026-12-12** (Q-375): with real ids the kernel answers `chmod`, and the sandbox records nothing; what is left is rebased on M15.20 | 3 | 80 | 2026-12-06 |
| M15.7 | Build time won back: the answers cost at most 1 % (about 9 % measured). **Dropped 2026-12-12** (Q-375): the answers go with the emulation | 0 | 0 | 2026-12-06 |
| M15.8 | Ubuntu, Fedora, Arch and openSUSE Leap tested once in VMs; a release QA stage for them. Done: the release stage `distros` (`ci/distros.sh`), which no tier runs; its first full run 2026-12-07, Ubuntu 24.04 and Fedora 43 passing the sandbox's and the package tests. Left: Arch and openSUSE, their images approved (Q-309) | 2 | 85 | 2026-12-06 |
| M15.9 | A timeout for every step of a build, modules and plugins included: declared by the step, none missing, the abort naming step, module, package and last script. Left: the plugin manifest field, when plugins are built | 3 | 90 | Q-303 |
| M15.10 | The emulation efficient under a flood of calls and links, measured; the mechanism adapted if need be. Done: measurement 0083, an answer from 14.7 to 8.4 microseconds. Left: answering on several threads, once a build that asks from many processes is there to measure it on (0083). **Dropped 2026-12-12** (Q-375): the emulation goes, its last fifth with it | 0 | 80 | Q-303 |
| M15.11 | Every build's upper layer a tmpfs bounded by the kernel, with a bound per step worked out as the timeouts are, a step without one an error (Q-308); Linux 6.6 for a build machine; the RAM and swap the bounds need documented and checked | 2 | 0 | Q-303, Q-308 |
| M15.12 | EROFS against squashfs, measured on real images (size, speed, memory, build time, verity, a writer in Rust): a recommendation (F3) | 3 | 0 | owner 2026-12-06 |
| M15.13 | Every download from one content-addressed cache, verified on every read, `--fresh` included (Q-307); Debian's packages in it under its bound; the uncached path tested on its own; every future source through it; `atomos cache clean` | 1.5 | 0 | owner, 2026-12-07; Q-307 |
| M15.14 | Who a process was at `connect`, `listen` and `socketpair`, answered for `SO_PEERCRED`, `SO_PEERGROUPS` and `SCM_CREDENTIALS` (Q-306); cost at connection setup only, measured; a switch of ids after connecting tested. **Dropped 2026-12-12** (Q-375): the kernel answers with real ids | 0 | 0 | Q-306 |
| M15.15 | The package audit from the verified .debs of the step's plan, dependencies included (Q-310): file lists cached per version, dpkg's database held to the plan, every dpkg special case handled and tested, breakers both ways over every package of the example images, the report listing every deviation, statoverride and diversion | 3 | 0 | Q-310, Q-311 |
| M15.16 | Integrity checks while building, each with a breaker and a measured cost: package files' contents against their .debs, a step changing only what it declared, setuid only from packages or the configuration, links that resolve, ELF dependencies found, each service's account, caches in step with the contents, no build leftovers, every file a package's or a step's | 4 | 0 | Q-317 |
| M15.17 | Dearer integrity checks measured first: the programs' own checks of their configurations at build time, `systemd-analyze verify` over the enabled units | 1.5 | 0 | Q-317 |
| M15.18 | The build engine as good as it can be (Q-317): order, parallelism and caching optimal; cold and warm build time, cache hit rate and utilisation measured, reported and held by CI | 6 | 0 | Q-317 |
| M15.20 | Subordinate ids restored (Q-375, decision 0055): the mapping of `834321b9^` back, improved by what the emulation taught; §15's exception 4 granted again; a build checks at its start for `/etc/subuid`, `newuidmap` and the AppArmor profile and names what is missing; tested on Debian, Ubuntu and Fedora. Done: `sandbox/subordinate.rs` reads the range by name or number from `/etc/subuid` and `/etc/subgid`, the first of 65,536 or more, and maps 0 to the person building and 1-65535 to it through `/usr/bin/newuidmap` and `/usr/bin/newgidmap`, with an empty environment; the supplementary groups dropped; each build's directory 0700; `no_new_privs`, a missing helper, no range or too short a one is `Error::Unready`, naming the fix, before the tree is written out, and only an info line at the build's start, so that cached steps build; tested on Debian 13 (`an_account_a_script_made`, `past_the_range`, `under_no_new_privs`, the networked package test). Left: the distros stage on Ubuntu and Fedora, which now gives its machines `uidmap` and a range, run on the release machine | 6 | 90 | Q-375 |
| M15.21 | atomos's own extractor: every package of the lock list fetched in parallel, verified against the signed index, kept in the content-addressed cache, laid out and ordered for dpkg, which installs it for real, maintainer scripts included; only what the image needs, no apt in the image | 9 | 0 | Q-375 |
| M15.22 | The lock list (Q-372): resolved only when raised, its format (package, version, SHA-256, archive state), the order from it, a nightly raise as soon as trixie-security moves, the build's warning when behind; Q-277 and §13 reworded. **Changed 2026-12-12** (Q-390): the security archive checked daily, the list raised only when something is new, within the pinned release. Done: `atomos.project.lock` beside the project, written in one order and read only so (fuzzed, `read_lock`), the base image by digest, the archive's state and every package with the images that install it; every build takes it, from snapshot.debian.org where the archive moved on, with `lock-behind-archive`; `--locked` refuses a package or an image beyond it; `atomos lock update` raises it within the release and exits 3 where nothing changed. Left: the daily job that runs it, the machine key that signs the raise (Q-381), the base image's own packages in the list (M15.28) | 7 | 70 | Q-372, Q-390 |
| M15.23 | The emulation removed: `sandbox/owners/`, libseccomp, `nix`, the reviewed-kernel line, the residuals R1 and R3, `APT::Sandbox::User=root`, the AppArmor child profile's part in it; the image shown the same as the `ci` example's today, path for path, owner, mode and capability. Done: `sandbox/owners/` (about 4,900 lines), its seccomp filter, libseccomp, `nix`, the reviewed-kernel line, `APT::Sandbox::User=root`, the audit's `OwnerRecord` and the residuals R1-R4, R8 and R9 gone; dpkg and the scripts run under real ids, read back as the namespace maps them; what the programs never need withheld by the kernel instead of the filter (the bounding set, the namespace's `max_user_namespaces` 0, `no_new_privs`); ACLs kept by the kernel, said and dropped (Q-305); `examples/ci`'s root filesystem byte for byte the same, the package steps a tenth faster ([measurement 0086](../measurements/0086-subordinate-ids.md)) | 5 | 100 | Q-375 |
| M15.24 | The build sandbox a central facility (Q-376, decision 0056): recipes from verified sources, environments from the verified archive state, a sandbox of their own without network or keys, declared outputs alone leaving it, started beside the image's steps and waited for by the step that needs them, a time limit each, record and lock list; §15's eleventh exception written | 6 | 0 | Q-376 |
| M15.25 | A .deb writer and the installation of a local package: the request, the catalogue, the integrity checks, the bill of materials with pedigree and formulation | 3 | 0 | Q-376 |
| M15.26 | Two caches for the facility's results: the project's and a global one shared by every project on the build machine, keyed by content, bounded and cleaned with `atomos cache clean`, the hit rate measured (builder's estimate) | 3 | 0 | Q-376 |
| M15.27 | Container images in the same build as the OS images (Q-377): parallel where independent, cached as far as can be, for atomos's own services, modules and end users (builder's estimate; after F26's open points) | 8 | 0 | Q-377 |
| M15.28 | The base image from the extractor (decision 0055): no `debian:trixie-slim`, no registry and no apt on an OS image's build path; the root filesystem laid from the lock list's essential and required packages and installed by dpkg; each build's own copy from the global cache, never a hard link, with a test of that attack | 3 | 0 | Q-375 |

## M17 -- Fleet (Q-319)

Mostly feedback and control: what runs where, at which state, healthy or
deviating. Everything an established fleet tool does as standard, atomos does
too; its own strengths -- the immutable image, reproducibility, the planned
state held to the actual one, documentation -- shown plainly.

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M17.1 | The market compared (Mender, balena, Fleet/osquery, Foreman, Landscape, Intune, Jamf, Rancher Fleet): every standard feature listed, each planned here | 1 | 0 | Q-319 |
| M17.2 | `atomos-node` on every device: outbound only, no open port, enrolment with the device's certificate, long-poll with jitter | 3 | 0 | Q-319 |
| M17.3 | Inventory from the kernel (DMI/SMBIOS, PCI, USB, disks, batteries, network, TPM, firmware through fwupd); changes alone reported; the hardware history | 3 | 0 | Q-319 |
| M17.4 | The management service's fleet core: devices, groups and targets from the project and by filter, versions, PostgreSQL, roles, an append-only audit. **Changed 2026-12-12** (Q-346): devices are records of atomos Identity's register, and the fleet core keeps their operating state alone | 3 | 0 | Q-319 |
| M17.5 | Runtime state: the writable layer, data made while running -- what is worth managing settled, and managed | 2 | 0 | Q-319 |
| M17.6 | Deviation from the planned state: the version, the writable layer, the claims run on the device in operation | 2 | 0 | Q-319 |
| M17.7 | Remote actions: restart, rollback, logs, claims, retire with the certificate revoked and the disks crypto-erased | 2 | 0 | Q-319 |
| M17.8 | Lifecycle from enrolment to retirement; servers' cluster management: k3s nodes drained and cordoned, etcd quorum kept, KubeVirt machines moved | 3 | 0 | Q-319 |
| M17.9 | Grafana: dashboards from PostgreSQL and VictoriaMetrics beside the cluster's data; panel actions reaching the service as the real person (Kanidm/OIDC). **Changed 2026-12-12** (Q-359): display only -- runtime data, the ledger, SCIM runs, the history of publishing; no panel actions | 3 | 0 | Q-319, Q-359 |
| M17.10 | Reports from the devices' reports: audit, CRA, vulnerabilities per device; regular, and at every change and migration | 2 | 0 | Q-319 |
| M17.11 | `atomos doc`'s actual state from the service, the planned state from the project, hand-kept facts in a versioned file per device. **Changed 2026-12-12** (Q-356): the hand-kept facts are attributes of the device record, runtime data, not a file | 2 | 0 | Q-319, Q-356 |
| M17.12 | Scale and tenancy: tens of thousands of devices, several projects; the docs say from which size the service is recommended | 2 | 0 | Q-319 |
| M17.13 | Hardware going faulty over time recognised across the fleet, servers and staff laptops alike: SMART/NVMe wear and errors, corrected memory errors, machine checks, batteries -- the trend per device from M7.3's readings, a device flagged before it fails; tested by simulated degradation (Q-335) | 2 | 0 | Q-335 |

## M16 -- Migration, status, a project that runs itself

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M16.1 | Migration rules: small, conditional, ordered and checked for conflicts; one framework for modules, atomos and plugins | 5 | 0 | 2026-12-06 |
| M16.2 | A project's migration composed from the rules; a ledger per machine; every step since 1.0 chained | 4 | 0 | 2026-12-06 |
| M16.3 | Every update rehearsed in the simulated project first, failures injected | 4 | 0 | 2026-12-06 |
| M16.4 | Release QA: generated configurations in covering arrays, each upgraded from the last release | 4 | 0 | 2026-12-06 |
| M16.5 | Hardware changes: the deploy held, the change reported, the assignment made remotely in the TUI | 3 | 0 | 2026-12-06 |
| M16.6 | A project's status through the build service: publish, version per machine, what is held and why | 2 | 0 | 2026-12-06 |

## M18 -- atomos CA, device identity and administrators

The owner's decisions of 2026-12-12 (Q-343 to Q-353): identity rooted in
the TPM, atomos CA standing without Identity; the administrators' model
decided again the same day (Q-349 to Q-352, Q-381 to Q-394, decision 0057):
personal keys under a passphrase, listed in the configuration. Days without a source in the plans are the builder's
estimates and say so.

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M18.1 | Decision records: the placement rule, derivation instead of classes, certificate profiles, approvals as signed statements, the ledger | 2 | 0 | Q-344, Q-345 |
| M18.2 | The root vault and `atomos ca`'s ceremonies (root, issuing CA, cross-signature, root CRL), the recovery key, the custodians' Shamir folder; Q-201's issuing in the keyring removed. **Changed 2026-12-12** (Q-384): one recovery key, printed and kept safe, never split; no custodians and no Shamir folder (M18.28) | 3 | 0 | Q-345, Q-384 |
| M18.3 | `atomos-pki`: profiles, name constraints from the project domain, SPIFFE URIs, chain verification, CRLs; breakers | 2 | 0 | Q-345, Q-365 |
| M18.4 | `atomos-tpm` over `tss-esapi`: EK and its certificate, the endorsement primaries, Certify, credential activation, Quote; swtpm, firmware TPMs | 4.5 | 0 | Q-343, Q-345 |
| M18.5 | `atomos-acme`, server and client in one: RFC 8555, EAB, ARI, device-attest-01 | 3 | 0 | Q-345 |
| M18.6 | `atomos-ledger`: a hash chain, checkpoints signed in the TPM and countersigned by the other CA hosts, export | 3 | 0 | Q-345 |
| M18.7 | atomos CA, the host service: issuing in the TPM, the attestation CA, ACME, CRLs, its embedded store, one key per CA server and no clustering, the number of CA servers derived; hardening, fault injection | 7 | 0 | Q-345 |
| M18.8 | The approval list: signed statements, states, a full replica on every CA host, enrolment tokens, bulk import | 3 | 0 | Q-345 |
| M18.9 | Attestation at every renewal: a quote against the published image's signed PCR policy, the compliance status, an alarm (replaces M9.8) | 3 | 0 | Q-345 |
| M18.10 | `atomos-node`'s core: enrolment, the ACME client, the daily renewal with a quote, the hand-over to the keyring | 4 | 0 | Q-345 |
| M18.11 | The SSH CA: host and user certificates, the images' `@cert-authority` lines; the ssh module rebuilt on it | 3 | 0 | Q-345 |
| M18.12 | Host service certificates, the trust module on every machine | 2 | 0 | Q-345 |
| M18.13 | cert-manager as an ACME issuer against atomos CA; k3s's PKI kept apart, with a test that a device certificate does not log in to the API server | 2 | 0 | Q-345 |
| M18.14 | External clients (Q-342): their declaration, EAB, the CSR path, a client on any Linux, what each reaches; `vault postgres` removed | 3 | 0 | Q-342 |
| M18.15 | Revocation and its metrics; the rollover of an issuing CA and of the root, over updates | 3.5 | 0 | Q-345 |
| M18.16 | RADIUS without Identity (Q-348): EAP-TLS alone (RFC 5216, RFC 9190), RADIUS/TLS and RADIUS/1.1, VLANs from device groups where Identity exists, WPA3-Enterprise's 192-bit mode, a host service of one fixed placement | 8 | 0 | Q-348 |
| M18.17 | The administrator register (`ca.admin`): a chain of signed statements, founded by the root at `atomos init`, thresholds, one writer for extending statements, restricting ones accepted by every CA host and by Identity; verified by every relying party (builder's estimate). **Replaced 2026-12-12** by M18.24 and M18.27 (Q-349, Q-352): the administrators are listed in the configuration with their public keys, and devices learn new ones through a chain of trust; no register kept by atomos CA, nothing written by Identity (Q-392) | 0 | 0 | Q-349, Q-392 |
| M18.18 | `atomos login` with FIDO2 security keys: two attested keys per administrator from an allow list, the session certificate in the workstation's TPM, the SSH user certificate on the key, a fresh signature for every extending action, channel binding; derived administrative roles (builder's estimate). **Replaced 2026-12-12** by M18.24 (Q-349): a personal key under a passphrase, made by atomos; FIDO2 security keys optional, never required | 0 | 0 | Q-349 |
| M18.19 | The write-only vault: HPKE recipients (the vault service in the Management Server's TPMs, the recovery key), a version counter per entry, `vault set` without unlocking, `vault show` an action of the API, a device's entries through `atomos-node`; the passphrase, Argon2id and the seal line removed, existing vaults translated (builder's estimate). **Replaced 2026-12-12** by M18.25 (Q-350, Q-393): the vault encrypted per administrator, every administrator reading every secret; no write-only vault and no vault service | 0 | 0 | Q-350, Q-393 |
| M18.20 | Devices verify an image's approvals against the register; the standing approval for security updates of an unchanged project (builder's estimate). **Replaced 2026-12-12** by M18.27 and M18.30 (Q-352, Q-381): devices verify an administrator's signature, and automatic security updates are signed by the scoped machine key, not a standing approval | 0 | 0 | Q-352, Q-381 |
| M18.21 | Emergency access without emergency accounts: login at a CA host while the Management Server is down, the offline emergency SSH CA and its ceremony, the alarm and the second person's acknowledgement (builder's estimate). **Changed 2026-12-12** (Q-384): the last resort is the one recovery key, not custodians | 2.5 | 0 | Q-353, Q-384 |
| M18.22 | Administrators' accounts on devices with no local account: resolvable while a role is held, principals `<person>+<role>`, a key revocation list from the register; the mechanism settled by a spike first (builder's estimate). **Changed 2026-12-12** (Q-349): the key revocation list from the administrator list in the configuration, distributed by the Management Server where there is one | 3 | 0 | Q-349, Q-353 |
| M18.23 | Joining and leaving: the set of secrets to rotate from the ledger; the custodians' rotation (builder's estimate). **Changed 2026-12-12** (Q-384): no custodians to rotate; atomos lists the secrets a leaver could read and changes those it generated | 2 | 0 | Q-350 |
| M18.24 | Administrators' personal keys (Q-349): `atomos admin init`, one OpenSSH key under a passphrase, optionally in a TPM or on a FIDO2 key; the administrator list with public keys in the configuration; commits, plans and publishes signed and checked. **Built 2026-12-12** ([decision 0060](../decisions/0060-the-administrators-keys.md), [the model](administrators.md)): `administrators` in the project file -- name, Ed25519 key, `created`, `expires` a year on, `admitted` by an administrator's signature leading back to the first -- each refused at its field (a key twice, no Ed25519 key, a day the calendar lacks, an admission not the admitter's, a key expired); `atomos admin init` (the key in encrypted PKCS#8, scrypt, under a passphrase, at `~/.ssh/id_atomos`, OpenSSH and Git reading it as it is; `--sign-commits`), `add`, `remove`; SSHSIG signatures made and checked; a Git commit's signature verified against the list (`atomos_vault::administrator::Commit`), oracle-tested with git and ssh-keygen. Left: TPM and FIDO2; plans and publishes signed, and the push hook calling the commit check (M9.21) | 4 | 70 | Q-349 |
| M18.25 | The vault encrypted per administrator (Q-350, Q-393): every entry to every administrator's key, files in the project's repository, re-encrypted when the list changes; reads through a Management Server logged; the passphrase vault translated. **Built 2026-12-12** ([decision 0060](../decisions/0060-the-administrators-keys.md)): `atomos project vault`, one key wrapping every entry and wrapped to each administrator's key as age's `ssh-ed25519` recipient does; `admin add` encrypts it to the new key, `admin remove` to a new key for those who stay and lists every entry to rotate with the command that does; a passphrase vault, of either cipher, moved by `atomos vault move` to a list vouched for by fingerprint and checked entry by entry before it is written; `admin add` and `remove` refuse a file that differs from the vault's recipients; `vault passphrase` gone. Left: reads through a Management Server logged, and what atomos generated changed by itself rather than listed | 4 | 85 | Q-393 |
| M18.26 | Two planes with no connection (Q-392): no path from Identity to the administrator list or to infrastructure, held by a gate; narrow operational roles granted inside Identity alone | 1.5 | 0 | Q-392 |
| M18.27 | Devices verify an image's signature (Q-352): a registered administrator's, or the machine key's in scope; new administrators through a chain of trust signed by a known administrator or the recovery key; a revocation list from the Management Server where there is one | 3 | 0 | Q-352 |
| M18.28 | The one recovery key (Q-384): made by `atomos init`, printed, never split; registering a new administrator with it, every use recorded and reported | 1 | 0 | Q-384 |
| M18.29 | Administrators' keys expire (Q-389): a year by default, reminders, `atomos admin renew` signed by the old key and the vault re-encrypted, an expired key refused as a signer | 1.5 | 0 | Q-389 |
| M18.30 | The scoped machine key (Q-381): granted by switching automatic updates on, signing only package versions raised within the pinned release, its raises committed to the project's history; devices refuse anything else it signs | 3 | 0 | Q-381 |

## M19 -- ZFS, the one filesystem

The owner's decisions of 2026-12-12 (Q-367 to Q-371, decision 0054). The
build sandbox's part is M15.24-M15.26.

| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M19.1 | Spike: Debian's `zfs-linux` built through `binary-modules` in the sandbox against the image's kernel, signed under the operator's db key, loaded in QEMU under enforced Secure Boot with only the operator's and Microsoft's keys; two builds compared; MOK variables tried; pgbench and fio on the test laptop and the router's VM. **Changed 2026-12-12** (Q-371): upstream OpenZFS's signed release of the current stable series, not Debian's `zfs-linux` | 3 | 0 | Q-367 |
| M19.2 | The ZFS module's recipe: the ABI from the catalogue, the module built and signed outside the sandbox, the module certificate in `atomos keys secure-boot` and enrolled by the installer; trixie stable as the source, backports per target (Q-371); hardening claims (`modules/signed_only` reworded, the module's signer, no MOK variables). **Changed 2026-12-12** (Q-371, Q-373): upstream OpenZFS at the version the atomos release pins, cached per kernel; no backports per target | 4 | 0 | Q-367, Q-371 |
| M19.3 | The release gate: the module built nightly against trixie-security and proposed-updates, a kernel it does not build for blocking the release; an operator's build holding its last good kernel with a warning (Q-368); OpenZFS's advisories watched. **Changed 2026-12-12** (Q-368): Debian's kernel updates go through at once (decision 0054's measurement); the last good kernel only a safety net; the nightly pre-build is M19.13 | 2 | 0 | Q-367, Q-368 |
| M19.4 | The `storage` module on ZFS: `/etc/hostid` from `atomos-init`, import units with a time limit, keys loaded as credentials (native encryption, Q-369), `mountpoint=legacy` datasets, scrub, trim, `zed`, the ARC derived; an image without a local pool derived without ZFS; claims, tests L1-L4 | 6 | 0 | Q-367, Q-369 |
| M19.5 | Pools created on the machine at its first start (Q-370): the GPT marking, the check program, the creating unit, safe against a crash, never `-f` or degraded; the installer, the `vm` target and the test world's stand-in disks on it | 4 | 0 | Q-370 |
| M19.6 | Backup from ZFS: atomic snapshots per service, restic from fixed mounts, restores checked | 3 | 0 | Q-367 |
| M19.7 | PostgreSQL and CloudNativePG on ZFS: their datasets tuned per hardware, measured | 3 | 0 | Q-362, Q-367 |
| M19.8 | k3s on ZFS: overlayfs on a dataset, local volumes as datasets, a dataset per VM over virtiofs | 3 | 0 | Q-367 |
| M19.9 | Laptops on ZFS: the ARC derived, measured under zram, hibernation's swap outside the pool | 2 | 0 | Q-367 |
| M19.10 | The risk analysis for pools: redundancy by role, memory without ECC, the ARC, an encrypted pool's visible metadata, Microsoft's certificates in db; the warnings catalogue | 3 | 0 | Q-367 |
| M19.11 | Fault injection: bit errors on one half of a mirror healed, a disk gone and back resilvered, power lost, a kernel update run | 4 | 0 | Q-367 |
| M19.12 | Btrfs removed: `atomos_image::btrfs`, its oracle and fuzz target, `docs/output/btrfs.md`, `btrfs-progs`, the balance timer, the room estimate, the schema's subvolume mounts translated | 2 | 0 | Q-367 |
| M19.13 | The nightly pre-build: the newest trixie kernel, from trixie-security and proposed-updates, built with the pinned OpenZFS on the server, a warning before any rollout when it fails | 1.5 | 0 | Q-368 |
| M19.14 | The OpenZFS version per atomos release (Q-371): pinned in atomos, patch releases with atomos updates after a green stage 3, a change of series with its migrations, an advance warning and a risk analysis, pool features switched on only by a migration, a warning when a version in use loses support | 3 | 0 | Q-371 |

## Dropped or changed

| Was | Now | Why |
| --- | --- | --- |
| M15.3 ACLs kept as data and written into the image | No ACL in an image, answered `EOPNOTSUPP` (Q-305) | Squashfs, the image's filesystem, has no place for an ACL |
| W8 apps: network, pnpm, sockets; Go and C toolchains (R14) | dropped | Apps are dropped; workloads are images in k3s (round 16) |
| Q-276 `atomos-journal` for Caddy | dropped | Caddy is removed (0047) |
| Podman, dnsmasq, Caddy modules | replaced (M5) | One tool per job in a cluster (0047) |
| SPDX SBOM | replaced (M2.6) | CycloneDX only (0046) |
| Debian's shim with a MOK where the firmware takes no key (Q-137) | dropped | The operator's own keys alone; the certificate on every medium for the firmware to enrol (Q-323) |
| Container images baked into the image | changed (M8.7) | Large data lives on a pool, never in the UKI |
| Wake-on-LAN | not taken | Unreliable (analysis point 10) |
| Remote multi-project building | not taken | The owner's call (2026-12-05) |
| M15.19 the step cache bounded as the downloads are (QA, 2026-12-10) | already true; `atomos cache clean` stays M15.13's | Every build opens its cache with `Cache::within`: the steps, the blobs and Debian's packages share one ceiling, least recently used going first, fifty gibibytes or `--cache-size` / `ATOMOS_CACHE_SIZE` (Q-213, fb5fad6c, 2026-10-30). The prober's 15 GB in a day were under that ceiling, not past a missing one |
| `atomos render` | dropped | Nothing to render without Jinja |
| M6.1-M6.4 Kanidm built from source, two servers, its clients, OIDC (decision 0048) | replaced (M6.5-M6.24) | Kanidm forked in full as atomos Identity, on PostgreSQL (Q-346, Q-347, 2026-12-12) |
| M15.1, M15.2 owners kept as data, the emulation completed (decision 0050) | done, then superseded (M15.20-M15.23) | dpkg installs under subordinate ids; the emulation goes (Q-375, decision 0055) |
| M15.7, M15.10, M15.14 the emulation's cost, its speed under load, `SO_PEERCRED` answered | dropped | Nothing left to answer once the kernel answers with real ids (Q-375) |
| M0.3 NoNewPrivs blocker resolved | done, then reversed | A package step needs `newuidmap` again; under `no_new_privs` only cache hits build (Q-375) |
| M8.1 a btrfs writer of several disks at install; M3.25 a btrfs subvolume as a stand-in | dropped (M19.5) | ZFS is the one filesystem, a pool created on the machine at its first start (Q-367, Q-370) |
| M9.8 remote attestation as a mechanism of its own | replaced (M18.9) | A TPM quote at every daily renewal of the working certificate (Q-345) |
| M3.17 device certificates from the vault | replaced (M18.10-M18.12) | atomos CA issues them (Q-345) |
| M7.1 the OpenTelemetry Collector on every host | changed (M7.1) | Telemetry in `atomos-node`, one agent per device (Q-366) |
| M7.10 Kanidm's security events as metrics | replaced (M6.16) | Identity's audit through `atomos-ledger` |
| M10.2 "backup on" and a target; M10.4 pruning by the backing-up machine | replaced (M10.9, M10.12) | Backup is a role with hubs; deletion by the Management Server's signed markers (Q-360) |
| M12.2 printing behind Traefik with CUPS | changed (M12.2) | A print service of atomos's own (Q-366) |
| M17.9 Grafana's panel actions (Q-319) | dropped | Grafana is display and analysis only (Q-359) |
| Q-319's management service, optional and possibly on bare metal | changed (M9.2), and changed back | One atomos Management Server in every project with a server (the first reading of Q-351), then a role assigned explicitly, recommended from a certain size (Q-394) |
| A build VM with real root; the Proxmox VE kernel; Ubuntu as the source; an own kernel now; translated maintainer scripts; a build service on a side channel | not taken | Weighed and rejected 2026-12-12 (decisions 0054, 0055; Q-374, Q-375) |
| M18.17-M18.19 the register kept by atomos CA, `atomos login` with two FIDO2 keys, the write-only vault; M18.20's standing approval | replaced (M18.24-M18.27, M18.30) | The administrators' model decided by voice: personal keys under a passphrase listed in the configuration, the vault per administrator, a scoped machine key for automatic updates (Q-349 to Q-352, Q-381, decision 0057) |
| M18.2 the custodians' Shamir folder | dropped (M18.28) | One recovery key, never split (Q-384) |
| M9.10 restore drills; M10.17 drills over every copy | replaced (M10.23) | No drills in operation; a restore test before every publish (Q-386) |
| M0.9 nightly mutation shards; M0.20 Q-326's tiers; M0.28 a development aid | changed (M0.38) | Three stages, fuzzing and mutation on the permanent server alone (decision 0059) |
| M19.1-M19.3 Debian's `zfs-linux`, backports per target | changed (M19.14) | Upstream OpenZFS at the version each atomos release pins; no backports kernel (Q-371, Q-373) |
