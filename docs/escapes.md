# The escape ledger

Every defect found outside the stage that should have found it is an
entry here ([CONTRIBUTING §7a](../CONTRIBUTING.md#7a-the-test-strategy),
rule 14; [decision
0259](decisions/0259-the-test-strategy-requirements-traced-designed-judged.md)):
found on the test laptop, in stage 3 for a defect stage 2 should have
found, by the owner, in a released image, or by the sanitizers on the
router's VM -- a row of Rust's code in `ci/sanitizer-finds.tsv`, undefined
behaviour stage 2's tests ran past. An entry is written in the
block that mends the defect, and that block adds the gate that would have
caught it -- for a sanitizer's find, the regression test it names in
`ci/sanitizer-regressions.tsv`, without which the find's row stays. A defect a stage finds that it is meant to find is no escape.

The ledger answers one question for the strategy itself: which kind of
gap lets defects through, and is it closing. Its measure is the escapes
of each month by class, below.

Every fix commit names its fault in the same words, in its trailers
([CONTRIBUTING §9](../CONTRIBUTING.md#9-commits-and-git)): its type and
trigger, its impact, its class, what found it and what should have. Where
its finder acts later than the kind that should have found it, the fault
escaped, and the commit adds its entry here and names it in an `Escape`
trailer. The words below are one vocabulary, the code's
(`atomos_conformance::faults`): rule C-ESCAPES-1 holds each table of them
to the code, and rule C-ESCAPES-2 each entry to them.

## What an entry says

| Column | What it holds |
| --- | --- |
| ID | `ESC-<n>`, counted up, never given twice |
| Found | the day, where, by whom |
| Symptom | what was seen, as it was seen |
| Root cause | the cause shown, not supposed; `analysis open` until it is |
| Type | after the orthogonal defect classification (Chillarege et al., IEEE TSE 18(11), 1992): the defect's type and its qualifier, `<type>, <qualifier>` |
| Trigger | ODC's trigger: the condition that let it surface |
| Impact | ODC's impact: the quality a person would have lost by it, a key of [§7a rule 13's table](../CONTRIBUTING.md#every-quality-characteristic); `--` for a fault of the class `test-and-ci`, which touched none of the product's, and only for it |
| Class | which generator of test cases reaches every fault of its kind |
| Found by | the kind, or the one, that found it |
| Should find | the kind of test or check that should have found it, acting at an earlier place than its finder |
| Escape class | why no gate caught it, one of the escape classes below or more, `; ` between them, each perhaps followed by why in parentheses |
| Would have caught it | the requirement, test or check that would have |
| Added | what the escape added for its whole class ([§7a rule 8](../CONTRIBUTING.md#the-trace)), typed: one clause or more, `; ` between them, each `added:` or `open:` (until it lands), one remedy or more, `, ` between them, each perhaps followed by the class it reaches in parentheses -- `hardware`, `endurance` and `update` always so --, `by` and the roadmap rows of the blocks that carry them; after ` -- ` what else it says -- the instance's own test among it, the remedy's seed, which is no remedy of its own |

## The words of a fault

### Types

ODC's types (Chillarege et al., 1992, table I): what the fix changed.

| Type | What the fix changed |
| --- | --- |
| `function` | a capability, an interface's whole or a structure |
| `assignment` | a value, an initialisation |
| `interface` | how parts speak to one another: a call, a protocol, a table between them |
| `checking` | a condition or a validation |
| `timing` | timing or serialisation: the order of what shares a resource |
| `build` | build or package: what is built, linked, packed or merged |
| `documentation` | a document or a message a person reads |
| `algorithm` | the efficiency or the correctness of a procedure, mended without a change of its design |

| Qualifier | What |
| --- | --- |
| `missing` | the fix added what was not there |
| `incorrect` | the fix changed what was there |

### Triggers

ODC's triggers, of the activity that found the fault. Two of ODC's names
carry their activity's, `function-coverage` and `function-interaction`,
since `coverage` is a measured line's and `interaction` rule 13's
interaction capability; ODC's backward compatibility is none of atomos's
before 1.0 ([decision 0082](decisions/0082-no-compatibility-before-1-0.md)).

| Trigger | Activity | The condition |
| --- | --- | --- |
| `design-conformance` | review | the design or the code read against its requirement |
| `logic-flow` | review | the flow of the logic read through |
| `lateral-compatibility` | review | what another part of the system expects of it |
| `concurrency` | review | what shares a resource, and when |
| `internal-document` | review | what a document says against what the code does |
| `language-dependency` | review | a rule of the language or its libraries |
| `side-effects` | review | what the change does beyond its purpose |
| `rare-situation` | review | a situation the design did not foresee |
| `simple-path` | unit test | a straight path through the code |
| `complex-path` | unit test | a path of several branches together |
| `function-coverage` | function test | one function asked once, with its plain inputs |
| `variation` | function test | one function asked with varied inputs |
| `sequencing` | function test | functions asked in a sequence |
| `function-interaction` | function test | functions asked together, each changing the other's state |
| `workload` | system test | a workload or stress |
| `recovery` | system test | a recovery or an exception |
| `restart` | system test | a start or a restart |
| `hardware-configuration` | system test | the hardware's configuration |
| `software-configuration` | system test | the software's configuration |
| `normal-mode` | system test | the system used as it is meant to be, nothing unusual |

### Impacts

ODC's impact is a quality of the product; atomos's qualities are the keys
of [§7a rule 13's table](../CONTRIBUTING.md#every-quality-characteristic),
`functional` to `reproducibility`, and a fault's impact is one of them --
the table is not repeated here, and rule C-ESCAPES-1 holds the code's list
to it.

### Classes

Which generator reaches every fault of a class, and so the remedy an
escape of it adds by default (the table of classes against kinds that
roadmap M0.555 carries; review judges whether the remedy reaches the
class).

| Class | The fault | Remedy by default |
| --- | --- | --- |
| `race` | an order of threads, processes, services or messages; a wait by the clock | `flakes` |
| `environment` | an assumption about the machine a program runs on: its filesystem, its limits, its paths, its devices | `flakes` |
| `resource` | a resource used up or held: descriptors, memory, disk, time | `fault-injection` |
| `parse` | input read wrong: a format, a protocol's bytes | `fuzz` |
| `security-policy` | a verdict of a security policy: who may do what | `decision-table` |
| `distributed-protocol` | the states of several machines or programs that agree by a protocol | `model` |
| `performance` | a budget of time, memory, power or frames missed | `budget` |
| `logic` | a value computed wrong | `property` |
| `integration` | two parts that disagree: an interface, a generated file, a document and its code, a fold of two blocks | `construction` |
| `test-and-ci` | a fault of the tests or the CI themselves, the product right | `breaker` |

### Places and kinds

Where a kind acts on the way from an edit to the field, the three stages'
table of [CONTRIBUTING §10](../CONTRIBUTING.md#three-stages) read in
order. **A fault escaped where its finder acts at a later place than the
kind that should have found it.**

| Place | Where |
| --- | --- |
| `block` | before the fault's block lands: its stages 1 and 2, its own QEMU tests on a build VM, its reviews |
| `develop` | on `develop`, after the landing: stage 3, the router's continuous jobs, a later block's gate, a reading of what landed |
| `hardware` | on the test laptop: the hardware tests and QA's rounds |
| `owner` | by the owner, at any machine |
| `field` | in a released image |

The kinds are §7a rule 5's and §10's stages' where they have one;
`stage-3`, `chance-red`, `later-block`, `audit`, `owner` and `field` find
without a kind of their own, and none of them should have found a fault. A
kind of the block's place found the fault before its block landed: a find
after the landing is one of the finders of a later place, though a stage of
the same kind found it there. A fault only the test laptop can show, found
there by its hardware tests, is no escape: its finder and the kind that
should have found it are both `hardware`.

| Kind | Place | Should find | What finds |
| --- | --- | --- | --- |
| `static` | `block` | yes | the compiler, Clippy and the repository's rules |
| `unit` | `block` | yes | a unit test (L1) |
| `integration` | `block` | yes | an integration test (L1, L2): a crate's public surface, the operating system accepting what it sets |
| `golden` | `block` | yes | a golden or a reference picture |
| `property` | `block` | yes | a property test over generated inputs |
| `fault-injection` | `block` | yes | a fault injected where it occurs |
| `model` | `block` | yes | an exhaustive model of a protocol or a schedule |
| `coverage` | `block` | yes | a line the coverage found unreached |
| `breaker` | `block` | yes | a check's planted cases (§10) |
| `acceptance` | `block` | yes | a system or acceptance test (L3, L4), a machine booted in QEMU: the block's own, before it is handed over |
| `review` | `block` | yes | the block's reviews: its own, the independent one, the coordinator's |
| `flakes` | `block` | yes | the `flakes` stage: the tests under varied threads, zones, umasks and networks, in the train's stage 2 before a block lands |
| `oracle` | `develop` | yes | an oracle test, the program the output is meant for reading it: the oracle groups of stage 3's `mechanism` |
| `fuzz` | `develop` | yes | the fuzz targets' campaigns on the router's VM |
| `mutation` | `develop` | yes | the mutants on the router's VM |
| `endurance` | `develop` | yes | the long run: no resource grows |
| `update` | `develop` | yes | an update's path: the release before updated, rolled back, cut at a step |
| `budget` | `develop` | yes | a performance budget: the `bench` and `budgets` stages |
| `advisory` | `develop` | yes | a security advisory of a dependency or an upstream |
| `stage-3` | `develop` | no | a red of stage 3, of whatever kind |
| `chance-red` | `develop` | no | a test that failed by chance in a gate after the landing ([§7a rule 15](../CONTRIBUTING.md#escapes-flaky-tests-and-reviews)) |
| `later-block` | `develop` | no | a later block's gates or tests, after the fault landed |
| `audit` | `develop` | no | a reading of what landed: the standing review, QA's reading of a fold or a train |
| `hardware` | `hardware` | yes | the hardware tests on the test laptop and QA's rounds there |
| `owner` | `owner` | no | the owner |
| `field` | `field` | no | a released image, in use |

### Remedies

What an escape's block adds for the whole class, never for the one fault
alone (§7a rule 8): a kind that generates the class's cases -- its word
the kind's -- a decision table over a whole policy, a simulator of what
the field has, or a construction that leaves the class no way to be
written. The remedies are thirteen: `property`, `fault-injection`,
`model`, `breaker`, `flakes`, `fuzz`, `endurance`, `update`, `budget`,
`hardware`, `decision-table`, `simulator` and `construction`.

Three of them run the whole product: the hardware tests, the long run and
an update's path. Said of no class, each is the run that found the fault
again. An entry names one of them only with the class it reaches beyond
its own instance, in parentheses after its word -- `hardware (each app's
memory alone on a machine with a GPU)` -- and C-ESCAPES-2 refuses it
without (the coordinator, 2026-12-28). A rerun of the instance on the
test laptop is said after ` -- `, as the instance's test is.

| Remedy | What it adds |
| --- | --- |
| `property` | a property test whose generator reaches the class in every part that has it |
| `fault-injection` | every failure the code distinguishes, injected where it occurs |
| `model` | an exhaustive model of the protocol or the schedule |
| `breaker` | a check's planted cases for the kind of fault |
| `flakes` | a condition of the `flakes` stage that reaches the class |
| `fuzz` | a fuzz target, raw bytes at the outermost reader |
| `endurance` | the long run over what grows |
| `update` | an update's path over every step |
| `budget` | a counted budget, held where its machine is honest |
| `hardware` | a claim of the hardware tests over every part the class has |
| `decision-table` | a decision table over the whole policy, every rule of it (§7a rule 6) |
| `simulator` | a simulator, or a machine's configuration, that models what the field has ([§7](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one)) |
| `construction` | a type, or one component made the only way by a `disallowed-*` row, that leaves the class unrepresentable ([§7a rule 17](../CONTRIBUTING.md#construction-before-absence-checks)) |

### Escape classes

| Escape class | The gap |
| --- | --- |
| no requirement | nothing written asked for the behaviour |
| unverified requirement | a requirement no test verifies |
| missing partition | the requirement was tested, the class of input that failed was not |
| weak oracle | a test reached the defect and could not tell it from the right output |
| environment not modelled | the tests' machine, simulator or data lacked what the field has |
| flaky | a test failed now and then and was passed over |
| gate not run | the check existed and did not run where it should have |

## The entries

| ID | Found | Symptom | Root cause | Type | Trigger | Impact | Class | Found by | Should find | Escape class | Would have caught it | Added |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ESC-1 | 2026-12-22, the test laptop, the owner | The desktop lagged behind the input: it drew on the processor, about 290 ms a frame | The compositor's sandbox granted logind's `card0` and no render node, so Mesa fell back to software rendering; the compositor said nothing of the renderer it used (shown on the laptop by the coordinator, 2026-12-22) | interface, missing | hardware-configuration | performance.time-behaviour | environment | owner | hardware | no requirement (nothing asked that the compositor render on the GPU where the machine has one, or say its renderer); environment not modelled (no build VM has a GPU) | a requirement and a test of the compositor's confinement granting the render node; the renderer said in the journal and held to the GPU's on the test laptop (since decision 0293's amendment of 2026-12-28 the confinement binds the cards' nodes, by which Mesa names the driver of the card the compositor draws on, and the `gpu` claim holds that it draws on that card alone) | open: hardware (the compositor's renderer held to the GPU's on every machine that has one) by M0.142 |
| ESC-2 | 2026-12-22, the test laptop, the coordinator's measurement | The apps held 141 to 304 MB PSS each | analysis open. Known: the desktop rulebook's R16.3 and R22.9 bound an app to 150 MiB PSS with a typical document; the ports' pages recorded the budgets exceeded on the build VMs' software renderer and left the verdict to hardware ([the Calculator's](desktop/ports/calculator.md)); no test held them | function, incorrect | hardware-configuration | performance.resource-utilisation | performance | hardware | static | unverified requirement | the trace naming R16.3 and R22.9 as verified by no test (M0.131); the budgets measured on the test laptop (M0.142) | added: hardware (each app's memory alone on a machine with a GPU, cold and warm) by M0.142; open: breaker by M0.131 -- the traceability check refusing a requirement no test verifies, with its planted cases (M0.131); the hardware harness's `app-memory` claim (2026-12-25, M0.142, [measurement 0396](measurements/0396-the-apps-memory-on-a-machine-with-a-gpu.md)): each app alone on the GPU and without a document, cold and warm, its unit's proportional set size held to R22.9's 150 MiB by rule 45's judgement of the median (its sign test until 2026-12-28, the median's confidence sequence since, M0.540), a session in software refused; its first run on the test laptop, and R22.9's start bounds once the start suites' reader is on the line, to come |
| ESC-3 | 2026-12-17, the test laptop, QA | After a plain reboot `atomos-init` stopped: the command line named no verified root | With Secure Boot off, systemd's stub takes a boot entry's load options for the kernel's command line; the firmware's own entry hands 24 bytes of vendor data ([decision 0102](decisions/0102-the-image-s-own-command-line.md)) | interface, incorrect | hardware-configuration | reliability | environment | hardware | acceptance | environment not modelled (every test machine started under Secure Boot) | a test machine with Secure Boot off, started by an entry that hands options | added: simulator by M8.23 -- decision 0102's QEMU tests on the firmware changed from the enrolled store (`Firmware::changed`) |
| ESC-4 | 2026-12-24, the test laptop, the owner | Clicks reached no button and no window could be dragged any more, in every app but the Console, after the app-motion harness had opened each app's primary menu by F10 | A GTK app asks a popup's grab with the serial of the key's release (`_gdk_wayland_seat_get_last_implicit_grab_serial`); the compositor granted only the press's serial, refused the grab and sent `popup_done` before the first configure. GTK hides a never-shown popover as a no-op and keeps its `gtk_grab_add`, so the window took hover and no press. Shown on a build VM with a real GTK app and the protocol's trace (block pointergrab) | interface, incorrect | normal-mode | interaction | integration | owner | acceptance | missing partition (the popup grab was tested with a press's serial only; no test opened a menu by its key); weak oracle (the app-motion harness took "no new frame" after a menu step as a measurement and went on) | a test opening a GTK app's primary menu by F10 and clicking and dragging the window after it | added: property by M22.5; open: hardware (a click and a drag after any menu or key, in every app, by uinput on the test laptop) by M22.33 -- the property test of any sequence of presses, releases, keys, drags, moves, menus, unmaps and pauses (M22.5); the instance's tests, its seeds: the compositor's input and GTK tests marked `Escape: ESC-4`, the desktop QEMU test opening the Calculator's menu by F10, dragging it by its header bar and clicking its menu button after; open: the app-motion claim's oracle (a step that shows nothing fails the claim), its claim "a click after a drag reaches a button" by uinput, every key and button let go on each way out and the refusal of a session with a person's input -- the appmotion block (M22.33); GTK's wedge after a refusal still possible (a stale serial, the focus gone) -- upstream; **amended 2026-12-29** (block keysarrive, M0.622, decision 0116's amendment of that day): a menu opened by Shift and F10, both let go before GTK asked, named the modifiers' serial told between the two releases and was refused again -- Files' menu in a QEMU guest, 92 between the press 90 and the releases 91 and 93 --; since, every serial from the press up to the last key's release is granted, to the client the press was told to alone, which gives it nothing its own press's serial does not (Mutter grants the press's or the release's alone, departure D-48 of the compositor's port), held by `a_menu_s_grab_named_by_a_serial_between_its_keys_releases_is_granted`, `a_menu_s_grab_named_by_a_serial_between_another_client_s_releases_is_refused` and the token's case in `a_token_for_the_focused_client_s_last_press_activates_another_window` |
| ESC-5 | 2026-12-26, the test laptop, QA's round r9 of the overview claim | The overview's passage lost refreshes; in its frame records the passage's first moving frame missed its blank more often than any after it | The shell hands the windows' captions over as the overview opens; the compositor read a surface only in a frame that shows it, so the ten icons were read in the passage's first moving frame, the first to draw them: 0.7 ms dearer than the frames after it at the median, up to 3.5 ms, against an estimate measured on the frames before it. Shown from r9's 43,836 frame records (8 of the 20 refreshes the 126 whole passages lost; 24 of the 25 first moving frames of 2.5 ms or more followed the caption commits) and, for the read, in the compositor's window test switched off and on (block overviewfirstmiss, roadmap M22.459) | timing, incorrect | workload | performance.time-behaviour | performance | hardware | integration | environment not modelled (the build VMs draw on the processor and time no frame against a blank; only the laptop's claim measures a passage's frames) | a test that the overview's icons are read before its passage moves, by the shell's buffer releases | open: budget by M0.142 -- a frame budget over every passage of the shell on the test laptop, the missed blanks of its first moving frame and of all its frames (M0.142); the instance's test, its seed: `the_icons_are_read_before_the_overview_s_passage_moves_and_drawn_from_its_first_moving_frame`, marked `Escape: ESC-5`; QA's rounds on the laptop before and after (M22.459) |
| ESC-6 | 2026-12-26, the test laptop, QA's rounds r9, r10a, r9b and r10b of the overview claim | The overview claim counted 44 to 66 frames dropped in 100 openings, twice and more what the frame records showed inside the passages, and 44 against 58 on one version | The trace held no blank before the passage's first new frame in 71 to 85 of 100 openings -- the vblank interrupt off at rest: decision 0225's precondition `drm.vblankoffdelay=0` was set by nothing, no image's command line holding it, and nothing checked it --; the judge then began the window at that frame's own blank and ended it a blank after the passage, so a passage without a pixel-equal frame there counted one dropped: 179 of the 230 drops. Shown by rebuilding the judge from the rounds' frame records, exact for 369 of 399 openings (block firstpassage, roadmap M22.614) | checking, incorrect | hardware-configuration | -- | test-and-ci | hardware | unit | missing partition (the judge's tests laid out every blank; no test left out the blank before a passage, as the laptop's traces did); environment not modelled (no build VM's trace lacks a blank) | a judge's test on a passage from an idle display, ended at its last changed blank | added: construction by M22.614 -- the harness keeping the interrupt on for every animation claim's recording, which no claim can leave out; the instance's tests, their seeds: `a_passage_from_an_idle_display_is_judged_to_its_last_changed_blank` and its neighbours in `atomos-frametrace`'s judgement tests, and the harness keeping the interrupt on for each animation claim's recording (`a_recording_keeps_the_vblank_interrupt_on_and_lets_it_go_after`, `a_delay_not_written_back_fails_the_run_and_a_drive_dropped_writes_it_back`), marked `Escape: ESC-6`; open: QA's rounds on the laptop (M22.614) |
| ESC-7 | 2026-12-26, the test laptop, QA's rounds r9 to r10b of the overview claim | 49 of the passages' frames missed their blank in 399 openings, 42 of them the first moving frame, 34 of the 49 in the 40 openings that were a round's first after its rest | The frame clock dispatched each by its estimate: decayed over the rest by light frames, the first moving frame went some 27 ms after the start frame with 4.3 to 4.8 ms left against 5 to 7.4 ms of work, and frames each a little dearer than the ones before, within the estimate's margin, which it rises to only over a second; after a rest the first moving frame takes some 63 % more processor time at the same clock (that extra work's own cause not shown by the records). Shown from the rounds' frame records: each of the 49 would have met its blank dispatched as the frame before it was presented (block firstpassage, roadmap M22.614) | timing, incorrect | restart | performance.time-behaviour | performance | hardware | integration | environment not modelled (the build VMs draw on the processor and time no frame against a blank after a rest); missing partition (the window test's passages began with a start frame that changed nothing, whose next frame is dispatched at once: a drawn start frame, as on the laptop, was not tested) | a test of a passage whose start frame is drawn and whose frames cost most of a refresh, each shown at its blank | added: property by M22.614 -- `a_first_moving_frame_drawn_within_a_refresh_is_shown_at_the_blank_after_the_start`, `every_moving_frame_drawn_within_a_refresh_is_shown_at_the_blank_after_the_one_before` and the frame clock's test of an update asked ahead, marked `Escape: ESC-7`, and the window test's property over the frames' costs; open: QA's rounds on the laptop (M22.614) |
| ESC-10 | 2026-12-26, train C's fold, QA's reading | Seven rows of `ci/dependency-direction.tsv` ended in words without sentences: each cell both blocks had appended a sentence to held what was left of the two, mixed | The rows merge merged a cell both sides changed word by word: the longest common subsequence of the three versions aligned the two appended sentences by the words they share, and each kept only the words the other did not match; the merge called the rows resolved and `fold check` passed (decision 0252, amended 2026-12-27; QA's mend `8c095e280f`) | algorithm, incorrect | rare-situation | integrity | logic | audit | property | missing partition (the merge of a cell was tested with changes far apart, never with two sentences appended at one place); weak oracle (`fold check` holds lines kept and none doubled, and reads no cell's sentences) | REQ-CI-6098: every sentence of a merged cell standing whole in a side, each side's run appended whole, ours first, held by property tests and the seven rows | added: property by M0.510 -- the rows merge's unit made the sentence (`atomos_ci::fold::cell`), its property tests and the seven rows as regression cases, marked `Escape: ESC-10` (M0.510) |
| ESC-11 | 2026-12-26, stage 3, the look on train S's pin 3 (QA) | `storage:early_key_prompted/data` failed on every machine that opens its vault by the hypervisor's way: `/run/atomos-early` was still there when the claim was asked, and a console said "the unlock key was not asked for within 300 seconds, and is given to nobody now" | A protection weakened by a port: on the hypervisor's way the early unit holds the vault's unlock key for the keyring (decision 0258 as amended 2026-12-23), but the keyring's unit, by the base's newer `/run` of its own, was shown the early unit's socket on the passphrase's way alone. The keyring opened the vault from its credential again, and the early unit held the unlock key in a running unit for five minutes. Shown from the look's consoles and the units' goldens (block folds2) | interface, incorrect | restart | security | integration | stage-3 | unit | unverified requirement (no test tied the way the early unit holds the key on to the way the keyring is shown its socket; the modules' unit test asserted the bind for a passphrase alone, and the hypervisor's golden was blessed without it); gate not run (the port's QEMU filter `pooled` matched no pool's boot, so `pools::an_encrypted_pool_opens_its_early_datasets_before_its_vault_and_the_rest_after`, whose claim fails, did not run before the pin) | the keyring unit's test over every way, the bind held to the early unit's own answer; the hypervisor's golden read against the decision; the QEMU test of an encrypted pool run by its name | added: construction by M4.103; open: construction by M0.590 -- both sides read one answer, `atomos_vault::hands_on_the_unlock_key`, held by the modules' unit test over every way and the early unit's test; the unlock key held a minute at most once the early key is given (`HELD_FOR_THE_KEYRING`). Since 2026-12-29 (roadmap M4.60) the early unit hands the unlock key on on every way, the TPM's too, so the answer is gone: the modules' unit test holds the bind and `BindsTo=` on every way; and since 2026-12-30 (the coordinator's ruling on block earlywindow) no clock ends the hold -- `HELD_FOR_THE_KEYRING` is gone, the key held until the keyring takes it or `BindsTo=` stops the unit; open: the affected stage telling the machine tests of the units a change touches, with the commands that run them by name (M0.590) |
| ESC-14 | 2026-12-27, train D's fold, clarity round 15 (root K) | 51 German translations of the Camera's settings were gone after one pick of the fold, and the next commit, which merged the templates again, listed them as new and untranslated | The pick `ddb9b55090c` took the picked block's `po/de.po`, written on an older base, whole, where the stack had translated the settings' messages; `fold check` held lines kept and doubled, rows, the rules, the pins, the locks and the compile, and read no catalogue's messages; the conformance rule on catalogues judges the languages `LINGUAS` drops, not messages | function, missing | workload | localisation | integration | audit | integration | weak oracle (`fold check` reached the pick and could not tell a catalogue that lost translations from one that kept them) | M3.342: every message either side of a pick translates, and the result's template holds, is translated in the result; the same of a pin against its base (R9.5) | added: property by M3.342 -- `atomos_ci::fold::translations`, at every pick and as `fold check --base <base> <pin>`, with the real pick reproduced as its regression case, marked `Escape: ESC-14` |
| ESC-17 | 2026-12-29, the test laptop, QA's run of `tests/held_frame.rs` (qa-20261229-heldframe) | The measurement panicked at once: "target not found"; its stream was never linked | Neither the measurement's `pipewiresrc` nor the Camera's own declared what its stream is: no `media.type`, `media.category` or `media.role`. WirePlumber 0.5.8's `find-default-target` reads `media.type` and fails on a stream without it (`common-utils.lua` 54); the Camera's own stream was linked only because the portal's path names its `target.object`. Shown by the run's error and WirePlumber's script (block cameraheldframe, roadmap M22.347) | interface, missing | software-configuration | functional | environment | hardware | integration | environment not modelled (the tests' session manager is the test's own linker, which linked a stream by its node's name and read none of its keys; no test ran WirePlumber) | a test that the stream the Camera plays says it is a camera's video capture, and that a source that cannot say so is refused | added: simulator by M22.347 -- the test daemon's linker finding the stream by the three keys in PipeWire's registry, as WirePlumber does, and `devices::declared`, the one function both the Camera and the measurement call, its unit tests, the window test of a source refused with its sentence, marked `Escape: ESC-17` |
| ESC-18 | 2026-12-29, the test laptop, QA's run of `tests/held_frame.rs` (qa-20261229-heldoverwritten) | A frame held by reference across 150 frames had 178,927 of its 219,875 bytes rewritten | A camera's node lends its buffers: PipeWire 1.4.2's output port leaves the buffer's id in the node's `io` (`impl-port.c` 263-280, `tee_process`), the V4L2 node queues it to the driver again at its next cycle (`v4l2-source.c` 930-935, `v4l2-utils.c` 1536-1539) and reads no busy mark, so the device writes a later picture into a buffer the Camera still holds; the Camera held a picture's frame, the QR branch's queued frame and a video's queued frames by reference (measurement 0246 section 5; block cameraheldframe) | function, incorrect | hardware-configuration | functional | environment | hardware | integration | environment not modelled (the tests' camera, `pipewiresink` in `provide` mode, waits for a buffer marked busy, so no test's camera ever wrote into a held frame; measurement 0246 left the camera's own node unshown) | a test camera that lends as the V4L2 node does, and a test that no queue of the Camera's pipeline takes a frame in the memory it passed the tee in | added: simulator by M22.347 -- SPA's test pattern on the test's daemon (`Daemon::lending`), the window tests' `a_frame_kept_as_the_camera_keeps_one_keeps_its_bytes_on_a_node_that_lends_its_buffers` and `a_raw_camera_s_lent_frames_enter_no_queue_but_the_viewfinder_s`, the pipeline's unit tests of the copies, marked `Escape: ESC-18`, and the late copy is open (M22.752) |
| ESC-22 | 2026-12-30, landing foldtrainb7-b's fold, foldtrainb7's breaker for norms-r18-3; mended on `develop`'s form apart (the coordinator, 2026-12-30 22:2x) | With an interposer on swtpm's channel that rewrote the answers naming an endorsement index -- an index of the owner's answered as its maker's -- and left the size answer real, `nv_contents` read the owner's index and handed its bytes on as the endorsement index's | `nv_contents_of` asked TPM2_NV_ReadPublic a second time, for the index's size, after `nv_named` had held the stack's handle to the Name judged; libtss2-esys takes an index's Name anew from every NV_ReadPublic answer, which no session protects, so the session's HMAC covered the Name the bus answered last, not the one judged (develop's tss-esapi form of b4d42b43346 and tssbinding's port alike). Shown by the breaker's third case, which read the owner's bytes | interface, incorrect | variation | security | environment | later-block | fault-injection | missing partition (no test changed the TPM's answers between the judging and the read); environment not modelled (the tests' swtpm answered truthfully; no interposer on the TPM's channel was modelled) | atomos-tpm's `an_owner_s_index_answered_as_its_maker_s_on_the_bus_is_not_read_under_the_name_judged`, its three breakers: pieces read by password, the Name check taken out, a second NV_ReadPublic put back | added: simulator by M18.4 -- atomos-testkit's `Interposed::rewriting`, a TPM's channel whose answers an interposer rewrites between a judging and the act; added: construction by M18.4 -- `nv_contents` takes the judged `NvFound` and reads the size from it, so there is no second NV_ReadPublic to re-check |
| ESC-19 | 2026-12-30, the sanitizers' first full run on atomos-build13, AddressSanitizer | Three committed inputs of the fuzz targets ended in a `stack-overflow` in atomos-jinja's code generator: `compile_stmt` (codegen.rs:224) on `render_operator_template`'s `at-the-depth-bound-blocks.j2`, `compile_expr` (codegen.rs:449) on its `at-the-depth-bound-filters.j2` and on `render_template`'s `if-expression-chain.j2` | Each input nests within the parser's bounds -- 149 `if` blocks, 998 filters, 900 `if` expressions in `else` and 900 chained -- and the replay build compiles each on the harness's 512 KiB with room (180 to 256 KiB); AddressSanitizer's build keeps every local of a frame apart, with red zones, and the code generator's frame for an expression grows some 35 times: the three need 780 KiB, 6.1 MiB and 5.4 MiB, and the harness gave every build the same 512 KiB. Reading the parser for the same found more, of no sanitizer's: chains a `{% filter %}` or a `{% set %}` head filters by, and the attributes a `{% set %}` sets, nested the tree without a bound (a release build on 2 MiB overflowed at 20,000 of them); comparisons nested uncounted, and `is not` two levels a link counted as one; and a mix of calls and `else` within both old bounds needed 560 KiB in the replay build. Shown on atomos-build7 ([measurement 0546](measurements/0546-the-template-engine-s-depth.md), block jinjadepth) | checking, missing | workload | reliability | parse | fuzz | property | environment not modelled (the seeds at the depth bound were run by the replay and stage 2's builds alone, whose frames are small; no build with the sanitizer's frames ran them before) | the seeds at the bound replayed under AddressSanitizer on the harness's stack; a bound on the tree's depth, held at the bound and a level past it for every construct | added: property, fuzz by M3.366 -- one bound of 1,000 levels on the tree's depth, statements and expressions alike, checked where a node is made (`ast::MAX_DEPTH`) and refused on the line of its deepest leaf, held by `any_nesting_is_read_at_the_tree_s_bound_and_refused_a_level_past_it` and its breaker and by `a_nesting_spread_over_lines_is_refused_on_the_line_it_nests_too_deep`, marked `Escape: ESC-19`, and a seed of each construct at the bound in both targets' corpora, which the sanitizers' job replays; the fuzz harness's stack for AddressSanitizer's build, 16 MiB, by `fuzz/build.rs`, whose target is held to the one the job builds for by `the_fuzz_build_script_names_address_sanitizer_s_target_as_the_job_builds_it` (atomos-ci), marked `Escape: ESC-19`; rows of `ci/sanitizer-regressions.tsv` |
| ESC-20 | 2026-12-30, block descriptorsfull's test, before any machine met it | The compositor held at every bound at once under its unit's limit counted 256 descriptors more than the sum its `LimitNOFILE` is made of; at that limit, 84,221, its table filled once the seat's keymap was told every keyboard of clients at their bounds, and the test's own read of the table met `EMFILE` | Each connection a listening socket hands over comes with a pidfd of its process (`socket::Accepted::Client`), which the compositor keeps in the client's access for as long as it serves it, to end its program by at the person's word (`ClientAccess::with_process`); `quota::CONNECTION_DESCRIPTORS` counted the socket and the dispatch's duplicate alone. Shown by the counts of `atomos-wayland`'s `tests/descriptors_full.rs`, three a connection exactly, and by the same run at 84,221 (build19, 2026-12-30) | assignment, incorrect | workload | reliability | resource | later-block | property | missing partition (the accounting's property test made its connections of socket pairs, which name no process, never of a listening socket's accepts); weak oracle (the sum's own test checked its terms against each other, never against a table) | a test of the sum whole, the compositor's table read under exactly its limit with connections accepted as the compositor accepts them | added: property by M22.5 -- the accounting's property test gives its connections their pidfds, accepted as the compositor accepts them; the instance's own test `tests/descriptors_full.rs`, the compositor's table read under exactly its limit, its breaker one read lower, marked `Escape: ESC-20`; `quota::CONNECTION_DESCRIPTORS` three, the limit 84,477 |
| ESC-21 | 2026-12-30, the test laptop, QA's round r24 | `bootctl list` put the new image of the laptop, renamed from `laptop` to `qa-hp650g10`, behind its old one (sort key `qa-hp650g10`, version 20261229t2352z, after `laptop`, 20261228T2118Z), and the laptop started its old image | systemd-boot 257 compares an entry's sort key before its version (`boot_entry_compare`) and takes the key from the `.osrel`'s `IMAGE_ID` before its `ID` (`bootspec_pick_name_version_sort_key`, both read in systemd 257.13's source); the build wrote the image's own `os-release`, `IMAGE_ID` the machine's name, as the UKI's `.osrel`, so the versions of a machine renamed to a name later in the alphabet ranked by their names, the old one first, for ever (the coordinator's brief fixedsortkey, roadmap M9.105) | assignment, incorrect | software-configuration | functional | logic | hardware | property | unverified requirement (REQ-BOOT-187, in force, asked the UKI's `.osrel` without the fields systemd-boot ranks entries by; roadmap M9.84's entries laid the image's `os-release` whole, `IMAGE_ID` among it, and no test held the order across two names); missing partition (every test of the order gave all versions of a machine one `IMAGE_ID`: the writer's fixtures `gw`, `qemu::ranked`'s copies of one build) | REQ-BOOT-257: every version's system entry sorted by one key, `atomos`; REQ-BOOT-258: the writer refuses a version that would not start first | added: property by M9.105 -- every version started by Type #1 entries atomos writes, its system's sorted by `atomos_image::entries::SYSTEM_SORT_KEY` (fixedsortkey first rewrote the UKI's `.osrel` to `ID=atomos`; laid with setupentrylay, no entry is sorted by an `.osrel`); the property `a_machine_s_newer_version_starts_first_and_the_one_before_next_whatever_it_is_named` and its breaker (the old layout, Type #2 UKIs sorted by `IMAGE_ID`) in `atomos-engine`'s deliver tests, the writer's `ranked_first` and its tests, and `qemu::ranked`'s cases of a machine renamed later and its breaker, marked `Escape: ESC-21`; a rename through an update is refused by the writer (`Refusal::Elsewhere`); the test laptop's next round (QA) |
| ESC-23 | 2026-12-30, `develop`, foldtrainmends36 proving the chance red of row 3eb945a811 on build3 | A claim of the layers whose `TERM` came while its cleanup thawed the workload said nothing of the thaw: with the workload's freeze left written and systemd saying it running, it ended without a word, where without the `TERM` it failed saying "workload.slice was not thawed: FreezerState running, cgroup.freeze 1" (3 of 3) | The cleanup held the claim's `TERM` off by a caught trap (`trap : TERM`), which bash takes back in every subshell; the `TERM`, which a claim's `timeout` sends to its whole process group, killed the command substitution the cleanup read the thaw's answer in (`unthawed=$(thaw_unit workload.slice)`), and with it the thaw asked again and its check; `gone`'s `unended=$(remaining)` alike, which then stopped nothing that was left. Shown by the claim's own prelude with systemd stood in for, the `TERM` sent a second in (block foldtrainmends36) | timing, incorrect | workload | reliability | race | chance-red | fault-injection | missing partition (the `TERM` during the cleanup was injected while an ask of systemd under its own `timeout` ran, never while the cleanup waited for an answer it reads in a subshell) | a `TERM` injected while the cleanup waits for each answer it reads | added: fault-injection by M4.87 -- the claims' one way to set their end on exit, `layers::on_every_end`, which ignores the claim's signals while it runs, an ignored signal staying ignored in every subshell and program, and every cleanup of the layers', the attacks', the resolver's and k3s's claims set by it; the instance's test, its seed: `a_term_while_the_cleanup_reads_an_answer_cuts_that_ask_alone`, the `TERM` sent by systemd's stand-in as it is asked, during the thaw and during `gone`'s reading, marked `Escape: ESC-23` |
| ESC-53 | 2026-12-27, `develop`, the coordinator's reading of the keyring on coretech-r22 (find 1); the acts round's row acts-r2-3 again on 2026-12-29 | A machine whose device vault's file was gone started with a new device vault, empty: its console said `[keyring-device-vault-made] the device vault at /var/lib/atomos-keyring/vault/vault was not there, and a new one is made, empty`, the claim `vault:device_vault_kept` held, and the SSH server served a new host key | `Kept::open` took a device vault file that was not there for a machine's first start and wrote a new one, said as a warning (`crates/atomos-keyring/src/device_vault.rs` before roadmap M19.69): nothing told a device vault never made from one made and lost, so a lost one was made anew, empty, and the host key's agent kept a new SSH host key in it at once. REQ-VAULT-55 asked exactly that until decision 0033's amendment of 2026-12-27, written after the owner's D-20261225-0413-3 (a missing dataset is reported and its service not started, never created empty). Shown on the tree before M19.69's refusal by M19.79's QEMU test (block vaultlostproof) | checking, missing | design-conformance | security | security-policy | audit | review | no requirement (REQ-VAULT-55 asked the keyring to make a device vault wherever its dataset held none, until decision 0033's amendment of 2026-12-27) | REQ-VAULT-342 (a missing device vault refused as lost, never made) and a start after its file is removed: the device vault's decision table over its states (M19.69) and `pools::a_device_vault_whose_file_went_missing_is_not_said_made_at_the_next_start` (M19.79) | added: decision-table by M19.68, M19.69 -- a thing a pool keeps, each dataset (M19.68) and the device vault (M19.69), is made only where the pool's record holds it planned, whose one writer of a planned entry is the pool's creation, and a missing one is refused as lost or not known, never made: the device vault's decision table over open, undecided and refused (lost, not open, not made, not known) over the real file system, and the record's judge with the starts cut between the creation, the making and the record; the instance's test `pools::a_device_vault_whose_file_went_missing_is_not_said_made_at_the_next_start` (M19.79), red on the tree before the refusal and green after it, marked `Escape: ESC-53` |
| ESC-57 | 2026-12-31, cut 7's tests on the build VMs, `backed_up::` of the block journalloss | The journal of a machine with a pool lacked the records of refusals the kernel had written minutes before | A stop of the barrier before the pools, of a pool's import or of the journal's mount takes `systemd-journal-flush.service` with it (`RequiresMountsFor=`), whose stop has journald leave the pool for memory; a start pulls in what the started unit wants and nothing that requires it, so with the mount back journald wrote on to memory, 64M at most, and the next flood pushed out its oldest entries unsaid. Shown by the units' own relations, read as the first red's cause was sought (open-reds bc1cd99fdb, finding foldtrainb26-1) | interface, missing | recovery | reliability | integration | later-block | acceptance | missing partition (the journal on a pool was tested over a restart of journald and a stop of the machine, never over a stop of what its place rests on while the machine runs) | a machine whose barrier before the pools is stopped and whose journal's mount is started again, asked where journald writes | added: fault-injection by M7.111 -- the barrier stopped on a running machine and the mount started again, no breaker beside it: `a_machine_with_a_pool_keeps_its_journal_there_once_the_barrier_is_stopped_and_its_mount_back`; the drop-in itself held by `the_journal_s_mount_starts_the_flush_again_whenever_it_is_started_again`, marked `Escape: ESC-57`. It reaches the journal's flush, not every unit a stop of its requirement leaves stopped |

## Escapes by month

| Month | Escapes | no requirement | unverified requirement | missing partition | weak oracle | environment not modelled | flaky | gate not run |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2026-12 | 19 | 2 | 3 | 9 | 4 | 9 | 0 | 1 |

An escape counts once, and under each class its entry names, in the
month of the day its Found begins with; the ledger was begun on
2026-12-22, and the month's entries before that day are those written
into it since. The columns are the escape classes' (C-ESCAPES-1) and
the counts the entries' (C-ESCAPES-2): the fix that adds an entry
counts it here in the same commit.
