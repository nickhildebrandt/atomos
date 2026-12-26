# The escape ledger

Every defect found outside the stage that should have found it is an
entry here ([CONTRIBUTING §7a](../CONTRIBUTING.md#7a-the-test-strategy),
rule 14; [decision
0259](decisions/0259-the-test-strategy-requirements-traced-designed-judged.md)):
found on the test laptop, in stage 3 for a defect stage 2 should have
found, by the owner, or in a released image. An entry is written in the
block that mends the defect, and that block adds the gate that would have
caught it. A defect a stage finds that it is meant to find is no escape.

The ledger answers one question for the strategy itself: which kind of
gap lets defects through, and is it closing. Its measure is the escapes
of each month by class, below.

## What an entry says

| Column | What it holds |
| --- | --- |
| ID | `ESC-<n>`, counted up, never given twice |
| Found | the day, where, by whom |
| Symptom | what was seen, as it was seen |
| Root cause | the cause shown, not supposed; `analysis open` until it is |
| Type, trigger | after the orthogonal defect classification (Chillarege et al., IEEE TSE 18(11), 1992): the defect's type -- function, assignment, interface, checking, timing or serialisation, build or package, documentation, algorithm -- missing or incorrect; and the trigger that let it surface, in ODC's system-test terms -- the hardware's configuration, the software's configuration, a start or restart, a recovery or an exception, a workload or stress |
| Escape class | why no gate caught it, one of the classes below |
| Would have caught it | the requirement, test or check that would have |
| Added | the gate added, by its test, check or roadmap row; `open` until it lands |

### Escape classes

| Class | The gap |
| --- | --- |
| no requirement | nothing written asked for the behaviour |
| unverified requirement | a requirement no test verifies |
| missing partition | the requirement was tested, the class of input that failed was not |
| weak oracle | a test reached the defect and could not tell it from the right output |
| environment not modelled | the tests' machine, simulator or data lacked what the field has |
| flaky | a test failed now and then and was passed over |
| gate not run | the check existed and did not run where it should have |

## The entries

| ID | Found | Symptom | Root cause | Type, trigger | Escape class | Would have caught it | Added |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ESC-1 | 2026-12-22, the test laptop, the owner | The desktop lagged behind the input: it drew on the processor, about 290 ms a frame | The compositor's sandbox granted logind's `card0` and no render node, so Mesa fell back to software rendering; the compositor said nothing of the renderer it used (shown on the laptop by the coordinator, 2026-12-22) | interface, missing; the hardware's configuration | no requirement (nothing asked that the compositor render on the GPU where the machine has one, or say its renderer); environment not modelled (no build VM has a GPU) | a requirement and a test of the compositor's confinement granting the render node; the renderer said in the journal and held to the GPU's on the test laptop | open: M0.142 |
| ESC-2 | 2026-12-22, the test laptop, the coordinator's measurement | The apps held 141 to 304 MB PSS each | analysis open. Known: the desktop rulebook's R16.3 and R22.9 bound an app to 150 MiB PSS with a typical document; the ports' pages recorded the budgets exceeded on the build VMs' software renderer and left the verdict to hardware ([the Calculator's](desktop/ports/calculator.md)); no test held them | function, incorrect; the hardware's configuration | unverified requirement | the trace naming R16.3 and R22.9 as verified by no test (M0.131); the budgets measured on the test laptop (M0.142) | the hardware harness's `app-memory` claim (2026-12-25, M0.142, [measurement 0396](measurements/0396-the-apps-memory-on-a-machine-with-a-gpu.md)): each app alone on the GPU and without a document, cold and warm, its unit's proportional set size held to R22.9's 150 MiB by rule 45's sign test, a session in software refused; its first run on the test laptop, and R22.9's start bounds once the start suites' reader is on the line, to come; M0.131 open |
| ESC-3 | 2026-12-17, the test laptop, QA | After a plain reboot `atomos-init` stopped: the command line named no verified root | With Secure Boot off, systemd's stub takes a boot entry's load options for the kernel's command line; the firmware's own entry hands 24 bytes of vendor data ([decision 0102](decisions/0102-the-image-s-own-command-line.md)) | interface, incorrect; the hardware's configuration | environment not modelled (every test machine started under Secure Boot) | a test machine with Secure Boot off, started by an entry that hands options | decision 0102's QEMU tests on the firmware changed from the enrolled store (`Firmware::changed`) |
| ESC-4 | 2026-12-24, the test laptop, the owner | Clicks reached no button and no window could be dragged any more, in every app but the Console, after the app-motion harness had opened each app's primary menu by F10 | A GTK app asks a popup's grab with the serial of the key's release (`_gdk_wayland_seat_get_last_implicit_grab_serial`); the compositor granted only the press's serial, refused the grab and sent `popup_done` before the first configure. GTK hides a never-shown popover as a no-op and keeps its `gtk_grab_add`, so the window took hover and no press. Shown on a build VM with a real GTK app and the protocol's trace (block pointergrab) | interface, incorrect; a workload or stress | missing partition (the popup grab was tested with a press's serial only; no test opened a menu by its key); weak oracle (the app-motion harness took "no new frame" after a menu step as a measurement and went on) | a test opening a GTK app's primary menu by F10 and clicking and dragging the window after it | the compositor's input and GTK tests marked `Escape: ESC-4`, the desktop QEMU test opening the Calculator's menu by F10, dragging it by its header bar and clicking its menu button after; open: the app-motion claim's oracle (a step that shows nothing fails the claim), its claim "a click after a drag reaches a button" by uinput, every key and button let go on each way out and the refusal of a session with a person's input -- the appmotion block (M22.33); GTK's wedge after a refusal still possible (a stale serial, the focus gone) -- upstream |
| ESC-5 | 2026-12-26, stage 3, the look on train S's pin 3 (QA) | `storage:early_key_prompted/data` failed on every machine that opens its vault by the hypervisor's way: `/run/atomos-early` was still there when the claim was asked, and a console said "the unlock key was not asked for within 300 seconds, and is given to nobody now" | A protection weakened by a port: on the hypervisor's way the early unit holds the vault's unlock key for the keyring (decision 0258 as amended 2026-12-23), but the keyring's unit, by the base's newer `/run` of its own, was shown the early unit's socket on the passphrase's way alone. The keyring opened the vault from its credential again, and the early unit held the unlock key in a running unit for five minutes. Shown from the look's consoles and the units' goldens (block folds2) | interface, incorrect; a start or restart | unverified requirement (no test tied the way the early unit holds the key on to the way the keyring is shown its socket; the modules' unit test asserted the bind for a passphrase alone, and the hypervisor's golden was blessed without it); gate not run (the port's QEMU filter `pooled` matched no pool's boot, so `pools::an_encrypted_pool_opens_its_early_datasets_before_its_vault_and_the_rest_after`, whose claim fails, did not run before the pin) | the keyring unit's test over every way, the bind held to the early unit's own answer; the hypervisor's golden read against the decision; the QEMU test of an encrypted pool run by its name | both sides read one answer, `atomos_vault::hands_on_the_unlock_key`, held by the modules' unit test over every way and the early unit's test; the unlock key held a minute at most once the early key is given (`HELD_FOR_THE_KEYRING`) |

## Escapes by month

| Month | Escapes | no requirement | unverified requirement | missing partition | weak oracle | environment not modelled | flaky | gate not run |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2026-12 | 5 | 1 | 2 | 1 | 1 | 2 | 0 | 1 |

An escape counts once, and under each class its entry names; the
ledger was begun on 2026-12-22, and the month's entries before that day
are those written into it since.
