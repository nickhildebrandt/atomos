# Consoles that lost lines, beside the daemon's line that did not

What `qemu::answers::tests::consoles::*` judges (REQ-TEST-845): a round its
daemon said on its own line, and consoles of machines that lost lines of
theirs. The judgement is read from the daemon's line alone; whatever a
console carried, lost or ran together changes none of it.

## `testd.log` and `serial.log`: one round, on both

The daemon's line, as QEMU logged it, and the console of one machine of
`desktop_session::a_desktop_machine_keeps_its_person_s_session_when_logins_fill_its_memory`
(crates/atomos-cli/tests/qemu/desktop_session.rs), lane foldtrainb's QEMU
run of 2026-12-26 05:13 UTC+1 (`atomos-foldtrainb-qemu-20261226T051351-3955355`,
workspace `atomos-qemu-965a9a-8f91faf2abd5`), its base the pin
`refs/lanes/foldtrainb-3920ffdba6`, kept by vm-qemu's evidence.

- `testd.log`: the daemon's line, 257 records as kept -- `TESTD booted`, 255
  answers and `TESTD summary 248 answered, 0 failed, 7 elsewhere, 0 unbuilt`
  -- and one record more, `TESTD round 1`, laid after the first: the
  daemon of that run said no line that begins its round, which the daemon
  says since (docs/boot/testd.md, "What it says"); the record is the one
  `atomos_test_world::record::encoded` writes of that line. SHA-256 of the
  log as kept: `256b0c238f855cb812327c6197e1ad08c82688c86bec30c5cc6a986136091157`;
  of the file so laid: `dd1f1616c720e55c09226f2c0570b8481c493ce599d1ea0115c86968b236ffb7`.
- `serial.log`: lines 1183 to 2173 of the console, from the daemon's first
  line to its summary, byte for byte; the serial getty's start reset the
  terminal twice in the middle of the round (`ESC [ ! p`, line 208 here).
  SHA-256 of the console as kept:
  `a36571d46854da7f11222b645a693bfdaa6b2a2ea3720c47c2b997d34c09aac9`; of
  these lines: `4713a0bbc0b06ef1e2cd7b8e6e5d8f4aea4f09898a6c5decd57223e49d563487`.

The summary in each of the three files that hold one (`testd.log`,
`serial.log` and `audited.serial.log`) is laid in the words the daemon says since it counts
the cases it left unjudged (12b1f8e068): `, 0 unjudged` after `0 unbuilt`,
on the record a record of its new length and checksum, and on a console
before the line's carriage return; nothing else of the three changed. The
runs counted no such case, and a summary in the older words is no summary
today. SHA-256 of each as laid: `testd.log`
`d128d1992b5570a1d1f8e4331dfb1daae0120bcd15401601c51e8b4c37226f71`,
`serial.log` `2e5e01f704475e09078313b8f7c2f96f517c603d3f06e5cd28ebbe952de04bfb`,
`audited.serial.log`
`cbfab87a4f93bd5b340a5647d237fc755f582122761f58da47419133f7c96f3d`.

This console carried every answer the line did. The test takes lines out
of it -- one answer, a run of lines, the summary -- as a console loses
them.

## `audited.serial.log`: one of the audit's 23 consoles

Lines 1113 to 2006 of the console of
`desktop_session::a_desktop_machine_keeps_the_firmware_s_logo_until_its_session_fades_in_through_it`
in QA's gate of 2026-12-24 15:37 UTC+1
(`atomos-qa-7-gate-20261224T153758-2887177`, job `1798123244-2401887`, QEMU
workspace `qemu-662aeb8793345db4`, `consoles/1-serial.log.gz`), from the
daemon's first answer to its summary. SHA-256 of the file as kept,
compressed: `10528451c025bad414c7f4389ba74a3d8a06d3da2c1f20dddcbd29dcc756d843`;
decompressed, whole:
`9a7340991f811518f41bb35989567782d078afd2aa26ac74d6729401acdfca53`; of these
lines: `b2eea08a67749307ab4475c72774120cf7c7cfe7219b56d962043a6611ab03be`.

Lane answerchannel's audit of the kept evidence (2026-12-25: 939 consoles,
1153 machine rounds) found 23 consoles holding fewer `ok` or `elsewhere`
answers than their summaries counted, each beside the serial getty's start;
this is the one it lists as "QA7 desktop_session logo, 236 / 237": its
summary, `TESTD summary 237 answered, 0 failed, 7 elsewhere, 0 unbuilt`,
counts 237 `ok` answers, and the console carried 236. The run was before
the daemon's line; nothing else holds the answer the console lost.

## `torn.serial.log`: a line torn across two answers

Lines 1404 to 1412 of the console of
`desktop_session::a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`
in QA's gate of 2026-12-26 02:17 UTC+1
(`atomos-qa-6-gate-20261226T021717-1760102`, job `1798247888-3416239`, QEMU
workspace `qemu-15eec4c3df85408c`, `consoles/1-serial.log.gz`), the lines
as they are. SHA-256 of the file as kept, compressed:
`383277507ccc7d6bde996b8d4915d5b561110121f4c4905a69c0269a9ddff635`;
decompressed: `f71b305238e7e1c7eead4a31bd9bb9ee067098aeb38877870e5775dcac8fa64f`;
of these nine lines: `e61aa94d8f1083d7db1558415fe9c6ca33216005c949015ebd76fb7e797e9962`.

On its fifth line the answer of
`desktop:manual/desktop/document-scanner.html` is cut in the middle of its
reason, and the answer of `desktop:no-kiosk` runs on in the same line; two
lines below, the serial getty resets the terminal. Read alone, the line is
neither answer, and that run's desktop session was red for
`desktop:no-kiosk`.

The audited and the torn consoles were kept by lane answerchannel
(001fdf6572, refs kept, not landed), whose report names their sources.
