# A console that lost lines, beside the port that did not

The records `qemu::tests::console_loss` judges: a round its daemon answered on
its own port and on the machine's console, and a console from before the
port that lost an answer. Each file is as the run kept it, byte for byte.

## `answers.log` and `serial.log`: one round, on both

The answers port's record and the console of one machine of
`desktop_session::a_desktop_machine_keeps_the_firmware_s_logo_until_its_session_fades_in_through_it`
(crates/atomos-cli/tests/qemu/desktop_session.rs), lane answerchannel's QEMU
run of 2026-12-25 15:20 UTC+1 (`atomos-answerchannel-qemu-20261225T152043-1182413`,
workspace `atomos-qemu-0c93aa-2f34e6000f17`), kept by vm-qemu's evidence.

- `answers.log`: 247 lines, `TESTD round 1` to `TESTD summary 238 answered,
  0 failed, 7 elsewhere, 0 unbuilt`. SHA-256
  `bd243824eca42253f97dfffcf6ca26a30f171846e52f02edb289580423d4af3a`.
- `serial.log`: the whole console, the round at its lines 1173 to 2148, the
  serial getty started at line 1038. SHA-256
  `38ceef0d2626e1f5f5b679db22212724919e75d37de5eccf4864a31df29958b1`.

The console carried every answer the port did. The test takes lines out of
it -- one answer, a run of lines, the last ones, the summary -- as a console
loses them.

## `audited.serial.log`: one of the audit's 23 consoles

The console of the same test in QA's gate of 2026-12-24 15:37 UTC+1
(`atomos-qa-7-gate-20261224T153758-2887177`, job `1798123244-2401887`, QEMU
workspace `qemu-662aeb8793345db4`, `consoles/1-serial.log.gz`), decompressed.
SHA-256 of the file as kept, compressed:
`10528451c025bad414c7f4389ba74a3d8a06d3da2c1f20dddcbd29dcc756d843`; of this
file: `9a7340991f811518f41bb35989567782d078afd2aa26ac74d6729401acdfca53`.

Lane answerchannel's audit of the kept evidence (2026-12-25: 939 consoles,
1153 machine rounds) found 23 consoles holding fewer `ok` or `elsewhere`
answers than their summaries counted, each beside the serial getty's start;
this is the one it lists as "QA7 desktop_session logo, 236 / 237". Its
summary, `TESTD summary 237 answered, 0 failed, 7 elsewhere, 0 unbuilt`,
counts 237 `ok` answers; the console carried 236. The run was before the
answers port: the daemon said no `TESTD round 1` line, and nothing else
holds the answer the console lost.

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

On its fifth line (the console's 1408) the answer of
`desktop:manual/desktop/document-scanner.html` is cut in the middle of its
reason, and the answer of `desktop:no-kiosk` runs on in the same line; two
lines below, the serial getty resets the terminal (`ESC [ ! p`, the
terminal's soft reset, as a getty starts). Read alone, the line is neither
answer, and the run's desktop session was red for `desktop:no-kiosk`. The
run was before the answers port; `answers.log` above, a desktop machine's
port record, answers both claims, each a whole line of its own (its lines
74 and 76).
