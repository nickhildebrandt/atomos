# Specification: the shared readers and writers of formats

The requirements of the readers and writers of formats that more than one
part of atomos takes, each once, with a stable identifier that is never
reused (decision 0259: the test strategy's specification, a page per
area). A test names the requirement it verifies in the first line of its
doc comment, as `Verifies: REQ-FORMAT-<n>`. The area's numbers on this
page begin at 252, the numbers below having been claimed by other blocks
for their own rows.

## Protocol buffers' wire format

`atomos-protobuf` (decision
[0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md),
moved from atomos-node's OTLP, decision 0122 §4) reads and writes
protocol buffers' binary wire format for every caller: the KMS v2
plugin's requests and answers (REQ-KMS-6, REQ-KMS-7) and OTLP's records.
What a message is -- its fields, a field given twice, a field it does not
know -- is each caller's, held to its own requirements. The KMS plugin
reads what an API server sends through it, and a seed it reads wrongly
is a Secret opened wrongly, so its level is critical (decision 0259,
section 6). Its reading is fuzzed through the targets `read_kms_request`,
`read_otlp_request` and `read_otlp_answer` (CONTRIBUTING §7).

## Shell patterns

`atomos-fnmatch` (roadmap M0.560; [decision
0200](../decisions/0200-the-ci-in-rust.md), amended 2026-12-28) matches a
name against a shell pattern for every caller: systemd's presets, dpkg's
path filters, kmod's aliases, the sysctl globs, the hardening claims'
units, Cargo's members, the CI's list of allowed skips and the rules'
places (REQ-FORMAT-269 and REQ-FORMAT-270 in the table below). Its
reference is the GNU C library's `fnmatch(3)`, which the programs atomos
follows match with; its oracle test asks the library itself. A pattern
is read from files atomos writes and from packages it installs, so a
pattern that makes the matching slow must not stall the build; and a
wrong answer passes a hardening claim that should fail, so
the matching's level is critical (decision 0259, section 6).

## Requirements

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-FORMAT-252 | The wire reader shall read a message field by field as protobuf's encoding defines it -- each field's number, the byte its key begins at counted from the start of the whole input, and its varint (in any of its forms up to ten bytes), eight or four fixed bytes, or length-delimited run -- and if the input ends inside a field, a varint is longer than ten bytes or 64 bits, a length reaches past what remains of the message it is in, a field's number is 0 or above 2^29 - 1, a field is a group (wire type 3 or 4) or of wire type 6 or 7, or a string is not UTF-8, then it shall refuse it saying the message and the byte; it shall never read past the input's end, and shall not panic on any input. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); protobuf's encoding guide; CONTRIBUTING §7 | in force | security.integrity | critical | test: partition, boundary, property |
| REQ-FORMAT-253 | The wire writer shall write a field's key, a varint in its shortest form, eight fixed bytes and a length-delimited run as protobuf's encoding defines them, so that every field written reads back as its number, place and value; and a field read shall be given only as the wire type it has, an accessor of another type refusing it saying the field's number, its byte, the type it has and the type asked for. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); protobuf's encoding guide | in force | functional.correctness | critical | test: boundary, partition, property |
| REQ-FORMAT-269 | The matcher shall decide whether a name matches a pattern whole as glibc 2.41's `fnmatch(3)` decides it in the C locale -- `*`, `?`, a set with its ranges, complement by `!` or `^`, classes, equivalence classes and collating symbols of one character, `\` escaping, a `[` no `]` closes as itself, and the flags `FNM_PATHNAME`, `FNM_NOESCAPE` and `FNM_PERIOD` -- over bytes byte by byte and over text character by character, a class holding ASCII alone and a range ordering characters by their code points; and the literal pattern of a text shall match that text alone. | roadmap M0.560; POSIX.1-2024 XCU 2.14; glibc 2.41 `posix/fnmatch_loop.c` | in force | functional.correctness | critical | test: partition, boundary, property, differential |
| REQ-FORMAT-270 | The matcher shall answer in a number of steps bounded by the product of the pattern's and the name's lengths, the pattern's taken twice where a `[` no `]` closes, never exponential in the pattern's stars. | roadmap M0.560 | in force | performance.time-behaviour | major | test: boundary, property |
