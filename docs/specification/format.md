# Specification: the shared readers and writers of formats

The requirements of the readers and writers of formats that more than one
part of atomos takes, each once, with a stable identifier that is never
reused (decision 0259: the test strategy's specification, a page per
area), its source and that source's newest amendment, its status, its
quality key, its integrity level and the techniques that verify it. A test
names the requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-FORMAT-<n>`. The page is read by the repository's rules
§7a.1 and §7a.2 (`atomos-conformance`); the levels of the modules that
implement it are the README's. The area's numbers on this page begin at
244, the numbers below having been claimed by other blocks for their own
rows; the rows of the other formats the README names for this area are
owed.

## Percent-encoding, the `file` URI, the common `ar` archive and the CRC-16

Percent-encoding and the `file` URI are read and written by `atomos-uri`
([decision 0366](../decisions/0366-one-percent-encoding-and-one-file-uri.md)),
the common `ar` archive by `atomos-archive`, and the CRC-16 computed by
`atomos-crc`, each for every program that needs it.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-FORMAT-244 | `atomos-uri` shall decode every `%` of a percent-encoded text that two hexadecimal digits of either case follow to the byte they name, keep every other byte as it is, and refuse a `%` that two such digits do not follow with the offset of the byte it stands at, never passing it through (RFC 3986 section 2.1). | [0366](../decisions/0366-one-percent-encoding-and-one-file-uri.md) | in force | functional.correctness | major | test: partition, boundary, property |
| REQ-FORMAT-245 | `atomos-uri` shall write every byte outside the set its caller leaves bare as `%` and two upper-case hexadecimal digits, and refuse a set that leaves `%` or a byte outside ASCII bare, so that what it writes reads back as the bytes written. | [0366](../decisions/0366-one-percent-encoding-and-one-file-uri.md) | in force | functional.correctness | major | test: exhaustive, partition, property |
| REQ-FORMAT-246 | `atomos-uri` shall write the `file` URI of an absolute path as GLib's `g_filename_to_uri` writes it with no host -- `file://` and the path, every byte but ASCII's letters and digits and `!$&'()*+,-./:=@_~` escaped -- and refuse a path that is not absolute, as `g_filename_to_uri` refuses it. | [0366](../decisions/0366-one-percent-encoding-and-one-file-uri.md) | in force | compatibility | major | test: partition, property |
| REQ-FORMAT-247 | If a text is no `file` URI (another scheme, a path that is not absolute, a query or a fragment, a malformed escape, an escaped slash, a zero byte escaped or not, or a host that is neither empty, `localhost`, a registered name of RFC 3986's characters nor an IPv6 address in brackets), then `atomos-uri` shall refuse it, naming the byte where it fails. | [0366](../decisions/0366-one-percent-encoding-and-one-file-uri.md) | in force | functional.correctness | major | test: partition, property |
| REQ-FORMAT-248 | When a `file` URI is read, `atomos-uri` shall hand its caller the host as this machine where it is absent, empty or `localhost` in any case and as written otherwise, and the path as the bytes it decodes to, so that the caller decides by its own rules whether a named host is this machine. | [0366](../decisions/0366-one-percent-encoding-and-one-file-uri.md) | in force | functional.correctness | major | test: partition, property |
| REQ-FORMAT-249 | Where the Debian dialect is asked for, `atomos-archive`'s `ar` reader shall read the common `ar` archive `deb(5)` makes a Debian package -- the magic `!<arch>` and a line feed, then each member as a header of sixty bytes, its contents and a line feed after contents of an odd length -- as its members in order, each its name without its padding and GNU `ar`'s one slash and its contents, as dpkg-deb and GNU `ar` both read them. | [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md), amended 2026-12-25; [0273](../decisions/0273-debian-s-formats-read-once.md) | in force | functional.correctness | critical | test: partition, boundary, property, differential |
| REQ-FORMAT-250 | If an `ar` archive read in the Debian dialect holds what dpkg-deb or GNU `ar` refuses, or what the two would read as different members (a header or padding cut short, a size with spaces before its digits or other bytes after them, a time, id or mode that is no number of its field's digits, an empty name, a name with a slash as the long-name extensions `deb(5)` excludes write one, a name with a space or NUL before its padding, or padding other than a line feed), then the reader shall refuse it, naming the byte its member's header begins at, and never read it as fewer or other members. | [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md), amended 2026-12-25; [0273](../decisions/0273-debian-s-formats-read-once.md) | in force | security.integrity | critical | test: partition, property, differential |
| REQ-FORMAT-251 | `atomos-crc` shall compute the CRC-16 of ITU-T V.41's generator x^16 + x^12 + x^5 + 1 in its normal form, its register started at nought and nothing inverted, as ECMA-167 checks a descriptor's tag with (3/7.2.6): 0x31C3 for the nine ASCII digits `123456789`. | [0234](../decisions/0234-one-crc-32.md), amended 2026-12-25 | in force | functional.correctness | critical | test: partition, property |
| REQ-FORMAT-254 | Where the static-library dialect is asked for, `atomos-archive`'s `ar` reader shall read a static library as binutils read one: GNU's symbol table `/` (or `/SYM64/`), its table of long names `//` and a member named by its place in that table (`/` and decimal digits) as members kept by those names, a time, id or mode of spaces alone as no number, and an archive whose last member's line feed is left off as ending there; and it shall refuse a thin archive, any other name with a slash, and every other departure the Debian dialect refuses (REQ-FORMAT-250). | [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md), amended 2026-12-25 | in force | functional.correctness | critical | test: partition, boundary, property |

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

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-FORMAT-252 | The wire reader shall read a message field by field as protobuf's encoding defines it -- each field's number, the byte its key begins at counted from the start of the whole input, and its varint (in any of its forms up to ten bytes), eight or four fixed bytes, or length-delimited run -- and if the input ends inside a field, a varint is longer than ten bytes or 64 bits, a length reaches past what remains of the message it is in, a field's number is 0 or above 2^29 - 1, a field is a group (wire type 3 or 4) or of wire type 6 or 7, or a string is not UTF-8, then it shall refuse it saying the message and the byte; it shall never read past the input's end, and shall not panic on any input. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); protobuf's encoding guide; CONTRIBUTING §7 | in force | security.integrity | critical | test: partition, boundary, property |
| REQ-FORMAT-253 | The wire writer shall write a field's key, a varint in its shortest form, eight fixed bytes and a length-delimited run as protobuf's encoding defines them, so that every field written reads back as its number, place and value; and a field read shall be given only as the wire type it has, an accessor of another type refusing it saying the field's number, its byte, the type it has and the type asked for. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); protobuf's encoding guide | in force | functional.correctness | critical | test: boundary, partition, property |
