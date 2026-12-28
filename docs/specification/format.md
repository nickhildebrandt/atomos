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

## What a reader of a text format refuses

`atomos-json` and `atomos-yaml`, the two readers that implement serde's
errors, say a value a type refused by its kind (`ValueKind`, in
`atomos-text-location`, beside the place type), with its place and what
the type took there; neither says the value or the word it read, which
may be a secret written in the wrong place (CONTRIBUTING §6, C-SECRET-1).
Their property tests seed a secret where each refusal follows, held by
one oracle (`atomos_testkit::withheld`), and their fuzz targets hold
every refusal to its input's twin, the input's letters and digits turned,
which must be refused in the same words.

## Requirements

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-FORMAT-252 | The wire reader shall read a message field by field as protobuf's encoding defines it -- each field's number, the byte its key begins at counted from the start of the whole input, and its varint (in any of its forms up to ten bytes), eight or four fixed bytes, or length-delimited run -- and if the input ends inside a field, a varint is longer than ten bytes or 64 bits, a length reaches past what remains of the message it is in, a field's number is 0 or above 2^29 - 1, a field is a group (wire type 3 or 4) or of wire type 6 or 7, or a string is not UTF-8, then it shall refuse it saying the message and the byte; it shall never read past the input's end, and shall not panic on any input. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); protobuf's encoding guide; CONTRIBUTING §7 | in force | security.integrity | critical | test: partition, boundary, property |
| REQ-FORMAT-253 | The wire writer shall write a field's key, a varint in its shortest form, eight fixed bytes and a length-delimited run as protobuf's encoding defines them, so that every field written reads back as its number, place and value; and a field read shall be given only as the wire type it has, an accessor of another type refusing it saying the field's number, its byte, the type it has and the type asked for. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); protobuf's encoding guide | in force | functional.correctness | critical | test: boundary, partition, property |
| REQ-FORMAT-261 | When a reader of JSON or of YAML refuses a value, a word or a key it read (of another type, out of range, an unknown variant, an unknown field, a field or a key written twice, a value after the document's end), the refusal shall name the kind of what it read, its place and what was expected, and no part of what it read shall be in the refusal's text, its debug form, or the error said whole with every cause (the path of a field, which names its place by the keys of the tables it is in, excepted). | CONTRIBUTING §6 (C-SECRET-1, C-REFUSALS-1) | in force | security.confidentiality | major | test: property, partition |
