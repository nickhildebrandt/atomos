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

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-FORMAT-252 | The wire reader shall read a message field by field as protobuf's encoding defines it -- each field's number, the byte its key begins at counted from the start of the whole input, and its varint (in any of its forms up to ten bytes), eight or four fixed bytes, or length-delimited run -- and if the input ends inside a field, a varint is longer than ten bytes or 64 bits, a length reaches past what remains of the message it is in, a field's number is 0 or above 2^29 - 1, a field is a group (wire type 3 or 4) or of wire type 6 or 7, or a string is not UTF-8, then it shall refuse it saying the message and the byte; it shall never read past the input's end, and shall not panic on any input. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); protobuf's encoding guide; CONTRIBUTING §7 | in force | security.integrity | critical | test: partition, boundary, property |
| REQ-FORMAT-253 | The wire writer shall write a field's key, a varint in its shortest form, eight fixed bytes and a length-delimited run as protobuf's encoding defines them, so that every field written reads back as its number, place and value; and a field read shall be given only as the wire type it has, an accessor of another type refusing it saying the field's number, its byte, the type it has and the type asked for. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); protobuf's encoding guide | in force | functional.correctness | critical | test: boundary, partition, property |

## JPEG's one decoder

`atomos-jpeg` (decision [0247](../decisions/0247-the-decode-helper.md)
§6 and decision
[0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md),
both amended 2026-12-26) decodes JPEG for every caller as a library: the
picture decode helper and the PDF engine's `DCTDecode`. It reads pictures
that come from outside the machine, so its level is major (decision 0259,
section 6), and its reading is fuzzed through the target `decode_jpeg`
(CONTRIBUTING §7).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-FORMAT-255 | `atomos-jpeg` shall be the one decoder of JPEG, its owner in `ci/formats.tsv` (C-FORMATS-1): the decode helper and the PDF engine's `DCTDecode` shall decode a JPEG by it alone, as a library, neither linking the other. | [0247](../decisions/0247-the-decode-helper.md), amended 2026-12-26; [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §2, amended 2026-12-26 | in force | maintainability.modularity | major | analysis: `ci/formats.tsv` and the dependency graph (C-FORMATS-1, C-FORMATS-2, `ci/dependency-direction.tsv`) |
| REQ-FORMAT-256 | Where a JPEG is asked for a screen (`Output::Screen`), `atomos-jpeg` shall give a grey JPEG's samples as grey and every other JPEG's as RGB: YCbCr turned by ITU-T T.871's equations, and CMYK and YCCK as Adobe writes them, inverted. | [0247](../decisions/0247-the-decode-helper.md) §6, amended 2026-12-26; ITU-T T.871; Adobe Technical Note 5116 | in force | functional.correctness | major | test: decision-table, partition |
| REQ-FORMAT-257 | Where a JPEG is asked for as its components (`Output::Components`), `atomos-jpeg` shall give a JPEG's samples as stored, or where the caller asks for the transform, three components turned from YCbCr to RGB and four from YCCK to CMYK by pdf.js's formula. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §2, amended 2026-12-26; ISO 32000-2 §7.4.8, Table 13; ITU-T T.871 | in force | functional.correctness | major | test: decision-table, partition |
| REQ-FORMAT-258 | If a JPEG's data break the standard or end early, then `atomos-jpeg` shall refuse it where the caller asks (`Damage::Refused`, the decode helper's) and otherwise give the rows it decoded with the rest concealed (`Damage::Concealed`, PDF's); a frame of fewer components than a colour model has (bands) it shall read only where damage is concealed and give only as its components, and a frame with no height before its scan it shall not decode. | [0247](../decisions/0247-the-decode-helper.md) §6, amended 2026-12-26; [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md), amended 2026-12-26; ITU-T T.81 | in force | security.resistance | major | test: partition, property; analysis: fuzz target `decode_jpeg` |
| REQ-FORMAT-259 | When a JPEG is asked for at a size (`Size::AtLeast`), `atomos-jpeg` shall decode it at the smallest scale of its inverse DCT -- an eighth, a quarter or a half -- whose size is at least the size asked for on both sides, and whole where none is. | [0247](../decisions/0247-the-decode-helper.md) §6, amended 2026-12-26; ITU-T T.81 | in force | performance.resource-utilisation | major | test: boundary, metamorphic |
| REQ-FORMAT-260 | If `atomos-jpeg` refuses a picture's decode because the decode helper's budget of bytes does not hold it, then the helper shall answer that the picture holds too many pixels; every other refusal of the decoder it shall answer as a corrupt picture. | [0247](../decisions/0247-the-decode-helper.md), amended 2026-12-26 | in force | reliability.fault-tolerance | major | test: partition |
