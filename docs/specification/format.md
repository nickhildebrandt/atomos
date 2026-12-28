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

## The picture library's reference lab

`atomos-picture-lab` is the reference lab the picture library's codecs are
judged by: the corpora pinned file by file with their terms, kept in the
PDF lab's store and surveyed by its listings (decision
[0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
section 8, whose form it takes), the reference engines pinned by release,
a run's readings held to both, the measures, and each format's target: a
bound on the atomos codec's figure over the fastest reference's, or on a
colour transform's deviation from lcms2's, and a gap named with its
ceiling where the bound is not met yet. The targets are judged on a run's
tables; a codec's own test takes no budget from them, as a loaded
machine's times are comparable only as shares of paired runs on one
processor (CONTRIBUTING §5d rule 45), which the lab's next block judges
in the budgets stage. It is never shipped; a
fault in it fails or passes a target wrongly, so its level is major
(decision 0259, section 6). Its tables are fuzzed through the target
`read_picture_lab_tables` (CONTRIBUTING §7).

## Requirements

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-FORMAT-252 | The wire reader shall read a message field by field as protobuf's encoding defines it -- each field's number, the byte its key begins at counted from the start of the whole input, and its varint (in any of its forms up to ten bytes), eight or four fixed bytes, or length-delimited run -- and if the input ends inside a field, a varint is longer than ten bytes or 64 bits, a length reaches past what remains of the message it is in, a field's number is 0 or above 2^29 - 1, a field is a group (wire type 3 or 4) or of wire type 6 or 7, or a string is not UTF-8, then it shall refuse it saying the message and the byte; it shall never read past the input's end, and shall not panic on any input. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); protobuf's encoding guide; CONTRIBUTING §7 | in force | security.integrity | critical | test: partition, boundary, property |
| REQ-FORMAT-253 | The wire writer shall write a field's key, a varint in its shortest form, eight fixed bytes and a length-delimited run as protobuf's encoding defines them, so that every field written reads back as its number, place and value; and a field read shall be given only as the wire type it has, an accessor of another type refusing it saying the field's number, its byte, the type it has and the type asked for. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); protobuf's encoding guide | in force | functional.correctness | critical | test: boundary, partition, property |
| REQ-FORMAT-262 | The picture lab's manifest shall name every corpus file by its path, SHA-256, size, origin, member and purposes, every source by its terms, pinned version, listing and purposes -- an archive's listing with the path its members are taken beneath where its terms cover only those -- and every file a source names one by one by its URL; a source whose terms are not stated shall not be taken; and if a row of its four tables does not read or does not hold to the others, then its reader shall refuse it at its table and line. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §8 (the lab's form) | in force | maintainability.testability | major | test: partition, fault-injection, scenario; analysis: fuzz target `read_picture_lab_tables` |
| REQ-FORMAT-263 | The picture lab shall keep and hand out a corpus file only through the PDF lab's store, and so only when its size and SHA-256 are the manifest's, a member of an archive as much as a file fetched by itself. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §8 | in force | security.integrity | major | test: partition, fault-injection, scenario |
| REQ-FORMAT-264 | The picture corpus table shall be written by the survey from the sources and the files named one by one, each source listed at its pinned version and each file's SHA-256 and size taken from its bytes, a file two sources give held once under its first path with the purposes of both, a file that cannot be had or that the table cannot hold left out and said, and no table written while a source has no file left. | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) §8; CONTRIBUTING §5d rule 7 | in force | maintainability.analysability | major | test: partition, fault-injection, scenario; analysis: fuzz target `read_picture_lab_tables` |
| REQ-FORMAT-265 | The engines table shall pin every engine a run measures by its version, its release's URL, SHA-256 and size, its licence and the line it was built with; and if a reading names an engine that is not pinned, reports another version than the pinned one, or was built from an archive whose SHA-256 the run does not name as the pinned one, then the lab shall refuse that reading. | CONTRIBUTING §5d rule 45 | in force | maintainability.testability | major | test: partition, decision-table, fault-injection, scenario; analysis: fuzz target `read_picture_lab_tables` |
| REQ-FORMAT-266 | The lab shall admit a reading only of a pinned engine at its pinned version on a corpus file or a derived picture whose SHA-256 is the bytes measured, with at least fifteen runs of processor and wall time each, sides and threads above nought, and each engine, task, output, picture and number of threads read once; and if a row does not hold, then it shall refuse it at its table and line. | CONTRIBUTING §5d rule 45; [0343](../decisions/0343-the-statistics-of-every-measurement.md) | in force | maintainability.testability | major | test: partition, decision-table, fault-injection, scenario; analysis: fuzz target `read_picture_lab_tables` |
| REQ-FORMAT-267 | The lab's measures shall give a run's median and 90th percentile by the one estimator, megapixels a second, an encoder's size at a quality read between its two settings either side of it and never past them, the ratio of two engines' figures and their geometric mean, a colour transform's deviation from the reference in code values, and SSIMULACRA2 as libjxl's own code computes it; and if a deviation's row contradicts itself or names an engine not of its kind, then the lab shall refuse it at its line. | [0343](../decisions/0343-the-statistics-of-every-measurement.md); CONTRIBUTING §5d rule 45 | in force | functional.correctness | major | test: boundary, property, differential, fault-injection, metamorphic, scenario; analysis: fuzz target `read_picture_lab_tables` |
| REQ-FORMAT-268 | The lab shall judge each format's target on the readings of one thread and the same output as the atomos engine's figure over the least reference engine's on the same pictures, at the target's own task or at the reference task it names, as a geometric mean -- or, for a target of the deviation measure, on the run's deviations as the largest deviation of the atomos engine's output from its references' in code values -- and shall hold a target only where the figure is within its bound and no gap is named, where it is past its bound but within the ceiling of the gap named, or where nothing is measured yet and the gap says why; a target of time or memory shall bound the ratio at no more than one, a target's engine shall be atomos's and its references reference engines, and its gap shall name its cause and the block that closes it and, where its engine is measured, the ceiling it covers above the bound. | CONTRIBUTING §5d rule 45 | in force | maintainability.testability | major | test: partition, decision-table, fault-injection, scenario; analysis: fuzz target `read_picture_lab_tables` |
