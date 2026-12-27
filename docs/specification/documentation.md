# Specification: the documentation

The requirements of the documentation -- the manual, the pages of `docs/`
and the projects they point to -- each once, with a stable identifier that
is never reused (decision 0259: the test strategy's specification, a page
per area). A test names the requirement it verifies in the first line of
its doc comment, as `Verifies: REQ-DOCS-<n>`. The rows the inventory of
sources still owes this area (part 2 of roadmap M0.129) are written by the
blocks that bring them.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-DOCS-267 | The reference project and the example projects -- `docs/schema/reference` and each directory of `examples/` -- shall each be accepted, as written, by the built `atomos validate` as a person runs it, every machine the project lists judged valid. | roadmap M3.8 (the reference configuration); [0072](../decisions/0072-snapbox-for-the-manuals-transcripts.md) (every example run or read); CONTRIBUTING §8a | in force | functional.correctness | major | test: scenario |
