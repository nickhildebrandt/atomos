# Specification: the build engine

The requirements of `atomos-engine`, the library that plans, runs and
records a build -- each once, with a stable identifier that is never reused
(decision 0259: the test strategy's specification, a page per area). A test
names the requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-ENGINE-<n>`. Every reader of a moment is fuzzed by the
target `check_moment` (CONTRIBUTING §7).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-ENGINE-1 | Every reader of a moment shall answer, for whatever text it is given -- a backup's snapshot, as `atomos restore --at` takes it from a person; a version, as `atomos build` takes it from `ATOMOS_BUILD_VERSION`; a moment `atomos scan` recorded; a release file's date --, the moment the text names or none, and never end the program. | CONTRIBUTING §3; CONTRIBUTING §7; review archreview-r30, finding R30-11 | in force | reliability.fault-tolerance | major | test: boundary, property |
| REQ-ENGINE-2 | When a build ends, the engine shall say for every step that ran, and for no step whose result came from the cache, the reason that step ran, carried by the step itself from the run to the end of the build, so that no reason is said of another step. | Q-312; review archreview-r30, finding R30-11 | in force | functional.correctness | major | test: partition, boundary |
| REQ-ENGINE-3 | Every reader of a moment shall hold a text to one rule -- each field in ASCII digits alone, the year 1970 to 9999, a date of the proleptic Gregorian calendar, the hour 00 to 23, the minute and the second 00 to 59 -- so that the same fields name the same moment, or none, in every reader's form, and a moment read is written back as the very text by the writer of its form. | CONTRIBUTING §3; review archreview-r30, finding R30-11 (two rules for the second) | in force | functional.correctness | major | test: partition, boundary, property, metamorphic |
