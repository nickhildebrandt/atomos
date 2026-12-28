# Specification: the software-advisory step

The requirements of the software-advisory step on the finished image
(decision 0162, roadmap M4.82) -- `atomos-scan`, its feeds and what it says
of an image -- each once, with a stable identifier that is never reused
(decision 0259 section 1; CONTRIBUTING §7a rule 1): its source and that
source's newest amendment, its status, its quality key, its integrity level
and the techniques that verify it. A test names the requirement it verifies
in the first line of its doc comment, as `Verifies: REQ-SCAN-<n>`. A feed is
input from outside, and the step's verdict holds an image back, so its
readers and its judgements are at least major (decision 0259, section 6).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-SCAN-148 | For each browser an image holds -- Debian's package `chromium`, or a package atomos built from a release of the project Chromium -- the step shall say its version, Google's newest release of Stable for Linux and its day, and the day the listing was fetched; where the browser lacks a release, the first it lacks and its day, the days from that day to the day the listing was fetched and never fewer than none, how many releases and milestones it lacks, and whether the listing begins after its version; and a browser whose version Google's releases are not ordered by, or of an image whose listing was not taken, shall be not assessed. | [0162](../decisions/0162-one-software-advisory-step.md); M4.257 | in force | functional.correctness | major | test: partition, boundary, property, metamorphic, scenario |
| REQ-SCAN-149 | The level of a browser behind shall be the one intake rule's, the urgent findings of the browser's package the fixes it weighs, and no threshold of the step's own: a hint, `browser-release-pending`, while the intake holds the first release the browser lacks, whatever milestones it lacks; else a warning, `browser-behind`, held until acknowledged -- its first missing release past the day the intake had it due, due at once, or a person's to decide -- weighed high by the one matrix, and critical where a release is due at once, never an error; its acknowledgement shall answer the package, its version, the milestone of Google's newest release and the urgent findings, and lapse when one of them changes. | [0162](../decisions/0162-one-software-advisory-step.md); M4.257 | in force | functional.correctness | major | test: decision-table, boundary, partition, metamorphic |
| REQ-SCAN-150 | The scan shall take Google's listing of Chromium's releases for Stable on Linux, `google-chromium-releases`, as one feed of its catalogue, only where an image it scans holds a browser: fetched over HTTPS from the host the scan's policy names, kept under its digest and named in the report, taken again only as a report names it, dated by its newest release and frozen at its source past 28 days. | [0162](../decisions/0162-one-software-advisory-step.md); M4.257 | in force | functional.correctness | major | test: scenario, boundary, fault-injection |
