# Specification: security

The requirements of atomos's security, each once, with a stable identifier
that is never reused (decision 0259, proposed: the test strategy's
specification, a page per area). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-SEC-<n>`. The standards of the rulebook (`STD-SEC-*`) are
traced the same way and are this page's provenance.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-SEC-1 | Every debt row of the image's hardening shall name its unit, its reason, what settles it and a roadmap row not yet built, and shall end no more than 92 days ahead and not in the past. | [0279](../decisions/0279-the-rules-and-checks-of-the-test-strategy.md) §5 (proposed); CONTRIBUTING §7, temporary exceptions (M0.124) | in force | security.accountability | critical | test: exhaustive |
| REQ-SEC-2 | When a claim matches a unit's name against a unit pattern, it shall decide the match exactly as `sh`'s `case` decides it, on the machine and in the build. | derived: serves STD-SEC-32, STD-SEC-34, STD-SEC-38 (`hardening:exposure/every_unit_held`, `hardening:apparmor/every_process_profiled`); `crates/atomos-config/src/expectations/hardening/mod.rs` | in force | security.integrity | critical | test: partition, property |
| REQ-SEC-238 | When a person opens a document on a desktop machine -- from Files, or through Files's search provider called as the shell calls it -- in an app of atomos, the app shall be handed it by `org.freedesktop.Application.Open`, and no field of any entry of the journal, nor any process's command line, shall hold the document's name. | D-20261225-0413 (no document's name in a log, at debug level too); roadmap M22.439; [measurement 0416](../measurements/0416-a-document-s-name-and-the-command-line.md) | in force | security.confidentiality | critical | test: scenario, partition |
| REQ-SEC-239 | The desktop entry of every app of atomos shall hand it no document on its command line: its `Exec` shall hold none of the field codes a launcher replaces by files or URLs (`%f`, `%F`, `%u`, `%U`, and the deprecated `%d`, `%D`, `%n`, `%N`). | D-20261225-0413; roadmap M22.439; [measurement 0416](../measurements/0416-a-document-s-name-and-the-command-line.md) (journald writes `_CMDLINE` into every entry) | in force | security.confidentiality | critical | test: partition |
