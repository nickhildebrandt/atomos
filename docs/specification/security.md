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
| REQ-SEC-234 | Every kernel setting the hardening module writes shall be a row of the one table `atomos_config::expectations::kernel_settings` that a derived expectation asks the running kernel for. | CONTRIBUTING §7 (what a module writes and a claim checks is stated once), §12; [0275](../decisions/0275-resources-every-change-a-typed-declaration.md) Context (the sysctl table written twice); M0.249 | in force | security.integrity | critical | test: exhaustive, partition |
| REQ-SEC-235 | Every service unit the unit module writes shall carry each directive of `atomos_config::expectations::UNIT_BASELINE` with its value, but where a named exception lifts or narrows one -- a browser's as the table `A_BROWSER` says, which the kiosk's claim reads too. | CONTRIBUTING §7 (what a module writes and a claim checks is stated once), §12, §15.6; Q-109; M0.249 | in force | security.integrity | critical | test: exhaustive |
