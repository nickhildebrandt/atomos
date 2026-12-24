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
| REQ-SEC-26 | The configuration's reader shall refuse, at its line, a role of the project named with a word of the administrators' rights, so that no role reads as a right of the control plane. | derived: serves Q-482, Q-392 (decision 0096); [the rules](../schema/rules.md#roles-and-groups) | in force | security.authenticity | major | test: partition, boundary, property |
| REQ-SEC-27 | The configuration's reader shall take a project's roles from the project's file alone, each with a name by the grammar of names written once and a description of one line, and nothing else -- no person, no group and no right -- refusing any other at its line and never dropping a role. | Q-356, Q-392; [the rules](../schema/rules.md#roles-and-groups) | in force | security.integrity | major | test: partition, boundary, property |
| REQ-SEC-28 | While nothing holds a role, every machine of a project whose file writes roles shall be held by the finding `unbuilt-roles`, said at the project's first role and answered by one acknowledgement in the project's file, whatever the catalogue. | Q-356; CONTRIBUTING §6a; [0154](../decisions/0154-one-taxonomy-of-findings.md) | in force | security.accountability | major | test: state-transition, metamorphic |
