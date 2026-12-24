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
| REQ-SEC-23 | When the build compiles the XDP ingress program, it shall lay the object only where the environment's compiler is the release the object's one compiler record names and the object's SHA-256 is the digest that record holds, and shall refuse otherwise, naming what it found and what the record holds. | [0086](../decisions/0086-xdp-and-the-dhcp-limit.md) (As built, the object pinned; amended 2026-12-24); archreview-r46 R46-12 | In force | Security: integrity | Critical | Tests: `the_environment_s_compiler_is_held_to_the_record_s_release_before_it_compiles`, `a_compile_of_another_digest_than_the_pinned_one_is_refused_and_never_kept` (atomos-modules); `the_object_is_the_one_whose_digest_the_compiler_record_holds` and the oracles of `tests/object.rs` (atomos-ingress) |
