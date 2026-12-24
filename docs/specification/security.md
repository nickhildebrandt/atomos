# Specification: security

The requirements of atomos's security, each once, with a stable identifier
that is never reused (decision 0259, proposed: the test strategy's
specification, a page per area). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-SEC-<n>`. The standards of the rulebook (`STD-SEC-*`) are
traced the same way and are this page's provenance.

| Id | Requirement | Source | Status | Characteristic | Integrity | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-SEC-1 | Every debt row of the image's hardening shall name its unit, its reason, what settles it and a roadmap row not yet built, and shall end no more than 92 days ahead and not in the past. | Decision 0279 §5 (proposed); CONTRIBUTING §7, temporary exceptions (M0.124) | In force | Security: accountability | Critical | Test: `every_debt_row_is_whole_ends_within_92_days_and_names_a_row_not_built` (atomos-config) |
| REQ-SEC-2 | When a claim matches a unit's name against a unit pattern, it shall decide the match exactly as `sh`'s `case` decides it, on the machine and in the build. | Derived: serves STD-SEC-32, STD-SEC-34, STD-SEC-38 (`hardening:exposure/every_unit_held`, `hardening:apparmor/every_process_profiled`) | In force | Security: integrity | Critical | Tests: `a_pattern_matches_a_unit_by_each_of_its_pieces_in_order`, `a_pattern_matches_a_unit_as_sh_s_case_does` (atomos-config) |
| REQ-SEC-25 | The Archive Manager's engine, which writes archives and must parse none, shall link no reader of an archive's formats: it shall depend on the formats' writers (`atomos-archive`) and have no normal or build dependency on their readers (`atomos-archive-read`) -- a development dependency, which its tests may have, is in no build -- and its row of the dependency-direction table shall not name the readers' crate, so that an edge to it fails the deps stage. | Decision 0114 as amended 2026-12-20; decision 0135 as amended 2026-12-24; decision 0139 | In force | Security: confidentiality, integrity | Critical | Test: `the_archive_manager_s_engine_cannot_link_a_reader_of_an_archive` (atomos-conformance, `tests/repository.rs`); the deps stage's rule of §5's direction |
