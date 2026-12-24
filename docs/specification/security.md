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
| REQ-SEC-12 | If a compressed stream decodes to more bytes than its reader's bound, then the decoder shall hand on no more than the bound and shall refuse the stream at the byte past it, naming the bound, on that read and on every read after; a stream exactly as long as its bound shall be whole. | M4.80 (the owner's isolation rule, 2026-12-20) and M4.171; archreview-r2 F6 | in force | security.integrity | critical | test: boundary, state-transition, partition, property |
| REQ-SEC-13 | If a compressed stream names a window or dictionary that needs more memory than its reader's bound, or a format's own fixed need is above the bound, then the decoder shall refuse it before the memory is taken, naming the bound; a Zstandard frame that names its size and fits whole in the room it is read into takes no window, and libzstd decodes it there. | M4.80 and M4.171 | in force | security.resistance | major | test: boundary, fault-injection |
| REQ-SEC-14 | When a compressed stream is read whole, the decoder shall return all it decodes to, as the format's own library decodes it, or a refusal, and never a part of it: a stream cut short, damaged, or followed by bytes that are none of it, and a failure of its input, shall be refused. | Derived: serves REQ-SEC-12 | in force | security.integrity | critical | test: partition, fault-injection, property, differential |
| REQ-SEC-24 | If a file extracted from an archive decodes to more bytes than the destination has room for, then the extraction shall refuse it with the room it needed and the room there was before the destination's file system fills, and shall leave nothing of the file behind. | M4.80 and M4.171 (the coordinator's ruling of 2026-12-24 on the reader's output bound); porting specification F25 | in force | security.resistance | major | test: boundary |
