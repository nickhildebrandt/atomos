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
| REQ-SEC-225 | Where a file of the resolver's under `/etc/unbound` names a socket by `interface:` or `control-interface:`, every unit of the image that runs a program reading those files -- `unbound`, `unbound-control`, `unbound-checkconf` or `unbound-anchor`, directly or from a program of the image that names one -- shall be permitted `AF_NETLINK` by its `RestrictAddressFamilies=` assignments -- its file's, then its drop-ins' -- as systemd.exec(5) reads them, or restrict no address families. | CONTRIBUTING §12 "Not every service needs the same hardening" | in force | reliability.availability | critical | test: partition, decision-table |
