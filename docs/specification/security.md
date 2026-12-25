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
| REQ-SEC-236 | The bill of materials of an image shall describe every service its configuration's openings name, on each network it is reached from, and no other: by the service's name, the network as its zone of trust, whether using it crosses a boundary of trust (every use but that of the other machines of the project it is opened for), whether its callers prove who they are where atomos knows it -- the weakest of its ports --, each port by its transport, as an endpoint where the machine's address there is written, and the other machines of the project it is opened for with what flows between them; and the product's one reader of CycloneDX shall read back each service's name, endpoints, authentication, boundary, zone and ports as written. | [0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md) Q10 (the coordinator, as recommended, 2026-12-22); roadmap M4.113 | in force | security.accountability | major | test: exhaustive, partition, boundary |
| REQ-SEC-237 | The bill of materials of an image shall name, for each service it describes, the components that run it, drawn from the composition graph: the program the service's unit starts and the component that owns that file. | [0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md) Q10; [0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md) point 7; roadmap M15.69 (the coordinator's ruling on billservices' review, 2026-12-25) | in force; not met until M15.69 | security.accountability | major | test: partition, scenario |
