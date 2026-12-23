# Specification: the compositor

The requirements of atomos's compositor (`atomos-compositor`) -- each
once, with a stable identifier that is never reused (decision 0259: the
test strategy's specification, a page per area). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-COMPOSITOR-<n>`. This page begins with the privileged
interfaces' name on the session's bus; the rest of the compositor's
decisions yield theirs with phase 2a of the test strategy (roadmap
M0.129).

| Id | Requirement | Source | Status | Characteristic | Integrity | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-COMPOSITOR-1 | Where the session's bus does not give the compositor its name -- the bus refuses it, or another connection holds it -- the compositor shall serve none of its privileged interfaces, and shall say why as the bus answered: the bus's own error, or its answer to `RequestName`. | Decision 0219; decision 0150; CONTRIBUTING §5d rule 39 | In force | Reliability: fault tolerance | Major | Tests: `a_bus_that_refuses_the_name_is_said_as_it_refused_it`, `the_name_is_held_once_and_a_bus_that_ends_ends_the_interfaces_in_the_loop` (atomos-compositor, `tests/interfaces.rs`) |
