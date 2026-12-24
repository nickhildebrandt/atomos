# Specification: the compositor

The requirements of atomos's compositor (`atomos-compositor`) -- each
once, with a stable identifier that is never reused (decision 0259: the
test strategy's specification, a page per area). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-COMPOSITOR-<n>`. REQ-COMPOSITOR-1, the privileged
interfaces' name on the session's bus, is written with the block that
builds it (varlinknamespace); the rest of the compositor's decisions yield
theirs with phase 2a of the test strategy (roadmap M0.129).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-COMPOSITOR-2 | When the last descriptor of a client's connection is closed, the compositor shall draw the first frame after it has read the end without any picture of that client's surfaces, whatever their roles: windows and their subsurfaces, parts of the shell, layer surfaces, popups, lock surfaces, a cursor's image and a drag's icon. | Roadmap M22.320 (block ghostframe, 2026-12-24); [measurement 0329](../measurements/0329-an-ended-client-s-picture-and-the-frame-under-way.md) | in force | functional | major | test: partition, scenario |
