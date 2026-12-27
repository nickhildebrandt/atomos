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
| REQ-COMPOSITOR-2 | When the last descriptor of a client's connection is closed, the compositor shall draw the first frame after it has read the end without any picture of that client's surfaces, whatever their roles: windows and their subsurfaces, parts of the shell, popups, lock surfaces, a cursor's image and a drag's icon. | Roadmap M22.320 (block ghostframe, 2026-12-24); [measurement 0329](../measurements/0329-an-ended-client-s-picture-and-the-frame-under-way.md) | in force | functional | major | test: partition, scenario |
| REQ-COMPOSITOR-10 | When a client has ended and its windows' closing animations have ended, the compositor shall hold no memory for that client, whether in use or freed: with every app of the desktop's kit opened and closed twenty times, the compositor's resident memory shall grow by at most 256 KiB a round over the rounds after the first -- a quarter of one buffer of the kit's smallest window, by the slope of its readings. | Roadmap M22.636 (the coordinator, 2026-12-27); [measurement 0193](../measurements/0193-the-memory-of-a-desktop-session.md), amended 2026-12-27 | in force | performance.resource-utilisation | major | test: scenario, partition, boundary |
| REQ-COMPOSITOR-11 | The compositor shall keep its memory off transparent huge pages from its start, before Mesa or any client takes any of it. | Roadmap M22.636 (the coordinator, 2026-12-27); [measurement 0193](../measurements/0193-the-memory-of-a-desktop-session.md), amended 2026-12-27 | in force | performance.resource-utilisation | major | test: state-transition, scenario |
