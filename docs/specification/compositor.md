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
| REQ-COMPOSITOR-5 | Every capture the compositor takes shall hold no pixel of a surface of a client of a trusted role (the lock screen, the login screen, the protected dialog's question and its badge) -- its windows, popups, subsurfaces, cursor surface and drag icon, their shadows and corners drawn in their buffers, and what is drawn for its window, its dimming and its close button --, nor the pointer while the pointer is the compositor's own, in any frame, a frame of an animation too, and shall draw in their place what lies beneath them, while the person in front of the screen sees them as ever. | Roadmap M22.83 | in force | security.confidentiality | critical | test: partition, combinatorial, metamorphic, state-transition |
| REQ-COMPOSITOR-6 | When a capture is asked while the session is locked, or while a question of the protected dialog is shown, the compositor shall refuse it, saying which -- the lock where both hold -- and shall neither blur it nor put it off. | Roadmap M22.83 | in force | security.confidentiality | critical | test: state-transition, property |
| REQ-COMPOSITOR-7 | When the session has locked since a capture was taken, the compositor shall hand on no picture of it -- neither to the capture's taker nor in an answer to whoever asked --, whether or not the session was unlocked meanwhile, saying that the session locked since. | Roadmap M22.83 | in force | security.confidentiality | critical | test: state-transition, partition |
