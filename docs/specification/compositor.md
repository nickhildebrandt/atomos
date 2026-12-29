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
| REQ-COMPOSITOR-2 | When the last descriptor of a client's connection is closed, the compositor shall draw the first frame after it has read the end without any picture of that client's surfaces, whatever their roles: windows and their subsurfaces, parts of the desktop shell, popups, lock surfaces, a cursor's image and a drag's icon. | Roadmap M22.320 (block ghostframe, 2026-12-24); [measurement 0329](../measurements/0329-an-ended-client-s-picture-and-the-frame-under-way.md) | in force | functional | major | test: partition, scenario |
| REQ-COMPOSITOR-4 | Where a line of the compositor's journal names a client (the attribution of frames, a window that does not answer, a sandbox's socket), the compositor shall name it under the word of who gave the name (`role` and the role it granted a part of the shell, `app` and the id the sandbox that made its socket gave an app, `claimed` and the id an app's own window claims) and shall write a name an app or a sandbox gave only in atomos's one quoted form of another's text, whole -- its length bounded where it enters, by the protocol's quotas: an application id of 255 bytes, a longer one not kept; a sandbox's metadata of 255, a longer one refused; a title of 1024 --, so that no app's own name reads as a part of the shell's and no name breaks the line, its message or its field. | The security review of idleframes' commit, 2026-12-26 (the coordinator's brief attributionnames: both findings read in the code and true); [decision 0256](../decisions/0256-one-standard-of-logging-and-diagnosis.md) amended 2026-12-25; roadmap M22.426, M22.616 | in force | security.integrity | major | test: partition, property, decision-table |
| REQ-COMPOSITOR-23 | Where a touchpad is a clickpad on which libinput offers its software button areas, the compositor shall set them, so that a press at the pad's lower right is a right click, a press with no finger in a button area a left click, a tap of two fingers a right click and a tap of three a middle click. | The owner, D-20261229-1128 (a right click at the pad's right, as a hand is used to); [decision 0116](../decisions/0116-the-compositor-s-input-through-logind-and-libinput.md) amended 2026-12-29; roadmap M22.739 | in force | interaction.operability | major | test: partition, scenario |
