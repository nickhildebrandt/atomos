# Specification: identity

This page holds the requirements of identity in an atomos project: today
those of a virtual machine instance's channel to its node, the first part
of its identity at start (roadmap M11.18; the owner's F8).

Each requirement is written once, with an identifier never given twice
(decision 0259 section 1; CONTRIBUTING §7a rule 1), its source and that
source's newest amendment, its status, its quality key, its integrity level
and the techniques that verify it. A test names the requirement it verifies
in the first line of its doc comment, `Verifies: REQ-IDENTITY-<n>`. The page is
read by the repository's rules §7a.1 and §7a.2 (`atomos-conformance`); the
levels of the modules that implement it are the README's.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-IDENTITY-309 | Every message of the instance channel shall have exactly one frame -- the format's name `atomos-instance`, its kind, its body's length, its fields in their one order, each field of bytes between one byte and its bound -- and a reader shall take a frame only where it is that one frame, refusing with the error that names it bytes without the format's name, a kind it does not know or of another way, a length past its kind's bound or other than its body's, a field empty or past its bound, an unknown count or reason, and bytes after the last field. | Roadmap M11.18 (vmidentity1); [0374](../decisions/0374-the-instance-channel.md); [0082](../decisions/0082-no-compatibility-before-1-0.md) as amended by Q-535 | in force | security.integrity | critical | test: partition, boundary, property, syntax |
| REQ-IDENTITY-310 | The node's listener of the instance channel shall name the instance a request comes from by the context ID the host's kernel reported for its connection and by nothing the instance sends; it shall close unread a connection whose peer's context ID is 0, 1, 2 or `VMADDR_CID_ANY`, or that is no vsock connection; it shall ask the issuer only requests read whole, each a call of the issuer's Varlink interface `de.ts13.atomos.InstanceIssuer` that names the instance by that context ID and carries each field in base64, and hand the instance only answers of the channel read from the issuer's replies, each field held to its bound and any other reply refused; and it shall answer one connection of an instance at a time, sixteen at most, each exchange ended by its deadline however slowly its peer sends or takes. | Roadmap M11.18 (vmidentity1); [0374](../decisions/0374-the-instance-channel.md); [0217](../decisions/0217-atomos-system-settings-and-its-page-to-service-map.md); research stateless-ha section 4.2 | in force | security.authenticity | critical | test: partition, boundary, state-transition, scenario, property |
| REQ-IDENTITY-311 | The node's listener of the instance channel shall run as a user of the moment with no capability, no device -- the node's TPM least -- no network but the vsock socket handed to it and the Unix sockets it makes, no socket of another family made, and none of the cluster's credentials in its view; the vsock port it serves shall be below 1024 and bound by systemd, which hands the socket over. | Roadmap M11.18 (vmidentity1); [0374](../decisions/0374-the-instance-channel.md); Q-497 | in force | security.confidentiality | critical | test: partition, boundary, syntax, scenario |
