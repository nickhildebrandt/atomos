# Specification: a person's secrets

The requirements of a person's secrets -- atomos's own Secret Service
(decision 0242) and the cryptography it speaks with its clients -- each
once, with a stable identifier that is never reused (decision 0259,
accepted 2026-12-22: the test strategy's specification, a page per area).
A test names the requirement it verifies in the first line of its doc
comment, as `Verifies: REQ-SECRETS-<n>`.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-SECRETS-1 | If a secret transferred under `dh-ietf1024-sha256-aes128-cbc-pkcs7` has an IV other than one block of 16 bytes, or a ciphertext of no block or of a part of one, then the Secret Service shall refuse it as undecrypted before it uses any key. | [0242](../decisions/0242-atomos-s-own-secret-service.md) (AES-128-CBC with PKCS #7 and a fresh IV per secret) | in force | security.integrity | critical | test: boundary, decision-table, partition |
| REQ-SECRETS-76 | When a peer of the provider's socket has sent a whole call, the Secret Service shall answer it without waiting for more of that peer's bytes, a call sent in the same bytes as the end of the peer's authentication included. | [0242](../decisions/0242-atomos-s-own-secret-service.md) (the provider's own peer-to-peer socket) | in force | reliability.availability | major | test: fault-injection |
| REQ-SECRETS-77 | If a peer of the provider's socket sends the start of a message header that breaks the protocol, then the Secret Service shall let that peer go without waiting for more of its bytes, a header sent in the same bytes as the end of the peer's authentication included, and go on serving the others. | [0242](../decisions/0242-atomos-s-own-secret-service.md) (the provider's own peer-to-peer socket); [0150](../decisions/0150-atomos-dbus.md), amended 2026-12-26 | in force | reliability.availability | major | test: fault-injection, partition |
