# Specification: etcd's encryption at rest

The requirements of the KMS v2 plugin that was to seal the data encryption
keys of a cluster's API servers under a key derived of the cluster's key
encryption key (decision
[0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md),
roadmap M5.36; the cluster-secrets research, section 4.4), each once, with
a stable identifier that is never reused (decision 0259: the test
strategy's specification, a page per area); the area's numbers begin at
6, 1 to 5 never having been given. **Every requirement of the area is
superseded** (decision 0384 as amended 2026-12-30; the coordinator's
ruling of 2026-12-29): the plugin stopped no attacker that the TPM-keyed
pool, the vault-held token and the backup key do not already stop, so its
crate, its tests and its fuzz target were deleted and M5.36 struck.
etcd's Secrets stay under k3s's own `secretbox` on the member's encrypted
pool (REQ-CLUSTER-321). The rows stay as the memory of what was required
(CONTRIBUTING §7a rule 1); no test names them.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-KMS-6 | The plugin shall read a `StatusRequest`, `EncryptRequest` or `DecryptRequest` of `k8s.io/kms/apis/v2/api.proto` at Kubernetes v1.37.4 as proto3 reads it -- a missing field its default, the last of a field given twice, a map's key given twice its last value, an unknown field read past, a string held to UTF-8 -- and if the bytes are longer than 64 KiB, no protocol buffer, or hold a known field as another wire type than the schema's (a reading stricter than Google's runtimes, which keep it as unknown), then it shall refuse them saying the message and the byte, and shall not panic on any input. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); M5.36 | superseded by [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md), amended 2026-12-30 | security.integrity | critical | test: partition, boundary, property, differential |
| REQ-KMS-7 | The plugin shall write `StatusResponse`, `EncryptResponse` and `DecryptResponse` as the pinned schema defines them, a `Status` naming version `v2`, and an `Encrypt` no annotations. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); M5.36 | superseded by [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md), amended 2026-12-30 | functional.correctness | critical | test: partition, differential, metamorphic |
| REQ-KMS-8 | The plugin shall seal only a plaintext of 32 bytes, a seed, under its active key, answering the key ID its `Status` names; and it shall open a sealed seed only where the request names the key ID it holds and carries no annotations, refusing every other request with why. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); M5.36 | superseded by [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md), amended 2026-12-30 | security.integrity | critical | test: boundary, partition, scenario, property, differential |
| REQ-KMS-9 | The plugin shall seal a seed with AES-256-GCM-SIV, with a fresh nonce, under a key derived of the key encryption key for sealing alone, bound to its purpose, the cluster's name and the key ID; a sealing opens to the seed it sealed, and one changed in any bit, cut, sealed under another key or bound to another purpose, cluster or key ID does not open; and nothing of the key is printed. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); M5.36 | superseded by [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md), amended 2026-12-30 | security.confidentiality | critical | test: property, exhaustive, fault-injection, partition |
| REQ-KMS-10 | A key ID shall be `<cluster>.<generation>.` and the hexadecimal 32 bytes HKDF-SHA-256 derives of the key under `"atomos kms key id"`, the cluster's name a DNS label of 1 to 63 bytes; so that two clusters, two generations or two keys never share a key ID, and the key ID reveals nothing of the key. | [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md); M5.36 | superseded by [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md), amended 2026-12-30 | security.integrity | critical | test: partition, decision-table, boundary, property, differential |
