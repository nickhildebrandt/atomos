# Specification: the vault

The requirements of the project's vault (`atomos-vault`) and what it
issues -- its SSH host certificates among them (decision 0268) -- each
once, with a stable identifier that is never reused (decision 0259,
accepted 2026-12-22: the test strategy's specification, a page per area).
A test names the requirement it verifies in the first line of its doc
comment, as `Verifies: REQ-VAULT-<n>`.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-VAULT-13 | A host certificate the vault's authority issues shall be valid from 3,600 seconds before the moment it is issued, or from 1970 where that is earlier, to 365 days after it. | [0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md) ("valid from an hour before it is issued, for 365 days") | in force | security.authenticity | critical | test: boundary |
| REQ-VAULT-14 | If a host certificate's line, its comment included, is longer than 65,536 bytes, then the vault shall refuse it before it decodes any of it. | [0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md) (the reader of a certificate, fuzzed); CONTRIBUTING §7a rule 5 (no input exhausts a reader) | in force | security.integrity | critical | test: boundary |
