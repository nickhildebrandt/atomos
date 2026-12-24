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
| REQ-SEC-2 | When a claim matches a unit's name against a unit pattern, it shall decide the match exactly as `sh`'s `case` decides it, on the machine and in the build. | derived: serves STD-SEC-32, STD-SEC-34, STD-SEC-38 (`hardening:exposure/every_unit_held`, `hardening:apparmor/every_process_profiled`); `crates/atomos-config/src/expectations/hardening.rs` | in force | security.integrity | critical | test: partition, property |
| REQ-SEC-11 | Where a host lends unprivileged user namespaces only to the programs an AppArmor profile allows them (Ubuntu), the profiles atomos ships shall lend them to atomos's build sandbox alone, entered only by atomos starting itself again with its environment scrubbed, and attached only to an atomos root alone can write; code a person loads into atomos (`LD_PRELOAD`, `LD_AUDIT`) shall be refused one; under the sandbox's profile atomos shall run nothing but the inside of a sandbox, refused before anything else it does, the reading of its arguments included; and a tracer that attaches to a running sandbox shall be refused by the part that makes the namespace and by its warden. | Brief ubuntuprofile (hostupdate report §2.2, §3.2, review finding 6, 2026-12-24); D-20261223-2358 (Ubuntu's LTS a host of 1.0); docs/build/sandbox-security.md R5 | in force | security.integrity | critical | test: scenario |
| REQ-SEC-15 | A person shall sign in over SSH with an Ed25519 key, on a FIDO2 security key (`sk-ssh-ed25519`) or not, and with no other key type: the check step shall refuse any other key at its line, saying why and what makes a key that signs in; a key file the operator keeps for the build shall be refused unless it holds a plain Ed25519 key; `sshd` shall offer and accept no RSA, ECDSA or DSA signature for a person's key, a host key or a certificate authority's; and nor shall the machine's SSH client towards the project's machines, wherever the machine trusts the project's host authority (a host outside the project keeps OpenSSH's defaults). | The owner's decision of 2026-12-24 01:20 (D-20261224-0120-6); Q-087 as amended 2026-12-23 (D-20261223-0751); [the ssh module](../modules/ssh.md) | in force | security.authenticity | critical | test: partition |
| REQ-SEC-16 | SFTP shall be `sshd`'s own (`internal-sftp`), never a program started through the account's shell, and shall serve the accounts `ssh.users` names alone, whatever their login shell; every SFTP request of any other account shall be refused. | Q-057 as amended 2026-12-24; the owner's instruction of 2026-12-24 (rsaout, r46): `sshd_config` written whole, the OpenSSH makeshift member's SFTP half ended; [the ssh module](../modules/ssh.md) | in force | security.integrity | critical | test: partition |
| REQ-SEC-17 | Where an image carries OpenSSH's server and has no `ssh` block, its `sshd_config` shall let nobody in and `ssh.service` shall not be started. | Derived: only an `ssh` block runs SSH and names who logs in ([the ssh module](../modules/ssh.md)); the owner's instruction of 2026-12-24 (rsaout, r46): `sshd_config` atomos's whole, on every image | in force | security.integrity | critical | test: partition |
| REQ-SEC-22 | The finished image's audit shall refuse an image that holds a file or a link in `/etc/ssh/sshd_config.d/`, which atomos never writes and its whole `sshd_config` includes before its policy, naming the path and the package that ships it, or that none does. | The coordinator's ruling of 2026-12-24 09:30 on the review of the block rsaout (finding 3, option b); [the ssh module](../modules/ssh.md) | in force | security.integrity | critical | test: partition |

What REQ-SEC-11 leaves open, and the owner has not accepted (R5 of
[the sandbox's security](../build/sandbox-security.md)): an unconfined
tracer, from the exec on or in the parts started inside the namespace,
which the kernel lets the namespace's owner trace -- held there to what the
sandbox's profile lends, with no other user namespace, no capability of the
machine's own user namespace, no file in the machine's `/etc` and no
process of root's.
