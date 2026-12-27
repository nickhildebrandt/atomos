# The specification: its sources

Every source of a requirement (CONTRIBUTING §7a rule 2; decision 0259
section 1) -- each decision record, the oldest included, with its newest
amendment; each settled question; each entry of `docs/planning/decided.md`;
each roadmap row; each paragraph of CONTRIBUTING -- with its status and what
it yields: the requirements written from it, `owed:` and the areas whose
rows are not written yet (part 2 of roadmap M0.129 writes them), or `none:`
and why, for a source of process alone. A superseded source's requirements
stay, marked superseded. The rule §7a.2 (`atomos-conformance`) reads every
row: its source, amendment and status resolve in the repository, its
requirements are defined on a page, the areas it owes rows are the README's,
and every requirement whose Source names it is among its yields.

Inventory of develop 0442d3ba5 (2026-12-23). A source added after it is
entered by the block that adds it.

## Decision records

| Source | Newest amendment | Status | Yields |
| --- | --- | --- | --- |
| [0001](../decisions/0001-argon2-parameters.md) | amended 2026-12-20 | in force in part; superseded in part by [0057](../decisions/0057-the-administrators-trust-model.md) | REQ-VAULT-21, REQ-VAULT-22, REQ-VAULT-23, REQ-VAULT-24, REQ-VAULT-25, REQ-VAULT-26, REQ-VAULT-27, REQ-VAULT-28 |
| [0002](../decisions/0002-efi-size-limit.md) | - | superseded by [0061](../decisions/0061-the-system-on-partitions-of-its-own.md) | REQ-BOOT-12, REQ-BOOT-13; owed: IMAGE |
| [0003](../decisions/0003-esp-on-every-pool-disk.md) | amended 2026-12-20 | in force | REQ-BOOT-138, REQ-BOOT-139, REQ-BOOT-140, REQ-BOOT-141, REQ-UPDATE-46, REQ-UPDATE-47, REQ-UPDATE-48, REQ-UPDATE-49; owed: INSTALL, STORAGE |
| [0004](../decisions/0004-squashfs-writer.md) | - | superseded by [0005](../decisions/0005-own-squashfs-writer.md) | owed: IMAGE, DEP |
| [0005](../decisions/0005-own-squashfs-writer.md) | - | in force | owed: IMAGE, BUILD |
| [0006](../decisions/0006-zstd-encoder.md) | - | superseded by [0008](../decisions/0008-link-libzstd.md) | owed: IMAGE, DEP |
| [0007](../decisions/0007-initial-dependencies.md) | amended by [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md) | in force in part; superseded in part by [0126](../decisions/0126-atomos-yaml.md), [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md) | REQ-RESOURCE-14, REQ-BUILD-726, REQ-BUILD-728; owed: DEP, CONFIG, CONTAINER |
| [0008](../decisions/0008-link-libzstd.md) | amended by [0039](../decisions/0039-linked-against-debian.md) | in force | owed: DEP, IMAGE |
| [0009](../decisions/0009-exec-is-not-an-invocation.md) | amended by [0125](../decisions/0125-atomos-syscall.md) | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | REQ-BOOT-152, REQ-BOOT-153, REQ-CI-525, REQ-CI-571 |
| [0010](../decisions/0010-the-tree-is-data.md) | amended 2026-10-11 | in force | REQ-PERM-153; owed: BUILD |
| [0011](../decisions/0011-rustix-for-the-sandbox.md) | amended by [0125](../decisions/0125-atomos-syscall.md) | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | owed: BUILD, SYSCALL |
| [0012](../decisions/0012-the-vault-format.md) | amended 2026-12-22 | in force in part; superseded in part by [0019](../decisions/0019-the-vault-sealed-whole.md), [0040](../decisions/0040-openssl-everywhere.md), [0057](../decisions/0057-the-administrators-trust-model.md), [0125](../decisions/0125-atomos-syscall.md) | REQ-VAULT-15, REQ-VAULT-16, REQ-VAULT-17, REQ-VAULT-18, REQ-VAULT-19, REQ-VAULT-20, REQ-VAULT-21, REQ-VAULT-24, REQ-VAULT-25, REQ-VAULT-29, REQ-VAULT-34, REQ-VAULT-35, REQ-VAULT-36, REQ-VAULT-41 |
| [0013](../decisions/0013-generated-key-material.md) | amended by [0040](../decisions/0040-openssl-everywhere.md) | in force | REQ-LOGIN-100, REQ-VAULT-250, REQ-VAULT-251, REQ-VAULT-252, REQ-VAULT-253, REQ-VAULT-261, REQ-BUILD-727; owed: BUILD, IDENTITY |
| [0014](../decisions/0014-minijinja-for-templates.md) | amended by [0030](../decisions/0030-the-template-engine-is-ours.md) | in force in part; superseded in part by [0030](../decisions/0030-the-template-engine-is-ours.md) | owed: CONFIG |
| [0015](../decisions/0015-coarse-driver-categories.md) | amended by [0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md) | in force in part; superseded in part by Q-466 | owed: PERIPHERAL, IMAGE |
| [0016](../decisions/0016-the-resolution-phase.md) | amended by [0017](../decisions/0017-the-whole-template-language.md) | in force in part; superseded in part by [0017](../decisions/0017-the-whole-template-language.md) | owed: CONFIG |
| [0017](../decisions/0017-the-whole-template-language.md) | amended by [0030](../decisions/0030-the-template-engine-is-ours.md) | superseded by Q-270 | owed: CONFIG |
| [0018](../decisions/0018-what-a-template-error-says.md) | amended 2026-12-25 | in force | REQ-CONFIG-708, REQ-TEMPLATE-7; owed: CONFIG, CLI |
| [0019](../decisions/0019-the-vault-sealed-whole.md) | amended by [0057](../decisions/0057-the-administrators-trust-model.md) | in force in part; superseded in part by [0057](../decisions/0057-the-administrators-trust-model.md) | REQ-VAULT-16, REQ-VAULT-30, REQ-VAULT-31, REQ-VAULT-32, REQ-VAULT-33, REQ-VAULT-34, REQ-VAULT-37, REQ-VAULT-173 |
| [0020](../decisions/0020-jemalloc.md) | amended 2026-12-20 | in force | REQ-BUILD-693; owed: BUILD, DEP |
| [0021](../decisions/0021-a-value-is-one-value.md) | amended by [0126](../decisions/0126-atomos-yaml.md) | in force in part; superseded in part by [0126](../decisions/0126-atomos-yaml.md) | owed: CONFIG |
| [0022](../decisions/0022-the-order-is-worked-out.md) | amended by [0229](../decisions/0229-ssh-keys-are-declared-and-outside-the-home.md) | in force | owed: BUILD, MODULE |
| [0023](../decisions/0023-the-command-line-shows-and-says.md) | amended 2026-10-19 | in force in part; superseded in part by [0028](../decisions/0028-one-way-of-speaking.md), Q-205 | REQ-ARG-10, REQ-ARG-11; owed: CLI |
| [0024](../decisions/0024-a-verifier-of-our-own.md) | amended 2026-12-25 | in force in part; superseded in part by [0040](../decisions/0040-openssl-everywhere.md) | REQ-SIGN-8, REQ-SIGN-9, REQ-SIGN-10, REQ-SIGN-11, REQ-SIGN-12, REQ-SIGN-13, REQ-SIGN-14, REQ-SIGN-15, REQ-SIGN-16, REQ-SIGN-17, REQ-SIGN-18, REQ-SIGN-19, REQ-SIGN-20, REQ-SIGN-21, REQ-SIGN-22, REQ-SIGN-23, REQ-SIGN-24, REQ-SIGN-25, REQ-SIGN-26, REQ-SIGN-201, REQ-SIGN-192, REQ-SIGN-193, REQ-SIGN-194 |
| [0025](../decisions/0025-each-package-checksummed-and-an-sbom.md) | amended by [0046](../decisions/0046-cyclonedx-only.md) | in force in part; superseded in part by [0046](../decisions/0046-cyclonedx-only.md), [0039](../decisions/0039-linked-against-debian.md) | REQ-SIGN-27; owed: DEP |
| [0026](../decisions/0026-the-accounts-debian-makes.md) | - | in force | REQ-PERM-2, REQ-PERM-3, REQ-PERM-4, REQ-PERM-5; owed: CONFIG |
| [0027](../decisions/0027-every-disk-from-one-layout.md) | amended by [0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md) | in force in part; superseded in part by Q-324, Q-427, [0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md) | owed: IMAGE |
| [0028](../decisions/0028-one-way-of-speaking.md) | amended by [0125](../decisions/0125-atomos-syscall.md) | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | REQ-CLI-282, REQ-STATUS-8, REQ-VAULT-241; owed: CLI |
| [0029](../decisions/0029-a-btrfs-writer-of-our-own.md) | - | superseded by [0054](../decisions/0054-zfs-the-one-filesystem.md) | owed: IMAGE, STORAGE, BUILD |
| [0030](../decisions/0030-the-template-engine-is-ours.md) | amended 2026-12-23 | in force | REQ-TEMPLATE-1, REQ-TEMPLATE-2, REQ-TEMPLATE-3, REQ-TEMPLATE-4, REQ-TEMPLATE-5, REQ-TEMPLATE-6, REQ-TEMPLATE-8, REQ-TEMPLATE-9; owed: CONFIG |
| [0031](../decisions/0031-the-vault-opened-at-boot.md) | amended 2026-12-27 | in force in part; superseded in part by [0063](../decisions/0063-one-machine-type.md), Q-499 | REQ-BOOT-127, REQ-VAULT-77, REQ-VAULT-80, REQ-VAULT-81, REQ-VAULT-82, REQ-VAULT-83, REQ-VAULT-87, REQ-VAULT-88, REQ-VAULT-231, REQ-VAULT-234, REQ-VAULT-254, REQ-VAULT-255, REQ-VAULT-256, REQ-VAULT-258 |
| [0032](../decisions/0032-networkmanager-asks-the-keyring.md) | amended by [0041](../decisions/0041-libdbus.md) | in force in part; superseded in part by [0041](../decisions/0041-libdbus.md) | REQ-VAULT-128, REQ-VAULT-129, REQ-VAULT-130, REQ-VAULT-131, REQ-VAULT-132, REQ-VAULT-133, REQ-VAULT-134, REQ-VAULT-135; owed: NET, BUS |
| [0033](../decisions/0033-the-runtime-vault.md) | amended by [0125](../decisions/0125-atomos-syscall.md) | in force in part; superseded in part by [0040](../decisions/0040-openssl-everywhere.md), [0125](../decisions/0125-atomos-syscall.md) | REQ-LOGIN-102, REQ-VAULT-51, REQ-VAULT-52, REQ-VAULT-53, REQ-VAULT-54, REQ-VAULT-55, REQ-VAULT-56, REQ-VAULT-58, REQ-VAULT-59, REQ-VAULT-60, REQ-VAULT-61, REQ-VAULT-62, REQ-VAULT-63, REQ-VAULT-64, REQ-VAULT-67, REQ-VAULT-68, REQ-VAULT-69, REQ-VAULT-70, REQ-VAULT-72, REQ-VAULT-73 |
| [0034](../decisions/0034-apt-reaches-no-network.md) | amended by [0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) | in force in part; superseded in part by [0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) | owed: BUILD |
| [0035](../decisions/0035-x25519-dalek.md) | - | superseded by [0040](../decisions/0040-openssl-everywhere.md) | owed: CRYPTO, NET |
| [0036](../decisions/0036-rcgen.md) | - | superseded by [0040](../decisions/0040-openssl-everywhere.md) | owed: IDENTITY, CRYPTO |
| [0037](../decisions/0037-authenticode.md) | amended by [0040](../decisions/0040-openssl-everywhere.md) | in force in part; superseded in part by [0040](../decisions/0040-openssl-everywhere.md) | REQ-SIGN-49, REQ-SIGN-50, REQ-SIGN-54 |
| [0038](../decisions/0038-the-dyndns-program.md) | amended by [0125](../decisions/0125-atomos-syscall.md) | in force in part; superseded in part by [0040](../decisions/0040-openssl-everywhere.md), [0125](../decisions/0125-atomos-syscall.md) | owed: NET, CRYPTO |
| [0039](../decisions/0039-linked-against-debian.md) | amended 2026-12-24 | in force | REQ-BOOT-23, REQ-BUILD-15, REQ-BUILD-693, REQ-BUILD-694, REQ-CI-30, REQ-CI-528, REQ-DEP-6, REQ-TESTIMAGE-11, REQ-VAULT-259; owed: DEP |
| [0040](../decisions/0040-openssl-everywhere.md) | amended 2026-12-20 | in force | REQ-SIGN-49, REQ-SIGN-50, REQ-SIGN-54, REQ-SIGN-61, REQ-SIGN-83, REQ-SIGN-138, REQ-VAULT-22, REQ-VAULT-52; owed: CRYPTO, DEP |
| [0041](../decisions/0041-libdbus.md) | amended 2026-12-21 | in force in part; superseded in part by [0150](../decisions/0150-atomos-dbus.md) | REQ-VAULT-128, REQ-VAULT-129, REQ-VAULT-130, REQ-VAULT-131, REQ-VAULT-132, REQ-VAULT-133, REQ-VAULT-134, REQ-VAULT-136, REQ-VAULT-137; owed: BUS, DEP |
| [0042](../decisions/0042-the-warnings-catalogue.md) | amended by [0154](../decisions/0154-one-taxonomy-of-findings.md) | in force in part; superseded in part by [0154](../decisions/0154-one-taxonomy-of-findings.md) | owed: CONFIG, CLI |
| [0043](../decisions/0043-runtime-signing-keys.md) | - | superseded by Q-314 | REQ-SIGN-139, REQ-SIGN-140; owed: DEP |
| [0044](../decisions/0044-one-debian-trixie.md) | amended by [0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) | in force in part; superseded in part by [0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) | owed: BUILD, RELEASE |
| [0045](../decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md) | amended by [0069](../decisions/0069-a-debian-package-for-debian-13.md) | in force in part; superseded in part by [0069](../decisions/0069-a-debian-package-for-debian-13.md) | REQ-DEP-10, REQ-SIGN-34; owed: BUILD, RELEASE, DEP |
| [0046](../decisions/0046-cyclonedx-only.md) | amended by [0119](../decisions/0119-cyclonedx-held-to-its-schema-by-atomos-s-own-checker.md) | in force | REQ-SIGN-27; owed: DEP, SCAN |
| [0047](../decisions/0047-k3s-and-the-cluster-stack.md) | amended 2026-12-20 | in force in part; superseded in part by Q-362, Q-632, [0122](../decisions/0122-the-journal-shipped-by-atomos-node.md), [0127](../decisions/0127-volumes-replicated-by-atomos.md), [0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md) | REQ-SIGN-40, REQ-SIGN-41; owed: CLUSTER, NET, OBSERVE |
| [0048](../decisions/0048-kanidm.md) | amended 2026-12-20 | superseded by Q-346, Q-347 | owed: IDENTITY |
| [0049](../decisions/0049-modules-as-webassembly-components.md) | - | in force | owed: MODULE |
| [0050](../decisions/0050-owners-as-data.md) | - | superseded by [0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) | REQ-PERM-42; owed: BUILD |
| [0051](../decisions/0051-every-step-has-a-time-limit.md) | - | in force | REQ-CI-66, REQ-CI-397, REQ-CI-399, REQ-CI-785, REQ-MIGRATIONS-31; owed: BUILD, MODULE |
| [0052](../decisions/0052-tempfile.md) | amended 2026-12-24 | in force | REQ-CI-552, REQ-CI-553, REQ-CI-567, REQ-DEP-11, REQ-FILE-5; owed: TEST |
| [0053](../decisions/0053-hex.md) | - | in force | owed: DEP |
| [0054](../decisions/0054-zfs-the-one-filesystem.md) | amended 2026-12-25 | in force in part; superseded in part by Q-362, Q-585 | REQ-BOOT-79, REQ-BOOT-155, REQ-BOOT-205, REQ-BOOT-206, REQ-SIGN-33, REQ-SIGN-37, REQ-VAULT-63, REQ-VAULT-64, REQ-VAULT-75, REQ-VAULT-103, REQ-VAULT-104, REQ-VAULT-105, REQ-VAULT-111; owed: STORAGE, BUILD |
| [0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) | - | in force | REQ-PERM-41, REQ-SIGN-2, REQ-SIGN-28, REQ-SIGN-31; owed: BUILD, DEP |
| [0056](../decisions/0056-the-build-sandbox-a-central-facility.md) | amended by [0371](../decisions/0371-the-image-store.md) | in force | REQ-RESOURCE-5, REQ-SIGN-33, REQ-SIGN-35, REQ-SIGN-36, REQ-BUILD-702, REQ-BUILD-703, REQ-BUILD-704, REQ-BUILD-705, REQ-BUILD-706; owed: BUILD, CONTAINER |
| [0057](../decisions/0057-the-administrators-trust-model.md) | amended by [0082](../decisions/0082-no-compatibility-before-1-0.md) | in force | REQ-LOGIN-115, REQ-LOGIN-116, REQ-PERM-127, REQ-PERM-135, REQ-PERM-136, REQ-PERM-139, REQ-PERM-144, REQ-SIGN-88, REQ-SIGN-116, REQ-SIGN-124, REQ-VAULT-168, REQ-VAULT-170, REQ-VAULT-174, REQ-VAULT-175, REQ-VAULT-176, REQ-VAULT-183, REQ-VAULT-193, REQ-VAULT-200, REQ-VAULT-208, REQ-VAULT-209, REQ-VAULT-272; owed: IDENTITY |
| [0058](../decisions/0058-the-backup-role.md) | amended 2026-12-20 | in force in part; superseded in part by Q-454, [0097](../decisions/0097-the-velocity-brake.md) | REQ-CRYPTO-2; owed: BACKUP, STORAGE |
| [0059](../decisions/0059-the-test-strategy.md) | amended by [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md) | in force in part; superseded in part by [0115](../decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md), Q-586 | REQ-CI-8, REQ-CI-9, REQ-CI-10, REQ-CI-26, REQ-CI-330, REQ-CI-331, REQ-CI-332, REQ-CI-333, REQ-CI-334, REQ-CI-336, REQ-CI-337, REQ-CI-338, REQ-CI-339, REQ-CI-340, REQ-CI-415, REQ-CI-419, REQ-CI-429, REQ-CI-430, REQ-CI-431, REQ-CI-439, REQ-CI-440, REQ-CI-453, REQ-CI-484, REQ-CI-485, REQ-CI-499, REQ-CI-500, REQ-CI-587, REQ-CI-588, REQ-CI-652, REQ-CI-802, REQ-CI-803, REQ-CI-804, REQ-CI-6082, REQ-RESOURCE-17; owed: TEST |
| [0060](../decisions/0060-the-administrators-keys.md) | amended by [0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md) | in force | REQ-LOGIN-25, REQ-LOGIN-26, REQ-PERM-132, REQ-SIGN-123, REQ-SIGN-125, REQ-VAULT-168, REQ-VAULT-171, REQ-VAULT-173, REQ-VAULT-174, REQ-VAULT-175, REQ-VAULT-176, REQ-VAULT-177, REQ-VAULT-178, REQ-VAULT-179, REQ-VAULT-181, REQ-VAULT-182, REQ-VAULT-193, REQ-VAULT-194, REQ-VAULT-195, REQ-VAULT-196, REQ-VAULT-197, REQ-VAULT-199, REQ-VAULT-200, REQ-VAULT-201, REQ-VAULT-202, REQ-VAULT-203, REQ-VAULT-209, REQ-VAULT-210, REQ-VAULT-211, REQ-VAULT-212, REQ-VAULT-213, REQ-VAULT-214, REQ-VAULT-216, REQ-VAULT-217, REQ-VAULT-272; owed: IDENTITY, CRYPTO |
| [0061](../decisions/0061-the-system-on-partitions-of-its-own.md) | amended 2026-12-20 | in force | REQ-BOOT-4, REQ-BOOT-5, REQ-BOOT-12, REQ-BOOT-25, REQ-BOOT-41, REQ-BOOT-42, REQ-BOOT-44, REQ-BOOT-45, REQ-BOOT-46, REQ-BOOT-47, REQ-BOOT-48, REQ-BOOT-49, REQ-BOOT-50, REQ-BOOT-51, REQ-BOOT-52, REQ-BOOT-54, REQ-BOOT-55, REQ-BOOT-56, REQ-BOOT-67, REQ-BOOT-69, REQ-BOOT-70, REQ-BOOT-71, REQ-BOOT-80, REQ-BOOT-87, REQ-BOOT-88, REQ-BOOT-156, REQ-BOOT-158, REQ-IMAGE-4, REQ-SIGN-49, REQ-SIGN-55, REQ-SIGN-65, REQ-UPDATE-12, REQ-UPDATE-35, REQ-UPDATE-53, REQ-UPDATE-55; owed: IMAGE |
| [0062](../decisions/0062-an-ovmf-variable-store-of-our-own.md) | amended by [0063](../decisions/0063-one-machine-type.md) | in force | REQ-SIGN-72, REQ-SIGN-73, REQ-SIGN-74; owed: TEST |
| [0063](../decisions/0063-one-machine-type.md) | amended by [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md) | in force in part; superseded in part by Q-585, Q-370 | REQ-BOOT-2, REQ-BOOT-3, REQ-BOOT-4, REQ-BOOT-5, REQ-BOOT-19, REQ-BOOT-129, REQ-SIGN-47, REQ-SIGN-67, REQ-SIGN-72, REQ-SIGN-73, REQ-SIGN-74, REQ-VAULT-86; owed: VM |
| [0064](../decisions/0064-the-package-free-image.md) | amended 2026-12-25 | in force | owed: IMAGE, BUILD, SEC |
| [0065](../decisions/0065-the-signed-pcr-policy.md) | amended 2026-12-23 | in force | REQ-BOOT-72, REQ-BOOT-89, REQ-BOOT-93, REQ-BOOT-95, REQ-BOOT-96, REQ-BOOT-100, REQ-BOOT-117, REQ-BOOT-118, REQ-BOOT-119, REQ-BOOT-120, REQ-BOOT-121, REQ-BOOT-122, REQ-BOOT-123, REQ-LOGIN-102, REQ-SIGN-76, REQ-SIGN-77, REQ-SIGN-78, REQ-SIGN-79, REQ-SIGN-80, REQ-SIGN-81, REQ-SIGN-82, REQ-SIGN-83, REQ-SIGN-85, REQ-SIGN-87, REQ-SIGN-144, REQ-TPM-1, REQ-TPM-2, REQ-TPM-3, REQ-TPM-4, REQ-TPM-6, REQ-TPM-8, REQ-TPM-10, REQ-TPM-13, REQ-TPM-15, REQ-TPM-16, REQ-TESTIMAGE-1, REQ-VAULT-92, REQ-VAULT-97, REQ-VAULT-106, REQ-VAULT-115, REQ-VAULT-116, REQ-VAULT-117, REQ-VAULT-118, REQ-VAULT-121, REQ-VAULT-122, REQ-VAULT-123, REQ-VAULT-124 |
| [0066](../decisions/0066-post-quantum-key-exchange.md) | amended 2026-12-20 | in force in part; superseded in part by [0074](../decisions/0074-the-cryptography-crate.md), Q-362 | REQ-SEC-244, REQ-SEC-248, REQ-SIGN-60, REQ-SIGN-84, REQ-SIGN-94; owed: CRYPTO, NET |
| [0067](../decisions/0067-atomos-writes-its-own-updates.md) | amended 2026-12-23 | in force in part; superseded in part by [0098](../decisions/0098-versions-pushed-without-a-management-server.md) | REQ-BOOT-50, REQ-BOOT-51, REQ-BOOT-64, REQ-BOOT-66, REQ-BOOT-81, REQ-BOOT-112, REQ-BOOT-113, REQ-SIGN-89, REQ-SIGN-90, REQ-SIGN-91, REQ-SIGN-92, REQ-SIGN-96, REQ-SIGN-97, REQ-SIGN-98, REQ-SIGN-99, REQ-SIGN-100, REQ-SIGN-101, REQ-SIGN-102, REQ-SIGN-105, REQ-SIGN-163, REQ-SIGN-164, REQ-UPDATE-1, REQ-UPDATE-4, REQ-UPDATE-6, REQ-UPDATE-7, REQ-UPDATE-8, REQ-UPDATE-9, REQ-UPDATE-10, REQ-UPDATE-12, REQ-UPDATE-13, REQ-UPDATE-14, REQ-UPDATE-15, REQ-UPDATE-17, REQ-UPDATE-18, REQ-UPDATE-19, REQ-UPDATE-20, REQ-UPDATE-22, REQ-UPDATE-26, REQ-UPDATE-27, REQ-UPDATE-28, REQ-UPDATE-29, REQ-UPDATE-30, REQ-UPDATE-31, REQ-UPDATE-32, REQ-UPDATE-33, REQ-UPDATE-34, REQ-UPDATE-35, REQ-UPDATE-36, REQ-UPDATE-37, REQ-UPDATE-38, REQ-UPDATE-39, REQ-UPDATE-40, REQ-UPDATE-41, REQ-UPDATE-42, REQ-UPDATE-43, REQ-UPDATE-45, REQ-UPDATE-46, REQ-UPDATE-50, REQ-UPDATE-51, REQ-UPDATE-55, REQ-UPDATE-61, REQ-UPDATE-62, REQ-UPDATE-63, REQ-UPDATE-64, REQ-UPDATE-77, REQ-UPDATE-116, REQ-UPDATE-117, REQ-UPDATE-118, REQ-UPDATE-142, REQ-UPDATE-184, REQ-UPDATE-189, REQ-UPDATE-236, REQ-VAULT-85 |
| [0068](../decisions/0068-every-program-names-its-commit.md) | amended 2026-12-25 | in force | REQ-BOOT-146, REQ-BUILD-5, REQ-BUILD-707, REQ-CI-23, REQ-PERIPHERAL-19, REQ-OPS-17, REQ-SIMULATION-2; owed: RELEASE, CLI, BUILD |
| [0069](../decisions/0069-a-debian-package-for-debian-13.md) | - | in force | REQ-BUILD-693, REQ-CI-591, REQ-SIGN-34, REQ-SIGN-131; owed: RELEASE, BUILD, DEP |
| [0070](../decisions/0070-the-manual-built-by-mdbook-as-a-library.md) | amended 2026-12-27 | in force | REQ-CI-530; owed: DOCS |
| [0071](../decisions/0071-the-command-reference-from-the-grammar.md) | - | in force | REQ-ARG-1, REQ-ARG-2, REQ-ARG-3, REQ-ARG-4, REQ-ARG-5, REQ-ARG-6, REQ-ARG-7, REQ-ARG-8, REQ-ARG-9, REQ-ARG-10, REQ-ARG-11; owed: DOCS, CLI |
| [0072](../decisions/0072-snapbox-for-the-manuals-transcripts.md) | amended 2026-12-20 | in force | REQ-DOCS-267; owed: DOCS, TEST |
| [0073](../decisions/0073-vale-for-the-manuals-prose.md) | - | in force | REQ-CI-371, REQ-CI-379, REQ-CI-568, REQ-CI-569; owed: DOCS |
| [0074](../decisions/0074-the-cryptography-crate.md) | amended 2026-12-23 | in force | REQ-CRYPTO-3, REQ-CRYPTO-4, REQ-LOGIN-51, REQ-SIGN-60, REQ-SIGN-84, REQ-SIGN-93, REQ-SIGN-94, REQ-TPM-11, REQ-VAULT-19, REQ-VAULT-42, REQ-VAULT-242, REQ-VAULT-247; owed: CRYPTO |
| [0075](../decisions/0075-the-vulnerability-scan.md) | amended by [0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md) | in force in part; superseded in part by [0162](../decisions/0162-one-software-advisory-step.md) | owed: SCAN, DEP |
| [0076](../decisions/0076-lease-names-read-from-kea-s-leases.md) | amended by [0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md) | in force | owed: NET, SEC |
| [0077](../decisions/0077-oracles-from-pinned-debian-packages.md) | amended 2026-12-18 | in force | REQ-CI-555, REQ-CI-570, REQ-CI-6084; owed: TEST |
| [0078](../decisions/0078-the-tpm-anchored-minimum-version.md) | amended by [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md); amended 2026-12-26 | in force | REQ-BOOT-67, REQ-BOOT-68, REQ-BOOT-71, REQ-FIREWALL-18, REQ-FIREWALL-143, REQ-MIGRATIONS-69, REQ-SIGN-106, REQ-SIGN-107, REQ-SIGN-108, REQ-SIGN-109, REQ-SIGN-110, REQ-SIGN-111, REQ-SIGN-112, REQ-SIGN-113, REQ-SIGN-114, REQ-SIGN-115, REQ-SIGN-163, REQ-SIGN-165, REQ-UPDATE-8, REQ-UPDATE-20, REQ-UPDATE-21, REQ-UPDATE-22, REQ-UPDATE-23, REQ-UPDATE-24, REQ-UPDATE-25, REQ-UPDATE-53, REQ-UPDATE-54, REQ-UPDATE-55, REQ-UPDATE-56, REQ-UPDATE-57, REQ-UPDATE-58, REQ-UPDATE-59, REQ-UPDATE-60, REQ-UPDATE-61, REQ-UPDATE-66, REQ-UPDATE-67, REQ-UPDATE-68, REQ-UPDATE-69, REQ-UPDATE-70, REQ-UPDATE-71, REQ-UPDATE-72, REQ-UPDATE-73, REQ-UPDATE-74, REQ-UPDATE-75, REQ-UPDATE-76, REQ-UPDATE-77, REQ-UPDATE-78, REQ-UPDATE-79, REQ-UPDATE-80, REQ-UPDATE-81, REQ-UPDATE-82, REQ-UPDATE-83, REQ-UPDATE-84, REQ-UPDATE-85, REQ-UPDATE-88, REQ-UPDATE-89, REQ-UPDATE-189, REQ-UPDATE-190, REQ-UPDATE-230, REQ-VAULT-122 |
| [0079](../decisions/0079-a-guest-s-vault-key-in-two-halves.md) | - | superseded by Q-424, in its own amendment of 2026-12-20, and [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md) | REQ-VAULT-101, REQ-VAULT-102; owed: VM, CLUSTER |
| [0080](../decisions/0080-physical-access-and-the-pin.md) | amended 2026-12-20 | in force in part; superseded in part by Q-585 | REQ-BOOT-129, REQ-LOGIN-136, REQ-UPDATE-50, REQ-UPDATE-51, REQ-VAULT-92, REQ-VAULT-93, REQ-VAULT-94, REQ-VAULT-96; owed: CONFIG |
| [0081](../decisions/0081-the-site-switch-by-majority.md) | amended 2026-12-26 | in force | REQ-VAULT-209; owed: BACKUP, CLUSTER |
| [0082](../decisions/0082-no-compatibility-before-1-0.md) | - | in force | REQ-SERVICES-12, REQ-SIGN-88, REQ-SIGN-116, REQ-SIGN-123, REQ-SIGN-124, REQ-SIGN-125, REQ-SIGN-143, REQ-TESTIMAGE-10, REQ-VAULT-36, REQ-VAULT-168, REQ-VAULT-174, REQ-VAULT-175, REQ-VAULT-176, REQ-VAULT-179, REQ-VAULT-182, REQ-VAULT-193, REQ-VAULT-200, REQ-VAULT-208, REQ-VAULT-209, REQ-VAULT-247, REQ-VAULT-272; owed: CONFIG |
| [0083](../decisions/0083-the-incident-assistant.md) | - | in force | REQ-FIREWALL-172, REQ-FIREWALL-173, REQ-VAULT-154, REQ-VAULT-189; owed: OBSERVE, FLEET |
| [0084](../decisions/0084-the-continuity-model.md) | amended by [0154](../decisions/0154-one-taxonomy-of-findings.md) | in force in part; superseded in part by [0127](../decisions/0127-volumes-replicated-by-atomos.md) | REQ-MIGRATIONS-64; owed: CLUSTER, BACKUP, CONFIG |
| [0085](../decisions/0085-atomos-as-a-switch.md) | amended 2026-12-20 | in force | REQ-FIREWALL-150, REQ-FIREWALL-151, REQ-NET-11, REQ-NET-809; owed: NET, IDENTITY |
| [0086](../decisions/0086-xdp-and-the-dhcp-limit.md) | amended 2026-12-25 | in force | REQ-FIREWALL-87, REQ-FIREWALL-98, REQ-FIREWALL-124, REQ-FIREWALL-126, REQ-FIREWALL-127, REQ-FIREWALL-128, REQ-FIREWALL-129, REQ-FIREWALL-130, REQ-FIREWALL-131, REQ-FIREWALL-132, REQ-FIREWALL-133, REQ-FIREWALL-134, REQ-FIREWALL-135, REQ-FIREWALL-136, REQ-FIREWALL-137, REQ-FIREWALL-138, REQ-FIREWALL-139, REQ-FIREWALL-140, REQ-FIREWALL-141, REQ-FIREWALL-142, REQ-FIREWALL-143, REQ-FIREWALL-144, REQ-FIREWALL-145, REQ-FIREWALL-146, REQ-FIREWALL-147, REQ-FIREWALL-148, REQ-FIREWALL-149, REQ-FIREWALL-150, REQ-FIREWALL-152, REQ-FIREWALL-214, REQ-SYSCALL-105, REQ-TEST-869; owed: NET |
| [0087](../decisions/0087-the-documentation-explains-the-principles.md) | amended 2026-12-21 | in force | owed: DOCS |
| [0088](../decisions/0088-the-norms-atomos-follows.md) | amended 2026-12-20 | in force | REQ-COMPLIANCE-1, REQ-COMPLIANCE-5, REQ-COMPLIANCE-6, REQ-COMPLIANCE-9, REQ-COMPLIANCE-11, REQ-COMPLIANCE-12; owed: SEC, DOCS |
| [0089](../decisions/0089-dns-threat-feeds.md) | amended 2026-12-20 | in force in part; superseded in part by Q-569, Q-496, [0160](../decisions/0160-three-retention-classes.md) | REQ-FIREWALL-121, REQ-TESTIMAGE-4, REQ-UNBOUND-5, REQ-UNBOUND-6; owed: NET |
| [0090](../decisions/0090-socket2-for-a-socket-bound-to-its-device.md) | - | in force | owed: TEST |
| [0091](../decisions/0091-the-cache-kept-by-reachability.md) | - | in force | owed: BUILD |
| [0092](../decisions/0092-ip-reputation-and-country-narrowing.md) | amended by [0125](../decisions/0125-atomos-syscall.md) | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | REQ-FIREWALL-5, REQ-FIREWALL-99, REQ-FIREWALL-100, REQ-FIREWALL-102, REQ-FIREWALL-103, REQ-FIREWALL-104, REQ-FIREWALL-105, REQ-FIREWALL-106, REQ-FIREWALL-107, REQ-FIREWALL-108, REQ-FIREWALL-109, REQ-FIREWALL-110, REQ-FIREWALL-111, REQ-FIREWALL-112, REQ-FIREWALL-113, REQ-FIREWALL-114, REQ-FIREWALL-115, REQ-FIREWALL-116, REQ-FIREWALL-117, REQ-FIREWALL-118, REQ-FIREWALL-119, REQ-FIREWALL-120, REQ-FIREWALL-122, REQ-NETLINK-7 |
| [0093](../decisions/0093-journal-verification-off-the-machine.md) | amended by [0095](../decisions/0095-journal-verification-in-rust.md) | in force in part; superseded in part by [0095](../decisions/0095-journal-verification-in-rust.md) | REQ-VAULT-154, REQ-VAULT-157, REQ-VAULT-158, REQ-VAULT-167; owed: OBSERVE |
| [0094](../decisions/0094-one-state-model.md) | amended by [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md); amended 2026-12-23 | in force in part; superseded in part by Q-362 | REQ-PERM-26, REQ-PERM-27, REQ-PERM-154, REQ-PERM-155, REQ-UPDATE-67, REQ-UPDATE-85, REQ-UPDATE-86, REQ-UPDATE-87, REQ-UPDATE-88, REQ-UPDATE-89, REQ-UPDATE-90, REQ-UPDATE-91, REQ-UPDATE-92, REQ-UPDATE-108, REQ-UPDATE-188; owed: STORAGE |
| [0095](../decisions/0095-journal-verification-in-rust.md) | amended 2026-12-16 | in force | REQ-VAULT-154, REQ-VAULT-157, REQ-VAULT-158, REQ-VAULT-159, REQ-VAULT-160, REQ-VAULT-161, REQ-VAULT-162, REQ-VAULT-163, REQ-VAULT-164, REQ-VAULT-165, REQ-VAULT-166; owed: OBSERVE, CRYPTO |
| [0096](../decisions/0096-the-administrators-rights.md) | amended by [0229](../decisions/0229-ssh-keys-are-declared-and-outside-the-home.md) | in force | REQ-LOGIN-126, REQ-LOGIN-127, REQ-PERM-28, REQ-PERM-29, REQ-PERM-127, REQ-PERM-129, REQ-PERM-130, REQ-PERM-131, REQ-PERM-132, REQ-PERM-133, REQ-PERM-134, REQ-PERM-137, REQ-PERM-138, REQ-PERM-139, REQ-PERM-140, REQ-PERM-141, REQ-SEC-7, REQ-SIGN-88, REQ-SIGN-90, REQ-SIGN-120, REQ-VAULT-169, REQ-VAULT-175, REQ-VAULT-178, REQ-VAULT-186, REQ-VAULT-197, REQ-VAULT-198, REQ-VAULT-205, REQ-VAULT-212; owed: IDENTITY |
| [0097](../decisions/0097-the-velocity-brake.md) | amended by [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md); amended 2026-12-24 | in force | REQ-LOGIN-120, REQ-SIGN-164, REQ-SIGN-165, REQ-UPDATE-93, REQ-UPDATE-94, REQ-UPDATE-95, REQ-UPDATE-96, REQ-UPDATE-97, REQ-UPDATE-98, REQ-UPDATE-99, REQ-UPDATE-100, REQ-UPDATE-101, REQ-UPDATE-102, REQ-UPDATE-103, REQ-UPDATE-104, REQ-UPDATE-105, REQ-UPDATE-106, REQ-UPDATE-107, REQ-UPDATE-108, REQ-UPDATE-109, REQ-UPDATE-110, REQ-UPDATE-111, REQ-UPDATE-112, REQ-UPDATE-113, REQ-UPDATE-114, REQ-UPDATE-191, REQ-UPDATE-192, REQ-UPDATE-226, REQ-UPDATE-237; owed: FLEET, IDENTITY |
| [0098](../decisions/0098-versions-pushed-without-a-management-server.md) | amended by [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md); amended 2026-12-27 | in force | REQ-FIREWALL-38, REQ-FIREWALL-192, REQ-MIGRATIONS-55, REQ-PERM-60, REQ-SIGN-96, REQ-SIGN-98, REQ-SIGN-102, REQ-SIGN-105, REQ-SIGN-119, REQ-SIGN-120, REQ-SIGN-121, REQ-SIGN-122, REQ-TESTIMAGE-9, REQ-UPDATE-4, REQ-UPDATE-6, REQ-UPDATE-17, REQ-UPDATE-27, REQ-UPDATE-45, REQ-UPDATE-77, REQ-UPDATE-115, REQ-UPDATE-120, REQ-UPDATE-121, REQ-UPDATE-124, REQ-UPDATE-125, REQ-UPDATE-126, REQ-UPDATE-127, REQ-UPDATE-128, REQ-UPDATE-129, REQ-UPDATE-130, REQ-UPDATE-131, REQ-UPDATE-132, REQ-UPDATE-133, REQ-UPDATE-134, REQ-UPDATE-135, REQ-UPDATE-136, REQ-UPDATE-137, REQ-UPDATE-138, REQ-UPDATE-139, REQ-UPDATE-140, REQ-UPDATE-141, REQ-UPDATE-142, REQ-UPDATE-143, REQ-UPDATE-144, REQ-UPDATE-145, REQ-UPDATE-146, REQ-UPDATE-228, REQ-UPDATE-229, REQ-UPDATE-240, REQ-UPDATE-233, REQ-UPDATE-234, REQ-UPDATE-235, REQ-VAULT-71; owed: FLEET, CRYPTO |
| [0099](../decisions/0099-hardware-requirements-per-image.md) | amended 2026-12-26 | in force | REQ-BOOT-137, REQ-PLANE-14, REQ-PLANE-15, REQ-PLANE-16, REQ-PLANE-20, REQ-SIGN-103, REQ-SIGN-104, REQ-UPDATE-147, REQ-UPDATE-148, REQ-UPDATE-149, REQ-UPDATE-150; owed: IMAGE, INSTALL |
| [0100](../decisions/0100-no-implicit-choices.md) | amended by [0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md) | in force | REQ-FIREWALL-38, REQ-FIREWALL-101, REQ-FIREWALL-192, REQ-PLANE-17, REQ-PLANE-19, REQ-PLANE-27, REQ-UPDATE-140; owed: CONFIG |
| [0101](../decisions/0101-the-configuration-editor.md) | amended 2026-12-27 | in force in part; superseded in part by [0126](../decisions/0126-atomos-yaml.md); amended by [0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md) | REQ-PERM-157, REQ-VAULT-192; owed: CONFIG |
| [0102](../decisions/0102-the-image-s-own-command-line.md) | amended by [0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md) | in force | REQ-BOOT-17, REQ-BOOT-26, REQ-BOOT-31, REQ-BOOT-32, REQ-BOOT-33, REQ-BOOT-37, REQ-BOOT-38, REQ-BOOT-39, REQ-BOOT-40, REQ-BOOT-41, REQ-BOOT-62, REQ-BOOT-63, REQ-BOOT-137, REQ-BOOT-157, REQ-PERIPHERAL-15, REQ-TESTIMAGE-2 |
| [0103](../decisions/0103-the-desktop-s-licence-boundary.md) | amended 2026-12-24 | in force | REQ-CI-531, REQ-DEP-3, REQ-DEP-24; owed: DEP, DESKTOP |
| [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md) | amended 2026-12-21 | in force | owed: DESKTOP, DEP |
| [0105](../decisions/0105-the-message-catalogues-are-ours.md) | - | in force | owed: FORMAT, DESKTOP |
| [0106](../decisions/0106-the-calculator-counts-with-mpfr.md) | amended by [0131](../decisions/0131-multiprecision-adopted-from-rug.md) | in force | REQ-NUM-7, REQ-NUM-8, REQ-NUM-9, REQ-NUM-10, REQ-NUM-12; owed: DESKTOP, DEP |
| [0107](../decisions/0107-the-clocks-count-time-with-jiff.md) | - | in force | owed: DESKTOP |
| [0108](../decisions/0108-the-clocks-places-are-libgweather-s.md) | amended by [0206](../decisions/0206-the-weather-app-and-its-forecast-service.md) | in force | owed: DESKTOP |
| [0109](../decisions/0109-an-app-s-own-icons-and-sounds-are-a-compiled-gresource.md) | - | in force | owed: DESKTOP, BUILD |
| [0110](../decisions/0110-the-clocks-clock-is-the-kernel-s-timers.md) | amended by [0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md) | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | owed: DESKTOP, SYSCALL |
| [0111](../decisions/0111-the-sound-recorder-records-through-gstreamer.md) | amended by [0143](../decisions/0143-the-sound-recorder-s-capture-settings.md) | in force | owed: DESKTOP |
| [0112](../decisions/0112-atomos-s-own-smithay-fork.md) | amended 2026-12-21 | in force in part; superseded in part by [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md) | REQ-DEP-5; owed: DESKTOP, DEP |
| [0113](../decisions/0113-the-graphics-exception-crate.md) | amended 2026-12-22 | in force | REQ-CI-419, REQ-CI-523, REQ-CI-524, REQ-CI-525; owed: DESKTOP |
| [0114](../decisions/0114-the-archive-manager-reads-archives-in-rust.md) | amended by [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md) | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | REQ-SEC-25; owed: DESKTOP, FORMAT, SEC |
| [0115](../decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md) | amended 2026-12-27 | in force | REQ-SIGN-127, REQ-SIGN-128, REQ-SIGN-129, REQ-SIGN-130, REQ-SIGN-160, REQ-SIGN-161, REQ-SIGN-162; owed: RELEASE |
| [0116](../decisions/0116-the-compositor-s-input-through-logind-and-libinput.md) | amended 2026-12-21 | in force | REQ-PERM-100, REQ-PERM-101; owed: DESKTOP |
| [0118](../decisions/0118-one-consent-for-everything-proprietary.md) | amended by [0126](../decisions/0126-atomos-yaml.md) | in force | REQ-BOOT-20, REQ-BOOT-21, REQ-BOOT-22; owed: IMAGE, CONFIG, DEP |
| [0119](../decisions/0119-cyclonedx-held-to-its-schema-by-atomos-s-own-checker.md) | - | in force | REQ-API-8; owed: FORMAT, DEP |
| [0120](../decisions/0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md) | - | in force | owed: FORMAT, DESKTOP |
| [0121](../decisions/0121-the-network-manager-speaks-route-netlink-itself.md) | - | in force | REQ-NETLINK-2, REQ-NETLINK-4, REQ-NETLINK-6; owed: NET |
| [0122](../decisions/0122-the-journal-shipped-by-atomos-node.md) | - | in force | owed: OBSERVE, IDENTITY |
| [0125](../decisions/0125-atomos-syscall.md) | amended by [0205](../decisions/0205-the-central-search-s-names-index.md) | in force | REQ-BOOT-148, REQ-BOOT-152, REQ-CI-1, REQ-CI-2, REQ-CI-3, REQ-CI-4, REQ-CI-523, REQ-CI-524, REQ-CI-525, REQ-CI-542, REQ-CI-571, REQ-CI-634, REQ-CI-635, REQ-CI-636, REQ-CI-648, REQ-DEP-269, REQ-DEP-270, REQ-DEP-271, REQ-DEP-272, REQ-DEP-273, REQ-DEP-274, REQ-DEP-275, REQ-FIREWALL-99, REQ-FIREWALL-100, REQ-FIREWALL-103, REQ-FIREWALL-104, REQ-FIREWALL-105, REQ-FIREWALL-106, REQ-FIREWALL-107, REQ-FIREWALL-108, REQ-FIREWALL-109, REQ-FIREWALL-110, REQ-FIREWALL-111, REQ-FIREWALL-112, REQ-FIREWALL-113, REQ-FIREWALL-114, REQ-FIREWALL-115, REQ-FIREWALL-116, REQ-FIREWALL-117, REQ-FIREWALL-118, REQ-FIREWALL-119, REQ-FIREWALL-120, REQ-FIREWALL-122, REQ-SYSCALL-1, REQ-VAULT-51, REQ-VAULT-52, REQ-VAULT-53, REQ-VAULT-54, REQ-VAULT-55, REQ-VAULT-56, REQ-VAULT-58, REQ-VAULT-59, REQ-VAULT-60, REQ-VAULT-61, REQ-VAULT-62, REQ-VAULT-63, REQ-VAULT-64, REQ-VAULT-67, REQ-VAULT-68, REQ-VAULT-69, REQ-VAULT-70, REQ-VAULT-72, REQ-VAULT-73; owed: SYSCALL |
| [0126](../decisions/0126-atomos-yaml.md) | - | in force | REQ-BOOT-20, REQ-BOOT-21, REQ-BOOT-22, REQ-CI-31; owed: CONFIG |
| [0127](../decisions/0127-volumes-replicated-by-atomos.md) | amended 2026-12-26 | in force | REQ-REPLICATION-1, REQ-REPLICATION-2, REQ-REPLICATION-3, REQ-REPLICATION-4, REQ-REPLICATION-5, REQ-REPLICATION-6, REQ-REPLICATION-7, REQ-REPLICATION-8, REQ-REPLICATION-9, REQ-REPLICATION-10, REQ-REPLICATION-11, REQ-REPLICATION-12, REQ-REPLICATION-13, REQ-REPLICATION-14, REQ-SIMULATION-5; owed: CLUSTER, STORAGE |
| [0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md) | amended 2026-12-20 | in force | REQ-FIREWALL-37, REQ-VAULT-84, REQ-VAULT-148, REQ-VAULT-150, REQ-VAULT-151; owed: NET, CLUSTER |
| [0131](../decisions/0131-multiprecision-adopted-from-rug.md) | - | in force | REQ-NUM-1, REQ-NUM-2, REQ-NUM-3, REQ-NUM-4, REQ-NUM-5, REQ-NUM-6, REQ-NUM-7; owed: DESKTOP, DEP |
| [0132](../decisions/0132-the-world-keeps-the-machine-s-clock.md) | - | in force | owed: TEST |
| [0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md) | amended by [0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md) | in force | REQ-SIGN-62, REQ-SIGN-63, REQ-SIGN-68, REQ-UPDATE-16; owed: INSTALL, IMAGE, CLI |
| [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md) | amended 2026-12-25 | in force | REQ-SEC-25, REQ-SIGN-201, REQ-SIGN-202; owed: FORMAT |
| [0136](../decisions/0136-varlink-synchronous-for-the-network-manager-s-model.md) | amended 2026-12-27 | in force | REQ-NAMESPACE-4, REQ-PERM-66, REQ-NET-810; owed: NET, BUS |
| [0137](../decisions/0137-dhcpv4-a-state-machine-of-atomos-s-own.md) | - | in force | owed: NET |
| [0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md) | - | in force | REQ-PERM-67, REQ-PERM-68, REQ-PERM-69, REQ-PERM-266; owed: DESKTOP |
| [0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md) | amended by [0247](../decisions/0247-the-decode-helper.md), [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md), [0293](../decisions/0293-the-graphics-device-s-five-rules.md); amended 2026-12-24 | in force | REQ-NET-10, REQ-NET-809, REQ-OPS-5, REQ-PERM-122, REQ-PERM-123, REQ-PERM-124, REQ-PERM-125, REQ-PERM-126, REQ-PERM-186, REQ-PERM-267, REQ-SEC-25, REQ-SYSCALL-8; owed: SEC, SYSCALL, DESKTOP |
| [0140](../decisions/0140-long-work-is-one-kit-operation-and-writes-outlive-the-window.md) | amended by [0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md) | in force | owed: DESKTOP |
| [0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md) | - | in force | owed: INSTALL, IMAGE |
| [0143](../decisions/0143-the-sound-recorder-s-capture-settings.md) | - | in force | owed: DESKTOP |
| [0144](../decisions/0144-test-programs-side-by-side.md) | amended 2026-12-24 | in force | REQ-CI-8, REQ-CI-66, REQ-CI-346, REQ-CI-358, REQ-CI-391, REQ-CI-399, REQ-CI-400, REQ-CI-402, REQ-CI-403, REQ-CI-404, REQ-CI-405, REQ-CI-406, REQ-CI-407, REQ-CI-408, REQ-CI-409, REQ-CI-410, REQ-CI-416, REQ-CI-562, REQ-CI-610, REQ-CI-611, REQ-CI-612, REQ-CI-613, REQ-CI-614, REQ-CI-672, REQ-CI-673 |
| [0145](../decisions/0145-the-pppoe-client.md) | amended 2026-12-24 | in force | REQ-PPPOE-1, REQ-PPPOE-5, REQ-PPPOE-6, REQ-PPPOE-7, REQ-SYSCALL-4; owed: NET, TEST |
| [0147](../decisions/0147-a-feed-is-current-by-its-content.md) | amended by [0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md) | in force | REQ-DEP-274; owed: SCAN |
| [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md) | amended 2026-12-27 | in force | REQ-CI-540, REQ-CI-541, REQ-CI-542, REQ-DEP-2, REQ-DEP-5, REQ-WATCH-1, REQ-WATCH-2, REQ-WATCH-3, REQ-WATCH-4, REQ-WATCH-5, REQ-WATCH-6, REQ-WATCH-7, REQ-WATCH-8, REQ-WATCH-9, REQ-WATCH-10; owed: DEP, DESKTOP |
| [0150](../decisions/0150-atomos-dbus.md) | amended 2026-12-21 | in force | REQ-CI-532, REQ-NAMESPACE-5, REQ-NAMESPACE-7, REQ-NAMESPACE-11, REQ-VAULT-131, REQ-VAULT-137; owed: BUS |
| [0154](../decisions/0154-one-taxonomy-of-findings.md) | - | in force | REQ-OBSERVE-369, REQ-PLANE-13, REQ-SEC-28, REQ-SERVICES-14, REQ-RISK-3, REQ-ECOSYSTEM-7, REQ-STATUS-11; owed: BUILD, CONFIG |
| [0156](../decisions/0156-simplification-audit-first-measured-cuts.md) | amended 2026-12-22 | in force | REQ-BOOT-24, REQ-DEP-4, REQ-VAULT-41, REQ-VAULT-42, REQ-VAULT-43, REQ-VAULT-44, REQ-VAULT-45, REQ-VAULT-46, REQ-VAULT-47, REQ-VAULT-49, REQ-VAULT-50; owed: CLI, INSTALL |
| [0157](../decisions/0157-kernel-mode-setting-through-atomos-syscall.md) | - | in force | REQ-BOOT-148, REQ-CI-523, REQ-CI-524, REQ-CI-525, REQ-CI-542, REQ-CI-571, REQ-CI-587; owed: SYSCALL, DESKTOP |
| [0158](../decisions/0158-the-postgresql-pooler.md) | - | in force | owed: DATABASE |
| [0159](../decisions/0159-the-dependency-model-s-engine.md) | - | in force | REQ-MIGRATIONS-34, REQ-MIGRATIONS-64; owed: BUILD, MODULE |
| [0160](../decisions/0160-three-retention-classes.md) | - | in force | REQ-UPDATE-103; owed: OBSERVE, CONFIG |
| [0161](../decisions/0161-graded-containment.md) | - | in force | REQ-FIREWALL-78, REQ-FIREWALL-79, REQ-FIREWALL-80, REQ-FIREWALL-81, REQ-FIREWALL-185, REQ-FIREWALL-186, REQ-FIREWALL-187 |
| [0162](../decisions/0162-one-software-advisory-step.md) | - | in force | owed: SCAN, BUILD |
| [0200](../decisions/0200-the-ci-in-rust.md) | amended by [0358](../decisions/0358-what-stops-a-landing.md) | in force | REQ-CI-4, REQ-CI-12, REQ-CI-13, REQ-CI-15, REQ-CI-21, REQ-CI-22, REQ-CI-23, REQ-CI-66, REQ-CI-68, REQ-CI-330, REQ-CI-342, REQ-CI-343, REQ-CI-344, REQ-CI-345, REQ-CI-346, REQ-CI-347, REQ-CI-348, REQ-CI-349, REQ-CI-350, REQ-CI-351, REQ-CI-352, REQ-CI-353, REQ-CI-354, REQ-CI-355, REQ-CI-356, REQ-CI-357, REQ-CI-358, REQ-CI-359, REQ-CI-360, REQ-CI-361, REQ-CI-363, REQ-CI-364, REQ-CI-365, REQ-CI-366, REQ-CI-367, REQ-CI-368, REQ-CI-369, REQ-CI-370, REQ-CI-376, REQ-CI-377, REQ-CI-379, REQ-CI-380, REQ-CI-381, REQ-CI-382, REQ-CI-383, REQ-CI-384, REQ-CI-386, REQ-CI-387, REQ-CI-388, REQ-CI-389, REQ-CI-390, REQ-CI-392, REQ-CI-393, REQ-CI-394, REQ-CI-397, REQ-CI-398, REQ-CI-597, REQ-CI-610, REQ-CI-611, REQ-CI-612, REQ-CI-613, REQ-CI-614, REQ-CI-622, REQ-CI-785, REQ-CI-787, REQ-DEP-1, REQ-DEP-10, REQ-CI-783 |
| [0201](../decisions/0201-the-location-service.md) | amended 2026-12-22 | in force | REQ-PERM-102, REQ-PERM-103, REQ-PERM-104, REQ-PERM-105, REQ-PERM-106, REQ-PERM-107, REQ-PERM-108; owed: DESKTOP |
| [0202](../decisions/0202-atomos-s-own-power-service.md) | - | in force | REQ-PERM-149; owed: DESKTOP |
| [0203](../decisions/0203-udf-mounted-read-only.md) | - | in force | owed: SEC, PERIPHERAL |
| [0204](../decisions/0204-giac-through-caseval-in-a-helper-process.md) | amended 2026-12-24 | in force | owed: DESKTOP, SEC |
| [0205](../decisions/0205-the-central-search-s-names-index.md) | amended 2026-12-22 | in force | REQ-PERM-70, REQ-PERM-71, REQ-PERM-72, REQ-PERM-73, REQ-PERM-74, REQ-PERM-75; owed: DESKTOP |
| [0206](../decisions/0206-the-weather-app-and-its-forecast-service.md) | amended 2026-12-22 | in force | owed: DESKTOP |
| [0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md) | - | in force | owed: DESKTOP |
| [0215](../decisions/0215-the-settings-daemon-without-glib.md) | amended 2026-12-24 | in force | owed: DESKTOP |
| [0216](../decisions/0216-a-peer-s-identity-by-its-pidfd.md) | amended 2026-12-22 | in force | REQ-LOGIN-36, REQ-LOGIN-37, REQ-PERM-68, REQ-PERM-76, REQ-PERM-77, REQ-PERM-78, REQ-PERM-79, REQ-PERM-80, REQ-PERM-81, REQ-PERM-82, REQ-PERM-83, REQ-TPM-9, REQ-VAULT-68, REQ-VAULT-70, REQ-OPS-13, REQ-DOC-2 |
| [0217](../decisions/0217-atomos-system-settings-and-its-page-to-service-map.md) | amended 2026-12-25 | in force | owed: DESKTOP |
| [0219](../decisions/0219-the-compositor-s-privileged-interfaces.md) | amended by [0257](../decisions/0257-the-desktop-s-one-motion.md) | in force | REQ-NAMESPACE-7, REQ-PERM-98, REQ-DISPLAY-7; owed: DESKTOP |
| [0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md) | amended 2026-12-22 | in force | REQ-LOGIN-59; owed: MODULE, SEC, DESKTOP |
| [0222](../decisions/0222-input-methods.md) | amended 2026-12-22 | in force | owed: DESKTOP |
| [0223](../decisions/0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md) | amended 2026-12-27 | in force | REQ-PERM-167; owed: DESKTOP |
| [0224](../decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md) | amended by [0248](../decisions/0248-the-project-file-is-openraster-with-atomos-s-namespace.md); amended 2026-12-24 | in force | owed: DESKTOP, CRYPTO, NET |
| [0225](../decisions/0225-the-fluidity-harness.md) | amended 2026-12-22 | in force | REQ-CI-632, REQ-CI-661, REQ-CI-662; owed: TEST, DESKTOP |
| [0227](../decisions/0227-the-portal-front-end-is-atomos-s-own.md) | amended 2026-12-26 | in force | REQ-DOC-2, REQ-DOC-4, REQ-ENV-24, REQ-ENV-35, REQ-PERM-78, REQ-PERM-84, REQ-PERM-85, REQ-PERM-86, REQ-PERM-87, REQ-PERM-92, REQ-PERM-97, REQ-PERM-98, REQ-PERM-173, REQ-PERM-174, REQ-PERM-175, REQ-PERM-176, REQ-PERM-177, REQ-PERM-178, REQ-PERM-179, REQ-PERM-180; owed: DESKTOP |
| [0228](../decisions/0228-the-d-bus-broker-s-core.md) | amended by [0240](../decisions/0240-the-broker-s-name-ownership-and-each-connection-s-budget.md) | in force | REQ-PERM-112, REQ-PERM-113, REQ-PERM-114, REQ-PERM-268; owed: BUS |
| [0229](../decisions/0229-ssh-keys-are-declared-and-outside-the-home.md) | - | in force | REQ-LOGIN-92, REQ-LOGIN-126, REQ-LOGIN-127, REQ-PERM-28, REQ-PERM-29, REQ-PERM-30, REQ-PERM-127, REQ-PERM-129, REQ-PERM-130, REQ-PERM-131, REQ-PERM-132, REQ-PERM-133, REQ-PERM-134, REQ-PERM-137, REQ-PERM-138, REQ-PERM-139, REQ-PERM-140, REQ-PERM-141, REQ-VAULT-169, REQ-VAULT-175, REQ-VAULT-178, REQ-VAULT-186, REQ-VAULT-197, REQ-VAULT-198, REQ-VAULT-205, REQ-VAULT-212 |
| [0230](../decisions/0230-the-database-standards.md) | amended 2026-12-21 | in force | owed: DATABASE |
| [0231](../decisions/0231-the-lock-screen-gets-no-selection.md) | - | in force | owed: DESKTOP |
| [0232](../decisions/0232-the-compositor-draws-the-overview.md) | - | in force | owed: DESKTOP |
| [0233](../decisions/0233-one-metadata-reader.md) | - | in force | owed: DESKTOP, FORMAT |
| [0234](../decisions/0234-one-crc-32.md) | - | in force | owed: FORMAT |
| [0235](../decisions/0235-files-decodes-thumbnails-in-rust-and-reads-gio-s-unix-half.md) | - | in force | owed: DESKTOP, SEC |
| [0237](../decisions/0237-the-website-precompressed-with-brotli.md) | - | in force | owed: DOCS |
| [0238](../decisions/0238-apps-are-launched-by-d-bus-activation.md) | amended 2026-12-21 | in force | REQ-PERM-93, REQ-ENV-25; owed: DESKTOP |
| [0240](../decisions/0240-the-broker-s-name-ownership-and-each-connection-s-budget.md) | - | in force | REQ-PERM-110, REQ-PERM-111, REQ-PERM-112, REQ-PERM-113, REQ-PERM-114, REQ-PERM-268; owed: BUS |
| [0241](../decisions/0241-the-settings-speak-the-pulseaudio-protocol-and-read-accountsservice.md) | amended 2026-12-25 | in force | owed: DESKTOP, FORMAT |
| [0242](../decisions/0242-atomos-s-own-secret-service.md) | - | in force | REQ-SECRETS-1, REQ-SECRETS-76; owed: SECRETS |
| [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) | amended 2026-12-22 | in force | REQ-PERM-65, REQ-TESTIMAGE-6, REQ-TESTIMAGE-9, REQ-WIFI-1, REQ-WIFI-2, REQ-WIFI-3; owed: NET |
| [0244](../decisions/0244-the-polkit-agent-asks-polkit-s-socket-activated-helper.md) | amended 2026-12-22 | in force | REQ-LOGIN-51, REQ-LOGIN-75, REQ-LOGIN-76, REQ-LOGIN-77, REQ-LOGIN-78, REQ-LOGIN-79, REQ-LOGIN-80, REQ-LOGIN-81, REQ-LOGIN-82, REQ-LOGIN-83, REQ-LOGIN-84, REQ-LOGIN-85, REQ-LOGIN-86, REQ-PERM-47, REQ-PERM-117, REQ-PERM-118, REQ-PERM-119 |
| [0245](../decisions/0245-a-person-s-network-profiles.md) | - | in force | owed: NET |
| [0246](../decisions/0246-the-document-scanner-s-pages-decoded-in-process-encoded-by-gdkpixbuf.md) | - | in force | owed: DESKTOP, PDF |
| [0247](../decisions/0247-the-decode-helper.md) | amended 2026-12-25 | in force | REQ-PAINT-8, REQ-PAINT-9, REQ-PAINT-10, REQ-PERM-122, REQ-PERM-123, REQ-PERM-124, REQ-PERM-125, REQ-PERM-126; owed: DESKTOP, SEC |
| [0248](../decisions/0248-the-project-file-is-openraster-with-atomos-s-namespace.md) | - | in force | owed: FORMAT, DESKTOP |
| [0250](../decisions/0250-crash-evidence-in-the-firmware-s-store-read-into-the-journal.md) | - | in force | owed: OBSERVE |
| [0251](../decisions/0251-one-reader-of-a-png-s-framing.md) | - | in force | owed: FORMAT |
| [0252](../decisions/0252-folding-a-batch-three-way.md) | amended 2026-12-27 | in force | REQ-CI-29, REQ-CI-348, REQ-CI-505, REQ-CI-506, REQ-CI-507, REQ-CI-508, REQ-CI-509, REQ-CI-510, REQ-CI-511, REQ-CI-512, REQ-CI-513, REQ-CI-514, REQ-CI-515, REQ-CI-516, REQ-CI-6098 |
| [0257](../decisions/0257-the-desktop-s-one-motion.md) | - | in force | REQ-PERM-98; owed: DESKTOP |
| [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md) | amended by [0358](../decisions/0358-what-stops-a-landing.md) | in force | REQ-CI-69, REQ-CI-70, REQ-CI-71, REQ-CI-411, REQ-CI-425, REQ-CI-436, REQ-CI-437, REQ-CI-438, REQ-CI-441, REQ-CI-445, REQ-CI-454, REQ-CI-455, REQ-CI-456, REQ-CI-457, REQ-CI-458, REQ-CI-460, REQ-CI-461, REQ-CI-468, REQ-CI-473, REQ-CI-474, REQ-CI-475, REQ-CI-476, REQ-CI-602, REQ-CI-603, REQ-CI-605, REQ-CI-616, REQ-CI-622, REQ-CI-653, REQ-CI-674, REQ-CI-796, REQ-CI-799, REQ-CI-801, REQ-SIMULATION-1, REQ-SYSCALL-103; owed: TEST
| [0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md) | amended by [0283](../decisions/0283-atomos-setup-gives-back-its-boot-counting-try.md) | in force | REQ-BOOT-10, REQ-BOOT-16, REQ-BOOT-17, REQ-BOOT-18, REQ-BOOT-19, REQ-BOOT-26, REQ-BOOT-31, REQ-BOOT-32, REQ-BOOT-33, REQ-BOOT-37, REQ-BOOT-38, REQ-BOOT-39, REQ-BOOT-40, REQ-BOOT-41, REQ-BOOT-62, REQ-BOOT-63, REQ-BOOT-72, REQ-BOOT-89, REQ-BOOT-90, REQ-BOOT-91, REQ-BOOT-92, REQ-BOOT-93, REQ-BOOT-95, REQ-BOOT-96, REQ-BOOT-99, REQ-BOOT-100, REQ-BOOT-101, REQ-BOOT-117, REQ-BOOT-118, REQ-BOOT-119, REQ-BOOT-120, REQ-BOOT-121, REQ-BOOT-122, REQ-BOOT-123, REQ-BOOT-137, REQ-BOOT-157, REQ-SIGN-76, REQ-SIGN-77, REQ-SIGN-78, REQ-SIGN-79, REQ-SIGN-80, REQ-SIGN-81, REQ-SIGN-82, REQ-SIGN-83, REQ-SIGN-85, REQ-SIGN-87, REQ-SIGN-144, REQ-TESTIMAGE-1, REQ-VAULT-92, REQ-VAULT-106, REQ-VAULT-115, REQ-VAULT-116, REQ-VAULT-117, REQ-VAULT-118, REQ-VAULT-121, REQ-VAULT-122, REQ-VAULT-123, REQ-VAULT-124, REQ-VAULT-270; owed: INSTALL |
| [0262](../decisions/0262-apps-contribute-to-the-shell-as-declared-providers.md) | - | in force | owed: DESKTOP |
| [0263](../decisions/0263-the-hardware-test-harness.md) | - | in force | REQ-CI-633; owed: TEST |
| [0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md) | amended 2026-12-24 | in force | REQ-CI-528, REQ-IMAGE-1, REQ-IMAGE-2, REQ-IMAGE-5, REQ-IMAGE-6, REQ-IMAGE-7, REQ-IMAGE-8, REQ-MIGRATIONS-55, REQ-SEC-237; owed: BUILD |
| [0267](../decisions/0267-one-overview-shape.md) | - | in force | owed: DESKTOP |
| [0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md) | - | in force | REQ-LOGIN-106, REQ-LOGIN-107, REQ-LOGIN-108, REQ-LOGIN-109, REQ-LOGIN-110, REQ-LOGIN-111, REQ-LOGIN-112, REQ-LOGIN-113, REQ-LOGIN-114, REQ-LOGIN-140, REQ-VAULT-13, REQ-VAULT-14, REQ-VAULT-218, REQ-VAULT-219, REQ-VAULT-220, REQ-VAULT-221, REQ-VAULT-222, REQ-VAULT-223, REQ-VAULT-224, REQ-VAULT-225, REQ-VAULT-226, REQ-VAULT-227, REQ-VAULT-228, REQ-VAULT-230, REQ-VAULT-253; owed: IDENTITY |
| [0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md) | amended 2026-12-27 | in force | REQ-CI-607, REQ-LOGIN-1, REQ-LOGIN-2, REQ-LOGIN-3, REQ-LOGIN-5, REQ-LOGIN-6, REQ-LOGIN-7, REQ-LOGIN-8, REQ-LOGIN-9, REQ-LOGIN-12, REQ-LOGIN-13, REQ-LOGIN-14, REQ-LOGIN-15, REQ-LOGIN-16, REQ-LOGIN-21, REQ-LOGIN-22, REQ-LOGIN-23, REQ-LOGIN-24, REQ-LOGIN-25, REQ-LOGIN-27, REQ-LOGIN-28, REQ-LOGIN-29, REQ-LOGIN-30, REQ-LOGIN-31, REQ-LOGIN-32, REQ-LOGIN-34, REQ-LOGIN-35, REQ-LOGIN-39, REQ-LOGIN-46, REQ-LOGIN-90, REQ-LOGIN-130, REQ-LOGIN-136, REQ-LOGIN-137, REQ-PERM-47, REQ-PERM-132, REQ-VAULT-168, REQ-VAULT-171, REQ-VAULT-173, REQ-VAULT-174, REQ-VAULT-175, REQ-VAULT-176, REQ-VAULT-177, REQ-VAULT-178, REQ-VAULT-179, REQ-VAULT-182, REQ-VAULT-193, REQ-VAULT-194, REQ-VAULT-196, REQ-VAULT-197, REQ-VAULT-199, REQ-VAULT-200, REQ-VAULT-201, REQ-VAULT-202, REQ-VAULT-203, REQ-VAULT-209, REQ-VAULT-210, REQ-VAULT-211, REQ-VAULT-212, REQ-VAULT-213, REQ-VAULT-214, REQ-VAULT-216, REQ-VAULT-217, REQ-VAULT-272 |
| [0271](../decisions/0271-dns-s-wire-format-read-once.md) | - | in force | owed: NET, FORMAT |
| [0275](../decisions/0275-resources-every-change-a-typed-declaration.md) | amended by [0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md) | in force | REQ-PERM-1, REQ-RESOURCE-1, REQ-RESOURCE-2, REQ-RESOURCE-4, REQ-RESOURCE-5, REQ-RESOURCE-13, REQ-RESOURCE-14, REQ-RESOURCE-16, REQ-RESOURCE-36, REQ-RESOURCE-37, REQ-RESOURCE-39, REQ-RESOURCE-40, REQ-RESOURCE-41, REQ-BUILD-727, REQ-BUILD-728, REQ-BUILD-729; owed: MODULE, CONFIG, BUILD |
| [0277](../decisions/0277-the-project-s-own-tests-and-one-result-record.md) | amended by [0371](../decisions/0371-the-image-store.md) | in force | REQ-TESTIMAGE-6; owed: TEST, CONFIG |
| [0278](../decisions/0278-every-workload-observed-by-declaration.md) | - | in force | REQ-APPOBS-1, REQ-APPOBS-2, REQ-APPOBS-3, REQ-APPOBS-4, REQ-APPOBS-5, REQ-APPOBS-6, REQ-APPOBS-7, REQ-APPOBS-8, REQ-APPOBS-9, REQ-APPOBS-10, REQ-APPOBS-11 |
| [0279](../decisions/0279-the-rules-and-checks-of-the-test-strategy.md) | amended 2026-12-24 | in force | REQ-CI-24, REQ-CI-332, REQ-CI-347, REQ-CI-384, REQ-CI-386, REQ-CI-413, REQ-CI-414, REQ-CI-418, REQ-CI-459, REQ-CI-460, REQ-CI-461, REQ-CI-462, REQ-CI-463, REQ-CI-464, REQ-CI-465, REQ-CI-466, REQ-CI-467, REQ-CI-468, REQ-CI-469, REQ-CI-470, REQ-CI-471, REQ-CI-472, REQ-CI-479, REQ-CI-480, REQ-CI-481, REQ-CI-482, REQ-CI-483, REQ-CI-592, REQ-CI-608, REQ-CI-615, REQ-CI-616, REQ-CI-618, REQ-CI-625, REQ-CI-626, REQ-CI-630, REQ-CI-788, REQ-CI-797, REQ-CI-802, REQ-CI-803, REQ-SEC-1 |
| [0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md) | amended 2026-12-26 | in force | REQ-BUILD-717, REQ-CI-6097, REQ-PLANE-25, REQ-RISK-1; owed: CONFIG |
| [0283](../decisions/0283-atomos-setup-gives-back-its-boot-counting-try.md) | - | in force | REQ-BOOT-10, REQ-BOOT-16, REQ-BOOT-17, REQ-BOOT-18, REQ-BOOT-19, REQ-BOOT-26, REQ-BOOT-31, REQ-BOOT-32, REQ-BOOT-33, REQ-BOOT-37, REQ-BOOT-38, REQ-BOOT-39, REQ-BOOT-40, REQ-BOOT-41, REQ-BOOT-50, REQ-BOOT-51, REQ-BOOT-62, REQ-BOOT-63, REQ-BOOT-64, REQ-BOOT-66, REQ-BOOT-72, REQ-BOOT-81, REQ-BOOT-89, REQ-BOOT-90, REQ-BOOT-91, REQ-BOOT-92, REQ-BOOT-93, REQ-BOOT-95, REQ-BOOT-96, REQ-BOOT-99, REQ-BOOT-100, REQ-BOOT-101, REQ-BOOT-104, REQ-BOOT-105, REQ-BOOT-106, REQ-BOOT-107, REQ-BOOT-108, REQ-BOOT-109, REQ-BOOT-110, REQ-BOOT-111, REQ-BOOT-112, REQ-BOOT-113, REQ-BOOT-117, REQ-BOOT-118, REQ-BOOT-119, REQ-BOOT-120, REQ-BOOT-121, REQ-BOOT-122, REQ-BOOT-123, REQ-BOOT-137, REQ-BOOT-145, REQ-BOOT-157, REQ-SIGN-76, REQ-SIGN-77, REQ-SIGN-78, REQ-SIGN-79, REQ-SIGN-80, REQ-SIGN-81, REQ-SIGN-82, REQ-SIGN-83, REQ-SIGN-85, REQ-SIGN-87, REQ-SIGN-144, REQ-VAULT-92, REQ-VAULT-106, REQ-VAULT-115, REQ-VAULT-116, REQ-VAULT-117, REQ-VAULT-118, REQ-VAULT-121, REQ-VAULT-122, REQ-VAULT-123, REQ-VAULT-124, REQ-VAULT-270 |
| [0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md) | - | in force | owed: SCAN |
| [0302](../decisions/0302-what-a-machine-says-of-itself.md) | - | in force | REQ-OBSERVE-369, REQ-OBSERVE-371, REQ-STATUS-1, REQ-STATUS-2, REQ-STATUS-3, REQ-STATUS-4, REQ-STATUS-5, REQ-STATUS-6, REQ-STATUS-7, REQ-STATUS-8, REQ-STATUS-9, REQ-STATUS-11, REQ-STATUS-12, REQ-STATUS-13; owed: CLI |
| [0307](../decisions/0307-atomos-ledger-the-one-log-engine.md) | - | in force | REQ-MIGRATIONS-71, REQ-UPDATE-101, REQ-UPDATE-103 |
| [0308](../decisions/0308-the-hardware-s-parts-read-from-the-kernel.md) | - | in force | owed: IMAGE |
| [0310](../decisions/0310-new-hardware-at-a-locked-machine-gets-no-driver.md) | - | in force | REQ-PERIPHERAL-1, REQ-PERIPHERAL-2, REQ-PERIPHERAL-3, REQ-PERIPHERAL-4, REQ-PERIPHERAL-5, REQ-PERIPHERAL-6, REQ-PERIPHERAL-7, REQ-PERIPHERAL-11, REQ-PERIPHERAL-14, REQ-PERIPHERAL-15, REQ-PERIPHERAL-16, REQ-PERIPHERAL-17, REQ-PERIPHERAL-18, REQ-PERIPHERAL-19, REQ-PERIPHERAL-20, REQ-PERIPHERAL-21, REQ-PERIPHERAL-132 |
| [0313](../decisions/0313-unbound-s-control-spoken-by-atomos-s-own-client.md) | - | in force | REQ-UNBOUND-1, REQ-UNBOUND-2, REQ-UNBOUND-3, REQ-UNBOUND-4, REQ-UNBOUND-5 |
| [0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md) | amended 2026-12-25 | in force | REQ-DIAGRAM-17, REQ-DIAGRAM-18, REQ-DIAGRAM-19, REQ-DIAGRAM-20, REQ-DIAGRAM-21, REQ-DIAGRAM-22, REQ-DIAGRAM-23, REQ-DIAGRAM-24, REQ-DIAGRAM-25, REQ-DIAGRAM-26, REQ-DIAGRAM-27, REQ-DIAGRAM-28, REQ-DIAGRAM-29, REQ-DIAGRAM-30, REQ-DIAGRAM-31, REQ-DOCUMENT-1, REQ-DOCUMENT-3, REQ-DOCUMENT-8, REQ-DOCUMENT-9, REQ-DOCUMENT-10, REQ-DOCUMENT-22, REQ-DOCUMENT-23; owed: RELEASE |
| [0318](../decisions/0318-one-build-for-every-image.md) | - | in force | REQ-BUILD-1, REQ-BUILD-2, REQ-BUILD-3, REQ-BUILD-4, REQ-BUILD-5, REQ-BUILD-15, REQ-BUILD-694 |
| [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md) | amended by [0386](../decisions/0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md) | in force | REQ-NAMESPACE-1, REQ-NAMESPACE-2, REQ-NAMESPACE-3, REQ-NAMESPACE-4, REQ-NAMESPACE-5, REQ-NAMESPACE-6, REQ-NAMESPACE-11, REQ-NAMESPACE-12, REQ-NAMESPACE-15, REQ-KUBERNETES-7 |
| [0320](../decisions/0320-the-schema-registry-described-beside-the-reader-s-types.md) | - | in force | REQ-CI-58, REQ-CI-62 |
| [0322](../decisions/0322-cbor-read-and-written-once.md) | - | in force | REQ-ACME-16, REQ-CBOR-1, REQ-CBOR-2, REQ-CBOR-3, REQ-CBOR-4, REQ-CBOR-5, REQ-CBOR-6, REQ-CBOR-7, REQ-CBOR-8, REQ-CBOR-9, REQ-CBOR-10 |
| [0326](../decisions/0326-a-project-s-build-time-commands.md) | amended 2026-12-26 | in force | REQ-ECOSYSTEM-1, REQ-ECOSYSTEM-3, REQ-ECOSYSTEM-4, REQ-ECOSYSTEM-6, REQ-ECOSYSTEM-7, REQ-ECOSYSTEM-8; owed: BUILD |
| [0334](../decisions/0334-the-document-store.md) | - | in force | REQ-DOC-1, REQ-DOC-2, REQ-DOC-3, REQ-DOC-4, REQ-DOC-5, REQ-DOC-6, REQ-DOC-7, REQ-DOC-8, REQ-DOC-9, REQ-DOC-10, REQ-DOC-11, REQ-DOC-12, REQ-DOC-13; owed: DESKTOP |
| [0335](../decisions/0335-every-app-s-long-work-runs-in-one-operations-service-of-the-person-s.md) | - | in force | REQ-OPS-1, REQ-OPS-2, REQ-OPS-3, REQ-OPS-4, REQ-OPS-5, REQ-OPS-6, REQ-OPS-7, REQ-OPS-8, REQ-OPS-9, REQ-OPS-10, REQ-OPS-11, REQ-OPS-12, REQ-OPS-13, REQ-OPS-14, REQ-OPS-15, REQ-OPS-16, REQ-OPS-17; owed: DESKTOP |
| [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md) | - | in force | REQ-KMS-6, REQ-KMS-7, REQ-KMS-8, REQ-KMS-9, REQ-KMS-10, REQ-FORMAT-252, REQ-FORMAT-253 |
| [0385](../decisions/0385-atomos-acme-the-acme-protocol-for-both-ends.md) | - | in force | REQ-ACME-1, REQ-ACME-2, REQ-ACME-3, REQ-ACME-4, REQ-ACME-5, REQ-ACME-6, REQ-ACME-7, REQ-ACME-8, REQ-ACME-9, REQ-ACME-10, REQ-ACME-11, REQ-ACME-12, REQ-ACME-13, REQ-ACME-14, REQ-ACME-15, REQ-ACME-16, REQ-ACME-17, REQ-ACME-18, REQ-ACME-19, REQ-ACME-20 |
| [0339](../decisions/0339-the-rar-reader-adopted-from-rar-reader.md) | - | in force | owed: FORMAT, DEP |
| [0341](../decisions/0341-every-set-of-monitors-remembered.md) | - | in force | REQ-DISPLAY-1, REQ-DISPLAY-2, REQ-DISPLAY-3, REQ-DISPLAY-4, REQ-DISPLAY-5, REQ-DISPLAY-6, REQ-DISPLAY-7, REQ-DISPLAY-8, REQ-DISPLAY-9, REQ-DISPLAY-10, REQ-DISPLAY-11, REQ-DISPLAY-12; owed: DESKTOP |
| [0358](../decisions/0358-what-stops-a-landing.md) | - | in force | REQ-CI-778, REQ-CI-779, REQ-CI-780, REQ-CI-781 |
| [0360](../decisions/0360-generic-netlink-ethtool-nl80211-and-nf-tables-read-by-atomos-netlink.md) | - | in force | REQ-NETLINK-20, REQ-NETLINK-21, REQ-NETLINK-22, REQ-NETLINK-23, REQ-NETLINK-24, REQ-NETLINK-25, REQ-NETLINK-26, REQ-NETLINK-27, REQ-NETLINK-28, REQ-SYSCALL-104 |
| [0369](../decisions/0369-the-exchange-rates-fetched-by-one-service-and-answered-without-network.md) | - | in force | REQ-RATES-1, REQ-RATES-2, REQ-RATES-3, REQ-RATES-4, REQ-RATES-5, REQ-RATES-6, REQ-RATES-7, REQ-RATES-8, REQ-RATES-9, REQ-RATES-10, REQ-RATES-11, REQ-RATES-12, REQ-RATES-13, REQ-RATES-14 |
| [0371](../decisions/0371-the-image-store.md) | - | in force | REQ-SIGN-41, REQ-SIGN-43, REQ-SIGN-44; owed: CONTAINER, CLUSTER, FLEET, SCAN, TEST |
| [0386](../decisions/0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md) | - | in force | REQ-DEVICEPLUGIN-1, REQ-DEVICEPLUGIN-2, REQ-DEVICEPLUGIN-3, REQ-DEVICEPLUGIN-4, REQ-NAMESPACE-15 |
| [0389](../decisions/0389-one-client-of-kubernetes-api.md) | - | in force | REQ-KUBERNETES-1, REQ-KUBERNETES-2, REQ-KUBERNETES-3, REQ-KUBERNETES-4, REQ-KUBERNETES-6, REQ-KUBERNETES-7 |
| [0376](../decisions/0376-high-availability-in-the-application-one-replication-path-per-data-class.md) | amended 2026-12-26 | in force | owed: CLUSTER, STORAGE, BACKUP |
| [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md) | amended 2026-12-26 | in force | owed: VM, CLUSTER, IDENTITY |
| [0378](../decisions/0378-a-workload-keeps-durable-state-only-in-a-platform-service-or-an-acknowledged-volume.md) | amended 2026-12-26 | in force | owed: CLUSTER, CONFIG, STORAGE |
| [0388](../decisions/0388-atomos-identity-s-directory-model.md) | - | in force | REQ-BUILD-716, REQ-IDENTITY-312, REQ-IDENTITY-313, REQ-IDENTITY-314, REQ-IDENTITY-315, REQ-IDENTITY-316, REQ-IDENTITY-317, REQ-IDENTITY-318, REQ-IDENTITY-319, REQ-IDENTITY-320, REQ-IDENTITY-321 |
| [0392](../decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md) | - | in force | REQ-VAULT-336, REQ-VAULT-339 |

## Settled questions

| Source | Newest amendment | Status | Yields |
| --- | --- | --- | --- |
| Q-001 | - | in force | none: a convention of the repository's language, how the project writes |
| Q-002 | - | in force | none: the naming and language of the project's documents |
| Q-003 | - | in force | REQ-CI-428, REQ-CI-432; owed: TEST |
| Q-004 | amended by [0125](../decisions/0125-atomos-syscall.md) | in force | REQ-BOOT-148, REQ-CI-523, REQ-CI-524; owed: SYSCALL |
| Q-005 | amended by [0200](../decisions/0200-the-ci-in-rust.md) | in force in part; superseded in part by [0200](../decisions/0200-the-ci-in-rust.md) | REQ-CI-341, REQ-CI-342 |
| Q-006 | - | in force | none: carried by 0005 |
| Q-007 | - | superseded by [0008](../decisions/0008-link-libzstd.md) | none: carried by 0008 |
| Q-008 | - | in force | owed: DEP |
| Q-009 | - | in force | owed: CONFIG |
| Q-010 | - | in force | owed: CONFIG, MODULE |
| Q-011 | - | in force | REQ-LOGIN-88, REQ-LOGIN-89; owed: CONFIG |
| Q-012 | amended by Q-375 | in force | owed: BUILD |
| Q-013 | - | in force | owed: CONFIG |
| Q-014 | amended by Q-405 | in force in part; superseded in part by Q-350, Q-405 | REQ-BOOT-129, REQ-VAULT-90 |
| Q-015 | amended by Q-182 | in force | REQ-VAULT-78 |
| Q-016 | - | superseded by Q-404 | none: every area it names records why it yields none there |
| Q-017 | - | in force | owed: NET, CONFIG |
| Q-018 | amended 2026-12-20 | superseded by Q-336 | REQ-FIREWALL-42; owed: NET, CONFIG |
| Q-019 | - | in force | REQ-VAULT-66; owed: NET |
| Q-020 | - | in force | REQ-CI-371, REQ-CI-380; owed: TEST |
| Q-021 | - | in force | owed: TEST, IMAGE |
| Q-022 | - | in force | REQ-CI-489; owed: TEST |
| Q-023 | - | in force | REQ-PERM-50; owed: IMAGE, BUILD |
| Q-024 | - | in force | owed: IMAGE |
| Q-025 | - | in force | owed: IMAGE, BUILD |
| Q-026 | - | in force | owed: TEST |
| Q-027 | - | in force | REQ-BOOT-152, REQ-CI-523, REQ-CI-526, REQ-CI-571; owed: SYSCALL |
| Q-028 | - | in force | owed: BUILD, IMAGE |
| Q-029 | - | in force | owed: IMAGE |
| Q-030 | amended 2026-12-20 | in force in part; superseded in part by Q-314 | REQ-PERM-53; owed: SEC |
| Q-031 | - | superseded by Q-372, Q-375 | owed: BUILD, DEP |
| Q-032 | - | in force | none: carried by 0010 |
| Q-033 | - | superseded by Q-455 | owed: BUILD |
| Q-035 | - | in force | owed: NET, CONFIG |
| Q-040 | - | in force | owed: BUILD |
| Q-044 | - | in force | owed: BUILD, MODULE |
| Q-045 | - | in force | owed: MODULE, TEST |
| Q-046 | - | in force | owed: NET, CONFIG |
| Q-047 | - | in force | REQ-VAULT-17, REQ-VAULT-129; owed: NET, CONFIG |
| Q-041 | amended 2026-12-20 | in force in part; superseded in part by Q-519 | REQ-BOOT-6; owed: IMAGE, PERIPHERAL |
| Q-042 | - | in force | owed: BUILD, CLI |
| Q-043 | - | in force | owed: TEST, MODULE |
| Q-036 | - | in force | REQ-FIREWALL-26, REQ-FIREWALL-27; owed: CONFIG |
| Q-037 | - | in force | REQ-FIREWALL-19; owed: TEST |
| Q-034 | amended by Q-404 | in force | owed: INSTALL, NET, VM |
| Q-038 | - | in force | REQ-VAULT-17, REQ-VAULT-129; owed: NET, CONFIG |
| Q-039 | - | in force | REQ-LOGIN-101, REQ-LOGIN-102, REQ-VAULT-62, REQ-VAULT-73, REQ-VAULT-80, REQ-VAULT-250, REQ-VAULT-251, REQ-VAULT-253, REQ-VAULT-281; owed: BUILD |
| Q-048 | - | in force | REQ-VAULT-250, REQ-VAULT-251, REQ-VAULT-261, REQ-VAULT-262; owed: BUILD |
| Q-049 | - | superseded by Q-404 | REQ-LOGIN-104, REQ-VAULT-281 |
| Q-050 | - | in force | REQ-VAULT-251; owed: CLI |
| Q-051 | - | in force | owed: BUILD |
| Q-052 | amended 2026-12-20 | superseded by [0121](../decisions/0121-the-network-manager-speaks-route-netlink-itself.md) | owed: NET, INSTALL |
| Q-053 | amended 2026-12-14 | in force in part; superseded in part by M5.4 | owed: NET |
| Q-054 | amended by [0156](../decisions/0156-simplification-audit-first-measured-cuts.md) | in force in part; superseded in part by Q-122, [0156](../decisions/0156-simplification-audit-first-measured-cuts.md) | owed: CONFIG, INSTALL |
| Q-055 | amended 2026-12-20 | in force in part; superseded in part by [0105](../decisions/0105-the-message-catalogues-are-ours.md) | REQ-IMAGE-352; owed: IMAGE, BUILD |
| Q-056 | - | in force | owed: TEST |
| Q-057 | - | in force | REQ-SEC-16; owed: IMAGE |
| Q-058 | - | in force | REQ-PERM-11; owed: CONFIG |
| Q-059 | - | in force | owed: TEST, CONFIG, INSTALL |
| Q-060 | - | in force | owed: NET, CONFIG, INSTALL |
| Q-062 | - | in force | owed: CONFIG, BUILD |
| Q-063 | amended 2026-12-20 | in force in part; superseded in part by Q-519 | REQ-BOOT-135; owed: STORAGE, IMAGE, PERIPHERAL |
| Q-064 | amended 2026-12-20 | in force | REQ-BOOT-7, REQ-BOOT-37, REQ-SIGN-38; owed: PERIPHERAL, SEC |
| Q-065 | - | in force in part; superseded in part by Q-072 | owed: PERIPHERAL, IMAGE |
| Q-066 | - | in force | owed: DESKTOP, IMAGE |
| Q-067 | - | in force | owed: NET, CONFIG |
| Q-068 | amended by Q-521 | in force in part; superseded in part by Q-521 | REQ-BOOT-20, REQ-BOOT-21; owed: IMAGE, PERIPHERAL |
| Q-069 | - | in force in part; superseded in part by Q-270 | none: carried by 0017 |
| Q-070 | amended 2026-12-14 | in force | owed: IMAGE, VM, STORAGE, INSTALL |
| Q-071 | - | in force | REQ-BOOT-135; owed: VM, CLI |
| Q-072 | - | in force | owed: PERIPHERAL, IMAGE |
| Q-073 | amended by [0126](../decisions/0126-atomos-yaml.md) | in force | owed: CONFIG |
| Q-074 | - | in force | owed: PERIPHERAL, SEC |
| Q-075 | amended 2026-12-20 | in force in part; superseded in part by Q-097, Q-427 | owed: VM, IMAGE, STORAGE |
| Q-076 | - | in force | owed: BUILD |
| Q-077 | - | in force | owed: BUILD |
| Q-078 | - | in force | owed: BUILD |
| Q-079 | - | in force | owed: BUILD |
| Q-080 | - | in force | owed: BUILD |
| Q-081 | - | in force | owed: TEST |
| Q-082 | - | in force | REQ-SIGN-1, REQ-SIGN-6, REQ-CI-65; owed: BUILD |
| Q-061 | amended 2026-12-20 | in force in part; superseded in part by [0054](../decisions/0054-zfs-the-one-filesystem.md), Q-404 | REQ-BOOT-154; owed: STORAGE |
| Q-107 | - | in force | owed: BUILD |
| Q-108 | - | in force | none: carried by 0018 |
| Q-096 | amended 2026-12-20 | superseded by Q-466 | owed: CONFIG, PERIPHERAL, NET |
| Q-104 | - | in force | none: process (not reported upstream); the engine carried by 0030 |
| Q-105 | - | in force | owed: CONFIG, MODULE |
| Q-097 | - | superseded by Q-138, Q-403 | owed: IMAGE |
| Q-103 | - | in force | owed: BUILD |
| Q-099 | - | in force | owed: BUILD, SEC, CONFIG |
| Q-095 | amended 2026-12-16 | in force in part; superseded in part by M1.8 | REQ-FIREWALL-49, REQ-FIREWALL-64; owed: CONFIG |
| Q-100 | - | in force | REQ-VAULT-30, REQ-VAULT-31, REQ-VAULT-32 |
| Q-098 | amended 2026-12-20 | in force | none: carried by 0020 |
| Q-101 | - | in force | none: carried by 0021 |
| Q-102 | - | in force | REQ-BOOT-149, REQ-CI-428; owed: TEST |
| Q-106 | - | in force | REQ-ENGINE-6 |
| Q-083 | - | in force | REQ-SIGN-8, REQ-SIGN-10, REQ-SIGN-11, REQ-SIGN-12 |
| Q-084 | - | in force | REQ-SIGN-27, REQ-SIGN-28 |
| Q-085 | amended 2026-12-20 | in force in part; superseded in part by [0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md), Q-324, Q-427 | REQ-PERM-63; owed: IMAGE, INSTALL, VM |
| Q-086 | - | in force | owed: CONFIG, BUILD |
| Q-087 | - | in force | REQ-LOGIN-99, REQ-SEC-15; owed: CRYPTO |
| Q-088 | - | in force | owed: CONFIG, MODULE |
| Q-089 | - | in force | REQ-FIREWALL-65; owed: CONFIG |
| Q-090 | - | in force | REQ-PERM-2, REQ-PERM-3; owed: BUILD, CONFIG |
| Q-091 | - | in force | owed: SEC |
| Q-092 | amended 2026-12-20 | superseded by Q-314 | owed: SEC |
| Q-093 | amended by Q-404 | in force | owed: STORAGE, CONFIG |
| Q-094 | - | in force | REQ-BOOT-29, REQ-BOOT-30, REQ-BOOT-62, REQ-SIGN-28, REQ-TESTIMAGE-2 |
| Q-109 | - | in force | REQ-LOGIN-133, REQ-PERM-19; owed: MODULE, SEC |
| Q-110 | - | in force | none: carried by 0027 |
| Q-111 | - | superseded by [0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md) | owed: INSTALL, CLI |
| Q-112 | - | in force | REQ-FIREWALL-58; owed: NET |
| Q-113 | - | in force | REQ-LOGIN-134, REQ-PERM-18; owed: MODULE, SEC |
| Q-114 | amended 2026-12-20 | in force in part; superseded in part by [0054](../decisions/0054-zfs-the-one-filesystem.md), Q-370 | REQ-VAULT-58; owed: STORAGE, VM, CONFIG |
| Q-115 | - | in force | REQ-BOOT-127, REQ-BOOT-129, REQ-PERM-83, REQ-VAULT-41, REQ-VAULT-66, REQ-VAULT-67, REQ-VAULT-68, REQ-VAULT-77, REQ-VAULT-81, REQ-VAULT-82, REQ-VAULT-87, REQ-VAULT-91, REQ-VAULT-128 |
| Q-116 | - | in force | owed: NET |
| Q-117 | - | in force | owed: BUILD |
| Q-118 | - | superseded by Q-370 | owed: STORAGE, VM, FORMAT |
| Q-119 | amended 2026-12-20 | in force | REQ-CONFIG-709; owed: NET, INSTALL |
| Q-120 | amended 2026-12-20 | in force in part; superseded in part by [0041](../decisions/0041-libdbus.md), Q-405 | REQ-VAULT-135; owed: BUS, VM |
| Q-121 | - | in force | owed: NET |
| Q-122 | - | in force | REQ-VAULT-33, REQ-VAULT-248; owed: CONFIG, BUILD |
| Q-123 | - | superseded by Q-405 | REQ-VAULT-87, REQ-VAULT-88, REQ-VAULT-89, REQ-VAULT-263; owed: CONFIG, VM |
| Q-124 | amended 2026-12-16 | in force in part; superseded in part by M5.64 | REQ-FIREWALL-49, REQ-FIREWALL-66; owed: NET |
| Q-125 | - | in force | REQ-PERM-9; owed: CONFIG |
| Q-126 | - | in force | none: carried by 0021, 0030 |
| Q-127 | - | in force | none: carried by 0030 |
| Q-128 | amended 2026-12-14 | in force | REQ-BOOT-73, REQ-LOGIN-101, REQ-LOGIN-102, REQ-LOGIN-103, REQ-VAULT-51, REQ-VAULT-52, REQ-VAULT-55, REQ-VAULT-59, REQ-VAULT-73, REQ-VAULT-253; owed: STORAGE |
| Q-129 | - | in force | none: carried by 0021 |
| Q-130 | - | in force | REQ-BOOT-73, REQ-BOOT-74, REQ-BOOT-76; owed: INSTALL |
| Q-131 | - | in force | REQ-VAULT-75, REQ-VAULT-273; owed: STORAGE |
| Q-132 | amended 2026-12-20 | in force in part; superseded in part by Q-336, Q-487 | REQ-FIREWALL-36, REQ-FIREWALL-42, REQ-VAULT-73, REQ-VAULT-244, REQ-VAULT-245, REQ-VAULT-264; owed: NET, CONFIG |
| Q-133 | amended 2026-12-16 | superseded by M5.3, M18.13 | owed: IDENTITY, NET |
| Q-134 | amended 2026-12-16 | in force in part; superseded in part by Q-180, Q-181, Q-201, M18.13 | REQ-VAULT-139, REQ-VAULT-265; owed: IDENTITY |
| Q-135 | amended 2026-12-20 | in force | REQ-TESTIMAGE-4; owed: NET, CONFIG |
| Q-136 | amended 2026-12-20 | in force | owed: OBSERVE, STORAGE |
| Q-137 | - | in force in part; superseded in part by Q-323 | REQ-BOOT-151, REQ-SIGN-49, REQ-SIGN-54, REQ-SIGN-56, REQ-SIGN-58, REQ-SIGN-66 |
| Q-138 | - | superseded by Q-403 | REQ-UPDATE-119; owed: IMAGE |
| Q-139 | - | in force | owed: INSTALL |
| Q-140 | - | superseded by Q-166, Q-167, Q-206 | owed: MODULE, BUILD |
| Q-141 | amended 2026-12-16 | superseded by Q-362, Q-429 | owed: DATABASE, MODULE |
| Q-142 | amended by [0371](../decisions/0371-the-image-store.md) | superseded by Q-314, Q-401 | owed: CONTAINER, IMAGE |
| Q-143 | - | superseded by Q-173 | REQ-PERM-145, REQ-VAULT-76; owed: BUS |
| Q-144 | - | in force | owed: TEST |
| Q-145 | - | in force | REQ-LOGIN-141; owed: OBSERVE, IMAGE |
| Q-146 | - | in force | REQ-BOOT-125; owed: TEST, CLI |
| Q-147 | - | in force | owed: TEST, CONFIG |
| Q-148 | - | in force | owed: TEST |
| Q-149 | - | in force | REQ-BOOT-77; owed: TEST |
| Q-150 | - | in force | REQ-TESTIMAGE-4; owed: NET, CRYPTO |
| Q-151 | amended 2026-12-14 | in force in part; superseded in part by M5.4 | REQ-TESTIMAGE-4; owed: NET |
| Q-152 | - | in force | none: carried by 0041 |
| Q-153 | - | in force | owed: MODULE |
| Q-154 | - | in force | REQ-PERM-56; owed: MODULE, PERIPHERAL |
| Q-155 | - | superseded by Q-233 | REQ-FIREWALL-25 |
| Q-156 | amended 2026-12-16 | in force | REQ-FIREWALL-53, REQ-FIREWALL-67 |
| Q-157 | - | in force | REQ-PPPOE-6, REQ-PPPOE-9, REQ-PPPOE-10, REQ-PPPOE-11; owed: TEST |
| Q-158 | - | in force | owed: NET, CONFIG |
| Q-159 | - | in force | owed: TEST, NET |
| Q-160 | - | in force | owed: NET |
| Q-161 | amended 2026-12-16 | superseded by M5.3 | REQ-FIREWALL-167; owed: NET, CLUSTER |
| Q-162 | - | in force | REQ-VAULT-139, REQ-VAULT-143, REQ-VAULT-144, REQ-VAULT-145, REQ-VAULT-337, REQ-VAULT-338; owed: IDENTITY |
| Q-163 | - | in force | REQ-SIGN-61; owed: CRYPTO |
| Q-164 | - | superseded by Q-405 | REQ-SIGN-48 |
| Q-165 | - | in force | owed: BUS, IMAGE |
| Q-166 | amended 2026-12-20 | superseded by Q-314 | owed: MODULE |
| Q-167 | amended 2026-12-20 | superseded by Q-314 | owed: MODULE, BUILD |
| Q-168 | amended 2026-12-20 | superseded by Q-314 | REQ-SIGN-139; owed: DEP |
| Q-169 | - | in force | REQ-TESTIMAGE-4; owed: TEST, IDENTITY |
| Q-170 | - | in force | REQ-TESTIMAGE-6, REQ-VAULT-238; owed: TEST |
| Q-171 | amended 2026-12-16 | superseded by M5.29 | owed: DATABASE |
| Q-172 | amended 2026-12-16 | superseded by M5.9 | owed: DATABASE |
| Q-173 | - | in force | REQ-PERM-145 |
| Q-174 | - | in force | none: void, the socket interface is withdrawn |
| Q-175 | amended 2026-12-20 | superseded by Q-314 | REQ-PERM-147; owed: CONTAINER |
| Q-176 | amended 2026-12-20 | superseded by Q-314 | REQ-FIREWALL-163; owed: CONTAINER |
| Q-177 | amended 2026-12-20 | superseded by Q-314 | owed: CONTAINER |
| Q-178 | amended 2026-12-23 | in force in part; superseded in part by Q-364 | REQ-LOGIN-88, REQ-LOGIN-89, REQ-LOGIN-90, REQ-LOGIN-91, REQ-LOGIN-93, REQ-LOGIN-94, REQ-LOGIN-95, REQ-LOGIN-96, REQ-LOGIN-142; owed: SEC |
| Q-179 | - | in force | REQ-PERM-6, REQ-PERM-12, REQ-PERM-13; owed: CONFIG |
| Q-180 | amended 2026-12-16 | in force in part; superseded in part by M5.3 | owed: IDENTITY |
| Q-181 | - | in force | REQ-VAULT-152; owed: IDENTITY |
| Q-182 | - | in force | REQ-VAULT-76, REQ-VAULT-78 |
| Q-183 | - | in force | REQ-FIREWALL-166; owed: NET |
| Q-184 | - | in force | REQ-BOOT-123, REQ-BOOT-125, REQ-TESTIMAGE-1, REQ-TESTIMAGE-2, REQ-TESTIMAGE-3; owed: TEST |
| Q-185 | - | in force | REQ-TESTIMAGE-1; owed: TEST, CLI |
| Q-186 | - | in force | owed: TEST |
| Q-187 | - | in force | owed: TEST |
| Q-188 | - | in force | REQ-CI-395, REQ-CI-396, REQ-CI-401, REQ-CI-490, REQ-CI-491, REQ-CI-494; owed: TEST |
| Q-189 | - | in force | REQ-CI-444, REQ-CI-518 |
| Q-190 | - | in force | owed: NET, CRYPTO |
| Q-191 | amended 2026-12-14 | in force in part; superseded in part by M5.4 | owed: NET |
| Q-192 | amended 2026-12-21 | superseded by Q-192, as amended 2026-12-21 | owed: DEP, BUS |
| Q-193 | - | in force | REQ-PERM-54; owed: MODULE, PERIPHERAL |
| Q-194 | - | in force | owed: MODULE |
| Q-195 | - | superseded by Q-233 | REQ-FIREWALL-25 |
| Q-196 | - | in force | REQ-FIREWALL-53, REQ-FIREWALL-55 |
| Q-197 | - | in force | owed: NET, CONFIG |
| Q-198 | - | in force | owed: TEST, CLI |
| Q-199 | amended by Q-492 | in force | REQ-FIREWALL-3, REQ-FIREWALL-69; owed: NET |
| Q-200 | - | in force | owed: IDENTITY, NET |
| Q-201 | amended 2026-12-16 | in force in part; superseded in part by M18.13 | REQ-VAULT-139, REQ-VAULT-143, REQ-VAULT-148; owed: IDENTITY |
| Q-202 | amended 2026-12-16 | in force in part; superseded in part by M5.3 | REQ-VAULT-140; owed: IDENTITY, CRYPTO |
| Q-203 | - | in force | owed: DEP, CRYPTO |
| Q-204 | - | in force | owed: CRYPTO, DEP |
| Q-205 | amended by Q-238 | in force | owed: DEP |
| Q-206 | amended 2026-12-20 | superseded by Q-314 | REQ-SIGN-139; owed: MODULE |
| Q-207 | - | in force | none: void, Deno struck (Q-206) |
| Q-208 | - | in force | owed: MODULE, NET |
| Q-209 | - | in force | owed: MODULE, BUILD |
| Q-210 | - | in force | owed: MODULE, BUILD |
| Q-211 | - | in force | owed: MODULE, BUILD |
| Q-212 | amended 2026-12-20 | superseded by Q-314 | REQ-SIGN-140; owed: BUILD |
| Q-213 | amended by Q-455 | in force in part; superseded in part by Q-455 | owed: BUILD |
| Q-214 | amended 2026-12-16 | superseded by M5.29 | owed: DATABASE |
| Q-215 | - | in force | REQ-PERM-147; owed: CONTAINER, DATABASE |
| Q-216 | amended 2026-12-16 | superseded by M5.29 | owed: DATABASE |
| Q-217 | amended 2026-12-20 | superseded by Q-314 | owed: CONFIG, MODULE |
| Q-218 | amended 2026-12-20 | superseded by Q-314 | owed: CONTAINER, SEC |
| Q-219 | - | in force | REQ-FIREWALL-163; owed: CONTAINER, NET |
| Q-220 | - | in force | REQ-LOGIN-129, REQ-PERM-16; owed: CONFIG |
| Q-221 | - | in force | none: carried by 0028 |
| Q-222 | - | in force | owed: CLI, CONFIG |
| Q-223 | amended by [0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md) | in force in part; superseded in part by [0060](../decisions/0060-the-administrators-keys.md), [0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md) | REQ-VAULT-195, REQ-VAULT-196; owed: CLI |
| Q-224 | amended 2026-12-20 | in force in part; superseded in part by Q-350, [0057](../decisions/0057-the-administrators-trust-model.md) | REQ-VAULT-239, REQ-VAULT-242, REQ-VAULT-244, REQ-VAULT-264; owed: CLI |
| Q-225 | amended by [0154](../decisions/0154-one-taxonomy-of-findings.md) | in force | owed: CONFIG, CLI |
| Q-226 | - | in force | REQ-LOGIN-133, REQ-LOGIN-134, REQ-PERM-19; owed: MODULE, SEC |
| Q-227 | - | in force | none: process, how decision records are kept |
| Q-228 | - | in force | none: repository layout, nothing to build |
| Q-229 | amended 2026-12-22 | in force | REQ-BOOT-36, REQ-LOGIN-132; owed: MODULE, DESKTOP |
| Q-230 | - | in force | REQ-CI-48, REQ-CI-556, REQ-CI-557, REQ-TESTIMAGE-2; owed: MODULE |
| Q-231 | - | in force | owed: MODULE |
| Q-232 | amended 2026-12-20 | superseded by Q-314 | REQ-PERM-146; owed: MODULE |
| Q-233 | - | in force | REQ-FIREWALL-24, REQ-FIREWALL-25 |
| Q-234 | amended 2026-12-14 | in force | owed: NET |
| Q-235 | - | in force | REQ-CI-518 |
| Q-236 | amended by [0082](../decisions/0082-no-compatibility-before-1-0.md) | in force | REQ-CRYPTO-3, REQ-VAULT-19, REQ-VAULT-35, REQ-VAULT-36; owed: CRYPTO |
| Q-237 | - | in force | owed: CRYPTO, DEP |
| Q-238 | amended 2026-12-16 | in force | REQ-BOOT-147; owed: OBSERVE, DEP |
| Q-239 | - | in force | owed: TEST, CLI |
| Q-240 | - | in force | owed: STORAGE |
| Q-241 | - | in force | REQ-PERM-55; owed: PERIPHERAL |
| Q-242 | - | in force | owed: NET |
| Q-243 | - | in force | owed: NET, CRYPTO |
| Q-244 | - | in force | owed: BUILD, NET, CRYPTO |
| Q-245 | - | in force | REQ-VAULT-22, REQ-VAULT-28; owed: CRYPTO |
| Q-246 | - | in force | owed: IDENTITY |
| Q-247 | amended 2026-12-16 | in force in part; superseded in part by M5.3 | owed: IDENTITY, CONFIG |
| Q-248 | amended 2026-12-16 | superseded by M5.3 | owed: IDENTITY, OBSERVE |
| Q-249 | - | in force | REQ-TEST-849; owed: TEST, CRYPTO |
| Q-250 | amended 2026-12-23 | in force in part; superseded in part by Q-364 | REQ-LOGIN-91, REQ-LOGIN-100, REQ-LOGIN-142; owed: CONFIG |
| Q-251 | - | in force | REQ-TESTIMAGE-5; owed: TEST, NET |
| Q-252 | amended 2026-12-20 | superseded by Q-314 | owed: BUILD, SEC |
| Q-253 | amended 2026-12-20 | superseded by Q-314 | owed: CONFIG, MODULE |
| Q-254 | amended 2026-12-20 | in force | owed: TEST, CONFIG |
| Q-255 | - | in force | REQ-FIREWALL-3, REQ-FIREWALL-11, REQ-FIREWALL-12; owed: NET |
| Q-256 | - | in force | owed: TEST, CONFIG |
| Q-257 | amended 2026-12-16 | superseded by M5.9 | owed: DATABASE |
| Q-258 | amended 2026-12-16 | superseded by M5.9 | owed: DATABASE, CONFIG |
| Q-259 | - | in force | REQ-PERM-147; owed: CONTAINER |
| Q-260 | - | in force | owed: CONTAINER, BUILD |
| Q-261 | amended 2026-12-20 | superseded by Q-314 | owed: CONTAINER, SEC |
| Q-262 | - | in force | REQ-PERM-148; owed: CONTAINER, DATABASE |
| Q-263 | - | in force | REQ-VAULT-149, REQ-VAULT-339; owed: NET, CRYPTO |
| Q-264 | amended 2026-12-16 | superseded by M5.29 | owed: DATABASE, IDENTITY, CRYPTO |
| Q-265 | - | in force | owed: TEST, STORAGE |
| Q-266 | amended 2026-12-20 | in force | REQ-TESTIMAGE-2; owed: TEST |
| Q-267 | amended 2026-12-23 | in force | REQ-BOOT-37, REQ-BOOT-58; owed: SEC |
| Q-268 | - | in force | owed: NET, CONFIG |
| Q-269 | - | in force | REQ-CI-392, REQ-CI-629, REQ-CI-780; owed: TEST |
| Q-270 | - | in force | owed: CONFIG, DOCS |
| Q-271 | - | in force | owed: CONFIG, CLI |
| Q-272 | - | in force | REQ-FIREWALL-63, REQ-FIREWALL-92; owed: NET, CLUSTER |
| Q-273 | - | in force in part; superseded in part by Q-380 | REQ-BOOT-78; owed: NET, CONFIG |
| Q-274 | - | in force | REQ-FIREWALL-3; owed: NET, CLUSTER |
| Q-275 | - | in force | owed: NET, CONFIG |
| Q-276 | amended 2026-12-16 | in force | none: moot since Q-314 removed the component it names |
| Q-277 | amended by Q-372 | in force | owed: BUILD |
| Q-278 | - | in force | owed: CONFIG, NET, CLI |
| Q-279 | - | in force | none: moot, apps are dropped |
| Q-280 | - | in force | none: moot, apps are dropped |
| Q-281 | - | in force | none: moot, apps are dropped |
| Q-282 | - | in force | none: moot, apps are dropped |
| Q-283 | - | in force | REQ-SIGN-22, REQ-SIGN-34; owed: BUILD |
| Q-284 | - | superseded by Q-400 | REQ-SIGN-141; owed: BUILD |
| Q-285 | - | in force | none: deferred to the builder's re-check, no requirement stated |
| Q-286 | - | in force | REQ-CI-392, REQ-CI-629, REQ-CI-777, REQ-CI-780; owed: TEST |
| Q-287 | - | in force | REQ-VAULT-274; owed: STORAGE, OBSERVE |
| Q-288 | - | in force | REQ-CI-490; owed: TEST |
| Q-289 | amended by Q-505 | in force | REQ-UPDATE-147; owed: IMAGE, INSTALL |
| Q-290 | - | superseded by Q-370 | owed: STORAGE, INSTALL |
| Q-291 | - | in force | none: left to the builder, no requirement stated |
| Q-292 | - | in force | none: left to the builder, no requirement stated |
| Q-293 | - | in force | none: left to the builder, no requirement stated |
| Q-294 | - | in force | owed: OBSERVE |
| Q-295 | amended 2026-12-20 | in force in part; superseded in part by Q-366 | owed: OBSERVE |
| Q-296 | - | in force | owed: OBSERVE, STORAGE, SEC |
| Q-297 | - | in force | owed: BACKUP, CONFIG |
| Q-298 | amended 2026-12-16 | in force | owed: BACKUP, SEC |
| Q-299 | - | superseded by Q-360 | owed: BACKUP |
| Q-300 | - | in force | owed: BACKUP |
| Q-301 | amended 2026-12-20 | in force in part; superseded in part by Q-301, as amended 2026-12-20 | REQ-LOGIN-135; owed: DESKTOP, IMAGE |
| Q-302 | - | superseded by Q-375 | REQ-PERM-42; owed: BUILD |
| Q-303 | - | in force | owed: BUILD |
| Q-304 | - | superseded by Q-375 | owed: BUILD, SYSCALL |
| Q-305 | amended by Q-375 | in force | REQ-PERM-49, REQ-PERM-51; owed: IMAGE, BUILD |
| Q-306 | - | superseded by Q-375 | owed: BUILD |
| Q-307 | - | in force | REQ-SIGN-29, REQ-ECOSYSTEM-6; owed: BUILD |
| Q-308 | - | in force | owed: BUILD |
| Q-309 | amended 2026-12-20 | superseded by [0069](../decisions/0069-a-debian-package-for-debian-13.md) | REQ-CI-522; owed: RELEASE |
| Q-310 | - | superseded by M24.69 | REQ-PERM-43; owed: BUILD |
| Q-311 | - | superseded by Q-375, M24.69 | REQ-PERM-44, REQ-PERM-45; owed: BUILD |
| Q-312 | - | in force | REQ-ENGINE-2; owed: BUILD, CLI |
| Q-313 | amended by Q-326 | in force in part; superseded in part by Q-326 | REQ-CI-519 |
| Q-314 | - | in force | REQ-PERM-53, REQ-PERM-146, REQ-PERM-147, REQ-PERM-148; owed: MODULE, CONTAINER, CLUSTER |
| Q-315 | - | in force | REQ-CI-482, REQ-VAULT-249; owed: TEST |
| Q-316 | - | in force | REQ-CI-396, REQ-CI-426 |
| Q-317 | - | in force | REQ-CI-411; owed: BUILD |
| Q-318 | amended by Q-505 | in force | REQ-CI-415, REQ-CI-427; owed: BUILD, INSTALL |
| Q-319 | amended by Q-471, Q-472 | in force in part; superseded in part by Q-351, Q-359 | REQ-UPDATE-168; owed: FLEET, OBSERVE |
| Q-320 | amended by Q-586 | in force | none: the builder's test machine and its tooling |
| Q-321 | amended by Q-326 | in force | REQ-CI-411; owed: BUILD |
| Q-322 | - | in force | REQ-CI-336, REQ-CI-337, REQ-CI-482, REQ-CI-804; owed: RELEASE |
| Q-323 | amended 2026-12-20 | in force | REQ-SIGN-57, REQ-SIGN-64, REQ-SIGN-66; owed: INSTALL |
| Q-324 | amended 2026-12-20 | in force in part; superseded in part by Q-405, Q-370 | owed: INSTALL, IMAGE |
| Q-325 | amended 2026-12-23 | in force | REQ-BOOT-44, REQ-BOOT-45, REQ-BOOT-67, REQ-UPDATE-20, REQ-UPDATE-183; owed: IMAGE |
| Q-326 | amended 2026-12-20 | superseded by [0059](../decisions/0059-the-test-strategy.md) | REQ-CI-520, REQ-CI-522; owed: RELEASE |
| Q-327 | - | superseded by [0059](../decisions/0059-the-test-strategy.md) | REQ-CI-521 |
| Q-328 | - | in force | REQ-BUILD-707, REQ-BUILD-708, REQ-BUILD-709, REQ-BUILD-710, REQ-BUILD-717, REQ-CI-337; owed: BUILD |
| Q-329 | - | in force | none: wording and layout of the agents' documents |
| Q-330 | - | in force | REQ-FIREWALL-4, REQ-FIREWALL-39; owed: NET, CONFIG |
| Q-331 | amended 2026-12-14 | in force in part; superseded in part by Q-452 | REQ-SERVICES-3, REQ-SERVICES-11, REQ-SERVICES-17; owed: CONFIG |
| Q-332 | - | in force | REQ-SIGN-136 |
| Q-333 | - | in force | REQ-CI-415, REQ-CI-427; owed: TEST |
| Q-334 | - | in force | REQ-CI-405 |
| Q-335 | - | in force | REQ-UPDATE-180, REQ-UPDATE-181, REQ-UPDATE-182, REQ-VAULT-57; owed: TEST |
| Q-336 | amended by Q-479 | in force | REQ-FIREWALL-40, REQ-FIREWALL-41, REQ-FIREWALL-60, REQ-FIREWALL-170, REQ-SERVICES-1, REQ-SERVICES-2, REQ-SERVICES-3, REQ-SERVICES-12, REQ-SERVICES-13, REQ-SERVICES-14, REQ-SERVICES-15; owed: NET, CONFIG |
| Q-337 | amended 2026-12-20 | in force in part; superseded in part by Q-509 | REQ-PERM-36, REQ-PLANE-11; owed: CONFIG, STORAGE |
| Q-338 | amended by [0154](../decisions/0154-one-taxonomy-of-findings.md) | in force | REQ-FIREWALL-3, REQ-FIREWALL-5, REQ-SERVICES-13; owed: CONFIG |
| Q-339 | - | in force | none: codebase structure, ruled by CONTRIBUTING |
| Q-340 | - | in force | owed: IMAGE, MODULE, NET |
| Q-341 | - | in force | REQ-FIREWALL-24, REQ-FIREWALL-124; owed: NET |
| Q-342 | amended by Q-450 | superseded by Q-487 | owed: IDENTITY, CONFIG |
| Q-343 | amended by Q-505 | in force | REQ-BOOT-2, REQ-UPDATE-84, REQ-VAULT-86; owed: INSTALL |
| Q-344 | amended 2026-12-20 | in force | owed: IMAGE, MODULE, CLUSTER |
| Q-345 | amended by Q-485 | in force | REQ-PLANE-13; owed: IDENTITY |
| Q-346 | amended 2026-12-20 | in force | owed: IDENTITY, DEP, CRYPTO |
| Q-347 | amended 2026-12-20 | in force | owed: IDENTITY, DATABASE, CLUSTER |
| Q-348 | amended by Q-487 | in force | owed: NET, IDENTITY |
| Q-349 | amended by Q-482, Q-491 | in force | REQ-LOGIN-128, REQ-LOGIN-138, REQ-LOGIN-139, REQ-PERM-127, REQ-PERM-162, REQ-VAULT-193, REQ-VAULT-208 |
| Q-350 | amended by Q-491 | in force | REQ-PERM-136, REQ-VAULT-168, REQ-VAULT-170, REQ-VAULT-175, REQ-VAULT-181, REQ-VAULT-183, REQ-VAULT-185 |
| Q-351 | amended by Q-471 | in force | none: carried by 0057 |
| Q-352 | amended by Q-480 | in force | REQ-PERM-139, REQ-SIGN-88, REQ-SIGN-116, REQ-UPDATE-96 |
| Q-353 | amended by Q-384 | in force in part; superseded in part by Q-384 | REQ-LOGIN-121, REQ-LOGIN-122, REQ-LOGIN-123, REQ-LOGIN-124, REQ-LOGIN-138, REQ-PERM-143, REQ-PERM-162, REQ-UPDATE-191, REQ-UPDATE-192 |
| Q-354 | - | in force | owed: FLEET, CLI |
| Q-355 | - | in force | REQ-API-2, REQ-API-3, REQ-API-4, REQ-API-5; owed: FLEET |
| Q-356 | amended by Q-491 | in force | REQ-PERM-15, REQ-PERM-164, REQ-SEC-27, REQ-SEC-28; owed: CONFIG, FLEET |
| Q-357 | amended by Q-487 | in force | owed: CONFIG, FLEET |
| Q-358 | amended by Q-480 | in force | REQ-DOCUMENT-4, REQ-DOCUMENT-24, REQ-MIGRATIONS-62, REQ-PLANE-27; owed: FLEET |
| Q-359 | - | in force | owed: OBSERVE |
| Q-360 | amended by Q-467 | in force | none: carried by 0058 |
| Q-361 | amended by Q-440, Q-441 | in force | none: carried by 0058 |
| Q-362 | amended 2026-12-20 | in force | owed: DATABASE, CLUSTER, CRYPTO |
| Q-363 | - | in force | owed: CRYPTO, DEP |
| Q-364 | - | in force | REQ-LOGIN-76, REQ-LOGIN-130, REQ-LOGIN-142, REQ-PERM-47, REQ-PERM-48, REQ-SEC-7 |
| Q-365 | - | in force | owed: IDENTITY, NET, CONFIG |
| Q-366 | - | in force | owed: MODULE, SECRETS, OBSERVE |
| Q-367 | amended by Q-371 | in force | none: carried by 0054 |
| Q-368 | - | in force | none: carried by 0054 |
| Q-369 | - | in force | REQ-VAULT-75, REQ-VAULT-273 |
| Q-370 | amended 2026-12-20 | in force in part; superseded in part by Q-370, as amended 2026-12-20 | REQ-BOOT-19, REQ-BOOT-80, REQ-BOOT-103, REQ-BOOT-134 |
| Q-371 | - | in force | REQ-SIGN-33, REQ-SIGN-37 |
| Q-372 | amended by Q-471 | in force | none: carried by 0055 |
| Q-373 | - | in force | none: carried by 0054 |
| Q-374 | - | in force | owed: BUILD, DEP |
| Q-375 | amended by [0082](../decisions/0082-no-compatibility-before-1-0.md) | in force | REQ-PERM-41, REQ-PERM-45 |
| Q-376 | - | in force | REQ-SIGN-35 |
| Q-377 | amended by [0371](../decisions/0371-the-image-store.md) | in force | none: carried by 0056 |
| Q-378 | - | in force | REQ-VAULT-266; owed: NET |
| Q-379 | - | in force | owed: NET |
| Q-380 | - | in force | owed: CONFIG, FLEET |
| Q-381 | amended by Q-620 | in force | REQ-MIGRATIONS-62, REQ-SIGN-117 |
| Q-382 | - | superseded by Q-491 | none: carried by 0057 |
| Q-383 | - | in force | REQ-SIGN-97, REQ-SIGN-98, REQ-UPDATE-22, REQ-UPDATE-53, REQ-UPDATE-54, REQ-UPDATE-56, REQ-UPDATE-74, REQ-UPDATE-78, REQ-UPDATE-153, REQ-VAULT-122 |
| Q-384 | amended by [0082](../decisions/0082-no-compatibility-before-1-0.md) | in force | REQ-PERM-144, REQ-VAULT-178, REQ-VAULT-179, REQ-VAULT-180, REQ-VAULT-209, REQ-VAULT-210, REQ-VAULT-211, REQ-VAULT-213, REQ-VAULT-214, REQ-VAULT-216, REQ-VAULT-217 |
| Q-385 | - | in force | REQ-MIGRATIONS-61, REQ-UPDATE-151; owed: FLEET |
| Q-386 | amended by Q-438 | in force | none: carried by 0058 |
| Q-387 | amended 2026-12-20 | in force | none: carried by 0058 |
| Q-388 | - | in force | owed: OBSERVE |
| Q-389 | - | in force | REQ-SIGN-90, REQ-SIGN-124, REQ-VAULT-200, REQ-VAULT-201, REQ-VAULT-202, REQ-VAULT-203 |
| Q-390 | amended by Q-471 | in force | REQ-UPDATE-166, REQ-UPDATE-167 |
| Q-391 | amended by Q-613 | in force | REQ-RISK-4; owed: OBSERVE, STORAGE |
| Q-392 | amended by [0096](../decisions/0096-the-administrators-rights.md) | in force in part; superseded in part by Q-483 | REQ-LOGIN-115, REQ-PERM-128, REQ-PERM-163, REQ-SEC-26, REQ-SEC-27, REQ-STATUS-5 |
| Q-393 | amended by Q-491 | in force | REQ-PERM-136, REQ-PERM-137, REQ-VAULT-169, REQ-VAULT-170, REQ-VAULT-183 |
| Q-394 | amended by Q-471 | in force | none: carried by 0057 |
| Q-395 | - | in force | owed: IDENTITY, CLUSTER |
| Q-396 | amended by [0371](../decisions/0371-the-image-store.md) | in force | REQ-SIGN-41, REQ-SIGN-43; owed: CLUSTER, CONTAINER, MODULE |
| Q-397 | amended 2026-12-26 | in force | REQ-VAULT-191 |
| Q-398 | - | in force | REQ-SIGN-71, REQ-BUILD-718; owed: IMAGE, BUILD |
| Q-399 | amended by Q-585 | in force | REQ-BOOT-155, REQ-VAULT-64, REQ-VAULT-103, REQ-VAULT-104, REQ-VAULT-105, REQ-VAULT-106, REQ-VAULT-110, REQ-VAULT-111, REQ-VAULT-121; owed: STORAGE |
| Q-400 | - | in force | REQ-SIGN-31 |
| Q-401 | amended by [0371](../decisions/0371-the-image-store.md) | in force in part; superseded in part by [0371](../decisions/0371-the-image-store.md) | REQ-SIGN-41, REQ-SIGN-43; owed: CONTAINER, BUILD |
| Q-402 | - | in force | none: carried by 0064 |
| Q-403 | - | in force | REQ-BOOT-46, REQ-BOOT-47, REQ-BOOT-151, REQ-SIGN-55, REQ-SIGN-56, REQ-UPDATE-2 |
| Q-404 | - | in force | REQ-BOOT-3, REQ-LOGIN-104 |
| Q-405 | amended 2026-12-20 | in force in part; superseded in part by Q-370 | REQ-BOOT-2, REQ-BOOT-129, REQ-SIGN-47, REQ-SIGN-48, REQ-SIGN-57, REQ-SIGN-67, REQ-VAULT-86 |
| Q-406 | amended by Q-471 | in force | REQ-SIGN-89, REQ-SIGN-92, REQ-SIGN-100, REQ-UPDATE-1, REQ-UPDATE-3, REQ-UPDATE-12, REQ-UPDATE-30, REQ-UPDATE-33, REQ-UPDATE-116 |
| Q-407 | - | in force | none: carried by 0070 |
| Q-408 | - | in force | REQ-FIREWALL-126, REQ-FIREWALL-150 |
| Q-409 | - | in force | owed: CRYPTO |
| Q-410 | - | in force | REQ-SIGN-59, REQ-SIGN-92, REQ-SIGN-93, REQ-SIGN-131, REQ-SIGN-132, REQ-VAULT-207; owed: CRYPTO, RELEASE |
| Q-411 | - | in force | REQ-SEC-245; owed: CRYPTO, NET |
| Q-412 | - | in force | REQ-SEC-245; owed: CRYPTO, CONFIG |
| Q-413 | - | in force | REQ-VAULT-140; owed: IDENTITY, CRYPTO |
| Q-414 | ruled 2026-12-26 by the coordinator, awaiting the owner's confirmation | in force | REQ-SIGN-126, REQ-SIGN-133; owed: RELEASE |
| Q-415 | - | in force | REQ-CI-522 |
| Q-416 | - | in force | owed: RELEASE, DEP |
| Q-417 | - | in force | REQ-NAMESPACE-1, REQ-NAMESPACE-2, REQ-NAMESPACE-6, REQ-NAMESPACE-12, REQ-NAMESPACE-15, REQ-API-6; owed: CONFIG, BUS, FLEET |
| Q-418 | - | in force | REQ-API-2, REQ-API-3, REQ-API-8; owed: FLEET |
| Q-419 | - | in force | owed: IDENTITY |
| Q-420 | - | in force | REQ-API-7, REQ-NAMESPACE-13, REQ-NAMESPACE-14; owed: RELEASE, DOCS |
| Q-421 | - | in force | owed: DOCS |
| Q-422 | - | in force | owed: CLI, CONFIG |
| Q-423 | amended 2026-12-20 | in force in part; superseded in part by Q-423, as amended 2026-12-20 | REQ-DEP-22 |
| Q-424 | amended by [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md) | in force | REQ-BOOT-132; owed: INSTALL, VM, IMAGE |
| Q-425 | - | in force | owed: VM, IMAGE |
| Q-426 | - | in force | REQ-LOGIN-115, REQ-LOGIN-125; owed: VM, CONFIG |
| Q-427 | - | in force | owed: IMAGE, VM |
| Q-428 | - | in force | REQ-BOOT-134; owed: INSTALL |
| Q-429 | amended 2026-12-16 | in force | owed: DATABASE, CRYPTO |
| Q-430 | - | in force | REQ-VAULT-86 |
| Q-431 | amended by Q-585 | in force in part; superseded in part by Q-585 | REQ-VAULT-96 |
| Q-432 | amended by Q-585 | in force | REQ-VAULT-96 |
| Q-433 | - | in force | none: carried by 0079 |
| Q-434 | amended 2026-12-20 | superseded by Q-434, as amended 2026-12-20 | REQ-VAULT-101, REQ-VAULT-102 |
| Q-435 | amended 2026-12-26 | superseded by Q-435, as amended 2026-12-20 | none: carried by 0079 |
| Q-436 | amended by Q-491 | in force | REQ-VAULT-189 |
| Q-437 | amended by Q-491 | in force | none: carried by 0083 |
| Q-438 | - | in force | none: carried by 0083 |
| Q-439 | amended by [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md) | in force | REQ-VAULT-154, REQ-VAULT-155, REQ-VAULT-157, REQ-VAULT-160, REQ-VAULT-161, REQ-VAULT-162, REQ-VAULT-164, REQ-VAULT-166 |
| Q-440 | - | in force | none: carried by 0081 |
| Q-441 | amended 2026-12-26 | in force in part; superseded in part by [0127](../decisions/0127-volumes-replicated-by-atomos.md) | none: carried by 0084 |
| Q-442 | - | in force | none: carried by 0084 |
| Q-443 | - | in force | none: carried by 0084 |
| Q-444 | - | in force | REQ-FIREWALL-87, REQ-FIREWALL-97, REQ-FIREWALL-124 |
| Q-445 | amended by Q-570 | in force | none: carried by 0085 |
| Q-446 | - | in force | none: carried by 0085 |
| Q-447 | - | in force | none: carried by 0085 |
| Q-448 | - | in force | none: carried by 0085 |
| Q-449 | amended by Q-487, Q-493 | in force | none: carried by 0085 |
| Q-450 | amended 2026-12-20 | in force | none: carried by 0085 |
| Q-451 | amended 2026-12-20 | in force | none: carried by 0088 |
| Q-452 | - | in force | REQ-SERVICES-12 |
| Q-453 | - | in force | none: carried by 0087 |
| Q-454 | amended 2026-12-20 | in force | REQ-BACKUP-1, REQ-BACKUP-6, REQ-BACKUP-8, REQ-BACKUP-9, REQ-TEST-851; owed: BACKUP, STORAGE |
| Q-455 | - | in force | none: carried by 0091 |
| Q-456 | - | in force | REQ-FIREWALL-179 |
| Q-457 | amended by Q-495 | in force | REQ-FIREWALL-82, REQ-FIREWALL-180, REQ-FIREWALL-184, REQ-SIGN-33; owed: BUILD |
| Q-458 | - | in force | REQ-FIREWALL-113 |
| Q-459 | - | in force | REQ-FIREWALL-99, REQ-FIREWALL-103 |
| Q-460 | - | in force | REQ-FIREWALL-112, REQ-FIREWALL-117; owed: SCAN |
| Q-461 | - | in force | REQ-DOCUMENT-2, REQ-DOCUMENT-8, REQ-DOCUMENT-22, REQ-FIREWALL-120; owed: OBSERVE |
| Q-462 | - | in force | REQ-PERM-60, REQ-UPDATE-135 |
| Q-463 | - | in force | REQ-UPDATE-141, REQ-UPDATE-144 |
| Q-464 | - | in force | REQ-RESOURCE-36; owed: MODULE, CONFIG |
| Q-465 | - | in force | owed: CONFIG |
| Q-466 | amended by Q-521 | in force | owed: IMAGE, PERIPHERAL |
| Q-467 | - | in force | owed: BACKUP |
| Q-468 | - | in force | REQ-BACKUP-1, REQ-BACKUP-6; owed: BACKUP |
| Q-469 | - | in force | owed: BACKUP |
| Q-470 | - | in force | owed: BACKUP |
| Q-471 | amended 2026-12-20 | in force in part; superseded in part by Q-511, Q-512 | REQ-SIGN-117, REQ-UPDATE-1, REQ-UPDATE-115, REQ-UPDATE-120, REQ-UPDATE-145, REQ-UPDATE-146, REQ-UPDATE-160, REQ-UPDATE-166, REQ-UPDATE-167, REQ-UPDATE-168; owed: FLEET |
| Q-472 | amended 2026-12-20 | in force | REQ-MIGRATIONS-61, REQ-PLANE-25, REQ-PLANE-26, REQ-PLANE-27, REQ-PLANE-28; owed: FLEET, BUILD |
| Q-473 | - | in force | REQ-LOGIN-115, REQ-LOGIN-117, REQ-LOGIN-126, REQ-LOGIN-127; owed: OBSERVE, FLEET |
| Q-474 | amended by Q-514 | in force in part; superseded in part by Q-514, Q-511 | owed: OBSERVE |
| Q-475 | amended 2026-12-20 | in force in part; superseded in part by Q-512 | owed: OBSERVE, IDENTITY |
| Q-476 | - | in force | owed: OBSERVE |
| Q-477 | - | in force | owed: OBSERVE, CONFIG |
| Q-478 | - | in force | owed: OBSERVE |
| Q-479 | amended by [0154](../decisions/0154-one-taxonomy-of-findings.md) | in force | REQ-FIREWALL-41, REQ-SERVICES-1, REQ-SERVICES-13, REQ-SERVICES-14; owed: CONFIG, CLI |
| Q-480 | amended 2026-12-24 | in force | REQ-MIGRATIONS-62, REQ-UPDATE-95, REQ-UPDATE-96, REQ-UPDATE-97; owed: FLEET, IDENTITY |
| Q-481 | amended 2026-12-24 | in force | REQ-UPDATE-95, REQ-UPDATE-96, REQ-UPDATE-102, REQ-UPDATE-103, REQ-UPDATE-113, REQ-UPDATE-114, REQ-UPDATE-191, REQ-UPDATE-192, REQ-VAULT-185; owed: FLEET, IDENTITY |
| Q-482 | - | in force | REQ-PERM-127, REQ-PERM-129, REQ-PERM-134, REQ-SEC-26, REQ-VAULT-186; owed: IDENTITY |
| Q-483 | - | in force | REQ-PERM-14, REQ-PERM-127, REQ-PERM-142, REQ-PERM-163; owed: IDENTITY |
| Q-484 | amended by [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md) | in force | REQ-ACME-18, REQ-BOOT-130, REQ-BOOT-131, REQ-BOOT-133, REQ-VAULT-125, REQ-VAULT-126; owed: INSTALL, IDENTITY |
| Q-485 | amended by [0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md) | in force in part; superseded in part by Q-511 | REQ-LOGIN-107, REQ-LOGIN-109, REQ-LOGIN-114, REQ-LOGIN-140, REQ-VAULT-141, REQ-VAULT-145, REQ-VAULT-148, REQ-VAULT-149, REQ-VAULT-153, REQ-VAULT-219, REQ-VAULT-221, REQ-VAULT-222, REQ-VAULT-223, REQ-VAULT-335, REQ-VAULT-336, REQ-VAULT-337, REQ-VAULT-338, REQ-VAULT-339; owed: IDENTITY |
| Q-486 | amended 2026-12-20 | in force in part; superseded in part by Q-511, Q-512 | owed: IDENTITY, FLEET |
| Q-487 | - | in force | REQ-FIREWALL-48, REQ-FIREWALL-64, REQ-FIREWALL-67, REQ-FIREWALL-190, REQ-FIREWALL-191, REQ-RISK-2; owed: IDENTITY, CONFIG, NET |
| Q-488 | amended 2026-12-20 | in force | owed: CLUSTER, CONFIG |
| Q-489 | amended 2026-12-20 | in force | REQ-DOCUMENT-5, REQ-DOCUMENT-7, REQ-DOCUMENT-23, REQ-SIGN-76, REQ-VAULT-107, REQ-VAULT-123, REQ-VAULT-153, REQ-VAULT-187, REQ-VAULT-232, REQ-VAULT-235, REQ-VAULT-335; owed: IDENTITY  |
| Q-490 | - | in force | REQ-BOOT-124, REQ-VAULT-113; owed: DEP |
| Q-491 | amended 2026-12-20 | in force | REQ-DEP-22, REQ-SIGN-125, REQ-VAULT-184; owed: CONFIG, FLEET |
| Q-492 | amended 2026-12-20 | in force | REQ-FIREWALL-68, REQ-FIREWALL-70, REQ-FIREWALL-71; owed: NET |
| Q-493 | - | in force | owed: NET, INSTALL |
| Q-494 | - | in force | REQ-FIREWALL-72 |
| Q-495 | - | in force | REQ-FIREWALL-82, REQ-FIREWALL-180, REQ-FIREWALL-181, REQ-FIREWALL-182, REQ-FIREWALL-183, REQ-FIREWALL-184, REQ-FIREWALL-189; owed: INSTALL |
| Q-496 | amended by Q-518 | in force | REQ-FIREWALL-101 |
| Q-497 | - | in force | REQ-FIREWALL-138, REQ-FIREWALL-141, REQ-PERM-57, REQ-PERM-58, REQ-PERM-160, REQ-PERM-161; owed: SEC, OBSERVE |
| Q-498 | - | in force | REQ-FIREWALL-84; owed: CLUSTER, MODULE |
| Q-499 | - | in force | REQ-BOOT-126, REQ-BOOT-128, REQ-FIREWALL-86, REQ-FIREWALL-144, REQ-FIREWALL-145, REQ-FIREWALL-214, REQ-UPDATE-65, REQ-VAULT-83; owed: NET |
| Q-500 | - | in force | REQ-VAULT-159, REQ-VAULT-161 |
| Q-501 | - | in force | REQ-STATUS-7; owed: CLI |
| Q-502 | - | in force | REQ-DIAGRAM-20; owed: DOCS |
| Q-503 | - | in force | REQ-DIAGRAM-20; owed: DOCS |
| Q-504 | - | in force | REQ-DOCUMENT-6, REQ-DOCUMENT-7; owed: DOCS |
| Q-505 | - | in force | REQ-SIGN-104, REQ-UPDATE-147; owed: IMAGE, INSTALL |
| Q-506 | - | in force | REQ-UPDATE-124, REQ-UPDATE-125, REQ-UPDATE-157, REQ-UPDATE-161, REQ-UPDATE-163, REQ-UPDATE-169, REQ-UPDATE-170, REQ-UPDATE-172 |
| Q-507 | amended by Q-518 | in force | REQ-STORAGE-341, REQ-STORAGE-342, REQ-STORAGE-343, REQ-STORAGE-344, REQ-STORAGE-345, REQ-STORAGE-346, REQ-STORAGE-347, REQ-STORAGE-348; owed: STORAGE |
| Q-508 | - | in force | REQ-BOOT-138; owed: STORAGE, INSTALL |
| Q-509 | - | in force | owed: STORAGE |
| Q-510 | - | in force | owed: STORAGE |
| Q-511 | amended by [0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md) | in force | REQ-LOGIN-139, REQ-MIGRATIONS-61, REQ-PLANE-10, REQ-PLANE-11, REQ-PLANE-12, REQ-PLANE-17, REQ-PLANE-19, REQ-PLANE-26, REQ-PLANE-28; owed: FLEET, CLUSTER, IDENTITY |
| Q-512 | - | in force | owed: IDENTITY, FLEET, DATABASE |
| Q-513 | amended by Q-622 | in force | REQ-PLANE-14, REQ-PLANE-15; owed: FLEET, INSTALL |
| Q-514 | - | in force | owed: OBSERVE, FLEET |
| Q-515 | - | in force | REQ-PLANE-10, REQ-PLANE-18; owed: FLEET, IDENTITY |
| Q-516 | amended by Q-586 | in force | REQ-CI-330, REQ-CI-333, REQ-CI-338 |
| Q-517 | - | in force | REQ-FIREWALL-138, REQ-FIREWALL-142, REQ-FIREWALL-144, REQ-FIREWALL-152, REQ-PERM-59 |
| Q-518 | - | in force | REQ-FIREWALL-101, REQ-FIREWALL-102 |
| Q-520 | amended 2026-12-20 | in force | REQ-VAULT-36; owed: DEP, FORMAT |
| Q-521 | - | in force | REQ-BOOT-20, REQ-BOOT-21, REQ-BOOT-22 |
| Q-525 | - | in force | owed: CONFIG |
| Q-519 | amended by Q-598 | in force | owed: IMAGE |
| Q-526 | amended 2026-12-20 | in force | owed: CLUSTER, BACKUP |
| Q-522 | - | in force | none: carried by 0121 |
| Q-527 | amended by Q-622 | in force | REQ-FIREWALL-37, REQ-FIREWALL-85, REQ-VAULT-150 |
| Q-528 | - | in force | owed: DESKTOP, CONFIG |
| Q-534 | - | in force | REQ-SIGN-62, REQ-SIGN-63, REQ-SIGN-80 |
| Q-535 | - | in force | none: carried by CONTRIBUTING §13a and 0082 (decided 2026-12-23, option (a): no format of atomos's own carries a format number before 1.0) |
| Q-536 | - | in force | REQ-CI-548, REQ-CI-645; owed: TEST, BUILD |
| Q-537 | - | in force | none: carried by 0135 |
| Q-539 | - | in force | none: carried by 0137 |
| Q-543 | - | in force | none: carried by 0141 |
| Q-540 | - | in force | none: carried by 0138 |
| Q-545 | - | in force | none: carried by 0143 |
| Q-560 | - | in force | owed: NET, CRYPTO |
| Q-561 | - | in force | REQ-FIREWALL-73, REQ-FIREWALL-74, REQ-FIREWALL-75, REQ-FIREWALL-76, REQ-SERVICES-16, REQ-SERVICES-18 |
| Q-562 | - | in force | none: carried by 0160 |
| Q-563 | - | in force | REQ-FIREWALL-77 |
| Q-564 | - | in force | REQ-FIREWALL-78, REQ-FIREWALL-79, REQ-FIREWALL-80, REQ-FIREWALL-81, REQ-FIREWALL-185, REQ-FIREWALL-186, REQ-FIREWALL-187 |
| Q-565 | - | in force | owed: TEST |
| Q-566 | - | in force | owed: TEST |
| Q-567 | amended 2026-12-20 | in force | none: carried by 0162 |
| Q-568 | amended by Q-633 | in force | owed: NET, BUILD |
| Q-569 | - | in force | REQ-FIREWALL-121 |
| Q-570 | - | in force | REQ-FIREWALL-158, REQ-FIREWALL-159; owed: NET |
| Q-571 | amended by Q-635 | in force | REQ-SIGN-7; owed: BUILD |
| Q-572 | - | in force | owed: NET, CRYPTO, DEP |
| Q-573 | - | in force | owed: NET |
| Q-574 | - | in force | owed: IMAGE, NET |
| Q-575 | - | in force | REQ-PERM-94; owed: SEC, DESKTOP |
| Q-576 | amended 2026-12-20 | in force | owed: SEC, DESKTOP |
| Q-577 | - | in force | owed: SEC |
| Q-578 | - | in force | REQ-SIGN-39; owed: SEC |
| Q-579 | - | in force | owed: SEC |
| Q-580 | amended by Q-610 | in force | owed: CLUSTER, VM |
| Q-581 | - | in force | none: carried by 0230 |
| Q-582 | - | in force | REQ-UPDATE-176; owed: CLUSTER |
| Q-583 | - | in force | REQ-MIGRATIONS-5, REQ-MIGRATIONS-6, REQ-MIGRATIONS-59, REQ-UPDATE-177; owed: CLUSTER, TEST |
| Q-584 | - | in force | owed: VM, DEP |
| Q-585 | - | in force | REQ-BOOT-129, REQ-LOGIN-67, REQ-UPDATE-50, REQ-VAULT-92, REQ-VAULT-93, REQ-VAULT-94, REQ-VAULT-95; owed: CONFIG |
| Q-586 | amended 2026-12-20 | in force | REQ-CI-338, REQ-SIGN-127; owed: RELEASE, TEST |
| Q-587 | - | in force | REQ-PERM-138, REQ-PERM-140, REQ-PERM-141, REQ-VAULT-169, REQ-VAULT-185 |
| Q-588 | amended 2026-12-20 | in force | owed: NET |
| Q-589 | - | in force | owed: DESKTOP |
| Q-590 | amended by Q-629 | in force | REQ-PERM-112, REQ-PERM-116; owed: BUS |
| Q-591 | - | in force | REQ-PERM-88, REQ-PERM-115; owed: SEC, DESKTOP |
| Q-592 | - | in force | REQ-PERM-84, REQ-PERM-88, REQ-PERM-89, REQ-PERM-90, REQ-PERM-91, REQ-PERM-176, REQ-DOC-1; owed: DESKTOP |
| Q-593 | - | in force | REQ-PERM-96; owed: DESKTOP, PERIPHERAL |
| Q-594 | amended 2026-12-20 | in force | REQ-PERIPHERAL-2; owed: PERIPHERAL, DESKTOP |
| Q-595 | - | in force | REQ-PERM-95, REQ-ENV-17; owed: DESKTOP |
| Q-596 | - | in force | none: carried by 0149 |
| Q-597 | - | in force | none: how the repository sorts product and test code |
| Q-598 | amended 2026-12-26 | in force | owed: IMAGE |
| Q-599 | - | in force | owed: BUILD, STORAGE |
| Q-600 | - | in force | REQ-BOOT-150, REQ-BOOT-165; owed: BUILD, INSTALL, IMAGE |
| Q-601 | amended by Q-627, Q-628 | in force | REQ-RATES-1, REQ-RATES-2, REQ-RATES-3, REQ-RATES-5, REQ-RATES-6, REQ-RATES-7, REQ-RATES-8, REQ-RATES-9; owed: DESKTOP |
| Q-602 | amended by Q-629, Q-637 | in force | REQ-OPS-8; owed: DESKTOP |
| Q-603 | - | in force | REQ-MIGRATIONS-15, REQ-MIGRATIONS-16, REQ-MIGRATIONS-63, REQ-UPDATE-178; owed: CONTAINER |
| Q-604 | - | in force | REQ-MIGRATIONS-70, REQ-UPDATE-174 |
| Q-605 | - | in force | owed: DATABASE |
| Q-606 | amended 2026-12-20 | in force | owed: DATABASE |
| Q-607 | - | in force | REQ-MIGRATIONS-67, REQ-MIGRATIONS-68, REQ-UPDATE-173 |
| Q-608 | - | in force | none: a direction, its rule is Q-621 |
| Q-609 | - | in force | owed: DESKTOP |
| Q-610 | amended 2026-12-26 | in force | owed: CLUSTER |
| Q-611 | - | in force | REQ-NAMESPACE-14 |
| Q-612 | amended by Q-625, Q-626 | in force | REQ-CI-343 |
| Q-613 | - | in force | REQ-RISK-1, REQ-RISK-2, REQ-RISK-4, REQ-RISK-5; owed: CONFIG, OBSERVE |
| Q-614 | - | in force | REQ-FIREWALL-83, REQ-UPDATE-164; owed: NET, CLUSTER |
| Q-615 | - | in force | none: how the project handles findings in adopted code |
| Q-616 | - | in force | owed: DESKTOP |
| Q-617 | - | in force | REQ-SERVICES-14, REQ-RISK-1, REQ-RISK-2, REQ-RISK-3; owed: CONFIG |
| Q-618 | - | in force | none: the project's nightly reconciliation |
| Q-619 | - | in force | REQ-CI-572; owed: BUILD |
| Q-620 | - | in force | REQ-MIGRATIONS-62, REQ-UPDATE-165 |
| Q-621 | amended by [0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md) | in force | REQ-PLANE-10, REQ-PLANE-17; owed: FLEET, IDENTITY |
| Q-622 | - | in force | REQ-FIREWALL-85, REQ-PLANE-12, REQ-PLANE-13, REQ-PLANE-14; owed: FLEET, NET, CLUSTER |
| Q-623 | amended 2026-12-20 | in force | REQ-FIREWALL-85, REQ-PLANE-12; owed: MODULE, CLUSTER |
| Q-624 | - | in force | owed: SEC |
| Q-625 | - | in force | REQ-CI-7, REQ-CI-15, REQ-CI-16, REQ-CI-17, REQ-CI-18, REQ-CI-19, REQ-CI-343, REQ-CI-349, REQ-CI-350, REQ-CI-386 |
| Q-626 | - | in force | REQ-CI-341, REQ-CI-353, REQ-CI-354, REQ-CI-361, REQ-CI-379, REQ-CI-381, REQ-CI-411 |
| Q-627 | - | in force | owed: DESKTOP |
| Q-628 | - | in force | owed: DESKTOP |
| Q-629 | - | in force | REQ-PERM-97, REQ-OPS-3, REQ-OPS-6, REQ-OPS-7, REQ-OPS-10, REQ-OPS-13, REQ-OPS-15; owed: DESKTOP |
| Q-630 | amended 2026-12-22 | in force | REQ-PERM-104, REQ-PERM-105, REQ-PERM-106; owed: DESKTOP, CONFIG |
| Q-631 | - | in force | REQ-OBSERVE-374 |
| Q-632 | - | in force | owed: NET, DEP |
| Q-633 | - | in force | owed: NET |
| Q-634 | - | in force | owed: NET, CRYPTO |
| Q-635 | - | in force | owed: BUILD |
| Q-636 | amended 2026-12-21 | in force | owed: PERIPHERAL, IMAGE |
| Q-637 | amended 2026-12-20 | in force | REQ-PERM-121; owed: DESKTOP |
| Q-638 | - | in force | none: an engineering principle and an audit task |
| Q-639 | amended 2026-12-20 | in force | owed: IDENTITY, CONFIG |
| Q-641 | - | superseded by M22.12 | REQ-PERM-99; owed: DESKTOP |
| Q-551 | - | superseded by M22.12 | REQ-PERM-99 |
| Q-552 | - | in force | REQ-VAULT-137 |
| Q-541 | - | in force | REQ-PERM-122, REQ-PERM-126 |
| Q-542 | - | in force | owed: DESKTOP |
| Q-546 | - | in force | REQ-CI-402, REQ-CI-405 |
| Q-547 | amended 2026-12-21 | in force | none: carried by 0145 |
| Q-533 | - | in force | none: carried by 0132 |
| Q-642 | - | in force | REQ-CI-436, REQ-CI-437 |
| Q-643 | - | in force | REQ-CI-445, REQ-CI-452, REQ-CI-453, REQ-CI-454, REQ-CI-455, REQ-CI-456, REQ-CI-457, REQ-CI-458, REQ-CI-602, REQ-CI-603, REQ-CI-674, REQ-FIREWALL-215 |
| Q-644 | - | in force | none: carried by 0259 |
| Q-709 | - | in force | owed: CONTAINER, TEST |
| Q-716 | - | in force | none: an order of the way to 1.0, the two modules kept in the former form on `ci/legacy-modules.tsv` until 2027-02-28 |

## Entries of decided.md

| Source | Newest amendment | Status | Yields |
| --- | --- | --- | --- |
| decided.md "Q-085" | amended 2026-12-20 | in force in part; superseded in part by Q-324 | REQ-PERM-63; owed: IMAGE, INSTALL, CLI |
| decided.md "Q-115" | amended 2026-12-20 | in force in part; superseded in part by [0065](../decisions/0065-the-signed-pcr-policy.md) | REQ-BOOT-127, REQ-BOOT-129, REQ-PERM-83, REQ-VAULT-41, REQ-VAULT-66, REQ-VAULT-67, REQ-VAULT-68, REQ-VAULT-70, REQ-VAULT-77, REQ-VAULT-81, REQ-VAULT-82, REQ-VAULT-87, REQ-VAULT-91, REQ-VAULT-128 |
| decided.md "Q-123" | - | superseded by Q-405 | REQ-VAULT-87, REQ-VAULT-88, REQ-VAULT-89, REQ-VAULT-263; owed: CONFIG |
| decided.md "Q-130" | - | in force | REQ-BOOT-73, REQ-BOOT-74, REQ-BOOT-77; owed: INSTALL |
| decided.md "Q-131" | amended 2026-12-20 | in force | REQ-VAULT-75; owed: STORAGE |
| decided.md "Q-132" | amended 2026-12-20 | in force in part; superseded in part by Q-336 | REQ-FIREWALL-36, REQ-FIREWALL-42, REQ-VAULT-73, REQ-VAULT-244, REQ-VAULT-245, REQ-VAULT-264; owed: NET |
| decided.md "Q-133" | amended 2026-10-18 | superseded by Q-314 | REQ-FIREWALL-26, REQ-FIREWALL-27; owed: MODULE, IDENTITY |
| decided.md "Q-134" | amended 2026-12-20 | in force in part; superseded in part by Q-485 | REQ-VAULT-139, REQ-VAULT-153, REQ-VAULT-265; owed: IDENTITY |
| decided.md "Q-136" | amended 2026-12-20 | in force | owed: OBSERVE, STORAGE |
| decided.md "Q-137" | amended 2026-12-20 | in force in part; superseded in part by Q-403 | REQ-BOOT-151, REQ-SIGN-49, REQ-SIGN-54, REQ-SIGN-56, REQ-SIGN-58, REQ-SIGN-66 |
| decided.md "Q-138" | - | superseded by Q-403 | REQ-UPDATE-119; owed: IMAGE |
| decided.md "Q-139" | amended 2026-12-16 | in force | owed: INSTALL, NET |
| decided.md "Q-140" | amended 2026-10-18 | superseded by Q-314 | owed: MODULE, BUILD |
| decided.md "Q-141" | amended 2026-10-18 | superseded by Q-362 | owed: DATABASE, MODULE |
| decided.md "Q-142" | amended by [0371](../decisions/0371-the-image-store.md) | superseded by Q-314 | owed: CONTAINER, IMAGE |
| decided.md "Q-143" | - | superseded by Q-173 | REQ-PERM-145; owed: CLI |
| decided.md "Q-144" | amended 2026-12-20 | in force | owed: TEST |
| decided.md "Q-527" | amended 2026-12-20 | in force | REQ-FIREWALL-85; owed: NET, CLUSTER |
| decided.md "Round 14" | amended 2026-12-20 | in force in part; superseded in part by Q-314 | REQ-FIREWALL-15, REQ-FIREWALL-166, REQ-FIREWALL-167, REQ-LOGIN-141, REQ-PERM-12, REQ-PERM-13, REQ-PERM-145; owed: IDENTITY, NET, CONFIG, CLI, TEST, MODULE, DEP |
| decided.md "The atomos Network Manager" | - | in force | owed: NET, BUS |
| decided.md "Round 15" | amended 2026-12-20 | in force in part; superseded in part by Q-454 | REQ-MIGRATIONS-62; owed: CONFIG, BUILD, BACKUP, OBSERVE, DESKTOP, IMAGE, FLEET |
| decided.md "Volumes that do not replicate themselves" | - | in force | owed: CLUSTER, STORAGE, BACKUP |
| decided.md "Logging" | - | in force | owed: OBSERVE, IDENTITY |
| decided.md "The owner's decisions by their ids" | - | in force | REQ-BUILD-718 |
| decided.md "High availability in the application" | amended 2026-12-26 | in force | owed: CLUSTER, STORAGE, VM |

## Roadmap rows

| Source | Newest amendment | Status | Yields |
| --- | --- | --- | --- |
| M0.1 | - | in force | none: the branch and worktree workflow, process alone |
| M0.2 | - | in force | REQ-CI-459, REQ-CI-460, REQ-CI-463, REQ-CI-464, REQ-CI-465, REQ-CI-592 |
| M0.3 | 2026-12-12 | in force | owed: BUILD |
| M0.4 | - | in force | REQ-CI-490, REQ-CI-573, REQ-CI-574; owed: TEST |
| M0.5 | 2026-12-22 | in force | REQ-CI-336 |
| M0.6 | - | in force | owed: TEST |
| M0.7 | - | in force | REQ-CI-415, REQ-CI-417, REQ-CI-422 |
| M0.8 | - | in force | REQ-CI-415, REQ-CI-422 |
| M0.9 | 2026-12-22 | superseded by M0.28 | REQ-CI-444 |
| M0.10 | - | in force | REQ-CI-440 |
| M0.11 | 2026-12-22 | superseded by M2.14 | owed: RELEASE |
| M0.12 | - | in force | owed: BUILD |
| M0.13 | 2026-12-20 | in force | owed: TEST, CLUSTER |
| M0.14 | - | in force | none: a review practice per block |
| M0.15 | - | in force | none: a status page for planning |
| M0.16 | - | in force | REQ-CI-503; owed: TEST |
| M0.17 | - | in force | REQ-CI-428, REQ-CI-478; owed: TEST |
| M0.18 | - | in force | none: every area it names records why it yields none there |
| M0.19 | - | in force | owed: BUILD, CLI |
| M0.20 | 2026-12-22 | in force | REQ-CI-330, REQ-CI-520 |
| M0.21 | 2026-12-21 | in force | owed: TEST |
| M0.22 | - | in force | REQ-CI-426; owed: TEST |
| M0.23 | - | in force | REQ-VAULT-249; owed: TEST |
| M0.24 | - | in force | none: an overview page for the owner's acceptance |
| M0.25 | - | in force | owed: TEST |
| M0.26 | 2026-12-22 | in force | REQ-CI-415 |
| M0.27 | - | in force | REQ-CI-31, REQ-CI-485, REQ-CI-486 |
| M0.28 | 2026-12-22 | in force | REQ-CI-429, REQ-CI-439, REQ-CI-521 |
| M0.29 | - | in force | none: an overview page of the tests for the owner |
| M0.30 | - | in force | owed: TEST |
| M0.31 | 2026-12-22 | in force | REQ-BOOT-159, REQ-UPDATE-180, REQ-VAULT-57; owed: TEST, BACKUP, STORAGE |
| M0.32 | - | in force | REQ-UPDATE-181, REQ-VAULT-57; owed: TEST, INSTALL, BACKUP |
| M0.33 | 2026-12-20 | in force | REQ-UPDATE-182; owed: TEST |
| M0.34 | 2026-12-22 | in force | owed: SCAN, BUILD |
| M0.35 | 2026-12-13 | in force | REQ-API-4, REQ-API-5; owed: DOCS |
| M0.36 | - | in force | owed: CLI, TEST |
| M0.37 | 2026-12-20 | in force | owed: TEST, FLEET |
| M0.38 | 2026-12-20 | superseded by [0200](../decisions/0200-the-ci-in-rust.md) | none: every area it names records why it yields none there |
| M0.39 | - | in force | none: every area it names records why it yields none there |
| M0.40 | - | in force | REQ-CI-339 |
| M0.41 | 2026-12-22 | in force | REQ-CI-9, REQ-CI-10, REQ-CI-11, REQ-CI-430, REQ-CI-431 |
| M0.42 | - | in force | owed: CLI, TEST |
| M0.43 | - | in force | owed: BUILD |
| M0.44 | - | in force | REQ-CI-802, REQ-CI-803, REQ-CI-804; owed: TEST |
| M0.45 | - | in force | owed: TEST |
| M0.46 | 2026-12-13 | in force | owed: TEST |
| M0.47 | 2026-12-13 | in force | REQ-SIGN-73; owed: TEST |
| M0.48 | - | in force | owed: CLI, BUILD |
| M0.49 | - | in force | REQ-SIGN-142, REQ-API-6, REQ-API-7; owed: BUS, CONFIG |
| M0.50 | 2026-12-22 | in force | owed: TEST |
| M0.51 | 2026-12-18 | in force | owed: TEST |
| M0.52 | - | in force | REQ-CI-423 |
| M0.53 | - | in force | owed: CRYPTO, TEST |
| M0.54 | 2026-12-20 | in force | none: every area it names records why it yields none there |
| M0.55 | - | in force | owed: TEST |
| M0.56 | 2026-12-20 | in force | owed: CLI, TEST |
| M0.57 | - | in force | owed: TEST |
| M0.58 | - | in force | REQ-CI-493; owed: TEST, RELEASE |
| M0.59 | - | in force | owed: TEST |
| M0.60 | - | in force | owed: TEST |
| M0.61 | - | in force | REQ-UPDATE-77; owed: TEST, NET |
| M0.62 | - | in force | owed: TEST, FLEET |
| M0.63 | - | in force | REQ-FIREWALL-169; owed: TEST |
| M0.64 | - | in force | owed: TEST, NET |
| M0.66 | 2026-12-22 | in force | REQ-CI-506; owed: DATABASE |
| M0.67 | 2026-12-22 | in force | owed: DATABASE |
| M0.68 | 2026-12-22 | in force | none: a revision of the standards M0.66 and M0.67, whose rows carry them |
| M0.69 | - | in force | owed: DATABASE |
| M0.70 | - | in force | owed: DATABASE |
| M0.71 | - | in force | owed: DATABASE |
| M0.72 | - | in force | owed: TEST |
| M0.73 | 2026-12-20 | in force | owed: TEST |
| M0.74 | - | in force | owed: TEST |
| M0.75 | - | in force | owed: TEST |
| M0.76 | - | in force | owed: TEST |
| M0.77 | 2026-12-22 | in force | REQ-BOOT-165; owed: BUILD, IMAGE |
| M0.78 | 2026-12-20 | in force | owed: TEST |
| M0.79 | - | in force | REQ-CI-343, REQ-CI-349 |
| M0.80 | - | in force | REQ-CI-330, REQ-CI-351, REQ-CI-353, REQ-CI-355, REQ-CI-356, REQ-CI-359, REQ-CI-370, REQ-CI-377, REQ-CI-517, REQ-CI-577 |
| M0.81 | - | in force | REQ-CI-341, REQ-CI-353, REQ-CI-354, REQ-CI-379, REQ-CI-381, REQ-CI-382, REQ-CI-383 |
| M0.82 | 2026-12-22 | in force | REQ-CI-22, REQ-CI-346, REQ-CI-385 |
| M0.83 | - | in force | REQ-CI-22, REQ-CI-379; owed: DEP |
| M0.84 | - | in force | REQ-CI-42 |
| M0.85 | - | in force | REQ-CI-349, REQ-CI-527 |
| M0.86 | 2026-12-22 | in force | REQ-CI-58, REQ-CI-60, REQ-CI-62, REQ-CI-63, REQ-CI-65, REQ-CI-572; owed: DEP |
| M0.87 | 2026-12-24 | in force | REQ-CI-346, REQ-CI-399, REQ-CI-402, REQ-CI-485, REQ-CI-488, REQ-CI-610, REQ-CI-611, REQ-CI-612, REQ-CI-613, REQ-CI-614, REQ-CI-638 |
| M0.88 | 2026-12-24 | in force | REQ-CI-652 |
| M0.89 | 2026-12-24 | in force | REQ-CI-346, REQ-CI-653 |
| M0.90 | - | in force | owed: CLI |
| M0.91 | - | in force | owed: CRYPTO |
| M0.92 | - | in force | owed: INSTALL, CLI |
| M0.93 | - | in force | owed: TEST |
| M0.94 | 2026-12-20 | superseded by [0156](../decisions/0156-simplification-audit-first-measured-cuts.md) | REQ-BOOT-23, REQ-BOOT-24 |
| M0.103 | - | in force | REQ-CI-362; owed: TEST |
| M0.102 | - | in force | owed: TEST, SEC |
| M0.101 | - | in force | REQ-CI-419, REQ-CI-421, REQ-CI-620, REQ-CI-621 |
| M0.111 | - | in force | REQ-CI-504; owed: DOCS |
| M0.112 | - | in force | owed: OBSERVE, TEST |
| M0.100 | - | in force | REQ-CI-446, REQ-CI-447, REQ-CI-448; owed: TEST |
| M0.105 | - | in force | owed: DESKTOP, TEST |
| M0.106 | - | in force | owed: TEST |
| M0.107 | - | in force | owed: TEST, BUILD |
| M0.108 | - | in force | owed: TEST, MODULE |
| M0.109 | - | in force | owed: SEC, TEST |
| M0.110 | - | in force | owed: TEST |
| M0.113 | - | in force | REQ-CI-451 |
| M0.114 | - | in force | owed: DESKTOP, TEST |
| M0.104 | - | in force | REQ-FIREWALL-164; owed: TEST, NET |
| M0.115 | - | in force | owed: TEST, DESKTOP |
| M0.116 | - | in force | owed: TEST |
| M0.125 | - | in force | REQ-CI-387, REQ-CI-388, REQ-PERM-157 |
| M0.144 | - | in force | owed: TEST, CLI |
| M0.124 | - | in force | REQ-CI-418, REQ-CI-420, REQ-CI-482, REQ-SEC-1, REQ-CI-600 |
| M0.143 | - | in force | owed: DESKTOP |
| M0.117 | - | in force | owed: TEST, NET |
| M0.118 | - | in force | owed: TEST |
| M0.120 | - | in force | owed: TEST |
| M0.121 | - | in force | owed: IMAGE, MODULE |
| M0.122 | - | in force | owed: MODULE, CONFIG, BUILD |
| M0.156 | - | in force | REQ-VAULT-41, REQ-VAULT-47, REQ-VAULT-50; owed: CRYPTO |
| M0.160 | - | in force | owed: DOCS |
| M0.157 | - | in force | REQ-CI-433; owed: TEST |
| M0.175 | - | in force | owed: DESKTOP, TEST |
| M0.176 | - | in force | owed: DESKTOP, TEST |
| M0.177 | - | in force | owed: DESKTOP, TEST |
| M0.178 | - | in force | REQ-LOGIN-79, REQ-LOGIN-80; owed: DESKTOP |
| M0.119 | - | in force | REQ-CI-505, REQ-CI-506, REQ-CI-507, REQ-CI-509, REQ-CI-510, REQ-CI-511, REQ-CI-512, REQ-CI-513, REQ-CI-514, REQ-CI-516, REQ-CI-517 |
| M0.159 | - | in force | REQ-CI-13, REQ-CI-368, REQ-CI-397, REQ-CI-398 |
| M0.179 | - | in force | none: a monthly review of measured bounds |
| M0.154 | - | in force | owed: NET |
| M0.158 | - | in force | owed: SCAN, NET |
| M0.191 | - | in force | owed: DESKTOP, TEST |
| M0.291 | - | in force | REQ-CI-609 |
| M0.292 | - | in force | REQ-CI-615, REQ-CI-616, REQ-CI-617, REQ-CI-618, REQ-CI-638 |
| M0.128 | - | in force | owed: TEST |
| M0.129 | - | in force | REQ-CI-69, REQ-CI-70, REQ-CI-71 |
| M0.130 | - | in force | owed: TEST |
| M0.131 | - | in force | REQ-CI-461, REQ-CI-473, REQ-CI-474, REQ-CI-475, REQ-CI-476, REQ-CI-477 |
| M0.132 | - | in force | REQ-CI-425 |
| M0.133 | - | in force | REQ-CI-441 |
| M0.134 | - | in force | REQ-CI-454, REQ-CI-455, REQ-CI-456, REQ-CI-457, REQ-CI-458, REQ-CI-606, REQ-CI-673, REQ-CI-674 |
| M0.135 | - | in force | REQ-CI-436 |
| M0.136 | - | in force | REQ-UPDATE-180, REQ-VAULT-57; owed: TEST, STORAGE |
| M0.137 | - | in force | REQ-CI-628 |
| M0.138 | - | in force | owed: TEST |
| M0.139 | - | in force | REQ-SIMULATION-1, REQ-SIMULATION-2, REQ-SIMULATION-3, REQ-SIMULATION-4, REQ-SIMULATION-5, REQ-SIMULATION-6, REQ-SIMULATION-7; owed: TEST, STORAGE, CLUSTER, NET |
| M0.140 | - | in force | REQ-CI-437 |
| M0.141 | - | in force | owed: DESKTOP, TEST |
| M0.142 | - | in force | owed: DESKTOP, TEST |
| M0.155 | - | in force | REQ-CI-468; owed: TEST |
| M0.145 | - | in force | owed: MODULE, TEST |
| M0.146 | - | in force | owed: TEST |
| M0.147 | - | in force | REQ-CI-501 |
| M0.150 | - | in force | REQ-CI-373, REQ-CI-575, REQ-CI-678; owed: TEST |
| M0.151 | - | in force | owed: DATABASE |
| M0.152 | - | in force | owed: TEST |
| M0.181 | - | in force | REQ-CI-20, REQ-CI-502 |
| M0.182 | - | in force | REQ-CI-8 |
| M0.189 | - | in force | owed: DESKTOP |
| M0.250 | - | in force | REQ-CI-787 |
| M0.408 | - | in force | REQ-CI-785 |
| M0.411 | - | in force | REQ-CI-778, REQ-CI-779, REQ-CI-780, REQ-CI-781 |
| M0.435 | - | in force | REQ-CI-799, REQ-CI-800, REQ-CI-801 |
| M0.510 | - | in force | REQ-CI-509, REQ-CI-6098 |
| M1.1 | - | in force | none: recording decisions and questions, bookkeeping |
| M1.2 | - | in force | none: bookkeeping of decided.md |
| M1.3 | 2026-12-22 | in force | none: writing rules into CONTRIBUTING, bookkeeping |
| M1.4 | - | in force | none: marking superseded documents, bookkeeping |
| M1.5 | 2026-12-20 | superseded by Q-339 | none: an architecture review |
| M1.6 | - | in force | owed: MODULE, CONTAINER |
| M1.7 | 2026-12-16 | in force | REQ-TESTIMAGE-4; owed: TEST, IDENTITY |
| M1.8 | - | in force | REQ-FIREWALL-48; owed: MODULE |
| M1.9 | 2026-12-20 | in force | none: recording decisions, bookkeeping |
| M1.10 | 2026-12-20 | in force | none: recording decisions, bookkeeping |
| M1.11 | 2026-12-20 | in force | none: re-planning the roadmap |
| M2.1 | - | in force | owed: RELEASE, BUILD |
| M2.2 | - | in force | REQ-SIGN-34; owed: BUILD |
| M2.3 | 2026-12-13 | superseded by [0069](../decisions/0069-a-debian-package-for-debian-13.md) | owed: RELEASE |
| M2.4 | 2026-12-20 | in force | owed: RELEASE |
| M2.5 | 2026-12-20 | in force | owed: RELEASE |
| M2.6 | 2026-12-20 | in force | owed: DEP, FORMAT, RELEASE |
| M2.7 | 2026-12-25 | in force | REQ-BUILD-717; owed: BUILD |
| M2.8 | - | in force | REQ-PERM-31, REQ-PERM-34; owed: BUILD |
| M2.9 | 2026-12-22 | in force | REQ-SIGN-131; owed: RELEASE |
| M2.10 | 2026-12-20 | in force | owed: BUILD, RELEASE |
| M2.11 | 2026-12-20 | in force | owed: RELEASE, CLI |
| M2.12 | - | in force | REQ-SIGN-95, REQ-SIGN-126, REQ-SIGN-132; owed: RELEASE |
| M2.13 | - | in force | REQ-SIGN-133; owed: RELEASE |
| M2.14 | 2026-12-24 | in force | REQ-SIGN-128, REQ-SIGN-129, REQ-SIGN-160, REQ-SIGN-162; owed: RELEASE |
| M2.15 | - | in force | owed: RELEASE, BUILD |
| M2.20 | - | in force | REQ-SIGN-137 |
| M2.21 | - | in force | owed: RELEASE |
| M2.34 | - | in force | owed: BUILD |
| M3.1 | 2026-12-22 | in force | owed: CONFIG |
| M3.2 | 2026-12-17 | superseded by Q-518 | owed: CONFIG |
| M3.3 | 2026-12-17 | superseded by Q-518 | owed: CLI, CONFIG |
| M3.4 | 2026-12-13 | in force | owed: CLI |
| M3.5 | 2026-12-16 | in force | REQ-VAULT-244, REQ-VAULT-245; owed: IDENTITY, CLI |
| M3.6 | - | in force | owed: CONFIG, CLI |
| M3.7 | 2026-12-22 | superseded by M3.27 | owed: CONFIG |
| M3.8 | 2026-12-14 | in force | REQ-DOCS-267; owed: CONFIG, DOCS |
| M3.9 | - | in force | REQ-VAULT-231, REQ-VAULT-233; owed: CONFIG |
| M3.10 | 2026-12-12 | in force | owed: CONFIG, FLEET |
| M3.11 | - | in force | owed: CONFIG, NET |
| M3.12 | - | in force | owed: BUILD |
| M3.13 | 2026-12-13 | superseded by Q-400 | owed: BUILD |
| M3.14 | 2026-12-26 | in force | REQ-UPDATE-227, REQ-UPDATE-228; owed: BUILD, CONFIG |
| M3.15 | - | in force | owed: MODULE, SEC |
| M3.16 | - | in force | owed: TEST |
| M3.17 | 2026-12-12 | superseded by Q-345 | REQ-VAULT-139, REQ-VAULT-149; owed: IDENTITY |
| M3.18 | - | in force | owed: MODULE |
| M3.19 | 2026-12-16 | in force | REQ-STATUS-12; owed: CLI |
| M3.20 | 2026-12-22 | superseded by M3.62 | owed: CLI |
| M3.21 | 2026-12-22 | in force | owed: CLI |
| M3.22 | 2026-12-22 | in force | REQ-PERM-53; owed: MODULE, SEC |
| M3.23 | 2026-12-20 | in force | owed: CLI, DOCS, FLEET |
| M3.24 | - | in force | owed: TEST |
| M3.25 | 2026-12-12 | superseded by Q-367 | owed: TEST |
| M3.26 | 2026-12-20 | in force | owed: CONFIG, NET |
| M3.27 | 2026-12-22 | in force | owed: CONFIG |
| M3.28 | - | in force | REQ-FIREWALL-27, REQ-FIREWALL-40, REQ-FIREWALL-41, REQ-FIREWALL-170; owed: CONFIG |
| M3.29 | 2026-12-14 | in force | owed: CONFIG |
| M3.30 | - | superseded by [0154](../decisions/0154-one-taxonomy-of-findings.md) | owed: CONFIG |
| M3.31 | 2026-12-20 | in force | REQ-CI-500, REQ-CI-504, REQ-CI-538, REQ-CI-543, REQ-CI-544, REQ-CI-545 |
| M3.32 | - | in force | owed: TEST |
| M3.33 | - | in force | REQ-VAULT-65; owed: CONFIG |
| M3.34 | - | in force | REQ-PERM-15; owed: CONFIG |
| M3.35 | 2026-12-21 | in force | REQ-LOGIN-92, REQ-PERM-14, REQ-PERM-30; owed: CONFIG, IDENTITY |
| M3.36 | - | in force | REQ-LOGIN-130, REQ-PERM-48 |
| M3.37 | - | in force | owed: CONFIG, NET, IDENTITY |
| M3.38 | - | in force | owed: CONFIG, IDENTITY |
| M3.39 | 2026-12-20 | in force | owed: CLI, DOCS |
| M3.40 | 2026-12-20 | in force | owed: CLI |
| M3.41 | 2026-12-16 | in force | owed: CLI |
| M3.42 | 2026-12-22 | in force | owed: CLI |
| M3.43 | - | in force | REQ-SIGN-62, REQ-VAULT-246; owed: CLI |
| M3.44 | 2026-12-20 | in force | REQ-VAULT-246; owed: CLI, INSTALL |
| M3.45 | 2026-12-22 | in force | owed: CLI |
| M3.46 | - | in force | owed: CLI, DOCS |
| M3.47 | - | in force | REQ-FIREWALL-171; owed: CONFIG |
| M3.48 | - | in force | owed: CONFIG |
| M3.49 | 2026-12-22 | in force | owed: CONFIG |
| M3.50 | 2026-12-17 | superseded by Q-518 | owed: MODULE, CONFIG |
| M3.51 | 2026-12-20 | in force | owed: IMAGE, PERIPHERAL |
| M3.52 | - | in force | owed: CONFIG, CLI |
| M3.53 | - | in force | owed: CONFIG |
| M3.54 | - | in force | owed: CONFIG |
| M3.55 | - | in force | owed: NET, CONFIG |
| M3.56 | - | in force | owed: CONFIG |
| M3.57 | - | in force | owed: CONFIG, DOCS |
| M3.58 | 2026-12-22 | in force | owed: CONFIG |
| M3.59 | - | in force | owed: CONFIG |
| M3.60 | - | in force | owed: MODULE, CONFIG |
| M3.61 | - | in force | owed: CLI, CONFIG |
| M3.62 | 2026-12-22 | in force | owed: CLI |
| M3.63 | - | in force | owed: DOCS |
| M3.64 | - | in force | owed: CLI, TEST |
| M3.65 | - | in force | owed: CLI, TEST, INSTALL |
| M3.66 | 2026-12-22 | in force | owed: CLI, NET, TEST |
| M3.67 | - | in force | owed: CLI, TEST |
| M3.68 | - | in force | owed: CLI, NET |
| M3.69 | - | in force | owed: DOCS, TEST |
| M3.70 | - | in force | owed: CLI, TEST |
| M3.71 | - | in force | owed: CLI |
| M3.72 | - | in force | owed: CLI, TEST |
| M3.73 | 2026-12-20 | in force | owed: INSTALL, CLI |
| M3.74 | - | in force | REQ-VAULT-267, REQ-VAULT-268; owed: CLI |
| M3.75 | - | in force | owed: TEST |
| M3.76 | - | in force | owed: CONFIG, IMAGE |
| M3.77 | 2026-12-21 | in force | owed: DESKTOP, CONFIG |
| M3.78 | 2026-12-22 | in force | REQ-CI-411, REQ-CI-504 |
| M3.79 | 2026-12-22 | in force | REQ-CI-347, REQ-CI-578, REQ-CI-579 |
| M3.80 | - | in force | REQ-BOOT-164, REQ-UPDATE-184; owed: IMAGE |
| M3.81 | 2026-12-22 | in force | REQ-CI-577 |
| M3.82 | - | in force | REQ-CI-597, REQ-CI-599 |
| M3.83 | 2026-12-20 | in force | REQ-CI-580, REQ-CI-598; owed: TEST |
| M3.84 | 2026-12-20 | in force | REQ-CI-581; owed: TEST |
| M3.85 | 2026-12-20 | in force | REQ-CI-582 |
| M3.86 | 2026-12-22 | in force | owed: DESKTOP |
| M3.87 | 2026-12-22 | superseded by M3.86 | owed: DESKTOP, DOCS |
| M3.88 | 2026-12-20 | in force | REQ-CI-540, REQ-CI-542, REQ-CI-585; owed: DEP |
| M3.89 | 2026-12-22 | in force | REQ-CI-428 |
| M3.90 | - | in force | REQ-CI-576; owed: CONFIG |
| M3.91 | - | in force | owed: NET |
| M3.92 | 2026-12-20 | in force | owed: FORMAT, TEST |
| M3.93 | - | in force | REQ-CI-411 |
| M3.94 | 2026-12-20 | superseded by [0200](../decisions/0200-the-ci-in-rust.md) | none: every area it names records why it yields none there |
| M3.95 | - | in force | owed: MODULE |
| M3.96 | - | in force | owed: BUILD |
| M3.97 | - | in force | owed: CONFIG, BUILD |
| M3.98 | - | in force | owed: TEST |
| M3.99 | 2026-12-22 | in force | none: every area it names records why it yields none there |
| M3.100 | - | in force | REQ-CI-578, REQ-CI-583 |
| M3.101 | - | in force | REQ-DEP-19, REQ-DEP-20, REQ-DEP-21 |
| M3.102 | 2026-12-20 | in force | owed: DEP |
| M3.103 | - | in force | owed: CONFIG |
| M3.104 | - | in force | REQ-CI-6089; owed: FORMAT, DEP |
| M3.105 | - | in force | owed: DOCS |
| M3.107 | - | in force | owed: BUILD |
| M3.108 | - | in force | REQ-RESOURCE-13; owed: BUILD, FLEET |
| M3.109 | - | in force | REQ-MIGRATIONS-67, REQ-MIGRATIONS-72; owed: FLEET, BUILD |
| M3.110 | - | in force | owed: BUILD, MODULE |
| M3.111 | 2026-12-22 | in force | owed: BUILD, NET |
| M3.113 | - | in force | REQ-VAULT-215; owed: CLI, OBSERVE |
| M3.114 | - | in force | owed: CLI |
| M3.121 | - | in force | owed: TEST |
| M3.120 | - | in force | owed: CONFIG, STORAGE |
| M3.184 | - | in force | owed: DOCS, CONFIG |
| M3.176 | - | in force | REQ-CI-459; owed: CONFIG |
| M3.177 | - | in force | owed: CONFIG, NET |
| M3.178 | - | in force | owed: CONFIG |
| M3.179 | - | in force | owed: CONFIG |
| M3.180 | - | in force | owed: CONFIG |
| M3.183 | - | in force | REQ-CI-6097; owed: CONFIG, CLI |
| M3.136 | - | in force | REQ-RESOURCE-15, REQ-RESOURCE-18; owed: MODULE, BUILD |
| M3.163 | - | in force | REQ-RESOURCE-1, REQ-RESOURCE-20, REQ-RESOURCE-21, REQ-RESOURCE-22 |
| M3.175 | - | in force | owed: TEST |
| M3.186 | - | in force | owed: CRYPTO, TEST |
| M3.187 | - | in force | owed: TEST |
| M3.122 | - | in force | owed: TEST |
| M3.123 | - | in force | owed: CLI, CONFIG |
| M3.124 | - | in force | owed: TEST |
| M3.125 | - | in force | owed: CONFIG, MODULE |
| M3.126 | - | in force | owed: CONFIG, FLEET |
| M3.127 | - | in force | owed: IMAGE, OBSERVE |
| M3.128 | - | in force | owed: CONFIG, MODULE |
| M3.130 | - | in force | owed: BUILD, CLI |
| M3.131 | - | in force | owed: CONFIG |
| M3.133 | - | in force | REQ-CI-485, REQ-CI-572 |
| M3.134 | - | in force | owed: MODULE |
| M3.151 | - | in force | REQ-TESTIMAGE-6; owed: TEST, CONFIG |
| M3.228 | - | in force | REQ-CI-624 |
| M3.253 | - | in force | REQ-ENGINE-5, REQ-ENGINE-7 |
| M3.302 | - | in force | owed: TEST, CONTAINER |
| M4.1 | - | in force | REQ-SIGN-1, REQ-SIGN-40; owed: DEP |
| M4.2 | - | in force | owed: DEP |
| M4.3 | 2026-12-22 | in force | owed: SCAN |
| M4.4 | 2026-12-22 | superseded by M4.82 | owed: SCAN |
| M4.5 | 2026-12-22 | superseded by [0162](../decisions/0162-one-software-advisory-step.md) | owed: SCAN, CONFIG |
| M4.6 | 2026-12-20 | in force | owed: SCAN, CONFIG |
| M4.7 | 2026-12-20 | in force | owed: TEST, SEC |
| M4.8 | 2026-12-20 | in force | REQ-COMPLIANCE-2; owed: DOCS, SEC |
| M4.9 | 2026-12-20 | in force | REQ-SIGN-39; owed: SEC |
| M4.10 | - | in force | REQ-SIGN-46; owed: IMAGE |
| M4.11 | 2026-12-22 | superseded by M4.73 | owed: MODULE, SEC |
| M4.12 | 2026-12-22 | in force | owed: CRYPTO |
| M4.13 | 2026-12-13 | superseded by [0074](../decisions/0074-the-cryptography-crate.md) | REQ-SIGN-60, REQ-SIGN-94; owed: CRYPTO |
| M4.14 | - | in force | owed: CRYPTO |
| M4.15 | - | in force | owed: CRYPTO, CONFIG |
| M4.16 | - | in force | REQ-SIGN-93; owed: CRYPTO |
| M4.17 | - | in force | owed: CRYPTO, DEP |
| M4.18 | 2026-12-20 | in force | REQ-VAULT-172; owed: CRYPTO |
| M4.19 | 2026-12-20 | in force | REQ-SIGN-93, REQ-VAULT-207; owed: IDENTITY, CRYPTO |
| M4.20 | 2026-12-20 | in force | REQ-SIGN-93, REQ-SIGN-143; owed: IDENTITY |
| M4.21 | 2026-12-16 | superseded by Q-491 | REQ-SIGN-125 |
| M4.22 | - | in force | owed: NET, CRYPTO |
| M4.23 | - | in force | owed: CRYPTO |
| M4.24 | - | in force | REQ-LOGIN-97; owed: CRYPTO, BACKUP |
| M4.25 | - | in force | REQ-SEC-244, REQ-SEC-245, REQ-SEC-246, REQ-SEC-247, REQ-SEC-248; owed: CRYPTO, IMAGE |
| M4.26 | - | in force | REQ-SIGN-59 |
| M4.27 | 2026-12-22 | in force | REQ-SIGN-84, REQ-SIGN-144 |
| M4.28 | 2026-12-20 | in force | owed: NET |
| M4.29 | 2026-12-20 | in force | REQ-PPPOE-9; owed: NET |
| M4.30 | 2026-12-15 | superseded by Q-454 | owed: BACKUP |
| M4.31 | - | in force | owed: IDENTITY, CRYPTO |
| M4.32 | - | in force | REQ-SIGN-75 |
| M4.33 | - | in force | owed: CRYPTO, SEC |
| M4.34 | 2026-12-20 | in force | owed: CRYPTO |
| M4.35 | - | in force | REQ-SIGN-9, REQ-SIGN-22, REQ-SIGN-23, REQ-SIGN-24; owed: BUILD |
| M4.36 | - | in force | owed: IMAGE, CRYPTO |
| M4.37 | 2026-12-22 | superseded by M4.39 | owed: RELEASE, CRYPTO |
| M4.38 | 2026-12-22 | superseded by M4.39 | owed: NET, CRYPTO |
| M4.39 | 2026-12-22 | in force | owed: CRYPTO |
| M4.40 | - | in force | owed: DOCS, CRYPTO |
| M4.41 | - | in force | REQ-SIGN-93 |
| M4.42 | 2026-12-16 | in force | owed: FLEET |
| M4.43 | 2026-12-22 | in force | owed: CONFIG, OBSERVE |
| M4.44 | - | in force | owed: CLI |
| M4.45 | 2026-12-20 | in force | owed: OBSERVE, VM, STORAGE |
| M4.46 | - | in force | REQ-VAULT-154, REQ-VAULT-155, REQ-VAULT-156, REQ-VAULT-157, REQ-VAULT-158, REQ-VAULT-159, REQ-VAULT-160, REQ-VAULT-161, REQ-VAULT-162, REQ-VAULT-163, REQ-VAULT-164, REQ-VAULT-165, REQ-VAULT-166; owed: OBSERVE |
| M4.47 | 2026-12-22 | in force | REQ-FIREWALL-172, REQ-FIREWALL-173; owed: CLI |
| M4.48 | amended 2026-12-25 | in force | REQ-VAULT-189; owed: IDENTITY |
| M4.49 | 2026-12-22 | in force | owed: BUILD |
| M4.50 | - | in force | owed: BACKUP |
| M4.51 | - | in force | owed: CLI |
| M4.52 | - | in force | owed: DOCS, TEST |
| M4.53 | - | in force | owed: CLI, TEST |
| M4.54 | 2026-12-21 | in force | REQ-LOGIN-103, REQ-VAULT-116, REQ-VAULT-253, REQ-VAULT-268 |
| M4.55 | 2026-12-20 | in force | REQ-FIREWALL-10, REQ-FIREWALL-55, REQ-FIREWALL-57, REQ-FIREWALL-87, REQ-FIREWALL-88, REQ-FIREWALL-89, REQ-FIREWALL-91, REQ-FIREWALL-92, REQ-FIREWALL-93, REQ-FIREWALL-94, REQ-FIREWALL-95, REQ-FIREWALL-96, REQ-FIREWALL-165 |
| M4.56 | 2026-12-22 | in force | REQ-UPDATE-93, REQ-UPDATE-94, REQ-UPDATE-95, REQ-UPDATE-104, REQ-UPDATE-107, REQ-UPDATE-113; owed: FLEET |
| M4.57 | - | in force | REQ-VAULT-190; owed: CRYPTO |
| M4.58 | 2026-12-24 | in force | REQ-VAULT-187, REQ-VAULT-232, REQ-VAULT-235 |
| M4.59 | 2026-12-25 | in force | REQ-VAULT-153, REQ-VAULT-335, REQ-VAULT-336; owed: IDENTITY |
| M4.60 | - | in force | REQ-BOOT-124, REQ-VAULT-113; owed: STORAGE |
| M4.61 | 2026-12-22 | superseded by M9.6 | owed: FLEET |
| M4.62 | - | in force | owed: CRYPTO |
| M4.63 | - | in force | owed: IDENTITY |
| M4.64 | 2026-12-22 | in force | REQ-UPDATE-187, REQ-UPDATE-188, REQ-VAULT-127; owed: INSTALL |
| M4.65 | 2026-12-22 | superseded by M4.67 | owed: DOCS |
| M4.66 | - | in force | REQ-VAULT-208; owed: IDENTITY |
| M4.67 | 2026-12-22 | in force | owed: DOCS |
| M4.68 | 2026-12-20 | in force | REQ-PERM-57 |
| M4.69 | - | in force | REQ-PERM-61, REQ-SIGN-145, REQ-TPM-4, REQ-TPM-5, REQ-TPM-7, REQ-TPM-8, REQ-TPM-9, REQ-TPM-10, REQ-TPM-14, REQ-TPM-15, REQ-TPM-16 |
| M4.70 | - | in force | REQ-PERM-62; owed: INSTALL |
| M4.71 | - | in force | REQ-FIREWALL-174, REQ-PERM-64 |
| M4.72 | - | in force | REQ-PERM-158 |
| M4.73 | 2026-12-22 | in force | owed: MODULE |
| M4.74 | 2026-12-20 | in force | owed: SCAN |
| M4.75 | 2026-12-22 | in force | owed: DEP, IMAGE |
| M4.76 | - | in force | owed: SEC |
| M4.77 | 2026-12-20 | in force | REQ-SYSCALL-86, REQ-SYSCALL-87; owed: SYSCALL |
| M4.78 | - | in force | REQ-UPDATE-111; owed: FLEET |
| M4.79 | - | in force | owed: SEC, DESKTOP |
| M4.80 | - | in force | REQ-SEC-12, REQ-SEC-13, REQ-SEC-24; owed: FORMAT, BUILD, CONTAINER |
| M4.81 | - | in force | none: research and a design; the build is M4.7's |
| M4.82 | 2026-12-22 | in force | owed: SCAN |
| M4.83 | 2026-12-22 | in force | REQ-RISK-1, REQ-RISK-2; owed: CONFIG, SCAN |
| M4.84 | 2026-12-22 | in force | owed: PERIPHERAL |
| M4.90 | - | in force | owed: SEC, STORAGE |
| M4.101 | - | in force | REQ-UPDATE-107, REQ-UPDATE-108, REQ-UPDATE-109; owed: FLEET |
| M4.102 | - | in force | owed: IMAGE, DEP |
| M4.95 | - | in force | REQ-RISK-1, REQ-RISK-2; owed: CONFIG |
| M4.96 | - | in force | none: a study ending in a decision record |
| M4.97 | - | in force | owed: TEST, SEC |
| M4.98 | - | in force | owed: PERIPHERAL |
| M4.99 | amended 2026-12-25 | in force | owed: PERIPHERAL |
| M4.100 | - | in force | owed: TEST, PERIPHERAL, DOCS |
| M4.103 | - | in force | REQ-UPDATE-7, REQ-VAULT-256; owed: MODULE |
| M4.117 | - | in force | owed: SCAN |
| M4.113 | - | in force | REQ-SEC-236 |
| M4.165 | 2026-12-25 | in force | REQ-IMAGE-341, REQ-IMAGE-342 |
| M4.199 | - | in force | owed: SCAN, CONTAINER |
| M4.205 | - | in force | REQ-FIREWALL-215 |
| M4.207 | - | in force | owed: VAULT, TPM |
| M4.228 | - | in force | REQ-IMAGE-346, REQ-SEC-243 |
| M4.233 | - | in force | REQ-LOGIN-169 |
| M4.202 | - | in force | owed: SEC, PERIPHERAL |
| M5.1 | 2026-12-20 | in force | REQ-SIGN-40; owed: CLUSTER |
| M5.2 | 2026-12-20 | superseded by M1.6 | owed: CONTAINER, CLUSTER |
| M5.3 | 2026-12-22 | in force | owed: CLUSTER, IDENTITY |
| M5.4 | 2026-12-20 | in force | owed: NET |
| M5.5 | 2026-12-22 | in force | REQ-VAULT-266; owed: NET, CLUSTER |
| M5.6 | 2026-12-20 | in force | owed: NET |
| M5.7 | 2026-12-20 | superseded by Q-632 | owed: NET |
| M5.8 | 2026-12-20 | in force | owed: NET |
| M5.9 | 2026-12-22 | in force | owed: CLUSTER, DATABASE |
| M5.10 | 2026-12-20 | superseded by [0063](../decisions/0063-one-machine-type.md) | owed: STORAGE, CLUSTER |
| M5.11 | 2026-12-20 | in force | owed: CLUSTER |
| M5.12 | 2026-12-20 | in force | owed: CLUSTER |
| M5.13 | - | in force | owed: CLUSTER |
| M5.14 | 2026-12-22 | in force | owed: CLUSTER |
| M5.15 | - | in force | owed: MODULE, PERIPHERAL |
| M5.16 | - | in force | owed: CONFIG, CLI |
| M5.17 | 2026-12-20 | in force | owed: CLUSTER, CLI, TEST |
| M5.18 | 2026-12-22 | superseded by M19.7 | owed: DATABASE, STORAGE |
| M5.19 | 2026-12-22 | in force | owed: CLUSTER |
| M5.20 | 2026-12-20 | in force | REQ-VAULT-248; owed: OBSERVE, STORAGE |
| M5.21 | 2026-12-22 | in force | owed: NET, CLUSTER |
| M5.22 | 2026-12-20 | in force | none: a measurement that decides a design |
| M5.23 | 2026-12-22 | in force | owed: CLUSTER, CONFIG |
| M5.24 | 2026-12-22 | in force | owed: CONFIG, CLUSTER |
| M5.25 | - | in force | owed: CONFIG, CLUSTER |
| M5.26 | 2026-12-20 | in force | owed: IMAGE, MODULE |
| M5.27 | 2026-12-20 | in force | owed: IMAGE |
| M5.28 | 2026-12-22 | in force | owed: NET |
| M5.29 | 2026-12-21 | in force | owed: DATABASE, CLUSTER, IDENTITY |
| M5.30 | 2026-12-20 | in force | owed: CLUSTER |
| M5.31 | 2026-12-20 | in force | owed: NET |
| M5.32 | 2026-12-20 | in force | owed: NET |
| M5.33 | 2026-12-20 | superseded by M5.87 | owed: CLUSTER, CONFIG |
| M5.34 | amended 2026-12-27 | superseded by [0311](../decisions/0311-no-plugins-and-no-webassembly.md), Q-709 | REQ-SIGN-43; owed: MODULE, BUILD, CONTAINER |
| M5.35 | amended 2026-12-27 | in force | REQ-SIGN-41; owed: CONTAINER, DEP |
| M5.36 | 2026-12-25 | in force | REQ-KMS-6, REQ-KMS-7, REQ-KMS-8, REQ-KMS-9, REQ-KMS-10, REQ-FORMAT-252, REQ-FORMAT-253; owed: CLUSTER |
| M5.37 | 2026-12-20 | in force | owed: CLUSTER |
| M5.38 | 2026-12-20 | in force | owed: CLUSTER, OBSERVE, BACKUP |
| M5.39 | 2026-12-20 | superseded by [0084](../decisions/0084-the-continuity-model.md) | owed: CLUSTER |
| M5.40 | 2026-12-20 | superseded by [0063](../decisions/0063-one-machine-type.md) | owed: CLUSTER, STORAGE |
| M5.41 | amended 2026-12-25 | in force | owed: TEST, CLUSTER, DOCS |
| M5.42 | 2026-12-20 | in force | owed: NET |
| M5.43 | 2026-12-20 | in force | owed: NET |
| M5.44 | 2026-12-20 | in force | REQ-NET-810; owed: NET, OBSERVE |
| M5.45 | 2026-12-22 | in force | owed: NET |
| M5.46 | 2026-12-20 | in force | owed: NET |
| M5.47 | 2026-12-16 | superseded by Q-492 | owed: NET |
| M5.48 | 2026-12-22 | in force | REQ-FIREWALL-151; owed: NET |
| M5.49 | 2026-12-22 | in force | REQ-FIREWALL-128, REQ-FIREWALL-136, REQ-FIREWALL-137, REQ-FIREWALL-149 |
| M5.50 | amended 2026-12-22 | in force | REQ-FIREWALL-87, REQ-FIREWALL-97 |
| M5.51 | amended 2026-12-16 | superseded by M5.72 | owed: NET, IDENTITY |
| M5.52 | amended 2026-12-16 | in force | owed: TEST, NET |
| M5.53 | amended 2026-12-25 | in force | owed: NET, SCAN |
| M5.54 | amended 2026-12-20 | in force | owed: NET, SCAN |
| M5.55 | amended 2026-12-16 | in force | REQ-FIREWALL-99, REQ-FIREWALL-102, REQ-FIREWALL-113, REQ-FIREWALL-122; owed: SCAN |
| M5.56 | - | in force | REQ-FIREWALL-123; owed: SCAN |
| M5.57 | - | in force | REQ-FIREWALL-98 |
| M5.58 | amended 2026-12-20 | in force | REQ-FIREWALL-82, REQ-FIREWALL-179, REQ-FIREWALL-180, REQ-FIREWALL-181, REQ-SIGN-33; owed: BUILD |
| M5.59 | - | in force | REQ-FIREWALL-98; owed: NET |
| M5.60 | amended 2026-12-20 | in force | REQ-FIREWALL-175; owed: NET |
| M5.61 | amended 2026-12-22 | in force | REQ-FIREWALL-176, REQ-FIREWALL-177, REQ-FIREWALL-178; owed: NET |
| M5.62 | amended 2026-12-27 | in force | REQ-FIREWALL-83, REQ-UPDATE-164; owed: FLEET |
| M5.63 | amended 2026-12-20 | in force | owed: NET, CRYPTO |
| M5.64 | amended 2026-12-16 | in force | REQ-FIREWALL-52, REQ-FIREWALL-54; owed: NET, CONFIG |
| M5.65 | - | in force | owed: MODULE, CLUSTER |
| M5.66 | - | in force | none: a decision record of research findings, bookkeeping alone |
| M5.67 | - | in force | REQ-FIREWALL-68; owed: NET |
| M5.68 | - | in force | owed: NET |
| M5.69 | - | in force | REQ-FIREWALL-72; owed: DOCS |
| M5.70 | - | in force | REQ-FIREWALL-181, REQ-FIREWALL-182 |
| M5.71 | - | in force | REQ-FIREWALL-71; owed: NET |
| M5.72 | amended 2026-12-22 | in force | owed: NET, IDENTITY |
| M5.73 | - | in force | owed: IDENTITY, NET, DOCS |
| M5.74 | - | in force | REQ-FIREWALL-190; owed: IDENTITY |
| M5.75 | - | in force | REQ-FIREWALL-72; owed: TEST |
| M5.76 | amended 2026-12-20 | in force | none: spikes whose findings inform other rows |
| M5.77 | - | in force | REQ-FIREWALL-183; owed: SCAN |
| M5.78 | - | in force | REQ-FIREWALL-82, REQ-FIREWALL-184, REQ-FIREWALL-185, REQ-FIREWALL-186 |
| M5.79 | amended 2026-12-22 | in force | REQ-FIREWALL-188; owed: SCAN |
| M5.80 | - | in force | owed: OBSERVE |
| M5.81 | - | in force | REQ-FIREWALL-179, REQ-FIREWALL-185, REQ-FIREWALL-188; owed: TEST |
| M5.82 | - | in force | REQ-FIREWALL-189 |
| M5.83 | - | in force | owed: DEP |
| M5.84 | amended 2026-12-21 | in force | owed: CLUSTER, DATABASE |
| M5.85 | - | in force | owed: CLUSTER, DATABASE |
| M5.86 | amended 2026-12-21 | superseded by M5.141 | owed: CLUSTER, DATABASE |
| M5.87 | - | in force | REQ-UPDATE-237; owed: CLUSTER, CONFIG |
| M5.88 | - | in force | owed: CLUSTER, SEC |
| M5.89 | - | in force | owed: CLUSTER |
| M5.90 | amended 2026-12-27 | in force | owed: CLUSTER, CRYPTO |
| M5.91 | amended 2026-12-21 | in force | owed: CLUSTER, DATABASE, CONFIG |
| M5.92 | amended 2026-12-22 | in force | owed: CLUSTER, NET, CRYPTO |
| M5.93 | - | in force | owed: IDENTITY, CLUSTER |
| M5.94 | - | in force | owed: IDENTITY, CLUSTER |
| M5.95 | - | in force | owed: IDENTITY, CLUSTER |
| M5.96 | - | in force | owed: CLUSTER |
| M5.97 | amended 2026-12-20 | in force | owed: OBSERVE, CLUSTER |
| M5.98 | - | in force | none: a measurement record of a component not adopted |
| M5.99 | - | in force | owed: OBSERVE |
| M5.100 | - | in force | REQ-PERM-165; owed: IDENTITY, OBSERVE |
| M5.101 | - | in force | owed: CLUSTER, CRYPTO |
| M5.102 | amended 2026-12-20 | in force | owed: TEST, CLUSTER |
| M5.103 | - | in force | owed: DOCS, CLUSTER |
| M5.104 | - | in force | owed: CLUSTER, CRYPTO, NET |
| M5.105 | amended 2026-12-27 | in force | owed: CLUSTER, SCAN |
| M5.106 | amended 2026-12-21 | in force | owed: CLUSTER, DATABASE, CRYPTO |
| M5.107 | - | in force | owed: OBSERVE |
| M5.108 | - | in force | owed: FLEET, CLUSTER |
| M5.109 | amended 2026-12-27 | in force | owed: CLUSTER, CRYPTO |
| M5.110 | - | in force | owed: CRYPTO, CLUSTER |
| M5.111 | - | in force | owed: CRYPTO, CLUSTER |
| M5.112 | - | in force | owed: CLUSTER, FORMAT |
| M5.113 | - | in force | owed: OBSERVE, SEC, CLUSTER |
| M5.114 | amended 2026-12-20 | in force | owed: CLUSTER |
| M5.115 | amended 2026-12-20 | in force | owed: CLUSTER, TEST |
| M5.116 | amended 2026-12-20 | in force | owed: CLUSTER, CONFIG, STORAGE |
| M5.117 | - | in force | owed: CLUSTER, CONFIG, VM |
| M5.118 | - | in force | owed: CLUSTER, FLEET |
| M5.119 | amended 2026-12-22 | in force | owed: CLUSTER |
| M5.120 | amended 2026-12-22 | in force | REQ-FIREWALL-85; owed: NET, CLUSTER |
| M5.121 | amended 2026-12-26 | in force | none: writing decision records and amendment notes, bookkeeping |
| M5.122 | - | in force | owed: NET |
| M5.123 | - | in force | owed: NET, CRYPTO |
| M5.124 | - | in force | REQ-FIREWALL-73, REQ-FIREWALL-74, REQ-SERVICES-16, REQ-SERVICES-18; owed: OBSERVE |
| M5.125 | - | in force | REQ-FIREWALL-75, REQ-FIREWALL-76, REQ-SERVICES-16, REQ-SERVICES-18; owed: NET, CONFIG |
| M5.126 | - | in force | REQ-FIREWALL-77; owed: CONFIG |
| M5.127 | - | in force | REQ-FIREWALL-80, REQ-FIREWALL-81, REQ-FIREWALL-185, REQ-FIREWALL-186, REQ-FIREWALL-187; owed: SEC |
| M5.128 | - | in force | REQ-FIREWALL-78 |
| M5.129 | - | in force | REQ-FIREWALL-79; owed: OBSERVE |
| M5.130 | - | in force | owed: NET |
| M5.131 | - | in force | REQ-FIREWALL-159; owed: NET, CONFIG |
| M5.132 | - | in force | owed: NET, CRYPTO |
| M5.133 | amended 2026-12-22 | in force | owed: NET, CRYPTO, DEP |
| M5.135 | - | in force | owed: DATABASE |
| M5.136 | - | in force | owed: DATABASE, CRYPTO |
| M5.137 | - | in force | owed: SYSCALL |
| M5.138 | - | in force | owed: DATABASE |
| M5.139 | - | in force | owed: DATABASE |
| M5.140 | - | in force | owed: DATABASE, IDENTITY, CRYPTO |
| M5.141 | - | in force | owed: DATABASE, CLUSTER |
| M5.142 | - | in force | owed: DATABASE, CLUSTER |
| M5.143 | - | in force | owed: DATABASE, NET |
| M5.144 | - | in force | owed: DATABASE, CONFIG |
| M5.145 | - | in force | owed: DATABASE, TEST |
| M5.146 | - | in force | owed: DATABASE |
| M5.147 | - | in force | owed: DATABASE, TEST |
| M5.148 | - | in force | owed: SEC, DATABASE |
| M5.149 | - | in force | owed: DATABASE, CLUSTER |
| M5.158 | - | in force | owed: IMAGE, BUILD |
| M5.159 | - | in force | REQ-FIREWALL-153, REQ-SYSCALL-105; owed: DEP |
| M5.160 | - | in force | REQ-FIREWALL-84; owed: MODULE, CLUSTER |
| M5.162 | - | in force | REQ-FIREWALL-191; owed: NET, CONFIG |
| M5.165 | amended 2026-12-27 | superseded by M5.200 | REQ-SIGN-44; owed: CONTAINER, FLEET |
| M5.166 | - | in force | owed: SEC, NET |
| M5.200 | - | in force | REQ-SIGN-44; owed: CONTAINER, CLUSTER |
| M5.201 | - | in force | owed: CONTAINER, FLEET |
| M5.202 | - | in force | owed: CONTAINER, BACKUP |
| M5.203 | - | in force | owed: CONTAINER, CLUSTER |
| M5.204 | - | in force | owed: CONTAINER, CLUSTER |
| M5.205 | - | in force | owed: CONTAINER, IMAGE |
| M5.206 | - | in force | owed: CONTAINER, SIGN |
| M5.207 | - | in force | owed: CONTAINER, TEST |
| M5.216 | - | in force | owed: SECRETS, CLUSTER |
| M5.217 | - | in force | owed: SECRETS, CLUSTER |
| M5.218 | amended 2026-12-26 | in force | owed: TEST, CLUSTER |
| M6.1 | amended 2026-12-12 | superseded by M6.5 | owed: IDENTITY, BUILD |
| M6.2 | amended 2026-12-12 | superseded by M6.9 | owed: IDENTITY, CLUSTER |
| M6.3 | amended 2026-12-12 | superseded by M6.14 | owed: IDENTITY |
| M6.4 | amended 2026-12-12 | superseded by M6.15 | owed: IDENTITY, OBSERVE |
| M6.5 | amended 2026-12-22 | in force | owed: IDENTITY, DEP |
| M6.6 | amended 2026-12-22 | in force | REQ-LOGIN-1; owed: IDENTITY |
| M6.7 | amended 2026-12-22 | in force | owed: IDENTITY, CRYPTO |
| M6.8 | - | in force | REQ-CI-415, REQ-CI-440; owed: IDENTITY |
| M6.9 | amended 2026-12-20 | in force | owed: IDENTITY, CLUSTER |
| M6.10 | - | in force | REQ-PERM-164; owed: IDENTITY |
| M6.11 | amended 2026-12-20 | in force | owed: IDENTITY |
| M6.12 | - | in force | owed: IDENTITY |
| M6.13 | - | in force | owed: IDENTITY |
| M6.14 | - | in force | REQ-LOGIN-68; owed: IDENTITY |
| M6.15 | amended 2026-12-22 | in force | owed: IDENTITY, OBSERVE |
| M6.16 | - | in force | owed: IDENTITY, OBSERVE |
| M6.17 | - | in force | owed: IDENTITY |
| M6.18 | amended 2026-12-13 | in force | owed: IDENTITY, FLEET |
| M6.19 | - | in force | owed: CLI, IDENTITY |
| M6.20 | amended 2026-12-20 | in force | owed: IDENTITY, NET |
| M6.21 | - | in force | owed: IDENTITY, CRYPTO |
| M6.22 | - | in force | owed: IDENTITY |
| M6.23 | - | in force | owed: IDENTITY, BACKUP |
| M6.24 | - | in force | owed: IDENTITY, CONTAINER |
| M6.25 | amended 2026-12-22 | in force | owed: IDENTITY |
| M6.26 | amended 2026-12-20 | in force | owed: IDENTITY |
| M6.27 | amended 2026-12-22 | in force | REQ-LOGIN-27, REQ-LOGIN-58; owed: STORAGE |
| M6.28 | - | in force | REQ-LOGIN-1, REQ-LOGIN-2, REQ-LOGIN-3, REQ-LOGIN-5, REQ-LOGIN-6, REQ-LOGIN-7, REQ-LOGIN-8, REQ-LOGIN-12, REQ-LOGIN-13, REQ-LOGIN-14, REQ-LOGIN-15, REQ-LOGIN-16, REQ-LOGIN-21, REQ-LOGIN-25, REQ-LOGIN-30, REQ-LOGIN-32, REQ-LOGIN-46; owed: IDENTITY |
| M6.29 | - | in force | REQ-LOGIN-22, REQ-LOGIN-23, REQ-LOGIN-24, REQ-LOGIN-29, REQ-LOGIN-31, REQ-LOGIN-34, REQ-LOGIN-137 |
| M6.30 | - | in force | REQ-CI-607, REQ-LOGIN-28; owed: CRYPTO |
| M7.1 | amended 2026-12-20 | in force | owed: OBSERVE |
| M7.2 | - | in force | owed: OBSERVE |
| M7.3 | amended 2026-12-22 | in force | owed: OBSERVE |
| M7.4 | - | in force | owed: OBSERVE |
| M7.5 | amended 2026-12-20 | in force | REQ-TESTIMAGE-4; owed: OBSERVE, CRYPTO |
| M7.6 | amended 2026-12-20 | in force | owed: OBSERVE |
| M7.7 | amended 2026-12-20 | in force | owed: OBSERVE |
| M7.8 | - | in force | owed: OBSERVE |
| M7.9 | - | in force | owed: OBSERVE, CLI |
| M7.10 | amended 2026-12-12 | superseded by M6.16 | owed: OBSERVE, IDENTITY |
| M7.11 | amended 2026-12-14 | in force | owed: OBSERVE, STORAGE |
| M7.12 | - | in force | owed: OBSERVE |
| M7.13 | amended 2026-12-20 | in force | owed: OBSERVE |
| M7.14 | amended 2026-12-16 | in force | owed: OBSERVE |
| M7.15 | - | in force | owed: OBSERVE, STORAGE |
| M7.16 | - | in force | owed: OBSERVE |
| M7.17 | amended 2026-12-15 | in force | REQ-FIREWALL-120; owed: OBSERVE |
| M7.18 | - | in force | REQ-OBSERVE-369, REQ-OBSERVE-370, REQ-OBSERVE-371, REQ-OBSERVE-372, REQ-OBSERVE-373, REQ-OBSERVE-374, REQ-OBSERVE-375; owed: CLI |
| M7.19 | amended 2026-12-22 | in force | REQ-PERM-161; owed: OBSERVE, SEC |
| M7.20 | - | in force | owed: OBSERVE |
| M7.21 | - | in force | owed: OBSERVE |
| M7.22 | - | in force | owed: OBSERVE |
| M7.23 | - | in force | owed: OBSERVE |
| M7.24 | amended 2026-12-22 | in force | owed: OBSERVE |
| M7.25 | amended 2026-12-20 | in force | owed: OBSERVE |
| M7.26 | amended 2026-12-20 | in force | owed: OBSERVE, CLUSTER |
| M7.27 | - | in force | owed: OBSERVE |
| M7.28 | - | in force | owed: TEST, OBSERVE |
| M7.29 | - | in force | REQ-BOOT-128, REQ-UPDATE-65 |
| M7.30 | amended 2026-12-20 | superseded by [0086](../decisions/0086-xdp-and-the-dhcp-limit.md) | owed: NET |
| M7.31 | - | in force | owed: MODULE |
| M7.32 | amended 2026-12-20 | superseded by M17.18 | owed: OBSERVE |
| M7.33 | amended 2026-12-20 | in force | REQ-BOOT-52, REQ-BOOT-141, REQ-BOOT-142, REQ-BOOT-143, REQ-BOOT-145, REQ-UPDATE-46, REQ-UPDATE-48 |
| M7.34 | amended 2026-12-20 | in force | REQ-BOOT-126, REQ-FIREWALL-86, REQ-VAULT-83, REQ-VAULT-84, REQ-VAULT-138; owed: NET |
| M7.35 | - | in force | owed: NET, STORAGE |
| M7.36 | - | in force | owed: NET, MODULE |
| M7.37 | amended 2026-12-22 | superseded by M0.31 | REQ-BOOT-159; owed: STORAGE |
| M7.38 | amended 2026-12-22 | superseded by M7.3 | owed: OBSERVE |
| M7.39 | - | in force | REQ-BOOT-160; owed: OBSERVE |
| M7.40 | - | in force | owed: NET, CLUSTER |
| M7.41 | - | in force | owed: NET |
| M7.42 | - | in force | owed: NET, IDENTITY |
| M7.43 | - | in force | owed: NET |
| M7.44 | amended 2026-12-22 | in force | owed: CLUSTER |
| M7.45 | - | in force | owed: TEST, OBSERVE |
| M7.46 | - | in force | owed: MODULE |
| M7.47 | amended 2026-12-20 | superseded by Q-514 | owed: OBSERVE |
| M7.48 | - | in force | owed: OBSERVE, VM |
| M7.49 | amended 2026-12-22 | in force | REQ-BOOT-58; owed: OBSERVE |
| M7.50 | amended 2026-12-20 | in force | owed: OBSERVE, NET |
| M7.51 | - | in force | owed: OBSERVE, CONFIG |
| M7.52 | - | in force | owed: OBSERVE, IMAGE |
| M7.53 | - | in force | owed: OBSERVE |
| M8.1 | amended 2026-12-12 | superseded by Q-367 | owed: INSTALL, STORAGE |
| M8.2 | amended 2026-12-20 | in force | REQ-BOOT-143, REQ-BOOT-144; owed: INSTALL |
| M8.3 | amended 2026-12-22 | superseded by M8.24 | owed: INSTALL |
| M8.4 | amended 2026-12-21 | in force | REQ-VAULT-86, REQ-VAULT-106, REQ-VAULT-110, REQ-VAULT-114, REQ-VAULT-115, REQ-VAULT-117, REQ-VAULT-118; owed: INSTALL, STORAGE |
| M8.5 | amended 2026-12-13 | in force | REQ-SIGN-59, REQ-SIGN-66; owed: INSTALL |
| M8.6 | amended 2026-12-20 | in force | owed: INSTALL, STORAGE |
| M8.7 | amended 2026-12-27 | superseded by M19.20 | owed: STORAGE |
| M8.8 | amended 2026-12-17 | in force | owed: INSTALL |
| M8.9 | - | in force | owed: INSTALL, TEST |
| M8.10 | amended 2026-12-22 | in force | REQ-SIGN-64; owed: INSTALL |
| M8.11 | amended 2026-12-20 | in force | owed: INSTALL, CLI |
| M8.12 | amended 2026-12-17 | in force | REQ-BOOT-137; owed: INSTALL, BUILD |
| M8.13 | amended 2026-12-20 | in force | REQ-BOOT-72, REQ-BOOT-89, REQ-BOOT-117, REQ-SIGN-77, REQ-SIGN-81, REQ-SIGN-82, REQ-VAULT-97, REQ-VAULT-115 |
| M8.14 | amended 2026-12-16 | in force | REQ-BOOT-131, REQ-BOOT-133; owed: INSTALL, IDENTITY |
| M8.15 | amended 2026-12-22 | in force | REQ-BOOT-156, REQ-BOOT-157, REQ-BOOT-158; owed: INSTALL |
| M8.16 | amended 2026-12-21 | in force | none: a one-time conversion of the test laptop by QA |
| M8.17 | amended 2026-12-20 | in force | owed: INSTALL |
| M8.18 | amended 2026-12-20 | in force | REQ-VAULT-112; owed: INSTALL |
| M8.19 | amended 2026-12-20 | superseded by M8.24 | REQ-BOOT-134; owed: INSTALL |
| M8.20 | amended 2026-12-21 | in force | REQ-VAULT-124 |
| M8.21 | amended 2026-12-20 | in force | REQ-VAULT-92, REQ-VAULT-93, REQ-VAULT-95, REQ-VAULT-98, REQ-VAULT-99, REQ-VAULT-100; owed: CONFIG |
| M8.22 | amended 2026-12-20 | in force | owed: INSTALL, NET |
| M8.23 | amended 2026-12-17 | in force | REQ-BOOT-26, REQ-BOOT-31, REQ-BOOT-32, REQ-BOOT-33, REQ-BOOT-37, REQ-BOOT-38, REQ-BOOT-39, REQ-BOOT-40 |
| M8.24 | amended 2026-12-22 | in force | REQ-BOOT-16, REQ-BOOT-18, REQ-BOOT-102, REQ-BOOT-103, REQ-BOOT-111, REQ-BOOT-115, REQ-VAULT-121, REQ-VAULT-269, REQ-VAULT-270; owed: INSTALL |
| M8.25 | - | in force | owed: INSTALL, FLEET |
| M8.26 | - | in force | owed: INSTALL, STORAGE |
| M8.27 | amended 2026-12-22 | in force | owed: INSTALL, IMAGE |
| M8.28 | amended 2026-12-20 | in force | owed: INSTALL, IMAGE, VM |
| M8.29 | - | in force | REQ-BOOT-101; owed: INSTALL |
| M8.30 | - | in force | REQ-BOOT-130, REQ-VAULT-125, REQ-VAULT-126; owed: INSTALL |
| M8.31 | - | in force | REQ-BOOT-116; owed: INSTALL |
| M8.32 | amended 2026-12-22 | in force | REQ-BOOT-18, REQ-BOOT-104, REQ-BOOT-108, REQ-BOOT-110, REQ-BOOT-111, REQ-BOOT-114; owed: INSTALL |
| M8.33 | - | in force | owed: INSTALL, NET |
| M8.34 | - | in force | owed: INSTALL, TEST |
| M8.35 | - | in force | REQ-BOOT-43; owed: INSTALL |
| M8.36 | - | in force | REQ-BOOT-38, REQ-BOOT-40, REQ-BOOT-63; owed: TEST |
| M8.38 | - | in force | owed: INSTALL, IDENTITY |
| M8.39 | - | in force | REQ-VAULT-107 |
| M8.40 | - | in force | owed: PERIPHERAL, INSTALL |
| M9.1 | amended 2026-12-22 | in force | REQ-BOOT-56, REQ-UPDATE-1, REQ-UPDATE-2, REQ-UPDATE-6, REQ-UPDATE-183 |
| M9.2 | amended 2026-12-20 | in force | owed: FLEET |
| M9.3 | amended 2026-12-20 | in force | REQ-SIGN-88; owed: FLEET |
| M9.4 | amended 2026-12-22 | in force | REQ-SIGN-46, REQ-SIGN-148; owed: FLEET, BUILD, SCAN |
| M9.5 | amended 2026-12-20 | in force | REQ-SIGN-70, REQ-SIGN-105, REQ-SIGN-119, REQ-SIGN-120, REQ-SIGN-121, REQ-SIGN-122, REQ-UPDATE-115, REQ-UPDATE-123, REQ-UPDATE-125, REQ-UPDATE-145; owed: FLEET |
| M9.6 | amended 2026-12-22 | in force | REQ-SIGN-118; owed: FLEET |
| M9.7 | amended 2026-12-16 | superseded by M9.28 | owed: CONTAINER, FLEET |
| M9.8 | amended 2026-12-12 | superseded by M18.9 | owed: IDENTITY |
| M9.9 | amended 2026-12-20 | in force | REQ-SIGN-45, REQ-UPDATE-45, REQ-UPDATE-159; owed: FLEET |
| M9.10 | amended 2026-12-12 | superseded by M10.23 | owed: BACKUP |
| M9.11 | - | in force | REQ-VAULT-145, REQ-VAULT-176; owed: IDENTITY |
| M9.12 | amended 2026-12-13 | superseded by Q-404 | REQ-BOOT-163; owed: NET |
| M9.13 | amended 2026-12-20 | superseded by M9.24 | owed: BUILD, FLEET |
| M9.14 | - | in force | owed: CLI, CONFIG |
| M9.15 | amended 2026-12-20 | in force | owed: SCAN, FLEET |
| M9.16 | amended 2026-12-25 | in force | REQ-MIGRATIONS-13, REQ-MIGRATIONS-56; owed: FLEET |
| M9.17 | amended 2026-12-16 | in force | owed: FLEET |
| M9.18 | - | in force | owed: FLEET |
| M9.19 | amended 2026-12-20 | in force | REQ-UPDATE-22, REQ-UPDATE-53, REQ-UPDATE-54, REQ-UPDATE-56, REQ-UPDATE-57, REQ-UPDATE-67, REQ-UPDATE-68, REQ-UPDATE-78, REQ-UPDATE-83, REQ-VAULT-122 |
| M9.20 | amended 2026-12-20 | in force | REQ-UPDATE-151; owed: FLEET |
| M9.21 | amended 2026-12-16 | superseded by Q-491 | owed: FLEET |
| M9.22 | amended 2026-12-20 | in force | REQ-FIREWALL-192, REQ-UPDATE-145; owed: FLEET |
| M9.23 | amended 2026-12-27 | in force | owed: FLEET, CLUSTER |
| M9.24 | amended 2026-12-20 | in force | owed: FLEET, BUILD |
| M9.25 | amended 2026-12-20 | in force | REQ-SIGN-76, REQ-VAULT-153, REQ-VAULT-187; owed: FLEET |
| M9.26 | amended 2026-12-20 | in force | owed: FLEET, CLUSTER |
| M9.27 | - | in force | owed: FLEET, CLUSTER |
| M9.28 | amended 2026-12-27 | in force | owed: FLEET |
| M9.29 | amended 2026-12-20 | in force | owed: OBSERVE, FLEET |
| M9.30 | amended 2026-12-20 | in force | owed: OBSERVE, CLUSTER |
| M9.31 | amended 2026-12-20 | in force | owed: FLEET, BUILD |
| M9.32 | amended 2026-12-20 | in force | owed: TEST, FLEET |
| M9.33 | - | in force | owed: FLEET |
| M9.34 | amended 2026-12-20 | in force | owed: FLEET |
| M9.35 | amended 2026-12-25 | in force | REQ-PLANE-25, REQ-PLANE-26, REQ-PLANE-27, REQ-PLANE-28; owed: FLEET |
| M9.36 | amended 2026-12-20 | in force | REQ-SIGN-146, REQ-SIGN-147, REQ-SIGN-148; owed: BUILD, FLEET |
| M9.37 | - | in force | REQ-PERM-159; owed: BUILD |
| M9.38 | - | in force | owed: FLEET, CONFIG |
| M9.39 | - | in force | owed: FLEET |
| M9.40 | amended 2026-12-20 | in force | owed: FLEET |
| M9.41 | - | in force | owed: FLEET, CONFIG |
| M9.42 | - | in force | owed: FLEET, CLI |
| M9.43 | - | in force | REQ-VAULT-184; owed: FLEET, IDENTITY |
| M9.44 | - | in force | owed: FLEET, BACKUP |
| M9.45 | - | in force | REQ-SIGN-118, REQ-SIGN-150; owed: FLEET |
| M9.46 | - | in force | owed: FLEET, TEST |
| M9.47 | amended 2026-12-20 | in force | REQ-UPDATE-124, REQ-UPDATE-161, REQ-UPDATE-162, REQ-UPDATE-163 |
| M9.48 | - | in force | owed: FLEET, BUILD |
| M9.49 | - | in force | owed: FLEET, BUILD |
| M9.50 | - | in force | owed: FLEET, CLUSTER, TEST |
| M9.51 | - | in force | owed: TEST, CONTAINER |
| M9.52 | - | in force | owed: FLEET, CLUSTER, STORAGE |
| M9.53 | - | in force | owed: TEST, SEC |
| M9.54 | amended 2026-12-25 | in force | REQ-DEVICEPLUGIN-1, REQ-DEVICEPLUGIN-2, REQ-DEVICEPLUGIN-3, REQ-DEVICEPLUGIN-4; owed: CLUSTER, VM |
| M9.55 | - | in force | owed: TEST, FLEET |
| M9.56 | amended 2026-12-20 | in force | REQ-PLANE-10, REQ-PLANE-11, REQ-PLANE-12, REQ-PLANE-13, REQ-PLANE-14, REQ-PLANE-17, REQ-PLANE-18, REQ-PLANE-19, REQ-PLANE-20; owed: FLEET, CONFIG |
| M9.57 | - | in force | REQ-PLANE-14; owed: FLEET |
| M9.58 | - | in force | REQ-SIGN-76; owed: FLEET, BACKUP |
| M9.59 | - | in force | owed: FLEET, CLI |
| M9.60 | - | in force | REQ-UPDATE-155; owed: FLEET |
| M9.61 | - | in force | owed: IMAGE, FLEET |
| M9.62 | - | in force | REQ-SIGN-151, REQ-UPDATE-156 |
| M9.63 | - | in force | REQ-UPDATE-154; owed: CONFIG |
| M9.64 | - | in force | REQ-UPDATE-152, REQ-UPDATE-153; owed: FLEET |
| M9.65 | - | in force | REQ-UPDATE-50, REQ-UPDATE-51, REQ-UPDATE-52 |
| M9.66 | - | in force | REQ-UPDATE-157; owed: FLEET |
| M9.67 | - | in force | REQ-SIGN-76, REQ-VAULT-123; owed: FLEET |
| M9.68 | - | in force | REQ-UPDATE-158 |
| M9.69 | - | in force | REQ-SIGN-115; owed: IDENTITY |
| M9.70 | - | in force | REQ-UPDATE-160; owed: TEST |
| M10.1 | amended 2026-12-16 | in force | owed: BACKUP, STORAGE |
| M10.2 | amended 2026-12-12 | superseded by M10.9 | owed: BACKUP, CONFIG |
| M10.3 | amended 2026-12-20 | superseded by M10.8 | owed: BACKUP |
| M10.4 | amended 2026-12-12 | superseded by M10.12 | owed: BACKUP |
| M10.5 | amended 2026-12-20 | in force | owed: BACKUP, CLUSTER |
| M10.6 | amended 2026-12-22 | superseded by M10.40 | owed: BACKUP, CLUSTER |
| M10.7 | amended 2026-12-20 | superseded by M10.30 | owed: BACKUP |
| M10.8 | amended 2026-12-20 | in force | owed: BACKUP |
| M10.9 | amended 2026-12-22 | in force | owed: BACKUP, CONFIG |
| M10.10 | amended 2026-12-14 | in force | owed: BACKUP |
| M10.11 | amended 2026-12-16 | in force | owed: BACKUP |
| M10.12 | amended 2026-12-20 | in force | owed: BACKUP |
| M10.13 | amended 2026-12-14 | superseded by M10.8 | owed: BACKUP, STORAGE |
| M10.14 | amended 2026-12-20 | in force | owed: BACKUP, STORAGE |
| M10.15 | amended 2026-12-20 | in force | REQ-CRYPTO-1; owed: BACKUP, CRYPTO |
| M10.16 | amended 2026-12-20 | in force | REQ-VAULT-191, REQ-VAULT-269; owed: BACKUP |
| M10.17 | amended 2026-12-14 | in force | owed: BACKUP |
| M10.18 | amended 2026-12-22 | in force | owed: BACKUP, CONFIG |
| M10.19 | amended 2026-12-14 | in force | owed: BACKUP, TEST |
| M10.20 | amended 2026-12-20 | superseded by M10.40 | owed: BACKUP, STORAGE |
| M10.21 | amended 2026-12-20 | superseded by Q-511 | owed: BACKUP, FLEET |
| M10.22 | amended 2026-12-20 | in force | owed: BACKUP, CLUSTER |
| M10.23 | amended 2026-12-20 | in force | owed: BACKUP, FLEET, TEST |
| M10.24 | amended 2026-12-20 | in force | owed: BACKUP, STORAGE |
| M10.25 | amended 2026-12-20 | in force | owed: BACKUP |
| M10.26 | - | in force | owed: BACKUP |
| M10.27 | - | in force | owed: BACKUP, NET |
| M10.28 | - | in force | owed: BACKUP, CONFIG |
| M10.29 | - | in force | owed: BACKUP, CONFIG |
| M10.30 | - | in force | owed: BACKUP, CLI |
| M10.31 | - | in force | owed: BACKUP |
| M10.32 | - | in force | REQ-PERM-151; owed: BACKUP |
| M10.33 | - | in force | owed: BACKUP, IDENTITY |
| M10.34 | - | in force | owed: IDENTITY, BACKUP |
| M10.35 | - | in force | owed: BACKUP, CLUSTER |
| M10.36 | - | in force | owed: BACKUP, FLEET |
| M10.37 | - | in force | owed: BACKUP |
| M10.38 | - | in force | owed: BACKUP, TEST |
| M10.39 | amended 2026-12-20 | in force | owed: DOCS, BACKUP |
| M10.40 | - | in force | owed: BACKUP, STORAGE |
| M10.41 | - | in force | none: the audit's blocks sorted into rows or the closing table, planning |
| M10.42 | - | in force | owed: BACKUP, CLUSTER |
| M10.48 | - | in force | owed: DATABASE, BACKUP |
| M10.50 | - | in force | REQ-TEST-851 |
| M11.1 | amended 2026-12-20 | in force | owed: VM, CLUSTER |
| M11.2 | amended 2026-12-25 | in force | owed: VM, IMAGE |
| M11.3 | amended 2026-12-13 | in force | REQ-BOOT-2; owed: VM, IMAGE |
| M11.4 | amended 2026-12-20 | in force | owed: VM, CLUSTER |
| M11.5 | amended 2026-12-13 | superseded by Q-405 | owed: VM |
| M11.6 | amended 2026-12-20 | in force | owed: VM |
| M11.7 | amended 2026-12-22 | in force | none: a spike whose findings feed the VM delivery rows |
| M11.8 | - | in force | owed: VM, CONFIG |
| M11.9 | - | in force | owed: VM |
| M11.10 | - | in force | owed: VM |
| M11.11 | amended 2026-12-20 | in force | REQ-VAULT-101, REQ-VAULT-271; owed: VM, INSTALL |
| M11.12 | amended 2026-12-22 | superseded by M8.28 | owed: VM, IMAGE |
| M11.13 | amended 2026-12-22 | in force | owed: VM, TEST |
| M11.14 | amended 2026-12-20 | superseded by M11.18 | REQ-VAULT-101; owed: VM |
| M11.15 | amended 2026-12-20 | superseded by M11.18 | REQ-VAULT-102; owed: VM |
| M11.16 | amended 2026-12-20 | superseded by M5.114 | owed: CLUSTER, VM |
| M11.17 | amended 2026-12-20 | superseded by M11.4 | owed: VM, CLUSTER |
| M11.18 | - | in force | owed: VM, IDENTITY |
| M11.19 | - | in force | owed: VM, STORAGE |
| M11.20 | - | in force | owed: VM, CLUSTER, TEST |
| M11.21 | - | in force | owed: TEST, VM |
| M12.1 | amended 2026-12-21 | in force | REQ-LOGIN-63, REQ-LOGIN-76, REQ-LOGIN-105, REQ-LOGIN-135, REQ-PERM-117; owed: DESKTOP |
| M12.2 | amended 2026-12-16 | in force | owed: DESKTOP, MODULE |
| M12.3 | - | in force | owed: MODULE, DESKTOP |
| M12.4 | amended 2026-12-22 | in force | owed: SECRETS |
| M12.5 | - | in force | owed: FLEET, IDENTITY |
| M12.6 | amended 2026-12-20 | in force | owed: BUILD, DESKTOP |
| M12.7 | amended 2026-12-20 | in force | owed: DESKTOP |
| M12.8 | amended 2026-12-20 | in force | owed: DESKTOP |
| M12.9 | amended 2026-12-20 | in force | owed: DESKTOP |
| M12.10 | amended 2026-12-20 | in force | owed: DESKTOP, FORMAT |
| M12.11 | - | in force | owed: DESKTOP |
| M12.12 | - | in force | owed: DESKTOP |
| M12.13 | amended 2026-12-21 | in force | owed: DESKTOP |
| M12.14 | amended 2026-12-20 | in force | owed: DESKTOP |
| M12.15 | amended 2026-12-20 | in force | owed: DESKTOP |
| M12.16 | amended 2026-12-20 | in force | owed: DOCS, DESKTOP |
| M12.17 | amended 2026-12-22 | in force | owed: DESKTOP |
| M12.18 | amended 2026-12-20 | in force | owed: DESKTOP |
| M12.19 | amended 2026-12-20 | in force | owed: DESKTOP |
| M12.20 | amended 2026-12-20 | in force | owed: DESKTOP |
| M12.21 | amended 2026-12-20 | in force | owed: DESKTOP |
| M12.22 | amended 2026-12-20 | in force | owed: DESKTOP |
| M12.23 | - | in force | owed: DESKTOP, DEP |
| M12.24 | amended 2026-12-20 | in force | REQ-PERM-122; owed: DESKTOP, SYSCALL, SEC |
| M12.25 | amended 2026-12-20 | in force | owed: FORMAT, DESKTOP |
| M12.26 | - | in force | owed: DESKTOP, FORMAT |
| M12.27 | amended 2026-12-20 | in force | owed: FORMAT, DEP |
| M12.28 | amended 2026-12-22 | in force | owed: DEP |
| M12.29 | - | in force | owed: FORMAT, DESKTOP |
| M12.30 | - | in force | owed: FORMAT |
| M12.31 | amended 2026-12-20 | in force | owed: FORMAT |
| M12.32 | - | in force | owed: DESKTOP, FORMAT |
| M12.33 | amended 2026-12-22 | in force | owed: DESKTOP, BUS |
| M12.34 | amended 2026-12-21 | in force | REQ-PERM-68; owed: DESKTOP |
| M12.35 | amended 2026-12-21 | in force | REQ-PERM-67, REQ-PERM-68; owed: DESKTOP |
| M12.36 | amended 2026-12-22 | in force | owed: DESKTOP, IMAGE |
| M12.37 | amended 2026-12-22 | in force | none: a survey of features put to the owner, whose picks became other rows |
| M12.38 | - | in force | REQ-PERM-121; owed: DESKTOP |
| M12.39 | - | in force | owed: DESKTOP |
| M12.40 | - | in force | owed: DESKTOP |
| M12.42 | - | in force | owed: DESKTOP |
| M12.43 | - | in force | owed: DESKTOP, FORMAT |
| M12.53 | amended 2026-12-21 | in force | owed: DESKTOP |
| M12.54 | amended 2026-12-21 | in force | owed: DESKTOP |
| M12.55 | - | in force | owed: DESKTOP |
| M12.56 | amended 2026-12-21 | in force | owed: DESKTOP, DEP |
| M12.57 | amended 2026-12-21 | in force | owed: DESKTOP |
| M12.58 | - | in force | owed: DESKTOP, SEC |
| M12.63 | amended 2026-12-22 | in force | REQ-PERM-102; owed: DESKTOP, BUS |
| M12.64 | amended 2026-12-22 | in force | owed: DESKTOP, CONFIG |
| M12.65 | amended 2026-12-22 | in force | REQ-PERM-102, REQ-PERM-108; owed: DESKTOP, IMAGE |
| M12.66 | amended 2026-12-22 | in force | owed: DESKTOP, NET |
| M12.67 | amended 2026-12-22 | in force | REQ-PERM-109; owed: DESKTOP |
| M12.68 | amended 2026-12-22 | in force | owed: DESKTOP, TEST |
| M12.48 | amended 2026-12-21 | in force | owed: DESKTOP |
| M12.49 | amended 2026-12-21 | in force | owed: DESKTOP |
| M12.50 | - | in force | owed: DESKTOP, IMAGE, SEC |
| M12.51 | - | in force | owed: DESKTOP |
| M12.52 | - | in force | owed: MODULE |
| M12.69 | - | in force | owed: DESKTOP |
| M12.78 | amended 2026-12-22 | in force | owed: DESKTOP |
| M12.79 | - | in force | owed: DESKTOP |
| M12.89 | - | in force | owed: DESKTOP |
| M12.80 | - | in force | owed: MODULE, DOCS |
| M12.81 | - | in force | owed: DOCS, DEP |
| M12.82 | - | in force | owed: DESKTOP, BUS |
| M12.83 | - | in force | owed: DESKTOP |
| M12.84 | - | in force | owed: DESKTOP |
| M12.85 | - | in force | owed: DESKTOP |
| M12.86 | - | in force | owed: DESKTOP |
| M12.87 | - | in force | owed: DESKTOP |
| M12.88 | - | in force | owed: DESKTOP, SYSCALL |
| M13.1 | - | in force | owed: MODULE |
| M13.2 | - | in force | owed: MODULE, SEC |
| M13.3 | - | in force | owed: MODULE |
| M13.4 | - | in force | owed: MODULE |
| M13.5 | - | in force | owed: MODULE, RELEASE |
| M14.1 | amended 2026-12-20 | in force | owed: DOCS |
| M14.2 | - | in force | owed: DOCS |
| M14.3 | amended 2026-12-20 | in force | owed: DOCS, FLEET |
| M14.4 | - | in force | owed: DOCS |
| M14.5 | - | in force | owed: DOCS |
| M14.6 | - | in force | owed: DOCS, CLI |
| M14.7 | amended 2026-12-22 | in force | owed: DOCS, CONFIG |
| M14.8 | - | in force | owed: DOCS, CLI |
| M14.9 | amended 2026-12-20 | in force | owed: DOCS, TEST |
| M14.10 | amended 2026-12-16 | in force | owed: DOCS |
| M14.11 | - | in force | owed: DOCS |
| M14.12 | - | in force | owed: DOCS |
| M14.13 | - | in force | owed: DOCS, CONFIG |
| M14.14 | - | in force | owed: DOCS, CONFIG |
| M14.15 | amended 2026-12-22 | in force | owed: CLI, DOCS |
| M14.16 | amended 2026-12-22 | in force | owed: DOCS |
| M14.17 | - | in force | owed: DOCS |
| M14.18 | - | in force | owed: DOCS |
| M14.19 | amended 2026-12-20 | in force | owed: DOCS |
| M14.20 | - | in force | owed: DOCS |
| M14.21 | - | in force | owed: DOCS |
| M14.22 | amended 2026-12-20 | in force | owed: DOCS, RELEASE |
| M14.23 | amended 2026-12-20 | in force | owed: DOCS |
| M14.24 | amended 2026-12-14 | in force | owed: DOCS |
| M14.25 | - | in force | owed: DOCS |
| M14.26 | amended 2026-12-20 | in force | owed: DOCS |
| M14.27 | - | in force | owed: DOCS |
| M14.28 | - | in force | owed: DOCS |
| M14.29 | - | in force | owed: DOCS |
| M14.30 | amended 2026-12-20 | in force | REQ-COMPLIANCE-1, REQ-COMPLIANCE-2, REQ-COMPLIANCE-3, REQ-COMPLIANCE-4, REQ-COMPLIANCE-5, REQ-COMPLIANCE-6, REQ-COMPLIANCE-7, REQ-COMPLIANCE-8, REQ-COMPLIANCE-10, REQ-COMPLIANCE-12; owed: DOCS, FLEET |
| M14.31 | - | in force | owed: DOCS, OBSERVE |
| M14.32 | amended 2026-12-20 | in force | owed: DOCS, CLI |
| M14.33 | - | in force | owed: DOCS |
| M14.34 | - | in force | owed: DOCS, PDF |
| M14.35 | amended 2026-12-21 | in force | owed: DOCS |
| M14.36 | amended 2026-12-21 | in force | owed: DOCS |
| M14.37 | amended 2026-12-21 | in force | owed: DOCS |
| M14.38 | amended 2026-12-21 | in force | owed: DOCS |
| M14.39 | amended 2026-12-21 | in force | owed: DOCS |
| M14.40 | - | in force | owed: DOCS, OBSERVE |
| M14.41 | amended 2026-12-21 | in force | owed: DOCS |
| M14.42 | amended 2026-12-17 | in force | owed: DOCS |
| M14.43 | amended 2026-12-21 | in force | owed: DOCS, CLUSTER |
| M14.44 | - | in force | owed: DOCS, FLEET |
| M14.45 | - | in force | owed: CLI, DOCS |
| M14.46 | - | in force | owed: DOCS, MODULE |
| M14.47 | amended 2026-12-22 | in force | owed: DOCS |
| M14.48 | amended 2026-12-21 | in force | owed: DOCS, DESKTOP |
| M14.49 | amended 2026-12-21 | in force | owed: DOCS |
| M14.51 | amended 2026-12-22 | in force | owed: DOCS, FORMAT |
| M15.1 | amended 2026-12-12 | superseded by Q-375 | REQ-PERM-42; owed: BUILD |
| M15.2 | amended 2026-12-12 | superseded by Q-375 | owed: BUILD |
| M15.3 | amended 2026-12-22 | in force | REQ-PERM-49, REQ-PERM-51; owed: BUILD |
| M15.4 | - | in force | owed: BUILD |
| M15.5 | - | in force | none: a security analysis of the sandbox, its outcome the provenance check of M15.4 |
| M15.6 | amended 2026-12-26 | in force | REQ-PERM-40, REQ-PERM-43; owed: BUILD |
| M15.7 | amended 2026-12-12 | superseded by Q-375 | owed: BUILD |
| M15.8 | amended 2026-12-22 | superseded by [0069](../decisions/0069-a-debian-package-for-debian-13.md) | REQ-CI-522; owed: BUILD |
| M15.9 | - | in force | owed: BUILD |
| M15.10 | amended 2026-12-12 | superseded by Q-375 | owed: BUILD |
| M15.11 | - | in force | owed: BUILD |
| M15.12 | amended 2026-12-13 | in force | none: a comparative measurement whose recommendation was not pursued |
| M15.13 | - | in force | REQ-SIGN-29; owed: BUILD |
| M15.14 | amended 2026-12-12 | superseded by Q-375 | owed: BUILD |
| M15.15 | amended 2026-12-26 | superseded by M24.69 | none: the audit it was to build is given up with the check it widened |
| M15.16 | - | in force | REQ-PERM-46; owed: BUILD, IMAGE |
| M15.17 | - | in force | owed: BUILD |
| M15.18 | amended 2026-12-20 | in force | owed: BUILD |
| M15.20 | - | in force | owed: BUILD |
| M15.21 | - | in force | REQ-SIGN-28; owed: BUILD |
| M15.22 | amended 2026-12-20 | in force | REQ-UPDATE-165; owed: BUILD, DEP |
| M15.23 | - | in force | REQ-PERM-41; owed: BUILD |
| M15.24 | amended 2026-12-20 | in force | owed: BUILD |
| M15.25 | - | in force | owed: BUILD, DEP |
| M15.26 | amended 2026-12-22 | superseded by M15.45 | owed: BUILD |
| M15.27 | amended 2026-12-27 | in force | owed: CONTAINER, BUILD |
| M15.28 | - | in force | owed: BUILD, IMAGE |
| M15.29 | - | in force | owed: IMAGE, BUILD |
| M15.30 | - | in force | owed: BUILD |
| M15.31 | - | in force | owed: IMAGE, BUILD |
| M15.32 | amended 2026-12-22 | superseded by M15.56 | REQ-CI-522; owed: BUILD |
| M15.33 | amended 2026-12-20 | in force | owed: BUILD |
| M15.34 | amended 2026-12-17 | in force | owed: BUILD |
| M15.35 | amended 2026-12-18 | superseded by M15.34 | owed: BUILD |
| M15.36 | amended 2026-12-22 | superseded by M15.39 | owed: BUILD |
| M15.37 | amended 2026-12-22 | superseded by M15.39 | owed: BUILD |
| M15.38 | amended 2026-12-22 | superseded by M15.39 | owed: BUILD |
| M15.39 | - | in force | owed: BUILD |
| M15.40 | amended 2026-12-20 | superseded by M0.59 | owed: TEST |
| M15.41 | amended 2026-12-22 | superseded by M15.39 | owed: BUILD |
| M15.42 | - | in force | REQ-SIGN-148, REQ-SIGN-149; owed: BUILD |
| M15.43 | - | in force | owed: BUILD, CLI |
| M15.44 | - | in force | REQ-SIGN-149; owed: BUILD, RELEASE |
| M15.45 | - | in force | owed: BUILD |
| M15.46 | - | in force | owed: BUILD |
| M15.47 | - | in force | none: a measurement document replacing research estimates |
| M15.48 | - | in force | owed: IMAGE, BUILD |
| M15.49 | - | in force | REQ-CI-630; owed: BUILD |
| M15.50 | - | in force | owed: BUILD |
| M15.51 | - | in force | owed: BUILD, STORAGE |
| M15.52 | - | in force | owed: BUILD |
| M15.53 | amended 2026-12-20 | in force | owed: BUILD |
| M15.54 | - | in force | owed: BUILD, CLI |
| M15.55 | amended 2026-12-22 | in force | owed: BUILD, CLI |
| M15.56 | amended 2026-12-20 | in force | owed: BUILD |
| M15.57 | amended 2026-12-22 | in force | REQ-LOGIN-64; owed: IMAGE |
| M15.58 | amended 2026-12-20 | in force | owed: BUILD, CONFIG |
| M15.60 | amended 2026-12-22 | in force | owed: BUILD, IMAGE |
| M15.61 | - | in force | owed: BUILD |
| M15.62 | - | in force | REQ-IMAGE-1, REQ-IMAGE-2, REQ-IMAGE-3, REQ-IMAGE-4, REQ-IMAGE-5, REQ-IMAGE-6, REQ-IMAGE-7, REQ-IMAGE-8; owed: BUILD |
| M15.63 | - | in force | owed: BUILD, FORMAT |
| M15.64 | - | in force | owed: BUILD |
| M15.65 | - | in force | owed: BUILD, MODULE |
| M15.66 | - | in force | owed: BUILD, IMAGE |
| M15.67 | amended 2026-12-27 | in force | owed: BUILD |
| M15.68 | - | in force | owed: TEST, BUILD |
| M15.69 | - | in force | REQ-SEC-237; owed: BUILD, DEP |
| M15.70 | - | in force | owed: BUILD, CONFIG |
| M15.71 | - | in force | REQ-BOOT-25, REQ-IMAGE-325; owed: BUILD |
| M15.72 | - | in force | owed: DOCS, BUILD |
| M15.73 | amended 2026-12-22 | in force | none: candidates measured and kept or rejected, the outcome open |
| M15.74 | amended 2026-12-22 | in force | owed: BUILD |
| M15.77 | amended 2026-12-26 | in force | REQ-BUILD-726 |
| M15.78 | amended 2026-12-26 | in force | REQ-BUILD-727, REQ-BUILD-729, REQ-BUILD-730; owed: BUILD |
| M15.19 | amended 2026-12-22 | superseded by M15.33 | owed: BUILD |
| M15.132 | - | in force | REQ-SIGN-43; owed: BUILD, CONTAINER |
| M15.133 | - | in force | REQ-IMAGE-325 |
| M17.1 | amended 2026-12-20 | in force | none: a market comparison written into the documentation |
| M17.2 | amended 2026-12-22 | in force | owed: FLEET, IDENTITY |
| M17.3 | amended 2026-12-20 | in force | owed: FLEET, OBSERVE |
| M17.4 | amended 2026-12-20 | in force | owed: FLEET, IDENTITY |
| M17.5 | amended 2026-12-20 | superseded by M17.31 | owed: FLEET |
| M17.6 | amended 2026-12-20 | in force | owed: FLEET, OBSERVE |
| M17.7 | amended 2026-12-20 | superseded by M17.32 | owed: FLEET |
| M17.8 | amended 2026-12-20 | in force | owed: FLEET, CLUSTER |
| M17.9 | amended 2026-12-16 | superseded by M7.24 | owed: OBSERVE, FLEET |
| M17.10 | amended 2026-12-20 | in force | owed: FLEET, SCAN |
| M17.11 | amended 2026-12-16 | superseded by M14.3 | owed: FLEET, DOCS |
| M17.12 | amended 2026-12-20 | in force | owed: DOCS, FLEET |
| M17.13 | - | in force | owed: FLEET, OBSERVE |
| M17.14 | - | in force | REQ-PERM-58; owed: FLEET |
| M17.15 | - | in force | REQ-PERM-160; owed: FLEET |
| M17.16 | - | in force | REQ-FIREWALL-193; owed: FLEET |
| M17.17 | amended 2026-12-20 | in force | owed: FLEET |
| M17.18 | - | in force | owed: FLEET |
| M17.19 | - | in force | owed: FLEET, OBSERVE |
| M17.20 | amended 2026-12-22 | in force | owed: FLEET, NET |
| M17.21 | - | in force | owed: FLEET |
| M17.22 | - | in force | owed: FLEET, OBSERVE |
| M17.23 | - | in force | owed: FLEET, OBSERVE |
| M17.24 | - | in force | owed: FLEET |
| M17.25 | - | in force | owed: FLEET, OBSERVE, CRYPTO |
| M17.26 | - | in force | owed: FLEET |
| M17.27 | - | in force | owed: FLEET, OBSERVE |
| M17.28 | - | in force | owed: FLEET, SCAN, DEP |
| M17.29 | - | in force | owed: FLEET, SCAN |
| M17.30 | - | in force | REQ-COMPLIANCE-2; owed: FLEET |
| M17.31 | - | in force | owed: FLEET, OBSERVE |
| M17.32 | - | in force | owed: FLEET |
| M17.33 | - | in force | REQ-LOGIN-118, REQ-LOGIN-119; owed: FLEET |
| M17.34 | - | in force | owed: FLEET, IDENTITY |
| M17.35 | - | in force | owed: FLEET, OBSERVE |
| M17.36 | - | in force | owed: FLEET, OBSERVE |
| M17.37 | - | in force | owed: FLEET |
| M17.38 | - | in force | owed: FLEET, TEST |
| M17.39 | - | in force | owed: FLEET |
| M17.40 | - | in force | owed: FLEET, DESKTOP |
| M17.41 | amended 2026-12-20 | in force | none: decision records and their amendments written |
| M16.1 | amended 2026-12-20 | in force | REQ-MIGRATIONS-2, REQ-MIGRATIONS-3, REQ-MIGRATIONS-4, REQ-MIGRATIONS-5, REQ-MIGRATIONS-6, REQ-MIGRATIONS-7, REQ-MIGRATIONS-9, REQ-MIGRATIONS-13, REQ-MIGRATIONS-14, REQ-MIGRATIONS-18, REQ-MIGRATIONS-19, REQ-UPDATE-172 |
| M16.2 | amended 2026-12-27 | in force | REQ-MIGRATIONS-7, REQ-MIGRATIONS-55, REQ-MIGRATIONS-56, REQ-MIGRATIONS-57, REQ-MIGRATIONS-58, REQ-MIGRATIONS-59, REQ-MIGRATIONS-60, REQ-MIGRATIONS-61, REQ-MIGRATIONS-62, REQ-MIGRATIONS-63, REQ-MIGRATIONS-64, REQ-MIGRATIONS-65, REQ-MIGRATIONS-66, REQ-MIGRATIONS-67, REQ-MIGRATIONS-71, REQ-UPDATE-172, REQ-UPDATE-173; owed: FLEET |
| M16.3 | amended 2026-12-20 | in force | REQ-UPDATE-179; owed: TEST |
| M16.4 | amended 2026-12-20 | in force | REQ-UPDATE-182 |
| M16.5 | amended 2026-12-20 | in force | owed: CLUSTER |
| M16.6 | amended 2026-12-20 | in force | owed: FLEET |
| M16.7 | amended 2026-12-20 | in force | REQ-UPDATE-173, REQ-UPDATE-174, REQ-UPDATE-175; owed: CLUSTER |
| M16.8 | amended 2026-12-22 | in force | owed: CLUSTER |
| M16.9 | amended 2026-12-21 | in force | owed: CLUSTER |
| M16.10 | amended 2026-12-20 | in force | REQ-UPDATE-176 |
| M16.11 | - | in force | owed: STORAGE |
| M16.12 | amended 2026-12-25 | in force | REQ-MIGRATIONS-29, REQ-MIGRATIONS-30, REQ-MIGRATIONS-31, REQ-MIGRATIONS-32, REQ-MIGRATIONS-33, REQ-MIGRATIONS-34, REQ-MIGRATIONS-35, REQ-MIGRATIONS-36, REQ-MIGRATIONS-37, REQ-UPDATE-175; owed: TEST |
| M16.13 | amended 2026-12-20 | in force | REQ-MIGRATIONS-18; owed: CLUSTER |
| M16.14 | amended 2026-12-20 | superseded by Q-605 | owed: CLUSTER |
| M16.15 | - | in force | owed: CLUSTER |
| M16.16 | - | in force | REQ-MIGRATIONS-18, REQ-UPDATE-169, REQ-UPDATE-170, REQ-UPDATE-171; owed: STORAGE |
| M16.17 | amended 2026-12-20 | in force | REQ-UPDATE-177; owed: CLUSTER |
| M16.18 | amended 2026-12-25 | in force | REQ-MIGRATIONS-15, REQ-MIGRATIONS-16, REQ-MIGRATIONS-63, REQ-UPDATE-178; owed: CONTAINER |
| M16.19 | - | in force | owed: MIGRATIONS, CLUSTER |
| M18.1 | - | in force | none: decision records written |
| M18.2 | amended 2026-12-12 | in force | REQ-VAULT-139, REQ-VAULT-153, REQ-VAULT-209; owed: IDENTITY |
| M18.3 | - | in force | owed: IDENTITY, CRYPTO |
| M18.4 | - | in force | REQ-TPM-1, REQ-TPM-2, REQ-TPM-5, REQ-TPM-6; owed: IDENTITY |
| M18.5 | - | in force | owed: IDENTITY, CRYPTO |
| M18.6 | - | in force | owed: IDENTITY |
| M18.7 | amended 2026-12-16 | in force | owed: IDENTITY |
| M18.8 | amended 2026-12-16 | in force | owed: IDENTITY |
| M18.9 | amended 2026-12-16 | in force | owed: IDENTITY |
| M18.10 | amended 2026-12-22 | in force | owed: IDENTITY, FLEET |
| M18.11 | amended 2026-12-22 | in force | REQ-LOGIN-115, REQ-LOGIN-117, REQ-LOGIN-118; owed: IDENTITY |
| M18.12 | - | in force | owed: IDENTITY |
| M18.13 | - | in force | owed: IDENTITY, CLUSTER |
| M18.14 | amended 2026-12-16 | in force | owed: IDENTITY |
| M18.15 | - | in force | owed: IDENTITY |
| M18.16 | amended 2026-12-25 | in force | owed: NET, IDENTITY |
| M18.17 | amended 2026-12-12 | superseded by M18.24 | REQ-SIGN-153; owed: IDENTITY |
| M18.18 | amended 2026-12-12 | superseded by M18.24 | REQ-LOGIN-128; owed: IDENTITY |
| M18.19 | amended 2026-12-20 | superseded by M18.25 | REQ-VAULT-188 |
| M18.20 | amended 2026-12-12 | superseded by M18.27 | REQ-SIGN-153 |
| M18.21 | amended 2026-12-20 | in force | REQ-LOGIN-121, REQ-LOGIN-122, REQ-LOGIN-123, REQ-LOGIN-124; owed: IDENTITY |
| M18.22 | amended 2026-12-20 | in force | REQ-LOGIN-138, REQ-LOGIN-139, REQ-PERM-162 |
| M18.23 | amended 2026-12-12 | in force | REQ-VAULT-176, REQ-VAULT-272; owed: IDENTITY |
| M18.24 | amended 2026-12-22 | in force | REQ-SIGN-125, REQ-VAULT-207; owed: IDENTITY |
| M18.25 | amended 2026-12-22 | in force | REQ-VAULT-168, REQ-VAULT-172, REQ-VAULT-174, REQ-VAULT-184, REQ-VAULT-185 |
| M18.26 | amended 2026-12-20 | in force | REQ-PERM-163; owed: IDENTITY |
| M18.27 | amended 2026-12-20 | in force | REQ-SIGN-88, REQ-SIGN-90, REQ-SIGN-116, REQ-VAULT-40, REQ-VAULT-206 |
| M18.28 | amended 2026-12-22 | in force | owed: IDENTITY |
| M18.29 | amended 2026-12-20 | in force | REQ-SIGN-124; owed: IDENTITY |
| M18.30 | amended 2026-12-20 | in force | REQ-SIGN-117, REQ-UPDATE-117, REQ-UPDATE-165 |
| M18.31 | amended 2026-12-22 | in force | owed: IDENTITY, NET |
| M18.32 | amended 2026-12-22 | in force | REQ-SIGN-145, REQ-SIGN-152; owed: IDENTITY |
| M18.33 | - | in force | owed: NET, IDENTITY |
| M18.34 | amended 2026-12-20 | superseded by Q-621 | owed: IDENTITY |
| M18.35 | amended 2026-12-20 | superseded by Q-511 | owed: IDENTITY |
| M18.36 | - | in force | owed: IDENTITY, NET |
| M18.37 | - | in force | none: a spike to learn the vendors' EK chains |
| M18.38 | amended 2026-12-20 | in force | owed: IDENTITY, NET |
| M18.39 | - | in force | owed: NET, IDENTITY |
| M18.40 | amended 2026-12-22 | in force | owed: IDENTITY, FLEET |
| M18.41 | - | in force | owed: IDENTITY, TEST |
| M18.42 | - | in force | owed: DOCS, IDENTITY |
| M18.43 | amended 2026-12-20 | in force | REQ-LOGIN-126, REQ-LOGIN-127, REQ-PERM-129, REQ-VAULT-169, REQ-VAULT-186; owed: IDENTITY |
| M18.44 | amended 2026-12-22 | in force | REQ-LOGIN-106, REQ-LOGIN-108, REQ-VAULT-218; owed: IDENTITY |
| M18.48 | - | in force | REQ-LOGIN-114, REQ-LOGIN-140, REQ-VAULT-230; owed: IDENTITY |
| M18.45 | amended 2026-12-22 | in force | REQ-SIGN-125; owed: IDENTITY, CLI |
| M18.46 | amended 2026-12-22 | in force | owed: NET, CONFIG |
| M18.47 | amended 2026-12-22 | in force | owed: NET, IDENTITY |
| M19.1 | amended 2026-12-12 | in force | REQ-SIGN-37 |
| M19.2 | amended 2026-12-12 | in force | REQ-SIGN-33, REQ-SIGN-37; owed: STORAGE, BUILD |
| M19.3 | amended 2026-12-12 | in force | owed: STORAGE, RELEASE |
| M19.4 | amended 2026-12-13 | in force | REQ-BOOT-79, REQ-BOOT-205, REQ-BOOT-206, REQ-VAULT-75, REQ-VAULT-111, REQ-VAULT-273, REQ-VAULT-274; owed: STORAGE |
| M19.5 | amended 2026-12-20 | in force | REQ-TESTIMAGE-7; owed: STORAGE, INSTALL |
| M19.6 | amended 2026-12-20 | superseded by M10.24 | owed: BACKUP, STORAGE |
| M19.7 | amended 2026-12-20 | in force | owed: STORAGE, CLUSTER |
| M19.8 | amended 2026-12-20 | superseded by M19.29 | owed: STORAGE, CLUSTER |
| M19.9 | amended 2026-12-20 | in force | owed: STORAGE |
| M19.10 | amended 2026-12-22 | in force | owed: STORAGE, CONFIG |
| M19.11 | amended 2026-12-22 | in force | owed: STORAGE, TEST |
| M19.12 | amended 2026-12-20 | in force | owed: IMAGE, STORAGE |
| M19.13 | amended 2026-12-22 | superseded by M19.3 | owed: STORAGE |
| M19.14 | amended 2026-12-16 | in force | owed: STORAGE, RELEASE |
| M19.15 | amended 2026-12-21 | in force | REQ-UPDATE-85; owed: STORAGE |
| M19.16 | amended 2026-12-26 | in force | REQ-STORAGE-341, REQ-STORAGE-342, REQ-STORAGE-343, REQ-STORAGE-344, REQ-STORAGE-345, REQ-STORAGE-346, REQ-STORAGE-347, REQ-STORAGE-348; owed: INSTALL |
| M19.17 | amended 2026-12-20 | in force | owed: STORAGE |
| M19.18 | - | in force | owed: STORAGE |
| M19.19 | amended 2026-12-20 | in force | owed: STORAGE, CONFIG |
| M19.20 | amended 2026-12-27 | in force | owed: STORAGE |
| M19.21 | amended 2026-12-22 | in force | owed: STORAGE |
| M19.22 | - | in force | owed: STORAGE |
| M19.23 | amended 2026-12-20 | in force | owed: STORAGE, CLI |
| M19.24 | - | in force | owed: STORAGE |
| M19.25 | - | in force | owed: STORAGE, OBSERVE |
| M19.26 | amended 2026-12-20 | superseded by M19.41 | owed: STORAGE, TEST |
| M19.27 | - | in force | owed: DOCS, STORAGE |
| M19.28 | amended 2026-12-20 | in force | none: measurements that inform the defaults |
| M19.29 | amended 2026-12-26 | in force | owed: STORAGE, CLUSTER |
| M19.30 | - | in force | owed: STORAGE, CONFIG |
| M19.31 | - | in force | owed: IMAGE, STORAGE |
| M19.32 | - | in force | owed: INSTALL, STORAGE |
| M19.33 | - | in force | REQ-BOOT-161, REQ-BOOT-162; owed: INSTALL |
| M19.34 | - | in force | REQ-VAULT-275; owed: STORAGE, CONFIG |
| M19.35 | - | in force | owed: STORAGE, BACKUP |
| M19.36 | - | in force | owed: STORAGE |
| M19.37 | - | in force | REQ-VAULT-276, REQ-VAULT-277, REQ-VAULT-278; owed: STORAGE |
| M19.38 | - | in force | REQ-VAULT-269, REQ-VAULT-279; owed: STORAGE |
| M19.39 | - | in force | owed: STORAGE |
| M19.40 | - | in force | REQ-VAULT-280; owed: STORAGE |
| M19.41 | - | in force | owed: TEST, STORAGE |
| M19.42 | amended 2026-12-20 | in force | owed: IMAGE, STORAGE |
| M19.43 | amended 2026-12-21 | in force | owed: IMAGE, STORAGE |
| M19.44 | amended 2026-12-22 | in force | owed: BUILD, STORAGE, SEC |
| M19.45 | amended 2026-12-22 | in force | none: every area it names records why it yields none there |
| M19.65 | amended 2026-12-26 | in force | owed: STORAGE, CRYPTO |
| M20.1 | - | in force | REQ-BOOT-3, REQ-BOOT-4, REQ-BOOT-5, REQ-BOOT-25; owed: CONFIG |
| M20.2 | - | in force | owed: CONFIG, TEST |
| M20.3 | - | in force | owed: TEST |
| M20.4 | amended 2026-12-25 | in force | REQ-VAULT-86; owed: CONFIG |
| M20.5 | - | in force | REQ-SIGN-47, REQ-SIGN-73; owed: BUILD |
| M20.6 | - | in force | owed: TEST, INSTALL |
| M21.1 | amended 2026-12-20 | in force | owed: NET, CONFIG |
| M21.2 | amended 2026-12-22 | in force | owed: NET, SYSCALL |
| M21.3 | amended 2026-12-20 | in force | owed: NET |
| M21.4 | amended 2026-12-20 | in force | owed: NET, BUS |
| M21.5 | amended 2026-12-20 | in force | REQ-FIREWALL-194; owed: NET |
| M21.6 | amended 2026-12-24 | in force | REQ-SYSCALL-2, REQ-SYSCALL-3, REQ-SYSCALL-8, REQ-PERM-186, REQ-PERM-267, REQ-NET-10, REQ-NET-11, REQ-NET-12, REQ-NET-809, REQ-NET-810; owed: NET, SEC |
| M21.7 | amended 2026-12-20 | in force | REQ-SYSCALL-1, REQ-SYSCALL-2, REQ-SYSCALL-3, REQ-SYSCALL-4; owed: NET |
| M21.8 | amended 2026-12-20 | in force | owed: NET |
| M21.9 | amended 2026-12-22 | in force | REQ-SYSCALL-4; owed: NET, CRYPTO |
| M21.10 | - | in force | owed: NET |
| M21.11 | amended 2026-12-20 | in force | owed: NET, CLUSTER |
| M21.12 | amended 2026-12-22 | in force | owed: NET |
| M21.13 | - | in force | owed: NET, IDENTITY |
| M21.14 | - | in force | owed: NET |
| M21.15 | amended 2026-12-22 | superseded by [0201](../decisions/0201-the-location-service.md) | owed: NET, BUS |
| M21.16 | amended 2026-12-22 | superseded by [0201](../decisions/0201-the-location-service.md) | owed: NET, BUS |
| M21.17 | amended 2026-12-22 | superseded by [0201](../decisions/0201-the-location-service.md) | REQ-PERM-166; owed: NET, BUS |
| M21.18 | amended 2026-12-22 | superseded by [0201](../decisions/0201-the-location-service.md) | owed: NET, TEST |
| M21.19 | - | in force | REQ-FIREWALL-155, REQ-FIREWALL-156, REQ-FIREWALL-157, REQ-FIREWALL-194 |
| M21.20 | amended 2026-12-22 | in force | REQ-FIREWALL-145, REQ-FIREWALL-146; owed: NET |
| M21.21 | - | in force | owed: NET |
| M21.22 | amended 2026-12-22 | in force | owed: NET |
| M21.23 | - | in force | owed: NET, OBSERVE |
| M21.24 | - | in force | REQ-FIREWALL-3, REQ-FIREWALL-4, REQ-FIREWALL-6, REQ-FIREWALL-160, REQ-FIREWALL-161, REQ-FIREWALL-162; owed: NET |
| M21.25 | - | in force | REQ-VAULT-138; owed: NET, TEST |
| M21.26 | amended 2026-12-21 | in force | owed: NET |
| M21.27 | amended 2026-12-26 | in force | REQ-BUILD-718; owed: NET, IMAGE |
| M21.28 | - | in force | owed: NET |
| M21.29 | amended 2026-12-20 | in force | REQ-FIREWALL-158 |
| M21.30 | - | in force | REQ-FIREWALL-195; owed: NET |
| M21.31 | amended 2026-12-21 | in force | owed: NET, DESKTOP |
| M21.32 | amended 2026-12-20 | in force | owed: NET, OBSERVE |
| M21.33 | - | in force | owed: NET |
| M21.35 | amended 2026-12-25 | in force | owed: NET, DESKTOP |
| M21.34 | - | in force | REQ-PPPOE-1, REQ-PPPOE-2, REQ-PPPOE-3, REQ-PPPOE-4, REQ-PPPOE-5, REQ-PPPOE-7, REQ-PPPOE-8; owed: TEST, NET |
| M21.36 | - | in force | owed: NET |
| M21.37 | amended 2026-12-22 | in force | owed: NET, CONFIG |
| M21.38 | amended 2026-12-22 | in force | REQ-FIREWALL-154; owed: NET |
| M21.39 | amended 2026-12-22 | in force | owed: NET |
| M21.40 | amended 2026-12-22 | in force | owed: PERIPHERAL, NET |
| M22.1 | amended 2026-12-20 | in force | owed: DEP, DESKTOP |
| M22.2 | amended 2026-12-22 | in force | REQ-PERM-76, REQ-PERM-82; owed: SYSCALL, DESKTOP |
| M22.3 | amended by [0334](../decisions/0334-the-document-store.md) | in force | REQ-PERM-92, REQ-PERM-93; owed: DESKTOP, SEC |
| M22.4 | amended 2026-12-20 | superseded by Q-590 | owed: BUS, DESKTOP |
| M22.5 | amended 2026-12-22 | in force | REQ-PERM-99; owed: DESKTOP |
| M22.6 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.7 | amended 2026-12-21 | in force | owed: DESKTOP |
| M22.8 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.9 | amended by [0341](../decisions/0341-every-set-of-monitors-remembered.md) | in force | owed: DESKTOP |
| M22.10 | amended 2026-12-22 | in force | REQ-PERM-98; owed: DESKTOP, BUS |
| M22.11 | amended 2026-12-21 | in force | REQ-LOGIN-73, REQ-LOGIN-74, REQ-PERIPHERAL-17; owed: DESKTOP |
| M22.12 | amended 2026-12-24 | in force | REQ-PERM-99; owed: DESKTOP |
| M22.13 | amended 2026-12-21 | in force | REQ-LOGIN-75; owed: DESKTOP |
| M22.14 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.15 | - | in force | REQ-LOGIN-133; owed: DESKTOP |
| M22.16 | amended 2026-12-22 | in force | REQ-LOGIN-14, REQ-LOGIN-27, REQ-LOGIN-30, REQ-LOGIN-36, REQ-LOGIN-37, REQ-LOGIN-38, REQ-LOGIN-39, REQ-LOGIN-40, REQ-LOGIN-41, REQ-LOGIN-42, REQ-LOGIN-43, REQ-LOGIN-44, REQ-LOGIN-47, REQ-LOGIN-48, REQ-LOGIN-49, REQ-LOGIN-50, REQ-LOGIN-56, REQ-LOGIN-59, REQ-LOGIN-60, REQ-LOGIN-61, REQ-LOGIN-62; owed: DESKTOP |
| M22.17 | amended 2026-12-21 | in force | REQ-LOGIN-65, REQ-LOGIN-66, REQ-LOGIN-67, REQ-LOGIN-68, REQ-LOGIN-69, REQ-LOGIN-70, REQ-LOGIN-71, REQ-LOGIN-72; owed: DESKTOP |
| M22.18 | amended 2026-12-21 | in force | owed: DESKTOP |
| M22.19 | amended 2026-12-21 | in force | owed: DESKTOP |
| M22.20 | - | in force | owed: DESKTOP, PERIPHERAL |
| M22.21 | amended 2026-12-22 | in force | owed: DESKTOP, IMAGE |
| M22.22 | amended 2026-12-21 | in force | owed: DESKTOP, PERIPHERAL |
| M22.23 | amended 2026-12-21 | in force | owed: DESKTOP |
| M22.24 | amended 2026-12-21 | in force | owed: DESKTOP |
| M22.25 | amended 2026-12-21 | in force | owed: DESKTOP |
| M22.26 | - | in force | owed: DESKTOP |
| M22.27 | amended 2026-12-21 | in force | owed: DESKTOP |
| M22.28 | - | in force | owed: DESKTOP |
| M22.29 | amended 2026-12-21 | in force | owed: DESKTOP |
| M22.30 | - | in force | owed: DESKTOP, PERIPHERAL |
| M22.31 | amended 2026-12-21 | in force | owed: TEST, DESKTOP |
| M22.32 | - | in force | owed: TEST, DESKTOP |
| M22.33 | amended 2026-12-22 | in force | owed: TEST, DESKTOP |
| M22.34 | amended 2026-12-20 | in force | none: a standing upkeep process of watching upstream, counted from 1.0 |
| M22.35 | - | in force | owed: BUS |
| M22.36 | amended 2026-12-21 | in force | REQ-PERM-112; owed: BUS |
| M22.37 | amended 2026-12-21 | in force | REQ-PERM-88, REQ-PERM-110, REQ-PERM-115, REQ-PERM-268; owed: BUS |
| M22.38 | amended 2026-12-21 | in force | owed: BUS |
| M22.39 | - | in force | REQ-PERM-116; owed: BUS, IMAGE |
| M22.40 | - | in force | owed: BUS, TEST |
| M22.41 | - | in force | REQ-VAULT-137; owed: BUS |
| M22.42 | amended 2026-12-21 | in force | REQ-PERM-84; owed: DESKTOP |
| M22.43 | amended by [0334](../decisions/0334-the-document-store.md) | in force | REQ-PERM-91, REQ-DOC-5, REQ-DOC-9; owed: DESKTOP |
| M22.44 | - | in force | REQ-PERM-90, REQ-PERM-96; owed: DESKTOP |
| M22.45 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.101 | - | in force | REQ-SIGN-37; owed: TEST, BUILD |
| M22.102 | amended 2026-12-22 | in force | owed: TEST, DESKTOP |
| M22.103 | - | in force | owed: TEST, DESKTOP |
| M22.108 | - | in force | owed: BUS, SYSCALL |
| M22.126 | - | in force | REQ-PERM-152; owed: DESKTOP |
| M22.127 | amended 2026-12-21 | in force | owed: DESKTOP |
| M22.75 | amended 2026-12-21 | in force | owed: DESKTOP |
| M22.76 | amended by [0341](../decisions/0341-every-set-of-monitors-remembered.md) | in force | owed: DESKTOP |
| M22.77 | - | in force | owed: DESKTOP, NET |
| M22.78 | amended 2026-12-21 | in force | owed: DESKTOP, IDENTITY |
| M22.128 | amended 2026-12-21 | in force | owed: DESKTOP |
| M22.129 | amended 2026-12-21 | in force | owed: DESKTOP |
| M22.95 | - | in force | owed: PERIPHERAL, DESKTOP, SYSCALL |
| M22.96 | - | in force | owed: DESKTOP, SEC |
| M22.97 | - | in force | owed: CRYPTO, DESKTOP, CONFIG |
| M22.130 | - | in force | owed: DESKTOP |
| M22.131 | amended 2026-12-22 | in force | owed: DESKTOP, PERIPHERAL |
| M22.112 | - | in force | owed: FORMAT, DESKTOP |
| M22.113 | - | in force | owed: DESKTOP |
| M22.114 | - | in force | owed: DESKTOP |
| M22.115 | - | in force | owed: DESKTOP |
| M22.116 | - | in force | owed: DESKTOP |
| M22.117 | - | in force | owed: DESKTOP |
| M22.118 | - | in force | owed: DESKTOP |
| M22.119 | amended 2026-12-21 | in force | owed: FORMAT, DESKTOP |
| M22.120 | - | in force | owed: DESKTOP, FORMAT |
| M22.121 | - | in force | owed: DESKTOP, TEST |
| M22.122 | - | in force | owed: DOCS, DESKTOP |
| M22.123 | - | in force | owed: DESKTOP, PERIPHERAL |
| M22.124 | - | in force | owed: DESKTOP, TEST |
| M22.134 | - | in force | REQ-PERM-93; owed: DESKTOP, BUS |
| M22.135 | - | in force | owed: DESKTOP |
| M22.136 | amended 2026-12-22 | in force | owed: FORMAT, DESKTOP |
| M22.137 | - | in force | owed: DESKTOP |
| M22.138 | - | in force | owed: DESKTOP |
| M22.139 | - | in force | owed: DESKTOP |
| M22.140 | - | in force | owed: DESKTOP, SEC |
| M22.141 | - | in force | owed: DESKTOP, PERIPHERAL |
| M22.142 | - | in force | owed: DESKTOP |
| M22.148 | - | in force | owed: DESKTOP |
| M22.91 | - | in force | owed: DESKTOP |
| M22.92 | amended 2026-12-22 | in force | REQ-PERM-96; owed: DESKTOP, IMAGE |
| M22.93 | - | in force | REQ-PERM-167; owed: DESKTOP |
| M22.46 | - | in force | owed: DESKTOP |
| M22.47 | - | in force | REQ-PERM-70; owed: DESKTOP |
| M22.48 | - | in force | REQ-PERM-74; owed: DESKTOP |
| M22.49 | - | in force | owed: DESKTOP |
| M22.50 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.51 | amended 2026-12-22 | in force | owed: DESKTOP, PDF |
| M22.52 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.53 | - | in force | owed: DESKTOP |
| M22.54 | - | in force | owed: DESKTOP |
| M22.55 | - | in force | REQ-PERM-71; owed: DESKTOP, TEST |
| M22.98 | - | in force | REQ-PERM-89, REQ-PERM-173, REQ-PERM-174; owed: DESKTOP |
| M22.99 | - | in force | owed: DESKTOP |
| M22.107 | - | in force | REQ-PERM-86; owed: DESKTOP, IMAGE |
| M22.74 | - | in force | REQ-CI-54, REQ-OUT-4; owed: DESKTOP, BUILD |
| M22.56 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.168 | amended 2026-12-22 | in force | REQ-PERM-76, REQ-PERM-80, REQ-VAULT-68; owed: DESKTOP |
| M22.57 | - | in force | owed: DESKTOP |
| M22.58 | - | in force | owed: DESKTOP |
| M22.59 | - | in force | owed: DESKTOP |
| M22.60 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.61 | amended 2026-12-22 | in force | owed: DESKTOP, IMAGE |
| M22.154 | - | in force | owed: DESKTOP |
| M22.132 | - | in force | owed: DESKTOP |
| M22.81 | - | in force | REQ-PERM-98; owed: DESKTOP |
| M22.82 | amended by [0341](../decisions/0341-every-set-of-monitors-remembered.md) | in force | owed: DESKTOP |
| M22.83 | - | in force | owed: DESKTOP |
| M22.71 | - | in force | owed: DESKTOP |
| M22.72 | - | in force | owed: DESKTOP, IMAGE |
| M22.73 | - | in force | owed: DESKTOP |
| M22.84 | - | in force | owed: DESKTOP, SEC |
| M22.85 | - | in force | owed: DESKTOP, BUILD |
| M22.146 | - | in force | owed: DESKTOP, BUILD, DEP |
| M22.86 | - | in force | owed: DESKTOP |
| M22.100 | - | in force | REQ-LOGIN-59, REQ-PERM-150; owed: DESKTOP |
| M22.147 | - | in force | owed: CONFIG, DESKTOP |
| M22.88 | - | in force | owed: DESKTOP, TEST |
| M22.89 | - | in force | owed: DESKTOP |
| M22.90 | - | in force | owed: DESKTOP |
| M22.151 | - | in force | owed: DESKTOP |
| M22.133 | - | in force | owed: DESKTOP |
| M22.176 | - | in force | owed: DESKTOP |
| M22.109 | - | in force | REQ-LOGIN-38, REQ-LOGIN-49, REQ-LOGIN-73, REQ-LOGIN-74; owed: DESKTOP |
| M22.167 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.178 | - | in force | owed: TEST, DESKTOP |
| M22.179 | - | in force | owed: DESKTOP |
| M22.143 | - | in force | owed: DESKTOP |
| M22.144 | - | in force | owed: DESKTOP |
| M22.145 | - | in force | owed: DESKTOP |
| M22.177 | amended 2026-12-22 | in force | owed: CONFIG, DESKTOP |
| M22.182 | - | in force | owed: DESKTOP |
| M22.155 | amended 2026-12-22 | in force | owed: DESKTOP, PERIPHERAL |
| M22.156 | amended 2026-12-22 | in force | none: an integration review whose findings go to the owner |
| M22.157 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.158 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.159 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.160 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.161 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.162 | amended 2026-12-22 | in force | owed: DESKTOP, FORMAT |
| M22.163 | amended 2026-12-22 | in force | owed: PERIPHERAL, DESKTOP |
| M22.164 | amended 2026-12-22 | in force | owed: PERIPHERAL, DESKTOP |
| M22.94 | amended 2026-12-22 | in force | owed: DESKTOP |
| M22.169 | amended 2026-12-22 | in force | owed: PERIPHERAL, DESKTOP |
| M22.616 | - | in force | REQ-COMPOSITOR-4 |
| M22.622 | - | in force | REQ-WATCH-1, REQ-WATCH-2, REQ-WATCH-3, REQ-WATCH-4, REQ-WATCH-5, REQ-WATCH-6, REQ-WATCH-7, REQ-WATCH-8, REQ-WATCH-9, REQ-WATCH-10 |
| M23.1 | amended 2026-12-20 | in force | owed: STORAGE, DEP |
| M23.2 | - | in force | owed: STORAGE |
| M23.3 | - | in force | owed: STORAGE, CRYPTO |
| M23.4 | - | in force | owed: STORAGE |
| M23.5 | - | in force | owed: STORAGE |
| M23.6 | amended 2026-12-20 | in force | owed: STORAGE, CLUSTER |
| M23.7 | amended 2026-12-27 | in force | owed: STORAGE, CLUSTER |
| M23.8 | - | in force | REQ-CRYPTO-1, REQ-CRYPTO-3, REQ-CRYPTO-5; owed: STORAGE, CRYPTO |
| M23.9 | - | in force | REQ-ERASURE-12, REQ-ERASURE-13, REQ-ERASURE-14, REQ-ERASURE-15, REQ-ERASURE-16, REQ-ERASURE-17, REQ-ERASURE-18, REQ-ERASURE-19, REQ-ERASURE-20, REQ-ERASURE-21, REQ-ERASURE-22, REQ-ERASURE-23 |
| M23.10 | amended 2026-12-20 | in force | owed: STORAGE |
| M23.11 | - | in force | owed: STORAGE |
| M23.12 | amended 2026-12-20 | in force | owed: STORAGE, CLUSTER |
| M23.13 | amended 2026-12-20 | in force | owed: STORAGE |
| M23.14 | - | in force | owed: STORAGE |
| M23.15 | amended 2026-12-20 | in force | owed: BACKUP, STORAGE |
| M23.16 | amended 2026-12-20 | in force | owed: STORAGE, CLUSTER |
| M23.17 | - | in force | owed: STORAGE, CONFIG |
| M23.18 | - | in force | owed: STORAGE, IDENTITY |
| M23.19 | - | in force | owed: STORAGE, TEST |
| M23.20 | - | in force | owed: STORAGE, TEST |
| M23.21 | - | in force | owed: STORAGE |
| M23.22 | amended 2026-12-20 | in force | owed: DOCS, STORAGE |
| M23.23 | - | in force | none: measurements that set the sidecar's limits and inform the owner's choices |
| M24.9 | - | in force | REQ-CI-590, REQ-DEP-12, REQ-DEP-13, REQ-DEP-14, REQ-DEP-15, REQ-DEP-16, REQ-DEP-17, REQ-DEP-18, REQ-DEP-269, REQ-DEP-270, REQ-DEP-271, REQ-DEP-272, REQ-DEP-273, REQ-DEP-274, REQ-DEP-275 |
| M24.69 | - | in force | none: a removal, of the `.deb`-header check M15.6 built; the requirements it ends name it as what supersedes them |
| M24.81 | - | in force | REQ-BUILD-702, REQ-BUILD-703, REQ-BUILD-704, REQ-BUILD-705, REQ-BUILD-706, REQ-IMAGE-324 |
| M22.621 | - | in force | REQ-CI-6088, REQ-DIRECTORIES-1, REQ-DIRECTORIES-2, REQ-DIRECTORIES-3, REQ-DIRECTORIES-4, REQ-DIRECTORIES-5, REQ-DIRECTORIES-6, REQ-DIRECTORIES-7 |
| M24.66 | - | in force | REQ-BUILD-719; owed: BUILD |
| M24.84 | - | in force | REQ-BUILD-719 |

## Paragraphs of CONTRIBUTING

| Source | Newest amendment | Status | Yields |
| --- | --- | --- | --- |
| CONTRIBUTING §1 | amended 2026-12-18 | in force | REQ-COMPLIANCE-9; owed: DOCS |
| CONTRIBUTING §2 | - | in force | REQ-CI-535; owed: BUILD |
| CONTRIBUTING §2 "The build machine" | - | in force | REQ-CI-354, REQ-CI-379, REQ-CI-381, REQ-CI-382, REQ-CI-502; owed: BUILD |
| CONTRIBUTING §3 | amended 2026-12-20 | in force | REQ-BOOT-23, REQ-BOOT-148, REQ-CI-523, REQ-CI-524, REQ-CI-525, REQ-CI-526, REQ-PERM-122, REQ-PERM-124, REQ-PERM-125; owed: SYSCALL, DESKTOP |
| CONTRIBUTING §3 "C libraries may be linked. External commands may not be called." | amended 2026-09-20 | in force | REQ-CI-349, REQ-CI-527; owed: BUILD |
| CONTRIBUTING §3 "Linked dynamically, against Debian's" | amended 2026-12-21 | in force | REQ-BUILD-15, REQ-BUILD-693, REQ-BUILD-694, REQ-CI-528; owed: DEP, BUILD |
| CONTRIBUTING §3 "What the ban is about, and the one module it does not reach" | amended 2026-12-20 | in force | owed: BUILD, MODULE, DESKTOP |
| CONTRIBUTING §4 | - | in force | owed: DEP |
| CONTRIBUTING §4 "Cryptography: one library, the standard, never our own" | amended 2026-12-13 | in force | REQ-SIGN-59, REQ-SIGN-93, REQ-SIGN-138; owed: CRYPTO, DEP |
| CONTRIBUTING §4 "The one cryptography crate" | - | in force | owed: CRYPTO |
| CONTRIBUTING §4 "Own Rust for control logic, established implementations for cryptographic protocols" | - | in force | owed: CRYPTO, NET |
| CONTRIBUTING §5 | amended 2026-12-22 | in force | REQ-BOOT-150, REQ-CI-348, REQ-CI-504, REQ-PERM-67, REQ-PERM-70, REQ-PERM-76, REQ-PERM-80, REQ-VAULT-66, REQ-DOC-13 |
| CONTRIBUTING §5 "Shipping" | - | in force | owed: BUILD, RELEASE |
| CONTRIBUTING §5a | - | in force | REQ-CI-536, REQ-PERM-38, REQ-PERM-52, REQ-RESOURCE-38; owed: MODULE |
| CONTRIBUTING §5a "Modules call modules through Rust, never through YAML" | - | in force | REQ-CI-536; owed: MODULE |
| CONTRIBUTING §5a "The standards live inside the shared module" | - | in force | REQ-PERM-16, REQ-PERM-38, REQ-PERM-52; owed: MODULE, SEC |
| CONTRIBUTING §5a "Worked shape" | - | in force | none: an example illustrating the rule of §5a, which yields the rows |
| CONTRIBUTING §5a "One way, no relocation" | - | in force | owed: MODULE |
| CONTRIBUTING §5a "The architecture rules" | amended 2026-12-16 | in force | owed: MODULE, CONFIG |
| CONTRIBUTING §5b | - | in force | owed: MODULE, CONFIG |
| CONTRIBUTING §5b "The outside is small on purpose" | - | in force | owed: CONFIG |
| CONTRIBUTING §5b "The inside is large on purpose, and that is not a contradiction" | - | in force | owed: MODULE |
| CONTRIBUTING §5b "What does not have two levels" | - | in force | owed: MODULE, SEC |
| CONTRIBUTING §5c | amended 2026-12-22 | in force | REQ-CI-500, REQ-CI-537 |
| CONTRIBUTING §5d | - | in force | REQ-COMPLIANCE-10, REQ-VAULT-41, REQ-VAULT-43, REQ-VAULT-44 |
| CONTRIBUTING §5d "The workspace" | - | in force | REQ-CI-538, REQ-CI-539, REQ-CI-540, REQ-CI-541, REQ-CI-542; owed: DEP |
| CONTRIBUTING §5d "A crate" | - | in force | none: every area it names records why it yields none there |
| CONTRIBUTING §5d "Modules and files" | - | in force | REQ-CI-543 |
| CONTRIBUTING §5d "Names" | - | in force | REQ-CI-543 |
| CONTRIBUTING §5d "Writing" | - | in force | REQ-CI-543, REQ-CI-544, REQ-CI-545 |
| CONTRIBUTING §5d "Tests" | amended 2026-12-21 | in force | REQ-CI-446, REQ-CI-479, REQ-CI-480, REQ-CI-496, REQ-CI-501, REQ-CI-546, REQ-CI-547, REQ-CI-548, REQ-CI-549, REQ-CI-550, REQ-CI-551, REQ-CI-552, REQ-CI-553, REQ-CI-567, REQ-CI-584; owed: TEST |
| CONTRIBUTING §5d "The glossary" | - | in force | none: every area it names records why it yields none there |
| CONTRIBUTING §6 | - | in force | REQ-CI-375, REQ-VAULT-45; owed: CLI |
| CONTRIBUTING §6 "Error messages are a product feature" | - | in force | owed: CLI, CONFIG |
| CONTRIBUTING §6a | amended by [0100](../decisions/0100-no-implicit-choices.md) | in force | REQ-FIREWALL-14; owed: CONFIG, CLI |
| CONTRIBUTING §6a "A decision the build derives is a decision it says out loud" | - | in force | owed: CLI, CONFIG |
| CONTRIBUTING §6a "Nothing is made in the shadow" | - | in force | REQ-PERM-12; owed: MODULE, DOCS |
| CONTRIBUTING §6a "Every warning has an identifier" | amended by [0154](../decisions/0154-one-taxonomy-of-findings.md) | in force | owed: CLI, CONFIG, DOCS |
| CONTRIBUTING §6b | - | in force | owed: CLI |
| CONTRIBUTING §6b "One way of showing progress, everywhere" | - | in force | owed: CLI |
| CONTRIBUTING §6b "One switch for detail" | - | in force | owed: CLI |
| CONTRIBUTING §6b "One terminal interface" | - | in force | REQ-CI-533; owed: CLI |
| CONTRIBUTING §6b "Every command runs without a person" | - | in force | owed: CLI |
| CONTRIBUTING §7 | - | in force | REQ-BOOT-136, REQ-CI-334, REQ-CI-340, REQ-CI-345, REQ-CI-362, REQ-CI-395, REQ-CI-396, REQ-CI-415, REQ-CI-430, REQ-CI-432, REQ-CI-434, REQ-CI-439, REQ-CI-440, REQ-CI-445, REQ-CI-489, REQ-CI-496, REQ-CI-6082, REQ-CI-6084, REQ-DOC-12, REQ-FIREWALL-19; owed: TEST |
| CONTRIBUTING §7 "The level hierarchy" | - | in force | REQ-CI-489, REQ-CI-554; owed: TEST |
| CONTRIBUTING §7 "Generated configuration is validated by the tool that reads it" | - | in force | REQ-CI-371, REQ-CI-555; owed: TEST |
| CONTRIBUTING §7 "What the installer binds, it proves" | - | in force | owed: INSTALL |
| CONTRIBUTING §7 "Further obligations" | - | in force | REQ-UPDATE-44, REQ-UPDATE-54, REQ-UPDATE-60, REQ-UPDATE-61, REQ-UPDATE-62; owed: TEST |
| CONTRIBUTING §7 "A fully testable build, and the simulators that make it one" | amended 2026-12-22 | in force | REQ-CI-415, REQ-CI-416, REQ-CI-417, REQ-CI-418, REQ-CI-419, REQ-CI-420, REQ-CI-421, REQ-CI-422, REQ-CI-423, REQ-CI-424, REQ-CI-428, REQ-CI-429, REQ-CI-430, REQ-CI-432, REQ-CI-433, REQ-CI-434, REQ-CI-439, REQ-CI-440, REQ-CI-496, REQ-TEST-652; owed: TEST |
| CONTRIBUTING §7 "A test never reaches the services of the machine it runs on" | - | in force | REQ-CI-345, REQ-CI-362; owed: TEST |
| CONTRIBUTING §7 "Unit test your operating system" | - | in force | owed: TEST, CONFIG |
| CONTRIBUTING §7 "The module contract" | - | in force | REQ-CI-556, REQ-CI-557; owed: MODULE |
| CONTRIBUTING §7 "Expectations derived from the configuration" | - | in force | REQ-FIREWALL-15, REQ-FIREWALL-45; owed: CONFIG, TEST |
| CONTRIBUTING §7a | - | in force | REQ-CI-411, REQ-CI-425, REQ-CI-428, REQ-CI-441, REQ-CI-445, REQ-CI-452, REQ-CI-454, REQ-CI-461, REQ-CI-462, REQ-CI-468, REQ-CI-473, REQ-CI-478, REQ-VAULT-30, REQ-CI-674 |
| CONTRIBUTING §7a "The specification" | - | in force | REQ-CI-69, REQ-CI-70, REQ-CI-459, REQ-CI-460 |
| CONTRIBUTING §7a "The trace" | - | in force | REQ-CI-428, REQ-CI-461, REQ-CI-473, REQ-CI-477, REQ-CI-478 |
| CONTRIBUTING §7a "Depth by integrity level" | - | in force | REQ-CI-71, REQ-CI-411, REQ-CI-425, REQ-CI-441, REQ-CI-475 |
| CONTRIBUTING §7a "Every quality characteristic" | amended 2026-12-25 | in force | REQ-CI-69, REQ-CI-392, REQ-CI-446, REQ-CI-772 |
| CONTRIBUTING §7a "Escapes, flaky tests and reviews" | - | in force | REQ-CI-445, REQ-CI-452, REQ-CI-454, REQ-CI-455, REQ-CI-456, REQ-CI-457, REQ-CI-458, REQ-SYSCALL-103 |
| CONTRIBUTING §7a "Construction before absence checks" | - | in force | REQ-CI-468 |
| CONTRIBUTING §8 | amended 2026-12-17 | in force | REQ-CI-506; owed: DOCS |
| CONTRIBUTING §8a | - | in force | REQ-CI-349, REQ-CI-530, REQ-CI-534, REQ-DOCS-267; owed: DOCS |
| CONTRIBUTING §8b | - | in force | REQ-SIGN-135; owed: DOCS |
| CONTRIBUTING §9 | amended 2026-12-20 | in force | REQ-CI-331, REQ-CI-334, REQ-CI-335, REQ-CI-336, REQ-CI-339, REQ-CI-505, REQ-CI-507 |
| CONTRIBUTING §10 | - | in force | REQ-CI-330, REQ-CI-482, REQ-CI-503, REQ-CI-604, REQ-CI-788, REQ-CI-795 |
| CONTRIBUTING §10 "One driver" | amended by [0200](../decisions/0200-the-ci-in-rust.md) | in force | REQ-CI-330, REQ-CI-337, REQ-CI-340, REQ-CI-343, REQ-CI-344, REQ-CI-345, REQ-CI-348, REQ-CI-351, REQ-CI-352, REQ-CI-353, REQ-CI-355, REQ-CI-356, REQ-CI-357, REQ-CI-376, REQ-CI-377, REQ-CI-379, REQ-CI-381, REQ-CI-392, REQ-CI-394, REQ-CI-415, REQ-CI-419, REQ-CI-446, REQ-CI-447, REQ-CI-484, REQ-CI-489, REQ-CI-496, REQ-CI-497, REQ-CI-499, REQ-CI-500, REQ-CI-502, REQ-CI-507, REQ-CI-515, REQ-CI-516, REQ-CI-523, REQ-CI-534, REQ-CI-558 |
| CONTRIBUTING §10 "The snapshots, portable jobs" | - | in force | owed: DEP |
| CONTRIBUTING §10 "The test stages follow the level hierarchy, not cargo's target kinds" | - | in force | REQ-CI-387, REQ-CI-389, REQ-CI-390, REQ-CI-391, REQ-CI-392, REQ-CI-395, REQ-CI-396, REQ-CI-397, REQ-CI-398, REQ-CI-399, REQ-CI-400, REQ-CI-401, REQ-CI-402, REQ-CI-403, REQ-CI-404, REQ-CI-405, REQ-CI-406, REQ-CI-407, REQ-CI-408, REQ-CI-409, REQ-CI-410, REQ-CI-445, REQ-CI-489, REQ-CI-490, REQ-CI-491, REQ-CI-492, REQ-CI-493, REQ-CI-494, REQ-CI-561, REQ-CI-562, REQ-CI-573; owed: TEST |
| CONTRIBUTING §10 "Three stages" | amended 2026-12-20 | in force | REQ-CI-330, REQ-CI-331, REQ-CI-332, REQ-CI-333, REQ-CI-334, REQ-CI-335, REQ-CI-336, REQ-CI-337, REQ-CI-338, REQ-CI-339, REQ-CI-340, REQ-CI-341, REQ-CI-343, REQ-CI-346, REQ-CI-386, REQ-CI-415, REQ-CI-429, REQ-CI-430, REQ-CI-431, REQ-CI-435, REQ-CI-439, REQ-CI-440, REQ-CI-442, REQ-CI-443, REQ-CI-484, REQ-CI-485, REQ-CI-486, REQ-CI-487, REQ-CI-495, REQ-CI-500, REQ-CI-502, REQ-CI-558, REQ-SIGN-127, REQ-SIGN-128; owed: RELEASE |
| CONTRIBUTING §10 "A test that passes now and then is found before it costs a gate" | - | in force | REQ-CI-445, REQ-CI-446, REQ-CI-447, REQ-CI-448, REQ-CI-449, REQ-CI-450, REQ-CI-452, REQ-CI-564, REQ-CI-565, REQ-CI-566, REQ-SYSCALL-103; owed: TEST |
| CONTRIBUTING §10 "Nothing disables itself silently" | amended 2026-12-20 | in force | REQ-CI-359, REQ-CI-360, REQ-CI-361, REQ-CI-364, REQ-CI-370, REQ-CI-371, REQ-CI-372, REQ-CI-373, REQ-CI-374, REQ-CI-375, REQ-CI-411, REQ-CI-412, REQ-CI-413, REQ-CI-563 |
| CONTRIBUTING §11 | amended 2026-12-24 | in force | REQ-CI-529, REQ-CI-530, REQ-CI-531, REQ-COMPLIANCE-9, REQ-COMPLIANCE-12, REQ-DEP-24; owed: DEP |
| CONTRIBUTING §11 "The atomos Desktop's licence boundary" | - | in force | owed: DEP, DESKTOP |
| CONTRIBUTING §11a | - | in force | none: a ranking that guides trade-offs in design, with no verifiable property of its own |
| CONTRIBUTING §11b | - | in force | REQ-BOOT-9; owed: CONFIG, MODULE |
| CONTRIBUTING §11c | - | in force | REQ-FIREWALL-15, REQ-FIREWALL-16, REQ-PERM-11, REQ-VAULT-17; owed: CONFIG |
| CONTRIBUTING §11c "A block may require what another declares" | - | in force | owed: CONFIG, MODULE |
| CONTRIBUTING §11c "A VLAN id is a property of the network, not of the wiring" | - | in force | owed: CONFIG, NET, INSTALL |
| CONTRIBUTING §11d | - | in force | REQ-FIREWALL-31, REQ-FIREWALL-32, REQ-FIREWALL-33, REQ-FIREWALL-43; owed: MODULE, CONFIG |
| CONTRIBUTING §11d "The boundary" | - | in force | owed: CONFIG, MODULE |
| CONTRIBUTING §12 | - | in force | REQ-BOOT-46, REQ-BOOT-55, REQ-FIREWALL-7, REQ-FIREWALL-8, REQ-FIREWALL-15, REQ-FIREWALL-16, REQ-FIREWALL-17, REQ-FIREWALL-26, REQ-FIREWALL-27, REQ-FIREWALL-45, REQ-FIREWALL-124, REQ-PERM-16, REQ-PERM-19, REQ-PERM-39, REQ-PERM-52, REQ-PERM-53; owed: SEC, CONFIG |
| CONTRIBUTING §12 "Everything is closed, and single things are opened" | - | in force | REQ-FIREWALL-7, REQ-FIREWALL-8, REQ-FIREWALL-17, REQ-FIREWALL-45, REQ-FIREWALL-168; owed: SEC |
| CONTRIBUTING §12 "Forbidden, or warned" | - | in force | REQ-LOGIN-90, REQ-LOGIN-129, REQ-LOGIN-133, REQ-PERM-16, REQ-PERM-19; owed: SEC, CRYPTO, NET |
| CONTRIBUTING §12 "What is exposed is encrypted" | - | in force | REQ-FIREWALL-15, REQ-FIREWALL-166, REQ-LOGIN-90, REQ-LOGIN-129; owed: CRYPTO, IDENTITY |
| CONTRIBUTING §12 "Service to service over a socket" | - | in force | owed: SEC, MODULE |
| CONTRIBUTING §12 "The build notices when foreign software takes one of our files" | - | in force | owed: BUILD, MODULE |
| CONTRIBUTING §12 "A file atomos manages is touched only where the configuration says so" | - | in force | owed: BUILD, CONFIG |
| CONTRIBUTING §12 "Everything has a rate limit, and nobody has to switch it on" | - | in force | REQ-FIREWALL-26, REQ-FIREWALL-27, REQ-FIREWALL-124; owed: MODULE |
| CONTRIBUTING §12 "Not every service needs the same hardening" | - | in force | REQ-PERM-52, REQ-PERM-53, REQ-SEC-225; owed: SEC |
| CONTRIBUTING §12 "Every daemon atomos enables is hardened, by a drop-in" | - | in force | owed: SEC |
| CONTRIBUTING §12 "Two directives, decided" | - | in force | REQ-PERM-53; owed: SEC |
| CONTRIBUTING §12 "Module loading stays open — a guarantee given up, on purpose" | amended 2026-12-20 | in force | owed: SEC, PERIPHERAL |
| CONTRIBUTING §12a | - | in force | owed: MODULE, BUILD |
| CONTRIBUTING §12a "Neutralise, never delete" | amended 2026-12-26 | in force | REQ-BUILD-718; owed: MODULE, BUILD |
| CONTRIBUTING §12a "The package tooling is not part of a finished image" | - | in force | owed: BUILD, SEC |
| CONTRIBUTING §12b | amended 2026-12-14 | in force | REQ-PERM-1, REQ-PERM-4, REQ-PERM-6, REQ-PERM-12, REQ-PERM-16, REQ-PERM-17, REQ-PERM-20, REQ-PERM-21, REQ-PERM-22, REQ-PERM-23, REQ-PERM-24, REQ-PERM-25, REQ-PERM-26, REQ-PERM-27, REQ-PERM-28, REQ-UPDATE-7, REQ-VAULT-254, REQ-VAULT-255, REQ-VAULT-256, REQ-NET-10 |
| CONTRIBUTING §12c | amended 2026-12-20 | in force | owed: BUILD, DEP |
| CONTRIBUTING §12c "Where software comes from" | - | in force | REQ-SIGN-31, REQ-SIGN-33, REQ-SIGN-37; owed: DEP, BUILD |
| CONTRIBUTING §12c "One atomos, one Debian" | - | in force | owed: BUILD, CONFIG |
| CONTRIBUTING §12c "The display server is not ours to decide" | - | in force | owed: MODULE, BUILD |
| CONTRIBUTING §12d | - | in force | REQ-BOOT-147, REQ-FIREWALL-120; owed: OBSERVE, MODULE |
| CONTRIBUTING §12e | - | in force | owed: SEC, MODULE, DOCS |
| CONTRIBUTING §12f | amended 2026-12-16 | in force | REQ-VAULT-139; owed: IDENTITY, CRYPTO |
| CONTRIBUTING §12g | amended 2026-12-18 | in force | owed: DATABASE, CLUSTER |
| CONTRIBUTING §13 | - | in force | REQ-BOOT-14, REQ-BOOT-27, REQ-BUILD-708, REQ-BUILD-710, REQ-PERM-3, REQ-PERM-31, REQ-PERM-32, REQ-PERM-33, REQ-PERM-34, REQ-VAULT-250, REQ-VAULT-253; owed: BUILD, DEP |
| CONTRIBUTING §13 "The builder's umask reaches nothing" | - | in force | REQ-PERM-31, REQ-PERM-32, REQ-PERM-33, REQ-PERM-34; owed: BUILD |
| CONTRIBUTING §13 "What the build relies on, it carries" | - | in force | owed: BUILD, CONFIG |
| CONTRIBUTING §13 "A build hands over two things" | - | in force | REQ-PERM-156, REQ-VAULT-250, REQ-VAULT-251, REQ-VAULT-253, REQ-VAULT-261, REQ-VAULT-262; owed: BUILD |
| CONTRIBUTING §13 "Cache key" | - | in force | owed: BUILD |
| CONTRIBUTING §13 "The order is worked out, never written down" | - | in force | owed: BUILD |
| CONTRIBUTING §13 "Two caches across every build, and never a stale one" | - | in force | owed: BUILD, CONTAINER |
| CONTRIBUTING §13 "A signature that can be checked is checked" | - | in force | REQ-SIGN-1, REQ-SIGN-2, REQ-SIGN-3; owed: BUILD |
| CONTRIBUTING §13 "The extractor's cache, and the lock list's idea of fresh" | - | in force | REQ-SIGN-28; owed: BUILD |
| CONTRIBUTING §13 "Performance is a standing job" | - | in force | owed: BUILD, INSTALL |
| CONTRIBUTING §13a | - | in force | REQ-VAULT-33, REQ-VAULT-248; owed: CONFIG |
| CONTRIBUTING §14 | amended by [0150](../decisions/0150-atomos-dbus.md) | in force | REQ-CI-532; owed: BUILD, BUS |
| CONTRIBUTING §14 "The build sandbox" | amended by [0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) | in force | owed: BUILD, SEC |
| CONTRIBUTING §14a | - | in force | REQ-BOOT-2, REQ-BOOT-135; owed: IMAGE |
| CONTRIBUTING §14a "One layout, the same sizes on every boot disk" | - | in force | REQ-BOOT-156, REQ-UPDATE-29; owed: IMAGE |
| CONTRIBUTING §14a "Only a machine that needs configuration fails for the want of it" | - | in force | owed: INSTALL, IMAGE |
| CONTRIBUTING §14b | - | in force | owed: BUILD, CONFIG |
| CONTRIBUTING §15 | amended 2026-12-22 | in force | REQ-BOOT-29, REQ-BOOT-61, REQ-BOOT-62, REQ-BOOT-63, REQ-BOOT-148, REQ-CI-349, REQ-CI-350, REQ-CI-482, REQ-CI-483; owed: SEC, BUILD, STORAGE, DESKTOP |
| CONTRIBUTING §16 | - | in force | none: process alone, how a contributor changes a rule |
| [CONTRIBUTING, When this document is silent ...](../../CONTRIBUTING.md) | - | in force | none: process alone, how an agent decides where the rules are silent |
| [CONTRIBUTING, Asking instead of guessing ...](../../CONTRIBUTING.md) | - | in force | none: process alone, how a question is asked and recorded |
