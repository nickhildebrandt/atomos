# The specification: its sources

Every source of a requirement (CONTRIBUTING §7a rule 2; decision 0259
section 1) -- each decision record, the oldest included; each settled
question; each entry of `docs/planning/decided.md`; each roadmap row; each
paragraph of CONTRIBUTING -- with its newest amendment, its status and what
it yields. What it yields is derived by `cargo xtask build derived`
(M0.798): the requirements whose Source names it, or `none:` and why, for a
source of process alone, the why the one part of the column written by
hand. So are a decision's and a settled question's newest amendment and
status, from the record's header and the question's row as the records'
rule C-RECORDS-1 reads them; the other rows' are written. A superseded
source's requirements stay, marked superseded. The rule §7a.2
(`atomos-conformance`, C-SPEC-2) holds the page to its derivation and every
row to its form: its source, amendment and status resolve in the
repository, and a source that yields none says why. Its last section,
[Cited standards](#cited-standards), is no table of sources: it holds the
edition each standard the book cites is followed in, which the rule
C-SPEC-6 reads.

Inventory of develop 0442d3ba5 (2026-12-23). A source added after it is
entered by the block that adds it.

<!-- @generated in part by `cargo xtask build derived` from the requirements and the records, from here to the cited standards: every Yields but a written why after `none:`, and a decision's and a settled question's Newest amendment and Status. -->

## Decision records

| Source | Newest amendment | Status | Yields |
| --- | --- | --- | --- |
| [0001](../decisions/0001-argon2-parameters.md) | amended 2026-12-20 | in force in part; superseded in part by [0057](../decisions/0057-the-administrators-trust-model.md) | REQ-CRYPTO-117, REQ-CRYPTO-118, REQ-CRYPTO-280, REQ-VAULT-21, REQ-VAULT-22, REQ-VAULT-23, REQ-VAULT-24, REQ-VAULT-25, REQ-VAULT-26, REQ-VAULT-27, REQ-VAULT-28 |
| [0002](../decisions/0002-efi-size-limit.md) | - | superseded by [0061](../decisions/0061-the-system-on-partitions-of-its-own.md) | REQ-BOOT-12, REQ-BOOT-13, REQ-IMAGE-15, REQ-IMAGE-16 |
| [0003](../decisions/0003-esp-on-every-pool-disk.md) | amended by Q-585; amended 2026-12-20 | in force | REQ-BOOT-138, REQ-BOOT-139, REQ-BOOT-140, REQ-BOOT-141, REQ-IMAGE-16, REQ-IMAGE-117, REQ-INSTALL-5, REQ-INSTALL-43, REQ-INSTALL-67, REQ-STORAGE-4, REQ-STORAGE-5, REQ-UPDATE-46, REQ-UPDATE-47, REQ-UPDATE-48, REQ-UPDATE-49 |
| [0004](../decisions/0004-squashfs-writer.md) | - | superseded by [0005](../decisions/0005-own-squashfs-writer.md) | REQ-DEP-35, REQ-IMAGE-17 |
| [0005](../decisions/0005-own-squashfs-writer.md) | amended 2026-12-24 | in force | REQ-BUILD-100, REQ-BUILD-101, REQ-IMAGE-18, REQ-IMAGE-19, REQ-IMAGE-20, REQ-IMAGE-21, REQ-IMAGE-22, REQ-IMAGE-23, REQ-IMAGE-24 |
| [0006](../decisions/0006-zstd-encoder.md) | - | superseded by [0008](../decisions/0008-link-libzstd.md) | REQ-DEP-36, REQ-IMAGE-24, REQ-IMAGE-25 |
| [0007](../decisions/0007-initial-dependencies.md) | amended by [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md); amended 2026-12-27 | in force in part; superseded in part by [0126](../decisions/0126-atomos-yaml.md) | REQ-BUILD-726, REQ-BUILD-728, REQ-CONFIG-22, REQ-CONTAINER-2, REQ-CONTAINER-3, REQ-CONTAINER-4, REQ-DEP-38, REQ-DEP-39, REQ-DEP-40, REQ-DEP-41, REQ-DEP-42, REQ-DEP-43, REQ-DEP-44, REQ-DEP-45, REQ-DEP-46, REQ-DEP-47, REQ-DEP-48, REQ-DEP-49, REQ-RESOURCE-14 |
| [0008](../decisions/0008-link-libzstd.md) | - | in force | REQ-DEP-37, REQ-IMAGE-24, REQ-IMAGE-26 |
| [0009](../decisions/0009-exec-is-not-an-invocation.md) | - | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | REQ-BOOT-152, REQ-BOOT-153, REQ-BUILD-603, REQ-CI-525, REQ-CI-571 |
| [0010](../decisions/0010-the-tree-is-data.md) | amended by Q-117; amended 2026-10-11 | in force | REQ-BUILD-102, REQ-BUILD-103, REQ-BUILD-104, REQ-BUILD-105, REQ-CONTAINER-3, REQ-IMAGE-130, REQ-PERM-153 |
| [0011](../decisions/0011-rustix-for-the-sandbox.md) | - | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | REQ-BUILD-106, REQ-BUILD-107, REQ-BUILD-108, REQ-BUILD-453, REQ-SYSCALL-9, REQ-SYSCALL-10 |
| [0012](../decisions/0012-the-vault-format.md) | amended by [0156](../decisions/0156-simplification-audit-first-measured-cuts.md); amended 2026-12-23 | in force in part; superseded in part by [0019](../decisions/0019-the-vault-sealed-whole.md), [0040](../decisions/0040-openssl-everywhere.md), [0057](../decisions/0057-the-administrators-trust-model.md), [0125](../decisions/0125-atomos-syscall.md) | REQ-VAULT-15, REQ-VAULT-16, REQ-VAULT-17, REQ-VAULT-18, REQ-VAULT-19, REQ-VAULT-20, REQ-VAULT-21, REQ-VAULT-24, REQ-VAULT-25, REQ-VAULT-29, REQ-VAULT-34, REQ-VAULT-35, REQ-VAULT-36, REQ-VAULT-41 |
| [0013](../decisions/0013-generated-key-material.md) | amended 2027-01-01 | in force in part; superseded in part by [0040](../decisions/0040-openssl-everywhere.md), Q-489 | REQ-BUILD-109, REQ-BUILD-110, REQ-BUILD-111, REQ-BUILD-112, REQ-BUILD-329, REQ-BUILD-727, REQ-IDENTITY-3, REQ-IDENTITY-4, REQ-IDENTITY-5, REQ-LOGIN-100, REQ-NET-445, REQ-VAULT-250, REQ-VAULT-251, REQ-VAULT-252, REQ-VAULT-253, REQ-VAULT-261 |
| [0014](../decisions/0014-minijinja-for-templates.md) | - | in force in part; superseded in part by [0030](../decisions/0030-the-template-engine-is-ours.md) | REQ-CONFIG-23, REQ-CONFIG-24, REQ-CONFIG-25, REQ-CONFIG-59, REQ-CONFIG-61, REQ-CONFIG-66, REQ-CONFIG-68 |
| [0015](../decisions/0015-coarse-driver-categories.md) | amended by [0118](../decisions/0118-one-consent-for-everything-proprietary.md), [0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md), [0300](../decisions/0300-the-exit-from-debian.md), [0407](../decisions/0407-no-nvidia-graphics-in-atomos-1-0.md); amended 2026-12-27 | in force in part; superseded in part by Q-466 | REQ-IMAGE-32, REQ-IMAGE-33, REQ-IMAGE-144, REQ-PERIPHERAL-23, REQ-PERIPHERAL-24, REQ-PERIPHERAL-25, REQ-PERIPHERAL-26, REQ-PERIPHERAL-27, REQ-PERIPHERAL-28, REQ-PERIPHERAL-29 |
| [0016](../decisions/0016-the-resolution-phase.md) | amended 2026-12-23 | in force in part; superseded in part by [0017](../decisions/0017-the-whole-template-language.md) | REQ-BUILD-86, REQ-BUILD-113, REQ-BUILD-696, REQ-BUILD-770, REQ-CONFIG-23, REQ-CONFIG-26, REQ-CONFIG-27, REQ-CONFIG-28, REQ-CONFIG-29, REQ-CONFIG-30, REQ-CONFIG-31, REQ-CONFIG-32, REQ-CONFIG-33, REQ-CONFIG-34, REQ-CONFIG-35, REQ-CONFIG-36, REQ-CONFIG-39 |
| [0017](../decisions/0017-the-whole-template-language.md) | amended by [0021](../decisions/0021-a-value-is-one-value.md) | in force in part; superseded in part by [0018](../decisions/0018-what-a-template-error-says.md) | REQ-BUILD-86, REQ-BUILD-113, REQ-CLI-1, REQ-CONFIG-23, REQ-CONFIG-26, REQ-CONFIG-27, REQ-CONFIG-28, REQ-CONFIG-29, REQ-CONFIG-30, REQ-CONFIG-31, REQ-CONFIG-32, REQ-CONFIG-33, REQ-CONFIG-36, REQ-CONFIG-37, REQ-CONFIG-38, REQ-CONFIG-39, REQ-CONFIG-40, REQ-CONFIG-41, REQ-CONFIG-42, REQ-CONFIG-296 |
| [0018](../decisions/0018-what-a-template-error-says.md) | amended 2026-12-25 | in force | REQ-CLI-2, REQ-CLI-3, REQ-CONFIG-43, REQ-CONFIG-44, REQ-CONFIG-475, REQ-CONFIG-708, REQ-CONFIG-727, REQ-TEMPLATE-7 |
| [0019](../decisions/0019-the-vault-sealed-whole.md) | - | in force in part; superseded in part by [0057](../decisions/0057-the-administrators-trust-model.md) | REQ-VAULT-16, REQ-VAULT-30, REQ-VAULT-31, REQ-VAULT-32, REQ-VAULT-33, REQ-VAULT-34, REQ-VAULT-37, REQ-VAULT-173 |
| [0020](../decisions/0020-jemalloc.md) | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-23 | in force | REQ-DEP-50, REQ-DEP-51, REQ-DEP-60 |
| [0021](../decisions/0021-a-value-is-one-value.md) | amended 2026-12-23 | in force in part; superseded in part by [0126](../decisions/0126-atomos-yaml.md) | REQ-CONFIG-45, REQ-CONFIG-46, REQ-CONFIG-47, REQ-CONFIG-48, REQ-CONFIG-49, REQ-CONFIG-50, REQ-CONFIG-51, REQ-CONFIG-52 |
| [0022](../decisions/0022-the-order-is-worked-out.md) | amended by [0229](../decisions/0229-ssh-keys-are-declared-and-outside-the-home.md); amended 2026-12-21 | in force | REQ-BUILD-114, REQ-BUILD-115, REQ-BUILD-116, REQ-BUILD-117, REQ-BUILD-118, REQ-BUILD-119, REQ-BUILD-120, REQ-BUILD-740, REQ-MODULE-14, REQ-MODULE-15, REQ-MODULE-16, REQ-MODULE-17, REQ-MODULE-18 |
| [0023](../decisions/0023-the-command-line-shows-and-says.md) | amended 2026-12-28 | in force in part; superseded in part by [0028](../decisions/0028-one-way-of-speaking.md) | REQ-ARG-10, REQ-ARG-11, REQ-CLI-4, REQ-CLI-5, REQ-CLI-6, REQ-CLI-7, REQ-CLI-8, REQ-CLI-9, REQ-CLI-38, REQ-CLI-161, REQ-DEP-290, REQ-OBSERVE-376, REQ-OBSERVE-377, REQ-OBSERVE-378, REQ-OBSERVE-379, REQ-OBSERVE-380, REQ-OUT-5, REQ-OUT-6 |
| [0024](../decisions/0024-a-verifier-of-our-own.md) | - | in force in part; superseded in part by [0040](../decisions/0040-openssl-everywhere.md) | REQ-SIGN-8, REQ-SIGN-9, REQ-SIGN-10, REQ-SIGN-11, REQ-SIGN-12, REQ-SIGN-13, REQ-SIGN-14, REQ-SIGN-15, REQ-SIGN-16, REQ-SIGN-17, REQ-SIGN-18, REQ-SIGN-19, REQ-SIGN-20, REQ-SIGN-21, REQ-SIGN-22, REQ-SIGN-23, REQ-SIGN-24, REQ-SIGN-25, REQ-SIGN-26, REQ-SIGN-33, REQ-SIGN-182, REQ-SIGN-192, REQ-SIGN-193, REQ-SIGN-194, REQ-SIGN-201 |
| [0025](../decisions/0025-each-package-checksummed-and-an-sbom.md) | - | in force in part; superseded in part by [0046](../decisions/0046-cyclonedx-only.md) | REQ-DEP-52, REQ-DEP-53, REQ-DEP-54, REQ-DEP-55, REQ-SIGN-27 |
| [0026](../decisions/0026-the-accounts-debian-makes.md) | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-29 | in force | REQ-CONFIG-53, REQ-CONFIG-54, REQ-CONFIG-55, REQ-PERM-2, REQ-PERM-3, REQ-PERM-4, REQ-PERM-5, REQ-RESOURCE-58 |
| [0027](../decisions/0027-every-disk-from-one-layout.md) | amended by [0063](../decisions/0063-one-machine-type.md), [0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md), [0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md), Q-324, Q-427 | in force | REQ-CLI-10, REQ-IMAGE-16, REQ-IMAGE-27, REQ-IMAGE-28, REQ-IMAGE-29, REQ-IMAGE-30, REQ-IMAGE-31, REQ-IMAGE-81, REQ-IMAGE-112, REQ-IMAGE-113 |
| [0028](../decisions/0028-one-way-of-speaking.md) | amended by [0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md), [0156](../decisions/0156-simplification-audit-first-measured-cuts.md); amended 2026-12-28 | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | REQ-BUILD-121, REQ-CLI-4, REQ-CLI-11, REQ-CLI-12, REQ-CLI-13, REQ-CLI-14, REQ-CLI-15, REQ-CLI-16, REQ-CLI-17, REQ-CLI-18, REQ-CLI-19, REQ-CLI-20, REQ-CLI-21, REQ-CLI-22, REQ-CLI-23, REQ-CLI-24, REQ-CLI-25, REQ-CLI-26, REQ-CLI-27, REQ-CLI-28, REQ-CLI-29, REQ-CLI-30, REQ-CLI-31, REQ-CLI-32, REQ-CLI-33, REQ-CLI-34, REQ-CLI-35, REQ-CLI-36, REQ-CLI-37, REQ-CLI-38, REQ-CLI-39, REQ-CLI-40, REQ-CLI-41, REQ-CLI-121, REQ-CLI-162, REQ-CLI-282, REQ-CLI-290, REQ-STATUS-8, REQ-VAULT-241 |
| [0029](../decisions/0029-a-btrfs-writer-of-our-own.md) | - | superseded by [0054](../decisions/0054-zfs-the-one-filesystem.md) | REQ-BUILD-122, REQ-FORMAT-163, REQ-IMAGE-34, REQ-IMAGE-35, REQ-STORAGE-6, REQ-STORAGE-7 |
| [0030](../decisions/0030-the-template-engine-is-ours.md) | amended 2026-12-30 | in force | REQ-CLI-1, REQ-CONFIG-23, REQ-CONFIG-24, REQ-CONFIG-25, REQ-CONFIG-37, REQ-CONFIG-38, REQ-CONFIG-39, REQ-CONFIG-40, REQ-CONFIG-41, REQ-CONFIG-56, REQ-CONFIG-57, REQ-CONFIG-58, REQ-CONFIG-59, REQ-CONFIG-60, REQ-CONFIG-61, REQ-CONFIG-62, REQ-CONFIG-63, REQ-CONFIG-64, REQ-CONFIG-65, REQ-CONFIG-66, REQ-CONFIG-67, REQ-CONFIG-68, REQ-CONFIG-69, REQ-CONFIG-70, REQ-CONFIG-71, REQ-CONFIG-296, REQ-CONFIG-622, REQ-CONFIG-623, REQ-CONFIG-624, REQ-CONFIG-625, REQ-DEP-248, REQ-DEP-251, REQ-DOCS-202, REQ-TEMPLATE-1, REQ-TEMPLATE-2, REQ-TEMPLATE-3, REQ-TEMPLATE-4, REQ-TEMPLATE-5, REQ-TEMPLATE-6, REQ-TEMPLATE-8, REQ-TEMPLATE-9, REQ-TEMPLATE-10, REQ-TEMPLATE-11 |
| [0031](../decisions/0031-the-vault-opened-at-boot.md) | amended by [0152](../decisions/0152-layer-isolation.md), [0327](../decisions/0327-who-acts-on-the-service-manager.md); amended 2026-12-27 | in force in part; superseded in part by [0063](../decisions/0063-one-machine-type.md), Q-499 | REQ-BOOT-127, REQ-NET-394, REQ-TESTIMAGE-12, REQ-TESTIMAGE-14, REQ-VAULT-77, REQ-VAULT-80, REQ-VAULT-81, REQ-VAULT-82, REQ-VAULT-83, REQ-VAULT-87, REQ-VAULT-88, REQ-VAULT-231, REQ-VAULT-234, REQ-VAULT-254, REQ-VAULT-255, REQ-VAULT-256, REQ-VAULT-258, REQ-VAULT-333, REQ-VAULT-367, REQ-VM-17, REQ-VM-18 |
| [0032](../decisions/0032-networkmanager-asks-the-keyring.md) | amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); amended 2026-12-28 | in force in part; superseded in part by [0041](../decisions/0041-libdbus.md) | REQ-BUS-4, REQ-BUS-5, REQ-BUS-6, REQ-BUS-7, REQ-BUS-12, REQ-BUS-153, REQ-NET-15, REQ-NET-16, REQ-NET-17, REQ-NET-18, REQ-NET-19, REQ-PPPOE-12, REQ-SERVING-5, REQ-VAULT-128, REQ-VAULT-129, REQ-VAULT-130, REQ-VAULT-131, REQ-VAULT-132, REQ-VAULT-133, REQ-VAULT-134, REQ-VAULT-135, REQ-VAULT-325, REQ-VAULT-326, REQ-VAULT-327, REQ-VAULT-328, REQ-VAULT-351, REQ-VAULT-354 |
| [0033](../decisions/0033-the-runtime-vault.md) | amended by Q-356; amended 2026-12-27 | in force in part; superseded in part by [0040](../decisions/0040-openssl-everywhere.md), [0125](../decisions/0125-atomos-syscall.md) | REQ-LOGIN-102, REQ-STORAGE-96, REQ-VAULT-51, REQ-VAULT-52, REQ-VAULT-53, REQ-VAULT-54, REQ-VAULT-55, REQ-VAULT-56, REQ-VAULT-58, REQ-VAULT-59, REQ-VAULT-60, REQ-VAULT-61, REQ-VAULT-62, REQ-VAULT-63, REQ-VAULT-64, REQ-VAULT-67, REQ-VAULT-68, REQ-VAULT-69, REQ-VAULT-70, REQ-VAULT-72, REQ-VAULT-73, REQ-VAULT-342, REQ-VAULT-343, REQ-VAULT-344, REQ-VAULT-345 |
| [0034](../decisions/0034-apt-reaches-no-network.md) | - | in force in part; superseded in part by [0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) | REQ-BUILD-123, REQ-BUILD-124, REQ-BUILD-125, REQ-BUILD-126, REQ-BUILD-127, REQ-BUILD-128, REQ-BUILD-129, REQ-BUILD-130, REQ-BUILD-131 |
| [0035](../decisions/0035-x25519-dalek.md) | - | superseded by [0040](../decisions/0040-openssl-everywhere.md) | REQ-CRYPTO-14, REQ-CRYPTO-15, REQ-NET-445 |
| [0036](../decisions/0036-rcgen.md) | - | superseded by [0040](../decisions/0040-openssl-everywhere.md) | REQ-CRYPTO-16, REQ-IDENTITY-6, REQ-IDENTITY-7 |
| [0037](../decisions/0037-authenticode.md) | amended by [0368](../decisions/0368-one-cms-atomos-cryptography-cms.md); amended 2026-12-25 | in force in part; superseded in part by [0040](../decisions/0040-openssl-everywhere.md) | REQ-SIGN-49, REQ-SIGN-50, REQ-SIGN-54, REQ-SIGN-227 |
| [0038](../decisions/0038-the-dyndns-program.md) | amended 2026-12-24 | in force in part; superseded in part by [0040](../decisions/0040-openssl-everywhere.md), [0125](../decisions/0125-atomos-syscall.md) | REQ-CONFIG-424, REQ-CRYPTO-17, REQ-CRYPTO-18, REQ-CRYPTO-19, REQ-CRYPTO-20, REQ-NET-20, REQ-NET-21, REQ-NET-22, REQ-NET-23, REQ-NET-24, REQ-NET-25, REQ-NET-26, REQ-NET-546, REQ-NET-547 |
| [0039](../decisions/0039-linked-against-debian.md) | amended by [0045](../decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md), [0069](../decisions/0069-a-debian-package-for-debian-13.md), [0150](../decisions/0150-atomos-dbus.md), [0300](../decisions/0300-the-exit-from-debian.md), [0422](../decisions/0422-one-standard-for-binding-a-c-library.md); amended 2026-12-29 | in force | REQ-BOOT-23, REQ-BUILD-132, REQ-BUILD-133, REQ-BUILD-134, REQ-BUILD-135, REQ-BUILD-604, REQ-BUILD-605, REQ-CI-30, REQ-CI-528, REQ-DEP-6, REQ-DEP-37, REQ-DEP-50, REQ-DEP-56, REQ-DEP-57, REQ-DEP-58, REQ-DEP-59, REQ-DEP-60, REQ-DEP-61, REQ-DEP-62, REQ-DEP-93, REQ-DEP-158, REQ-DEP-168, REQ-DEP-197, REQ-IMAGE-24, REQ-IMAGE-26, REQ-OBSERVE-6, REQ-TESTIMAGE-11, REQ-TIME-270, REQ-VAULT-259 |
| [0040](../decisions/0040-openssl-everywhere.md) | amended by [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md), [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-28 | in force | REQ-BUILD-109, REQ-BUILD-110, REQ-BUILD-111, REQ-BUILD-112, REQ-BUILD-329, REQ-CRYPTO-15, REQ-CRYPTO-16, REQ-CRYPTO-17, REQ-CRYPTO-19, REQ-CRYPTO-21, REQ-CRYPTO-22, REQ-CRYPTO-23, REQ-CRYPTO-24, REQ-CRYPTO-25, REQ-CRYPTO-68, REQ-CRYPTO-112, REQ-CRYPTO-113, REQ-CRYPTO-114, REQ-CRYPTO-115, REQ-CRYPTO-123, REQ-DEP-63, REQ-DEP-158, REQ-DEP-159, REQ-DEP-169, REQ-DEP-174, REQ-IDENTITY-3, REQ-IDENTITY-4, REQ-IDENTITY-5, REQ-IDENTITY-7, REQ-NET-445, REQ-SIGN-49, REQ-SIGN-50, REQ-SIGN-54, REQ-SIGN-61, REQ-SIGN-83, REQ-SIGN-138, REQ-VAULT-22, REQ-VAULT-52 |
| [0041](../decisions/0041-libdbus.md) | amended by [0150](../decisions/0150-atomos-dbus.md), [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); amended 2026-12-26 | in force | R14.1, R14.2, REQ-BUS-8, REQ-BUS-9, REQ-BUS-10, REQ-BUS-11, REQ-BUS-94, REQ-BUS-95, REQ-BUS-96, REQ-BUS-98, REQ-BUS-152, REQ-DEP-64, REQ-DEP-65, REQ-DEP-66, REQ-DEP-164, REQ-VAULT-128, REQ-VAULT-129, REQ-VAULT-130, REQ-VAULT-131, REQ-VAULT-132, REQ-VAULT-133, REQ-VAULT-134, REQ-VAULT-136, REQ-VAULT-137 |
| [0042](../decisions/0042-the-warnings-catalogue.md) | amended by [0075](../decisions/0075-the-vulnerability-scan.md), [0162](../decisions/0162-one-software-advisory-step.md) | in force in part; superseded in part by [0154](../decisions/0154-one-taxonomy-of-findings.md) | REQ-CLI-42, REQ-CLI-43, REQ-CLI-44, REQ-CLI-100, REQ-CLI-114, REQ-CLI-161, REQ-CONFIG-72, REQ-CONFIG-73, REQ-CONFIG-74, REQ-CONFIG-75, REQ-CONFIG-76, REQ-CONFIG-173, REQ-CONFIG-325, REQ-DOCS-169, REQ-OBSERVE-379 |
| [0043](../decisions/0043-runtime-signing-keys.md) | - | withdrawn | REQ-DEP-67, REQ-DEP-68, REQ-DEP-69, REQ-SIGN-139, REQ-SIGN-140 |
| [0044](../decisions/0044-one-debian-trixie.md) | amended 2026-12-24 | superseded by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-36, REQ-BUILD-39, REQ-BUILD-136, REQ-BUILD-137, REQ-BUILD-138, REQ-BUILD-139, REQ-CONFIG-10, REQ-RELEASE-2, REQ-RELEASE-3, REQ-RELEASE-4 |
| [0045](../decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md) | amended 2026-12-26 | in force in part; superseded in part by [0069](../decisions/0069-a-debian-package-for-debian-13.md) | REQ-BUILD-98, REQ-BUILD-135, REQ-BUILD-140, REQ-BUILD-141, REQ-BUILD-142, REQ-BUILD-143, REQ-BUILD-144, REQ-BUILD-367, REQ-BUILD-565, REQ-BUILD-615, REQ-DEP-10, REQ-DEP-70, REQ-DEP-71, REQ-RELEASE-5, REQ-RELEASE-6, REQ-SIGN-34 |
| [0046](../decisions/0046-cyclonedx-only.md) | amended by [0075](../decisions/0075-the-vulnerability-scan.md), [0119](../decisions/0119-cyclonedx-held-to-its-schema-by-atomos-s-own-checker.md), [0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md); amended 2026-12-26 | in force | REQ-CONTAINER-105, REQ-DEP-52, REQ-DEP-53, REQ-DEP-72, REQ-DEP-73, REQ-DEP-74, REQ-DEP-75, REQ-DEP-76, REQ-DEP-77, REQ-FORMAT-213, REQ-IMAGE-188, REQ-RELEASE-71, REQ-SCAN-1, REQ-SIGN-27 |
| [0047](../decisions/0047-k3s-and-the-cluster-stack.md) | amended by [0122](../decisions/0122-the-journal-shipped-by-atomos-node.md), [0148](../decisions/0148-k3s-the-cluster-of-a-site.md); amended 2026-12-25 | in force in part; superseded in part by Q-366, Q-632 | REQ-CLUSTER-2, REQ-CLUSTER-3, REQ-CLUSTER-4, REQ-CLUSTER-5, REQ-CLUSTER-6, REQ-CLUSTER-7, REQ-CLUSTER-8, REQ-CLUSTER-59, REQ-CLUSTER-74, REQ-CLUSTER-89, REQ-CLUSTER-251, REQ-DEP-261, REQ-IDENTITY-161, REQ-MODULE-52, REQ-NET-27, REQ-NET-28, REQ-NET-29, REQ-NET-574, REQ-OBSERVE-19, REQ-OBSERVE-20, REQ-OBSERVE-154, REQ-SEC-281, REQ-SIGN-40, REQ-SIGN-41 |
| [0048](../decisions/0048-kanidm.md) | - | superseded by Q-346, Q-347 | REQ-BUILD-144, REQ-BUILD-437, REQ-CLUSTER-207, REQ-IDENTITY-8, REQ-IDENTITY-9, REQ-IDENTITY-10, REQ-IDENTITY-11, REQ-IDENTITY-12, REQ-IDENTITY-13, REQ-IDENTITY-180, REQ-IDENTITY-181, REQ-OBSERVE-248 |
| [0049](../decisions/0049-modules-as-webassembly-components.md) | - | superseded by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) | REQ-MODULE-19, REQ-MODULE-20, REQ-MODULE-21, REQ-MODULE-22 |
| [0050](../decisions/0050-owners-as-data.md) | amended by [0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md); amended 2026-12-23 | superseded by [0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) | REQ-BUILD-145, REQ-BUILD-146, REQ-BUILD-147, REQ-BUILD-148, REQ-BUILD-149, REQ-BUILD-150, REQ-BUILD-151, REQ-BUILD-152, REQ-BUILD-373, REQ-PERM-42 |
| [0051](../decisions/0051-every-step-has-a-time-limit.md) | amended by [0311](../decisions/0311-no-plugins-and-no-webassembly.md); amended 2026-12-27 | in force | REQ-BUILD-153, REQ-BUILD-154, REQ-BUILD-155, REQ-BUILD-156, REQ-BUILD-157, REQ-BUILD-158, REQ-BUILD-180, REQ-BUILD-370, REQ-BUILD-442, REQ-BUILD-443, REQ-CI-66, REQ-CI-397, REQ-CI-399, REQ-CI-785, REQ-MIGRATIONS-31, REQ-MIGRATIONS-74, REQ-MODULE-23, REQ-MODULE-24, REQ-MODULE-25, REQ-MODULE-26 |
| [0052](../decisions/0052-tempfile.md) | amended 2026-12-31 | in force | REQ-CI-552, REQ-CI-553, REQ-CI-567, REQ-DEP-11, REQ-DEP-78, REQ-FILE-5, REQ-TEST-14, REQ-TEST-15, REQ-TEST-16, REQ-TEST-17, REQ-TEST-18, REQ-TEST-19 |
| [0053](../decisions/0053-hex.md) | amended 2026-12-27 | in force | REQ-CI-55, REQ-DEP-79, REQ-DEP-80, REQ-DEP-81 |
| [0054](../decisions/0054-zfs-the-one-filesystem.md) | amended by [0061](../decisions/0061-the-system-on-partitions-of-its-own.md), [0063](../decisions/0063-one-machine-type.md), [0300](../decisions/0300-the-exit-from-debian.md), Q-660; amended 2026-12-30 | in force | REQ-BOOT-79, REQ-BOOT-124, REQ-BOOT-143, REQ-BOOT-155, REQ-BOOT-182, REQ-BOOT-205, REQ-BOOT-206, REQ-BUILD-34, REQ-BUILD-159, REQ-BUILD-160, REQ-BUILD-161, REQ-BUILD-162, REQ-BUILD-163, REQ-BUILD-164, REQ-BUILD-165, REQ-BUILD-166, REQ-BUILD-167, REQ-BUILD-322, REQ-CONFIG-726, REQ-INSTALL-134, REQ-MODULE-109, REQ-SIGN-33, REQ-SIGN-37, REQ-SIGN-187, REQ-STORAGE-1, REQ-STORAGE-8, REQ-STORAGE-9, REQ-STORAGE-10, REQ-STORAGE-11, REQ-STORAGE-12, REQ-STORAGE-13, REQ-STORAGE-14, REQ-STORAGE-15, REQ-STORAGE-16, REQ-STORAGE-17, REQ-STORAGE-18, REQ-STORAGE-19, REQ-STORAGE-20, REQ-STORAGE-21, REQ-STORAGE-22, REQ-STORAGE-23, REQ-STORAGE-24, REQ-STORAGE-25, REQ-STORAGE-26, REQ-STORAGE-27, REQ-STORAGE-28, REQ-STORAGE-29, REQ-STORAGE-30, REQ-STORAGE-31, REQ-STORAGE-32, REQ-STORAGE-33, REQ-STORAGE-34, REQ-STORAGE-35, REQ-STORAGE-36, REQ-STORAGE-37, REQ-STORAGE-38, REQ-STORAGE-39, REQ-STORAGE-40, REQ-STORAGE-41, REQ-STORAGE-42, REQ-STORAGE-43, REQ-STORAGE-44, REQ-STORAGE-45, REQ-STORAGE-46, REQ-STORAGE-56, REQ-STORAGE-84, REQ-STORAGE-86, REQ-STORAGE-96, REQ-STORAGE-106, REQ-STORAGE-123, REQ-STORAGE-205, REQ-STORAGE-210, REQ-VAULT-63, REQ-VAULT-64, REQ-VAULT-75, REQ-VAULT-103, REQ-VAULT-104, REQ-VAULT-105, REQ-VAULT-106, REQ-VAULT-107, REQ-VAULT-111, REQ-VAULT-113, REQ-ZFS-1, REQ-ZFS-2, REQ-ZFS-5, REQ-ZFS-6, REQ-ZFS-7, REQ-ZFS-10, REQ-ZFS-20, REQ-ZFS-21 |
| [0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) | amended by [0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md), Q-660; amended 2026-12-30 | superseded by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-36, REQ-BUILD-37, REQ-BUILD-41, REQ-BUILD-43, REQ-BUILD-70, REQ-BUILD-72, REQ-BUILD-81, REQ-BUILD-84, REQ-BUILD-123, REQ-BUILD-124, REQ-BUILD-128, REQ-BUILD-129, REQ-BUILD-130, REQ-BUILD-131, REQ-BUILD-137, REQ-BUILD-168, REQ-BUILD-169, REQ-BUILD-170, REQ-BUILD-171, REQ-BUILD-172, REQ-BUILD-173, REQ-BUILD-174, REQ-BUILD-363, REQ-BUILD-453, REQ-BUILD-455, REQ-BUILD-736, REQ-BUILD-787, REQ-DEP-31, REQ-DEP-59, REQ-DEP-82, REQ-IMAGE-208, REQ-MODULE-165, REQ-MODULE-166, REQ-MODULE-167, REQ-MODULE-173, REQ-PERM-41, REQ-SEC-43, REQ-SIGN-2, REQ-SIGN-28, REQ-SIGN-31 |
| [0056](../decisions/0056-the-build-sandbox-a-central-facility.md) | amended by [0300](../decisions/0300-the-exit-from-debian.md), [0371](../decisions/0371-the-image-store.md), [0402](../decisions/0402-atomos-s-own-intrusion-detection-engine-replaces-suricata.md), Q-660, Q-709; amended 2026-12-30 | in force | REQ-BUILD-70, REQ-BUILD-91, REQ-BUILD-92, REQ-BUILD-98, REQ-BUILD-161, REQ-BUILD-175, REQ-BUILD-176, REQ-BUILD-177, REQ-BUILD-178, REQ-BUILD-179, REQ-BUILD-180, REQ-BUILD-181, REQ-BUILD-182, REQ-BUILD-183, REQ-BUILD-184, REQ-BUILD-185, REQ-BUILD-241, REQ-BUILD-259, REQ-BUILD-307, REQ-BUILD-430, REQ-BUILD-459, REQ-BUILD-460, REQ-BUILD-461, REQ-BUILD-608, REQ-BUILD-615, REQ-BUILD-702, REQ-BUILD-703, REQ-BUILD-704, REQ-BUILD-705, REQ-BUILD-706, REQ-BUILD-720, REQ-BUILD-721, REQ-BUILD-722, REQ-BUILD-723, REQ-BUILD-724, REQ-BUILD-773, REQ-BUILD-780, REQ-BUILD-781, REQ-BUILD-785, REQ-CONTAINER-5, REQ-ENGINE-13, REQ-NET-592, REQ-PLANE-28, REQ-RESOURCE-5, REQ-SIGN-33, REQ-SIGN-35, REQ-SIGN-36 |
| [0057](../decisions/0057-the-administrators-trust-model.md) | amended by [0379](../decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md), Q-645; amended 2026-12-28 | in force | REQ-BACKUP-206, REQ-IDENTITY-14, REQ-IDENTITY-15, REQ-IDENTITY-16, REQ-IDENTITY-17, REQ-IDENTITY-18, REQ-IDENTITY-19, REQ-IDENTITY-104, REQ-IDENTITY-141, REQ-IDENTITY-254, REQ-IDENTITY-271, REQ-LOGIN-115, REQ-LOGIN-116, REQ-LOGIN-121, REQ-PERM-127, REQ-PERM-135, REQ-PERM-136, REQ-PERM-139, REQ-PERM-143, REQ-PERM-144, REQ-SIGN-88, REQ-SIGN-116, REQ-SIGN-117, REQ-SIGN-124, REQ-SIGN-178, REQ-UPDATE-53, REQ-VAULT-168, REQ-VAULT-170, REQ-VAULT-174, REQ-VAULT-175, REQ-VAULT-176, REQ-VAULT-183, REQ-VAULT-185, REQ-VAULT-193, REQ-VAULT-197, REQ-VAULT-200, REQ-VAULT-208, REQ-VAULT-209, REQ-VAULT-272, REQ-VAULT-323, REQ-VAULT-368 |
| [0058](../decisions/0058-the-backup-role.md) | amended by [0081](../decisions/0081-the-site-switch-by-majority.md), [0084](../decisions/0084-the-continuity-model.md), Q-464, Q-467, Q-468; amended 2026-12-30 | in force in part; superseded in part by Q-454 | REQ-BACKUP-10, REQ-BACKUP-11, REQ-BACKUP-12, REQ-BACKUP-13, REQ-BACKUP-14, REQ-BACKUP-15, REQ-BACKUP-16, REQ-BACKUP-17, REQ-BACKUP-18, REQ-BACKUP-19, REQ-BACKUP-20, REQ-BACKUP-21, REQ-BACKUP-22, REQ-BACKUP-23, REQ-BACKUP-24, REQ-BACKUP-25, REQ-BACKUP-26, REQ-BACKUP-27, REQ-BACKUP-28, REQ-BACKUP-29, REQ-BACKUP-30, REQ-BACKUP-31, REQ-BACKUP-32, REQ-BACKUP-33, REQ-BACKUP-34, REQ-BACKUP-35, REQ-BACKUP-53, REQ-BACKUP-54, REQ-BACKUP-55, REQ-BACKUP-56, REQ-BACKUP-58, REQ-BACKUP-59, REQ-BACKUP-60, REQ-BACKUP-61, REQ-BACKUP-67, REQ-CRYPTO-2, REQ-MODULE-120, REQ-STORAGE-47, REQ-STORAGE-108 |
| [0059](../decisions/0059-the-test-strategy.md) | amended by [0115](../decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md), [0200](../decisions/0200-the-ci-in-rust.md), [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md), [0414](../decisions/0414-one-system-for-testing-measuring-and-debugging.md), [0424](../decisions/0424-how-a-change-lands.md), [0427](../decisions/0427-quality-assurance-and-integration-as-one-whole.md), [0438](../decisions/0438-landing-until-1-0.md), Q-516; amended 2026-12-28 | in force | REQ-BUILD-415, REQ-BUILD-416, REQ-CI-8, REQ-CI-9, REQ-CI-10, REQ-CI-26, REQ-CI-265, REQ-CI-266, REQ-CI-328, REQ-CI-329, REQ-CI-330, REQ-CI-331, REQ-CI-332, REQ-CI-333, REQ-CI-334, REQ-CI-336, REQ-CI-337, REQ-CI-338, REQ-CI-339, REQ-CI-340, REQ-CI-415, REQ-CI-419, REQ-CI-429, REQ-CI-430, REQ-CI-431, REQ-CI-439, REQ-CI-440, REQ-CI-453, REQ-CI-484, REQ-CI-485, REQ-CI-499, REQ-CI-500, REQ-CI-587, REQ-CI-588, REQ-CI-652, REQ-CI-671, REQ-CI-681, REQ-CI-682, REQ-CI-792, REQ-CI-802, REQ-CI-803, REQ-CI-804, REQ-CI-6082, REQ-CI-6100, REQ-CI-6101, REQ-CI-6118, REQ-RELEASE-63, REQ-RESOURCE-17, REQ-TEST-20, REQ-TEST-21, REQ-TEST-22, REQ-TEST-23, REQ-TEST-24, REQ-TEST-25 |
| [0060](../decisions/0060-the-administrators-keys.md) | amended by [0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md), [0285](../decisions/0285-the-command-line-standard.md), [0316](../decisions/0316-a-person-s-credentials.md), [0349](../decisions/0349-the-project-ledger.md), [0379](../decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md), [0413](../decisions/0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md), [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md), [0452](../decisions/0452-the-administrator-s-seed-file.md); amended 2026-12-31 | in force in part; superseded in part by [0074](../decisions/0074-the-cryptography-crate.md), Q-410 | REQ-CRYPTO-25, REQ-IDENTITY-20, REQ-IDENTITY-21, REQ-IDENTITY-22, REQ-IDENTITY-23, REQ-IDENTITY-24, REQ-IDENTITY-25, REQ-IDENTITY-26, REQ-IDENTITY-251, REQ-IDENTITY-336, REQ-LOGIN-25, REQ-LOGIN-26, REQ-PERM-132, REQ-SECRETS-95, REQ-SIGN-123, REQ-SIGN-125, REQ-VAULT-168, REQ-VAULT-171, REQ-VAULT-173, REQ-VAULT-174, REQ-VAULT-175, REQ-VAULT-176, REQ-VAULT-177, REQ-VAULT-178, REQ-VAULT-179, REQ-VAULT-181, REQ-VAULT-182, REQ-VAULT-193, REQ-VAULT-194, REQ-VAULT-195, REQ-VAULT-196, REQ-VAULT-197, REQ-VAULT-199, REQ-VAULT-200, REQ-VAULT-201, REQ-VAULT-202, REQ-VAULT-203, REQ-VAULT-209, REQ-VAULT-210, REQ-VAULT-211, REQ-VAULT-212, REQ-VAULT-213, REQ-VAULT-214, REQ-VAULT-216, REQ-VAULT-217, REQ-VAULT-272 |
| [0061](../decisions/0061-the-system-on-partitions-of-its-own.md) | amended by [0063](../decisions/0063-one-machine-type.md), [0102](../decisions/0102-the-image-s-own-command-line.md), Q-404; amended 2026-12-30 | in force | REQ-BOOT-4, REQ-BOOT-5, REQ-BOOT-12, REQ-BOOT-25, REQ-BOOT-41, REQ-BOOT-42, REQ-BOOT-44, REQ-BOOT-45, REQ-BOOT-46, REQ-BOOT-47, REQ-BOOT-48, REQ-BOOT-49, REQ-BOOT-50, REQ-BOOT-51, REQ-BOOT-52, REQ-BOOT-54, REQ-BOOT-55, REQ-BOOT-56, REQ-BOOT-67, REQ-BOOT-69, REQ-BOOT-70, REQ-BOOT-71, REQ-BOOT-80, REQ-BOOT-87, REQ-BOOT-88, REQ-BOOT-156, REQ-BOOT-158, REQ-BOOT-207, REQ-IMAGE-4, REQ-IMAGE-36, REQ-IMAGE-37, REQ-IMAGE-38, REQ-IMAGE-39, REQ-IMAGE-40, REQ-IMAGE-41, REQ-IMAGE-42, REQ-IMAGE-43, REQ-IMAGE-44, REQ-IMAGE-45, REQ-IMAGE-46, REQ-IMAGE-47, REQ-IMAGE-48, REQ-IMAGE-230, REQ-INSTALL-4, REQ-INSTALL-67, REQ-INSTALL-133, REQ-INSTALL-134, REQ-INSTALL-136, REQ-INSTALL-150, REQ-SIGN-49, REQ-SIGN-55, REQ-SIGN-65, REQ-UPDATE-12, REQ-UPDATE-35, REQ-UPDATE-53, REQ-UPDATE-55, REQ-UPDATE-242, REQ-UPDATE-245, REQ-UPDATE-246 |
| [0062](../decisions/0062-an-ovmf-variable-store-of-our-own.md) | amended by [0063](../decisions/0063-one-machine-type.md); amended 2026-12-24 | in force | REQ-BOOT-254, REQ-SIGN-72, REQ-SIGN-73, REQ-SIGN-74, REQ-TEST-26, REQ-TEST-27, REQ-TEST-28, REQ-TEST-29, REQ-TEST-30, REQ-TEST-31, REQ-TEST-32, REQ-TEST-297 |
| [0063](../decisions/0063-one-machine-type.md) | amended by [0079](../decisions/0079-a-guest-s-vault-key-in-two-halves.md), [0080](../decisions/0080-physical-access-and-the-pin.md), [0102](../decisions/0102-the-image-s-own-command-line.md), [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md); amended 2026-12-30 | in force | REQ-BOOT-2, REQ-BOOT-3, REQ-BOOT-5, REQ-BOOT-19, REQ-BOOT-129, REQ-BUILD-578, REQ-CONFIG-457, REQ-CONFIG-459, REQ-IMAGE-9, REQ-IMAGE-38, REQ-INSTALL-26, REQ-INSTALL-58, REQ-INSTALL-59, REQ-INSTALL-122, REQ-SIGN-47, REQ-SIGN-67, REQ-SIGN-72, REQ-SIGN-73, REQ-SIGN-74, REQ-TEST-6, REQ-TEST-26, REQ-TEST-27, REQ-TEST-28, REQ-TEST-29, REQ-TEST-30, REQ-TEST-31, REQ-TEST-32, REQ-TEST-297, REQ-VAULT-86, REQ-VM-1, REQ-VM-2, REQ-VM-3 |
| [0064](../decisions/0064-the-package-free-image.md) | amended 2026-12-25 | superseded by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-27, REQ-BUILD-28, REQ-BUILD-29, REQ-BUILD-186, REQ-BUILD-187, REQ-BUILD-188, REQ-BUILD-189, REQ-BUILD-190, REQ-BUILD-191, REQ-BUILD-192, REQ-BUILD-193, REQ-BUILD-194, REQ-BUILD-538, REQ-IMAGE-49, REQ-IMAGE-190, REQ-IMAGE-209, REQ-IMAGE-211, REQ-IMAGE-213, REQ-SEC-48, REQ-SEC-49 |
| [0065](../decisions/0065-the-signed-pcr-policy.md) | amended by [0080](../decisions/0080-physical-access-and-the-pin.md), [0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md); amended 2026-12-30 | in force | REQ-BOOT-72, REQ-BOOT-89, REQ-BOOT-93, REQ-BOOT-95, REQ-BOOT-96, REQ-BOOT-100, REQ-BOOT-117, REQ-BOOT-118, REQ-BOOT-119, REQ-BOOT-120, REQ-BOOT-121, REQ-BOOT-122, REQ-BOOT-123, REQ-BOOT-262, REQ-BOOT-263, REQ-BOOT-265, REQ-BOOT-267, REQ-IMAGE-349, REQ-LOGIN-102, REQ-SIGN-76, REQ-SIGN-77, REQ-SIGN-78, REQ-SIGN-79, REQ-SIGN-80, REQ-SIGN-81, REQ-SIGN-82, REQ-SIGN-83, REQ-SIGN-85, REQ-SIGN-87, REQ-SIGN-144, REQ-TESTIMAGE-1, REQ-TPM-1, REQ-TPM-2, REQ-TPM-3, REQ-TPM-4, REQ-TPM-6, REQ-TPM-8, REQ-TPM-10, REQ-TPM-13, REQ-TPM-15, REQ-TPM-16, REQ-VAULT-92, REQ-VAULT-97, REQ-VAULT-106, REQ-VAULT-115, REQ-VAULT-116, REQ-VAULT-117, REQ-VAULT-118, REQ-VAULT-121, REQ-VAULT-122, REQ-VAULT-123, REQ-VAULT-124, REQ-VAULT-301, REQ-VAULT-304 |
| [0066](../decisions/0066-post-quantum-key-exchange.md) | amended by [0291](../decisions/0291-one-device-identity-admitted-once-proven-at-every-contact.md), Q-632; amended 2027-01-01 | in force in part; superseded in part by [0074](../decisions/0074-the-cryptography-crate.md) | REQ-CRYPTO-23, REQ-CRYPTO-26, REQ-CRYPTO-27, REQ-CRYPTO-28, REQ-CRYPTO-29, REQ-CRYPTO-30, REQ-CRYPTO-31, REQ-CRYPTO-32, REQ-CRYPTO-33, REQ-CRYPTO-34, REQ-CRYPTO-35, REQ-CRYPTO-36, REQ-CRYPTO-37, REQ-CRYPTO-109, REQ-CRYPTO-110, REQ-CRYPTO-132, REQ-CRYPTO-193, REQ-CRYPTO-216, REQ-CRYPTO-223, REQ-NET-30, REQ-NET-546, REQ-SCAN-15, REQ-SEC-244, REQ-SEC-248, REQ-SIGN-60, REQ-SIGN-84, REQ-SIGN-94, REQ-TIME-1, REQ-TIME-58, REQ-TIME-234 |
| [0067](../decisions/0067-atomos-writes-its-own-updates.md) | amended by [0152](../decisions/0152-layer-isolation.md), [0283](../decisions/0283-atomos-setup-gives-back-its-boot-counting-try.md), [0327](../decisions/0327-who-acts-on-the-service-manager.md), [0379](../decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md), [0449](../decisions/0449-the-update-path-machines-fetch-and-the-device-judges.md), Q-410, Q-585; amended 2026-12-31 | in force in part; superseded in part by [0098](../decisions/0098-versions-pushed-without-a-management-server.md) | REQ-BOOT-50, REQ-BOOT-51, REQ-BOOT-64, REQ-BOOT-66, REQ-BOOT-81, REQ-BOOT-112, REQ-BOOT-113, REQ-BOOT-181, REQ-BOOT-187, REQ-BOOT-216, REQ-BOOT-217, REQ-BOOT-218, REQ-BOOT-257, REQ-BOOT-258, REQ-BOOT-268, REQ-BOOT-269, REQ-FILE-4, REQ-IMAGE-42, REQ-SIGN-89, REQ-SIGN-90, REQ-SIGN-91, REQ-SIGN-92, REQ-SIGN-96, REQ-SIGN-97, REQ-SIGN-98, REQ-SIGN-99, REQ-SIGN-100, REQ-SIGN-101, REQ-SIGN-102, REQ-SIGN-105, REQ-SIGN-163, REQ-SIGN-164, REQ-SIGN-215, REQ-SIGN-219, REQ-UPDATE-1, REQ-UPDATE-4, REQ-UPDATE-6, REQ-UPDATE-7, REQ-UPDATE-8, REQ-UPDATE-9, REQ-UPDATE-10, REQ-UPDATE-12, REQ-UPDATE-13, REQ-UPDATE-14, REQ-UPDATE-15, REQ-UPDATE-17, REQ-UPDATE-18, REQ-UPDATE-19, REQ-UPDATE-20, REQ-UPDATE-22, REQ-UPDATE-26, REQ-UPDATE-27, REQ-UPDATE-28, REQ-UPDATE-29, REQ-UPDATE-30, REQ-UPDATE-31, REQ-UPDATE-32, REQ-UPDATE-33, REQ-UPDATE-34, REQ-UPDATE-35, REQ-UPDATE-36, REQ-UPDATE-37, REQ-UPDATE-38, REQ-UPDATE-39, REQ-UPDATE-40, REQ-UPDATE-41, REQ-UPDATE-42, REQ-UPDATE-43, REQ-UPDATE-45, REQ-UPDATE-46, REQ-UPDATE-50, REQ-UPDATE-51, REQ-UPDATE-55, REQ-UPDATE-61, REQ-UPDATE-62, REQ-UPDATE-63, REQ-UPDATE-64, REQ-UPDATE-77, REQ-UPDATE-116, REQ-UPDATE-117, REQ-UPDATE-118, REQ-UPDATE-142, REQ-UPDATE-184, REQ-UPDATE-189, REQ-UPDATE-202, REQ-UPDATE-203, REQ-UPDATE-204, REQ-UPDATE-205, REQ-UPDATE-206, REQ-UPDATE-207, REQ-UPDATE-218, REQ-UPDATE-220, REQ-UPDATE-221, REQ-UPDATE-222, REQ-UPDATE-236, REQ-UPDATE-241, REQ-VAULT-85 |
| [0068](../decisions/0068-every-program-names-its-commit.md) | amended by [0409](../decisions/0409-what-a-window-can-do-a-command-can-do.md), Q-328; amended 2026-12-28 | in force | R23.12, REQ-BOOT-146, REQ-BUILD-5, REQ-BUILD-195, REQ-BUILD-196, REQ-BUILD-197, REQ-BUILD-198, REQ-BUILD-199, REQ-BUILD-200, REQ-BUILD-201, REQ-BUILD-202, REQ-BUILD-203, REQ-BUILD-204, REQ-BUILD-205, REQ-BUILD-206, REQ-BUILD-207, REQ-BUILD-208, REQ-BUILD-564, REQ-BUILD-617, REQ-BUILD-707, REQ-CI-23, REQ-CI-683, REQ-CLI-45, REQ-CLI-46, REQ-CLI-146, REQ-CLI-184, REQ-DEP-231, REQ-IMAGE-191, REQ-OBSERVE-7, REQ-OPS-17, REQ-PERIPHERAL-19, REQ-RELEASE-7, REQ-RELEASE-13, REQ-RELEASE-62, REQ-RELEASE-73, REQ-RELEASE-74, REQ-RELEASE-75, REQ-RELEASE-93, REQ-RELEASE-96, REQ-RELEASE-97, REQ-SIMULATION-2, REQ-TIME-254 |
| [0069](../decisions/0069-a-debian-package-for-debian-13.md) | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-28 | in force | REQ-BUILD-98, REQ-BUILD-135, REQ-BUILD-140, REQ-BUILD-141, REQ-BUILD-142, REQ-BUILD-143, REQ-BUILD-209, REQ-BUILD-210, REQ-BUILD-367, REQ-BUILD-523, REQ-BUILD-565, REQ-BUILD-615, REQ-CI-591, REQ-CI-684, REQ-CI-685, REQ-CI-784, REQ-DEP-57, REQ-DEP-62, REQ-DEP-83, REQ-DEP-84, REQ-DEP-85, REQ-DOCS-13, REQ-DOCS-18, REQ-RELEASE-6, REQ-RELEASE-8, REQ-RELEASE-9, REQ-RELEASE-10, REQ-RELEASE-11, REQ-RELEASE-12, REQ-RELEASE-13, REQ-RELEASE-14, REQ-RELEASE-15, REQ-RELEASE-43, REQ-RELEASE-65, REQ-RELEASE-66, REQ-RELEASE-67, REQ-RELEASE-72, REQ-SIGN-34, REQ-SIGN-131 |
| [0070](../decisions/0070-the-manual-built-by-mdbook-as-a-library.md) | amended by [0087](../decisions/0087-the-documentation-explains-the-principles.md), [0200](../decisions/0200-the-ci-in-rust.md), [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); amended 2026-12-28 | in force | REQ-CI-530, REQ-CLI-48, REQ-DEP-206, REQ-DEP-235, REQ-DOCS-3, REQ-DOCS-4, REQ-DOCS-5, REQ-DOCS-6, REQ-DOCS-7, REQ-DOCS-8, REQ-DOCS-9, REQ-DOCS-10, REQ-DOCS-11, REQ-DOCS-12, REQ-DOCS-13, REQ-DOCS-14, REQ-DOCS-15, REQ-DOCS-16, REQ-DOCS-47, REQ-DOCS-49, REQ-DOCS-91, REQ-DOCS-93, REQ-DOCS-117, REQ-DOCS-121, REQ-DOCS-206, REQ-DOCS-270 |
| [0071](../decisions/0071-the-command-reference-from-the-grammar.md) | amended by [0285](../decisions/0285-the-command-line-standard.md); amended 2026-12-28 | in force | REQ-ARG-1, REQ-ARG-2, REQ-ARG-3, REQ-ARG-4, REQ-ARG-5, REQ-ARG-6, REQ-ARG-7, REQ-ARG-8, REQ-ARG-9, REQ-ARG-10, REQ-ARG-11, REQ-ARG-15, REQ-ARG-16, REQ-ARG-17, REQ-CLI-47, REQ-CLI-48, REQ-CLI-49, REQ-CLI-50, REQ-CLI-57, REQ-CLI-58, REQ-CLI-137, REQ-CLI-138, REQ-CLI-140, REQ-CLI-181, REQ-CLI-184, REQ-CONFIG-510, REQ-DOCS-13, REQ-DOCS-17, REQ-DOCS-18, REQ-DOCS-19, REQ-DOCS-20, REQ-DOCS-49, REQ-DOCS-181, REQ-DOCS-186, REQ-DOCS-234 |
| [0072](../decisions/0072-snapbox-for-the-manuals-transcripts.md) | amended by [0087](../decisions/0087-the-documentation-explains-the-principles.md), Q-516, Q-586; amended 2026-12-24 | in force | REQ-DEP-182, REQ-DEP-256, REQ-DOCS-21, REQ-DOCS-22, REQ-DOCS-23, REQ-DOCS-62, REQ-DOCS-98, REQ-DOCS-99, REQ-DOCS-190, REQ-DOCS-267, REQ-TEST-33, REQ-TEST-34, REQ-TEST-35, REQ-TEST-36, REQ-TEST-37, REQ-TEST-38, REQ-TEST-39, REQ-TEST-40 |
| [0073](../decisions/0073-vale-for-the-manuals-prose.md) | amended 2026-12-22 | in force | REQ-CI-27, REQ-CI-371, REQ-CI-379, REQ-CI-568, REQ-CI-569, REQ-DOCS-24, REQ-DOCS-25, REQ-DOCS-50, REQ-DOCS-78 |
| [0074](../decisions/0074-the-cryptography-crate.md) | amended by [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md), [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md), [0280](../decisions/0280-atomos-identity-written-new-from-the-standards.md), [0291](../decisions/0291-one-device-identity-admitted-once-proven-at-every-contact.md), [0336](../decisions/0336-one-reader-of-http-heads.md), [0368](../decisions/0368-one-cms-atomos-cryptography-cms.md); amended 2026-12-30 | in force | REQ-CI-39, REQ-CRYPTO-3, REQ-CRYPTO-4, REQ-CRYPTO-16, REQ-CRYPTO-26, REQ-CRYPTO-27, REQ-CRYPTO-38, REQ-CRYPTO-39, REQ-CRYPTO-40, REQ-CRYPTO-41, REQ-CRYPTO-42, REQ-CRYPTO-43, REQ-CRYPTO-44, REQ-CRYPTO-45, REQ-CRYPTO-68, REQ-CRYPTO-69, REQ-CRYPTO-114, REQ-CRYPTO-119, REQ-CRYPTO-125, REQ-CRYPTO-126, REQ-CRYPTO-130, REQ-CRYPTO-131, REQ-CRYPTO-132, REQ-CRYPTO-196, REQ-CRYPTO-217, REQ-CRYPTO-218, REQ-CRYPTO-224, REQ-CRYPTO-262, REQ-CRYPTO-274, REQ-CRYPTO-278, REQ-CRYPTO-281, REQ-CRYPTO-290, REQ-LOGIN-51, REQ-SIGN-60, REQ-SIGN-84, REQ-SIGN-93, REQ-SIGN-222, REQ-SIGN-223, REQ-TPM-11, REQ-TPM-17, REQ-VAULT-19, REQ-VAULT-42, REQ-VAULT-242, REQ-VAULT-247 |
| [0075](../decisions/0075-the-vulnerability-scan.md) | amended by [0147](../decisions/0147-a-feed-is-current-by-its-content.md), [0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md), [0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md), [0416](../decisions/0416-no-firmware-updates-before-1-0.md); amended 2026-12-28 | absorbed by [0162](../decisions/0162-one-software-advisory-step.md) | REQ-BUILD-78, REQ-SCAN-2, REQ-SCAN-3, REQ-SCAN-4, REQ-SCAN-5, REQ-SCAN-6, REQ-SCAN-7, REQ-SCAN-8, REQ-SCAN-9, REQ-SCAN-10, REQ-SCAN-11, REQ-SCAN-12, REQ-SCAN-13, REQ-SCAN-14, REQ-SCAN-15, REQ-SCAN-16, REQ-SCAN-17, REQ-SCAN-18, REQ-SCAN-19, REQ-SCAN-20, REQ-SCAN-21, REQ-SCAN-22, REQ-SCAN-23, REQ-SCAN-52, REQ-SCAN-54, REQ-SCAN-73 |
| [0076](../decisions/0076-lease-names-read-from-kea-s-leases.md) | amended by [0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md); amended 2026-12-25 | in force | REQ-NET-31, REQ-NET-32, REQ-NET-33, REQ-NET-34, REQ-NET-35, REQ-NET-36, REQ-NET-37, REQ-NET-38, REQ-NET-39, REQ-NET-40, REQ-NET-41, REQ-NET-42, REQ-NET-43, REQ-NET-44, REQ-NET-45, REQ-NET-46, REQ-NET-47, REQ-NET-48, REQ-NET-550, REQ-NET-551, REQ-NET-556, REQ-SEC-50, REQ-SEC-51, REQ-SEC-52, REQ-SEC-53, REQ-SEC-54, REQ-TIME-112, REQ-TIME-126 |
| [0077](../decisions/0077-oracles-from-pinned-debian-packages.md) | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-27 | in force | REQ-CI-555, REQ-CI-570, REQ-CI-762, REQ-CI-6084, REQ-CI-6210, REQ-TEST-41, REQ-TEST-42, REQ-TEST-43, REQ-TEST-44, REQ-TEST-45, REQ-TEST-223, REQ-TEST-475 |
| [0078](../decisions/0078-the-tpm-anchored-minimum-version.md) | amended by [0094](../decisions/0094-one-state-model.md), [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md), [0379](../decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md); amended 2026-12-29 | in force in part; superseded in part by Q-343, Q-345 | REQ-BOOT-67, REQ-BOOT-68, REQ-BOOT-71, REQ-BOOT-189, REQ-BOOT-191, REQ-FIREWALL-18, REQ-FIREWALL-143, REQ-INSTALL-75, REQ-INSTALL-170, REQ-MIGRATIONS-69, REQ-MIGRATIONS-73, REQ-NET-642, REQ-SIGN-106, REQ-SIGN-107, REQ-SIGN-108, REQ-SIGN-109, REQ-SIGN-110, REQ-SIGN-111, REQ-SIGN-112, REQ-SIGN-113, REQ-SIGN-114, REQ-SIGN-115, REQ-SIGN-163, REQ-SIGN-165, REQ-SIGN-190, REQ-SIGN-227, REQ-TEST-563, REQ-TPM-23, REQ-UPDATE-8, REQ-UPDATE-20, REQ-UPDATE-21, REQ-UPDATE-22, REQ-UPDATE-23, REQ-UPDATE-24, REQ-UPDATE-25, REQ-UPDATE-53, REQ-UPDATE-54, REQ-UPDATE-55, REQ-UPDATE-56, REQ-UPDATE-57, REQ-UPDATE-58, REQ-UPDATE-59, REQ-UPDATE-60, REQ-UPDATE-61, REQ-UPDATE-66, REQ-UPDATE-67, REQ-UPDATE-68, REQ-UPDATE-69, REQ-UPDATE-70, REQ-UPDATE-71, REQ-UPDATE-72, REQ-UPDATE-73, REQ-UPDATE-74, REQ-UPDATE-75, REQ-UPDATE-76, REQ-UPDATE-77, REQ-UPDATE-78, REQ-UPDATE-79, REQ-UPDATE-80, REQ-UPDATE-81, REQ-UPDATE-82, REQ-UPDATE-83, REQ-UPDATE-84, REQ-UPDATE-85, REQ-UPDATE-88, REQ-UPDATE-89, REQ-UPDATE-189, REQ-UPDATE-190, REQ-UPDATE-197, REQ-UPDATE-205, REQ-UPDATE-213, REQ-UPDATE-230, REQ-UPDATE-247, REQ-UPDATE-250, REQ-VAULT-122 |
| [0079](../decisions/0079-a-guest-s-vault-key-in-two-halves.md) | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended 2026-12-29 | superseded by [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md) | REQ-CLUSTER-9, REQ-CLUSTER-10, REQ-CLUSTER-11, REQ-CLUSTER-12, REQ-VAULT-101, REQ-VAULT-102, REQ-VM-4, REQ-VM-5, REQ-VM-6, REQ-VM-7 |
| [0080](../decisions/0080-physical-access-and-the-pin.md) | amended by Q-585; amended 2026-12-30 | in force | REQ-BOOT-129, REQ-CONFIG-77, REQ-CONFIG-78, REQ-CONFIG-79, REQ-CONFIG-80, REQ-CONFIG-81, REQ-CONFIG-637, REQ-LOGIN-136, REQ-MIGRATIONS-69, REQ-POWER-2, REQ-UPDATE-50, REQ-UPDATE-51, REQ-VAULT-92, REQ-VAULT-93, REQ-VAULT-94, REQ-VAULT-96, REQ-VAULT-357, REQ-VM-6 |
| [0081](../decisions/0081-the-site-switch-by-majority.md) | amended by [0376](../decisions/0376-high-availability-in-the-application-one-replication-path-per-data-class.md), [0420](../decisions/0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md), Q-610; amended 2026-12-31 | in force | REQ-BACKUP-33, REQ-BACKUP-36, REQ-BACKUP-37, REQ-BACKUP-38, REQ-CLUSTER-13, REQ-CLUSTER-14, REQ-CLUSTER-15, REQ-CLUSTER-126, REQ-CLUSTER-322, REQ-VAULT-209 |
| [0082](../decisions/0082-no-compatibility-before-1-0.md) | amended by [0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md), Q-535; amended 2026-12-27 | in force | REQ-CI-737, REQ-CLI-201, REQ-CLI-240, REQ-CONFIG-12, REQ-CONFIG-14, REQ-CONFIG-82, REQ-CONFIG-83, REQ-CONFIG-84, REQ-CONFIG-351, REQ-CONFIG-606, REQ-CONFIG-726, REQ-CRYPTO-150, REQ-CRYPTO-164, REQ-FORMAT-224, REQ-IDENTITY-143, REQ-IDENTITY-309, REQ-PERM-271, REQ-SERVICES-12, REQ-SIGN-88, REQ-SIGN-116, REQ-SIGN-123, REQ-SIGN-124, REQ-SIGN-125, REQ-SIGN-143, REQ-TESTIMAGE-10, REQ-UPDATE-214, REQ-VAULT-36, REQ-VAULT-168, REQ-VAULT-174, REQ-VAULT-175, REQ-VAULT-176, REQ-VAULT-178, REQ-VAULT-179, REQ-VAULT-182, REQ-VAULT-193, REQ-VAULT-200, REQ-VAULT-208, REQ-VAULT-209, REQ-VAULT-247, REQ-VAULT-272 |
| [0083](../decisions/0083-the-incident-assistant.md) | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md), Q-564; amended 2026-12-31 | in force | REQ-BACKUP-82, REQ-BACKUP-85, REQ-CLI-125, REQ-CLI-127, REQ-CLI-128, REQ-CLI-129, REQ-CLI-130, REQ-CONFIG-409, REQ-FIREWALL-172, REQ-FIREWALL-173, REQ-FLEET-1, REQ-FLEET-2, REQ-FLEET-3, REQ-FLEET-4, REQ-FLEET-5, REQ-FLEET-6, REQ-FLEET-7, REQ-FLEET-8, REQ-FLEET-9, REQ-FLEET-10, REQ-FLEET-11, REQ-FLEET-12, REQ-IDENTITY-150, REQ-IDENTITY-153, REQ-OBSERVE-21, REQ-OBSERVE-22, REQ-OBSERVE-207, REQ-OBSERVE-208, REQ-OBSERVE-209, REQ-OBSERVE-210, REQ-OBSERVE-211, REQ-OBSERVE-212, REQ-OBSERVE-217, REQ-STORAGE-127, REQ-VAULT-154, REQ-VAULT-189 |
| [0084](../decisions/0084-the-continuity-model.md) | amended by [0127](../decisions/0127-volumes-replicated-by-atomos.md), [0154](../decisions/0154-one-taxonomy-of-findings.md), [0420](../decisions/0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md); amended 2026-12-30 | in force | REQ-BACKUP-31, REQ-BACKUP-39, REQ-BACKUP-150, REQ-CLUSTER-16, REQ-CLUSTER-17, REQ-CLUSTER-18, REQ-CLUSTER-19, REQ-CLUSTER-20, REQ-CLUSTER-21, REQ-CLUSTER-120, REQ-CLUSTER-144, REQ-CLUSTER-145, REQ-CLUSTER-166, REQ-CLUSTER-194, REQ-CLUSTER-226, REQ-CLUSTER-273, REQ-CONFIG-85, REQ-CONFIG-86, REQ-CONFIG-87, REQ-CONFIG-88, REQ-CONFIG-89, REQ-CONFIG-90, REQ-CONFIG-91, REQ-CONFIG-92, REQ-CONFIG-93, REQ-CONFIG-416, REQ-CONFIG-428, REQ-CONFIG-429, REQ-DOCS-73, REQ-MIGRATIONS-64, REQ-TEST-382 |
| [0085](../decisions/0085-atomos-as-a-switch.md) | amended by [0284](../decisions/0284-mdns-and-ssdp-reflected-one-way.md), [0433](../decisions/0433-the-wired-802-1x-authenticator-is-atomos-s-own.md), Q-484, Q-487, Q-570; amended 2026-12-28 | in force | REQ-FIREWALL-150, REQ-FIREWALL-151, REQ-IDENTITY-27, REQ-IDENTITY-28, REQ-IDENTITY-29, REQ-IDENTITY-260, REQ-NET-11, REQ-NET-49, REQ-NET-50, REQ-NET-51, REQ-NET-52, REQ-NET-53, REQ-NET-54, REQ-NET-55, REQ-NET-56, REQ-NET-57, REQ-NET-58, REQ-NET-59, REQ-NET-60, REQ-NET-61, REQ-NET-62, REQ-NET-269, REQ-NET-273, REQ-NET-479, REQ-NET-514, REQ-NET-590, REQ-NET-591, REQ-NET-593, REQ-NET-596, REQ-NET-598, REQ-NET-601, REQ-NET-620, REQ-NET-718, REQ-NET-809 |
| [0086](../decisions/0086-xdp-and-the-dhcp-limit.md) | amended 2027-01-01 | in force | REQ-FIREWALL-87, REQ-FIREWALL-98, REQ-FIREWALL-124, REQ-FIREWALL-125, REQ-FIREWALL-126, REQ-FIREWALL-127, REQ-FIREWALL-128, REQ-FIREWALL-129, REQ-FIREWALL-130, REQ-FIREWALL-131, REQ-FIREWALL-132, REQ-FIREWALL-133, REQ-FIREWALL-134, REQ-FIREWALL-135, REQ-FIREWALL-136, REQ-FIREWALL-137, REQ-FIREWALL-138, REQ-FIREWALL-139, REQ-FIREWALL-140, REQ-FIREWALL-141, REQ-FIREWALL-142, REQ-FIREWALL-143, REQ-FIREWALL-144, REQ-FIREWALL-145, REQ-FIREWALL-146, REQ-FIREWALL-147, REQ-FIREWALL-148, REQ-FIREWALL-149, REQ-FIREWALL-150, REQ-FIREWALL-152, REQ-FIREWALL-196, REQ-FIREWALL-197, REQ-FIREWALL-198, REQ-FIREWALL-214, REQ-FIREWALL-219, REQ-FIREWALL-220, REQ-FIREWALL-221, REQ-FIREWALL-222, REQ-NET-48, REQ-NET-63, REQ-NET-64, REQ-NET-65, REQ-NET-66, REQ-NET-694, REQ-NET-764, REQ-SEC-23, REQ-SYSCALL-105, REQ-TEST-869, REQ-UPDATE-247 |
| [0087](../decisions/0087-the-documentation-explains-the-principles.md) | amended by [0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md), Q-502; amended 2026-12-30 | in force | REQ-DOCS-26, REQ-DOCS-27, REQ-DOCS-28, REQ-DOCS-29, REQ-DOCS-30, REQ-DOCS-31, REQ-DOCS-51, REQ-DOCS-87, REQ-DOCS-88, REQ-DOCS-94, REQ-DOCS-97, REQ-DOCS-98, REQ-DOCS-99, REQ-DOCS-124, REQ-DOCS-125, REQ-DOCS-128, REQ-DOCS-241, REQ-DOCS-269, REQ-DOCS-271, REQ-TEST-36 |
| [0088](../decisions/0088-the-norms-atomos-follows.md) | amended 2026-12-20 | in force | REQ-CI-6253, REQ-COMPLIANCE-1, REQ-COMPLIANCE-5, REQ-COMPLIANCE-6, REQ-COMPLIANCE-9, REQ-COMPLIANCE-11, REQ-COMPLIANCE-12, REQ-DOCS-32, REQ-DOCS-33, REQ-DOCS-34, REQ-DOCS-257, REQ-SEC-55, REQ-SEC-220 |
| [0089](../decisions/0089-dns-threat-feeds.md) | amended by [0160](../decisions/0160-three-retention-classes.md), [0428](../decisions/0428-a-program-s-data-fetched-by-the-router-and-compiled-on-the-machine.md); amended 2026-12-28 | in force | REQ-DOCS-250, REQ-FIREWALL-121, REQ-NET-67, REQ-NET-68, REQ-NET-69, REQ-NET-70, REQ-NET-71, REQ-NET-72, REQ-NET-73, REQ-NET-74, REQ-NET-75, REQ-NET-76, REQ-NET-77, REQ-NET-78, REQ-NET-79, REQ-NET-80, REQ-NET-81, REQ-NET-82, REQ-NET-83, REQ-NET-84, REQ-NET-85, REQ-NET-86, REQ-NET-87, REQ-NET-88, REQ-NET-89, REQ-NET-90, REQ-NET-91, REQ-NET-92, REQ-NET-93, REQ-NET-94, REQ-NET-95, REQ-NET-96, REQ-NET-604, REQ-OBSERVE-60, REQ-SCAN-84, REQ-SCAN-85, REQ-SCAN-88, REQ-SCAN-96, REQ-SCAN-97, REQ-SCAN-98, REQ-TESTIMAGE-4, REQ-UNBOUND-5, REQ-UNBOUND-6 |
| [0090](../decisions/0090-socket2-for-a-socket-bound-to-its-device.md) | - | superseded by [0125](../decisions/0125-atomos-syscall.md) | REQ-TEST-46, REQ-TEST-47 |
| [0091](../decisions/0091-the-cache-kept-by-reachability.md) | amended 2026-12-24 | in force | REQ-BUILD-12, REQ-BUILD-211, REQ-BUILD-212, REQ-BUILD-213, REQ-BUILD-214, REQ-BUILD-215, REQ-BUILD-216, REQ-BUILD-217, REQ-BUILD-218, REQ-BUILD-219, REQ-BUILD-220, REQ-BUILD-221, REQ-BUILD-222, REQ-BUILD-223, REQ-BUILD-224, REQ-BUILD-225, REQ-BUILD-226, REQ-BUILD-227, REQ-BUILD-228, REQ-BUILD-229, REQ-BUILD-230, REQ-BUILD-231, REQ-BUILD-232, REQ-BUILD-233, REQ-BUILD-234, REQ-BUILD-235, REQ-BUILD-236, REQ-BUILD-237, REQ-BUILD-238, REQ-BUILD-239, REQ-BUILD-240, REQ-BUILD-241, REQ-BUILD-242, REQ-BUILD-243, REQ-BUILD-337, REQ-BUILD-358, REQ-BUILD-376, REQ-BUILD-469, REQ-BUILD-470, REQ-BUILD-509, REQ-BUILD-552, REQ-BUILD-592, REQ-BUILD-778 |
| [0092](../decisions/0092-ip-reputation-and-country-narrowing.md) | amended by [0309](../decisions/0309-the-ruleset-proved-from-its-text.md), [0324](../decisions/0324-io-systemd-metrics-the-one-way-metrics-are-read.md); amended 2026-12-23 | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | REQ-FIREWALL-5, REQ-FIREWALL-99, REQ-FIREWALL-100, REQ-FIREWALL-102, REQ-FIREWALL-103, REQ-FIREWALL-104, REQ-FIREWALL-105, REQ-FIREWALL-106, REQ-FIREWALL-107, REQ-FIREWALL-108, REQ-FIREWALL-109, REQ-FIREWALL-110, REQ-FIREWALL-111, REQ-FIREWALL-112, REQ-FIREWALL-113, REQ-FIREWALL-114, REQ-FIREWALL-115, REQ-FIREWALL-116, REQ-FIREWALL-117, REQ-FIREWALL-118, REQ-FIREWALL-119, REQ-FIREWALL-120, REQ-FIREWALL-205, REQ-NET-75, REQ-NETLINK-7, REQ-OBSERVE-308, REQ-SCAN-90, REQ-SCAN-96, REQ-SCAN-98 |
| [0093](../decisions/0093-journal-verification-off-the-machine.md) | - | in force in part; superseded in part by [0095](../decisions/0095-journal-verification-in-rust.md), Q-439 | REQ-BUILD-244, REQ-OBSERVE-23, REQ-OBSERVE-25, REQ-OBSERVE-26, REQ-OBSERVE-27, REQ-OBSERVE-28, REQ-OBSERVE-29, REQ-OBSERVE-30, REQ-OBSERVE-31, REQ-OBSERVE-32, REQ-OBSERVE-213, REQ-OBSERVE-214, REQ-VAULT-154, REQ-VAULT-157, REQ-VAULT-158, REQ-VAULT-167 |
| [0094](../decisions/0094-one-state-model.md) | amended by [0250](../decisions/0250-crash-evidence-in-the-firmware-s-store-read-into-the-journal.md), [0304](../decisions/0304-the-boot-side-heals-itself.md), [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md); amended 2026-12-31 | in force | REQ-BOOT-176, REQ-CONFIG-483, REQ-CONFIG-501, REQ-INSTALL-52, REQ-INSTALL-53, REQ-INSTALL-54, REQ-INSTALL-55, REQ-NET-808, REQ-OBSERVE-270, REQ-PERM-26, REQ-PERM-27, REQ-PERM-154, REQ-PERM-155, REQ-STORAGE-48, REQ-STORAGE-49, REQ-STORAGE-50, REQ-STORAGE-51, REQ-STORAGE-52, REQ-STORAGE-53, REQ-STORAGE-54, REQ-STORAGE-55, REQ-STORAGE-56, REQ-STORAGE-57, REQ-STORAGE-58, REQ-STORAGE-59, REQ-STORAGE-60, REQ-STORAGE-61, REQ-STORAGE-62, REQ-STORAGE-63, REQ-STORAGE-64, REQ-STORAGE-65, REQ-STORAGE-66, REQ-STORAGE-67, REQ-STORAGE-68, REQ-STORAGE-69, REQ-STORAGE-94, REQ-STORAGE-159, REQ-STORAGE-167, REQ-STORAGE-168, REQ-TPM-11, REQ-TPM-21, REQ-TPM-22, REQ-TPM-23, REQ-UPDATE-67, REQ-UPDATE-85, REQ-UPDATE-86, REQ-UPDATE-87, REQ-UPDATE-88, REQ-UPDATE-89, REQ-UPDATE-90, REQ-UPDATE-91, REQ-UPDATE-92, REQ-UPDATE-108, REQ-UPDATE-188 |
| [0095](../decisions/0095-journal-verification-in-rust.md) | - | superseded by Q-439 | REQ-BUILD-244, REQ-CRYPTO-46, REQ-CRYPTO-47, REQ-CRYPTO-48, REQ-OBSERVE-23, REQ-OBSERVE-24, REQ-OBSERVE-33, REQ-OBSERVE-34, REQ-OBSERVE-35, REQ-OBSERVE-36, REQ-OBSERVE-37, REQ-OBSERVE-38, REQ-OBSERVE-212, REQ-OBSERVE-213, REQ-OBSERVE-214, REQ-OBSERVE-261, REQ-VAULT-154, REQ-VAULT-157, REQ-VAULT-158, REQ-VAULT-159, REQ-VAULT-160, REQ-VAULT-161, REQ-VAULT-162, REQ-VAULT-163, REQ-VAULT-164, REQ-VAULT-165, REQ-VAULT-166 |
| [0096](../decisions/0096-the-administrators-rights.md) | amended by [0229](../decisions/0229-ssh-keys-are-declared-and-outside-the-home.md), [0291](../decisions/0291-one-device-identity-admitted-once-proven-at-every-contact.md), [0379](../decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md), [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md), [0456](../decisions/0456-who-may-do-what-on-a-device-as-one-model.md), Q-486, Q-491; amended 2027-01-01 | in force | REQ-FLEET-101, REQ-FLEET-102, REQ-FLEET-140, REQ-FLEET-174, REQ-IDENTITY-15, REQ-IDENTITY-30, REQ-IDENTITY-31, REQ-IDENTITY-32, REQ-IDENTITY-33, REQ-IDENTITY-34, REQ-IDENTITY-35, REQ-IDENTITY-36, REQ-IDENTITY-37, REQ-IDENTITY-38, REQ-IDENTITY-39, REQ-IDENTITY-40, REQ-IDENTITY-41, REQ-IDENTITY-42, REQ-IDENTITY-105, REQ-IDENTITY-178, REQ-IDENTITY-208, REQ-IDENTITY-209, REQ-IDENTITY-267, REQ-IDENTITY-323, REQ-LOGIN-89, REQ-LOGIN-126, REQ-LOGIN-127, REQ-MIGRATIONS-76, REQ-OBSERVE-267, REQ-PERM-28, REQ-PERM-29, REQ-PERM-127, REQ-PERM-129, REQ-PERM-130, REQ-PERM-131, REQ-PERM-132, REQ-PERM-133, REQ-PERM-134, REQ-PERM-137, REQ-PERM-138, REQ-PERM-139, REQ-PERM-140, REQ-PERM-141, REQ-SEC-7, REQ-SIGN-88, REQ-SIGN-90, REQ-SIGN-120, REQ-VAULT-169, REQ-VAULT-175, REQ-VAULT-178, REQ-VAULT-186, REQ-VAULT-197, REQ-VAULT-198, REQ-VAULT-199, REQ-VAULT-205, REQ-VAULT-212, REQ-VAULT-368 |
| [0097](../decisions/0097-the-velocity-brake.md) | amended by [0161](../decisions/0161-graded-containment.md), [0307](../decisions/0307-atomos-ledger-the-one-log-engine.md), [0324](../decisions/0324-io-systemd-metrics-the-one-way-metrics-are-read.md), [0349](../decisions/0349-the-project-ledger.md), [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md), [0379](../decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md), [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended 2026-12-31 | in force | REQ-BACKUP-17, REQ-BACKUP-147, REQ-BACKUP-148, REQ-BUILD-696, REQ-CLI-119, REQ-CLUSTER-151, REQ-CONFIG-404, REQ-CONFIG-411, REQ-CONFIG-483, REQ-FLEET-13, REQ-FLEET-14, REQ-FLEET-15, REQ-FLEET-16, REQ-FLEET-17, REQ-FLEET-18, REQ-FLEET-19, REQ-FLEET-20, REQ-FLEET-21, REQ-FLEET-22, REQ-FLEET-23, REQ-FLEET-24, REQ-FLEET-25, REQ-FLEET-26, REQ-FLEET-27, REQ-FLEET-28, REQ-FLEET-29, REQ-FLEET-30, REQ-FLEET-31, REQ-FLEET-32, REQ-FLEET-33, REQ-FLEET-92, REQ-FLEET-93, REQ-FLEET-94, REQ-FLEET-95, REQ-FLEET-96, REQ-FLEET-97, REQ-FLEET-98, REQ-FLEET-102, REQ-FLEET-130, REQ-FLEET-133, REQ-FLEET-134, REQ-FLEET-135, REQ-FLEET-136, REQ-FLEET-141, REQ-FLEET-198, REQ-FLEET-216, REQ-FLEET-259, REQ-IDENTITY-42, REQ-IDENTITY-43, REQ-IDENTITY-104, REQ-IDENTITY-201, REQ-IDENTITY-208, REQ-LOGIN-120, REQ-SIGN-164, REQ-SIGN-165, REQ-STORAGE-56, REQ-STORAGE-65, REQ-STORAGE-69, REQ-STORAGE-142, REQ-TPM-32, REQ-UPDATE-93, REQ-UPDATE-94, REQ-UPDATE-95, REQ-UPDATE-96, REQ-UPDATE-97, REQ-UPDATE-98, REQ-UPDATE-99, REQ-UPDATE-100, REQ-UPDATE-101, REQ-UPDATE-102, REQ-UPDATE-103, REQ-UPDATE-104, REQ-UPDATE-105, REQ-UPDATE-106, REQ-UPDATE-107, REQ-UPDATE-108, REQ-UPDATE-109, REQ-UPDATE-110, REQ-UPDATE-111, REQ-UPDATE-112, REQ-UPDATE-113, REQ-UPDATE-114, REQ-UPDATE-201, REQ-UPDATE-226, REQ-UPDATE-237 |
| [0098](../decisions/0098-versions-pushed-without-a-management-server.md) | amended by [0100](../decisions/0100-no-implicit-choices.md), [0291](../decisions/0291-one-device-identity-admitted-once-proven-at-every-contact.md), [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md); amended 2026-12-30 | in force in part; superseded in part by [0449](../decisions/0449-the-update-path-machines-fetch-and-the-device-judges.md) | REQ-CLI-224, REQ-CRYPTO-49, REQ-CRYPTO-50, REQ-CRYPTO-51, REQ-CRYPTO-52, REQ-CRYPTO-53, REQ-FIREWALL-38, REQ-FIREWALL-192, REQ-FLEET-34, REQ-FLEET-35, REQ-FLEET-36, REQ-FLEET-37, REQ-FLEET-38, REQ-FLEET-39, REQ-FLEET-125, REQ-FLEET-269, REQ-FLEET-272, REQ-FLEET-281, REQ-IDENTITY-229, REQ-MIGRATIONS-76, REQ-PERM-60, REQ-SIGN-96, REQ-SIGN-98, REQ-SIGN-102, REQ-SIGN-105, REQ-SIGN-119, REQ-SIGN-120, REQ-SIGN-121, REQ-SIGN-122, REQ-SIGN-152, REQ-SIGN-167, REQ-TESTIMAGE-9, REQ-UPDATE-4, REQ-UPDATE-6, REQ-UPDATE-17, REQ-UPDATE-27, REQ-UPDATE-45, REQ-UPDATE-77, REQ-UPDATE-115, REQ-UPDATE-120, REQ-UPDATE-121, REQ-UPDATE-124, REQ-UPDATE-125, REQ-UPDATE-126, REQ-UPDATE-127, REQ-UPDATE-128, REQ-UPDATE-129, REQ-UPDATE-130, REQ-UPDATE-131, REQ-UPDATE-132, REQ-UPDATE-133, REQ-UPDATE-134, REQ-UPDATE-135, REQ-UPDATE-136, REQ-UPDATE-137, REQ-UPDATE-138, REQ-UPDATE-139, REQ-UPDATE-140, REQ-UPDATE-141, REQ-UPDATE-142, REQ-UPDATE-143, REQ-UPDATE-144, REQ-UPDATE-145, REQ-UPDATE-146, REQ-UPDATE-196, REQ-UPDATE-197, REQ-UPDATE-198, REQ-UPDATE-199, REQ-UPDATE-218, REQ-UPDATE-219, REQ-UPDATE-223, REQ-UPDATE-228, REQ-UPDATE-229, REQ-UPDATE-233, REQ-UPDATE-234, REQ-UPDATE-235, REQ-UPDATE-240, REQ-UPDATE-264, REQ-UPDATE-265, REQ-UPDATE-266, REQ-UPDATE-267, REQ-UPDATE-278, REQ-UPDATE-279, REQ-VAULT-71 |
| [0099](../decisions/0099-hardware-requirements-per-image.md) | amended by [0302](../decisions/0302-what-a-machine-says-of-itself.md), [0407](../decisions/0407-no-nvidia-graphics-in-atomos-1-0.md); amended 2026-12-31 | in force | REQ-BOOT-137, REQ-BUILD-626, REQ-BUILD-627, REQ-BUILD-628, REQ-BUILD-630, REQ-BUILD-647, REQ-CLI-51, REQ-CLI-190, REQ-CLI-191, REQ-CLI-192, REQ-CONFIG-527, REQ-DOCS-35, REQ-IMAGE-50, REQ-IMAGE-51, REQ-IMAGE-52, REQ-IMAGE-53, REQ-IMAGE-54, REQ-IMAGE-55, REQ-IMAGE-56, REQ-IMAGE-57, REQ-IMAGE-58, REQ-IMAGE-59, REQ-IMAGE-60, REQ-IMAGE-61, REQ-IMAGE-62, REQ-IMAGE-63, REQ-IMAGE-64, REQ-IMAGE-65, REQ-IMAGE-66, REQ-IMAGE-161, REQ-INSTALL-6, REQ-INSTALL-7, REQ-INSTALL-8, REQ-INSTALL-47, REQ-INSTALL-58, REQ-INSTALL-66, REQ-INSTALL-72, REQ-INSTALL-148, REQ-INSTALL-157, REQ-PERIPHERAL-103, REQ-PLANE-14, REQ-PLANE-15, REQ-PLANE-16, REQ-PLANE-20, REQ-PLANE-30, REQ-SEC-56, REQ-SEC-57, REQ-SEC-137, REQ-SEC-138, REQ-SEC-258, REQ-SEC-259, REQ-SEC-260, REQ-SIGN-103, REQ-SIGN-104, REQ-STORAGE-326, REQ-UPDATE-147, REQ-UPDATE-148, REQ-UPDATE-149, REQ-UPDATE-150, REQ-UPDATE-198 |
| [0100](../decisions/0100-no-implicit-choices.md) | amended by [0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md), [0413](../decisions/0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md); amended 2026-12-31 | in force | REQ-CLUSTER-92, REQ-CLUSTER-151, REQ-CONFIG-77, REQ-CONFIG-79, REQ-CONFIG-80, REQ-CONFIG-94, REQ-CONFIG-95, REQ-CONFIG-96, REQ-CONFIG-97, REQ-CONFIG-98, REQ-CONFIG-99, REQ-CONFIG-100, REQ-CONFIG-101, REQ-CONFIG-102, REQ-CONFIG-103, REQ-CONFIG-104, REQ-CONFIG-105, REQ-CONFIG-106, REQ-CONFIG-107, REQ-CONFIG-108, REQ-CONFIG-109, REQ-CONFIG-110, REQ-CONFIG-111, REQ-CONFIG-112, REQ-CONFIG-113, REQ-CONFIG-114, REQ-CONFIG-115, REQ-CONFIG-116, REQ-CONFIG-117, REQ-CONFIG-118, REQ-CONFIG-119, REQ-CONFIG-120, REQ-CONFIG-121, REQ-CONFIG-122, REQ-CONFIG-210, REQ-CONFIG-273, REQ-CONFIG-396, REQ-CONFIG-398, REQ-CONFIG-433, REQ-CONFIG-435, REQ-CONFIG-451, REQ-CONFIG-453, REQ-CONFIG-476, REQ-CONFIG-477, REQ-CONFIG-478, REQ-CONFIG-494, REQ-CONFIG-495, REQ-CONFIG-502, REQ-CONFIG-558, REQ-DOCS-251, REQ-FIREWALL-38, REQ-FIREWALL-101, REQ-FIREWALL-192, REQ-FLEET-138, REQ-NET-68, REQ-NET-69, REQ-NET-424, REQ-NET-571, REQ-PLANE-17, REQ-PLANE-19, REQ-PLANE-27, REQ-SCAN-87, REQ-STORAGE-111, REQ-STORAGE-112, REQ-STORAGE-115, REQ-STORAGE-120, REQ-UPDATE-140, REQ-UPDATE-159 |
| [0101](../decisions/0101-the-configuration-editor.md) | amended 2026-12-29 | in force in part; superseded in part by [0126](../decisions/0126-atomos-yaml.md) | REQ-CONFIG-123, REQ-CONFIG-124, REQ-CONFIG-125, REQ-CONFIG-126, REQ-CONFIG-127, REQ-CONFIG-128, REQ-CONFIG-129, REQ-CONFIG-130, REQ-CONFIG-131, REQ-CONFIG-132, REQ-CONFIG-133, REQ-CONFIG-134, REQ-CONFIG-135, REQ-CONFIG-136, REQ-CONFIG-137, REQ-CONFIG-138, REQ-CONFIG-139, REQ-CONFIG-140, REQ-CONFIG-141, REQ-CONFIG-142, REQ-CONFIG-143, REQ-CONFIG-144, REQ-CONFIG-145, REQ-CONFIG-146, REQ-CONFIG-147, REQ-CONFIG-723, REQ-PERM-157, REQ-VAULT-192 |
| [0102](../decisions/0102-the-image-s-own-command-line.md) | amended by [0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md); amended 2026-12-30 | in force | REQ-BOOT-17, REQ-BOOT-26, REQ-BOOT-31, REQ-BOOT-32, REQ-BOOT-33, REQ-BOOT-37, REQ-BOOT-38, REQ-BOOT-39, REQ-BOOT-40, REQ-BOOT-41, REQ-BOOT-62, REQ-BOOT-63, REQ-BOOT-137, REQ-BOOT-157, REQ-BOOT-178, REQ-BOOT-179, REQ-BOOT-182, REQ-BOOT-204, REQ-BOOT-254, REQ-BOOT-255, REQ-INSTALL-137, REQ-PERIPHERAL-15, REQ-TEST-26, REQ-TEST-608, REQ-TESTIMAGE-2, REQ-TESTIMAGE-12, REQ-TESTIMAGE-15 |
| [0103](../decisions/0103-the-desktop-s-licence-boundary.md) | amended 2026-12-31 | in force | R1.1, R1.2, R19.1, R23.12, REQ-CI-531, REQ-DEP-3, REQ-DEP-24, REQ-DEP-86, REQ-DEP-87, REQ-DEP-88, REQ-DEP-89, REQ-DEP-90, REQ-DEP-91, REQ-DEP-236, REQ-DEP-238, REQ-DEP-239, REQ-DOCS-228 |
| [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md) | amended by [0120](../decisions/0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md); amended 2026-12-24 | in force in part; superseded in part by [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | R1.5, R2.1, R2.2, R2.3, R4.7, R5.1, R5.2, R5.3, R5.5, R5.6, R6.1, R6.2, R6.3, R7.4, R9.1, R9.6, R10.1, R11.1, R11.2, R11.5, R12.1, R12.2, R12.5, R15.2, R15.3, R15.4, R16.2, R20.1, R22.3, REQ-DEP-92, REQ-DEP-93, REQ-DEP-94, REQ-DEP-95, REQ-DEP-96, REQ-DEP-97, REQ-DEP-98, REQ-DEP-99 |
| [0105](../decisions/0105-the-message-catalogues-are-ours.md) | amended by [0459](../decisions/0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md); amended 2026-12-31 | in force | R1.3, R5.4, R9.4, R9.5, REQ-BUILD-245, REQ-FORMAT-1, REQ-FORMAT-2, REQ-FORMAT-3, REQ-FORMAT-4, REQ-FORMAT-5, REQ-IMAGE-133 |
| [0106](../decisions/0106-the-calculator-counts-with-mpfr.md) | amended by [0131](../decisions/0131-multiprecision-adopted-from-rug.md); amended 2026-12-25 | in force | REQ-DEP-100, REQ-DEP-101, REQ-NUM-7, REQ-NUM-8, REQ-NUM-9, REQ-NUM-10, REQ-NUM-12 |
| [0107](../decisions/0107-the-clocks-count-time-with-jiff.md) | amended 2026-12-25 | in force | REQ-CI-6209 |
| [0108](../decisions/0108-the-clocks-places-are-libgweather-s.md) | amended by [0205](../decisions/0205-the-central-search-s-names-index.md), [0459](../decisions/0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md); amended 2026-12-31 | in force | R18.3 |
| [0109](../decisions/0109-an-app-s-own-icons-and-sounds-are-a-compiled-gresource.md) | amended by [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); amended 2026-12-26 | in force | R3.4, R5.2, R10.3, REQ-BUILD-246, REQ-BUILD-247, REQ-BUILD-248, REQ-DEP-102 |
| [0110](../decisions/0110-the-clocks-clock-is-the-kernel-s-timers.md) | amended by [0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md) | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | R21.1, R22.4, R22.5, REQ-SYSCALL-11, REQ-SYSCALL-12, REQ-SYSCALL-13 |
| [0111](../decisions/0111-the-sound-recorder-records-through-gstreamer.md) | amended by [0143](../decisions/0143-the-sound-recorder-s-capture-settings.md); amended 2026-12-25 | in force in part; superseded in part by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) | R22.18, R22.19 |
| [0112](../decisions/0112-atomos-s-own-smithay-fork.md) | amended by [0023](../decisions/0023-the-command-line-shows-and-says.md), [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), [0157](../decisions/0157-kernel-mode-setting-through-atomos-syscall.md), [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); amended 2026-12-28 | in force | R22.33, R22.42, REQ-DEP-5, REQ-DEP-86, REQ-DEP-103, REQ-DEP-104, REQ-DEP-105, REQ-DEP-106, REQ-DEP-107, REQ-DEP-108, REQ-DEP-109, REQ-DEP-110, REQ-DEP-111 |
| [0113](../decisions/0113-the-graphics-exception-crate.md) | amended by [0157](../decisions/0157-kernel-mode-setting-through-atomos-syscall.md), [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md), [0407](../decisions/0407-no-nvidia-graphics-in-atomos-1-0.md), [0422](../decisions/0422-one-standard-for-binding-a-c-library.md); amended 2026-12-31 | in force | R6.3, R22.1, R22.42, R22.43, R22.57, REQ-CI-419, REQ-CI-523, REQ-CI-524, REQ-CI-525, REQ-DEP-192, REQ-GRAPHICS-1, REQ-GRAPHICS-20, REQ-GRAPHICS-21 |
| [0114](../decisions/0114-the-archive-manager-reads-archives-in-rust.md) | amended by [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md), [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-23 | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | R3.1, R18.2, R22.16, REQ-DEP-289, REQ-FORMAT-6, REQ-FORMAT-7, REQ-FORMAT-8, REQ-FORMAT-9, REQ-FORMAT-10, REQ-FORMAT-11, REQ-FORMAT-12, REQ-FORMAT-13, REQ-FORMAT-14, REQ-FORMAT-15, REQ-FORMAT-16, REQ-PERM-280, REQ-SEC-25, REQ-SEC-58, REQ-SEC-59, REQ-SEC-60 |
| [0115](../decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md) | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-27 | in force in part; superseded in part by the owner's word of 2026-12-24 00:10 | REQ-BUILD-185, REQ-BUILD-625, REQ-BUILD-725, REQ-RELEASE-16, REQ-RELEASE-17, REQ-RELEASE-18, REQ-RELEASE-19, REQ-RELEASE-20, REQ-RELEASE-21, REQ-RELEASE-22, REQ-RELEASE-23, REQ-RELEASE-24, REQ-RELEASE-25, REQ-RELEASE-26, REQ-RELEASE-27, REQ-RELEASE-28, REQ-RELEASE-29, REQ-RELEASE-30, REQ-RELEASE-31, REQ-RELEASE-61, REQ-RELEASE-79, REQ-RELEASE-80, REQ-RELEASE-100, REQ-SIGN-127, REQ-SIGN-128, REQ-SIGN-129, REQ-SIGN-130, REQ-SIGN-160, REQ-SIGN-161, REQ-SIGN-162, REQ-SIGN-186 |
| [0116](../decisions/0116-the-compositor-s-input-through-logind-and-libinput.md) | amended 2026-12-29 | in force | R18.6, REQ-PERIPHERAL-116, REQ-PERM-100, REQ-PERM-101 |
| [0118](../decisions/0118-one-consent-for-everything-proprietary.md) | amended by [0300](../decisions/0300-the-exit-from-debian.md), [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); amended 2026-12-29 | in force in part; superseded in part by the owner, 2026-12-29 | R21.5, R22.18, R22.20, REQ-BOOT-20, REQ-BOOT-21, REQ-BOOT-22, REQ-BOOT-245, REQ-BOOT-246, REQ-BUILD-768, REQ-CLI-291, REQ-CONFIG-97, REQ-CONFIG-148, REQ-CONFIG-149, REQ-CONFIG-150, REQ-CONFIG-151, REQ-CONFIG-152, REQ-CONFIG-153, REQ-CONFIG-154, REQ-CONFIG-155, REQ-CONFIG-156, REQ-CONFIG-161, REQ-CONFIG-162, REQ-CONFIG-392, REQ-CONFIG-565, REQ-CONFIG-717, REQ-CONFIG-718, REQ-CONFIG-720, REQ-DEP-26, REQ-DEP-27, REQ-DEP-29, REQ-DEP-30, REQ-DEP-112, REQ-DEP-113, REQ-DEP-114, REQ-DEP-115, REQ-DEP-116, REQ-DEP-117, REQ-DEP-284, REQ-DEP-285, REQ-FORMAT-179, REQ-FORMAT-190, REQ-FORMAT-287, REQ-IMAGE-32, REQ-IMAGE-67, REQ-IMAGE-68, REQ-IMAGE-69, REQ-IMAGE-70, REQ-IMAGE-71, REQ-IMAGE-72, REQ-IMAGE-111, REQ-IMAGE-119, REQ-IMAGE-137, REQ-IMAGE-160, REQ-IMAGE-249, REQ-IMAGE-255, REQ-IMAGE-291, REQ-IMAGE-292, REQ-IMAGE-293, REQ-IMAGE-367, REQ-IMAGE-368, REQ-IMAGE-369, REQ-IMAGE-370, REQ-IMAGE-371, REQ-IMAGE-372, REQ-IMAGE-373, REQ-IMAGE-374, REQ-IMAGE-375, REQ-IMAGE-376, REQ-MODULE-234, REQ-MODULE-235, REQ-MODULE-253, REQ-MODULE-255, REQ-PERIPHERAL-65, REQ-PERIPHERAL-73, REQ-PERIPHERAL-77, REQ-PERIPHERAL-134, REQ-PERIPHERAL-135 |
| [0119](../decisions/0119-cyclonedx-held-to-its-schema-by-atomos-s-own-checker.md) | amended 2026-12-26 | in force | REQ-API-8, REQ-CONTAINER-105, REQ-DEP-52, REQ-DEP-53, REQ-DEP-72, REQ-DEP-73, REQ-DEP-74, REQ-DEP-75, REQ-DEP-76, REQ-DEP-118, REQ-DEP-182, REQ-DEP-255, REQ-FORMAT-17, REQ-FORMAT-18, REQ-FORMAT-19, REQ-FORMAT-20, REQ-FORMAT-21, REQ-FORMAT-22, REQ-FORMAT-23, REQ-FORMAT-213, REQ-IMAGE-188, REQ-RELEASE-71, REQ-SCAN-1 |
| [0120](../decisions/0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md) | amended by [0331](../decisions/0331-the-desktop-s-one-system-clock-and-the-locale-s-conventions.md), [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); amended 2026-12-26 | in force | R2.1, R6.3, R9.1, R22.1, REQ-DEP-95, REQ-DEP-182, REQ-FORMAT-24, REQ-FORMAT-25, REQ-FORMAT-26, REQ-FORMAT-27 |
| [0121](../decisions/0121-the-network-manager-speaks-route-netlink-itself.md) | amended 2026-12-28 | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) | REQ-NET-97, REQ-NET-98, REQ-NET-99, REQ-NET-100, REQ-NET-101, REQ-NET-102, REQ-NET-103, REQ-NET-104, REQ-NET-105, REQ-NET-106, REQ-NET-107, REQ-NET-108, REQ-NET-314, REQ-NET-404, REQ-NET-405, REQ-NET-656, REQ-NET-659, REQ-NET-660, REQ-NETLINK-2, REQ-NETLINK-4, REQ-NETLINK-6, REQ-UNBOUND-19 |
| [0122](../decisions/0122-the-journal-shipped-by-atomos-node.md) | amended by [0324](../decisions/0324-io-systemd-metrics-the-one-way-metrics-are-read.md); amended 2026-12-27 | in force | REQ-CRYPTO-225, REQ-CRYPTO-226, REQ-CRYPTO-227, REQ-IDENTITY-44, REQ-IDENTITY-45, REQ-IDENTITY-46, REQ-IDENTITY-47, REQ-IDENTITY-48, REQ-IDENTITY-49, REQ-IDENTITY-50, REQ-OBSERVE-21, REQ-OBSERVE-39, REQ-OBSERVE-40, REQ-OBSERVE-41, REQ-OBSERVE-42, REQ-OBSERVE-43, REQ-OBSERVE-44, REQ-OBSERVE-45, REQ-OBSERVE-46, REQ-OBSERVE-47, REQ-OBSERVE-48, REQ-OBSERVE-49, REQ-OBSERVE-50, REQ-OBSERVE-51, REQ-OBSERVE-52, REQ-OBSERVE-53, REQ-OBSERVE-54, REQ-OBSERVE-55, REQ-OBSERVE-56, REQ-OBSERVE-99, REQ-OBSERVE-154, REQ-OBSERVE-155, REQ-OBSERVE-156, REQ-OBSERVE-217, REQ-OBSERVE-290, REQ-OBSERVE-300, REQ-OBSERVE-328, REQ-STORAGE-51, REQ-STORAGE-52 |
| [0125](../decisions/0125-atomos-syscall.md) | amended by [0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md), [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), [0157](../decisions/0157-kernel-mode-setting-through-atomos-syscall.md), [0205](../decisions/0205-the-central-search-s-names-index.md), [0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md), [0422](../decisions/0422-one-standard-for-binding-a-c-library.md); amended 2026-12-30 | in force | REQ-BOOT-148, REQ-BOOT-152, REQ-BUILD-106, REQ-BUILD-107, REQ-BUILD-108, REQ-BUILD-453, REQ-BUILD-603, REQ-BUILD-735, REQ-BUILD-738, REQ-BUILD-745, REQ-BUILD-746, REQ-BUILD-747, REQ-BUILD-748, REQ-BUILD-749, REQ-BUILD-750, REQ-BUILD-751, REQ-BUILD-752, REQ-BUILD-753, REQ-BUILD-754, REQ-BUILD-755, REQ-BUILD-756, REQ-BUILD-766, REQ-CI-1, REQ-CI-2, REQ-CI-3, REQ-CI-4, REQ-CI-523, REQ-CI-524, REQ-CI-525, REQ-CI-542, REQ-CI-571, REQ-CI-634, REQ-CI-635, REQ-CI-636, REQ-CI-648, REQ-CI-686, REQ-CI-687, REQ-CI-688, REQ-CI-689, REQ-CI-690, REQ-CLI-4, REQ-CLI-38, REQ-DEP-269, REQ-DEP-270, REQ-DEP-271, REQ-DEP-272, REQ-DEP-274, REQ-DEP-275, REQ-FIREWALL-99, REQ-FIREWALL-100, REQ-FIREWALL-103, REQ-FIREWALL-104, REQ-FIREWALL-105, REQ-FIREWALL-106, REQ-FIREWALL-107, REQ-FIREWALL-108, REQ-FIREWALL-109, REQ-FIREWALL-110, REQ-FIREWALL-111, REQ-FIREWALL-112, REQ-FIREWALL-113, REQ-FIREWALL-114, REQ-FIREWALL-115, REQ-FIREWALL-116, REQ-FIREWALL-117, REQ-FIREWALL-118, REQ-FIREWALL-119, REQ-FIREWALL-120, REQ-FORMAT-13, REQ-NET-75, REQ-NET-108, REQ-NET-275, REQ-STORAGE-96, REQ-SYSCALL-1, REQ-SYSCALL-9, REQ-SYSCALL-10, REQ-SYSCALL-12, REQ-SYSCALL-13, REQ-SYSCALL-14, REQ-SYSCALL-15, REQ-SYSCALL-16, REQ-SYSCALL-17, REQ-SYSCALL-18, REQ-SYSCALL-19, REQ-SYSCALL-20, REQ-SYSCALL-21, REQ-SYSCALL-22, REQ-SYSCALL-23, REQ-SYSCALL-24, REQ-SYSCALL-25, REQ-SYSCALL-26, REQ-SYSCALL-27, REQ-SYSCALL-28, REQ-SYSCALL-29, REQ-SYSCALL-30, REQ-SYSCALL-31, REQ-SYSCALL-32, REQ-SYSCALL-33, REQ-SYSCALL-52, REQ-SYSCALL-57, REQ-SYSCALL-64, REQ-SYSCALL-65, REQ-SYSCALL-66, REQ-SYSCALL-68, REQ-SYSCALL-73, REQ-SYSCALL-106, REQ-SYSCALL-107, REQ-SYSCALL-109, REQ-SYSCALL-110, REQ-SYSCALL-111, REQ-SYSCALL-112, REQ-SYSCALL-113, REQ-SYSCALL-114, REQ-SYSCALL-117, REQ-SYSCALL-126, REQ-TEST-46, REQ-VAULT-51, REQ-VAULT-52, REQ-VAULT-53, REQ-VAULT-54, REQ-VAULT-55, REQ-VAULT-56, REQ-VAULT-58, REQ-VAULT-59, REQ-VAULT-60, REQ-VAULT-61, REQ-VAULT-62, REQ-VAULT-63, REQ-VAULT-64, REQ-VAULT-67, REQ-VAULT-68, REQ-VAULT-69, REQ-VAULT-70, REQ-VAULT-72, REQ-VAULT-73 |
| [0126](../decisions/0126-atomos-yaml.md) | - | in force | REQ-BOOT-20, REQ-BOOT-21, REQ-BOOT-22, REQ-CI-31, REQ-CI-6201, REQ-CI-6204, REQ-CONFIG-22, REQ-CONFIG-45, REQ-CONFIG-46, REQ-CONFIG-47, REQ-CONFIG-48, REQ-CONFIG-49, REQ-CONFIG-50, REQ-CONFIG-51, REQ-CONFIG-52, REQ-CONFIG-124, REQ-CONFIG-157, REQ-CONFIG-158, REQ-CONFIG-159, REQ-CONFIG-160, REQ-CONFIG-161, REQ-CONFIG-162, REQ-CONFIG-163, REQ-CONFIG-164, REQ-CONFIG-165, REQ-CONFIG-166, REQ-CONFIG-167, REQ-CONFIG-168, REQ-CONFIG-296, REQ-CONFIG-392, REQ-CONFIG-393, REQ-IMAGE-32, REQ-PERM-273 |
| [0127](../decisions/0127-volumes-replicated-by-atomos.md) | amended by [0420](../decisions/0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md); amended 2026-12-31 | in force | REQ-BACKUP-31, REQ-BACKUP-182, REQ-BACKUP-183, REQ-BACKUP-184, REQ-BACKUP-186, REQ-BACKUP-187, REQ-BACKUP-188, REQ-CLUSTER-19, REQ-CLUSTER-22, REQ-CLUSTER-23, REQ-CLUSTER-24, REQ-CLUSTER-25, REQ-CLUSTER-26, REQ-CLUSTER-27, REQ-CLUSTER-28, REQ-CLUSTER-29, REQ-CLUSTER-30, REQ-CLUSTER-31, REQ-CLUSTER-32, REQ-CLUSTER-33, REQ-CLUSTER-34, REQ-CLUSTER-35, REQ-CLUSTER-36, REQ-CLUSTER-52, REQ-CLUSTER-53, REQ-CLUSTER-71, REQ-CLUSTER-72, REQ-CLUSTER-73, REQ-CLUSTER-130, REQ-CLUSTER-131, REQ-CLUSTER-144, REQ-CLUSTER-191, REQ-CLUSTER-209, REQ-CLUSTER-249, REQ-PLANE-32, REQ-REPLICATION-1, REQ-REPLICATION-2, REQ-REPLICATION-3, REQ-REPLICATION-4, REQ-REPLICATION-5, REQ-REPLICATION-6, REQ-REPLICATION-7, REQ-REPLICATION-8, REQ-REPLICATION-9, REQ-REPLICATION-10, REQ-REPLICATION-11, REQ-REPLICATION-12, REQ-REPLICATION-13, REQ-REPLICATION-14, REQ-REPLICATION-23, REQ-REPLICATION-24, REQ-SIMULATION-5, REQ-STORAGE-70, REQ-STORAGE-71, REQ-STORAGE-72, REQ-STORAGE-73, REQ-STORAGE-74, REQ-STORAGE-75, REQ-STORAGE-76, REQ-STORAGE-77, REQ-STORAGE-88, REQ-STORAGE-89 |
| [0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md) | amended 2026-12-24 | in force | REQ-CLUSTER-37, REQ-CLUSTER-38, REQ-CLUSTER-39, REQ-CLUSTER-40, REQ-CLUSTER-41, REQ-CLUSTER-42, REQ-CLUSTER-43, REQ-CLUSTER-44, REQ-CLUSTER-45, REQ-CLUSTER-46, REQ-CLUSTER-47, REQ-CLUSTER-48, REQ-CLUSTER-49, REQ-CLUSTER-50, REQ-CLUSTER-51, REQ-CLUSTER-70, REQ-FIREWALL-37, REQ-NET-28, REQ-NET-31, REQ-NET-32, REQ-NET-33, REQ-NET-34, REQ-NET-35, REQ-NET-36, REQ-NET-37, REQ-NET-38, REQ-NET-39, REQ-NET-40, REQ-NET-41, REQ-NET-42, REQ-NET-43, REQ-NET-44, REQ-NET-45, REQ-NET-46, REQ-NET-47, REQ-NET-48, REQ-NET-284, REQ-NET-390, REQ-NET-391, REQ-NET-393, REQ-NET-482, REQ-NET-550, REQ-NET-551, REQ-NET-556, REQ-NET-559, REQ-NET-560, REQ-NET-561, REQ-NET-562, REQ-NET-563, REQ-NET-564, REQ-NET-565, REQ-NET-566, REQ-NET-568, REQ-NET-569, REQ-NET-570, REQ-NET-628, REQ-NET-630, REQ-NET-641, REQ-OBSERVE-321, REQ-PLANE-11, REQ-SEC-50, REQ-SEC-51, REQ-SEC-52, REQ-SEC-53, REQ-SEC-54, REQ-TEST-456, REQ-TEST-457, REQ-TIME-101, REQ-TIME-102, REQ-TIME-103, REQ-TIME-104, REQ-TIME-105, REQ-TIME-106, REQ-TIME-107, REQ-TIME-108, REQ-TIME-109, REQ-TIME-110, REQ-TIME-111, REQ-TIME-112, REQ-TIME-113, REQ-TIME-114, REQ-TIME-115, REQ-TIME-116, REQ-TIME-117, REQ-TIME-118, REQ-TIME-119, REQ-TIME-120, REQ-TIME-121, REQ-TIME-122, REQ-TIME-123, REQ-TIME-124, REQ-TIME-125, REQ-TIME-126, REQ-TIME-130, REQ-VAULT-84, REQ-VAULT-148, REQ-VAULT-150, REQ-VAULT-151, REQ-VAULT-319, REQ-VAULT-320, REQ-VAULT-321, REQ-VAULT-322 |
| [0131](../decisions/0131-multiprecision-adopted-from-rug.md) | amended by [0300](../decisions/0300-the-exit-from-debian.md), [0422](../decisions/0422-one-standard-for-binding-a-c-library.md); amended 2026-12-29 | in force | R6.3, R22.1, REQ-DEP-101, REQ-DEP-146, REQ-DEP-147, REQ-DEP-148, REQ-DEP-149, REQ-DEP-150, REQ-DEP-151, REQ-DEP-152, REQ-DEP-153, REQ-DEP-154, REQ-DEP-155, REQ-NUM-1, REQ-NUM-2, REQ-NUM-3, REQ-NUM-4, REQ-NUM-5, REQ-NUM-6, REQ-NUM-7, REQ-NUM-13 |
| [0132](../decisions/0132-the-world-keeps-the-machine-s-clock.md) | amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md), Q-632; amended 2026-12-24 | in force | REQ-TEST-179, REQ-TEST-180, REQ-TEST-181, REQ-TEST-182, REQ-TEST-183, REQ-TEST-184, REQ-TEST-185, REQ-TEST-186, REQ-TEST-187, REQ-TEST-188, REQ-TEST-189, REQ-TEST-190, REQ-TEST-191, REQ-TEST-192, REQ-TEST-193, REQ-TEST-194, REQ-TEST-195, REQ-TEST-886, REQ-TIME-127, REQ-TIME-128 |
| [0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md) | amended by [0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md), [0285](../decisions/0285-the-command-line-standard.md), [0304](../decisions/0304-the-boot-side-heals-itself.md); amended 2026-12-31 | in force | REQ-CLI-36, REQ-CLI-61, REQ-CLI-66, REQ-CLI-67, REQ-CLI-70, REQ-CLI-113, REQ-CLI-171, REQ-CLI-172, REQ-CLI-173, REQ-CLI-174, REQ-CLI-175, REQ-CLI-176, REQ-CLI-177, REQ-CLI-283, REQ-IMAGE-73, REQ-IMAGE-147, REQ-IMAGE-148, REQ-IMAGE-266, REQ-IMAGE-267, REQ-IMAGE-268, REQ-IMAGE-269, REQ-IMAGE-270, REQ-IMAGE-271, REQ-IMAGE-272, REQ-IMAGE-273, REQ-IMAGE-274, REQ-IMAGE-275, REQ-IMAGE-276, REQ-IMAGE-277, REQ-INSTALL-28, REQ-INSTALL-40, REQ-INSTALL-49, REQ-INSTALL-56, REQ-INSTALL-89, REQ-INSTALL-90, REQ-INSTALL-91, REQ-INSTALL-92, REQ-INSTALL-93, REQ-INSTALL-94, REQ-INSTALL-95, REQ-INSTALL-96, REQ-INSTALL-97, REQ-INSTALL-98, REQ-INSTALL-99, REQ-INSTALL-100, REQ-INSTALL-101, REQ-INSTALL-102, REQ-INSTALL-103, REQ-INSTALL-104, REQ-INSTALL-105, REQ-INSTALL-106, REQ-INSTALL-107, REQ-INSTALL-108, REQ-INSTALL-129, REQ-INSTALL-130, REQ-INSTALL-139, REQ-INSTALL-140, REQ-INSTALL-149, REQ-INSTALL-150, REQ-INSTALL-154, REQ-SIGN-62, REQ-SIGN-63, REQ-SIGN-68, REQ-UPDATE-16 |
| [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md) | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-28 | in force | R18.2, R22.16, REQ-CONFIG-22, REQ-CONTAINER-2, REQ-CONTAINER-3, REQ-CONTAINER-4, REQ-CONTAINER-9, REQ-CONTAINER-10, REQ-CONTAINER-32, REQ-DEP-38, REQ-DEP-39, REQ-DEP-40, REQ-DEP-41, REQ-DEP-42, REQ-DEP-43, REQ-DEP-44, REQ-DEP-45, REQ-DEP-46, REQ-DEP-47, REQ-DEP-48, REQ-DEP-49, REQ-DEP-156, REQ-DEP-157, REQ-DEP-162, REQ-DEP-289, REQ-FORMAT-12, REQ-FORMAT-13, REQ-FORMAT-131, REQ-FORMAT-132, REQ-FORMAT-133, REQ-FORMAT-134, REQ-FORMAT-135, REQ-FORMAT-136, REQ-FORMAT-137, REQ-FORMAT-138, REQ-FORMAT-139, REQ-FORMAT-140, REQ-FORMAT-141, REQ-FORMAT-142, REQ-FORMAT-143, REQ-FORMAT-144, REQ-FORMAT-145, REQ-FORMAT-146, REQ-FORMAT-147, REQ-FORMAT-148, REQ-FORMAT-149, REQ-FORMAT-150, REQ-FORMAT-151, REQ-FORMAT-152, REQ-FORMAT-153, REQ-FORMAT-154, REQ-FORMAT-155, REQ-FORMAT-156, REQ-FORMAT-157, REQ-FORMAT-158, REQ-FORMAT-159, REQ-FORMAT-160, REQ-FORMAT-161, REQ-FORMAT-162, REQ-FORMAT-164, REQ-FORMAT-249, REQ-FORMAT-250, REQ-FORMAT-254, REQ-MODULE-49, REQ-SCAN-62, REQ-SEC-25, REQ-SEC-252, REQ-SIGN-201, REQ-SIGN-202, REQ-SIGN-220, REQ-SIGN-221 |
| [0136](../decisions/0136-varlink-synchronous-for-the-network-manager-s-model.md) | amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); amended 2026-12-30 | in force | REQ-BUS-30, REQ-BUS-80, REQ-BUS-81, REQ-BUS-82, REQ-BUS-83, REQ-BUS-84, REQ-BUS-85, REQ-BUS-86, REQ-BUS-87, REQ-BUS-88, REQ-BUS-168, REQ-BUS-169, REQ-FIREWALL-230, REQ-NAMESPACE-4, REQ-NET-285, REQ-NET-286, REQ-NET-287, REQ-NET-288, REQ-NET-289, REQ-NET-290, REQ-NET-291, REQ-NET-292, REQ-NET-293, REQ-NET-294, REQ-NET-295, REQ-NET-296, REQ-NET-297, REQ-NET-298, REQ-NET-299, REQ-NET-300, REQ-NET-301, REQ-NET-302, REQ-NET-303, REQ-NET-304, REQ-NET-305, REQ-NET-306, REQ-NET-307, REQ-NET-308, REQ-NET-309, REQ-NET-310, REQ-NET-311, REQ-NET-312, REQ-NET-313, REQ-NET-314, REQ-NET-315, REQ-NET-316, REQ-NET-317, REQ-NET-318, REQ-NET-319, REQ-NET-320, REQ-NET-321, REQ-NET-322, REQ-NET-323, REQ-NET-324, REQ-NET-325, REQ-NET-326, REQ-NET-327, REQ-NET-668, REQ-NET-669, REQ-NET-810, REQ-PERM-66, REQ-PERM-169, REQ-SERVING-2, REQ-SERVING-4, REQ-SERVING-5, REQ-SERVING-7, REQ-SERVING-10, REQ-STATUS-17 |
| [0137](../decisions/0137-dhcpv4-a-state-machine-of-atomos-s-own.md) | amended 2026-12-30 | proposed | REQ-DHCP-1, REQ-DHCP-2, REQ-DHCP-3, REQ-DHCP-4, REQ-IDS-39, REQ-NET-328, REQ-NET-329, REQ-NET-330, REQ-NET-331, REQ-NET-332, REQ-NET-333, REQ-NET-334, REQ-NET-335, REQ-NET-336, REQ-NET-337, REQ-NET-338, REQ-NET-339, REQ-NET-340, REQ-NET-341, REQ-NET-342, REQ-NET-343, REQ-NET-344, REQ-NET-345, REQ-NET-346, REQ-NET-347, REQ-NET-348, REQ-NET-349, REQ-NET-350, REQ-NET-351, REQ-NET-352, REQ-NET-353, REQ-NET-354, REQ-NET-355, REQ-NET-356, REQ-NET-357, REQ-NET-358, REQ-NET-359, REQ-NET-360, REQ-NET-361, REQ-NET-362, REQ-NET-363, REQ-NET-364, REQ-NET-365, REQ-NET-366, REQ-NET-367, REQ-NET-368, REQ-NET-369, REQ-NET-370, REQ-NET-371, REQ-NET-372, REQ-NET-373, REQ-NET-374, REQ-NET-375, REQ-NET-376, REQ-NET-377, REQ-NET-378, REQ-NET-675, REQ-NET-676, REQ-NET-677, REQ-NET-678, REQ-NET-679, REQ-NET-754, REQ-NET-845, REQ-NET-846, REQ-NET-847, REQ-NET-872, REQ-NET-873, REQ-NET-874, REQ-NET-875, REQ-NET-876, REQ-TEST-372 |
| [0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md) | amended by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); amended 2026-12-26 | in force | R21.1, R22.4, R22.5, R22.35, R22.46, R22.48, R22.52, REQ-PERM-67, REQ-PERM-68, REQ-PERM-69, REQ-PERM-266, REQ-SYSCALL-12, REQ-SYSCALL-13 |
| [0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md) | amended by [0247](../decisions/0247-the-decode-helper.md), [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md), [0293](../decisions/0293-the-graphics-device-s-five-rules.md), [0350](../decisions/0350-where-a-function-several-programs-need-lives.md), Q-577; amended 2026-12-31 | in force | R3.1, R18.2, R22.15, R22.16, R22.52, REQ-CI-716, REQ-CI-717, REQ-CI-747, REQ-CI-748, REQ-FORMAT-6, REQ-MODULE-196, REQ-NET-10, REQ-NET-809, REQ-OPS-5, REQ-PERM-122, REQ-PERM-123, REQ-PERM-124, REQ-PERM-125, REQ-PERM-126, REQ-PERM-186, REQ-PERM-187, REQ-PERM-188, REQ-PERM-189, REQ-PERM-267, REQ-PERM-293, REQ-SEC-25, REQ-SEC-69, REQ-SEC-82, REQ-SEC-140, REQ-SEC-190, REQ-SEC-191, REQ-SEC-192, REQ-SEC-193, REQ-SEC-194, REQ-SEC-195, REQ-SEC-196, REQ-SEC-197, REQ-SEC-198, REQ-SEC-199, REQ-SEC-200, REQ-SEC-201, REQ-SEC-202, REQ-SEC-207, REQ-SEC-209, REQ-SYSCALL-8, REQ-SYSCALL-30, REQ-SYSCALL-75, REQ-SYSCALL-76, REQ-SYSCALL-77, REQ-SYSCALL-78, REQ-SYSCALL-79, REQ-SYSCALL-80, REQ-SYSCALL-81, REQ-SYSCALL-82 |
| [0140](../decisions/0140-long-work-is-one-kit-operation-and-writes-outlive-the-window.md) | amended by [0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md), [0335](../decisions/0335-every-app-s-long-work-runs-in-one-operations-service-of-the-person-s.md) | in force | R7.1, R12.3, R23.1, R23.5, REQ-PDF-231 |
| [0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md) | amended by Q-425, Q-427; amended 2026-12-22 | in force | REQ-CLUSTER-92, REQ-CLUSTER-151, REQ-CONFIG-169, REQ-CONFIG-433, REQ-CONFIG-435, REQ-CONFIG-476, REQ-CONFIG-477, REQ-CONFIG-478, REQ-FLEET-138, REQ-IMAGE-11, REQ-IMAGE-16, REQ-IMAGE-27, REQ-IMAGE-30, REQ-IMAGE-54, REQ-IMAGE-73, REQ-IMAGE-74, REQ-IMAGE-75, REQ-IMAGE-76, REQ-IMAGE-77, REQ-IMAGE-78, REQ-IMAGE-79, REQ-IMAGE-80, REQ-IMAGE-81, REQ-IMAGE-82, REQ-IMAGE-83, REQ-IMAGE-84, REQ-IMAGE-112, REQ-IMAGE-115, REQ-IMAGE-147, REQ-IMAGE-148, REQ-IMAGE-157, REQ-IMAGE-158, REQ-IMAGE-273, REQ-INSTALL-9, REQ-INSTALL-10, REQ-INSTALL-11, REQ-INSTALL-12, REQ-INSTALL-13, REQ-INSTALL-14, REQ-INSTALL-15, REQ-INSTALL-16, REQ-INSTALL-17, REQ-INSTALL-18, REQ-INSTALL-19, REQ-INSTALL-20, REQ-INSTALL-21, REQ-INSTALL-27, REQ-INSTALL-28, REQ-INSTALL-29, REQ-INSTALL-40, REQ-INSTALL-49, REQ-INSTALL-56, REQ-INSTALL-77, REQ-SCAN-87, REQ-SIGN-168, REQ-VM-15, REQ-VM-22, REQ-VM-27, REQ-VM-28, REQ-VM-53 |
| [0143](../decisions/0143-the-sound-recorder-s-capture-settings.md) | amended by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); amended 2026-12-26 | in force | R18.7, R22.18, R22.19 |
| [0144](../decisions/0144-test-programs-side-by-side.md) | amended by [0427](../decisions/0427-quality-assurance-and-integration-as-one-whole.md); amended 2026-12-28 | in force | REQ-CI-8, REQ-CI-66, REQ-CI-346, REQ-CI-358, REQ-CI-391, REQ-CI-399, REQ-CI-400, REQ-CI-402, REQ-CI-403, REQ-CI-404, REQ-CI-405, REQ-CI-406, REQ-CI-407, REQ-CI-408, REQ-CI-409, REQ-CI-410, REQ-CI-416, REQ-CI-562, REQ-CI-610, REQ-CI-611, REQ-CI-612, REQ-CI-613, REQ-CI-614, REQ-CI-663, REQ-CI-665, REQ-CI-672, REQ-CI-673, REQ-CI-6108, REQ-CI-6130 |
| [0145](../decisions/0145-the-pppoe-client.md) | amended 2026-12-27 | in force | REQ-CRYPTO-208, REQ-NET-109, REQ-NET-110, REQ-NET-111, REQ-NET-112, REQ-NET-113, REQ-NET-114, REQ-NET-115, REQ-NET-116, REQ-NET-117, REQ-NET-118, REQ-NET-119, REQ-NET-120, REQ-NET-121, REQ-NET-122, REQ-NET-123, REQ-NET-124, REQ-NET-125, REQ-NET-126, REQ-NET-127, REQ-NET-128, REQ-NET-129, REQ-NET-130, REQ-NET-131, REQ-NET-132, REQ-NET-133, REQ-NET-134, REQ-NET-135, REQ-NET-136, REQ-NET-137, REQ-NET-138, REQ-NET-139, REQ-NET-140, REQ-NET-141, REQ-NET-142, REQ-NET-143, REQ-NET-144, REQ-NET-145, REQ-NET-146, REQ-NET-147, REQ-NET-148, REQ-NET-149, REQ-NET-150, REQ-NET-151, REQ-NET-152, REQ-NET-153, REQ-NET-154, REQ-NET-155, REQ-NET-156, REQ-NET-157, REQ-NET-158, REQ-NET-159, REQ-NET-160, REQ-NET-161, REQ-NET-162, REQ-NET-163, REQ-NET-164, REQ-NET-165, REQ-NET-166, REQ-NET-167, REQ-NET-168, REQ-NET-169, REQ-NET-170, REQ-NET-171, REQ-NET-172, REQ-NET-173, REQ-NET-174, REQ-NET-175, REQ-NET-176, REQ-NET-177, REQ-NET-178, REQ-NET-179, REQ-NET-180, REQ-NET-181, REQ-NET-182, REQ-NET-325, REQ-NET-842, REQ-PPPOE-1, REQ-PPPOE-5, REQ-PPPOE-6, REQ-PPPOE-7, REQ-PPPOE-12, REQ-SYSCALL-4, REQ-TEST-48, REQ-TEST-49, REQ-TEST-50, REQ-TEST-51, REQ-TEST-52 |
| [0147](../decisions/0147-a-feed-is-current-by-its-content.md) | amended by [0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md), [0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md); amended 2026-12-27 | in force | REQ-CI-6242, REQ-DEP-274, REQ-DEP-292, REQ-SCAN-11, REQ-SCAN-18, REQ-SCAN-19, REQ-SCAN-24, REQ-SCAN-25, REQ-SCAN-26, REQ-SCAN-27, REQ-SCAN-28, REQ-SCAN-29, REQ-SCAN-30, REQ-SCAN-31, REQ-SCAN-32, REQ-SCAN-33, REQ-SCAN-34, REQ-SCAN-35, REQ-SCAN-36, REQ-SCAN-37, REQ-SCAN-38, REQ-SCAN-39, REQ-SCAN-40, REQ-SCAN-44, REQ-SCAN-70, REQ-SIGN-223 |
| [0148](../decisions/0148-k3s-the-cluster-of-a-site.md) | amended by [0320](../decisions/0320-the-schema-registry-described-beside-the-reader-s-types.md); amended 2026-12-30 | in force | REQ-CLUSTER-321, REQ-UNBOUND-17, REQ-UPDATE-231, REQ-UPDATE-232, REQ-UPDATE-238, REQ-UPDATE-239, REQ-UPDATE-248, REQ-UPDATE-249 |
| [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md) | amended by [0023](../decisions/0023-the-command-line-shows-and-says.md), [0381](../decisions/0381-atomos-reactor-the-one-i-o-engine.md), Q-346; amended 2026-12-31 | in force | REQ-BUS-155, REQ-BUS-170, REQ-CI-540, REQ-CI-541, REQ-CI-542, REQ-CI-6252, REQ-DEP-2, REQ-DEP-5, REQ-DEP-119, REQ-DEP-120, REQ-DEP-121, REQ-DEP-122, REQ-DEP-123, REQ-DEP-124, REQ-DEP-248, REQ-SERVING-1, REQ-SERVING-6, REQ-SERVING-8, REQ-SERVING-9, REQ-WATCH-1, REQ-WATCH-2, REQ-WATCH-3, REQ-WATCH-4, REQ-WATCH-5, REQ-WATCH-6, REQ-WATCH-7, REQ-WATCH-8, REQ-WATCH-9, REQ-WATCH-10, REQ-WATCH-11, REQ-WATCH-12 |
| [0150](../decisions/0150-atomos-dbus.md) | amended by [0228](../decisions/0228-the-d-bus-broker-s-core.md), [0342](../decisions/0342-one-reader-of-desktop-entries.md), [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); amended 2026-12-30 | in force | R14.1, R14.2, REQ-BUS-1, REQ-BUS-2, REQ-BUS-3, REQ-BUS-4, REQ-BUS-8, REQ-BUS-12, REQ-BUS-13, REQ-BUS-14, REQ-BUS-15, REQ-BUS-16, REQ-BUS-17, REQ-BUS-18, REQ-BUS-19, REQ-BUS-20, REQ-BUS-21, REQ-BUS-22, REQ-BUS-23, REQ-BUS-24, REQ-BUS-25, REQ-BUS-26, REQ-BUS-27, REQ-BUS-28, REQ-BUS-29, REQ-BUS-30, REQ-BUS-31, REQ-BUS-32, REQ-BUS-33, REQ-BUS-34, REQ-BUS-96, REQ-BUS-116, REQ-BUS-155, REQ-BUS-156, REQ-BUS-157, REQ-BUS-159, REQ-BUS-160, REQ-BUS-161, REQ-BUS-162, REQ-BUS-163, REQ-BUS-164, REQ-BUS-165, REQ-BUS-166, REQ-BUS-167, REQ-CI-532, REQ-DEP-64, REQ-DEP-164, REQ-DEP-197, REQ-FORMAT-221, REQ-NAMESPACE-5, REQ-NAMESPACE-7, REQ-NAMESPACE-11, REQ-VAULT-131, REQ-VAULT-137, REQ-VAULT-288, REQ-VAULT-289, REQ-VAULT-290, REQ-VAULT-291 |
| [0151](../decisions/0151-vrrp-a-state-machine-of-atomos-s-own.md) | - | proposed | REQ-CLUSTER-256, REQ-CLUSTER-257, REQ-NET-28, REQ-NET-683, REQ-NET-704, REQ-NET-854, REQ-NET-855, REQ-NET-856, REQ-NET-857, REQ-NET-858, REQ-NET-859, REQ-NET-860 |
| [0152](../decisions/0152-layer-isolation.md) | amended by [0464](../decisions/0464-when-memory-runs-out-the-system-and-running-work-are-kept.md); amended 2026-12-31 | in force | R22.64, REQ-BOOT-209, REQ-BOOT-210, REQ-BOOT-211, REQ-BOOT-212, REQ-BOOT-213, REQ-BOOT-214, REQ-BOOT-215, REQ-BOOT-220, REQ-BOOT-221, REQ-BOOT-223, REQ-BOOT-224, REQ-BOOT-225, REQ-BOOT-226, REQ-BOOT-227, REQ-BOOT-231, REQ-BOOT-244, REQ-BOOT-270, REQ-TEST-863, REQ-TEST-894, REQ-VAULT-85, REQ-VAULT-367 |
| [0153](../decisions/0153-the-network-time-protocol-adopted-from-ntp-proto.md) | amended 2026-12-31 | in force | REQ-DEP-125, REQ-DEP-126, REQ-TIME-2, REQ-TIME-3, REQ-TIME-4, REQ-TIME-5, REQ-TIME-6, REQ-TIME-7, REQ-TIME-8, REQ-TIME-9, REQ-TIME-10, REQ-TIME-11, REQ-TIME-12, REQ-TIME-13, REQ-TIME-14, REQ-TIME-15, REQ-TIME-16, REQ-TIME-17, REQ-TIME-18, REQ-TIME-19, REQ-TIME-20, REQ-TIME-21, REQ-TIME-34, REQ-TIME-36, REQ-TIME-38, REQ-TIME-44, REQ-TIME-69, REQ-TIME-133, REQ-TIME-134, REQ-TIME-135, REQ-TIME-239 |
| [0154](../decisions/0154-one-taxonomy-of-findings.md) | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended 2026-12-29 | in force | REQ-BACKUP-39, REQ-BACKUP-150, REQ-BUILD-249, REQ-BUILD-250, REQ-BUILD-251, REQ-BUILD-279, REQ-CLI-42, REQ-CLI-114, REQ-CLI-161, REQ-CLI-227, REQ-CLI-228, REQ-CLUSTER-16, REQ-CLUSTER-17, REQ-CLUSTER-18, REQ-CLUSTER-19, REQ-CLUSTER-20, REQ-CLUSTER-21, REQ-CLUSTER-120, REQ-CLUSTER-144, REQ-CLUSTER-145, REQ-CLUSTER-166, REQ-CLUSTER-194, REQ-CLUSTER-226, REQ-CLUSTER-273, REQ-CONFIG-72, REQ-CONFIG-85, REQ-CONFIG-86, REQ-CONFIG-87, REQ-CONFIG-88, REQ-CONFIG-89, REQ-CONFIG-90, REQ-CONFIG-91, REQ-CONFIG-92, REQ-CONFIG-93, REQ-CONFIG-170, REQ-CONFIG-171, REQ-CONFIG-172, REQ-CONFIG-173, REQ-CONFIG-174, REQ-CONFIG-175, REQ-CONFIG-176, REQ-CONFIG-177, REQ-CONFIG-178, REQ-CONFIG-179, REQ-CONFIG-180, REQ-CONFIG-181, REQ-CONFIG-182, REQ-CONFIG-183, REQ-CONFIG-184, REQ-CONFIG-185, REQ-CONFIG-186, REQ-CONFIG-187, REQ-CONFIG-188, REQ-CONFIG-325, REQ-CONFIG-350, REQ-CONFIG-358, REQ-CONFIG-359, REQ-CONFIG-360, REQ-CONFIG-381, REQ-CONFIG-382, REQ-CONFIG-383, REQ-CONFIG-410, REQ-CONFIG-412, REQ-CONFIG-416, REQ-CONFIG-426, REQ-CONFIG-428, REQ-CONFIG-429, REQ-CONFIG-481, REQ-CONFIG-557, REQ-CONFIG-590, REQ-CONFIG-719, REQ-DOCS-73, REQ-DOCS-84, REQ-DOCS-169, REQ-ECOSYSTEM-7, REQ-INSTALL-6, REQ-OBSERVE-57, REQ-OBSERVE-206, REQ-OBSERVE-369, REQ-PLANE-13, REQ-RESOURCE-34, REQ-RESOURCE-72, REQ-RESOURCE-75, REQ-RISK-3, REQ-SEC-28, REQ-SERVICES-14, REQ-STATUS-11, REQ-STORAGE-65, REQ-STORAGE-164, REQ-TEST-382, REQ-VAULT-214, REQ-VAULT-292 |
| [0156](../decisions/0156-simplification-audit-first-measured-cuts.md) | amended 2026-12-31 | in force | REQ-BUILD-121, REQ-CLI-11, REQ-CLI-12, REQ-CLI-14, REQ-CLI-15, REQ-CLI-16, REQ-CLI-18, REQ-CLI-19, REQ-CLI-20, REQ-CLI-21, REQ-CLI-22, REQ-CLI-23, REQ-CLI-24, REQ-CLI-25, REQ-CLI-26, REQ-CLI-28, REQ-CLI-29, REQ-CLI-30, REQ-CLI-31, REQ-CLI-32, REQ-CLI-33, REQ-CLI-34, REQ-CLI-35, REQ-CLI-36, REQ-CLI-37, REQ-CLI-38, REQ-CLI-39, REQ-CLI-40, REQ-CLI-121, REQ-CLI-123, REQ-CLI-162, REQ-CLI-168, REQ-CRYPTO-41, REQ-CRYPTO-145, REQ-CRYPTO-146, REQ-CRYPTO-149, REQ-CRYPTO-218, REQ-DEP-4, REQ-INSTALL-22, REQ-INSTALL-35, REQ-INSTALL-74, REQ-NETLINK-32, REQ-TEST-331, REQ-TEST-351, REQ-VAULT-41, REQ-VAULT-42, REQ-VAULT-43, REQ-VAULT-44, REQ-VAULT-45, REQ-VAULT-46, REQ-VAULT-47, REQ-VAULT-49, REQ-VAULT-50 |
| [0157](../decisions/0157-kernel-mode-setting-through-atomos-syscall.md) | amended 2026-12-28 | in force | REQ-BOOT-148, REQ-CI-523, REQ-CI-524, REQ-CI-525, REQ-CI-542, REQ-CI-571, REQ-CI-587, REQ-SYSCALL-33, REQ-SYSCALL-34, REQ-SYSCALL-35, REQ-SYSCALL-36, REQ-SYSCALL-37, REQ-SYSCALL-38, REQ-SYSCALL-39, REQ-SYSCALL-40, REQ-SYSCALL-41, REQ-SYSCALL-42, REQ-SYSCALL-43, REQ-SYSCALL-44, REQ-SYSCALL-45, REQ-SYSCALL-46, REQ-SYSCALL-47, REQ-SYSCALL-48, REQ-SYSCALL-49, REQ-TEST-53 |
| [0158](../decisions/0158-the-postgresql-pooler.md) | amended 2026-12-24 | in force | REQ-CLUSTER-124, REQ-CLUSTER-157, REQ-CLUSTER-158, REQ-CLUSTER-199, REQ-CLUSTER-202, REQ-CLUSTER-203, REQ-CLUSTER-204, REQ-CLUSTER-227, REQ-CONFIG-443, REQ-CRYPTO-194, REQ-CRYPTO-195, REQ-DATABASE-2, REQ-DATABASE-3, REQ-DATABASE-4, REQ-DATABASE-5, REQ-DATABASE-6, REQ-DATABASE-7, REQ-DATABASE-8, REQ-DATABASE-9, REQ-DATABASE-10, REQ-DATABASE-11, REQ-DATABASE-12, REQ-DATABASE-13, REQ-DATABASE-14, REQ-DATABASE-15, REQ-DATABASE-16, REQ-DATABASE-17, REQ-DATABASE-18, REQ-DATABASE-19, REQ-DATABASE-20, REQ-DATABASE-21, REQ-DATABASE-22, REQ-DATABASE-23, REQ-DATABASE-24, REQ-DATABASE-25, REQ-DATABASE-26, REQ-DATABASE-27, REQ-DATABASE-28, REQ-DATABASE-29, REQ-DATABASE-30, REQ-DATABASE-31, REQ-DATABASE-32, REQ-DATABASE-33, REQ-DATABASE-34, REQ-DATABASE-35, REQ-DATABASE-36, REQ-DATABASE-37, REQ-DATABASE-38, REQ-DATABASE-39, REQ-DATABASE-40, REQ-DATABASE-41, REQ-DATABASE-42, REQ-DATABASE-43, REQ-DATABASE-44, REQ-DATABASE-45, REQ-DATABASE-46, REQ-DATABASE-47, REQ-DATABASE-48, REQ-DATABASE-49, REQ-DATABASE-50, REQ-DATABASE-51, REQ-DATABASE-52, REQ-DATABASE-60, REQ-DATABASE-61, REQ-DATABASE-109, REQ-DATABASE-110, REQ-DATABASE-112, REQ-DATABASE-113, REQ-DATABASE-130, REQ-DATABASE-139, REQ-DATABASE-140, REQ-DATABASE-141, REQ-DATABASE-142, REQ-DATABASE-143, REQ-DATABASE-144, REQ-DATABASE-145, REQ-DATABASE-146, REQ-DATABASE-147, REQ-DATABASE-148, REQ-DATABASE-149, REQ-DATABASE-150, REQ-DATABASE-151, REQ-DATABASE-152, REQ-DATABASE-153, REQ-DATABASE-154, REQ-DATABASE-155, REQ-DATABASE-194, REQ-DATABASE-196, REQ-IDENTITY-179, REQ-NET-637, REQ-SEC-168, REQ-SYSCALL-64, REQ-TEST-388, REQ-TEST-389 |
| [0159](../decisions/0159-the-dependency-model-s-engine.md) | amended 2026-12-31 | in force | REQ-BUILD-61, REQ-BUILD-63, REQ-BUILD-67, REQ-BUILD-252, REQ-BUILD-253, REQ-BUILD-254, REQ-BUILD-255, REQ-BUILD-256, REQ-BUILD-257, REQ-BUILD-258, REQ-BUILD-259, REQ-BUILD-260, REQ-BUILD-261, REQ-BUILD-262, REQ-BUILD-263, REQ-BUILD-264, REQ-BUILD-265, REQ-BUILD-266, REQ-BUILD-267, REQ-BUILD-268, REQ-BUILD-269, REQ-BUILD-383, REQ-CI-691, REQ-CI-784, REQ-ENGINE-11, REQ-MIGRATIONS-34, REQ-MIGRATIONS-64, REQ-MODULE-27, REQ-MODULE-28 |
| [0160](../decisions/0160-three-retention-classes.md) | amended by [0445](../decisions/0445-one-privacy-concept-every-kind-of-data-about-a-person-declared-once.md); amended 2026-12-31 | in force | REQ-CONFIG-106, REQ-CONFIG-189, REQ-CONFIG-190, REQ-CONFIG-191, REQ-CONFIG-192, REQ-CONFIG-193, REQ-CONFIG-611, REQ-CONFIG-634, REQ-CONFIG-636, REQ-NET-91, REQ-OBSERVE-12, REQ-OBSERVE-58, REQ-OBSERVE-59, REQ-OBSERVE-60, REQ-OBSERVE-61, REQ-OBSERVE-137, REQ-OBSERVE-297, REQ-OBSERVE-322, REQ-OBSERVE-323, REQ-OBSERVE-325, REQ-TIME-22, REQ-TIME-78, REQ-TIME-141, REQ-UPDATE-103 |
| [0161](../decisions/0161-graded-containment.md) | amended by [0379](../decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md); amended 2026-12-25 | in force | REQ-FIREWALL-78, REQ-FIREWALL-79, REQ-FIREWALL-80, REQ-FIREWALL-81, REQ-FIREWALL-185, REQ-FIREWALL-186, REQ-FIREWALL-187, REQ-FLEET-31, REQ-OBSERVE-239, REQ-PERM-285, REQ-SEC-164, REQ-SEC-165, REQ-SEC-166, REQ-SEC-167 |
| [0162](../decisions/0162-one-software-advisory-step.md) | amended by [0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md), [0416](../decisions/0416-no-firmware-updates-before-1-0.md); amended 2026-12-28 | in force | REQ-BUILD-270, REQ-BUILD-271, REQ-CLI-42, REQ-CLI-43, REQ-CLI-44, REQ-CLI-100, REQ-CLI-114, REQ-CONFIG-72, REQ-CONFIG-74, REQ-CONFIG-173, REQ-CONFIG-325, REQ-DEP-210, REQ-IMAGE-190, REQ-SCAN-6, REQ-SCAN-9, REQ-SCAN-41, REQ-SCAN-42, REQ-SCAN-43, REQ-SCAN-71, REQ-SCAN-72, REQ-SCAN-73, REQ-SCAN-74, REQ-SCAN-75, REQ-SCAN-105, REQ-SCAN-106, REQ-SCAN-148, REQ-SCAN-149, REQ-SCAN-150, REQ-SEC-281, REQ-SEC-282 |
| [0200](../decisions/0200-the-ci-in-rust.md) | amended by [0271](../decisions/0271-dns-s-wire-format-read-once.md), [0273](../decisions/0273-debian-s-formats-read-once.md), [0307](../decisions/0307-atomos-ledger-the-one-log-engine.md), [0358](../decisions/0358-what-stops-a-landing.md), [0424](../decisions/0424-how-a-change-lands.md), [0427](../decisions/0427-quality-assurance-and-integration-as-one-whole.md); amended 2027-01-01 | in force | REQ-BUILD-602, REQ-CI-4, REQ-CI-12, REQ-CI-13, REQ-CI-15, REQ-CI-21, REQ-CI-22, REQ-CI-23, REQ-CI-66, REQ-CI-68, REQ-CI-330, REQ-CI-343, REQ-CI-344, REQ-CI-345, REQ-CI-346, REQ-CI-347, REQ-CI-348, REQ-CI-349, REQ-CI-350, REQ-CI-351, REQ-CI-352, REQ-CI-353, REQ-CI-354, REQ-CI-355, REQ-CI-356, REQ-CI-357, REQ-CI-358, REQ-CI-359, REQ-CI-360, REQ-CI-361, REQ-CI-363, REQ-CI-364, REQ-CI-365, REQ-CI-366, REQ-CI-367, REQ-CI-368, REQ-CI-369, REQ-CI-370, REQ-CI-376, REQ-CI-377, REQ-CI-379, REQ-CI-380, REQ-CI-381, REQ-CI-382, REQ-CI-383, REQ-CI-384, REQ-CI-386, REQ-CI-387, REQ-CI-388, REQ-CI-389, REQ-CI-390, REQ-CI-392, REQ-CI-393, REQ-CI-394, REQ-CI-397, REQ-CI-398, REQ-CI-523, REQ-CI-525, REQ-CI-597, REQ-CI-610, REQ-CI-611, REQ-CI-612, REQ-CI-613, REQ-CI-614, REQ-CI-622, REQ-CI-663, REQ-CI-664, REQ-CI-665, REQ-CI-666, REQ-CI-686, REQ-CI-716, REQ-CI-736, REQ-CI-749, REQ-CI-773, REQ-CI-774, REQ-CI-785, REQ-CI-787, REQ-CI-6110, REQ-CI-6111, REQ-CI-6118, REQ-CI-6186, REQ-CI-6197, REQ-CI-6211, REQ-CI-6235, REQ-CI-6247, REQ-CI-6248, REQ-DEP-1, REQ-DEP-10, REQ-DEP-188, REQ-DOCS-3, REQ-SYSCALL-69 |
| [0201](../decisions/0201-the-location-service.md) | amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md), [0413](../decisions/0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md); amended 2026-12-28 | proposed | R1.4, R22.35, REQ-BUS-127, REQ-BUS-129, REQ-CONFIG-398, REQ-CONFIG-399, REQ-CONFIG-400, REQ-CONFIG-401, REQ-CONFIG-402, REQ-CONFIG-403, REQ-IMAGE-283, REQ-NET-721, REQ-PERM-102, REQ-PERM-103, REQ-PERM-104, REQ-PERM-105, REQ-PERM-106, REQ-PERM-107, REQ-PERM-108, REQ-PERM-286 |
| [0202](../decisions/0202-atomos-s-own-power-service.md) | amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md), [0327](../decisions/0327-who-acts-on-the-service-manager.md), [0448](../decisions/0448-a-machine-whose-battery-discharges-is-on-battery.md); amended 2026-12-30 | in force | R21.4, REQ-BUS-132, REQ-IMAGE-200, REQ-IMAGE-201, REQ-PERM-149, REQ-PERM-170, REQ-POWER-1, REQ-POWER-5, REQ-POWER-21, REQ-POWER-23, REQ-SEC-210, REQ-SEC-211, REQ-STATUS-21 |
| [0203](../decisions/0203-udf-mounted-read-only.md) | amended by [0293](../decisions/0293-the-graphics-device-s-five-rules.md); amended 2026-12-24 | in force | REQ-IMAGE-220, REQ-PERIPHERAL-22, REQ-PERIPHERAL-30, REQ-PERIPHERAL-31, REQ-PERIPHERAL-86, REQ-PERIPHERAL-87, REQ-PERIPHERAL-89, REQ-PERIPHERAL-111, REQ-SEC-61, REQ-SEC-62, REQ-SEC-106, REQ-STORAGE-130, REQ-STORAGE-131 |
| [0204](../decisions/0204-giac-through-caseval-in-a-helper-process.md) | amended 2026-12-28 | in force | R6.3, R22.1, REQ-DEP-244, REQ-DEP-245, REQ-DEP-246, REQ-SEC-63, REQ-SEC-64, REQ-SEC-65, REQ-SEC-66, REQ-SEC-67, REQ-SEC-68, REQ-SEC-69 |
| [0205](../decisions/0205-the-central-search-s-names-index.md) | amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md), [0366](../decisions/0366-one-percent-encoding-and-one-file-uri.md); amended 2026-12-29 | in force | R3.1, R18.3, R21.6, R21.8, REQ-NUM-14, REQ-PERM-70, REQ-PERM-71, REQ-PERM-72, REQ-PERM-73, REQ-PERM-74, REQ-PERM-75, REQ-PERM-280, REQ-PERM-292, REQ-STORAGE-139, REQ-SYSCALL-9, REQ-SYSCALL-14, REQ-SYSCALL-16, REQ-SYSCALL-17, REQ-SYSCALL-22, REQ-SYSCALL-23, REQ-SYSCALL-30, REQ-SYSCALL-52, REQ-SYSCALL-64, REQ-SYSCALL-65, REQ-SYSCALL-73, REQ-TEXT-1 |
| [0206](../decisions/0206-the-weather-app-and-its-forecast-service.md) | amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); amended 2026-12-25 | proposed | R3.1, R18.3, R18.8, REQ-IMAGE-240, REQ-IMAGE-241, REQ-NET-729 |
| [0207](../decisions/0207-the-time-service.md) | amended by [0295](../decisions/0295-the-journal-kept-by-the-clock-as-set.md); amended 2026-12-31 | in force | REQ-BOOT-166, REQ-BUILD-361, REQ-CLUSTER-37, REQ-CLUSTER-38, REQ-CLUSTER-39, REQ-CLUSTER-40, REQ-CLUSTER-41, REQ-CLUSTER-42, REQ-CLUSTER-43, REQ-CLUSTER-44, REQ-CLUSTER-45, REQ-CLUSTER-46, REQ-CLUSTER-47, REQ-CLUSTER-48, REQ-CLUSTER-49, REQ-CLUSTER-50, REQ-CLUSTER-51, REQ-CLUSTER-70, REQ-FIREWALL-33, REQ-FIREWALL-35, REQ-FIREWALL-200, REQ-IMAGE-202, REQ-MODULE-130, REQ-SIGN-167, REQ-STORAGE-51, REQ-STORAGE-54, REQ-STORAGE-55, REQ-SYSCALL-65, REQ-TIME-1, REQ-TIME-10, REQ-TIME-23, REQ-TIME-24, REQ-TIME-25, REQ-TIME-26, REQ-TIME-27, REQ-TIME-28, REQ-TIME-29, REQ-TIME-30, REQ-TIME-31, REQ-TIME-32, REQ-TIME-33, REQ-TIME-34, REQ-TIME-35, REQ-TIME-36, REQ-TIME-37, REQ-TIME-38, REQ-TIME-39, REQ-TIME-40, REQ-TIME-41, REQ-TIME-42, REQ-TIME-43, REQ-TIME-44, REQ-TIME-45, REQ-TIME-46, REQ-TIME-47, REQ-TIME-48, REQ-TIME-49, REQ-TIME-50, REQ-TIME-51, REQ-TIME-52, REQ-TIME-53, REQ-TIME-54, REQ-TIME-55, REQ-TIME-56, REQ-TIME-57, REQ-TIME-58, REQ-TIME-59, REQ-TIME-60, REQ-TIME-61, REQ-TIME-62, REQ-TIME-63, REQ-TIME-64, REQ-TIME-65, REQ-TIME-66, REQ-TIME-67, REQ-TIME-68, REQ-TIME-69, REQ-TIME-70, REQ-TIME-71, REQ-TIME-72, REQ-TIME-73, REQ-TIME-74, REQ-TIME-75, REQ-TIME-101, REQ-TIME-102, REQ-TIME-103, REQ-TIME-104, REQ-TIME-105, REQ-TIME-106, REQ-TIME-107, REQ-TIME-108, REQ-TIME-109, REQ-TIME-110, REQ-TIME-111, REQ-TIME-112, REQ-TIME-113, REQ-TIME-114, REQ-TIME-115, REQ-TIME-116, REQ-TIME-117, REQ-TIME-118, REQ-TIME-119, REQ-TIME-120, REQ-TIME-121, REQ-TIME-122, REQ-TIME-123, REQ-TIME-124, REQ-TIME-125, REQ-TIME-126, REQ-TIME-127, REQ-TIME-128, REQ-TIME-129, REQ-TIME-130, REQ-TIME-131, REQ-TIME-132, REQ-TIME-135, REQ-TIME-136, REQ-TIME-137, REQ-TIME-138, REQ-TIME-139, REQ-TIME-141, REQ-TIME-234, REQ-TIME-235, REQ-TIME-245, REQ-TIME-247, REQ-TIME-249, REQ-TIME-251, REQ-TIME-262, REQ-TIME-266, REQ-TIME-267, REQ-TIME-268, REQ-TIME-269, REQ-TIME-270, REQ-TIME-271, REQ-TIME-272, REQ-TIME-273, REQ-TIME-282, REQ-TIME-283, REQ-TIME-284, REQ-TIME-285, REQ-TIME-286, REQ-TPM-13, REQ-UPDATE-196, REQ-UPDATE-197, REQ-UPDATE-212, REQ-UPDATE-243, REQ-VAULT-319, REQ-VAULT-320, REQ-VAULT-321, REQ-VAULT-322 |
| [0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md) | amended by [0335](../decisions/0335-every-app-s-long-work-runs-in-one-operations-service-of-the-person-s.md), [0464](../decisions/0464-when-memory-runs-out-the-system-and-running-work-are-kept.md); amended 2026-12-31 | in force | R7.1, R12.3, R23.1, R23.5, R23.15, REQ-BUS-124, REQ-PDF-231 |
| [0215](../decisions/0215-the-settings-daemon-without-glib.md) | amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md), [0340](../decisions/0340-the-settings-hold-what-a-person-changes-at-run-time.md); amended 2026-12-24 | in force | R14.2, R21.4, R22.4, R22.5, R22.39, REQ-IMAGE-242, REQ-PIPEWIRE-16 |
| [0216](../decisions/0216-a-peer-s-identity-by-its-pidfd.md) | amended 2026-12-30 | in force | R22.35, REQ-DOC-2, REQ-LOGIN-36, REQ-LOGIN-37, REQ-OPS-13, REQ-PERM-68, REQ-PERM-76, REQ-PERM-77, REQ-PERM-78, REQ-PERM-79, REQ-PERM-80, REQ-PERM-81, REQ-PERM-82, REQ-PERM-83, REQ-PERM-98, REQ-PERM-168, REQ-PERM-169, REQ-PERM-171, REQ-PERM-172, REQ-PERM-225, REQ-PERM-233, REQ-PERM-290, REQ-POWER-15, REQ-STATUS-17, REQ-TPM-9, REQ-VAULT-68, REQ-VAULT-70 |
| [0217](../decisions/0217-atomos-system-settings-and-its-page-to-service-map.md) | amended by [0241](../decisions/0241-the-settings-speak-the-pulseaudio-protocol-and-read-accountsservice.md), [0302](../decisions/0302-what-a-machine-says-of-itself.md), [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md), [0340](../decisions/0340-the-settings-hold-what-a-person-changes-at-run-time.md); amended 2026-12-25 | in force | R1.6, REQ-IDENTITY-310, REQ-NET-711, REQ-NET-715, REQ-NET-730 |
| [0219](../decisions/0219-the-compositor-s-privileged-interfaces.md) | amended 2026-12-30 | in force | R21.5, R22.35, R22.37, REQ-BUS-107, REQ-DISPLAY-7, REQ-IMAGE-247, REQ-NAMESPACE-7, REQ-PERM-98 |
| [0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md) | amended by [0253](../decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md), [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); amended 2027-01-01 | in force | R18.7, R22.18, R22.19, R22.47, REQ-IMAGE-144, REQ-IMAGE-233, REQ-IMAGE-234, REQ-IMAGE-375, REQ-LOGIN-59, REQ-MODULE-29, REQ-MODULE-30, REQ-MODULE-31, REQ-MODULE-32, REQ-MODULE-33, REQ-MODULE-34, REQ-MODULE-35, REQ-MODULE-36, REQ-MODULE-37, REQ-MODULE-253, REQ-MODULE-254, REQ-PERIPHERAL-27, REQ-SEC-70, REQ-SEC-71, REQ-SEC-72 |
| [0222](../decisions/0222-input-methods.md) | amended 2026-12-28 | in force | R22.34, R22.37, REQ-TEST-418 |
| [0223](../decisions/0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md) | amended by [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md), [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md), [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); amended 2026-12-30 | in force | R6.1, R22.17, R22.18, R22.20, R22.22, REQ-IMAGE-243, REQ-PERIPHERAL-108, REQ-PERM-167, REQ-TEST-425 |
| [0224](../decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md) | amended by [0248](../decisions/0248-the-project-file-is-openraster-with-atomos-s-namespace.md), [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); amended 2026-12-27 | in force | R22.23, R22.60, REQ-PRINT-1, REQ-PRINT-2, REQ-PRINT-3, REQ-PRINT-4, REQ-PRINT-5, REQ-PRINT-6, REQ-PRINT-7, REQ-PRINT-8, REQ-PRINT-9, REQ-PRINT-10, REQ-PRINT-11, REQ-PRINT-12, REQ-PRINT-13, REQ-PRINT-14, REQ-PRINT-15, REQ-PRINT-16, REQ-PRINT-17, REQ-PRINT-18, REQ-PRINT-19, REQ-PRINT-20, REQ-PRINT-21, REQ-PRINT-22, REQ-PRINT-23, REQ-PRINT-41, REQ-PRINT-74, REQ-PRINT-75, REQ-PRINT-79, REQ-PRINT-80, REQ-PRINT-81, REQ-PRINT-82, REQ-PRINT-84, REQ-PRINT-120 |
| [0225](../decisions/0225-the-fluidity-harness.md) | amended by [0343](../decisions/0343-the-statistics-of-every-measurement.md); amended 2026-12-26 | in force | R1.7, R20.3, R22.12, R22.53, REQ-CI-632, REQ-CI-661, REQ-CI-662, REQ-DEP-232, REQ-TEST-54, REQ-TEST-55, REQ-TEST-56, REQ-TEST-57, REQ-TEST-58, REQ-TEST-59, REQ-TEST-60, REQ-TEST-61, REQ-TEST-62, REQ-TEST-63, REQ-TEST-64, REQ-TEST-65, REQ-TEST-66, REQ-TEST-67, REQ-TEST-68, REQ-TEST-69, REQ-TEST-70, REQ-TEST-71, REQ-TEST-72, REQ-TEST-73, REQ-TEST-74, REQ-TEST-75, REQ-TEST-76, REQ-TEST-410, REQ-TEST-421 |
| [0226](../decisions/0226-bluetooth-pairs-only-at-the-person-s-word.md) | amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); amended 2026-12-23 | in force | REQ-MODULE-38, REQ-MODULE-255, REQ-PERIPHERAL-28, REQ-PERIPHERAL-32, REQ-PERIPHERAL-33, REQ-PERIPHERAL-34, REQ-PERIPHERAL-35, REQ-PERIPHERAL-36, REQ-PERIPHERAL-37, REQ-PERIPHERAL-38, REQ-PERIPHERAL-39, REQ-PERIPHERAL-40, REQ-PERIPHERAL-41, REQ-PERIPHERAL-42, REQ-PERIPHERAL-43, REQ-PERIPHERAL-44, REQ-PERIPHERAL-45, REQ-PERIPHERAL-46, REQ-PERIPHERAL-47, REQ-PERIPHERAL-48, REQ-PERIPHERAL-49, REQ-PERIPHERAL-50, REQ-PERIPHERAL-51, REQ-PERIPHERAL-52, REQ-PERIPHERAL-53, REQ-PERIPHERAL-54, REQ-PERIPHERAL-55, REQ-PERIPHERAL-56, REQ-PERIPHERAL-57, REQ-PERIPHERAL-58, REQ-PERIPHERAL-59, REQ-PERIPHERAL-60, REQ-PERIPHERAL-109, REQ-PERM-193, REQ-PERM-194, REQ-PERM-195, REQ-PERM-256, REQ-PERM-257, REQ-SEC-73, REQ-SEC-74, REQ-STORAGE-51, REQ-STORAGE-53, REQ-STORAGE-78 |
| [0227](../decisions/0227-the-portal-front-end-is-atomos-s-own.md) | amended by [0298](../decisions/0298-development-environments.md); amended 2026-12-27 | in force in part; superseded in part by [0398](../decisions/0398-a-person-s-preferences-one-typed-file-per-program-written-whole-and-watched-no-service.md) | R1.4, R18.5, REQ-DOC-2, REQ-DOC-4, REQ-ENV-24, REQ-ENV-35, REQ-IMAGE-245, REQ-IMAGE-246, REQ-PERM-78, REQ-PERM-84, REQ-PERM-85, REQ-PERM-86, REQ-PERM-87, REQ-PERM-92, REQ-PERM-97, REQ-PERM-98, REQ-PERM-173, REQ-PERM-174, REQ-PERM-175, REQ-PERM-176, REQ-PERM-177, REQ-PERM-178, REQ-PERM-179, REQ-PERM-180, REQ-SEC-174 |
| [0228](../decisions/0228-the-d-bus-broker-s-core.md) | amended by [0240](../decisions/0240-the-broker-s-name-ownership-and-each-connection-s-budget.md); amended 2026-12-31 | in force | R14.1, R14.2, REQ-BUS-34, REQ-BUS-35, REQ-BUS-36, REQ-BUS-37, REQ-BUS-38, REQ-BUS-39, REQ-BUS-40, REQ-BUS-41, REQ-BUS-42, REQ-BUS-43, REQ-BUS-44, REQ-BUS-45, REQ-BUS-46, REQ-BUS-47, REQ-BUS-48, REQ-BUS-49, REQ-BUS-50, REQ-BUS-51, REQ-BUS-52, REQ-BUS-53, REQ-BUS-54, REQ-BUS-55, REQ-BUS-56, REQ-BUS-57, REQ-BUS-58, REQ-BUS-59, REQ-BUS-60, REQ-BUS-94, REQ-BUS-96, REQ-BUS-108, REQ-BUS-109, REQ-BUS-114, REQ-BUS-117, REQ-BUS-152, REQ-BUS-157, REQ-BUS-158, REQ-BUS-159, REQ-BUS-170, REQ-LOGIN-172, REQ-PERM-112, REQ-PERM-113, REQ-PERM-114, REQ-PERM-268, REQ-PERM-274, REQ-PERM-281, REQ-PERM-289, REQ-SERVING-4 |
| [0229](../decisions/0229-ssh-keys-are-declared-and-outside-the-home.md) | - | in force | REQ-BUILD-114, REQ-BUILD-115, REQ-BUILD-116, REQ-BUILD-117, REQ-BUILD-118, REQ-BUILD-119, REQ-BUILD-120, REQ-FLEET-140, REQ-IDENTITY-41, REQ-IDENTITY-178, REQ-IDENTITY-209, REQ-LOGIN-92, REQ-LOGIN-126, REQ-LOGIN-127, REQ-MODULE-14, REQ-MODULE-15, REQ-MODULE-16, REQ-MODULE-17, REQ-MODULE-18, REQ-PERM-28, REQ-PERM-29, REQ-PERM-30, REQ-PERM-127, REQ-PERM-129, REQ-PERM-130, REQ-PERM-131, REQ-PERM-132, REQ-PERM-133, REQ-PERM-134, REQ-PERM-137, REQ-PERM-138, REQ-PERM-139, REQ-PERM-140, REQ-PERM-141, REQ-VAULT-169, REQ-VAULT-175, REQ-VAULT-178, REQ-VAULT-186, REQ-VAULT-197, REQ-VAULT-198, REQ-VAULT-205, REQ-VAULT-212 |
| [0230](../decisions/0230-the-database-standards.md) | amended 2026-12-23 | in force | REQ-CLUSTER-1, REQ-CLUSTER-92, REQ-CLUSTER-141, REQ-CRYPTO-122, REQ-CRYPTO-263, REQ-DATABASE-2, REQ-DATABASE-53, REQ-DATABASE-54, REQ-DATABASE-55, REQ-DATABASE-56, REQ-DATABASE-57, REQ-DATABASE-58, REQ-DATABASE-59, REQ-DATABASE-60, REQ-DATABASE-61, REQ-DATABASE-62, REQ-DATABASE-63, REQ-DATABASE-64, REQ-DATABASE-65, REQ-DATABASE-66, REQ-DATABASE-67, REQ-DATABASE-68, REQ-DATABASE-69, REQ-DATABASE-70, REQ-DATABASE-71, REQ-DATABASE-72, REQ-DATABASE-73, REQ-DATABASE-74, REQ-DATABASE-75, REQ-DATABASE-76, REQ-DATABASE-77, REQ-DATABASE-78, REQ-DATABASE-96, REQ-DATABASE-98, REQ-DATABASE-99, REQ-DATABASE-110, REQ-DATABASE-119, REQ-DATABASE-138, REQ-DATABASE-188, REQ-DATABASE-189, REQ-DATABASE-190, REQ-DATABASE-191, REQ-DATABASE-192, REQ-DATABASE-193, REQ-DATABASE-195, REQ-DATABASE-196, REQ-DATABASE-197, REQ-DATABASE-198, REQ-DATABASE-199, REQ-TEST-135 |
| [0231](../decisions/0231-the-lock-screen-gets-no-selection.md) | - | superseded by [0303](../decisions/0303-the-selections-are-emptied-when-the-session-locks.md) | none: a decision of the atomos Desktop, whose requirements are its rulebook's rules, its must, superseded by 0303, was R22.36's reading, which R22.36 and R22.37 now state as 0303 holds it |
| [0232](../decisions/0232-the-compositor-draws-the-overview.md) | amended 2026-12-28 | in force | R21.7, R22.38 |
| [0233](../decisions/0233-one-metadata-reader.md) | amended by [0315](../decisions/0315-a-file-s-metadata-is-kept-corrected-and-shown.md); amended 2026-12-25 | in force | R22.6, REQ-FORMAT-28, REQ-FORMAT-29, REQ-FORMAT-30, REQ-FORMAT-31, REQ-FORMAT-32, REQ-METADATA-9, REQ-METADATA-20 |
| [0234](../decisions/0234-one-crc-32.md) | amended 2026-12-29 | in force | REQ-FORMAT-33, REQ-FORMAT-34, REQ-FORMAT-35, REQ-FORMAT-36, REQ-FORMAT-37, REQ-FORMAT-251 |
| [0235](../decisions/0235-files-decodes-thumbnails-in-rust-and-reads-gio-s-unix-half.md) | amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md) | in force | R3.1, R22.6, R22.16, REQ-FORMAT-53, REQ-SEC-75, REQ-SEC-76, REQ-SEC-77, REQ-SEC-78, REQ-SEC-79, REQ-SEC-80 |
| [0237](../decisions/0237-the-website-precompressed-with-brotli.md) | amended 2026-12-30 | in force | REQ-DOCS-36, REQ-DOCS-37, REQ-DOCS-38, REQ-DOCS-39, REQ-DOCS-40, REQ-DOCS-41, REQ-DOCS-42, REQ-DOCS-151 |
| [0238](../decisions/0238-apps-are-launched-by-d-bus-activation.md) | amended by [0239](../decisions/0239-every-app-is-activatable-by-its-own-unit.md), [0298](../decisions/0298-development-environments.md); amended 2026-12-27 | in force | R22.16, R22.46, R22.63, REQ-BUS-118, REQ-BUS-120, REQ-ENV-25, REQ-FLEET-235, REQ-IMAGE-237, REQ-PERM-93 |
| [0239](../decisions/0239-every-app-is-activatable-by-its-own-unit.md) | amended 2026-12-27 | proposed | R22.63, REQ-ARG-16, REQ-BUILD-272, REQ-BUS-75, REQ-BUS-76, REQ-BUS-77, REQ-BUS-78, REQ-BUS-118, REQ-BUS-119, REQ-DOC-2, REQ-PERM-196, REQ-PERM-197, REQ-PERM-270, REQ-SEC-81 |
| [0240](../decisions/0240-the-broker-s-name-ownership-and-each-connection-s-budget.md) | amended 2026-12-31 | in force | REQ-BUS-35, REQ-BUS-36, REQ-BUS-37, REQ-BUS-38, REQ-BUS-39, REQ-BUS-40, REQ-BUS-41, REQ-BUS-42, REQ-BUS-43, REQ-BUS-44, REQ-BUS-45, REQ-BUS-46, REQ-BUS-47, REQ-BUS-48, REQ-BUS-49, REQ-BUS-50, REQ-BUS-52, REQ-BUS-53, REQ-BUS-54, REQ-BUS-57, REQ-BUS-58, REQ-BUS-59, REQ-BUS-60, REQ-BUS-61, REQ-BUS-62, REQ-BUS-63, REQ-BUS-64, REQ-BUS-65, REQ-BUS-66, REQ-BUS-67, REQ-BUS-68, REQ-BUS-69, REQ-BUS-70, REQ-BUS-71, REQ-BUS-72, REQ-BUS-73, REQ-BUS-74, REQ-BUS-94, REQ-BUS-108, REQ-BUS-109, REQ-BUS-110, REQ-BUS-113, REQ-BUS-114, REQ-BUS-117, REQ-BUS-152, REQ-PERM-110, REQ-PERM-111, REQ-PERM-112, REQ-PERM-113, REQ-PERM-114, REQ-PERM-268, REQ-PERM-275, REQ-PERM-289 |
| [0241](../decisions/0241-the-settings-speak-the-pulseaudio-protocol-and-read-accountsservice.md) | amended by [0340](../decisions/0340-the-settings-hold-what-a-person-changes-at-run-time.md); amended 2026-12-29 | in force | R18.7, REQ-FORMAT-38, REQ-FORMAT-39, REQ-FORMAT-40, REQ-FORMAT-41, REQ-FORMAT-42, REQ-FORMAT-43, REQ-FORMAT-175, REQ-IDENTITY-274, REQ-PIPEWIRE-16, REQ-PIPEWIRE-17, REQ-PIPEWIRE-18 |
| [0242](../decisions/0242-atomos-s-own-secret-service.md) | amended by [0156](../decisions/0156-simplification-audit-first-measured-cuts.md), [0316](../decisions/0316-a-person-s-credentials.md); amended 2026-12-30 | proposed | R22.58, REQ-CRYPTO-93, REQ-SECRETS-1, REQ-SECRETS-2, REQ-SECRETS-3, REQ-SECRETS-4, REQ-SECRETS-5, REQ-SECRETS-6, REQ-SECRETS-7, REQ-SECRETS-8, REQ-SECRETS-9, REQ-SECRETS-10, REQ-SECRETS-11, REQ-SECRETS-12, REQ-SECRETS-13, REQ-SECRETS-14, REQ-SECRETS-15, REQ-SECRETS-16, REQ-SECRETS-17, REQ-SECRETS-18, REQ-SECRETS-19, REQ-SECRETS-20, REQ-SECRETS-21, REQ-SECRETS-22, REQ-SECRETS-23, REQ-SECRETS-24, REQ-SECRETS-25, REQ-SECRETS-26, REQ-SECRETS-27, REQ-SECRETS-28, REQ-SECRETS-30, REQ-SECRETS-48, REQ-SECRETS-49, REQ-SECRETS-53, REQ-SECRETS-66, REQ-SECRETS-69, REQ-SECRETS-76, REQ-SECRETS-83, REQ-SECRETS-84, REQ-SECRETS-85 |
| [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) | amended by [0316](../decisions/0316-a-person-s-credentials.md), [0355](../decisions/0355-wi-fi-frames-protected-wherever-the-card-can.md), [0433](../decisions/0433-the-wired-802-1x-authenticator-is-atomos-s-own.md); amended 2026-12-28 | in force | REQ-BUS-89, REQ-NET-183, REQ-NET-184, REQ-NET-185, REQ-NET-186, REQ-NET-187, REQ-NET-188, REQ-NET-189, REQ-NET-190, REQ-NET-191, REQ-NET-192, REQ-NET-193, REQ-NET-194, REQ-NET-195, REQ-NET-196, REQ-NET-197, REQ-NET-198, REQ-NET-199, REQ-NET-200, REQ-NET-201, REQ-NET-202, REQ-NET-203, REQ-NET-204, REQ-NET-205, REQ-NET-206, REQ-NET-207, REQ-NET-208, REQ-NET-209, REQ-NET-210, REQ-NET-211, REQ-NET-212, REQ-NET-213, REQ-NET-214, REQ-NET-215, REQ-NET-216, REQ-NET-217, REQ-NET-218, REQ-NET-219, REQ-NET-220, REQ-NET-221, REQ-NET-222, REQ-NET-223, REQ-NET-224, REQ-NET-225, REQ-NET-226, REQ-NET-227, REQ-NET-228, REQ-NET-229, REQ-NET-230, REQ-NET-231, REQ-NET-232, REQ-NET-408, REQ-NET-666, REQ-NET-684, REQ-NET-685, REQ-NET-686, REQ-PERM-65, REQ-PERM-198, REQ-PERM-199, REQ-TESTIMAGE-6, REQ-TESTIMAGE-9, REQ-WIFI-1, REQ-WIFI-2, REQ-WIFI-3 |
| [0244](../decisions/0244-the-polkit-agent-asks-polkit-s-socket-activated-helper.md) | amended by [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); amended 2026-12-26 | in force | REQ-LOGIN-51, REQ-LOGIN-75, REQ-LOGIN-76, REQ-LOGIN-77, REQ-LOGIN-78, REQ-LOGIN-79, REQ-LOGIN-80, REQ-LOGIN-81, REQ-LOGIN-82, REQ-LOGIN-83, REQ-LOGIN-84, REQ-LOGIN-85, REQ-LOGIN-86, REQ-PERM-47, REQ-PERM-117, REQ-PERM-118, REQ-PERM-119, REQ-PERM-170 |
| [0245](../decisions/0245-a-person-s-network-profiles.md) | amended by [0316](../decisions/0316-a-person-s-credentials.md), [0433](../decisions/0433-the-wired-802-1x-authenticator-is-atomos-s-own.md); amended 2026-12-28 | in force | REQ-BUS-90, REQ-LOGIN-173, REQ-NET-233, REQ-NET-234, REQ-NET-235, REQ-NET-236, REQ-NET-237, REQ-NET-238, REQ-NET-239, REQ-NET-240, REQ-NET-241, REQ-NET-242, REQ-NET-243, REQ-NET-244, REQ-NET-245, REQ-NET-246, REQ-NET-710 |
| [0246](../decisions/0246-the-document-scanner-s-pages-decoded-in-process-encoded-by-gdkpixbuf.md) | amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md) | in force | R22.16, REQ-PDF-50, REQ-PDF-51, REQ-PDF-52, REQ-PDF-53, REQ-PDF-234, REQ-PDF-235, REQ-SEC-183 |
| [0247](../decisions/0247-the-decode-helper.md) | amended by [0315](../decisions/0315-a-file-s-metadata-is-kept-corrected-and-shown.md), [0350](../decisions/0350-where-a-function-several-programs-need-lives.md), [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); amended 2026-12-29 | in force | R3.1, R22.16, REQ-FORMAT-44, REQ-FORMAT-45, REQ-FORMAT-46, REQ-FORMAT-47, REQ-FORMAT-48, REQ-FORMAT-49, REQ-FORMAT-50, REQ-FORMAT-51, REQ-FORMAT-52, REQ-FORMAT-53, REQ-FORMAT-54, REQ-FORMAT-55, REQ-FORMAT-56, REQ-FORMAT-57, REQ-FORMAT-58, REQ-FORMAT-255, REQ-FORMAT-256, REQ-FORMAT-258, REQ-FORMAT-259, REQ-FORMAT-260, REQ-PAINT-8, REQ-PAINT-9, REQ-PAINT-10, REQ-PERM-122, REQ-PERM-123, REQ-PERM-124, REQ-PERM-125, REQ-PERM-126, REQ-SEC-82, REQ-SEC-83, REQ-SEC-84, REQ-SEC-85, REQ-SEC-86, REQ-SEC-87, REQ-SEC-88, REQ-SEC-89, REQ-SEC-92, REQ-SEC-200, REQ-SYSCALL-78, REQ-SYSCALL-79 |
| [0248](../decisions/0248-the-project-file-is-openraster-with-atomos-s-namespace.md) | amended 2026-12-28 | in force | R22.6, REQ-FORMAT-59, REQ-FORMAT-60, REQ-FORMAT-61, REQ-FORMAT-62, REQ-FORMAT-63, REQ-FORMAT-64, REQ-FORMAT-65, REQ-FORMAT-66, REQ-FORMAT-67, REQ-FORMAT-68, REQ-FORMAT-69, REQ-FORMAT-70, REQ-FORMAT-71, REQ-FORMAT-72, REQ-FORMAT-73, REQ-FORMAT-74, REQ-FORMAT-172, REQ-PRINT-5, REQ-PRINT-24 |
| [0249](../decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md) | amended 2026-12-30 | in force | REQ-MODULE-114, REQ-MODULE-183, REQ-MODULE-187, REQ-MODULE-192, REQ-MODULE-196, REQ-PRINT-25, REQ-PRINT-26, REQ-PRINT-27, REQ-PRINT-28, REQ-PRINT-29, REQ-PRINT-30, REQ-PRINT-31, REQ-PRINT-32, REQ-PRINT-33, REQ-PRINT-34, REQ-PRINT-35, REQ-PRINT-36, REQ-PRINT-37, REQ-PRINT-38, REQ-PRINT-39, REQ-PRINT-40, REQ-PRINT-41, REQ-PRINT-42, REQ-PRINT-43, REQ-PRINT-44, REQ-PRINT-45, REQ-PRINT-46, REQ-PRINT-47, REQ-PRINT-48, REQ-PRINT-49, REQ-PRINT-50, REQ-PRINT-51, REQ-PRINT-52, REQ-PRINT-53, REQ-PRINT-54, REQ-PRINT-55, REQ-PRINT-56, REQ-PRINT-57, REQ-PRINT-58, REQ-PRINT-59, REQ-PRINT-60, REQ-PRINT-61, REQ-PRINT-89, REQ-PRINT-98, REQ-PRINT-123, REQ-PRINT-124, REQ-TEST-77 |
| [0250](../decisions/0250-crash-evidence-in-the-firmware-s-store-read-into-the-journal.md) | amended 2026-12-27 | in force | REQ-IMAGE-296, REQ-OBSERVE-62, REQ-OBSERVE-63, REQ-OBSERVE-64, REQ-OBSERVE-65, REQ-OBSERVE-66, REQ-OBSERVE-67, REQ-OBSERVE-68, REQ-OBSERVE-264, REQ-OBSERVE-320, REQ-STORAGE-60 |
| [0251](../decisions/0251-one-reader-of-a-png-s-framing.md) | amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); amended 2026-12-25 | in force | R22.6, REQ-FORMAT-69, REQ-FORMAT-75, REQ-FORMAT-76, REQ-FORMAT-77, REQ-FORMAT-78, REQ-FORMAT-79, REQ-FORMAT-80 |
| [0252](../decisions/0252-folding-a-batch-three-way.md) | amended by [0424](../decisions/0424-how-a-change-lands.md); amended 2026-12-31 | in force | REQ-CI-29, REQ-CI-348, REQ-CI-505, REQ-CI-506, REQ-CI-507, REQ-CI-508, REQ-CI-509, REQ-CI-510, REQ-CI-511, REQ-CI-512, REQ-CI-513, REQ-CI-514, REQ-CI-515, REQ-CI-516, REQ-CI-6098 |
| [0257](../decisions/0257-the-desktop-s-one-motion.md) | amended by [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); amended 2026-12-29 | in force | R20.5, R20.6, R20.7, R20.8, R20.9, R20.10, R20.11, R20.12, R21.7, REQ-PERM-98 |
| [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md) | amended by [0358](../decisions/0358-what-stops-a-landing.md), [0424](../decisions/0424-how-a-change-lands.md); amended 2026-12-31 | in force | R1.5, R9.8, R11.6, R23.14, R23.15, REQ-CI-69, REQ-CI-70, REQ-CI-71, REQ-CI-411, REQ-CI-425, REQ-CI-436, REQ-CI-437, REQ-CI-438, REQ-CI-441, REQ-CI-445, REQ-CI-454, REQ-CI-455, REQ-CI-456, REQ-CI-457, REQ-CI-458, REQ-CI-460, REQ-CI-461, REQ-CI-468, REQ-CI-473, REQ-CI-474, REQ-CI-475, REQ-CI-476, REQ-CI-602, REQ-CI-603, REQ-CI-605, REQ-CI-616, REQ-CI-622, REQ-CI-653, REQ-CI-674, REQ-CI-679, REQ-CI-680, REQ-CI-789, REQ-CI-790, REQ-CI-791, REQ-CI-792, REQ-CI-796, REQ-CI-799, REQ-CI-801, REQ-CI-6115, REQ-CI-6123, REQ-CI-6124, REQ-CI-6125, REQ-CI-6193, REQ-CI-6233, REQ-CI-6236, REQ-CI-6240, REQ-CLUSTER-86, REQ-MODULE-203, REQ-NET-529, REQ-PDF-231, REQ-POWER-6, REQ-RELEASE-63, REQ-SIMULATION-1, REQ-STORAGE-125, REQ-STORAGE-126, REQ-SYSCALL-103, REQ-TEST-78, REQ-TEST-79, REQ-TEST-80, REQ-TEST-81, REQ-TEST-82, REQ-TEST-83, REQ-TEST-84, REQ-TEST-85, REQ-TEST-86, REQ-TEST-87, REQ-TEST-88, REQ-TEST-89, REQ-TEST-90, REQ-TEST-91, REQ-TEST-92, REQ-TEST-93, REQ-TEST-94, REQ-TEST-208, REQ-TEST-544, REQ-TEST-590, REQ-TEST-883, REQ-TEST-884, REQ-TEST-904 |
| [0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md) | amended by [0304](../decisions/0304-the-boot-side-heals-itself.md), Q-115; amended 2026-12-30 | in force | REQ-BOOT-170, REQ-BOOT-171, REQ-CONFIG-194, REQ-DOCS-277, REQ-INSTALL-23, REQ-INSTALL-124, REQ-INSTALL-125, REQ-TESTIMAGE-8, REQ-TPM-11, REQ-TPM-13, REQ-TPM-17, REQ-TPM-18, REQ-TPM-19, REQ-VAULT-85, REQ-VAULT-100, REQ-VAULT-125, REQ-VAULT-282, REQ-VAULT-283, REQ-VAULT-284, REQ-VAULT-285, REQ-VAULT-286, REQ-VAULT-293, REQ-VAULT-294, REQ-VAULT-295, REQ-VAULT-296, REQ-VAULT-297, REQ-VAULT-298, REQ-VAULT-299, REQ-VAULT-300, REQ-VAULT-301, REQ-VAULT-302, REQ-VAULT-303, REQ-VAULT-304, REQ-VAULT-305, REQ-VAULT-306, REQ-VAULT-307, REQ-VAULT-308, REQ-VAULT-309, REQ-VAULT-310, REQ-VAULT-311, REQ-VAULT-312, REQ-VAULT-313, REQ-VAULT-314, REQ-VAULT-315, REQ-VAULT-316, REQ-VAULT-317, REQ-VAULT-318, REQ-VAULT-333, REQ-VAULT-340, REQ-VAULT-341, REQ-VAULT-346, REQ-VAULT-347, REQ-VAULT-351 |
| [0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md) | amended by [0283](../decisions/0283-atomos-setup-gives-back-its-boot-counting-try.md); amended 2026-12-30 | in force | REQ-BOOT-10, REQ-BOOT-16, REQ-BOOT-17, REQ-BOOT-18, REQ-BOOT-19, REQ-BOOT-26, REQ-BOOT-31, REQ-BOOT-32, REQ-BOOT-33, REQ-BOOT-37, REQ-BOOT-38, REQ-BOOT-39, REQ-BOOT-40, REQ-BOOT-41, REQ-BOOT-62, REQ-BOOT-63, REQ-BOOT-72, REQ-BOOT-89, REQ-BOOT-90, REQ-BOOT-91, REQ-BOOT-92, REQ-BOOT-93, REQ-BOOT-95, REQ-BOOT-96, REQ-BOOT-99, REQ-BOOT-100, REQ-BOOT-101, REQ-BOOT-117, REQ-BOOT-118, REQ-BOOT-119, REQ-BOOT-120, REQ-BOOT-121, REQ-BOOT-122, REQ-BOOT-123, REQ-BOOT-137, REQ-BOOT-157, REQ-BOOT-178, REQ-BOOT-179, REQ-BOOT-182, REQ-BOOT-187, REQ-BOOT-233, REQ-BOOT-235, REQ-BOOT-236, REQ-BOOT-239, REQ-BOOT-240, REQ-BOOT-255, REQ-INSTALL-24, REQ-INSTALL-25, REQ-INSTALL-150, REQ-SIGN-76, REQ-SIGN-77, REQ-SIGN-78, REQ-SIGN-79, REQ-SIGN-80, REQ-SIGN-81, REQ-SIGN-82, REQ-SIGN-83, REQ-SIGN-85, REQ-SIGN-87, REQ-SIGN-144, REQ-TESTIMAGE-1, REQ-VAULT-92, REQ-VAULT-106, REQ-VAULT-115, REQ-VAULT-116, REQ-VAULT-117, REQ-VAULT-118, REQ-VAULT-121, REQ-VAULT-122, REQ-VAULT-123, REQ-VAULT-124, REQ-VAULT-270, REQ-VAULT-301, REQ-VAULT-304 |
| [0262](../decisions/0262-apps-contribute-to-the-shell-as-declared-providers.md) | amended by [0457](../decisions/0457-one-optional-ai-interface-over-the-model-context-protocol.md); amended 2026-12-31 | in force | R4.6, R14.3, R21.6, R23.16 |
| [0263](../decisions/0263-the-hardware-test-harness.md) | amended by [0343](../decisions/0343-the-statistics-of-every-measurement.md), [0400](../decisions/0400-the-way-to-sleep-and-back-held-in-memory.md), [0407](../decisions/0407-no-nvidia-graphics-in-atomos-1-0.md), [0414](../decisions/0414-one-system-for-testing-measuring-and-debugging.md); amended 2027-01-01 | in force | R22.55, REQ-CI-633, REQ-DEP-232, REQ-TEST-95, REQ-TEST-96, REQ-TEST-97, REQ-TEST-98, REQ-TEST-99, REQ-TEST-100, REQ-TEST-101, REQ-TEST-102, REQ-TEST-103, REQ-TEST-104, REQ-TEST-105, REQ-TEST-106, REQ-TEST-107, REQ-TEST-108, REQ-TEST-109, REQ-TEST-110, REQ-TEST-111, REQ-TEST-112, REQ-TEST-113, REQ-TEST-114, REQ-TEST-115, REQ-TEST-116, REQ-TEST-117, REQ-TEST-118, REQ-TEST-119, REQ-TEST-120, REQ-TEST-121, REQ-TEST-122, REQ-TEST-123, REQ-TEST-124, REQ-TEST-125, REQ-TEST-126, REQ-TEST-420, REQ-TEST-428, REQ-TEST-600, REQ-TEST-902, REQ-TEST-903 |
| [0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md) | amended 2026-12-29 | in force | REQ-BUILD-28, REQ-BUILD-186, REQ-BUILD-187, REQ-BUILD-188, REQ-BUILD-189, REQ-BUILD-190, REQ-BUILD-191, REQ-BUILD-192, REQ-BUILD-193, REQ-BUILD-194, REQ-BUILD-273, REQ-BUILD-274, REQ-BUILD-275, REQ-BUILD-276, REQ-BUILD-277, REQ-BUILD-278, REQ-BUILD-279, REQ-BUILD-280, REQ-BUILD-281, REQ-BUILD-282, REQ-BUILD-283, REQ-BUILD-284, REQ-BUILD-285, REQ-BUILD-286, REQ-BUILD-287, REQ-BUILD-288, REQ-BUILD-289, REQ-BUILD-290, REQ-BUILD-291, REQ-BUILD-292, REQ-BUILD-293, REQ-BUILD-530, REQ-BUILD-545, REQ-CI-528, REQ-CONFIG-416, REQ-DOCS-160, REQ-IMAGE-1, REQ-IMAGE-2, REQ-IMAGE-5, REQ-IMAGE-6, REQ-IMAGE-7, REQ-IMAGE-8, REQ-IMAGE-49, REQ-IMAGE-85, REQ-IMAGE-179, REQ-IMAGE-180, REQ-IMAGE-189, REQ-IMAGE-213, REQ-IMAGE-222, REQ-IMAGE-223, REQ-IMAGE-326, REQ-IMAGE-327, REQ-IMAGE-328, REQ-IMAGE-329, REQ-IMAGE-330, REQ-IMAGE-331, REQ-IMAGE-332, REQ-IMAGE-333, REQ-IMAGE-334, REQ-IMAGE-335, REQ-IMAGE-336, REQ-IMAGE-347, REQ-IMAGE-348, REQ-IMAGE-349, REQ-IMAGE-350, REQ-MODULE-211, REQ-MODULE-220, REQ-SEC-48, REQ-SEC-237 |
| [0267](../decisions/0267-one-overview-shape.md) | amended 2026-12-25 | in force | R23.6, R23.16 |
| [0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md) | amended by [0291](../decisions/0291-one-device-identity-admitted-once-proven-at-every-contact.md); amended 2026-12-30 | in force in part; superseded in part by [0379](../decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md) | REQ-FLEET-117, REQ-FLEET-118, REQ-FLEET-119, REQ-FLEET-120, REQ-IDENTITY-52, REQ-IDENTITY-53, REQ-IDENTITY-54, REQ-IDENTITY-55, REQ-IDENTITY-83, REQ-IDENTITY-117, REQ-IDENTITY-135, REQ-IDENTITY-136, REQ-IDENTITY-137, REQ-IDENTITY-268, REQ-IDENTITY-270, REQ-LOGIN-106, REQ-LOGIN-107, REQ-LOGIN-108, REQ-LOGIN-109, REQ-LOGIN-110, REQ-LOGIN-111, REQ-LOGIN-112, REQ-LOGIN-113, REQ-LOGIN-114, REQ-LOGIN-140, REQ-VAULT-13, REQ-VAULT-14, REQ-VAULT-218, REQ-VAULT-219, REQ-VAULT-220, REQ-VAULT-221, REQ-VAULT-222, REQ-VAULT-223, REQ-VAULT-224, REQ-VAULT-225, REQ-VAULT-226, REQ-VAULT-227, REQ-VAULT-228, REQ-VAULT-229, REQ-VAULT-230, REQ-VAULT-253 |
| [0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md) | amended by [0316](../decisions/0316-a-person-s-credentials.md), Q-645; amended 2026-12-31 | in force | REQ-BOOT-177, REQ-CI-607, REQ-CRYPTO-25, REQ-CRYPTO-199, REQ-IDENTITY-20, REQ-IDENTITY-21, REQ-IDENTITY-22, REQ-IDENTITY-23, REQ-IDENTITY-24, REQ-IDENTITY-25, REQ-IDENTITY-26, REQ-IDENTITY-185, REQ-IDENTITY-213, REQ-IDENTITY-251, REQ-IDENTITY-271, REQ-IDENTITY-336, REQ-INSTALL-71, REQ-LOGIN-1, REQ-LOGIN-2, REQ-LOGIN-3, REQ-LOGIN-5, REQ-LOGIN-6, REQ-LOGIN-7, REQ-LOGIN-8, REQ-LOGIN-9, REQ-LOGIN-12, REQ-LOGIN-13, REQ-LOGIN-14, REQ-LOGIN-15, REQ-LOGIN-16, REQ-LOGIN-21, REQ-LOGIN-22, REQ-LOGIN-23, REQ-LOGIN-24, REQ-LOGIN-25, REQ-LOGIN-28, REQ-LOGIN-29, REQ-LOGIN-30, REQ-LOGIN-31, REQ-LOGIN-32, REQ-LOGIN-34, REQ-LOGIN-35, REQ-LOGIN-39, REQ-LOGIN-46, REQ-LOGIN-90, REQ-LOGIN-130, REQ-LOGIN-136, REQ-LOGIN-137, REQ-LOGIN-153, REQ-LOGIN-157, REQ-LOGIN-158, REQ-LOGIN-163, REQ-PERM-47, REQ-PERM-132, REQ-SECRETS-17, REQ-SECRETS-81, REQ-STORAGE-143, REQ-VAULT-98, REQ-VAULT-168, REQ-VAULT-171, REQ-VAULT-173, REQ-VAULT-174, REQ-VAULT-175, REQ-VAULT-176, REQ-VAULT-177, REQ-VAULT-178, REQ-VAULT-179, REQ-VAULT-182, REQ-VAULT-193, REQ-VAULT-194, REQ-VAULT-196, REQ-VAULT-197, REQ-VAULT-199, REQ-VAULT-200, REQ-VAULT-201, REQ-VAULT-202, REQ-VAULT-203, REQ-VAULT-209, REQ-VAULT-210, REQ-VAULT-211, REQ-VAULT-212, REQ-VAULT-213, REQ-VAULT-214, REQ-VAULT-216, REQ-VAULT-217, REQ-VAULT-272, REQ-VAULT-356 |
| [0271](../decisions/0271-dns-s-wire-format-read-once.md) | amended 2026-12-30 | in force | REQ-FORMAT-90, REQ-FORMAT-91, REQ-FORMAT-92, REQ-FORMAT-93, REQ-FORMAT-94, REQ-FORMAT-95, REQ-FORMAT-96, REQ-FORMAT-97, REQ-FORMAT-98, REQ-FORMAT-288, REQ-FORMAT-289, REQ-NET-247, REQ-NET-248, REQ-NET-249, REQ-NET-250, REQ-NET-251, REQ-NET-252, REQ-NET-253, REQ-NET-265, REQ-NET-530, REQ-NET-531, REQ-NET-532, REQ-NET-533, REQ-NET-535, REQ-NET-745, REQ-NET-754, REQ-NET-759, REQ-NET-862, REQ-SCAN-69, REQ-TIME-253 |
| [0275](../decisions/0275-resources-every-change-a-typed-declaration.md) | amended by [0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md), [0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md), [0311](../decisions/0311-no-plugins-and-no-webassembly.md), [0326](../decisions/0326-a-project-s-build-time-commands.md), [0407](../decisions/0407-no-nvidia-graphics-in-atomos-1-0.md), Q-646; amended 2026-12-30 | in force | REQ-BUILD-279, REQ-BUILD-287, REQ-BUILD-289, REQ-BUILD-298, REQ-BUILD-299, REQ-BUILD-300, REQ-BUILD-301, REQ-BUILD-302, REQ-BUILD-303, REQ-BUILD-304, REQ-BUILD-305, REQ-BUILD-306, REQ-BUILD-307, REQ-BUILD-308, REQ-BUILD-309, REQ-BUILD-310, REQ-BUILD-311, REQ-BUILD-312, REQ-BUILD-411, REQ-BUILD-530, REQ-BUILD-545, REQ-BUILD-644, REQ-BUILD-645, REQ-BUILD-646, REQ-BUILD-727, REQ-BUILD-728, REQ-BUILD-729, REQ-BUILD-739, REQ-BUILD-740, REQ-BUILD-741, REQ-BUILD-742, REQ-CONFIG-195, REQ-CONFIG-196, REQ-CONFIG-197, REQ-CONFIG-198, REQ-CONFIG-199, REQ-CONFIG-200, REQ-CONFIG-201, REQ-CONFIG-416, REQ-CONFIG-574, REQ-CONFIG-575, REQ-CONFIG-576, REQ-CONFIG-577, REQ-CONFIG-578, REQ-CONFIG-579, REQ-CONFIG-580, REQ-CONFIG-581, REQ-CONFIG-582, REQ-CONFIG-583, REQ-CONFIG-584, REQ-CONFIG-626, REQ-CONFIG-627, REQ-CONFIG-628, REQ-CONFIG-629, REQ-CONFIG-657, REQ-CONFIG-660, REQ-CONFIG-662, REQ-CONFIG-669, REQ-CONFIG-671, REQ-CONFIG-673, REQ-CONFIG-674, REQ-CONFIG-722, REQ-DOCS-160, REQ-DOCS-246, REQ-DOCS-254, REQ-IMAGE-189, REQ-IMAGE-222, REQ-MODULE-22, REQ-MODULE-40, REQ-MODULE-41, REQ-MODULE-42, REQ-MODULE-43, REQ-MODULE-44, REQ-MODULE-45, REQ-MODULE-46, REQ-MODULE-47, REQ-MODULE-211, REQ-MODULE-220, REQ-MODULE-223, REQ-MODULE-224, REQ-MODULE-225, REQ-MODULE-226, REQ-MODULE-227, REQ-MODULE-228, REQ-MODULE-229, REQ-MODULE-230, REQ-MODULE-231, REQ-MODULE-232, REQ-MODULE-233, REQ-PERM-1, REQ-RESOURCE-1, REQ-RESOURCE-2, REQ-RESOURCE-4, REQ-RESOURCE-5, REQ-RESOURCE-13, REQ-RESOURCE-14, REQ-RESOURCE-16, REQ-RESOURCE-36, REQ-RESOURCE-37, REQ-RESOURCE-39, REQ-RESOURCE-40, REQ-RESOURCE-41, REQ-RESOURCE-46, REQ-RESOURCE-47, REQ-RESOURCE-51, REQ-RESOURCE-52, REQ-RESOURCE-53, REQ-RESOURCE-54, REQ-RESOURCE-59, REQ-RESOURCE-61, REQ-RESOURCE-62, REQ-RESOURCE-63, REQ-RESOURCE-78, REQ-RESOURCE-79, REQ-RESOURCE-81, REQ-RESOURCE-82, REQ-SEC-234 |
| [0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md) | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended 2026-12-29 | in force | REQ-RESOURCE-35, REQ-RESOURCE-44, REQ-RESOURCE-45, REQ-RESOURCE-46, REQ-RESOURCE-47, REQ-RESOURCE-48, REQ-RESOURCE-49, REQ-RESOURCE-50, REQ-RESOURCE-54, REQ-RESOURCE-64, REQ-RESOURCE-66, REQ-RESOURCE-68, REQ-RESOURCE-69, REQ-RESOURCE-70, REQ-RESOURCE-72, REQ-RESOURCE-73, REQ-RESOURCE-74, REQ-RESOURCE-75, REQ-RESOURCE-76, REQ-RESOURCE-77 |
| [0277](../decisions/0277-the-project-s-own-tests-and-one-result-record.md) | amended by [0311](../decisions/0311-no-plugins-and-no-webassembly.md), [0371](../decisions/0371-the-image-store.md), [0414](../decisions/0414-one-system-for-testing-measuring-and-debugging.md), Q-709; amended 2026-12-29 | in force | REQ-CLI-233, REQ-CLI-234, REQ-CLI-235, REQ-CLI-239, REQ-CONFIG-202, REQ-CONFIG-203, REQ-CONFIG-204, REQ-CONFIG-205, REQ-CONFIG-206, REQ-CONFIG-207, REQ-CONFIG-208, REQ-CONFIG-251, REQ-CONFIG-313, REQ-CONFIG-586, REQ-CONFIG-587, REQ-CONFIG-588, REQ-DOCS-247, REQ-DOCS-248, REQ-FORMAT-220, REQ-SERVICES-19, REQ-SERVICES-20, REQ-SERVICES-21, REQ-SERVICES-22, REQ-SERVICES-37, REQ-TEST-127, REQ-TEST-128, REQ-TEST-129, REQ-TEST-130, REQ-TEST-131, REQ-TEST-132, REQ-TEST-133, REQ-TEST-134, REQ-TEST-135, REQ-TEST-136, REQ-TEST-137, REQ-TEST-138, REQ-TEST-139, REQ-TEST-140, REQ-TEST-141, REQ-TEST-142, REQ-TEST-143, REQ-TEST-144, REQ-TEST-145, REQ-TEST-146, REQ-TEST-147, REQ-TEST-148, REQ-TEST-149, REQ-TEST-150, REQ-TEST-151, REQ-TEST-152, REQ-TEST-153, REQ-TEST-154, REQ-TEST-155, REQ-TEST-156, REQ-TEST-157, REQ-TEST-158, REQ-TEST-159, REQ-TEST-160, REQ-TEST-161, REQ-TEST-162, REQ-TEST-163, REQ-TEST-164, REQ-TEST-165, REQ-TEST-166, REQ-TEST-167, REQ-TEST-168, REQ-TEST-169, REQ-TEST-170, REQ-TEST-171, REQ-TEST-172, REQ-TEST-173, REQ-TEST-174, REQ-TEST-175, REQ-TEST-176, REQ-TEST-229, REQ-TEST-246, REQ-TEST-247, REQ-TEST-575, REQ-TEST-576, REQ-TEST-577, REQ-TEST-578, REQ-TEST-579, REQ-TEST-580, REQ-TEST-582, REQ-TEST-600, REQ-TEST-893, REQ-TEST-909, REQ-TESTIMAGE-6 |
| [0253](../decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md) | amended 2026-12-30 | in force | R18.7, R22.18, R22.19, R22.47, REQ-MODULE-34, REQ-PERM-200, REQ-PERM-201, REQ-PERM-202, REQ-PERM-203, REQ-PERM-204, REQ-PERM-205, REQ-PERM-206, REQ-PERM-207, REQ-PERM-208, REQ-PERM-209, REQ-PERM-210, REQ-PERM-211, REQ-PERM-212, REQ-PERM-213, REQ-PERM-214, REQ-PERM-215, REQ-PERM-216, REQ-PERM-217, REQ-PERM-218, REQ-PERM-219, REQ-SEC-70, REQ-SEC-90, REQ-SEC-91 |
| [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md) | amended by [0422](../decisions/0422-one-standard-for-binding-a-c-library.md); amended 2026-12-30 | in force | REQ-CI-30, REQ-CI-39, REQ-CI-640, REQ-CI-693, REQ-CI-694, REQ-CI-695, REQ-CI-696, REQ-CRYPTO-34, REQ-CRYPTO-67, REQ-CRYPTO-68, REQ-CRYPTO-69, REQ-CRYPTO-70, REQ-CRYPTO-71, REQ-CRYPTO-72, REQ-CRYPTO-73, REQ-CRYPTO-74, REQ-CRYPTO-75, REQ-CRYPTO-76, REQ-CRYPTO-77, REQ-CRYPTO-78, REQ-CRYPTO-79, REQ-CRYPTO-80, REQ-CRYPTO-81, REQ-CRYPTO-82, REQ-CRYPTO-83, REQ-CRYPTO-84, REQ-CRYPTO-85, REQ-CRYPTO-86, REQ-CRYPTO-87, REQ-CRYPTO-88, REQ-CRYPTO-89, REQ-CRYPTO-90, REQ-CRYPTO-91, REQ-CRYPTO-92, REQ-CRYPTO-93, REQ-CRYPTO-94, REQ-CRYPTO-95, REQ-CRYPTO-96, REQ-CRYPTO-97, REQ-CRYPTO-98, REQ-CRYPTO-99, REQ-CRYPTO-100, REQ-CRYPTO-101, REQ-CRYPTO-102, REQ-CRYPTO-103, REQ-CRYPTO-104, REQ-CRYPTO-105, REQ-CRYPTO-106, REQ-CRYPTO-107, REQ-CRYPTO-108, REQ-CRYPTO-109, REQ-CRYPTO-110, REQ-CRYPTO-119, REQ-CRYPTO-123, REQ-CRYPTO-171, REQ-CRYPTO-172, REQ-CRYPTO-173, REQ-CRYPTO-174, REQ-CRYPTO-175, REQ-CRYPTO-178, REQ-CRYPTO-179, REQ-CRYPTO-221, REQ-CRYPTO-268, REQ-CRYPTO-269, REQ-CRYPTO-270, REQ-CRYPTO-271, REQ-CRYPTO-272, REQ-CRYPTO-273, REQ-CRYPTO-274, REQ-CRYPTO-275, REQ-CRYPTO-276, REQ-CRYPTO-277, REQ-CRYPTO-278, REQ-CRYPTO-279, REQ-CRYPTO-282, REQ-CRYPTO-283, REQ-CRYPTO-284, REQ-CRYPTO-285, REQ-CRYPTO-291, REQ-DEP-132, REQ-DEP-133, REQ-DEP-134, REQ-DEP-262, REQ-FLEET-137, REQ-SIGN-169, REQ-TIME-76, REQ-UPDATE-199 |
| [0265](../decisions/0265-qr-codes-read-by-atomos-qr-adopted-from-rqrr.md) | amended 2026-12-26 | in force | REQ-DEP-135, REQ-DEP-136, REQ-FORMAT-81, REQ-FORMAT-82, REQ-FORMAT-83, REQ-FORMAT-84, REQ-FORMAT-85, REQ-FORMAT-86, REQ-FORMAT-87, REQ-FORMAT-88, REQ-FORMAT-89, REQ-QR-1, REQ-QR-2, REQ-QR-3, REQ-QR-4, REQ-QR-5, REQ-QR-6, REQ-QR-7, REQ-QR-8 |
| [0269](../decisions/0269-the-start-flow-a-compositor-per-session-joined-by-one-handover-frame.md) | amended 2026-12-30 | in force | REQ-BOOT-172, REQ-BOOT-173, REQ-BOOT-174, REQ-BOOT-175, REQ-BOOT-229, REQ-BUILD-294, REQ-LOGIN-174, REQ-LOGIN-181, REQ-SEC-98 |
| [0273](../decisions/0273-debian-s-formats-read-once.md) | amended 2026-12-25 | in force | REQ-BUILD-293, REQ-BUILD-295, REQ-BUILD-296, REQ-BUILD-297, REQ-BUILD-769, REQ-CI-697, REQ-FORMAT-99, REQ-FORMAT-100, REQ-FORMAT-101, REQ-FORMAT-102, REQ-FORMAT-103, REQ-FORMAT-104, REQ-FORMAT-105, REQ-FORMAT-106, REQ-FORMAT-107, REQ-FORMAT-108, REQ-FORMAT-109, REQ-FORMAT-110, REQ-FORMAT-218, REQ-FORMAT-219, REQ-FORMAT-249, REQ-FORMAT-250, REQ-MODULE-39 |
| [0278](../decisions/0278-every-workload-observed-by-declaration.md) | amended by [0431](../decisions/0431-an-application-s-copies-follow-its-load.md); amended 2026-12-28 | in force | REQ-APPOBS-1, REQ-APPOBS-2, REQ-APPOBS-3, REQ-APPOBS-4, REQ-APPOBS-5, REQ-APPOBS-6, REQ-APPOBS-7, REQ-APPOBS-8, REQ-APPOBS-9, REQ-APPOBS-10, REQ-APPOBS-11 |
| [0279](../decisions/0279-the-rules-and-checks-of-the-test-strategy.md) | amended by [0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md), [0427](../decisions/0427-quality-assurance-and-integration-as-one-whole.md); amended 2026-12-31 | in force | REQ-CI-24, REQ-CI-332, REQ-CI-347, REQ-CI-384, REQ-CI-386, REQ-CI-413, REQ-CI-414, REQ-CI-418, REQ-CI-459, REQ-CI-460, REQ-CI-461, REQ-CI-462, REQ-CI-463, REQ-CI-464, REQ-CI-465, REQ-CI-466, REQ-CI-467, REQ-CI-468, REQ-CI-469, REQ-CI-470, REQ-CI-471, REQ-CI-472, REQ-CI-479, REQ-CI-480, REQ-CI-481, REQ-CI-482, REQ-CI-483, REQ-CI-592, REQ-CI-608, REQ-CI-615, REQ-CI-616, REQ-CI-618, REQ-CI-625, REQ-CI-626, REQ-CI-630, REQ-CI-654, REQ-CI-719, REQ-CI-720, REQ-CI-723, REQ-CI-729, REQ-CI-730, REQ-CI-731, REQ-CI-732, REQ-CI-788, REQ-CI-797, REQ-CI-802, REQ-CI-803, REQ-DOCS-60, REQ-MODULE-197, REQ-MODULE-198, REQ-MODULE-199, REQ-MODULE-200, REQ-MODULE-225, REQ-MODULE-226, REQ-MODULE-227, REQ-MODULE-228, REQ-MODULE-229, REQ-MODULE-230, REQ-MODULE-231, REQ-MODULE-232, REQ-MODULE-233, REQ-PERM-279, REQ-SEC-1, REQ-TEST-589, REQ-TEST-590 |
| [0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md) | amended 2026-12-30 | in force | REQ-SCAN-78, REQ-SEC-236, REQ-SEC-237 |
| [0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md) | amended by [0413](../decisions/0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md); amended 2026-12-29 | proposed | REQ-BUILD-717, REQ-CI-60, REQ-CI-698, REQ-CLI-229, REQ-CLI-237, REQ-CLI-238, REQ-CONFIG-32, REQ-CONFIG-201, REQ-CONFIG-209, REQ-CONFIG-210, REQ-CONFIG-211, REQ-CONFIG-212, REQ-CONFIG-213, REQ-CONFIG-214, REQ-CONFIG-215, REQ-CONFIG-216, REQ-CONFIG-217, REQ-CONFIG-218, REQ-CONFIG-219, REQ-CONFIG-220, REQ-CONFIG-221, REQ-CONFIG-222, REQ-CONFIG-223, REQ-CONFIG-224, REQ-CONFIG-225, REQ-CONFIG-226, REQ-CONFIG-227, REQ-CONFIG-228, REQ-CONFIG-229, REQ-CONFIG-230, REQ-CONFIG-231, REQ-CONFIG-232, REQ-CONFIG-233, REQ-CONFIG-234, REQ-CONFIG-235, REQ-CONFIG-236, REQ-CONFIG-237, REQ-CONFIG-238, REQ-CONFIG-239, REQ-CONFIG-240, REQ-CONFIG-241, REQ-CONFIG-242, REQ-CONFIG-243, REQ-CONFIG-244, REQ-CONFIG-245, REQ-CONFIG-246, REQ-CONFIG-247, REQ-CONFIG-248, REQ-CONFIG-249, REQ-CONFIG-250, REQ-CONFIG-339, REQ-CONFIG-346, REQ-CONFIG-351, REQ-CONFIG-375, REQ-CONFIG-378, REQ-CONFIG-491, REQ-CONFIG-604, REQ-CONFIG-605, REQ-CONFIG-606, REQ-CONFIG-608, REQ-CONFIG-609, REQ-CONFIG-610, REQ-CONFIG-612, REQ-CONFIG-613, REQ-NET-747, REQ-PLANE-25, REQ-RISK-1 |
| [0283](../decisions/0283-atomos-setup-gives-back-its-boot-counting-try.md) | amended 2026-12-27 | superseded by the coordinator's brief setupentry | REQ-BOOT-10, REQ-BOOT-16, REQ-BOOT-17, REQ-BOOT-18, REQ-BOOT-19, REQ-BOOT-26, REQ-BOOT-31, REQ-BOOT-32, REQ-BOOT-33, REQ-BOOT-37, REQ-BOOT-38, REQ-BOOT-39, REQ-BOOT-40, REQ-BOOT-41, REQ-BOOT-50, REQ-BOOT-51, REQ-BOOT-62, REQ-BOOT-63, REQ-BOOT-64, REQ-BOOT-66, REQ-BOOT-72, REQ-BOOT-81, REQ-BOOT-89, REQ-BOOT-90, REQ-BOOT-91, REQ-BOOT-92, REQ-BOOT-93, REQ-BOOT-95, REQ-BOOT-96, REQ-BOOT-99, REQ-BOOT-100, REQ-BOOT-101, REQ-BOOT-104, REQ-BOOT-105, REQ-BOOT-106, REQ-BOOT-107, REQ-BOOT-108, REQ-BOOT-109, REQ-BOOT-110, REQ-BOOT-111, REQ-BOOT-112, REQ-BOOT-113, REQ-BOOT-114, REQ-BOOT-117, REQ-BOOT-118, REQ-BOOT-119, REQ-BOOT-120, REQ-BOOT-121, REQ-BOOT-122, REQ-BOOT-123, REQ-BOOT-137, REQ-BOOT-145, REQ-BOOT-157, REQ-BOOT-187, REQ-INSTALL-150, REQ-SIGN-76, REQ-SIGN-77, REQ-SIGN-78, REQ-SIGN-79, REQ-SIGN-80, REQ-SIGN-81, REQ-SIGN-82, REQ-SIGN-83, REQ-SIGN-85, REQ-SIGN-87, REQ-SIGN-144, REQ-VAULT-92, REQ-VAULT-106, REQ-VAULT-115, REQ-VAULT-116, REQ-VAULT-117, REQ-VAULT-118, REQ-VAULT-121, REQ-VAULT-122, REQ-VAULT-123, REQ-VAULT-124, REQ-VAULT-270 |
| [0284](../decisions/0284-mdns-and-ssdp-reflected-one-way.md) | amended 2026-12-30 | in force | REQ-NET-254, REQ-NET-255, REQ-NET-256, REQ-NET-257, REQ-NET-258, REQ-NET-259, REQ-NET-260, REQ-NET-261, REQ-NET-262, REQ-NET-263, REQ-NET-264, REQ-NET-265, REQ-NET-266, REQ-NET-267, REQ-NET-268, REQ-NET-269, REQ-NET-270, REQ-NET-271, REQ-NET-272, REQ-NET-273, REQ-NET-274, REQ-NET-275, REQ-NET-276, REQ-NET-277, REQ-NET-278, REQ-NET-279, REQ-NET-280, REQ-NET-281, REQ-NET-282, REQ-NET-283, REQ-NET-497, REQ-NET-620, REQ-NET-621, REQ-NET-862, REQ-NET-863, REQ-NET-864, REQ-NET-865, REQ-NET-866, REQ-SEC-97 |
| [0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md) | amended 2026-12-25 | in force | REQ-BUILD-78, REQ-SCAN-2, REQ-SCAN-3, REQ-SCAN-4, REQ-SCAN-5, REQ-SCAN-6, REQ-SCAN-7, REQ-SCAN-8, REQ-SCAN-9, REQ-SCAN-10, REQ-SCAN-11, REQ-SCAN-12, REQ-SCAN-13, REQ-SCAN-14, REQ-SCAN-15, REQ-SCAN-16, REQ-SCAN-17, REQ-SCAN-18, REQ-SCAN-19, REQ-SCAN-20, REQ-SCAN-21, REQ-SCAN-22, REQ-SCAN-24, REQ-SCAN-25, REQ-SCAN-26, REQ-SCAN-27, REQ-SCAN-28, REQ-SCAN-29, REQ-SCAN-30, REQ-SCAN-31, REQ-SCAN-32, REQ-SCAN-33, REQ-SCAN-34, REQ-SCAN-35, REQ-SCAN-36, REQ-SCAN-37, REQ-SCAN-38, REQ-SCAN-39, REQ-SCAN-40, REQ-SCAN-44, REQ-SCAN-45, REQ-SCAN-46, REQ-SCAN-47, REQ-SCAN-48, REQ-SCAN-49, REQ-SCAN-50, REQ-SCAN-51, REQ-SCAN-52, REQ-SCAN-53, REQ-SCAN-54, REQ-SCAN-55, REQ-SCAN-56, REQ-SCAN-57, REQ-SCAN-58, REQ-SCAN-59, REQ-SCAN-60, REQ-SCAN-70, REQ-SCAN-73, REQ-SCAN-82 |
| [0302](../decisions/0302-what-a-machine-says-of-itself.md) | amended by [0409](../decisions/0409-what-a-window-can-do-a-command-can-do.md); amended 2026-12-30 | proposed | REQ-OBSERVE-369, REQ-OBSERVE-371, REQ-OBSERVE-390, REQ-STATUS-1, REQ-STATUS-2, REQ-STATUS-3, REQ-STATUS-4, REQ-STATUS-5, REQ-STATUS-6, REQ-STATUS-7, REQ-STATUS-8, REQ-STATUS-9, REQ-STATUS-11, REQ-STATUS-12, REQ-STATUS-13, REQ-STATUS-16, REQ-STATUS-17, REQ-STATUS-18, REQ-STATUS-19, REQ-STATUS-20, REQ-STATUS-21, REQ-STATUS-22, REQ-STATUS-23, REQ-STATUS-24, REQ-STATUS-25, REQ-STATUS-26, REQ-STATUS-27 |
| [0288](../decisions/0288-atomos-jsonpath.md) | - | in force | REQ-CONFIG-251, REQ-CONFIG-252, REQ-FORMAT-111, REQ-FORMAT-112, REQ-FORMAT-113, REQ-FORMAT-114, REQ-FORMAT-115, REQ-FORMAT-116, REQ-FORMAT-117, REQ-FORMAT-118, REQ-FORMAT-119, REQ-FORMAT-120, REQ-FORMAT-121, REQ-TEST-128 |
| [0292](../decisions/0292-atomos-s-own-dhcpv4-server-in-place-of-kea.md) | amended 2026-12-31 | proposed | REQ-DHCP-5, REQ-DHCP-6, REQ-DHCP-7, REQ-DHCP-8, REQ-DHCP-9, REQ-DHCP-10 |
| [0307](../decisions/0307-atomos-ledger-the-one-log-engine.md) | amended by [0097](../decisions/0097-the-velocity-brake.md); amended 2026-12-31 | in force | REQ-BACKUP-141, REQ-CI-523, REQ-CI-525, REQ-CRYPTO-130, REQ-FLEET-33, REQ-FLEET-297, REQ-FLEET-298, REQ-FLEET-299, REQ-FLEET-300, REQ-FLEET-301, REQ-FLEET-302, REQ-FLEET-303, REQ-IDENTITY-223, REQ-MIGRATIONS-71, REQ-OBSERVE-113, REQ-OBSERVE-114, REQ-OBSERVE-115, REQ-OBSERVE-116, REQ-OBSERVE-117, REQ-OBSERVE-118, REQ-OBSERVE-119, REQ-OBSERVE-120, REQ-OBSERVE-121, REQ-OBSERVE-122, REQ-OBSERVE-123, REQ-OBSERVE-124, REQ-OBSERVE-125, REQ-OBSERVE-126, REQ-OBSERVE-127, REQ-OBSERVE-128, REQ-OBSERVE-129, REQ-OBSERVE-130, REQ-OBSERVE-131, REQ-OBSERVE-132, REQ-OBSERVE-133, REQ-OBSERVE-219, REQ-SECRETS-86, REQ-SECRETS-94, REQ-SIGN-173, REQ-SIGN-174, REQ-SIGN-175, REQ-UPDATE-101, REQ-UPDATE-103, REQ-UPDATE-201 |
| [0308](../decisions/0308-the-hardware-s-parts-read-from-the-kernel.md) | amended by [0416](../decisions/0416-no-firmware-updates-before-1-0.md); amended 2026-12-28 | in force | REQ-FLEET-40, REQ-FLEET-41, REQ-FLEET-48, REQ-FLEET-278, REQ-IMAGE-56, REQ-IMAGE-87, REQ-IMAGE-88, REQ-IMAGE-89, REQ-IMAGE-90, REQ-IMAGE-91, REQ-IMAGE-92, REQ-IMAGE-93, REQ-IMAGE-94, REQ-IMAGE-95, REQ-IMAGE-96, REQ-IMAGE-97, REQ-IMAGE-98, REQ-IMAGE-99, REQ-IMAGE-100, REQ-IMAGE-101, REQ-IMAGE-102, REQ-IMAGE-103, REQ-IMAGE-104, REQ-IMAGE-105, REQ-IMAGE-106, REQ-IMAGE-107, REQ-IMAGE-108, REQ-IMAGE-109, REQ-IMAGE-110, REQ-OBSERVE-253, REQ-OBSERVE-254, REQ-OBSERVE-255, REQ-OBSERVE-256, REQ-OBSERVE-257, REQ-OBSERVE-258, REQ-OBSERVE-259, REQ-SEC-259, REQ-SEC-260 |
| [0309](../decisions/0309-the-ruleset-proved-from-its-text.md) | amended 2026-12-30 | in force | REQ-BUILD-774, REQ-FIREWALL-1, REQ-FIREWALL-2, REQ-FIREWALL-3, REQ-FIREWALL-4, REQ-FIREWALL-5, REQ-FIREWALL-162, REQ-FIREWALL-201, REQ-FIREWALL-202, REQ-FIREWALL-203, REQ-FIREWALL-204, REQ-FIREWALL-205, REQ-FIREWALL-206, REQ-FIREWALL-207, REQ-FIREWALL-208, REQ-FIREWALL-212, REQ-FIREWALL-213, REQ-FIREWALL-217, REQ-OBSERVE-308, REQ-SCAN-90, REQ-SCAN-96, REQ-SCAN-98 |
| [0310](../decisions/0310-new-hardware-at-a-locked-machine-gets-no-driver.md) | - | in force | REQ-PERIPHERAL-1, REQ-PERIPHERAL-2, REQ-PERIPHERAL-3, REQ-PERIPHERAL-4, REQ-PERIPHERAL-5, REQ-PERIPHERAL-6, REQ-PERIPHERAL-7, REQ-PERIPHERAL-11, REQ-PERIPHERAL-14, REQ-PERIPHERAL-15, REQ-PERIPHERAL-16, REQ-PERIPHERAL-17, REQ-PERIPHERAL-18, REQ-PERIPHERAL-19, REQ-PERIPHERAL-81, REQ-PERIPHERAL-82, REQ-PERIPHERAL-83, REQ-PERIPHERAL-85, REQ-PERIPHERAL-93, REQ-PERIPHERAL-94, REQ-PERIPHERAL-95, REQ-PERIPHERAL-96, REQ-PERIPHERAL-97, REQ-PERIPHERAL-98, REQ-PERIPHERAL-99, REQ-PERIPHERAL-100, REQ-PERIPHERAL-102, REQ-PERIPHERAL-121, REQ-PERIPHERAL-130 |
| [0311](../decisions/0311-no-plugins-and-no-webassembly.md) | amended by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md), [0407](../decisions/0407-no-nvidia-graphics-in-atomos-1-0.md); amended 2026-12-27 | in force | REQ-BUILD-153, REQ-BUILD-154, REQ-BUILD-155, REQ-BUILD-156, REQ-BUILD-157, REQ-BUILD-158, REQ-BUILD-180, REQ-BUILD-298, REQ-BUILD-299, REQ-BUILD-300, REQ-BUILD-301, REQ-BUILD-302, REQ-BUILD-303, REQ-BUILD-304, REQ-BUILD-305, REQ-BUILD-306, REQ-BUILD-307, REQ-BUILD-308, REQ-BUILD-309, REQ-BUILD-310, REQ-BUILD-311, REQ-BUILD-316, REQ-BUILD-370, REQ-BUILD-411, REQ-BUILD-442, REQ-BUILD-443, REQ-BUILD-644, REQ-BUILD-645, REQ-CLI-233, REQ-CLI-234, REQ-CLI-235, REQ-CONFIG-195, REQ-CONFIG-196, REQ-CONFIG-197, REQ-CONFIG-198, REQ-CONFIG-199, REQ-CONFIG-200, REQ-CONFIG-201, REQ-CONFIG-202, REQ-CONFIG-203, REQ-CONFIG-204, REQ-CONFIG-205, REQ-CONFIG-206, REQ-CONFIG-207, REQ-CONFIG-208, REQ-CONFIG-251, REQ-CONFIG-313, REQ-CONFIG-574, REQ-CONFIG-575, REQ-CONFIG-576, REQ-CONFIG-577, REQ-CONFIG-578, REQ-CONFIG-579, REQ-CONFIG-580, REQ-CONFIG-581, REQ-CONFIG-582, REQ-CONFIG-583, REQ-CONFIG-584, REQ-CONFIG-586, REQ-CONFIG-587, REQ-CONFIG-588, REQ-CRYPTO-133, REQ-DEP-145, REQ-DOCS-43, REQ-DOCS-51, REQ-DOCS-56, REQ-DOCS-104, REQ-DOCS-246, REQ-DOCS-247, REQ-DOCS-248, REQ-FORMAT-220, REQ-IMAGE-111, REQ-MODULE-23, REQ-MODULE-24, REQ-MODULE-25, REQ-MODULE-26, REQ-MODULE-40, REQ-MODULE-41, REQ-MODULE-42, REQ-MODULE-43, REQ-MODULE-44, REQ-MODULE-45, REQ-MODULE-46, REQ-MODULE-47, REQ-MODULE-48, REQ-MODULE-118, REQ-MODULE-220, REQ-OBSERVE-185, REQ-PERIPHERAL-24, REQ-PERIPHERAL-90, REQ-RELEASE-34, REQ-TEST-127, REQ-TEST-128, REQ-TEST-129, REQ-TEST-130, REQ-TEST-131, REQ-TEST-132, REQ-TEST-133, REQ-TEST-135, REQ-TEST-136, REQ-TEST-137, REQ-TEST-138, REQ-TEST-139, REQ-TEST-140, REQ-TEST-141, REQ-TEST-142, REQ-TEST-143, REQ-TEST-144, REQ-TEST-145, REQ-TEST-146, REQ-TEST-147, REQ-TEST-148, REQ-TEST-149, REQ-TEST-150, REQ-TEST-151, REQ-TEST-152, REQ-TEST-153, REQ-TEST-154, REQ-TEST-155, REQ-TEST-156, REQ-TEST-157, REQ-TEST-158, REQ-TEST-161, REQ-TEST-162, REQ-TEST-163, REQ-TEST-164, REQ-TEST-165, REQ-TEST-166, REQ-TEST-167, REQ-TEST-168, REQ-TEST-169, REQ-TEST-170, REQ-TEST-171, REQ-TEST-172, REQ-TEST-173, REQ-TEST-174, REQ-TEST-175, REQ-TEST-176, REQ-TEST-229, REQ-TEST-246, REQ-TEST-247, REQ-TEST-575, REQ-TEST-576, REQ-TEST-577, REQ-TEST-578, REQ-TEST-579, REQ-TEST-580, REQ-TEST-582 |
| [0313](../decisions/0313-unbound-s-control-spoken-by-atomos-s-own-client.md) | amended 2026-12-28 | in force | REQ-NET-67, REQ-NET-81, REQ-NET-89, REQ-NET-93, REQ-NET-604, REQ-SCAN-84, REQ-SCAN-85, REQ-SCAN-96, REQ-SCAN-97, REQ-SCAN-98, REQ-UNBOUND-1, REQ-UNBOUND-2, REQ-UNBOUND-3, REQ-UNBOUND-4, REQ-UNBOUND-5, REQ-UNBOUND-7, REQ-UNBOUND-8, REQ-UNBOUND-18, REQ-UNBOUND-19, REQ-UNBOUND-20, REQ-UNBOUND-21, REQ-UNBOUND-22 |
| [0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md) | amended by [0353](../decisions/0353-the-composite-signature-s-forms.md); amended 2026-12-29 | in force | REQ-DIAGRAM-17, REQ-DIAGRAM-18, REQ-DIAGRAM-19, REQ-DIAGRAM-20, REQ-DIAGRAM-21, REQ-DIAGRAM-22, REQ-DIAGRAM-23, REQ-DIAGRAM-24, REQ-DIAGRAM-25, REQ-DIAGRAM-26, REQ-DIAGRAM-27, REQ-DIAGRAM-28, REQ-DIAGRAM-29, REQ-DIAGRAM-30, REQ-DIAGRAM-31, REQ-DIAGRAM-33, REQ-DIAGRAM-34, REQ-DIAGRAM-35, REQ-DIAGRAM-36, REQ-DIAGRAM-37, REQ-DIAGRAM-38, REQ-DIAGRAM-39, REQ-DIAGRAM-40, REQ-DOCUMENT-1, REQ-DOCUMENT-3, REQ-DOCUMENT-8, REQ-DOCUMENT-9, REQ-DOCUMENT-10, REQ-DOCUMENT-22, REQ-DOCUMENT-23, REQ-DOCUMENT-25 |
| [0315](../decisions/0315-a-file-s-metadata-is-kept-corrected-and-shown.md) | - | in force | R22.6, REQ-METADATA-1, REQ-METADATA-2, REQ-METADATA-3, REQ-METADATA-4, REQ-METADATA-5, REQ-METADATA-6, REQ-METADATA-7, REQ-METADATA-8, REQ-METADATA-9, REQ-METADATA-10, REQ-METADATA-11, REQ-METADATA-12, REQ-METADATA-13, REQ-METADATA-14, REQ-METADATA-15, REQ-METADATA-16, REQ-METADATA-17, REQ-METADATA-18, REQ-METADATA-19, REQ-METADATA-20, REQ-METADATA-21 |
| [0316](../decisions/0316-a-person-s-credentials.md) | amended 2026-12-31 | in force | REQ-CRYPTO-280, REQ-SECRETS-78, REQ-SECRETS-79, REQ-SECRETS-80, REQ-SECRETS-81, REQ-SECRETS-82, REQ-SECRETS-86, REQ-SECRETS-87, REQ-SECRETS-88, REQ-SECRETS-89, REQ-SECRETS-90, REQ-SECRETS-91, REQ-SECRETS-92, REQ-SECRETS-93, REQ-SECRETS-94, REQ-SECRETS-95, REQ-VAULT-356 |
| [0318](../decisions/0318-one-build-for-every-image.md) | amended by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); amended 2027-01-01 | in force | R22.32, REQ-BUILD-1, REQ-BUILD-2, REQ-BUILD-3, REQ-BUILD-4, REQ-BUILD-5, REQ-BUILD-609, REQ-BUILD-695, REQ-BUILD-701, REQ-BUILD-757, REQ-CI-493, REQ-CI-6190 |
| [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md) | amended by [0386](../decisions/0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md); amended 2026-12-25 | in force | R1.6, R3.1, R14.2, R18.3, R18.8, R21.2, R21.4, R21.6, R22.4, R22.5, R22.23, R22.35, R22.39, R22.58, R22.60, REQ-BUS-5, REQ-BUS-6, REQ-BUS-7, REQ-BUS-80, REQ-BUS-81, REQ-BUS-82, REQ-BUS-83, REQ-BUS-84, REQ-BUS-85, REQ-BUS-86, REQ-BUS-87, REQ-BUS-88, REQ-BUS-97, REQ-BUS-102, REQ-BUS-127, REQ-BUS-129, REQ-BUS-132, REQ-CONFIG-398, REQ-CONFIG-399, REQ-CONFIG-400, REQ-CONFIG-401, REQ-CONFIG-402, REQ-CONFIG-403, REQ-CONFIG-405, REQ-IMAGE-283, REQ-KUBERNETES-7, REQ-NAMESPACE-1, REQ-NAMESPACE-2, REQ-NAMESPACE-3, REQ-NAMESPACE-4, REQ-NAMESPACE-5, REQ-NAMESPACE-6, REQ-NAMESPACE-11, REQ-NAMESPACE-12, REQ-NAMESPACE-15, REQ-NET-15, REQ-NET-16, REQ-NET-17, REQ-NET-18, REQ-NET-19, REQ-NET-285, REQ-NET-286, REQ-NET-287, REQ-NET-288, REQ-NET-289, REQ-NET-290, REQ-NET-291, REQ-NET-292, REQ-NET-293, REQ-NET-294, REQ-NET-295, REQ-NET-296, REQ-NET-297, REQ-NET-298, REQ-NET-299, REQ-NET-300, REQ-NET-301, REQ-NET-302, REQ-NET-303, REQ-NET-304, REQ-NET-305, REQ-NET-306, REQ-NET-307, REQ-NET-308, REQ-NET-309, REQ-NET-310, REQ-NET-311, REQ-NET-312, REQ-NET-313, REQ-NET-314, REQ-NET-315, REQ-NET-316, REQ-NET-317, REQ-NET-318, REQ-NET-319, REQ-NET-320, REQ-NET-321, REQ-NET-322, REQ-NET-323, REQ-NET-324, REQ-NET-325, REQ-NET-326, REQ-NET-327, REQ-PERM-220, REQ-PERM-221, REQ-PERM-222, REQ-PERM-223, REQ-PERM-224, REQ-PERM-225, REQ-PERM-226, REQ-PERM-227, REQ-PERM-228, REQ-PERM-229, REQ-PERM-230, REQ-PERM-231, REQ-PERM-232, REQ-PERM-233, REQ-PERM-234, REQ-PERM-235, REQ-PERM-236, REQ-PERM-237, REQ-PERM-260, REQ-PERM-263, REQ-POWER-5, REQ-POWER-21, REQ-PRINT-1, REQ-PRINT-2, REQ-PRINT-3, REQ-PRINT-4, REQ-PRINT-5, REQ-PRINT-6, REQ-PRINT-7, REQ-PRINT-8, REQ-PRINT-9, REQ-PRINT-10, REQ-PRINT-11, REQ-PRINT-12, REQ-PRINT-13, REQ-PRINT-14, REQ-PRINT-15, REQ-PRINT-16, REQ-PRINT-17, REQ-PRINT-18, REQ-PRINT-19, REQ-PRINT-20, REQ-PRINT-21, REQ-PRINT-22, REQ-PRINT-23, REQ-PRINT-41, REQ-PRINT-79, REQ-PRINT-84, REQ-PRINT-120, REQ-SEC-210, REQ-SEC-211, REQ-STORAGE-139, REQ-TEST-179, REQ-TEST-180, REQ-TEST-181, REQ-TEST-182, REQ-TEST-184, REQ-TEST-187, REQ-TEST-188, REQ-TEST-189, REQ-TEST-190, REQ-TEST-191, REQ-TEST-192, REQ-TEST-193, REQ-TEST-194, REQ-TEST-195, REQ-TIME-127, REQ-TIME-128 |
| [0320](../decisions/0320-the-schema-registry-described-beside-the-reader-s-types.md) | - | proposed | REQ-CI-58, REQ-CI-62 |
| [0334](../decisions/0334-the-document-store.md) | amended 2026-12-31 | in force | REQ-DOC-1, REQ-DOC-2, REQ-DOC-3, REQ-DOC-4, REQ-DOC-5, REQ-DOC-6, REQ-DOC-7, REQ-DOC-8, REQ-DOC-9, REQ-DOC-10, REQ-DOC-11, REQ-DOC-12, REQ-DOC-13, REQ-DOC-14 |
| [0322](../decisions/0322-cbor-read-and-written-once.md) | - | proposed | REQ-ACME-16, REQ-CBOR-1, REQ-CBOR-2, REQ-CBOR-3, REQ-CBOR-4, REQ-CBOR-5, REQ-CBOR-6, REQ-CBOR-7, REQ-CBOR-8, REQ-CBOR-9, REQ-CBOR-10 |
| [0382](../decisions/0382-quinn-proto-adopted-as-atomos-quic.md) | amended 2027-01-01 | in force | REQ-QUIC-1, REQ-QUIC-2, REQ-QUIC-3, REQ-QUIC-4, REQ-QUIC-5, REQ-QUIC-6, REQ-QUIC-7, REQ-QUIC-8, REQ-QUIC-9, REQ-QUIC-10, REQ-QUIC-11, REQ-QUIC-12, REQ-QUIC-13, REQ-QUIC-14, REQ-QUIC-15, REQ-QUIC-16, REQ-QUIC-19, REQ-QUIC-20 |
| [0326](../decisions/0326-a-project-s-build-time-commands.md) | amended 2026-12-30 | in force | REQ-ECOSYSTEM-1, REQ-ECOSYSTEM-3, REQ-ECOSYSTEM-4, REQ-ECOSYSTEM-6, REQ-ECOSYSTEM-7, REQ-ECOSYSTEM-8, REQ-ECOSYSTEM-9, REQ-ECOSYSTEM-10, REQ-ECOSYSTEM-11, REQ-ECOSYSTEM-12, REQ-ECOSYSTEM-13, REQ-ECOSYSTEM-14 |
| [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md) | amended 2026-12-30 | proposed | REQ-FORMAT-252, REQ-FORMAT-253, REQ-KMS-6, REQ-KMS-7, REQ-KMS-8, REQ-KMS-9, REQ-KMS-10 |
| [0385](../decisions/0385-atomos-acme-the-acme-protocol-for-both-ends.md) | amended 2026-12-28 | proposed | REQ-ACME-1, REQ-ACME-2, REQ-ACME-3, REQ-ACME-4, REQ-ACME-5, REQ-ACME-6, REQ-ACME-7, REQ-ACME-8, REQ-ACME-9, REQ-ACME-10, REQ-ACME-11, REQ-ACME-12, REQ-ACME-13, REQ-ACME-14, REQ-ACME-15, REQ-ACME-16, REQ-ACME-17, REQ-ACME-18, REQ-ACME-19, REQ-ACME-20, REQ-ACME-21, REQ-ACME-22, REQ-ACME-23, REQ-CRYPTO-262 |
| [0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md) | amended 2026-12-27 | in force | R4.6, R14.3, R18.9, R22.14, R23.2, R23.17, R23.18, REQ-CONFIG-253 |
| [0335](../decisions/0335-every-app-s-long-work-runs-in-one-operations-service-of-the-person-s.md) | amended by [0350](../decisions/0350-where-a-function-several-programs-need-lives.md); amended 2026-12-29 | in force | REQ-OPS-1, REQ-OPS-2, REQ-OPS-3, REQ-OPS-4, REQ-OPS-5, REQ-OPS-6, REQ-OPS-8, REQ-OPS-9, REQ-OPS-11, REQ-OPS-12, REQ-OPS-13, REQ-OPS-14, REQ-OPS-15, REQ-OPS-16, REQ-OPS-17, REQ-PERM-288 |
| [0339](../decisions/0339-the-rar-reader-adopted-from-rar-reader.md) | - | in force | none: the RAR reader's requirements name the roadmap rows that brought it in |
| [0341](../decisions/0341-every-set-of-monitors-remembered.md) | amended 2026-12-30 | in force | REQ-DISPLAY-1, REQ-DISPLAY-2, REQ-DISPLAY-3, REQ-DISPLAY-4, REQ-DISPLAY-5, REQ-DISPLAY-6, REQ-DISPLAY-7, REQ-DISPLAY-8, REQ-DISPLAY-9, REQ-DISPLAY-10, REQ-DISPLAY-11, REQ-DISPLAY-12, REQ-DISPLAY-15, REQ-DISPLAY-16 |
| [0358](../decisions/0358-what-stops-a-landing.md) | amended by [0424](../decisions/0424-how-a-change-lands.md), [0427](../decisions/0427-quality-assurance-and-integration-as-one-whole.md), [0438](../decisions/0438-landing-until-1-0.md); amended 2027-01-01 | in force | REQ-CI-778, REQ-CI-779, REQ-CI-780, REQ-CI-781, REQ-CI-6123, REQ-CI-6124, REQ-CI-6125, REQ-CI-6233 |
| [0360](../decisions/0360-generic-netlink-ethtool-nl80211-and-nf-tables-read-by-atomos-netlink.md) | amended by [0450](../decisions/0450-atomos-firewall-the-kernel-owner-of-the-packet-filter.md); amended 2026-12-30 | proposed | REQ-NETLINK-20, REQ-NETLINK-21, REQ-NETLINK-22, REQ-NETLINK-23, REQ-NETLINK-24, REQ-NETLINK-25, REQ-NETLINK-26, REQ-NETLINK-27, REQ-NETLINK-28, REQ-NETLINK-30, REQ-SYSCALL-104, REQ-TEST-875 |
| [0369](../decisions/0369-the-exchange-rates-fetched-by-one-service-and-answered-without-network.md) | amended 2026-12-27 | proposed | REQ-RATES-1, REQ-RATES-2, REQ-RATES-3, REQ-RATES-4, REQ-RATES-5, REQ-RATES-6, REQ-RATES-7, REQ-RATES-8, REQ-RATES-9, REQ-RATES-10, REQ-RATES-11, REQ-RATES-12, REQ-RATES-13, REQ-RATES-14 |
| [0371](../decisions/0371-the-image-store.md) | - | in force | REQ-BACKUP-190, REQ-BACKUP-191, REQ-BUILD-731, REQ-BUILD-732, REQ-CLUSTER-316, REQ-CLUSTER-317, REQ-CLUSTER-318, REQ-CONTAINER-80, REQ-CONTAINER-81, REQ-CONTAINER-82, REQ-CONTAINER-83, REQ-CONTAINER-84, REQ-CONTAINER-85, REQ-CONTAINER-86, REQ-CONTAINER-87, REQ-CONTAINER-88, REQ-CONTAINER-89, REQ-CONTAINER-90, REQ-CONTAINER-91, REQ-CONTAINER-92, REQ-CONTAINER-93, REQ-CONTAINER-94, REQ-CONTAINER-95, REQ-CONTAINER-96, REQ-CONTAINER-97, REQ-CONTAINER-99, REQ-CONTAINER-100, REQ-CONTAINER-101, REQ-CONTAINER-102, REQ-CONTAINER-103, REQ-FLEET-336, REQ-FLEET-337, REQ-IMAGE-354, REQ-IMAGE-355, REQ-SCAN-144, REQ-SCAN-145, REQ-SCAN-146, REQ-SCAN-147, REQ-SIGN-41, REQ-SIGN-43, REQ-SIGN-44, REQ-SIGN-213, REQ-SIGN-214, REQ-TEST-864, REQ-TEST-865, REQ-TEST-866, REQ-TEST-867, REQ-TEST-868 |
| [0386](../decisions/0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md) | amended 2026-12-30 | proposed | REQ-DEVICEPLUGIN-1, REQ-DEVICEPLUGIN-2, REQ-DEVICEPLUGIN-3, REQ-DEVICEPLUGIN-4, REQ-NAMESPACE-15 |
| [0357](../decisions/0357-the-archive-mirror-is-the-build-machine-s.md) | - | in force | none: no page states the archive mirror's requirements yet; owed to the build's and the documentation's pages (mirrorrace, M15.58) |
| [0359](../decisions/0359-the-wave-plan-as-data.md) | amended by [0449](../decisions/0449-the-update-path-machines-fetch-and-the-device-judges.md); amended 2026-12-30 | proposed | REQ-UPDATE-215, REQ-UPDATE-216, REQ-UPDATE-217, REQ-UPDATE-224, REQ-UPDATE-225 |
| [0389](../decisions/0389-one-client-of-kubernetes-api.md) | - | proposed | REQ-KUBERNETES-1, REQ-KUBERNETES-2, REQ-KUBERNETES-3, REQ-KUBERNETES-4, REQ-KUBERNETES-6, REQ-KUBERNETES-7, REQ-KUBERNETES-8, REQ-KUBERNETES-9 |
| [0376](../decisions/0376-high-availability-in-the-application-one-replication-path-per-data-class.md) | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md), [0420](../decisions/0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md); amended 2026-12-28 | in force | none: no requirement of the CLUSTER, STORAGE or BACKUP pages names it yet |
| [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md) | amended 2026-12-30 | in force | none: no requirement of the VM, CLUSTER or IDENTITY pages names it yet |
| [0378](../decisions/0378-a-workload-keeps-durable-state-only-in-a-platform-service-or-an-acknowledged-volume.md) | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended 2026-12-27 | in force | none: no requirement of the CLUSTER, CONFIG or STORAGE pages names it yet |
| [0366](../decisions/0366-one-percent-encoding-and-one-file-uri.md) | amended 2026-12-31 | proposed | REQ-FORMAT-244, REQ-FORMAT-245, REQ-FORMAT-246, REQ-FORMAT-247, REQ-FORMAT-248, REQ-FORMAT-279, REQ-FORMAT-280, REQ-FORMAT-281, REQ-FORMAT-282, REQ-FORMAT-290 |
| [0367](../decisions/0367-the-settings-a-program-is-handed.md) | - | proposed | REQ-SETTINGLINES-1, REQ-SETTINGLINES-2, REQ-SETTINGLINES-3, REQ-SETTINGLINES-4, REQ-SETTINGLINES-5, REQ-SETTINGLINES-6, REQ-SETTINGLINES-7 |
| [0368](../decisions/0368-one-cms-atomos-cryptography-cms.md) | - | proposed | REQ-SIGN-195, REQ-SIGN-196, REQ-SIGN-197, REQ-SIGN-198, REQ-SIGN-199 |
| [0402](../decisions/0402-atomos-s-own-intrusion-detection-engine-replaces-suricata.md) | - | in force | REQ-FIREWALL-179, REQ-FIREWALL-180, REQ-FIREWALL-181, REQ-FIREWALL-182, REQ-FIREWALL-183, REQ-FIREWALL-184, REQ-FIREWALL-188, REQ-IDS-1, REQ-IDS-2, REQ-IDS-3, REQ-IDS-4, REQ-IDS-5, REQ-IDS-6, REQ-IDS-7, REQ-IDS-8, REQ-IDS-9, REQ-IDS-10, REQ-IDS-11 |
| [0416](../decisions/0416-no-firmware-updates-before-1-0.md) | - | in force | REQ-FLEET-155, REQ-UPDATE-152 |
| [0388](../decisions/0388-atomos-identity-s-directory-model.md) | - | in force | REQ-BUILD-716, REQ-IDENTITY-312, REQ-IDENTITY-313, REQ-IDENTITY-314, REQ-IDENTITY-315, REQ-IDENTITY-316, REQ-IDENTITY-317, REQ-IDENTITY-318, REQ-IDENTITY-319, REQ-IDENTITY-320, REQ-IDENTITY-321, REQ-IDENTITY-326, REQ-IDENTITY-327 |
| [0413](../decisions/0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md) | - | in force | none: no requirement of the book's pages (docs/specification/) nor rule of the desktop rulebook (docs/desktop/rules.md) names decision 0413 in its Source -- looked for in all of them, configuration.md, login.md and command-line.md first; owed to those three and the rulebook (languagerecord, M3.321) |
| [0415](../decisions/0415-one-revocation-list-on-every-machine-and-one-check-for-every-program.md) | amended 2026-12-29 | in force | REQ-CI-6206, REQ-REVOCATION-8, REQ-REVOCATION-9, REQ-REVOCATION-10, REQ-REVOCATION-11, REQ-REVOCATION-12, REQ-REVOCATION-13, REQ-REVOCATION-14, REQ-REVOCATION-15, REQ-REVOCATION-16, REQ-REVOCATION-17, REQ-REVOCATION-18, REQ-REVOCATION-19, REQ-REVOCATION-20, REQ-REVOCATION-21, REQ-REVOCATION-22, REQ-REVOCATION-23, REQ-REVOCATION-24, REQ-REVOCATION-27, REQ-REVOCATION-28, REQ-REVOCATION-29, REQ-REVOCATION-30, REQ-REVOCATION-31, REQ-REVOCATION-32 |
| [0363](../decisions/0363-the-scheduled-pppoe-renewal-s-moment.md) | - | in force | REQ-NET-801, REQ-NET-802, REQ-NET-806 |
| [0392](../decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md) | amended 2027-01-01 | in force | REQ-NET-881, REQ-NET-882, REQ-TIME-287, REQ-TIME-288, REQ-VAULT-336, REQ-VAULT-339, REQ-VAULT-364, REQ-VAULT-365, REQ-VAULT-366 |
| [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | amended by [0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md), [0407](../decisions/0407-no-nvidia-graphics-in-atomos-1-0.md), [0457](../decisions/0457-one-optional-ai-interface-over-the-model-context-protocol.md), [0459](../decisions/0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md); amended 2027-01-01 | in force | REQ-BUS-165, REQ-DEP-297, REQ-DISPLAY-12, REQ-RENDERER-1, REQ-RENDERER-2, REQ-RENDERER-3, REQ-RENDERER-4, REQ-RENDERER-5, REQ-RENDERER-6, REQ-RENDERER-7, REQ-RENDERER-8, REQ-RENDERER-9, REQ-SCENE-1, REQ-SCENE-2, REQ-SCENE-3, REQ-SCENE-4, REQ-SCENE-5, REQ-SCENE-6, REQ-SCENE-7, REQ-SCENE-8, REQ-SCENE-9, REQ-SCENE-10, REQ-SCENE-11, REQ-SCENE-14, REQ-SCENE-15, REQ-TEXT-3 |
| [0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md) | - | in force | REQ-TEXT-1, REQ-TEXT-2, REQ-TEXT-3, REQ-TEXT-4, REQ-TEXT-5, REQ-TEXT-6 |
| [0414](../decisions/0414-one-system-for-testing-measuring-and-debugging.md) | amended by [0457](../decisions/0457-one-optional-ai-interface-over-the-model-context-protocol.md); amended 2027-01-01 | in force | none: no requirement of the TEST or CI pages names it yet |
| [0431](../decisions/0431-an-application-s-copies-follow-its-load.md) | - | in force | REQ-APPOBS-12, REQ-CLUSTER-319, REQ-CLUSTER-320, REQ-CONFIG-710, REQ-CONFIG-711 |
| [0336](../decisions/0336-one-reader-of-http-heads.md) | amended by [0395](../decisions/0395-http-1-1-s-messages-adopted-from-ureq-proto.md); amended 2026-12-30 | in force | REQ-HTTP-1, REQ-HTTP-2, REQ-HTTP-3, REQ-HTTP-6, REQ-HTTP-7, REQ-HTTP-30 |
| [0395](../decisions/0395-http-1-1-s-messages-adopted-from-ureq-proto.md) | amended by [0405](../decisions/0405-the-one-https-client-drives-atomos-http-s-client-machine.md); amended 2026-12-27 | in force | REQ-HTTP-1, REQ-HTTP-2, REQ-HTTP-3, REQ-HTTP-4, REQ-HTTP-5, REQ-HTTP-6, REQ-HTTP-7, REQ-HTTP-8, REQ-HTTP-9, REQ-HTTP-10, REQ-HTTP-11, REQ-HTTP-12, REQ-HTTP-13, REQ-HTTP-14, REQ-HTTP-15, REQ-HTTP-16, REQ-HTTP-17, REQ-HTTP-18, REQ-HTTP-19, REQ-HTTP-20, REQ-HTTP-21, REQ-HTTP-22, REQ-HTTP-23, REQ-HTTP-24, REQ-HTTP-25, REQ-HTTP-27, REQ-HTTP-30, REQ-HTTP-31, REQ-HTTP-34 |
| [0405](../decisions/0405-the-one-https-client-drives-atomos-http-s-client-machine.md) | amended 2026-12-31 | in force | REQ-CRYPTO-289, REQ-HTTP-4, REQ-HTTP-5, REQ-HTTP-8, REQ-HTTP-9, REQ-HTTP-10, REQ-HTTP-11, REQ-HTTP-12, REQ-HTTP-13, REQ-HTTP-14, REQ-HTTP-15, REQ-HTTP-16, REQ-HTTP-17, REQ-HTTP-18, REQ-HTTP-19, REQ-HTTP-20, REQ-HTTP-21, REQ-HTTP-22, REQ-HTTP-23, REQ-HTTP-24, REQ-HTTP-25, REQ-HTTP-27, REQ-HTTP-28, REQ-HTTP-31, REQ-HTTP-32, REQ-HTTP-33, REQ-HTTP-34, REQ-HTTP-35, REQ-HTTP-36 |
| [0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md) | amended by [0449](../decisions/0449-the-update-path-machines-fetch-and-the-device-judges.md); amended 2026-12-30 | in force | REQ-CI-6109, REQ-CI-6239, REQ-CI-6241, REQ-CI-6242, REQ-CI-6243, REQ-DEP-291, REQ-DEP-292, REQ-DEP-293, REQ-DEP-294 |
| [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md) | amended 2026-12-31 | in force | REQ-BACKUP-17, REQ-CLUSTER-125, REQ-CONFIG-388, REQ-FLEET-9, REQ-FLEET-13, REQ-FLEET-32, REQ-FLEET-68, REQ-FLEET-92, REQ-FLEET-95, REQ-FLEET-96, REQ-FLEET-102, REQ-FLEET-104, REQ-FLEET-110, REQ-FLEET-141, REQ-FLEET-211, REQ-FLEET-232, REQ-FLEET-258, REQ-FLEET-259, REQ-FLEET-266, REQ-FLEET-280, REQ-FLEET-322, REQ-FLEET-325, REQ-FLEET-327, REQ-FLEET-329, REQ-IDENTITY-36, REQ-IDENTITY-129, REQ-IDENTITY-252, REQ-LOGIN-123, REQ-OBSERVE-206, REQ-UPDATE-95, REQ-UPDATE-96, REQ-UPDATE-102, REQ-UPDATE-113, REQ-UPDATE-226, REQ-VAULT-214 |
| [0422](../decisions/0422-one-standard-for-binding-a-c-library.md) | - | in force | REQ-BINDING-1, REQ-BINDING-2, REQ-BINDING-3, REQ-BINDING-4, REQ-CI-523, REQ-CI-524, REQ-CI-525, REQ-CI-6178, REQ-SYSCALL-14, REQ-TEST-887 |
| [0426](../decisions/0426-segmentation-by-icu4x-s-neo-segmenters-with-icu-s-dictionaries.md) | - | proposed | REQ-TEXT-4, REQ-TEXT-5, REQ-TEXT-6 |
| [0433](../decisions/0433-the-wired-802-1x-authenticator-is-atomos-s-own.md) | - | in force | REQ-NET-812, REQ-NET-813, REQ-NET-814, REQ-NET-815, REQ-NET-816, REQ-NET-817, REQ-NET-818, REQ-NET-819, REQ-NET-820, REQ-NET-821, REQ-NET-822, REQ-NET-823, REQ-NET-824, REQ-NET-825, REQ-NET-828, REQ-NET-829 |
| [0438](../decisions/0438-landing-until-1-0.md) | amended 2027-01-01 | in force | REQ-CI-455, REQ-CI-781, REQ-CI-6152, REQ-CI-6153, REQ-CI-6175 |
| [0440](../decisions/0440-one-reader-and-writer-of-a-packet-s-headers.md) | - | proposed | REQ-IDS-13, REQ-IDS-14, REQ-IDS-15, REQ-NET-763, REQ-NET-830, REQ-NET-831, REQ-NET-832, REQ-NET-833, REQ-NET-834, REQ-NET-835, REQ-NET-836, REQ-NET-837, REQ-NET-838, REQ-NET-839, REQ-NET-840, REQ-NET-841, REQ-NET-842, REQ-NET-853 |
| [0398](../decisions/0398-a-person-s-preferences-one-typed-file-per-program-written-whole-and-watched-no-service.md) | amended by [0410](../decisions/0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md); amended 2026-12-30 | in force | REQ-PREFERENCES-4, REQ-PREFERENCES-5, REQ-PREFERENCES-10, REQ-PREFERENCES-11, REQ-PREFERENCES-12, REQ-PREFERENCES-13, REQ-PREFERENCES-14, REQ-PREFERENCES-17 |
| [0410](../decisions/0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md) | amended 2026-12-30 | in force | REQ-PREFERENCES-1, REQ-PREFERENCES-2, REQ-PREFERENCES-3, REQ-PREFERENCES-6, REQ-PREFERENCES-7, REQ-PREFERENCES-8, REQ-PREFERENCES-9, REQ-PREFERENCES-15, REQ-PREFERENCES-16, REQ-PREFERENCES-18, REQ-PREFERENCES-19 |
| [0443](../decisions/0443-which-memory-gets-huge-pages-what-a-program-asks-for.md) | - | in force | REQ-MODULE-257 |
| [0448](../decisions/0448-a-machine-whose-battery-discharges-is-on-battery.md) | - | in force | R21.4, REQ-POWER-23, REQ-POWER-24 |
| [0449](../decisions/0449-the-update-path-machines-fetch-and-the-device-judges.md) | - | in force | REQ-CONFIG-494, REQ-CONFIG-495, REQ-FLEET-155, REQ-FLEET-269, REQ-MIGRATIONS-69, REQ-UPDATE-53, REQ-UPDATE-55, REQ-UPDATE-62, REQ-UPDATE-78, REQ-UPDATE-81, REQ-UPDATE-115, REQ-UPDATE-140, REQ-UPDATE-141, REQ-UPDATE-145, REQ-UPDATE-154, REQ-UPDATE-168, REQ-UPDATE-179, REQ-UPDATE-205, REQ-UPDATE-210, REQ-UPDATE-215, REQ-UPDATE-225, REQ-UPDATE-251, REQ-UPDATE-252, REQ-UPDATE-253, REQ-UPDATE-254, REQ-UPDATE-255, REQ-UPDATE-256, REQ-UPDATE-257, REQ-UPDATE-258, REQ-UPDATE-259, REQ-UPDATE-260, REQ-UPDATE-261, REQ-UPDATE-262, REQ-UPDATE-263, REQ-UPDATE-268, REQ-UPDATE-269, REQ-UPDATE-270, REQ-UPDATE-271, REQ-UPDATE-272, REQ-UPDATE-273, REQ-UPDATE-274, REQ-UPDATE-275, REQ-UPDATE-276, REQ-UPDATE-277 |
| [0450](../decisions/0450-atomos-firewall-the-kernel-owner-of-the-packet-filter.md) | - | proposed | REQ-FIREWALL-228, REQ-FIREWALL-229, REQ-FIREWALL-230, REQ-FIREWALL-231, REQ-NETLINK-44 |
| [0451](../decisions/0451-selinux-is-atomos-s-mandatory-access-control.md) | - | in force | R18.5, REQ-SEC-261, REQ-SEC-262, REQ-SEC-263, REQ-SEC-264, REQ-SEC-265, REQ-SEC-266, REQ-SEC-267, REQ-SEC-268, REQ-SEC-269, REQ-SEC-270, REQ-SEC-271, REQ-SEC-272, REQ-SEC-273, REQ-SEC-274, REQ-SEC-275, REQ-SEC-276, REQ-SEC-277, REQ-SEC-278, REQ-SEC-279, REQ-SEC-280 |
| [0453](../decisions/0453-find-in-a-text-held-in-chunks-by-regex-automata-s-lazy-dfa.md) | amended 2026-12-31 | in force | R23.19 |
| [0457](../decisions/0457-one-optional-ai-interface-over-the-model-context-protocol.md) | - | in force | REQ-AI-1, REQ-AI-2, REQ-AI-3, REQ-AI-4, REQ-AI-5, REQ-AI-6, REQ-AI-7, REQ-AI-8, REQ-AI-9, REQ-AI-10, REQ-AI-11, REQ-AI-12, REQ-AI-13, REQ-AI-14, REQ-AI-15, REQ-AI-16, REQ-AI-17, REQ-AI-18, REQ-AI-19, REQ-AI-20, REQ-AI-21, REQ-AI-22, REQ-AI-23, REQ-AI-24, REQ-AI-25, REQ-AI-26, REQ-AI-27, REQ-AI-28, REQ-AI-29, REQ-AI-30, REQ-AI-31, REQ-AI-32, REQ-AI-33, REQ-AI-34, REQ-AI-35, REQ-AI-36, REQ-AI-37, REQ-AI-38, REQ-AI-39, REQ-AI-40, REQ-AI-41 |
| [0459](../decisions/0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md) | - | in force | R5.4, R9.2, R9.4, R9.5, REQ-FORMAT-292, REQ-FORMAT-293, REQ-FORMAT-294, REQ-FORMAT-295, REQ-FORMAT-296, REQ-FORMAT-297, REQ-FORMAT-298, REQ-FORMAT-299, REQ-FORMAT-300, REQ-FORMAT-301, REQ-FORMAT-302, REQ-FORMAT-303, REQ-FORMAT-304, REQ-FORMAT-305, REQ-FORMAT-306, REQ-FORMAT-307 |

## Settled questions

| Source | Newest amendment | Status | Yields |
| --- | --- | --- | --- |
| Q-001 | - | in force | none: a convention of the repository's language, how the project writes |
| Q-002 | - | in force | none: the naming and language of the project's documents |
| Q-003 | - | in force | REQ-CI-428, REQ-CI-432, REQ-TEST-216 |
| Q-004 | - | in force | REQ-BOOT-148, REQ-CI-523, REQ-CI-524, REQ-SYSCALL-52 |
| Q-005 | amended by Q-612 | superseded by [0200](../decisions/0200-the-ci-in-rust.md) | REQ-CI-341, REQ-CI-342 |
| Q-006 | - | in force | REQ-BUILD-100, REQ-IMAGE-19, REQ-IMAGE-20 |
| Q-007 | - | in force | none: carried by 0008 |
| Q-008 | - | in force | REQ-DEP-165 |
| Q-009 | - | in force | REQ-CONFIG-275 |
| Q-010 | - | in force | REQ-CONFIG-276 |
| Q-011 | - | in force | REQ-CONFIG-277, REQ-LOGIN-88, REQ-LOGIN-89 |
| Q-012 | - | withdrawn | REQ-BUILD-84 |
| Q-013 | - | in force | REQ-CONFIG-278, REQ-CONFIG-279 |
| Q-014 | amended by [0063](../decisions/0063-one-machine-type.md), Q-405 | superseded by Q-405 | REQ-BOOT-129, REQ-VAULT-90 |
| Q-015 | - | in force | REQ-VAULT-78 |
| Q-016 | - | superseded by [0063](../decisions/0063-one-machine-type.md), Q-404 | none: every area it names records why it yields none there |
| Q-017 | - | in force | REQ-CONFIG-280, REQ-NET-379, REQ-NET-409 |
| Q-018 | amended 2026-12-20 | superseded by Q-336 | REQ-CONFIG-281, REQ-FIREWALL-42, REQ-NET-410 |
| Q-019 | - | in force | REQ-NET-411, REQ-VAULT-66 |
| Q-020 | - | in force | REQ-CI-371, REQ-CI-380, REQ-TEST-217 |
| Q-021 | - | in force | REQ-IMAGE-127, REQ-TEST-218 |
| Q-022 | - | in force | REQ-CI-489 |
| Q-023 | - | in force | REQ-PERM-49, REQ-PERM-50 |
| Q-024 | amended 2026-12-24 | in force | REQ-IMAGE-128 |
| Q-025 | - | in force | REQ-BUILD-323, REQ-IMAGE-22 |
| Q-026 | - | in force | none: a rule of where the harness's code lives, held by REQ-CI rows of the dependency direction (CONTRIBUTING §5), see Findings |
| Q-027 | - | in force | REQ-BOOT-152, REQ-CI-523, REQ-CI-526, REQ-CI-571, REQ-SYSCALL-17, REQ-SYSCALL-52 |
| Q-028 | - | in force | REQ-BUILD-323, REQ-IMAGE-129 |
| Q-029 | - | in force | REQ-IMAGE-130 |
| Q-030 | amended 2026-12-20 | in force | REQ-PERIPHERAL-68, REQ-PERM-53, REQ-SEC-37, REQ-SEC-99, REQ-SEC-100 |
| Q-031 | - | superseded by Q-372, Q-375 | REQ-BUILD-85, REQ-BUILD-324, REQ-DEP-166 |
| Q-032 | - | in force | REQ-BUILD-102 |
| Q-033 | - | in force | REQ-BUILD-325 |
| Q-035 | - | in force | REQ-CONFIG-282, REQ-CONFIG-283, REQ-NET-412 |
| Q-040 | - | in force | REQ-BUILD-61 |
| Q-044 | - | in force | REQ-BUILD-20, REQ-BUILD-326, REQ-MODULE-66 |
| Q-045 | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-23 | in force | REQ-MODULE-67, REQ-MODULE-68, REQ-MODULE-69, REQ-TEST-219 |
| Q-046 | - | in force | REQ-CONFIG-284, REQ-CONFIG-285, REQ-NET-413 |
| Q-047 | - | in force | REQ-CONFIG-286, REQ-NET-414, REQ-VAULT-17, REQ-VAULT-129 |
| Q-041 | amended 2026-12-24 | in force in part; superseded in part by Q-403 | REQ-BOOT-6, REQ-IMAGE-131, REQ-PERIPHERAL-61, REQ-PERIPHERAL-62 |
| Q-042 | - | in force | REQ-BUILD-327, REQ-BUILD-328, REQ-CLI-147, REQ-RELEASE-10 |
| Q-043 | - | in force | REQ-MODULE-69, REQ-TEST-219, REQ-TEST-220 |
| Q-036 | - | in force | REQ-CONFIG-287, REQ-FIREWALL-26, REQ-FIREWALL-27, REQ-FIREWALL-223, REQ-MODULE-5, REQ-MODULE-6 |
| Q-037 | - | in force | REQ-FIREWALL-19, REQ-TEST-221 |
| Q-034 | amended by [0063](../decisions/0063-one-machine-type.md), Q-404 | in force | REQ-CONFIG-504, REQ-INSTALL-1, REQ-INSTALL-33, REQ-NET-415, REQ-NET-747, REQ-VM-8 |
| Q-038 | - | in force | REQ-CONFIG-285, REQ-CONFIG-286, REQ-NET-413, REQ-NET-416, REQ-VAULT-17, REQ-VAULT-129 |
| Q-039 | - | in force | REQ-BUILD-329, REQ-LOGIN-101, REQ-LOGIN-102, REQ-VAULT-62, REQ-VAULT-73, REQ-VAULT-80, REQ-VAULT-250, REQ-VAULT-251, REQ-VAULT-253, REQ-VAULT-281 |
| Q-048 | - | in force | REQ-BUILD-329, REQ-BUILD-330, REQ-VAULT-250, REQ-VAULT-251, REQ-VAULT-261, REQ-VAULT-262 |
| Q-049 | - | superseded by [0063](../decisions/0063-one-machine-type.md), Q-404 | REQ-LOGIN-104, REQ-VAULT-281 |
| Q-050 | - | in force | REQ-CLI-81, REQ-CLI-82, REQ-VAULT-251 |
| Q-051 | - | in force | REQ-BUILD-331, REQ-BUILD-332, REQ-CI-65 |
| Q-052 | amended 2026-12-20 | in force | REQ-INSTALL-34, REQ-NET-417 |
| Q-053 | amended 2026-12-22 | in force | REQ-NET-418, REQ-NET-419, REQ-NET-420, REQ-NET-421, REQ-NET-422, REQ-NET-454, REQ-NET-748, REQ-NET-749, REQ-NET-750, REQ-NET-751, REQ-NET-752 |
| Q-054 | amended by [0156](../decisions/0156-simplification-audit-first-measured-cuts.md) | withdrawn | REQ-CONFIG-288, REQ-CONFIG-289, REQ-CONFIG-294, REQ-INSTALL-22, REQ-INSTALL-35, REQ-INSTALL-36 |
| Q-055 | amended 2026-12-20 | in force | REQ-BUILD-24, REQ-BUILD-333, REQ-IMAGE-132, REQ-IMAGE-133, REQ-IMAGE-134, REQ-IMAGE-176, REQ-IMAGE-352 |
| Q-056 | - | in force | REQ-TEST-222, REQ-TEST-223 |
| Q-057 | amended 2026-12-24 | in force | REQ-IMAGE-135, REQ-IMAGE-136, REQ-SEC-16, REQ-SEC-101 |
| Q-058 | - | in force | REQ-CONFIG-290, REQ-CONFIG-291, REQ-PERM-11 |
| Q-059 | - | in force | REQ-CONFIG-292, REQ-CONFIG-293, REQ-TEST-224 |
| Q-060 | - | in force | REQ-CONFIG-292, REQ-CONFIG-294, REQ-INSTALL-37, REQ-NET-423 |
| Q-062 | amended 2026-12-30 | in force | REQ-BUILD-86, REQ-BUILD-334, REQ-CONFIG-26, REQ-CONFIG-27, REQ-CONFIG-28, REQ-CONFIG-29, REQ-CONFIG-32, REQ-CONFIG-295, REQ-CONFIG-724 |
| Q-063 | amended 2026-12-20 | in force | REQ-BOOT-135, REQ-IMAGE-139, REQ-PERIPHERAL-61, REQ-PERIPHERAL-62, REQ-STORAGE-90, REQ-STORAGE-95 |
| Q-064 | amended by [0203](../decisions/0203-udf-mounted-read-only.md), [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-23 | in force | REQ-BOOT-7, REQ-BOOT-37, REQ-BUILD-33, REQ-IMAGE-33, REQ-IMAGE-243, REQ-PERIPHERAL-25, REQ-PERIPHERAL-62, REQ-PERIPHERAL-63, REQ-SEC-102, REQ-SEC-103, REQ-SEC-104, REQ-SEC-105, REQ-SEC-226, REQ-SIGN-38, REQ-TEST-425 |
| Q-065 | - | withdrawn | REQ-PERIPHERAL-24, REQ-PERIPHERAL-64 |
| Q-066 | - | in force | REQ-IMAGE-144 |
| Q-067 | amended by Q-518 | in force | REQ-NET-424, REQ-NET-425, REQ-NET-426 |
| Q-068 | amended by [0118](../decisions/0118-one-consent-for-everything-proprietary.md), Q-521; amended 2026-12-29 | in force | REQ-BOOT-20, REQ-BOOT-21, REQ-IMAGE-137, REQ-IMAGE-138, REQ-PERIPHERAL-65 |
| Q-069 | - | superseded by Q-270 | none: carried by 0017 |
| Q-070 | amended 2026-12-14 | in force | REQ-IMAGE-36, REQ-IMAGE-139, REQ-INSTALL-38, REQ-STORAGE-91, REQ-VM-9 |
| Q-071 | - | in force | REQ-BOOT-135, REQ-CLI-83 |
| Q-072 | amended 2026-12-27 | in force | REQ-IMAGE-111, REQ-PERIPHERAL-24 |
| Q-073 | - | in force | REQ-CONFIG-296 |
| Q-074 | amended by [0203](../decisions/0203-udf-mounted-read-only.md); amended 2026-12-26 | in force | REQ-PERIPHERAL-22, REQ-SEC-102 |
| Q-075 | amended 2026-12-20 | superseded by Q-097 | REQ-IMAGE-36, REQ-TESTIMAGE-12, REQ-TESTIMAGE-13, REQ-VM-10, REQ-VM-11, REQ-VM-12, REQ-VM-13, REQ-VM-14 |
| Q-076 | - | in force | REQ-BUILD-335 |
| Q-077 | - | in force | REQ-BUILD-336, REQ-BUILD-337, REQ-BUILD-338 |
| Q-078 | - | in force | REQ-BUILD-339 |
| Q-079 | amended by Q-635; amended 2026-12-20 | in force | REQ-BUILD-340 |
| Q-080 | - | in force | REQ-BUILD-71 |
| Q-081 | amended 2026-12-31 | in force | REQ-TEST-225 |
| Q-082 | amended by Q-635; amended 2026-12-20 | in force | REQ-BUILD-62, REQ-BUILD-340, REQ-BUILD-341, REQ-CI-65, REQ-SIGN-1, REQ-SIGN-6 |
| Q-061 | amended 2026-12-20 | in force | REQ-BOOT-154, REQ-STORAGE-92, REQ-STORAGE-93 |
| Q-107 | - | in force | REQ-BUILD-342 |
| Q-108 | - | in force | REQ-CLI-2, REQ-CONFIG-43, REQ-CONFIG-44 |
| Q-096 | amended 2026-12-20 | superseded by Q-466 | REQ-CONFIG-297, REQ-PERIPHERAL-66 |
| Q-104 | amended 2026-12-24 | in force | REQ-CONFIG-56 |
| Q-105 | - | in force | REQ-CONFIG-298, REQ-MODULE-70, REQ-MODULE-71 |
| Q-097 | - | superseded by Q-138 | REQ-IMAGE-36, REQ-IMAGE-140 |
| Q-103 | - | in force | REQ-BUILD-343, REQ-BUILD-344 |
| Q-099 | amended by [0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md); amended 2026-12-28 | in force | REQ-BUILD-345, REQ-CONFIG-8, REQ-CONFIG-9, REQ-CONFIG-299, REQ-CONFIG-575, REQ-MODULE-66, REQ-PERM-241, REQ-RESOURCE-52, REQ-RESOURCE-55, REQ-RESOURCE-62, REQ-RESOURCE-74, REQ-RESOURCE-78, REQ-RESOURCE-81, REQ-SEC-106 |
| Q-095 | amended 2026-12-16 | in force | REQ-CONFIG-300, REQ-FIREWALL-47, REQ-FIREWALL-49, REQ-FIREWALL-61, REQ-FIREWALL-64 |
| Q-100 | - | in force | REQ-VAULT-30, REQ-VAULT-31, REQ-VAULT-32 |
| Q-098 | amended 2026-12-20 | in force | none: carried by 0020 |
| Q-101 | - | in force | none: carried by 0021 |
| Q-102 | - | in force | REQ-BOOT-149, REQ-CI-428, REQ-TEST-226 |
| Q-106 | - | in force | REQ-BUILD-114, REQ-BUILD-115, REQ-BUILD-116, REQ-BUILD-117, REQ-BUILD-118, REQ-BUILD-326, REQ-ENGINE-6, REQ-MODULE-14 |
| Q-083 | - | in force | REQ-SIGN-8, REQ-SIGN-10, REQ-SIGN-11, REQ-SIGN-12, REQ-SIGN-25 |
| Q-084 | - | in force | REQ-BUILD-68, REQ-DEP-52, REQ-SCAN-14, REQ-SIGN-27, REQ-SIGN-28 |
| Q-085 | amended 2026-12-20 | superseded by Q-324, Q-427 | REQ-CLI-69, REQ-CLI-70, REQ-IMAGE-27, REQ-IMAGE-28, REQ-IMAGE-31, REQ-IMAGE-73, REQ-IMAGE-112, REQ-IMAGE-113, REQ-IMAGE-114, REQ-IMAGE-115, REQ-INSTALL-26, REQ-INSTALL-27, REQ-INSTALL-28, REQ-INSTALL-29, REQ-INSTALL-39, REQ-INSTALL-40, REQ-PERM-63, REQ-VM-15 |
| Q-086 | - | in force | REQ-BUILD-346, REQ-BUILD-347, REQ-CONFIG-301 |
| Q-087 | amended 2026-12-24 | in force | REQ-CRYPTO-111, REQ-LOGIN-99, REQ-SEC-15 |
| Q-088 | amended 2026-12-25 | in force | REQ-CONFIG-302, REQ-MODULE-72 |
| Q-089 | - | in force | REQ-CONFIG-303, REQ-FIREWALL-65 |
| Q-090 | - | in force | REQ-BUILD-348, REQ-CONFIG-53, REQ-PERM-2, REQ-PERM-3 |
| Q-091 | - | in force in part; superseded in part by Q-632 | REQ-MODULE-144, REQ-MODULE-145, REQ-MODULE-148, REQ-NET-843, REQ-SEC-107, REQ-SEC-108, REQ-SEC-109, REQ-SEC-110 |
| Q-092 | amended 2026-12-20 | in force | REQ-SEC-111, REQ-SEC-112 |
| Q-093 | amended by [0063](../decisions/0063-one-machine-type.md), Q-404 | in force | REQ-CONFIG-304, REQ-CONFIG-305, REQ-STORAGE-94 |
| Q-094 | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-24 | in force | REQ-BOOT-29, REQ-BOOT-30, REQ-BOOT-61, REQ-BOOT-62, REQ-BOOT-186, REQ-BOOT-208, REQ-SIGN-28, REQ-TESTIMAGE-2 |
| Q-109 | - | in force | REQ-LOGIN-133, REQ-MODULE-73, REQ-MODULE-74, REQ-MODULE-75, REQ-MODULE-76, REQ-PERM-19, REQ-SEC-46, REQ-SEC-235 |
| Q-110 | - | in force | REQ-IMAGE-29 |
| Q-111 | - | superseded by Q-422 | REQ-CLI-84, REQ-INSTALL-41 |
| Q-112 | amended 2026-12-25 | in force | REQ-FIREWALL-58, REQ-NET-427, REQ-NET-428, REQ-NET-429, REQ-NET-430 |
| Q-113 | - | in force | REQ-LOGIN-134, REQ-MODULE-74, REQ-MODULE-77, REQ-MODULE-78, REQ-MODULE-79, REQ-MODULE-80, REQ-PERM-18 |
| Q-114 | amended 2026-12-30 | withdrawn | REQ-CONFIG-306, REQ-IMAGE-34, REQ-PERM-276, REQ-STORAGE-95, REQ-VAULT-58, REQ-VAULT-344, REQ-VM-16 |
| Q-115 | amended 2026-12-23 | in force | REQ-BOOT-127, REQ-BOOT-129, REQ-NET-15, REQ-PERM-83, REQ-TESTIMAGE-14, REQ-VAULT-41, REQ-VAULT-66, REQ-VAULT-67, REQ-VAULT-68, REQ-VAULT-77, REQ-VAULT-81, REQ-VAULT-82, REQ-VAULT-87, REQ-VAULT-91, REQ-VAULT-128, REQ-VAULT-333 |
| Q-116 | amended 2026-12-25 | superseded by Q-518 | REQ-NET-431, REQ-NET-571, REQ-TEST-573 |
| Q-117 | - | in force | REQ-BUILD-104, REQ-BUILD-105, REQ-BUILD-349, REQ-BUILD-350 |
| Q-118 | - | superseded by Q-370 | REQ-BUILD-122, REQ-FORMAT-163, REQ-IMAGE-34, REQ-VM-16 |
| Q-119 | amended 2026-12-20 | in force | REQ-CONFIG-709, REQ-CONFIG-716, REQ-CONFIG-726, REQ-INSTALL-33, REQ-INSTALL-42, REQ-NET-432, REQ-NET-433, REQ-NET-434, REQ-STORAGE-1 |
| Q-120 | amended 2026-12-20 | in force | REQ-NET-430, REQ-VAULT-135, REQ-VM-17 |
| Q-121 | - | in force | REQ-NET-427, REQ-NET-435 |
| Q-122 | - | in force | REQ-BUILD-351, REQ-BUILD-352, REQ-CONFIG-12, REQ-CONFIG-13, REQ-VAULT-33, REQ-VAULT-248 |
| Q-123 | - | superseded by [0063](../decisions/0063-one-machine-type.md), Q-405 | REQ-CONFIG-307, REQ-VAULT-87, REQ-VAULT-88, REQ-VAULT-89, REQ-VAULT-263, REQ-VM-18 |
| Q-124 | amended 2026-12-16 | in force | REQ-FIREWALL-49, REQ-FIREWALL-66, REQ-NET-614 |
| Q-125 | amended 2026-12-24 | in force | REQ-NET-844, REQ-PERM-9, REQ-PERM-181, REQ-PERM-183, REQ-PERM-184, REQ-PERM-185, REQ-RESOURCE-56, REQ-RESOURCE-57, REQ-RESOURCE-60 |
| Q-126 | - | in force | REQ-CONFIG-67, REQ-CONFIG-68 |
| Q-127 | - | in force | REQ-CONFIG-67, REQ-CONFIG-69 |
| Q-128 | amended 2026-12-27 | in force | REQ-BOOT-73, REQ-LOGIN-101, REQ-LOGIN-102, REQ-LOGIN-103, REQ-STORAGE-96, REQ-VAULT-51, REQ-VAULT-52, REQ-VAULT-55, REQ-VAULT-59, REQ-VAULT-73, REQ-VAULT-253, REQ-VAULT-283 |
| Q-129 | - | in force | none: carried by 0021 |
| Q-130 | - | in force | REQ-BOOT-73, REQ-BOOT-74, REQ-BOOT-76, REQ-INSTALL-43 |
| Q-131 | amended 2026-12-27 | in force | REQ-STORAGE-84, REQ-STORAGE-85, REQ-VAULT-75, REQ-VAULT-273, REQ-VAULT-283 |
| Q-132 | amended 2026-12-20 | in force | REQ-CONFIG-308, REQ-CONFIG-309, REQ-CONFIG-310, REQ-CONFIG-311, REQ-CRYPTO-15, REQ-FIREWALL-36, REQ-FIREWALL-42, REQ-NET-379, REQ-NET-380, REQ-NET-381, REQ-NET-382, REQ-NET-383, REQ-NET-445, REQ-VAULT-73, REQ-VAULT-244, REQ-VAULT-245, REQ-VAULT-264 |
| Q-133 | amended 2026-12-16 | in force | REQ-IDENTITY-56, REQ-MODULE-50, REQ-MODULE-51, REQ-NET-436 |
| Q-134 | amended 2026-12-16 | in force in part; superseded in part by Q-180, Q-181, Q-201 | REQ-IDENTITY-6, REQ-IDENTITY-7, REQ-IDENTITY-58, REQ-IDENTITY-59, REQ-IDENTITY-65, REQ-IDENTITY-117, REQ-IDENTITY-224, REQ-VAULT-139, REQ-VAULT-265 |
| Q-135 | amended 2026-12-20 | in force | REQ-CONFIG-312, REQ-NET-20, REQ-TEST-469, REQ-TESTIMAGE-4 |
| Q-136 | amended by [0160](../decisions/0160-three-retention-classes.md), [0295](../decisions/0295-the-journal-kept-by-the-clock-as-set.md), Q-562; amended 2026-12-22 | in force | REQ-OBSERVE-9, REQ-OBSERVE-108, REQ-OBSERVE-112, REQ-OBSERVE-134, REQ-OBSERVE-135, REQ-OBSERVE-136, REQ-OBSERVE-137, REQ-OBSERVE-138, REQ-OBSERVE-145, REQ-STORAGE-86, REQ-STORAGE-87, REQ-TIME-78 |
| Q-137 | - | superseded by Q-323 | REQ-BOOT-151, REQ-SIGN-49, REQ-SIGN-54, REQ-SIGN-56, REQ-SIGN-58, REQ-SIGN-66, REQ-TEST-28 |
| Q-138 | - | superseded by [0061](../decisions/0061-the-system-on-partitions-of-its-own.md), Q-403 | REQ-IMAGE-116, REQ-UPDATE-119 |
| Q-139 | - | in force | REQ-CLI-177, REQ-INSTALL-30, REQ-INSTALL-31, REQ-INSTALL-44, REQ-INSTALL-45, REQ-INSTALL-46, REQ-INSTALL-78, REQ-NET-384 |
| Q-140 | - | superseded by Q-166, Q-167, Q-206 | REQ-BUILD-353, REQ-MODULE-81 |
| Q-141 | amended 2026-12-16 | in force | REQ-DATABASE-79, REQ-MODULE-53, REQ-STORAGE-62 |
| Q-142 | amended by [0371](../decisions/0371-the-image-store.md); amended 2026-12-27 | in force | REQ-CONTAINER-11, REQ-CONTAINER-15, REQ-IMAGE-141 |
| Q-143 | - | withdrawn | REQ-BUS-91, REQ-BUS-92, REQ-CLI-71, REQ-CLI-72, REQ-CLI-73, REQ-CLI-74, REQ-CLI-75, REQ-MODULE-56, REQ-PERM-145, REQ-VAULT-76 |
| Q-144 | - | in force | REQ-NET-840, REQ-NET-841, REQ-NET-842, REQ-TEST-6, REQ-TEST-196, REQ-TEST-197, REQ-TEST-198, REQ-TEST-199, REQ-TEST-227, REQ-TEST-228, REQ-TEST-345 |
| Q-145 | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-23 | in force | REQ-IMAGE-142, REQ-LOGIN-141, REQ-OBSERVE-9 |
| Q-146 | - | in force | REQ-BOOT-125, REQ-CLI-85, REQ-CLI-86, REQ-TEST-142, REQ-TEST-203, REQ-TEST-204, REQ-TEST-229, REQ-TEST-578 |
| Q-147 | - | in force | REQ-CONFIG-313, REQ-TEST-206, REQ-TEST-230 |
| Q-148 | - | in force | REQ-TEST-231, REQ-TEST-232, REQ-TEST-233, REQ-TEST-234, REQ-TEST-236, REQ-TEST-909 |
| Q-149 | - | in force | REQ-BOOT-77, REQ-BOOT-269, REQ-TEST-208, REQ-TEST-237 |
| Q-150 | - | withdrawn | REQ-NET-437, REQ-NET-438, REQ-TESTIMAGE-4, REQ-TIME-40, REQ-TIME-66, REQ-TIME-129 |
| Q-151 | - | in force | REQ-NET-398, REQ-NET-439, REQ-NET-440, REQ-NET-441, REQ-NET-442, REQ-TESTIMAGE-4 |
| Q-152 | - | superseded by Q-552 | REQ-BUS-4, REQ-DEP-163 |
| Q-153 | - | in force | REQ-DOCS-227, REQ-MODULE-57, REQ-MODULE-77, REQ-MODULE-82 |
| Q-154 | - | in force | REQ-PERIPHERAL-67, REQ-PERIPHERAL-68, REQ-PERM-56 |
| Q-155 | - | superseded by Q-233 | REQ-FIREWALL-25 |
| Q-156 | amended 2026-12-16 | in force | REQ-CONFIG-432, REQ-FIREWALL-53, REQ-FIREWALL-67, REQ-NET-614 |
| Q-157 | - | in force | REQ-NET-401, REQ-PPPOE-6, REQ-PPPOE-9, REQ-PPPOE-10, REQ-PPPOE-11, REQ-TEST-238, REQ-TEST-239 |
| Q-158 | - | in force | REQ-CONFIG-314, REQ-CONFIG-316, REQ-NET-383, REQ-NET-443, REQ-NET-444, REQ-NET-445 |
| Q-159 | - | in force | REQ-NET-466, REQ-TEST-240, REQ-TEST-241 |
| Q-160 | - | in force | REQ-NET-446 |
| Q-161 | amended 2026-12-16 | in force | REQ-CLUSTER-89, REQ-FIREWALL-167, REQ-NET-447, REQ-NET-448 |
| Q-162 | - | in force | REQ-DEP-291, REQ-IDENTITY-62, REQ-VAULT-139, REQ-VAULT-143, REQ-VAULT-144, REQ-VAULT-145, REQ-VAULT-244, REQ-VAULT-337, REQ-VAULT-338 |
| Q-163 | - | in force | REQ-CRYPTO-112, REQ-SIGN-61 |
| Q-164 | - | superseded by [0063](../decisions/0063-one-machine-type.md), Q-405 | REQ-SIGN-48 |
| Q-165 | - | in force | REQ-BUS-93, REQ-BUS-94, REQ-BUS-152, REQ-IMAGE-143 |
| Q-166 | amended 2026-12-20 | in force | REQ-MODULE-62, REQ-MODULE-84 |
| Q-167 | amended 2026-12-20 | in force | REQ-BUILD-354, REQ-MODULE-63, REQ-MODULE-85 |
| Q-168 | amended 2026-12-20 | in force | REQ-DEP-67, REQ-DEP-68, REQ-MODULE-62, REQ-SIGN-139 |
| Q-169 | - | in force | REQ-IDENTITY-66, REQ-TEST-211, REQ-TEST-242, REQ-TESTIMAGE-4 |
| Q-170 | - | in force | REQ-TEST-202, REQ-TEST-238, REQ-TEST-241, REQ-TEST-243, REQ-TESTIMAGE-6, REQ-VAULT-238 |
| Q-171 | amended 2026-12-16 | in force | REQ-DATABASE-80, REQ-DATABASE-96 |
| Q-172 | amended 2026-12-16 | in force | REQ-CONFIG-255, REQ-DATABASE-81, REQ-DATABASE-121, REQ-MODULE-54 |
| Q-173 | - | in force | REQ-MODULE-56 |
| Q-174 | - | in force | REQ-MODULE-56 |
| Q-175 | amended 2026-12-20 | in force | REQ-CONTAINER-12, REQ-MODULE-65, REQ-PERM-147 |
| Q-176 | amended 2026-12-20 | in force | REQ-CONTAINER-13, REQ-FIREWALL-163, REQ-MODULE-65 |
| Q-177 | amended 2026-12-20 | in force | REQ-CONTAINER-14, REQ-CONTAINER-15 |
| Q-178 | amended 2026-12-23 | in force in part; superseded in part by Q-364 | REQ-LOGIN-88, REQ-LOGIN-89, REQ-LOGIN-90, REQ-LOGIN-91, REQ-LOGIN-93, REQ-LOGIN-94, REQ-LOGIN-95, REQ-LOGIN-96, REQ-LOGIN-142, REQ-SEC-113 |
| Q-179 | - | in force | REQ-CONFIG-315, REQ-PERM-6, REQ-PERM-12, REQ-PERM-13 |
| Q-180 | amended 2026-12-16 | in force | REQ-IDENTITY-67, REQ-IDENTITY-68, REQ-IDENTITY-69 |
| Q-181 | - | in force | REQ-IDENTITY-67, REQ-VAULT-152 |
| Q-182 | - | in force | REQ-VAULT-76, REQ-VAULT-78 |
| Q-183 | - | in force | REQ-CRYPTO-9, REQ-FIREWALL-166, REQ-IDENTITY-1, REQ-NET-395, REQ-NET-449 |
| Q-184 | - | in force | REQ-BOOT-123, REQ-BOOT-125, REQ-BOOT-254, REQ-TEST-142, REQ-TEST-203, REQ-TEST-204, REQ-TEST-244, REQ-TESTIMAGE-1, REQ-TESTIMAGE-2, REQ-TESTIMAGE-3, REQ-TESTIMAGE-12, REQ-TESTIMAGE-13, REQ-TESTIMAGE-14, REQ-TESTIMAGE-15, REQ-TESTIMAGE-17 |
| Q-185 | - | in force | REQ-CLI-85, REQ-CLI-86, REQ-CLI-87, REQ-TEST-204, REQ-TEST-205, REQ-TEST-245, REQ-TESTIMAGE-1 |
| Q-186 | - | in force | REQ-CONFIG-313, REQ-TEST-138, REQ-TEST-206, REQ-TEST-246, REQ-TEST-247, REQ-TEST-248 |
| Q-187 | - | in force | REQ-TEST-231, REQ-TEST-232, REQ-TEST-234, REQ-TEST-235 |
| Q-188 | - | in force | REQ-CI-395, REQ-CI-396, REQ-CI-401, REQ-CI-490, REQ-CI-491, REQ-CI-494, REQ-TEST-208, REQ-TEST-209, REQ-TEST-237, REQ-TEST-249 |
| Q-189 | - | in force | REQ-CI-444, REQ-CI-518, REQ-TEST-210 |
| Q-190 | amended by Q-263; amended 2026-12-24 | in force | REQ-NET-397, REQ-NET-450, REQ-NET-451, REQ-NET-452, REQ-NET-453, REQ-TIME-66 |
| Q-191 | amended 2026-12-23 | in force | REQ-NET-399, REQ-NET-400, REQ-NET-453, REQ-NET-454, REQ-NET-455, REQ-NET-456 |
| Q-192 | amended 2026-12-21 | in force | REQ-BUS-95, REQ-BUS-96, REQ-DEP-65, REQ-DEP-163, REQ-DEP-167 |
| Q-193 | amended 2026-12-29 | in force | REQ-MODULE-83, REQ-PERIPHERAL-68, REQ-PERM-54 |
| Q-194 | - | in force | REQ-MODULE-57, REQ-MODULE-77 |
| Q-195 | - | superseded by Q-233 | REQ-FIREWALL-25 |
| Q-196 | - | in force | REQ-FIREWALL-53, REQ-FIREWALL-55 |
| Q-197 | - | in force | REQ-CONFIG-316, REQ-NET-402, REQ-NET-457 |
| Q-198 | - | in force | REQ-CLI-101, REQ-CLI-102, REQ-CLI-103, REQ-TEST-201, REQ-TEST-240, REQ-TEST-250 |
| Q-199 | amended by [0085](../decisions/0085-atomos-as-a-switch.md), Q-445, Q-492; amended 2026-12-16 | in force | REQ-FIREWALL-3, REQ-FIREWALL-69, REQ-NET-62, REQ-NET-446 |
| Q-200 | - | in force | REQ-CRYPTO-9, REQ-IDENTITY-1, REQ-NET-458, REQ-NET-459 |
| Q-201 | amended 2026-12-16 | superseded by Q-485 | REQ-IDENTITY-62, REQ-IDENTITY-70, REQ-IDENTITY-120, REQ-VAULT-139, REQ-VAULT-143, REQ-VAULT-145, REQ-VAULT-148, REQ-VAULT-244 |
| Q-202 | amended 2026-12-16 | in force | REQ-CLUSTER-251, REQ-CRYPTO-8, REQ-CRYPTO-16, REQ-CRYPTO-26, REQ-CRYPTO-215, REQ-IDENTITY-57, REQ-IDENTITY-71, REQ-IDENTITY-120, REQ-IDENTITY-161, REQ-IDENTITY-162, REQ-IDENTITY-163, REQ-SIGN-60, REQ-TEST-30, REQ-VAULT-140 |
| Q-203 | - | in force | REQ-DEP-158, REQ-DEP-159, REQ-DEP-168, REQ-DEP-169 |
| Q-204 | - | in force | REQ-CRYPTO-21, REQ-CRYPTO-113, REQ-CRYPTO-123, REQ-DEP-159 |
| Q-205 | - | in force | REQ-CLI-14, REQ-CRYPTO-113, REQ-CRYPTO-123, REQ-CRYPTO-214, REQ-DEP-160, REQ-DEP-161, REQ-DEP-162, REQ-DEP-170, REQ-DEP-171, REQ-DEP-172, REQ-DEP-173 |
| Q-206 | amended 2026-12-20 | in force | REQ-MODULE-86, REQ-SIGN-139 |
| Q-207 | - | in force | none: void, Deno struck (Q-206) |
| Q-208 | - | in force | REQ-MODULE-87, REQ-NET-460 |
| Q-209 | - | in force | REQ-BUILD-355, REQ-MODULE-88 |
| Q-210 | - | in force | REQ-BUILD-356, REQ-MODULE-63 |
| Q-211 | - | in force | REQ-MODULE-63, REQ-MODULE-89 |
| Q-212 | amended 2026-12-20 | in force | REQ-BUILD-357, REQ-DEP-69, REQ-SIGN-140 |
| Q-213 | amended 2026-12-15 | superseded by [0091](../decisions/0091-the-cache-kept-by-reachability.md) | REQ-BUILD-224, REQ-BUILD-358, REQ-BUILD-359, REQ-BUILD-360, REQ-BUILD-452, REQ-SCAN-16 |
| Q-214 | amended 2026-12-16 | in force | REQ-DATABASE-82, REQ-DATABASE-83, REQ-MODULE-64 |
| Q-215 | - | in force | REQ-CONTAINER-16, REQ-DATABASE-84, REQ-PERM-147 |
| Q-216 | amended 2026-12-16 | in force | REQ-DATABASE-85, REQ-MODULE-64 |
| Q-217 | amended 2026-12-20 | superseded by Q-314 | REQ-CONFIG-317, REQ-MODULE-62, REQ-MODULE-90 |
| Q-218 | amended 2026-12-20 | in force | REQ-CONTAINER-17, REQ-MODULE-65, REQ-SEC-114 |
| Q-219 | - | superseded by Q-314 | REQ-CONTAINER-18, REQ-FIREWALL-163, REQ-NET-461 |
| Q-220 | - | in force | REQ-CONFIG-254, REQ-CONFIG-318, REQ-CONFIG-319, REQ-CONFIG-320, REQ-CONFIG-321, REQ-CONFIG-322, REQ-CONFIG-323, REQ-CRYPTO-8, REQ-LOGIN-129, REQ-NET-14, REQ-NET-440, REQ-PERM-16, REQ-SEC-216, REQ-SEC-217, REQ-SIGN-166, REQ-TIME-66 |
| Q-221 | - | in force | REQ-CLI-26, REQ-CLI-162 |
| Q-222 | - | in force | REQ-CLI-88, REQ-CLI-89, REQ-CONFIG-324 |
| Q-223 | amended 2026-12-22 | in force | REQ-CLI-78, REQ-CLI-79, REQ-CLI-90, REQ-CLI-91, REQ-CLI-92, REQ-CLI-281, REQ-VAULT-195, REQ-VAULT-196 |
| Q-224 | amended 2026-12-20 | in force | REQ-CLI-80, REQ-CLI-93, REQ-CLI-94, REQ-CLI-95, REQ-CLI-96, REQ-CLI-97, REQ-CLI-98, REQ-CLI-99, REQ-VAULT-239, REQ-VAULT-242, REQ-VAULT-244, REQ-VAULT-264 |
| Q-225 | - | in force | REQ-CLI-100, REQ-CONFIG-75, REQ-CONFIG-171, REQ-CONFIG-172, REQ-CONFIG-173, REQ-CONFIG-325 |
| Q-226 | - | in force | REQ-LOGIN-133, REQ-MODULE-91, REQ-PERM-19 |
| Q-227 | - | in force | none: process, how decision records are kept |
| Q-228 | - | in force | none: repository layout, nothing to build |
| Q-229 | amended by [0464](../decisions/0464-when-memory-runs-out-the-system-and-running-work-are-kept.md); amended 2026-12-31 | in force | REQ-BOOT-36, REQ-CONFIG-467, REQ-CONFIG-468, REQ-CONFIG-469, REQ-DOCS-59, REQ-LOGIN-132, REQ-MODULE-60, REQ-MODULE-61, REQ-MODULE-92, REQ-MODULE-93, REQ-MODULE-94, REQ-MODULE-95, REQ-MODULE-96, REQ-MODULE-97, REQ-MODULE-98, REQ-MODULE-205, REQ-SEC-213, REQ-STORAGE-59, REQ-TEST-208 |
| Q-230 | - | in force | REQ-CI-48, REQ-CI-556, REQ-CI-557, REQ-CLI-104, REQ-CONFIG-482, REQ-MODULE-99, REQ-MODULE-100, REQ-MODULE-127, REQ-MODULE-180, REQ-MODULE-181, REQ-TEST-13, REQ-TEST-212, REQ-TEST-251, REQ-TESTIMAGE-2, REQ-TESTIMAGE-12 |
| Q-231 | - | in force | REQ-MODULE-101 |
| Q-232 | amended 2026-12-25 | in force | REQ-MODULE-102, REQ-MODULE-103, REQ-PERM-146 |
| Q-233 | - | in force | REQ-FIREWALL-24 |
| Q-234 | - | in force | REQ-NET-439, REQ-NET-462 |
| Q-235 | - | in force | REQ-CI-518 |
| Q-236 | amended 2026-12-20 | in force | REQ-CRYPTO-3, REQ-CRYPTO-114, REQ-DEP-182, REQ-VAULT-19, REQ-VAULT-35, REQ-VAULT-36 |
| Q-237 | amended 2026-12-24 | in force | REQ-CRYPTO-19, REQ-CRYPTO-23, REQ-CRYPTO-28, REQ-CRYPTO-115, REQ-DEP-43, REQ-DEP-174, REQ-DEP-175, REQ-PRINT-61 |
| Q-238 | amended 2026-12-28 | in force | REQ-BOOT-147, REQ-DEP-162, REQ-DEP-171, REQ-DEP-176, REQ-DEP-177, REQ-OBSERVE-146 |
| Q-239 | - | in force | REQ-CLI-104, REQ-CLI-105, REQ-MODULE-100, REQ-TEST-213, REQ-TEST-251, REQ-TEST-252 |
| Q-240 | - | in force | REQ-CONFIG-274, REQ-MODULE-92, REQ-STORAGE-97, REQ-STORAGE-98 |
| Q-241 | - | in force | REQ-PERIPHERAL-69, REQ-PERM-55 |
| Q-242 | - | in force | REQ-NET-398, REQ-NET-439, REQ-NET-455, REQ-NET-463 |
| Q-243 | - | in force | REQ-CONFIG-7, REQ-CONFIG-321, REQ-NET-364, REQ-NET-397, REQ-NET-450, REQ-NET-464, REQ-NET-465, REQ-NET-701, REQ-TIME-40, REQ-TIME-66, REQ-TIME-129 |
| Q-244 | - | in force | REQ-BUILD-318, REQ-BUILD-361, REQ-CRYPTO-116, REQ-IMAGE-202, REQ-TIME-27, REQ-TIME-47, REQ-TIME-48, REQ-TIME-70 |
| Q-245 | - | in force | REQ-CRYPTO-117, REQ-CRYPTO-118, REQ-VAULT-22, REQ-VAULT-28 |
| Q-246 | - | in force | REQ-IDENTITY-72 |
| Q-247 | amended 2026-12-16 | in force | REQ-CONFIG-326, REQ-IDENTITY-73, REQ-IDENTITY-161 |
| Q-248 | amended 2026-12-16 | in force | REQ-IDENTITY-61, REQ-IDENTITY-74, REQ-IDENTITY-163, REQ-OBSERVE-147 |
| Q-249 | - | in force | REQ-CRYPTO-33, REQ-CRYPTO-36, REQ-CRYPTO-119, REQ-CRYPTO-120, REQ-TEST-253, REQ-TEST-254, REQ-TEST-255, REQ-TEST-256, REQ-TEST-849 |
| Q-250 | amended 2026-12-23 | in force in part; superseded in part by Q-364 | REQ-CONFIG-327, REQ-CONFIG-328, REQ-LOGIN-91, REQ-LOGIN-100, REQ-LOGIN-142 |
| Q-251 | - | in force | REQ-NET-466, REQ-TEST-240, REQ-TESTIMAGE-5 |
| Q-252 | amended 2026-12-20 | in force | REQ-BUILD-362, REQ-SEC-115 |
| Q-253 | amended 2026-12-20 | in force | REQ-CONFIG-329, REQ-MODULE-104 |
| Q-254 | amended 2026-12-20 | in force | REQ-CONFIG-270, REQ-CONFIG-330, REQ-CONFIG-331, REQ-CONFIG-332, REQ-CONFIG-333, REQ-TEST-248, REQ-TEST-257 |
| Q-255 | - | in force | REQ-FIREWALL-3, REQ-FIREWALL-11, REQ-FIREWALL-12, REQ-NET-467 |
| Q-256 | - | in force | REQ-CONFIG-270, REQ-CONFIG-334, REQ-TEST-258, REQ-TEST-259, REQ-TEST-260 |
| Q-257 | amended 2026-12-16 | in force | REQ-DATABASE-86, REQ-DATABASE-87 |
| Q-258 | amended 2026-12-16 | in force | REQ-CONFIG-335, REQ-DATABASE-88, REQ-DATABASE-89 |
| Q-259 | - | superseded by Q-314 | REQ-CONTAINER-19, REQ-PERM-147 |
| Q-260 | - | superseded by Q-314 | REQ-CONTAINER-20 |
| Q-261 | amended 2026-12-20 | in force | REQ-CONTAINER-21, REQ-CONTAINER-22, REQ-SEC-116 |
| Q-262 | - | superseded by Q-314 | REQ-CONTAINER-23, REQ-DATABASE-90, REQ-PERM-148 |
| Q-263 | - | in force in part; superseded in part by Q-632 | REQ-NET-468, REQ-TIME-58, REQ-TIME-65, REQ-TIME-66, REQ-TIME-130, REQ-VAULT-149, REQ-VAULT-339 |
| Q-264 | amended 2026-12-25 | in force | REQ-CRYPTO-121, REQ-DATABASE-91, REQ-DATABASE-92, REQ-IDENTITY-75, REQ-TEST-135 |
| Q-265 | amended 2026-12-26 | in force | REQ-MODULE-205, REQ-STORAGE-99, REQ-TEST-232, REQ-TEST-261, REQ-TEST-262, REQ-TEST-263, REQ-ZFS-19 |
| Q-266 | amended by [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md); amended 2026-12-23 | in force | REQ-MODULE-205, REQ-OBSERVE-18, REQ-TEST-91, REQ-TEST-92, REQ-TEST-208, REQ-TEST-264, REQ-TESTIMAGE-2, REQ-TESTIMAGE-12 |
| Q-267 | amended 2026-12-23 | in force | REQ-BOOT-37, REQ-BOOT-58, REQ-SEC-117, REQ-SEC-118 |
| Q-268 | - | in force | REQ-CONFIG-336, REQ-CONFIG-337, REQ-NET-469, REQ-NET-749 |
| Q-269 | - | in force | REQ-CI-392, REQ-CI-629, REQ-CI-642, REQ-CI-780 |
| Q-270 | - | in force | REQ-CONFIG-45, REQ-CONFIG-240, REQ-CONFIG-241, REQ-CONFIG-338, REQ-CONFIG-339, REQ-CONFIG-516, REQ-CONFIG-563, REQ-DOCS-44, REQ-DOCS-45 |
| Q-271 | - | in force | REQ-CLI-106, REQ-CLI-107, REQ-CLI-185, REQ-CLI-210, REQ-CONFIG-324, REQ-CONFIG-534 |
| Q-272 | - | in force | REQ-CLUSTER-54, REQ-FIREWALL-63, REQ-FIREWALL-92, REQ-NET-470, REQ-NET-471, REQ-NET-572, REQ-NET-573 |
| Q-273 | amended by [0291](../decisions/0291-one-device-identity-admitted-once-proven-at-every-contact.md); amended 2026-12-22 | superseded by Q-380 | REQ-BOOT-78, REQ-CONFIG-340, REQ-CONFIG-526, REQ-CONFIG-716, REQ-NET-472 |
| Q-274 | - | in force | REQ-CLUSTER-55, REQ-FIREWALL-3, REQ-NET-473, REQ-NET-575, REQ-NET-576, REQ-NET-577, REQ-NET-844 |
| Q-275 | - | in force | REQ-CONFIG-341, REQ-CONFIG-342, REQ-NET-474 |
| Q-276 | amended 2026-12-16 | in force | none: moot since Q-314 removed the component it names |
| Q-277 | amended by [0300](../decisions/0300-the-exit-from-debian.md), Q-372; amended 2026-12-23 | in force | REQ-BUILD-361, REQ-BUILD-363, REQ-BUILD-364, REQ-BUILD-365, REQ-BUILD-366, REQ-BUILD-435, REQ-BUILD-436, REQ-IMAGE-202, REQ-TIME-70 |
| Q-278 | - | in force | REQ-CLI-108, REQ-CLI-185, REQ-CLI-210, REQ-CONFIG-343 |
| Q-279 | - | in force | none: moot, apps are dropped |
| Q-280 | - | in force | none: moot, apps are dropped |
| Q-281 | - | in force | none: moot, apps are dropped |
| Q-282 | - | in force | none: moot, apps are dropped |
| Q-283 | - | in force | REQ-BUILD-98, REQ-BUILD-367, REQ-CI-637, REQ-DEP-107, REQ-SIGN-22, REQ-SIGN-34 |
| Q-284 | - | superseded by Q-400 | REQ-BUILD-368, REQ-BUILD-369, REQ-SIGN-141 |
| Q-285 | - | in force | none: deferred to the builder's re-check, no requirement stated |
| Q-286 | - | in force | REQ-CI-392, REQ-CI-629, REQ-CI-642, REQ-CI-777, REQ-CI-780 |
| Q-287 | - | in force | REQ-OBSERVE-148, REQ-STORAGE-50, REQ-STORAGE-100, REQ-STORAGE-315, REQ-VAULT-274, REQ-ZFS-11 |
| Q-288 | - | in force | REQ-CI-490, REQ-CI-641 |
| Q-289 | amended by Q-505; amended 2026-12-16 | in force | REQ-BUILD-626, REQ-IMAGE-50, REQ-IMAGE-55, REQ-IMAGE-57, REQ-INSTALL-6, REQ-INSTALL-66, REQ-UPDATE-147 |
| Q-290 | - | superseded by Q-370 | REQ-INSTALL-118, REQ-STORAGE-101 |
| Q-291 | - | in force | REQ-INSTALL-119, REQ-INSTALL-120 |
| Q-292 | - | in force | REQ-INSTALL-121 |
| Q-293 | - | in force | none: left to the builder, no requirement stated |
| Q-294 | - | in force | REQ-OBSERVE-3, REQ-OBSERVE-139, REQ-OBSERVE-141, REQ-OBSERVE-149, REQ-OBSERVE-150 |
| Q-295 | amended 2026-12-20 | in force | REQ-OBSERVE-19, REQ-OBSERVE-155 |
| Q-296 | - | in force | REQ-OBSERVE-151, REQ-OBSERVE-389, REQ-SEC-119, REQ-STORAGE-102, REQ-STORAGE-205, REQ-ZFS-8, REQ-ZFS-11, REQ-ZFS-19 |
| Q-297 | - | in force | REQ-BACKUP-46, REQ-CONFIG-344, REQ-CONFIG-345, REQ-CONFIG-498 |
| Q-298 | amended 2026-12-16 | in force | REQ-BACKUP-47 |
| Q-299 | - | superseded by Q-360 | REQ-BACKUP-48, REQ-BACKUP-49, REQ-BACKUP-104 |
| Q-300 | - | in force | REQ-BACKUP-50, REQ-BACKUP-51, REQ-BACKUP-52, REQ-BACKUP-105, REQ-ZFS-21 |
| Q-301 | amended 2026-12-20 | in force | R1.1, REQ-IMAGE-144, REQ-IMAGE-145, REQ-MODULE-234 |
| Q-302 | - | superseded by Q-375 | REQ-BUILD-145, REQ-BUILD-146, REQ-BUILD-147, REQ-BUILD-151, REQ-PERM-42 |
| Q-303 | amended 2026-12-23 | in force | REQ-BUILD-153, REQ-BUILD-155, REQ-BUILD-156, REQ-BUILD-370, REQ-BUILD-371, REQ-BUILD-442, REQ-BUILD-443, REQ-BUILD-444, REQ-BUILD-445, REQ-MODULE-23, REQ-MODULE-24 |
| Q-304 | - | superseded by Q-375 | REQ-BUILD-372 |
| Q-305 | amended by Q-375 | in force | REQ-BUILD-373, REQ-BUILD-374, REQ-IMAGE-146, REQ-PERM-49, REQ-PERM-51 |
| Q-306 | - | superseded by Q-375 | REQ-BUILD-375 |
| Q-307 | amended 2026-12-23 | in force | REQ-BUILD-72, REQ-BUILD-241, REQ-BUILD-242, REQ-BUILD-243, REQ-BUILD-311, REQ-BUILD-376, REQ-BUILD-377, REQ-BUILD-448, REQ-BUILD-449, REQ-ECOSYSTEM-6, REQ-ECOSYSTEM-11, REQ-ECOSYSTEM-13, REQ-RESOURCE-80, REQ-SIGN-29 |
| Q-308 | - | in force | REQ-BUILD-371, REQ-BUILD-378, REQ-BUILD-445, REQ-BUILD-446, REQ-BUILD-447, REQ-BUILD-720, REQ-BUILD-723 |
| Q-309 | amended 2026-12-20 | in force | REQ-CI-522, REQ-RELEASE-35, REQ-RELEASE-36 |
| Q-310 | amended 2026-12-24 | in force | REQ-BUILD-379, REQ-BUILD-380, REQ-BUILD-381, REQ-BUILD-382, REQ-BUILD-450, REQ-PERM-43 |
| Q-311 | amended by [0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md); amended 2026-12-23 | superseded by Q-375 | REQ-BUILD-382, REQ-BUILD-450, REQ-PERM-44, REQ-PERM-45 |
| Q-312 | - | in force | REQ-BUILD-383, REQ-BUILD-413, REQ-ENGINE-2, REQ-ENGINE-11, REQ-ENGINE-12 |
| Q-313 | amended 2026-12-24 | superseded by Q-326 | REQ-CI-519, REQ-RELEASE-49, REQ-TEST-288, REQ-TEST-289 |
| Q-314 | - | in force | REQ-CLUSTER-56, REQ-CLUSTER-89, REQ-CONTAINER-24, REQ-CONTAINER-34, REQ-CONTAINER-42, REQ-IDENTITY-67, REQ-MODULE-52, REQ-MODULE-105, REQ-MODULE-106, REQ-MODULE-107, REQ-MODULE-108, REQ-MODULE-109, REQ-MODULE-110, REQ-MODULE-111, REQ-MODULE-112, REQ-PERM-53, REQ-SEC-214, REQ-SEC-215, REQ-STORAGE-94 |
| Q-315 | - | in force | REQ-CI-482, REQ-TEST-265, REQ-TEST-266, REQ-TEST-291, REQ-VAULT-249 |
| Q-316 | - | in force | REQ-CI-426, REQ-TEST-290 |
| Q-317 | - | in force | REQ-BUILD-118, REQ-BUILD-384, REQ-BUILD-385, REQ-BUILD-386, REQ-BUILD-451, REQ-CI-411, REQ-IMAGE-203, REQ-IMAGE-204, REQ-IMAGE-205, REQ-IMAGE-206 |
| Q-318 | amended by Q-505; amended 2026-12-16 | in force | REQ-BUILD-518, REQ-CI-415, REQ-CI-427, REQ-CLI-62, REQ-CLI-144, REQ-CLI-190, REQ-CLI-193, REQ-CLI-194, REQ-DOCS-104, REQ-INSTALL-47, REQ-INSTALL-48, REQ-TEST-606 |
| Q-319 | amended by Q-394, Q-471, Q-472; amended 2026-12-16 | superseded by Q-359 | REQ-FLEET-46, REQ-FLEET-47, REQ-FLEET-48, REQ-FLEET-49, REQ-FLEET-50, REQ-FLEET-51, REQ-FLEET-52, REQ-FLEET-153, REQ-IDENTITY-214, REQ-IMAGE-108, REQ-OBSERVE-152, REQ-UPDATE-168 |
| Q-320 | amended 2026-12-20 | in force | none: the builder's test machine and its tooling |
| Q-321 | amended 2026-12-20 | in force | REQ-BUILD-386, REQ-CI-411 |
| Q-322 | - | in force | REQ-CI-336, REQ-CI-337, REQ-CI-482, REQ-CI-735, REQ-CI-804, REQ-RELEASE-37, REQ-RELEASE-38, REQ-RELEASE-63, REQ-RELEASE-86 |
| Q-323 | amended by [0063](../decisions/0063-one-machine-type.md), Q-405; amended 2026-12-23 | in force | REQ-BOOT-176, REQ-CLI-245, REQ-INSTALL-49, REQ-INSTALL-50, REQ-INSTALL-51, REQ-INSTALL-52, REQ-INSTALL-53, REQ-INSTALL-54, REQ-INSTALL-55, REQ-INSTALL-57, REQ-INSTALL-128, REQ-INSTALL-138, REQ-SIGN-57, REQ-SIGN-64, REQ-SIGN-66 |
| Q-324 | amended by [0063](../decisions/0063-one-machine-type.md), Q-405; amended 2026-12-20 | in force | REQ-IMAGE-147, REQ-IMAGE-148, REQ-IMAGE-149, REQ-INSTALL-40, REQ-INSTALL-49, REQ-INSTALL-56, REQ-INSTALL-57, REQ-INSTALL-92, REQ-INSTALL-105, REQ-INSTALL-121, REQ-INSTALL-129, REQ-INSTALL-130, REQ-INSTALL-149 |
| Q-325 | amended 2026-12-23 | in force | REQ-BOOT-44, REQ-BOOT-45, REQ-BOOT-67, REQ-BOOT-188, REQ-BOOT-189, REQ-BOOT-190, REQ-BUILD-50, REQ-BUILD-576, REQ-IMAGE-150, REQ-UPDATE-20, REQ-UPDATE-183 |
| Q-326 | amended 2026-12-23 | superseded by [0059](../decisions/0059-the-test-strategy.md) | REQ-CI-520, REQ-CI-522, REQ-RELEASE-39, REQ-RELEASE-40, REQ-RELEASE-49 |
| Q-327 | - | superseded by [0059](../decisions/0059-the-test-strategy.md) | REQ-CI-521 |
| Q-328 | amended by [0068](../decisions/0068-every-program-names-its-commit.md), Q-372; amended 2026-12-30 | in force | REQ-BUILD-59, REQ-BUILD-180, REQ-BUILD-207, REQ-BUILD-290, REQ-BUILD-387, REQ-BUILD-388, REQ-BUILD-389, REQ-BUILD-390, REQ-BUILD-391, REQ-BUILD-618, REQ-BUILD-619, REQ-BUILD-621, REQ-BUILD-623, REQ-BUILD-707, REQ-BUILD-708, REQ-BUILD-709, REQ-BUILD-710, REQ-BUILD-717, REQ-CI-337, REQ-RELEASE-25, REQ-RESOURCE-56, REQ-RESOURCE-60 |
| Q-329 | - | in force | none: wording and layout of the agents' documents |
| Q-330 | - | in force | REQ-CONFIG-346, REQ-CONFIG-347, REQ-CONFIG-348, REQ-CONFIG-528, REQ-CONFIG-529, REQ-CONFIG-694, REQ-FIREWALL-4, REQ-FIREWALL-39, REQ-NET-475, REQ-NET-740, REQ-NET-741, REQ-NET-872, REQ-NET-873, REQ-NET-875, REQ-NET-876 |
| Q-331 | amended by [0410](../decisions/0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md); amended 2026-12-28 | superseded by [0082](../decisions/0082-no-compatibility-before-1-0.md) | REQ-CLI-201, REQ-CONFIG-83, REQ-CONFIG-223, REQ-CONFIG-348, REQ-CONFIG-349, REQ-CONFIG-350, REQ-CONFIG-351, REQ-CONFIG-352, REQ-CONFIG-357, REQ-CONFIG-530, REQ-CONFIG-531, REQ-CONFIG-532, REQ-CONFIG-534, REQ-CONFIG-536, REQ-CONFIG-548, REQ-SERVICES-3, REQ-SERVICES-11, REQ-SERVICES-17 |
| Q-332 | - | in force | REQ-SIGN-136 |
| Q-333 | - | in force | REQ-CI-415, REQ-TEST-267, REQ-TEST-268, REQ-TEST-269, REQ-TEST-287 |
| Q-334 | - | in force | REQ-CI-405 |
| Q-335 | - | in force | REQ-BACKUP-78, REQ-BACKUP-79, REQ-BUILD-414, REQ-CLUSTER-110, REQ-INSTALL-73, REQ-OBSERVE-263, REQ-SCAN-68, REQ-STORAGE-124, REQ-TEST-270, REQ-TEST-271, REQ-TEST-272, REQ-TEST-273, REQ-TEST-274, REQ-TEST-294, REQ-UPDATE-180, REQ-UPDATE-181, REQ-UPDATE-182, REQ-VAULT-57 |
| Q-336 | - | in force | REQ-CLI-195, REQ-CONFIG-353, REQ-CONFIG-354, REQ-CONFIG-537, REQ-FIREWALL-40, REQ-FIREWALL-41, REQ-FIREWALL-60, REQ-FIREWALL-170, REQ-SERVICES-1, REQ-SERVICES-2, REQ-SERVICES-3, REQ-SERVICES-12, REQ-SERVICES-13, REQ-SERVICES-14, REQ-SERVICES-15 |
| Q-337 | amended by Q-585; amended 2026-12-23 | superseded by [0082](../decisions/0082-no-compatibility-before-1-0.md), Q-509 | REQ-CONFIG-163, REQ-CONFIG-178, REQ-CONFIG-273, REQ-CONFIG-312, REQ-CONFIG-331, REQ-CONFIG-355, REQ-CONFIG-356, REQ-CONFIG-357, REQ-CONFIG-536, REQ-CONFIG-538, REQ-CONFIG-539, REQ-CONFIG-540, REQ-PERM-36, REQ-PLANE-11, REQ-STORAGE-103, REQ-STORAGE-104, REQ-STORAGE-321, REQ-STORAGE-322, REQ-VM-10 |
| Q-338 | amended 2026-12-30 | in force in part; superseded in part by [0154](../decisions/0154-one-taxonomy-of-findings.md) | REQ-CONFIG-173, REQ-CONFIG-350, REQ-CONFIG-358, REQ-CONFIG-359, REQ-CONFIG-360, REQ-CONFIG-382, REQ-CONFIG-383, REQ-CONFIG-541, REQ-FIREWALL-3, REQ-FIREWALL-5, REQ-NET-392, REQ-SCAN-10, REQ-SERVICES-13, REQ-STORAGE-34 |
| Q-339 | - | in force | none: codebase structure, ruled by CONTRIBUTING |
| Q-340 | amended 2026-12-23 | in force | REQ-IMAGE-195, REQ-IMAGE-198, REQ-NET-476, REQ-NET-477, REQ-NET-581, REQ-NET-582, REQ-OBSERVE-68, REQ-POWER-1 |
| Q-341 | - | in force | REQ-FIREWALL-24, REQ-FIREWALL-124, REQ-NET-476, REQ-NET-477 |
| Q-342 | amended by [0085](../decisions/0085-atomos-as-a-switch.md), Q-357, Q-450, Q-487 | superseded by Q-487 | REQ-CONFIG-361, REQ-IDENTITY-76, REQ-IDENTITY-77, REQ-IDENTITY-240, REQ-IDENTITY-242 |
| Q-343 | amended by Q-505; amended 2026-12-16 | in force | REQ-BOOT-2, REQ-BUILD-647, REQ-IDENTITY-220, REQ-IMAGE-51, REQ-INSTALL-58, REQ-INSTALL-59, REQ-TEST-10, REQ-UPDATE-84, REQ-VAULT-86, REQ-VM-2 |
| Q-344 | amended 2026-12-20 | in force | REQ-CLUSTER-57, REQ-IMAGE-151, REQ-MODULE-113, REQ-NET-478, REQ-STORAGE-41, REQ-STORAGE-42 |
| Q-345 | amended by Q-485; amended 2026-12-25 | in force | REQ-CLUSTER-251, REQ-CRYPTO-204, REQ-CRYPTO-205, REQ-IDENTITY-78, REQ-IDENTITY-79, REQ-IDENTITY-80, REQ-IDENTITY-81, REQ-IDENTITY-82, REQ-IDENTITY-83, REQ-IDENTITY-84, REQ-IDENTITY-92, REQ-IDENTITY-116, REQ-IDENTITY-192, REQ-IDENTITY-217, REQ-IDENTITY-220, REQ-IDENTITY-221, REQ-IDENTITY-224, REQ-IDENTITY-225, REQ-IDENTITY-228, REQ-IDENTITY-233, REQ-IDENTITY-237, REQ-IDENTITY-238, REQ-IDENTITY-243, REQ-IDENTITY-244 |
| Q-346 | amended by Q-486; amended 2026-12-25 | in force | REQ-CONTAINER-36, REQ-CRYPTO-196, REQ-DEP-124, REQ-DEP-205, REQ-IDENTITY-85, REQ-IDENTITY-86, REQ-IDENTITY-87, REQ-IDENTITY-88, REQ-IDENTITY-124, REQ-IDENTITY-182, REQ-IDENTITY-183, REQ-IDENTITY-184, REQ-IDENTITY-188, REQ-IDENTITY-191, REQ-IDENTITY-195, REQ-IDENTITY-196, REQ-IDENTITY-197, REQ-IDENTITY-198, REQ-IDENTITY-199, REQ-IDENTITY-200, REQ-IDENTITY-207 |
| Q-347 | amended 2026-12-22 | in force | REQ-BACKUP-86, REQ-CLUSTER-58, REQ-CLUSTER-208, REQ-DATABASE-93, REQ-IDENTITY-89, REQ-IDENTITY-90, REQ-IDENTITY-189, REQ-IDENTITY-190, REQ-IDENTITY-206 |
| Q-348 | amended by [0085](../decisions/0085-atomos-as-a-switch.md), [0433](../decisions/0433-the-wired-802-1x-authenticator-is-atomos-s-own.md), Q-448, Q-487; amended 2026-12-28 | in force | REQ-IDENTITY-91, REQ-NET-478, REQ-NET-479, REQ-NET-480, REQ-NET-491, REQ-NET-646, REQ-NET-647 |
| Q-349 | amended by Q-482, Q-491; amended 2026-12-24 | in force | REQ-FLEET-106, REQ-IDENTITY-14, REQ-IDENTITY-141, REQ-IDENTITY-246, REQ-IDENTITY-247, REQ-IDENTITY-251, REQ-INSTALL-63, REQ-LOGIN-138, REQ-LOGIN-139, REQ-PERM-127, REQ-PERM-162, REQ-VAULT-193, REQ-VAULT-208 |
| Q-350 | amended by Q-491; amended 2026-12-20 | in force | REQ-IDENTITY-15, REQ-IDENTITY-249, REQ-PERM-136, REQ-VAULT-168, REQ-VAULT-170, REQ-VAULT-175, REQ-VAULT-181, REQ-VAULT-183, REQ-VAULT-185 |
| Q-351 | amended by Q-471; amended 2026-12-16 | in force | none: carried by 0057 |
| Q-352 | amended by Q-480; amended 2026-12-27 | in force | REQ-PERM-139, REQ-SIGN-88, REQ-SIGN-116, REQ-UPDATE-96 |
| Q-353 | amended by Q-384; amended 2026-12-27 | in force | REQ-IDENTITY-325, REQ-LOGIN-121, REQ-LOGIN-122, REQ-LOGIN-123, REQ-LOGIN-124, REQ-LOGIN-138, REQ-PERM-143, REQ-PERM-162 |
| Q-354 | amended by [0410](../decisions/0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md) | in force | REQ-CLI-109, REQ-CLI-110, REQ-CLI-111, REQ-CLI-134, REQ-CONFIG-547, REQ-FLEET-53, REQ-FLEET-54, REQ-FLEET-55, REQ-FLEET-60, REQ-FLEET-61, REQ-FLEET-143, REQ-FLEET-282, REQ-FLEET-283, REQ-IDENTITY-97, REQ-IDENTITY-202, REQ-IDENTITY-203, REQ-IDENTITY-288, REQ-NET-645, REQ-TEST-295 |
| Q-355 | - | in force | REQ-API-2, REQ-API-3, REQ-API-4, REQ-API-5, REQ-CI-713, REQ-CI-714, REQ-CI-715, REQ-DOCS-57, REQ-FLEET-56, REQ-FLEET-57, REQ-FLEET-58, REQ-FLEET-59, REQ-FLEET-60, REQ-FLEET-283 |
| Q-356 | amended by [0410](../decisions/0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md), Q-491; amended 2026-12-28 | in force | REQ-CONFIG-362, REQ-CONFIG-363, REQ-CONFIG-542, REQ-CONFIG-543, REQ-CONFIG-544, REQ-CONFIG-545, REQ-CONFIG-546, REQ-CRYPTO-198, REQ-DOCS-233, REQ-FLEET-61, REQ-FLEET-62, REQ-FLEET-63, REQ-FLEET-104, REQ-FLEET-121, REQ-FLEET-166, REQ-IDENTITY-14, REQ-IDENTITY-191, REQ-IDENTITY-203, REQ-IDENTITY-204, REQ-IDENTITY-205, REQ-IDENTITY-284, REQ-MODULE-56, REQ-PERM-15, REQ-PERM-164, REQ-SEC-27, REQ-SEC-28, REQ-TEST-296 |
| Q-357 | amended by Q-487; amended 2026-12-16 | in force | REQ-CONFIG-364, REQ-CONFIG-365, REQ-CONFIG-542, REQ-CONFIG-543, REQ-CONFIG-546, REQ-FLEET-64 |
| Q-358 | amended by Q-480; amended 2026-12-27 | in force | REQ-DOCUMENT-4, REQ-DOCUMENT-24, REQ-FLEET-61, REQ-FLEET-65, REQ-FLEET-66, REQ-FLEET-67, REQ-FLEET-68, REQ-FLEET-69, REQ-FLEET-70, REQ-FLEET-71, REQ-FLEET-262, REQ-FLEET-280, REQ-MIGRATIONS-62, REQ-PLANE-27 |
| Q-359 | - | in force | REQ-OBSERVE-152, REQ-OBSERVE-153, REQ-OBSERVE-262 |
| Q-360 | amended by Q-467; amended 2026-12-16 | in force | REQ-BACKUP-11, REQ-BACKUP-13, REQ-BACKUP-23, REQ-BACKUP-24, REQ-BACKUP-34, REQ-BACKUP-58, REQ-BACKUP-105, REQ-BACKUP-107, REQ-BACKUP-109, REQ-BACKUP-113, REQ-BACKUP-117, REQ-CONFIG-499, REQ-PLANE-10 |
| Q-361 | amended by [0081](../decisions/0081-the-site-switch-by-majority.md), [0084](../decisions/0084-the-continuity-model.md), Q-440, Q-441; amended 2026-12-30 | in force | REQ-BACKUP-31, REQ-BACKUP-32, REQ-BACKUP-33, REQ-BACKUP-38, REQ-CLUSTER-14, REQ-CLUSTER-15, REQ-CLUSTER-16, REQ-CLUSTER-18, REQ-CLUSTER-98, REQ-CLUSTER-102, REQ-CLUSTER-103, REQ-CLUSTER-105, REQ-CLUSTER-118, REQ-CLUSTER-119, REQ-CLUSTER-121, REQ-CLUSTER-273, REQ-CLUSTER-274, REQ-CLUSTER-275, REQ-TEST-513 |
| Q-362 | amended 2026-12-20 | in force | REQ-BACKUP-58, REQ-BACKUP-102, REQ-CLUSTER-1, REQ-CLUSTER-59, REQ-CLUSTER-60, REQ-CLUSTER-92, REQ-CLUSTER-93, REQ-CLUSTER-94, REQ-CLUSTER-146, REQ-CONFIG-515, REQ-CRYPTO-122, REQ-CRYPTO-219, REQ-DATABASE-94, REQ-DATABASE-95, REQ-DATABASE-96, REQ-DATABASE-97, REQ-DATABASE-98, REQ-DATABASE-99, REQ-DATABASE-100, REQ-DATABASE-101, REQ-DATABASE-121, REQ-DATABASE-122, REQ-DATABASE-132, REQ-IDENTITY-82, REQ-IDENTITY-89, REQ-IDENTITY-164, REQ-MODULE-55, REQ-MODULE-122, REQ-MODULE-154, REQ-STORAGE-162 |
| Q-363 | amended 2026-12-22 | in force | REQ-CRYPTO-123, REQ-CRYPTO-124, REQ-CRYPTO-196, REQ-CRYPTO-197, REQ-DEP-159 |
| Q-364 | amended by [0456](../decisions/0456-who-may-do-what-on-a-device-as-one-model.md); amended 2026-12-31 | in force | REQ-LOGIN-76, REQ-LOGIN-130, REQ-LOGIN-142, REQ-PERM-47, REQ-PERM-48, REQ-RESOURCE-81, REQ-SEC-7 |
| Q-365 | - | in force | REQ-CONFIG-366, REQ-CONFIG-367, REQ-IDENTITY-92, REQ-IDENTITY-291, REQ-NET-481, REQ-OBSERVE-53 |
| Q-366 | amended by [0122](../decisions/0122-the-journal-shipped-by-atomos-node.md); amended 2026-12-23 | in force | R22.58, REQ-MODULE-114, REQ-MODULE-115, REQ-MODULE-116, REQ-MODULE-117, REQ-MODULE-183, REQ-MODULE-188, REQ-MODULE-191, REQ-OBSERVE-39, REQ-OBSERVE-54, REQ-OBSERVE-154, REQ-OBSERVE-155, REQ-OBSERVE-156, REQ-PRINT-31, REQ-PRINT-44, REQ-PRINT-46, REQ-PRINT-52, REQ-SECRETS-30, REQ-SECRETS-48 |
| Q-367 | amended by [0300](../decisions/0300-the-exit-from-debian.md), Q-371; amended 2026-12-23 | in force in part; superseded in part by Q-403 | REQ-BUILD-160, REQ-BUILD-161, REQ-BUILD-163, REQ-BUILD-167, REQ-IMAGE-229, REQ-STORAGE-8, REQ-STORAGE-9, REQ-STORAGE-17, REQ-STORAGE-37, REQ-STORAGE-38, REQ-STORAGE-41, REQ-STORAGE-43, REQ-STORAGE-202, REQ-TEST-292 |
| Q-368 | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-23 | in force | REQ-BUILD-34, REQ-BUILD-163, REQ-BUILD-164, REQ-BUILD-165, REQ-BUILD-166, REQ-RELEASE-55, REQ-RELEASE-56, REQ-RELEASE-58, REQ-STORAGE-155 |
| Q-369 | - | in force | REQ-STORAGE-10, REQ-STORAGE-11, REQ-STORAGE-12, REQ-STORAGE-84, REQ-STORAGE-321, REQ-VAULT-75, REQ-VAULT-273 |
| Q-370 | amended 2026-12-20 | in force | REQ-BOOT-19, REQ-BOOT-80, REQ-BOOT-103, REQ-CLUSTER-285, REQ-IMAGE-65, REQ-INSTALL-7, REQ-INSTALL-42, REQ-INSTALL-131, REQ-STORAGE-1, REQ-STORAGE-2, REQ-STORAGE-13, REQ-STORAGE-14, REQ-STORAGE-15, REQ-STORAGE-16, REQ-STORAGE-17, REQ-STORAGE-18, REQ-STORAGE-21, REQ-STORAGE-22, REQ-STORAGE-23, REQ-STORAGE-24, REQ-STORAGE-25, REQ-STORAGE-26, REQ-STORAGE-27, REQ-STORAGE-28, REQ-STORAGE-29, REQ-STORAGE-30, REQ-STORAGE-31, REQ-STORAGE-32, REQ-STORAGE-33, REQ-STORAGE-34, REQ-STORAGE-35, REQ-STORAGE-36, REQ-STORAGE-84, REQ-STORAGE-86, REQ-STORAGE-321, REQ-STORAGE-323, REQ-ZFS-10 |
| Q-371 | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-23 | in force | REQ-BUILD-159, REQ-BUILD-160, REQ-BUILD-162, REQ-BUILD-322, REQ-DEP-31, REQ-RELEASE-59, REQ-SIGN-33, REQ-SIGN-37, REQ-STORAGE-44, REQ-STORAGE-45, REQ-STORAGE-154, REQ-STORAGE-166, REQ-ZFS-5 |
| Q-372 | amended by [0300](../decisions/0300-the-exit-from-debian.md), Q-471; amended 2026-12-23 | in force | REQ-BUILD-41, REQ-BUILD-42, REQ-BUILD-43, REQ-BUILD-45, REQ-BUILD-48, REQ-BUILD-170, REQ-BUILD-363, REQ-BUILD-387, REQ-BUILD-388, REQ-BUILD-389, REQ-BUILD-390, REQ-BUILD-391, REQ-BUILD-456, REQ-BUILD-457, REQ-DEP-33, REQ-DEP-201 |
| Q-373 | amended by [0300](../decisions/0300-the-exit-from-debian.md) | in force | REQ-BUILD-166, REQ-STORAGE-154 |
| Q-374 | - | superseded by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-34, REQ-BUILD-166, REQ-BUILD-320, REQ-DEP-31 |
| Q-375 | amended 2026-12-20 | in force | REQ-BUILD-70, REQ-BUILD-72, REQ-BUILD-81, REQ-BUILD-84, REQ-BUILD-168, REQ-BUILD-169, REQ-BUILD-173, REQ-BUILD-174, REQ-BUILD-453, REQ-BUILD-454, REQ-BUILD-455, REQ-BUILD-458, REQ-PERM-41, REQ-SEC-43 |
| Q-376 | - | in force | REQ-BUILD-91, REQ-BUILD-175, REQ-BUILD-181, REQ-BUILD-459, REQ-BUILD-460, REQ-BUILD-461, REQ-BUILD-462, REQ-BUILD-465, REQ-BUILD-467, REQ-SIGN-35 |
| Q-377 | amended by [0371](../decisions/0371-the-image-store.md), Q-401; amended 2026-12-27 | in force | REQ-BUILD-468, REQ-CONTAINER-5, REQ-CONTAINER-36 |
| Q-378 | - | in force | REQ-CLUSTER-90, REQ-CLUSTER-91, REQ-CLUSTER-256, REQ-CLUSTER-257, REQ-CLUSTER-259, REQ-NET-482, REQ-NET-483, REQ-NET-484, REQ-NET-560, REQ-NET-562, REQ-NET-563, REQ-VAULT-266 |
| Q-379 | - | in force | REQ-NET-485, REQ-NET-486, REQ-NET-487, REQ-NET-583, REQ-NET-584, REQ-NET-585, REQ-NET-586, REQ-NET-587 |
| Q-380 | - | in force | REQ-CONFIG-368, REQ-FLEET-72 |
| Q-381 | amended by [0300](../decisions/0300-the-exit-from-debian.md), Q-471, Q-620; amended 2026-12-30 | in force | REQ-DEP-33, REQ-DEP-34, REQ-IDENTITY-18, REQ-MIGRATIONS-62, REQ-SIGN-117 |
| Q-382 | amended by Q-491 | superseded by Q-491 | REQ-FLEET-285, REQ-FLEET-286, REQ-FLEET-311, REQ-IDENTITY-17 |
| Q-383 | amended 2026-12-30 | in force | REQ-MIGRATIONS-73, REQ-SIGN-97, REQ-SIGN-98, REQ-SIGN-232, REQ-UPDATE-22, REQ-UPDATE-53, REQ-UPDATE-54, REQ-UPDATE-56, REQ-UPDATE-74, REQ-UPDATE-78, REQ-UPDATE-153, REQ-UPDATE-216, REQ-UPDATE-247, REQ-VAULT-122 |
| Q-384 | amended 2026-12-27 | in force | REQ-FLEET-22, REQ-IDENTITY-255, REQ-PERM-144, REQ-VAULT-178, REQ-VAULT-179, REQ-VAULT-180, REQ-VAULT-209, REQ-VAULT-210, REQ-VAULT-211, REQ-VAULT-213, REQ-VAULT-214, REQ-VAULT-216, REQ-VAULT-217 |
| Q-385 | amended 2026-12-23 | in force | REQ-DEP-34, REQ-FLEET-284, REQ-MIGRATIONS-61, REQ-UPDATE-151, REQ-UPDATE-215 |
| Q-386 | amended by [0083](../decisions/0083-the-incident-assistant.md), Q-438 | in force | REQ-BACKUP-26, REQ-BACKUP-27, REQ-BACKUP-28, REQ-BACKUP-29, REQ-BACKUP-116, REQ-CLUSTER-16, REQ-FLEET-257, REQ-TEST-155, REQ-TEST-156, REQ-TEST-514, REQ-TEST-515 |
| Q-387 | amended 2026-12-20 | in force | REQ-BACKUP-20, REQ-BACKUP-21, REQ-BACKUP-22, REQ-BACKUP-58, REQ-STORAGE-308 |
| Q-388 | - | in force | REQ-OBSERVE-157, REQ-OBSERVE-158, REQ-OBSERVE-180, REQ-OBSERVE-182 |
| Q-389 | - | in force | REQ-IDENTITY-16, REQ-IDENTITY-23, REQ-IDENTITY-258, REQ-IDENTITY-259, REQ-LOGIN-163, REQ-SIGN-90, REQ-SIGN-124, REQ-VAULT-200, REQ-VAULT-201, REQ-VAULT-202, REQ-VAULT-203 |
| Q-390 | amended by [0300](../decisions/0300-the-exit-from-debian.md), Q-471; amended 2026-12-24 | in force | REQ-BUILD-41, REQ-BUILD-48, REQ-BUILD-170, REQ-DEP-33, REQ-UPDATE-166, REQ-UPDATE-167 |
| Q-391 | amended 2026-12-20 | in force | REQ-CONFIG-420, REQ-OBSERVE-158, REQ-OBSERVE-201, REQ-RISK-4, REQ-STORAGE-105, REQ-STORAGE-319 |
| Q-392 | amended by Q-483; amended 2026-12-28 | in force | REQ-IDENTITY-233, REQ-IDENTITY-254, REQ-IDENTITY-326, REQ-IDENTITY-327, REQ-LOGIN-115, REQ-PERM-127, REQ-PERM-128, REQ-PERM-163, REQ-SEC-26, REQ-SEC-27, REQ-STATUS-5, REQ-STATUS-17 |
| Q-393 | amended by Q-491; amended 2026-12-20 | in force | REQ-PERM-136, REQ-PERM-137, REQ-VAULT-169, REQ-VAULT-170, REQ-VAULT-183 |
| Q-394 | amended by Q-471; amended 2026-12-16 | in force | REQ-BACKUP-120, REQ-CLUSTER-100, REQ-CLUSTER-101, REQ-FLEET-46, REQ-FLEET-270 |
| Q-395 | - | in force | REQ-IDENTITY-93 |
| Q-396 | amended by [0371](../decisions/0371-the-image-store.md), Q-401; amended 2026-12-27 | in force | REQ-BUILD-429, REQ-CLUSTER-61, REQ-CLUSTER-62, REQ-CLUSTER-63, REQ-CLUSTER-64, REQ-CLUSTER-94, REQ-CLUSTER-137, REQ-CLUSTER-147, REQ-CONFIG-431, REQ-CONTAINER-25, REQ-CONTAINER-26, REQ-CONTAINER-27, REQ-CONTAINER-28, REQ-DEP-199, REQ-MODULE-118, REQ-MODULE-119, REQ-SIGN-41, REQ-SIGN-43 |
| Q-397 | amended 2026-12-26 | in force | REQ-BACKUP-6, REQ-BACKUP-19, REQ-BACKUP-54, REQ-BACKUP-205, REQ-BACKUP-206, REQ-VAULT-191 |
| Q-398 | amended by [0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md); amended 2026-12-23 | in force | REQ-BUILD-392, REQ-BUILD-393, REQ-BUILD-394, REQ-BUILD-395, REQ-BUILD-718, REQ-IMAGE-152, REQ-MODULE-152, REQ-MODULE-222, REQ-SIGN-71 |
| Q-399 | amended by [0094](../decisions/0094-one-state-model.md), Q-585; amended 2026-12-30 | in force | REQ-BOOT-155, REQ-INSTALL-123, REQ-STORAGE-56, REQ-STORAGE-106, REQ-STORAGE-107, REQ-STORAGE-324, REQ-VAULT-64, REQ-VAULT-103, REQ-VAULT-104, REQ-VAULT-105, REQ-VAULT-106, REQ-VAULT-110, REQ-VAULT-111, REQ-VAULT-121 |
| Q-400 | amended 2026-12-24 | in force | REQ-BUILD-37, REQ-BUILD-92, REQ-BUILD-172, REQ-BUILD-174, REQ-BUILD-620, REQ-IMAGE-207, REQ-IMAGE-208, REQ-SIGN-31 |
| Q-401 | amended by [0371](../decisions/0371-the-image-store.md); amended 2026-12-27 | in force | REQ-BUILD-396, REQ-BUILD-429, REQ-CONTAINER-28, REQ-CONTAINER-29, REQ-CONTAINER-30, REQ-MODULE-118, REQ-SIGN-41, REQ-SIGN-43 |
| Q-402 | - | in force | REQ-BUILD-188, REQ-SEC-48 |
| Q-403 | - | in force in part; superseded in part by Q-406 | REQ-BOOT-46, REQ-BOOT-47, REQ-IMAGE-36, REQ-IMAGE-37, REQ-IMAGE-41, REQ-IMAGE-43, REQ-IMAGE-44, REQ-IMAGE-45, REQ-INSTALL-133, REQ-INSTALL-134, REQ-INSTALL-135, REQ-INSTALL-136, REQ-INSTALL-137, REQ-INSTALL-138, REQ-SIGN-55, REQ-UPDATE-2 |
| Q-404 | - | superseded by [0063](../decisions/0063-one-machine-type.md) | REQ-BOOT-3, REQ-CONFIG-304, REQ-CONFIG-457, REQ-CONFIG-458, REQ-CONFIG-504, REQ-IMAGE-9, REQ-INSTALL-33, REQ-INSTALL-83, REQ-STORAGE-94, REQ-TEST-405, REQ-TEST-406, REQ-VM-3, REQ-VM-8 |
| Q-405 | amended 2026-12-20 | in force | REQ-BOOT-2, REQ-BOOT-129, REQ-BOOT-178, REQ-BOOT-179, REQ-BUILD-578, REQ-CONFIG-459, REQ-IMAGE-9, REQ-IMAGE-38, REQ-IMAGE-51, REQ-IMAGE-52, REQ-IMAGE-53, REQ-INSTALL-26, REQ-INSTALL-58, REQ-INSTALL-59, REQ-INSTALL-83, REQ-INSTALL-122, REQ-INSTALL-128, REQ-SIGN-47, REQ-SIGN-57, REQ-SIGN-67, REQ-TEST-22, REQ-TEST-28, REQ-TEST-407, REQ-VAULT-86, REQ-VAULT-333, REQ-VM-1, REQ-VM-2, REQ-VM-3, REQ-VM-41 |
| Q-406 | amended by Q-410, Q-471; amended 2026-12-16 | in force | REQ-SIGN-89, REQ-SIGN-92, REQ-SIGN-100, REQ-UPDATE-1, REQ-UPDATE-3, REQ-UPDATE-12, REQ-UPDATE-30, REQ-UPDATE-33, REQ-UPDATE-116 |
| Q-407 | - | in force | REQ-DEP-206, REQ-DEP-235, REQ-DOCS-3, REQ-DOCS-14, REQ-DOCS-91, REQ-DOCS-192, REQ-DOCS-235 |
| Q-408 | - | in force | REQ-FIREWALL-126, REQ-FIREWALL-150 |
| Q-409 | - | in force | REQ-CRYPTO-125, REQ-CRYPTO-126, REQ-CRYPTO-127, REQ-CRYPTO-128 |
| Q-410 | - | in force | REQ-CRYPTO-129, REQ-CRYPTO-130, REQ-CRYPTO-131, REQ-DOCS-147, REQ-DOCS-211, REQ-RELEASE-21, REQ-RELEASE-37, REQ-RELEASE-41, REQ-RELEASE-79, REQ-SIGN-59, REQ-SIGN-93, REQ-SIGN-128, REQ-SIGN-129, REQ-SIGN-132, REQ-SIGN-135, REQ-VAULT-207 |
| Q-411 | amended 2026-12-28 | in force | REQ-CRYPTO-132, REQ-CRYPTO-185, REQ-CRYPTO-187, REQ-LOGIN-97, REQ-NET-488, REQ-NET-489, REQ-SEC-245, REQ-SEC-253, REQ-TIME-58 |
| Q-412 | amended 2026-12-28 | in force | REQ-CONFIG-369, REQ-CONFIG-370, REQ-CONFIG-371, REQ-CONFIG-372, REQ-CONFIG-373, REQ-CONFIG-374, REQ-CRYPTO-133, REQ-CRYPTO-134, REQ-NET-489, REQ-NET-490, REQ-SEC-245 |
| Q-413 | - | in force | REQ-IDENTITY-94, REQ-VAULT-140 |
| Q-414 | - | in force | REQ-SIGN-126, REQ-SIGN-133 |
| Q-415 | - | in force | none: its musts -- glibc, Debian 13 alone, the package with no install script -- are decision 0069's, which records it, and are that decision's rows, the release stage on other distributions it withdrew is REQ-CI-522, superseded by it |
| Q-416 | - | in force | REQ-DEP-178, REQ-DEP-179, REQ-RELEASE-7, REQ-RELEASE-42, REQ-RELEASE-43, REQ-RELEASE-44, REQ-RELEASE-45, REQ-RELEASE-46 |
| Q-417 | - | in force | REQ-API-6, REQ-BUS-97, REQ-BUS-102, REQ-CONFIG-405, REQ-FLEET-73, REQ-NAMESPACE-1, REQ-NAMESPACE-2, REQ-NAMESPACE-6, REQ-NAMESPACE-12, REQ-NAMESPACE-15 |
| Q-418 | - | in force | REQ-API-2, REQ-API-3, REQ-API-8, REQ-FLEET-74 |
| Q-419 | - | in force | REQ-IDENTITY-95, REQ-IDENTITY-96, REQ-IDENTITY-97, REQ-IDENTITY-98, REQ-IDENTITY-99, REQ-IDENTITY-100 |
| Q-420 | - | in force | REQ-API-7, REQ-DOCS-46, REQ-IMAGE-264, REQ-NAMESPACE-13, REQ-NAMESPACE-14, REQ-RELEASE-12, REQ-RELEASE-47 |
| Q-421 | - | in force | REQ-DOCS-47, REQ-DOCS-48, REQ-DOCS-49, REQ-DOCS-50, REQ-DOCS-91, REQ-DOCS-93 |
| Q-422 | - | in force | REQ-CLI-36, REQ-CLI-52, REQ-CLI-64, REQ-CLI-112, REQ-CLI-113, REQ-CONFIG-375, REQ-INSTALL-31 |
| Q-423 | amended by [0068](../decisions/0068-every-program-names-its-commit.md); amended 2026-12-20 | in force | REQ-BUILD-201, REQ-BUILD-202, REQ-DEP-22, REQ-RELEASE-73 |
| Q-424 | amended by [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md), Q-484; amended 2026-12-25 | in force | REQ-BOOT-132, REQ-CONFIG-504, REQ-IMAGE-153, REQ-IMAGE-154, REQ-IMAGE-155, REQ-INSTALL-60, REQ-VM-19, REQ-VM-20 |
| Q-425 | amended 2026-12-24 | in force | REQ-IMAGE-156, REQ-IMAGE-158, REQ-INSTALL-18, REQ-VM-21, REQ-VM-22, REQ-VM-23, REQ-VM-24 |
| Q-426 | - | in force | REQ-LOGIN-115, REQ-LOGIN-125, REQ-VM-25, REQ-VM-26 |
| Q-427 | - | in force | REQ-IMAGE-11, REQ-IMAGE-81, REQ-IMAGE-157, REQ-IMAGE-158, REQ-INSTALL-17, REQ-INSTALL-18, REQ-INSTALL-27, REQ-VM-15, REQ-VM-22, REQ-VM-27, REQ-VM-28 |
| Q-428 | - | in force | REQ-BOOT-134 |
| Q-429 | amended 2026-12-16 | in force | REQ-CLUSTER-114, REQ-CRYPTO-135, REQ-CRYPTO-136, REQ-DATABASE-102, REQ-DATABASE-121, REQ-DATABASE-123, REQ-DATABASE-124, REQ-DATABASE-126, REQ-MODULE-122 |
| Q-430 | amended 2026-12-30 | in force | REQ-VAULT-86 |
| Q-431 | amended by Q-585; amended 2026-12-30 | superseded by Q-585 | REQ-CONFIG-77, REQ-VAULT-94, REQ-VAULT-96 |
| Q-432 | amended by Q-585; amended 2026-12-30 | in force | REQ-CONFIG-637, REQ-VAULT-96, REQ-VM-6 |
| Q-433 | - | in force | REQ-VM-7 |
| Q-434 | amended 2026-12-29 | in force | REQ-CLUSTER-9, REQ-CLUSTER-10, REQ-VAULT-101, REQ-VAULT-102, REQ-VM-4, REQ-VM-5 |
| Q-435 | amended 2026-12-27 | in force | REQ-CLUSTER-11, REQ-CLUSTER-12, REQ-CLUSTER-280, REQ-VM-45 |
| Q-436 | amended by Q-491; amended 2026-12-25 | in force | REQ-FLEET-5, REQ-FLEET-9, REQ-FLEET-10, REQ-FLEET-11, REQ-IDENTITY-150, REQ-VAULT-189 |
| Q-437 | amended by Q-491; amended 2026-12-16 | in force | REQ-FLEET-1, REQ-FLEET-2, REQ-FLEET-3, REQ-FLEET-4, REQ-FLEET-6 |
| Q-438 | - | in force | REQ-CLI-130, REQ-FLEET-12, REQ-TEST-375 |
| Q-439 | amended by [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md); amended 2026-12-25 | in force | REQ-FLEET-154, REQ-OBSERVE-21, REQ-OBSERVE-22, REQ-OBSERVE-23, REQ-OBSERVE-33, REQ-OBSERVE-34, REQ-OBSERVE-211, REQ-OBSERVE-212, REQ-OBSERVE-214, REQ-OBSERVE-216, REQ-OBSERVE-217, REQ-OBSERVE-219, REQ-OBSERVE-224, REQ-OBSERVE-260, REQ-OBSERVE-261, REQ-OBSERVE-295, REQ-OBSERVE-296, REQ-VAULT-154, REQ-VAULT-155, REQ-VAULT-157, REQ-VAULT-160, REQ-VAULT-161, REQ-VAULT-162, REQ-VAULT-164, REQ-VAULT-166 |
| Q-440 | amended 2026-12-30 | in force | REQ-BACKUP-36, REQ-BACKUP-37, REQ-BACKUP-38, REQ-CLUSTER-13, REQ-CLUSTER-14, REQ-CLUSTER-125, REQ-CLUSTER-126 |
| Q-441 | amended 2026-12-30 | in force | REQ-BACKUP-39, REQ-CLUSTER-18, REQ-CLUSTER-19, REQ-CLUSTER-20, REQ-CLUSTER-21, REQ-CLUSTER-142, REQ-OBSERVE-226, REQ-STORAGE-136 |
| Q-442 | - | in force | REQ-CLUSTER-118, REQ-CONFIG-85, REQ-CONFIG-86, REQ-CONFIG-88, REQ-CONFIG-427 |
| Q-443 | - | in force | REQ-CLUSTER-16, REQ-CLUSTER-17, REQ-CLUSTER-122, REQ-CONFIG-91, REQ-CONFIG-428, REQ-CONFIG-429 |
| Q-444 | - | in force | REQ-FIREWALL-87, REQ-FIREWALL-97, REQ-FIREWALL-124 |
| Q-445 | amended by Q-492, Q-570; amended 2026-12-20 | in force | REQ-NET-49, REQ-NET-50, REQ-NET-52, REQ-NET-53, REQ-NET-62, REQ-NET-589 |
| Q-446 | - | in force | REQ-NET-55, REQ-NET-56, REQ-NET-596, REQ-NET-597, REQ-NET-598, REQ-NET-599 |
| Q-447 | - | in force | REQ-NET-590, REQ-NET-591, REQ-NET-593 |
| Q-448 | amended by [0433](../decisions/0433-the-wired-802-1x-authenticator-is-atomos-s-own.md), Q-487; amended 2026-12-28 | in force | REQ-IDENTITY-28, REQ-IDENTITY-29, REQ-IDENTITY-165, REQ-NET-59, REQ-NET-479, REQ-NET-602 |
| Q-449 | - | in force | REQ-IDENTITY-165, REQ-NET-60, REQ-NET-602 |
| Q-450 | amended by Q-475, Q-486, Q-487; amended 2026-12-25 | in force | REQ-CONFIG-361, REQ-IDENTITY-27, REQ-IDENTITY-28, REQ-IDENTITY-76, REQ-IDENTITY-77, REQ-IDENTITY-260, REQ-IDENTITY-273, REQ-NET-650 |
| Q-451 | amended 2026-12-20 | in force | REQ-DOCS-32, REQ-DOCS-34, REQ-DOCS-257, REQ-SEC-55 |
| Q-452 | - | in force | REQ-CLI-201, REQ-CONFIG-12, REQ-CONFIG-14, REQ-CONFIG-82, REQ-CONFIG-83, REQ-CONFIG-351, REQ-CONFIG-357, REQ-OBSERVE-225, REQ-SERVICES-12, REQ-STORAGE-134, REQ-STORAGE-135 |
| Q-453 | - | in force | REQ-DOCS-26, REQ-DOCS-30, REQ-DOCS-87 |
| Q-454 | amended by Q-468; amended 2026-12-20 | in force | REQ-BACKUP-1, REQ-BACKUP-6, REQ-BACKUP-8, REQ-BACKUP-9, REQ-BACKUP-10, REQ-BACKUP-14, REQ-BACKUP-17, REQ-BACKUP-19, REQ-BACKUP-20, REQ-BACKUP-50, REQ-BACKUP-51, REQ-BACKUP-52, REQ-BACKUP-53, REQ-BACKUP-54, REQ-BACKUP-55, REQ-BACKUP-56, REQ-BACKUP-57, REQ-BACKUP-58, REQ-BACKUP-59, REQ-BACKUP-60, REQ-BACKUP-70, REQ-BACKUP-106, REQ-BACKUP-108, REQ-BACKUP-116, REQ-BACKUP-120, REQ-BACKUP-192, REQ-BACKUP-193, REQ-STORAGE-108, REQ-STORAGE-306, REQ-STORAGE-307, REQ-STORAGE-309, REQ-TEST-851, REQ-ZFS-21 |
| Q-455 | - | in force | REQ-BUILD-211, REQ-BUILD-213, REQ-BUILD-215, REQ-BUILD-216, REQ-BUILD-218, REQ-BUILD-221, REQ-BUILD-222, REQ-BUILD-224, REQ-BUILD-226, REQ-BUILD-227, REQ-BUILD-228, REQ-BUILD-232, REQ-BUILD-239, REQ-BUILD-358, REQ-BUILD-469, REQ-BUILD-470 |
| Q-456 | - | in force | REQ-BUILD-430, REQ-BUILD-432, REQ-BUILD-433, REQ-FIREWALL-179 |
| Q-457 | amended by Q-495; amended 2026-12-16 | in force | REQ-BUILD-430, REQ-BUILD-433, REQ-FIREWALL-82, REQ-FIREWALL-180, REQ-FIREWALL-184, REQ-SIGN-33 |
| Q-458 | - | in force | REQ-FIREWALL-113, REQ-SCAN-90 |
| Q-459 | - | in force | REQ-FIREWALL-99, REQ-FIREWALL-103, REQ-SCAN-90 |
| Q-460 | - | in force | REQ-BUILD-434, REQ-FIREWALL-112, REQ-FIREWALL-117, REQ-SCAN-63, REQ-SCAN-64, REQ-SCAN-65, REQ-SCAN-66, REQ-SCAN-67, REQ-SCAN-96 |
| Q-461 | - | in force | REQ-DOCUMENT-2, REQ-DOCUMENT-8, REQ-DOCUMENT-22, REQ-FIREWALL-120, REQ-MODULE-13, REQ-OBSERVE-16, REQ-OBSERVE-17, REQ-OBSERVE-159, REQ-OBSERVE-182, REQ-OBSERVE-308 |
| Q-462 | amended 2026-12-30 | in force | REQ-CRYPTO-49, REQ-PERM-60, REQ-UPDATE-135 |
| Q-463 | - | in force | REQ-FLEET-35, REQ-FLEET-36, REQ-UPDATE-141, REQ-UPDATE-144 |
| Q-464 | - | in force | REQ-BACKUP-109, REQ-BUILD-66, REQ-BUILD-770, REQ-CONFIG-376, REQ-CONFIG-377, REQ-CONFIG-556, REQ-MODULE-120, REQ-MODULE-121, REQ-MODULE-213, REQ-RESOURCE-36 |
| Q-465 | - | in force | REQ-CONFIG-378, REQ-CONFIG-379, REQ-CONFIG-612, REQ-FLEET-158, REQ-IMAGE-287, REQ-OBSERVE-192, REQ-STORAGE-164 |
| Q-466 | amended by [0300](../decisions/0300-the-exit-from-debian.md), Q-521; amended 2026-12-29 | in force | REQ-BUILD-542, REQ-BUILD-544, REQ-DEP-30, REQ-IMAGE-137, REQ-IMAGE-159, REQ-IMAGE-160, REQ-IMAGE-249, REQ-IMAGE-287, REQ-IMAGE-290, REQ-IMAGE-374, REQ-INSTALL-153, REQ-MODULE-160, REQ-PERIPHERAL-24, REQ-PERIPHERAL-70, REQ-PERIPHERAL-71, REQ-PERIPHERAL-72, REQ-PERIPHERAL-73, REQ-PERIPHERAL-74, REQ-PERIPHERAL-75, REQ-PERIPHERAL-76, REQ-PERIPHERAL-77, REQ-PERIPHERAL-135 |
| Q-467 | - | in force | REQ-BACKUP-61, REQ-BACKUP-62, REQ-BACKUP-63, REQ-BACKUP-64, REQ-BACKUP-65, REQ-BACKUP-70, REQ-BACKUP-71 |
| Q-468 | - | in force | REQ-BACKUP-1, REQ-BACKUP-6, REQ-BACKUP-10, REQ-BACKUP-59, REQ-BACKUP-61, REQ-BACKUP-66, REQ-BACKUP-67, REQ-BACKUP-68, REQ-BACKUP-70, REQ-NET-736, REQ-STORAGE-307 |
| Q-469 | amended 2026-12-23 | in force | REQ-BACKUP-61, REQ-BACKUP-63, REQ-BACKUP-64, REQ-BACKUP-69, REQ-BACKUP-70, REQ-BACKUP-71, REQ-BACKUP-72 |
| Q-470 | - | in force | REQ-BACKUP-73, REQ-BACKUP-74, REQ-BACKUP-75, REQ-BACKUP-76, REQ-BACKUP-77 |
| Q-471 | amended 2026-12-30 | in force in part; superseded in part by Q-511 | REQ-FLEET-37, REQ-FLEET-45, REQ-FLEET-46, REQ-FLEET-75, REQ-FLEET-76, REQ-FLEET-77, REQ-FLEET-78, REQ-FLEET-79, REQ-FLEET-80, REQ-FLEET-270, REQ-FLEET-279, REQ-SCAN-112, REQ-SIGN-96, REQ-SIGN-117, REQ-UPDATE-1, REQ-UPDATE-115, REQ-UPDATE-120, REQ-UPDATE-145, REQ-UPDATE-146, REQ-UPDATE-160, REQ-UPDATE-166, REQ-UPDATE-167, REQ-UPDATE-168 |
| Q-472 | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-30 | in force | REQ-BUILD-397, REQ-BUILD-398, REQ-BUILD-399, REQ-BUILD-400, REQ-BUILD-401, REQ-BUILD-648, REQ-BUILD-649, REQ-CLUSTER-101, REQ-CLUSTER-294, REQ-CONFIG-639, REQ-FLEET-45, REQ-FLEET-46, REQ-FLEET-61, REQ-FLEET-79, REQ-FLEET-81, REQ-FLEET-82, REQ-FLEET-83, REQ-FLEET-84, REQ-FLEET-85, REQ-FLEET-86, REQ-FLEET-87, REQ-FLEET-88, REQ-FLEET-89, REQ-FLEET-90, REQ-FLEET-91, REQ-FLEET-131, REQ-FLEET-270, REQ-FLEET-271, REQ-FLEET-274, REQ-FLEET-282, REQ-FLEET-284, REQ-FLEET-287, REQ-FLEET-289, REQ-FLEET-291, REQ-FLEET-305, REQ-MIGRATIONS-61, REQ-OBSERVE-152, REQ-PLANE-25, REQ-PLANE-26, REQ-PLANE-27, REQ-PLANE-28, REQ-PLANE-33, REQ-PLANE-34 |
| Q-473 | - | in force | REQ-FLEET-161, REQ-FLEET-171, REQ-FLEET-172, REQ-IDENTITY-40, REQ-LOGIN-115, REQ-LOGIN-117, REQ-OBSERVE-160, REQ-OBSERVE-161, REQ-OBSERVE-162, REQ-OBSERVE-163, REQ-STATUS-16, REQ-STATUS-18 |
| Q-474 | amended by Q-514; amended 2026-12-20 | in force in part; superseded in part by Q-511 | REQ-FLEET-295, REQ-OBSERVE-164, REQ-OBSERVE-165, REQ-OBSERVE-166, REQ-OBSERVE-167, REQ-OBSERVE-168, REQ-OBSERVE-169, REQ-OBSERVE-170, REQ-OBSERVE-171, REQ-OBSERVE-172, REQ-OBSERVE-316, REQ-OBSERVE-317, REQ-OBSERVE-331, REQ-OBSERVE-332, REQ-STATUS-23 |
| Q-475 | amended by [0302](../decisions/0302-what-a-machine-says-of-itself.md); amended 2026-12-22 | in force in part; superseded in part by Q-511 | REQ-IDENTITY-101, REQ-IDENTITY-102, REQ-IDENTITY-103, REQ-OBSERVE-152, REQ-OBSERVE-173, REQ-OBSERVE-174, REQ-OBSERVE-175, REQ-OBSERVE-176, REQ-OBSERVE-177, REQ-OBSERVE-178, REQ-OBSERVE-179, REQ-OBSERVE-249, REQ-OBSERVE-250, REQ-OBSERVE-298 |
| Q-476 | - | in force | REQ-OBSERVE-180, REQ-OBSERVE-181, REQ-OBSERVE-182, REQ-OBSERVE-183, REQ-OBSERVE-184, REQ-OBSERVE-185, REQ-OBSERVE-186, REQ-OBSERVE-187, REQ-OBSERVE-301, REQ-OBSERVE-302 |
| Q-477 | amended by Q-514; amended 2026-12-17 | in force | REQ-CONFIG-380, REQ-FLEET-224, REQ-OBSERVE-180, REQ-OBSERVE-188, REQ-OBSERVE-189, REQ-OBSERVE-190, REQ-OBSERVE-191, REQ-STORAGE-181 |
| Q-478 | - | in force | REQ-FLEET-175, REQ-OBSERVE-192, REQ-OBSERVE-193, REQ-OBSERVE-194, REQ-OBSERVE-195, REQ-OBSERVE-266, REQ-OBSERVE-316 |
| Q-479 | amended by [0162](../decisions/0162-one-software-advisory-step.md); amended 2026-12-20 | in force | REQ-BUILD-270, REQ-CLI-114, REQ-CONFIG-173, REQ-CONFIG-186, REQ-CONFIG-353, REQ-CONFIG-354, REQ-CONFIG-358, REQ-CONFIG-381, REQ-CONFIG-382, REQ-CONFIG-383, REQ-CONFIG-384, REQ-CONFIG-481, REQ-FIREWALL-41, REQ-SERVICES-1, REQ-SERVICES-13, REQ-SERVICES-14 |
| Q-480 | amended 2026-12-27 | in force | REQ-FLEET-61, REQ-FLEET-65, REQ-FLEET-66, REQ-FLEET-67, REQ-FLEET-68, REQ-FLEET-69, REQ-FLEET-70, REQ-FLEET-92, REQ-FLEET-93, REQ-FLEET-94, REQ-FLEET-106, REQ-IDENTITY-104, REQ-IDENTITY-129, REQ-MIGRATIONS-62, REQ-UPDATE-95, REQ-UPDATE-96, REQ-UPDATE-97 |
| Q-481 | amended 2026-12-27 | in force | REQ-FLEET-13, REQ-FLEET-14, REQ-FLEET-15, REQ-FLEET-16, REQ-FLEET-17, REQ-FLEET-94, REQ-FLEET-95, REQ-FLEET-96, REQ-FLEET-97, REQ-FLEET-98, REQ-VAULT-185 |
| Q-482 | amended 2026-12-28 | in force | REQ-CONFIG-390, REQ-IDENTITY-30, REQ-IDENTITY-104, REQ-IDENTITY-105, REQ-IDENTITY-106, REQ-IDENTITY-107, REQ-IDENTITY-322, REQ-IDENTITY-323, REQ-IDENTITY-324, REQ-IDENTITY-328, REQ-IDENTITY-329, REQ-PERM-127, REQ-PERM-129, REQ-PERM-134, REQ-SEC-26, REQ-VAULT-186 |
| Q-483 | amended 2026-12-27 | in force | REQ-IDENTITY-108, REQ-IDENTITY-109, REQ-IDENTITY-110, REQ-IDENTITY-111, REQ-IDENTITY-112, REQ-IDENTITY-208, REQ-IDENTITY-211, REQ-IDENTITY-212, REQ-IDENTITY-274, REQ-PERM-14, REQ-PERM-127, REQ-PERM-142, REQ-PERM-163 |
| Q-484 | amended by [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md); amended 2026-12-25 | in force | REQ-ACME-18, REQ-BOOT-130, REQ-BOOT-131, REQ-BOOT-133, REQ-IDENTITY-113, REQ-IDENTITY-114, REQ-IDENTITY-115, REQ-IDENTITY-116, REQ-IDENTITY-226, REQ-IDENTITY-231, REQ-INSTALL-32, REQ-INSTALL-61, REQ-INSTALL-62, REQ-INSTALL-63, REQ-INSTALL-132, REQ-INSTALL-175, REQ-NET-385, REQ-NET-386, REQ-TPM-18, REQ-TPM-24, REQ-VAULT-125, REQ-VAULT-126, REQ-VAULT-299, REQ-VAULT-313 |
| Q-485 | amended by [0291](../decisions/0291-one-device-identity-admitted-once-proven-at-every-contact.md); amended 2026-12-26 | in force in part; superseded in part by Q-511 | REQ-IDENTITY-78, REQ-IDENTITY-79, REQ-IDENTITY-80, REQ-IDENTITY-81, REQ-IDENTITY-82, REQ-IDENTITY-83, REQ-IDENTITY-84, REQ-IDENTITY-116, REQ-IDENTITY-117, REQ-IDENTITY-118, REQ-IDENTITY-119, REQ-IDENTITY-120, REQ-IDENTITY-121, REQ-IDENTITY-131, REQ-IDENTITY-140, REQ-IDENTITY-154, REQ-IDENTITY-155, REQ-IDENTITY-156, REQ-IDENTITY-161, REQ-IDENTITY-224, REQ-IDENTITY-263, REQ-IDENTITY-264, REQ-INSTALL-61, REQ-LOGIN-107, REQ-LOGIN-109, REQ-LOGIN-114, REQ-LOGIN-140, REQ-NET-652, REQ-NET-653, REQ-VAULT-141, REQ-VAULT-145, REQ-VAULT-148, REQ-VAULT-149, REQ-VAULT-153, REQ-VAULT-219, REQ-VAULT-221, REQ-VAULT-222, REQ-VAULT-223, REQ-VAULT-335, REQ-VAULT-336, REQ-VAULT-337, REQ-VAULT-338, REQ-VAULT-339 |
| Q-486 | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended 2026-12-27 | in force in part; superseded in part by Q-511 | REQ-FLEET-99, REQ-FLEET-100, REQ-FLEET-101, REQ-FLEET-102, REQ-FLEET-103, REQ-FLEET-158, REQ-IDENTITY-122, REQ-IDENTITY-123, REQ-IDENTITY-124, REQ-IDENTITY-125, REQ-IDENTITY-192, REQ-IDENTITY-193, REQ-IDENTITY-194, REQ-NET-491 |
| Q-487 | amended 2026-12-27 | in force | REQ-CONFIG-309, REQ-CONFIG-364, REQ-CONFIG-385, REQ-CONFIG-386, REQ-CONFIG-445, REQ-CONFIG-449, REQ-FIREWALL-48, REQ-FIREWALL-190, REQ-FIREWALL-191, REQ-FLEET-64, REQ-IDENTITY-29, REQ-IDENTITY-91, REQ-IDENTITY-126, REQ-IDENTITY-127, REQ-IDENTITY-128, REQ-IDENTITY-129, REQ-IDENTITY-166, REQ-IDENTITY-169, REQ-IDENTITY-241, REQ-IDENTITY-262, REQ-MODULE-116, REQ-MODULE-194, REQ-NET-403, REQ-NET-478, REQ-NET-479, REQ-NET-491, REQ-NET-492, REQ-NET-493, REQ-NET-494, REQ-NET-502, REQ-NET-623, REQ-NET-639, REQ-NET-646, REQ-NET-654, REQ-OBSERVE-191, REQ-PRINT-49, REQ-RISK-2 |
| Q-488 | amended 2026-12-27 | in force | REQ-CLUSTER-65, REQ-CLUSTER-66, REQ-CONFIG-387, REQ-CONFIG-388, REQ-CONFIG-389, REQ-FLEET-265, REQ-FLEET-266, REQ-MODULE-209, REQ-MODULE-210 |
| Q-489 | amended 2026-12-20 | in force | REQ-CRYPTO-169, REQ-CRYPTO-170, REQ-DOCUMENT-5, REQ-DOCUMENT-7, REQ-DOCUMENT-23, REQ-FLEET-251, REQ-FLEET-291, REQ-FLEET-292, REQ-IDENTITY-106, REQ-IDENTITY-117, REQ-IDENTITY-130, REQ-IDENTITY-131, REQ-IDENTITY-132, REQ-IDENTITY-133, REQ-IDENTITY-134, REQ-IDENTITY-224, REQ-SIGN-76, REQ-VAULT-107, REQ-VAULT-123, REQ-VAULT-153, REQ-VAULT-187, REQ-VAULT-232, REQ-VAULT-235, REQ-VAULT-335 |
| Q-490 | - | superseded by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BOOT-124, REQ-DEP-180, REQ-DEP-181, REQ-STORAGE-129, REQ-VAULT-113 |
| Q-491 | amended by [0068](../decisions/0068-every-program-names-its-commit.md); amended 2026-12-25 | in force | REQ-BACKUP-160, REQ-BUILD-202, REQ-BUILD-421, REQ-CLI-246, REQ-CONFIG-362, REQ-CONFIG-363, REQ-CONFIG-390, REQ-CONFIG-640, REQ-CONFIG-641, REQ-DEP-22, REQ-FLEET-1, REQ-FLEET-61, REQ-FLEET-62, REQ-FLEET-104, REQ-FLEET-105, REQ-FLEET-106, REQ-FLEET-107, REQ-FLEET-280, REQ-FLEET-307, REQ-FLEET-308, REQ-FLEET-309, REQ-FLEET-310, REQ-FLEET-312, REQ-FLEET-313, REQ-FLEET-314, REQ-FLEET-315, REQ-FLEET-316, REQ-FLEET-317, REQ-IDENTITY-14, REQ-IDENTITY-225, REQ-IDENTITY-252, REQ-IDENTITY-269, REQ-IDENTITY-295, REQ-TEST-610, REQ-VAULT-184 |
| Q-492 | amended by [0284](../decisions/0284-mdns-and-ssdp-reflected-one-way.md); amended 2026-12-20 | in force | REQ-CONFIG-175, REQ-CONFIG-177, REQ-CONFIG-719, REQ-FIREWALL-68, REQ-FIREWALL-70, REQ-FIREWALL-71, REQ-NET-62, REQ-NET-254, REQ-NET-255, REQ-NET-268, REQ-NET-269, REQ-NET-272, REQ-NET-277, REQ-NET-282, REQ-NET-446, REQ-NET-495, REQ-NET-496, REQ-NET-497, REQ-NET-615, REQ-NET-616, REQ-NET-617, REQ-NET-619, REQ-NET-620, REQ-NET-863, REQ-NET-865, REQ-SEC-97 |
| Q-493 | - | in force | REQ-IDENTITY-166, REQ-IDENTITY-167, REQ-IDENTITY-168, REQ-INSTALL-32, REQ-INSTALL-64, REQ-INSTALL-65, REQ-INSTALL-143, REQ-NET-385, REQ-NET-386, REQ-NET-491, REQ-NET-498, REQ-NET-499, REQ-NET-500, REQ-NET-501, REQ-NET-502, REQ-NET-503, REQ-NET-504, REQ-NET-505, REQ-NET-622, REQ-NET-624, REQ-NET-770, REQ-NET-771, REQ-OBSERVE-227 |
| Q-494 | - | in force | REQ-DOCS-74, REQ-DOCS-75, REQ-DOCUMENT-25, REQ-FIREWALL-72, REQ-SCAN-102 |
| Q-495 | - | in force | REQ-BUILD-430, REQ-FIREWALL-82, REQ-FIREWALL-180, REQ-FIREWALL-181, REQ-FIREWALL-182, REQ-FIREWALL-183, REQ-FIREWALL-184, REQ-FIREWALL-189, REQ-SCAN-92 |
| Q-496 | amended by [0100](../decisions/0100-no-implicit-choices.md), Q-518; amended 2026-12-17 | in force | REQ-CONFIG-109, REQ-CONFIG-110, REQ-CONFIG-117, REQ-DOCS-250, REQ-FIREWALL-101, REQ-NET-68, REQ-SCAN-87 |
| Q-497 | - | in force | REQ-FIREWALL-138, REQ-FIREWALL-141, REQ-FIREWALL-219, REQ-FLEET-167, REQ-FLEET-240, REQ-IDENTITY-230, REQ-IDENTITY-311, REQ-IMAGE-107, REQ-NET-497, REQ-OBSERVE-196, REQ-OBSERVE-229, REQ-PERM-57, REQ-PERM-58, REQ-PERM-160, REQ-PERM-161, REQ-SEC-120, REQ-SEC-121, REQ-SEC-122, REQ-SEC-123, REQ-SEC-124, REQ-SEC-125 |
| Q-498 | - | in force | REQ-CLUSTER-67, REQ-CLUSTER-68, REQ-FIREWALL-84, REQ-MODULE-122, REQ-MODULE-155 |
| Q-499 | amended by [0152](../decisions/0152-layer-isolation.md); amended 2026-12-30 | in force | REQ-BOOT-126, REQ-BOOT-128, REQ-FIREWALL-86, REQ-FIREWALL-144, REQ-FIREWALL-145, REQ-FIREWALL-214, REQ-FIREWALL-220, REQ-MODULE-238, REQ-NET-394, REQ-NET-506, REQ-TPM-17, REQ-TPM-18, REQ-UPDATE-65, REQ-VAULT-83, REQ-VAULT-367 |
| Q-500 | - | in force | REQ-CRYPTO-46, REQ-CRYPTO-47, REQ-CRYPTO-48, REQ-CRYPTO-113, REQ-OBSERVE-38, REQ-OBSERVE-214, REQ-VAULT-159, REQ-VAULT-161 |
| Q-501 | - | in force | REQ-CLI-52, REQ-CLI-53, REQ-CLI-55, REQ-CLI-56, REQ-CLI-57, REQ-CLI-59, REQ-CLI-60, REQ-CLI-112, REQ-CLI-115, REQ-CLI-116, REQ-CLI-117, REQ-CLI-118, REQ-CLI-119, REQ-CLI-120, REQ-CLI-198, REQ-CLI-199, REQ-CLI-200, REQ-CLI-202, REQ-CLI-204, REQ-CLI-205, REQ-CLI-206, REQ-CLI-207, REQ-CLI-208, REQ-CLI-209, REQ-CLI-211, REQ-STATUS-7 |
| Q-502 | amended by [0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md); amended 2026-12-27 | in force | REQ-DIAGRAM-20, REQ-DOCS-27, REQ-DOCS-29, REQ-DOCS-51, REQ-DOCS-52, REQ-DOCS-124, REQ-DOCS-125, REQ-DOCS-193, REQ-DOCS-194, REQ-DOCS-269 |
| Q-503 | amended 2026-12-26 | in force | REQ-DIAGRAM-20, REQ-DOCS-117, REQ-DOCS-118, REQ-DOCS-119, REQ-DOCS-120, REQ-DOCS-121, REQ-DOCS-122, REQ-DOCS-123, REQ-DOCS-127, REQ-DOCS-128, REQ-DOCS-191, REQ-DOCS-268, REQ-DOCS-270 |
| Q-504 | amended by [0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md); amended 2026-12-23 | in force | REQ-CONFIG-391, REQ-DOCS-53, REQ-DOCS-54, REQ-DOCS-102, REQ-DOCS-104, REQ-DOCS-229, REQ-DOCS-230, REQ-DOCUMENT-6, REQ-DOCUMENT-7 |
| Q-505 | - | in force | REQ-BUILD-626, REQ-BUILD-647, REQ-BUILD-655, REQ-CLI-190, REQ-CLI-220, REQ-FIREWALL-182, REQ-IDS-16, REQ-IMAGE-55, REQ-IMAGE-57, REQ-IMAGE-59, REQ-IMAGE-60, REQ-IMAGE-161, REQ-INSTALL-6, REQ-INSTALL-7, REQ-INSTALL-47, REQ-INSTALL-58, REQ-INSTALL-59, REQ-INSTALL-66, REQ-SIGN-104, REQ-UPDATE-147 |
| Q-506 | - | in force | REQ-FLEET-250, REQ-STORAGE-151, REQ-UPDATE-124, REQ-UPDATE-125, REQ-UPDATE-157, REQ-UPDATE-161, REQ-UPDATE-163, REQ-UPDATE-169, REQ-UPDATE-170, REQ-UPDATE-172 |
| Q-507 | amended by [0100](../decisions/0100-no-implicit-choices.md), Q-518; amended 2026-12-17 | in force | REQ-STORAGE-39, REQ-STORAGE-109, REQ-STORAGE-110, REQ-STORAGE-111, REQ-STORAGE-112, REQ-STORAGE-113, REQ-STORAGE-169, REQ-STORAGE-177, REQ-STORAGE-341, REQ-STORAGE-342, REQ-STORAGE-343, REQ-STORAGE-344, REQ-STORAGE-345, REQ-STORAGE-346, REQ-STORAGE-347, REQ-STORAGE-348 |
| Q-508 | - | in force | REQ-BOOT-138, REQ-CONFIG-453, REQ-IMAGE-117, REQ-IMAGE-230, REQ-INSTALL-67, REQ-INSTALL-68, REQ-STORAGE-4, REQ-STORAGE-114, REQ-STORAGE-115, REQ-STORAGE-116, REQ-STORAGE-170 |
| Q-509 | - | in force | REQ-STORAGE-117, REQ-STORAGE-118, REQ-STORAGE-119, REQ-STORAGE-120, REQ-VM-10 |
| Q-510 | amended 2026-12-24 | in force | REQ-STORAGE-121, REQ-STORAGE-122 |
| Q-511 | amended by [0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md); amended 2026-12-30 | in force | REQ-BUILD-473, REQ-BUILD-651, REQ-CLUSTER-69, REQ-CLUSTER-70, REQ-CLUSTER-100, REQ-CLUSTER-201, REQ-CLUSTER-294, REQ-CONFIG-639, REQ-DOCS-135, REQ-DOCS-162, REQ-FLEET-76, REQ-FLEET-106, REQ-FLEET-108, REQ-FLEET-109, REQ-FLEET-110, REQ-FLEET-111, REQ-FLEET-112, REQ-FLEET-113, REQ-FLEET-121, REQ-FLEET-131, REQ-FLEET-146, REQ-FLEET-151, REQ-FLEET-245, REQ-FLEET-260, REQ-FLEET-268, REQ-FLEET-269, REQ-FLEET-279, REQ-FLEET-284, REQ-FLEET-287, REQ-FLEET-291, REQ-FLEET-292, REQ-IDENTITY-135, REQ-IDENTITY-154, REQ-IDENTITY-266, REQ-LOGIN-139, REQ-MIGRATIONS-61, REQ-PLANE-10, REQ-PLANE-11, REQ-PLANE-12, REQ-PLANE-17, REQ-PLANE-19, REQ-PLANE-23, REQ-PLANE-26, REQ-PLANE-28, REQ-PLANE-29, REQ-PLANE-31, REQ-PLANE-32, REQ-SCAN-112, REQ-UPDATE-223 |
| Q-512 | - | in force | REQ-CLUSTER-208, REQ-CLUSTER-295, REQ-DATABASE-132, REQ-FLEET-114, REQ-FLEET-157, REQ-FLEET-175, REQ-FLEET-268, REQ-FLEET-304, REQ-IDENTITY-89, REQ-OBSERVE-249, REQ-OBSERVE-298 |
| Q-513 | amended 2026-12-27 | in force | REQ-CI-641, REQ-CLUSTER-201, REQ-FLEET-246, REQ-IMAGE-50, REQ-PLANE-14, REQ-PLANE-15 |
| Q-514 | - | in force | REQ-CLUSTER-178, REQ-FLEET-115, REQ-FLEET-175, REQ-FLEET-188, REQ-FLEET-191, REQ-FLEET-193, REQ-FLEET-196, REQ-IDENTITY-211, REQ-OBSERVE-164, REQ-OBSERVE-167, REQ-OBSERVE-197, REQ-OBSERVE-198, REQ-OBSERVE-199, REQ-OBSERVE-318, REQ-OBSERVE-332 |
| Q-515 | amended 2026-12-28 | in force | REQ-FLEET-309, REQ-IDENTITY-324, REQ-PLANE-18 |
| Q-516 | amended by [0200](../decisions/0200-the-ci-in-rust.md), [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md), [0300](../decisions/0300-the-exit-from-debian.md), Q-586, Q-625; amended 2026-12-24 | in force | REQ-CI-330, REQ-CI-333, REQ-CI-338, REQ-RELEASE-1 |
| Q-517 | - | in force | REQ-FIREWALL-138, REQ-FIREWALL-142, REQ-FIREWALL-144, REQ-FIREWALL-219, REQ-NET-63, REQ-NET-65, REQ-NET-662, REQ-PERM-59 |
| Q-518 | - | in force | REQ-CLI-210, REQ-CLI-211, REQ-CLI-212, REQ-CLI-213, REQ-CLI-214, REQ-CLI-215, REQ-CLI-216, REQ-CONFIG-94, REQ-CONFIG-95, REQ-CONFIG-96, REQ-CONFIG-97, REQ-CONFIG-98, REQ-CONFIG-99, REQ-CONFIG-100, REQ-CONFIG-101, REQ-CONFIG-102, REQ-CONFIG-103, REQ-CONFIG-104, REQ-CONFIG-105, REQ-CONFIG-107, REQ-CONFIG-109, REQ-CONFIG-110, REQ-CONFIG-111, REQ-CONFIG-113, REQ-CONFIG-117, REQ-CONFIG-119, REQ-CONFIG-120, REQ-CONFIG-121, REQ-CONFIG-122, REQ-CONFIG-125, REQ-CONFIG-175, REQ-CONFIG-210, REQ-CONFIG-377, REQ-CONFIG-451, REQ-CONFIG-558, REQ-CONFIG-559, REQ-CONFIG-560, REQ-CONFIG-562, REQ-CONFIG-563, REQ-CONFIG-564, REQ-CONFIG-573, REQ-CONFIG-610, REQ-CONFIG-614, REQ-CONFIG-719, REQ-DOCS-240, REQ-DOCS-241, REQ-DOCS-250, REQ-DOCS-251, REQ-FIREWALL-101, REQ-MODULE-121, REQ-NET-68, REQ-NET-69, REQ-NET-424, REQ-NET-571, REQ-NET-742, REQ-SCAN-87, REQ-STORAGE-111, REQ-STORAGE-112, REQ-STORAGE-172, REQ-STORAGE-176 |
| Q-520 | amended 2026-12-24 | in force | REQ-DEP-118, REQ-DEP-182, REQ-DEP-183, REQ-DEP-184, REQ-FORMAT-18, REQ-FORMAT-22, REQ-FORMAT-24, REQ-FORMAT-27, REQ-FORMAT-131, REQ-VAULT-36 |
| Q-521 | amended 2026-12-22 | in force | R21.5, R22.18, R22.20, REQ-BOOT-20, REQ-BOOT-21, REQ-BOOT-22, REQ-CONFIG-148, REQ-CONFIG-150, REQ-CONFIG-152, REQ-CONFIG-153, REQ-CONFIG-566, REQ-DEP-25, REQ-DEP-26, REQ-DEP-27, REQ-DEP-112, REQ-DEP-113, REQ-IMAGE-68, REQ-IMAGE-119, REQ-IMAGE-137, REQ-IMAGE-160, REQ-IMAGE-291, REQ-IMAGE-292, REQ-MODULE-35, REQ-NET-772, REQ-PERIPHERAL-73 |
| Q-525 | - | in force | REQ-CLI-237, REQ-CONFIG-161, REQ-CONFIG-162, REQ-CONFIG-163, REQ-CONFIG-164, REQ-CONFIG-392, REQ-CONFIG-393, REQ-CONFIG-703 |
| Q-519 | amended by Q-598, Q-646; amended 2026-12-22 | in force | REQ-BUILD-24, REQ-BUILD-31, REQ-BUILD-33, REQ-IMAGE-33, REQ-IMAGE-86, REQ-IMAGE-120, REQ-IMAGE-133, REQ-IMAGE-162, REQ-IMAGE-163, REQ-IMAGE-164, REQ-IMAGE-165, REQ-IMAGE-166, REQ-IMAGE-167, REQ-IMAGE-168, REQ-IMAGE-169, REQ-IMAGE-178, REQ-IMAGE-180, REQ-IMAGE-215, REQ-IMAGE-216, REQ-IMAGE-217, REQ-IMAGE-218, REQ-IMAGE-280, REQ-PERIPHERAL-62, REQ-SEC-103 |
| Q-526 | amended 2026-12-20 | in force | REQ-BACKUP-45, REQ-CLUSTER-71, REQ-CLUSTER-72, REQ-CLUSTER-73, REQ-STORAGE-76 |
| Q-522 | amended 2026-12-23 | in force | REQ-NET-97, REQ-NET-98, REQ-NET-99, REQ-NET-100, REQ-NET-103, REQ-NET-106, REQ-NET-107, REQ-NET-404, REQ-NET-405, REQ-NET-406, REQ-NET-656, REQ-NET-660, REQ-NET-662, REQ-NET-663 |
| Q-527 | amended 2026-12-23 | in force | REQ-CLUSTER-37, REQ-CLUSTER-42, REQ-CLUSTER-43, REQ-CLUSTER-49, REQ-CLUSTER-50, REQ-CLUSTER-51, REQ-CLUSTER-70, REQ-CLUSTER-201, REQ-FIREWALL-37, REQ-FIREWALL-85, REQ-NET-387, REQ-NET-388, REQ-NET-389, REQ-NET-390, REQ-NET-391, REQ-NET-392, REQ-NET-393, REQ-NET-394, REQ-NET-562, REQ-NET-563, REQ-NET-564, REQ-NET-567, REQ-NET-568, REQ-NET-570, REQ-NET-628, REQ-NET-630, REQ-TIME-109, REQ-TIME-110, REQ-TIME-112, REQ-TIME-116, REQ-TIME-122, REQ-VAULT-150, REQ-VAULT-319 |
| Q-528 | - | in force | R23.11, REQ-CONFIG-394, REQ-CONFIG-395 |
| Q-534 | amended 2026-12-28 | in force | REQ-IMAGE-147, REQ-INSTALL-40, REQ-INSTALL-49, REQ-INSTALL-56, REQ-INSTALL-91, REQ-INSTALL-104, REQ-SIGN-62, REQ-SIGN-63, REQ-SIGN-80 |
| Q-535 | - | in force | REQ-CLI-117, REQ-CONFIG-12, REQ-CONFIG-15, REQ-CONFIG-16, REQ-CONFIG-17, REQ-CONFIG-18, REQ-IDENTITY-309, REQ-NET-322, REQ-PERM-271 |
| Q-536 | amended 2026-12-24 | in force | REQ-BUILD-402, REQ-CI-548, REQ-TEST-275, REQ-TEST-276, REQ-TEST-277 |
| Q-537 | - | in force | REQ-DEP-156, REQ-DEP-162, REQ-FORMAT-131, REQ-FORMAT-153, REQ-FORMAT-154, REQ-FORMAT-159 |
| Q-539 | amended 2026-12-25 | in force | REQ-CONFIG-463, REQ-NET-331, REQ-NET-333, REQ-NET-334, REQ-NET-335, REQ-NET-337, REQ-NET-677 |
| Q-543 | - | in force | REQ-IMAGE-77, REQ-INSTALL-12, REQ-INSTALL-77, REQ-STORAGE-28 |
| Q-540 | - | in force | none: carried by 0138 |
| Q-545 | - | in force | none: carried by 0143 |
| Q-555 | - | in force | REQ-PDF-54, REQ-PDF-79, REQ-PDF-80, REQ-PDF-81 |
| Q-560 | amended by [0433](../decisions/0433-the-wired-802-1x-authenticator-is-atomos-s-own.md); amended 2026-12-28 | in force | REQ-CRYPTO-137, REQ-CRYPTO-138, REQ-NET-507, REQ-NET-508, REQ-NET-509, REQ-NET-631 |
| Q-561 | - | in force | REQ-FIREWALL-73, REQ-FIREWALL-74, REQ-FIREWALL-75, REQ-FIREWALL-76, REQ-NET-493, REQ-NET-632, REQ-OBSERVE-240, REQ-SERVICES-16, REQ-SERVICES-18 |
| Q-562 | - | in force | REQ-CONFIG-189, REQ-CONFIG-190, REQ-CONFIG-191, REQ-CONFIG-192, REQ-CONFIG-193, REQ-NET-91, REQ-OBSERVE-58, REQ-OBSERVE-137, REQ-OBSERVE-297, REQ-OBSERVE-324, REQ-TIME-22 |
| Q-563 | - | in force | REQ-CONFIG-441, REQ-FIREWALL-77 |
| Q-564 | - | in force | REQ-FIREWALL-78, REQ-FIREWALL-79, REQ-FIREWALL-80, REQ-FIREWALL-81, REQ-FIREWALL-185, REQ-FIREWALL-186, REQ-FIREWALL-187, REQ-OBSERVE-239, REQ-SEC-164, REQ-SEC-165, REQ-SEC-166, REQ-SEC-167 |
| Q-565 | - | in force | REQ-SEC-219, REQ-TEST-278, REQ-TEST-280 |
| Q-566 | - | in force | REQ-CONFIG-590, REQ-TEST-171, REQ-TEST-279, REQ-TEST-280 |
| Q-567 | amended 2026-12-20 | in force | REQ-BUILD-270, REQ-BUILD-271, REQ-SCAN-41, REQ-SCAN-42, REQ-SCAN-43, REQ-SCAN-68, REQ-SCAN-71, REQ-SCAN-72, REQ-SCAN-73, REQ-TEST-270, REQ-TEST-271, REQ-TEST-272, REQ-TEST-273, REQ-TEST-274 |
| Q-568 | amended by Q-633; amended 2026-12-20 | in force | REQ-BUILD-403, REQ-BUILD-486, REQ-BUILD-487, REQ-BUILD-488, REQ-BUILD-489, REQ-CRYPTO-181, REQ-CRYPTO-182, REQ-CRYPTO-206, REQ-CRYPTO-207, REQ-IDENTITY-272, REQ-NET-510, REQ-NET-511, REQ-NET-512, REQ-NET-513, REQ-NET-525, REQ-NET-527, REQ-NET-609, REQ-NET-612, REQ-NET-633, REQ-NET-634 |
| Q-569 | - | in force | REQ-DOCS-250, REQ-FIREWALL-121, REQ-NET-604, REQ-NET-605, REQ-NET-606, REQ-SCAN-89 |
| Q-570 | - | in force | REQ-CONFIG-442, REQ-FIREWALL-158, REQ-FIREWALL-159, REQ-NET-52, REQ-NET-56, REQ-NET-66, REQ-NET-103, REQ-NET-154, REQ-NET-257, REQ-NET-514, REQ-NET-515, REQ-NET-621, REQ-NET-635, REQ-NET-706, REQ-NET-804, REQ-SCAN-84, REQ-SEC-97 |
| Q-571 | amended by Q-635; amended 2026-12-20 | in force | REQ-BUILD-404, REQ-BUILD-409, REQ-BUILD-486, REQ-BUILD-525, REQ-BUILD-526, REQ-CONFIG-447, REQ-DOCS-159, REQ-SIGN-7 |
| Q-572 | - | in force | REQ-CRYPTO-138, REQ-DEP-185, REQ-NET-508, REQ-NET-516, REQ-NET-725, REQ-NET-734, REQ-NET-735 |
| Q-573 | - | in force | REQ-NET-517 |
| Q-574 | amended 2026-12-23 | in force | REQ-IMAGE-170, REQ-NET-518, REQ-NET-519 |
| Q-575 | - | in force | R18.4, R18.10, R22.16, REQ-PERM-94, REQ-SEC-58, REQ-SEC-126, REQ-SEC-176 |
| Q-576 | amended by [0451](../decisions/0451-selinux-is-atomos-s-mandatory-access-control.md); amended 2026-12-30 | in force | R18.5, R18.10, R22.16, R22.34, R22.38, R22.51, REQ-SEC-127, REQ-SEC-128, REQ-SEC-129, REQ-SEC-130, REQ-SEC-173, REQ-SEC-175, REQ-SEC-176 |
| Q-577 | amended 2026-12-23 | in force | R18.4, R18.10, REQ-SEC-131, REQ-SEC-132, REQ-SEC-141 |
| Q-578 | amended 2026-12-30 | in force | REQ-SEC-133, REQ-SIGN-39 |
| Q-579 | amended by [0451](../decisions/0451-selinux-is-atomos-s-mandatory-access-control.md); amended 2026-12-30 | in force | R18.5, REQ-SEC-134 |
| Q-580 | amended 2026-12-30 | in force | REQ-CLUSTER-74, REQ-CLUSTER-75, REQ-CLUSTER-76, REQ-CLUSTER-77, REQ-CLUSTER-108, REQ-CLUSTER-109, REQ-CLUSTER-279, REQ-CLUSTER-290, REQ-CLUSTER-292, REQ-VM-29 |
| Q-581 | - | in force | REQ-CLUSTER-147, REQ-CLUSTER-148, REQ-CRYPTO-121, REQ-DATABASE-2, REQ-DATABASE-53, REQ-DATABASE-54, REQ-DATABASE-55, REQ-DATABASE-56, REQ-DATABASE-57, REQ-DATABASE-58, REQ-DATABASE-59, REQ-DATABASE-60, REQ-DATABASE-61, REQ-DATABASE-62, REQ-DATABASE-63, REQ-DATABASE-64, REQ-DATABASE-65, REQ-DATABASE-66, REQ-DATABASE-67, REQ-DATABASE-68, REQ-DATABASE-69, REQ-DATABASE-70, REQ-DATABASE-71, REQ-DATABASE-72, REQ-DATABASE-73, REQ-DATABASE-74, REQ-DATABASE-75, REQ-DATABASE-76, REQ-DATABASE-77, REQ-DATABASE-78, REQ-DATABASE-96, REQ-DATABASE-110, REQ-DATABASE-116, REQ-DATABASE-117, REQ-DATABASE-118, REQ-DATABASE-119, REQ-DATABASE-133, REQ-DATABASE-134, REQ-DATABASE-138 |
| Q-582 | - | in force | REQ-CLUSTER-78, REQ-CLUSTER-79, REQ-CLUSTER-80, REQ-CLUSTER-81, REQ-CLUSTER-82, REQ-UPDATE-176 |
| Q-583 | - | in force | REQ-CI-737, REQ-CLUSTER-244, REQ-CLUSTER-245, REQ-CLUSTER-246, REQ-CLUSTER-247, REQ-MIGRATIONS-5, REQ-MIGRATIONS-6, REQ-MIGRATIONS-59, REQ-TEST-281, REQ-TEST-282, REQ-UPDATE-177 |
| Q-584 | - | in force | REQ-CLI-218, REQ-DEP-186, REQ-NET-743, REQ-VM-30, REQ-VM-31 |
| Q-585 | amended 2026-12-30 | in force | REQ-CONFIG-77, REQ-CONFIG-78, REQ-CONFIG-79, REQ-CONFIG-80, REQ-CONFIG-81, REQ-CONFIG-99, REQ-CONFIG-100, REQ-CONFIG-108, REQ-CONFIG-273, REQ-CONFIG-396, REQ-CONFIG-455, REQ-CONFIG-721, REQ-IMAGE-117, REQ-LOGIN-67, REQ-STORAGE-107, REQ-UPDATE-50, REQ-VAULT-92, REQ-VAULT-93, REQ-VAULT-94, REQ-VAULT-95 |
| Q-586 | amended 2026-12-20 | in force | R20.2, R20.3, R21.4, R22.57, REQ-CI-338, REQ-RELEASE-17, REQ-RELEASE-48, REQ-SIGN-127, REQ-TEST-414, REQ-TEST-415 |
| Q-587 | amended 2026-12-27 | in force | REQ-FLEET-92, REQ-FLEET-102, REQ-IDENTITY-36, REQ-IDENTITY-41, REQ-IDENTITY-42, REQ-IDENTITY-209, REQ-PERM-138, REQ-PERM-140, REQ-PERM-141, REQ-VAULT-169, REQ-VAULT-185 |
| Q-588 | amended 2026-12-25 | in force | REQ-CLUSTER-257, REQ-NET-160, REQ-NET-180, REQ-NET-520, REQ-NET-521, REQ-NET-522, REQ-NET-523, REQ-NET-714, REQ-NET-801, REQ-NET-802, REQ-NET-806, REQ-NET-807, REQ-OBSERVE-288 |
| Q-589 | - | in force | none: a product plan (the Archive Manager into Files), no rule |
| Q-590 | amended by Q-629; amended 2026-12-20 | in force | R14.2, R18.5, REQ-BUS-94, REQ-BUS-96, REQ-BUS-98, REQ-BUS-99, REQ-BUS-100, REQ-BUS-152, REQ-IMAGE-239, REQ-IMAGE-356, REQ-PERM-112, REQ-PERM-116, REQ-PERM-258 |
| Q-591 | amended 2026-12-23 | in force | R1.4, R18.1, R18.5, R22.51, REQ-PERM-88, REQ-PERM-115, REQ-PERM-269, REQ-PERM-270, REQ-PERM-271, REQ-PERM-272, REQ-PERM-273, REQ-SEC-135, REQ-SEC-136 |
| Q-592 | amended 2026-12-23 | in force | R1.4, R21.5, REQ-DOC-1, REQ-PERM-84, REQ-PERM-88, REQ-PERM-89, REQ-PERM-90, REQ-PERM-91, REQ-PERM-176 |
| Q-593 | - | in force | R18.7, REQ-CONFIG-465, REQ-IMAGE-233, REQ-MODULE-31, REQ-MODULE-32, REQ-PERIPHERAL-78, REQ-PERIPHERAL-79, REQ-PERM-96 |
| Q-594 | amended by [0310](../decisions/0310-new-hardware-at-a-locked-machine-gets-no-driver.md); amended 2026-12-23 | in force | REQ-FLEET-155, REQ-IMAGE-88, REQ-IMAGE-98, REQ-IMAGE-108, REQ-INSTALL-156, REQ-NET-719, REQ-OBSERVE-200, REQ-OBSERVE-253, REQ-PERIPHERAL-1, REQ-PERIPHERAL-2, REQ-PERIPHERAL-80, REQ-PERIPHERAL-81, REQ-PERIPHERAL-82, REQ-PERIPHERAL-83, REQ-PERIPHERAL-84, REQ-PERIPHERAL-85, REQ-PERIPHERAL-91, REQ-PERIPHERAL-93, REQ-PERIPHERAL-94, REQ-PERIPHERAL-99, REQ-PERIPHERAL-105, REQ-PERIPHERAL-109, REQ-PERIPHERAL-112, REQ-PERIPHERAL-113, REQ-PERIPHERAL-114, REQ-PERIPHERAL-117, REQ-PERIPHERAL-119 |
| Q-595 | - | in force | R18.8, R22.14, REQ-ENV-17, REQ-PERM-95 |
| Q-596 | amended 2026-12-22 | in force | REQ-DEP-119, REQ-DEP-124, REQ-DEP-205, REQ-DEP-217, REQ-DEP-242, REQ-DEP-243, REQ-IDENTITY-182, REQ-SYSCALL-56 |
| Q-597 | - | in force | none: how the repository sorts product and test code |
| Q-598 | amended by [0300](../decisions/0300-the-exit-from-debian.md); amended 2026-12-26 | in force | REQ-BUILD-31, REQ-IMAGE-171, REQ-IMAGE-172, REQ-IMAGE-173 |
| Q-599 | - | in force | REQ-BUILD-405, REQ-BUILD-577, REQ-SEC-170, REQ-STORAGE-123, REQ-STORAGE-204 |
| Q-600 | - | in force | REQ-BOOT-150, REQ-BOOT-165, REQ-BUILD-314, REQ-BUILD-406, REQ-BUILD-407, REQ-IMAGE-174, REQ-IMAGE-182, REQ-INSTALL-69, REQ-INSTALL-70, REQ-INSTALL-72, REQ-INSTALL-157 |
| Q-601 | amended 2026-12-20 | in force | R18.3, REQ-RATES-1, REQ-RATES-2, REQ-RATES-3, REQ-RATES-5, REQ-RATES-6, REQ-RATES-7, REQ-RATES-8, REQ-RATES-9, REQ-SEC-63, REQ-SEC-64, REQ-SEC-65, REQ-SEC-66, REQ-SEC-67, REQ-SEC-68, REQ-SEC-69 |
| Q-602 | amended 2026-12-20 | in force | R23.5, REQ-OPS-8 |
| Q-603 | - | in force | REQ-CONFIG-435, REQ-CONTAINER-31, REQ-MIGRATIONS-15, REQ-MIGRATIONS-16, REQ-MIGRATIONS-63, REQ-UPDATE-178 |
| Q-604 | - | in force | REQ-MIGRATIONS-70, REQ-UPDATE-174 |
| Q-605 | - | in force | REQ-CLUSTER-94, REQ-CLUSTER-114, REQ-CLUSTER-234, REQ-CLUSTER-235, REQ-DATABASE-103, REQ-DATABASE-104, REQ-DATABASE-105, REQ-DATABASE-106, REQ-DATABASE-107 |
| Q-606 | amended by [0158](../decisions/0158-the-postgresql-pooler.md); amended 2026-12-20 | in force | REQ-CLUSTER-124, REQ-CLUSTER-227, REQ-DATABASE-2, REQ-DATABASE-45, REQ-DATABASE-108, REQ-DATABASE-109, REQ-DATABASE-110, REQ-DATABASE-111, REQ-DATABASE-112, REQ-DATABASE-113, REQ-DATABASE-114, REQ-DATABASE-115, REQ-DATABASE-148, REQ-DATABASE-194, REQ-TEST-386 |
| Q-607 | - | in force | REQ-MIGRATIONS-67, REQ-MIGRATIONS-68, REQ-UPDATE-173 |
| Q-608 | - | in force | none: a direction, its rule is Q-621 |
| Q-609 | - | in force | R3.1, R21.6 |
| Q-610 | amended 2026-12-30 | in force | REQ-CLUSTER-77, REQ-CLUSTER-109 |
| Q-611 | - | in force | REQ-DOCS-245, REQ-NAMESPACE-14 |
| Q-612 | amended 2026-12-20 | in force | REQ-CI-343 |
| Q-613 | amended 2026-12-27 | in force | REQ-CONFIG-419, REQ-CONFIG-420, REQ-CONFIG-421, REQ-OBSERVE-200, REQ-OBSERVE-201, REQ-RISK-1, REQ-RISK-2, REQ-RISK-4, REQ-RISK-5, REQ-STORAGE-105 |
| Q-614 | - | in force | REQ-CLUSTER-83, REQ-CONTAINER-35, REQ-FIREWALL-83, REQ-FLEET-138, REQ-FLEET-139, REQ-FLEET-142, REQ-UPDATE-164 |
| Q-615 | - | in force | none: how the project handles findings in adopted code |
| Q-616 | - | in force | R18.6, R20.1, R20.3, R21.2, R21.4, R22.13, R22.16, R22.34, R22.38, R22.39, R22.47, R22.48, R22.53, R22.54, REQ-PRINT-9, REQ-PRINT-10, REQ-PRINT-11, REQ-PRINT-12, REQ-PRINT-13, REQ-PRINT-21, REQ-PRINT-79 |
| Q-617 | - | in force | REQ-CONFIG-397, REQ-CONFIG-413, REQ-CONFIG-414, REQ-CONFIG-416, REQ-CONFIG-417, REQ-CONFIG-418, REQ-FLEET-27, REQ-RISK-1, REQ-RISK-2, REQ-RISK-3, REQ-SERVICES-14, REQ-STATUS-23 |
| Q-618 | - | in force | none: the project's nightly reconciliation |
| Q-619 | - | in force | REQ-BUILD-269, REQ-CI-572, REQ-CONFIG-571, REQ-MODULE-123, REQ-MODULE-217 |
| Q-620 | - | in force | REQ-DEP-33, REQ-MIGRATIONS-62, REQ-UPDATE-165 |
| Q-621 | amended by [0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md); amended 2026-12-31 | in force | REQ-CLUSTER-221, REQ-CLUSTER-222, REQ-CONFIG-493, REQ-FLEET-117, REQ-FLEET-118, REQ-FLEET-119, REQ-FLEET-120, REQ-FLEET-244, REQ-IDENTITY-136, REQ-IDENTITY-137, REQ-IDENTITY-154, REQ-IDENTITY-260, REQ-PLANE-10, REQ-PLANE-17, REQ-PLANE-29 |
| Q-622 | amended 2026-12-27 | in force | REQ-CLUSTER-70, REQ-CLUSTER-84, REQ-FIREWALL-85, REQ-FLEET-116, REQ-NET-628, REQ-PLANE-11, REQ-PLANE-12, REQ-PLANE-13, REQ-PLANE-14, REQ-PLANE-32, REQ-TEST-330 |
| Q-623 | amended 2026-12-20 | in force | REQ-CLUSTER-84, REQ-CONFIG-571, REQ-FIREWALL-85, REQ-MODULE-123, REQ-MODULE-124, REQ-NET-524, REQ-NET-628, REQ-PLANE-12, REQ-TEST-330 |
| Q-624 | - | in force | REQ-SEC-137, REQ-SEC-138 |
| Q-625 | - | in force | REQ-CI-7, REQ-CI-15, REQ-CI-16, REQ-CI-17, REQ-CI-18, REQ-CI-19, REQ-CI-343, REQ-CI-349, REQ-CI-350, REQ-CI-386, REQ-CI-687, REQ-DEP-233, REQ-DEP-234 |
| Q-626 | - | in force | REQ-CI-341, REQ-CI-353, REQ-CI-354, REQ-CI-361, REQ-CI-379, REQ-CI-381, REQ-CI-411 |
| Q-627 | - | in force | R23.3 |
| Q-628 | - | in force | R23.14 |
| Q-629 | - | in force | R3.1, R23.5, R23.15, REQ-BUS-100, REQ-BUS-124, REQ-BUS-125, REQ-OPS-3, REQ-OPS-6, REQ-OPS-7, REQ-OPS-10, REQ-OPS-15, REQ-PERM-97 |
| Q-630 | amended 2026-12-22 | in force | R1.4, REQ-CONFIG-398, REQ-CONFIG-399, REQ-CONFIG-400, REQ-CONFIG-401, REQ-CONFIG-402, REQ-CONFIG-403, REQ-FLEET-156, REQ-FLEET-221, REQ-IMAGE-106, REQ-PERM-104, REQ-PERM-105, REQ-PERM-106 |
| Q-631 | amended 2026-12-23 | in force | REQ-IMAGE-200, REQ-IMAGE-201, REQ-MODULE-153, REQ-MODULE-185, REQ-OBSERVE-374, REQ-POWER-1, REQ-POWER-5, REQ-POWER-19, REQ-POWER-20 |
| Q-632 | amended 2026-12-24 | in force | REQ-DEP-125, REQ-DEP-203, REQ-MODULE-130, REQ-NET-524, REQ-NET-636, REQ-OBSERVE-310, REQ-TIME-1, REQ-TIME-69, REQ-TIME-131, REQ-TIME-133, REQ-TIME-234 |
| Q-633 | - | in force | REQ-CRYPTO-183, REQ-CRYPTO-260, REQ-NET-525, REQ-NET-526, REQ-NET-527 |
| Q-634 | - | in force | REQ-CRYPTO-10, REQ-CRYPTO-11, REQ-CRYPTO-139, REQ-NET-528, REQ-NET-881, REQ-NET-882 |
| Q-635 | - | in force | REQ-BUILD-408, REQ-BUILD-409, REQ-BUILD-525 |
| Q-636 | amended 2026-12-23 | in force | REQ-IMAGE-86, REQ-IMAGE-131, REQ-IMAGE-175, REQ-IMAGE-176, REQ-IMAGE-177, REQ-IMAGE-178, REQ-IMAGE-220, REQ-PERIPHERAL-22, REQ-PERIPHERAL-31, REQ-PERIPHERAL-86, REQ-PERIPHERAL-87, REQ-PERIPHERAL-88, REQ-PERIPHERAL-89, REQ-SEC-61, REQ-SEC-62, REQ-STORAGE-130 |
| Q-637 | amended 2026-12-20 | in force | REQ-FORMAT-210, REQ-IMAGE-220, REQ-PERM-121 |
| Q-638 | - | in force | REQ-DEP-204 |
| Q-639 | amended 2026-12-23 | in force | REQ-CONFIG-382, REQ-CONFIG-404, REQ-CONFIG-411, REQ-IDENTITY-104, REQ-IDENTITY-121, REQ-IDENTITY-138, REQ-IDENTITY-139, REQ-IDENTITY-140, REQ-IDENTITY-261 |
| Q-641 | amended 2026-12-22 | in force | R22.34, R22.38, REQ-PERM-99 |
| Q-551 | - | in force | REQ-PERM-99 |
| Q-552 | - | in force | R14.1, R14.2, REQ-BUS-4, REQ-BUS-96, REQ-DEP-164, REQ-VAULT-137 |
| Q-541 | - | in force | R3.1, REQ-CI-747, REQ-PERM-122, REQ-PERM-126, REQ-SEC-190, REQ-SEC-193, REQ-SEC-195, REQ-SEC-199, REQ-SEC-202, REQ-SYSCALL-75, REQ-SYSCALL-76, REQ-SYSCALL-81 |
| Q-542 | - | in force | none: one app's view defaults, recorded in its port's notes |
| Q-546 | - | in force | REQ-CI-402, REQ-CI-405 |
| Q-547 | - | in force | REQ-NET-145, REQ-NET-147, REQ-NET-151, REQ-NET-175, REQ-NET-176, REQ-NET-177, REQ-NET-539, REQ-NET-540 |
| Q-533 | amended 2026-12-24 | in force | REQ-TEST-179, REQ-TEST-180, REQ-TEST-183, REQ-TEST-185, REQ-TEST-187, REQ-TIME-127 |
| Q-642 | - | in force | REQ-CI-436, REQ-CI-437, REQ-CI-789, REQ-CI-791 |
| Q-643 | - | in force | REQ-CI-445, REQ-CI-454, REQ-CI-455, REQ-CI-456, REQ-CI-457, REQ-CI-458, REQ-CI-602, REQ-CI-603, REQ-CI-674, REQ-FIREWALL-215 |
| Q-644 | - | in force | R1.5, R11.6 |
| Q-645 | amended 2026-12-25 | in force | REQ-BOOT-177, REQ-CONFIG-382, REQ-CONFIG-411, REQ-IDENTITY-14, REQ-IDENTITY-15, REQ-IDENTITY-104, REQ-IDENTITY-138, REQ-IDENTITY-139, REQ-IDENTITY-140, REQ-IDENTITY-141, REQ-IDENTITY-208, REQ-IDENTITY-261, REQ-IDENTITY-271, REQ-INSTALL-71, REQ-LOGIN-34, REQ-LOGIN-157, REQ-LOGIN-158, REQ-LOGIN-162, REQ-LOGIN-163, REQ-LOGIN-165, REQ-PERM-142, REQ-SIGN-178, REQ-VAULT-323 |
| Q-709 | amended by [0371](../decisions/0371-the-image-store.md) | in force | REQ-CONTAINER-81, REQ-CONTAINER-101, REQ-TEST-864 |
| Q-716 | - | in force | none: an order of the way to 1.0, the two modules kept in the former form on `ci/legacy-modules.tsv` until 2027-02-28 |
| Q-723 | - | in force | REQ-CI-6152, REQ-CI-6153 |

## Entries of decided.md

| Source | Newest amendment | Status | Yields |
| --- | --- | --- | --- |
| decided.md "Q-085" | amended 2026-12-22 | in force in part; superseded in part by Q-324, Q-405, [0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md), [0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md), Q-427 | REQ-CLI-69, REQ-CLI-70, REQ-IMAGE-28, REQ-IMAGE-73, REQ-IMAGE-112, REQ-IMAGE-113, REQ-IMAGE-114, REQ-IMAGE-115, REQ-IMAGE-147, REQ-INSTALL-18, REQ-INSTALL-26, REQ-INSTALL-27, REQ-INSTALL-28, REQ-INSTALL-29, REQ-INSTALL-40, REQ-INSTALL-57, REQ-PERM-63 |
| decided.md "Q-115" | amended 2026-12-20 | in force in part; superseded in part by [0065](../decisions/0065-the-signed-pcr-policy.md) | REQ-BOOT-127, REQ-BOOT-129, REQ-PERM-83, REQ-VAULT-41, REQ-VAULT-66, REQ-VAULT-67, REQ-VAULT-68, REQ-VAULT-70, REQ-VAULT-77, REQ-VAULT-81, REQ-VAULT-82, REQ-VAULT-87, REQ-VAULT-91, REQ-VAULT-128 |
| decided.md "Q-123" | - | superseded by Q-405 | REQ-CONFIG-307, REQ-VAULT-87, REQ-VAULT-88, REQ-VAULT-89, REQ-VAULT-263 |
| decided.md "Q-130" | - | in force | REQ-BOOT-73, REQ-BOOT-74, REQ-BOOT-77, REQ-BOOT-268, REQ-INSTALL-43 |
| decided.md "Q-131" | amended 2026-12-20 | in force | REQ-STORAGE-84, REQ-STORAGE-85, REQ-VAULT-75 |
| decided.md "Q-132" | amended 2026-12-20 | in force in part; superseded in part by Q-336, Q-487 | REQ-FIREWALL-36, REQ-FIREWALL-42, REQ-NET-379, REQ-NET-380, REQ-NET-381, REQ-NET-382, REQ-NET-383, REQ-VAULT-73, REQ-VAULT-244, REQ-VAULT-245, REQ-VAULT-264 |
| decided.md "Q-133" | amended 2026-12-16 | superseded by Q-314 | REQ-FIREWALL-26, REQ-FIREWALL-27, REQ-IDENTITY-56, REQ-IDENTITY-57, REQ-MODULE-50, REQ-MODULE-51, REQ-MODULE-52 |
| decided.md "Q-134" | amended 2026-12-20 | in force in part; superseded in part by Q-180, Q-181, Q-201, Q-485 | REQ-IDENTITY-58, REQ-IDENTITY-59, REQ-IDENTITY-65, REQ-IDENTITY-117, REQ-IDENTITY-224, REQ-VAULT-139, REQ-VAULT-153, REQ-VAULT-265 |
| decided.md "Q-136" | amended 2026-12-20 | in force | REQ-OBSERVE-9, REQ-OBSERVE-134, REQ-OBSERVE-135, REQ-OBSERVE-136, REQ-OBSERVE-137, REQ-OBSERVE-138, REQ-STORAGE-86, REQ-STORAGE-87 |
| decided.md "Q-137" | amended 2026-12-20 | in force in part; superseded in part by Q-403 | REQ-BOOT-151, REQ-INSTALL-52, REQ-INSTALL-53, REQ-SIGN-49, REQ-SIGN-54, REQ-SIGN-56, REQ-SIGN-58, REQ-SIGN-66 |
| decided.md "Q-138" | amended 2026-12-20 | superseded by Q-403 | REQ-IMAGE-116, REQ-IMAGE-117, REQ-UPDATE-119 |
| decided.md "Q-139" | amended 2026-12-16 | in force in part; superseded in part by Q-484, Q-493 | REQ-INSTALL-30, REQ-INSTALL-31, REQ-INSTALL-32, REQ-INSTALL-45, REQ-INSTALL-46, REQ-NET-384, REQ-NET-385, REQ-NET-386 |
| decided.md "Q-140" | amended 2026-12-20 | superseded by Q-314 | REQ-BUILD-353, REQ-MODULE-81 |
| decided.md "Q-141" | amended 2026-12-16 | superseded by Q-362 | REQ-DATABASE-79, REQ-MODULE-53, REQ-MODULE-54, REQ-MODULE-55 |
| decided.md "Q-142" | amended by [0371](../decisions/0371-the-image-store.md) | superseded by Q-314 | REQ-CONTAINER-11, REQ-IMAGE-118, REQ-IMAGE-141 |
| decided.md "Q-143" | amended 2026-12-16 | superseded by Q-173 | REQ-CLI-71, REQ-CLI-72, REQ-CLI-73, REQ-CLI-74, REQ-CLI-75, REQ-PERM-145 |
| decided.md "Q-144" | amended 2026-12-20 | in force in part; superseded in part by Q-184, Q-249 | REQ-TEST-196, REQ-TEST-197, REQ-TEST-198, REQ-TEST-199, REQ-TEST-227, REQ-TEST-228 |
| decided.md "Q-527" | amended 2026-12-20 | in force | REQ-CLUSTER-51, REQ-CLUSTER-201, REQ-FIREWALL-37, REQ-FIREWALL-85, REQ-NET-387, REQ-NET-388, REQ-NET-389, REQ-NET-390, REQ-NET-391, REQ-NET-392, REQ-NET-393, REQ-NET-394, REQ-NET-562, REQ-NET-630, REQ-VAULT-150 |
| decided.md "Round 14" | amended 2026-12-23 | in force in part; superseded in part by Q-314, Q-326, Q-350, Q-362, Q-242, Q-243, Q-552 | REQ-BUS-93, REQ-CLI-26, REQ-CLI-42, REQ-CLI-76, REQ-CLI-77, REQ-CLI-78, REQ-CLI-79, REQ-CLI-80, REQ-CLI-85, REQ-CLI-87, REQ-CLI-88, REQ-CLI-98, REQ-CLI-99, REQ-CLI-281, REQ-CONFIG-173, REQ-CONFIG-187, REQ-CONFIG-254, REQ-CONFIG-255, REQ-CONFIG-313, REQ-CONFIG-314, REQ-CONFIG-315, REQ-CONFIG-325, REQ-CONTAINER-12, REQ-CONTAINER-13, REQ-CONTAINER-14, REQ-DATABASE-81, REQ-DEP-60, REQ-DEP-61, REQ-DEP-158, REQ-DEP-159, REQ-DEP-160, REQ-DEP-161, REQ-DEP-162, REQ-DEP-163, REQ-DEP-164, REQ-DEP-169, REQ-FIREWALL-15, REQ-FIREWALL-166, REQ-FIREWALL-167, REQ-IDENTITY-57, REQ-IDENTITY-60, REQ-IDENTITY-61, REQ-IDENTITY-62, REQ-IDENTITY-66, REQ-IDENTITY-67, REQ-IDENTITY-68, REQ-IDENTITY-69, REQ-IDENTITY-162, REQ-IMAGE-143, REQ-LOGIN-141, REQ-MODULE-52, REQ-MODULE-54, REQ-MODULE-55, REQ-MODULE-56, REQ-MODULE-57, REQ-MODULE-59, REQ-MODULE-60, REQ-MODULE-61, REQ-MODULE-62, REQ-MODULE-63, REQ-MODULE-64, REQ-MODULE-65, REQ-MODULE-82, REQ-MODULE-83, REQ-MODULE-84, REQ-MODULE-85, REQ-MODULE-91, REQ-MODULE-92, REQ-MODULE-96, REQ-MODULE-99, REQ-MODULE-101, REQ-NET-282, REQ-NET-383, REQ-NET-395, REQ-NET-396, REQ-NET-397, REQ-NET-398, REQ-NET-399, REQ-NET-400, REQ-NET-401, REQ-NET-402, REQ-NET-403, REQ-NET-437, REQ-NET-438, REQ-NET-439, REQ-NET-440, REQ-NET-442, REQ-NET-444, REQ-NET-446, REQ-NET-447, REQ-NET-449, REQ-NET-450, REQ-NET-451, REQ-NET-452, REQ-NET-453, REQ-NET-455, REQ-NET-456, REQ-NET-458, REQ-PERIPHERAL-67, REQ-PERM-12, REQ-PERM-13, REQ-PERM-54, REQ-PERM-56, REQ-PERM-145, REQ-TEST-147, REQ-TEST-200, REQ-TEST-201, REQ-TEST-202, REQ-TEST-203, REQ-TEST-204, REQ-TEST-205, REQ-TEST-206, REQ-TEST-207, REQ-TEST-208, REQ-TEST-209, REQ-TEST-210, REQ-TEST-211, REQ-TEST-212, REQ-TEST-213, REQ-TEST-214, REQ-TEST-215, REQ-TEST-230, REQ-TEST-231, REQ-TEST-232, REQ-TEST-233, REQ-TEST-234, REQ-TEST-236, REQ-TEST-237, REQ-TEST-238, REQ-TEST-239, REQ-TEST-240, REQ-TEST-241, REQ-TEST-242, REQ-TEST-243, REQ-TEST-245, REQ-TEST-248, REQ-TEST-249, REQ-TIME-40, REQ-TIME-129, REQ-VAULT-140, REQ-VAULT-143, REQ-VAULT-145, REQ-VAULT-152 |
| decided.md "The atomos Network Manager" | - | in force | REQ-BUS-89, REQ-BUS-90, REQ-NET-99, REQ-NET-103, REQ-NET-196, REQ-NET-205, REQ-NET-219, REQ-NET-314, REQ-NET-319, REQ-NET-404, REQ-NET-405, REQ-NET-406, REQ-NET-407, REQ-NET-408, REQ-NET-656, REQ-NET-658, REQ-NET-659, REQ-NET-660, REQ-NET-662, REQ-NET-663, REQ-NET-665, REQ-NET-685, REQ-NET-710 |
| decided.md "Round 15" | amended 2026-12-23 | in force in part; superseded in part by Q-454, Q-471, Q-472, Q-404, Q-400, Q-277, Q-507, [0054](../decisions/0054-zfs-the-one-filesystem.md), [0300](../decisions/0300-the-exit-from-debian.md) | R1.1, REQ-BACKUP-40, REQ-BACKUP-41, REQ-BACKUP-42, REQ-BACKUP-43, REQ-BACKUP-44, REQ-BUILD-36, REQ-BUILD-38, REQ-BUILD-39, REQ-BUILD-137, REQ-BUILD-305, REQ-BUILD-317, REQ-BUILD-318, REQ-BUILD-319, REQ-BUILD-320, REQ-BUILD-408, REQ-CLI-78, REQ-CLI-82, REQ-CLI-89, REQ-CLI-90, REQ-CLI-231, REQ-CLI-281, REQ-CONFIG-83, REQ-CONFIG-107, REQ-CONFIG-148, REQ-CONFIG-173, REQ-CONFIG-256, REQ-CONFIG-257, REQ-CONFIG-258, REQ-CONFIG-259, REQ-CONFIG-260, REQ-CONFIG-261, REQ-CONFIG-262, REQ-CONFIG-263, REQ-CONFIG-264, REQ-CONFIG-265, REQ-CONFIG-266, REQ-CONFIG-267, REQ-CONFIG-268, REQ-CONFIG-269, REQ-CONFIG-270, REQ-CONFIG-271, REQ-CONFIG-272, REQ-CONFIG-273, REQ-CONFIG-274, REQ-CONFIG-324, REQ-CONFIG-325, REQ-CONFIG-335, REQ-CONFIG-336, REQ-CONFIG-337, REQ-CONFIG-382, REQ-CONTAINER-19, REQ-CONTAINER-20, REQ-CONTAINER-21, REQ-CONTAINER-23, REQ-CRYPTO-121, REQ-DATABASE-86, REQ-DATABASE-87, REQ-DATABASE-88, REQ-DATABASE-89, REQ-DATABASE-90, REQ-DATABASE-91, REQ-DATABASE-92, REQ-DEP-162, REQ-FLEET-42, REQ-FLEET-43, REQ-FLEET-44, REQ-FLEET-45, REQ-FLEET-46, REQ-IDENTITY-75, REQ-IMAGE-111, REQ-IMAGE-119, REQ-IMAGE-120, REQ-IMAGE-121, REQ-IMAGE-133, REQ-IMAGE-163, REQ-IMAGE-202, REQ-IMAGE-216, REQ-IMAGE-256, REQ-MIGRATIONS-62, REQ-MODULE-99, REQ-NET-468, REQ-NET-469, REQ-OBSERVE-139, REQ-OBSERVE-140, REQ-OBSERVE-141, REQ-OBSERVE-142, REQ-OBSERVE-143, REQ-OBSERVE-146, REQ-SEC-116, REQ-SEC-117, REQ-SEC-118, REQ-STORAGE-177, REQ-TEST-91, REQ-TEST-261, REQ-TEST-263, REQ-TIME-66, REQ-TIME-130, REQ-VAULT-231, REQ-VAULT-233 |
| decided.md "Volumes that do not replicate themselves" | amended 2026-12-30 | in force | REQ-BACKUP-45, REQ-CLUSTER-52, REQ-CLUSTER-53, REQ-CLUSTER-131, REQ-CLUSTER-249, REQ-STORAGE-88, REQ-STORAGE-89 |
| decided.md "Logging" | - | in force | REQ-IDENTITY-63, REQ-IDENTITY-64, REQ-OBSERVE-50, REQ-OBSERVE-56, REQ-OBSERVE-144, REQ-OBSERVE-155, REQ-OBSERVE-156 |
| decided.md "The exit from Debian" | - | in force | REQ-BUILD-38, REQ-BUILD-320, REQ-BUILD-321, REQ-BUILD-322, REQ-BUILD-406, REQ-BUILD-590, REQ-BUILD-596, REQ-DEP-60, REQ-DEP-61, REQ-DEP-169, REQ-IMAGE-122, REQ-IMAGE-123, REQ-IMAGE-124, REQ-IMAGE-125, REQ-IMAGE-126, REQ-IMAGE-256, REQ-SIGN-176, REQ-SIGN-177, REQ-SIGN-187, REQ-STORAGE-80 |
| decided.md "The owner's decisions by their ids" | - | in force | REQ-BUILD-718 |
| decided.md "High availability in the application" | amended 2026-12-30 | in force | none: no requirement of the CLUSTER, STORAGE or VM pages names it yet |
| decided.md "From the register: decided, not yet in a record" | - | in force | none: each row's requirements are written with the record that takes it |

## Roadmap rows

| Source | Newest amendment | Status | Yields |
| --- | --- | --- | --- |
| M0.1 | - | in force | none: the branch and worktree workflow, process alone |
| M0.2 | - | in force | REQ-CI-459, REQ-CI-460, REQ-CI-463, REQ-CI-464, REQ-CI-465, REQ-CI-592 |
| M0.3 | 2026-12-12 | in force in part; superseded in part by Q-375 | REQ-BUILD-81, REQ-BUILD-412 |
| M0.4 | - | in force | REQ-CI-490, REQ-CI-573, REQ-CI-574, REQ-TEST-283 |
| M0.5 | 2026-12-22 | in force | REQ-CI-336 |
| M0.6 | - | in force | none: a speed-up of the slowest acceptance tests that keeps every check |
| M0.7 | - | in force | REQ-CI-415, REQ-CI-417, REQ-CI-422 |
| M0.8 | - | in force | REQ-CI-415, REQ-CI-422 |
| M0.9 | 2026-12-22 | superseded by M0.28 | REQ-CI-444 |
| M0.10 | amended 2026-12-23 | in force | REQ-CI-440 |
| M0.11 | 2026-12-22 | superseded by M2.14 | REQ-RELEASE-49 |
| M0.12 | - | in force | REQ-BUILD-413 |
| M0.13 | 2026-12-20 | in force | REQ-CLUSTER-85, REQ-TEST-284, REQ-TEST-285 |
| M0.14 | - | in force | none: a review practice per block |
| M0.15 | - | in force | none: a status page for planning |
| M0.16 | - | in force | REQ-CI-503 |
| M0.17 | - | in force | REQ-CI-428, REQ-CI-478, REQ-TEST-286, REQ-TEST-287 |
| M0.18 | - | in force | none: every area it names records why it yields none there |
| M0.19 | - | in force | REQ-BUILD-383 |
| M0.20 | 2026-12-22 | in force | REQ-CI-330, REQ-CI-520 |
| M0.21 | 2026-12-21 | in force | REQ-TEST-288, REQ-TEST-289 |
| M0.22 | - | in force | REQ-CI-426, REQ-TEST-290 |
| M0.23 | - | in force | REQ-TEST-265, REQ-TEST-266, REQ-TEST-291, REQ-VAULT-249 |
| M0.24 | - | in force | none: an overview page for the owner's acceptance |
| M0.25 | - | in force | REQ-TEST-292, REQ-TEST-293 |
| M0.26 | 2026-12-22 | in force | REQ-CI-415 |
| M0.27 | - | in force | REQ-CI-31, REQ-CI-485, REQ-CI-486 |
| M0.28 | 2026-12-28 | in force | REQ-CI-429, REQ-CI-439, REQ-CI-521, REQ-CI-681, REQ-CI-682, REQ-CI-6119 |
| M0.29 | - | in force | none: an overview page of the tests for the owner |
| M0.30 | 2026-12-22 | in force | REQ-TEST-167, REQ-TEST-267, REQ-TEST-268, REQ-TEST-269 |
| M0.31 | 2026-12-22 | in force | REQ-BACKUP-78, REQ-BOOT-159, REQ-STORAGE-124, REQ-TEST-270, REQ-UPDATE-180, REQ-VAULT-57 |
| M0.32 | - | in force | REQ-BACKUP-78, REQ-BACKUP-79, REQ-INSTALL-73, REQ-TEST-271, REQ-UPDATE-181, REQ-VAULT-57 |
| M0.33 | 2026-12-20 | in force | REQ-TEST-294, REQ-UPDATE-182 |
| M0.34 | 2026-12-22 | in force | REQ-BUILD-414, REQ-SCAN-68, REQ-TEST-272 |
| M0.35 | 2026-12-13 | in force | REQ-API-4, REQ-API-5, REQ-CI-713, REQ-CI-714, REQ-CI-715, REQ-DOCS-57, REQ-FLEET-56, REQ-FLEET-57, REQ-FLEET-58, REQ-FLEET-59, REQ-TEST-157 |
| M0.36 | - | in force | REQ-CLI-110, REQ-TEST-295 |
| M0.37 | 2026-12-20 | in force | REQ-FLEET-121, REQ-TEST-296 |
| M0.38 | 2026-12-20 | superseded by [0200](../decisions/0200-the-ci-in-rust.md) | none: every area it names records why it yields none there |
| M0.39 | - | in force | none: every area it names records why it yields none there |
| M0.40 | - | in force | REQ-CI-339 |
| M0.41 | 2026-12-22 | in force | REQ-CI-9, REQ-CI-10, REQ-CI-11, REQ-CI-430, REQ-CI-431 |
| M0.42 | - | in force | REQ-CLI-37, REQ-TEST-23 |
| M0.43 | 2026-12-22 | in force | REQ-BUILD-415, REQ-BUILD-416, REQ-TEST-24 |
| M0.44 | - | in force | REQ-CI-802, REQ-CI-803, REQ-CI-804, REQ-TEST-25 |
| M0.45 | - | in force | REQ-TEST-21 |
| M0.46 | 2026-12-13 | in force | REQ-TEST-22 |
| M0.47 | 2026-12-23 | in force | REQ-SIGN-73, REQ-TEST-26, REQ-TEST-27, REQ-TEST-28, REQ-TEST-29, REQ-TEST-297, REQ-TEST-298, REQ-TEST-299 |
| M0.48 | 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-417, REQ-CLI-24, REQ-CLI-25, REQ-CLI-121 |
| M0.49 | 2026-12-23 | in force | REQ-API-6, REQ-API-7, REQ-BUS-97, REQ-BUS-102, REQ-CONFIG-405, REQ-CONFIG-406, REQ-FLEET-73, REQ-FLEET-74, REQ-SIGN-142 |
| M0.50 | 2026-12-22 | in force | REQ-TEST-298, REQ-TEST-300, REQ-TEST-301, REQ-TEST-302 |
| M0.51 | 2026-12-18 | in force | REQ-TEST-303, REQ-TEST-304, REQ-TEST-305 |
| M0.52 | - | in force | REQ-CI-423 |
| M0.53 | - | in force | REQ-CRYPTO-140, REQ-CRYPTO-141, REQ-CRYPTO-142, REQ-CRYPTO-143, REQ-CRYPTO-144, REQ-TEST-306 |
| M0.54 | 2026-12-20 | in force | none: every area it names records why it yields none there |
| M0.55 | - | in force | REQ-TEST-307 |
| M0.56 | 2026-12-20 | in force | REQ-CLI-122, REQ-TEST-308 |
| M0.57 | - | in force | REQ-TEST-309, REQ-TEST-310 |
| M0.58 | - | in force | REQ-CI-493, REQ-CI-775, REQ-RELEASE-50, REQ-TEST-311, REQ-TEST-312, REQ-TEST-313, REQ-TEST-314 |
| M0.59 | - | in force | REQ-TEST-315, REQ-TEST-316 |
| M0.60 | - | in force | REQ-TEST-317, REQ-TEST-318, REQ-TEST-319 |
| M0.61 | 2026-12-23 | in force | REQ-TEST-320, REQ-UPDATE-77 |
| M0.62 | - | in force | REQ-FLEET-122, REQ-FLEET-123, REQ-FLEET-124, REQ-FLEET-125, REQ-FLEET-126 |
| M0.63 | - | in force | REQ-FIREWALL-169, REQ-TEST-321 |
| M0.64 | - | in force | REQ-TEST-179, REQ-TEST-322, REQ-VAULT-146 |
| M0.66 | 2026-12-22 | in force | REQ-CI-506, REQ-DATABASE-53, REQ-DATABASE-65, REQ-DATABASE-66, REQ-DATABASE-67, REQ-DATABASE-68, REQ-DATABASE-69, REQ-DATABASE-116 |
| M0.67 | 2026-12-22 | in force | REQ-DATABASE-2, REQ-DATABASE-55, REQ-DATABASE-56, REQ-DATABASE-58, REQ-DATABASE-59, REQ-DATABASE-61, REQ-DATABASE-62, REQ-DATABASE-64, REQ-DATABASE-75, REQ-DATABASE-96 |
| M0.68 | 2026-12-22 | in force | REQ-DATABASE-133 |
| M0.69 | - | in force | REQ-DATABASE-65, REQ-DATABASE-117 |
| M0.70 | - | in force | REQ-DATABASE-66, REQ-DATABASE-67, REQ-DATABASE-68, REQ-DATABASE-69, REQ-DATABASE-78, REQ-DATABASE-118 |
| M0.71 | - | in force | REQ-DATABASE-119 |
| M0.72 | - | in force | REQ-TEST-323 |
| M0.73 | 2026-12-20 | in force | REQ-TEST-325, REQ-TEST-326, REQ-TEST-327 |
| M0.74 | - | in force | REQ-TEST-328, REQ-TEST-494 |
| M0.75 | - | in force | REQ-TEST-329 |
| M0.76 | 2026-12-23 | in force | REQ-TEST-279, REQ-TEST-280 |
| M0.77 | 2026-12-23 | in force in part; superseded in part by Q-647 | REQ-BOOT-165, REQ-BUILD-314, REQ-BUILD-315, REQ-BUILD-406, REQ-BUILD-407, REQ-CLI-68, REQ-DOCS-55, REQ-IMAGE-181, REQ-IMAGE-182, REQ-IMAGE-183, REQ-IMAGE-184, REQ-INSTALL-69, REQ-INSTALL-70, REQ-INSTALL-72, REQ-TEST-177, REQ-TEST-178 |
| M0.78 | 2026-12-23 | in force | REQ-CLUSTER-84, REQ-MODULE-205, REQ-NET-628, REQ-OBSERVE-18, REQ-TEST-91, REQ-TEST-208, REQ-TEST-264, REQ-TEST-330 |
| M0.79 | - | in force | REQ-CI-343, REQ-CI-349 |
| M0.80 | - | in force | REQ-CI-330, REQ-CI-351, REQ-CI-353, REQ-CI-355, REQ-CI-356, REQ-CI-359, REQ-CI-370, REQ-CI-377, REQ-CI-517, REQ-CI-577 |
| M0.81 | - | in force | REQ-CI-341, REQ-CI-353, REQ-CI-354, REQ-CI-379, REQ-CI-381, REQ-CI-382, REQ-CI-383 |
| M0.82 | 2026-12-22 | in force | REQ-CI-22, REQ-CI-346, REQ-CI-385 |
| M0.83 | - | in force | REQ-CI-22, REQ-CI-379, REQ-DEP-1, REQ-DEP-187, REQ-DEP-188 |
| M0.84 | amended 2026-12-23 | in force | REQ-CI-42 |
| M0.85 | - | in force | REQ-CI-349, REQ-CI-527 |
| M0.86 | 2026-12-22 | in force | REQ-CI-58, REQ-CI-60, REQ-CI-62, REQ-CI-63, REQ-CI-65, REQ-CI-572, REQ-DEP-187, REQ-DEP-189, REQ-DEP-190 |
| M0.87 | 2026-12-30 | in force | REQ-CI-346, REQ-CI-399, REQ-CI-402, REQ-CI-485, REQ-CI-488, REQ-CI-610, REQ-CI-611, REQ-CI-612, REQ-CI-613, REQ-CI-614, REQ-CI-638, REQ-CI-746, REQ-CI-6154, REQ-CI-6155, REQ-CI-6156, REQ-CI-6157, REQ-CI-6158, REQ-CI-6159, REQ-CI-6160, REQ-CI-6161 |
| M0.88 | 2026-12-24 | in force | REQ-CI-652 |
| M0.89 | 2026-12-24 | in force | REQ-CI-346, REQ-CI-653 |
| M0.90 | - | in force | REQ-CLI-123 |
| M0.91 | - | in force in part; superseded in part by M0.156 | REQ-CRYPTO-145, REQ-CRYPTO-149 |
| M0.92 | - | in force | REQ-INSTALL-74 |
| M0.93 | - | in force | REQ-TEST-331 |
| M0.94 | 2026-12-20 | superseded by [0156](../decisions/0156-simplification-audit-first-measured-cuts.md) | REQ-BOOT-23, REQ-BOOT-24 |
| M0.103 | 2026-12-22 | in force | REQ-CI-362, REQ-CI-745, REQ-TEST-333, REQ-TEST-334, REQ-TEST-493 |
| M0.102 | - | in force | none: fixes of single tests' clocks and waits, the products' musts it touches (atomos-wake's leaving by `shutdown(2)`) are PERM's, see Findings |
| M0.101 | - | in force | REQ-CI-419, REQ-CI-421, REQ-CI-620, REQ-CI-621 |
| M0.111 | - | in force | REQ-CI-504, REQ-DOCS-58 |
| M0.112 | - | in force | REQ-OBSERVE-87, REQ-OBSERVE-89, REQ-TEST-338 |
| M0.100 | - | in force | REQ-CI-446, REQ-CI-447, REQ-CI-448, REQ-CI-655, REQ-TEST-332, REQ-TEST-337 |
| M0.105 | - | in force | none: a test's defect |
| M0.106 | 2026-12-23 | in force | REQ-TEST-336 |
| M0.107 | 2026-12-23 | superseded by [0300](../decisions/0300-the-exit-from-debian.md) | none: an investigation of one round's failure, moot since the package path went |
| M0.108 | - | in force | none: two oracles' waits mended, no requirement of the product or the test kit |
| M0.109 | - | in force | REQ-SEC-139, REQ-SEC-140 |
| M0.110 | - | in force | REQ-TEST-15, REQ-TEST-16, REQ-TEST-17, REQ-TEST-332, REQ-TEST-337 |
| M0.113 | - | in force | REQ-CI-451 |
| M0.114 | - | in force | none: a test's defect |
| M0.104 | 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-FIREWALL-164, REQ-NET-46, REQ-TEST-335 |
| M0.115 | - | in force | R15.4, REQ-SEC-140, REQ-TEST-313, REQ-TEST-339, REQ-TEST-340, REQ-TEST-341 |
| M0.116 | - | in force | REQ-TEST-342 |
| M0.123 | - | in force | REQ-CI-5, REQ-CI-686, REQ-CI-687, REQ-CI-688, REQ-CI-689, REQ-CI-690, REQ-DEP-191 |
| M0.125 | - | in force | REQ-CI-387, REQ-CI-388, REQ-PERM-157 |
| M0.126 | - | in force | REQ-CI-716, REQ-CI-717, REQ-CI-718, REQ-CI-748 |
| M0.144 | - | in force | REQ-CLI-124, REQ-TEST-348 |
| M0.124 | amended 2026-12-23 | in force | REQ-CI-418, REQ-CI-420, REQ-CI-482, REQ-CI-600, REQ-SEC-1 |
| M0.143 | - | in force | none: a temporary grant read back, held by no rule of mine |
| M0.117 | 2026-12-23 | in force | REQ-TEST-343, REQ-TEST-344, REQ-TEST-345, REQ-TEST-369 |
| M0.118 | - | in force | REQ-TEST-345 |
| M0.120 | - | in force | REQ-TEST-346 |
| M0.121 | - | in force | REQ-MODULE-125 |
| M0.122 | - | in force | REQ-MODULE-126 |
| M0.153 | - | in force | REQ-TEST-324, REQ-TEST-353, REQ-TEST-354, REQ-TEST-355 |
| M0.156 | - | in force | REQ-CRYPTO-41, REQ-CRYPTO-146, REQ-CRYPTO-147, REQ-CRYPTO-148, REQ-CRYPTO-149, REQ-VAULT-41, REQ-VAULT-47, REQ-VAULT-50 |
| M0.160 | - | in force | REQ-DOCS-59 |
| M0.157 | - | in force | REQ-CI-433 |
| M0.161 | - | in force | REQ-CI-719, REQ-CI-720, REQ-CI-721, REQ-CI-722 |
| M0.175 | - | in force | none: a test's defect |
| M0.176 | - | in force | none: a test's finding on one bell |
| M0.177 | - | in force | none: a test's race |
| M0.178 | - | in force | REQ-LOGIN-79, REQ-LOGIN-80 |
| M0.119 | - | in force | REQ-CI-505, REQ-CI-506, REQ-CI-507, REQ-CI-509, REQ-CI-510, REQ-CI-511, REQ-CI-512, REQ-CI-513, REQ-CI-514, REQ-CI-516, REQ-CI-517 |
| M0.159 | - | in force | REQ-CI-13, REQ-CI-368, REQ-CI-397, REQ-CI-398 |
| M0.179 | - | in force | none: a monthly review of measured bounds |
| M0.154 | 2026-12-23 | in force | REQ-NET-530, REQ-NET-531, REQ-NET-532, REQ-NET-533, REQ-NET-534 |
| M0.158 | - | in force | REQ-NET-252, REQ-NET-535, REQ-SCAN-69 |
| M0.180 | - | in force | REQ-CI-707, REQ-TEST-360 |
| M0.191 | - | in force | none: reference pictures' timing in tests |
| M0.291 | - | in force | REQ-CI-609 |
| M0.292 | - | in force | REQ-CI-615, REQ-CI-616, REQ-CI-617, REQ-CI-618, REQ-CI-638 |
| M0.128 | 2026-12-22 | in force | none: the framework of the test strategy, whose musts are CONTRIBUTING §7a's and the CI's rows |
| M0.129 | amended 2026-12-25 | in force | REQ-CI-69, REQ-CI-70, REQ-CI-71, REQ-CI-679, REQ-CI-680 |
| M0.130 | - | in force | REQ-TEST-78, REQ-TEST-85, REQ-TEST-88, REQ-TEST-347 |
| M0.131 | amended 2026-12-25 | in force | REQ-CI-461, REQ-CI-473, REQ-CI-474, REQ-CI-475, REQ-CI-476, REQ-CI-477 |
| M0.132 | - | in force | REQ-CI-425 |
| M0.133 | amended 2026-12-23 | in force | REQ-CI-441, REQ-CI-681 |
| M0.134 | amended 2026-12-24 | in force | REQ-CI-454, REQ-CI-455, REQ-CI-456, REQ-CI-457, REQ-CI-458, REQ-CI-606, REQ-CI-673, REQ-CI-674 |
| M0.135 | amended 2026-12-23 | in force | REQ-CI-436, REQ-CI-789, REQ-CI-790, REQ-CI-791, REQ-CI-792 |
| M0.136 | - | in force | REQ-STORAGE-125, REQ-TEST-90, REQ-UPDATE-180, REQ-VAULT-57 |
| M0.137 | amended 2026-12-28 | in force | REQ-CI-628, REQ-CI-6149, REQ-TEST-93 |
| M0.138 | 2026-12-23 | in force | REQ-TEST-92, REQ-TEST-208 |
| M0.139 | amended 2026-12-28 | in force | REQ-CLUSTER-86, REQ-NET-529, REQ-SIMULATION-1, REQ-SIMULATION-2, REQ-SIMULATION-3, REQ-SIMULATION-4, REQ-SIMULATION-5, REQ-SIMULATION-6, REQ-SIMULATION-7, REQ-SIMULATION-8, REQ-STORAGE-126, REQ-TEST-94, REQ-UPDATE-248, REQ-UPDATE-249 |
| M0.140 | amended 2026-12-28 | in force | REQ-CI-437, REQ-TEST-883, REQ-TEST-884 |
| M0.141 | - | in force | none: pseudo-localisation, the other half's R9 and R11 |
| M0.142 | - | in force | R16.3, R22.7, R22.9 |
| M0.155 | 2026-12-23 | in force | REQ-CI-468, REQ-TEST-86, REQ-TEST-363 |
| M0.145 | - | in force | REQ-MODULE-127 |
| M0.146 | amended 2026-12-26 | in force | REQ-TEST-349, REQ-TEST-350, REQ-TEST-852, REQ-TEST-853 |
| M0.147 | - | in force | REQ-CI-501 |
| M0.150 | - | in force | REQ-CI-373, REQ-CI-575, REQ-CI-678, REQ-TEST-351 |
| M0.151 | - | in force | REQ-DATABASE-120 |
| M0.152 | 2026-12-23 | in force | REQ-TEST-352 |
| M0.181 | - | in force | REQ-CI-20, REQ-CI-502 |
| M0.182 | - | in force | REQ-CI-8 |
| M0.189 | - | in force | none: the Text Editor's own defect |
| M0.193 | - | in force | none: a row of the atomos Desktop, whose requirements are its rulebook's rules, no rule states this row's yet (M0.415) |
| M0.250 | - | in force | REQ-CI-763, REQ-CI-764, REQ-CI-765, REQ-CI-787 |
| M0.408 | - | in force | REQ-CI-785 |
| M0.411 | - | in force | REQ-CI-778, REQ-CI-779, REQ-CI-780, REQ-CI-781 |
| M0.435 | - | in force | REQ-CI-799, REQ-CI-800, REQ-CI-801 |
| M0.459 | - | in force | REQ-PERM-289 |
| M0.465 | - | in force | REQ-CI-612 |
| M0.491 | - | in force | REQ-TEST-876 |
| M0.498 | - | in force | REQ-CI-6096 |
| M0.510 | - | in force | REQ-CI-509, REQ-CI-6098 |
| M0.555 | - | in force | REQ-CI-6123, REQ-CI-6124, REQ-CI-6125 |
| M0.557 | - | in force | REQ-CI-6126, REQ-CI-6127, REQ-CI-6128, REQ-CI-6129, REQ-CI-6130 |
| M0.542 | - | in force | REQ-CI-6115 |
| M0.548 | - | in force | REQ-CI-509 |
| M0.552 | - | in force | REQ-CI-509 |
| M0.577 | - | in force | REQ-CI-6144 |
| M0.578 | - | in force | REQ-FORMAT-278 |
| M0.562 | - | in force | REQ-CI-6136, REQ-CI-6137 |
| M0.596 | - | in force | REQ-CI-381 |
| M0.547 | - | in force | REQ-TEST-897 |
| M0.553 | - | in force | REQ-DOCS-273, REQ-OBSERVE-88, REQ-OBSERVE-380 |
| M0.604 | - | in force | REQ-SEC-256 |
| M0.628 | - | in force | REQ-DOCS-129, REQ-DOCS-274, REQ-DOCS-275, REQ-RELEASE-118 |
| M0.630 | - | in force | REQ-CI-6186, REQ-CI-6192 |
| M0.635 | - | in force | REQ-CI-6189, REQ-TIME-263 |
| M0.637 | - | in force | REQ-CI-6193, REQ-SIMULATION-9 |
| M0.649 | - | in force | REQ-BOOT-244, REQ-TEST-894 |
| M0.661 | - | in force | REQ-LOGIN-177 |
| M0.674 | - | in force | REQ-CI-6201, REQ-CI-6204, REQ-TEST-366 |
| M0.519 | - | in force | REQ-CI-606, REQ-CI-653 |
| M0.678 | - | in force | REQ-CI-6205 |
| M0.691 | - | in force | REQ-CI-6210, REQ-CI-6211 |
| M0.704 | - | in force | REQ-CI-6222 |
| M0.706 | - | in force | REQ-CI-6222 |
| M0.707 | - | in force | REQ-CI-6227 |
| M0.708 | - | in force | REQ-CI-6222 |
| M0.756 | - | in force | REQ-CI-6235, REQ-CI-6236, REQ-CI-6240 |
| M0.763 | - | in force | REQ-TEST-904, REQ-TESTIMAGE-17 |
| M0.792 | - | in force | REQ-CI-6247, REQ-CI-6248 |
| M1.1 | - | in force | none: recording decisions and questions, bookkeeping |
| M1.2 | - | in force | none: bookkeeping of decided.md |
| M1.3 | 2026-12-22 | in force | none: writing rules into CONTRIBUTING, bookkeeping |
| M1.4 | - | in force | none: marking superseded documents, bookkeeping |
| M1.5 | 2026-12-20 | superseded by Q-339 | none: an architecture review |
| M1.6 | - | in force | REQ-CONTAINER-42, REQ-MODULE-105 |
| M1.7 | amended 2026-12-16 | in force | REQ-IDENTITY-62, REQ-TEST-207, REQ-TEST-307, REQ-TEST-547, REQ-TEST-548, REQ-TEST-549, REQ-TESTIMAGE-4 |
| M1.8 | amended 2026-12-23 | in force in part; superseded in part by [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md) | REQ-CLUSTER-146, REQ-CONFIG-84, REQ-CONFIG-386, REQ-CONFIG-515, REQ-DATABASE-94, REQ-FIREWALL-48, REQ-MODULE-122, REQ-MODULE-154, REQ-NET-83, REQ-NET-614, REQ-NET-650 |
| M1.9 | 2026-12-20 | in force | none: recording decisions, bookkeeping |
| M1.10 | 2026-12-20 | in force | none: recording decisions, bookkeeping |
| M1.11 | 2026-12-20 | in force | none: re-planning the roadmap |
| M1.12 | - | in force | REQ-CI-768 |
| M1.16 | - | in force | none: bookkeeping of decided.md, its last entry written by the coordination's register |
| M2.1 | - | in force | REQ-BUILD-210, REQ-RELEASE-8, REQ-RELEASE-66 |
| M2.2 | amended 2026-12-23 | in force | REQ-BUILD-98, REQ-BUILD-135, REQ-BUILD-140, REQ-BUILD-141, REQ-BUILD-142, REQ-BUILD-143, REQ-BUILD-199, REQ-BUILD-615, REQ-BUILD-616, REQ-BUILD-617, REQ-BUILD-677, REQ-BUILD-678, REQ-RELEASE-6, REQ-SIGN-34 |
| M2.3 | amended 2026-12-13 | superseded by [0069](../decisions/0069-a-debian-package-for-debian-13.md) | REQ-RELEASE-5 |
| M2.4 | amended 2026-12-28 | in force | REQ-RELEASE-9, REQ-RELEASE-10, REQ-RELEASE-13, REQ-RELEASE-67, REQ-RELEASE-68 |
| M2.5 | amended 2026-12-20 | in force | REQ-RELEASE-69, REQ-RELEASE-70 |
| M2.6 | amended 2026-12-20 | in force | REQ-DEP-72, REQ-FORMAT-213, REQ-RELEASE-71 |
| M2.7 | 2026-12-25 | in force | REQ-BUILD-59, REQ-BUILD-388, REQ-BUILD-618, REQ-BUILD-619, REQ-BUILD-620, REQ-BUILD-621, REQ-BUILD-622, REQ-BUILD-717 |
| M2.8 | amended 2026-12-22 | in force | REQ-BUILD-54, REQ-BUILD-199, REQ-BUILD-387, REQ-BUILD-388, REQ-BUILD-389, REQ-BUILD-390, REQ-BUILD-391, REQ-BUILD-623, REQ-BUILD-624, REQ-CI-684, REQ-PERM-31, REQ-PERM-34, REQ-RELEASE-25 |
| M2.9 | amended 2026-12-22 | in force | REQ-RELEASE-9, REQ-RELEASE-14, REQ-RELEASE-72, REQ-SIGN-131 |
| M2.10 | amended 2026-12-23 | in force | REQ-BUILD-199, REQ-BUILD-625, REQ-RELEASE-16, REQ-RELEASE-18, REQ-RELEASE-31 |
| M2.11 | amended 2026-12-20 | in force in part; superseded in part by M2.15 | REQ-CI-683, REQ-CLI-45, REQ-CLI-46, REQ-CLI-184, REQ-RELEASE-7, REQ-RELEASE-73, REQ-RELEASE-74, REQ-RELEASE-75, REQ-RELEASE-76 |
| M2.12 | amended 2026-12-23 | in force | REQ-DOCS-147, REQ-DOCS-211, REQ-RELEASE-21, REQ-RELEASE-27, REQ-RELEASE-28, REQ-RELEASE-37, REQ-RELEASE-41, REQ-RELEASE-77, REQ-RELEASE-78, REQ-RELEASE-79, REQ-SIGN-95, REQ-SIGN-126, REQ-SIGN-128, REQ-SIGN-129, REQ-SIGN-132, REQ-SIGN-135, REQ-SIGN-176, REQ-SIGN-177 |
| M2.13 | - | in force | REQ-SIGN-133 |
| M2.14 | amended 2026-12-25 | in force | REQ-CI-784, REQ-RELEASE-16, REQ-RELEASE-17, REQ-RELEASE-20, REQ-RELEASE-21, REQ-RELEASE-22, REQ-RELEASE-23, REQ-RELEASE-24, REQ-RELEASE-26, REQ-RELEASE-27, REQ-RELEASE-28, REQ-RELEASE-29, REQ-RELEASE-30, REQ-RELEASE-48, REQ-RELEASE-70, REQ-RELEASE-79, REQ-RELEASE-80, REQ-RELEASE-81, REQ-RELEASE-82, REQ-SIGN-128, REQ-SIGN-129, REQ-SIGN-160, REQ-SIGN-162 |
| M2.15 | amended 2026-12-28 | in force | REQ-BUILD-195, REQ-BUILD-200, REQ-BUILD-201, REQ-BUILD-202, REQ-BUILD-203, REQ-BUILD-204, REQ-CI-683, REQ-CLI-45, REQ-CLI-184, REQ-RELEASE-83, REQ-RELEASE-84, REQ-RELEASE-85 |
| M2.20 | amended 2026-12-23 | in force | REQ-SIGN-137 |
| M2.21 | amended 2026-12-22 | in force | REQ-RELEASE-37, REQ-RELEASE-38, REQ-RELEASE-86 |
| M2.23 | - | in force | REQ-RELEASE-87 |
| M2.31 | 2026-12-25 | in force | REQ-IMAGE-3, REQ-IMAGE-340 |
| M2.34 | - | in force | REQ-BUILD-733 |
| M2.37 | - | in force | REQ-CI-6190, REQ-CI-6191, REQ-CI-6192 |
| M2.41 | - | in force | REQ-REPLICATION-23, REQ-SIGN-232 |
| M3.1 | amended 2026-12-22 | in force | REQ-CONFIG-32, REQ-CONFIG-144, REQ-CONFIG-215, REQ-CONFIG-216, REQ-CONFIG-240, REQ-CONFIG-241, REQ-CONFIG-242, REQ-CONFIG-243, REQ-CONFIG-244, REQ-CONFIG-245, REQ-CONFIG-246, REQ-CONFIG-247, REQ-CONFIG-248, REQ-CONFIG-249, REQ-CONFIG-250, REQ-CONFIG-338, REQ-DOCS-45 |
| M3.2 | amended 2026-12-17 | superseded by Q-518 | REQ-CONFIG-516, REQ-CONFIG-563, REQ-DOCS-44 |
| M3.3 | amended 2026-12-17 | superseded by Q-518 | REQ-CLI-106, REQ-CLI-108, REQ-CLI-185, REQ-CLI-210, REQ-CONFIG-517 |
| M3.4 | amended 2026-12-13 | in force | REQ-CLI-60 |
| M3.5 | amended 2026-12-22 | in force | REQ-CLI-186, REQ-IDENTITY-285, REQ-IDENTITY-286, REQ-VAULT-244, REQ-VAULT-245 |
| M3.6 | - | in force in part; superseded in part by [0154](../decisions/0154-one-taxonomy-of-findings.md) | REQ-CLI-100, REQ-CONFIG-518, REQ-CONFIG-630 |
| M3.7 | amended 2026-12-22 | superseded by M3.27 | REQ-CONFIG-223, REQ-CONFIG-519 |
| M3.8 | amended 2026-12-14 | in force | REQ-CONFIG-173, REQ-CONFIG-351, REQ-CONFIG-520, REQ-CONFIG-521, REQ-CONFIG-522, REQ-DOCS-236, REQ-DOCS-267 |
| M3.9 | - | in force | REQ-CONFIG-268, REQ-CONFIG-523, REQ-CONFIG-524, REQ-CONFIG-525, REQ-VAULT-231, REQ-VAULT-233 |
| M3.10 | amended 2026-12-12 | in force | REQ-CONFIG-368, REQ-CONFIG-526, REQ-FLEET-72 |
| M3.11 | - | in force | REQ-CONFIG-343 |
| M3.12 | amended 2026-12-23 | superseded by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-363, REQ-BUILD-364 |
| M3.13 | amended 2026-12-13 | superseded by Q-400 | REQ-BUILD-368, REQ-BUILD-369 |
| M3.14 | 2026-12-26 | in force | REQ-BUILD-626, REQ-BUILD-627, REQ-BUILD-628, REQ-BUILD-629, REQ-BUILD-630, REQ-BUILD-647, REQ-CONFIG-527, REQ-IMAGE-55, REQ-IMAGE-60, REQ-IMAGE-161, REQ-UPDATE-227, REQ-UPDATE-228 |
| M3.15 | - | in force | REQ-MODULE-94, REQ-MODULE-95, REQ-MODULE-205, REQ-SEC-213, REQ-TEST-263 |
| M3.16 | - | in force | REQ-TEST-550, REQ-TEST-551 |
| M3.17 | amended 2026-12-12 | superseded by Q-345 | REQ-IDENTITY-287, REQ-VAULT-139, REQ-VAULT-149 |
| M3.18 | - | in force | none: a note of scope ("a far more complete OS-level surface") with no must that can be verified |
| M3.19 | amended 2026-12-23 | in force | REQ-CLI-116, REQ-CLI-117, REQ-CLI-187, REQ-CLI-188, REQ-STATUS-12, REQ-TEST-152 |
| M3.20 | amended 2026-12-22 | superseded by M3.62 | REQ-CLI-189, REQ-CLI-214 |
| M3.21 | amended 2026-12-23 | in force | REQ-BUILD-378, REQ-BUILD-518, REQ-CLI-149, REQ-CLI-190, REQ-CLI-191, REQ-CLI-192, REQ-CLI-193 |
| M3.22 | amended 2026-12-23 | in force | REQ-CONFIG-304, REQ-MODULE-102, REQ-MODULE-106, REQ-MODULE-107, REQ-MODULE-108, REQ-MODULE-109, REQ-MODULE-110, REQ-MODULE-111, REQ-MODULE-112, REQ-MODULE-206, REQ-MODULE-207, REQ-PERIPHERAL-69, REQ-PERM-53, REQ-PERM-54, REQ-SEC-214, REQ-SEC-215, REQ-STORAGE-94, REQ-STORAGE-98 |
| M3.23 | amended 2026-12-20 | in force | REQ-CLI-194, REQ-CONFIG-354, REQ-FLEET-261 |
| M3.24 | - | in force | REQ-TEST-552 |
| M3.25 | amended 2026-12-12 | superseded by Q-367 | REQ-TEST-553 |
| M3.26 | amended 2026-12-31 | in force in part; superseded in part by [0082](../decisions/0082-no-compatibility-before-1-0.md), Q-570 | REQ-CONFIG-346, REQ-CONFIG-351, REQ-CONFIG-528, REQ-CONFIG-529, REQ-FIREWALL-39, REQ-NET-475, REQ-NET-514, REQ-NET-740, REQ-NET-741 |
| M3.27 | amended 2026-12-22 | in force in part; superseded in part by [0082](../decisions/0082-no-compatibility-before-1-0.md) | REQ-CONFIG-223, REQ-CONFIG-349, REQ-CONFIG-351, REQ-CONFIG-519, REQ-CONFIG-530, REQ-CONFIG-531, REQ-CONFIG-532, REQ-CONFIG-533, REQ-CONFIG-534, REQ-CONFIG-535, REQ-CONFIG-536 |
| M3.28 | amended 2026-12-23 | in force | REQ-CLI-195, REQ-CONFIG-353, REQ-CONFIG-354, REQ-CONFIG-537, REQ-FIREWALL-27, REQ-FIREWALL-40, REQ-FIREWALL-41, REQ-FIREWALL-170, REQ-SERVICES-1, REQ-SERVICES-2, REQ-SERVICES-3, REQ-SERVICES-12, REQ-SERVICES-13, REQ-SERVICES-14, REQ-SERVICES-15, REQ-SERVICES-16, REQ-SERVICES-18 |
| M3.29 | amended 2026-12-14 | in force in part; superseded in part by [0082](../decisions/0082-no-compatibility-before-1-0.md), Q-466, Q-509, Q-585 | REQ-CONFIG-163, REQ-CONFIG-312, REQ-CONFIG-331, REQ-CONFIG-351, REQ-CONFIG-355, REQ-CONFIG-356, REQ-CONFIG-536, REQ-CONFIG-538, REQ-CONFIG-539, REQ-CONFIG-540, REQ-STORAGE-103 |
| M3.30 | - | in force in part; superseded in part by [0154](../decisions/0154-one-taxonomy-of-findings.md) | REQ-CONFIG-173, REQ-CONFIG-358, REQ-CONFIG-359, REQ-CONFIG-541 |
| M3.31 | 2026-12-20 | in force | REQ-CI-500, REQ-CI-504, REQ-CI-538, REQ-CI-543, REQ-CI-544, REQ-CI-545 |
| M3.32 | - | in force | REQ-TEST-554 |
| M3.33 | - | in force | REQ-CONFIG-362, REQ-CONFIG-363, REQ-CONFIG-542, REQ-CONFIG-543, REQ-VAULT-65 |
| M3.34 | - | in force | REQ-CONFIG-544, REQ-CONFIG-545, REQ-PERM-15 |
| M3.35 | amended 2026-12-23 | in force | REQ-CONFIG-546, REQ-IDENTITY-14, REQ-LOGIN-92, REQ-PERM-14, REQ-PERM-30 |
| M3.36 | amended 2026-12-23 | in force | REQ-LOGIN-130, REQ-LOGIN-155, REQ-PERM-48, REQ-PERM-243, REQ-PERM-244, REQ-PERM-245, REQ-PERM-246, REQ-PERM-247, REQ-PERM-248, REQ-PERM-250 |
| M3.37 | - | in force | REQ-CONFIG-366, REQ-CONFIG-367, REQ-IDENTITY-92, REQ-NET-481 |
| M3.38 | - | in force | REQ-CONFIG-547, REQ-FLEET-55, REQ-IDENTITY-288 |
| M3.39 | amended 2026-12-22 | in force | REQ-CLI-52, REQ-CLI-64, REQ-CLI-112, REQ-DOCS-237, REQ-DOCS-238, REQ-DOCS-239 |
| M3.40 | amended 2026-12-23 | in force | REQ-CLI-53, REQ-CLI-55, REQ-CLI-56, REQ-CLI-57, REQ-CLI-58, REQ-CLI-112, REQ-CLI-196, REQ-CLI-197 |
| M3.41 | amended 2026-12-22 | in force | REQ-CLI-59, REQ-CLI-63, REQ-CLI-64, REQ-CLI-116, REQ-CLI-120, REQ-CLI-198, REQ-CLI-199, REQ-CLI-200, REQ-CLI-201 |
| M3.42 | amended 2026-12-22 | in force | REQ-CLI-118, REQ-CLI-202, REQ-CLI-203, REQ-SCAN-12 |
| M3.43 | - | in force | REQ-CLI-204, REQ-SIGN-62, REQ-VAULT-246 |
| M3.44 | amended 2026-12-22 | in force | REQ-CLI-60, REQ-CLI-172, REQ-CLI-205, REQ-INSTALL-40, REQ-VAULT-246 |
| M3.45 | amended 2026-12-22 | in force | REQ-CLI-36, REQ-CLI-66, REQ-CLI-67, REQ-CLI-113, REQ-CLI-206, REQ-CLI-207, REQ-CLI-208, REQ-CLI-209 |
| M3.46 | amended 2026-12-28 | in force | REQ-CLI-115, REQ-DOCS-239 |
| M3.47 | - | in force | REQ-FIREWALL-171 |
| M3.48 | amended 2026-12-23 | in force | REQ-CONFIG-521, REQ-CONFIG-548, REQ-CONFIG-549 |
| M3.49 | amended 2026-12-23 | in force in part; superseded in part by [0100](../decisions/0100-no-implicit-choices.md) | REQ-CONFIG-83, REQ-CONFIG-107, REQ-CONFIG-271, REQ-CONFIG-272, REQ-CONFIG-273, REQ-CONFIG-351, REQ-CONFIG-550, REQ-CONFIG-551, REQ-CONFIG-552, REQ-CONFIG-553, REQ-CONFIG-554, REQ-CONFIG-555 |
| M3.50 | amended 2026-12-17 | superseded by Q-518 | REQ-CONFIG-377, REQ-CONFIG-556, REQ-MODULE-121 |
| M3.51 | amended 2026-12-24 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-CONFIG-379, REQ-IMAGE-68, REQ-IMAGE-137, REQ-IMAGE-159, REQ-IMAGE-249, REQ-IMAGE-287, REQ-IMAGE-288, REQ-IMAGE-289, REQ-IMAGE-290, REQ-IMAGE-368, REQ-IMAGE-373, REQ-PERIPHERAL-28, REQ-PERIPHERAL-70, REQ-PERIPHERAL-71, REQ-PERIPHERAL-72, REQ-PERIPHERAL-73, REQ-PERIPHERAL-74, REQ-PERIPHERAL-75, REQ-PERIPHERAL-76 |
| M3.52 | - | in force | REQ-BUILD-249, REQ-CONFIG-173, REQ-CONFIG-184, REQ-CONFIG-186, REQ-CONFIG-360, REQ-CONFIG-381, REQ-CONFIG-382, REQ-CONFIG-383, REQ-CONFIG-481, REQ-CONFIG-557 |
| M3.53 | - | in force | REQ-CONFIG-558 |
| M3.54 | - | in force | REQ-CONFIG-94, REQ-CONFIG-95, REQ-CONFIG-98, REQ-CONFIG-99, REQ-CONFIG-103, REQ-CONFIG-104, REQ-CONFIG-109, REQ-CONFIG-113, REQ-CONFIG-118, REQ-CONFIG-120, REQ-CONFIG-559 |
| M3.55 | amended 2026-12-23 | in force | REQ-CONFIG-111, REQ-CONFIG-175, REQ-CONFIG-719, REQ-NET-742 |
| M3.56 | - | in force | REQ-CONFIG-97, REQ-CONFIG-120, REQ-CONFIG-560 |
| M3.57 | - | in force | REQ-CONFIG-121, REQ-DOCS-240 |
| M3.58 | amended 2026-12-22 | in force | REQ-CONFIG-124, REQ-CONFIG-125, REQ-CONFIG-128, REQ-CONFIG-130, REQ-CONFIG-138, REQ-CONFIG-141, REQ-CONFIG-561 |
| M3.59 | amended 2026-12-23 | in force | REQ-CONFIG-210, REQ-CONFIG-561, REQ-CONFIG-562, REQ-CONFIG-563, REQ-DOCS-44 |
| M3.60 | amended 2026-12-23 | in force | REQ-CONFIG-376, REQ-CONFIG-377, REQ-MODULE-121, REQ-MODULE-208, REQ-MODULE-209, REQ-MODULE-210, REQ-MODULE-211, REQ-MODULE-212, REQ-MODULE-213 |
| M3.61 | - | in force | REQ-CLI-106, REQ-CLI-108, REQ-CLI-210, REQ-CLI-211, REQ-CLI-212, REQ-CLI-213, REQ-CONFIG-110, REQ-CONFIG-122, REQ-CONFIG-564 |
| M3.62 | amended 2026-12-22 | in force | REQ-CLI-214, REQ-CLI-215, REQ-CLI-216 |
| M3.63 | - | in force | REQ-DOCS-241 |
| M3.64 | - | in force | REQ-CLI-217, REQ-TEST-555, REQ-TEST-556, REQ-TEST-557 |
| M3.65 | amended 2026-12-22 | in force | REQ-INSTALL-110, REQ-TEST-558, REQ-TEST-559 |
| M3.66 | amended 2026-12-22 | superseded by M3.67 | REQ-CLI-218, REQ-NET-743, REQ-TEST-560, REQ-VM-30, REQ-VM-31 |
| M3.67 | amended 2026-12-23 | in force | REQ-CLI-219, REQ-CLI-220, REQ-CLI-221, REQ-TEST-561 |
| M3.68 | amended 2026-12-22 | superseded by M3.67 | REQ-CLI-222, REQ-NET-744 |
| M3.69 | amended 2026-12-23 | in force in part; superseded in part by M3.67 | REQ-DOCS-242, REQ-TEST-562 |
| M3.70 | amended 2026-12-22 | superseded by M3.67 | REQ-CLI-223, REQ-TEST-563 |
| M3.71 | amended 2026-12-22 | superseded by M3.67 | REQ-CLI-224 |
| M3.72 | amended 2026-12-22 | superseded by M3.67 | REQ-CLI-225, REQ-TEST-564 |
| M3.73 | amended 2026-12-22 | superseded by M3.67 | REQ-INSTALL-111 |
| M3.74 | amended 2026-12-22 | superseded by M3.67 | REQ-CLI-226, REQ-VAULT-267, REQ-VAULT-268 |
| M3.75 | - | in force | REQ-TEST-565, REQ-TEST-566, REQ-TEST-567 |
| M3.76 | amended 2026-12-29 | superseded by M3.356 | REQ-CONFIG-148, REQ-CONFIG-150, REQ-CONFIG-153, REQ-CONFIG-565, REQ-IMAGE-68, REQ-IMAGE-119, REQ-IMAGE-291, REQ-IMAGE-292, REQ-IMAGE-293 |
| M3.77 | amended 2026-12-29 | superseded by M3.356 | R21.5, R22.18, R22.20, REQ-CONFIG-566, REQ-IMAGE-119 |
| M3.78 | 2026-12-22 | in force | REQ-CI-411, REQ-CI-504 |
| M3.79 | 2026-12-22 | in force | REQ-CI-347, REQ-CI-578, REQ-CI-579 |
| M3.80 | - | in force | REQ-BOOT-164, REQ-IMAGE-294, REQ-UPDATE-184 |
| M3.81 | 2026-12-22 | in force | REQ-CI-577 |
| M3.82 | amended 2026-12-22 | in force | REQ-CI-597, REQ-CI-599 |
| M3.83 | amended 2026-12-20 | in force | REQ-CI-580, REQ-CI-598, REQ-TEST-568 |
| M3.84 | amended 2026-12-23 | in force | REQ-CI-581, REQ-TEST-568, REQ-TEST-569 |
| M3.85 | 2026-12-20 | in force | REQ-CI-582 |
| M3.86 | 2026-12-22 | in force | none: the app structure, the other half's R3 to R5 |
| M3.87 | amended 2026-12-22 | superseded by M3.86 | REQ-DOCS-243, REQ-DOCS-244 |
| M3.88 | amended 2026-12-20 | in force | REQ-CI-540, REQ-CI-542, REQ-CI-585, REQ-CONFIG-57, REQ-CONFIG-58, REQ-DEP-247, REQ-DEP-248, REQ-DEP-249, REQ-DEP-250, REQ-DEP-251 |
| M3.89 | 2026-12-22 | in force | REQ-CI-428 |
| M3.90 | - | in force | REQ-CI-576, REQ-CONFIG-567 |
| M3.91 | amended 2026-12-23 | superseded by M0.154 | REQ-NET-530, REQ-NET-534, REQ-NET-745 |
| M3.92 | amended 2026-12-20 | in force | REQ-FORMAT-214, REQ-FORMAT-215, REQ-FORMAT-216, REQ-TEST-570 |
| M3.93 | - | in force | REQ-CI-411 |
| M3.94 | 2026-12-20 | superseded by [0200](../decisions/0200-the-ci-in-rust.md) | none: every area it names records why it yields none there |
| M3.95 | - | in force | REQ-MODULE-214, REQ-MODULE-215, REQ-MODULE-216 |
| M3.96 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-631, REQ-BUILD-632, REQ-BUILD-633 |
| M3.97 | - | in force | REQ-CONFIG-568 |
| M3.98 | - | in force | REQ-TEST-571 |
| M3.99 | amended 2026-12-29 | in force | none: every area it names records why it yields none there |
| M3.100 | - | in force | REQ-CI-578, REQ-CI-583 |
| M3.101 | - | in force | REQ-DEP-19, REQ-DEP-20, REQ-DEP-21, REQ-DEP-252, REQ-DEP-253 |
| M3.102 | amended 2026-12-20 | in force | REQ-DEP-95, REQ-DEP-162, REQ-DEP-182, REQ-DEP-183, REQ-DEP-254, REQ-DEP-255, REQ-DEP-256, REQ-DEP-257, REQ-FORMAT-131, REQ-TEST-38 |
| M3.103 | - | in force | REQ-CONFIG-157, REQ-CONFIG-159, REQ-CONFIG-161, REQ-CONFIG-164, REQ-CONFIG-166, REQ-CONFIG-392, REQ-CONFIG-393 |
| M3.104 | - | in force | REQ-CI-6089, REQ-DEP-258, REQ-FORMAT-217 |
| M3.105 | - | in force | REQ-DOCS-245 |
| M3.107 | - | in force | REQ-BUILD-252, REQ-BUILD-253, REQ-BUILD-254, REQ-BUILD-255, REQ-BUILD-256, REQ-BUILD-257, REQ-BUILD-258 |
| M3.108 | - | in force | REQ-BUILD-258, REQ-BUILD-634, REQ-FLEET-262, REQ-RESOURCE-13 |
| M3.109 | - | in force | REQ-BUILD-301, REQ-BUILD-635, REQ-BUILD-636, REQ-BUILD-742, REQ-FLEET-263, REQ-FLEET-264, REQ-MIGRATIONS-67, REQ-MIGRATIONS-72 |
| M3.110 | - | in force | REQ-BUILD-265, REQ-BUILD-267, REQ-BUILD-269, REQ-BUILD-637, REQ-MODULE-27, REQ-MODULE-28 |
| M3.111 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md), M15.62 | REQ-BUILD-269, REQ-BUILD-638, REQ-BUILD-639, REQ-BUILD-640, REQ-NET-746 |
| M3.113 | amended 2026-12-23 | in force | REQ-CLI-227, REQ-CLI-228, REQ-OBSERVE-57, REQ-OBSERVE-206, REQ-VAULT-215 |
| M3.114 | amended 2026-12-23 | in force | REQ-CLI-114, REQ-CLI-229, REQ-CLI-230, REQ-CONFIG-187, REQ-CONFIG-221, REQ-OBSERVE-91 |
| M3.121 | - | in force | REQ-CI-552, REQ-CI-553, REQ-TEST-15, REQ-TEST-17 |
| M3.120 | 2026-12-29 | superseded by M6.39 | REQ-CONFIG-569 |
| M3.184 | - | in force | REQ-CONFIG-110, REQ-CONFIG-614, REQ-DOCS-250, REQ-DOCS-251, REQ-DOCS-252, REQ-DOCS-253 |
| M3.176 | - | in force | REQ-CI-459, REQ-CONFIG-209, REQ-CONFIG-211, REQ-CONFIG-212, REQ-CONFIG-213, REQ-CONFIG-214, REQ-CONFIG-215, REQ-CONFIG-216, REQ-CONFIG-217, REQ-CONFIG-218, REQ-CONFIG-219, REQ-CONFIG-220, REQ-CONFIG-221, REQ-CONFIG-225, REQ-CONFIG-375, REQ-CONFIG-604, REQ-CONFIG-605, REQ-CONFIG-613 |
| M3.177 | amended 2026-12-22 | in force | REQ-CONFIG-226, REQ-CONFIG-227, REQ-CONFIG-228, REQ-CONFIG-229, REQ-CONFIG-230, REQ-CONFIG-606, REQ-CONFIG-607, REQ-CONFIG-608, REQ-CONFIG-610, REQ-INSTALL-112, REQ-NET-747 |
| M3.178 | - | in force | REQ-CONFIG-213, REQ-CONFIG-225, REQ-CONFIG-231, REQ-CONFIG-232, REQ-CONFIG-233, REQ-CONFIG-234, REQ-CONFIG-235, REQ-CONFIG-236, REQ-CONFIG-237, REQ-CONFIG-238, REQ-CONFIG-606, REQ-CONFIG-608 |
| M3.179 | amended 2026-12-23 | in force | REQ-CONFIG-211, REQ-CONFIG-212, REQ-CONFIG-213, REQ-CONFIG-215, REQ-CONFIG-216, REQ-CONFIG-217, REQ-CONFIG-218, REQ-CONFIG-219, REQ-CONFIG-220, REQ-CONFIG-221, REQ-CONFIG-222, REQ-CONFIG-223, REQ-CONFIG-351, REQ-CONFIG-375, REQ-CONFIG-491, REQ-CONFIG-609 |
| M3.180 | amended 2026-12-25 | in force | REQ-CONFIG-106, REQ-CONFIG-607, REQ-CONFIG-610, REQ-CONFIG-611, REQ-CONFIG-612, REQ-INSTALL-112, REQ-OBSERVE-61 |
| M3.183 | - | in force | REQ-CI-698, REQ-CLI-237, REQ-CLI-238, REQ-CONFIG-224, REQ-CONFIG-613 |
| M3.136 | amended 2026-12-22 | in force | REQ-BUILD-644, REQ-BUILD-645, REQ-MODULE-220, REQ-RESOURCE-15, REQ-RESOURCE-18 |
| M3.142 | amended 2026-12-28 | in force | REQ-CONFIG-575, REQ-CONFIG-579, REQ-RESOURCE-53, REQ-RESOURCE-54, REQ-RESOURCE-55, REQ-RESOURCE-62 |
| M3.325 | - | in force | REQ-RESOURCE-53, REQ-RESOURCE-54 |
| M3.163 | - | in force | REQ-RESOURCE-1, REQ-RESOURCE-20, REQ-RESOURCE-21, REQ-RESOURCE-22, REQ-RESOURCE-23, REQ-RESOURCE-24 |
| M3.175 | - | in force | REQ-TEST-137, REQ-TEST-584, REQ-TEST-585, REQ-TEST-586, REQ-TEST-587, REQ-TEST-588 |
| M3.186 | - | in force | REQ-CRYPTO-222, REQ-TEST-591 |
| M3.187 | - | in force | REQ-TEST-592 |
| M3.122 | - | in force | REQ-TEST-242 |
| M3.123 | - | in force | REQ-CLI-231, REQ-CONFIG-570 |
| M3.124 | - | in force | REQ-TEST-572, REQ-TEST-573 |
| M3.125 | - | in force | REQ-CONFIG-571, REQ-MODULE-123, REQ-MODULE-217, REQ-MODULE-218 |
| M3.126 | - | in force | REQ-CONFIG-387, REQ-CONFIG-388, REQ-FLEET-265, REQ-FLEET-266 |
| M3.127 | amended 2026-12-23 | in force | REQ-IMAGE-295, REQ-OBSERVE-291 |
| M3.128 | - | in force | none: it asks for a decision whether `services` gains the form, and no must stands until it is adopted |
| M3.130 | - | in force | REQ-BUILD-641, REQ-BUILD-642, REQ-CLI-232 |
| M3.131 | - | in force | REQ-CONFIG-572, REQ-CONFIG-573 |
| M3.135 | - | in force | REQ-BUILD-643, REQ-FORMAT-100, REQ-FORMAT-101, REQ-FORMAT-103, REQ-FORMAT-104, REQ-FORMAT-109, REQ-FORMAT-110, REQ-FORMAT-218, REQ-FORMAT-219 |
| M3.164 | - | in force | REQ-RESOURCE-25, REQ-RESOURCE-68, REQ-RESOURCE-69, REQ-RESOURCE-70, REQ-RESOURCE-72 |
| M3.185 | - | in force | REQ-TEST-589, REQ-TEST-590 |
| M3.133 | - | in force | REQ-CI-485, REQ-CI-572 |
| M3.134 | - | in force | REQ-MODULE-219, REQ-TEST-574 |
| M3.151 | - | in force | REQ-CONFIG-205, REQ-CONFIG-206, REQ-CONFIG-586, REQ-TEST-140, REQ-TEST-141, REQ-TEST-142, REQ-TEST-229, REQ-TEST-578, REQ-TEST-579, REQ-TESTIMAGE-6, REQ-TESTIMAGE-17 |
| M3.198 | - | in force | REQ-CONFIG-716, REQ-TEST-595 |
| M3.228 | - | in force | REQ-CI-624 |
| M3.241 | - | in force | REQ-NET-763, REQ-NET-830, REQ-NET-831, REQ-NET-832, REQ-NET-833, REQ-NET-834, REQ-NET-835, REQ-NET-836, REQ-NET-837, REQ-NET-838, REQ-NET-839, REQ-NET-840, REQ-NET-841, REQ-NET-842 |
| M3.253 | - | in force | REQ-ENGINE-5, REQ-ENGINE-7 |
| M3.259 | - | in force | REQ-TESTIMAGE-16 |
| M3.188 | - | in force | REQ-CONFIG-615, REQ-CONFIG-616, REQ-NET-420, REQ-NET-748, REQ-NET-749 |
| M3.302 | - | in force | REQ-CONTAINER-102, REQ-TEST-864, REQ-TEST-865, REQ-TEST-866, REQ-TEST-867 |
| M3.321 | - | in force | none: the record of decision 0413, which yields the requirements itself |
| M3.340 | - | in force | none: one reader and writer of systemd's unit files, whose behaviour is systemd's own (systemd.syntax(7)), its sites' requirements their own areas' (REQ-BOOT-215) |
| M3.344 | - | in force | REQ-CONFIG-712, REQ-CONFIG-713, REQ-CONFIG-714, REQ-CONFIG-725 |
| M3.348 | - | in force | REQ-CI-6162 |
| M3.353 | - | in force | REQ-CI-6162 |
| M3.356 | - | in force | REQ-BOOT-245, REQ-BOOT-246, REQ-BUILD-768, REQ-BUILD-769, REQ-CLI-291, REQ-CONFIG-717, REQ-CONFIG-718, REQ-CONFIG-719, REQ-CONFIG-720, REQ-DEP-284, REQ-DEP-285, REQ-FORMAT-286, REQ-FORMAT-287, REQ-IMAGE-367, REQ-IMAGE-368, REQ-IMAGE-369, REQ-IMAGE-370, REQ-IMAGE-371, REQ-IMAGE-372, REQ-IMAGE-373, REQ-IMAGE-374, REQ-IMAGE-375, REQ-IMAGE-376, REQ-MODULE-253, REQ-MODULE-254, REQ-MODULE-255, REQ-MODULE-256, REQ-PERIPHERAL-134, REQ-PERIPHERAL-135 |
| M3.364 | - | in force | REQ-CLI-284, REQ-CLI-285, REQ-CLI-286, REQ-CLI-287, REQ-CLI-288, REQ-CLI-289, REQ-CLI-292 |
| M3.394 | - | in force | REQ-OUT-9 |
| M3.400 | - | in force | REQ-CLI-295, REQ-CLI-296, REQ-VAULT-361 |
| M3.403 | - | in force | REQ-FILE-11, REQ-FILE-12 |
| M4.1 | - | in force | REQ-DEP-260, REQ-SIGN-1, REQ-SIGN-40 |
| M4.2 | - | in force | REQ-DEP-261 |
| M4.3 | amended 2026-12-23 | in force | REQ-SCAN-2, REQ-SCAN-3, REQ-SCAN-6, REQ-SCAN-8, REQ-SCAN-11, REQ-SCAN-14, REQ-SCAN-15, REQ-SCAN-21, REQ-SCAN-23, REQ-SCAN-103, REQ-SCAN-106 |
| M4.4 | amended 2026-12-22 | superseded by M4.82 | REQ-SCAN-107 |
| M4.5 | amended 2026-12-22 | superseded by [0162](../decisions/0162-one-software-advisory-step.md) | REQ-CONFIG-630, REQ-SCAN-108 |
| M4.6 | amended 2026-12-23 | in force | REQ-CONFIG-631, REQ-SCAN-1, REQ-SCAN-109, REQ-SCAN-110, REQ-SCAN-111 |
| M4.7 | amended 2026-12-20 | in force | REQ-SEC-219, REQ-TEST-278 |
| M4.8 | amended 2026-12-20 | in force | REQ-CI-6253, REQ-COMPLIANCE-2, REQ-DOCS-32, REQ-DOCS-33, REQ-DOCS-257, REQ-SEC-55, REQ-SEC-220 |
| M4.9 | amended 2027-01-01 | in force | R18.5, REQ-SEC-127, REQ-SEC-128, REQ-SEC-129, REQ-SEC-130, REQ-SEC-131, REQ-SEC-132, REQ-SEC-133, REQ-SEC-134, REQ-SEC-141, REQ-SEC-175, REQ-SEC-176, REQ-SEC-221, REQ-SEC-222, REQ-SEC-223, REQ-SIGN-39 |
| M4.10 | - | in force | REQ-SIGN-46 |
| M4.11 | amended 2026-12-23 | superseded by M4.73 | REQ-MODULE-132, REQ-SEC-224 |
| M4.12 | amended 2026-12-23 | in force | REQ-CRYPTO-26, REQ-CRYPTO-33, REQ-CRYPTO-34, REQ-CRYPTO-223 |
| M4.13 | amended 2026-12-13 | superseded by [0074](../decisions/0074-the-cryptography-crate.md) | REQ-SIGN-60, REQ-SIGN-94 |
| M4.14 | amended 2026-12-23 | in force | REQ-CRYPTO-38, REQ-CRYPTO-39, REQ-CRYPTO-119, REQ-CRYPTO-125, REQ-CRYPTO-126, REQ-CRYPTO-127, REQ-CRYPTO-128, REQ-CRYPTO-224 |
| M4.15 | amended 2026-12-23 | in force | REQ-CLI-241, REQ-CONFIG-369, REQ-CONFIG-370, REQ-CONFIG-371, REQ-CONFIG-372, REQ-CONFIG-373, REQ-CONFIG-632, REQ-CRYPTO-133, REQ-CRYPTO-134, REQ-NET-489, REQ-NET-490 |
| M4.16 | - | in force | REQ-CRYPTO-130, REQ-CRYPTO-131, REQ-SIGN-93 |
| M4.17 | amended 2026-12-22 | in force | REQ-CRYPTO-75, REQ-DEP-262 |
| M4.18 | amended 2026-12-23 | in force | REQ-CRYPTO-150, REQ-CRYPTO-151, REQ-VAULT-172 |
| M4.19 | amended 2026-12-25 | in force | REQ-CONFIG-411, REQ-CRYPTO-152, REQ-CRYPTO-153, REQ-IDENTITY-142, REQ-IDENTITY-143, REQ-IDENTITY-144, REQ-IDENTITY-145, REQ-IDENTITY-253, REQ-SIGN-93, REQ-VAULT-207 |
| M4.20 | amended 2026-12-20 | in force | REQ-IDENTITY-146, REQ-IDENTITY-147, REQ-SIGN-93, REQ-SIGN-143 |
| M4.21 | 2026-12-16 | superseded by Q-491 | REQ-SIGN-125 |
| M4.22 | - | in force | REQ-CRYPTO-154, REQ-NET-30 |
| M4.23 | - | in force | REQ-CRYPTO-132, REQ-CRYPTO-135, REQ-CRYPTO-155, REQ-CRYPTO-156, REQ-NET-488, REQ-NET-489, REQ-NET-490, REQ-TIME-58 |
| M4.24 | - | in force | REQ-BACKUP-80, REQ-CRYPTO-157, REQ-LOGIN-97, REQ-SEC-253 |
| M4.25 | amended 2026-12-23 | in force | REQ-CRYPTO-158, REQ-CRYPTO-159, REQ-CRYPTO-160, REQ-IMAGE-185, REQ-SEC-244, REQ-SEC-245, REQ-SEC-246, REQ-SEC-247, REQ-SEC-248 |
| M4.26 | amended 2026-12-22 | in force | REQ-SIGN-59 |
| M4.27 | 2026-12-22 | in force | REQ-SIGN-84, REQ-SIGN-144 |
| M4.28 | amended 2026-12-28 | in force | REQ-CRYPTO-166, REQ-NET-193, REQ-NET-537, REQ-NET-538, REQ-NET-708 |
| M4.29 | amended 2026-12-30 | in force | REQ-NET-146, REQ-NET-176, REQ-NET-539, REQ-NET-540, REQ-NET-541, REQ-PPPOE-9 |
| M4.30 | amended 2026-12-15 | superseded by Q-454 | REQ-BACKUP-81 |
| M4.31 | amended 2026-12-22 | in force | REQ-CRYPTO-161, REQ-IDENTITY-148, REQ-IDENTITY-149 |
| M4.32 | - | in force | REQ-SIGN-75 |
| M4.33 | - | in force | REQ-CRYPTO-40, REQ-SEC-141, REQ-SEC-142 |
| M4.34 | amended 2026-12-22 | in force | REQ-CRYPTO-156, REQ-CRYPTO-162, REQ-CRYPTO-163, REQ-CRYPTO-164, REQ-CRYPTO-165 |
| M4.35 | - | in force | REQ-BUILD-420, REQ-SIGN-9, REQ-SIGN-22, REQ-SIGN-23, REQ-SIGN-24 |
| M4.36 | - | in force | REQ-IMAGE-186, REQ-IMAGE-187 |
| M4.37 | amended 2026-12-22 | superseded by M4.39 | REQ-RELEASE-51 |
| M4.38 | amended 2026-12-22 | superseded by M4.39 | REQ-CRYPTO-166, REQ-NET-542, REQ-NET-543 |
| M4.39 | amended 2026-12-22 | in force | REQ-CRYPTO-166, REQ-CRYPTO-167, REQ-NET-542, REQ-NET-543, REQ-RELEASE-51 |
| M4.40 | - | in force | REQ-DOCS-65 |
| M4.41 | - | in force | REQ-SIGN-93 |
| M4.42 | amended 2026-12-16 | in force | REQ-FLEET-1, REQ-FLEET-2, REQ-FLEET-3, REQ-FLEET-4, REQ-FLEET-5, REQ-FLEET-6, REQ-FLEET-127 |
| M4.43 | amended 2026-12-23 | in force | REQ-CONFIG-409, REQ-CONFIG-410, REQ-CONFIG-411, REQ-IDENTITY-145, REQ-OBSERVE-206 |
| M4.44 | - | in force | REQ-CLI-125, REQ-CLI-126, REQ-FLEET-7 |
| M4.45 | amended 2026-12-22 | in force | REQ-OBSERVE-21, REQ-OBSERVE-207, REQ-OBSERVE-208, REQ-OBSERVE-209, REQ-OBSERVE-210, REQ-STORAGE-127, REQ-STORAGE-128, REQ-VM-32 |
| M4.46 | amended 2026-12-23 | superseded by M4.123 | REQ-OBSERVE-22, REQ-OBSERVE-23, REQ-OBSERVE-211, REQ-OBSERVE-212, REQ-OBSERVE-213, REQ-OBSERVE-214, REQ-OBSERVE-215, REQ-VAULT-154, REQ-VAULT-155, REQ-VAULT-156, REQ-VAULT-157, REQ-VAULT-158, REQ-VAULT-159, REQ-VAULT-160, REQ-VAULT-161, REQ-VAULT-162, REQ-VAULT-163, REQ-VAULT-164, REQ-VAULT-165, REQ-VAULT-166 |
| M4.47 | amended 2026-12-22 | in force | REQ-CLI-127, REQ-FIREWALL-172, REQ-FIREWALL-173 |
| M4.48 | amended 2026-12-25 | in force | REQ-FLEET-9, REQ-FLEET-10, REQ-IDENTITY-150, REQ-IDENTITY-151, REQ-IDENTITY-152, REQ-IDENTITY-153, REQ-VAULT-189 |
| M4.49 | amended 2026-12-22 | in force | REQ-BUILD-421, REQ-BUILD-422, REQ-BUILD-423 |
| M4.50 | - | in force | REQ-BACKUP-82, REQ-BACKUP-83, REQ-BACKUP-84, REQ-BACKUP-85, REQ-FLEET-11 |
| M4.51 | - | in force | REQ-CLI-128, REQ-CLI-129, REQ-FLEET-8 |
| M4.52 | - | in force | REQ-DOCS-66, REQ-TEST-374 |
| M4.53 | - | in force | REQ-CLI-130, REQ-FLEET-12, REQ-TEST-375 |
| M4.54 | 2026-12-21 | in force | REQ-LOGIN-103, REQ-VAULT-116, REQ-VAULT-253, REQ-VAULT-268 |
| M4.55 | 2026-12-20 | in force | REQ-FIREWALL-10, REQ-FIREWALL-55, REQ-FIREWALL-57, REQ-FIREWALL-87, REQ-FIREWALL-88, REQ-FIREWALL-89, REQ-FIREWALL-91, REQ-FIREWALL-92, REQ-FIREWALL-93, REQ-FIREWALL-94, REQ-FIREWALL-95, REQ-FIREWALL-96, REQ-FIREWALL-165 |
| M4.56 | amended 2026-12-23 | in force | REQ-CLI-119, REQ-CONFIG-411, REQ-FLEET-13, REQ-FLEET-15, REQ-FLEET-16, REQ-FLEET-19, REQ-FLEET-23, REQ-FLEET-24, REQ-FLEET-26, REQ-FLEET-29, REQ-FLEET-30, REQ-FLEET-92, REQ-FLEET-93, REQ-FLEET-95, REQ-FLEET-96, REQ-FLEET-97, REQ-FLEET-128, REQ-FLEET-129, REQ-FLEET-130, REQ-FLEET-338, REQ-UPDATE-93, REQ-UPDATE-94, REQ-UPDATE-95, REQ-UPDATE-96, REQ-UPDATE-97, REQ-UPDATE-98, REQ-UPDATE-99, REQ-UPDATE-100, REQ-UPDATE-101, REQ-UPDATE-102, REQ-UPDATE-103, REQ-UPDATE-104, REQ-UPDATE-107, REQ-UPDATE-113, REQ-UPDATE-114, REQ-UPDATE-121, REQ-UPDATE-280 |
| M4.57 | amended 2026-12-23 | in force | REQ-CRYPTO-168, REQ-VAULT-190 |
| M4.58 | 2026-12-24 | in force | REQ-IDENTITY-130, REQ-IDENTITY-133, REQ-VAULT-187, REQ-VAULT-232, REQ-VAULT-235 |
| M4.59 | amended 2026-12-25 | in force | REQ-IDENTITY-117, REQ-IDENTITY-154, REQ-IDENTITY-155, REQ-IDENTITY-156, REQ-IDENTITY-157, REQ-VAULT-153, REQ-VAULT-335, REQ-VAULT-336 |
| M4.60 | amended 2026-12-26 | in force | REQ-BOOT-124, REQ-STORAGE-129, REQ-VAULT-113 |
| M4.61 | amended 2026-12-22 | superseded by M9.6 | REQ-FLEET-131, REQ-FLEET-132 |
| M4.62 | - | in force | REQ-CRYPTO-169, REQ-CRYPTO-170, REQ-IDENTITY-132 |
| M4.63 | - | in force | REQ-IDENTITY-158, REQ-IDENTITY-159, REQ-IDENTITY-160 |
| M4.64 | amended 2026-12-22 | in force | REQ-INSTALL-75, REQ-UPDATE-187, REQ-UPDATE-188, REQ-VAULT-127 |
| M4.65 | amended 2026-12-22 | superseded by M4.67 | REQ-DOCS-67, REQ-DOCS-68 |
| M4.66 | - | in force | REQ-VAULT-208 |
| M4.67 | amended 2026-12-22 | in force | REQ-DOCS-67, REQ-DOCS-68, REQ-DOCS-69, REQ-SEC-142 |
| M4.68 | 2026-12-20 | in force | REQ-PERM-57, REQ-SEC-120 |
| M4.69 | - | in force | REQ-PERM-61, REQ-SEC-121, REQ-SIGN-145, REQ-TPM-4, REQ-TPM-5, REQ-TPM-7, REQ-TPM-8, REQ-TPM-9, REQ-TPM-10, REQ-TPM-14, REQ-TPM-15, REQ-TPM-16, REQ-TPM-30, REQ-TPM-31, REQ-TPM-32, REQ-TPM-33, REQ-TPM-37 |
| M4.70 | - | in force | REQ-INSTALL-76, REQ-PERM-62, REQ-SEC-122 |
| M4.71 | - | in force | REQ-FIREWALL-174, REQ-PERM-64, REQ-SEC-123 |
| M4.72 | - | in force | REQ-PERM-158 |
| M4.73 | amended 2026-12-22 | in force | REQ-MODULE-129, REQ-MODULE-130, REQ-MODULE-131, REQ-MODULE-132 |
| M4.74 | amended 2026-12-23 | in force | REQ-CI-15, REQ-CI-17, REQ-SCAN-24, REQ-SCAN-27, REQ-SCAN-32, REQ-SCAN-33, REQ-SCAN-70 |
| M4.75 | amended 2026-12-22 | in force | REQ-DEP-193, REQ-IMAGE-188, REQ-IMAGE-189 |
| M4.76 | amended 2026-12-27 | in force | REQ-SEC-143, REQ-SEC-144, REQ-SEC-145, REQ-SEC-146, REQ-SEC-251 |
| M4.77 | amended 2026-12-20 | in force | REQ-SYSCALL-14, REQ-SYSCALL-16, REQ-SYSCALL-17, REQ-SYSCALL-22, REQ-SYSCALL-30, REQ-SYSCALL-32, REQ-SYSCALL-53, REQ-SYSCALL-54, REQ-SYSCALL-55, REQ-SYSCALL-56, REQ-SYSCALL-67, REQ-SYSCALL-73 |
| M4.78 | - | in force | REQ-FLEET-133, REQ-FLEET-134, REQ-FLEET-135, REQ-FLEET-136, REQ-UPDATE-111 |
| M4.79 | amended 2026-12-31 | in force | R18.1, R18.4, R18.10, REQ-SEC-126, REQ-SEC-131, REQ-SEC-147, REQ-SEC-148, REQ-SEC-149 |
| M4.80 | amended 2026-12-23 | in force | REQ-BUILD-424, REQ-CONTAINER-32, REQ-FORMAT-15, REQ-FORMAT-135, REQ-FORMAT-148, REQ-FORMAT-155, REQ-FORMAT-161, REQ-FORMAT-164, REQ-FORMAT-165, REQ-SEC-12, REQ-SEC-13, REQ-SEC-24, REQ-SEC-252 |
| M4.81 | - | in force | REQ-TEST-278 |
| M4.82 | amended 2026-12-23 | in force | REQ-BUILD-270, REQ-BUILD-271, REQ-IMAGE-383, REQ-SCAN-41, REQ-SCAN-42, REQ-SCAN-71, REQ-SCAN-72, REQ-SCAN-73, REQ-SCAN-74, REQ-SCAN-75, REQ-SEC-281, REQ-SEC-282 |
| M4.83 | amended 2026-12-23 | in force | REQ-CONFIG-186, REQ-CONFIG-397, REQ-CONFIG-411, REQ-CONFIG-412, REQ-CONFIG-413, REQ-CONFIG-414, REQ-CONFIG-415, REQ-CONFIG-416, REQ-CONFIG-417, REQ-CONFIG-418, REQ-FLEET-27, REQ-IDENTITY-104, REQ-OBSERVE-91, REQ-RISK-1, REQ-RISK-2, REQ-SCAN-76, REQ-SCAN-77 |
| M4.84 | amended 2026-12-23 | in force | REQ-PERIPHERAL-1, REQ-PERIPHERAL-2, REQ-PERIPHERAL-84, REQ-PERIPHERAL-91, REQ-PERIPHERAL-92, REQ-PERIPHERAL-105, REQ-PERIPHERAL-114 |
| M4.90 | amended 2026-12-23 | in force | REQ-PERIPHERAL-22, REQ-PERIPHERAL-30, REQ-PERIPHERAL-31, REQ-PERIPHERAL-86, REQ-PERIPHERAL-87, REQ-PERIPHERAL-89, REQ-PERIPHERAL-91, REQ-PERIPHERAL-92, REQ-SEC-61, REQ-SEC-62, REQ-SEC-106, REQ-STORAGE-130, REQ-STORAGE-131 |
| M4.92 | - | in force | REQ-CRYPTO-150, REQ-CRYPTO-151 |
| M4.101 | amended 2026-12-23 | in force | REQ-UPDATE-104, REQ-UPDATE-107, REQ-UPDATE-108, REQ-UPDATE-109, REQ-UPDATE-110, REQ-UPDATE-125, REQ-UPDATE-128, REQ-UPDATE-201 |
| M4.102 | - | in force | REQ-DEP-194, REQ-DEP-195, REQ-DEP-196, REQ-IMAGE-190, REQ-IMAGE-191, REQ-SCAN-45 |
| M4.95 | - | in force | REQ-CONFIG-419, REQ-CONFIG-420, REQ-CONFIG-421, REQ-OBSERVE-201, REQ-RISK-1, REQ-RISK-2 |
| M4.96 | - | in force | none: a study ending in a decision record |
| M4.97 | amended 2026-12-30 | in force | REQ-SEC-150, REQ-TEST-376, REQ-TEST-377, REQ-TESTIMAGE-12 |
| M4.98 | amended 2026-12-23 | in force | REQ-PERIPHERAL-1, REQ-PERIPHERAL-2, REQ-PERIPHERAL-3, REQ-PERIPHERAL-4, REQ-PERIPHERAL-5, REQ-PERIPHERAL-11, REQ-PERIPHERAL-14, REQ-PERIPHERAL-15, REQ-PERIPHERAL-16, REQ-PERIPHERAL-17, REQ-PERIPHERAL-18, REQ-PERIPHERAL-19, REQ-PERIPHERAL-81, REQ-PERIPHERAL-82, REQ-PERIPHERAL-83, REQ-PERIPHERAL-85, REQ-PERIPHERAL-93, REQ-PERIPHERAL-94, REQ-PERIPHERAL-95, REQ-PERIPHERAL-96, REQ-PERIPHERAL-97, REQ-PERIPHERAL-98 |
| M4.99 | amended 2026-12-25 | in force | REQ-PERIPHERAL-99, REQ-PERIPHERAL-100, REQ-PERIPHERAL-101, REQ-PERIPHERAL-102, REQ-PERIPHERAL-103, REQ-SEC-138 |
| M4.100 | - | in force | REQ-DOCS-70, REQ-TEST-378 |
| M4.103 | - | in force | REQ-MODULE-133, REQ-MODULE-134, REQ-MODULE-135, REQ-MODULE-136, REQ-MODULE-137, REQ-MODULE-138, REQ-MODULE-139, REQ-MODULE-140, REQ-MODULE-141, REQ-UPDATE-7, REQ-VAULT-256 |
| M4.106 | - | in force | REQ-CLI-131 |
| M4.117 | amended 2026-12-23 | in force | REQ-SCAN-8, REQ-SCAN-22, REQ-SCAN-44, REQ-SCAN-45, REQ-SCAN-46, REQ-SCAN-47, REQ-SCAN-51, REQ-SCAN-54, REQ-SCAN-57, REQ-SCAN-82, REQ-SCAN-83 |
| M4.113 | - | in force | REQ-IMAGE-192, REQ-SEC-236 |
| M4.165 | 2026-12-25 | in force | REQ-IMAGE-194, REQ-IMAGE-341, REQ-IMAGE-342 |
| M4.199 | - | in force | REQ-CONTAINER-103, REQ-SCAN-144, REQ-SCAN-145, REQ-SCAN-146, REQ-SCAN-147 |
| M4.205 | - | in force | REQ-FIREWALL-215 |
| M4.207 | - | in force | none: a removal, of the issuing intermediate a machine's vault holds (decision 0392), not built yet; the requirements it ends name it as what supersedes them |
| M4.215 | - | in force | REQ-FIREWALL-217 |
| M4.222 | - | in force | REQ-BOOT-228 |
| M4.228 | - | in force | REQ-IMAGE-346, REQ-SEC-243 |
| M4.118 | - | in force | REQ-SEC-153, REQ-SEC-154 |
| M4.233 | - | in force | REQ-LOGIN-169 |
| M4.235 | - | in force | REQ-IMAGE-363 |
| M4.202 | - | in force | none: no requirement of the SEC or PERIPHERAL pages names it yet |
| M4.270 | - | in force | REQ-SIGN-222, REQ-SIGN-223 |
| M4.292 | - | in force | REQ-QUIC-16 |
| M4.257 | - | in force | REQ-DEP-276, REQ-SCAN-148, REQ-SCAN-149, REQ-SCAN-150 |
| M4.245 | - | in force | REQ-CRYPTO-265 |
| M4.240 | - | in force | REQ-PERM-278, REQ-PERM-279 |
| M4.273 | - | in force | REQ-CRYPTO-282, REQ-CRYPTO-283, REQ-CRYPTO-284, REQ-CRYPTO-285, REQ-PRINT-121 |
| M4.283 | - | in force | REQ-SEC-255 |
| M4.284 | - | in force | REQ-HTTP-13, REQ-HTTP-22, REQ-HTTP-26, REQ-HTTP-29, REQ-HTTP-32, REQ-HTTP-33, REQ-HTTP-35, REQ-HTTP-36 |
| M4.289 | - | in force | REQ-BOOT-214, REQ-BOOT-224, REQ-BOOT-244 |
| M4.249 | - | in force | REQ-BOOT-270 |
| M4.291 | - | in force | REQ-SEC-13, REQ-SEC-257 |
| M4.293 | - | in force | REQ-CRYPTO-281 |
| M4.294 | - | in force | REQ-QUIC-6, REQ-QUIC-17 |
| M4.299 | - | in force | REQ-QUIC-17 |
| M4.304 | - | in force | REQ-BOOT-254, REQ-BOOT-255, REQ-BOOT-256 |
| M4.326 | - | in force | REQ-BOOT-268, REQ-BOOT-269 |
| M4.336 | - | in force | REQ-CI-6252 |
| M4.344 | - | in force | REQ-TPM-37 |
| M5.1 | amended 2026-12-21 | in force | REQ-CLUSTER-2, REQ-CLUSTER-74, REQ-CLUSTER-75, REQ-CLUSTER-87, REQ-CLUSTER-88, REQ-CONTAINER-24, REQ-SIGN-40 |
| M5.2 | amended 2026-12-20 | superseded by M1.6 | REQ-CONTAINER-34 |
| M5.3 | amended 2026-12-22 | in force | REQ-CLUSTER-89, REQ-CLUSTER-251, REQ-IDENTITY-67, REQ-IDENTITY-68, REQ-IDENTITY-71, REQ-IDENTITY-120, REQ-IDENTITY-161, REQ-IDENTITY-162, REQ-IDENTITY-163, REQ-MODULE-52 |
| M5.4 | amended 2026-12-23 | in force | REQ-NET-29, REQ-NET-33, REQ-NET-35, REQ-NET-418, REQ-NET-439, REQ-NET-462, REQ-NET-548, REQ-NET-549, REQ-NET-550, REQ-NET-551, REQ-NET-552, REQ-NET-553, REQ-NET-554, REQ-NET-555, REQ-NET-556, REQ-NET-557, REQ-NET-558, REQ-NET-698 |
| M5.5 | amended 2026-12-22 | in force | REQ-CLUSTER-46, REQ-CLUSTER-54, REQ-CLUSTER-90, REQ-CLUSTER-91, REQ-CLUSTER-257, REQ-NET-281, REQ-NET-482, REQ-NET-483, REQ-NET-484, REQ-NET-559, REQ-NET-560, REQ-NET-561, REQ-NET-562, REQ-NET-563, REQ-NET-564, REQ-NET-565, REQ-NET-566, REQ-NET-567, REQ-NET-568, REQ-NET-569, REQ-NET-570, REQ-TIME-109, REQ-TIME-112, REQ-VAULT-266, REQ-VAULT-320 |
| M5.6 | amended 2026-12-20 | in force | REQ-NET-471, REQ-NET-474, REQ-NET-571, REQ-NET-572, REQ-NET-573 |
| M5.7 | amended 2026-12-22 | in force in part; superseded in part by [0207](../decisions/0207-the-time-service.md) | REQ-NET-574, REQ-TIME-69, REQ-TIME-130, REQ-TIME-132 |
| M5.8 | amended 2026-12-20 | in force | REQ-CLUSTER-55, REQ-NET-575, REQ-NET-576, REQ-NET-577, REQ-NET-578 |
| M5.9 | amended 2026-12-28 | in force | REQ-CLUSTER-1, REQ-CLUSTER-7, REQ-CLUSTER-59, REQ-CLUSTER-60, REQ-CLUSTER-92, REQ-CLUSTER-93, REQ-CLUSTER-94, REQ-CLUSTER-95, REQ-CLUSTER-96, REQ-CLUSTER-97, REQ-DATABASE-95, REQ-DATABASE-101, REQ-DATABASE-102, REQ-DATABASE-103, REQ-DATABASE-121, REQ-DATABASE-122, REQ-DATABASE-123, REQ-DATABASE-124, REQ-DATABASE-125, REQ-DATABASE-126, REQ-MODULE-55 |
| M5.10 | amended 2026-12-20 | superseded by [0063](../decisions/0063-one-machine-type.md) | REQ-STORAGE-132 |
| M5.11 | amended 2026-12-20 | in force | REQ-CLUSTER-98, REQ-CLUSTER-99, REQ-CLUSTER-100, REQ-CLUSTER-101 |
| M5.12 | amended 2026-12-20 | in force | REQ-CLUSTER-102, REQ-CLUSTER-103, REQ-CLUSTER-104, REQ-CLUSTER-105 |
| M5.13 | - | in force | REQ-CLUSTER-106, REQ-CLUSTER-107 |
| M5.14 | amended 2026-12-22 | in force | REQ-CLUSTER-75, REQ-CLUSTER-76, REQ-CLUSTER-77, REQ-CLUSTER-108, REQ-CLUSTER-109, REQ-CLUSTER-132 |
| M5.15 | - | in force | REQ-CLUSTER-5, REQ-MODULE-153, REQ-OBSERVE-151, REQ-PERIPHERAL-104 |
| M5.16 | - | in force | REQ-CLI-132, REQ-CONFIG-425, REQ-CONFIG-426 |
| M5.17 | amended 2026-12-20 | in force | REQ-CLI-133, REQ-CLUSTER-110, REQ-CLUSTER-111, REQ-CLUSTER-112, REQ-TEST-273 |
| M5.18 | amended 2026-12-22 | superseded by M19.7 | REQ-STORAGE-133 |
| M5.19 | amended 2026-12-22 | in force | REQ-CLUSTER-8, REQ-CLUSTER-113, REQ-CLUSTER-114, REQ-CLUSTER-115, REQ-DATABASE-103, REQ-DATABASE-123, REQ-DATABASE-124, REQ-DATABASE-125 |
| M5.20 | amended 2026-12-20 | in force | REQ-BUILD-352, REQ-CONFIG-13, REQ-OBSERVE-225, REQ-STORAGE-134, REQ-STORAGE-135, REQ-VAULT-248 |
| M5.21 | amended 2026-12-22 | in force | REQ-CLUSTER-116, REQ-CLUSTER-117, REQ-NET-579, REQ-NET-580 |
| M5.22 | 2026-12-20 | in force | none: a measurement that decides a design |
| M5.23 | amended 2026-12-22 | in force | REQ-CLUSTER-16, REQ-CLUSTER-118, REQ-CLUSTER-119, REQ-CLUSTER-120, REQ-CLUSTER-121, REQ-CONFIG-85, REQ-CONFIG-86, REQ-CONFIG-87, REQ-CONFIG-88, REQ-CONFIG-89, REQ-CONFIG-90, REQ-CONFIG-91, REQ-CONFIG-92, REQ-CONFIG-93, REQ-CONFIG-427 |
| M5.24 | amended 2026-12-22 | in force | REQ-CLUSTER-16, REQ-CLUSTER-17, REQ-CLUSTER-122, REQ-CONFIG-428, REQ-CONFIG-429 |
| M5.25 | - | in force | REQ-CLUSTER-123, REQ-CONFIG-430 |
| M5.26 | amended 2026-12-30 | in force | REQ-IMAGE-195, REQ-IMAGE-197, REQ-NET-811, REQ-POWER-19 |
| M5.27 | amended 2026-12-23 | in force | REQ-IMAGE-197, REQ-IMAGE-198, REQ-IMAGE-200, REQ-IMAGE-201, REQ-MODULE-153, REQ-NET-476, REQ-POWER-1, REQ-POWER-19, REQ-POWER-20 |
| M5.28 | amended 2026-12-25 | in force | REQ-NET-477, REQ-NET-581, REQ-NET-582 |
| M5.29 | amended 2026-12-23 | in force | REQ-CLUSTER-124, REQ-CRYPTO-122, REQ-DATABASE-2, REQ-DATABASE-53, REQ-DATABASE-55, REQ-DATABASE-56, REQ-DATABASE-61, REQ-DATABASE-64, REQ-DATABASE-96, REQ-DATABASE-97, REQ-DATABASE-98, REQ-DATABASE-99, REQ-DATABASE-100, REQ-DATABASE-127, REQ-DATABASE-128, REQ-DATABASE-129, REQ-DATABASE-130, REQ-DATABASE-131, REQ-DATABASE-132, REQ-DATABASE-150, REQ-DATABASE-188, REQ-DATABASE-189, REQ-DATABASE-190, REQ-DATABASE-191, REQ-DATABASE-192, REQ-DATABASE-193, REQ-DATABASE-194, REQ-DATABASE-195, REQ-DATABASE-196, REQ-DATABASE-197, REQ-DATABASE-198, REQ-DATABASE-199, REQ-IDENTITY-164 |
| M5.30 | amended 2026-12-22 | in force | REQ-BACKUP-36, REQ-BACKUP-37, REQ-BACKUP-38, REQ-CLUSTER-13, REQ-CLUSTER-14, REQ-CLUSTER-15, REQ-CLUSTER-23, REQ-CLUSTER-94, REQ-CLUSTER-125, REQ-CLUSTER-126, REQ-CLUSTER-127, REQ-CLUSTER-128, REQ-CLUSTER-129, REQ-CLUSTER-130, REQ-CLUSTER-131, REQ-CLUSTER-132, REQ-CLUSTER-193, REQ-CLUSTER-322 |
| M5.31 | amended 2026-12-20 | in force | REQ-NET-485, REQ-NET-486, REQ-NET-487, REQ-NET-583, REQ-NET-584, REQ-NET-585 |
| M5.32 | amended 2026-12-20 | in force | REQ-NET-586, REQ-NET-587 |
| M5.33 | amended 2026-12-20 | superseded by M5.87 | REQ-CLUSTER-61, REQ-CLUSTER-62, REQ-CLUSTER-64, REQ-CONFIG-431 |
| M5.34 | amended 2026-12-27 | superseded by [0311](../decisions/0311-no-plugins-and-no-webassembly.md), Q-709 | REQ-BUILD-429, REQ-CONTAINER-25, REQ-CONTAINER-28, REQ-MODULE-46, REQ-MODULE-119, REQ-SIGN-43 |
| M5.35 | amended 2026-12-27 | in force | REQ-CONTAINER-26, REQ-CONTAINER-27, REQ-CONTAINER-29, REQ-DEP-199, REQ-DEP-200, REQ-DEP-201, REQ-SIGN-41 |
| M5.36 | 2026-12-30 | superseded by [0384](../decisions/0384-kms-v2-at-the-pinned-k3s-the-plugin-s-core-and-one-protobuf-wire.md), amended 2026-12-30 | REQ-CLUSTER-133, REQ-CLUSTER-134, REQ-CLUSTER-135, REQ-CLUSTER-136, REQ-KMS-6, REQ-KMS-7, REQ-KMS-8, REQ-KMS-9, REQ-KMS-10 |
| M5.37 | amended 2026-12-29 | in force | REQ-CLUSTER-137, REQ-CLUSTER-138, REQ-CLUSTER-139, REQ-CLUSTER-140, REQ-CLUSTER-141, REQ-CLUSTER-154, REQ-KUBERNETES-8 |
| M5.38 | amended 2026-12-20 | in force | REQ-BACKUP-39, REQ-CLUSTER-142, REQ-CLUSTER-143, REQ-OBSERVE-226 |
| M5.39 | amended 2026-12-20 | superseded by [0084](../decisions/0084-the-continuity-model.md) | REQ-CLUSTER-20, REQ-CLUSTER-144 |
| M5.40 | amended 2026-12-20 | superseded by [0063](../decisions/0063-one-machine-type.md) | REQ-CLUSTER-21, REQ-STORAGE-136, REQ-STORAGE-137 |
| M5.41 | amended 2026-12-25 | in force | REQ-CLUSTER-145, REQ-DOCS-73, REQ-TEST-382 |
| M5.42 | amended 2026-12-20 | in force | REQ-NET-49, REQ-NET-58, REQ-NET-588, REQ-NET-589, REQ-NET-850 |
| M5.43 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-NET-590, REQ-NET-591, REQ-NET-592, REQ-NET-593 |
| M5.44 | amended 2026-12-20 | in force in part; superseded in part by M21.6 | REQ-NET-51, REQ-NET-57, REQ-NET-594, REQ-NET-595, REQ-NET-810, REQ-OBSERVE-227 |
| M5.45 | amended 2026-12-22 | in force in part; superseded in part by M1.8 | REQ-NET-55, REQ-NET-61, REQ-NET-596, REQ-NET-597, REQ-NET-598, REQ-NET-599, REQ-NET-651 |
| M5.46 | amended 2026-12-20 | in force in part; superseded in part by Q-570 | REQ-NET-52, REQ-NET-53 |
| M5.47 | amended 2026-12-16 | superseded by Q-492 | REQ-NET-600 |
| M5.48 | amended 2026-12-22 | in force | REQ-FIREWALL-151, REQ-NET-601 |
| M5.49 | 2026-12-22 | in force | REQ-FIREWALL-128, REQ-FIREWALL-136, REQ-FIREWALL-137, REQ-FIREWALL-149, REQ-NET-63, REQ-NET-64 |
| M5.50 | amended 2026-12-22 | in force | REQ-FIREWALL-87, REQ-FIREWALL-97 |
| M5.51 | amended 2026-12-16 | superseded by M5.72 | REQ-IDENTITY-165, REQ-NET-602 |
| M5.52 | amended 2026-12-16 | in force | REQ-NET-603, REQ-TEST-383 |
| M5.53 | amended 2026-12-25 | in force in part; superseded in part by Q-496 | REQ-NET-67, REQ-NET-81, REQ-NET-83, REQ-NET-89, REQ-NET-93, REQ-SCAN-84, REQ-SCAN-85, REQ-SCAN-86, REQ-SCAN-87, REQ-SCAN-88 |
| M5.54 | amended 2026-12-20 | in force in part; superseded in part by Q-569 | REQ-NET-88, REQ-NET-604, REQ-NET-605, REQ-NET-606, REQ-SCAN-89 |
| M5.55 | amended 2026-12-16 | in force | REQ-FIREWALL-99, REQ-FIREWALL-102, REQ-FIREWALL-113, REQ-FIREWALL-122, REQ-SCAN-90 |
| M5.56 | - | in force | REQ-FIREWALL-123, REQ-SCAN-91 |
| M5.57 | - | in force | REQ-FIREWALL-98 |
| M5.58 | amended 2026-12-28 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md), Q-495 | REQ-BUILD-430, REQ-BUILD-431, REQ-BUILD-432, REQ-BUILD-433, REQ-BUILD-434, REQ-FIREWALL-82, REQ-FIREWALL-179, REQ-FIREWALL-180, REQ-FIREWALL-181, REQ-SIGN-33 |
| M5.59 | - | in force | REQ-FIREWALL-98, REQ-NET-607 |
| M5.60 | amended 2026-12-20 | in force | REQ-FIREWALL-175, REQ-NET-608 |
| M5.61 | amended 2026-12-22 | in force | REQ-FIREWALL-176, REQ-FIREWALL-177, REQ-FIREWALL-178, REQ-NET-528, REQ-NET-609, REQ-NET-610, REQ-NET-633 |
| M5.62 | amended 2026-12-27 | in force | REQ-CLUSTER-83, REQ-FIREWALL-83, REQ-FLEET-138, REQ-FLEET-139, REQ-UPDATE-164 |
| M5.63 | amended 2026-12-20 | in force | REQ-BUILD-403, REQ-BUILD-486, REQ-CRYPTO-181, REQ-CRYPTO-182, REQ-CRYPTO-183, REQ-CRYPTO-260, REQ-NET-510, REQ-NET-511, REQ-NET-512, REQ-NET-525, REQ-NET-526, REQ-NET-527, REQ-NET-611, REQ-NET-612, REQ-NET-613 |
| M5.64 | amended 2026-12-16 | in force | REQ-CONFIG-432, REQ-FIREWALL-52, REQ-FIREWALL-54, REQ-NET-614 |
| M5.65 | - | in force | REQ-CLUSTER-146, REQ-MODULE-154 |
| M5.66 | - | in force | none: a decision record of research findings, bookkeeping alone |
| M5.67 | amended 2026-12-22 | in force | REQ-CONFIG-175, REQ-CONFIG-719, REQ-NET-495, REQ-NET-615, REQ-NET-616, REQ-NET-617, REQ-NET-618, REQ-NET-619 |
| M5.68 | - | in force | REQ-NET-254, REQ-NET-255, REQ-NET-281, REQ-NET-497, REQ-NET-620, REQ-NET-621 |
| M5.69 | amended 2026-12-22 | in force | REQ-DOCS-74, REQ-DOCS-75, REQ-FIREWALL-72 |
| M5.70 | 2026-12-28 | superseded by [0402](../decisions/0402-atomos-s-own-intrusion-detection-engine-replaces-suricata.md) | none: dropped, one program of the engine serves every network; the requirements it carried cite decision 0402 now |
| M5.71 | - | in force | REQ-FIREWALL-71, REQ-NET-62, REQ-NET-496 |
| M5.72 | amended 2026-12-28 | in force | REQ-IDENTITY-166, REQ-IDENTITY-167, REQ-NET-59, REQ-NET-60, REQ-NET-491, REQ-NET-492, REQ-NET-493, REQ-NET-498, REQ-NET-499, REQ-NET-502, REQ-NET-503, REQ-NET-504, REQ-NET-505, REQ-NET-622, REQ-NET-623, REQ-NET-812, REQ-NET-813, REQ-NET-814, REQ-NET-815, REQ-NET-816, REQ-NET-817, REQ-NET-818, REQ-NET-819, REQ-NET-820, REQ-NET-821, REQ-NET-822, REQ-NET-823, REQ-NET-824, REQ-NET-825, REQ-NET-828, REQ-NET-829 |
| M5.73 | amended 2026-12-28 | in force | REQ-DOCS-76, REQ-IDENTITY-168, REQ-NET-500, REQ-NET-501, REQ-NET-624, REQ-NET-655 |
| M5.74 | - | in force | REQ-FIREWALL-190, REQ-IDENTITY-169, REQ-NET-502, REQ-OBSERVE-191 |
| M5.75 | - | in force | REQ-FIREWALL-72, REQ-TEST-384 |
| M5.76 | amended 2026-12-28 | in force | none: spikes whose findings inform other rows |
| M5.77 | amended 2026-12-28 | in force | REQ-FIREWALL-183, REQ-SCAN-92 |
| M5.78 | amended 2026-12-28 | in force | REQ-FIREWALL-82, REQ-FIREWALL-184, REQ-FIREWALL-185, REQ-FIREWALL-186 |
| M5.79 | amended 2026-12-28 | in force in part; superseded in part by Q-570 | REQ-FIREWALL-188, REQ-SCAN-93, REQ-SCAN-94 |
| M5.80 | - | in force | REQ-OBSERVE-228 |
| M5.81 | 2026-12-28 | superseded by [0402](../decisions/0402-atomos-s-own-intrusion-detection-engine-replaces-suricata.md), M5.264 | REQ-FIREWALL-179, REQ-FIREWALL-185, REQ-FIREWALL-188, REQ-TEST-385 |
| M5.82 | - | in force | REQ-FIREWALL-189 |
| M5.83 | 2026-12-28 | superseded by [0402](../decisions/0402-atomos-s-own-intrusion-detection-engine-replaces-suricata.md) | REQ-DEP-202 |
| M5.84 | amended 2026-12-21 | in force in part; superseded in part by M0.68 | REQ-CLUSTER-147, REQ-CLUSTER-148, REQ-DATABASE-1, REQ-DATABASE-54, REQ-DATABASE-55, REQ-DATABASE-75, REQ-DATABASE-133, REQ-DATABASE-134, REQ-DATABASE-135 |
| M5.85 | - | in force | REQ-CLUSTER-149, REQ-DATABASE-20, REQ-DATABASE-76, REQ-DATABASE-136 |
| M5.86 | amended 2026-12-21 | superseded by M5.141 | REQ-CLUSTER-150, REQ-DATABASE-137 |
| M5.87 | amended 2026-12-23 | in force | REQ-CLUSTER-61, REQ-CLUSTER-63, REQ-CLUSTER-151, REQ-CLUSTER-152, REQ-CONFIG-433, REQ-CONFIG-434, REQ-CONFIG-435, REQ-DATABASE-77, REQ-UPDATE-237 |
| M5.88 | amended 2026-12-30 | in force | REQ-CLUSTER-153, REQ-CONTAINER-22, REQ-SEC-161, REQ-SEC-162 |
| M5.89 | - | in force | REQ-CLUSTER-154, REQ-CLUSTER-155, REQ-CLUSTER-156 |
| M5.90 | amended 2026-12-27 | in force in part; superseded in part by [0158](../decisions/0158-the-postgresql-pooler.md) | REQ-CLUSTER-157, REQ-CLUSTER-158, REQ-CLUSTER-159, REQ-CRYPTO-184, REQ-DATABASE-115 |
| M5.91 | amended 2026-12-21 | in force | REQ-CLUSTER-160, REQ-CONFIG-436, REQ-DATABASE-57, REQ-DATABASE-73, REQ-DATABASE-103 |
| M5.92 | amended 2026-12-22 | in force | REQ-CLUSTER-161, REQ-CRYPTO-185, REQ-NET-625, REQ-NET-626 |
| M5.93 | - | in force | REQ-CLUSTER-162, REQ-CRYPTO-195, REQ-IDENTITY-170, REQ-IDENTITY-171, REQ-IDENTITY-172 |
| M5.94 | - | in force | REQ-CLUSTER-163, REQ-IDENTITY-173, REQ-IDENTITY-174, REQ-IDENTITY-175 |
| M5.95 | - | in force | REQ-CLUSTER-164, REQ-IDENTITY-176, REQ-IDENTITY-177 |
| M5.96 | - | in force | REQ-CLUSTER-165, REQ-CLUSTER-166 |
| M5.97 | amended 2026-12-20 | in force in part; superseded in part by Q-497 | REQ-CLUSTER-167, REQ-OBSERVE-229, REQ-OBSERVE-230 |
| M5.98 | - | in force | none: a measurement record of a component not adopted |
| M5.99 | amended 2026-12-28 | in force | REQ-OBSERVE-231, REQ-OBSERVE-232, REQ-OBSERVE-233 |
| M5.100 | - | in force | REQ-IDENTITY-178, REQ-OBSERVE-177, REQ-OBSERVE-234, REQ-PERM-165 |
| M5.101 | - | in force | REQ-CLUSTER-168, REQ-CLUSTER-169, REQ-CLUSTER-170, REQ-CRYPTO-186 |
| M5.102 | amended 2026-12-20 | in force | REQ-CLUSTER-171, REQ-TEST-386 |
| M5.103 | - | in force | REQ-CLUSTER-172, REQ-DOCS-77 |
| M5.104 | - | in force | REQ-CLUSTER-173, REQ-CRYPTO-187, REQ-NET-627 |
| M5.105 | amended 2026-12-27 | in force | REQ-CLUSTER-174, REQ-CLUSTER-175, REQ-SCAN-95 |
| M5.106 | amended 2026-12-21 | in force | REQ-CLUSTER-176, REQ-CRYPTO-121, REQ-CRYPTO-188, REQ-DATABASE-57, REQ-DATABASE-138 |
| M5.107 | - | in force | REQ-OBSERVE-235, REQ-OBSERVE-236 |
| M5.108 | - | in force | REQ-CLUSTER-177, REQ-FLEET-140 |
| M5.109 | amended 2026-12-27 | in force | REQ-CLUSTER-178, REQ-CLUSTER-179, REQ-CLUSTER-180, REQ-CLUSTER-181, REQ-CLUSTER-182, REQ-CRYPTO-189, REQ-FLEET-196 |
| M5.110 | - | in force | REQ-CLUSTER-183, REQ-CRYPTO-190, REQ-CRYPTO-191, REQ-OBSERVE-166, REQ-OBSERVE-167 |
| M5.111 | - | in force | REQ-CLUSTER-184, REQ-CRYPTO-192 |
| M5.112 | - | in force | REQ-CLUSTER-185, REQ-CLUSTER-186, REQ-FORMAT-169 |
| M5.113 | - | in force | REQ-CLUSTER-187, REQ-OBSERVE-237, REQ-OBSERVE-238, REQ-SEC-163 |
| M5.114 | dropped 2026-12-30 | superseded by [0127](../decisions/0127-volumes-replicated-by-atomos.md) | REQ-CLUSTER-24, REQ-CLUSTER-29, REQ-CLUSTER-53, REQ-CLUSTER-188, REQ-CLUSTER-189, REQ-CLUSTER-190, REQ-CLUSTER-192 |
| M5.115 | amended 2026-12-30 | in force | REQ-CLUSTER-193, REQ-TEST-387 |
| M5.116 | amended 2026-12-20 | in force | REQ-BACKUP-45, REQ-CLUSTER-71, REQ-CLUSTER-194, REQ-CONFIG-437, REQ-CONFIG-438, REQ-STORAGE-77, REQ-STORAGE-138 |
| M5.117 | - | in force | REQ-CLUSTER-195, REQ-CLUSTER-196, REQ-CONFIG-439, REQ-CONFIG-440, REQ-VM-33 |
| M5.118 | - | in force | REQ-CLUSTER-197, REQ-FLEET-141 |
| M5.119 | amended 2026-12-22 | in force | REQ-CLUSTER-198, REQ-CLUSTER-199, REQ-CLUSTER-200 |
| M5.120 | amended 2026-12-22 | in force in part; superseded in part by Q-622 | REQ-CLUSTER-44, REQ-CLUSTER-70, REQ-CLUSTER-84, REQ-CLUSTER-201, REQ-FIREWALL-85, REQ-NET-387, REQ-NET-563, REQ-NET-628, REQ-NET-629, REQ-TIME-121 |
| M5.121 | amended 2026-12-26 | in force | none: writing decision records and amendment notes, bookkeeping |
| M5.122 | - | in force | REQ-CLUSTER-50, REQ-NET-630 |
| M5.123 | amended 2026-12-23 | in force | REQ-CRYPTO-137, REQ-NET-507, REQ-NET-508, REQ-NET-509, REQ-NET-631 |
| M5.124 | - | in force | REQ-FIREWALL-73, REQ-FIREWALL-74, REQ-OBSERVE-240, REQ-SERVICES-16, REQ-SERVICES-18 |
| M5.125 | - | in force | REQ-FIREWALL-75, REQ-FIREWALL-76, REQ-NET-632, REQ-SERVICES-16, REQ-SERVICES-18 |
| M5.126 | - | in force | REQ-CONFIG-441, REQ-FIREWALL-77 |
| M5.127 | - | in force | REQ-FIREWALL-80, REQ-FIREWALL-81, REQ-FIREWALL-185, REQ-FIREWALL-186, REQ-FIREWALL-187, REQ-FLEET-31, REQ-SEC-164, REQ-SEC-165, REQ-SEC-166, REQ-SEC-167 |
| M5.128 | - | in force | REQ-FIREWALL-78 |
| M5.129 | - | in force | REQ-FIREWALL-79, REQ-OBSERVE-239 |
| M5.130 | - | in force | REQ-NET-633, REQ-NET-634 |
| M5.131 | - | in force | REQ-CONFIG-442, REQ-FIREWALL-159, REQ-NET-52, REQ-NET-514, REQ-NET-515, REQ-NET-635 |
| M5.132 | - | in force | REQ-CRYPTO-11, REQ-CRYPTO-139, REQ-NET-528 |
| M5.133 | amended 2026-12-22 | superseded by M5.151 | REQ-CRYPTO-193, REQ-DEP-203, REQ-MODULE-130, REQ-NET-524, REQ-NET-636, REQ-TIME-58 |
| M5.135 | - | in force | REQ-DATABASE-139, REQ-DATABASE-140, REQ-DATABASE-141 |
| M5.136 | - | in force | REQ-CRYPTO-194, REQ-DATABASE-142 |
| M5.137 | - | in force | REQ-SYSCALL-64 |
| M5.138 | - | in force | REQ-DATABASE-3, REQ-DATABASE-10, REQ-DATABASE-35, REQ-DATABASE-45, REQ-DATABASE-60 |
| M5.139 | - | in force | REQ-DATABASE-113, REQ-DATABASE-143, REQ-DATABASE-144, REQ-DATABASE-145, REQ-DATABASE-146, REQ-DATABASE-147 |
| M5.140 | - | in force | REQ-CRYPTO-195, REQ-DATABASE-49, REQ-DATABASE-59, REQ-DATABASE-114, REQ-DATABASE-148, REQ-IDENTITY-179 |
| M5.141 | - | in force | REQ-CLUSTER-202, REQ-DATABASE-110, REQ-DATABASE-111, REQ-DATABASE-149 |
| M5.142 | - | in force | REQ-CLUSTER-203, REQ-DATABASE-74, REQ-DATABASE-109, REQ-DATABASE-112, REQ-DATABASE-150 |
| M5.143 | - | in force | REQ-DATABASE-57, REQ-DATABASE-108, REQ-DATABASE-151, REQ-NET-637 |
| M5.144 | - | in force | REQ-CONFIG-443, REQ-DATABASE-152 |
| M5.145 | - | in force | REQ-DATABASE-153, REQ-TEST-388 |
| M5.146 | - | in force | REQ-DATABASE-154 |
| M5.147 | - | in force | REQ-DATABASE-51, REQ-DATABASE-155, REQ-TEST-389 |
| M5.148 | - | in force | REQ-SEC-168 |
| M5.149 | - | in force | REQ-CLUSTER-204, REQ-DATABASE-2, REQ-DATABASE-58 |
| M5.158 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-361, REQ-BUILD-435, REQ-BUILD-436, REQ-IMAGE-202, REQ-TIME-70, REQ-TIME-72 |
| M5.159 | - | in force | REQ-DEP-204, REQ-FIREWALL-153, REQ-SYSCALL-105 |
| M5.160 | - | in force | REQ-CLUSTER-67, REQ-CLUSTER-68, REQ-FIREWALL-84, REQ-MODULE-155 |
| M5.162 | - | in force | REQ-CONFIG-445, REQ-FIREWALL-191, REQ-NET-639 |
| M5.165 | amended 2026-12-27 | superseded by M5.200 | REQ-CONTAINER-35, REQ-FLEET-142, REQ-SIGN-44 |
| M5.166 | - | in force | REQ-NET-640, REQ-NET-641, REQ-SEC-169 |
| M5.196 | - | in force | REQ-FIREWALL-196, REQ-FIREWALL-197, REQ-FIREWALL-198 |
| M5.200 | - | in force | REQ-CLUSTER-316, REQ-CONTAINER-80, REQ-CONTAINER-81, REQ-CONTAINER-82, REQ-CONTAINER-83, REQ-CONTAINER-99, REQ-SIGN-44 |
| M5.201 | - | in force | REQ-CONTAINER-84, REQ-CONTAINER-85, REQ-CONTAINER-86, REQ-FLEET-336, REQ-FLEET-337 |
| M5.202 | - | in force | REQ-BACKUP-190, REQ-BACKUP-191, REQ-CONTAINER-87, REQ-CONTAINER-88, REQ-CONTAINER-89 |
| M5.203 | - | in force | REQ-CLUSTER-317, REQ-CONTAINER-90 |
| M5.204 | - | in force | REQ-CLUSTER-318, REQ-CONTAINER-91 |
| M5.205 | - | in force | REQ-CONTAINER-92, REQ-CONTAINER-93, REQ-CONTAINER-94, REQ-CONTAINER-99, REQ-IMAGE-354, REQ-IMAGE-355 |
| M5.206 | - | in force | REQ-CONTAINER-95, REQ-CONTAINER-96, REQ-CONTAINER-97, REQ-CONTAINER-98, REQ-SIGN-213, REQ-SIGN-214 |
| M5.207 | - | in force | REQ-CONTAINER-99, REQ-TEST-868 |
| M5.216 | - | in force | none: no requirement of the SECRETS or CLUSTER pages names it yet |
| M5.217 | - | in force | none: no requirement of the SECRETS or CLUSTER pages names it yet |
| M5.218 | amended 2026-12-26 | in force | none: no requirement of the TEST or CLUSTER pages names it yet |
| M5.223 | - | in force | REQ-FORMAT-271, REQ-FORMAT-272, REQ-FORMAT-273, REQ-FORMAT-274, REQ-FORMAT-275, REQ-FORMAT-276, REQ-FORMAT-277 |
| M5.248 | - | in force | REQ-UNBOUND-19, REQ-UNBOUND-23 |
| M5.252 | - | in force | REQ-IDS-1, REQ-IDS-2, REQ-IDS-3, REQ-IDS-4, REQ-IDS-5, REQ-IDS-6, REQ-IDS-7, REQ-IDS-8, REQ-IDS-9, REQ-IDS-10, REQ-IDS-11 |
| M5.254 | - | in force | REQ-PATTERN-1, REQ-PATTERN-2, REQ-PATTERN-3, REQ-PATTERN-4, REQ-PATTERN-5, REQ-PATTERN-6, REQ-PATTERN-7, REQ-PATTERN-8, REQ-PATTERN-9 |
| M5.255 | - | in force | none: no requirement of the IDS page names it yet |
| M5.256 | - | in force | REQ-IDS-12, REQ-IDS-13, REQ-IDS-14, REQ-IDS-15, REQ-IDS-16, REQ-IDS-17, REQ-IDS-18, REQ-IDS-19, REQ-IDS-20, REQ-IDS-21, REQ-IDS-22, REQ-SYSCALL-114 |
| M5.257 | - | in force | none: no requirement of the IDS page names it yet |
| M5.258 | - | in force | REQ-IDS-23, REQ-IDS-24, REQ-IDS-25, REQ-IDS-26, REQ-IDS-27, REQ-IDS-28, REQ-IDS-29, REQ-IDS-30, REQ-IDS-31, REQ-IDS-32 |
| M5.259 | - | in force | none: no requirement of the IDS page names it yet |
| M5.260 | - | in force | none: no requirement of the IDS page names it yet |
| M5.261 | - | in force | none: no requirement of the IDS page names it yet |
| M5.262 | - | superseded by [0402](../decisions/0402-atomos-s-own-intrusion-detection-engine-replaces-suricata.md) | none: not taken, the engine stays passive (decision 0402, the owner's answer to O1) |
| M5.263 | - | in force | none: no requirement of the IDS page names it yet |
| M5.264 | - | in force | none: no requirement of the IDS page names it yet |
| M5.265 | - | in force | none: no requirement of the IDS page names it yet |
| M5.266 | - | in force | none: no requirement of the IDS page names it yet |
| M5.269 | - | in force | none: no requirement of the NET or IDS pages names it yet |
| M5.272 | 2026-12-28 | in force | REQ-CLUSTER-320 |
| M5.275 | - | in force | none: no requirement of the NET page names it yet |
| M5.281 | - | in force | REQ-NET-844 |
| M5.285 | - | in force | REQ-IDS-39, REQ-IDS-40, REQ-IDS-41, REQ-IDS-42, REQ-NET-56, REQ-NET-258, REQ-NET-262, REQ-NET-270, REQ-NET-853, REQ-OBSERVE-393, REQ-SYSCALL-126 |
| M5.286 | - | in force | REQ-CLUSTER-249, REQ-STORAGE-71, REQ-TEST-387 |
| M5.287 | - | in force | REQ-CI-6221, REQ-FORMAT-288, REQ-FORMAT-289, REQ-NET-863, REQ-NET-864, REQ-NET-865, REQ-NET-866 |
| M6.1 | amended 2026-12-23 | superseded by M6.5 | REQ-BUILD-437, REQ-IDENTITY-180 |
| M6.2 | amended 2026-12-23 | superseded by M6.9 | REQ-CLUSTER-207, REQ-IDENTITY-180 |
| M6.3 | amended 2026-12-23 | superseded by M6.14 | REQ-IDENTITY-180, REQ-IDENTITY-181 |
| M6.4 | amended 2026-12-23 | superseded by M6.15 | REQ-IDENTITY-180, REQ-OBSERVE-248 |
| M6.5 | amended 2026-12-22 | in force | REQ-DEP-124, REQ-DEP-205, REQ-IDENTITY-86, REQ-IDENTITY-88, REQ-IDENTITY-182, REQ-IDENTITY-183, REQ-IDENTITY-213 |
| M6.6 | amended 2026-12-23 | in force | REQ-IDENTITY-88, REQ-IDENTITY-182, REQ-IDENTITY-184, REQ-IDENTITY-185, REQ-IDENTITY-186, REQ-LOGIN-1 |
| M6.7 | amended 2026-12-22 | in force in part; superseded in part by [0074](../decisions/0074-the-cryptography-crate.md) | REQ-CRYPTO-196, REQ-CRYPTO-197, REQ-DEP-124, REQ-DEP-205, REQ-IDENTITY-187 |
| M6.8 | amended 2026-12-22 | in force | REQ-CI-415, REQ-CI-440, REQ-IDENTITY-188 |
| M6.9 | amended 2026-12-22 | in force in part; superseded in part by Q-346 | REQ-CLUSTER-58, REQ-CLUSTER-208, REQ-DATABASE-93, REQ-IDENTITY-89, REQ-IDENTITY-189, REQ-IDENTITY-190 |
| M6.10 | - | in force | REQ-IDENTITY-191, REQ-PERM-164 |
| M6.11 | amended 2026-12-20 | in force | REQ-FLEET-99, REQ-FLEET-100, REQ-IDENTITY-85, REQ-IDENTITY-124, REQ-IDENTITY-125, REQ-IDENTITY-191, REQ-IDENTITY-192, REQ-IDENTITY-193, REQ-IDENTITY-194 |
| M6.12 | - | in force | REQ-IDENTITY-195 |
| M6.13 | - | in force | REQ-IDENTITY-196 |
| M6.14 | - | in force | REQ-IDENTITY-197, REQ-LOGIN-68 |
| M6.15 | amended 2026-12-22 | in force in part; superseded in part by Q-475 | REQ-IDENTITY-101, REQ-IDENTITY-102, REQ-IDENTITY-103, REQ-IDENTITY-176, REQ-IDENTITY-198, REQ-OBSERVE-177, REQ-OBSERVE-178, REQ-OBSERVE-249, REQ-OBSERVE-250 |
| M6.16 | amended 2026-12-23 | in force | REQ-IDENTITY-199 |
| M6.17 | - | in force | REQ-IDENTITY-200 |
| M6.18 | amended 2026-12-13 | in force | REQ-FLEET-143, REQ-FLEET-144, REQ-IDENTITY-95, REQ-IDENTITY-96, REQ-IDENTITY-97, REQ-IDENTITY-98, REQ-IDENTITY-99, REQ-IDENTITY-100, REQ-IDENTITY-201 |
| M6.19 | - | in force | REQ-CLI-109, REQ-CLI-134, REQ-IDENTITY-202 |
| M6.20 | amended 2026-12-20 | in force in part; superseded in part by M21.4 | REQ-IDENTITY-203, REQ-NET-644, REQ-NET-645 |
| M6.21 | - | in force | REQ-CRYPTO-198, REQ-IDENTITY-204 |
| M6.22 | - | in force | REQ-IDENTITY-205 |
| M6.23 | - | in force | REQ-BACKUP-86, REQ-IDENTITY-206 |
| M6.24 | - | in force | REQ-CONTAINER-36, REQ-IDENTITY-87, REQ-IDENTITY-93, REQ-IDENTITY-207 |
| M6.25 | amended 2026-12-23 | in force in part; superseded in part by Q-645 | REQ-IDENTITY-41, REQ-IDENTITY-42, REQ-IDENTITY-108, REQ-IDENTITY-109, REQ-IDENTITY-110, REQ-IDENTITY-112, REQ-IDENTITY-208, REQ-IDENTITY-209, REQ-IDENTITY-210, REQ-PERM-14 |
| M6.26 | amended 2026-12-22 | in force in part; superseded in part by Q-514 | REQ-IDENTITY-111, REQ-IDENTITY-211, REQ-IDENTITY-212 |
| M6.27 | amended 2026-12-30 | in force | REQ-BOOT-262, REQ-BOOT-263, REQ-BOOT-265, REQ-BOOT-267, REQ-IDENTITY-43, REQ-LOGIN-27, REQ-LOGIN-58, REQ-SECRETS-17, REQ-STORAGE-139, REQ-STORAGE-140, REQ-STORAGE-141, REQ-STORAGE-142, REQ-STORAGE-143, REQ-VAULT-98, REQ-VAULT-356 |
| M6.28 | amended 2026-12-23 | in force | REQ-IDENTITY-185, REQ-IDENTITY-213, REQ-LOGIN-1, REQ-LOGIN-2, REQ-LOGIN-3, REQ-LOGIN-5, REQ-LOGIN-6, REQ-LOGIN-7, REQ-LOGIN-8, REQ-LOGIN-12, REQ-LOGIN-13, REQ-LOGIN-14, REQ-LOGIN-15, REQ-LOGIN-16, REQ-LOGIN-21, REQ-LOGIN-25, REQ-LOGIN-30, REQ-LOGIN-32, REQ-LOGIN-46 |
| M6.29 | amended 2026-12-23 | in force | REQ-LOGIN-22, REQ-LOGIN-23, REQ-LOGIN-24, REQ-LOGIN-29, REQ-LOGIN-31, REQ-LOGIN-34, REQ-LOGIN-137 |
| M6.30 | amended 2026-12-23 | in force | REQ-CI-607, REQ-CRYPTO-199, REQ-LOGIN-28 |
| M6.39 | - | in force | REQ-CONFIG-721, REQ-PERM-183, REQ-PERM-276 |
| M6.45 | - | in force | REQ-PERM-295 |
| M7.1 | amended 2026-12-20 | in force in part; superseded in part by Q-366 | REQ-OBSERVE-19, REQ-OBSERVE-154, REQ-OBSERVE-156 |
| M7.2 | - | in force | REQ-OBSERVE-292, REQ-OBSERVE-381, REQ-OBSERVE-382, REQ-OBSERVE-383 |
| M7.3 | amended 2026-12-22 | in force | REQ-OBSERVE-139, REQ-OBSERVE-140, REQ-OBSERVE-141, REQ-OBSERVE-149, REQ-OBSERVE-150 |
| M7.4 | - | in force | REQ-OBSERVE-294 |
| M7.5 | amended 2026-12-22 | in force | REQ-CONFIG-633, REQ-CRYPTO-225, REQ-CRYPTO-226, REQ-IDENTITY-44, REQ-IDENTITY-45, REQ-OBSERVE-39, REQ-OBSERVE-41, REQ-OBSERVE-50, REQ-OBSERVE-54, REQ-OBSERVE-155, REQ-OBSERVE-156, REQ-OBSERVE-295, REQ-OBSERVE-296, REQ-STORAGE-52, REQ-TESTIMAGE-4, REQ-VM-52 |
| M7.6 | amended 2026-12-23 | in force in part; superseded in part by Q-512 | REQ-CRYPTO-226, REQ-IDENTITY-50, REQ-OBSERVE-20, REQ-OBSERVE-144, REQ-OBSERVE-152, REQ-OBSERVE-173, REQ-OBSERVE-176, REQ-OBSERVE-179, REQ-OBSERVE-297, REQ-OBSERVE-298, REQ-OBSERVE-299, REQ-OBSERVE-300 |
| M7.7 | amended 2026-12-20 | in force | REQ-OBSERVE-301, REQ-OBSERVE-302, REQ-OBSERVE-303 |
| M7.8 | - | in force | REQ-OBSERVE-304 |
| M7.9 | - | in force | REQ-CLI-242 |
| M7.10 | amended 2026-12-12 | superseded by M6.16 | REQ-IDENTITY-290 |
| M7.11 | amended 2026-12-14 | in force | REQ-OBSERVE-148, REQ-STORAGE-100, REQ-STORAGE-315, REQ-STORAGE-316, REQ-STORAGE-317, REQ-STORAGE-318 |
| M7.12 | - | in force | REQ-OBSERVE-305, REQ-OBSERVE-307, REQ-OBSERVE-320, REQ-SEC-119, REQ-STORAGE-102 |
| M7.13 | amended 2026-12-20 | in force | REQ-OBSERVE-306 |
| M7.14 | amended 2026-12-16 | in force | REQ-OBSERVE-157, REQ-OBSERVE-180, REQ-OBSERVE-182 |
| M7.15 | - | in force | REQ-OBSERVE-158, REQ-OBSERVE-201, REQ-STORAGE-319 |
| M7.16 | - | in force | REQ-OBSERVE-1, REQ-OBSERVE-2, REQ-OBSERVE-3, REQ-OBSERVE-4, REQ-OBSERVE-5, REQ-OBSERVE-6, REQ-OBSERVE-7, REQ-OBSERVE-8, REQ-OBSERVE-105, REQ-OBSERVE-141, REQ-OBSERVE-307, REQ-OBSERVE-367, REQ-OBSERVE-368 |
| M7.17 | amended 2026-12-15 | in force | REQ-FIREWALL-120, REQ-OBSERVE-182, REQ-OBSERVE-308 |
| M7.18 | - | in force | REQ-CLI-243, REQ-FLEET-229, REQ-OBSERVE-105, REQ-OBSERVE-106, REQ-OBSERVE-187, REQ-OBSERVE-369, REQ-OBSERVE-370, REQ-OBSERVE-371, REQ-OBSERVE-372, REQ-OBSERVE-373, REQ-OBSERVE-374, REQ-OBSERVE-375 |
| M7.19 | amended 2026-12-28 | in force | REQ-OBSERVE-274, REQ-OBSERVE-309, REQ-OBSERVE-310, REQ-PERM-161 |
| M7.20 | - | in force | REQ-OBSERVE-181 |
| M7.21 | - | in force | REQ-OBSERVE-311 |
| M7.22 | - | in force | REQ-OBSERVE-183 |
| M7.23 | - | in force | REQ-OBSERVE-182, REQ-OBSERVE-268, REQ-OBSERVE-312 |
| M7.24 | amended 2026-12-22 | in force | REQ-OBSERVE-152, REQ-OBSERVE-153, REQ-OBSERVE-180, REQ-OBSERVE-182, REQ-OBSERVE-184, REQ-OBSERVE-188, REQ-OBSERVE-189, REQ-OBSERVE-313 |
| M7.25 | amended 2026-12-23 | in force in part; superseded in part by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) | REQ-OBSERVE-185, REQ-OBSERVE-314 |
| M7.26 | amended 2026-12-28 | in force in part; superseded in part by M23.7 | REQ-CLUSTER-286, REQ-CLUSTER-287, REQ-CLUSTER-288 |
| M7.27 | - | in force | REQ-CLI-244, REQ-FLEET-41, REQ-OBSERVE-186, REQ-OBSERVE-315 |
| M7.28 | - | in force | REQ-OBSERVE-182, REQ-TEST-602, REQ-TEST-603 |
| M5.151 | - | in force | REQ-DEP-125, REQ-TIME-2, REQ-TIME-4, REQ-TIME-9, REQ-TIME-10, REQ-TIME-34, REQ-TIME-133, REQ-TIME-134 |
| M7.29 | - | in force | REQ-BOOT-128, REQ-UPDATE-65 |
| M7.30 | amended 2026-12-20 | superseded by [0086](../decisions/0086-xdp-and-the-dhcp-limit.md) | REQ-NET-65, REQ-NET-764 |
| M7.31 | - | in force | REQ-MODULE-236 |
| M7.32 | amended 2026-12-20 | superseded by M17.18 | REQ-OBSERVE-192, REQ-OBSERVE-316 |
| M7.33 | amended 2026-12-20 | in force | REQ-BOOT-52, REQ-BOOT-141, REQ-BOOT-142, REQ-BOOT-143, REQ-BOOT-145, REQ-UPDATE-46, REQ-UPDATE-48 |
| M7.34 | amended 2026-12-23 | in force | REQ-BOOT-126, REQ-FIREWALL-86, REQ-NET-394, REQ-NET-506, REQ-NET-565, REQ-TIME-119, REQ-VAULT-83, REQ-VAULT-84, REQ-VAULT-138 |
| M7.35 | - | in force | REQ-NET-765, REQ-STORAGE-320 |
| M7.36 | - | in force | REQ-MODULE-237, REQ-NET-766 |
| M7.37 | amended 2026-12-22 | superseded by M0.31 | REQ-BOOT-159, REQ-STORAGE-124 |
| M7.38 | amended 2026-12-22 | superseded by M7.3 | REQ-OBSERVE-293 |
| M7.39 | - | in force | REQ-BOOT-160 |
| M7.40 | - | in force | REQ-CLUSTER-289, REQ-NET-767 |
| M7.41 | - | in force | REQ-TIME-140 |
| M7.42 | - | in force | REQ-NET-768 |
| M7.43 | - | in force | REQ-NET-769 |
| M7.44 | amended 2026-12-22 | in force in part; superseded in part by [0127](../decisions/0127-volumes-replicated-by-atomos.md) | REQ-CLUSTER-290, REQ-CLUSTER-291, REQ-CLUSTER-292, REQ-CLUSTER-293 |
| M7.45 | - | in force | REQ-TEST-604 |
| M7.46 | - | in force | REQ-MODULE-238 |
| M7.47 | amended 2026-12-20 | superseded by Q-514 | REQ-OBSERVE-317, REQ-OBSERVE-318 |
| M7.48 | amended 2026-12-22 | in force | REQ-OBSERVE-56, REQ-OBSERVE-295, REQ-OBSERVE-319, REQ-VM-52 |
| M7.49 | amended 2026-12-22 | in force | REQ-BOOT-58, REQ-OBSERVE-62, REQ-OBSERVE-63, REQ-OBSERVE-64, REQ-OBSERVE-65, REQ-OBSERVE-66, REQ-OBSERVE-264, REQ-OBSERVE-320 |
| M7.50 | amended 2026-12-20 | in force | REQ-CLUSTER-49, REQ-NET-391, REQ-NET-392, REQ-OBSERVE-321 |
| M7.51 | - | in force in part; superseded in part by [0295](../decisions/0295-the-journal-kept-by-the-clock-as-set.md) | REQ-CONFIG-106, REQ-CONFIG-118, REQ-CONFIG-189, REQ-CONFIG-190, REQ-CONFIG-191, REQ-CONFIG-192, REQ-CONFIG-193, REQ-CONFIG-634, REQ-OBSERVE-58, REQ-OBSERVE-59, REQ-OBSERVE-61, REQ-OBSERVE-297, REQ-OBSERVE-322, REQ-OBSERVE-323, REQ-TIME-22, REQ-TIME-78, REQ-TIME-141 |
| M7.52 | - | in force | REQ-IMAGE-296, REQ-OBSERVE-68 |
| M7.53 | - | in force | REQ-OBSERVE-324, REQ-OBSERVE-325 |
| M7.55 | - | in force | REQ-OBSERVE-326 |
| M7.101 | - | in force | REQ-OBSERVE-381, REQ-OBSERVE-382, REQ-OBSERVE-383 |
| M7.110 | - | in force | REQ-OBSERVE-389, REQ-OBSERVE-390 |
| M7.111 | - | in force | REQ-OBSERVE-391 |
| M8.1 | amended 2026-12-12 | superseded by Q-367 | REQ-INSTALL-118, REQ-STORAGE-101 |
| M8.2 | amended 2026-12-22 | in force | REQ-BOOT-143, REQ-BOOT-144, REQ-INSTALL-119, REQ-INSTALL-120, REQ-VAULT-296 |
| M8.3 | amended 2026-12-22 | in force in part; superseded in part by M8.24 | REQ-IMAGE-149, REQ-INSTALL-40, REQ-INSTALL-121, REQ-INSTALL-122 |
| M8.4 | amended 2026-12-23 | in force in part; superseded in part by Q-370, [0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md), M8.30 | REQ-BOOT-170, REQ-BOOT-171, REQ-CONFIG-194, REQ-CONFIG-273, REQ-INSTALL-23, REQ-INSTALL-123, REQ-INSTALL-124, REQ-INSTALL-125, REQ-STORAGE-321, REQ-STORAGE-322, REQ-STORAGE-323, REQ-STORAGE-324, REQ-VAULT-86, REQ-VAULT-106, REQ-VAULT-110, REQ-VAULT-114, REQ-VAULT-115, REQ-VAULT-117, REQ-VAULT-118, REQ-VAULT-293, REQ-VAULT-294, REQ-VAULT-296, REQ-VAULT-297, REQ-VAULT-301, REQ-VAULT-302, REQ-VAULT-303, REQ-VAULT-304, REQ-VAULT-305, REQ-VAULT-306, REQ-VAULT-307, REQ-VAULT-308, REQ-VAULT-309, REQ-VAULT-310, REQ-VAULT-311, REQ-VAULT-312, REQ-VAULT-314, REQ-VAULT-315, REQ-VAULT-316, REQ-VAULT-317, REQ-VAULT-318 |
| M8.5 | amended 2026-12-22 | in force | REQ-BOOT-176, REQ-INSTALL-52, REQ-INSTALL-53, REQ-INSTALL-54, REQ-INSTALL-55, REQ-INSTALL-126, REQ-SIGN-57, REQ-SIGN-59, REQ-SIGN-66 |
| M8.6 | amended 2026-12-20 | in force | REQ-INSTALL-127, REQ-STORAGE-25, REQ-STORAGE-26, REQ-STORAGE-28, REQ-STORAGE-33 |
| M8.7 | amended 2026-12-27 | superseded by M19.20 | REQ-IMAGE-118, REQ-STORAGE-325 |
| M8.8 | amended 2026-12-23 | in force | REQ-IMAGE-59, REQ-INSTALL-6, REQ-INSTALL-7, REQ-INSTALL-66 |
| M8.9 | - | in force | REQ-INSTALL-7, REQ-INSTALL-47, REQ-INSTALL-48, REQ-TEST-606 |
| M8.10 | amended 2026-12-22 | in force | REQ-INSTALL-128, REQ-SIGN-64 |
| M8.11 | amended 2026-12-23 | in force | REQ-CLI-70, REQ-CLI-245, REQ-IMAGE-147, REQ-INSTALL-28, REQ-INSTALL-40, REQ-INSTALL-42, REQ-INSTALL-49, REQ-INSTALL-50, REQ-INSTALL-51, REQ-INSTALL-57, REQ-INSTALL-59, REQ-INSTALL-129, REQ-INSTALL-130, REQ-INSTALL-131 |
| M8.12 | amended 2026-12-23 | in force | REQ-BOOT-137, REQ-BUILD-647, REQ-IMAGE-51, REQ-IMAGE-59, REQ-INSTALL-58, REQ-INSTALL-59, REQ-INSTALL-66 |
| M8.13 | amended 2026-12-23 | in force | REQ-BOOT-72, REQ-BOOT-89, REQ-BOOT-117, REQ-SIGN-77, REQ-SIGN-81, REQ-SIGN-82, REQ-VAULT-97, REQ-VAULT-115 |
| M8.14 | amended 2026-12-16 | in force | REQ-BOOT-131, REQ-BOOT-133, REQ-IDENTITY-113, REQ-IDENTITY-114, REQ-IDENTITY-115, REQ-IDENTITY-116, REQ-INSTALL-32, REQ-INSTALL-61, REQ-INSTALL-62, REQ-INSTALL-63, REQ-INSTALL-132, REQ-INSTALL-171, REQ-INSTALL-172, REQ-INSTALL-173, REQ-INSTALL-174, REQ-INSTALL-175 |
| M8.15 | amended 2026-12-22 | in force | REQ-BOOT-156, REQ-BOOT-157, REQ-BOOT-158, REQ-IMAGE-43, REQ-IMAGE-44, REQ-IMAGE-45, REQ-INSTALL-133, REQ-INSTALL-134, REQ-INSTALL-135, REQ-INSTALL-136, REQ-INSTALL-137, REQ-INSTALL-138, REQ-INSTALL-139, REQ-INSTALL-140, REQ-TEST-607 |
| M8.16 | amended 2026-12-21 | in force | none: a one-time conversion of the test laptop by QA |
| M8.17 | amended 2026-12-20 | in force | REQ-IMAGE-154, REQ-INSTALL-141, REQ-VM-19 |
| M8.18 | amended 2026-12-20 | in force | REQ-INSTALL-142, REQ-INSTALL-151, REQ-VAULT-112 |
| M8.19 | amended 2026-12-20 | superseded by M8.24 | REQ-BOOT-134, REQ-TEST-403 |
| M8.20 | amended 2026-12-21 | in force | REQ-VAULT-124 |
| M8.21 | amended 2026-12-30 | superseded by [0080](../decisions/0080-physical-access-and-the-pin.md), amended 2026-12-30 | REQ-CONFIG-77, REQ-CONFIG-78, REQ-CONFIG-79, REQ-CONFIG-80, REQ-CONFIG-81, REQ-CONFIG-108, REQ-CONFIG-637, REQ-VAULT-92, REQ-VAULT-93, REQ-VAULT-94, REQ-VAULT-95, REQ-VAULT-99 |
| M8.22 | amended 2026-12-20 | in force | REQ-INSTALL-64, REQ-INSTALL-65, REQ-INSTALL-143, REQ-NET-385, REQ-NET-386, REQ-NET-505, REQ-NET-770, REQ-NET-771 |
| M8.23 | amended 2026-12-17 | in force | REQ-BOOT-26, REQ-BOOT-31, REQ-BOOT-32, REQ-BOOT-33, REQ-BOOT-37, REQ-BOOT-38, REQ-BOOT-39, REQ-BOOT-40 |
| M8.24 | amended 2026-12-23 | in force | REQ-BOOT-16, REQ-BOOT-18, REQ-BOOT-102, REQ-BOOT-103, REQ-BOOT-111, REQ-BOOT-115, REQ-BOOT-177, REQ-BOOT-238, REQ-CONFIG-194, REQ-IMAGE-156, REQ-INSTALL-22, REQ-INSTALL-23, REQ-INSTALL-26, REQ-INSTALL-30, REQ-INSTALL-31, REQ-INSTALL-35, REQ-INSTALL-42, REQ-INSTALL-45, REQ-INSTALL-60, REQ-INSTALL-82, REQ-INSTALL-84, REQ-INSTALL-86, REQ-INSTALL-87, REQ-INSTALL-88, REQ-INSTALL-105, REQ-INSTALL-106, REQ-INSTALL-144, REQ-STORAGE-15, REQ-STORAGE-84, REQ-VAULT-121, REQ-VAULT-269, REQ-VAULT-270, REQ-VAULT-299 |
| M8.25 | - | in force | REQ-FLEET-222, REQ-FLEET-267, REQ-INSTALL-145, REQ-INSTALL-146, REQ-INSTALL-147 |
| M8.26 | - | in force | REQ-INSTALL-148, REQ-STORAGE-326 |
| M8.27 | amended 2026-12-22 | in force | REQ-IMAGE-266, REQ-IMAGE-268, REQ-IMAGE-273, REQ-INSTALL-28, REQ-INSTALL-140, REQ-INSTALL-149, REQ-INSTALL-154, REQ-TEST-607 |
| M8.28 | amended 2026-12-22 | in force | REQ-IMAGE-73, REQ-IMAGE-74, REQ-INSTALL-9, REQ-INSTALL-28, REQ-INSTALL-77, REQ-VM-15, REQ-VM-53 |
| M8.29 | - | in force | REQ-BOOT-101, REQ-INSTALL-25, REQ-INSTALL-150, REQ-INSTALL-151 |
| M8.30 | amended 2026-12-23 | in force | REQ-BOOT-129, REQ-BOOT-130, REQ-CONFIG-194, REQ-INSTALL-125, REQ-VAULT-125, REQ-VAULT-126, REQ-VAULT-297, REQ-VAULT-298, REQ-VAULT-299, REQ-VAULT-300, REQ-VAULT-347 |
| M8.31 | - | in force | REQ-BOOT-116, REQ-INSTALL-152 |
| M8.32 | amended 2026-12-28 | in force | REQ-BOOT-18, REQ-BOOT-44, REQ-BOOT-81, REQ-BOOT-104, REQ-BOOT-108, REQ-BOOT-110, REQ-BOOT-111, REQ-BOOT-112, REQ-BOOT-113, REQ-BOOT-114, REQ-BOOT-156, REQ-BOOT-233, REQ-BOOT-234, REQ-BOOT-235, REQ-BOOT-236, REQ-BOOT-237, REQ-BOOT-238, REQ-BOOT-239, REQ-BOOT-240, REQ-BOOT-257, REQ-BOOT-258, REQ-IMAGE-303, REQ-UPDATE-26, REQ-UPDATE-35, REQ-UPDATE-39, REQ-UPDATE-61, REQ-UPDATE-206 |
| M8.33 | - | in force | REQ-INSTALL-153, REQ-NET-772 |
| M8.34 | - | in force | REQ-INSTALL-154, REQ-TEST-607 |
| M8.35 | - | in force | REQ-BOOT-43 |
| M8.36 | - | in force | REQ-BOOT-38, REQ-BOOT-40, REQ-BOOT-63, REQ-TEST-608 |
| M8.38 | - | in force | REQ-IDENTITY-292, REQ-INSTALL-155 |
| M8.39 | - | in force | REQ-VAULT-107, REQ-VAULT-295 |
| M8.40 | - | in force | REQ-IMAGE-87, REQ-INSTALL-156, REQ-PERIPHERAL-84, REQ-PERIPHERAL-119 |
| M8.48 | - | in force | REQ-VAULT-340, REQ-VAULT-341 |
| M8.41 | amended 2026-12-30 | in force | REQ-BOOT-203, REQ-VAULT-100 |
| M8.66 | - | in force | REQ-DOCS-277, REQ-VAULT-357 |
| M8.67 | - | in force | REQ-BOOT-260, REQ-BOOT-261 |
| M9.1 | amended 2026-12-23 | in force | REQ-BOOT-56, REQ-IMAGE-150, REQ-UPDATE-1, REQ-UPDATE-2, REQ-UPDATE-6, REQ-UPDATE-183 |
| M9.2 | amended 2026-12-23 | in force | REQ-FLEET-45, REQ-FLEET-76, REQ-FLEET-268, REQ-FLEET-269, REQ-FLEET-270 |
| M9.3 | amended 2026-12-20 | in force | REQ-FLEET-37, REQ-FLEET-65, REQ-FLEET-68, REQ-FLEET-106, REQ-SIGN-88 |
| M9.4 | amended 2026-12-22 | in force | REQ-BUILD-648, REQ-FLEET-271, REQ-SCAN-112, REQ-SIGN-46, REQ-SIGN-148 |
| M9.5 | amended 2026-12-23 | in force | REQ-CRYPTO-49, REQ-DEP-34, REQ-FLEET-34, REQ-FLEET-77, REQ-FLEET-249, REQ-FLEET-269, REQ-FLEET-272, REQ-FLEET-273, REQ-SIGN-70, REQ-SIGN-105, REQ-SIGN-119, REQ-SIGN-120, REQ-SIGN-121, REQ-SIGN-122, REQ-UPDATE-115, REQ-UPDATE-123, REQ-UPDATE-125, REQ-UPDATE-126, REQ-UPDATE-128, REQ-UPDATE-145 |
| M9.6 | amended 2026-12-22 | in force | REQ-FLEET-131, REQ-FLEET-132, REQ-FLEET-274, REQ-FLEET-275, REQ-SIGN-118 |
| M9.7 | amended 2026-12-16 | superseded by M9.28 | REQ-CONTAINER-47, REQ-FLEET-294 |
| M9.8 | amended 2026-12-12 | superseded by M18.9 | REQ-IDENTITY-293 |
| M9.9 | amended 2026-12-28 | superseded by [0416](../decisions/0416-no-firmware-updates-before-1-0.md) | REQ-FLEET-276, REQ-FLEET-277, REQ-FLEET-278, REQ-SIGN-45, REQ-UPDATE-45, REQ-UPDATE-159 |
| M9.10 | amended 2026-12-12 | superseded by M10.23 | REQ-BACKUP-117 |
| M9.11 | - | in force | REQ-IDENTITY-294, REQ-VAULT-145, REQ-VAULT-176 |
| M9.12 | amended 2026-12-13 | superseded by Q-404 | REQ-BOOT-163, REQ-NET-773 |
| M9.13 | amended 2026-12-20 | superseded by M9.24 | REQ-BUILD-649 |
| M9.14 | - | in force | REQ-CONFIG-638 |
| M9.15 | amended 2026-12-20 | in force | REQ-FLEET-279, REQ-SCAN-112 |
| M9.16 | amended 2026-12-25 | in force | REQ-FLEET-65, REQ-FLEET-66, REQ-FLEET-67, REQ-FLEET-68, REQ-FLEET-69, REQ-FLEET-280, REQ-FLEET-281, REQ-MIGRATIONS-13, REQ-MIGRATIONS-56 |
| M9.17 | amended 2026-12-16 | in force | REQ-FLEET-53, REQ-FLEET-61, REQ-FLEET-62, REQ-FLEET-64, REQ-FLEET-74, REQ-FLEET-282, REQ-FLEET-283 |
| M9.18 | - | in force | REQ-BACKUP-140, REQ-FLEET-54 |
| M9.19 | amended 2026-12-23 | in force | REQ-FLEET-113, REQ-UPDATE-22, REQ-UPDATE-53, REQ-UPDATE-54, REQ-UPDATE-56, REQ-UPDATE-57, REQ-UPDATE-67, REQ-UPDATE-68, REQ-UPDATE-78, REQ-UPDATE-83, REQ-UPDATE-209, REQ-VAULT-122 |
| M9.20 | amended 2026-12-25 | in force | REQ-FLEET-284, REQ-UPDATE-151, REQ-UPDATE-215, REQ-UPDATE-217, REQ-UPDATE-224 |
| M9.21 | amended 2026-12-16 | superseded by Q-491 | REQ-FLEET-285, REQ-FLEET-286, REQ-FLEET-311 |
| M9.22 | amended 2026-12-23 | in force | REQ-FIREWALL-192, REQ-UPDATE-145 |
| M9.23 | amended 2026-12-30 | in force | REQ-BUILD-397, REQ-BUILD-499, REQ-BUILD-780, REQ-BUILD-785, REQ-CLUSTER-69, REQ-CLUSTER-294, REQ-FLEET-45, REQ-FLEET-91, REQ-FLEET-108, REQ-FLEET-114, REQ-FLEET-287, REQ-FLEET-288, REQ-SIGN-148 |
| M9.24 | amended 2026-12-20 | in force | REQ-BUILD-398, REQ-BUILD-650, REQ-CLUSTER-268, REQ-FLEET-271, REQ-FLEET-289, REQ-FLEET-290, REQ-FLEET-319 |
| M9.25 | amended 2026-12-20 | in force | REQ-FLEET-81, REQ-FLEET-82, REQ-FLEET-85, REQ-FLEET-291, REQ-FLEET-292, REQ-SIGN-76, REQ-VAULT-153, REQ-VAULT-187 |
| M9.26 | amended 2026-12-20 | in force | REQ-CLUSTER-295, REQ-FLEET-86, REQ-FLEET-87 |
| M9.27 | - | in force | REQ-CLUSTER-296, REQ-FLEET-86, REQ-FLEET-293 |
| M9.28 | amended 2026-12-27 | in force | REQ-FLEET-294 |
| M9.29 | amended 2026-12-20 | in force | REQ-FLEET-30, REQ-FLEET-295, REQ-OBSERVE-164, REQ-OBSERVE-165, REQ-OBSERVE-169, REQ-OBSERVE-170, REQ-OBSERVE-331, REQ-OBSERVE-332 |
| M9.30 | amended 2026-12-20 | in force | REQ-CLUSTER-297, REQ-FLEET-78, REQ-FLEET-89, REQ-OBSERVE-163, REQ-OBSERVE-333 |
| M9.31 | amended 2026-12-30 | in force | REQ-BUILD-651, REQ-BUILD-656, REQ-FLEET-296, REQ-FLEET-319 |
| M9.32 | amended 2026-12-30 | in force | REQ-TEST-609 |
| M9.33 | - | in force | REQ-FLEET-33, REQ-FLEET-84, REQ-FLEET-87, REQ-FLEET-297, REQ-FLEET-298, REQ-FLEET-299, REQ-FLEET-300, REQ-FLEET-301, REQ-FLEET-302, REQ-FLEET-303, REQ-IDENTITY-199, REQ-IDENTITY-223, REQ-OBSERVE-113, REQ-OBSERVE-114, REQ-OBSERVE-115, REQ-OBSERVE-116, REQ-OBSERVE-117, REQ-OBSERVE-118, REQ-OBSERVE-119, REQ-OBSERVE-120, REQ-OBSERVE-121, REQ-OBSERVE-122, REQ-OBSERVE-123, REQ-OBSERVE-124, REQ-OBSERVE-125, REQ-OBSERVE-126, REQ-OBSERVE-128, REQ-OBSERVE-129, REQ-OBSERVE-130, REQ-OBSERVE-131, REQ-OBSERVE-132, REQ-SIGN-173, REQ-SIGN-174 |
| M9.34 | amended 2026-12-20 | in force | REQ-FLEET-304, REQ-IDENTITY-89 |
| M9.35 | amended 2026-12-30 | in force | REQ-BUILD-400, REQ-CONFIG-639, REQ-FLEET-305, REQ-PLANE-25, REQ-PLANE-26, REQ-PLANE-27, REQ-PLANE-28 |
| M9.36 | amended 2026-12-30 | in force | REQ-BUILD-652, REQ-BUILD-653, REQ-BUILD-654, REQ-FLEET-109, REQ-FLEET-306, REQ-SIGN-146, REQ-SIGN-147, REQ-SIGN-148 |
| M9.37 | - | in force | REQ-PERM-159 |
| M9.38 | - | in force | REQ-CONFIG-640, REQ-FLEET-104, REQ-FLEET-307 |
| M9.39 | - | in force | REQ-FLEET-104, REQ-FLEET-308 |
| M9.40 | amended 2026-12-20 | in force | REQ-FLEET-309, REQ-FLEET-310, REQ-FLEET-311, REQ-IDENTITY-256 |
| M9.41 | - | in force | REQ-CONFIG-641, REQ-FLEET-312 |
| M9.42 | - | in force | REQ-CLI-246, REQ-FLEET-313 |
| M9.43 | - | in force | REQ-CONFIG-390, REQ-FLEET-314, REQ-IDENTITY-295, REQ-VAULT-184 |
| M9.44 | - | in force | REQ-BACKUP-160, REQ-FLEET-104, REQ-FLEET-315 |
| M9.45 | - | in force | REQ-FLEET-316, REQ-SIGN-118, REQ-SIGN-150 |
| M9.46 | - | in force | REQ-FLEET-317, REQ-TEST-610 |
| M9.47 | amended 2026-12-20 | in force | REQ-UPDATE-124, REQ-UPDATE-161, REQ-UPDATE-162, REQ-UPDATE-163 |
| M9.48 | - | in force | REQ-BUILD-650, REQ-BUILD-655, REQ-FLEET-318, REQ-FLEET-319, REQ-TEST-505 |
| M9.49 | amended 2026-12-30 | in force | REQ-BUILD-651, REQ-BUILD-656, REQ-FLEET-320 |
| M9.50 | - | in force | REQ-BUILD-650, REQ-CLUSTER-267, REQ-CLUSTER-268, REQ-FLEET-241, REQ-FLEET-319, REQ-SIGN-149, REQ-TEST-505 |
| M9.51 | amended 2026-12-30 | in force | REQ-CONTAINER-39, REQ-CONTAINER-40, REQ-CONTAINER-41, REQ-SIGN-149, REQ-TEST-506 |
| M9.52 | amended 2026-12-30 | in force | REQ-CLUSTER-269, REQ-FLEET-242, REQ-STORAGE-305 |
| M9.53 | amended 2026-12-30 | in force | REQ-SEC-203, REQ-SEC-204, REQ-SEC-205, REQ-SEC-206, REQ-TEST-507 |
| M9.54 | amended 2026-12-25 | in force | REQ-CLUSTER-270, REQ-DEVICEPLUGIN-1, REQ-DEVICEPLUGIN-2, REQ-DEVICEPLUGIN-3, REQ-DEVICEPLUGIN-4, REQ-VM-34 |
| M9.55 | - | in force | REQ-CLUSTER-267, REQ-FLEET-243, REQ-SEC-203, REQ-SEC-205, REQ-TEST-508, REQ-TEST-609 |
| M9.56 | amended 2026-12-31 | in force | REQ-CLUSTER-69, REQ-CONFIG-493, REQ-FLEET-116, REQ-FLEET-117, REQ-FLEET-118, REQ-FLEET-119, REQ-FLEET-120, REQ-FLEET-244, REQ-FLEET-245, REQ-PLANE-10, REQ-PLANE-11, REQ-PLANE-12, REQ-PLANE-13, REQ-PLANE-14, REQ-PLANE-17, REQ-PLANE-18, REQ-PLANE-19, REQ-PLANE-20, REQ-PLANE-26, REQ-PLANE-27, REQ-PLANE-31, REQ-PLANE-32, REQ-PLANE-33, REQ-PLANE-34 |
| M9.57 | amended 2026-12-30 | in force | REQ-FLEET-120, REQ-FLEET-246, REQ-PLANE-14 |
| M9.58 | - | in force | REQ-BACKUP-99, REQ-BACKUP-100, REQ-FLEET-110, REQ-FLEET-111, REQ-FLEET-291, REQ-SIGN-76 |
| M9.59 | amended 2026-12-30 | in force | REQ-CLI-178, REQ-FLEET-112, REQ-UPDATE-145 |
| M9.60 | amended 2026-12-30 | in force | REQ-FLEET-113, REQ-FLEET-247, REQ-FLEET-248, REQ-FLEET-284, REQ-UPDATE-155 |
| M9.61 | amended 2026-12-23 | in force | REQ-FLEET-115, REQ-FLEET-249, REQ-IMAGE-278, REQ-PLANE-29, REQ-UPDATE-223 |
| M9.62 | - | in force | REQ-SIGN-151, REQ-UPDATE-156 |
| M9.63 | - | in force | REQ-CONFIG-494, REQ-CONFIG-495, REQ-CONFIG-496, REQ-CONFIG-497, REQ-UPDATE-154, REQ-UPDATE-225 |
| M9.64 | amended 2026-12-28 | in force | REQ-FLEET-277, REQ-FLEET-284, REQ-UPDATE-152, REQ-UPDATE-153, REQ-UPDATE-216, REQ-UPDATE-225 |
| M9.65 | amended 2026-12-30 | superseded by [0080](../decisions/0080-physical-access-and-the-pin.md), amended 2026-12-30 | REQ-UPDATE-50, REQ-UPDATE-51, REQ-UPDATE-52 |
| M9.66 | - | in force | REQ-FLEET-250, REQ-UPDATE-157 |
| M9.67 | - | in force | REQ-FLEET-251, REQ-FLEET-252, REQ-FLEET-253, REQ-FLEET-254, REQ-SIGN-76, REQ-VAULT-123 |
| M9.68 | - | in force | REQ-UPDATE-158 |
| M9.69 | - | in force | REQ-SIGN-115 |
| M9.70 | - | in force | REQ-TEST-509, REQ-UPDATE-160 |
| M9.93 | - | in force | REQ-BOOT-207 |
| M9.105 | - | in force | REQ-BOOT-257, REQ-BOOT-258 |
| M9.72 | - | in force | REQ-FLEET-255 |
| M10.1 | amended 2026-12-16 | in force in part; superseded in part by Q-362 | REQ-BACKUP-101, REQ-BACKUP-102 |
| M10.2 | amended 2026-12-12 | superseded by M10.9 | REQ-CONFIG-344, REQ-CONFIG-345, REQ-CONFIG-498 |
| M10.3 | amended 2026-12-20 | superseded by M10.8 | REQ-BACKUP-47, REQ-BACKUP-103 |
| M10.4 | amended 2026-12-12 | superseded by M10.12 | REQ-BACKUP-48, REQ-BACKUP-49, REQ-BACKUP-104 |
| M10.5 | amended 2026-12-20 | in force | REQ-BACKUP-58, REQ-CLUSTER-271 |
| M10.6 | amended 2026-12-22 | superseded by M10.40 | REQ-CLUSTER-272 |
| M10.7 | amended 2026-12-20 | superseded by M10.30 | REQ-BACKUP-50, REQ-BACKUP-51, REQ-BACKUP-52, REQ-BACKUP-105, REQ-BACKUP-192 |
| M10.8 | amended 2026-12-30 | in force | REQ-BACKUP-56, REQ-BACKUP-106, REQ-BACKUP-107, REQ-BACKUP-108, REQ-BACKUP-213, REQ-ZFS-15 |
| M10.9 | amended 2026-12-23 | in force | REQ-BACKUP-109, REQ-CONFIG-499, REQ-CONFIG-500, REQ-NET-736 |
| M10.10 | amended 2026-12-14 | in force | REQ-BACKUP-13 |
| M10.11 | amended 2026-12-16 | in force | REQ-BACKUP-14, REQ-BACKUP-59, REQ-BACKUP-110 |
| M10.12 | amended 2026-12-20 | in force | REQ-BACKUP-17, REQ-BACKUP-23, REQ-BACKUP-55, REQ-BACKUP-111, REQ-BACKUP-112, REQ-FLEET-32 |
| M10.13 | amended 2026-12-14 | superseded by M10.8 | REQ-STORAGE-306 |
| M10.14 | amended 2026-12-20 | in force in part; superseded in part by Q-467 | REQ-BACKUP-61, REQ-BACKUP-62, REQ-BACKUP-70, REQ-BACKUP-113, REQ-STORAGE-307 |
| M10.15 | amended 2026-12-20 | in force | REQ-BACKUP-58, REQ-BACKUP-114, REQ-CRYPTO-1, REQ-CRYPTO-219 |
| M10.16 | amended 2026-12-24 | in force | REQ-BACKUP-6, REQ-BACKUP-19, REQ-BACKUP-115, REQ-BACKUP-205, REQ-BACKUP-206, REQ-VAULT-191, REQ-VAULT-269, REQ-VAULT-285 |
| M10.17 | amended 2026-12-14 | in force in part; superseded in part by Q-386 | REQ-BACKUP-26, REQ-BACKUP-116, REQ-BACKUP-117 |
| M10.18 | amended 2026-12-23 | in force | REQ-BACKUP-22, REQ-BACKUP-61, REQ-BACKUP-67, REQ-BACKUP-68, REQ-BACKUP-72, REQ-BACKUP-118, REQ-BACKUP-127, REQ-CONFIG-500 |
| M10.19 | amended 2026-12-14 | in force | REQ-BACKUP-17, REQ-BACKUP-56, REQ-BACKUP-119, REQ-TEST-510, REQ-TEST-511, REQ-TEST-512, REQ-TEST-513 |
| M10.20 | amended 2026-12-20 | superseded by M10.40 | REQ-STORAGE-308 |
| M10.21 | amended 2026-12-20 | superseded by Q-511 | REQ-BACKUP-120 |
| M10.22 | amended 2026-12-20 | in force in part; superseded in part by [0127](../decisions/0127-volumes-replicated-by-atomos.md) | REQ-BACKUP-31, REQ-BACKUP-32, REQ-BACKUP-33, REQ-CLUSTER-18, REQ-CLUSTER-19, REQ-CLUSTER-273, REQ-CLUSTER-274, REQ-CLUSTER-275 |
| M10.23 | amended 2026-12-20 | in force | REQ-BACKUP-28, REQ-BACKUP-29, REQ-FLEET-257, REQ-SEC-204, REQ-TEST-155, REQ-TEST-156, REQ-TEST-514 |
| M10.24 | amended 2026-12-30 | in force | REQ-BACKUP-10, REQ-BACKUP-53, REQ-BACKUP-55, REQ-BACKUP-56, REQ-BACKUP-106, REQ-BACKUP-108, REQ-BACKUP-119, REQ-BACKUP-121, REQ-BACKUP-122, REQ-BACKUP-123, REQ-BACKUP-124, REQ-BACKUP-125, REQ-BACKUP-126, REQ-BACKUP-127, REQ-BACKUP-128, REQ-BACKUP-129, REQ-BACKUP-185, REQ-BACKUP-186, REQ-BACKUP-213, REQ-STORAGE-47, REQ-STORAGE-309, REQ-ZFS-15, REQ-ZFS-17 |
| M10.25 | amended 2026-12-20 | in force | REQ-BACKUP-62, REQ-BACKUP-63, REQ-BACKUP-64, REQ-BACKUP-70, REQ-BACKUP-71 |
| M10.26 | - | in force | REQ-BACKUP-73, REQ-BACKUP-74, REQ-BACKUP-75, REQ-BACKUP-76, REQ-BACKUP-77 |
| M10.27 | - | in force | REQ-BACKUP-61, REQ-BACKUP-66, REQ-BACKUP-67, REQ-NET-736 |
| M10.28 | - | in force | REQ-BACKUP-130, REQ-BACKUP-131, REQ-BACKUP-132, REQ-CONFIG-501 |
| M10.29 | - | in force | REQ-BACKUP-133, REQ-CONFIG-502, REQ-CONFIG-503 |
| M10.30 | - | in force | REQ-BACKUP-21, REQ-BACKUP-51, REQ-BACKUP-134, REQ-BACKUP-135, REQ-CLI-179, REQ-CLI-180 |
| M10.31 | - | in force | REQ-BACKUP-35, REQ-BACKUP-124, REQ-BACKUP-125, REQ-BACKUP-136, REQ-BACKUP-137, REQ-BACKUP-138, REQ-TEST-516 |
| M10.32 | - | in force | REQ-BACKUP-139, REQ-BACKUP-140, REQ-PERM-151 |
| M10.33 | amended 2026-12-23 | in force | REQ-BACKUP-141, REQ-BACKUP-142, REQ-BACKUP-143, REQ-IDENTITY-276, REQ-IDENTITY-277, REQ-IDENTITY-279 |
| M10.34 | - | in force | REQ-BACKUP-144, REQ-IDENTITY-278, REQ-IDENTITY-279, REQ-IDENTITY-280 |
| M10.35 | - | in force | REQ-BACKUP-145, REQ-BACKUP-146, REQ-CLUSTER-1, REQ-CLUSTER-271, REQ-CLUSTER-276 |
| M10.36 | - | in force | REQ-BACKUP-147, REQ-FLEET-258, REQ-FLEET-259 |
| M10.37 | - | in force | REQ-BACKUP-148, REQ-BACKUP-149 |
| M10.38 | - | in force | REQ-BACKUP-150, REQ-TEST-515 |
| M10.39 | amended 2026-12-20 | in force | REQ-DOCS-222, REQ-DOCS-223 |
| M10.40 | - | in force | REQ-BACKUP-128, REQ-BACKUP-151, REQ-BACKUP-152, REQ-BACKUP-153, REQ-BACKUP-154, REQ-BACKUP-182, REQ-BACKUP-183, REQ-BACKUP-184, REQ-BACKUP-185, REQ-BACKUP-186, REQ-BACKUP-187, REQ-BACKUP-188, REQ-BACKUP-189, REQ-CLUSTER-52, REQ-CLUSTER-191, REQ-STORAGE-72, REQ-STORAGE-73, REQ-STORAGE-74, REQ-STORAGE-88, REQ-STORAGE-310, REQ-STORAGE-311, REQ-STORAGE-312, REQ-STORAGE-313, REQ-ZFS-15 |
| M10.41 | - | in force | none: the audit's blocks sorted into rows or the closing table, planning |
| M10.42 | - | in force | REQ-BACKUP-155, REQ-CLUSTER-277 |
| M10.43 | - | in force | REQ-TEST-516 |
| M10.48 | - | in force | none: no requirement of the DATABASE or BACKUP pages names it yet |
| M10.50 | - | in force | REQ-TEST-851 |
| M10.58 | - | in force | REQ-BACKUP-194, REQ-BACKUP-195, REQ-BACKUP-196, REQ-BACKUP-197, REQ-BACKUP-198, REQ-BACKUP-199, REQ-BACKUP-200, REQ-BACKUP-201, REQ-BACKUP-202, REQ-BACKUP-203, REQ-BACKUP-204 |
| M10.60 | - | in force | REQ-BACKUP-162, REQ-BACKUP-214, REQ-BACKUP-215, REQ-BUILD-794, REQ-STORAGE-353 |
| M11.1 | amended 2026-12-21 | in force | REQ-CLUSTER-3, REQ-CLUSTER-87, REQ-CLUSTER-88, REQ-CLUSTER-278, REQ-VM-35 |
| M11.2 | amended 2026-12-25 | in force | REQ-CLUSTER-51, REQ-IMAGE-279, REQ-VM-36, REQ-VM-37 |
| M11.3 | amended 2026-12-13 | in force | REQ-BOOT-2, REQ-VM-3 |
| M11.4 | amended 2026-12-20 | in force | REQ-CLUSTER-279, REQ-VM-29, REQ-VM-38, REQ-VM-39, REQ-VM-40 |
| M11.5 | amended 2026-12-13 | superseded by Q-405 | REQ-VM-3, REQ-VM-41 |
| M11.6 | amended 2026-12-20 | in force | REQ-VM-42 |
| M11.7 | amended 2026-12-22 | in force | REQ-VM-22 |
| M11.8 | - | in force | REQ-CONFIG-504, REQ-CONFIG-505 |
| M11.9 | - | in force | REQ-VM-43 |
| M11.10 | - | in force | REQ-IDENTITY-282, REQ-VM-44 |
| M11.11 | amended 2026-12-20 | in force in part; superseded in part by M11.18 | REQ-INSTALL-109, REQ-VAULT-101, REQ-VAULT-271, REQ-VM-20 |
| M11.12 | amended 2026-12-22 | in force | REQ-IMAGE-81, REQ-IMAGE-157, REQ-IMAGE-158, REQ-INSTALL-17, REQ-INSTALL-27, REQ-VM-15, REQ-VM-22, REQ-VM-27, REQ-VM-28 |
| M11.13 | amended 2026-12-22 | in force | REQ-TEST-517 |
| M11.14 | amended 2026-12-29 | superseded by M11.18 | REQ-VAULT-101, REQ-VM-4 |
| M11.15 | amended 2026-12-20 | superseded by M11.18 | REQ-CLUSTER-9, REQ-CLUSTER-10, REQ-VAULT-102, REQ-VM-5 |
| M11.16 | amended 2026-12-20 | superseded by [0127](../decisions/0127-volumes-replicated-by-atomos.md) | REQ-CLUSTER-11, REQ-CLUSTER-280 |
| M11.17 | amended 2026-12-20 | superseded by M11.4 | REQ-CLUSTER-12, REQ-VM-45 |
| M11.18 | amended 2026-12-30 | in force | REQ-IDENTITY-281, REQ-IDENTITY-282, REQ-IDENTITY-283, REQ-IDENTITY-309, REQ-IDENTITY-310, REQ-IDENTITY-311, REQ-OBSERVE-56, REQ-SYSCALL-106, REQ-VM-46, REQ-VM-47 |
| M11.19 | - | in force | REQ-STORAGE-313, REQ-STORAGE-314, REQ-VM-48 |
| M11.20 | - | in force | REQ-CLUSTER-281, REQ-CLUSTER-282, REQ-TEST-518, REQ-VM-49 |
| M11.21 | amended 2026-12-30 | in force | REQ-TEST-519, REQ-VM-50 |
| M11.22 | - | in force | REQ-VM-51 |
| M12.1 | amended 2026-12-23 | in force | R1.1, R1.3, R1.7, R5.4, R16.1, REQ-LOGIN-63, REQ-LOGIN-76, REQ-LOGIN-105, REQ-LOGIN-135, REQ-LOGIN-175, REQ-PERM-117 |
| M12.2 | amended 2026-12-16 | in force | REQ-MODULE-114, REQ-MODULE-115, REQ-MODULE-116, REQ-MODULE-183, REQ-PRINT-25, REQ-PRINT-26, REQ-PRINT-29, REQ-PRINT-31, REQ-PRINT-32, REQ-PRINT-59 |
| M12.3 | amended 2026-12-23 | in force | REQ-MODULE-184 |
| M12.4 | amended 2026-12-30 | in force | R22.58, REQ-SECRETS-2, REQ-SECRETS-3, REQ-SECRETS-5, REQ-SECRETS-7, REQ-SECRETS-10, REQ-SECRETS-11, REQ-SECRETS-13, REQ-SECRETS-17, REQ-SECRETS-23, REQ-SECRETS-25, REQ-SECRETS-29, REQ-SECRETS-30, REQ-SECRETS-48, REQ-SECRETS-49, REQ-SECRETS-50, REQ-SECRETS-83, REQ-SECRETS-84, REQ-SECRETS-85 |
| M12.5 | - | in force | REQ-IDENTITY-284, REQ-PLANE-10 |
| M12.6 | amended 2026-12-20 | in force | REQ-BUILD-613 |
| M12.7 | amended 2026-12-23 | in force | R1.2, R2.1, R2.2, R3.2, R3.3, R3.4, R3.5, R4.1, R4.2, R4.3, R4.4, R4.5, R4.6, R4.7, R5.1, R5.2, R5.6, R6.2, R6.4, R7.2, R7.4, R8.1, R8.2, R8.4, R9.2, R9.3, R9.4, R10.1, R10.2, R10.3, R11.2, R11.3, R11.4, R12.4, R12.6, R13.1, R13.2, R13.3, R13.4, R15.1, R15.2, R15.5, R16.1, R16.2, R19.1, R19.2, R19.3, R20.1, R20.2, R20.4, R22.2, R22.3, R22.6, R22.8, R22.10, R22.44, R22.56 |
| M12.8 | amended 2026-12-23 | in force | none: a port's own features |
| M12.9 | amended 2026-12-20 | in force | R22.33, R22.42 |
| M12.10 | amended 2026-12-23 | in force | REQ-DEP-240, REQ-FORMAT-12, REQ-FORMAT-13, REQ-FORMAT-153 |
| M12.11 | - | in force | R18.6 |
| M12.12 | - | in force | none: a port's own features |
| M12.13 | amended 2026-12-21 | in force | none: a port's own features |
| M12.14 | amended 2026-12-23 | in force | R5.5, R7.1, R7.3, R8.3, R15.3, R19.3, R23.1, R23.2, R23.3, R23.4, R23.7, R23.8, R23.9, R23.10, R23.11, R23.12, R23.13, R23.14 |
| M12.15 | amended 2026-12-20 | in force | R23.1, R23.2, R23.3, R23.7, R23.9 |
| M12.16 | amended 2026-12-23 | in force in part; superseded in part by M14.55 | R23.11, REQ-DOCS-92, REQ-DOCS-224, REQ-DOCS-225, REQ-DOCS-226 |
| M12.17 | amended 2026-12-23 | in force | R2.3, R5.3, R23.1, R23.5 |
| M12.18 | amended 2026-12-23 | in force | R23.4, R23.7 |
| M12.19 | amended 2026-12-20 | in force | none: an app's own feature |
| M12.20 | amended 2026-12-20 | in force | none: an app's own feature |
| M12.21 | amended 2026-12-20 | in force | none: an app's own feature |
| M12.22 | amended 2026-12-23 | in force | none: an app's own feature |
| M12.23 | amended 2026-12-23 | in force | REQ-DEP-241 |
| M12.24 | amended 2026-12-20 | in force | R3.1, R18.2, R22.15, R22.16, R22.52, REQ-PERM-122, REQ-SEC-140, REQ-SEC-201, REQ-SEC-207, REQ-SEC-208, REQ-SEC-209, REQ-SYSCALL-75, REQ-SYSCALL-81, REQ-SYSCALL-82, REQ-SYSCALL-83 |
| M12.25 | amended 2026-12-20 | in force | R18.2, REQ-FORMAT-145, REQ-FORMAT-147, REQ-FORMAT-148 |
| M12.26 | - | in force | R3.1, R18.2, R22.16, R22.52, REQ-FORMAT-6, REQ-FORMAT-13, REQ-FORMAT-14, REQ-FORMAT-196, REQ-FORMAT-197, REQ-FORMAT-198, REQ-FORMAT-199, REQ-FORMAT-200, REQ-FORMAT-201, REQ-FORMAT-211, REQ-SEC-58, REQ-SEC-59 |
| M12.27 | amended 2026-12-20 | in force | REQ-DEP-242, REQ-FORMAT-202 |
| M12.28 | amended 2026-12-23 | in force | REQ-DEP-240, REQ-DEP-243 |
| M12.29 | - | in force | REQ-CRYPTO-220, REQ-FORMAT-154, REQ-FORMAT-203, REQ-FORMAT-204, REQ-FORMAT-205 |
| M12.30 | - | in force | REQ-FORMAT-206 |
| M12.31 | amended 2026-12-20 | in force | REQ-FORMAT-207, REQ-IMAGE-220 |
| M12.32 | amended 2026-12-24 | in force | R23.5, REQ-FORMAT-208, REQ-FORMAT-209 |
| M12.33 | amended 2026-12-22 | in force | R23.5, REQ-BUS-124, REQ-BUS-125, REQ-BUS-126 |
| M12.34 | amended 2026-12-23 | in force | R22.35, REQ-PERM-68 |
| M12.35 | amended 2026-12-23 | in force | R22.35, R22.48, REQ-PERM-67, REQ-PERM-68 |
| M12.36 | amended 2026-12-22 | in force | R1.3, REQ-IMAGE-280 |
| M12.37 | amended 2026-12-23 | in force | none: a survey of features put to the owner, whose picks became other rows |
| M12.38 | amended 2026-12-22 | in force | REQ-PERM-121 |
| M12.39 | amended 2026-12-23 | in force | R23.5 |
| M12.40 | - | in force | R23.15 |
| M12.41 | - | in force | none: a row of the atomos Desktop, whose requirements are its rulebook's rules, no rule states this row's yet (M0.415) |
| M12.42 | - | in force | none: media writing, a feature |
| M12.43 | - | in force | REQ-FORMAT-210 |
| M12.53 | amended 2026-12-21 | in force | none: the Calculator's views, a feature |
| M12.54 | amended 2026-12-21 | in force | R23.3 |
| M12.55 | - | in force | none: the Calculator's language, a feature |
| M12.56 | amended 2026-12-23 | in force | R6.3, R22.1, REQ-DEP-244, REQ-DEP-245, REQ-DEP-246 |
| M12.57 | amended 2026-12-21 | in force | none: the Calculator's algebra requests, a feature |
| M12.58 | - | in force | R22.16, REQ-SEC-69 |
| M12.63 | amended 2026-12-22 | in force | R22.35, REQ-BUS-127, REQ-BUS-128, REQ-BUS-129, REQ-BUS-130, REQ-BUS-131, REQ-PERM-102 |
| M12.64 | amended 2026-12-22 | in force | REQ-CONFIG-398, REQ-CONFIG-403, REQ-CONFIG-506, REQ-CONFIG-507, REQ-CONFIG-508 |
| M12.65 | amended 2026-12-22 | in force | REQ-IMAGE-283, REQ-IMAGE-284, REQ-PERM-102, REQ-PERM-108, REQ-TEST-520 |
| M12.66 | amended 2026-12-22 | in force | REQ-NET-737 |
| M12.67 | amended 2026-12-22 | in force | REQ-PERM-109 |
| M12.68 | amended 2026-12-23 | in force | REQ-CLUSTER-283, REQ-TEST-520 |
| M12.48 | amended 2026-12-21 | in force | R21.4 |
| M12.49 | amended 2026-12-21 | in force | R21.4 |
| M12.50 | - | in force | R21.4, REQ-POWER-21, REQ-POWER-22, REQ-SEC-210, REQ-SEC-211 |
| M12.51 | - | in force | R21.4 |
| M12.52 | - | in force | REQ-MODULE-185, REQ-MODULE-186, REQ-POWER-5 |
| M12.69 | - | in force | R21.4 |
| M12.72 | amended 2026-12-23 | in force | REQ-MODULE-114, REQ-MODULE-187, REQ-MODULE-188, REQ-MODULE-189, REQ-MODULE-190, REQ-MODULE-191, REQ-MODULE-192, REQ-MODULE-194, REQ-MODULE-195, REQ-PRINT-40, REQ-PRINT-43, REQ-PRINT-44, REQ-PRINT-45, REQ-PRINT-46, REQ-PRINT-48, REQ-PRINT-49, REQ-PRINT-50, REQ-PRINT-51, REQ-PRINT-52, REQ-PRINT-53, REQ-PRINT-54, REQ-PRINT-56, REQ-PRINT-59, REQ-PRINT-60 |
| M12.78 | amended 2026-12-22 | in force | R20.5, R20.6, R20.7, R20.8, R20.9, R20.10, R20.11, R20.12 |
| M12.79 | - | in force | R23.6, R23.16 |
| M12.89 | - | in force | R23.6 |
| M12.80 | - | in force | REQ-DOCS-227, REQ-MODULE-82 |
| M12.81 | - | in force | REQ-DEP-239, REQ-DOCS-228 |
| M12.82 | - | in force | REQ-BUS-132, REQ-SEC-211 |
| M12.83 | - | in force | none: the Calculator's features |
| M12.84 | - | in force | none: the Calculator's graphing |
| M12.85 | - | in force | none: the Calculator's algebra view |
| M12.86 | - | in force | none: the Calculator's views |
| M12.87 | - | in force | none: the Calculator's views |
| M12.88 | amended 2026-12-29 | in force | REQ-OPS-8, REQ-OPS-16, REQ-SYSCALL-84 |
| M12.90 | - | in force | REQ-FORMAT-211, REQ-SEC-25 |
| M12.126 | - | in force | R23.10, R23.14 |
| M13.1 | amended 2026-12-23 | superseded by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) | REQ-MODULE-19 |
| M13.2 | amended 2026-12-23 | superseded by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) | REQ-MODULE-20 |
| M13.3 | amended 2026-12-23 | superseded by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) | REQ-MODULE-21 |
| M13.4 | amended 2026-12-23 | superseded by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) | REQ-MODULE-21 |
| M13.5 | amended 2026-12-23 | superseded by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) | REQ-RELEASE-64 |
| M14.1 | amended 2026-12-23 | in force in part; superseded in part by [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) | REQ-CONFIG-391, REQ-DOCS-53, REQ-DOCS-104, REQ-DOCS-108, REQ-DOCS-229, REQ-DOCS-230, REQ-DOCS-231, REQ-RELEASE-34 |
| M14.2 | amended 2026-12-23 | in force | REQ-DOCS-232 |
| M14.3 | amended 2026-12-20 | in force | REQ-DOCS-233, REQ-FLEET-260 |
| M14.4 | amended 2026-12-28 | in force | REQ-DOCS-3, REQ-DOCS-9, REQ-DOCS-10, REQ-DOCS-47, REQ-DOCS-49 |
| M14.5 | - | in force | REQ-CI-27, REQ-DOCS-24, REQ-DOCS-25, REQ-DOCS-50 |
| M14.6 | amended 2026-12-28 | in force | REQ-CLI-181, REQ-DOCS-17, REQ-DOCS-19 |
| M14.7 | amended 2026-12-22 | in force | REQ-CONFIG-510, REQ-DOCS-187 |
| M14.8 | amended 2026-12-28 | in force | REQ-CLI-182, REQ-DOCS-234 |
| M14.9 | amended 2026-12-20 | in force | REQ-DOCS-21, REQ-DOCS-22, REQ-TEST-33, REQ-TEST-34 |
| M14.10 | amended 2026-12-16 | in force in part; superseded in part by Q-503 | REQ-DOCS-6, REQ-DOCS-7, REQ-DOCS-12, REQ-DOCS-121, REQ-DOCS-122, REQ-DOCS-235, REQ-DOCS-270 |
| M14.11 | - | in force | REQ-DEP-206, REQ-DOCS-78, REQ-DOCS-79 |
| M14.12 | - | in force | REQ-DOCS-80, REQ-DOCS-81 |
| M14.13 | - | in force | REQ-CONFIG-446 |
| M14.14 | - | in force | REQ-DOCS-82 |
| M14.15 | amended 2026-12-23 | in force | REQ-CLI-135, REQ-DOCS-83 |
| M14.16 | amended 2026-12-22 | in force | REQ-DOCS-84 |
| M14.17 | - | in force | REQ-DOCS-85 |
| M14.18 | - | in force | REQ-DOCS-86 |
| M14.19 | amended 2026-12-20 | in force | REQ-DOCS-26, REQ-DOCS-87, REQ-DOCS-88 |
| M14.20 | - | in force | REQ-DOCS-89 |
| M14.21 | - | in force | REQ-DOCS-90 |
| M14.22 | amended 2026-12-23 | in force in part; superseded in part by M14.55 | REQ-DOCS-91, REQ-DOCS-92, REQ-DOCS-93, REQ-RELEASE-53 |
| M14.23 | amended 2026-12-23 | in force in part; superseded in part by M14.53 | REQ-DOCS-27, REQ-DOCS-28, REQ-DOCS-29, REQ-DOCS-51, REQ-DOCS-94, REQ-DOCS-95, REQ-DOCS-96, REQ-DOCS-97, REQ-DOCS-98, REQ-DOCS-99 |
| M14.24 | amended 2026-12-14 | in force | REQ-DOCS-98, REQ-DOCS-100, REQ-DOCS-101 |
| M14.25 | - | in force | REQ-DOCS-102 |
| M14.26 | amended 2026-12-23 | in force | REQ-DOCS-103, REQ-DOCS-104 |
| M14.27 | amended 2026-12-23 | in force in part; superseded in part by M14.52 | REQ-DOCS-104, REQ-DOCS-105, REQ-DOCS-106 |
| M14.28 | amended 2026-12-23 | in force | REQ-DOCS-104, REQ-DOCS-107 |
| M14.29 | amended 2026-12-23 | in force | REQ-DOCS-104, REQ-DOCS-108 |
| M14.30 | amended 2026-12-23 | in force | REQ-COMPLIANCE-1, REQ-COMPLIANCE-2, REQ-COMPLIANCE-3, REQ-COMPLIANCE-4, REQ-COMPLIANCE-5, REQ-COMPLIANCE-6, REQ-COMPLIANCE-7, REQ-COMPLIANCE-8, REQ-COMPLIANCE-10, REQ-COMPLIANCE-12, REQ-DOCS-104, REQ-DOCS-109, REQ-FLEET-145 |
| M14.31 | amended 2026-12-23 | in force | REQ-DOCS-104, REQ-DOCS-110, REQ-OBSERVE-251 |
| M14.32 | amended 2026-12-23 | in force in part; superseded in part by M14.1 | REQ-CLI-136, REQ-DOCS-104, REQ-DOCS-111 |
| M14.33 | amended 2026-12-23 | in force | REQ-DOCS-104, REQ-DOCS-112 |
| M14.34 | amended 2026-12-23 | in force in part; superseded in part by M14.1 | REQ-DOCS-104, REQ-DOCS-113, REQ-DOCS-114, REQ-DOCS-115, REQ-DOCS-116 |
| M14.35 | amended 2026-12-21 | in force | REQ-DOCS-117, REQ-DOCS-118 |
| M14.36 | amended 2026-12-21 | in force | REQ-DOCS-119, REQ-DOCS-120 |
| M14.37 | amended 2026-12-21 | in force | REQ-DOCS-121, REQ-DOCS-122, REQ-DOCS-123, REQ-DOCS-124, REQ-DOCS-268, REQ-DOCS-270 |
| M14.38 | amended 2026-12-23 | in force | REQ-DOCS-51, REQ-DOCS-124, REQ-DOCS-125, REQ-DOCS-269 |
| M14.39 | amended 2026-12-21 | in force in part; superseded in part by M22.630 | REQ-DOCS-29, REQ-DOCS-97 |
| M14.40 | - | in force | REQ-DOCS-126, REQ-OBSERVE-252 |
| M14.41 | amended 2026-12-21 | in force | REQ-DOCS-127, REQ-DOCS-128 |
| M14.42 | amended 2026-12-17 | in force | REQ-DOCS-129, REQ-DOCS-130, REQ-DOCS-131, REQ-DOCS-132 |
| M14.43 | amended 2026-12-21 | in force | REQ-CLUSTER-209, REQ-DOCS-73, REQ-DOCS-133, REQ-DOCS-134 |
| M14.44 | amended 2026-12-23 | in force in part; superseded in part by M14.1 | REQ-DOCS-104, REQ-DOCS-135, REQ-DOCS-136, REQ-DOCS-137, REQ-DOCS-138, REQ-FLEET-146 |
| M14.45 | amended 2026-12-28 | in force | REQ-CLI-137, REQ-CLI-138, REQ-CLI-139, REQ-CLI-140, REQ-DOCS-139 |
| M14.46 | - | in force | REQ-DOCS-140, REQ-MODULE-156 |
| M14.47 | amended 2026-12-22 | in force | REQ-CONFIG-60, REQ-DOCS-15, REQ-DOCS-141, REQ-DOCS-142, REQ-DOCS-143, REQ-DOCS-144, REQ-DOCS-145, REQ-DOCS-146, REQ-DOCS-147, REQ-DOCS-148, REQ-DOCS-149, REQ-DOCS-150, REQ-DOCS-151 |
| M14.48 | amended 2026-12-21 | in force | REQ-DOCS-152, REQ-DOCS-153 |
| M14.49 | amended 2026-12-21 | in force | REQ-DOCS-36, REQ-DOCS-37, REQ-DOCS-40, REQ-DOCS-151 |
| M14.51 | amended 2026-12-22 | in force | REQ-DOCS-154 |
| M14.52 | amended 2026-12-23 | in force | REQ-DOCS-155 |
| M15.1 | amended 2026-12-12 | superseded by Q-375 | REQ-BUILD-145, REQ-PERM-42 |
| M15.2 | amended 2026-12-12 | superseded by Q-375 | REQ-BUILD-438 |
| M15.3 | amended 2026-12-22 | in force in part; superseded in part by Q-375 | REQ-BUILD-373, REQ-BUILD-374, REQ-PERM-49, REQ-PERM-51 |
| M15.4 | - | superseded by Q-375 | REQ-BUILD-439 |
| M15.5 | - | in force | none: a security analysis of the sandbox, its outcome the provenance check of M15.4 |
| M15.6 | amended 2026-12-26 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-49, REQ-BUILD-379, REQ-BUILD-380, REQ-BUILD-381, REQ-BUILD-382, REQ-BUILD-440, REQ-BUILD-450, REQ-PERM-40, REQ-PERM-43 |
| M15.7 | amended 2026-12-12 | superseded by Q-375 | REQ-BUILD-441 |
| M15.8 | amended 2026-12-22 | superseded by [0069](../decisions/0069-a-debian-package-for-debian-13.md) | REQ-CI-522, REQ-RELEASE-8 |
| M15.9 | amended 2026-12-23 | in force in part; superseded in part by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) | REQ-BUILD-370, REQ-BUILD-442, REQ-BUILD-443 |
| M15.10 | amended 2026-12-12 | superseded by Q-375 | REQ-BUILD-444 |
| M15.11 | - | in force | REQ-BUILD-371, REQ-BUILD-378, REQ-BUILD-445, REQ-BUILD-446, REQ-BUILD-447 |
| M15.12 | amended 2026-12-13 | in force | REQ-IMAGE-146 |
| M15.13 | amended 2026-12-23 | in force | REQ-BUILD-241, REQ-BUILD-376, REQ-BUILD-448, REQ-BUILD-449, REQ-SIGN-29 |
| M15.14 | amended 2026-12-12 | superseded by Q-375 | REQ-BUILD-375 |
| M15.15 | amended 2026-12-26 | superseded by M24.69 | REQ-BUILD-450 |
| M15.16 | - | in force | REQ-BUILD-118, REQ-BUILD-384, REQ-BUILD-451, REQ-IMAGE-203, REQ-IMAGE-204, REQ-IMAGE-205, REQ-IMAGE-206, REQ-PERM-46 |
| M15.17 | - | in force | REQ-BUILD-386 |
| M15.18 | amended 2026-12-20 | in force | REQ-BUILD-385 |
| M15.20 | amended 2026-12-23 | in force | REQ-BUILD-81, REQ-BUILD-453, REQ-BUILD-454, REQ-BUILD-595, REQ-SEC-43 |
| M15.21 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-72, REQ-BUILD-455, REQ-SIGN-28 |
| M15.22 | amended 2026-12-23 | in force | REQ-BUILD-41, REQ-BUILD-45, REQ-BUILD-48, REQ-BUILD-51, REQ-BUILD-172, REQ-BUILD-456, REQ-BUILD-457, REQ-DEP-33, REQ-UPDATE-165 |
| M15.23 | - | in force | REQ-BUILD-458, REQ-PERM-41, REQ-SEC-43 |
| M15.24 | amended 2026-12-30 | in force | REQ-BUILD-176, REQ-BUILD-180, REQ-BUILD-459, REQ-BUILD-460, REQ-BUILD-461, REQ-BUILD-462, REQ-BUILD-463, REQ-BUILD-464 |
| M15.25 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-177, REQ-BUILD-179, REQ-BUILD-465, REQ-BUILD-466, REQ-DEP-207, REQ-DEP-209 |
| M15.26 | amended 2026-12-30 | superseded by M15.45 | REQ-BUILD-467, REQ-BUILD-506 |
| M15.27 | amended 2026-12-30 | in force | REQ-BUILD-396, REQ-BUILD-468, REQ-CONTAINER-5, REQ-CONTAINER-28, REQ-CONTAINER-104, REQ-CONTAINER-105, REQ-CONTAINER-106, REQ-SIGN-43 |
| M15.28 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-37, REQ-BUILD-70, REQ-BUILD-172, REQ-IMAGE-207, REQ-IMAGE-208 |
| M15.29 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-186, REQ-IMAGE-49, REQ-IMAGE-209, REQ-IMAGE-210, REQ-IMAGE-211, REQ-SEC-48 |
| M15.30 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-85, REQ-BUILD-171, REQ-IMAGE-212, REQ-SEC-44 |
| M15.31 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-IMAGE-213, REQ-IMAGE-214 |
| M15.32 | amended 2026-12-22 | superseded by M15.56 | REQ-CI-522 |
| M15.33 | amended 2026-12-20 | in force | REQ-BUILD-221, REQ-BUILD-227, REQ-BUILD-228, REQ-BUILD-236, REQ-BUILD-241, REQ-BUILD-376, REQ-BUILD-469, REQ-BUILD-470, REQ-BUILD-471, REQ-BUILD-472, REQ-BUILD-473, REQ-BUILD-698, REQ-BUILD-699, REQ-BUILD-700 |
| M15.34 | amended 2026-12-23 | in force | REQ-BUILD-464, REQ-BUILD-474, REQ-BUILD-475, REQ-BUILD-476, REQ-BUILD-477, REQ-BUILD-478, REQ-BUILD-479, REQ-BUILD-480, REQ-BUILD-481, REQ-BUILD-482, REQ-BUILD-483, REQ-BUILD-484, REQ-BUILD-485, REQ-BUILD-486, REQ-BUILD-487, REQ-BUILD-488, REQ-BUILD-489, REQ-BUILD-490, REQ-BUILD-491 |
| M15.35 | amended 2026-12-18 | superseded by M15.34 | REQ-BUILD-492 |
| M15.36 | amended 2026-12-22 | superseded by M15.39 | none: a question to decide (the next place tried after a mismatch), merged into M15.39 unanswered |
| M15.37 | amended 2026-12-22 | superseded by M15.39 | REQ-BUILD-495 |
| M15.38 | amended 2026-12-22 | superseded by M15.39 | REQ-BUILD-496 |
| M15.39 | - | in force | REQ-BUILD-493, REQ-BUILD-494, REQ-BUILD-495, REQ-BUILD-496, REQ-BUILD-497 |
| M15.40 | amended 2026-12-20 | superseded by M0.59 | REQ-TEST-316 |
| M15.41 | amended 2026-12-22 | superseded by M15.39 | REQ-BUILD-497 |
| M15.42 | 2026-12-30 | superseded by [0056](../decisions/0056-the-build-sandbox-a-central-facility.md) | REQ-BUILD-498, REQ-BUILD-500 |
| M15.43 | 2026-12-30 | superseded by [0056](../decisions/0056-the-build-sandbox-a-central-facility.md) | REQ-BUILD-501, REQ-BUILD-502, REQ-BUILD-503, REQ-CLI-143 |
| M15.44 | 2026-12-30 | superseded by [0056](../decisions/0056-the-build-sandbox-a-central-facility.md) | REQ-BUILD-504, REQ-BUILD-505, REQ-RELEASE-54 |
| M15.45 | amended 2026-12-30 | in force | REQ-BUILD-499, REQ-BUILD-506, REQ-BUILD-507, REQ-BUILD-508, REQ-BUILD-509, REQ-BUILD-775, REQ-BUILD-776, REQ-BUILD-777, REQ-BUILD-778 |
| M15.46 | amended 2026-12-30 | in force | REQ-BUILD-507, REQ-BUILD-510, REQ-BUILD-511, REQ-BUILD-776, REQ-BUILD-779, REQ-BUILD-780, REQ-TEST-609 |
| M15.47 | 2026-12-30 | superseded by [0056](../decisions/0056-the-build-sandbox-a-central-facility.md) | none: dropped, as no build runs in a VM, there is no overhead of one to measure |
| M15.48 | amended 2026-12-23 | in force | REQ-IMAGE-173, REQ-IMAGE-215 |
| M15.49 | amended 2026-12-22 | in force | REQ-BUILD-385, REQ-BUILD-512, REQ-BUILD-546, REQ-CI-630, REQ-CI-733, REQ-CI-734, REQ-CI-735, REQ-OBSERVE-377, REQ-OUT-6, REQ-TEST-93 |
| M15.50 | - | in force | REQ-BUILD-513, REQ-BUILD-514, REQ-BUILD-739, REQ-BUILD-744, REQ-BUILD-788 |
| M15.51 | - | in force | REQ-BUILD-515, REQ-STORAGE-144 |
| M15.52 | - | in force | REQ-BUILD-516 |
| M15.53 | amended 2026-12-22 | in force | REQ-BUILD-408 |
| M15.54 | amended 2026-12-30 | in force in part; superseded in part by [0285](../decisions/0285-the-command-line-standard.md) | REQ-BUILD-517, REQ-BUILD-518, REQ-BUILD-736, REQ-CLI-144 |
| M15.55 | amended 2026-12-22 | in force | REQ-BUILD-519, REQ-BUILD-520, REQ-BUILD-521, REQ-BUILD-522, REQ-CLI-145 |
| M15.56 | amended 2026-12-22 | in force | REQ-BUILD-486, REQ-BUILD-523, REQ-BUILD-524 |
| M15.57 | amended 2026-12-23 | in force | REQ-IMAGE-133, REQ-IMAGE-163, REQ-IMAGE-164, REQ-IMAGE-171, REQ-IMAGE-175, REQ-IMAGE-176, REQ-IMAGE-216, REQ-IMAGE-217, REQ-IMAGE-218, REQ-IMAGE-219, REQ-IMAGE-220, REQ-IMAGE-221, REQ-IMAGE-280, REQ-LOGIN-64 |
| M15.58 | amended 2026-12-25 | superseded by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-409, REQ-BUILD-525, REQ-BUILD-526, REQ-CONFIG-447, REQ-DOCS-159 |
| M15.60 | amended 2026-12-23 | in force | REQ-BUILD-287, REQ-BUILD-289, REQ-BUILD-527, REQ-BUILD-528, REQ-IMAGE-222, REQ-RESOURCE-82 |
| M15.61 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-528, REQ-BUILD-529 |
| M15.62 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-530, REQ-BUILD-531, REQ-BUILD-532, REQ-IMAGE-1, REQ-IMAGE-2, REQ-IMAGE-3, REQ-IMAGE-4, REQ-IMAGE-5, REQ-IMAGE-6, REQ-IMAGE-7, REQ-IMAGE-8 |
| M15.63 | amended 2026-12-25 | in force | REQ-BUILD-533, REQ-BUILD-534, REQ-FORMAT-170, REQ-IMAGE-326, REQ-IMAGE-327, REQ-IMAGE-328, REQ-IMAGE-329, REQ-IMAGE-330, REQ-IMAGE-331, REQ-IMAGE-332, REQ-IMAGE-333, REQ-IMAGE-334, REQ-IMAGE-335, REQ-IMAGE-336 |
| M15.64 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-268, REQ-BUILD-292, REQ-BUILD-535 |
| M15.65 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-536, REQ-BUILD-537, REQ-IMAGE-347, REQ-IMAGE-348, REQ-IMAGE-349, REQ-IMAGE-350, REQ-MODULE-157, REQ-MODULE-158, REQ-MODULE-159, REQ-MODULE-160 |
| M15.66 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-538, REQ-IMAGE-223 |
| M15.67 | amended 2026-12-27 | in force | REQ-BUILD-279, REQ-BUILD-539, REQ-BUILD-540 |
| M15.68 | - | in force | REQ-BUILD-541, REQ-TEST-390, REQ-TEST-391 |
| M15.69 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-DEP-76, REQ-DEP-208, REQ-DEP-209, REQ-DEP-210, REQ-DEP-211, REQ-DEP-212, REQ-IMAGE-383, REQ-SEC-237, REQ-SEC-281 |
| M15.70 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md), [0311](../decisions/0311-no-plugins-and-no-webassembly.md) | REQ-BUILD-277, REQ-CONFIG-196, REQ-CONFIG-448, REQ-CONTAINER-6, REQ-IMAGE-86, REQ-IMAGE-178, REQ-IMAGE-179, REQ-IMAGE-224 |
| M15.71 | - | in force | REQ-BOOT-25, REQ-BUILD-291, REQ-BUILD-542, REQ-BUILD-543, REQ-BUILD-544, REQ-BUILD-545, REQ-IMAGE-46, REQ-IMAGE-47, REQ-IMAGE-325 |
| M15.72 | - | in force | REQ-DOCS-160, REQ-DOCS-161 |
| M15.73 | amended 2026-12-22 | in force | none: candidates measured and kept or rejected, the outcome open |
| M15.74 | amended 2026-12-22 | in force | REQ-BUILD-546 |
| M15.77 | amended 2026-12-26 | in force | REQ-BUILD-304, REQ-BUILD-547, REQ-BUILD-726 |
| M15.78 | amended 2026-12-26 | in force | REQ-BUILD-303, REQ-BUILD-304, REQ-BUILD-305, REQ-BUILD-306, REQ-BUILD-548, REQ-BUILD-727, REQ-BUILD-729, REQ-BUILD-730 |
| M15.93 | amended 2026-12-24 | in force | REQ-BUILD-557, REQ-BUILD-558, REQ-PERM-187, REQ-PERM-188, REQ-PERM-189, REQ-PERM-190, REQ-PERM-191, REQ-PERM-192 |
| M15.122 | - | in force | REQ-BUILD-782, REQ-BUILD-783 |
| M15.155 | - | in force | REQ-BUILD-785 |
| M15.158 | - | in force | REQ-MODULE-252 |
| M15.123 | - | in force | REQ-BUILD-6, REQ-BUILD-7, REQ-BUILD-8, REQ-BUILD-9, REQ-BUILD-10, REQ-BUILD-11, REQ-BUILD-12 |
| M15.19 | amended 2026-12-22 | superseded by M15.33 | REQ-BUILD-452 |
| M15.76 | amended 2026-12-22 | in force | REQ-BUILD-64, REQ-BUILD-259, REQ-BUILD-260, REQ-BUILD-261, REQ-BUILD-262, REQ-BUILD-263, REQ-BUILD-264, REQ-BUILD-265, REQ-BUILD-266, REQ-CI-691, REQ-CI-736 |
| M15.132 | - | in force | REQ-BUILD-731, REQ-BUILD-732, REQ-CONTAINER-100, REQ-SIGN-43 |
| M15.133 | - | in force | REQ-IMAGE-325 |
| M15.144 | amended 2027-01-01 | in force | REQ-BUILD-734, REQ-CI-6135, REQ-CI-6223, REQ-CI-6228, REQ-CI-6273 |
| M15.145 | - | in force | REQ-CI-6207 |
| M15.154 | - | in force | REQ-BUILD-61, REQ-BUILD-260, REQ-BUILD-262, REQ-BUILD-383, REQ-ENGINE-11 |
| M15.156 | - | in force | REQ-ENGINE-12, REQ-ENGINE-13 |
| M15.157 | - | in force | REQ-BUILD-787, REQ-BUILD-788 |
| M15.159 | - | in force | none: a question for the coordinator, where the count of `validate` runs for a block; nothing built |
| M17.1 | amended 2026-12-20 | in force | REQ-FLEET-49 |
| M17.2 | amended 2026-12-22 | in force in part; superseded in part by Q-439, Q-484 | REQ-FLEET-47, REQ-FLEET-153, REQ-FLEET-154, REQ-IDENTITY-214, REQ-IDENTITY-215, REQ-IDENTITY-231 |
| M17.3 | amended 2026-12-28 | in force | REQ-FLEET-40, REQ-FLEET-41, REQ-FLEET-48, REQ-FLEET-155, REQ-FLEET-156, REQ-FLEET-320, REQ-IMAGE-60, REQ-IMAGE-87, REQ-IMAGE-88, REQ-IMAGE-90, REQ-IMAGE-92, REQ-IMAGE-93, REQ-IMAGE-96, REQ-IMAGE-97, REQ-IMAGE-98, REQ-IMAGE-99, REQ-IMAGE-100, REQ-IMAGE-101, REQ-IMAGE-102, REQ-IMAGE-103, REQ-IMAGE-104, REQ-IMAGE-105, REQ-IMAGE-106, REQ-IMAGE-107, REQ-IMAGE-108, REQ-IMAGE-109, REQ-IMAGE-110, REQ-OBSERVE-200, REQ-OBSERVE-253, REQ-OBSERVE-254, REQ-OBSERVE-255, REQ-OBSERVE-256, REQ-OBSERVE-257, REQ-OBSERVE-258, REQ-OBSERVE-259 |
| M17.4 | amended 2026-12-20 | in force in part; superseded in part by Q-512 | REQ-FLEET-88, REQ-FLEET-157, REQ-FLEET-158, REQ-FLEET-159, REQ-IDENTITY-124 |
| M17.5 | amended 2026-12-20 | superseded by M17.31 | REQ-FLEET-160 |
| M17.6 | amended 2026-12-22 | in force in part; superseded in part by Q-439 | REQ-FLEET-161, REQ-OBSERVE-260, REQ-OBSERVE-261 |
| M17.7 | amended 2026-12-20 | superseded by M17.32 | REQ-FLEET-162, REQ-FLEET-211 |
| M17.8 | amended 2026-12-20 | in force in part; superseded in part by M16.9 | REQ-CLUSTER-248, REQ-CLUSTER-249, REQ-CLUSTER-250, REQ-FLEET-163 |
| M17.9 | amended 2026-12-16 | superseded by M7.24 | REQ-FLEET-51, REQ-OBSERVE-262 |
| M17.10 | amended 2026-12-23 | in force | REQ-FLEET-50, REQ-FLEET-164, REQ-FLEET-165, REQ-FLEET-207, REQ-SCAN-99 |
| M17.11 | amended 2026-12-16 | superseded by M14.3 | REQ-FLEET-166 |
| M17.12 | amended 2026-12-20 | in force | REQ-DOCS-162, REQ-FLEET-230 |
| M17.13 | - | in force | REQ-OBSERVE-263, REQ-TEST-274 |
| M17.14 | amended 2026-12-23 | in force in part; superseded in part by [0096](../decisions/0096-the-administrators-rights.md) | REQ-FLEET-167, REQ-FLEET-168, REQ-FLEET-169, REQ-FLEET-170, REQ-OBSERVE-101, REQ-OBSERVE-102, REQ-OBSERVE-103, REQ-OBSERVE-104, REQ-OBSERVE-196, REQ-PERM-58 |
| M17.15 | - | in force | REQ-PERM-160 |
| M17.16 | - | in force | REQ-FIREWALL-193, REQ-SEC-124 |
| M17.17 | amended 2026-12-23 | in force | REQ-FLEET-161, REQ-FLEET-171, REQ-FLEET-172, REQ-FLEET-173, REQ-FLEET-174, REQ-FLEET-208, REQ-IDENTITY-37, REQ-IDENTITY-39, REQ-IDENTITY-40, REQ-OBSERVE-160, REQ-OBSERVE-161 |
| M17.18 | - | in force | REQ-FLEET-40, REQ-FLEET-175, REQ-FLEET-176, REQ-FLEET-177, REQ-FLEET-178, REQ-FLEET-179, REQ-FLEET-186, REQ-OBSERVE-192, REQ-OBSERVE-193, REQ-OBSERVE-194, REQ-OBSERVE-195, REQ-OBSERVE-303 |
| M17.19 | - | in force | REQ-FLEET-180, REQ-FLEET-181, REQ-OBSERVE-264 |
| M17.20 | amended 2026-12-22 | in force | REQ-FLEET-182, REQ-FLEET-183, REQ-NET-698 |
| M17.21 | - | in force | REQ-FLEET-184, REQ-FLEET-185, REQ-FLEET-186, REQ-FLEET-187, REQ-FLEET-188 |
| M17.22 | amended 2026-12-23 | in force | REQ-FLEET-189, REQ-FLEET-190, REQ-OBSERVE-195, REQ-OBSERVE-265, REQ-OBSERVE-266 |
| M17.23 | - | in force | REQ-FLEET-191, REQ-FLEET-192, REQ-FLEET-193, REQ-OBSERVE-197, REQ-OBSERVE-198, REQ-OBSERVE-199 |
| M17.24 | - | in force | REQ-FLEET-194, REQ-FLEET-195 |
| M17.25 | - | in force | REQ-CRYPTO-203, REQ-FLEET-189, REQ-FLEET-196, REQ-FLEET-197, REQ-OBSERVE-199, REQ-OBSERVE-267 |
| M17.26 | - | in force | REQ-FLEET-195, REQ-FLEET-198, REQ-FLEET-199, REQ-FLEET-200 |
| M17.27 | - | in force | REQ-OBSERVE-268, REQ-OBSERVE-269 |
| M17.28 | - | in force | REQ-DEP-214, REQ-FLEET-161, REQ-FLEET-164, REQ-FLEET-201, REQ-FLEET-202, REQ-FLEET-203, REQ-SCAN-100 |
| M17.29 | - | in force | REQ-FLEET-204, REQ-SCAN-101, REQ-SCAN-102 |
| M17.30 | - | in force | REQ-COMPLIANCE-2, REQ-FLEET-145, REQ-FLEET-205, REQ-FLEET-206, REQ-FLEET-207 |
| M17.31 | amended 2026-12-23 | in force | REQ-FLEET-161, REQ-FLEET-208, REQ-FLEET-209, REQ-FLEET-210, REQ-OBSERVE-270, REQ-OBSERVE-271, REQ-OBSERVE-272, REQ-OBSERVE-273, REQ-OBSERVE-276 |
| M17.32 | - | in force | REQ-FLEET-101, REQ-FLEET-102, REQ-FLEET-211, REQ-FLEET-212, REQ-FLEET-213, REQ-FLEET-214, REQ-FLEET-215, REQ-FLEET-216, REQ-IDENTITY-105 |
| M17.33 | - | in force | REQ-FLEET-217, REQ-FLEET-218, REQ-LOGIN-118, REQ-LOGIN-119, REQ-OBSERVE-276 |
| M17.34 | - | in force | REQ-FLEET-102, REQ-FLEET-156, REQ-FLEET-215, REQ-FLEET-219, REQ-FLEET-220, REQ-FLEET-221, REQ-FLEET-222, REQ-IDENTITY-216, REQ-NET-653 |
| M17.35 | - | in force | REQ-FLEET-223, REQ-FLEET-224, REQ-OBSERVE-274 |
| M17.36 | - | in force | REQ-OBSERVE-269, REQ-OBSERVE-275, REQ-OBSERVE-276 |
| M17.37 | - | in force | REQ-FLEET-103, REQ-FLEET-219, REQ-FLEET-225, REQ-FLEET-226, REQ-FLEET-227, REQ-FLEET-228, REQ-FLEET-236 |
| M17.38 | amended 2026-12-23 | in force | REQ-FLEET-229, REQ-FLEET-230, REQ-TEST-398 |
| M17.39 | - | in force | REQ-FLEET-158, REQ-FLEET-231, REQ-FLEET-232, REQ-FLEET-233, REQ-FLEET-234 |
| M17.40 | amended 2026-12-23 | in force | REQ-FLEET-235, REQ-FLEET-236, REQ-FLEET-237, REQ-FLEET-238, REQ-OBSERVE-102, REQ-OBSERVE-272 |
| M15.137 | - | in force | REQ-ECOSYSTEM-9, REQ-ECOSYSTEM-10, REQ-ECOSYSTEM-11, REQ-ECOSYSTEM-12, REQ-ECOSYSTEM-13, REQ-ECOSYSTEM-14 |
| M17.41 | amended 2026-12-20 | in force | none: decision records and their amendments written |
| M17.45 | - | in force | REQ-STATUS-18, REQ-STATUS-19, REQ-STATUS-20, REQ-STATUS-21 |
| M16.1 | amended 2026-12-23 | in force | REQ-MIGRATIONS-2, REQ-MIGRATIONS-3, REQ-MIGRATIONS-4, REQ-MIGRATIONS-5, REQ-MIGRATIONS-6, REQ-MIGRATIONS-7, REQ-MIGRATIONS-9, REQ-MIGRATIONS-13, REQ-MIGRATIONS-14, REQ-MIGRATIONS-18, REQ-MIGRATIONS-19, REQ-MIGRATIONS-38, REQ-MIGRATIONS-39, REQ-MIGRATIONS-53, REQ-MIGRATIONS-54, REQ-UPDATE-172 |
| M16.2 | amended 2026-12-30 | in force | REQ-DATABASE-189, REQ-FLEET-148, REQ-FLEET-149, REQ-FLEET-150, REQ-MIGRATIONS-7, REQ-MIGRATIONS-55, REQ-MIGRATIONS-56, REQ-MIGRATIONS-57, REQ-MIGRATIONS-58, REQ-MIGRATIONS-59, REQ-MIGRATIONS-60, REQ-MIGRATIONS-61, REQ-MIGRATIONS-62, REQ-MIGRATIONS-63, REQ-MIGRATIONS-64, REQ-MIGRATIONS-65, REQ-MIGRATIONS-66, REQ-MIGRATIONS-67, REQ-MIGRATIONS-71, REQ-UPDATE-172, REQ-UPDATE-173 |
| M16.3 | amended 2026-12-30 | in force | REQ-TEST-165, REQ-TEST-393, REQ-TEST-394, REQ-UPDATE-179, REQ-UPDATE-264, REQ-UPDATE-265, REQ-UPDATE-266, REQ-UPDATE-267, REQ-UPDATE-278, REQ-UPDATE-279 |
| M16.4 | amended 2026-12-20 | in force | REQ-UPDATE-182 |
| M16.5 | amended 2026-12-20 | in force in part; superseded in part by M19.38 | REQ-CLUSTER-210, REQ-CLUSTER-211, REQ-CLUSTER-212, REQ-CLUSTER-213 |
| M16.6 | amended 2026-12-23 | in force | REQ-FLEET-151, REQ-FLEET-152 |
| M16.7 | amended 2026-12-20 | in force | REQ-CLUSTER-214, REQ-CLUSTER-215, REQ-CLUSTER-216, REQ-CLUSTER-217, REQ-MIGRATIONS-73, REQ-MIGRATIONS-74, REQ-MIGRATIONS-75, REQ-MIGRATIONS-76, REQ-UPDATE-173, REQ-UPDATE-174, REQ-UPDATE-175, REQ-UPDATE-224 |
| M16.8 | amended 2026-12-22 | in force | REQ-CLUSTER-218, REQ-CLUSTER-219, REQ-CLUSTER-220, REQ-CLUSTER-221, REQ-CLUSTER-222, REQ-CLUSTER-223, REQ-CLUSTER-224, REQ-FLEET-118, REQ-FLEET-119, REQ-FLEET-273 |
| M16.9 | amended 2026-12-21 | in force | REQ-CLUSTER-225, REQ-CLUSTER-226, REQ-CLUSTER-227, REQ-CLUSTER-228, REQ-CLUSTER-229, REQ-CLUSTER-230, REQ-CLUSTER-231 |
| M16.10 | amended 2026-12-20 | in force | REQ-CLUSTER-78, REQ-CLUSTER-79, REQ-CLUSTER-80, REQ-CLUSTER-81, REQ-CLUSTER-82, REQ-UPDATE-176 |
| M16.11 | - | in force | REQ-STORAGE-145, REQ-STORAGE-146, REQ-STORAGE-147, REQ-STORAGE-148, REQ-STORAGE-149, REQ-STORAGE-150 |
| M16.12 | amended 2026-12-25 | in force | REQ-MIGRATIONS-29, REQ-MIGRATIONS-30, REQ-MIGRATIONS-31, REQ-MIGRATIONS-32, REQ-MIGRATIONS-33, REQ-MIGRATIONS-34, REQ-MIGRATIONS-35, REQ-MIGRATIONS-36, REQ-MIGRATIONS-37, REQ-TEST-395, REQ-TEST-396, REQ-TEST-397, REQ-UPDATE-175 |
| M16.13 | amended 2026-12-20 | in force | REQ-CLUSTER-232, REQ-CLUSTER-233, REQ-CLUSTER-234, REQ-CLUSTER-235, REQ-CLUSTER-236, REQ-CLUSTER-237, REQ-CLUSTER-238, REQ-DATABASE-103, REQ-DATABASE-104, REQ-DATABASE-105, REQ-DATABASE-106, REQ-DATABASE-107, REQ-MIGRATIONS-18, REQ-MIGRATIONS-53, REQ-MIGRATIONS-54, REQ-TEST-281 |
| M16.14 | amended 2026-12-20 | superseded by Q-605 | REQ-CLUSTER-239, REQ-CLUSTER-240, REQ-CLUSTER-241 |
| M16.15 | - | in force | REQ-CLUSTER-66, REQ-CLUSTER-242, REQ-CLUSTER-243 |
| M16.16 | - | in force | REQ-MIGRATIONS-18, REQ-STORAGE-151, REQ-UPDATE-169, REQ-UPDATE-170, REQ-UPDATE-171, REQ-UPDATE-209 |
| M16.17 | amended 2026-12-20 | in force | REQ-CI-737, REQ-CLUSTER-244, REQ-CLUSTER-245, REQ-CLUSTER-246, REQ-CLUSTER-247, REQ-TEST-281, REQ-TEST-282, REQ-UPDATE-177 |
| M16.18 | amended 2026-12-25 | in force | REQ-CONTAINER-31, REQ-MIGRATIONS-15, REQ-MIGRATIONS-16, REQ-MIGRATIONS-63, REQ-UPDATE-178 |
| M17.42 | - | in force | REQ-FLEET-239 |
| M17.53 | - | in force | REQ-CLI-142, REQ-CLI-149, REQ-CLI-150 |
| M16.19 | - | in force | none: no requirement of the migrations' or the cluster's pages names it yet |
| M18.1 | - | in force | REQ-CLUSTER-57, REQ-IMAGE-151 |
| M18.2 | amended 2026-12-12 | in force in part; superseded in part by Q-384 | REQ-IDENTITY-217, REQ-IDENTITY-218, REQ-IDENTITY-219, REQ-VAULT-139, REQ-VAULT-153, REQ-VAULT-209 |
| M18.3 | - | in force | REQ-CRYPTO-204, REQ-IDENTITY-92 |
| M18.4 | - | in force | REQ-IDENTITY-220, REQ-SIGN-175, REQ-TPM-1, REQ-TPM-2, REQ-TPM-5, REQ-TPM-6, REQ-TPM-24, REQ-TPM-25, REQ-TPM-26, REQ-TPM-27, REQ-TPM-28, REQ-TPM-29, REQ-TPM-31, REQ-UPDATE-108 |
| M18.5 | - | in force | REQ-CRYPTO-205, REQ-IDENTITY-221 |
| M18.6 | - | in force in part; superseded in part by [0307](../decisions/0307-atomos-ledger-the-one-log-engine.md) | REQ-IDENTITY-222, REQ-IDENTITY-223 |
| M18.7 | amended 2026-12-16 | in force | REQ-IDENTITY-63, REQ-IDENTITY-78, REQ-IDENTITY-79, REQ-IDENTITY-81, REQ-IDENTITY-82, REQ-IDENTITY-83, REQ-IDENTITY-117, REQ-IDENTITY-131, REQ-IDENTITY-224 |
| M18.8 | amended 2026-12-16 | in force in part; superseded in part by Q-484 | REQ-IDENTITY-80, REQ-IDENTITY-225, REQ-IDENTITY-226, REQ-IDENTITY-227 |
| M18.9 | amended 2026-12-16 | in force | REQ-IDENTITY-83, REQ-IDENTITY-228, REQ-IDENTITY-229 |
| M18.10 | amended 2026-12-22 | in force in part; superseded in part by Q-497 | REQ-FLEET-240, REQ-IDENTITY-63, REQ-IDENTITY-64, REQ-IDENTITY-83, REQ-IDENTITY-119, REQ-IDENTITY-230, REQ-IDENTITY-231, REQ-IDENTITY-232, REQ-SEC-125 |
| M18.11 | amended 2026-12-22 | in force in part; superseded in part by [0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md), [0096](../decisions/0096-the-administrators-rights.md), Q-621 | REQ-IDENTITY-117, REQ-IDENTITY-137, REQ-IDENTITY-233, REQ-IDENTITY-234, REQ-IDENTITY-235, REQ-IDENTITY-236, REQ-LOGIN-115, REQ-LOGIN-117, REQ-LOGIN-118 |
| M18.12 | - | in force | REQ-IDENTITY-237, REQ-IDENTITY-238 |
| M18.13 | - | in force | REQ-CLUSTER-251, REQ-IDENTITY-120, REQ-IDENTITY-239 |
| M18.14 | amended 2026-12-16 | in force in part; superseded in part by Q-487 | REQ-CONFIG-361, REQ-IDENTITY-76, REQ-IDENTITY-77, REQ-IDENTITY-240, REQ-IDENTITY-241, REQ-IDENTITY-242 |
| M18.15 | - | in force | REQ-IDENTITY-243, REQ-IDENTITY-244 |
| M18.16 | amended 2026-12-20 | in force in part; superseded in part by Q-487 | REQ-IDENTITY-91, REQ-IDENTITY-245, REQ-NET-478, REQ-NET-491, REQ-NET-646, REQ-NET-647, REQ-NET-648 |
| M18.17 | amended 2026-12-12 | superseded by M18.24 | REQ-IDENTITY-246, REQ-SIGN-153 |
| M18.18 | amended 2026-12-12 | superseded by M18.24 | REQ-IDENTITY-247, REQ-LOGIN-128 |
| M18.19 | amended 2026-12-20 | superseded by M18.25 | REQ-VAULT-188 |
| M18.20 | amended 2026-12-12 | superseded by M18.27 | REQ-SIGN-153 |
| M18.21 | amended 2026-12-20 | in force in part; superseded in part by Q-384 | REQ-IDENTITY-248, REQ-LOGIN-121, REQ-LOGIN-122, REQ-LOGIN-123, REQ-LOGIN-124 |
| M18.22 | amended 2026-12-20 | in force | REQ-LOGIN-138, REQ-LOGIN-139, REQ-PERM-162 |
| M18.23 | amended 2026-12-12 | in force in part; superseded in part by Q-384 | REQ-BACKUP-206, REQ-IDENTITY-249, REQ-IDENTITY-250, REQ-VAULT-176, REQ-VAULT-272 |
| M18.24 | amended 2026-12-22 | in force | REQ-IDENTITY-251, REQ-IDENTITY-252, REQ-IDENTITY-253, REQ-SIGN-125, REQ-VAULT-193, REQ-VAULT-207 |
| M18.25 | amended 2026-12-22 | in force | REQ-VAULT-168, REQ-VAULT-172, REQ-VAULT-174, REQ-VAULT-184, REQ-VAULT-185 |
| M18.26 | amended 2026-12-20 | in force | REQ-FLEET-103, REQ-IDENTITY-254, REQ-PERM-163 |
| M18.27 | amended 2026-12-20 | in force | REQ-SIGN-88, REQ-SIGN-90, REQ-SIGN-116, REQ-VAULT-40, REQ-VAULT-206 |
| M18.28 | amended 2026-12-31 | in force | REQ-IDENTITY-255, REQ-IDENTITY-256, REQ-IDENTITY-257, REQ-PDF-251, REQ-STATUS-33, REQ-STATUS-34, REQ-STATUS-35, REQ-STATUS-39, REQ-STATUS-40, REQ-VAULT-178, REQ-VAULT-213, REQ-VAULT-214, REQ-VAULT-216 |
| M18.29 | amended 2026-12-20 | in force | REQ-IDENTITY-258, REQ-IDENTITY-259, REQ-SIGN-124, REQ-VAULT-201, REQ-VAULT-202 |
| M18.30 | amended 2026-12-23 | in force | REQ-FLEET-79, REQ-FLEET-83, REQ-FLEET-90, REQ-SIGN-117, REQ-UPDATE-117, REQ-UPDATE-165 |
| M18.31 | amended 2026-12-22 | in force | REQ-IDENTITY-27, REQ-IDENTITY-28, REQ-IDENTITY-29, REQ-IDENTITY-260, REQ-NET-649 |
| M18.32 | amended 2026-12-22 | in force | REQ-CRYPTO-53, REQ-IDENTITY-138, REQ-IDENTITY-139, REQ-IDENTITY-140, REQ-IDENTITY-261, REQ-SIGN-145, REQ-SIGN-152 |
| M18.33 | - | in force | REQ-IDENTITY-262, REQ-NET-650, REQ-NET-651 |
| M18.34 | amended 2026-12-20 | superseded by Q-621 | REQ-IDENTITY-84, REQ-IDENTITY-117, REQ-IDENTITY-136, REQ-IDENTITY-263 |
| M18.35 | amended 2026-12-20 | superseded by Q-511 | REQ-IDENTITY-122, REQ-IDENTITY-123 |
| M18.36 | - | in force | REQ-IDENTITY-121, REQ-IDENTITY-264, REQ-NET-652 |
| M18.37 | - | in force | none: a spike to learn the vendors' EK chains |
| M18.38 | amended 2026-12-20 | in force | REQ-IDENTITY-216, REQ-IDENTITY-265, REQ-NET-653 |
| M18.39 | - | in force | REQ-CONFIG-309, REQ-IDENTITY-126, REQ-IDENTITY-127, REQ-NET-403 |
| M18.40 | amended 2026-12-22 | in force | REQ-IDENTITY-266 |
| M18.41 | - | in force | REQ-TEST-399 |
| M18.42 | - | in force | REQ-DOCS-163 |
| M18.43 | amended 2026-12-23 | in force in part; superseded in part by [0096](../decisions/0096-the-administrators-rights.md) | REQ-IDENTITY-30, REQ-IDENTITY-32, REQ-IDENTITY-35, REQ-IDENTITY-105, REQ-IDENTITY-267, REQ-LOGIN-126, REQ-LOGIN-127, REQ-PERM-127, REQ-PERM-129, REQ-PERM-130, REQ-PERM-141, REQ-VAULT-169, REQ-VAULT-186 |
| M18.44 | amended 2026-12-22 | in force | REQ-IDENTITY-52, REQ-IDENTITY-268, REQ-LOGIN-106, REQ-LOGIN-108, REQ-LOGIN-109, REQ-LOGIN-110, REQ-VAULT-218, REQ-VAULT-224, REQ-VAULT-225, REQ-VAULT-227, REQ-VAULT-229 |
| M18.48 | - | in force | REQ-IDENTITY-270, REQ-LOGIN-114, REQ-LOGIN-140, REQ-VAULT-230 |
| M18.45 | amended 2026-12-22 | in force | REQ-CLI-151, REQ-IDENTITY-269, REQ-SIGN-125 |
| M18.46 | amended 2026-12-22 | in force | REQ-CONFIG-364, REQ-CONFIG-449, REQ-NET-654 |
| M18.47 | amended 2026-12-22 | in force | REQ-IDENTITY-128, REQ-IDENTITY-129, REQ-NET-655 |
| M18.49 | amended 2026-12-25 | in force | REQ-IDENTITY-15, REQ-IDENTITY-145, REQ-IDENTITY-208, REQ-IDENTITY-271, REQ-SIGN-178, REQ-VAULT-323 |
| M18.55 | - | in force | REQ-IMAGE-363 |
| M18.64 | - | in force | REQ-IDENTITY-106 |
| M18.68 | - | in force | REQ-IDENTITY-336 |
| M19.1 | amended 2026-12-23 | in force | REQ-SIGN-37 |
| M19.2 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-3, REQ-BUILD-92, REQ-BUILD-162, REQ-BUILD-322, REQ-BUILD-576, REQ-SIGN-33, REQ-SIGN-37, REQ-STORAGE-152, REQ-STORAGE-153, REQ-STORAGE-154 |
| M19.3 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-BUILD-164, REQ-BUILD-165, REQ-RELEASE-55, REQ-RELEASE-56, REQ-RELEASE-57, REQ-STORAGE-46, REQ-STORAGE-155 |
| M19.4 | amended 2026-12-13 | in force | REQ-BOOT-79, REQ-BOOT-205, REQ-BOOT-206, REQ-STORAGE-10, REQ-STORAGE-17, REQ-STORAGE-37, REQ-STORAGE-38, REQ-STORAGE-39, REQ-STORAGE-40, REQ-STORAGE-41, REQ-STORAGE-84, REQ-STORAGE-100, REQ-STORAGE-156, REQ-STORAGE-157, REQ-VAULT-75, REQ-VAULT-111, REQ-VAULT-273, REQ-VAULT-274 |
| M19.5 | amended 2026-12-20 | in force | REQ-INSTALL-77, REQ-MODULE-137, REQ-STORAGE-1, REQ-STORAGE-2, REQ-STORAGE-3, REQ-STORAGE-15, REQ-STORAGE-16, REQ-STORAGE-17, REQ-STORAGE-18, REQ-STORAGE-19, REQ-STORAGE-20, REQ-STORAGE-21, REQ-STORAGE-24, REQ-STORAGE-26, REQ-STORAGE-31, REQ-STORAGE-158, REQ-STORAGE-159, REQ-STORAGE-160, REQ-TESTIMAGE-7 |
| M19.6 | amended 2026-12-20 | superseded by M10.24 | REQ-BACKUP-87, REQ-BACKUP-88, REQ-STORAGE-161 |
| M19.7 | amended 2026-12-22 | in force in part; superseded in part by Q-362 | REQ-CLUSTER-94, REQ-CLUSTER-252, REQ-STORAGE-162, REQ-STORAGE-163 |
| M19.8 | amended 2026-12-20 | superseded by M19.29 | REQ-CLUSTER-253, REQ-STORAGE-175 |
| M19.9 | amended 2026-12-23 | in force | REQ-POWER-2, REQ-POWER-3, REQ-POWER-4 |
| M19.10 | amended 2026-12-23 | in force in part; superseded in part by Q-465 | REQ-STORAGE-43, REQ-STORAGE-164, REQ-STORAGE-165, REQ-STORAGE-172 |
| M19.11 | amended 2026-12-23 | superseded by M19.41 | REQ-STORAGE-202, REQ-TEST-400 |
| M19.12 | amended 2026-12-22 | in force | REQ-FORMAT-37, REQ-IMAGE-229, REQ-STORAGE-8 |
| M19.13 | amended 2026-12-23 | superseded by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-RELEASE-55, REQ-RELEASE-58 |
| M19.14 | amended 2026-12-16 | in force | REQ-BUILD-159, REQ-RELEASE-59, REQ-RELEASE-60, REQ-STORAGE-44, REQ-STORAGE-45, REQ-STORAGE-166 |
| M19.15 | amended 2026-12-21 | in force | REQ-STORAGE-48, REQ-STORAGE-49, REQ-STORAGE-65, REQ-STORAGE-167, REQ-STORAGE-168, REQ-UPDATE-85 |
| M19.16 | amended 2026-12-26 | in force | REQ-STORAGE-169, REQ-STORAGE-341, REQ-STORAGE-342, REQ-STORAGE-343, REQ-STORAGE-344, REQ-STORAGE-345, REQ-STORAGE-346, REQ-STORAGE-347, REQ-STORAGE-348 |
| M19.17 | amended 2026-12-20 | in force | REQ-STORAGE-110, REQ-STORAGE-114, REQ-STORAGE-117, REQ-STORAGE-118, REQ-STORAGE-170 |
| M19.18 | - | in force | REQ-STORAGE-109, REQ-STORAGE-171, REQ-ZFS-2 |
| M19.19 | amended 2026-12-20 | in force | REQ-CONFIG-451, REQ-CONFIG-452, REQ-STORAGE-111, REQ-STORAGE-120, REQ-STORAGE-121, REQ-STORAGE-172 |
| M19.20 | amended 2026-12-27 | in force | REQ-IMAGE-118, REQ-STORAGE-119, REQ-STORAGE-173, REQ-STORAGE-174, REQ-STORAGE-175 |
| M19.21 | amended 2026-12-22 | in force | REQ-STORAGE-112, REQ-STORAGE-172, REQ-STORAGE-176 |
| M19.22 | - | in force | REQ-STORAGE-177 |
| M19.23 | amended 2026-12-25 | in force | REQ-CLI-152, REQ-CLI-153, REQ-STORAGE-5, REQ-STORAGE-116, REQ-STORAGE-178, REQ-STORAGE-179, REQ-STORAGE-180, REQ-STORAGE-187 |
| M19.24 | - | in force | REQ-STORAGE-166 |
| M19.25 | - | in force | REQ-OBSERVE-188, REQ-OBSERVE-190, REQ-STORAGE-181 |
| M19.26 | amended 2026-12-20 | superseded by M19.41 | REQ-TEST-401, REQ-TEST-402 |
| M19.27 | - | in force | REQ-DOCS-164 |
| M19.28 | amended 2026-12-20 | in force | none: measurements that inform the defaults |
| M19.29 | amended 2026-12-26 | in force | REQ-CLUSTER-254, REQ-CLUSTER-255, REQ-STORAGE-89, REQ-STORAGE-182, REQ-STORAGE-183 |
| M19.30 | - | in force | REQ-CONFIG-453, REQ-CONFIG-454, REQ-STORAGE-4, REQ-STORAGE-114, REQ-STORAGE-115, REQ-STORAGE-184 |
| M19.31 | - | in force | REQ-IMAGE-40, REQ-IMAGE-53, REQ-IMAGE-230, REQ-INSTALL-67, REQ-INSTALL-68, REQ-STORAGE-179, REQ-STORAGE-185, REQ-STORAGE-186 |
| M19.32 | amended 2026-12-22 | in force | REQ-INSTALL-31, REQ-INSTALL-78, REQ-INSTALL-79, REQ-INSTALL-80, REQ-INSTALL-81, REQ-INSTALL-82 |
| M19.33 | - | in force | REQ-BOOT-161, REQ-BOOT-162 |
| M19.34 | - | in force | REQ-CONFIG-273, REQ-CONFIG-455, REQ-STORAGE-107, REQ-STORAGE-122, REQ-STORAGE-187, REQ-STORAGE-188, REQ-STORAGE-199, REQ-STORAGE-323, REQ-VAULT-275 |
| M19.35 | - | in force | REQ-BACKUP-89, REQ-STORAGE-189 |
| M19.36 | - | in force | REQ-STORAGE-190, REQ-STORAGE-191, REQ-STORAGE-192 |
| M19.37 | - | in force | REQ-STORAGE-17, REQ-STORAGE-193, REQ-VAULT-276, REQ-VAULT-277, REQ-VAULT-278 |
| M19.38 | - | in force | REQ-STORAGE-194, REQ-STORAGE-195, REQ-VAULT-269, REQ-VAULT-279 |
| M19.39 | - | in force | REQ-STORAGE-196, REQ-STORAGE-197, REQ-STORAGE-198 |
| M19.40 | - | in force | REQ-STORAGE-199, REQ-STORAGE-200, REQ-STORAGE-201, REQ-VAULT-280 |
| M19.41 | amended 2026-12-23 | in force | REQ-STORAGE-202, REQ-TEST-402, REQ-TEST-403 |
| M19.42 | amended 2026-12-20 | in force | REQ-IMAGE-176, REQ-STORAGE-203 |
| M19.43 | amended 2026-12-21 | in force | REQ-IMAGE-177 |
| M19.44 | amended 2026-12-22 | in force | REQ-BUILD-405, REQ-BUILD-577, REQ-SEC-170, REQ-STORAGE-204 |
| M19.45 | amended 2026-12-22 | in force | REQ-STORAGE-168 |
| M19.46 | amended 2026-12-23 | in force | REQ-STORAGE-99, REQ-STORAGE-205, REQ-STORAGE-206, REQ-STORAGE-207, REQ-STORAGE-208, REQ-TEST-261, REQ-TEST-262 |
| M19.60 | - | in force | REQ-STORAGE-349 |
| M19.63 | - | in force | REQ-STORAGE-122 |
| M19.65 | amended 2026-12-26 | in force | none: no requirement of the STORAGE or CRYPTO pages names it yet |
| M19.67 | - | in force | REQ-STORAGE-348 |
| M19.68 | - | in force | REQ-ZFS-20 |
| M19.69 | - | in force | REQ-VAULT-342, REQ-VAULT-343, REQ-VAULT-344, REQ-VAULT-345 |
| M19.70 | - | in force | none: no requirement of the STORAGE page names it yet |
| M19.75 | - | in force | REQ-CONFIG-726 |
| M19.78 | - | in force | REQ-COMPOSITOR-27, REQ-STORAGE-352, REQ-STORAGE-354, REQ-TIME-274, REQ-UPDATE-281 |
| M19.79 | - | in force | none: a proof test of M19.69's refusal of a lost device vault, run on the tree before the mend too; no requirement of its own |
| M20.1 | - | in force | REQ-BOOT-3, REQ-BOOT-4, REQ-BOOT-5, REQ-BOOT-25, REQ-CONFIG-457, REQ-IMAGE-47 |
| M20.2 | - | in force | REQ-CONFIG-458, REQ-TEST-405 |
| M20.3 | - | in force | REQ-TEST-406 |
| M20.4 | amended 2026-12-25 | in force | REQ-BOOT-129, REQ-CONFIG-81, REQ-CONFIG-459, REQ-VAULT-86, REQ-VAULT-295, REQ-VM-2 |
| M20.5 | - | in force | REQ-BUILD-578, REQ-BUILD-579, REQ-SIGN-47, REQ-SIGN-73, REQ-STORAGE-152, REQ-TEST-28 |
| M20.6 | - | in force | REQ-INSTALL-83, REQ-TEST-407 |
| M21.1 | amended 2026-12-20 | in force | REQ-CONFIG-460, REQ-CONFIG-461, REQ-CONFIG-462, REQ-NET-404, REQ-NET-407, REQ-NET-656, REQ-NET-657 |
| M21.2 | amended 2026-12-23 | in force | REQ-NET-98, REQ-NET-101, REQ-NET-103, REQ-NET-106, REQ-NET-405, REQ-NET-658, REQ-SYSCALL-66, REQ-SYSCALL-67 |
| M21.3 | amended 2026-12-23 | in force | REQ-NET-98, REQ-NET-99, REQ-NET-101, REQ-NET-319, REQ-NET-588, REQ-NET-659, REQ-NET-660, REQ-NET-661, REQ-NET-662, REQ-NET-663, REQ-NET-664, REQ-NET-665, REQ-NET-666, REQ-NET-667, REQ-NET-850, REQ-NET-851 |
| M21.4 | amended 2026-12-20 | in force | REQ-BUS-80, REQ-BUS-81, REQ-BUS-82, REQ-BUS-83, REQ-BUS-84, REQ-BUS-85, REQ-BUS-86, REQ-BUS-87, REQ-BUS-88, REQ-NET-285, REQ-NET-286, REQ-NET-287, REQ-NET-289, REQ-NET-290, REQ-NET-291, REQ-NET-293, REQ-NET-294, REQ-NET-295, REQ-NET-296, REQ-NET-297, REQ-NET-298, REQ-NET-299, REQ-NET-300, REQ-NET-301, REQ-NET-302, REQ-NET-303, REQ-NET-304, REQ-NET-305, REQ-NET-306, REQ-NET-319, REQ-NET-320, REQ-NET-321, REQ-NET-325, REQ-NET-326, REQ-NET-327, REQ-NET-644, REQ-NET-668, REQ-NET-669, REQ-NET-851 |
| M21.5 | amended 2026-12-20 | in force | REQ-FIREWALL-194, REQ-NET-246, REQ-NET-299, REQ-NET-307, REQ-NET-308, REQ-NET-309, REQ-NET-310, REQ-NET-311, REQ-NET-312, REQ-NET-313, REQ-NET-314, REQ-NET-315, REQ-NET-316, REQ-NET-317, REQ-NET-318, REQ-NET-323, REQ-NET-324, REQ-NET-670, REQ-NET-671 |
| M21.6 | amended 2027-01-01 | in force | REQ-IDS-18, REQ-NET-10, REQ-NET-11, REQ-NET-12, REQ-NET-179, REQ-NET-229, REQ-NET-232, REQ-NET-594, REQ-NET-665, REQ-NET-672, REQ-NET-673, REQ-NET-674, REQ-NET-809, REQ-NET-810, REQ-PERM-186, REQ-PERM-267, REQ-SEC-171, REQ-SEC-172, REQ-SYSCALL-2, REQ-SYSCALL-3, REQ-SYSCALL-8 |
| M21.7 | amended 2026-12-20 | in force | REQ-NET-674, REQ-SEC-171, REQ-SYSCALL-1, REQ-SYSCALL-2, REQ-SYSCALL-3, REQ-SYSCALL-4 |
| M21.8 | amended 2026-12-31 | in force | REQ-NET-328, REQ-NET-329, REQ-NET-330, REQ-NET-331, REQ-NET-332, REQ-NET-334, REQ-NET-335, REQ-NET-336, REQ-NET-337, REQ-NET-338, REQ-NET-339, REQ-NET-340, REQ-NET-341, REQ-NET-342, REQ-NET-343, REQ-NET-344, REQ-NET-345, REQ-NET-346, REQ-NET-347, REQ-NET-348, REQ-NET-349, REQ-NET-350, REQ-NET-351, REQ-NET-352, REQ-NET-353, REQ-NET-354, REQ-NET-355, REQ-NET-356, REQ-NET-357, REQ-NET-358, REQ-NET-359, REQ-NET-360, REQ-NET-361, REQ-NET-362, REQ-NET-363, REQ-NET-364, REQ-NET-365, REQ-NET-366, REQ-NET-367, REQ-NET-368, REQ-NET-369, REQ-NET-370, REQ-NET-371, REQ-NET-372, REQ-NET-373, REQ-NET-374, REQ-NET-375, REQ-NET-376, REQ-NET-377, REQ-NET-378, REQ-NET-675, REQ-NET-676, REQ-NET-677, REQ-NET-678, REQ-NET-679, REQ-NET-872, REQ-NET-873, REQ-NET-874, REQ-NET-875, REQ-NET-876 |
| M21.9 | amended 2026-12-30 | in force | REQ-CRYPTO-208, REQ-NET-113, REQ-NET-134, REQ-NET-145, REQ-NET-148, REQ-NET-154, REQ-NET-160, REQ-NET-167, REQ-NET-168, REQ-NET-169, REQ-NET-170, REQ-NET-171, REQ-NET-172, REQ-NET-173, REQ-NET-174, REQ-NET-176, REQ-NET-178, REQ-NET-179, REQ-NET-181, REQ-NET-541, REQ-NET-680, REQ-SYSCALL-4 |
| M21.10 | amended 2026-12-30 | in force | REQ-NET-578, REQ-NET-581, REQ-NET-608, REQ-NET-681, REQ-NET-682, REQ-NET-811, REQ-NET-845, REQ-NET-846, REQ-NET-847, REQ-NET-848, REQ-NET-849, REQ-NETLINK-30, REQ-TEST-875 |
| M21.11 | amended 2026-12-30 | in force | REQ-CLUSTER-42, REQ-CLUSTER-43, REQ-CLUSTER-46, REQ-CLUSTER-256, REQ-CLUSTER-257, REQ-CLUSTER-258, REQ-CLUSTER-259, REQ-NET-28, REQ-NET-484, REQ-NET-560, REQ-NET-562, REQ-NET-683, REQ-NET-854, REQ-NET-855, REQ-NET-856, REQ-NET-857, REQ-NET-858, REQ-NET-859, REQ-NET-860 |
| M21.12 | amended 2026-12-23 | in force | REQ-BUS-89, REQ-NET-183, REQ-NET-184, REQ-NET-185, REQ-NET-187, REQ-NET-188, REQ-NET-189, REQ-NET-190, REQ-NET-191, REQ-NET-192, REQ-NET-193, REQ-NET-194, REQ-NET-196, REQ-NET-198, REQ-NET-199, REQ-NET-200, REQ-NET-201, REQ-NET-203, REQ-NET-204, REQ-NET-205, REQ-NET-206, REQ-NET-208, REQ-NET-209, REQ-NET-210, REQ-NET-211, REQ-NET-212, REQ-NET-213, REQ-NET-214, REQ-NET-215, REQ-NET-217, REQ-NET-218, REQ-NET-219, REQ-NET-220, REQ-NET-221, REQ-NET-222, REQ-NET-223, REQ-NET-224, REQ-NET-226, REQ-NET-228, REQ-NET-230, REQ-NET-684, REQ-NET-685, REQ-NET-686, REQ-PERM-198, REQ-PERM-199 |
| M21.13 | - | in force | REQ-IDENTITY-273, REQ-NET-332, REQ-NET-649, REQ-NET-687 |
| M21.14 | amended 2026-12-23 | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) | REQ-NET-688, REQ-NET-689, REQ-NET-690, REQ-NET-731, REQ-NET-732 |
| M21.15 | amended 2026-12-22 | superseded by [0201](../decisions/0201-the-location-service.md) | REQ-BUS-104, REQ-NET-691, REQ-NET-721 |
| M21.16 | amended 2026-12-22 | superseded by [0201](../decisions/0201-the-location-service.md) | REQ-NET-692, REQ-NET-721 |
| M21.17 | amended 2026-12-22 | superseded by [0201](../decisions/0201-the-location-service.md) | REQ-NET-693, REQ-NET-721, REQ-PERM-166 |
| M21.18 | amended 2026-12-22 | superseded by [0201](../decisions/0201-the-location-service.md) | REQ-NET-721, REQ-TEST-408 |
| M21.19 | amended 2026-12-23 | in force | REQ-FIREWALL-155, REQ-FIREWALL-156, REQ-FIREWALL-157, REQ-FIREWALL-194, REQ-FIREWALL-206, REQ-FIREWALL-228, REQ-FIREWALL-229, REQ-FIREWALL-230, REQ-FIREWALL-231, REQ-NET-597, REQ-NET-644, REQ-NETLINK-41, REQ-NETLINK-42, REQ-NETLINK-43, REQ-NETLINK-44, REQ-NETLINK-45, REQ-NETLINK-46 |
| M21.20 | amended 2026-12-23 | in force | REQ-FIREWALL-145, REQ-NET-694, REQ-NET-695, REQ-NET-696, REQ-NET-697 |
| M21.21 | amended 2026-12-22 | in force | REQ-NET-698, REQ-UNBOUND-7 |
| M21.22 | amended 2026-12-22 | in force | REQ-NET-622, REQ-NET-699, REQ-NET-700, REQ-NET-701, REQ-NET-702 |
| M21.23 | - | in force | REQ-NET-703, REQ-OBSERVE-286, REQ-OBSERVE-287 |
| M21.24 | amended 2026-12-23 | in force | REQ-FIREWALL-3, REQ-FIREWALL-4, REQ-FIREWALL-6, REQ-FIREWALL-160, REQ-FIREWALL-161, REQ-FIREWALL-162, REQ-FIREWALL-201, REQ-FIREWALL-204, REQ-FIREWALL-205, REQ-FIREWALL-206 |
| M21.25 | - | in force | REQ-TEST-409, REQ-VAULT-138 |
| M21.26 | amended 2026-12-30 | in force | REQ-NET-680, REQ-NET-704, REQ-NET-705, REQ-TEST-51 |
| M21.27 | amended 2026-12-26 | in force | REQ-BUILD-718, REQ-IMAGE-231, REQ-IMAGE-232, REQ-NET-182 |
| M21.28 | - | in force | REQ-NET-706, REQ-NET-707 |
| M21.29 | amended 2026-12-20 | in force | REQ-FIREWALL-158, REQ-FIREWALL-207, REQ-NET-514 |
| M21.30 | 2026-12-28 | superseded by [0433](../decisions/0433-the-wired-802-1x-authenticator-is-atomos-s-own.md) | REQ-FIREWALL-195, REQ-NET-708, REQ-NET-709 |
| M21.31 | amended 2026-12-28 | in force | REQ-BUS-90, REQ-LOGIN-173, REQ-NET-231, REQ-NET-233, REQ-NET-234, REQ-NET-235, REQ-NET-236, REQ-NET-237, REQ-NET-240, REQ-NET-241, REQ-NET-242, REQ-NET-245, REQ-NET-710, REQ-NET-711, REQ-NET-712, REQ-NET-737, REQ-SECRETS-28, REQ-SECRETS-50 |
| M21.32 | amended 2026-12-20 | in force | REQ-NET-713, REQ-OBSERVE-288, REQ-OBSERVE-289 |
| M21.33 | - | in force | REQ-NET-160, REQ-NET-180, REQ-NET-520, REQ-NET-521, REQ-NET-522, REQ-NET-523, REQ-NET-714, REQ-NET-801, REQ-NET-802, REQ-NET-803, REQ-NET-804, REQ-NET-805, REQ-NET-806, REQ-NET-807, REQ-NET-808, REQ-NETLINK-29 |
| M21.35 | amended 2026-12-25 | in force | REQ-NET-715 |
| M21.34 | - | in force | REQ-PPPOE-1, REQ-PPPOE-2, REQ-PPPOE-3, REQ-PPPOE-4, REQ-PPPOE-5, REQ-PPPOE-7, REQ-PPPOE-8, REQ-TEST-50 |
| M21.36 | - | in force | REQ-NET-716 |
| M21.37 | amended 2026-12-23 | superseded by [0318](../decisions/0318-one-build-for-every-image.md) | REQ-CONFIG-463 |
| M21.38 | amended 2026-12-22 | in force | REQ-FIREWALL-154, REQ-NET-717 |
| M21.39 | amended 2026-12-22 | in force | REQ-NET-718 |
| M21.40 | amended 2026-12-22 | in force | REQ-NET-719, REQ-PERIPHERAL-105 |
| M21.42 | - | in force | REQ-FIREWALL-212 |
| M21.57 | - | in force | REQ-FIREWALL-155, REQ-FIREWALL-156, REQ-FIREWALL-157, REQ-FIREWALL-206 |
| M21.59 | - | in force | REQ-FIREWALL-155, REQ-FIREWALL-156, REQ-FIREWALL-157, REQ-FIREWALL-194, REQ-FIREWALL-229, REQ-SERVING-15 |
| M22.1 | amended 2026-12-23 | in force | R6.3, R6.5, R14.1, R14.2, R22.1, R22.2, R22.43, REQ-DEP-64, REQ-DEP-215, REQ-DEP-216, REQ-IMAGE-239, REQ-IMAGE-356 |
| M22.2 | amended 2026-12-23 | in force | R22.35, REQ-PERM-76, REQ-PERM-82, REQ-SYSCALL-30, REQ-SYSCALL-68 |
| M22.3 | amended by [0334](../decisions/0334-the-document-store.md); amended 2026-12-30 | in force | R1.4, R18.1, R18.4, R18.5, R22.14, R22.15, R22.46, R22.51, R22.52, R22.64, REQ-BOOT-231, REQ-PERIPHERAL-79, REQ-PERM-92, REQ-PERM-93, REQ-PERM-288, REQ-SEC-131, REQ-SEC-135, REQ-SEC-136, REQ-SEC-173, REQ-SEC-174, REQ-SEC-175, REQ-SEC-176 |
| M22.4 | amended 2026-12-20 | superseded by Q-590 | REQ-BUS-94, REQ-BUS-105, REQ-BUS-106 |
| M22.5 | amended 2026-12-23 | in force | R22.33, R22.34, R22.37, R22.62, REQ-PERM-99 |
| M22.6 | amended 2026-12-23 | in force | R22.11, R22.25, R22.26, R22.27, R22.29, R22.31, R22.42, R22.43, R22.57 |
| M22.7 | amended 2026-12-29 | in force | R22.88, REQ-TEST-902 |
| M22.8 | amended 2026-12-23 | in force | R22.32, R22.39, R22.40 |
| M22.9 | amended by [0341](../decisions/0341-every-set-of-monitors-remembered.md) | in force | R22.17, R22.28, R22.29, R22.30, R22.31, R22.41, R22.44, REQ-SYSCALL-33 |
| M22.10 | amended 2026-12-22 | in force | R22.35, R22.37, REQ-BUS-107, REQ-PERM-98 |
| M22.11 | amended 2026-12-31 | in force | R18.6, R21.2, R22.36, R22.48, REQ-LOGIN-73, REQ-LOGIN-74, REQ-LOGIN-180, REQ-LOGIN-182, REQ-PERIPHERAL-17 |
| M22.12 | amended 2026-12-23 | in force | R21.1, R21.2, R21.3, R21.9, R22.34, R22.38, REQ-PERM-99 |
| M22.13 | amended 2026-12-23 | in force | R21.5, R22.20, R22.38, REQ-LOGIN-75 |
| M22.14 | amended 2026-12-23 | in force | R22.37 |
| M22.15 | amended 2026-12-22 | in force | REQ-CONFIG-156, REQ-LOGIN-133, REQ-MODULE-74 |
| M22.16 | amended 2026-12-23 | in force | R22.36, R22.45, R22.47, R22.48, R22.50, R22.51, REQ-LOGIN-14, REQ-LOGIN-27, REQ-LOGIN-30, REQ-LOGIN-36, REQ-LOGIN-37, REQ-LOGIN-38, REQ-LOGIN-39, REQ-LOGIN-40, REQ-LOGIN-41, REQ-LOGIN-42, REQ-LOGIN-43, REQ-LOGIN-44, REQ-LOGIN-47, REQ-LOGIN-48, REQ-LOGIN-49, REQ-LOGIN-50, REQ-LOGIN-56, REQ-LOGIN-59, REQ-LOGIN-60, REQ-LOGIN-61, REQ-LOGIN-62 |
| M22.17 | amended 2026-12-30 | in force | REQ-LOGIN-65, REQ-LOGIN-66, REQ-LOGIN-67, REQ-LOGIN-68, REQ-LOGIN-69, REQ-LOGIN-70, REQ-LOGIN-71, REQ-LOGIN-72, REQ-LOGIN-175 |
| M22.18 | amended 2026-12-23 | in force | R1.5, R22.24 |
| M22.19 | amended 2026-12-23 | in force | R1.6, R21.4, R22.4, R22.5 |
| M22.20 | amended 2026-12-23 | in force | REQ-MODULE-38, REQ-MODULE-255, REQ-PERIPHERAL-32, REQ-PERIPHERAL-33, REQ-PERIPHERAL-35, REQ-PERIPHERAL-106, REQ-SEC-73, REQ-STORAGE-53 |
| M22.21 | amended 2026-12-23 | in force in part; superseded in part by M22.238 | R22.18, R22.19, R22.21, REQ-IMAGE-233, REQ-IMAGE-234, REQ-IMAGE-235, REQ-IMAGE-236, REQ-IMAGE-237, REQ-IMAGE-238, REQ-IMAGE-375, REQ-MODULE-29, REQ-MODULE-30, REQ-MODULE-31, REQ-MODULE-33, REQ-MODULE-35, REQ-MODULE-36, REQ-MODULE-37, REQ-MODULE-253, REQ-MODULE-254, REQ-SEC-70, REQ-SEC-71 |
| M22.22 | amended 2026-12-23 | in force | R22.23, R22.56, R22.60, REQ-PERIPHERAL-107, REQ-PRINT-2, REQ-PRINT-8, REQ-PRINT-9, REQ-PRINT-74, REQ-PRINT-75, REQ-PRINT-79 |
| M22.23 | amended 2026-12-28 | in force | R22.59, REQ-BACKUP-193 |
| M22.24 | amended 2026-12-23 | in force | R22.16, R22.34, R22.59 |
| M22.25 | amended 2026-12-23 | in force | R22.13, R22.23, REQ-PDF-50, REQ-PDF-51 |
| M22.26 | amended 2026-12-23 | in force | R22.16 |
| M22.27 | amended 2026-12-21 | in force | R22.13, R22.16 |
| M22.28 | amended 2026-12-22 | in force | R22.17, R22.18, R22.19, R22.21 |
| M22.29 | amended 2026-12-23 | in force | R22.35, R22.59 |
| M22.30 | - | in force | R22.20, R22.22, REQ-PERIPHERAL-108 |
| M22.31 | amended 2026-12-23 | in force | R20.3, R21.1, R22.10, R22.12, R22.31, R22.53, R22.54, REQ-TEST-53, REQ-TEST-54, REQ-TEST-55, REQ-TEST-56, REQ-TEST-57, REQ-TEST-58, REQ-TEST-59, REQ-TEST-60, REQ-TEST-61, REQ-TEST-62, REQ-TEST-63, REQ-TEST-64, REQ-TEST-65, REQ-TEST-66, REQ-TEST-67, REQ-TEST-68, REQ-TEST-69, REQ-TEST-70, REQ-TEST-71, REQ-TEST-72, REQ-TEST-73, REQ-TEST-74, REQ-TEST-75, REQ-TEST-76, REQ-TEST-410, REQ-TEST-411 |
| M22.32 | amended 2026-12-25 | in force | R16.2, R16.3, R21.4, R22.4, R22.5, R22.7, R22.8, R22.9, R22.45, REQ-TEST-412, REQ-TEST-413 |
| M22.429 | - | in force | none: no requirement of the DESKTOP pages names it yet |
| M22.33 | amended 2026-12-22 | in force | R20.2, R20.3, R21.4, R22.17, R22.21, R22.49, R22.55, R22.57, REQ-TEST-100, REQ-TEST-103, REQ-TEST-414, REQ-TEST-415 |
| M22.34 | amended 2026-12-20 | in force | none: a standing upkeep process of watching upstream, counted from 1.0 |
| M22.35 | - | in force | REQ-BUS-12, REQ-BUS-13, REQ-BUS-16, REQ-BUS-23, REQ-BUS-27 |
| M22.36 | amended 2026-12-21 | in force | REQ-BUS-35, REQ-BUS-36, REQ-BUS-37, REQ-BUS-39, REQ-BUS-41, REQ-BUS-42, REQ-BUS-46, REQ-BUS-47, REQ-BUS-49, REQ-BUS-54, REQ-BUS-108, REQ-BUS-109, REQ-BUS-117, REQ-PERM-112 |
| M22.37 | amended 2026-12-26 | in force | REQ-BUS-60, REQ-BUS-61, REQ-BUS-73, REQ-BUS-110, REQ-BUS-111, REQ-BUS-112, REQ-BUS-157, REQ-BUS-158, REQ-PERM-88, REQ-PERM-110, REQ-PERM-115, REQ-PERM-268, REQ-PERM-274, REQ-PERM-275, REQ-PERM-281 |
| M22.38 | amended 2026-12-21 | in force | REQ-BUS-63, REQ-BUS-64, REQ-BUS-65, REQ-BUS-66, REQ-BUS-67, REQ-BUS-68, REQ-BUS-69, REQ-BUS-70, REQ-BUS-71, REQ-BUS-72, REQ-BUS-74, REQ-BUS-113, REQ-BUS-114 |
| M22.39 | amended 2026-12-23 | in force | REQ-BUS-79, REQ-BUS-94, REQ-BUS-98, REQ-BUS-115, REQ-BUS-152, REQ-IMAGE-239, REQ-IMAGE-356, REQ-PERM-116 |
| M22.40 | amended 2026-12-22 | in force | REQ-BUS-59, REQ-BUS-99, REQ-TEST-416 |
| M22.41 | - | in force | REQ-BUS-26, REQ-BUS-30, REQ-BUS-96, REQ-BUS-116, REQ-VAULT-137 |
| M22.42 | amended 2026-12-23 | in force | R18.5, REQ-PERM-84 |
| M22.43 | amended 2026-12-31 | in force | R18.9, R22.14, REQ-DOC-3, REQ-DOC-5, REQ-DOC-9, REQ-DOC-14, REQ-PERM-91 |
| M22.44 | amended 2026-12-22 | in force | R21.2, R21.5, R22.22, REQ-PERM-90, REQ-PERM-96 |
| M22.45 | amended 2026-12-22 | in force | none: the wave-4 portals, which no rule of mine states |
| M22.70 | - | in force | none: a row of the atomos Desktop, whose requirements are its rulebook's rules, no rule states this row's yet (M0.415) |
| M22.101 | amended 2026-12-23 | in force | R20.3, R22.53, R22.54, REQ-BUILD-585, REQ-SIGN-37, REQ-TEST-419 |
| M22.102 | amended 2026-12-22 | in force | R22.28, R22.47, REQ-TEST-71, REQ-TEST-420, REQ-TEST-421 |
| M22.103 | - | in force | R20.3, R20.4, R20.11, R22.10, R22.12, REQ-TEST-422 |
| M22.104 | - | in force | REQ-PERM-256, REQ-PERM-257 |
| M22.108 | - | in force | REQ-BUS-117, REQ-BUS-170, REQ-SYSCALL-64 |
| M22.110 | amended 2026-12-21 | in force | REQ-PERIPHERAL-110 |
| M22.126 | - | in force | R22.35, R22.59, REQ-PERM-152 |
| M22.127 | amended 2026-12-21 | in force | R23.10 |
| M22.75 | amended 2026-12-21 | in force | R18.7 |
| M22.76 | amended by [0341](../decisions/0341-every-set-of-monitors-remembered.md) | in force | R1.6 |
| M22.77 | - | in force | REQ-NET-711, REQ-NET-730 |
| M22.78 | amended 2026-12-21 | in force | REQ-IDENTITY-274 |
| M22.128 | amended 2026-12-21 | in force | none: a Settings page's content |
| M22.129 | amended 2026-12-21 | in force | none: a Settings page's content |
| M22.95 | - | in force | R22.60, REQ-PRINT-62, REQ-PRINT-63, REQ-PRINT-64, REQ-PRINT-65, REQ-PRINT-66, REQ-PRINT-67, REQ-PRINT-68, REQ-PRINT-69, REQ-PRINT-70, REQ-PRINT-71, REQ-PRINT-72, REQ-PRINT-73, REQ-PRINT-76, REQ-PRINT-77, REQ-PRINT-78 |
| M22.96 | - | in force | R22.23, R22.60, REQ-PERM-264, REQ-PRINT-20, REQ-PRINT-22, REQ-SEC-180, REQ-SEC-181, REQ-SEC-185 |
| M22.97 | - | in force | R22.60, REQ-CONFIG-464, REQ-PRINT-9, REQ-PRINT-79 |
| M22.130 | - | in force | R22.60, REQ-PRINT-23 |
| M22.131 | amended 2026-12-22 | in force | R22.60, REQ-PRINT-75, REQ-PRINT-80, REQ-PRINT-81, REQ-PRINT-82 |
| M22.112 | - | in force | R3.1, R22.6, R22.16, REQ-FORMAT-28, REQ-FORMAT-31, REQ-FORMAT-44, REQ-FORMAT-45, REQ-FORMAT-52, REQ-FORMAT-53, REQ-FORMAT-54, REQ-FORMAT-56, REQ-FORMAT-58, REQ-FORMAT-171, REQ-SEC-82, REQ-SEC-84, REQ-SEC-88, REQ-SEC-89 |
| M22.113 | - | in force | none: the image editor's features |
| M22.114 | - | in force | none: the image editor's features |
| M22.115 | amended 2026-12-23 | in force | none: the image editor's features |
| M22.116 | - | in force | none: the image editor's features |
| M22.117 | - | in force | none: the image editor's features |
| M22.118 | - | in force | none: the image editor's features |
| M22.119 | amended 2026-12-21 | in force | R22.6, R22.13, REQ-FORMAT-59, REQ-FORMAT-63, REQ-FORMAT-64, REQ-FORMAT-65, REQ-FORMAT-71, REQ-FORMAT-74, REQ-FORMAT-172, REQ-FORMAT-173 |
| M22.120 | amended 2026-12-24 | superseded by [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md) | REQ-FORMAT-174 |
| M22.121 | - | in force | R22.7, REQ-TEST-423 |
| M22.122 | - | in force | REQ-DOCS-165 |
| M22.123 | - | in force | REQ-PERIPHERAL-89, REQ-PERIPHERAL-111 |
| M22.124 | - | in force | REQ-TEST-424 |
| M22.134 | amended 2026-12-23 | in force in part; superseded in part by [0238](../decisions/0238-apps-are-launched-by-d-bus-activation.md) | R22.16, R22.46, REQ-BUS-75, REQ-BUS-77, REQ-BUS-118, REQ-BUS-119, REQ-BUS-120, REQ-PERM-93, REQ-PERM-196, REQ-PERM-197, REQ-SEC-81 |
| M22.135 | - | in force | none: a Settings page's content |
| M22.136 | amended 2026-12-22 | in force | REQ-FORMAT-38, REQ-FORMAT-42, REQ-FORMAT-175 |
| M22.137 | - | in force | none: a Settings page's content |
| M22.138 | - | in force | none: a Settings page's content |
| M22.139 | - | in force | none: the scan request's options, a feature |
| M22.140 | - | in force | R22.16, REQ-SEC-183 |
| M22.141 | - | in force | R22.60, REQ-PRINT-83 |
| M22.142 | - | in force | none: the Document Scanner's features |
| M22.148 | - | in force | R18.2, R22.23 |
| M22.91 | amended 2026-12-22 | in force | R22.20 |
| M22.92 | amended 2026-12-23 | in force | R22.19, REQ-IMAGE-243, REQ-IMAGE-244, REQ-PERM-96 |
| M22.93 | amended 2026-12-22 | in force | R18.7, R22.37, REQ-PERM-167 |
| M22.46 | - | in force | R3.1 |
| M22.47 | - | in force | REQ-PERM-70 |
| M22.48 | amended 2026-12-23 | in force | R21.6, REQ-PERM-74 |
| M22.49 | - | in force | R21.8 |
| M22.50 | amended 2026-12-22 | in force | R21.6, R21.8 |
| M22.51 | amended 2026-12-23 | in force | REQ-PDF-82 |
| M22.52 | amended 2026-12-22 | in force | R21.6 |
| M22.53 | - | in force | R18.3 |
| M22.54 | - | in force | none: Files' and Settings' search |
| M22.55 | - | in force | REQ-PERM-71, REQ-TEST-417 |
| M22.98 | - | in force | REQ-PERM-89, REQ-PERM-173, REQ-PERM-174 |
| M22.99 | - | in force | none: Settings' defaults and Trash on other file systems |
| M22.107 | amended 2026-12-23 | in force | R22.46, REQ-IMAGE-245, REQ-IMAGE-246, REQ-PERM-86 |
| M22.74 | amended 2026-12-23 | in force | REQ-BUILD-580, REQ-BUILD-581, REQ-BUILD-582, REQ-BUILD-583, REQ-CI-54, REQ-DEP-105, REQ-OUT-4 |
| M22.56 | amended 2026-12-22 | in force | R18.3 |
| M22.150 | - | in force | R22.47, REQ-PERM-200, REQ-PERM-201, REQ-PERM-203, REQ-PERM-205, REQ-PERM-206, REQ-PERM-207, REQ-PERM-211, REQ-PERM-214, REQ-SEC-90 |
| M22.168 | amended 2026-12-22 | in force | R22.35, REQ-PERM-76, REQ-PERM-80, REQ-VAULT-68 |
| M22.57 | - | in force | R3.1 |
| M22.58 | - | in force | none: the Weather's model |
| M22.59 | - | in force | R16.1 |
| M22.60 | amended 2026-12-22 | in force | R21.6 |
| M22.61 | amended 2026-12-22 | in force | R18.8, REQ-IMAGE-240, REQ-IMAGE-241, REQ-NET-729 |
| M22.154 | - | in force | R14.3, R21.6 |
| M22.132 | amended 2026-12-23 | in force | REQ-DEP-108 |
| M22.81 | - | in force | R21.5, R22.37, REQ-PERM-98 |
| M22.82 | amended by [0341](../decisions/0341-every-set-of-monitors-remembered.md) | in force | R22.34 |
| M22.83 | amended 2026-12-27 | in force | R21.5, R22.37, REQ-COMPOSITOR-5, REQ-COMPOSITOR-6, REQ-COMPOSITOR-7 |
| M22.71 | - | in force | R22.34 |
| M22.72 | - | in force | R22.5, R22.39, REQ-IMAGE-242 |
| M22.73 | - | in force | R21.4 |
| M22.704 | - | in force | R21.4 |
| M22.771 | - | in force | R21.4 |
| M22.84 | amended 2026-12-22 | in force | R22.19, REQ-IMAGE-235, REQ-SEC-177, REQ-SEC-178, REQ-SEC-179 |
| M22.85 | amended 2026-12-23 | in force | R22.18, REQ-BUILD-584 |
| M22.146 | amended 2026-12-22 | superseded by M22.21 | R22.18, R22.20, REQ-BUILD-586 |
| M22.86 | amended 2026-12-27 | in force | R22.21, REQ-SOUND-1, REQ-SOUND-2, REQ-SOUND-3, REQ-SOUND-4 |
| M22.100 | - | in force | R22.47, REQ-LOGIN-59, REQ-MODULE-34, REQ-PERM-150 |
| M22.147 | - | in force | R18.7, REQ-CONFIG-465, REQ-MODULE-32 |
| M22.88 | - | in force | REQ-TEST-418 |
| M22.89 | - | in force | none: input methods' candidates and engines |
| M22.90 | amended 2026-12-23 | in force | R22.34, R22.38 |
| M22.151 | - | in force | none: the compose key |
| M22.133 | - | in force | R22.40 |
| M22.170 | - | in force | none: a row of the atomos Desktop, whose requirements are its rulebook's rules, no rule states this row's yet (M0.415) |
| M22.270 | amended 2026-12-31 | in force | REQ-SECRETS-41, REQ-SECRETS-86, REQ-SECRETS-87, REQ-SECRETS-88, REQ-SECRETS-89, REQ-SECRETS-90, REQ-SECRETS-91, REQ-SECRETS-92, REQ-SECRETS-93, REQ-SECRETS-94, REQ-SECRETS-95 |
| M22.176 | - | in force | none: the forecast service's per-person cache |
| M22.109 | amended 2026-12-31 | in force | R22.36, R22.48, REQ-LOGIN-38, REQ-LOGIN-49, REQ-LOGIN-73, REQ-LOGIN-74, REQ-LOGIN-180, REQ-LOGIN-181, REQ-LOGIN-182 |
| M22.167 | amended 2026-12-22 | in force | R6.1, R22.17, R22.18 |
| M22.178 | amended 2026-12-23 | in force | R22.22, REQ-TEST-425 |
| M22.179 | - | in force | R3.1 |
| M22.143 | - | in force | none: System Monitor's features |
| M22.144 | - | in force | none: System Monitor's features |
| M22.145 | - | in force | none: System Monitor's features |
| M22.177 | amended 2026-12-23 | in force | REQ-CONFIG-467, REQ-CONFIG-468, REQ-CONFIG-469 |
| M22.180 | - | superseded by M22.167 | none: a row of the atomos Desktop, whose requirements are its rulebook's rules, no rule states this row's yet (M0.415) |
| M22.182 | - | in force | R22.47 |
| M22.155 | amended 2026-12-22 | in force | REQ-PERIPHERAL-116 |
| M22.156 | amended 2026-12-22 | in force | none: an integration review whose findings go to the owner |
| M22.157 | amended 2026-12-23 | in force | R18.8, REQ-NETLINK-33, REQ-NETLINK-34, REQ-PERM-221 |
| M22.158 | amended 2026-12-22 | in force | none: findings in adopted compositor code (Q-615) |
| M22.159 | amended 2026-12-22 | in force | none: Files' operation features |
| M22.160 | amended 2026-12-22 | in force | none: Files' folder comparison |
| M22.161 | amended 2026-12-23 | in force | R21.1, R22.37 |
| M22.162 | amended 2026-12-22 | in force | R22.6, REQ-FORMAT-176 |
| M22.163 | amended 2026-12-22 | in force | REQ-PERIPHERAL-113, REQ-PERIPHERAL-114, REQ-PERIPHERAL-117 |
| M22.164 | amended 2026-12-23 | in force | REQ-PERIPHERAL-91, REQ-PERIPHERAL-92, REQ-PERIPHERAL-115, REQ-PERIPHERAL-118 |
| M22.94 | amended 2026-12-22 | in force | R23.15 |
| M22.169 | amended 2026-12-22 | in force | REQ-PERIPHERAL-32, REQ-PERIPHERAL-33, REQ-PERIPHERAL-112 |
| M22.448 | - | in force | REQ-SYSCALL-107 |
| M22.613 | - | in force | REQ-BUILD-796, REQ-BUILD-797 |
| M22.616 | - | in force | REQ-COMPOSITOR-4 |
| M22.719 | - | in force | R21.9 |
| M22.722 | - | in force | REQ-TERMINAL-1, REQ-TERMINAL-2, REQ-TERMINAL-3, REQ-TERMINAL-4, REQ-TERMINAL-5, REQ-TERMINAL-6, REQ-TERMINAL-7, REQ-TERMINAL-8 |
| M22.183 | amended 2026-12-23 | in force | REQ-BUS-107, REQ-IMAGE-237, REQ-IMAGE-247 |
| M22.622 | - | in force | REQ-WATCH-1, REQ-WATCH-2, REQ-WATCH-3, REQ-WATCH-4, REQ-WATCH-5, REQ-WATCH-6, REQ-WATCH-7, REQ-WATCH-8, REQ-WATCH-9, REQ-WATCH-10, REQ-WATCH-11, REQ-WATCH-12 |
| M23.1 | amended 2026-12-20 | in force | REQ-DEP-217, REQ-DEP-218, REQ-DEP-219, REQ-STORAGE-213, REQ-STORAGE-214, REQ-STORAGE-215 |
| M23.2 | - | in force | REQ-STORAGE-213, REQ-STORAGE-216, REQ-STORAGE-217, REQ-STORAGE-218 |
| M23.3 | - | in force | REQ-CRYPTO-210, REQ-STORAGE-214, REQ-STORAGE-219, REQ-STORAGE-220, REQ-STORAGE-221, REQ-STORAGE-222 |
| M23.4 | - | in force | REQ-STORAGE-223, REQ-STORAGE-224, REQ-STORAGE-225, REQ-STORAGE-226, REQ-STORAGE-227, REQ-STORAGE-228, REQ-STORAGE-229 |
| M23.5 | - | in force | REQ-STORAGE-230, REQ-STORAGE-231, REQ-STORAGE-232, REQ-STORAGE-233, REQ-STORAGE-234, REQ-STORAGE-235, REQ-STORAGE-236, REQ-STORAGE-237 |
| M23.6 | amended 2026-12-20 | in force | REQ-CLUSTER-228, REQ-CLUSTER-260, REQ-CRYPTO-210, REQ-STORAGE-238, REQ-STORAGE-239, REQ-STORAGE-240, REQ-STORAGE-241, REQ-STORAGE-242, REQ-STORAGE-243, REQ-STORAGE-244, REQ-STORAGE-245 |
| M23.7 | amended 2026-12-27 | in force | REQ-CLUSTER-261, REQ-CLUSTER-262, REQ-STORAGE-244, REQ-STORAGE-246, REQ-STORAGE-247, REQ-STORAGE-248, REQ-STORAGE-249, REQ-STORAGE-250 |
| M23.8 | - | in force | REQ-CRYPTO-1, REQ-CRYPTO-3, REQ-CRYPTO-5, REQ-CRYPTO-211, REQ-CRYPTO-212, REQ-DOCS-167, REQ-STORAGE-251, REQ-STORAGE-252, REQ-STORAGE-253, REQ-STORAGE-254, REQ-STORAGE-255 |
| M23.9 | - | in force | REQ-ERASURE-12, REQ-ERASURE-13, REQ-ERASURE-14, REQ-ERASURE-15, REQ-ERASURE-16, REQ-ERASURE-17, REQ-ERASURE-18, REQ-ERASURE-19, REQ-ERASURE-20, REQ-ERASURE-21, REQ-ERASURE-22, REQ-ERASURE-23, REQ-STORAGE-256, REQ-STORAGE-257, REQ-STORAGE-258, REQ-STORAGE-259, REQ-STORAGE-260 |
| M23.10 | amended 2026-12-22 | in force | REQ-STORAGE-261, REQ-STORAGE-262, REQ-STORAGE-263, REQ-STORAGE-264, REQ-STORAGE-265, REQ-STORAGE-266, REQ-STORAGE-267, REQ-STORAGE-268, REQ-STORAGE-269, REQ-STORAGE-270 |
| M23.11 | - | in force | REQ-STORAGE-271, REQ-STORAGE-272, REQ-STORAGE-273 |
| M23.12 | amended 2026-12-22 | in force | REQ-CLUSTER-263, REQ-CLUSTER-264, REQ-STORAGE-274, REQ-STORAGE-275, REQ-STORAGE-276, REQ-STORAGE-277, REQ-STORAGE-278 |
| M23.13 | amended 2026-12-20 | in force | REQ-STORAGE-229, REQ-STORAGE-279, REQ-STORAGE-280, REQ-STORAGE-281, REQ-STORAGE-282, REQ-STORAGE-283, REQ-STORAGE-284, REQ-STORAGE-285, REQ-STORAGE-286, REQ-STORAGE-287, REQ-STORAGE-303 |
| M23.14 | amended 2026-12-22 | in force | REQ-STORAGE-150, REQ-STORAGE-288, REQ-STORAGE-289, REQ-STORAGE-290, REQ-STORAGE-291 |
| M23.15 | amended 2026-12-22 | in force | REQ-BACKUP-90, REQ-BACKUP-91, REQ-BACKUP-92, REQ-BACKUP-93, REQ-BACKUP-94, REQ-BACKUP-95, REQ-BACKUP-96, REQ-BACKUP-97, REQ-BACKUP-98 |
| M23.16 | amended 2026-12-20 | in force | REQ-CLUSTER-265, REQ-CLUSTER-266, REQ-STORAGE-292, REQ-STORAGE-293, REQ-STORAGE-294, REQ-STORAGE-295 |
| M23.17 | - | in force | REQ-CONFIG-471, REQ-CONFIG-472, REQ-CONFIG-473 |
| M23.18 | - | in force | REQ-IDENTITY-275, REQ-STORAGE-296, REQ-STORAGE-297, REQ-STORAGE-298, REQ-STORAGE-299, REQ-STORAGE-300 |
| M23.19 | - | in force | REQ-STORAGE-237, REQ-TEST-429, REQ-TEST-430, REQ-TEST-431 |
| M23.20 | - | in force | REQ-TEST-432, REQ-TEST-433 |
| M23.21 | - | in force | REQ-CRYPTO-210, REQ-STORAGE-301, REQ-STORAGE-302, REQ-STORAGE-303, REQ-STORAGE-304 |
| M23.22 | amended 2026-12-20 | in force | REQ-DOCS-167 |
| M23.23 | amended 2026-12-22 | in force | none: measurements that set the sidecar's limits and inform the owner's choices |
| M24.9 | - | in force | REQ-BUILD-39, REQ-CI-590, REQ-DEP-12, REQ-DEP-13, REQ-DEP-14, REQ-DEP-15, REQ-DEP-16, REQ-DEP-17, REQ-DEP-18, REQ-DEP-137, REQ-DEP-144, REQ-DEP-221, REQ-DEP-222, REQ-DEP-223, REQ-DEP-224, REQ-DEP-269, REQ-DEP-270, REQ-DEP-271, REQ-DEP-273, REQ-DEP-276 |
| M24.31 | - | in force | REQ-FILE-8, REQ-SYSCALL-109, REQ-SYSCALL-110, REQ-SYSCALL-111, REQ-SYSCALL-112, REQ-SYSCALL-113 |
| M24.101 | - | in force | REQ-DEP-289 |
| M24.69 | - | in force | none: a removal, of the `.deb`-header check M15.6 built; the requirements it ends name it as what supersedes them |
| M24.81 | - | in force | REQ-BUILD-702, REQ-BUILD-703, REQ-BUILD-704, REQ-BUILD-705, REQ-BUILD-706, REQ-IMAGE-324 |
| M24.1 | - | in force | none: the exit's record and the dated amendments of other records, documents alone |
| M22.621 | - | in force | REQ-CI-6088, REQ-DIRECTORIES-1, REQ-DIRECTORIES-2, REQ-DIRECTORIES-3, REQ-DIRECTORIES-4, REQ-DIRECTORIES-5, REQ-DIRECTORIES-6, REQ-DIRECTORIES-7 |
| M22.617 | - | in force | REQ-PREFERENCES-1, REQ-PREFERENCES-2, REQ-PREFERENCES-3, REQ-PREFERENCES-4, REQ-PREFERENCES-5, REQ-PREFERENCES-6, REQ-PREFERENCES-7, REQ-PREFERENCES-8, REQ-PREFERENCES-9, REQ-PREFERENCES-10, REQ-PREFERENCES-11, REQ-PREFERENCES-12, REQ-PREFERENCES-13, REQ-PREFERENCES-14, REQ-PREFERENCES-15, REQ-PREFERENCES-16, REQ-PREFERENCES-17, REQ-PREFERENCES-18, REQ-PREFERENCES-19 |
| M22.637 | - | in force | REQ-COLOUR-1, REQ-COLOUR-2, REQ-COLOUR-3, REQ-COLOUR-4, REQ-COLOUR-5 |
| M22.630 | - | in force | REQ-BUS-152, REQ-DOCS-268, REQ-DOCS-269, REQ-DOCS-270, REQ-IMAGE-356 |
| M24.66 | - | in force | REQ-BUILD-93, REQ-BUILD-94, REQ-BUILD-96, REQ-BUILD-97, REQ-BUILD-597, REQ-BUILD-598, REQ-BUILD-719, REQ-CRYPTO-28, REQ-CRYPTO-213, REQ-IMAGE-265 |
| M24.84 | - | in force | REQ-BUILD-719 |
| M24.95 | - | in force | REQ-BUILD-766, REQ-BUILD-795 |
| M24.96 | - | in force | REQ-BUILD-771 |
| M22.410 | amended 2026-12-26 | in force | R7.5 |
| M0.598 | - | in force | REQ-CI-6152, REQ-CI-6153, REQ-CI-6175 |
| M0.599 | - | in force | none: the release of 1.0's two conditions, which REQ-CI-6153 and the release pointer hold |
| M0.616 | - | in force | none: the part before a landing until 1.0 as a job of the repository, not built; its refusal from 1.0 is its own requirement once it is |
| M0.634 | - | in force | REQ-COMPOSITOR-24, REQ-NET-843, REQ-SEC-258, REQ-SEC-259 |
| M0.762 | - | in force | REQ-CI-6119, REQ-CI-6239, REQ-CI-6241, REQ-CI-6242, REQ-CI-6243, REQ-CI-6246 |
| M3.357 | - | in force | REQ-BUILD-770 |
| M3.373 | - | in force | REQ-BUILD-774, REQ-CI-6135 |
| M3.376 | - | in force | REQ-CI-6209 |
| M22.701 | - | in force | REQ-WEBPROTOCOL-1, REQ-WEBPROTOCOL-2, REQ-WEBPROTOCOL-3, REQ-WEBPROTOCOL-4, REQ-WEBPROTOCOL-5, REQ-WEBPROTOCOL-6, REQ-WEBPROTOCOL-7, REQ-WEBPROTOCOL-8, REQ-WEBPROTOCOL-9, REQ-WEBPROTOCOL-10, REQ-WEBPROTOCOL-11, REQ-WEBPROTOCOL-12 |
| M22.739 | - | in force | R23.4, R23.18, REQ-COMPOSITOR-23 |
| M0.665 | - | in force | REQ-CI-6199, REQ-CI-6200 |
| M8.65 | - | in force | REQ-DOCS-276, REQ-INSTALL-176 |
| M22.762 | - | in force | REQ-OBSERVE-392 |
| M22.774 | - | in force | REQ-PERM-292 |
| M24.46 | amended 2026-12-29 | in force | REQ-JQ-1, REQ-JQ-2, REQ-JQ-3, REQ-JQ-4, REQ-JQ-5, REQ-JQ-6, REQ-JQ-7, REQ-JQ-8, REQ-JQ-9 |
| M24.52 | amended 2026-12-29 | in force | REQ-BOOT-241, REQ-BOOT-242, REQ-BOOT-243 |
| M3.383 | - | in force | REQ-LOGIN-178, REQ-LOGIN-179 |
| M22.770 | - | in force | R23.19 |
| M22.775 | - | in force | REQ-LOGIN-171 |
| M24.99 | - | in force | REQ-BUILD-773 |
| M0.711 | - | in force | REQ-CI-6233, REQ-CI-6234 |
| M22.491 | - | in force | REQ-COMPOSITOR-25, REQ-COMPOSITOR-26 |
| M22.787 | - | in force | REQ-DRIVE-1, REQ-DRIVE-2, REQ-DRIVE-3, REQ-DRIVE-4, REQ-DRIVE-5, REQ-DRIVE-6, REQ-DRIVE-7, REQ-DRIVE-8, REQ-DRIVE-9, REQ-DRIVE-10, REQ-DRIVE-11, REQ-DRIVE-12, REQ-DRIVE-13, REQ-DRIVE-14, REQ-DRIVE-15, REQ-DRIVE-16, REQ-DRIVE-17, REQ-DRIVE-18, REQ-DRIVE-19, REQ-DRIVE-20 |
| M24.103 | - | in force | REQ-TESTIMAGE-15 |
| M0.795 | - | in force | REQ-CONFIG-734, REQ-SEC-286 |
| M22.797 | - | in force | REQ-CBOR-12, REQ-WEBPROTOCOL-15, REQ-WEBPROTOCOL-16, REQ-WEBPROTOCOL-17 |
| M24.106 | - | in force | REQ-BUILD-789, REQ-BUILD-790, REQ-BUILD-791 |

## Paragraphs of CONTRIBUTING

| Source | Newest amendment | Status | Yields |
| --- | --- | --- | --- |
| CONTRIBUTING §1 | amended 2026-12-18 | in force | R1.3, R9.5, R9.7, REQ-CI-46, REQ-COMPLIANCE-9, REQ-DOCS-48 |
| CONTRIBUTING §2 | - | in force | REQ-BUILD-599, REQ-BUILD-600, REQ-BUILD-601, REQ-CI-535, REQ-CI-590, REQ-CI-6136, REQ-CI-6137, REQ-CI-6198, REQ-CI-6247, REQ-DEP-10 |
| CONTRIBUTING §2 "The build machine" | - | in force | REQ-BUILD-602, REQ-CI-354, REQ-CI-379, REQ-CI-381, REQ-CI-382, REQ-CI-502 |
| CONTRIBUTING §3 | amended by [0300](../decisions/0300-the-exit-from-debian.md) | in force | R5.1, R5.2, R6.3, R22.1, REQ-BOOT-23, REQ-BOOT-148, REQ-BUILD-245, REQ-BUILD-246, REQ-BUILD-425, REQ-CI-61, REQ-CI-523, REQ-CI-524, REQ-CI-525, REQ-CI-526, REQ-CI-704, REQ-CI-705, REQ-CI-750, REQ-CONFIG-423, REQ-CRYPTO-77, REQ-CRYPTO-78, REQ-DEP-6, REQ-DEP-96, REQ-DEP-158, REQ-DEP-243, REQ-DEP-244, REQ-ENGINE-1, REQ-ENGINE-3, REQ-ENV-8, REQ-IMAGE-193, REQ-IMAGE-194, REQ-MODULE-142, REQ-MODULE-150, REQ-NUM-6, REQ-PERM-122, REQ-PERM-124, REQ-PERM-125, REQ-RELEASE-52, REQ-SEC-160, REQ-SEC-200, REQ-SEC-201, REQ-SYSCALL-14, REQ-SYSCALL-16, REQ-SYSCALL-17, REQ-SYSCALL-52, REQ-SYSCALL-69, REQ-SYSCALL-70, REQ-SYSCALL-71, REQ-SYSCALL-72, REQ-SYSCALL-73, REQ-SYSCALL-79, REQ-SYSCALL-81, REQ-UPDATE-202 |
| CONTRIBUTING §3 "C libraries may be linked. External commands may not be called." | amended 2026-09-20 | in force | REQ-BUILD-603, REQ-CI-349, REQ-CI-527 |
| CONTRIBUTING §3 "Linked dynamically, against Debian's" | amended by [0300](../decisions/0300-the-exit-from-debian.md) | in force | REQ-BUILD-132, REQ-BUILD-135, REQ-BUILD-209, REQ-BUILD-604, REQ-BUILD-605, REQ-CI-528, REQ-DEP-61, REQ-DEP-158 |
| CONTRIBUTING §3 "What the ban is about, and the one module it does not reach" | amended 2026-12-20 | in force | R3.1, R22.16, R22.34, REQ-BUILD-86, REQ-BUILD-459, REQ-BUILD-567, REQ-BUILD-606, REQ-BUILD-607, REQ-BUILD-608, REQ-MODULE-165, REQ-MODULE-166, REQ-MODULE-167, REQ-MODULE-168, REQ-MODULE-169 |
| CONTRIBUTING §4 | - | in force | REQ-CI-39, REQ-CI-57, REQ-CI-625, REQ-CI-626, REQ-CI-6188, REQ-CI-6209, REQ-CI-6216, REQ-CRYPTO-21, REQ-CRYPTO-61, REQ-CRYPTO-112, REQ-DEP-20, REQ-DEP-38, REQ-DEP-159, REQ-DEP-165, REQ-DEP-225, REQ-DEP-226, REQ-DEP-227, REQ-DEP-228, REQ-DEP-229, REQ-SIGN-59, REQ-SIGN-93, REQ-SIGN-138, REQ-SIGN-173 |
| CONTRIBUTING §4 "Cryptography: one library, the standard, never our own" | amended by [0300](../decisions/0300-the-exit-from-debian.md) | in force | REQ-CRYPTO-16, REQ-CRYPTO-21, REQ-CRYPTO-26, REQ-CRYPTO-29, REQ-CRYPTO-38, REQ-CRYPTO-46, REQ-CRYPTO-113, REQ-CRYPTO-123, REQ-CRYPTO-214, REQ-CRYPTO-215, REQ-CRYPTO-216, REQ-CRYPTO-217, REQ-CRYPTO-224, REQ-DEP-170 |
| CONTRIBUTING §4 "The one cryptography crate" | amended by [0300](../decisions/0300-the-exit-from-debian.md) | in force | REQ-CRYPTO-21, REQ-CRYPTO-38, REQ-CRYPTO-39, REQ-CRYPTO-40, REQ-CRYPTO-68, REQ-CRYPTO-69, REQ-CRYPTO-119, REQ-CRYPTO-218, REQ-TIME-1, REQ-TIME-234 |
| CONTRIBUTING §4 "Own Rust for control logic, established implementations for cryptographic protocols" | - | in force | REQ-CRYPTO-113, REQ-CRYPTO-138, REQ-NET-508, REQ-NET-516, REQ-NET-734, REQ-NET-735 |
| CONTRIBUTING §5 | amended 2026-12-22 | in force | R3.1, R4.1, R4.2, R4.3, R4.5, REQ-BOOT-150, REQ-BUILD-1, REQ-CI-38, REQ-CI-44, REQ-CI-348, REQ-CI-504, REQ-CONFIG-275, REQ-CONFIG-288, REQ-DEP-23, REQ-DOC-13, REQ-LOGIN-1, REQ-MODULE-48, REQ-NET-411, REQ-PERM-67, REQ-PERM-70, REQ-PERM-76, REQ-PERM-80, REQ-VAULT-66 |
| CONTRIBUTING §5 "Shipping" | amended by [0318](../decisions/0318-one-build-for-every-image.md) | in force | REQ-BUILD-4, REQ-BUILD-327, REQ-BUILD-406, REQ-BUILD-407, REQ-BUILD-560, REQ-BUILD-561, REQ-BUILD-562, REQ-BUILD-609, REQ-CI-786, REQ-RELEASE-8, REQ-RELEASE-9, REQ-RELEASE-10, REQ-RELEASE-62 |
| CONTRIBUTING §5a | - | in force | REQ-BUILD-610, REQ-CI-56, REQ-INSTALL-24, REQ-MODULE-99, REQ-MODULE-170, REQ-MODULE-171, REQ-PERM-38, REQ-PERM-52, REQ-RESOURCE-38, REQ-SEC-188 |
| CONTRIBUTING §5a "Modules call modules through Rust, never through YAML" | - | in force | REQ-CI-536, REQ-MODULE-171, REQ-MODULE-172 |
| CONTRIBUTING §5a "The standards live inside the shared module" | - | in force | REQ-MODULE-173, REQ-MODULE-174, REQ-PERM-16, REQ-SEC-188, REQ-SEC-189 |
| CONTRIBUTING §5a "Worked shape" | - | in force | none: an example illustrating the rule of §5a, which yields the rows |
| CONTRIBUTING §5a "One way, no relocation" | - | in force | REQ-ENGINE-4, REQ-MODULE-175 |
| CONTRIBUTING §5a "The architecture rules" | amended by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) | in force | REQ-BUILD-610, REQ-CONFIG-377, REQ-CONFIG-556, REQ-MODULE-20, REQ-MODULE-46, REQ-MODULE-120, REQ-MODULE-121, REQ-MODULE-176 |
| CONTRIBUTING §5b | - | in force | REQ-CONFIG-474, REQ-MODULE-177 |
| CONTRIBUTING §5b "The outside is small on purpose" | - | in force | REQ-CONFIG-474 |
| CONTRIBUTING §5b "The inside is large on purpose, and that is not a contradiction" | - | in force | REQ-MODULE-177 |
| CONTRIBUTING §5b "What does not have two levels" | - | in force | REQ-MODULE-177, REQ-SEC-188 |
| CONTRIBUTING §5c | amended 2026-12-22 | in force | REQ-CI-500, REQ-CI-537 |
| CONTRIBUTING §5d | - | in force | R3.2, R3.3, R3.4, R3.5, R5.2, R8.1, R8.4, R9.4, R9.9, R10.1, R10.2, R10.3, R13.1, R13.2, R13.4, R15.1, R15.2, R20.7, REQ-ARG-14, REQ-BACKUP-7, REQ-BUILD-402, REQ-BUILD-418, REQ-CI-28, REQ-CI-31, REQ-CI-32, REQ-CI-33, REQ-CI-35, REQ-CI-37, REQ-CI-40, REQ-CI-42, REQ-CI-43, REQ-CI-45, REQ-CI-47, REQ-CI-49, REQ-CI-50, REQ-CI-51, REQ-CI-53, REQ-CI-55, REQ-CI-446, REQ-CI-479, REQ-CI-480, REQ-CI-496, REQ-CI-498, REQ-CI-501, REQ-CI-543, REQ-CI-546, REQ-CI-547, REQ-CI-548, REQ-CI-549, REQ-CI-550, REQ-CI-551, REQ-CI-552, REQ-CI-553, REQ-CI-567, REQ-CI-593, REQ-CI-619, REQ-CI-634, REQ-CI-635, REQ-CI-636, REQ-CI-670, REQ-CI-672, REQ-CI-699, REQ-CI-700, REQ-CI-701, REQ-CI-702, REQ-CI-723, REQ-CI-724, REQ-CI-730, REQ-CI-751, REQ-CI-752, REQ-CI-756, REQ-CI-757, REQ-CI-767, REQ-CI-782, REQ-CI-796, REQ-CI-797, REQ-CI-6086, REQ-CI-6138, REQ-CI-6141, REQ-CI-6201, REQ-CLI-122, REQ-COMPLIANCE-10, REQ-CONFIG-407, REQ-CONFIG-408, REQ-CRYPTO-140, REQ-CRYPTO-147, REQ-CRYPTO-222, REQ-DEP-2, REQ-DEP-11, REQ-DEP-12, REQ-DEP-79, REQ-FILE-1, REQ-FILE-2, REQ-FILE-3, REQ-FILE-4, REQ-FILE-5, REQ-FILE-6, REQ-FILE-7, REQ-FILE-8, REQ-FILE-11, REQ-FILE-12, REQ-FLEET-122, REQ-HTTP-31, REQ-IDS-10, REQ-MODULE-128, REQ-NAMESPACE-7, REQ-NETLINK-8, REQ-OBSERVE-69, REQ-OBSERVE-378, REQ-OBSERVE-380, REQ-PDF-49, REQ-PDF-208, REQ-PDF-247, REQ-RESOURCE-85, REQ-SEC-139, REQ-TERMINAL-1, REQ-TERMINAL-4, REQ-TEST-14, REQ-TEST-15, REQ-TEST-17, REQ-TEST-19, REQ-TEST-275, REQ-TEST-277, REQ-TEST-303, REQ-TEST-324, REQ-TEST-336, REQ-TEST-344, REQ-TEST-353, REQ-TEST-356, REQ-TEST-361, REQ-TEST-367, REQ-TEST-448, REQ-TEST-523, REQ-TEST-526, REQ-TEST-532, REQ-TPM-12, REQ-VAULT-41, REQ-VAULT-43, REQ-VAULT-44, REQ-WATCH-3, REQ-WATCH-8 |
| CONTRIBUTING §5d "The workspace" | - | in force | REQ-CI-30, REQ-CI-538, REQ-CI-539, REQ-CI-540, REQ-CI-541, REQ-CI-542, REQ-DEP-230, REQ-DEP-231, REQ-DEP-232 |
| CONTRIBUTING §5d "A crate" | - | in force | none: every area it names records why it yields none there |
| CONTRIBUTING §5d "Modules and files" | - | in force | none: the requirements it says name §5d whole, whose row yields them |
| CONTRIBUTING §5d "Names" | - | in force | none: its rules are cited by number, and the row of §5d whole yields those |
| CONTRIBUTING §5d "Writing" | - | in force | REQ-CI-544, REQ-CI-545 |
| CONTRIBUTING §5d "Tests" | amended 2026-12-21 | in force | REQ-BUILD-611, REQ-BUILD-612, REQ-CI-584, REQ-CLI-122, REQ-CRYPTO-140, REQ-PRINT-88, REQ-SYSCALL-74, REQ-TEST-275, REQ-TEST-276, REQ-TEST-303, REQ-TEST-304, REQ-TEST-305, REQ-TEST-324, REQ-TEST-339, REQ-TEST-354, REQ-TEST-436, REQ-TEST-437, REQ-TEST-438, REQ-TEST-439, REQ-TEST-440, REQ-TEST-441, REQ-TEST-442, REQ-TEST-443, REQ-TEST-444, REQ-TEST-445, REQ-TEST-446, REQ-TEST-447, REQ-TEST-448, REQ-TEST-523, REQ-TEST-530, REQ-TEST-532, REQ-TEST-543, REQ-TEST-565 |
| CONTRIBUTING §5d "The glossary" | - | in force | none: every area it names records why it yields none there |
| CONTRIBUTING §6 | - | in force | R6.1, R6.2, R6.4, R6.6, R8.1, R8.2, R8.3, R9.1, R9.2, R9.3, R13.1, R13.2, REQ-ACME-19, REQ-ACME-21, REQ-BUILD-697, REQ-CI-42, REQ-CI-375, REQ-CI-6089, REQ-CLI-122, REQ-CLI-154, REQ-CLI-155, REQ-CLI-156, REQ-CLI-157, REQ-CONFIG-705, REQ-CRYPTO-148, REQ-DEP-41, REQ-DHCP-1, REQ-FORMAT-261, REQ-IDS-1, REQ-NETLINK-16, REQ-SERVICES-11, REQ-SERVING-12, REQ-VAULT-45, REQ-WATCH-9 |
| CONTRIBUTING §6 "Error messages are a product feature" | - | in force | REQ-BUILD-2, REQ-CLI-158, REQ-CLI-159, REQ-CLI-160, REQ-CONFIG-22, REQ-CONFIG-475, REQ-CONFIG-708, REQ-CONFIG-727, REQ-QUIC-16 |
| CONTRIBUTING §6a | amended by [0100](../decisions/0100-no-implicit-choices.md) | in force | REQ-CLI-42, REQ-CLI-83, REQ-CONFIG-187, REQ-CONFIG-264, REQ-CONFIG-382, REQ-CONFIG-476, REQ-CONFIG-477, REQ-CONFIG-478, REQ-CONFIG-479, REQ-FIREWALL-14, REQ-MODULE-178, REQ-NUM-3, REQ-NUM-10, REQ-NUM-11, REQ-PDF-2, REQ-PDF-37, REQ-PDF-45, REQ-PDF-213, REQ-PLANE-31, REQ-QR-11, REQ-SEC-28 |
| CONTRIBUTING §6a "A decision the build derives is a decision it says out loud" | - | in force | REQ-CLI-83, REQ-CONFIG-480, REQ-PLANE-32, REQ-PLANE-33, REQ-PLANE-34 |
| CONTRIBUTING §6a "Nothing is made in the shadow" | - | in force | REQ-DOCS-168, REQ-MODULE-179, REQ-PERM-12 |
| CONTRIBUTING §6a "Every warning has an identifier" | amended by [0154](../decisions/0154-one-taxonomy-of-findings.md) | in force | REQ-CLI-42, REQ-CLI-114, REQ-CLI-161, REQ-CONFIG-72, REQ-CONFIG-74, REQ-CONFIG-172, REQ-CONFIG-173, REQ-CONFIG-382, REQ-CONFIG-383, REQ-CONFIG-481, REQ-DOCS-169, REQ-PDF-200 |
| CONTRIBUTING §6b | - | in force | R4.4, R7.1, R7.2, R7.3, R7.4, R7.5, R13.3, REQ-CLI-21, REQ-CLI-42, REQ-CLI-44, REQ-CLI-55, REQ-CLI-56, REQ-CLI-57, REQ-CLI-112, REQ-CONFIG-72, REQ-CONFIG-74, REQ-OUT-1, REQ-TERMINAL-3, REQ-TERMINAL-6 |
| CONTRIBUTING §6b "One way of showing progress, everywhere" | - | in force | REQ-CLI-11, REQ-CLI-15, REQ-CLI-16, REQ-CLI-18, REQ-CLI-19, REQ-CLI-29, REQ-CLI-123, REQ-CLI-162, REQ-CLI-163, REQ-CLI-164, REQ-CLI-165, REQ-CLI-166, REQ-CLI-167, REQ-CLI-168 |
| CONTRIBUTING §6b "One switch for detail" | - | in force | REQ-CLI-30, REQ-CLI-31, REQ-CLI-32, REQ-CLI-169 |
| CONTRIBUTING §6b "One terminal interface" | - | in force | REQ-CI-533, REQ-CLI-12, REQ-CLI-14, REQ-CLI-39, REQ-CLI-170, REQ-CLI-284, REQ-CLI-285, REQ-CLI-286, REQ-CLI-287, REQ-CLI-288, REQ-CLI-292 |
| CONTRIBUTING §6b "Every command runs without a person" | - | in force | REQ-CLI-34, REQ-CLI-35, REQ-CLI-36, REQ-CLI-37 |
| CONTRIBUTING §7 | - | in force | R1.5, R1.7, R3.2, R5.6, R9.4, R9.5, R9.6, R9.7, R9.8, R11.1, R11.2, R11.3, R11.4, R11.5, R11.6, R15.1, R15.2, R15.3, R15.4, R15.5, REQ-ARG-13, REQ-BOOT-136, REQ-BUILD-737, REQ-BUS-101, REQ-CBOR-2, REQ-CI-8, REQ-CI-9, REQ-CI-10, REQ-CI-11, REQ-CI-54, REQ-CI-63, REQ-CI-334, REQ-CI-340, REQ-CI-395, REQ-CI-396, REQ-CI-415, REQ-CI-416, REQ-CI-417, REQ-CI-418, REQ-CI-419, REQ-CI-420, REQ-CI-421, REQ-CI-422, REQ-CI-423, REQ-CI-424, REQ-CI-427, REQ-CI-428, REQ-CI-430, REQ-CI-432, REQ-CI-433, REQ-CI-434, REQ-CI-439, REQ-CI-440, REQ-CI-445, REQ-CI-496, REQ-CI-547, REQ-CI-609, REQ-CI-667, REQ-CI-669, REQ-CI-675, REQ-CI-676, REQ-CI-725, REQ-CI-726, REQ-CI-738, REQ-CI-739, REQ-CI-740, REQ-CI-741, REQ-CI-742, REQ-CI-743, REQ-CI-753, REQ-CI-778, REQ-CI-779, REQ-CI-6082, REQ-CI-6084, REQ-CI-6139, REQ-CI-6189, REQ-CI-6210, REQ-CI-6263, REQ-DISPLAY-10, REQ-DOC-12, REQ-ECOSYSTEM-5, REQ-ENGINE-1, REQ-FORMAT-252, REQ-IDS-8, REQ-IDS-13, REQ-IDS-14, REQ-MIGRATIONS-37, REQ-NUM-1, REQ-OBSERVE-4, REQ-OBSERVE-375, REQ-PAINT-12, REQ-PDF-9, REQ-PDF-25, REQ-PDF-34, REQ-PDF-46, REQ-PIPEWIRE-1, REQ-PIPEWIRE-3, REQ-PIPEWIRE-13, REQ-PPPOE-11, REQ-QR-10, REQ-RESOURCE-17, REQ-RESOURCE-60, REQ-REVOCATION-12, REQ-SCENE-8, REQ-SEC-1, REQ-SEC-234, REQ-SEC-235, REQ-SIGN-25, REQ-SIGN-138, REQ-SYSCALL-5, REQ-SYSCALL-6, REQ-SYSCALL-115, REQ-TERMINAL-2, REQ-TERMINAL-5, REQ-TEST-216, REQ-TEST-222, REQ-TEST-223, REQ-TEST-333, REQ-TEST-343, REQ-TEST-347, REQ-TIME-263, REQ-UNBOUND-4 |
| CONTRIBUTING §7 "The level hierarchy" | - | in force | REQ-CI-489, REQ-CI-554, REQ-TEST-449, REQ-TEST-450, REQ-TEST-451 |
| CONTRIBUTING §7 "Generated configuration is validated by the tool that reads it" | - | in force | REQ-CI-55, REQ-CI-371, REQ-CI-555, REQ-FIREWALL-19, REQ-TEST-221, REQ-TEST-222, REQ-TEST-223, REQ-TEST-315, REQ-TEST-316, REQ-TEST-452, REQ-TEST-453, REQ-TEST-454, REQ-TEST-455, REQ-TEST-456, REQ-TEST-457, REQ-TEST-458, REQ-TEST-459, REQ-TEST-460, REQ-TEST-461, REQ-TEST-462, REQ-TEST-463, REQ-TEST-464, REQ-TEST-465, REQ-TEST-466, REQ-TEST-467, REQ-TEST-468, REQ-TEST-469, REQ-TEST-470, REQ-TEST-471, REQ-TEST-472, REQ-TEST-473, REQ-TEST-474, REQ-TEST-475, REQ-TEST-476 |
| CONTRIBUTING §7 "What the installer binds, it proves" | - | in force | REQ-INSTALL-84, REQ-INSTALL-85, REQ-INSTALL-86, REQ-INSTALL-87, REQ-INSTALL-88 |
| CONTRIBUTING §7 "Further obligations" | - | in force | REQ-TEST-477, REQ-TEST-478, REQ-TEST-479, REQ-UPDATE-44, REQ-UPDATE-54, REQ-UPDATE-60, REQ-UPDATE-61, REQ-UPDATE-62 |
| CONTRIBUTING §7 "A fully testable build, and the simulators that make it one" | amended 2026-12-22 | in force | REQ-CI-429, REQ-CI-716, REQ-CI-717, REQ-CI-743, REQ-TEST-344, REQ-TEST-345, REQ-TEST-480, REQ-TEST-481, REQ-TEST-482, REQ-TEST-483, REQ-TEST-484, REQ-TEST-485, REQ-TEST-486, REQ-TEST-487, REQ-TEST-488, REQ-TPM-14 |
| CONTRIBUTING §7 "A test never reaches the services of the machine it runs on" | - | in force | REQ-CI-345, REQ-CI-362, REQ-CI-692, REQ-CI-745, REQ-TEST-333, REQ-TEST-334, REQ-TEST-489, REQ-TEST-490, REQ-TEST-491, REQ-TEST-492, REQ-TEST-493, REQ-TEST-494 |
| CONTRIBUTING §7 "Unit test your operating system" | - | in force | REQ-CONFIG-482, REQ-CONFIG-483, REQ-CONFIG-484, REQ-TEST-241, REQ-TEST-495, REQ-TEST-496, REQ-TEST-497 |
| CONTRIBUTING §7 "The module contract" | - | in force | REQ-CI-556, REQ-CI-557, REQ-CONFIG-482, REQ-MODULE-99, REQ-MODULE-180, REQ-MODULE-181 |
| CONTRIBUTING §7 "Expectations derived from the configuration" | - | in force | REQ-CONFIG-275, REQ-CONFIG-278, REQ-CONFIG-351, REQ-CONFIG-484, REQ-CONFIG-485, REQ-CONFIG-486, REQ-CONFIG-487, REQ-CONFIG-488, REQ-CONFIG-489, REQ-FIREWALL-15, REQ-FIREWALL-45, REQ-TEST-478, REQ-TEST-498 |
| CONTRIBUTING §7 "One system for tests on machines" | - | in force | none: no requirement of the TEST page names it yet |
| CONTRIBUTING §7a | amended 2026-12-27 | in force | REQ-CI-57, REQ-CI-59, REQ-CI-69, REQ-CI-70, REQ-CI-71, REQ-CI-392, REQ-CI-411, REQ-CI-425, REQ-CI-428, REQ-CI-441, REQ-CI-445, REQ-CI-446, REQ-CI-452, REQ-CI-454, REQ-CI-455, REQ-CI-456, REQ-CI-457, REQ-CI-458, REQ-CI-459, REQ-CI-460, REQ-CI-461, REQ-CI-462, REQ-CI-468, REQ-CI-473, REQ-CI-474, REQ-CI-475, REQ-CI-476, REQ-CI-477, REQ-CI-478, REQ-CI-603, REQ-CI-674, REQ-CI-679, REQ-CI-680, REQ-CI-781, REQ-CI-6123, REQ-CI-6124, REQ-CI-6125, REQ-CI-6162, REQ-CI-6199, REQ-CI-6200, REQ-CI-6233, REQ-CI-6253, REQ-CLI-289, REQ-CRYPTO-171, REQ-HTTP-6, REQ-PDF-81, REQ-PDF-207, REQ-TEST-78, REQ-TEST-79, REQ-TEST-80, REQ-TEST-81, REQ-TEST-82, REQ-TEST-83, REQ-TEST-84, REQ-TEST-85, REQ-TEST-86, REQ-TEST-87, REQ-TEST-88, REQ-TEST-89, REQ-TEST-93, REQ-TEST-883, REQ-TEST-884, REQ-VAULT-14, REQ-VAULT-30 |
| CONTRIBUTING §7a "The specification" | - | in force | none: the requirements it says name §7a whole, whose row yields them |
| CONTRIBUTING §7a "The trace" | - | in force | none: the requirements it says name §7a whole, whose row yields them |
| CONTRIBUTING §7a "Depth by integrity level" | - | in force | none: the requirements it says name §7a whole, whose row yields them |
| CONTRIBUTING §7a "Every quality characteristic" | - | in force | REQ-CI-772 |
| CONTRIBUTING §7a "Escapes, flaky tests and reviews" | - | in force | REQ-SYSCALL-103 |
| CONTRIBUTING §7a "Construction before absence checks" | - | in force | none: the requirements it says name §7a whole, whose row yields them |
| CONTRIBUTING §7a "What a check is admitted for" | - | in force | none: process alone, what admits a check to a class; the registry's check of it is the block ruleclasses' |
| CONTRIBUTING §8 | amended 2026-12-27 | in force | R1.4, R1.6, REQ-CI-14, REQ-CI-58, REQ-CI-506, REQ-CI-768, REQ-CI-6096, REQ-CI-6109, REQ-CI-6191, REQ-DOCS-60, REQ-DOCS-61, REQ-DOCS-62, REQ-DOCS-63, REQ-DOCS-64, REQ-DOCS-82, REQ-DOCS-98, REQ-DOCS-99, REQ-DOCS-129, REQ-DOCS-131, REQ-DOCS-170, REQ-DOCS-171, REQ-DOCS-172, REQ-DOCS-173, REQ-DOCS-174, REQ-DOCS-175, REQ-DOCS-176, REQ-DOCS-177, REQ-DOCS-178, REQ-DOCS-179, REQ-DOCS-180, REQ-DOCS-181, REQ-DOCS-182, REQ-DOCS-271, REQ-DOCS-274 |
| CONTRIBUTING §8a | - | in force | REQ-CI-27, REQ-CI-349, REQ-CI-530, REQ-CI-534, REQ-DOCS-6, REQ-DOCS-9, REQ-DOCS-10, REQ-DOCS-20, REQ-DOCS-22, REQ-DOCS-23, REQ-DOCS-24, REQ-DOCS-25, REQ-DOCS-27, REQ-DOCS-29, REQ-DOCS-50, REQ-DOCS-88, REQ-DOCS-117, REQ-DOCS-118, REQ-DOCS-122, REQ-DOCS-124, REQ-DOCS-128, REQ-DOCS-183, REQ-DOCS-184, REQ-DOCS-185, REQ-DOCS-186, REQ-DOCS-187, REQ-DOCS-188, REQ-DOCS-189, REQ-DOCS-190, REQ-DOCS-191, REQ-DOCS-192, REQ-DOCS-193, REQ-DOCS-194, REQ-DOCS-195, REQ-DOCS-267, REQ-DOCS-269, REQ-DOCS-273, REQ-DOCS-275, REQ-STATUS-34 |
| CONTRIBUTING §8b | - | in force | REQ-CI-6096, REQ-CI-6183, REQ-DOCS-48, REQ-DOCS-141, REQ-DOCS-142, REQ-DOCS-143, REQ-DOCS-148, REQ-DOCS-149, REQ-DOCS-150, REQ-DOCS-151, REQ-DOCS-196, REQ-DOCS-197, REQ-DOCS-198, REQ-DOCS-199, REQ-DOCS-200, REQ-DOCS-201, REQ-DOCS-202, REQ-DOCS-203, REQ-DOCS-204, REQ-DOCS-205, REQ-DOCS-206, REQ-DOCS-207, REQ-DOCS-208, REQ-DOCS-209, REQ-DOCS-210, REQ-DOCS-211, REQ-DOCS-212, REQ-DOCS-213, REQ-DOCS-214, REQ-DOCS-215, REQ-DOCS-216, REQ-DOCS-217, REQ-DOCS-218, REQ-DOCS-219, REQ-DOCS-220, REQ-DOCS-221, REQ-DOCS-256, REQ-SIGN-135 |
| CONTRIBUTING §9 | amended 2026-12-20 | in force | R9.5, REQ-CI-23, REQ-CI-331, REQ-CI-334, REQ-CI-335, REQ-CI-336, REQ-CI-339, REQ-CI-505, REQ-CI-507, REQ-CI-615, REQ-CI-616, REQ-CI-617, REQ-CI-618, REQ-CI-638, REQ-CI-6123, REQ-CI-6124, REQ-CI-6125 |
| CONTRIBUTING §10 | - | in force | R6.5, REQ-CI-6, REQ-CI-13, REQ-CI-21, REQ-CI-22, REQ-CI-24, REQ-CI-25, REQ-CI-34, REQ-CI-36, REQ-CI-52, REQ-CI-482, REQ-CI-503, REQ-CI-553, REQ-CI-586, REQ-CI-587, REQ-CI-588, REQ-CI-601, REQ-CI-604, REQ-CI-654, REQ-CI-668, REQ-CI-778, REQ-CI-779, REQ-CI-780, REQ-CI-781, REQ-CI-788, REQ-CI-795, REQ-CI-6185, REQ-CI-6222, REQ-DEP-1, REQ-DEP-7, REQ-DEP-8, REQ-DEP-165, REQ-TPM-12 |
| CONTRIBUTING §10 "One driver" | amended by [0200](../decisions/0200-the-ci-in-rust.md) | in force | REQ-CI-10, REQ-CI-11, REQ-CI-344, REQ-CI-345, REQ-CI-348, REQ-CI-351, REQ-CI-352, REQ-CI-353, REQ-CI-355, REQ-CI-356, REQ-CI-357, REQ-CI-376, REQ-CI-377, REQ-CI-379, REQ-CI-381, REQ-CI-394, REQ-CI-419, REQ-CI-496, REQ-CI-497, REQ-CI-499, REQ-CI-500, REQ-CI-507, REQ-CI-515, REQ-CI-516, REQ-CI-523, REQ-CI-534, REQ-CI-663, REQ-CI-664, REQ-CI-665, REQ-CI-666, REQ-CI-773, REQ-CI-774, REQ-CI-6155, REQ-CI-6157, REQ-CI-6158, REQ-CI-6159, REQ-CI-6160, REQ-CI-6161, REQ-CI-6197 |
| CONTRIBUTING §10 "The snapshots, portable jobs" | - | in force | REQ-CI-1, REQ-CI-5, REQ-CI-7, REQ-DEP-233, REQ-DEP-234 |
| CONTRIBUTING §10 "The test stages follow the level hierarchy, not cargo's target kinds" | - | in force | REQ-CI-387, REQ-CI-389, REQ-CI-390, REQ-CI-391, REQ-CI-392, REQ-CI-395, REQ-CI-396, REQ-CI-397, REQ-CI-398, REQ-CI-399, REQ-CI-400, REQ-CI-401, REQ-CI-402, REQ-CI-403, REQ-CI-404, REQ-CI-405, REQ-CI-406, REQ-CI-407, REQ-CI-408, REQ-CI-409, REQ-CI-410, REQ-CI-445, REQ-CI-489, REQ-CI-490, REQ-CI-491, REQ-CI-492, REQ-CI-493, REQ-CI-494, REQ-CI-561, REQ-CI-562, REQ-CI-573, REQ-CI-744, REQ-CI-775, REQ-TEST-311, REQ-TEST-367, REQ-TEST-368, REQ-TEST-499, REQ-TEST-500, REQ-TEST-501, REQ-TEST-502 |
| CONTRIBUTING §10 "Three stages" | amended 2026-12-20 | in force | REQ-CI-8, REQ-CI-9, REQ-CI-14, REQ-CI-330, REQ-CI-331, REQ-CI-332, REQ-CI-333, REQ-CI-334, REQ-CI-335, REQ-CI-336, REQ-CI-337, REQ-CI-338, REQ-CI-339, REQ-CI-340, REQ-CI-341, REQ-CI-343, REQ-CI-346, REQ-CI-386, REQ-CI-415, REQ-CI-429, REQ-CI-430, REQ-CI-431, REQ-CI-435, REQ-CI-439, REQ-CI-440, REQ-CI-442, REQ-CI-443, REQ-CI-484, REQ-CI-485, REQ-CI-486, REQ-CI-487, REQ-CI-495, REQ-CI-502, REQ-CI-558, REQ-CI-671, REQ-CI-6154, REQ-CI-6156, REQ-CI-6194, REQ-CI-6195, REQ-CI-6196, REQ-RELEASE-37, REQ-RELEASE-48, REQ-RELEASE-63, REQ-RELEASE-67, REQ-SIGN-127, REQ-SIGN-128 |
| CONTRIBUTING §10 "A test that passes now and then is found before it costs a gate" | - | in force | REQ-CI-446, REQ-CI-447, REQ-CI-448, REQ-CI-449, REQ-CI-450, REQ-CI-452, REQ-CI-564, REQ-CI-565, REQ-CI-566, REQ-CI-655, REQ-CI-656, REQ-CI-657, REQ-CI-658, REQ-CI-659, REQ-CI-660, REQ-CI-677, REQ-CI-678, REQ-CI-746, REQ-CI-6083, REQ-CI-6110, REQ-CI-6111, REQ-SYSCALL-103, REQ-TEST-503, REQ-TEST-504 |
| CONTRIBUTING §7a "Measured on machines" | - | in force | none: no requirement of the TEST page names it yet |
| CONTRIBUTING §10 "Nothing disables itself silently" | amended 2026-12-20 | in force | REQ-CI-359, REQ-CI-360, REQ-CI-361, REQ-CI-364, REQ-CI-370, REQ-CI-371, REQ-CI-372, REQ-CI-373, REQ-CI-374, REQ-CI-375, REQ-CI-411, REQ-CI-412, REQ-CI-413, REQ-CI-563 |
| CONTRIBUTING §10 "Every part has its upkeep written" | - | in force | none: process alone, what a block writes of a part's upkeep; its checks are the blocks upkeepregister's and watchall's |
| CONTRIBUTING §11 | amended 2026-12-30 | in force | REQ-CI-41, REQ-CI-529, REQ-CI-530, REQ-COMPLIANCE-9, REQ-COMPLIANCE-12, REQ-DEP-3, REQ-DEP-24, REQ-DEP-85, REQ-DEP-86, REQ-DEP-87, REQ-DEP-167, REQ-DEP-235, REQ-IMAGE-379, REQ-PDF-28 |
| CONTRIBUTING §11 "A shared part offered under MIT as well" | - | in force | REQ-DEP-286 |
| CONTRIBUTING §11 "The atomos Desktop's licence boundary" | - | in force | R1.1, R1.2, R19.1, R23.12, REQ-CI-531, REQ-DEP-86, REQ-DEP-87, REQ-DEP-89, REQ-DEP-90, REQ-DEP-236, REQ-DEP-237, REQ-DEP-238, REQ-DEP-239 |
| CONTRIBUTING §11a | - | in force | none: a ranking that guides trade-offs in design, with no verifiable property of its own |
| CONTRIBUTING §11b | - | in force | R1.8, REQ-BOOT-9, REQ-CI-776, REQ-CONFIG-5, REQ-CONFIG-351, REQ-CONFIG-474, REQ-MODULE-182, REQ-SERVICES-17 |
| CONTRIBUTING §11c | - | in force | REQ-CI-62, REQ-CONFIG-258, REQ-CONFIG-266, REQ-CONFIG-280, REQ-CONFIG-284, REQ-CONFIG-285, REQ-CONFIG-290, REQ-CONFIG-295, REQ-CONFIG-490, REQ-CONFIG-491, REQ-CONFIG-492, REQ-CONFIG-550, REQ-FIREWALL-15, REQ-FIREWALL-16, REQ-NET-409, REQ-PERM-11, REQ-SERVICES-28, REQ-VAULT-17 |
| CONTRIBUTING §11c "A block may require what another declares" | - | in force | REQ-CONFIG-1, REQ-CONFIG-2, REQ-MODULE-1 |
| CONTRIBUTING §11c "A VLAN id is a property of the network, not of the wiring" | - | in force | REQ-CONFIG-3, REQ-CONFIG-4, REQ-CONFIG-284, REQ-INSTALL-1, REQ-INSTALL-2, REQ-NET-13, REQ-NET-435 |
| CONTRIBUTING §11d | - | in force | REQ-CONFIG-5, REQ-FIREWALL-31, REQ-FIREWALL-32, REQ-FIREWALL-33, REQ-FIREWALL-43, REQ-MODULE-2 |
| CONTRIBUTING §11d "The boundary" | - | in force | REQ-CONFIG-6, REQ-MODULE-2 |
| CONTRIBUTING §12 | - | in force | REQ-BOOT-46, REQ-BOOT-55, REQ-BUILD-326, REQ-BUILD-345, REQ-CI-56, REQ-CI-6221, REQ-CONFIG-7, REQ-CONFIG-287, REQ-CONFIG-299, REQ-FIREWALL-223, REQ-LOGIN-90, REQ-LOGIN-129, REQ-LOGIN-133, REQ-NET-14, REQ-NET-864, REQ-OBSERVE-8, REQ-PERIPHERAL-22, REQ-PERIPHERAL-63, REQ-PERM-267, REQ-SEC-29, REQ-SEC-30, REQ-SEC-37, REQ-SEC-100, REQ-SEC-102, REQ-SEC-103, REQ-SEC-104, REQ-SEC-106, REQ-SIGN-38, REQ-SIGN-54, REQ-SIGN-55, REQ-TESTIMAGE-6, REQ-TESTIMAGE-16, REQ-UNBOUND-3 |
| CONTRIBUTING §12 "Everything is closed, and single things are opened" | - | in force | REQ-FIREWALL-7, REQ-FIREWALL-8, REQ-FIREWALL-17, REQ-FIREWALL-45, REQ-FIREWALL-168, REQ-FIREWALL-217, REQ-PERM-39, REQ-SEC-30, REQ-SEC-31 |
| CONTRIBUTING §12 "Forbidden, or warned" | - | in force | REQ-CONFIG-318, REQ-CONFIG-319, REQ-CONFIG-320, REQ-CONFIG-321, REQ-CONFIG-322, REQ-CRYPTO-8, REQ-NET-14, REQ-PERM-16, REQ-PERM-19, REQ-SIGN-48, REQ-SIGN-166, REQ-STORAGE-65, REQ-TIME-66 |
| CONTRIBUTING §12 "What is exposed is encrypted" | - | in force | REQ-CRYPTO-9, REQ-CRYPTO-10, REQ-CRYPTO-11, REQ-CRYPTO-12, REQ-FIREWALL-15, REQ-FIREWALL-166, REQ-IDENTITY-1, REQ-NET-458 |
| CONTRIBUTING §12 "A value kept from what others sign is bounded where it is taken" | - | in force | REQ-REPLICATION-23, REQ-SIGN-159, REQ-SIGN-232 |
| CONTRIBUTING §12 "Service to service over a socket" | - | in force | REQ-MODULE-3, REQ-NET-396, REQ-SEC-32 |
| CONTRIBUTING §12 "The build notices when foreign software takes one of our files" | - | in force | REQ-BUILD-20, REQ-MODULE-4, REQ-MODULE-248 |
| CONTRIBUTING §12 "A file atomos manages is touched only where the configuration says so" | - | in force | REQ-BUILD-20, REQ-BUILD-345, REQ-CONFIG-8, REQ-CONFIG-9, REQ-CONFIG-299, REQ-FIREWALL-16 |
| CONTRIBUTING §12 "Everything has a rate limit, and nobody has to switch it on" | - | in force | REQ-FIREWALL-26, REQ-FIREWALL-27, REQ-FIREWALL-124, REQ-FIREWALL-199, REQ-MODULE-5, REQ-MODULE-6, REQ-MODULE-7, REQ-PERM-180, REQ-SERVING-3 |
| CONTRIBUTING §12 "Not every service needs the same hardening" | - | in force | REQ-BUILD-57, REQ-PERM-52, REQ-PERM-53, REQ-SEC-33 |
| CONTRIBUTING §12 "Every daemon atomos enables is hardened, by a drop-in" | - | in force | REQ-SEC-29, REQ-SEC-34, REQ-SEC-35, REQ-SEC-36, REQ-SEC-107 |
| CONTRIBUTING §12 "Two directives, decided" | - | in force | REQ-SEC-37, REQ-SEC-38, REQ-SEC-39, REQ-SEC-46 |
| CONTRIBUTING §12 "A directive left out by what the program is" | - | in force | REQ-PERM-280 |
| CONTRIBUTING §12 "Module loading stays open — a guarantee given up, on purpose" | amended 2026-12-20 | in force | REQ-BUILD-21, REQ-PERIPHERAL-22, REQ-PERIPHERAL-63, REQ-SEC-40, REQ-SEC-41, REQ-SEC-102, REQ-SEC-103 |
| CONTRIBUTING §12a | amended by [0300](../decisions/0300-the-exit-from-debian.md) | in force | REQ-BUILD-22, REQ-BUILD-23, REQ-BUILD-24, REQ-IMAGE-135, REQ-MODULE-8, REQ-MODULE-9, REQ-MODULE-80 |
| CONTRIBUTING §12a "Neutralise, never delete" | amended 2026-12-26 | in force | REQ-BUILD-21, REQ-BUILD-23, REQ-BUILD-24, REQ-BUILD-25, REQ-BUILD-26, REQ-BUILD-718, REQ-MODULE-10, REQ-MODULE-145, REQ-MODULE-151 |
| CONTRIBUTING §12a "The package tooling is not part of a finished image" | - | in force | REQ-BUILD-27, REQ-BUILD-28, REQ-BUILD-29, REQ-BUILD-30, REQ-MODULE-8, REQ-SEC-48 |
| CONTRIBUTING §12b | amended 2026-12-14 | in force | REQ-LOGIN-56, REQ-NET-10, REQ-PERM-1, REQ-PERM-4, REQ-PERM-6, REQ-PERM-12, REQ-PERM-16, REQ-PERM-17, REQ-PERM-20, REQ-PERM-21, REQ-PERM-22, REQ-PERM-23, REQ-PERM-24, REQ-PERM-25, REQ-PERM-26, REQ-PERM-27, REQ-PERM-28, REQ-PERM-265, REQ-PERM-278, REQ-PERM-294, REQ-SYSCALL-2, REQ-SYSCALL-3, REQ-TESTIMAGE-7, REQ-UPDATE-7, REQ-VAULT-254, REQ-VAULT-255, REQ-VAULT-256 |
| CONTRIBUTING §12c | amended by [0300](../decisions/0300-the-exit-from-debian.md) | in force | REQ-BOOT-20, REQ-BOOT-22, REQ-BUILD-22, REQ-BUILD-31, REQ-BUILD-32, REQ-BUILD-33, REQ-BUILD-34, REQ-BUILD-35, REQ-BUILD-768, REQ-DEP-25, REQ-DEP-26, REQ-DEP-27, REQ-DEP-28, REQ-DEP-29, REQ-DEP-30, REQ-SEC-103 |
| CONTRIBUTING §12c "Where software comes from" | amended by [0300](../decisions/0300-the-exit-from-debian.md) | in force | REQ-BUILD-322, REQ-DEP-31, REQ-DEP-32, REQ-DEP-138, REQ-SIGN-31, REQ-SIGN-33, REQ-SIGN-37 |
| CONTRIBUTING §12c "One atomos, one Debian" | amended by [0300](../decisions/0300-the-exit-from-debian.md) | in force | REQ-BUILD-36, REQ-BUILD-37, REQ-BUILD-38, REQ-BUILD-39, REQ-BUILD-137, REQ-CONFIG-10 |
| CONTRIBUTING §12c "The display server is not ours to decide" | - | in force | REQ-BUILD-40, REQ-DEP-25, REQ-MODULE-11, REQ-MODULE-76 |
| CONTRIBUTING §12d | - | in force | REQ-BOOT-147, REQ-BUILD-13, REQ-FIREWALL-120, REQ-LOGIN-141, REQ-MODULE-12, REQ-MODULE-13, REQ-OBSERVE-9, REQ-OBSERVE-10, REQ-OBSERVE-11, REQ-OBSERVE-12, REQ-OBSERVE-13, REQ-OBSERVE-14, REQ-OBSERVE-15, REQ-OBSERVE-16, REQ-OBSERVE-17, REQ-OBSERVE-69, REQ-OBSERVE-88, REQ-OBSERVE-89, REQ-OBSERVE-93, REQ-OBSERVE-97, REQ-OBSERVE-146, REQ-OBSERVE-159, REQ-OBSERVE-212, REQ-OBSERVE-217 |
| CONTRIBUTING §12e | - | in force | REQ-DEP-291, REQ-DOCS-1, REQ-DOCS-2, REQ-SEC-42 |
| CONTRIBUTING §12f | amended 2026-12-16 | in force | REQ-IDENTITY-2, REQ-IDENTITY-161, REQ-IDENTITY-237, REQ-SIGN-122, REQ-SIGN-152, REQ-TEST-4, REQ-VAULT-139, REQ-VAULT-143, REQ-VAULT-144 |
| CONTRIBUTING §12g | amended 2026-12-18 | in force | REQ-CLUSTER-1, REQ-DATABASE-1, REQ-DATABASE-2, REQ-DATABASE-53, REQ-DATABASE-54, REQ-DATABASE-55, REQ-DATABASE-56, REQ-DATABASE-57, REQ-DATABASE-59, REQ-DATABASE-61, REQ-DATABASE-64, REQ-DATABASE-77, REQ-DATABASE-78 |
| CONTRIBUTING §13 | amended by [0300](../decisions/0300-the-exit-from-debian.md) | in force | REQ-BOOT-14, REQ-BOOT-27, REQ-BUILD-41, REQ-BUILD-42, REQ-BUILD-43, REQ-BUILD-44, REQ-BUILD-45, REQ-BUILD-46, REQ-BUILD-47, REQ-BUILD-48, REQ-BUILD-49, REQ-BUILD-50, REQ-BUILD-51, REQ-BUILD-52, REQ-BUILD-53, REQ-BUILD-54, REQ-BUILD-61, REQ-BUILD-71, REQ-BUILD-113, REQ-BUILD-329, REQ-BUILD-331, REQ-BUILD-340, REQ-BUILD-343, REQ-BUILD-388, REQ-BUILD-592, REQ-BUILD-624, REQ-BUILD-708, REQ-BUILD-710, REQ-CI-65, REQ-CRYPTO-13, REQ-DEP-33, REQ-DEP-34, REQ-PRINT-91, REQ-RELEASE-1, REQ-SIGN-28, REQ-SIGN-29, REQ-SIGN-30, REQ-TESTIMAGE-3, REQ-VAULT-250, REQ-VAULT-251, REQ-VAULT-253, REQ-VAULT-261, REQ-VAULT-262 |
| CONTRIBUTING §13 "The builder's umask reaches nothing" | - | in force | REQ-BUILD-54, REQ-BUILD-55, REQ-PERM-31, REQ-PERM-32, REQ-PERM-33, REQ-PERM-34 |
| CONTRIBUTING §13 "What the build relies on, it carries" | - | in force | REQ-BUILD-56, REQ-CONFIG-11, REQ-PERM-3 |
| CONTRIBUTING §13 "A build hands over two things" | - | in force | REQ-BUILD-57, REQ-BUILD-58, REQ-BUILD-59, REQ-PERM-156 |
| CONTRIBUTING §13 "Cache key" | - | in force | REQ-BUILD-14, REQ-BUILD-60, REQ-BUILD-61, REQ-BUILD-62, REQ-BUILD-63, REQ-BUILD-64, REQ-BUILD-264, REQ-BUILD-331, REQ-BUILD-470, REQ-TEST-904, REQ-TESTIMAGE-17 |
| CONTRIBUTING §13 "The order is worked out, never written down" | - | in force | REQ-BUILD-65, REQ-BUILD-66, REQ-BUILD-67, REQ-BUILD-68, REQ-BUILD-115, REQ-BUILD-116, REQ-BUILD-117, REQ-BUILD-118 |
| CONTRIBUTING §13 "Two caches across every build, and never a stale one" | - | in force | REQ-BUILD-14, REQ-BUILD-69, REQ-BUILD-70, REQ-BUILD-71, REQ-CONTAINER-1 |
| CONTRIBUTING §13 "A signature that can be checked is checked" | - | in force | REQ-SIGN-1, REQ-SIGN-2, REQ-SIGN-3 |
| CONTRIBUTING §13 "The extractor's cache, and the lock list's idea of fresh" | - | in force | REQ-BUILD-70, REQ-BUILD-72, REQ-BUILD-73, REQ-BUILD-74, REQ-BUILD-75 |
| CONTRIBUTING §13 "Performance is a standing job" | - | in force | REQ-BUILD-76, REQ-BUILD-77, REQ-INSTALL-3, REQ-OBSERVE-18 |
| CONTRIBUTING §13a | amended 2026-12-23 | in force | REQ-BUILD-351, REQ-BUILD-352, REQ-CONFIG-12, REQ-CONFIG-13, REQ-CONFIG-14, REQ-CONFIG-15, REQ-CONFIG-16, REQ-CONFIG-17, REQ-CONFIG-18, REQ-CONFIG-19, REQ-MIGRATIONS-38, REQ-MIGRATIONS-39, REQ-OBSERVE-225, REQ-STORAGE-134, REQ-VAULT-33, REQ-VAULT-248 |
| CONTRIBUTING §14 | amended by [0150](../decisions/0150-atomos-dbus.md) | in force | R4.6, R12.1, R12.2, R12.3, R12.4, R12.5, R12.6, REQ-BUILD-70, REQ-BUILD-76, REQ-BUILD-78, REQ-BUILD-79, REQ-BUS-4, REQ-CI-532, REQ-DEP-42 |
| CONTRIBUTING §14 "The build sandbox" | amended by [0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) | in force | REQ-BUILD-80, REQ-BUILD-81, REQ-BUILD-82, REQ-SEC-43, REQ-SEC-44, REQ-SEC-45 |
| CONTRIBUTING §14a | - | in force | REQ-BOOT-2, REQ-BOOT-135, REQ-IMAGE-9, REQ-IMAGE-10, REQ-IMAGE-11, REQ-IMAGE-14, REQ-STORAGE-90 |
| CONTRIBUTING §14a "One layout, the same sizes on every boot disk" | - | in force | REQ-BOOT-156, REQ-IMAGE-12, REQ-IMAGE-13, REQ-IMAGE-36, REQ-IMAGE-39, REQ-INSTALL-4, REQ-UPDATE-29 |
| CONTRIBUTING §14a "Only a machine that needs configuration fails for the want of it" | - | in force | REQ-BOOT-154, REQ-IMAGE-14, REQ-TEST-5 |
| CONTRIBUTING §14b | - | in force | REQ-BUILD-83, REQ-BUILD-113, REQ-BUILD-334, REQ-BUILD-696, REQ-BUILD-734, REQ-CONFIG-20, REQ-CONFIG-21, REQ-CONFIG-27, REQ-CONFIG-28 |
| CONTRIBUTING §15 | amended 2026-12-24 | in force | R6.3, R22.34, REQ-BOOT-29, REQ-BOOT-61, REQ-BOOT-62, REQ-BOOT-63, REQ-BOOT-148, REQ-BOOT-208, REQ-BUILD-72, REQ-BUILD-83, REQ-BUILD-84, REQ-BUILD-85, REQ-BUILD-86, REQ-BUILD-87, REQ-BUILD-88, REQ-BUILD-89, REQ-BUILD-90, REQ-BUILD-91, REQ-BUILD-92, REQ-BUILD-93, REQ-BUILD-94, REQ-BUILD-95, REQ-BUILD-96, REQ-BUILD-97, REQ-BUILD-98, REQ-BUILD-99, REQ-BUILD-181, REQ-BUILD-459, REQ-BUILD-597, REQ-CI-349, REQ-CI-350, REQ-CI-482, REQ-CI-483, REQ-CI-525, REQ-CI-527, REQ-CONFIG-20, REQ-CONFIG-28, REQ-SEC-37, REQ-SEC-44, REQ-SEC-46, REQ-SEC-47, REQ-SEC-57, REQ-SIGN-33, REQ-SIGN-35, REQ-STORAGE-1, REQ-STORAGE-2, REQ-STORAGE-3, REQ-STORAGE-15, REQ-STORAGE-18, REQ-STORAGE-24, REQ-STORAGE-26, REQ-STORAGE-31, REQ-TEST-6, REQ-TEST-7, REQ-TEST-8, REQ-TEST-9, REQ-TEST-10, REQ-TEST-11, REQ-TEST-12, REQ-TEST-13 |
| CONTRIBUTING §11e | - | in force | REQ-STATUS-14, REQ-UPDATE-216 |
| CONTRIBUTING §16 | - | in force | none: process alone, how a contributor changes a rule |
| [CONTRIBUTING, When this document is silent ...](../../CONTRIBUTING.md) | - | in force | none: process alone, how an agent decides where the rules are silent |
| [CONTRIBUTING, Asking instead of guessing ...](../../CONTRIBUTING.md) | - | in force | none: process alone, how a question is asked and recorded |

## Cited standards

The edition each standard the book cites is followed in (CONTRIBUTING §7a
rule 2): a citation -- a requirement's Source, code, the manual, a record
-- names a standard by its key below, in that edition. **State** is
`current`, the newest edition its publisher has on the day checked;
`older, followed:` and why an older edition is followed on purpose; or
`replaced by` the edition that replaced it and the roadmap row that moves
its citations. **Checked** is the day the state was last checked at the
publisher. The rule C-SPEC-6 (`atomos-conformance`) holds the table's
form, each replacement and each day, and that no requirement in force
cites a row replaced; the release step names every row replaced and every
row not checked for 60 days ([Releases](../releases.md)). The first rows
are the standards the requirements' Sources cite and those normeditions
sorted, each checked against the standards folder's index on 2026-12-30;
another standard enters when a change next touches a place that cites it.

| Standard | Edition | State | Checked |
| --- | --- | --- | --- |
| RFC 768 | 1980-08 | current | 2026-12-30 |
| RFC 791 | 1981-09 | current | 2026-12-30 |
| RFC 792 | 1981-09 | current | 2026-12-30 |
| RFC 826 | 1982-11 | current | 2026-12-30 |
| RFC 850 | 1983-06 | older, followed: RFC 9110 keeps its rfc850-date | 2026-12-30 |
| RFC 894 | 1984-04 | current | 2027-01-01 |
| RFC 1071 | 1988-09 | current | 2026-12-30 |
| RFC 1122 | 1989-10 | current | 2026-12-30 |
| RFC 1305 | 1992-03 | older, followed: the definition of NTP version 3, whose packets atomos reads | 2026-12-30 |
| RFC 1332 | 1992-05 | current | 2026-12-30 |
| RFC 1334 | 1992-10 | older, followed: PAP is defined here alone (RFC 1994 is CHAP alone) | 2026-12-30 |
| RFC 1661 | 1994-07 | current | 2026-12-30 |
| RFC 1877 | 1995-12 | current | 2026-12-30 |
| RFC 1994 | 1996-08 | current | 2026-12-30 |
| RFC 2046 | 1996-11 | current | 2026-12-30 |
| RFC 2131 | 1997-03 | current | 2027-01-01 |
| RFC 2132 | 1997-03 | current | 2027-01-01 |
| RFC 2246 | 1999-01 | older, followed: the definition of TLS 1.0, which the audit asks servers about | 2026-12-30 |
| RFC 2409 | 1998-11 | older, followed: the Secret Service spec names its group | 2026-12-30 |
| RFC 2474 | 1998-12 | current | 2026-12-30 |
| RFC 2516 | 1999-02 | current | 2026-12-30 |
| RFC 2863 | 2000-06 | current | 2026-12-30 |
| RFC 2985 | 2000-11 | current | 2026-12-31 |
| RFC 2986 | 2000-11 | current | 2026-12-31 |
| RFC 3986 | 2005-01 | current | 2026-12-30 |
| RFC 4039 | 2005-03 | current | 2027-01-01 |
| RFC 4302 | 2005-12 | current | 2026-12-30 |
| RFC 4346 | 2006-04 | older, followed: the definition of TLS 1.1, which the audit asks servers about | 2026-12-30 |
| RFC 4443 | 2006-03 | current | 2026-12-30 |
| RFC 4648 | 2006-10 | current | 2026-12-30 |
| RFC 5227 | 2008-07 | current | 2026-12-30 |
| RFC 5246 | 2008-08 | older, followed: the definition of TLS 1.2 | 2026-12-30 |
| RFC 5280 | 2008-05 | current | 2026-12-30 |
| RFC 5322 | 2008-10 | current | 2026-12-30 |
| RFC 5705 | 2010-03 | current | 2026-12-30 |
| RFC 5737 | 2010-01 | current | 2027-01-01 |
| RFC 5905 | 2010-06 | current | 2026-12-30 |
| RFC 6066 | 2011-01 | current | 2026-12-30 |
| RFC 6842 | 2013-01 | current | 2027-01-01 |
| RFC 6864 | 2013-02 | current | 2026-12-30 |
| RFC 6962 | 2013-06 | older, followed: CT v1, which browsers use | 2026-12-30 |
| RFC 7143 | 2014-04 | current | 2026-12-30 |
| RFC 7323 | 2014-09 | current | 2026-12-30 |
| RFC 7515 | 2015-05 | current | 2026-12-30 |
| RFC 7517 | 2015-05 | current | 2026-12-30 |
| RFC 7518 | 2015-05 | current | 2026-12-30 |
| RFC 7578 | 2015-07 | current | 2026-12-30 |
| RFC 7638 | 2015-09 | current | 2026-12-30 |
| RFC 7807 | 2016-03 | older, followed: atomos-acme speaks it until M18.59 moves it to RFC 9457 | 2026-12-30 |
| RFC 8200 | 2017-07 | current | 2026-12-30 |
| RFC 8259 | 2017-12 | current | 2026-12-30 |
| RFC 8312 | 2018-02 | replaced by RFC 9438; moved by M5.282 | 2026-12-30 |
| RFC 8422 | 2018-08 | older, followed: the ECC rules of TLS 1.2, to which RFC 9846 4.3.7 points | 2026-12-30 |
| RFC 8555 | 2019-03 | current | 2026-12-30 |
| RFC 8737 | 2020-02 | current | 2026-12-30 |
| RFC 8899 | 2020-09 | current | 2026-12-30 |
| RFC 8949 | 2020-12 | current | 2026-12-30 |
| RFC 8996 | 2021-03 | current | 2026-12-30 |
| RFC 9000 | 2021-05 | current | 2026-12-30 |
| RFC 9001 | 2021-05 | current | 2026-12-30 |
| RFC 9002 | 2021-05 | current | 2026-12-30 |
| RFC 9110 | 2022-06 | current | 2026-12-30 |
| RFC 9112 | 2022-06 | current | 2026-12-30 |
| RFC 9143 | 2022-02 | current | 2026-12-30 |
| RFC 9162 | 2021-12 | current | 2026-12-30 |
| RFC 9221 | 2022-03 | current | 2026-12-30 |
| RFC 9231 | 2022-07 | current | 2026-12-30 |
| RFC 9293 | 2022-08 | current | 2026-12-30 |
| RFC 9438 | 2023-08 | current | 2026-12-30 |
| RFC 9457 | 2023-07 | current | 2026-12-30 |
| RFC 9542 | 2024-04 | current | 2026-12-30 |
| RFC 9562 | 2024-05 | current | 2026-12-30 |
| RFC 9568 | 2024-04 | current | 2026-12-30 |
| RFC 9651 | 2024-09 | current | 2026-12-30 |
| RFC 9773 | 2025-06 | current | 2026-12-30 |
| RFC 9776 | 2025-03 | current | 2026-12-30 |
| RFC 9777 | 2025-03 | current | 2026-12-30 |
| RFC 9844 | 2025-08 | current | 2026-12-30 |
| RFC 9846 | 2026-07 | current | 2026-12-30 |
| RFC 9904 | 2025-11 | current | 2026-12-30 |
| RFC 9915 | 2026-01 | current | 2026-12-30 |
| draft-ietf-acme-device-attest-10 | 2026-08-10 | current | 2026-12-30 |
| draft-ietf-acme-profiles-03 | 2026-10-29 | current | 2026-12-30 |
| draft-ietf-quic-ack-frequency-14 | 2026-02-05 | current | 2026-12-30 |
| ACPI 6.2 | 2017-05 | older, followed: names the edition that added the BGRT's orientation bits | 2026-12-30 |
| ACPI 6.5 | 2022-08 | replaced by ACPI 6.6; moved by M0.668 | 2026-12-30 |
| ACPI 6.6 | 2025-05-13 | current | 2026-12-30 |
| BSI Grundschutz++ | 2026-12-18 | current | 2026-12-30 |
| CSAF 2.0 | 2022-11-18 | older, followed: providers serve 2.0 beside 2.1 during the transition (CSAF 2.1 7.4) | 2026-12-30 |
| CSAF 2.1 | 2026-11-09 | current | 2026-12-30 |
| EK Credential Profile 2.7 | 2026-03-16 | current | 2026-12-30 |
| ETSI EN 319 102-1 | 2024-06 | current | 2026-12-30 |
| ETSI TS 119 612 | 2025-08 | current | 2026-12-30 |
| ETSI TS 119 615 | 2026-05 | current | 2026-12-30 |
| Exclusive XML Canonicalization 1.0 | 2002-07-18 | current | 2026-12-30 |
| FIPS 180-2 | 2002-08 | older, followed: its printed test vectors (180-4 prints none) | 2026-12-30 |
| FIPS 180-4 | 2015-08 | current | 2026-12-30 |
| FIPS 186-5 | 2023-02-03 | current | 2026-12-30 |
| IEC 61966-2-1 | 1999-10 | current | 2026-12-30 |
| IEEE 802.1AB-2016 | 2016 | older, followed: REQ-NET-11 reads LLDP by this edition until M21.56 reads the 2026 one | 2026-12-30 |
| IEEE 802.1AB-2026 | 2026-11-06 | current | 2026-12-30 |
| IEEE 802.1Q | 2022-12-22 | current | 2026-12-30 |
| IEEE 802.3 | 2022-07-29 | current | 2026-12-30 |
| ISO 32000-2 | 2020-12 | current | 2026-12-30 |
| ISO 9241-11:2018 | 2018 | current | 2026-12-31 |
| ISO 9241-110:2020 | 2020 | current | 2026-12-31 |
| ISO/IEC 14496-22 | 2026-07 | current | 2026-12-30 |
| ISO/IEC 18004:2015 | 2015 | older, followed: REQ-QR-3 and REQ-FORMAT-86 keep its ECI refusals until the owner answers on decision 0265 (M22.761) | 2026-12-30 |
| ISO/IEC 18004:2024 | 2024-08 | current | 2026-12-30 |
| ISO/IEC 27035-1 | 2023-02 | current | 2026-12-31 |
| ISO/IEC 27035-3 | 2020-09 | current | 2026-12-31 |
| ITU-T T.4 | 2003-07 | current | 2026-12-30 |
| ITU-T T.800 | 2019-06 | older, followed: the 2024 edition is sold through TIES alone and not in the folder | 2026-12-30 |
| ITU-T T.803 | 2024-02 | current | 2026-12-30 |
| ITU-T T.81 | 1992-09 | current | 2026-12-30 |
| ITU-T T.871 | 2011-05 | current | 2026-12-30 |
| ITU-T T.88 | 2000-02 | older, followed: the 2018 edition's text is not in the folder (its software attachment alone is) | 2026-12-30 |
| NIST SP 800-186 | 2023-02 | current | 2026-12-30 |
| NIST SP 800-88 Rev. 2 | 2025-09 | current | 2026-12-30 |
| OpenAPI 3.1 | 2025-09-19 | replaced by OpenAPI 3.2; moved by M3.370 | 2026-12-30 |
| OpenAPI 3.2 | 2026-09-10 | current | 2026-12-30 |
| PC Client Platform TPM Profile 1.07 | 2026-03-23 | current | 2026-12-30 |
| PFP 1.06 | 2023-12-04 | current | 2026-12-30 |
| POSIX.1-2001 | 2001 | older, followed: the Wayland presentation-time protocol's own text names the edition that defined clock_gettime | 2026-12-30 |
| POSIX.1-2008 | 2008 | older, followed: names the edition that brought the thread-safe locale functions | 2026-12-30 |
| POSIX.1-2024 | 2024 | current | 2026-12-30 |
| SPDX 2.3 | 2022-11-03 | older, followed: the SBOM format foreign images carry (decision 0281 Q2) | 2026-12-30 |
| SPDX 3.0.1 | 2024-12-17 | current | 2026-12-30 |
| TPM 2.0 Library 185 | 2026-03-12 | current | 2026-12-30 |
| UEFI 2.10 | 2022-08 | replaced by UEFI 2.11; moved by M0.668 | 2026-12-30 |
| UEFI 2.11 | 2024-11-21 | current | 2026-12-30 |
| Unicode 15.1 | 2023-09 | older, followed: Python 3.13's tables, which atomos-jinja reads by on purpose (REQ-CONFIG-70) | 2026-12-30 |
| Unicode 16.0 | 2024-09 | older, followed: the pinned tables of GLib 2.84, glibc 2.41 and the regex crate | 2026-12-30 |
| Unicode 18.0 | 2026-09-16 | current | 2026-12-30 |
| VIRTIO 1.4 | 2026-04-08 | current | 2026-12-30 |
| W3C Compositing and Blending Level 1 | 2024-03-21 | current | 2026-12-30 |
| W3C Subresource Integrity | 2016-06-23 | current | 2026-12-30 |
