# Relations the inventory of sources said and no record makes

The inventory of sources (`docs/specification/sources.md`) was written by hand
until roadmap M0.798 derived its Status and Newest amendment cells from the
records themselves: a decision's header and a settled question's row, through
C-RECORDS-1's one reader. In 289 cells the hand-written copy named a relation
-- a supersession, an amendment -- that no record makes. Derived, those cells
no longer say it.

Roadmap M0.805 enters each relation into the record that should carry it (a
decision header's inverse field, a question row's mark), or strikes it where it
does not hold, by 2027-02-15; `cargo xtask build derived` then writes the cell
again. A row leaves this list as its relation is entered or struck.

Each row: the record, the column of its row in the inventory, and the cell as
written before M0.798. What the cell says now is the inventory's own, as
`cargo xtask build derived` writes it from the records: this list keeps no
copy of it.

| Record | Column | Written |
| --- | --- | --- |
| 0003 | status | in force in part; superseded in part by [0061](../decisions/0061-the-system-on-partitions-of-its-own.md), Q-403 |
| 0007 | status | in force in part; superseded in part by [0126](../decisions/0126-atomos-yaml.md), [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md) |
| 0008 | amendment | amended by [0039](../decisions/0039-linked-against-debian.md) |
| 0009 | amendment | amended by [0125](../decisions/0125-atomos-syscall.md) |
| 0011 | amendment | amended by [0125](../decisions/0125-atomos-syscall.md) |
| 0013 | amendment | amended by [0040](../decisions/0040-openssl-everywhere.md) |
| 0014 | amendment | amended by [0030](../decisions/0030-the-template-engine-is-ours.md) |
| 0016 | amendment | amended by [0017](../decisions/0017-the-whole-template-language.md) |
| 0016 | status | in force in part; superseded in part by [0017](../decisions/0017-the-whole-template-language.md), Q-270 |
| 0017 | amendment | amended by [0030](../decisions/0030-the-template-engine-is-ours.md) |
| 0017 | status | in force in part; superseded in part by Q-270, [0018](../decisions/0018-what-a-template-error-says.md) |
| 0019 | amendment | amended by [0057](../decisions/0057-the-administrators-trust-model.md) |
| 0020 | status | in force in part; superseded in part by [0039](../decisions/0039-linked-against-debian.md) |
| 0021 | amendment | amended by [0126](../decisions/0126-atomos-yaml.md) |
| 0021 | status | in force in part; superseded in part by [0126](../decisions/0126-atomos-yaml.md), Q-270 |
| 0023 | status | in force in part; superseded in part by [0028](../decisions/0028-one-way-of-speaking.md), Q-205 |
| 0025 | amendment | amended by [0046](../decisions/0046-cyclonedx-only.md) |
| 0025 | status | in force in part; superseded in part by [0046](../decisions/0046-cyclonedx-only.md), [0039](../decisions/0039-linked-against-debian.md) |
| 0027 | status | in force in part; superseded in part by Q-324, Q-427, [0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md) |
| 0034 | amendment | amended by [0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md) |
| 0041 | status | in force in part; superseded in part by [0150](../decisions/0150-atomos-dbus.md) |
| 0043 | status | superseded by Q-314 |
| 0047 | status | in force in part; superseded in part by Q-362, Q-632, [0122](../decisions/0122-the-journal-shipped-by-atomos-node.md), [0127](../decisions/0127-volumes-replicated-by-atomos.md), [0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md) |
| 0051 | status | in force in part; superseded in part by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) |
| 0054 | status | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md), Q-362, Q-370, Q-499, Q-543, Q-585, [0063](../decisions/0063-one-machine-type.md), [0100](../decisions/0100-no-implicit-choices.md), M5.10 |
| 0055 | status | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md), [0082](../decisions/0082-no-compatibility-before-1-0.md) |
| 0056 | status | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) |
| 0057 | status | in force in part; superseded in part by Q-471, Q-491, [0096](../decisions/0096-the-administrators-rights.md) |
| 0058 | status | in force in part; superseded in part by Q-454, [0097](../decisions/0097-the-velocity-brake.md), Q-464, Q-467, Q-468, M5.10, M10.9 |
| 0059 | status | in force in part; superseded in part by [0115](../decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md), Q-586 |
| 0060 | status | in force in part; superseded in part by [0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md), [0082](../decisions/0082-no-compatibility-before-1-0.md), Q-491 |
| 0061 | status | in force in part; superseded in part by [0063](../decisions/0063-one-machine-type.md), [0067](../decisions/0067-atomos-writes-its-own-updates.md) |
| 0062 | status | in force in part; superseded in part by Q-410 |
| 0063 | status | in force in part; superseded in part by Q-370 |
| 0066 | status | in force in part; superseded in part by [0074](../decisions/0074-the-cryptography-crate.md), Q-362, [0207](../decisions/0207-the-time-service.md), [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md) |
| 0069 | status | in force in part; superseded in part by Q-410 |
| 0070 | status | in force in part; superseded in part by Q-503, M14.55 |
| 0072 | status | in force in part; superseded in part by M3.102 |
| 0079 | status | superseded by Q-424, in its own amendment of 2026-12-20, and [0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md) |
| 0083 | status | in force in part; superseded in part by Q-491, Q-439 |
| 0084 | status | in force in part; superseded in part by [0127](../decisions/0127-volumes-replicated-by-atomos.md), [0100](../decisions/0100-no-implicit-choices.md) |
| 0085 | status | in force in part; superseded in part by Q-570, Q-492 |
| 0089 | status | in force in part; superseded in part by Q-569, Q-496, [0160](../decisions/0160-three-retention-classes.md), [0100](../decisions/0100-no-implicit-choices.md), M1.8 |
| 0092 | amendment | amended by [0125](../decisions/0125-atomos-syscall.md) |
| 0094 | status | in force in part; superseded in part by Q-362, [0207](../decisions/0207-the-time-service.md) |
| 0096 | status | in force in part; superseded in part by Q-473 |
| 0100 | status | in force in part; superseded in part by [0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md), [0160](../decisions/0160-three-retention-classes.md), Q-585 |
| 0104 | status | in force in part; superseded in part by [0109](../decisions/0109-an-app-s-own-icons-and-sounds-are-a-compiled-gresource.md), [0120](../decisions/0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md) |
| 0106 | status | in force in part; superseded in part by [0131](../decisions/0131-multiprecision-adopted-from-rug.md) |
| 0112 | status | in force in part; superseded in part by [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), [0157](../decisions/0157-kernel-mode-setting-through-atomos-syscall.md) |
| 0114 | status | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md), [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md), [0300](../decisions/0300-the-exit-from-debian.md), M12.26 |
| 0115 | status | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) |
| 0118 | status | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md), M22.15, M3.356 |
| 0122 | status | in force in part; superseded in part by Q-439, [0295](../decisions/0295-the-journal-kept-by-the-clock-as-set.md) |
| 0125 | status | in force in part; superseded in part by M0.123 |
| 0128 | amendment | amended by [0207](../decisions/0207-the-time-service.md) |
| 0128 | status | in force in part; superseded in part by [0207](../decisions/0207-the-time-service.md) |
| 0131 | status | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md), [0300](../decisions/0300-the-exit-from-debian.md) |
| 0132 | status | in force in part; superseded in part by [0207](../decisions/0207-the-time-service.md) |
| 0133 | status | in force in part; superseded in part by [0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md), [0285](../decisions/0285-the-command-line-standard.md) |
| 0141 | status | in force in part; superseded in part by Q-427 |
| 0154 | status | in force in part; superseded in part by [0097](../decisions/0097-the-velocity-brake.md), Q-492 |
| 0157 | status | in force in part; superseded in part by M22.9 |
| 0219 | amendment | amended by [0257](../decisions/0257-the-desktop-s-one-motion.md), amended 2026-12-30 |
| 0220 | status | in force in part; superseded in part by [0253](../decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md) |
| 0239 | status | in force in part; superseded in part by M22.238 |
| 0246 | amendment | amended by [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md) |
| 0246 | status | in force in part; superseded in part by [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md) |
| 0258 | status | in force in part; superseded in part by M8.30, M20.4, Q-499 |
| 0264 | status | in force in part; superseded in part by M15.70 |
| 0277 | status | in force in part; superseded in part by [0311](../decisions/0311-no-plugins-and-no-webassembly.md), [0230](../decisions/0230-the-database-standards.md) |
| 0269 | status | in force in part; superseded in part by [0294](../decisions/0294-the-hand-over-between-sessions-compositors.md) |
| 0283 | status | superseded by M8.32 |
| 0384 | status | in force in part; superseded in part by its amendment of 2026-12-30 and [0148](../decisions/0148-k3s-the-cluster-of-a-site.md) |
| 0367 | status | in force in part; superseded in part by [0410](../decisions/0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md) |
| Q-004 | amendment | amended by [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md) |
| Q-005 | amendment | amended by [0200](../decisions/0200-the-ci-in-rust.md) |
| Q-007 | status | superseded by [0008](../decisions/0008-link-libzstd.md) |
| Q-012 | amendment | amended by Q-375 |
| Q-014 | status | in force in part; superseded in part by Q-350, Q-405 |
| Q-015 | amendment | amended by Q-182 |
| Q-023 | status | in force in part; superseded in part by Q-305 |
| Q-030 | status | in force in part; superseded in part by Q-314 |
| Q-033 | status | superseded by Q-455 |
| Q-044 | status | in force in part; superseded in part by Q-106 |
| Q-047 | status | in force in part; superseded in part by Q-547 |
| Q-041 | status | in force in part; superseded in part by Q-519 |
| Q-034 | status | in force in part; superseded in part by Q-404 |
| Q-051 | status | in force in part; superseded in part by [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md) |
| Q-052 | status | superseded by [0121](../decisions/0121-the-network-manager-speaks-route-netlink-itself.md) |
| Q-053 | status | in force in part; superseded in part by M5.4 |
| Q-054 | status | in force in part; superseded in part by Q-122, [0156](../decisions/0156-simplification-audit-first-measured-cuts.md) |
| Q-055 | status | in force in part; superseded in part by [0105](../decisions/0105-the-message-catalogues-are-ours.md) |
| Q-058 | status | in force in part; superseded in part by Q-314 |
| Q-063 | status | in force in part; superseded in part by Q-519 |
| Q-065 | status | in force in part; superseded in part by Q-072 |
| Q-067 | status | in force in part; superseded in part by Q-518 |
| Q-068 | status | in force in part; superseded in part by Q-521, Q-466 |
| Q-073 | amendment | amended by [0126](../decisions/0126-atomos-yaml.md) |
| Q-075 | status | in force in part; superseded in part by Q-287, Q-337, Q-403, Q-427 |
| Q-076 | status | superseded by Q-400 |
| Q-077 | status | in force in part; superseded in part by Q-375 |
| Q-078 | status | superseded by Q-400 |
| Q-081 | amendment | amended 2026-12-29 (D-20261229-1656), 2026-12-31 (D-20261230-1927-17) |
| Q-061 | status | in force in part; superseded in part by [0054](../decisions/0054-zfs-the-one-filesystem.md), Q-404 |
| Q-097 | status | superseded by Q-138, Q-403 |
| Q-103 | status | in force in part; superseded in part by Q-375 |
| Q-095 | status | in force in part; superseded in part by M1.8 |
| Q-085 | status | in force in part; superseded in part by [0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md), [0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md), Q-324, Q-427 |
| Q-089 | status | superseded by M1.8 |
| Q-092 | status | superseded by Q-314 |
| Q-093 | status | in force in part; superseded in part by Q-404 |
| Q-109 | status | in force in part; superseded in part by M22.15, Q-226 |
| Q-111 | status | superseded by [0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md) |
| Q-113 | status | in force in part; superseded in part by Q-226, Q-314 |
| Q-114 | status | in force in part; superseded in part by [0054](../decisions/0054-zfs-the-one-filesystem.md), Q-370, Q-119 |
| Q-117 | status | in force in part; superseded in part by Q-375 |
| Q-120 | status | in force in part; superseded in part by [0041](../decisions/0041-libdbus.md), Q-405 |
| Q-124 | status | in force in part; superseded in part by M5.64 |
| Q-132 | status | in force in part; superseded in part by Q-336, Q-487 |
| Q-133 | status | superseded by M5.3, M18.13 |
| Q-134 | status | in force in part; superseded in part by Q-180, Q-181, Q-201, M18.13 |
| Q-139 | status | in force in part; superseded in part by Q-493 |
| Q-141 | status | superseded by Q-362, Q-429 |
| Q-142 | status | superseded by Q-314, Q-401 |
| Q-143 | status | superseded by Q-173 |
| Q-149 | status | in force in part; superseded in part by Q-266 |
| Q-150 | status | in force in part; superseded in part by Q-243, [0100](../decisions/0100-no-implicit-choices.md) |
| Q-151 | status | in force in part; superseded in part by M5.4 |
| Q-158 | status | in force in part; superseded in part by Q-487 |
| Q-161 | status | superseded by M5.3 |
| Q-165 | status | in force in part; superseded in part by Q-590 |
| Q-166 | status | superseded by Q-314 |
| Q-167 | status | superseded by Q-314 |
| Q-168 | status | superseded by Q-314 |
| Q-171 | status | superseded by M5.29 |
| Q-172 | status | superseded by M5.9 |
| Q-175 | status | superseded by Q-314 |
| Q-176 | status | superseded by Q-314 |
| Q-177 | status | superseded by Q-314 |
| Q-179 | status | in force in part; superseded in part by Q-483 |
| Q-180 | status | in force in part; superseded in part by M5.3, Q-314 |
| Q-181 | status | superseded by Q-314 |
| Q-183 | status | in force in part; superseded in part by Q-336 |
| Q-188 | status | in force in part; superseded in part by Q-266, Q-316 |
| Q-190 | status | in force in part; superseded in part by Q-263, M21.14, M21.22 |
| Q-191 | status | in force in part; superseded in part by M5.4, M3.196, M21.14 |
| Q-192 | status | in force in part; superseded in part by Q-552 |
| Q-198 | status | in force in part; superseded in part by Q-405 |
| Q-200 | status | in force in part; superseded in part by Q-314 |
| Q-201 | status | in force in part; superseded in part by M18.13 |
| Q-202 | status | in force in part; superseded in part by M5.3 |
| Q-203 | status | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) |
| Q-205 | amendment | amended by Q-238 |
| Q-205 | status | in force in part; superseded in part by Q-238 |
| Q-206 | status | superseded by Q-314 |
| Q-208 | status | superseded by Q-314 |
| Q-209 | status | superseded by Q-314 |
| Q-210 | status | superseded by Q-314 |
| Q-211 | status | superseded by Q-314 |
| Q-212 | status | superseded by Q-314 |
| Q-213 | amendment | amended by Q-455 |
| Q-213 | status | in force in part; superseded in part by Q-455, Q-314 |
| Q-214 | status | superseded by M5.29 |
| Q-215 | status | superseded by Q-314 |
| Q-216 | status | superseded by M5.29 |
| Q-218 | status | superseded by Q-314 |
| Q-220 | status | in force in part; superseded in part by Q-405 |
| Q-223 | amendment | amended by [0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md) |
| Q-223 | status | in force in part; superseded in part by [0060](../decisions/0060-the-administrators-keys.md), [0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md), Q-314 |
| Q-224 | status | in force in part; superseded in part by Q-350, [0057](../decisions/0057-the-administrators-trust-model.md), M3.5 |
| Q-225 | amendment | amended by [0154](../decisions/0154-one-taxonomy-of-findings.md) |
| Q-229 | status | in force in part; superseded in part by Q-240 |
| Q-232 | status | in force in part; superseded in part by Q-314 |
| Q-236 | amendment | amended by [0082](../decisions/0082-no-compatibility-before-1-0.md) |
| Q-238 | status | in force in part; superseded in part by [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md) |
| Q-239 | status | in force in part; superseded in part by [0059](../decisions/0059-the-test-strategy.md) |
| Q-243 | status | in force in part; superseded in part by M21.22 |
| Q-244 | status | in force in part; superseded in part by Q-277, [0207](../decisions/0207-the-time-service.md) |
| Q-247 | status | in force in part; superseded in part by M5.3 |
| Q-248 | status | superseded by M5.3 |
| Q-249 | status | in force in part; superseded in part by [0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md) |
| Q-252 | status | superseded by Q-314 |
| Q-253 | status | superseded by Q-314 |
| Q-254 | status | in force in part; superseded in part by Q-337 |
| Q-257 | status | superseded by M5.9 |
| Q-258 | status | superseded by M5.9 |
| Q-261 | status | in force in part; superseded in part by Q-314 |
| Q-264 | status | in force in part; superseded in part by M5.29 |
| Q-271 | status | in force in part; superseded in part by Q-491 |
| Q-277 | status | in force in part; superseded in part by Q-372 |
| Q-295 | status | in force in part; superseded in part by Q-366 |
| Q-297 | status | superseded by Q-360 |
| Q-298 | status | superseded by Q-454 |
| Q-301 | status | in force in part; superseded in part by Q-301, as amended 2026-12-20 |
| Q-303 | amendment | amended by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) |
| Q-303 | status | in force in part; superseded in part by [0311](../decisions/0311-no-plugins-and-no-webassembly.md), Q-375 |
| Q-307 | amendment | amended by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) |
| Q-307 | status | in force in part; superseded in part by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) |
| Q-309 | status | superseded by [0069](../decisions/0069-a-debian-package-for-debian-13.md) |
| Q-310 | status | superseded by M24.69 |
| Q-311 | status | superseded by Q-375, M24.69 |
| Q-313 | amendment | amended by Q-326 |
| Q-319 | status | in force in part; superseded in part by Q-351, Q-359, Q-472 |
| Q-320 | amendment | amended by Q-586 |
| Q-321 | amendment | amended by Q-326 |
| Q-323 | status | in force in part; superseded in part by Q-405 |
| Q-324 | status | in force in part; superseded in part by Q-405, Q-370 |
| Q-330 | status | in force in part; superseded in part by Q-452 |
| Q-331 | status | in force in part; superseded in part by Q-452 |
| Q-335 | amendment | amended by Q-567 |
| Q-336 | amendment | amended by Q-479 |
| Q-337 | status | in force in part; superseded in part by Q-452, Q-466, Q-509, Q-585 |
| Q-338 | amendment | amended by [0154](../decisions/0154-one-taxonomy-of-findings.md) |
| Q-347 | status | in force in part; superseded in part by Q-362 |
| Q-348 | status | in force in part; superseded in part by Q-487 |
| Q-352 | amendment | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended by Q-480 |
| Q-353 | amendment | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended by Q-384 |
| Q-353 | status | in force in part; superseded in part by Q-384 |
| Q-356 | status | in force in part; superseded in part by Q-491 |
| Q-357 | status | in force in part; superseded in part by Q-487 |
| Q-358 | amendment | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended by Q-480 |
| Q-358 | status | in force in part; superseded in part by Q-480 |
| Q-362 | status | in force in part; superseded in part by Q-606 |
| Q-363 | status | in force in part; superseded in part by Q-346 |
| Q-370 | status | in force in part; superseded in part by Q-370, as amended 2026-12-20 |
| Q-375 | amendment | amended by [0082](../decisions/0082-no-compatibility-before-1-0.md) |
| Q-384 | amendment | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended by [0082](../decisions/0082-no-compatibility-before-1-0.md) |
| Q-391 | amendment | amended by Q-613 |
| Q-392 | status | in force in part; superseded in part by Q-483 |
| Q-396 | status | in force in part; superseded in part by Q-401, [0311](../decisions/0311-no-plugins-and-no-webassembly.md) |
| Q-401 | status | in force in part; superseded in part by [0371](../decisions/0371-the-image-store.md) |
| Q-405 | status | in force in part; superseded in part by Q-370 |
| Q-412 | amendment | amended by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) |
| Q-412 | status | in force in part; superseded in part by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) |
| Q-421 | status | in force in part; superseded in part by M14.55 |
| Q-423 | status | in force in part; superseded in part by Q-423, as amended 2026-12-20 |
| Q-424 | status | in force in part; superseded in part by Q-484, Q-370 |
| Q-428 | status | superseded by Q-370 |
| Q-431 | status | superseded by Q-585, [0080](../decisions/0080-physical-access-and-the-pin.md), amended 2026-12-30 |
| Q-432 | status | in force in part; superseded in part by [0080](../decisions/0080-physical-access-and-the-pin.md), amended 2026-12-30 |
| Q-434 | status | superseded by Q-434, as amended 2026-12-20 |
| Q-435 | amendment | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended 2026-12-26 |
| Q-435 | status | superseded by Q-435, as amended 2026-12-20 |
| Q-441 | status | in force in part; superseded in part by [0127](../decisions/0127-volumes-replicated-by-atomos.md) |
| Q-449 | amendment | amended by Q-487, Q-493 |
| Q-454 | status | in force in part; superseded in part by Q-468, M5.10 |
| Q-457 | status | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) |
| Q-466 | status | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) |
| Q-471 | status | in force in part; superseded in part by Q-511, Q-512 |
| Q-472 | status | in force in part; superseded in part by Q-511, Q-512, [0056](../decisions/0056-the-build-sandbox-a-central-facility.md) |
| Q-474 | status | in force in part; superseded in part by Q-514, Q-511 |
| Q-475 | status | in force in part; superseded in part by Q-512, M6.15 |
| Q-479 | amendment | amended by [0154](../decisions/0154-one-taxonomy-of-findings.md) |
| Q-480 | amendment | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended 2026-12-23 |
| Q-481 | amendment | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended 2026-12-20 |
| Q-483 | amendment | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md) |
| Q-485 | amendment | amended by [0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md) |
| Q-485 | status | in force in part; superseded in part by Q-511, Q-621 |
| Q-486 | status | in force in part; superseded in part by Q-511, Q-512 |
| Q-487 | amendment | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md) |
| Q-488 | amendment | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md); amended 2026-12-20 |
| Q-490 | amendment | amended by [0300](../decisions/0300-the-exit-from-debian.md) |
| Q-502 | amendment | amended by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) |
| Q-502 | status | in force in part; superseded in part by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) |
| Q-504 | status | in force in part; superseded in part by [0311](../decisions/0311-no-plugins-and-no-webassembly.md) |
| Q-511 | status | in force in part; superseded in part by Q-622 |
| Q-513 | amendment | amended by Q-622 |
| Q-515 | status | in force in part; superseded in part by Q-482 |
| Q-520 | status | in force in part; superseded in part by [0125](../decisions/0125-atomos-syscall.md) |
| Q-521 | status | in force in part; superseded in part by M3.356 |
| Q-519 | status | in force in part; superseded in part by Q-598 |
| Q-527 | amendment | amended by Q-622 |
| Q-568 | status | in force in part; superseded in part by Q-633 |
| Q-571 | status | in force in part; superseded in part by Q-635 |
| Q-584 | status | superseded by M3.66 |
| Q-585 | status | in force in part; superseded in part by [0080](../decisions/0080-physical-access-and-the-pin.md), amended 2026-12-30 |
| Q-587 | amendment | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md) |
| Q-600 | amendment | amended by [0301](../decisions/0301-x86-64-v3-the-processor-baseline.md) |
| Q-600 | status | in force in part; superseded in part by [0301](../decisions/0301-x86-64-v3-the-processor-baseline.md) |
| Q-601 | amendment | amended by Q-627, Q-628 |
| Q-602 | amendment | amended by Q-629, Q-637 |
| Q-612 | amendment | amended by Q-625, Q-626 |
| Q-622 | amendment | amended by [0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md) |
| Q-635 | status | in force in part; superseded in part by [0300](../decisions/0300-the-exit-from-debian.md) |
| Q-639 | amendment | amended by Q-645 |
| Q-639 | status | in force in part; superseded in part by Q-645 |
| Q-641 | status | superseded by M22.12 |
| Q-551 | status | superseded by M22.12 |
