# Specification: ZFS through its own libraries

The requirements of atomos's binding of OpenZFS's libzfs, `libzfs_core`
and libnvpair (`atomos-zfs`, its model `atomos-zfs-model`) and of the acts
a pool's units ask of `atomos-pools` through it -- each once, with a stable
identifier that is never reused (decision 0259, proposed: a page per area).
A test names the requirement it verifies in the first line of its doc
comment, as `Verifies: REQ-ZFS-<n>`. The binding is the one place `unsafe`
touches ZFS and the pools hold what a machine keeps, so its integrity level
is critical (decision 0259, section 6); the acts' wording is major.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-ZFS-1 | A name-value list shall cross to and from libnvpair only in its packed XDR form, written byte for byte as `nvlist_pack(3)` writes it, and read back only where it is exactly what libnvpair writes -- header, sizes, padding, kinds, counts, ranges, nesting at most 100 deep, names held once -- noughts after it allowed; anything else is refused, naming where, and never panics. | [0054](../decisions/0054-zfs-the-one-filesystem.md), amended 2026-12-23 (fuzzed from the start); M19.49 | in force | security.integrity | critical | test: property, syntax, boundary, differential |
| REQ-ZFS-2 | A pool shall be created on the layout of its members alone -- each partition on its own where it survives no disk, one mirror of every member where it survives all but one, one RAIDZ of that parity otherwise (`atomos_hardware::redundancy::Layout`) -- given to `zpool_create()` as the vdev tree `zpool create` builds, never forced, with every feature of the pinned release enabled as `zpool create` enables them -- libzfs enables none, and a pool without them refuses lz4 -- and an existing pool's features never changed but by a migration. | [0054](../decisions/0054-zfs-the-one-filesystem.md); M19.49 (one creation path); M19.18 (the layout a pool survives by) | in force | functional.correctness | critical | test: decision-table, partition, differential |
| REQ-ZFS-3 | A pool's state -- its health and its devices', their errors, its scan and the data it lost -- shall be read from the configuration libzfs answers, as one reading every reader takes, and a configuration without what a pool's holds refused; the room its datasets may fill is read beside it, of its root dataset (REQ-ZFS-11). | M19.53 (`PoolState`, the one reading) | in force | functional.correctness | critical | test: partition, decision-table |
| REQ-ZFS-4 | A pool's history shall be read as records of their kind -- a command, an internal event, an ioctl -- from what `zpool_get_history()` answers. | M19.49 | in force | functional.completeness | major | test: partition |
| REQ-ZFS-5 | The binding shall refuse, before any other call, a library or a kernel module of another OpenZFS release than the one pin atomos builds (2.4.5). | Q-371; [0054](../decisions/0054-zfs-the-one-filesystem.md) | in force | security.integrity | critical | test: partition, boundary |
| REQ-ZFS-6 | Every error libzfs and the kernel answer -- and every status of a pool -- shall be named as the pinned release's headers name it, from the generated binding, never from a text. | [0054](../decisions/0054-zfs-the-one-filesystem.md), amended 2026-12-23 | in force | maintainability.analysability | major | test: partition |
| REQ-ZFS-7 | What C is handed shall be checked before it: a name without a NUL, an encryption ZFS numbers, a raw key of 32 bytes, handed from memory. | [0054](../decisions/0054-zfs-the-one-filesystem.md), amended 2026-12-23 (keys from memory) | in force | security.confidentiality | critical | test: partition, boundary |
| REQ-ZFS-8 | A pool's trim shall name every leaf device of its state that ZFS can write to -- online or degraded --, leave the others to the health check, say each disk that takes no discard -- and a pool none of whose disks takes one -- as that, not as a failure, and wait for the end of every trim it began. | Q-296 | in force | functional.correctness | minor | test: decision-table, partition |
| REQ-ZFS-9 | Every unit of a pool -- the creating one among them -- shall ask `atomos-pools` for its act in one argument vector -- create, import, reserve, key, early key, scrub, trim, health, room -- and run no shell, `zpool` or `zfs`; words that ask no act are refused, and what an act says is said at its journal priority. | M19.49 (the owner's of 2026-12-22, evening item 6.1; no shell, no `+`) | in force | security.integrity | critical | test: partition, syntax |
| REQ-ZFS-10 | The import shall take the pool of the GUID the machine created it with alone, at once where it is seen whole, after 10 s where a disk of it is missing, and not at all after 60 s unseen -- saying a namesake of another GUID -- and shall refuse one imported already of another GUID, and one another host holds -- not exported by a host of another host ID, or held by multihost protection -- as `zpool import` without `-f` does. | Q-370; [0054](../decisions/0054-zfs-the-one-filesystem.md); M19.51; M19.52 | in force | reliability | critical | test: state-transition, boundary, scenario |
| REQ-ZFS-11 | The upkeep shall keep each dataset's room -- a tenth of the pool at most its most --, say a pool healthy -- as `zpool status -x` counts one -- or each of its troubles at the error level, and warn of a pool as full as its limit, its room its root dataset's `used` against `used` and `available`. | Q-287; Q-296 | in force | functional.correctness | major | test: boundary, decision-table |

The tests of each, by name:

- REQ-ZFS-1: Tests of `atomos-zfs-model`'s `nvlist`; `a_list_crosses_into_libnvpair_and_back_unchanged`, `libnvpair_refuses_what_is_no_packed_list` (atomos-zfs); fuzz target `read_nvlist`.
- REQ-ZFS-2: The tree: `a_layout_is_the_tree_zpool_create_builds_of_its_command_line` (atomos-zfs-model); the layout: `the_members_are_laid_out_in_one_device_that_survives_what_is_asked` (atomos-pools-model).
- REQ-ZFS-3: Tests of `atomos-zfs-model`'s `state`.
- REQ-ZFS-4: `each_kind_of_record_is_read_with_when_where_and_by_whom` (atomos-zfs-model).
- REQ-ZFS-5: What the pin holds: `only_the_pinned_release_holds_with_or_without_its_suffix` (atomos-zfs-model); `Zfs::open`'s refusal before any other call: the pools' QEMU tests (below).
- REQ-ZFS-6: Tests of `atomos-zfs`'s `error` and `pool`.
- REQ-ZFS-7: `a_name_with_a_nul_is_refused_before_c_sees_it`, `the_one_encryption_made_is_named_and_numbered_as_zfs_has_it` (atomos-zfs).
- REQ-ZFS-8: Tests of `atomos-zfs-model`'s `state` and `atomos-pools-model`'s `acts::upkeep`.
- REQ-ZFS-9: Tests of `atomos-pools-model`'s `acts`; `each_unit_of_a_pool_asks_atomos_pools_for_its_act_and_runs_no_shell`, `the_early_key_opens_the_way_the_vault_does_before_the_local_filesystems` (atomos-modules).
- REQ-ZFS-10: Tests of `atomos-pools-model`'s `acts::import`.
- REQ-ZFS-11: Tests of `atomos-pools-model`'s `acts::upkeep`.

What links ZFS's libraries -- the binding's calls and the program's acts --
is proved on machines with ZFS by the QEMU tests of the pools, now that the
program links the libraries from the project's sysroot (block zfsjoin), in
`crates/atomos-cli/tests/qemu/pools.rs`:
`a_machine_whose_power_is_cut_imports_its_own_pool_at_the_next_start_without_force`
(roadmap M19.51),
`a_pool_another_host_left_imported_is_refused_and_nothing_of_it_mounted`
(M19.52) and
`a_shutdown_while_the_pool_is_created_waits_for_it_and_the_next_start_imports_it`
(M19.58), with their rows of `ci/coverage-machines.tsv`. The program is
`atomos-pools`; what it decides, which links no ZFS, is
`atomos-pools-model`'s, and its tests run on every machine.
