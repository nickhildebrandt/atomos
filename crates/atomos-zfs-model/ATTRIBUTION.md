# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| zfs | git+https://github.com/openzfs/zfs | zfs-2.4.5 | - | CDDL-1.0 |

This crate, the half of atomos's binding of OpenZFS's libraries that
links nothing (decision 0054), reads and writes what the libraries take
and answer as **OpenZFS** 2.4.5 (repository
<https://github.com/openzfs/zfs>, the release atomos pins, `src/pin.rs`)
reads and writes it. Above all its reader of a name-value list's packed
form, which has no specification but libnvpair's code: it was written
while reading libnvpair's XDR encoder and decoder, the `nvs_xdr_*`
functions of `module/nvpair/nvpair.c`, and is held to what they write.

What it takes from OpenZFS is behaviour and names, read and rewritten; no
line of it is translated:

| Upstream file | What is followed | atomos file |
| --- | --- | --- |
| `module/nvpair/nvpair.c` (the `nvs_xdr_*` functions, `nvs_xdr_nvp_op` and `nvs_xdr_nvp_size` among them) | the packed form `NV_ENCODE_XDR` writes: the header, a list's version and flags, each pair's two sizes, its name, type, count and value, the list's end; the nesting libnvpair allows | `src/nvlist/xdr.rs` |
| `include/sys/nvpair.h`, `include/libnvpair.h` | a list's flags, `data_type_t`, `NV_ENCODE_XDR`, `NV_VERSION`, what replacing a name means | `src/nvlist/mod.rs`, `src/nvlist/xdr.rs` |
| `cmd/zpool/zpool_vdev.c` (`construct_spec`, `make_leaf_vdev`), `include/libzfs.h` (`zpool_create()`) | the vdev tree `zpool create` builds | `src/vdev.rs` |
| `lib/libzfs/libzfs_pool.c` (`zpool_state_to_name()`, `zpool_collect_leaves()`), `cmd/zpool/zpool_main.c` (`zfs_force_import_required()`), `include/sys/fs/zfs.h` | a pool's and a vdev's health, its leaves, and when a pool found is another host's | `src/state.rs` |
| `include/libzfs.h` (`zpool_get_history()`), `include/sys/fs/zfs.h` (`ZPOOL_HIST_*`) | a pool's history as typed records | `src/history.rs` |
| `include/sys/fs/zfs.h` (`enum zio_encrypt`), `module/zcommon/zfs_prop.c` (`zfs_prop_init`) | the encryption a dataset is made with | `src/encryption.rs` |

Where the code alone could leave a doubt, `src/nvlist/xdr.rs` was
measured against libnvpair 2.4.5 itself: the four noughts its packing
leaves after a list holding one empty array.

## Licence

This crate is Apache-2.0, as atomos's own crates are. It holds no code of
OpenZFS's, so its licence, the CDDL-1.0, binds none of it; OpenZFS is
named here for what was learned from it.
