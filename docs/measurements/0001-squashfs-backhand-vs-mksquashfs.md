# 0001 — squashfs: backhand versus mksquashfs

**Date:** 2026-09-20
**Question:** Master prompt task 4.1 — can the pure-Rust `backhand` library
replace the external `mksquashfs` tool for producing the root filesystem image?
**Answer:** No. It fails both gates, and one of the failures is silent data
corruption. See [decision 0004](../decisions/0004-squashfs-writer.md).

---

## Input

A real Debian root filesystem produced by our own build path, not a synthetic
tree: the v1 pipeline run against `examples/full.atomos.yaml` (Debian stable via
OCI, then `kernel-install`, `apt-install` with firmware, microcode, systemd,
NetworkManager and apache2, then timezone, keyboard, locale, hostname and
users). The layer cache was placed on btrfs so the final layer is a real
directory rather than a tarball — **the tarball form is lossy**, see the caveats
below.

| Property | Value |
| --- | --- |
| Entries | 23,328 |
| Regular files | 19,037 |
| Directories | 2,688 |
| Symlinks | 1,603 |
| Apparent size | 597,571,200 B (569.9 MiB) |
| Hard-link groups | 2 (`perl`/`perl5.40.1`, `perlbug`/`perlthanks`) |
| setuid/setgid | 1 (`dbus-daemon-launch-helper`, `04754`) |
| Extended attributes | 2, both POSIX ACLs on `/var/log/journal` |
| Device nodes | 0 |
| Sparse files | 0 |

The real tree contains no device nodes, no capabilities and no sparse files, so
three of the disqualifying criteria could not be exercised by it. They were
tested against a purpose-built fixture instead (below) rather than left
unmeasured.

## Environment

| Item | Value |
| --- | --- |
| CPU | AMD Ryzen 7 PRO 8700G, 8 cores / 16 threads |
| Memory | 60 GiB |
| Storage | Samsung 980 PRO NVMe, btrfs |
| Kernel | Linux 6.12.107+deb13-amd64 |
| `mksquashfs` | 4.6.1 (2023/03/25) |
| `backhand` | 0.25.3 |
| rustc | 1.98.1 |

Everything ran inside a user namespace (`unshare --user --mount
--map-root-user --map-users=1:100000:65535 --map-groups=1:100000:65535`), the
same shape the build sandbox uses. Outside it, neither the packing nor the
unpacking can read or restore ownership, and the comparison would have measured
the namespace rather than the tools.

### Command lines

```sh
mksquashfs <src> <out> -comp zstd -b 262144 -no-progress -noappend \
    -mkfs-time 0 -all-time 0 -Xcompression-level 15
mksquashfs <src> <out> -comp gzip -b 262144 -no-progress -noappend \
    -mkfs-time 0 -all-time 0
```

`backhand` has no create-from-directory binary, so a minimal driver was written
against `FilesystemWriter`: sorted walk, `push_dir_all` / `push_file_from_path`
/ `push_symlink` / `push_fifo`, `set_block_size(262144)`, `set_time(0)`, block
size and compression level matched to the `mksquashfs` invocation.

---

## Gate 1 — fidelity

Verified by unpacking each image with `unsquashfs` and comparing against the
source tree attribute by attribute — type, mode, uid, gid, symlink target,
size, content hash, device numbers, extended attributes and hard-link identity —
rather than by comparing checksums of the archives, which would only show that
they differ.

### On the real root filesystem

| Property | mksquashfs | backhand |
| --- | --- | --- |
| Entries present | 23,328 / 23,328 | 23,328 / 23,328 |
| Type, mode, uid, gid, symlink target | identical | identical |
| **File content** | identical | **2 files wrong** |
| Hard links | **2 groups preserved** | **0 of 2 preserved** |
| POSIX ACL xattrs | lost (format limit, see below) | lost |

### The content corruption

Two files came out of `backhand` carrying a different file's contents, with no
error and no warning:

| Path | Source | What the image contained |
| --- | --- | --- |
| `/usr/lib/firmware/intel-ucode/06-8f-07` | 593,920 B | the contents of `06-8f-08` (1,219,584 B) |
| `/usr/lib/x86_64-linux-gnu/perl-base/auto/re/re.so` | 671,528 B | the contents of `perl/5.40.1/auto/re/re.so` |

Reproduced on a four-file input:

```
source                                        backhand produced
00f285ec…  ./re-a/re.so                       00f285ec…  ./re-a/re.so
1e887188…  ./re-b/re.so                       00f285ec…  ./re-b/re.so   <- wrong
91764f0c…  ./ucode/06-8f-07                   91764f0c…  ./ucode/06-8f-07
e42181d2…  ./ucode/06-8f-08                   91764f0c…  ./ucode/06-8f-08  <- wrong
```

`mksquashfs` produced all four correctly.

**Condition:** each affected pair shares an identical first 256 KiB block — one
squashfs block — while differing afterwards. The microcode pair does not even
share a size (593,920 versus 1,219,584 bytes), and was aliased anyway. The
duplicate detection therefore appears to match on the first data block and then
alias the whole file.

It is not the `parallel` feature: a build with `--no-default-features --features
zstd` reproduces it identically, so it is not a race in the rayon path.

A Debian root filesystem produces exactly this shape of input routinely —
microcode blobs sharing a header, two builds of the same shared object. The
failure is silent, deterministic, and lands on firmware and shared libraries:
the class of fault that is close to undiagnosable in the field.

### The fixture

The real tree exercises none of capabilities, device nodes or sparse files, so a
fixture was built for them. Device nodes could not be created at all — `mknod`
is refused inside a user namespace, which is also true of the atomos build
sandbox, so that criterion is moot for this project rather than untested.

| Property | mksquashfs | backhand |
| --- | --- | --- |
| `security.capability` | **preserved** | **lost** |
| `user.*` xattr | **preserved** | **lost** |
| Hard-link pair | **preserved** | **lost** |
| setuid `04755`, setgid `02755` | preserved | preserved |
| Sparse file (64 MiB apparent) | 4 KiB image | 8 KiB image |
| FIFO | preserved | preserved |
| Ownership (uid 1, gid 2) | preserved | preserved |
| **Gate** | **PASS** | **FAIL** |

The xattr loss is structural, not a bug: `backhand`'s `NodeHeader` carries only
`permissions`, `uid`, `gid` and `mtime`. There is no way to attach an extended
attribute through the writer API, and no `push_hardlink` either. Its xattr code
exists only on the reading side.

### What neither tool can do

Both lose the POSIX ACLs on `/var/log/journal`. This is a squashfs format limit,
not a tool difference — the format carries the `user.*`, `trusted.*` and
`security.*` namespaces, and `system.posix_acl_*` is not among them.
`mksquashfs` says so out loud:

```
Unrecognised xattr prefix system.posix_acl_default
Unrecognised xattr prefix system.posix_acl_access
```

systemd recreates the journal ACL at runtime through `systemd-tmpfiles`, so this
is believed harmless — but it is a property of the image format that should be
known rather than discovered.

---

## Gate 2 — determinism

Every variant was run twice. Each produced a byte-identical image:

| Variant | SHA-256 (first 16 hex) | Runs identical |
| --- | --- | --- |
| mksquashfs zstd-15 | `dfbb75915b16a3cb` | yes |
| mksquashfs gzip-9 | `c560cb54922a601b` | yes |
| backhand zstd-15 | `682d283009f5992d` | yes |
| backhand gzip-9 | `89e185bc9fa4c937` | yes |

`mksquashfs` needs `-mkfs-time 0 -all-time 0` for this; without them the build
timestamp and file mtimes enter the image. `backhand` needs `set_time(0)` plus a
sorted walk — the driver sorts every directory level, because otherwise the
readdir order of the underlying filesystem leaks into the image.

**Caveat:** this is two runs on **one** machine. Cross-machine determinism was
not established, and should be before the cache is trusted across hosts.

---

## The remaining criteria

Compression ratio, wall clock, peak memory, and whether the tool needs root.

| Variant | Image size | vs. source | Wall clock | Peak RSS |
| --- | --- | --- | --- | --- |
| mksquashfs zstd-15 | 280,690,688 B (267.69 MiB) | 46.97 % | 7.20 s / 6.89 s | 1.07 GiB |
| backhand zstd-15 | 283,713,536 B (270.57 MiB) | 47.48 % | 30.20 s / 28.96 s | **19.5 MiB** |
| mksquashfs gzip-9 | 298,549,248 B (284.72 MiB) | 49.96 % | 5.54 s / 5.51 s | 979 MiB |
| backhand gzip-9 | 302,227,456 B (288.23 MiB) | 50.58 % | 14.56 s / 14.62 s | **15.0 MiB** |

- **Size:** `backhand` is 1.08 % larger at zstd-15 and 1.23 % larger at gzip-9.
- **Speed:** `backhand` is 4.2× slower at zstd-15 and 2.6× slower at gzip-9.
- **Memory:** `backhand` uses two orders of magnitude less — 19.5 MiB against
  1.07 GiB. This is its one clear win, and on a build host it buys little;
  it would matter if the image were ever written on the appliance itself.
- **Root:** neither needs it. Both run unprivileged inside the user namespace.

### The no-C constraint

`backhand`'s zstd support is `zstd` → `zstd-safe` → **`zstd-sys v2.1.0+zstd.1.5.7`**,
which compiles the C library. `deny.toml` bans `zstd-sys` by name, so the
configuration measured above as "backhand zstd-15" could not be used under §3
anyway.

Without it, `backhand` compiles with **zero `-sys` crates** — but then the best
compressor available is gzip, which costs **7.67 %** on the image against
`mksquashfs` at zstd-15. In a design where the whole root filesystem sits inside
the `.efi`, that is the most expensive resource in the project.

There is no way out through a pure-Rust zstd encoder today. `ruzstd` (66 M
downloads) decompresses only. Every pure-Rust encoder on crates.io is at
0.0.x/0.1.x with between 1.2 k and 38 k downloads, against 393 M for the C
binding — none of them clears §4's bar of maintained, widely used and proven,
and this one would sit in the trust path of every image we ship.

`mksquashfs` is an external tool, in the same category as `unshare` and
`newuidmap`: §3 governs our Rust code, not the programs we invoke.

---

## Reproducing this

1. Build the rootfs: `atomos build examples/full.atomos.yaml --cache-dir <dir on
   btrfs>`; the final layer is the newest subvolume under `<dir>/subvols/`.
2. Enter the namespace with the mapping above.
3. Run the two `mksquashfs` command lines and the driver, twice each.
4. Unpack each image with `unsquashfs -d <dir> -no-progress <image>` inside the
   namespace and compare against the source, attribute by attribute.

The driver and comparator were written for this measurement and are not part of
the repository; the driver is roughly 120 lines against `FilesystemWriter` and
is described above in enough detail to rewrite.

## Caveats

- One machine, so cross-machine determinism is unproven.
- Device nodes could not be tested: the user namespace refuses `mknod`. This
  also means the build sandbox cannot produce them, so the criterion does not
  apply to atomos as currently designed.
- The v1 **tarball** cache format drops xattrs and flattens hard links. The
  measurement deliberately used the btrfs layer form instead. This is worth
  knowing independently: a cache round-trip through the tar backend is not
  attribute-preserving.
