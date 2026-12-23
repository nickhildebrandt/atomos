# 0004 — squashfs is written by mksquashfs, behind a trait

**Date:** 2026-09-20 · **Status:** superseded by
[0005](0005-own-squashfs-writer.md) · **Paragraphs:** §3, §4, §13; master
prompt sections 4.1 and 17; D-10 · **Evidence:** [measurement
0001](../measurements/0001-squashfs-backhand-vs-mksquashfs.md) ·
**Superseded by:** [0005](0005-own-squashfs-writer.md)

> **Superseded.** The choice here was between the maintained library and the
> external tool. [Decision 0005](0005-own-squashfs-writer.md) takes the third
> option §4 allows and writes the format ourselves. Everything below about why
> `backhand` is unusable still holds and is why that third option was taken.

## Context

Task 4.1 asked whether the pure-Rust `backhand` library could replace the
external `mksquashfs` tool. A pure-Rust writer would be the better answer on
principle: one fewer host dependency, no process boundary, and the compression
work inside a type system we control.

Fidelity was set as a disqualifying gate rather than a scoring criterion, and
determinism as the second gate. That ordering decided the question.

## Decision

**`mksquashfs` writes the image**, invoked as an external tool and encapsulated
behind a trait so that replacing it later is one line, exactly as D-10
anticipated.

`backhand` 0.25.3 is rejected. It fails on three independent grounds, any one of
which would be sufficient:

1. **It silently writes wrong file contents.** Two files in a real Debian root
   filesystem came out carrying a different file's data, with no error. The
   condition is an identical leading 256 KiB block; the duplicate detection
   appears to alias the whole file on that basis, even when the two files differ
   in total size. Reproduced on a four-file input, and not caused by the
   `parallel` feature. The affected files were a microcode blob and a shared
   object — the corruption is invisible until something misbehaves at runtime.
2. **It cannot write extended attributes or hard links.** `NodeHeader` carries
   only permissions, uid, gid and mtime; there is no `push_hardlink`. So
   `security.capability` is lost, and every hard link becomes a full copy. The
   xattr code in the crate exists only on the reading side.
3. **Its zstd support is C.** `zstd` → `zstd-safe` → `zstd-sys`, which
   `deny.toml` bans by name under §3. Without it the best available compressor
   is gzip, which costs 7.67 % on image size — and in a design where the whole
   root filesystem lives inside the `.efi`, size is the expensive resource.

Point 3 alone would have forced the choice even if the library were otherwise
perfect, because no pure-Rust zstd *encoder* clears §4's bar: `ruzstd`
decompresses only, and every pure-Rust encoder on crates.io sits at 0.0.x/0.1.x
with a few thousand downloads against 393 million for the C binding. A
compressor in the trust path of every shipped image is the last place to take
that risk.

### Why an external C tool is consistent with §3

§3 governs the Rust code we write, not the programs we invoke. `mksquashfs` is
in the same category as `unshare`, `newuidmap` and `newgidmap` — already the
deliberate choice for the build sandbox under D-20. It is a separate process
with a defined interface, not a library linked into our binary, so it does not
enter the dependency graph that `cargo-deny` guards.

### The invocation

```sh
mksquashfs <src> <out> -comp zstd -b 262144 -no-progress -noappend \
    -mkfs-time 0 -all-time 0 -Xcompression-level 15
```

`-mkfs-time 0 -all-time 0` are what make the output deterministic; without them
the build timestamp and file mtimes enter the image and the cache key stops
meaning anything (§13). They are part of the contract, not tuning.

`mksquashfs` becomes a host dependency, checked before the build starts so that
a missing tool is a clear message rather than a failure halfway through.

## Alternatives

| Alternative | Why not |
| --- | --- |
| `backhand` with zstd | Pulls `zstd-sys`; banned by §3 and `deny.toml` |
| `backhand` with gzip | No C, but 7.67 % larger images, and it still corrupts content and loses xattrs and hard links |
| Write our own squashfs writer | §4 permits it, but the bar is "at least as good as the reference". The reference is a 20-year-old C tool that gets a Debian rootfs exactly right; measurement 0001 is a demonstration of how much there is to get wrong |
| Wait for `backhand` to mature | Possible later, not now. The trait is what keeps that option open |

## Consequences

- `mksquashfs` is a host dependency of the build, and the preflight check must
  say so by name when it is absent.
- The image writer sits behind a trait. Reopening this decision means
  implementing that trait, not restructuring the pipeline.
- **Revisit when** all three hold: the content-aliasing bug is fixed, the writer
  API can express xattrs and hard links, and a pure-Rust zstd encoder exists
  that clears §4. Until then this is settled.
- The bug in point 1 is worth reporting upstream. Measurement 0001 contains a
  reproduction small enough to send as-is.
- Two facts found along the way and recorded there rather than lost: squashfs
  cannot carry POSIX ACLs in any implementation, and the v1 tar cache backend is
  not attribute-preserving.
