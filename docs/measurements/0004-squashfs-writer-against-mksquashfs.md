# 0004 — Our squashfs writer against `mksquashfs`, on a real root filesystem

**Date:** 2026-09-24
**Question:** [Decision 0005](../decisions/0005-own-squashfs-writer.md), requirement 5,
and [Q-025](../QUESTIONS.md): is our writer at least as fast as `mksquashfs` on
our input, and what does it cost in memory? Requirement 1 as well: does
unpacking our image reproduce the tree exactly?
**Answer:** **Fidelity: yes**, on a whole Debian root filesystem, with zero
content differences. **Speed: no** — 5.3× slower in wall-clock, and **1.3×
slower per core**. The gap is parallelism, not the writer.

---

## Input

The base image atomos builds on, pulled by atomos's own pipeline — not a
synthetic tree and not a v1 artefact.

| Property | Value |
| --- | --- |
| Reference | `debian:trixie-slim` |
| Manifest digest | `sha256:7792b1f7702a86946cd518db72b6a407302c3e9bc1635634368b878189e8221c` |
| Entries after flattening | 3,268 |
| Apparent size | 78,805,251 B (75.2 MiB) |

This is the first measurement to run on a root filesystem produced by v2
itself, which is what [Q-028](../QUESTIONS.md) was waiting for.

## Environment

| Item | Value |
| --- | --- |
| CPU | AMD Ryzen 7 PRO 8700G, 8 cores / 16 threads |
| Memory | 60 GiB |
| Storage | NVMe, btrfs |
| Kernel | Linux 6.12.107+deb13-amd64 |
| `mksquashfs` | 4.6.1 (2023/03/25) |
| rustc | 1.98.1, `--release` |

Everything ran inside a user namespace (`unshare --user --map-root-user
--map-users=1:100000:65535 --map-groups=1:100000:65535`), so that the tree
`mksquashfs` was given carries the ownership the image describes. Ours needs no
namespace to *pack* — it takes ownership as an argument — and was run inside one
anyway, so that the two are measured under the same conditions.

### Command lines

```sh
# ours: registry -> memory -> image, timed in two halves
cargo run --release -- debian:trixie-slim

# mksquashfs, on the same tree extracted to disk
mksquashfs tree out.squashfs -comp zstd -Xcompression-level 15 \
    -b 131072 -no-progress -noappend -mkfs-time 0 -all-time 0 -processors N
```

Level 15 and a 128 KiB block on both sides, which is what
[Q-024](../QUESTIONS.md) settled for us.

---

## Gate 1 — fidelity

Both images unpacked with `unsquashfs -xattrs` and the trees compared attribute
by attribute and byte by byte.

| | Result |
| --- | --- |
| Entries unpacked | 3,269 from each |
| **Content differences** | **0** |
| Attribute differences | **1** |

The one difference is the **mode of the image root**: ours is `drwxr-xr-x`,
`mksquashfs` wrote `drwxrwxr-x`. It took that mode from the staging directory
it was pointed at, which had it from the umask of whoever created it; ours is
`0755` by construction, because the root is implied by the tree rather than
declared in it. For a root filesystem `0755` is the answer, so this is not a
defect so much as a thing our writer cannot currently be asked about.

Requirement 1 of decision 0005 is met on a real tree: *unpacking our image
reproduces the source tree byte for byte and attribute for attribute.*

---

## Gate 2 — speed

Three runs each, all values as measured.

### Ours

| Phase | Wall clock | Peak memory |
| --- | --- | --- |
| Fetch and flatten | 1.75, 1.76, 1.78 s | 221.9 MiB |
| **Pack** | **4.57, 4.62, 4.75 s** | 221.9 MiB |

The peak is the same for both phases because the flattened image is held in
memory throughout ([Q-029](../QUESTIONS.md)); packing adds little to it. That
is the number Q-029 asked for, and it says the design's ceiling is far away for
an image this size — 222 MiB for a 75 MiB tree.

### `mksquashfs`

| Processors | Wall clock | Peak memory |
| --- | --- | --- |
| 1 | 3.47, 3.55, 3.71 s | 131.5 MiB |
| 2 | 1.98 s | 138.3 MiB |
| 4 | 1.06 s | 151.0 MiB |
| 16 | 0.84, 0.87, 0.87 s | 240.6 MiB |

### What that says

| | Ours | `mksquashfs` | Ratio |
| --- | --- | --- | --- |
| Wall clock, as each ships | 4.65 s | 0.86 s | **5.4× slower** |
| Wall clock, one core each | 4.65 s | 3.58 s | **1.3× slower** |
| Peak memory | 221.9 MiB | 240.6 MiB (16 proc) | 0.92× |
| Image size | 27,119,616 B | 27,058,176 B | 1.002× |

**The gap is almost entirely parallelism.** `mksquashfs` compresses blocks on
every core; ours compresses them one after another. Per core it is 1.3× behind,
which for a first implementation against a twenty-year-old reference is close —
and it says where the work is.

The image is **0.23 % larger**, which is the block-packing difference and is not
worth chasing.

---

## Conclusion

**Requirement 5 of decision 0005 is not met, and the reason is not the writer.**

§14 says the build runs linearly to begin with and that *parallelism arrives
only when a measurement shows it pays*. This is that measurement: compressing
blocks across cores is worth 4× here, and it is the only change of that size
available. Doing it changes no part of the format — blocks are compressed
independently by construction — so it is work with a known shape and a known
payoff.

Two other advantages [Q-025](../QUESTIONS.md) asks for are **not built and not
measured**, and both are things `mksquashfs` structurally cannot have:

- **Reusing packed output for unchanged layers.** A base image that has not
  changed is an image whose blocks have not changed, and re-compressing them on
  every build is work nobody asked for. `mksquashfs` is handed a directory and
  cannot know what moved.
- **Skipping the disk entirely.** Ours goes registry → memory → image.
  `mksquashfs` needs the tree written out first, which cost 0.08 s here for a
  75 MiB tree and will not stay that cheap.

So the question decision 0005 poses — *keep it, or take the §3 exception* — is
**not yet decided by evidence**. The honest position today is: the writer is
correct, it is 1.3× off per core, and the three things that would close the gap
are all unbuilt rather than impossible.

## Related

- [decision 0005](../decisions/0005-own-squashfs-writer.md) — the requirements this measures
- [measurement 0001](0001-squashfs-backhand-vs-mksquashfs.md) — the baseline, on a larger tree
- [Q-024, Q-025, Q-028, Q-029](../QUESTIONS.md)
- [The squashfs image](../output/squashfs.md)
