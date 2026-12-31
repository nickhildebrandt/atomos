# 0375 -- a source verified without a second copy

**Date:** 2026-12-25
**Question:** How far does the resident memory of the engine rise while it
checks a detached OpenPGP signature over a release of 1 GiB -- the file as
fetched, and a file signed decompressed (kernel.org's form, up to the
4 GiB `atomos_engine::release` takes) -- before and after roadmap M4.158
fed the signed bytes to the digest in their parts?
**Answer:** **Before, the check held a second copy: 1 GiB more for the
file, 2 GiB more for a file signed decompressed** (the decompressed bytes
read whole, then copied with the signature's trailer into one buffer).
**After, it holds none: 376 KiB more for the file, 256 KiB for one
signed decompressed from gzip and 1.6 MiB from xz** (its decoder's window
at preset 1), the same at 64 MiB as at 1 GiB. The test that holds the
shape (64 MiB) bounds the rise to an eighth of the release, 8 MiB: the
rise is a 23rd of that bound for the file, a 33rd for gzip and a fifth for
xz, where the check as it was passed it about eight and seventeen times
over.

---

## Input and hardware

- **Hardware:** Azure build VM `atomos-build13`: AMD EPYC 9V45, 64 vCPUs,
  251 GiB of memory, Linux 6.12.122+deb13-cloud-amd64, OpenSSL 3.5.10,
  shared with other lanes' work.
- **Toolchain:** rustc 1.101.0, the workspace's test profile (unoptimised;
  the digests are OpenSSL's, compiled C, either way).
- **Input:** made by the test itself, nothing committed: `LARGE` bytes of
  `x`; an Ed25519 key made at the run, as a lone version-4 key packet the
  recipe pins by its SHA-256; its binary detached signature over SHA-512
  of those bytes, made as RFC 9580 5.2.4 says a signer makes one. Signed
  over the file, the file is the bytes; signed decompressed, the file is
  their gzip (`flate2`, `Compression::fast()`, one member) or their xz
  (`liblzma`, preset 1, a dictionary of 1 MiB, one stream).
- **Before:** the worktree of lane openpgpstream on develop's cdf07dda3a,
  its `openpgp` and `release` modules as they were (the file read whole by
  `release::decompressed`, `Signature::made_with` copying the data and the
  trailer into one buffer), with the test added in its first form: the
  file and gzip alone, its signature's digest made by the one-shot
  `Sha2::Sha512.of` over the bytes and the trailer in the parent, which is
  not the process measured. The xz form was added to the test after the
  change, so it has no measurement before; the check as it was read every
  decompressed form whole by the same `read_to_end`, so its rise would be
  gzip's. **After:** the same tree with M4.158's change
  (`openpgp::DetachedVerifier`, `release::decompress_into`,
  `digest::Digesting`), the signature made by the tests' own
  `common::signer`, which feeds the digest in parts.

## What is measured

The test `a_large_release_is_verified_holding_no_second_copy_of_it` of
`crates/atomos-engine/tests/release.rs` starts itself as a child for each
form (`--exact`, `--test-threads=1`, the directory of its inputs in
`ATOMOS_ENGINE_RELEASE_MEASURED`), so that no other test shares the
process. The child makes the file, builds the recipe's source and reads
its own `VmRSS` from `/proc/self/status`; then it runs
`atomos_engine::release::verify` over the file, reads `VmHWM`, the peak
of its resident memory, and writes the peak less the resident memory
before the check. A rise above zero is memory the check itself made
resident: the file in memory before the check is in `VmRSS` already.

## Command lines

Each run is one command on the VM through the lane's tool:

```
VM_HOST=atomos-build13 vm-run.sh ~/tcc/atomos-openpgpstream -- \
    cargo test --locked -p atomos-engine --test release -- \
    a_large_release_is_verified_holding_no_second_copy_of_it --nocapture
```

At 1 GiB the test's constant `LARGE` was `1 << 30` for the run and set
back to `64 << 20`, which the test holds in every gate.

## Raw numbers

The rise of the resident memory over the check, in bytes, one run each:

| Release | Published as, signed over | Before | After |
| --- | --- | --- | --- |
| 1 GiB (1,073,741,824 bytes) | the file | 1,072,496,640 | 385,024 |
| 1 GiB | gzip, the file decompressed | 2,154,397,696 | 262,144 |
| 1 GiB | xz, the file decompressed | not measured | 1,703,936 |
| 64 MiB (67,108,864 bytes) | the file | 66,318,336 | 368,640 |
| 64 MiB | gzip, the file decompressed | 141,709,312 | 253,952 |
| 64 MiB | xz, the file decompressed | not measured | 1,798,144 |

Before, the file's rise is one copy of it (the buffer of data and
trailer); the decompressed form's is the decompressed bytes, whose buffer
`read_to_end` doubled to the power of two above them while it grew, and
the copy beside them. After, the rise is the same at both sizes: the
decoders' and digests' state and `io::copy`'s buffer -- and for xz the
decoder's dictionary, 1 MiB at preset 1 -- not the release. Two earlier
runs of the change, before the xz form was added, gave 409,600 and
270,336 bytes at 1 GiB and 397,312 and 270,336 at 64 MiB for the file and
gzip (logs kept beside the lane's progress file).

## Conclusion

The check holds nothing of what it verifies: a release in memory is held
once, by its caller, and one signed decompressed is never held whole --
no more of it than the decoder's window, which for xz is its dictionary,
up to 64 MiB for `xz -9`, a floor of the format that neither form of the
check changes. The bound the test keeps, an eighth of the release, fails
the check as it was about eight times over for the file and seventeen for
gzip, and holds the check as it is 23 times under for the file, 33 for
gzip and 4.7 for xz at preset 1.

## Laid again, 2026-12-31

The change was laid on cut 5's end by train foldtrainb48, where two
things had moved beneath it. The tests compress with atomos's one encoder
(`atomos-archive-encoder`, gzip level 1 and xz preset 1, as the formats
above) in place of `flate2` and `liblzma`. And the release's check reads
a forge archive's members in the same pass that feeds the signature,
where its source names a commit or a date (`release::decompressed_through`):
the members' headers pass through the tar reader and their data is
skipped, so the pass holds no more than before but a header's records.
The figures above are the change's of 2026-12-25 and were not measured
again at 1 GiB; the test that holds the shape at 64 MiB runs on the laid
tree in every gate, its bound of an eighth unchanged.

