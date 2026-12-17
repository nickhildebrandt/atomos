# 0099 — An empty /sys in the build sandbox

**Date:** 2026-12-17
**Question:** The build sandbox's `/sys` was the build machine's, bound in
and made read-only a mount at a time, and failed on a machine with tracefs
below a debugfs of mode 0700 (M0.58). Its first fix mounted a sysfs of the
sandbox's own network namespace, as an OCI runtime does, which still shows
the build machine's devices and which the kernel refuses under a
container's masks (the review of 2026-12-17, M4). Does any package's script
read `/sys` for anything that goes into an image -- that is, does an image
built with an **empty, read-only `/sys`** differ by a byte from one built
with a sysfs of the sandbox's own, or with the machine's `/sys` bound in?
**Answer:** **No.** Four representative configurations, each built by the
three sandboxes with every step run anew, are the same bytes: the root
filesystem, its verity tree, the UKI or the disk in every format, the
loader, the record (but the moment it was built) and the bill of materials
(but the moment it was written). No build failed or said anything
different. The empty `/sys` is the sandbox's: it needs nothing of the build
machine's and shows nothing of it.

---

## Input and hardware

The Azure build VM `atomos-build` (Standard D64alds v7, 64 vCPUs, 128 GiB,
Debian 13, Linux 6.12, local NVMe), its `/sys` with
securityfs, cgroup2, pstore, efivarfs, bpf, tracefs, fusectl and configfs
mounted inside it. The repository at `d50434f7` with M0.58's review round on
it; Debian's archive as one lock list for all three sandboxes (the first
build's `atomos.project.lock`), `ATOMOS_BUILD_VERSION=20261217T0300Z`, one
db and PCR policy key, and for the virtual machine one key its pool's
members are derived with (Q-370).

## Method

Three `atomos` programs, built by `ci/release-flags.sh` as a release is,
each beside the same release programs, differing only in the sandbox's
`/sys`:

| Sandbox | `/sys` |
|---|---|
| bound | `d50434f7`: the machine's `/sys`, bound in recursively and made read-only a mount at a time |
| sysfs | a sysfs of the sandbox's network namespace, `ro,nosuid,nodev,noexec`, its access times the machine's |
| empty | a tmpfs, `ro,nosuid,nodev,noexec`, `mode=0555,size=4k,nr_inodes=1`: what M0.58 ships |

Each built each configuration with a cache of its own -- every step and
recipe run anew, OpenZFS compiled for each -- the downloads shared. The
outputs were compared by SHA-256; the record without `built` and `version`,
the bill of materials without `metadata.timestamp`
(`tests/acceptance/reproducible.rs` compares two builds so).

The configurations, chosen for what reads a machine: a router with a pool,
whose OpenZFS is compiled by DKMS in the sandbox (`examples/office/gw01`); a
file server on a pool (`examples/office/files`); a desk with Intel's
graphics and sound, firmware and drivers (`examples/studio/desk`); and a
virtual machine as a disk in four formats (`examples/ci/runner`). The kiosk
(`examples/lobby/kiosk01`) did not build with any of the three: its unit
keeps state in `/var/lib/atomos-kiosk`, which the state model does not know
(decision 0094) -- a defect of its own, found here and not of the sandbox.

## Results

The SHA-256 of each output, the same for the three sandboxes:

| Configuration | Output | bound, sysfs and empty |
|---|---|---|
| office/gw01 | `image.efi` | `d9cca32f5d9d802996f22e069f54ccb1acc93605e034d298aa4aca53afef4ee1` |
|  | `image.root.raw` | `5637e311ab4765ea329ff44be00318fe07c1434028fbb2cdd6340199be1539db` |
|  | `image.root-verity.raw` | `2ec6edf9fcc4d39a82bd546f412b82250da422cbf81b41a7ded1c21ed65a68c5` |
|  | record | `dd354921be7013ba7718e08e725c6ca2ea64d55349fdd4badbf54cc74bfb5722` |
|  | bill of materials | `cb2d0d9f4a3df3a93ec973ca092aaa4713792c30b56fb503ad332fea7f1f984b` |
| office/files | `image.efi` | `34d0fcfda8e5a45ccabb44a9974c43ef6b1f5ce923468aa485870a9d2254b54c` |
|  | `image.root.raw` | `7e0701fa3d887cd7f10bf760c55023d92b9558263160756c32f5ee54f698d7f5` |
|  | `image.root-verity.raw` | `fa913f914db3ce70340a8322db75794ae1c8bd26691c949c25e6874dba30bf52` |
|  | record | `6656a7fdaf2316d90d6c92afbb71983aa2333f7d19f8c3bbce0ce100a11fb30a` |
|  | bill of materials | `bd63e5c8b3d65c6be732116311c8af608533a6a90d723549d6e1177876f61b17` |
| studio/desk | `image.efi` | `8a48172b8c325fd82c522a42e551f157de02f02d1d8409e10b88a22bc867d3ca` |
|  | `image.root.raw` | `3a937e8a654c8eff367a7790b51f5750b748327d25205a0c5545e019a76ca221` |
|  | `image.root-verity.raw` | `52a9744bdb280d16189a5a1e3fa236a4745a45ce2f71f6f7187417fafa02bccb` |
|  | record | `c0431312a5fa6ddfcbb5f858264553a369d28a0de156cb298126e811e783ee90` |
|  | bill of materials | `4d79b812866ba7cec087f2a9d40960954fc8172ace39d39b6abd75934ef28adc` |
| ci/runner | `image.img` | `28937333efd03d5e43a075030ba8be803a2bce7a76b616215ea5e8cb5775d343` |
|  | `image.qcow2` | `e4bb264f1d7919ec750bd7f4bcbd1c85ec86fc959876bc620236d76e10b8e3f1` |
|  | `image.vhd` | `e0c2d9ad3e91c52ccb4b18bc01b42bd28d766ca69b8e262ac7f4a4a1389c0b15` |
|  | `image.vmdk` | `6b28eeb0e64a1d1fac12a47eadb85dc264daa2bd8e333ef857ee9ca0d460f87b` |
|  | `image.root.raw` | `c0d7ad0f0d95a69943f44d406f4b0585355831ea6a5c068ff946f0665e1dc914` |
|  | `image.root-verity.raw` | `e32c53d37ac49cb5f79c7f83f398a671c8b410dc049f97822294c382938fcc3c` |
|  | record | `fc0e59ae96240d3a7f4dc9ecaa2f30b87b4cc156fd23d1ec9b93ddf040366baf` |
|  | bill of materials | `17bad3cb0594883bb50176cdc52a854d6711b5fa2280b009a01d315c638b98d6` |

The loader, `image.loader.efi` -- the signed systemd-boot -- is
`db3372097b517cf61c33b7a9d0a61ba1a69e4f019c727c89267eb462b53613ed` in every
build of every configuration.

A first comparison of the virtual machine's disks differed in 78 bytes: a
partition's GUID and its filesystem's serial, and the GPT's checksums. Each
sandbox's build had made a key of its own for the pool's members (Q-370),
which a project keeps; built again with the first build's key, they are the
same bytes (above). The difference was the measurement's, not the
sandbox's.

## What follows

- The sandbox's `/sys` is the empty one (M0.58). `atomos_mounts` is no
  longer the engine's: nothing reads the machine's mount table to build.
- Risk R16 of [the sandbox's security](../build/sandbox-security.md), a
  package reading the build machine's devices, is closed.
- A package that one day reads `/sys` as it is installed finds it empty, as
  on every build machine, and its image is the same wherever it is built;
  one that needs something there fails its step, naming its script.
