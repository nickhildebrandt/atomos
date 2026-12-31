# Frozen raw chains of liblzma's filters

The streams the decoder's tests of `Raw` read (`src/tests.rs`, its module
`raw`): raw LZMA and LZMA2 chains with no header of their own, under Delta
and each of liblzma's branch converters, as 7z's folders state them. No
encoder of a raw chain is named in the crate's tests (the coordinator's
ruling (b) of 2026-12-31 on archive7z), so each is frozen here: written once
by xz of content the tests make again, or read from `noise.bin`, and read
back by them.

Made on a build VM (atomos-build19, 2026-12-31) by xz (XZ Utils) 5.8.1 with
liblzma 5.8.1, Debian's `xz-utils` 5.8.1-1+deb13u2, with the commands below
in a scratch directory holding the three contents; copied home unchanged.

## The contents

- `empty`: no bytes.
- `long`: 300 lines, line `n` (0 to 299) being `n` in five digits, then
  ` the quick brown fox jumps over the lazy dog` and a line feed: 15,000
  bytes, more than the dictionary of 4 KiB every chain's coder states.
- `noise`: 4096 bytes no compressor shrinks, frozen here too as
  `noise.bin`, which the tests read: each bits 24 to 31 of
  xorshift64 (`x ^= x << 13; x ^= x >> 7; x ^= x << 17`) after each step
  from the seed `0x2545f4914f6cdd21`: the first seed up from the
  `0x2545f4914f6cdd1d` of the decoder's earlier tests at which each of the
  eight branch converters converts something, so that a chain read without
  its converter, or with another's, is not its content.

| Content | Bytes | SHA-256 |
| --- | --- | --- |
| `empty` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `long` | 15,000 | `7a60edc982bf1fb25148d9f9d2acb002019a16bbc3d1bf12d60007f0b284f893` |
| `noise` | 4096 | `c97615d01e9523820842b5f68ecc6da42057495a964def56b525d2fb64f41044` |

## The commands

Each file is `<chain>-<content>.raw`:

```sh
xz --format=raw --lzma1=preset=0,dict=4KiB,lc=3,lp=0,pb=2 --stdout content/empty > raw/lzma-empty.raw
xz --format=raw --lzma1=preset=0,dict=4KiB,lc=3,lp=0,pb=2 --stdout content/long > raw/lzma-long.raw
xz --format=raw --lzma1=preset=0,dict=4KiB,lc=3,lp=0,pb=2 --stdout content/noise > raw/lzma-noise.raw
xz --format=raw --lzma2=preset=0,dict=4KiB --stdout content/empty > raw/lzma2-empty.raw
xz --format=raw --lzma2=preset=0,dict=4KiB --stdout content/long > raw/lzma2-long.raw
xz --format=raw --lzma2=preset=0,dict=4KiB --stdout content/noise > raw/lzma2-noise.raw
xz --format=raw --delta=dist=4 --lzma2=preset=0,dict=4KiB --stdout content/empty > raw/delta-empty.raw
xz --format=raw --delta=dist=4 --lzma2=preset=0,dict=4KiB --stdout content/long > raw/delta-long.raw
xz --format=raw --delta=dist=4 --lzma2=preset=0,dict=4KiB --stdout content/noise > raw/delta-noise.raw
xz --format=raw --x86 --lzma2=preset=0,dict=4KiB --stdout content/empty > raw/x86-empty.raw
xz --format=raw --x86 --lzma2=preset=0,dict=4KiB --stdout content/long > raw/x86-long.raw
xz --format=raw --x86 --lzma2=preset=0,dict=4KiB --stdout content/noise > raw/x86-noise.raw
xz --format=raw --powerpc --lzma2=preset=0,dict=4KiB --stdout content/empty > raw/powerpc-empty.raw
xz --format=raw --powerpc --lzma2=preset=0,dict=4KiB --stdout content/long > raw/powerpc-long.raw
xz --format=raw --powerpc --lzma2=preset=0,dict=4KiB --stdout content/noise > raw/powerpc-noise.raw
xz --format=raw --ia64 --lzma2=preset=0,dict=4KiB --stdout content/empty > raw/ia64-empty.raw
xz --format=raw --ia64 --lzma2=preset=0,dict=4KiB --stdout content/long > raw/ia64-long.raw
xz --format=raw --ia64 --lzma2=preset=0,dict=4KiB --stdout content/noise > raw/ia64-noise.raw
xz --format=raw --arm --lzma2=preset=0,dict=4KiB --stdout content/empty > raw/arm-empty.raw
xz --format=raw --arm --lzma2=preset=0,dict=4KiB --stdout content/long > raw/arm-long.raw
xz --format=raw --arm --lzma2=preset=0,dict=4KiB --stdout content/noise > raw/arm-noise.raw
xz --format=raw --armthumb --lzma2=preset=0,dict=4KiB --stdout content/empty > raw/armthumb-empty.raw
xz --format=raw --armthumb --lzma2=preset=0,dict=4KiB --stdout content/long > raw/armthumb-long.raw
xz --format=raw --armthumb --lzma2=preset=0,dict=4KiB --stdout content/noise > raw/armthumb-noise.raw
xz --format=raw --arm64 --lzma2=preset=0,dict=4KiB --stdout content/empty > raw/arm64-empty.raw
xz --format=raw --arm64 --lzma2=preset=0,dict=4KiB --stdout content/long > raw/arm64-long.raw
xz --format=raw --arm64 --lzma2=preset=0,dict=4KiB --stdout content/noise > raw/arm64-noise.raw
xz --format=raw --sparc --lzma2=preset=0,dict=4KiB --stdout content/empty > raw/sparc-empty.raw
xz --format=raw --sparc --lzma2=preset=0,dict=4KiB --stdout content/long > raw/sparc-long.raw
xz --format=raw --sparc --lzma2=preset=0,dict=4KiB --stdout content/noise > raw/sparc-noise.raw
xz --format=raw --riscv --lzma2=preset=0,dict=4KiB --stdout content/empty > raw/riscv-empty.raw
xz --format=raw --riscv --lzma2=preset=0,dict=4KiB --stdout content/long > raw/riscv-long.raw
xz --format=raw --riscv --lzma2=preset=0,dict=4KiB --stdout content/noise > raw/riscv-noise.raw
xz --format=raw --x86=start=4096 --lzma2=preset=0,dict=4KiB --stdout content/noise > raw/x86-start-noise.raw
xz --format=raw --x86 --delta=dist=4 --lzma2=preset=0,dict=4KiB --stdout content/noise > raw/x86-delta-noise.raw
```

Each was read back by `xz --decompress --format=raw` with the same options
to its content, and each converter's noise read by every other converter
and by none to other bytes.

## The files

| File | SHA-256 |
| --- | --- |
| `noise.bin` | `c97615d01e9523820842b5f68ecc6da42057495a964def56b525d2fb64f41044` |
| `arm-empty.raw` | `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` |
| `arm-long.raw` | `548208086b238ee0ad55b9067590474850809e7a1ce01c3230bd22d344b933d3` |
| `arm-noise.raw` | `f867e9d446aed5e4408f0d12787ab2d990bff859064657279ef8e2a14e7123cc` |
| `arm64-empty.raw` | `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` |
| `arm64-long.raw` | `548208086b238ee0ad55b9067590474850809e7a1ce01c3230bd22d344b933d3` |
| `arm64-noise.raw` | `86afaabcf1237ac9e6edfa9978c31a087d9781dfbc162fbdd9f01d39ef129312` |
| `armthumb-empty.raw` | `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` |
| `armthumb-long.raw` | `548208086b238ee0ad55b9067590474850809e7a1ce01c3230bd22d344b933d3` |
| `armthumb-noise.raw` | `1a2469973804fa2762fc40b63f58055cfd7c59cc2e968548e244ef9b5890e152` |
| `delta-empty.raw` | `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` |
| `delta-long.raw` | `52fe341160e5d77df1f83deb2c294edd2c5f49cfc0b4f55f6cd6b84e6ac70310` |
| `delta-noise.raw` | `ef39f40e76375c260e4d772e7c13481cdc87179a5ac91b7f0056cf93c92eca83` |
| `ia64-empty.raw` | `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` |
| `ia64-long.raw` | `548208086b238ee0ad55b9067590474850809e7a1ce01c3230bd22d344b933d3` |
| `ia64-noise.raw` | `6aee5a0d3d3d4b687e50f23affdd8ca2e5443ec7c742677acb25490fffd55167` |
| `lzma-empty.raw` | `535caa8a8e2f23f5609bffd99aad5f22f29b22d0dc6fcbf343c71ede35c28c72` |
| `lzma-long.raw` | `cb365a9ac40630d1a0c3290ab7c27c6ff9cd0e5d9ee5816492b621b14a032613` |
| `lzma-noise.raw` | `95b92484aa35a6be0bcd00de1e2176c1b7946369f9a4c01bb3e0d00d470926b5` |
| `lzma2-empty.raw` | `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` |
| `lzma2-long.raw` | `548208086b238ee0ad55b9067590474850809e7a1ce01c3230bd22d344b933d3` |
| `lzma2-noise.raw` | `c41b6ba187f972a0af4fa879d389c64134e64da44c61ff55bdc15499975ae8bd` |
| `powerpc-empty.raw` | `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` |
| `powerpc-long.raw` | `548208086b238ee0ad55b9067590474850809e7a1ce01c3230bd22d344b933d3` |
| `powerpc-noise.raw` | `3aaf21249a92bb73e525fe25160cae6ce91cf6b8a831fa11ce569da7ba181ed7` |
| `riscv-empty.raw` | `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` |
| `riscv-long.raw` | `548208086b238ee0ad55b9067590474850809e7a1ce01c3230bd22d344b933d3` |
| `riscv-noise.raw` | `5911839bdf9e0619e063401cb5965cfd313046509ec151c36e492a020bfa3581` |
| `sparc-empty.raw` | `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` |
| `sparc-long.raw` | `548208086b238ee0ad55b9067590474850809e7a1ce01c3230bd22d344b933d3` |
| `sparc-noise.raw` | `3b819697bf3177459ef3e206513dc25e92933d06b03ea733fcca0f44342ec929` |
| `x86-delta-noise.raw` | `d2f037f24e5634d927be1e1956bc172d2f362181216ebbf34e0853dd5bdde089` |
| `x86-empty.raw` | `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` |
| `x86-long.raw` | `548208086b238ee0ad55b9067590474850809e7a1ce01c3230bd22d344b933d3` |
| `x86-noise.raw` | `1ff0a933f5381e52acc08c30f61ce16feba14fd74b0f08a74523c4b2c51616a1` |
| `x86-start-noise.raw` | `cbc705d7097b86dbc340bbddbe9b829971fbf67d835c6fbdedde25d0a95ec151` |
