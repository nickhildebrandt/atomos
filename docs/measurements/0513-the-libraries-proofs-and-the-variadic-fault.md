# 0513 -- The libraries' proofs, their breakers, and the variadic fault

**Date:** 2026-12-29
**Question:** Do the proofs of the base line's libraries (roadmap M24.92,
[the recipes](../build/recipes.md), "The proofs of the libraries") hold
against the libraries as the line builds them, compiled as the line's
run compiles them and run in the system they ship in; does a breaker of
each library turn its proof red; and where does the fault MPFR's recipe
records -- `mpfr_vsprintf(s, "%e", -1.25)` saying `0.000000e+00` under
Clang with `-fstack-clash-protection` -- lie: in MPFR, or elsewhere?
**Answer:** **The fault is Clang's code for the caller, not MPFR.** A
variadic function whose frame `-fstack-clash-protection` probes in a loop
-- 64 KiB and 1 MiB measured, 4 and 8 KiB not -- reads its floating-point
arguments as zero when Clang 19.1.7 or the line's own Clang 23.1.8
compiles it, at `-O0` and `-O2`, whether it hands them to `mpfr_vsprintf`
or to glibc's `vsprintf`; without the switch, or by GCC 14.2.0, it reads
them right; an MPFR built by Clang with the whole profile formats right.
`handed.c` (REQ-BUILD-766), the proof of the line's Clang over the root
alone, is red under the line's compile line, green without the switch
and by GCC. The library proofs hold against the line's builds -- but
glibc's `locale.c`, red because the root glibc's `make install` lays has
no C.UTF-8 -- and each library's breaker turns its proof red: MPFR
`--disable-thread-safe` (`rounding.c`, 2 cases), the root less
`/usr/lib/gconv` (`locale.c`, 5), OpenSSL `no-legacy` (`algorithms.c`, 4)
and OpenSSL `no-tls1` (`handshake.c`, 1).

## Input

- The proofs' programs as staged on branch `feat/baselibtests` (base
  fb96b963e00), `crates/atomos-base-line/data/proofs/`; `handed.c`
  measured under the id it held before its number was claimed
  (REQ-BUILD-757, taken by another block), its text otherwise the same.
  Measured again after the block's first review (fix round 1,
  2026-12-29), against the same libraries' bytes: `handed.c` in a proof
  of its own over the root, handing on to `vsnprintf` alone;
  `algorithms.c` with the known answer of every algorithm atomos-openssl
  fetches by its name; `handshake.c` with TLS 1.0.
- The libraries built from the recipes' pinned sources, each by its
  plan's configure line and environment, natively on the build machine
  (not in the line's sandbox), each into a destination of its own:
  - GMP 6.3.0 (SHA-256 `a3c2b802…`), by GCC 14.2.0, the plan's flags;
  - MPFR 4.2.2 (SHA-256 `b67ba038…`) three times: by GCC 14.2.0 (the
    recipe's compiler), by Clang 19.1.7 (`CC=clang`), and by GCC with
    `--disable-thread-safe` in place of `--enable-thread-safe`, each with
    `-march=x86-64-v3 -O2 -g` and the whole profile;
  - OpenSSL 3.5.10 (SHA-256 `809c7302…`) by Clang 19.1.7 with the
    recipe's switches, and again with `no-legacy` in place of
    `enable-legacy`, and with `no-tls1` in place of `enable-tls1`;
  - glibc 2.44 at commit 21db70be (repo.or.cz's snapshot, its tree
    `b79cb117…`, 20966 files, as the recipe pins) by GCC 14.2.0 with pass
    7's switches but the cross ones (`--build`, `--host`, `--target`,
    `--with-headers`).
- The line's Clang: the official LLVM 23.1.8 release
  (`LLVM-23.1.8-Linux-X64.tar.zst`, SHA-256 `d14d3b1a…`, as the
  toolchain pins).
- Each **system**: the glibc destination with the library's destinations
  laid over it, the build machine's kernel headers (Linux 6.12) under
  `/usr/include`, and the unwinder by its `libgcc_s.so.1` name (Debian's
  GCC's; the line lays LLVM's `libunwind` there). `glibc-cutf8` adds
  `/usr/lib/locale/C.utf8`, compiled inside the system by its own
  `localedef` from glibc's own `localedata`; `glibc-cutf8-nogconv` is that
  less `/usr/lib/gconv`.

The bytes: `libmpfr.so.6.2.2` `7a01a655…` (GCC), `5fa61b2d…` (Clang),
`6dbca737…` (not thread-safe); `libgmp.so.10.5.0` `96f188a7…`;
`libcrypto.so.3` `2fb5f403…`, `libssl.so.3` `07b12034…` (`no-legacy`
`843a637b…`, `a210baa2…`; `no-tls1` `edb50bbe…`, `5f3b0724…`); `libc.so.6`
`2b34d30c…`. GMP, OpenSSL and glibc built to the same bytes on six build
machines, MPFR on five.

## Hardware

The build VMs (Debian 13, 64 cores, 256 GB the run's bound): the reduction
on atomos-build3 and atomos-build21, the record of each library on
atomos-build18 (glibc, OpenSSL) and atomos-build12 (MPFR), and the
proofs as fix round 1 left them on atomos-build16, each taken by the
runner's own choice.

## Command lines

A proof's program, against a system `$S` (`$L` the LLVM release
unpacked), by the line's compile line but for its resource directory:
this one was the archive's own, `$L/lib/clang/23`, where the line's plan
names the root's, `-resource-dir=/system/usr/lib/clang/23`
(`tests/fixtures/plans/proofs.txt`), which a system built here has not --
so the builtins and the start files linked were the release's, not the
root's:

```
$L/bin/clang --target=x86_64-pc-linux-gnu --sysroot=$S -march=x86-64-v3 -O2 -g -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 -ffunction-sections -fdata-sections -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections -fuse-ld=lld --rtlib=compiler-rt -resource-dir=$L/lib/clang/23 --unwindlib=libgcc -pthread -o $P/<name> <program>.c <-l libraries>
```

The same less `-fstack-clash-protection`; and
`gcc --sysroot=$S <the same profile and link flags> -pthread -o … <program>.c <-l libraries>`.
Each run, the system as root, no variable:

```
bwrap --bind $S / --proc /proc --dev /dev --ro-bind $P /programs --tmpfs /build --chdir /build --unshare-user --unshare-pid --unshare-net --die-with-parent --clearenv /programs/<name>
```

The reduction's program -- a function `big(expected, format, ...)` with a
`char buffer[SIZE]` handing its arguments to `vsprintf` or
`mpfr_vsprintf`, called with `"%e", -1.25` and `"%f %s", 2.5, "x"` -- was
compiled by `clang` (19.1.7) and `$L/bin/clang` with the whole profile,
the profile less `-fstack-clash-protection`, `-O2 -fstack-clash-protection`
alone and `-O0 -fstack-clash-protection` alone, and by `gcc` with the
whole profile, `-DSIZE=` 256, 4096, 8192, 65536 and 1048576, against
Debian's own glibc and MPFR.

## Results

The reduction (each line both calls):

| Compiler and flags | 256 B | 4 KiB | 8 KiB | 64 KiB | 1 MiB |
| --- | --- | --- | --- | --- | --- |
| Clang 19.1.7, the profile | right | right | right | `0.000000e+00`, `0.000000 x` | `0.000000e+00`, `0.000000 x` |
| Clang 23.1.8, the profile | -- | right | right | zero, both | zero, both |
| either Clang, `-O2` or `-O0` `-fstack-clash-protection` alone | -- | -- | -- | zero, both | -- |
| Clang 19.1.7, the profile less `-fstack-clash-protection` | -- | -- | -- | right | -- |
| GCC 14.2.0, the profile | -- | -- | -- | right | -- |

Clang's frame of 64 KiB is probed in a loop (`subq $4096, %rsp; movq $0,
(%rsp); cmpq %r11, %rsp; jne`) before the register save area's
`VASTART_SAVE_XMM_REGS`; smaller frames are probed without a loop.

The proofs, each by Clang 23.1.8 with the line's compile line (cases
failed of cases):

| Program | the line's build | breaker |
| --- | --- | --- |
| glibc `formatting.c` | 0 of 51 | -- |
| glibc `conversion.c` | 0 of 41 | -- |
| glibc `memory.c` | 0 of 1,455,132 | -- |
| glibc `locale.c` | 1 of 12: `setlocale C.UTF-8 refused` (no locale in the root); with C.UTF-8 0 of 22 | less `/usr/lib/gconv`: 5 of 22 |
| glibc `threads.c` | 0 of 22 (user 1019, `setuid(0)` refused with `EINVAL`, niceness 19) | -- |
| glibc `loader.c` | 0 of 12 | -- |
| MPFR `format.c` | 0 of 39, against each of the three | -- |
| MPFR `rounding.c` | 0 of 60, GCC's and Clang's | not thread-safe: 2 of 60 |
| the line's Clang's `handed.c`, over the root | 6 of 12: every case from 64 KiB and 1 MiB (`0.000000e+00`; `7 0.000000 x 0.0`; `0 0 0 0 0 0 0 0 9`, the eight doubles in registers lost, the ninth on the stack kept); 0 less `-fstack-clash-protection`, 0 by GCC | -- |
| OpenSSL `algorithms.c` | 0 of 39 -- among them AES-256-GCM-SIV (RFC 8452 C.2, 2), AES-128-SIV (RFC 5297 A.1), AES-256-SIV (Wycheproof 302), TLS13-KDF (RFC 9001 A.1, 2), ML-KEM-1024 (draft-ietf-hpke-pq-05 A.3: the key of the seed, the secret decapsulated), ML-DSA-87 (RFC 10073 appendix E: the key of the seed, the signature verified) and DH (RFC 2409's second group) | `no-legacy`: 4 of 39 (the legacy provider, MD4, DES, RC4); `no-tls1`: 0 of 39 |
| OpenSSL `handshake.c` | 0 of 6 (TLS 1.3 `TLS_AES_256_GCM_SHA384`, X25519MLKEM768; 1.2 `ECDHE-ECDSA-AES128-GCM-SHA256`; 1.1 and 1.0 `ECDHE-ECDSA-AES128-SHA`) | `no-legacy`: 0 of 6; `no-tls1`: 1 of 6, TLS 1.0 (`no protocols available`) |

Earlier runs, which the programs' fixes followed, are not counted above:
`strtod` sets `ERANGE` for every inexact result below the least normal,
the one that rounds up to it too; a fortified `memcpy` past a `malloc` of
a size read twice was not caught, one read once is; a thread's name could
not be set once the thread had ended; RC4's key length is set before its
key; `%Re` with no precision writes 17 digits for 53 bits.

## Conclusion

- MPFR's recipe's reason for GCC is the test's, not the library's: Clang
  builds an MPFR that formats right. Whether MPFR goes back to Clang is
  the owner's (D-20261224-0014).
- The line's Clang miscompiles every variadic function with a frame past
  8 KiB that takes a floating-point argument while
  `-fstack-clash-protection` is in the profile: the doubles passed in
  registers are lost, one passed on the stack is kept. The line's run
  fails on `handed.c` until the compiler is mended or the flag changed,
  stack-clash protection kept (REQ-BUILD-766, roadmap M24.95).
- The root the line lays has no C.UTF-8 -- what the sandbox's `LC_ALL`
  names and the locale module calls the C library's own -- so the line's
  run fails on `locale.c` until the toolchain's glibc pass lays it
  (REQ-BUILD-752, roadmap M24.94).
- Not measured: the proofs through the engine's own sandbox (the line's
  run is called by its tests alone until the base line is laid), and the
  root's own unwinder.
