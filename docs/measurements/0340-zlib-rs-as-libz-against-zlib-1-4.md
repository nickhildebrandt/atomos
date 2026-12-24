# 0340 -- zlib-rs as libz.so.1 against zlib 1.4 (PE-10)

**Date:** 2026-12-24
**Question:** Can zlib-rs 0.6.10's C library stand in as the base's one
`libz.so.1` for C zlib 1.4 (roadmap M24.18; the debianexit plan's PE-10,
reduced by its part 4 to one measurement)? The same program, the same
inputs and the same calls, run against each library: is zlib-rs slower,
does it take more memory, does it decompress to other bytes, and does it
compress to other bytes?
**Answer:** **Yes for speed, memory and decompression; its compressed
bytes differ.**
- **Speed:** zlib-rs compresses 2.0 to 3.5 times and decompresses 1.8 to
  2.4 times as fast as zlib 1.4, at every level and on every input
  (table below; each cell is the median of three processes' best of
  seven, and the three differ by at most 14.5 % of their median in any
  cell, well under the smallest ratio, 1.76).
- **Memory:** the largest resident set of the process is within 1.4 MiB
  of zlib 1.4's in every cell (the input and output buffers dominate).
- **Decompression:** every round trip gave back the input, byte for byte,
  with both libraries (the program refuses any other result).
- **Compression:** zlib-rs writes other bytes at every level. At level 6,
  `flate2::Compression::default()` and the level of most of atomos's
  encoders, its output is 0.3 % to 3.4 % larger; at level 1 (the
  scanner's and the archive reader's `Compression::fast()`) 18 % to 21 %
  larger, the price of its faster level-1 strategy; at level 9 within
  0.4 % -- smaller on two inputs, larger on `source.tar`. A golden or a
  digest computed over compressed bytes changes with the library.

zlib 1.4 and Debian's zlib 1.3.1 write the same bytes at every level and
run at the same speed within 12 %.

## Setup

- **Hardware:** atomos-build10, Azure Standard_D64ads_v7: 64 vCPU AMD EPYC
  9V45, 251 GiB; a shared build VM, load average 90 to 121 during the run.
  A process runs seven repetitions and prints its best; the three
  libraries' processes run interleaved, the whole three times, so that a
  burst of load reaches all three alike, and each cell is the median of
  the three processes.
- **Software:** Debian 13.8, kernel 6.12.122+deb13-cloud-amd64; Rust
  1.100.1; GCC 14.2, the VM's, which built zlib 1.4 and the program (the
  line's Clang was not used for either).
- **The libraries:**
  - zlib 1.4 (2026-11-05), `zlib-1.4.tar.gz`, SHA-256 `02dd1597…d584`,
    signature good by Mark Adler's key `5ED4 6A67 21D3 6558 7791 E2AA
    783F CD8E 58BC AFBA`; `./configure --shared` by GCC 14.2 with atomos's
    build profile in `CFLAGS` and `LDFLAGS` (docs/build/recipes.md, "The
    build profile"); its own `make test` passed;
  - zlib-rs 0.6.10, the source the recipe `zlib-rs` pins (SHA-256
    `a8a304c2…a37`), built as that recipe's plan prints it (cargo's release
    profile of the workspace, `-C target-cpu=x86-64-v3`, the static archive
    linked with upstream's `zlib.map`), then stripped;
  - Debian's zlib 1.3.1 (`zlib1g` of trixie), for scale.
- **The program:** the C program below, compiled once (`cc -O2`) against
  zlib 1.4's header, and run as `zbench <input> <level> 7` with
  `LD_LIBRARY_PATH` naming the library under test (empty for Debian's).
  It streams in 64 KiB chunks, as flate2 and libpng
  do: `deflateInit`/`deflate` to `Z_FINISH`, then `inflateInit`/`inflate`
  over the result, compares the output with the input, and prints the
  sizes, the speeds of the best repetition, `getrusage`'s largest resident
  set and a CRC-32 of the compressed bytes.
- **The inputs:** `silesia-small.tar` (15.7 MB, the mixed corpus libbzip2-rs
  ships at v0.2.8), a tar of zlib-rs's own Rust sources (1.2 MB of text),
  and a tar of two of the VM's shared libraries (6.5 MB of machine code).

## Results

Every line the program printed is kept in
[`results.tsv`](0340-zlib-rs-as-libz-against-zlib-1-4/results.tsv): 81,
three for each library, input and level, the first field the library's
`zlibVersion()` (`1.3.1` is Debian's).

MB/s (10^6 bytes of input per second), the median of three processes'
best of seven; size in bytes.

| Input | Level | zlib 1.4 deflate | zlib-rs deflate | zlib 1.4 inflate | zlib-rs inflate | zlib 1.4 size | zlib-rs size |
| --- | --- | --- | --- | --- | --- | --- | --- |
| silesia-small.tar | 1 | 95.8 | 244.6 | 364.9 | 643.3 | 7,050,606 | 8,526,733 |
| silesia-small.tar | 6 | 32.8 | 78.6 | 408.9 | 770.9 | 6,409,962 | 6,457,822 |
| silesia-small.tar | 9 | 16.5 | 36.2 | 381.6 | 724.1 | 6,371,670 | 6,358,939 |
| source.tar | 1 | 143.9 | 411.5 | 441.1 | 936.1 | 353,479 | 416,143 |
| source.tar | 6 | 54.9 | 109.4 | 495.7 | 1204.0 | 295,129 | 296,108 |
| source.tar | 9 | 17.0 | 50.0 | 501.1 | 1132.9 | 292,074 | 293,251 |
| binaries.tar | 1 | 101.0 | 277.8 | 351.9 | 714.9 | 2,523,208 | 3,027,822 |
| binaries.tar | 6 | 32.7 | 77.2 | 386.3 | 749.8 | 2,296,394 | 2,374,853 |
| binaries.tar | 9 | 9.0 | 31.9 | 389.9 | 760.1 | 2,283,867 | 2,282,654 |

The largest resident set, KiB, the largest of the three runs:
silesia-small 40,920 (zlib 1.4) and 42,292 (zlib-rs) at level 1, 39,760
and 40,956 at 6, 40,272 and 40,796 at 9; the other inputs within 1,020 KiB
of each other.

## The program

```c
/* PE-10 evidence: one zlib API workload run against whichever libz.so.1 the
 * loader finds. Streams in 64 KiB chunks as flate2 and libpng do. Not shipped. */
#include <zlib.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/resource.h>
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec*1e-9;}
static unsigned char *slurp(const char *p,size_t *n){FILE*f=fopen(p,"rb");if(!f){perror(p);exit(2);}fseek(f,0,SEEK_END);*n=ftell(f);rewind(f);unsigned char*b=malloc(*n);if(fread(b,1,*n,f)!=*n)exit(2);fclose(f);return b;}
int main(int c,char**v){
  if(c<4){fprintf(stderr,"zbench file level reps\n");return 2;}
  size_t n;unsigned char*in=slurp(v[1],&n);int level=atoi(v[2]),reps=atoi(v[3]);
  size_t cap=compressBound(n)+65536;unsigned char*z=malloc(cap),*o=malloc(n+1);
  size_t zn=0;double best_c=1e9,best_d=1e9;
  for(int r=0;r<reps;r++){
    z_stream s;memset(&s,0,sizeof s);deflateInit(&s,level);
    double t0=now();size_t off=0;s.next_out=z;s.avail_out=cap;
    while(off<n){size_t k=n-off<65536?n-off:65536;s.next_in=in+off;s.avail_in=k;off+=k;
      if(deflate(&s,off<n?Z_NO_FLUSH:Z_FINISH)==Z_STREAM_ERROR)return 3;}
    while(deflate(&s,Z_FINISH)==Z_OK);
    double t1=now();zn=s.total_out;deflateEnd(&s);if(t1-t0<best_c)best_c=t1-t0;
    z_stream d;memset(&d,0,sizeof d);inflateInit(&d);
    double t2=now();off=0;d.next_out=o;d.avail_out=n+1;int ret=Z_OK;
    while(ret==Z_OK&&off<zn){size_t k=zn-off<65536?zn-off:65536;d.next_in=z+off;d.avail_in=k;off+=k;ret=inflate(&d,Z_NO_FLUSH);}
    double t3=now();if(d.total_out!=n||memcmp(o,in,n)){fprintf(stderr,"ROUNDTRIP FAIL\n");return 4;}
    inflateEnd(&d);if(t3-t2<best_d)best_d=t3-t2;}
  unsigned long ck=crc32(0,z,zn);
  struct rusage u;getrusage(RUSAGE_SELF,&u);
  printf("%s\t%s\tlevel=%d\tin=%zu\tout=%zu\tdeflate_MBps=%.1f\tinflate_MBps=%.1f\tmaxrss_KiB=%ld\tcrc_of_compressed=%08lx\n",
    zlibVersion(),strrchr(v[1],'/')?strrchr(v[1],'/')+1:v[1],level,n,zn,n/best_c/1e6,n/best_d/1e6,u.ru_maxrss,ck);
  return 0;}
```

## What it shows besides

- **`zlibVersion()` and the header disagree.** zlib-rs's `zlibVersion()`
  returns `1.3.0-zlib-rs-0.6.10` (`libz-rs-sys/src/lib.rs:2211@v0.6.10`),
  its `zlib.h` says `1.3.2.zlib-rs-0.6.10`
  (`libz-rs-sys-cdylib/include/zlib.h:48@v0.6.10`). Both begin with `1`,
  the one character zlib's `deflateInit_` and `inflateInit_` compare, so no
  call is refused; a program that prints or compares the whole string sees
  the older number. The release's own number, after `-zlib-rs-`, is its
  Cargo version in both, and so the recipe's.
- **The interface:** zlib-rs's library exports every symbol of zlib 1.4's
  `libz.so.1` at the same version but `gzprintf` and `gzvprintf`, which
  upstream builds only with a nightly compiler (`#![cfg_attr(feature =
  "gzprintf", feature(c_variadic))]`, `libz-rs-sys/src/lib.rs:1@v0.6.10`),
  and nothing more; it defines the same sixteen versions. zlib 1.4 adds no
  symbol version beyond 1.3.2's `ZLIB_1.3.2`.
- **Its size:** 521 KB stripped against zlib 1.4's 104 KB, and it needs
  `libgcc_s.so.1` and the loader besides `libc.so.6`.

## What it changes

The speed and memory found no reason against zlib-rs as the base's
`libz.so.1`. Which goldens and digests change with its bytes depends on
whether atomos's Rust programs link that one library or compile zlib-rs
in themselves, which the owner's decision of 2026-12-23 08:52 (one build,
D-20261223-0852-2) and decision 0039's amendment by 0300 answer
differently; the corelibs block's report puts the two side by side.
