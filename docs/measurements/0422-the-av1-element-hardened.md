# 0422 -- The AV1 element hardened: the wrapper 0.12.1, the frame-size bound, the reserved code points

**Date:** 2026-12-26 · **Block:** av1harden (roadmap M22.458) ·
**Decision:**
[0272](../decisions/0272-playback-stays-with-gstreamer-in-an-explicit-graph.md),
point 5 · **Before:** [measurement
0236](0236-the-av1-decoder-dav1d-against-libaom-and-rav1d.md), section 8 ·
**Study:** adoptedoptimise, strand av1 (findings 1 to 5)
**Question:** atomos's AV1 element (`atomos-av1-decoder`) on the `dav1d`
wrapper 0.11.1 aborted a player built with `panic = "abort"` on any of 15
reserved code points of a sequence header -- the chroma sample position
from a change of two bits of a file -- and let a file of a few kilobytes
that says pictures of 16,384 by 16,384 take more than a gigabyte. With the
wrapper 0.12.1 and dav1d's frame-size limit at AV1's largest level, are
both gone, what memory does the largest stream the limit lets through
still take, does the element lose processor time a frame for it, and do
the tests and the fuzz target see either fault where it is put back?
**Answer:** **Both are gone, at no cost a frame; the limit bounds a
picture, not a stream.** A 16,384 by 16,384 file is refused in 7.6 ms at a
peak of 29 MB, where it took 1,310 MB and 313 ms; each reserved code point
the tests write -- the 15 0.11.1 had no arm for and higher ones beside --
plays whole and is handed on as unspecified, where 0.11.1 panicked at the
line its mapping reached. A file of 9,713 bytes whose pictures are as
large as the limit allows, 8192 by 4352 at 4:4:4 and 10 bits, still took
1,711 MB in the process that decoded it, as a legal stream of level 6.3
may: what ends a greedier stream is the memory bound of the program the
element runs in, the confined media worker's per plan, which is not built
yet (section 5). The element's processor time a frame at 1080p and 2160p,
8 and 10 bits, is the same within the spread before and after. Every fix
put back makes its test fail, and the new fuzz target found the reserved
chroma sample position on 0.11.1 from its seeds in 2.4 s of its two
minutes.

## Input and hardware

- **Machines:** Azure build VMs of 64 cores (AMD EPYC), Debian 13,
  GStreamer 1.26.2, Debian's libdav1d 1.5.1, shared with other runs: the
  speed on atomos-build3 (load 103 to 135 over the run), the bound on
  atomos-build10 (load 81 to 98), the breakers on atomos-build2 and
  atomos-build16, the largest pictures the limit lets through (L1 to L4)
  and the oracle's breakers (o1, o2) on the machine `vm-run.sh` chose.
- **Trees:** "before" is av1element's handed commit 74b6163628 (the
  wrapper 0.11.1, no limit); "after" is this block's tree. Both built
  into the same scratch harness, release profile with `panic = "abort"`
  and overflow checks as atomos's, which drives
  `filesrc ! matroskademux ! atomosav1dec ! identity ! fakevideosink`
  (each picture lent, as to a player's sink) and reads the process's
  processor time (`/proc/self/stat`) and peak (`VmHWM`).
- **Files:** made on the VM by GStreamer's `videotestsrc`: 300 frames of
  SMPTE bars at 60 frames a second, encoded by SVT-AV1 2.3.0 (preset 10)
  at 1080p 8 bits, 2160p 8 bits and 2160p 10 bits (adoptedoptimise's
  set); and black frames of 16,384 by 16,384 encoded by libaom's
  `av1enc` (realtime, `cpu-used` 9) -- three (28,040 bytes) and one
  (26,992 bytes, the crate's fixture `black-16384x16384.mkv`); and 24
  frames of 8192 by 4352 encoded by libaom's `av1enc` (realtime,
  `cpu-used` 9), SMPTE bars and black, at 4:2:0 and 4:4:4, 8 bits.
- **Runs** (`vm-run.sh`, every exit 0): b1, the files and the bound; b2,
  the speed, five rounds, before and after interleaved, each run on cores
  0 to 7 (`taskset`); br1 to br3, the breakers; L1 to L4, the largest
  pictures the limit lets through; o1 and o2, the oracle's own tests and
  their breakers. Their logs are kept
  outside the repository, `~/tcc/offload-logs/av1harden-runs/`.

## Commands

The scratch harness and its scripts never land; they are kept with the
logs, `~/tcc/offload-logs/av1harden-runs/bench/` (`harness/` a binary of
the workspace's lock and `atomos-av1-decoder`, `run.sh`, `breakers.sh`,
`largest.sh`, `hbd.py`, `oracle.sh`), and ran in the VM's copy of the
tree. The harness's
graphs, as `gst::parse::launch` reads them:

    videotestsrc num-buffers=300 pattern=smpte
      ! video/x-raw,format=I420,width=1920,height=1080,framerate=60/1
      ! svtav1enc preset=10 target-bitrate=6000
      ! av1parse ! matroskamux ! filesink location=1080p8.mkv
    (2160p: width=3840,height=2160, target-bitrate=16000, at 10 bits
     format=I420_10LE)
    videotestsrc num-buffers=3 pattern=black
      ! video/x-raw,format=I420,width=16384,height=16384,framerate=60/1
      ! av1enc cpu-used=9 usage-profile=realtime target-bitrate=2000
      ! av1parse ! matroskamux ! filesink location=big.mkv
    (num-buffers=1 for big1.mkv, the crate's fixture)
    filesrc location=FILE ! matroskademux ! atomosav1dec name=d
      ! identity name=count silent=true ! fakevideosink sync=false

The runs, each `vm-run.sh <worktree> -- ...`:

    b1:  env STAGES='build files big' bash av1harden-bench/run.sh
    b2:  env STAGES='build files speed' bash av1harden-bench/run.sh
         (each run: taskset -c 0-7 av1harden-harness decode lent FILE)
    br1: bash av1harden-bench/breakers.sh
         (its fuzz stage failed to build: cargo-afl not on the PATH)
    br2: env TESTS='--test fed' bash av1harden-bench/breakers.sh
    br3: env STAGES=tests TESTS='--test fed' bash av1harden-bench/breakers.sh
         (the fed tests as they landed; after it the block's files put
         back and its tests built anew, so that no build of the breaker
         stays fresh on the VM)
    L1 to L4: bash av1harden-bench/largest.sh
         (L1 to L3 found libaom's `av1enc` here refusing every format
         above 8 bits, 4:2:0 and 4:4:4 alike; L4 is the run of section 5)
    o1, o2: bash av1harden-bench/oracle.sh
         (o1 found the second breaker green: its error said its words as
         the debug text, not the message; o2 is the run of section 4)

`largest.sh` encodes, with the harness,

    videotestsrc num-buffers=24 pattern=smpte (and pattern=black)
      ! video/x-raw,format=Y444,width=8192,height=4352,framerate=60/1
      ! av1enc cpu-used=9 usage-profile=realtime target-bitrate=20000
      ! av1parse ! matroskamux ! filesink location=l444p8-rt.mkv
    (format=I420 for l420p8-rt.mkv)

then sets, with `hbd.py`, the `high_bitdepth` bit of each 4:4:4 file's
sequence header -- seq_profile 1, so 10 bits, which a crafted stream
says as easily -- and decodes every file three times through the graph
above, reading the process's peak. `oracle.sh` runs the two tests of the
oracle, then each with the oracle broken in the VM's copy -- a caught
panic said a refusal; the predicate loosened to any message that starts
`Panicked` -- and once more with the copy put back and built anew.

`breakers.sh` puts the base's `Cargo.lock` back, sets `dav1d = "0.11.1"`
and deletes the `set_frame_size_limit` line, then runs
`cargo test --locked -p atomos-av1-decoder` on the named tests and, for
the fuzz target, `cargo update -p dav1d --precise 0.11.1` in `fuzz/`,
`cargo afl build --bin decode_av1_stream` and

    AFL_SKIP_CPUFREQ=1 AFL_NO_AFFINITY=1 AFL_NO_STARTUP_CALIBRATION=1 \
    AFL_FORKSRV_INIT_TMOUT=60000 AFL_NO_UI=1 \
    cargo afl fuzz -i corpus/decode_av1_stream -o OUT/afl -t 2000 -V 120 \
      ./target-afl/debug/decode_av1_stream

with the four libaom seeds alone in the corpus, as it was then.

## 1. Processor time a frame, before and after (run b2)

Milliseconds of processor time a frame, median of 5 [min-max]; every run
300 frames, none copied:

| File | Before (0.11.1) | After (0.12.1, limit) | Peak, both |
| --- | --- | --- | --- |
| 1080p 8 bits | 2.13 [1.97-2.33] | 2.10 [1.93-2.27] | 46 MB |
| 2160p 8 bits | 8.97 [8.90-9.13] | 8.93 [8.53-9.33] | 134 MB |
| 2160p 10 bits | 11.97 [11.90-12.50] | 12.03 [11.77-12.37] | 244 MB |

Each pair lies within the other's spread: the wrapper's new mapping of a
code point -- a function where it had a `match` -- and the limit dav1d
checks once a frame header cost nothing measurable. adoptedoptimise's
atomos column (2.57, 8.07 and 10.60 ms on atomos-build10 under another
load) is the same element; the figures of a shared machine are compared
within one run only.

## 2. A picture past AV1's largest level (run b1)

| File | Element | Pictures | Peak | Wall | End |
| --- | --- | ---: | ---: | ---: | --- |
| 3 frames, 28,040 bytes | before | 3 | 1,310 MB | 313 ms | whole |
| 3 frames, 28,040 bytes | after | 0 | 29 MB | 7.6 ms | refused |
| 1 frame, 26,992 bytes | before | 1 | 491 MB | 333 ms | whole |
| 1 frame, 26,992 bytes | after | 0 | 29 MB | 6.5 ms | refused |

dav1d says "Frame size 16384x16384 exceeds limit 35651584" for each frame
and refuses it before a picture's memory is taken. With `max-errors` as
GStreamer sets it (-1), each refusal is a warning of the element's, and at
the end of the stream, no picture handed on, `GstVideoDecoder` ends it
with the element's error "No valid frames decoded before end of stream";
with `max-errors` 0 the first refusal is the element's error "Could not
decode stream.". The bound, 35,651,584 samples (8192 by 4352), is levels
6.0 to 6.3's `MaxPicSize`, the largest AV1 defines (its annex A.3): every
film of 8K, 7680 by 4320, fits. AV1 itself allows 65,536 by 65,536, 16
times the file's pictures; by proportion about 21 GB a stream without the
bound (extrapolated, not measured).

## 3. The reserved code points

AV1 reserves code points dav1d 1.5.1 passes on unchecked (`src/obu.c`):
colour primaries 0, 3, 13 to 21 and 23 and up, transfer characteristics
0, 3 and 19 and up, matrix coefficients 3 and 15 and up, and chroma
sample position 3. The wrapper 0.11.1 read the higher ones (primaries 23
and up, transfer 19 and up, matrix 15 and up) as unspecified already, but
had no arm for 15 of them -- primaries 0, 3 and 13 to 21, transfer 0 and
3, matrix 3, chroma sample position 3 -- and met each with
`unreachable!()` (`lib.rs` 1032, 1060, 1090 and 1112), reached from the
element's `coded()` on every picture. 0.12.1 reads every reserved one as
unspecified (`map_chroma_location` and its three siblings), which the
element hands on as an unspecified one: BT.709's colorimetry, and the
chroma site the caps say. The crate's tests (`tests/fed.rs`) write each
of the 15, and primaries 23 and 255, transfer 19 and 255, matrix 15 and
255 beside them, into the sequence header of libaom's 16 by 16 vector --
a colour description where it had none, 24 bits more -- and feed it to
the element as a demuxer hands a stream on: every picture handed on, no
error, the caps `colorimetry=bt709` and, for `chr` 3, no chroma site.

## 4. Breakers (runs br1 and br2 on atomos-build2, br3 on atomos-build16)

Each fix put back in the VM's copy of the tree -- `dav1d` 0.11.1 with its
lock, the limit's line taken out:

| Test | Before | Its failure |
| --- | --- | --- |
| `fed`: the reserved code points, a test a field | red, 4 of 4 (br2, a value a test; br3, the tables, each at its first value: `pri` 0, `trc` 0, `mtrx` 3, `chr` 3) | each element panicked at its line of 0.11.1 (1032, 1060, 1090, 1112) on the first picture, which gstreamer-rs caught, and the push that carried it was answered with an error |
| `limit` | red | a picture handed on (1 for 0) |
| `robustness`, the property | red | its new kind found `Coded(ChromaPosition, 3)` on `av1-1-b8-23-film_grain-50.ivf`: `Panicked("atomosav1decoder12: Panicked: internal error: entered unreachable code")`; the oracle before this block counted it a refusal |
| `robustness`, fix6's mutant | green | as it should be: a guard for a picture allocator to come, never a fault of this element |
| `robustness`, the oracle's two tests, a caught panic said a refusal (o2) | red | `a_panic_gstreamer_rs_caught_ends_the_run_panicked_and_never_refused`: gstreamer-rs's own `post_panic_error_message`, with what the panic said and without, read as `Refused` |
| `robustness`, the oracle's two tests, the predicate loosened to any message that starts `Panicked` (o2) | red | `an_error_of_the_stream_ends_the_run_refused_by_the_element_that_said_it`: a library's failure said `Panickedly`, no panic, read as `Panicked` |
| the fuzz target, AFL two minutes (`-t` 2000, the CI stage's environment) | 2 crashes | both at `lib.rs:1112`; the first after 833 executions and 2.4 s, the 10-bit seed changed in one byte; 20,174 executions, 168 a second, 32 inputs in the queue, 21.3 % of the map |

The first crash is the target's regression input,
`fuzz/corpus/decode_av1_stream/chroma-sample-position-3.ivf`, which the
`replay` stage runs in every gate.

## 5. The largest pictures the limit lets through (run L4)

The limit bounds the samples of a picture; how many pictures dav1d holds
at once -- its eight reference slots, the picture being decoded, a film
grain's output -- is the stream's to say. The largest a picture may be
is 8192 by 4352 at 4:4:4, three planes of 35,651,584 samples, and above
8 bits two bytes a sample, 10 bits and 12 alike: 214 MB. libaom's encoder
here takes no format above 8 bits, so the 4:4:4 files were encoded at 8
bits and their sequence header's `high_bitdepth` bit set -- every frame
decoded whole at 10 bits, as dav1d reads such a stream.

Peak of the decoding process, three runs each, all 24 pictures handed
on, none copied:

| File, 24 frames of 8192 by 4352 | Bytes | Peak | Processor time a frame |
| --- | ---: | ---: | ---: |
| 4:4:4, 10 bits, black | 9,713 | 1,711 MB | 45.4 to 45.8 ms |
| 4:4:4, 10 bits, SMPTE bars | 71,812,960 | 1,714 MB | 213.8 to 217.1 ms |
| 4:4:4, 8 bits, black | 9,713 | 885 MB | 30.0 to 31.7 ms |
| 4:4:4, 8 bits, SMPTE bars | 71,812,960 | 888 MB | 195.4 to 199.2 ms |
| 4:2:0, 8 bits, SMPTE bars | 71,762,732 | 475 MB | 183.3 to 185.0 ms |

About eight pictures' worth, the same for a file of ten kilobytes and one
of seventy megabytes: the memory follows the pictures the stream keeps,
not its bytes. libaom's realtime encoder fills some of dav1d's slots; a
stream made to fill all eight and to carry film grain holds a few
pictures more, which no run here made. So a file of a few kilobytes
within the limit still takes gigabytes, as a legal stream of level 6.3
may, and the element cannot refuse it without refusing such streams.
What ends a greedier one is the memory bound of the program the element
runs in:

- the one program meant to run it is the confined media worker of the
  player's graph and of conversions (decision 0272 point 2, decision 0296
  point 6, roadmap M22.171 and M22.214), whose play and convert plans
  both decode through it; its memory limits per plan, an address space
  as decision 0139's helpers have, are M22.214's and **not built: open**;
- until then no program links the element -- GTK's media backend, which
  autoplugs, never finds it, registered in the decoding program's
  process alone at rank none -- and a desktop app of the session is held
  by nothing of its own: only by the person's account, `user-<uid>.slice`,
  60 % of the memory and 15 % more in swap for the whole session
  (`atomos-config`'s `Shares::WITH_DESKTOP_SESSION`, measurement 0193).

## Conclusion

- The wrapper 0.12.1 removes a whole class of files that kill a player --
  15 reserved code points, the chroma sample position's two bits away in
  any stream -- and the binding 0.9.1 removes all three of decision 0272's
  divergences from dav1d's ABI.
- dav1d's frame-size limit at AV1's largest level refuses a file that says
  larger pictures in milliseconds at 29 MB; nothing AV1 defines up to its
  level 6.3, 8K included, is refused.
- The limit bounds a picture, not a stream: a file of 9,713 bytes within
  it took 1,711 MB. The memory bound of the program the element runs in
  ends a greedier stream; the media worker's, per plan, is open (M22.214).
- Neither the wrapper nor the limit costs processor time a frame.
- The robustness test sees a panic, its oracle's two ends held by tests of
  their own, and a property case reaches the reserved code points and
  pictures past the bound -- by chance, as a property does, so that the
  fed tests and the limit test are the deterministic guards. The fuzz
  target reaches the element and finds this class from its seeds within
  the CI's budget; a hang it does not judge, for the CI's judge fails on
  saved crashes alone (M0.473).
