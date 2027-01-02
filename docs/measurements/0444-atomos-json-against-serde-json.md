# 0444 -- atomos-json against serde_json 1.0.157

**Date:** 2026-12-26; the final tree measured 2026-12-27; the rows below
1.0 profiled and measured again 2026-12-28 (jsonspeed); the floats
input drawn from the one seeded stream and measured anew 2026-12-29
(codeonce, last section)
**Question:** Decision D-20261226-1648 asks adopted code to be at least as
fast as what it was adopted from. Is `atomos-json` -- serde_json 1.0.157
adopted (roadmap M3.104), every `unsafe` replaced by safe code: the string
scan's chunk index, a `&str` input's strings sliced from the input text, a
WTF-8 code point encoded into a small array, the serializer writing text
into a `String` through an `Output` trait instead of bytes and
`from_utf8_unchecked` -- at least as fast as the unchanged serde_json
1.0.157, both reading floats exactly (`float_roundtrip`, which the
workspace already turned on), in every case: reading a value from a
`&str`, a `&[u8]` and a buffered stream, reading a typed model, writing a
value compact and pretty, and a value's `Display`? And does it allocate
more?
**Answer:** **Not in every row.** On the final tree (block jsonadopt
after its first review, `crates/atomos-json/src` unchanged through ten
runs on two machines; last section but one): writing compact text or
bytes, pretty text and `Display` are faster on every input with strings
(1.12 to 1.86) and at parity on numbers alone (0.986 to 1.022); a stream
is 48 to 50 % faster on numbers alone and 0.96 to 1.10 with strings;
reading a `&str` or a `&[u8]`, into a value or typed, stays at parity,
0.975 to 1.05 -- six rows of 32 below 1.0 in both measurements (0.959 to
0.998), ten in one and eight in the other. That is within the spread of one machine
to the next: the stream's code, the same in two measurements, gave 1.087
on one machine and 0.959 on another for one input. D-20261226-1648 asks
at least 1.0 in every row, so it is not met; no `unsafe` was restored to
meet it (the coordinator's ruling of 2026-12-27). It allocates exactly as
serde_json does, and in `Display` fewer times. How it came there --
slower as adopted in four kinds of case, each traced to one change and
fixed safely -- is told in the sections below, in the order it was
measured. **Profiled again (2026-12-28, section "The rows below 1.0
profiled"):** a stream counted every byte, a `\u` escape and the writer's
escapes took more instructions, and a fraction's count saturated at each
digit; mended, in the final measurement (one shared build VM, none quiet
offered, ten rounds) a stream is 1.26 to 1.56 times as fast, a `&[u8]` at
least 1.0 in every row, writing the new escape-dense inputs up to 1.95
times. Still below 1.0 in all three final measurements: reading a `&str`
into a value from the S3 model and the CycloneDX schema and typed from
the S3 model (0.979 to 0.994), where atomos-json executes fewer
instructions than serde_json as far as profiled and its one piece of
work of its own is the check that a borrowed string's ends lie between
characters, 0.95 % of its instructions, which serde_json skips by
`unsafe` -- the coordinator's to decide. Writing the escape-mix input
falls below 1.0 in one row or another on every machine, a different row
each time (0.881 to 1.278), with fewer instructions than serde_json's.
Core's float parser, handed each number's own bytes, reads the floats at
0.83 of serde_json's speed against 0.98 to 1.01, so `src/lexical`
stays.
---

## Input and hardware

- **Machines:** atomos-build17 (runs 1 to 4, and the profiles) and
  atomos-build10 (run 5), Azure Standard_D64ads_v7 Spot, 64 vCPU AMD EPYC
  9V45, 251 GiB, Debian 13, kernel 6.12.122+deb13-cloud-amd64; Rust 1.101.0;
  the workspace's release profile (`opt-level = 3`, fat LTO, one codegen
  unit, overflow checks on) and its `-C target-cpu=x86-64-v3`. Shared
  build VMs: the load per core at the start of each run was 0.55 to 1.74
  and is said with each run below.
- **The libraries:** `atomos-json` as the lane `jsonadopt` had it staged and
  unstaged in its worktree; serde_json 1.0.157 from crates.io (checksum
  `debc07d7...eb9cc`), the oracle dev-dependency of `atomos-json`, with
  the features the workspace resolves for it in that test: `std` and
  `float_roundtrip`. Another helper was making `atomos-json` meet the
  workspace's lints while the runs were taken, so each run read a later
  state of its source (`find crates/atomos-json/src -name '*.rs' | sort |
  xargs sha256sum | sha256sum`: run 3 `eaf1caed...`, run 4 `b1373121...`,
  run 5 `819430a1...`); the ratios held across them.
- **The inputs**, the largest JSON of the workspace
  (`find crates -name '*.json' -size +200k`) and the CycloneDX data:

| Input | File | Documents | Bytes |
| --- | --- | --- | --- |
| s3-model | `crates/atomos-s3/model/s3.json`, the S3 Smithy model | 1 | 3,918,004 |
| yaml-readings | `crates/atomos-yaml/tests/fixtures/corpus/readings.json` | 1 | 388,226 (379,859 in run 1) |
| cyclonedx-bom-schema | `crates/atomos-cyclonedx/data/bom-1.7.schema.json` | 1 | 315,722 |
| jsonpath-compliance | `crates/atomos-jsonpath/tests/fixtures/compliance/cts.json` | 1 | 247,045 |
| cyclonedx-examples | every `*.json` of `crates/atomos-cyclonedx/data/examples` | 90 | 316,854 |
| floats | 100,000 numbers of 17 significant digits from 1e-10 to 1e12, a fixed sequence written by serde_json: xorshift in these runs, the workspace's one seeded stream since 2026-12-29 (last section) | 1 | 1,993,301 (1,993,395 since) |

  Of the S3 model's 3.9 MB, 1.78 MB are the bytes of 43,907 strings, of
  which 1,186 strings, 1.13 MB, hold an escape; the YAML readings hold
  21,478 strings, the schema 8,526, the compliance suite 9,846, with 315,
  124 and 610 escapes. The floats hold no string.

Since these runs, the test reads four of the six inputs: the YAML
readings and the JSONPath compliance suite are other crates' test
fixtures, which a crate's tests may not read (C-DATA-1, CONTRIBUTING
§5d rule 7); the figures for them above were taken before they were
taken out.

## Method

`crates/atomos-json/tests/measured.rs` holds both measurements, each
ignored (CONTRIBUTING.md §5d rule 33):

```
cargo test --locked --release -p atomos-json --test measured -- --ignored --nocapture --test-threads=1
```

run on a build VM, from a checkout of the commit, five times. Each case
first holds both libraries to the same result -- the same value written to
the same text, the same typed model, the same compact and pretty text, a
`Display` equal to the compact text -- and is then timed: three passes of
each library to warm, then 41 samples of each, taken alternately and with
the library that goes first changing from sample to sample, so that load
and drift reach both alike. A sample is the own time of the thread
(`atomos_testkit::own_time`: the clock less what the thread waited for a
processor) over as many passes as fill 20 ms; a pass reads or writes every
document of the input once and drops what it made. A row's figure is the
median sample, in MB/s (10^6 bytes a second) of the bytes the case reads
or, for a writer, writes. The typed models: S3's shapes with their kind,
members, input, output, errors and documentation, borrowed as `Cow<str>`,
the other traits passed over; the CycloneDX schema's nodes with `$ref`,
`type`, `title`, `description`, `properties`, `definitions`, `items`,
`required`, `oneOf`, `anyOf` and `allOf`, every string owned.

**Allocations** are counted outside the repository: `atomos-json` forbids
`unsafe` and a global allocator is an `unsafe impl GlobalAlloc`. A scratch
crate in the lane's temporary directory, never committed, copied the
crate's source, depended on it and on serde_json 1.0.157 with
`float_roundtrip`, and counted every call of a global allocator that
hands each on to `System` over the second of two passes of each case
(`cargo run --offline --release -p counter -- inputs` on atomos-build17
and atomos-build12, the workspace's lock copied, release profile and
target CPU as the workspace's). Both copies gave the same counts.

**The causes** were found from a profile of the same test binary built
with symbols (`CARGO_PROFILE_RELEASE_STRIP=none
CARGO_PROFILE_RELEASE_DEBUG=line-tables-only`), each test run alone under
`perf record -F 2999` on atomos-build17 and read with `perf report
--no-children --sort symbol` and `--sort sym,srcline`. Both libraries run
the same number of passes in a test, so their samples compare as their
times.

## Results as adopted, before the fixes

The median of runs 1, 3, 4 and 5 of each library's median MB/s, and the
ratio of atomos-json's throughput to serde_json's in each run (above 1:
atomos-json is faster). Run 2 ran at a load of 1.2 to 2.1 per core and is
shown but not counted. Loads per core at the start: run 1 1.06, run 2
1.20, run 3 0.55, run 4 0.48, run 5 1.74. The input of numbers alone is
the control: where neither strings nor objects are involved, the two
libraries agree within 1 %.

| Case | Input | Bytes | atomos-json MB/s | serde_json MB/s | Ratio, median | Ratios, runs 1 to 5 |
| --- | --- | --- | --- | --- | --- | --- |
| from_str value | s3-model | 3,918,004 | 789 | 829 | 0.950 | 0.947 0.969 0.952 0.956 0.935 |
| from_str value | yaml-readings | 388,226 | 248 | 260 | 0.950 | 0.960 0.959 0.947 0.953 0.943 |
| from_str value | cyclonedx-bom-schema | 315,722 | 422 | 440 | 0.962 | 0.963 1.052 0.960 0.961 0.964 |
| from_str value | jsonpath-compliance | 247,045 | 290 | 309 | 0.939 | 0.943 0.966 0.935 0.944 0.935 |
| from_str value | cyclonedx-examples | 316,854 | 666 | 697 | 0.950 | 0.948 0.954 0.947 0.964 0.951 |
| from_str value | floats | 1,993,301 | 428 | 428 | 1.000 | 1.004 1.026 1.001 0.998 0.999 |
| from_slice value | s3-model | 3,918,004 | 696 | 696 | 1.002 | 0.990 0.991 0.994 1.009 1.012 |
| from_slice value | yaml-readings | 388,226 | 200 | 206 | 0.970 | 0.965 0.972 0.972 0.972 0.968 |
| from_slice value | cyclonedx-bom-schema | 315,722 | 345 | 346 | 0.992 | 0.981 0.973 0.997 0.998 0.988 |
| from_slice value | jsonpath-compliance | 247,045 | 224 | 227 | 0.983 | 0.976 0.972 0.975 0.990 1.006 |
| from_slice value | cyclonedx-examples | 316,854 | 473 | 479 | 0.982 | 0.968 0.962 1.002 0.985 0.979 |
| from_slice value | floats | 1,993,301 | 411 | 423 | 0.986 | 0.992 1.029 0.988 0.952 0.984 |
| from_reader value | s3-model | 3,918,004 | 341 | 316 | 1.126 | 1.000 1.232 1.143 1.160 1.109 |
| from_reader value | yaml-readings | 388,226 | 155 | 160 | 0.973 | 1.005 1.050 0.975 0.971 0.951 |
| from_reader value | cyclonedx-bom-schema | 315,722 | 231 | 225 | 1.026 | 0.994 1.090 1.024 1.037 1.028 |
| from_reader value | jsonpath-compliance | 247,045 | 180 | 172 | 1.069 | 1.022 1.112 1.066 1.071 1.086 |
| from_reader value | cyclonedx-examples | 316,854 | 243 | 241 | 1.002 | 1.021 1.120 0.993 1.010 0.975 |
| from_reader value | floats | 1,993,301 | 182 | 231 | 0.857 | 0.974 0.764 0.762 0.819 0.896 |
| from_str typed | s3-model | 3,918,004 | 1,529 | 1,584 | 0.956 | 0.911 0.989 0.982 0.970 0.943 |
| from_str typed | cyclonedx-bom-schema | 315,722 | 603 | 630 | 0.958 | 0.950 0.956 0.943 0.972 0.966 |
| from_slice typed | s3-model | 3,918,004 | 1,418 | 1,383 | 0.994 | 0.963 0.974 1.026 1.027 0.917 |
| from_slice typed | cyclonedx-bom-schema | 315,722 | 507 | 508 | 0.988 | 0.979 0.958 0.998 0.998 0.978 |
| to_string value | s3-model | 1,975,228 | 1,107 | 1,269 | 0.903 | 0.908 0.850 0.859 0.897 0.932 |
| to_string value | yaml-readings | 387,720 | 996 | 1,117 | 0.905 | 0.914 0.908 0.895 0.879 0.936 |
| to_string value | cyclonedx-bom-schema | 229,588 | 1,367 | 1,574 | 0.869 | 0.899 0.854 0.867 0.870 0.865 |
| to_string value | jsonpath-compliance | 128,699 | 927 | 1,067 | 0.873 | 0.899 0.921 0.867 0.868 0.879 |
| to_string value | cyclonedx-examples | 256,698 | 1,677 | 1,989 | 0.843 | 0.863 0.884 0.839 0.834 0.848 |
| to_string value | floats | 1,993,301 | 1,094 | 1,095 | 0.996 | 1.002 1.009 0.996 0.996 0.993 |
| to_vec value | s3-model | 1,975,228 | 952 | 1,082 | 0.911 | 0.909 0.887 0.856 0.955 0.912 |
| to_vec value | yaml-readings | 387,720 | 967 | 1,073 | 0.880 | 0.933 0.910 0.896 0.864 0.826 |
| to_vec value | cyclonedx-bom-schema | 229,588 | 1,363 | 1,583 | 0.883 | 0.900 0.868 0.867 0.856 0.967 |
| to_vec value | jsonpath-compliance | 128,699 | 918 | 1,064 | 0.880 | 0.906 0.924 0.860 0.861 0.899 |
| to_vec value | cyclonedx-examples | 256,698 | 1,583 | 1,862 | 0.849 | 0.857 0.882 0.845 0.844 0.853 |
| to_vec value | floats | 1,993,301 | 949 | 958 | 0.996 | 1.004 1.004 0.996 0.996 0.972 |
| to_string_pretty value | s3-model | 2,985,547 | 758 | 893 | 0.916 | 0.800 0.971 0.981 0.914 0.918 |
| to_string_pretty value | yaml-readings | 663,796 | 1,066 | 1,100 | 0.957 | 0.993 1.001 0.969 0.945 0.877 |
| to_string_pretty value | cyclonedx-bom-schema | 320,331 | 1,214 | 1,268 | 0.946 | 0.906 0.894 0.998 0.985 0.836 |
| to_string_pretty value | jsonpath-compliance | 246,478 | 1,020 | 1,087 | 0.958 | 0.971 0.932 0.944 0.907 0.983 |
| to_string_pretty value | cyclonedx-examples | 317,917 | 1,288 | 1,479 | 0.883 | 0.803 0.946 0.985 0.940 0.826 |
| to_string_pretty value | floats | 2,293,302 | 979 | 974 | 1.004 | 1.007 1.008 1.002 0.990 1.007 |
| Display value | s3-model | 1,975,228 | 624 | 799 | 0.836 | 0.796 0.702 0.750 0.876 0.927 |
| Display value | yaml-readings | 387,720 | 582 | 802 | 0.728 | 0.717 0.684 0.736 0.722 0.733 |
| Display value | cyclonedx-bom-schema | 229,588 | 766 | 1,133 | 0.704 | 0.657 0.666 0.712 0.695 0.766 |
| Display value | jsonpath-compliance | 128,699 | 440 | 746 | 0.595 | 0.571 0.587 0.587 0.610 0.604 |
| Display value | cyclonedx-examples | 256,698 | 983 | 1,473 | 0.673 | 0.677 0.664 0.664 0.670 0.750 |
| Display value | floats | 1,993,301 | 872 | 881 | 0.987 | 1.014 0.973 0.976 0.998 0.932 |

### Allocations

Calls of the allocator in one pass, and the bytes they asked for
(`realloc` counted with the bytes it grew by). atomos-json and serde_json
gave the same three figures in every case but `Display`:

| Case | s3-model | yaml-readings | cyclonedx-bom-schema | jsonpath-compliance | cyclonedx-examples | floats |
| --- | --- | --- | --- | --- | --- | --- |
| from_str value, from_slice value | 58,930 + 105 re; 10,257,663 B | 26,672 + 204; 2,844,789 | 10,120 + 70; 1,095,975 | 13,560 + 188; 1,543,461 | 8,007 + 35; 1,001,275 | 195 + 15; 4,225,344 |
| from_reader value | 58,931 + 110; 10,242,815 | 26,673 + 207; 2,852,757 | 10,121 + 74; 1,103,719 | 13,561 + 191; 1,551,701 | 8,182 + 368; 1,928,037 | 196 + 15; 4,233,536 |
| from_str typed, from_slice typed | 5,302 + 10; 2,002,741 | | 4,071 + 3; 759,050 | | | |
| to_string value, to_vec value | 1 + 14; 2,097,152 | 1 + 12; 524,288 | 1 + 11; 262,144 | 1 + 10; 131,072 | 90 + 275; 434,684 | 1 + 14; 2,097,152 |
| to_string_pretty value | 1 + 15; 4,194,304 | 1 + 13; 1,048,576 | 1 + 12; 524,288 | 1 + 11; 262,144 | 90 + 331; 532,408 | 1 + 15; 4,194,304 |
| Display value, atomos-json | 1 + 18; 2,097,152 | 1 + 15; 507,904 | 1 + 14; 368,640 | 1 + 13; 180,224 | 90 + 557; 430,196 | 1 + 18; 2,883,584 |
| Display value, serde_json | 1 + 14; 2,080,768 | 1 + 13; 692,224 | 1 + 12; 456,704 | 1 + 10; 131,072 | 90 + 278; 431,724 | 1 + 15; 3,866,624 |

(run 1's yaml-readings, 379,859 bytes, counted 26,071 + 204 and 2,799,872
bytes for a read, the same for both.)

### Where the time goes

**Writing.** In the profile of the writing test (93,400 samples), the
function every string is written by -- `Serializer::serialize_str`, into
which `format_escaped_str` and its contents are inlined -- took 11.71 % of
the samples in atomos-json's compact writer and 9.51 % in serde_json's,
23 % more; the value's walk (`Value::serialize`) 10.04 % against 9.81 %.
The string accounts for 2.20 of the 2.43 points between them. By source
line, atomos-json's loop over a string's bytes -- `for (index, &byte) in
value.as_bytes().iter().enumerate()`, the table's look-up and the test
for an escape, and the slice iterator's and `Enumerate`'s steps the loop
inlines -- took 8.0 % against 6.9 % for serde_json's `while i <
bytes.len()` with the same look-up. Pretty writing shows the same
(`serialize_str` 3.63 % against 2.98 %). Escapes are too rare in most
inputs (124 in the schema) for their writing to matter; the scan is paid
on every byte of every string.

**`Display`.** atomos-json's `serialize_str` and walk for `Display` took
4.44 % and 4.35 % against serde_json's 3.97 % and 3.37 %, and
`<String as fmt::Write>::write_str`, through which `Written` hands on each
fragment, 2.14 % against 0.75 % for serde_json's whole `WriterFormatter`.
serde_json 1.0.157's `WriterFormatter` keeps a buffer of 128 bytes and
flushes it to the `Formatter` when full; `Written` has none.

**Reading.** In the profile of the reading test, atomos-json's way from
the end of a string to the value -- `SliceRead::parse_str_place`, a
function of its own that both readers call and that returns the string's
place through memory, then `SliceRead::parse_str`, `StrRead::parse_str`
and `as_str` -- took 2.78 % of the samples against 2.08 % for serde_json's
`parse_str` of both readers, inlined with `parse_str_bytes`, and its
`as_str`. The scan for the string's end (`skip_to_escape`, the chunk index
replaced) took 2.88 % against 2.82 %, which is equal. A `&str`'s string
with an escape is checked as UTF-8 again in atomos-json (`as_str` on the
scratch), which serde_json skipped; `core::str::from_utf8` took 3.17 % of
both libraries together and is not split by caller in a profile without
call graphs. The reader of a stream is faster: atomos-json's
`LineColIterator` no longer keeps the byte offset of the line's start
(the stream deserializer that read it is not adopted), and serde_json's
`LineColIterator::next` alone took 3.58 %.

## Results after the fixes

The same test on the source with the three fixes (`find . -name '*.rs' |
sort | xargs sha256sum | sha256sum` in `crates/atomos-json/src`: run 8
`9a29357f...`, run 9 `af1202d2...`, run 10 `68699690...`, the lane's other
edits continuing between them), three runs: run 8 on atomos-build7 at a
load of 2.32 per core, run 9 on atomos-build3 at 0.12, run 10 on
atomos-build16 at 2.13. The median of the three runs' median MB/s, and the
ratio in each run.

| Case | Input | Bytes | atomos-json MB/s | serde_json MB/s | Ratio, median | Ratios, runs 8 to 10 |
| --- | --- | --- | --- | --- | --- | --- |
| from_str value | s3-model | 3,918,004 | 905 | 914 | 0.997 | 1.011 0.997 0.990 |
| from_str value | yaml-readings | 388,226 | 271 | 276 | 0.978 | 0.963 0.978 0.981 |
| from_str value | cyclonedx-bom-schema | 315,722 | 470 | 471 | 0.999 | 1.024 0.994 0.999 |
| from_str value | jsonpath-compliance | 247,045 | 306 | 315 | 0.979 | 1.010 0.979 0.972 |
| from_str value | cyclonedx-examples | 316,854 | 794 | 805 | 0.988 | 1.012 0.988 0.985 |
| from_str value | floats | 1,993,301 | 327 | 314 | 0.992 | 0.976 0.992 1.041 |
| from_slice value | s3-model | 3,918,004 | 770 | 769 | 1.002 | 1.035 0.993 1.002 |
| from_slice value | yaml-readings | 388,226 | 220 | 221 | 0.996 | 0.958 0.996 0.998 |
| from_slice value | cyclonedx-bom-schema | 315,722 | 379 | 378 | 1.002 | 0.975 1.005 1.002 |
| from_slice value | jsonpath-compliance | 247,045 | 284 | 286 | 0.995 | 0.995 0.995 0.996 |
| from_slice value | cyclonedx-examples | 316,854 | 390 | 392 | 0.999 | 0.999 1.001 0.994 |
| from_slice value | floats | 1,993,301 | 294 | 301 | 0.979 | 0.975 0.983 0.979 |
| from_reader value | s3-model | 3,918,004 | 373 | 300 | 1.245 | 1.252 1.237 1.245 |
| from_reader value | yaml-readings | 388,226 | 169 | 164 | 1.030 | 1.060 0.970 1.030 |
| from_reader value | cyclonedx-bom-schema | 315,722 | 253 | 239 | 1.069 | 1.198 1.069 1.058 |
| from_reader value | jsonpath-compliance | 247,045 | 227 | 209 | 1.087 | 1.168 1.079 1.087 |
| from_reader value | cyclonedx-examples | 316,854 | 162 | 148 | 1.091 | 1.091 1.070 1.100 |
| from_reader value | floats | 1,993,301 | 121 | 142 | 0.851 | 0.882 0.766 0.851 |
| from_str typed | s3-model | 3,918,004 | 976 | 1,000 | 0.979 | 1.020 0.979 0.976 |
| from_str typed | cyclonedx-bom-schema | 315,722 | 467 | 465 | 1.003 | 1.015 0.998 1.003 |
| from_slice typed | s3-model | 3,918,004 | 899 | 914 | 0.984 | 0.982 0.993 0.984 |
| from_slice typed | cyclonedx-bom-schema | 315,722 | 362 | 363 | 1.003 | 1.003 1.004 1.000 |
| to_string value | s3-model | 1,975,228 | 474 | 364 | 1.304 | 1.227 1.427 1.304 |
| to_string value | yaml-readings | 387,720 | 834 | 668 | 1.194 | 1.099 1.194 1.250 |
| to_string value | cyclonedx-bom-schema | 229,588 | 1,356 | 859 | 1.578 | 1.767 1.489 1.578 |
| to_string value | jsonpath-compliance | 128,699 | 1,110 | 962 | 1.118 | 1.118 1.069 1.153 |
| to_string value | cyclonedx-examples | 256,698 | 1,898 | 1,073 | 1.769 | 1.790 1.769 1.479 |
| to_string value | floats | 1,993,301 | 757 | 762 | 0.995 | 0.995 0.993 1.001 |
| to_vec value | s3-model | 1,975,228 | 524 | 374 | 1.358 | 1.204 1.358 1.399 |
| to_vec value | yaml-readings | 387,720 | 829 | 668 | 1.074 | 1.010 1.074 1.241 |
| to_vec value | cyclonedx-bom-schema | 229,588 | 2,191 | 1,221 | 1.680 | 1.680 1.485 1.794 |
| to_vec value | jsonpath-compliance | 128,699 | 732 | 667 | 1.097 | 1.137 1.069 1.097 |
| to_vec value | cyclonedx-examples | 256,698 | 1,549 | 814 | 1.861 | 1.832 1.902 1.861 |
| to_vec value | floats | 1,993,301 | 743 | 744 | 0.994 | 0.998 0.994 0.991 |
| to_string_pretty value | s3-model | 2,985,547 | 501 | 413 | 1.185 | 1.087 1.185 1.213 |
| to_string_pretty value | yaml-readings | 663,796 | 796 | 682 | 1.139 | 1.139 1.007 1.167 |
| to_string_pretty value | cyclonedx-bom-schema | 320,331 | 1,492 | 1,116 | 1.296 | 1.296 1.224 1.337 |
| to_string_pretty value | jsonpath-compliance | 246,478 | 729 | 670 | 1.086 | 1.086 1.040 1.088 |
| to_string_pretty value | cyclonedx-examples | 317,917 | 1,191 | 821 | 1.450 | 1.498 1.450 1.279 |
| to_string_pretty value | floats | 2,293,302 | 805 | 780 | 1.001 | 1.033 1.001 0.979 |
| Display value | s3-model | 1,975,228 | 479 | 410 | 1.167 | 1.159 1.255 1.167 |
| Display value | yaml-readings | 387,720 | 740 | 619 | 1.192 | 1.046 1.192 1.195 |
| Display value | cyclonedx-bom-schema | 229,588 | 2,028 | 1,219 | 1.663 | 1.486 1.719 1.663 |
| Display value | jsonpath-compliance | 128,699 | 678 | 571 | 1.229 | 1.229 1.310 1.188 |
| Display value | cyclonedx-examples | 256,698 | 1,515 | 951 | 1.567 | 1.567 1.593 1.498 |
| Display value | floats | 1,993,301 | 731 | 691 | 1.058 | 1.095 0.940 1.058 |

The changes, in `crates/atomos-json/src`:

- **ser.rs:** `format_escaped_str_contents` finds the next byte to escape
  with `next_escaped`, Mycroft's test for a zero byte over eight bytes at a
  time (the test the slice reader's `skip_to_escape` applies), the bytes
  of a string's tail one at a time by the escape table.
- **value/mod.rs:** `Written` gathers whole fragments in 512 bytes and
  hands them to the formatter checked as UTF-8 (a check that cannot fail,
  at most 512 bytes a call); a fragment that does not fit goes through
  `write_beyond`, cold and apart, so that the path nearly every fragment
  takes is inlined. With 128 bytes and the full path in the same function,
  as first written, `Display` was still 6 to 42 % slower in two runs
  (0.58 to 0.94) and on the floats 23 % slower: the profile showed
  `Written::write_str` as a function of its own (2.01 % of the samples
  against 0.60 % for serde_json's `write_all`) and `from_utf8` at 0.55 %.
- **read.rs:** `parse_str_place` is `#[inline(always)]`; in the profile
  after it the strings' readers and `as_str` took what serde_json's took
  (0.83, 0.74 and 0.69 % of the samples against 0.86, 0.71 and 0.63 %).

Allocations after the fixes are the table above's in every case but
`Display`, which now asks for fewer: 1 + 12 calls and 2,066,432 bytes on
s3-model (serde_json 1 + 14, 2,080,768), 1 + 10 and 524,288 on
yaml-readings (1 + 13, 692,224), 1 + 9 and 262,144 on the schema (1 + 12,
456,704), 1 + 8 and 131,072 on the compliance suite (1 + 10, 131,072),
90 + 110 and 430,434 on the examples (90 + 278, 431,724), 1 + 12 and
2,068,480 on the floats (1 + 15, 3,866,624).


### After the deserializer's steps were inlined

`peek`, `peek_or_null`, `eat_char`, `next_char` and `parse_whitespace` of
`de.rs` marked `#[inline]`, the readers measured once more by this test
(`every_reader_reads_what_serde_json_reads_and_is_timed_beside_it`, one
run, atomos-build11, 2026-12-27 01:13 CET, load per core 1.37 to 1.52):

| Reading | Inputs | Ratio |
| --- | --- | --- |
| a stream (`from_reader`) | all six | 1.061 to 1.471 (floats 1.471) |
| a `&str` (`from_str`), a value | all six | 0.978 to 1.009 |
| a `&[u8]` (`from_slice`), a value | all six | 0.979 to 1.004 |
| typed, `&str` and `&[u8]` | s3-model, cyclonedx-bom-schema | 0.973 to 1.010 |

The stream of numbers alone, 12 to 23 % slower before, is 47 % faster:
item 3 below is closed by it. Reading a `&str` or a `&[u8]` stays up to
2.7 % slower on some inputs (s3-model 0.984 and 0.979, jsonpath-compliance
0.978 and 0.982, typed cyclonedx-bom-schema from a `&str` 0.973), the
price item 2 names; one run on a shared machine, within the spread of
about 3 %, but below 1 on most of the `&str` cases, so D-20261226-1648 is
not yet met for them.

## The final tree

What changed after the section above, in the block's first fix round
(2026-12-27), and how each was measured by the same test, five runs each:

- **Places in characters** (C-REFUSALS-1): a refusal names atomos's one
  place type, its column in characters. Counted in the stream's counter
  for every byte, with a branch, it made reading a stream slower than
  serde_json on every input (atomos-build18, 09:41 to 09:45 UTC: medians
  0.93 to 0.97); counted with no branch it stayed so on every input with
  strings (0.92 to 0.94, build20), numbers alone 1.18. Now the counter counts bytes as upstream's does, and the
  bytes that continue a character -- inside a string alone -- are counted
  by the string's reader in a register and handed over when the string
  ends: 1.08 to 1.54 on build20, 09:55 to 09:59 UTC.
- **A `&str`'s string with escapes** is decoded into a `String` of the
  reader's own, text without a second check, where it was copied as bytes
  and checked as UTF-8 again (item 2 below); a string's scratch is emptied
  at its first escape, not before every string.

The final source (`find . -name '*.rs' | sort | xargs sha256sum |
sha256sum` in `crates/atomos-json/src` on the machine: `da98b537...`,
the same before the first run and after the last of each measurement;
the block's final tree differs from it by one line alone, unreachable,
taken out of the canonical form's placing of a refusal, which no case
here runs), measured twice: on atomos-build21, 10:02 to 10:07 UTC, at a load per core
of 0.65 to 1.68, and on atomos-build15, 10:10 to 10:15 UTC, at 1.21 to
2.09 -- shared machines, neither quiet. A row's ratio is the median of
its five runs' medians; a ratio below 1.0 in bold.

| Case | Input | Bytes | Ratio, median (build21) | Ratios, runs 1 to 5 | Ratio, median (build15) | Ratios, runs 1 to 5 |
| --- | --- | --- | --- | --- | --- | --- |
| from_str value | s3-model | 3,918,004 | **0.997** | 1.038 0.999 0.941 0.989 0.997 | **0.985** | 0.985 1.066 1.058 0.981 0.956 |
| from_str value | cyclonedx-bom-schema | 315,722 | **0.989** | 0.948 0.989 0.986 0.996 1.003 | **0.998** | 1.003 0.998 1.001 0.992 0.990 |
| from_str value | cyclonedx-examples | 316,854 | 1.001 | 0.998 0.997 1.002 1.001 1.005 | 1.002 | 0.992 1.008 1.002 0.977 1.008 |
| from_str value | floats | 1,993,301 | 1.026 | 1.026 0.945 1.026 1.017 1.030 | **0.998** | 1.020 1.001 0.998 0.985 0.992 |
| from_slice value | s3-model | 3,918,004 | **0.988** | 0.982 0.988 0.998 0.980 0.992 | **0.988** | 0.988 0.984 0.937 1.000 0.993 |
| from_slice value | cyclonedx-bom-schema | 315,722 | 1.002 | 1.006 1.002 1.002 0.981 0.977 | **0.998** | 1.007 0.998 0.994 1.029 0.997 |
| from_slice value | cyclonedx-examples | 316,854 | **0.975** | 0.963 1.006 1.001 0.974 0.975 | **0.987** | 1.003 0.965 0.980 1.029 0.987 |
| from_slice value | floats | 1,993,301 | **0.978** | 0.962 0.998 0.973 1.020 0.978 | 1.014 | 1.014 1.031 1.019 0.987 0.986 |
| from_reader value | s3-model | 3,918,004 | 1.104 | 1.113 1.106 1.060 1.104 1.095 | 1.102 | 1.080 1.102 1.137 1.083 1.135 |
| from_reader value | cyclonedx-bom-schema | 315,722 | 1.024 | 1.032 1.024 1.004 1.051 1.010 | 1.028 | 1.028 1.031 0.987 1.006 1.048 |
| from_reader value | cyclonedx-examples | 316,854 | **0.959** | 0.956 0.976 0.957 0.977 0.959 | **0.988** | 0.988 1.004 0.991 0.934 0.967 |
| from_reader value | floats | 1,993,301 | 1.484 | 1.473 1.576 1.465 1.613 1.484 | 1.503 | 1.459 1.620 1.606 1.503 1.477 |
| from_str typed | s3-model | 3,918,004 | **0.982** | 0.982 0.994 0.987 0.980 0.950 | **0.980** | 0.978 0.971 1.005 0.980 0.984 |
| from_str typed | cyclonedx-bom-schema | 315,722 | 1.002 | 1.000 1.002 0.997 1.006 1.002 | 1.015 | 0.997 1.022 1.041 1.015 1.000 |
| from_slice typed | s3-model | 3,918,004 | 1.007 | 1.007 1.013 1.002 1.012 0.994 | 1.010 | 1.010 0.997 1.011 1.016 0.996 |
| from_slice typed | cyclonedx-bom-schema | 315,722 | 1.045 | 1.109 1.045 1.090 1.029 1.024 | 1.030 | 1.040 1.030 1.050 1.021 1.009 |
| to_string value | s3-model | 1,975,228 | 1.254 | 1.169 1.262 1.254 1.174 1.291 | 1.245 | 1.465 1.245 1.202 1.253 1.220 |
| to_string value | cyclonedx-bom-schema | 229,588 | 1.819 | 1.498 1.829 1.765 1.819 1.839 | 1.725 | 1.725 1.697 1.725 1.795 1.772 |
| to_string value | cyclonedx-examples | 256,698 | 1.655 | 1.477 1.603 1.778 1.655 1.823 | 1.754 | 1.857 1.754 1.470 1.890 1.669 |
| to_string value | floats | 1,993,301 | **0.997** | 0.989 0.997 0.994 1.000 1.006 | 1.003 | 1.003 1.011 1.014 1.000 0.996 |
| to_vec value | s3-model | 1,975,228 | 1.222 | 1.153 1.392 1.201 1.222 1.558 | 1.261 | 1.875 1.261 1.232 1.403 1.195 |
| to_vec value | cyclonedx-bom-schema | 229,588 | 1.792 | 1.471 1.833 1.792 1.685 1.800 | 1.807 | 1.807 1.699 1.787 1.907 1.819 |
| to_vec value | cyclonedx-examples | 256,698 | 1.742 | 1.872 1.476 1.760 1.742 1.427 | 1.780 | 1.842 1.664 1.876 1.780 1.725 |
| to_vec value | floats | 1,993,301 | 1.001 | 1.000 1.008 1.001 0.996 1.011 | 1.008 | 1.016 1.000 1.010 1.008 0.997 |
| to_string_pretty value | s3-model | 2,985,547 | 1.122 | 1.090 1.158 1.122 1.099 1.142 | 1.162 | 1.230 1.108 1.162 1.194 1.095 |
| to_string_pretty value | cyclonedx-bom-schema | 320,331 | 1.260 | 1.241 1.409 1.254 1.356 1.260 | 1.355 | 1.355 1.410 1.322 1.332 1.387 |
| to_string_pretty value | cyclonedx-examples | 317,917 | 1.321 | 1.264 1.321 1.412 1.348 1.303 | 1.399 | 1.453 1.344 1.505 1.399 1.372 |
| to_string_pretty value | floats | 2,293,302 | **0.995** | 0.975 0.995 0.995 0.998 1.004 | 1.002 | 1.002 0.999 1.021 0.990 1.013 |
| Display value | s3-model | 1,975,228 | 1.331 | 1.382 1.331 1.257 1.219 1.375 | 1.266 | 1.426 1.223 1.178 1.424 1.266 |
| Display value | cyclonedx-bom-schema | 229,588 | 1.856 | 1.856 1.844 2.123 1.661 2.100 | 1.781 | 1.781 1.842 1.770 1.757 1.802 |
| Display value | cyclonedx-examples | 256,698 | 1.831 | 1.792 1.791 1.855 1.831 1.980 | 1.818 | 1.791 1.808 1.820 1.818 1.887 |
| Display value | floats | 1,993,301 | **0.986** | 0.940 1.088 0.986 0.962 1.092 | 1.022 | 1.053 0.953 1.022 1.056 0.934 |

Below 1.0 in both measurements: reading a `&str` into a value from the S3
model (0.997, 0.985) and the CycloneDX schema (0.989, 0.998), typed from
the S3 model (0.982, 0.980); a `&[u8]` from the S3 model (0.988, 0.988)
and the CycloneDX examples (0.975, 0.987); a stream of the CycloneDX
examples (0.959, 0.988). The stream's case shows the spread: its code did
not change between the run on build20 above (1.087) and these.

The inputs are four, where the sections above had six: the YAML readings
and the JSONPath compliance suite were other crates' test fixtures, which
a crate's own test does not read (C-DATA-1), and were dropped before this
measurement.

## The rows below 1.0 profiled (jsonspeed, 2026-12-28)

The lane jsonspeed (roadmap M3.333) profiled the rows below 1.0 of the
section above, mended what the profile showed was more work than
serde_json's, and measured again; the review archreview-r96 (R96-9) added
three things to measure: the escape-dense inputs, core's float parser in
place of `src/lexical`, and the cost of the counts mended to hold in the
shipped profile.

**How it was profiled.** The build VMs give a guest no hardware counters
(`perf stat -e cycles` is not supported there), so the profile counts
instructions: a driver of the two libraries, built from the same source
with symbols in the workspace's release profile and target CPU and kept in
the lane's temporary directory, never committed, ran each case a fixed
number of passes under `valgrind --tool=cachegrind --branch-sim=yes`
(instructions, conditional branches and simulated mispredictions, by
function and by source line through `cg_annotate`), and `perf record -e
cpu-clock` gave the share of time by function. The same instructions on
both sides, the same simulated cache misses (reading the S3 model from a
`&str`: 990,184 and 989,696 data misses of the first level) and a ratio
below 1.0 mean the cause is not work this code does more.

**The new inputs** (R96-9 item 3), synthetic and written by serde_json as
the floats are: `escapes-control`, one string of 2^20 control characters,
each of the 32 in turn, five written by a short escape and the others by
`\u` and four hexadecimal digits (5,636,100 bytes); `escapes-marks`, 10,000
strings of 64 quotation marks and reverse solidi (1,310,001 bytes);
`escapes-mix`, 10,000 strings of text with an escape every few characters
and characters beyond ASCII between them, as a description or a log line
holds them (1,288,891 bytes).

**What the profile found, and what changed:**

- **A stream counted every byte.** The stream reader executed 12.6 % more
  instructions than serde_json's on the CycloneDX examples: a string's
  continuation bytes were counted byte by byte with a checked addition,
  which does not vectorise under the profile's overflow checks, and the
  next byte was a call. Now a string's continuation bytes are counted once
  the string has ended, over the decoded bytes, by a wrapping sum the
  compiler vectorises, and only an escape that decoded to more than one
  byte is counted apart; the next byte is inlined. 174.0 million
  instructions against serde_json's 211.6 million on the examples; a
  stream is 1.27 to 1.53 times as fast in the final measurement.
- **A `\u` escape decoded its digits from one table** and pushed even an
  ASCII code point through the general encoder. Now two literal tables,
  the second's values 16 times the first's, as upstream's are, and an
  ASCII code point is pushed as its byte. Reading `escapes-control` from a
  `&[u8]`: 490.9 million instructions against 511.7 million, from 7.9 %
  more.
- **The writer took each escaped byte through the scan again** and wrote
  an escape through a slice whose length the compiler did not know. The
  first measurement of the escape-dense rows (atomos-build8, five rounds,
  the readers already mended) had every writer row of them below 1.0,
  0.51 to 0.86. Now a run of escaped bytes is written byte by byte without
  entering the scan again (R96-9 item 3), and each escape is a slice of a
  known length, a control character's from a table at six times its value,
  any other's from one at twice it, chosen by one branch: writing
  `escapes-control` 429.7 million instructions against 465.4 million,
  `escapes-marks` 296.2 against 340.3, the simulated mispredictions equal
  to serde_json's.
- **The count of a fraction's digits** saturated at each digit since it
  was mended to hold in the shipped profile (R96-9 item 1), and reading
  floats fell below 1.0 in both final measurements of the tree with it,
  though it executed fewer instructions than serde_json (246.8 million
  against 252.1 million from a `&str`) with fewer mispredictions. The
  count is now an `i64`, which no input overflows; a written exponent is
  added to it there and the sum saturated once, in the function that
  makes the float (bounding the count before the exponent was added read
  `0.`, 2^31 + 1 zeros, a one and `e2147483647` as 0.1, not 0.001, as the
  lane's review found). Both trees built in turn, first on atomos-build18
  (five rounds each, load 2 to 3 per core): from a `&str` 0.920 (0.913 to
  0.946) with the saturating count and 1.036 (1.029 to 1.045) with the
  wide one, from a `&[u8]` 1.007 and 1.037; then on the final tree, with
  the final measurement below (atomos-build7, ten rounds each): from a
  `&str` 0.956 (0.930 to 0.971) against 0.984 (0.959 to 1.008), from a
  `&[u8]` 0.960 (0.949 to 0.979) against 1.008 (0.965 to 1.020).

**Core's float parser** (R96-9 item 2). `str::parse::<f64>` in place of
`src/lexical`, in a build of the final tree for the measurement alone,
never staged: a `&str`'s and a `&[u8]`'s reader keep where a number
starts, scan its fraction and exponent without counting them, and hand
core the number's own bytes; a stream keeps `src/lexical`. Built in turn
with the final tree and measured with the final measurement below
(atomos-build7, ten rounds each): reading the floats at 0.831 (0.744 to
0.840) of serde_json's speed from a `&str` and 0.833 (0.764 to 0.845)
from a `&[u8]`, against 0.984 (0.959 to 1.008) and 1.008 (0.965 to
1.020) with `src/lexical`; the ranges do not meet. Core is not as fast,
so `src/lexical` stays, the reason in its module's documentation. A first
comparison (atomos-build11, five rounds each) handed core the number
written out again as text from the significand and exponent the reader
had counted, a cost core would not have in a reader of its own; it gave
0.706 and 0.707 against 0.976 and 0.946, and is superseded by this one,
which the lane's review asked for.

**Placement, not work.** The two builds of that comparison execute the
same instructions wherever no float is read (reading `escapes-mix` from a
`&[u8]`: 401.95 and 402.05 million; the typed S3 model: 111.998 million
in both), yet their ratios differ beyond the spread of either: reading
`escapes-mix` from a `&[u8]` 0.897 in one and 1.129 in the other, the
typed S3 model from a `&str` 1.026 and 0.981. A change of a few percent
in either direction follows the code's placement in the binary, not its
work, so a row within that of 1.0 is not told from 1.0 by this test.

**What stays below 1.0, and why.**

- **Reading a `&str`** into a value from the S3 model and the CycloneDX
  schema and typed from the S3 model: 0.979 to 0.994 in all three final
  measurements below. The profile finds no more work: from the S3 model,
  three passes, 199.99 million instructions against serde_json's 201.43
  million. One piece of work is atomos's own: a string with no escape is
  sliced from the text, `&self.text[start..end]`, which checks that both
  ends lie between characters -- 1.89 million instructions and 1.01
  million branches of the 199.99 million, 0.95 %, in `core::str::traits`
  -- where serde_json skips the check by `unsafe`. Whether that check
  goes behind a private function of `unsafe` is the coordinator's to
  decide before anything is staged (D-20261226-1648, D-20261227-1526-33);
  nothing of it is in the tree. Other `&str` rows fall below 1.0 in one
  measurement of three and not in the others (the CycloneDX examples,
  the typed schema, the floats, the control characters).
- **Writing `escapes-mix`**: each of its four rows below 1.0 on one
  machine or another and above on the rest, 0.881 to 1.278, with the
  same writer throughout -- in the final measurement `Display` at 0.883
  and compact text, bytes and pretty text at 1.207 to 1.278, on
  atomos-build7 earlier the other way round. Not more work: writing it,
  the string writer executes 113.4 million instructions against
  serde_json's 127.2 million, with 1.44 million simulated mispredictions
  against 1.94 million.
- **Text of the floats**, compact and pretty, 0.989 to 1.006 (at parity);
  both libraries write a float through the same formatter, zmij, with the
  same instructions.

**The final measurement.** The test of the section "Method", ten rounds,
on the final source (`find . -name '*.rs' | sort | xargs sha256sum |
sha256sum` in `crates/atomos-json/src` on the machine: `e141e3e4...`
before the first round and after the last; the final tree differs from it
in two doc comments alone, of `src/lexical` and of `de.rs`'s
`saturated_exponent`, written from this measurement) on atomos-build7, 13:13 to 13:42 UTC, each round the final
tree's whole test and the reading test of the two builds of the
comparisons above, in turn, the order reversed every other round. The
brief asked for a quiet machine: none was offered. The least loaded build
VM the pool gave stood at 0.86 per core at the start and 0.65 to 1.36
between the rounds; one at 2.72 was refused and the run stopped, and one
had no room on its disk. Beside it, the medians of the same test
on two earlier trees whose reading of numbers differs: on atomos-build7
(10:44 to 10:59 UTC, 0.27 to 1.7 per core, `67f0d658...`), and on
atomos-build15 (10:08 to 10:23 UTC, 0.4 to 1.6 per core, `5d829987...`,
its long fraction's exponent bounded before a written exponent was
added). A row's ratio is the median of its ten rounds' medians, in bold
where the figure shown is below 1.0.

| Case | Input | Bytes | Ratio, median (final) | Lowest, highest | Runs below 1.0 | Ratio, median (build7, 10:44) | Ratio, median (build15) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| from_str value | s3-model | 3,918,004 | **0.987** | 0.927, 1.049 | 7 of 10 | **0.987** | **0.994** |
| from_slice value | s3-model | 3,918,004 | 1.013 | 0.988, 1.024 | 1 of 10 | 1.020 | 1.036 |
| from_reader value | s3-model | 3,918,004 | 1.340 | 1.284, 1.540 | 0 of 10 | 1.448 | 1.404 |
| from_str value | cyclonedx-bom-schema | 315,722 | **0.990** | 0.971, 1.001 | 9 of 10 | **0.990** | **0.993** |
| from_slice value | cyclonedx-bom-schema | 315,722 | 1.028 | 1.007, 1.045 | 0 of 10 | 1.028 | 1.042 |
| from_reader value | cyclonedx-bom-schema | 315,722 | 1.265 | 1.224, 1.310 | 0 of 10 | 1.274 | 1.272 |
| from_str value | cyclonedx-examples | 316,854 | 1.006 | 0.986, 1.022 | 2 of 10 | **0.990** | 1.005 |
| from_slice value | cyclonedx-examples | 316,854 | 1.046 | 1.036, 1.069 | 0 of 10 | 1.034 | 1.052 |
| from_reader value | cyclonedx-examples | 316,854 | 1.276 | 1.251, 1.378 | 0 of 10 | 1.301 | 1.344 |
| from_str value | floats | 1,993,301 | **0.984** | 0.959, 1.008 | 7 of 10 | 1.000 | 1.028 |
| from_slice value | floats | 1,993,301 | 1.008 | 0.965, 1.020 | 2 of 10 | 1.014 | 1.024 |
| from_reader value | floats | 1,993,301 | 1.563 | 1.499, 1.657 | 0 of 10 | 1.461 | 1.453 |
| from_str value | escapes-control | 5,636,100 | **0.996** | 0.945, 1.149 | 5 of 10 | 1.070 | 1.002 |
| from_slice value | escapes-control | 5,636,100 | 1.115 | 1.059, 1.160 | 0 of 10 | 1.063 | 1.054 |
| from_reader value | escapes-control | 5,636,100 | 1.489 | 1.384, 1.590 | 0 of 10 | 1.486 | 1.482 |
| from_str value | escapes-marks | 1,310,001 | 1.118 | 1.067, 1.189 | 0 of 10 | 1.213 | 1.203 |
| from_slice value | escapes-marks | 1,310,001 | 1.079 | 1.007, 1.164 | 0 of 10 | 1.101 | 1.032 |
| from_reader value | escapes-marks | 1,310,001 | 1.392 | 1.219, 1.451 | 0 of 10 | 1.462 | 1.415 |
| from_str value | escapes-mix | 1,288,891 | 1.090 | 1.018, 1.224 | 0 of 10 | 1.220 | 1.103 |
| from_slice value | escapes-mix | 1,288,891 | 1.030 | 0.985, 1.053 | 1 of 10 | 1.160 | 1.081 |
| from_reader value | escapes-mix | 1,288,891 | 1.466 | 1.156, 1.640 | 0 of 10 | 1.532 | 1.544 |
| from_str typed | s3-model | 3,918,004 | **0.984** | 0.981, 1.008 | 9 of 10 | **0.984** | **0.979** |
| from_slice typed | s3-model | 3,918,004 | 1.042 | 1.029, 1.059 | 0 of 10 | 1.039 | 1.006 |
| from_str typed | cyclonedx-bom-schema | 315,722 | 1.005 | 0.972, 1.115 | 4 of 10 | **0.969** | **0.999** |
| from_slice typed | cyclonedx-bom-schema | 315,722 | 1.036 | 0.977, 1.193 | 1 of 10 | 1.035 | 1.061 |
| to_string value | s3-model | 1,975,228 | 1.441 | 1.208, 1.789 | 0 of 10 | 1.168 | 1.120 |
| to_vec value | s3-model | 1,975,228 | 1.418 | 1.225, 1.838 | 0 of 10 | 1.213 | 1.131 |
| to_string_pretty value | s3-model | 2,985,547 | 1.175 | 1.082, 1.302 | 0 of 10 | 1.118 | 1.082 |
| Display value | s3-model | 1,975,228 | 1.233 | 1.109, 1.309 | 0 of 10 | 1.239 | 1.227 |
| to_string value | cyclonedx-bom-schema | 229,588 | 1.865 | 1.471, 1.969 | 0 of 10 | 1.421 | 1.383 |
| to_vec value | cyclonedx-bom-schema | 229,588 | 1.763 | 1.552, 1.928 | 0 of 10 | 1.460 | 1.383 |
| to_string_pretty value | cyclonedx-bom-schema | 320,331 | 1.373 | 1.189, 1.435 | 0 of 10 | 1.181 | 1.135 |
| Display value | cyclonedx-bom-schema | 229,588 | 1.646 | 1.330, 1.675 | 0 of 10 | 1.854 | 1.468 |
| to_string value | cyclonedx-examples | 256,698 | 1.670 | 1.499, 1.984 | 0 of 10 | 1.333 | 1.353 |
| to_vec value | cyclonedx-examples | 256,698 | 1.894 | 1.499, 2.019 | 0 of 10 | 1.331 | 1.373 |
| to_string_pretty value | cyclonedx-examples | 317,917 | 1.311 | 1.215, 1.530 | 0 of 10 | 1.149 | 1.276 |
| Display value | cyclonedx-examples | 256,698 | 1.571 | 1.507, 1.610 | 0 of 10 | 1.784 | 1.553 |
| to_string value | floats | 1,993,301 | **0.998** | 0.994, 1.011 | 7 of 10 | **0.998** | 1.003 |
| to_vec value | floats | 1,993,301 | **0.998** | 0.972, 1.001 | 8 of 10 | 1.000 | 1.006 |
| to_string_pretty value | floats | 2,293,302 | 1.003 | 0.991, 1.021 | 4 of 10 | **0.998** | **0.989** |
| Display value | floats | 1,993,301 | 1.047 | 0.979, 1.105 | 2 of 10 | 1.081 | 1.019 |
| to_string value | escapes-control | 5,636,100 | 1.314 | 1.079, 1.389 | 0 of 10 | 1.349 | 1.348 |
| to_vec value | escapes-control | 5,636,100 | 1.297 | 1.032, 1.581 | 0 of 10 | 1.357 | 1.336 |
| to_string_pretty value | escapes-control | 5,636,104 | 1.312 | 1.101, 1.345 | 0 of 10 | 1.345 | 1.329 |
| Display value | escapes-control | 5,636,100 | 1.135 | 0.480, 1.368 | 4 of 10 | 1.173 | 1.117 |
| to_string value | escapes-marks | 1,310,001 | 1.470 | 1.098, 1.538 | 0 of 10 | 1.618 | 1.576 |
| to_vec value | escapes-marks | 1,310,001 | 1.470 | 1.096, 1.502 | 0 of 10 | 1.615 | 1.611 |
| to_string_pretty value | escapes-marks | 1,340,002 | 1.298 | 1.116, 1.500 | 0 of 10 | 1.606 | 1.599 |
| Display value | escapes-marks | 1,310,001 | 1.953 | 1.522, 2.031 | 0 of 10 | 1.750 | 1.839 |
| to_string value | escapes-mix | 1,288,891 | 1.278 | 1.064, 1.410 | 0 of 10 | **0.905** | **0.945** |
| to_vec value | escapes-mix | 1,288,891 | 1.207 | 1.030, 1.302 | 0 of 10 | **0.919** | 1.007 |
| to_string_pretty value | escapes-mix | 1,318,892 | 1.240 | 1.052, 1.425 | 0 of 10 | **0.926** | **0.936** |
| Display value | escapes-mix | 1,288,891 | **0.883** | 0.853, 0.916 | 10 of 10 | 1.058 | **0.881** |

Below 1.0 on the final source: reading a `&str` into a value from the S3
model (0.987), the CycloneDX schema (0.990), the floats (0.984) and the
control characters (0.996), typed from the S3 model (0.984); the floats'
compact text and bytes, at parity (0.998); `Display` of `escapes-mix`
(0.883). Every stream row is at least 1.26, every `&[u8]` row at least
1.0; writing the escape-dense inputs is up to 1.95 times as fast as
serde_json, reading them up to 1.49 times.

## What follows

1. After the fixes, writing, `Display` and reading a stream with strings
   meet D-20261226-1648, writing faster than serde_json by up to 86 %.
2. **Measured, not met** (last section): a `&str`'s escaped strings are
   decoded into a `String` scratch, which needs no check, and the stream
   counts characters at no cost a byte, yet six reading rows stay below
   1.0 by 0.2 to 4 % in both final measurements, within the spread of one
   machine to the next. What remains of the `&str` reader's own work is
   the price of its safety: a string with no escape is sliced from the
   text, which checks that both ends lie between characters, where
   serde_json skips the check by `unsafe`. Whether that is accepted, or
   measured again on a machine of its own, is the coordinator's to decide
   (D-20261226-1648; no `unsafe` restored).
   **Profiled 2026-12-28** (section "The rows below 1.0 profiled"): the
   check is 0.95 % of the `&str` reader's instructions on the S3 model,
   and atomos-json executes fewer instructions than serde_json there; the
   case for one private function of `unsafe` in its place, with its
   figures, is with the coordinator, nothing of it staged.
3. **Closed** by inlining (section above). Reading a stream of numbers
   alone was 12 to 23 % slower. In the profile
   atomos-json's `Deserializer::<IoRead>::peek_or_null` (0.74 % of the
   samples) and `parse_whitespace` (1.36 %) are functions of their own,
   called for every digit, where serde_json inlines them and calls its
   `LineColIterator::next` (3.07 %) instead; atomos-json's counter, smaller
   since it keeps no byte offset, is inlined into `IoRead::peek`, which
   leaves `peek_or_null` too large to inline. The next step is in de.rs:
   `peek_or_null` and `parse_whitespace` inlined for the stream reader,
   measured by this test.

## The floats drawn from the one seeded stream (2026-12-29)

Block codeonce (roadmap M0.517) draws the test's 100,000 numbers from
`atomos_syscall_process::random::Seeded`, the workspace's one seeded
stream (CONTRIBUTING §5d rule 28), where the test stepped its own
xorshift before. The numbers keep their range and their 17 significant
digits; the document is 1,993,395 bytes. Five runs of the command above,
the other five inputs unchanged beside them: run 1 on atomos-build14,
its load not recorded; runs 2 to 5 on atomos-build8, 64 processors, at
loads per core of 1.5, 3.2, 2.1 and 2.3 at their start -- busier than
run 2 of the tables above, which was not counted. The ratio of
atomos-json's throughput to serde_json's (above 1: atomos-json is
faster):

| Case | Bytes | Ratio, median | Ratios, runs 1 to 5 |
| --- | --- | --- | --- |
| from_str value | 1,993,395 | 0.961 | 0.994 0.961 0.949 0.941 0.987 |
| from_slice value | 1,993,395 | 0.938 | 1.005 0.928 0.938 0.917 0.954 |
| from_reader value | 1,993,395 | 1.512 | 1.413 1.512 1.535 1.510 1.530 |
| to_string value | 1,993,395 | 1.001 | 0.998 0.997 1.008 1.004 1.001 |
| to_vec value | 1,993,395 | 1.001 | 0.998 1.001 1.002 0.999 1.033 |
| to_string_pretty value | 2,293,396 | 1.006 | 0.997 1.019 1.000 1.009 1.006 |
| Display value | 1,993,395 | 1.048 | 1.077 0.973 1.065 1.048 1.046 |

Writing agrees within 1 % as it did on the old input, `Display` at
1.048 in the median. Reading a stream is faster than serde_json's by
half, after the inlining of point 3 of "What follows" (0.85 of it in the
runs above). Reading a `&str` or a `&[u8]` agrees in the one run at no
recorded load (0.994 and 1.005) and falls to 0.92-0.99 in the loaded
ones, the load falling on both libraries alike: the
rows are measured anew on the new input, and a quiet machine's five
runs are what would judge the reading rows against D-20261226-1648 --
the same open point as point 2 of "What follows".
