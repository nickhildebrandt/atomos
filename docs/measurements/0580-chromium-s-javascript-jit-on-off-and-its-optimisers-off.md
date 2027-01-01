# 0580 -- Chromium's JavaScript JIT on, its optimisers off, and off: what each costs

**Date:** 2026-12-31 (block chromium1; roadmap M12.3)
**Question:** decided.md's section on Chromium holds a question for the
owner before it is decided: "switching off JavaScript's JIT removes most
renderer attack chains — the W^X argument that forbade PostgreSQL's JIT —
but costs browsing speed. Measured, and put with numbers." What does atomos's
own build of Chromium 159 lose when its renderers run V8 without its JIT
(Chromium's `DefaultJavaScriptJitSetting` 2) or without its optimising
compilers (`DefaultJavaScriptOptimizerSetting` 2), in Speedometer 3.1,
JetStream 3.0, the load of real pages and memory; what of WebAssembly still
runs; and does the browser then run under `MemoryDenyWriteExecute=`, which
CONTRIBUTING §15's sixth exception lifts for a web browser because of its JIT?
**Answer:** **Without its JIT the browser keeps about two thirds of its
Speedometer score and a fifth of JetStream's, and loses
WebAssembly altogether; without its optimisers it keeps about nine tenths
of Speedometer and a third of JetStream, and keeps
WebAssembly; and only without its JIT does it run under
`MemoryDenyWriteExecute=` at all.** Speedometer 3.1 on a person's start:
33.75 with the JIT, 30.70 with its optimisers off (0.91 of it, the pairs
0.88-0.97), 21.45 with no JIT (0.64, 0.61-0.67); the kiosk's start the
same (0.63). JetStream 3.0's JavaScript, compared at the same share of
a busy VM: without its optimisers 0.30-0.35 of the JIT's score (range
from the lines' 95 % bands 0.25-0.39; 0.35 in the one quiet pair),
without the JIT 0.21 (range from the bands 0.12-0.32) -- the latter from
three runs, all on a busy VM
(27-86 % busy), so that below 27 % it is extrapolated; no quiet run
without the JIT was had. The five reference pages load 12 % slower cold
without the JIT on the desktop's start (238 against 267 ms) and about 25 % in the kiosk's,
the least certain of these figures; with optimisers off 3 % slower. The
browser's peak memory under Speedometer is 17 % less without the JIT (1069
against 1291 MiB), the renderer's share. With the JIT off `WebAssembly` is
not defined (Chromium 159 builds V8's WebAssembly interpreter for tvOS
only), so every page that needs it fails. In a systemd unit with
`MemoryDenyWriteExecute=yes` -- the directive itself, which systemd 257
applies as the kernel's `PR_SET_MDWE` with no seccomp filter -- and under
the same prctl set by hand, every renderer of the browser with its JIT
ends as it starts, out of "memory" for its code; with the JIT off the
browser runs the lab's pages and Speedometer in both, the prctl's run
within 2 % of its score without it in the round that ran quiet. The default stays as
it is: the choice is the owner's (below).

---

## Input

- **The program:** `chrome` of Chromium 159.0.8154.112 as 03-chromiumbuild's
  recipe builds it (`crates/atomos-base-line/data/recipes/chromium.yaml`:
  `is_official_build=true` -- ThinLTO with `--lto-O2`, PGO by the release's
  profile, CFI -- `proprietary_codecs`, `ffmpeg_branding="Chrome"`, no CUPS,
  no Kerberos, no X11, no GTK, `use_system_libffi`), rebuilt for this record
  in the way the block that wrote the recipe built it (roadmap M24.24,
  decision 0300: a throwaway Debian 13 root, NSS 3.135 with NSPR 4.41 built
  in it). The unstripped `chrome` came out bit for bit as that block's
  (SHA-256 `18e7be39f1f1458d20fae9260509ce61fe7a7a7dbc32578e9a96b2672e40ca5b`);
  ninja's 57,888 steps took 44 min 48 s on the machine below.
- **Laid as the recipe lays it:** `/usr/lib/chromium/chromium` (stripped)
  beside its `.pak` files, `icudtl.dat`, `v8_context_snapshot.bin`, ANGLE and
  SwiftShader, the NSS it linked in a directory of its own; the policy file
  every image's browser reads, `/etc/chromium/policies/managed/atomos.json`
  (`AuthSchemes`), and for the kiosk its own managed policy as the kiosk
  module writes it (`crates/atomos-modules/tests/golden/kiosk/example.txt`,
  its allow list pointed at the lab's page).
- **The benchmarks**, fetched once (D-20261227-1526-18) and pinned by commit
  and by the archive's SHA-256, served from the run's own network namespace:
  Speedometer `release/3.1` at `1386415be8fef2f6b6bbdbe1828872471c5d802a`
  (`cfefa818d7789ed2f2b9f3f1bf608cc35e4e8241489eef47049296ce92791313`, 12,358,793
  bytes), JetStream `JetStream3.0` at `06785cf861ac44855f168cbbe829278c2802e6de`
  (`0361851eb2ddeb003e06be74239c3f7ce437c64e774a29ba446faaed9ab16fa9`,
  194,407,750 bytes). The same archives fetched on two VMs, hours apart, had
  the same digests.
- **The reference pages:** five of Speedometer's built applications, loaded
  as pages of their own (`resources/newssite/news-next`, `news-nuxt`,
  `editors/dist/codemirror.html`, `charts/dist/chartjs.html`,
  `todomvc/architecture-examples/preact-complex`).

## What the settings are, read from the release

- **JIT blocked** (`DefaultJavaScriptJitSetting` 2, or a site Chromium's
  `IsJitDisabledForSite` names): the renderer is started with
  `--js-flags=--jitless` (`content/browser/renderer_host/render_process_host_impl.cc:3890-3892`).
  V8's `--jitless` takes away Sparkplug, Maglev, TurboFan and Turboshaft
  and makes regular expressions interpreted
  (`v8/src/flags/flag-definitions.h:974-1002`, `:3532`). WebAssembly then
  has no compiler at all: its interpreter, DrumBrake, is built only for
  tvOS (`v8/gni/v8.gni:119`, `:184-189`; `flag-definitions.h:2425-2433`).
- **Optimisers blocked** (`DefaultJavaScriptOptimizerSetting` 2,
  `AreV8OptimizationsEnabledForSite`): `--js-flags=--disable-optimizing-compilers`
  (`render_process_host_impl.cc:3893-3896`): Ignition and Sparkplug stay,
  Maglev, TurboFan and Turboshaft go; WebAssembly runs on Liftoff alone, never
  tiered up (`flag-definitions.h:1005-1029`). Sparkplug and Liftoff still
  write machine code at run time.
- In this record the flags are given on the browser's command line, which
  Chromium passes on to every renderer (`render_process_host_impl.cc:4076`);
  the policy sets them per renderer process. Nothing of a policy and nothing
  of Chromium's code was changed.
- **`MemoryDenyWriteExecute=`** is applied by systemd since version 254 with
  the kernel's `PR_SET_MDWE` where the kernel has it, instead of its seccomp
  filter (systemd's NEWS, "CHANGES WITH 254"); the build VMs run systemd 257
  on Linux 6.12. Measured on the VM, not taken from the NEWS
  (`mdwe-unit-probe.txt`): a user unit with `MemoryDenyWriteExecute=yes`
  gives its process `PR_GET_MDWE` 1, `NoNewPrivs` 1 and no seccomp filter
  (`Seccomp_filters: 0`, as a unit without it), and refuses a written page
  turned executable and a writable executable mapping (`EACCES`); one
  without the directive grants both. The browser was measured two ways:
  the runs marked `mdwe` start it with
  `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN)`, which every process it
  starts inherits, and one session (`runs-mdwe-unit.tsv`) runs whole inside
  a unit with the directive (`systemd-run --user -p
  MemoryDenyWriteExecute=yes`, the lab's `unit-run.sh`; its log shows the
  same state inside, `mdwe-unit-session-log.txt`).
- **Which manager.** That unit is one of a user's service manager
  (`systemd-run --user`), which forces `NoNewPrivs` 1 beside the prctl.
  atomos has no person's service manager: its apps run as system units
  with `User=` (D-20261223-0802; roadmap M12.1, M12.4), and whether such a
  unit sets `NoNewPrivs` was not measured here (a system unit needs root
  on the VM, which a lane has not). The verdict does not hang on it: the
  prctl runs start the browser with `PR_GET_MDWE` 1 and `NoNewPrivs` 0
  (written in each run's log before the browser starts,
  `mdwe-prctl-wasm-jit-log.txt` line 2; `runs-mdwe-prctl-nnp.tsv`,
  2026-12-31 13:56-13:58 UTC on atomos-build7), and with the JIT their
  renderers end the same way (13 times in that run), while without it
  `wasm.html` runs (`analysed-mdwe-prctl-nnp.txt`). So the JIT fails on
  `PR_SET_MDWE` alone, under either manager's unit.

## Hardware

atomos-build16: an Azure `Standard_D64ads_v7` Spot VM (Hyper-V), AMD EPYC
9V45, 64 virtual processors (32 cores, two threads each), 251 GiB, no
graphics card, local NVMe disks (XFS on RAID, the benchmarks served from
them), Linux 6.12.123+deb13-amd64, systemd 257. The VM was shared: other
blocks' builds came and went on it, and measurement 0581's capture
(07:07-07:31 UTC) ran beside the kiosk's session (07:07-07:12), the first
desktop session (07:14-07:21) and the second's first minute (07:29-07:38);
the JetStream sessions ran alone of this record's (07:59-08:17 and
08:36-09:26 UTC). Each run records the share of the processors busy
beside it (`busy_run`, from `/proc/stat`, the browser's own use
included); a session waits before each run, up to 30 s, for the share to
fall under 50 %. JetStream's later sessions (11:06-12:45 UTC) ran on
atomos-build5 (the same VM size and processor) and again on
atomos-build16, the kept `chrome` and the benchmarks' archives carried
over and checked against their digests; no VM of the slots was quiet
that day (the two idle ones were held for QA's landing gates, the others
at a load of 50-130 on 64 processors), so they waited for a quiet start
(under 20 % busy, up to 30 min) and recorded the share while running
(below, JetStream). These are relative figures of one engine on one machine drawing in
software, not a person's figures: the laptop's are 06-webspeedlaptop's.

## Method

- **A throwaway root per session:** Debian 13 by `mmdebstrap --mode=unshare`
  with the libraries `chrome` loads, Python, iproute2 and tcpdump; nothing
  installed on the VM. The session enters it by `pivot_root(2)` in a mount
  namespace of its own, never by `chroot(2)`, because the kernel refuses a
  chrooted process the user namespaces Chromium's sandbox makes; the
  browser runs as a person of its own (uid 1000), since Chromium refuses to
  start its sandbox as root
  (`content/browser/zygote_host/zygote_host_impl_linux.cc:118`).
  Chromium's sandbox is on in every run.
- **Hermetic:** each session runs in a network namespace whose one
  interface is the loopback; the driver serves the benchmarks, the
  reference pages and the lab's own pages on `127.0.0.1:8000`.
- **The run:** a profile never used; `chromium --ozone-platform=headless
  --user-data-dir=<fresh> --window-size=1920,1080 --enable-logging=stderr`
  with the start's switches, then the variant's, then the lab page's
  address. A person's start: the lab's stand-ins `--no-first-run
  --no-default-browser-check --password-store=basic`. No atomos code
  passes these to a person's Chromium -- the desktop starts it from its
  entry (`crates/atomos-modules/src/desktop/mod.rs:72-74`) and the recipe
  adds no switch --; the first two keep the first start's welcome and the
  default-browser question from holding up a run nobody answers, the third
  stands for the person's keyring, which the lab has not; none of them
  changes how V8 compiles. The kiosk's start: its unit's switches and its
  managed policy, as in
  [measurement 0581](0581-whom-chromium-159-calls-on-its-own.md). The page posts its
  result to the driver, which then ends the browser by `SIGTERM` to its
  process group.
- **Variants in turns:** each round runs every variant once, the order
  rotating by one each round, so that a drift of the machine falls on all
  alike; a run's ratio is taken to the `jit` run of its own round.
- **Memory:** the driver sums the proportional set size (`Pss:` of
  `/proc/<pid>/smaps_rollup`) of every process of the browser's tree every
  half second and keeps the peak, with each kind of process's share at it
  (`--type=` of its title).
- **The pages:** `sp3.html` (one second of frames, then Speedometer 3.1
  with `?startAutomatically=true` in a same-origin frame, its score, spread
  and every metric's ten values read back, browsergap's method);
  JetStream 3.0 as the top document itself
  (`?startAutomatically=true&report=true&tag=js`, or `tag=wasm`): in a
  frame it stalls, since it calls `top.currentResolve`; with `report=true`
  it posts its results, every test's and `FAILED` among them, to
  `/report`; `load.html` (each reference page opened
  as a window of its own, twice, its Navigation Timing read: the
  `DOMContentLoaded` and `load` ends); `wasm.html` (a WebAssembly module of
  one exported function, hand-encoded, compiled and instantiated
  synchronously and asynchronously and called; and a loop of 3*10^7
  additions in JavaScript timed).

## Raw numbers

Every run, with its round, score, wall time, the busy share beside it, the
peak PSS and each kind of process's share at the peak: the files beside
this record, `runs-desktop1.tsv`, `runs-desktop2.tsv`, `runs-kiosk.tsv` and
`runs-js-full.tsv`, `runs-js.tsv` and `runs-js6-build5.tsv` to
`runs-js9-build16.tsv` (JetStream's six sessions, the first stopped after
its quiet pair),
and what the lab's `analyse.py` read from each
(`analysed-*.txt`, page loads by page among them). Their columns:
`busy_before` the share in the 5 s before the run (`(no-wait-left)`: still
above the bound when the wait ended), `busy_run` over the run, `wall` its
seconds, `ended` how the browser ended, `peak_pss_kib` and `peak_kinds` the
peak's sum and its share per kind of process, and `unread` the most
processes of the browser's tree whose `smaps_rollup` could not be read at
one sample (one that ended between the listing and the read): it concerns
the memory figure alone, never which tests a benchmark scored. Variants: `jit` (the
default), `noopt` (`--js-flags=--disable-optimizing-compilers`), `jitless`
(`--js-flags=--jitless`), and `-mdwe` the same under `PR_SET_MDWE`.

**Speedometer 3.1** (score, more is better; the ratio of each run to the
`jit` run of its own round):

```
session    variant        runs  scores                          median  ratio to jit: median (least-most)
desktop1   jit            1     35.3                            35.3
desktop1   noopt          1     31.0                            31.0    0.878
desktop1   jitless        1     22.2                            22.2    0.629
desktop1   jitless-mdwe   1     21.8                            21.8    0.618
desktop1   jit-mdwe       1     no result: every renderer ends (below)
desktop2   jit            4     31.9 33.5 34.8 34.0             33.75
desktop2   noopt          4     30.9 31.8 30.5 29.8             30.70   0.913 (0.876-0.969)
desktop2   jitless        4     21.4 21.7 21.1 21.5             21.45   0.640 (0.606-0.671)
desktop2   jitless-mdwe   1     18.4 (busy share 32 %)          18.4    0.577
kiosk      jit            3     37.4 27.4 38.3                  37.40
kiosk      jitless        3     23.7 19.6 22.0                  22.00   0.634 (0.574-0.715)
```

The kiosk's 27.4 ran beside 58 % busy processors (`runs-kiosk.tsv`), which
makes its round's pair the high one (0.715); each Speedometer run took
18.5-29.5 s (`seconds`).

**JetStream 3.0** (score, more is better):

JetStream 3.0 ran as two parts. Its JavaScript tag (`tag=js`, 75 tests)
stalls without the JIT at its first test that needs WebAssembly
(`source-map-wtb`: "Uncaught (in promise) ReferenceError: WebAssembly is
not defined", and the driver never goes on), so the JavaScript part ran
as its 74 other tests by name (`test=...`, `plans/js2.json`,
`plans/js5.json`); the WebAssembly part is its `wasm` tag.

**Only two JetStream runs had a quiet VM**, and a run's score
follows the share of the VM busy beside it nearly on a line: `jit` 306.5
at 3 %, 293.9 at 17 %, 279.7 at 27 %, 239.1 at 42 %, 235.3 at 64 %, 185.7
at 79 % and 160.4 at 85 %. A ratio taken within a round, whose runs met
different loads, says as much of the load as of V8 (round 1 of the
second session: `jit` at 85 %, `noopt` at 62 %: 0.42). So the variants are
compared at the same busy share: each variant's runs, from all six
sessions, give a least-squares line of score against `busy_run`, and the
lines are compared at one share (the lab's `jsfit.py`, `js-fit.txt`).
Every run counts by the same 74 tests (the quiet pair's runs of the whole
tag scored again over the 74 from their JSON). The sessions ran under
three rules, and every scored run of each counts:

- the first two sessions (`runs-js-full.tsv`, `runs-js.tsv`): a bound of
  50 % busy and a wait of 30 s; a run that found the VM still above it
  ran all the same and was kept, its `busy_before` marked
  `(no-wait-left)` -- the second session's round-1 `jit` run (98.4 %
  before, 85 % while running) is one;
- js6 and js7 (`runs-js6-build5.tsv`, `runs-js7-build16.tsv`): a bound of
  20 %, a wait of up to 30 min, and a run redone at most twice when the
  VM was above the bound at its start *or while it ran*; the third try
  was kept whatever its share. Every redone row there started under 20 %
  and was redone for the share while running: the rows' label "redone:
  the host above the quiet bound" says less than that. js7's `noopt` has
  two redone rows and no kept run: the session was stopped by `vm-stop`
  during that run's third try (11:56 UTC), to start js8 and js9 under the
  narrower rule below -- so js6 gives `jit` and `noopt` one kept run
  each, js7 `jit` alone;
- js8 and js9 (`runs-js8-build5.tsv`, `runs-js9-build16.tsv`): the same
  bound and wait, a run redone only when it starts above the bound.

A redone run has no score and does not count. `js-fit.txt` gives the
lines three ways: over every scored run; without the one run that
started above its session's bound (the starved `jit` run above); and
over the runs that started under 20 % alone (too few without the JIT for
a line). Without the starved run, `jit`'s line moves a little and the
ratios hardly: noopt/jit 0.30-0.35 and jitless/jit 0.21 over 0-80 %:

```
variant   runs  busy while running (%)          scores (74 tests)                        line: at 0 %  per point  r
jit       7     3, 17, 27, 42, 64, 79, 85        306.5 293.9 279.7 239.1 235.3 185.7 160.4  318.9        -1.69      -0.973
noopt     6     2, 29, 52, 62, 65, 82            106.5 92.6 76.6 67.8 66.8 57.4               109.0        -0.64      -0.997
jitless   3     27, 78, 86                       57.1 41.7 37.3                               66.0         -0.32      -0.996

at the same busy share   0 %         25 %        50 %        80 %
noopt / jit              0.342       0.336       0.329       0.316      every scored run
                         0.346       0.336       0.323       0.300      without the starved jit run
  range from the bands   0.31-0.39   0.31-0.37   0.30-0.36   0.25-0.37
jitless / jit            0.207       0.209       0.212       0.218      every scored run
                         0.210       0.209       0.209       0.207      without the starved jit run
  range from the bands   0.12-0.32   0.14-0.29   0.15-0.28   0.13-0.32
```

The range is the widest ratio the two lines' 95 % confidence bands
(Student's t over the runs each line rests on) allow at that share, over
both ways of counting. It is not itself a 95 % interval: the ratio falls
in it whenever both lines fall in their bands, which for two independent
bands is about 0.95 x 0.95, some 90 %; and the bands assume the lines
are straight, which three points on one degree of freedom cannot test.
Without the JIT the range is wide because those three runs give its line
one degree of freedom, and below 27 % it is the line's extrapolation.

The runs nearest a quiet VM agree with the lines: the quiet pair
(`jit` 306.5 at 3 %, `noopt` 106.5 at 2 %) gives 0.35; the second
session's round 2 (`jit` 293.9 at 17 %, `noopt` 92.6 at 29 %, `jitless`
57.1 at 27 %), 0.32 and 0.19. Without the JIT there are three runs, each
over ten minutes on a busy VM; their line rests on fewer points than the
others', though on as straight a one.

```
part                        variant   session  busy   score  wall
WebAssembly (wasm tag)      jit       second   51 %   48.0    48 s
                            noopt     second   49 %   25.8   101 s   0.54 of jit
                            jitless   second   "WebAssembly is not defined" at its first test, zlib-wasm; stalls
```

Every test's score per variant (the median of the second session's two
rounds) is in `analysed-js.txt`. Without the JIT no JavaScript test fails; their ratios
to the JIT run from 0.03 (`mandreel`, `delta-blue`, `crypto`: tight
computing loops) to about 1 (`intl`, the three code-load tests,
`json-parse-inspector`: parsing, JSON and the engine's built-ins), the
median test 0.25; without the optimisers the median test keeps 0.47. The first JetStream
session's runs of the whole tag (the quiet pair above) are
`runs-js-full.tsv`; the stall of the `wasm` tag without the JIT is
`jitless-jetstream-wasm-log.txt`.

**Peak memory** (PSS of the browser's whole tree, MiB, the median of the
runs; the renderer is most of the difference):

```
                         jit    noopt   jitless
Speedometer, desktop2    1225   1314    1060
Speedometer, all five    1291   1308    1069     (desktop1 and desktop2 together)
Speedometer, kiosk       1055   -       1040
JetStream, 74 tests      2212   1996    1910     (second session, two runs each, busy)
an idle page (wasm.html)  428    430     427     (desktop1)
the five pages' loads     631    624     620     (desktop2)
```

**Page loads** (`load` end of Navigation Timing, ms, the sum of the five
pages' medians, each page loaded twice in a run):

```
                     jit     noopt   jitless
desktop2, cold       237.9   245.9   266.8     (2 runs each)
desktop2, warm       134.7   128.7   143.7
kiosk, cold          244.7   -       305.7     (2 runs each)
kiosk, warm          109.4   -       159.0
```

The table takes the sessions that loaded the pages twice per variant;
the first desktop session loaded them once per variant
(`analysed-desktop1.txt`), its `jit` beside 30 % busy processors, and is
left to its file. The runs taken ran beside 4-40 % (desktop2) and 4-32 %
(kiosk) busy processors, no bound applied; the page loads are the least
certain figures of this record: the kiosk's `jitless` loads of
`preact-complex`, for one, took 48.9 and 90.8 ms.

**WebAssembly and a JavaScript loop** (`wasm.html`):

```
variant        WebAssembly                            3*10^7 additions in JavaScript
jit            object; sync and async compile, call   87 ms (87.2, 87.3)
noopt          object; sync and async compile, call   143 ms (one run)
jitless        "ReferenceError: WebAssembly is not defined"   289-306 ms
jitless-mdwe   "ReferenceError: WebAssembly is not defined"   305-371 ms
jit-mdwe       no page runs
```

**Under `MemoryDenyWriteExecute=`** (`PR_SET_MDWE`): with the JIT on,
every renderer ends at its start with "V8 process OOM (Failed to reserve
virtual memory for CodeRange)" (`third_party/blink/renderer/bindings/core/v8/v8_oom.cc:49`; the browser's
log of one such run, `jit-mdwe-speedometer-log.txt`): the code range V8 reserves for the machine code it writes cannot be
made executable under the kernel's refusal, and V8 reports the failed
reservation as a lack of memory. No page draws; the run
ends at its limit (`no result`). With the JIT off, the browser runs every
page and Speedometer (21.8 and 18.4), its GPU and utility processes too.

**In a unit with the directive** (`runs-mdwe-unit.tsv`, atomos-build16,
11:16-11:21 UTC, one session): the same. With the JIT, `wasm.html` and
Speedometer give no result, and the renderers end with the same message
(17 times in the Speedometer run, `mdwe-unit-speedometer-jit-log.txt`);
the peak's kinds of process hold no renderer. Without the JIT, `wasm.html`
runs: its page's answer, `analysed-mdwe-unit.txt` ("wasm probe"), says
`WebAssembly` is not defined and the loop took 313 ms. Its row's `wall`
of 0 is the driver's whole seconds rounded: the page answers within about
a second of the browser's start, as every `wasm.html` run that ran did (the
earlier sessions' rows, `runs-desktop1.tsv` and `runs-kiosk.tsv`, show 0
or 1; the driver writes tenths since, 0.9 s in `runs-mdwe-prctl-nnp.tsv`
beside 81 % busy processors); `score` and `seconds` stay empty because that page reports no
score. Speedometer scores 13.4
and 11.4 -- beside 69 and 85 % busy processors, others' builds on the VM,
so these scores say that it runs, not how fast; how fast is the prctl
runs' (above).

```
unit with MemoryDenyWriteExecute=yes   JIT on              JIT off
wasm.html                              no result           runs (313 ms loop)
Speedometer 3.1                        no result           13.4, 11.4 (busy 69, 85 %)
```

## What the numbers say

**The JIT is worth about a third of Speedometer and four fifths of
JetStream.**
Speedometer 3.1 is a person's browsing in miniature -- DOM work, frameworks,
editors, charts --, and its pairs agree in every session and at every busy
share: 0.61-0.67 without the JIT on the desktop's start, 0.57-0.72 in the
kiosk's three, the widest by its one busy round (its `jit` run beside 58 %
busy processors). JetStream
3.0 measures JavaScript at its most computing and so loses more: 0.21 of
the JIT's score at the same busy share (range from the lines' 95 % bands
0.12-0.32, from three busy runs), its
tests between 0.03 and about 1.
The loop of `wasm.html`, pure arithmetic, takes 3.3-3.5 times as long.

**The optimisers are the smaller part on pages, the larger on
computation.** Without Maglev and TurboFan, Speedometer keeps 0.91 (the
baseline compiler Sparkplug stays), JetStream 0.30-0.35 (range from the bands 0.25-0.39; 0.35 in the quiet pair), and the loop takes
1.6 times as long. Sparkplug and Liftoff still write machine code at run
time, so this setting does not let the browser run under
`MemoryDenyWriteExecute=`: it takes away V8's optimising compilers, not
the writing of code.

**Pages load a little slower, mostly not.** The five reference pages are
Speedometer's own applications loaded whole: the cold sums 238 ms with the
JIT, 246 ms without the optimisers and 267 ms without the JIT on the
desktop's start; 245 and 306 ms in the kiosk's. The larger applications
(`news-nuxt`) lose most (86 to 107 ms), a small one (`chartjs`) 1.2 ms.
Much of such a load is likely parsing, style and layout, which the JIT
does not speed; this record did not take the load apart.

**Memory falls without the JIT.** Under Speedometer the browser's peak PSS
is 1291 MiB with the JIT, 1308 without the optimisers and 1069 without the
JIT; on the desktop's start an idle page's and the five loads' peaks (430
and 620-630 MiB) are the same for all three: what the JIT costs is the code and the feedback it
keeps for code that runs hot.

**WebAssembly needs the JIT in this build.** V8 can interpret WebAssembly
(DrumBrake), but Chromium builds it for tvOS only; without a JIT the
global `WebAssembly` is absent. Pages that need it (and JetStream's
WebAssembly tests, all 19) do not run, and JetStream's own
driver stalls at its first such test. With the optimisers off,
WebAssembly runs on Liftoff alone: 0.54 of JetStream's WebAssembly
score.

**`MemoryDenyWriteExecute=` and the JIT exclude each other.** This is
what CONTRIBUTING §15's sixth exception says of a web browser ("a just-in-time
compiler cannot run under it"), now measured on atomos's build, in a unit
with the directive and under its prctl alike: V8 cannot reserve its code
range and every renderer ends; Chromium shows no page. Without the JIT
the same browser runs under it, and
Speedometer scores within 2 % of the same browser without it in the one
round both ran quiet (21.8 against 22.2); the other such run scored 18.4
beside 32 % busy processors (against 21.4). The
desktop's browser takes its confinement from its own unit
(D-20261231-0211-6), so a browser without its JIT could keep
`MemoryDenyWriteExecute=` in its unit; the exception's three other needs
are not touched by the JIT.

## For the owner's question

decided.md: "switching off JavaScript's JIT removes most renderer attack
chains ... but costs browsing speed. Measured, and put with numbers." The
figures, on atomos's own Chromium 159 (relative to the JIT on, the same
machine and session):

```
                                   JIT on   optimisers off   JIT off
Speedometer 3.1 (score)            1        0.91             0.64
JetStream 3.0, JavaScript (score)  1        0.30-0.35        0.21
  range from the 95 % bands                 0.25-0.39        0.12-0.32 (*)
JetStream 3.0, WebAssembly (score) 1        0.54             does not run
a JavaScript loop (speed)          1        0.61             0.29-0.30
five pages' cold load (time)       1        1.03             1.12
peak memory under Speedometer      1        1.01             0.83
WebAssembly                        runs     runs             absent
under MemoryDenyWriteExecute=      no page  no page          runs
```

(*) JetStream's figures are compared at the same share of a busy VM
(above, "Raw numbers"): no slot VM was quiet that day. Without the JIT
the figure rests on three runs at 27-86 % busy, read off their line --
below 27 % extrapolated -- so it stands with its range, 0.12-0.32 (from
the two lines' 95 % bands; about 90 % together, above), not alone, as
the coordinator ruled on this record's review (2026-12-31). A run of the
same plan (`plans/js5.json`, about 1 h 15 min) on a quiet host is
recommended before a JIT-off default is weighed -- a recommendation, not
a precondition -- and its rounds would restate this row.

Chromium's policies set them, which an image's policy file could write
for every site (`DefaultJavaScriptJitSetting`,
`DefaultJavaScriptOptimizerSetting`) or for a list of sites
(`JavaScriptJitBlockedForSites`, `JavaScriptOptimizerBlockedForSites`).
This record decides none of them and changes no default; the coordinator
puts the question to the owner with these figures, and the held brief
`chromium` follows the owner's answer.

## Reproducing

The lab lives outside the repository, as the build's block's did:
`~/tcc/atomos-chromium1-lab` on the coordinator's machine (`build.sh` and
`inner.sh` build, `run.sh`, `enter.sh` and `inner-run.sh` make and enter a
session's root, `speed.py` drives a plan, `analyse.py` reads its runs,
`pages/` the lab's pages, `plans/` the plans, `policies/` the two policy
files), and `~/tcc/atomos-chromium1-bench` fetches and pins the benchmarks.
Both are archived as they ran at `~/tcc/measurement-labs/chromium1-lab.tar`,
SHA-256 `779d67653c9e351dade24fe6ae661be963155026b7148676def4d70634174232` (as [measurement 0581](0581-whom-chromium-159-calls-on-its-own.md)
says). On one build VM:

```
VM_HOST=<vm> VM_RUN_TIMEOUT=21000 vm-run.sh ~/tcc/atomos-chromium1-lab -- bash build.sh
VM_HOST=<vm> vm-run.sh ~/tcc/atomos-chromium1-bench -- bash fetch.sh
VM_HOST=<vm> vm-run.sh ~/tcc/atomos-chromium1-lab -- bash run.sh speed-desktop speed plans/desktop.json
VM_HOST=<vm> vm-run.sh ~/tcc/atomos-chromium1-lab -- bash run.sh speed-desktop2 speed plans/desktop2.json
VM_HOST=<vm> vm-run.sh ~/tcc/atomos-chromium1-lab -- bash run.sh speed-kiosk speed plans/kiosk.json
VM_HOST=<vm> vm-run.sh ~/tcc/atomos-chromium1-lab -- bash run.sh speed-js speed plans/js2.json
VM_HOST=<vm> vm-run.sh ~/tcc/atomos-chromium1-lab -- bash run.sh speed-js8 speed plans/js5.json
VM_HOST=<vm> vm-run.sh ~/tcc/atomos-chromium1-lab -- bash unit-probe.sh
VM_HOST=<vm> vm-run.sh ~/tcc/atomos-chromium1-lab -- bash unit-run.sh speed-mdweunit plans/mdweunit.json
VM_HOST=<vm> vm-run.sh ~/tcc/atomos-chromium1-lab -- bash run.sh speed-mdweprctl speed plans/mdweprctl.json
python3 -I ~/tcc/atomos-chromium1-lab/analyse.py <the session's results>
python3 -I ~/tcc/atomos-chromium1-lab/jsfit.py <each JetStream session's results>...
```

On a VM other than the build's, a copy of the lab with `seed/keep` (the
build's kept files) and `seed/bench` (the two archives) beside it lays
both, checked against the stripped `chrome`'s digest and the pins
(`run.sh`). `unit-run.sh` runs a session whole inside
`systemd-run --user -p MemoryDenyWriteExecute=yes`: the session's root is
made first as a tar, since the unit's `NoNewPrivileges=` leaves
`newuidmap` powerless, and unpacked inside as the one id of a user
namespace; the browser has uid 1000 in a namespace nested in it.

A plan names its variants, the switches of each, its rounds and the limit
of a run; a variant with `"mdwe": true` is started by `speed.py` with
`prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN)` in the child before it
executes the browser (the first desktop session, `desktop1` here, stopped
after its first round); `BROWSER=<program>` measures another browser by the same pages,
as the engine host of atomos's own (02-webengine1, 03-webspeed) is to be.
Ran 2026-12-31 07:07-09:26 UTC on atomos-build16, and 11:04-12:45 UTC on
atomos-build16 and atomos-build5 (the unit's runs and JetStream's later
sessions), and 13:56-13:58 UTC on atomos-build7 (the prctl runs with
`NoNewPrivs` written).
