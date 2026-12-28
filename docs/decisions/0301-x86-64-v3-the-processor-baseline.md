# 0301 -- x86-64-v3 the processor baseline of everything atomos builds, and nothing older

**Date:** 2026-12-23 · **Status:** accepted, the owner's decision by voice
(Nick, 2026-12-23 04:39, D-20261223-0439), recorded as
[Q-647](../QUESTIONS.md#settled); it confirms Q-600's x86-64-v3 and makes
it global, and voids E2's x86-64-v2 (2026-12-20 ~23:12, confirmed
2026-12-22 20:40); **amended 2026-12-23** by the owner's decision on what an
older processor shows (Nick, 2026-12-23 08:09, D-20261223-0809-7), see the
note of 2026-12-23 · **Paragraphs:** §3, §5 · roadmap M0.77 ·
[measurement 0215](../measurements/0215-x86-64-v2-against-v3.md)

## Context

Q-600 (2026-12-20 ~21:12) made x86-64-v3 -- AVX2, BMI1/2, FMA, MOVBE --
the baseline of atomos. Two hours later (E2) the owner lowered it to
x86-64-v2 for the machines atomos runs on, to keep the fanless router
boards of Intel's Goldmont Plus and Tremont, which have no AVX; on
2026-12-22 20:40 he confirmed it, with faster paths for v3 chosen at start
where a measurement shows they pay. The block carrying that out measured
what v2 costs (measurement 0215): the image editor's colour step 1.2 to
1.5 times slower, missing its 16 ms a frame, and `atomos-crc` 1.7 times;
and a path chosen at start would have needed an `unsafe` call outside the
five modules CONTRIBUTING §3 allows. On 2026-12-23 04:39 the owner decided
for v3, globally, with older hardware not supported.

## Decision

1. **One level, x86-64-v3, for everything atomos builds**: the workspace
   -- `atomos` on a build machine and every program of an image --
   OpenZFS and whatever else atomos compiles, Rust and C alike
   (`.cargo/config.toml`'s `target-cpu=x86-64-v3` and `-march=x86-64-v3`,
   the `contract` stage's row).
2. **One value says it**: `atomos_hardware::level::BASELINE`, a `Level`
   of the psABI whose `word()` is the level's name as rustc, GCC and a
   record write it, whose `of()` reads it from CPUID's bits, and whose
   `oldest_model()` is QEMU's model of its oldest processor with AES-NI.
   The processor's capability (`Capability::MicroarchitectureLevel`,
   written `x86-64-v3`), the image programs' build, the refusal below, the
   tests' oldest processor and the requirements' basis follow it; a test
   holds `.cargo/config.toml` to it. Anything else that needs the baseline
   -- a recipe's flags, the kernel's configuration -- reads it there.
3. **Nothing older runs, and it is said before anything happens.**
   - `atomos` -- the command line, its installer among it -- checks the
     processor first, before it reads or writes anything, and refuses one
     below the level in one sentence: *this processor lacks x86-64-v3
     (AVX2, BMI2 and FMA among it), which every program of atomos is
     compiled for, so atomos does not run on it*. The check is compiled
     for v3 like the rest of the program: it does little more than read
     CPUID's bits and compare them, but nothing holds the compiler to
     emitting no v3 instruction on the way, so the sentence is a best
     effort; the guarantees are the installer's comparison and the
     requirements. (Measured since: on a processor that itself lacks the
     level the sentence is never said, and decided since: there the
     program ends as the processor makes it end, and the manual says which
     processors are needed -- see the note of 2026-12-23.)
   - The installer holds the machine to every image's minimum, whose
     capabilities include `x86-64-v3` (decision 0099), and the updater
     holds an update to it.
   - `atomos-init` cannot say why it stops on such a processor: its first
     AVX2 instruction faults (docs/boot/atomos-init.md). Nothing refuses
     the machine before it: atomos Setup is the second profile of the same
     UKI and starts through the same `atomos-init`, so on a processor
     below the level the installer stops at the same place. On an image
     with a screen session nothing is put on the screen (`fbcon=map:9`),
     and the reboot after a panic, which `atomos-init` sets, is never set:
     the firmware's logo stays and the machine hangs (corrected
     2026-12-23, architecture review r37, R37-6). Whether a message is
     added there is the owner's question, open (F1 of the owner's report,
     2026-12-24).
4. **A program built for another processor fails the build, not the
   machine.** The build of the image programs passes `.cargo/config.toml`'s
   processor on only where it is the baseline, named for both compilers: a
   `target-cpu` or `-march` of any other processor, or a `target-feature`
   -- which adds or takes away an instruction set -- is refused naming its
   line and its flag, and a file that tells a compiler no processor, whose
   programs would be built for the oldest x86-64, is refused naming the
   compiler. Only `-mtune` is chosen freely.
5. **No choice between levels at run time.** No code of atomos's chooses
   between x86-64-v2 and v3 at start, and none is to be written; the
   mechanism proposed for it -- a sixth exception of §3 for one `unsafe`
   call -- is not needed and not asked for. A choice at start stays only
   for features above v3 where it already exists and is measured, made by
   the libraries that have it: OpenSSL (SHA-NI, VAES, AVX-512), the
   kernel's crypto API (dm-verity's SHA-256, roadmap M15.87), OpenZFS's
   checksums and RAID-Z parity, libzstd, and crates such as `memchr` and
   `crc32fast`.
6. **Every machine the tests start offers v3.** KVM's `host` on the build
   VMs (AMD EPYC, Zen 5) and on any test host; the emulator's `max`; and
   `Level::oldest_model()`, QEMU's `Haswell-v2` (Haswell without TSX, which
   the build VMs' hosts do not give and which is no part of the level), on
   which the gateway's image boots and holds every claim
   (`a_configuration_becomes_a_machine_that_starts_on_the_oldest_processor_atomos_supports`).
   QEMU's own properties say that model has every instruction set of the
   level and AES-NI, and none of AVX-512, the SHA extensions or VAES, so a
   library's choice at start takes its fallback there
   (`every_machine_described_is_one_qemu_takes_with_each_device_in_its_slot`).
   QEMU's default, `qemu64`, has none of v3 and is never used.

## Consequences

- **The drawback, said openly.** Many machines with a TPM 2.0 --
  Intel's firmware TPM (Platform Trust Technology) -- have no AVX2, and
  atomos does not run on them: Intel's Atom-class Pentium and Celeron up
  to Jasper Lake (2021) and the Core-based Pentium Gold and Celeron of
  the desktop up to Comet Lake (2020), the fanless mini PCs and small
  router boxes the owner named in E2 among them. Intel's product pages
  (accessed 2026-12-23, read by the coordinator from search extracts, not
  whole pages) list for the Celeron N5105 (Jasper Lake, 2021) SSE4.2 and
  no AVX2, and for the Pentium Gold G6400 (Comet Lake, 2020) SSE4.1 and
  SSE4.2 only; the Celeron 6305 and Pentium Gold 7505 (Tiger Lake,
  October 2020) are the first Pentium and Celeron with AVX2. The Celeron
  J4125 (Gemini Lake), J6412 (Elkhart Lake) and Pentium Silver N6005
  are of the same Atom-class families and not confirmed one by one. That
  a processor lacks AVX2 is read from Intel's list not naming it, and
  that AVX2 brings the rest of the level is shown by no such page: so the
  refusal holds a processor to every feature of the level, never to AVX2
  alone. **What limits it:** the Intel Processor N100 (Alder Lake-N,
  2023), whose product page lists AVX2, and its kin are what small boxes
  are sold with since 2023, and atomos runs on them. AMD's processors have
  the level in the Excavator (2015) and Zen designs, but not in the
  low-power Jaguar and Puma cores of 2013 to 2015, which AMD's embedded
  G-series kept selling for years after -- the GX-412TC of the PC Engines
  APU2 router boards among them (from the cores' documented instruction
  sets, not checked against a product page). The owner knows and accepts
  the drawback (2026-12-23).
- What the compiler vectorises for AVX2 keeps doing so; measurement 0215
  shows where v2 would have cost.
- A machine moved to an older processor stops at its init; the updater's
  check holds an update to the level, not a machine already running.

## Note of 2026-12-23: what happens below the level, measured

Point 3's sentence is said only where a hypervisor presents a processor
below the level on hardware that has it. On a processor that itself lacks
the level, no program of atomos says anything:

- **The program ends before its first line.** `atomos`, built for
  x86-64-v3, run as the first process of QEMU guests on atomos-build12,
  with Debian's kernel and nothing installed: on `Westmere-v1` (x86-64-v2),
  emulated and under KVM alike, it ends with "invalid opcode" at a
  `vxorps` right after `sysconf(_SC_PAGESIZE)` -- the start of Rust's
  runtime, before `main`. A program of one line built for v3 ends the
  same way. No Rust code compiled for v3 can check for v3 itself.
- **An image's machine stops at its init**: the kernel panics, "Attempted
  to kill init!", with no sentence of atomos's (the same image on
  `Haswell-v2` holds every claim; the isabaseline report has both
  captures).
- **Where it is said**: under KVM on a host of the level, with QEMU's
  `IvyBridge-v2` -- AVX, but no AVX2, BMI or FMA -- the program starts,
  since the hardware runs what the model hides, and `atomos` refuses with
  point 3's sentence. Emulated, the same model ends at an illegal
  instruction, as the real processor would. That is the one case the check
  in `atomos` serves: a virtual machine given an older model than its host,
  as a migration baseline below Haswell does.

The requirement -- a processor below the level refused in one sentence
that says why, before anything happens -- was not met there.
What would have met it by construction, measured too: GNU ld's
`-z x86-64-v3` writes the note "x86 ISA needed: x86-64-v3" into a program
(binutils 2.44), and Debian's loader (glibc 2.41) then refuses the program
on an older processor before any of its code runs -- `atomos: CPU ISA level
is lower than required`, glibc's words rather than atomos's. rust-lld,
rustc's own linker, ignores the option and writes no note, so every
program would be linked by GNU ld; for `atomos` that cost no measurable
time beyond the VM's noise (compile and link 105-122 s against 89-116 s).
It would change `.cargo/config.toml`.

**Decided 2026-12-23** (Nick, 2026-12-23 08:09, D-20261223-0809-7): a
message that an older processor is not supported if that is easy, else the
crash, written in the manual. The message is not easy -- the only way
measured says it in glibc's words, not atomos's, and only by linking every
program of atomos with GNU ld instead of rustc's own linker -- so the
coordinator ruled the same morning:
**on a processor that itself lacks the level, the program ends as the
processor makes it end, and the manual says which processors are needed**
(manual, "Requirements"). No linker note is written, and
`.cargo/config.toml` keeps rustc's own linker. Point 3's sentence stays
where it is said: a processor a hypervisor presents below the level on
hardware that has it.

## Alternatives

- **x86-64-v2 with paths chosen at start for v3** (E2, the block's first
  form): keeps the boards above, costs the image editor its frame budget
  until a sixth `unsafe` exception is granted, and leaves a choice at
  start in every path that pays. Measured (0215), and decided against.
- **x86-64-v2 alone**: the same boards, the speed of 0215's v2 column
  everywhere.
- **Two builds of every program**, one per level, chosen when installing:
  twice the build time and the image's programs, and a machine moved to an
  older processor stops.

## Noted 2026-12-28: the image programs' build removed

Point 2's "the image programs' build" follows the baseline no longer:
that build, `atomos_engine::programs::build`, was removed on 2026-12-26
(decision 0045 as amended that day; roadmap M2.2, M2.36). The release
programs are built by `cargo xtask release programs` with
`.cargo/config.toml`, which a test holds to `BASELINE`, until the base
line's Cargo recipe builds them (M2.2); the rest of this record stands.
