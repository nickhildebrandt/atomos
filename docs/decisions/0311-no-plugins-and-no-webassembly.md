# 0311 -- No plugins and no WebAssembly: who wants more changes atomos's own source

**Date:** 2026-12-23 · **Status:** amended 2026-12-26 by 0399 (§3's count;
GStreamer's elements) and 2026-12-27 by 0407 (no NVIDIA graphics, nouveau
refused too); accepted 2026-12-23 by the owner (voice,
06:44, 06:46 and 06:53) · **Supersedes:**
[0049](0049-modules-as-webassembly-components.md) · **Amends:**
[0275](0275-resources-every-change-a-typed-declaration.md) (its
third-party module, people's plugins; the foreign installation program),
[0277](0277-the-project-s-own-tests-and-one-result-record.md) (a plugin's
tests), [0051](0051-every-step-has-a-time-limit.md) (a plugin's manifest)
· **Paragraphs:** §3, §5, §5a · roadmap M13.1-M13.5 (closed), M3.199 ·
[Q-649](../QUESTIONS.md#settled) ·
research `primitivesplan` and `pluginboundary` (2026-12-22) · **Amended
by:** [0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) (§3's count; GStreamer's elements);
[0407](0407-no-nvidia-graphics-in-atomos-1-0.md) (no NVIDIA graphics in
1.0, nouveau refused too)

> **Amended 2026-12-26** by
> [decision 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
> (the owner, 2026-12-26 22:40 and 22:50, D-20261226-2240 and -2250; the
> binding granted by his rule for C libraries, D-20261222-2036, in the
> coordinator's ruling of 23:11). Point 5's "§3's five `unsafe` modules
> and no sixth" counted §3 without `atomos-openssl`, granted the day
> before ([decision 0261](0261-atomos-openssl-the-one-openssl-boundary.md),
> the sixth), and §3 now names `atomos-media-codec` too, FFmpeg's one
> binding, and counts seven. FFmpeg loads no module: FFmpeg's
> components are chosen when atomos builds it and linked, never found or
> opened at run time, so point 1 holds unchanged. The plugins point 5
> names as foreign programs' own lose GStreamer's elements as GStreamer
> leaves atomos (the brief gstreamerexit).

## Context

[Decision 0049](0049-modules-as-webassembly-components.md) planned modules
of other authors as WebAssembly components against a versioned interface,
run by wasmtime, with an SDK published for them; none of it was built. On
the evening of 2026-12-22 the owner revived its goal -- one kind of module,
people's modules equal to atomos's own -- and two studies built and
measured the boundary such a module would cross:

- A plugin loaded into a running atomos program needs `unsafe`: Rust has no
  stable binary interface, so a library opened at run time is called
  through raw symbols. The owner refused that exception (2026-12-22, 22:38).
- Without `unsafe` it needs a runtime of its own. The way that came out best
  (`pluginboundary`, way A+) was a `wasm32-wasip1` program speaking length-
  prefixed frames over its standard input and output, interpreted by wasmi
  in a confined runner process per plugin: about 1 ms a composition, but an
  interpreter of about 308 `unsafe` lines kept by one maintainer, a frame
  protocol, a WASI layer of 46 functions, a budget per composition, a
  widened launcher clause in §3, six kinds of question answered from the
  lock, and a rebuild policy so that 0082's "no compatibility before 1.0"
  would not leave every other author's plugin refused at each release.
  WebAssembly components on wasmtime put the generated `unsafe` into the
  author's crate and bring 148 crates and a 25 MB host.
- Plugins compiled into the project's own build of atomos (the owner's
  first answer, 2026-12-23 06:41) would change atomos's code as a source
  addition does, while the project went on presenting its build as
  atomos's release.

## Decision

The owner, 2026-12-23 (06:44, voice): "The user can't natively make
plugins. We take the plugin feature out. We take WebAssembly out completely
too. But internally we build everything to be maximally extensible, the
folder structure included, so that a user could very, very easily go and
add something in our code, which they can then keep and maintain
separately."

1. **atomos has no plugins.** No program of atomos loads, links or runs
   another author's module as an extension of itself, at build time or on
   a machine: there is no plugin interface, no plugin manifest, no runner,
   no frame protocol and no SDK published for other authors.
2. **atomos has no WebAssembly.** No atomos program or crate holds a
   WebAssembly runtime, and nothing of atomos is built for a `wasm32`
   target. A foreign program's own WebAssembly is that program's: a web
   page's in Chromium is untouched.
3. **Who wants more changes the source** (the owner, 06:53). A person who
   wants a module atomos lacks clones atomos and adds the module to its
   code, where atomos's own modules are; it is then a module like any
   other, built, tested and held to every rule as atomos's are. atomos
   keeps no separate place and no mechanism for such additions; what it
   owes them is a structure clear enough that anyone understands it, and
   the manual's page *Add a module* (roadmap M3.199): where a module
   lives, what it touches, how it is tested and how one builds and signs
   one's own atomos. Who does so tends the clone alone. Inside, atomos's
   code is laid out to be as easy to extend as can be, its folders
   included (the owner, 06:44): one registration, and every list of
   modules derived from it; that layout is designed with the module
   architecture and the project's layout, not here.
4. **Inside atomos nothing else changes** (the owner, 06:46 and 06:53:
   "everything discussed about modules stays exactly as decided"). Decision 0275 holds
   whole: every change a typed resource; modules use each other through
   Rust; one kind of module, one registration; order, parallelism, caching
   and tests derived; footprints derived, never written by hand; conflicts
   detected; provenance on every resource; a person's own resources
   declared in the project's YAML at the same depth as a module's (0275's
   F1 (a)); no function written twice.
5. **Untouched besides:** the project's YAML with its commands, files,
   containers and tests -- its commands confined, with no `network`
   grant and never a foreign installation program (0275's amendment); §3's five `unsafe` modules and no sixth; the
   plugins foreign programs have and name so -- GStreamer's elements,
   PipeWire's, PAM's, NetworkManager's keyfile plugin, the kubelet's device
   plugins, CSI drivers, CloudNativePG's backup plugin.

The reason, in one line: a plugin loaded at run time needs `unsafe` or a
runtime of its own, both cost more than they give, and who wants more
changes the source.

Recorded here as well, because the same morning's answers carry it (see
0275's amendment of 2026-12-23 and Q-649):

- atomos never runs a foreign installation program (06:41): a vendor's
  installer script, a package's maintainer scripts or an installer run to
  see what it leaves are never executed by a build.
- atomos does not officially support foreign programs in the system
  itself (06:53). Development environments are the recommended way, and
  on servers containers and virtual machines; whoever installs something
  else brings and tends its dependencies, unhindered, and the
  documentation says so.
- No foreign kernel modules, for the sake of stability; NVIDIA only with
  nouveau, the kernel's own open source driver (06:53, confirming Q-072).
  *Amended 2026-12-27 by
  [decision 0407](0407-no-nvidia-graphics-in-atomos-1-0.md): atomos 1.0
  supports no NVIDIA graphics, and nouveau is refused too; no foreign
  kernel module stands.*

## Alternatives

- **0049 as written** -- components against a versioned WIT interface on
  wasmtime: the generated bindings put `unsafe` into the author's crate
  (measured: three errors under `forbid(unsafe_code)`), the host is three
  times the dependencies of wasmi's, and a versioned interface contradicts
  0082 before 1.0.
- **A stdio program on wasmi, one confined runner per plugin**
  (`pluginboundary`'s recommendation): no `unsafe` of atomos's, but its
  safety rests on an interpreter whose own `unsafe` cannot be made atomos's
  (0149) without the exception refused at 22:38, and it brings the frame
  protocol, the question kinds and the rebuild policy above -- a second
  build system beside the one atomos has.
- **A confined native program per plugin**: not deterministic (`rdrand`,
  the vDSO's clock, scheduling), so a cached declaration may be wrong.
- **Plugins compiled into the project's own atomos** (06:41, replaced at
  06:44): the same code as a source addition, without its honesty -- the
  result is not the signed release, yet is presented as atomos.

## Consequences

- 0049 is superseded. Roadmap M13.1-M13.5 are closed with this date and
  kept; the website's and the README's claim of modules of one's own rests
  on M3.199, the manual's page, instead of M13.1.
- **0275:** its "third-party module of 0049" and "people's own plugins"
  read as a module someone added to atomos's code; everything else in it
  stands, its F2 commands never include a foreign installation program
  and have no `network` grant, and its "every possibility" for other
  vendors' software at build time is narrowed to what atomos supports
  (06:53).
- **0277:** "whoever writes a module, a person or an AI agent, is always
  offered tests for it" stands for every module of atomos's code, one a
  person added to their clone included; the plugin in use tested at the person's place
  falls with plugins.
- **0051:** the plugin manifest's time limit falls; a module added to the
  source declares its steps' limits through `Step::new` as every module
  does, so the compiler is the check for it too.
- Planned uses of WebAssembly elsewhere go with it: Graphviz through wasmi
  on the Management Plane (M7.25) and Graphviz as WebAssembly inside the
  Typst documents (Q-502, M14.23, M14.38) draw by other means, settled
  when their rows are briefed. **Struck 2026-12-23** (Nick, voice, 07:42,
  D-20261223-0742-9): the sentence here left to M14.1, and to the owner to
  confirm, how Typst would be embedded without its WebAssembly runtime.
  Typst goes completely; every release's project document is JSON and
  HTML, signed and interactive. Nothing of Typst is embedded, so there is
  no WebAssembly runtime of Typst's to take out, no Typst document left
  for the diagrams above to be drawn in, and nothing about it left for the
  owner to confirm; the document and how its diagrams are drawn are
  redesigned by the block releasedocument (M14.1).
- The CONTRIBUTING rule that `atomos-modulekit` knows no concrete module
  stays, for the inside's sake: it is what lets a module be added beside
  the others without changing the kit. **Amended 2026-12-25** (the
  coordinator, ruling on the grantdoors review, finding 1; roadmap
  M15.127): the kit names the closed list of what a build may run -- the
  recipes of the build facility (`atomos_modulekit::recipes`) -- since
  sealing that list there is what the compiler holds; it knows no module
  beyond that. A new thing built from source edits that list, and that is
  intended: the list is what a reviewer reads.
- Reversal costs nothing built: no code, schema or dependency existed for
  plugins or WebAssembly when this was decided.
