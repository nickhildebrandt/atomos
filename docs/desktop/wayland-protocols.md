# The Wayland protocols' code

The atomos Desktop speaks Wayland through Rust generated from each
protocol's XML. That code is generated **once**, into files the repository
checks in, and is **never edited by hand** (the owner's decision of
2026-12-21, roadmap M22.74). It is never generated at build time by a
macro: what a build compiles is what a reader of the repository reads, and
a change of it is a diff a review sees. What atomos changes lives in a thin
layer above it -- `atomos-wayland`, the compositor's state machines -- or in
the generator itself.

## The pieces

```text
crates/atomos-wayland-protocols/
  protocols/pins.yaml          what is generated, from which release, each file's SHA-256
  protocols/*.xml              upstream's XML, byte for byte as the release ships it --
                               wayland's, wayland-protocols' and wlroots';
                               and atomos's own, atomos-desktop-shell-v1.xml,
                               atomos-motion-v1.xml, atomos-keys-v1.xml and
                               atomos-protected-surface-v1.xml, written here
  protocols/keys/<project>.pgp the release signers' primary keys, pinned in pins.yaml
  src/generated/               the code: never edited by hand

crates/atomos-wayland-scanner/  the generator: wayland-scanner 0.31.11, adopted
crates/atomos-manual-build/src/wayland.rs  cargo xtask generate [--check] wayland | wayland update
ci/generated.tsv               its row: the code, the generator and the XML it is generated from
```

```text
  pins.yaml --SHA-256--> *.xml --read (wayland.dtd, strict)--> model
                                                                 |
                             generate (both sides) + prettyplease v
                                                       src/generated/**
                                                                 |
  cargo xtask generate --check (stage 2): generated again == checked in
```

A protocol of atomos's own -- `atomos_desktop_shell_v1`, between the compositor
and its desktop shell's components,
[`atomos_motion_v1`](motion-protocol.md), the desktop's motions run on an
app's layers, `atomos_keys_v1`, keys resolved once for every client
([keys resolved once](atomos-keys.md)), and
[`atomos_protected_surface_v1`](protected-surface-protocol.md), a surface
left out of every capture of the screen -- is pinned the same way but names
no release: its XML is written in `protocols/` and held to its SHA-256
like upstream's, and its code, both sides, is generated and checked with
the rest (modules `desktop_shell`, `atomos_motion`, `atomos_keys` and
`atomos_protected_surface`).
Nothing of atomos generates protocol code at build time, its own protocols
included.

### The version generated

A server chooses the version it serves, and the server's side of the
wire (`atomos-wayland-server`) refuses a request newer than the version a
client bound. Code generated at the XML's own version would therefore
hold requests the compositor never receives -- arms of a `match` no test
can reach. So a pin may name the **`version`** its protocol is generated
at:

```yaml
  - module: text_input
    sides: [server, client]
    upstream: wayland-protocols
    path: unstable/text-input/text-input-unstable-v3.xml
    sha256: ea054823...
    version: 2
```

Every interface's version is capped to it, and each request, event,
enumeration and value whose `since` is newer is left out: the code is
exactly the version served -- `zwp_text_input_v3` version 2 here, which
decision 0222 serves since its amendment of 2026-12-27, and which
wayland-protocols 1.50 says too: the pin holds the code there when a later
release adds a version 3 the compositor does not serve. A
protocol adds messages at the end of an interface, so the ones left out
are the last and every kept message keeps its opcode; XML that adds a
message before one it keeps cannot be capped there, and is refused. A pin
without `version` is generated at the XML's own. The scanner's
`tests/pins.rs` holds both: a capped protocol has no newer message,
event, value or enumeration, and an interleaved one is refused.

## The generator

`atomos-wayland-scanner` is wayland-scanner adopted (CONTRIBUTING.md §5d
rule 47, declared in the crate's manifest): its model and generators
followed file by file and held to atomos's rules, its upstream watched by
the scheduled watch. Where it
differs from upstream, and why:

- **A strict reader.** An element, attribute or value `wayland.dtd` does
  not allow is refused with the byte it was found at, never passed over: a
  newer release that says something new is a failure to look at, not code
  generated as if it had not said it. Names are ASCII identifiers, so
  nothing the XML says becomes anything but a name, and text holds no
  character the generated documentation could not carry -- a control
  character but a tab or a line feed, or a turn of the text's direction,
  which rustc refuses in a comment. The reader is fuzzed
  (`read_wayland_protocol`), and every file it generates there is parsed
  again.
- **Rust, parsed again.** Each file is parsed once more as prettyplease
  wrote it: tokens that are Rust could still be written as text that is
  none, and the generator hands on no file that would not build.
- **Exhaustive enumerations.** No `#[non_exhaustive]` (§5d rule 26): a new
  request or value is a variant every `match` has to answer the moment the
  code is generated again. A value the code does not know arrives as
  `WEnum::Unknown`.
- **No panic, no C, no `unsafe`.** A malformed message is the protocol's
  `BadMessage`; libwayland's C tables are not generated.
- **Plain sets of flags.** A `bitfield` enumeration is a type over the
  wire's `u32` with a constant per flag, written out rather than expanded
  by the `bitflags` macro, which no reader would see.
- **No secret printed.** A message's `Debug` is derived, but where an
  argument of text or bytes is named as a secret by §5d rule 48's words
  -- xdg-activation's `token`, which lets whoever holds it take the
  focus: that enumeration's `Debug` is written out, the argument shown as
  `withheld`, so that no log line, panic or assertion prints it.
- **One file an interface and side**, formatted by prettyplease, a library
  (§3: no program run); rustfmt leaves the directory as the generator
  writes it (`#[rustfmt::skip]`).

## Regenerating and updating

`cargo xtask generate` writes the code from the pinned XML, as it writes
every generated file of the repository (`ci/generated.tsv`), each file of
the XML first held to its SHA-256: the files that differ are written,
the ones no longer generated removed -- those first: a symbolic link
where generated code belongs is such a file, and goes before anything is
written, so nothing is written through it; a file is replaced, never
written through; and the directory itself may be no link. A change of the
generator is made together with the code it regenerates. `cargo xtask
generate --check` compares the same way and writes nothing.

`cargo xtask wayland update` pins each project's newest release. It
knows where each publishes: wayland and wayland-protocols under GitLab's
`wayland` group as `.tar.xz`, and wlroots -- whose `protocol/` directory
carries input-method-v2 and virtual-keyboard-v1, the input method's
protocols no Wayland release has (decision 0222) -- under `wlroots` as
`.tar.gz`. A project it knows no place of publication for refuses the
update.

1. It asks freedesktop.org's GitLab for the project's releases and takes
   the newest that is no pre-release (Wayland numbers those `x.y.90` and
   up; a tag that is not numbers alone, wlroots' `-rc` ones, is passed
   over).
2. It fetches the release's tarball and the detached signature beside it.
3. The signature must hold for a key the pins name -- by the SHA-256 of its
   key packet, anchored whatever its self-signatures say (Q-283) -- and the
   key file must hold exactly the pinned keys. Anything else refuses the
   update before a file is written.
4. Each protocol's XML is taken out of the tarball and read, the new pins
   written and read back, and the code generated -- all in memory: XML
   past the reader's 4 MiB or no protocol, pins that would not read, or
   code that would not generate refuse the update with the crate as it
   was.
5. Only then are the XML and the pins written and the code regenerated.

What changed is the repository's diff, reviewed as any other. The command
may run unattended; it changes nothing a review has not seen until the
diff is landed.

## What holds it

- Stage 2 runs `atomos-manual-build`'s test
  `every_generated_file_of_the_repository_is_what_its_generator_writes`,
  the product's part of `cargo xtask generate --check`, on the repository,
  which fails on a file edited, added or left behind, or XML that is not
  the file pinned; its test of a workspace of its own makes each happen.
- Every file the scanner writes opens with the mark `@generated`, and
  stage 1's conformance rule C-GENERATED-1 holds the marked files and the
  rows of `ci/generated.tsv` to each other; the lint stage's rule of
  M22.74 (`atomos_conformance`) fails on a `src/generated/` in any other
  crate, and on this one's holding nothing.
- `tests/every_construct.rs` compiles and lints the code of a protocol of
  the tests' own that says everything a protocol can, so that a construct
  no protocol atomos speaks uses yet still builds. Its code is generated
  like the crate's own, `cargo xtask generate every-construct`, and held
  to its generator by the same comparison in stage 2.
- No crate but `wayland-client` can depend on `wayland-scanner`, and none
  on `wayland-protocols`: cargo-deny's bans (`deny.toml`) refuse it. The
  scanner's macros are procedural, so they are called only through a
  dependency on it, which `wayland-client` does not re-export.
- Coverage does not measure this crate's `src/generated/` (CONTRIBUTING.md
  §7): its generator is measured, and the code is held byte for byte to
  it.

## Caveats

- The core protocol's **client** side is `wayland-client`'s own: its
  connection hands out its display and registry, so the generated client
  code names `wayland_client::protocol` for the core interfaces.
  `wayland-client` still generates its own core modules inside itself at
  build time; atomos uses only that core of it. Decision 0112's amendment
  records this departure; roadmap M22.132 generates the core client side
  over `wayland-backend` and drops `wayland-client`. The core protocol's
  **server** side -- `wl_display`, `wl_registry`, `wl_callback` -- is
  served by `atomos-wayland-server` itself, the server's side of the wire
  adopted from wayland-backend and wayland-server (roadmap M22.5), which
  the generated server code is built on; the protocol's vocabulary
  (`Message`, `Argument`, `Interface`) stays wayland-backend's, re-exported
  by it, the one vocabulary of both sides.
- A message's variant is as large as the arguments the protocol gives it,
  and reading and writing the messages is one `match` with an arm for
  each; each interface file with two or more messages allows Clippy's
  `large_enum_variant` and `too_many_lines` for those reasons.
- `update` is safe to run unattended, and nothing runs it so yet: a timer
  or a CI job of its own is roadmap M22.74's still to do.
- The generator and `wayland.rs` move into the CI tooling with ci1.
