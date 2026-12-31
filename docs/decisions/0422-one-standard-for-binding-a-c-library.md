# 0422 -- One standard for binding a C library

**Date:** 2026-12-29 (drafted 2026-12-27 by the study cbindings) ·
**Status:** amended; accepted: the owner's, 2026-12-27 19:53, D-20261227-1953-5
("every binding to a C library atomos uses is written by atomos, by one
standard for form, place and checks: a core task"); its form the
coordinator's under D-20261227-1526-33 (`unsafe` is the coordinator's,
only where needed, well enclosed, tested, reasoned, tidy in the crates);
with D-20261222-2036 (one rule for every C library: generated, one checked
wrapper, a row on the short list) · **Amended by:** the brief
tpmtransport (2027-01-01, the coordinator's call on foldtrainb73's hung
tests; roadmap M3.425: tpm2-tss's transmission interface atomos's own) ·
**Paragraphs:** CONTRIBUTING §3
("Binding a C library", the table of binding crates), §5, §7, §15.1 ·
**Amends:** [0074](0074-the-cryptography-crate.md) (2026-12-29: the TPM
through atomos's own binding, `atomos-tss2`, not `tss-esapi`),
[0261](0261-atomos-openssl-the-one-openssl-boundary.md) (its
amendment of 2026-12-24, "one generator for every C library's binding",
becomes this record's section 3), [0125](0125-atomos-syscall.md) section 5
(the oracle of a hand declaration),
[0131](0131-multiprecision-adopted-from-rug.md) (GMP, MPFR and MPC declared
by hand), [0113](0113-the-graphics-exception-crate.md) (EGL's and GLES's
declarations by hand "until the block that generates them"),
[0039](0039-linked-against-debian.md) (a `*-sys` crate asking
`pkg-config`; zlib and bzip2 in Rust programs), CONTRIBUTING §3 ("C
libraries may be linked ... including through a `*-sys` crate, a
`build.rs`, or a `cc` build step"; "A `*-sys` crate is used the way that
asks `pkg-config`"), and D-20261226-2311 (atomos-media-codec's `unsafe` in
"exactly five modules": its `raw` gains the generated `handles.rs` and the
hand `macros.rs`, both inside `raw`) · **Keeps:** the owner's `libc`
(D-20261227-1953: the crate stays), 0399's `atomos-media-codec`, 0054's
`atomos-zfs`, D-20261226-1651's one place for the calls into Mesa,
D-20261227-2012-3 (libinput stays, with a binding of atomos's own),
[0300](0300-the-exit-from-debian.md)'s plan of 2026-12-24 (zlib and bzip2
through the one shared library) · **Roadmap:**
[M0.620](../planning/roadmap.md) (bindingstandard)

## Context

atomos reaches thirteen C libraries from its own Rust on develop 342d21d3e4
(the study's census, ~/tcc/offload-logs/cbindings-report.md section 2), in
five forms: generated from a build host's Debian headers (OpenSSL,
Linux-PAM); declared by hand (Mesa's EGL, GLES and GBM; GMP, MPFR and MPC;
Giac; glibc's locale functions); glibc through the foreign `libc` crate;
foreign binding crates (`input` with `input-sys`, `udev` with
`libudev-sys`, `xkbcommon`, `tss-esapi` with `tss-esapi-sys`, `zstd-sys`,
`liblzma-sys`, `libz-sys` under `flate2`, `bzip2-sys`), three of which
compile a bundled copy of the library silently where `pkg-config` finds
none; and OpenZFS generated from atomos's own sysroot, which landed with
train S (zfsbindingonce) and is the form this record makes everyone's.
Each form proves its declarations differently or not at all, places its
`unsafe` differently and owes different tests; CONTRIBUTING §3 allowed "a
`*-sys` crate, a `build.rs`, or a `cc` build step" two paragraphs before
it forbade a build script that compiles C. The owner asked for one
standard, written by atomos, as safe and as checked as can be, that gets the
most out of a situation that stays `unsafe`.

## Decision

### 1. What a binding is, and which crate holds it

1. **A binding crate binds one library, or one family of libraries whose
   headers share types** (OpenSSL's libssl and libcrypto; FFmpeg's libav*;
   tpm2-tss's esys, mu and tctildr; GMP, MPFR and MPC), and nothing else.
   Two crates never bind headers that share a type, since each would make
   its own Rust type of one C type. A family that shares no type is one
   crate per library (zstd, liblzma and liblz4 are three).
2. **It is named for what it binds**: `atomos-openssl`, `atomos-zfs`,
   `atomos-libinput`, `atomos-xkbcommon`, `atomos-zstd`, `atomos-tss2`,
   `atomos-libpq`; a family by the family (`atomos-multiprecision`). A
   name given before this record stays (`atomos-graphics` for Mesa's EGL,
   OpenGL ES and GBM, `atomos-media-codec` for FFmpeg, `atomos-giac`,
   `atomos-textdomain`); CONTRIBUTING §3's table of binding crates says
   what each binds. A family whose headers share a type is one crate even
   across projects: libisofs declares libburn's `struct burn_source`, so the
   two are one crate.
3. **The C library itself** (glibc) is bound by the `libc` crate, which the
   owner keeps (D-20261227-1953), under `atomos-syscall` and
   `atomos-syscall-process` (decision 0125); a test may name it as a
   dev-dependency. It is the one foreign declarations crate atomos uses.
   A binding crate's C base types are `core::ffi`'s; it names `libc` only
   where its library's header takes a glibc type (`FILE`, `time_t`,
   `pid_t`). A glibc function `libc` does not declare (`bindtextdomain`,
   `bind_textdomain_codeset`, `pidfd_spawn` in the lock's release,
   `vsnprintf`'s form with a `VaList`) is a generator row over glibc's
   header in the crate that calls it, never a hand declaration.
4. **No foreign binding crate.** No `-sys` crate or wrapper of one, of any
   C or C++ library, is a dependency of a member (D-20261227-1953-5). The
   graph of a member that builds a tool which does not ship
   (`atomos-manual-build`: mdbook, whose `psm` and `stacker` compile
   assembly) is named in the table as a tool's, under D-20261227-1953-7
   ([decision 0437](0437-tools-that-are-not-shipped-may-use-what-large-projects-use.md)),
   and nothing of it reaches an image. The foreign crates on the locks when
   this record is written are rows of the debt list (section 9), each with
   the block that replaces it.
5. **Named dependents.** A binding crate is depended on only by the crates
   the direction table (CONTRIBUTING §5, `ci/dependency-direction.tsv`)
   names for it, normally one: the crate that gives atomos's own concept
   over it (`atomos-cryptography` over `atomos-openssl`, the compositor
   over `atomos-libinput`); more only where a decision names them
   (`atomos-graphics` for the compositor and the interface library,
   D-20261226-1651) or as a test's dev-dependency.
6. **One table of binding crates**, `atomos_conformance::bindings`: each
   crate, its library, its precondition prefix, how its declarations are
   made (generated, the C library's `libc`, or by hand until a named block
   generates them), its `raw` module and whether its C side runs
   instrumented. CONTRIBUTING §3 shows it, with each crate's release, its
   dependents and where its library runs (section 6) beside, and the
   module's test holds that table to the module row by row; the `unsafe`
   stage reads its crates and modules from it, and the sanitizers stage
   its selection; nothing writes the list a second time.

### 2. The shape of a binding crate

1. **`raw` is the only module with `unsafe`**, under the crate's
   `#![deny(unsafe_code)]` and the module's one `#[allow(unsafe_code)]`
   (CONTRIBUTING §3, C-UNSAFE-1). It holds:
   - `ffi.rs`: the declarations, generated (section 3), private to `raw`;
   - `handles.rs`: the owning and borrowed type of every C object the
     crate hands out, generated from the crate's `handles.list` (section 4);
   - `macros.rs`, where the header has them: what bindgen cannot declare,
     written by hand and held by the header probe (section 7.2);
   - the functions that make the foreign calls, each one call or the calls
     of one operation whose precondition is theirs together, and the
     callbacks (section 5), written by hand.
2. **Pointers never leave `raw`.** No item outside `raw` -- a field, a
   parameter, a return type -- holds a raw pointer, a `NonNull`, an `ffi`
   type or a C integer that stands for a handle (such an integer, `ESYS_TR`
   or an `EGLint` attribute key, is generated as a new type by bindgen's
   `--new-type-alias`, so that it is an `ffi` type by its path). Outside
   `raw` is safe Rust over owning types, as `#![forbid]` would make it; the
   invariant "this pointer is live and ours" is made and kept by `raw`
   alone, which is the module boundary the language makes the boundary of
   `unsafe` (the Rustonomicon, "Working with Unsafe").
3. **The safe layer is shaped like the library**, not like atomos's use of
   it: atomos's policy (which algorithm, which device, which defaults) is
   the dependent's.
4. **Every public item names the foreign interface it reaches**
   (CONTRIBUTING §3, "A binding names what it binds"; its rule M0.399).

### 3. Generation

1. **Declarations are generated, never written**: `cargo xtask build
   binding` (atomos-ci's `binding`, decision 0261 as amended 2026-12-24)
   runs the pinned bindgen over the crate's `bindings.h` for exactly the
   symbols of its `bindings.list` and writes `src/raw/ffi.rs`, checked in;
   the `deps` stage's job `deps/binding` writes it again and fails a byte
   of difference. The generator's table, `BINDINGS`, names each generated
   binding by its row of the table of binding crates.
2. **From the library atomos ships**: the headers are a component of the
   project's sysroot (`atomos-sysroot`, roadmap M24.8), the release and its
   pin's SHA-256 named in the file's header, as `atomos-zfs`'s are
   (zfsbindingonce). Until a library is a component of the sysroot, its row
   reads the build host's package (`Source::Package`, the form OpenSSL's,
   Linux-PAM's and glibc's rows have when this record is written): an
   intermediate state with its end queued (04-bindingsysroot, which removes
   the form), each such row on the debt list of section 9 with that
   carrier; a library that is a component takes `Source::Sysroot` from its
   first row.
3. **Fixed options for every binding**, in addition to the generator's
   earlier ones (`--rust-edition 2024`, `--rust-target`, `--allowlist-item`
   over the list, `--opaque-type` where the table says so,
   `--merge-extern-blocks`, `--sort-semantically`, `--no-doc-comments`, the
   binding's macro type and enumerator names, `--disable-header-comment`):
   `--use-core` (C types from `core::ffi`) and `--generate-cstr` (a C
   string macro is a `&CStr`); layout assertions kept (bindgen's
   compile-time `const` assertions of every structure's size, alignment and
   field offsets); a C enumeration as constants of its type, never a Rust
   `enum` -- a Rust `enum` in bindgen's output is refused, since a value
   outside the enumeration would be undefined behaviour (bindgen's own
   documentation of `--rustified-enum`); `va_list` written
   `core::ffi::VaList<'_>`, stable since Rust 1.99.0 (the pinned 1.101.0's
   `library/core/src/ffi/va_list.rs`: `#[stable(feature = "c_variadic",
   since = "1.99.0")]`; rust-lang/rust#155697; the Rust 1.99.0 release
   notes, 2026-10-01; verified by bindingstandard).
4. **What a list line says.** A line of `bindings.list` is a symbol alone,
   or a symbol and one word: `<symbol> safe <precondition id>` writes the
   function `safe fn` in the `unsafe extern` block (Rust 2024), only for a
   function that takes and answers no pointer, callback, handle or
   descriptor, takes no variadic argument and touches no state
   (`ZSTD_versionNumber`), the id naming why;
   `<symbol> newtype` generates a handle integer's typedef as a new type
   (`--new-type-alias`); `<symbol> fallback` reads an object-like macro
   bindgen's own evaluator cannot through clang (`--clang-macro-fallback`,
   which bindgen turns on for every macro of the run at once: the mark
   says which macro needs it, and the list's macros are all read so).
5. **What bindgen cannot declare** -- a function-like macro, a `static
   inline` function -- is written in `raw/macros.rs` from the header, and
   held to the header by the header probe (section 7.2). No C is compiled
   for a binding (bindgen's `--wrap-static-fns` is not used): atomos ships
   no C of its own.
6. **The library is linked by the crate's build script alone**:
   `links = "<library>"` in its manifest, so that cargo refuses a second
   crate that links it, and `build.rs` calling `atomos_sysroot::link`,
   which holds the sysroot to its pins and says where the libraries are;
   dynamically, one copy, as CONTRIBUTING §3 has it. `ffi.rs` carries no
   link attribute; a package's row links by its link attributes until
   04-bindingsysroot ends that form. No `dlopen`, no `libloading`, no weak
   symbol: a symbol the binding needs is resolved by the dynamic loader at
   start. Two kinds of loading are the library's own and stay so: an entry
   point the library's API hands out by name (`eglGetProcAddress` for
   EGL's and GLES's extensions) is one generated table of typed
   `Option<unsafe extern "C" fn>` entries, resolved once per display, a
   missing one an error naming its extension; and a module the library
   loads itself (Mesa's drivers, tpm2-tss's TCTI modules) is named in the
   library's recipe and shipped with it, so that the image's table of
   libraries (M0.362) holds it beside `DT_NEEDED`.
7. **Versions**: the binding names the release it is generated from; its
   first call is the library's own version function where it has one,
   refusing an older one. For a crate the host command line links on
   another distribution (decision 0069), `bindings.list` holds only
   symbols the host floor's release exports (05-hostfloor).
8. **Lists by subject** (amendment of 2027-01-01, the coordinator's
   ruling on forwardingkey's binding, which would have taken
   `atomos-openssl`'s `ffi.rs` past C-LENGTH-1's 3000 lines): a binding
   whose declarations outgrow one file is split by subject, never made
   denser to fit and never put on the list of long files. Beside
   `bindings.list`, each subject the generator's table names for the
   binding (`Binding::subjects`) has a list of its own,
   `bindings/<subject>.list`, and a file of its own beside the binding,
   `src/raw/ffi_<subject>.rs`, a module the crate's `raw` declares (a
   module with modules of its own would be a directory's `mod.rs`, and
   every path that names `ffi.rs` would move).
   Every symbol is one list's, and the generator refuses a symbol two
   lists name; bindgen is asked for each list's symbols with every other
   list's blocked (`--blocklist-item`), so that each file declares its
   list's exactly and a type once, and a subject's file takes what it
   names of the binding by `use super::ffi::`. A subject's file is held byte
   for byte by `deps/binding` as the binding is, and a test shows that the
   lists of a split binding declare together exactly what its one list
   did: none lost, none twice.

### 4. Ownership, lifetimes and threads

1. **Every C object is a generated handle**: an owning type that frees it
   once, by the library's own function, in `Drop`, and a borrowed form
   whose lifetime is its owner's -- the shape rust-openssl takes from
   foreign-types and `atomos-openssl` already has (`raw::foreign`).
   `handles.list`, beside `bindings.list`, says per C object, a line each,
   `<C type> <kind> <release function> <reference> <threads>
   <precondition>`; the generator writes `src/raw/handles.rs` from it, and
   the `deps` job holds that file byte for byte as it holds `ffi.rs`.
   Three kinds, and no fourth:
   - **`object`**: the library allocates it and frees it by a function of
     one argument (`libinput_unref`, `gbm_bo_destroy`, `EVP_MD_CTX_free`);
   - **`child:<parent>`**: it is released through a parent
     (`eglDestroyContext(dpy, ctx)`, a `gbm_surface` of its device); the
     owning type holds its parent's owner -- a clone where the parent
     counts references, else a borrow with the parent's lifetime -- so that
     no child outlives its parent and the release call has the parent at
     hand;
   - **`value:<init>`**: the caller owns the storage and the library
     initialises and clears it (`mpz_t` by `__gmpz_init` and
     `__gmpz_clear`, `lzma_stream` by `LZMA_STREAM_INIT` and `lzma_end`);
     the owning type keeps it in a `Box`, so that its address never changes
     after the library has seen it, initialised in place and cleared in
     `Drop` -- inline instead only where its line cites the library's word,
     or its source at the pinned release, that an initialised value may
     move (as rug keeps GMP's numbers: GMP's structures hold no pointer to
     themselves); the first binding that needs the inline form adds its
     word to the list's grammar. The init function answers nothing -- one
     that may fail would leave `Drop` clearing storage never initialised
     -- and the type is not one the declarations hold opaque, whose `Box`
     would be of no size; the generator refuses either.

   *(Amended 2026-12-31, 09-compressionbinding, roadmap M3.308: zlib's
   `z_stream` and libbzip2's `bz_stream` are values whose init may fail
   and takes arguments beyond the storage -- `deflateInit2_(strm, level,
   method, windowBits, memLevel, strategy, version, stream_size)` -- and
   one C type each serves two uses, made and ended by two pairs. The line
   grows two forms, and no fourth kind: `value:<init>=<success>`, an init
   that answers an integer and takes the storage first and the arguments
   after it, which the owner's constructor takes in their order (`unsafe
   fn new(value, ...) -> Result<Self, answer>`), the owner made where the
   init answers `<success>` and its `Box` given back uncleared where it
   answers anything else, so that `Drop` never clears storage never
   initialised; and a role after the C type, `<C type>/<role>`
   (`z_stream/inflate`), one line a use, each its own owner
   (`ZStreamInflate`), sorted and unique by the whole column. A value of
   the first form must be of an init of one argument at least, the
   storage; one that answers nothing must not name a success; the
   generator refuses either.)*
2. **Ownership verbs are mapped by the library's own words**: a call that
   hands a reference over (`new`, `get1`, `_ref`, OpenSSL's `set0`) gives
   an owning type; one that lends (`get0`) a borrowed one; an output the
   library allocates for the caller is owned and freed by the library's
   free (`Esys_Free`, `av_free`, `free`). The reference column names the
   library's reference function, from which the owner is `Clone`, or `-`.
   `Clone` asserts the reference function's answer: one that answers a
   pointer must answer the object it was given; one that answers an
   integer, its success flag, is written `<function>=<value>` with the
   value it answers on success; one that answers nothing needs neither.
3. **`Send` and `Sync` only by citation**: a handle is neither (`-`) unless
   its line says `Send` or `Send+Sync` and names a precondition id that
   cites the library's documentation (or its source at the pinned
   release); the generator writes the `unsafe impl` with its `SAFETY:` line
   naming that id, and a compile-time test holds each verdict. The verdict
   covers `Clone` too. A clone sent to another thread while its owner
   stays is one object used from two threads at once, which `Send` alone
   does not allow (as `Arc<T>` is `Send` only where `T` is `Sync`): a
   reference function stands only on a line that stays on its thread
   (`-`) or on a `Send+Sync` one, and the generator refuses it on a
   `Send` line. Clones on two threads count at once, so on a `Send+Sync`
   line the count must be one the library makes atomic, written
   `atomic:<function>` (`atomic:<function>=<value>` for a success flag),
   which the precondition cites; the generator refuses one not so
   marked. A child that goes to another thread takes its parent along --
   as a clone of it or as a borrow -- so its parent is `Send+Sync`.
   libxkbcommon's keymap is immutable after creation but counts with a
   plain `refcnt++` (`src/keymap.c`, `xkb_keymap_ref`): its line is
   either `-` with `xkb_keymap_ref` as its reference function, or
   `Send+Sync` under a precondition that cites the immutability, with no
   reference function (`-`), and a keymap shared between threads is then
   an `Arc` around one owner, never two references of the library's.
   A libinput context is neither, since its documentation says
   nothing.
4. **Null is a type**: a pointer that may be null is
   `Option<NonNull<T>>`, a callback that may be absent
   `Option<unsafe extern "C" fn ...>`; a descriptor lent is
   `BorrowedFd<'_>`, one handed over becomes `OwnedFd` in `raw`.

### 5. Callbacks, panics and errors

1. **No unwinding crosses the border.** A callback is `extern "C"` and its
   body is one call of `atomos_foreign::contain`, which catches a panic and
   returns the value the binding gives for failure (the form
   `atomos-openssl`'s QUIC callbacks had first and now take from it).
   `atomos-foreign` is a crate of its own with `#![forbid(unsafe_code)]`:
   safe Rust that every binding crate shares, so that no shared kit of
   `unsafe` code is a new exception. Where the panic goes is fixed by where
   the callback runs:
   - **during a call on the caller's thread**: the payload is kept in a
     `Caught` the user-data box holds -- a slot behind a lock, `Send` and
     `Sync` because a library object's slot asks both, the first panic
     kept --, and the binding resumes it with `resume_unwind` as soon as
     the foreign call returns;
   - **during a release in `Drop`** (`close_restricted` inside
     `libinput_unref`, an ex-data free): resumed after the release call
     returns, unless the thread is already panicking, where it aborts --
     Rust's own rule for a panic in a panic;
   - **on a thread the library owns** (FFmpeg's worker threads, a buffer's
     free callback): there is no Rust caller to resume into, so the payload
     and its location are written to the journal and the process aborts;
     such callbacks are kept to code that does not allocate or index, so
     that the abort is a bug's report, not a path. This form comes with
     the first binding that has such a callback (02-mediacodec).
   The language's abort on an unwind out of `extern "C"` (Rust 1.81) is
   the backstop, never the plan. A C++ library is bound only through a C
   entry point of its own that lets no exception out, proven by a test that
   makes it throw.
2. **A library that longjmps over its caller is not bound.**
3. **User data** handed to a library is a pointer to a box the owning
   handle holds and frees after the library has let go of it (after the
   unregistering call or the object's destruction).
4. **Every return is checked in `raw`** and becomes the crate's `Error`,
   which names the call and the library's code and text
   (`atomos_foreign::Failure`); no C status crosses out of `raw`. A C
   string is made from a `&str` by `atomos_foreign`, an interior NUL
   refused as an error, and read from a `&CStr` as UTF-8 or refused.
5. **Log handlers** take the library's `va_list` as `core::ffi::VaList`
   and format it by glibc's `vsnprintf` -- one generator row over
   `stdio.h` in `atomos-syscall`, where glibc's functions are bound,
   exposed as one `unsafe fn` taking a `&CStr` format and a `VaList` that a
   binding's `raw` calls under its own precondition id (the format and the
   list are the library's) -- never a printf of atomos's own; the line goes
   into the journal through atomos's diagnostics; nothing of a library is
   printed to standard error.

### 6. Where the library runs

**A library that reads input from an untrusted source runs only in a
process that holds nothing that input could take** (Chromium's rule of
two: untrusted input, an unsafe language, privilege -- never all three).
FFmpeg runs in atomos Media's confined worker (0399), Giac in the
Calculator's helper (0204), the archive decoders in the confined reader
(0139). A library whose input is atomos's own or the kernel's
(xkbcommon's system layouts, the TPM's answers, ZFS's labels as the
kernel returns them, GMP's numbers) runs in its program. Three are named
exceptions, each the way every comparable system runs it, with what bounds
it: libinput in the compositor (device events; Lua plugins off, the
device-group helper not shipped), Mesa in the compositor and in every
program that draws (clients' buffers, checked by the kernel), and OpenSSL
in every program that speaks TLS -- services, the command line, the
compositor, the apps; by the lock, about 250 crates reach it through
`atomos-cryptography` and `atomos-https` -- since TLS parses a peer's bytes
by its nature and atomos has one TLS stack, not one per trust level; what
bounds it is each program's confinement (CONTRIBUTING §12), the narrow API
of `atomos-cryptography`, and OpenSSL's continuous fuzzing upstream
(OSS-Fuzz). A further exception is argued here. The table of binding
crates says, per crate, where its library runs.

### 7. Tests every binding owes

1. **Layouts**: bindgen's compile-time assertions, current because the
   `deps` job regenerates against the headers the binding names.
2. **The header probe**: every hand item -- `raw/macros.rs`, a structure
   or constant bindgen cannot read, atomos-syscall's kernel structures --
   is a line of the crate's `probe.list`: a structure (its size, alignment
   and each field's offset), a constant (its value), a macro or inline
   function (its result over the inputs the line gives). From it the
   binding job writes a C probe that includes the headers of the release
   atomos ships (the sysroot's component; until then the package row's
   headers, as the generator reads them) and a Rust test that prints the
   same from the Rust side; the test compiles the C with clang at test
   time, runs both and compares them line by line, and a difference names
   the item and the header's line. One mechanism; no header parser of
   atomos's own, and no C shipped: the probe is a test's oracle
   (CONTRIBUTING §3). Its first rows are atomos-openssl's
   `raw/header_macros.rs`; 06-declarationsproof adds the kernel's and the
   remaining libraries' rows.
3. **Every precondition id pinned** by a running test (C-UNSAFE-2); a new
   binding has no row on `ci/unpinned-preconditions.tsv`.
4. **A known-answer test of every safe entry point**, its oracle the
   library's specification or documentation.
5. **Each handle's thread verdict** held by a compile-time test, and a
   `compile_fail` twin for each `!Send` and `!Sync` verdict, which
   02-bindingchecks brings: a doc test compiles as an outside crate, which
   cannot name the crate's own `pub(crate)` owners, so the twin needs a
   form of its own. Until then a missing verdict is held by construction
   (an owner holds a `NonNull`, neither `Send` nor `Sync`).
6. **The sanitizers stage** (M0.135, `cargo xtask schedule run
   sanitizers`) runs every binding crate's tests under AddressSanitizer
   and LeakSanitizer, and ThreadSanitizer for the binding crates, through
   the stable toolchain's targets: its selection reads the table of
   binding crates. A binding block runs it before it is handed over. The
   Rust side alone instrumented sees the border -- every allocation and
   free and the `mem*` and `str*` calls through ASan's interceptors -- but
   not the library's own loads and stores past a buffer Rust handed it,
   nor its threads' races (measurement 0182). So the stage links each
   bound library's **instrumented build**: the sysroot builds every bound
   component a second time with `-fsanitize=address` (and `thread`) for
   this stage only, never shipped (04-bindingsysroot). Each row of the
   table of binding crates says whether its C side runs instrumented, and
   where it does not, why (when this record is written: none does -- the
   Debian packages and the sysroot's OpenZFS are uninstrumented builds
   until 04-bindingsysroot; glibc stands outside AddressSanitizer, whose
   interceptors stand in for it); a new binding names its row's value.
7. **Allocation failure**: where the library takes an allocator
   (OpenSSL's `CRYPTO_set_mem_functions`, zstd's `ZSTD_customMem`,
   liblzma's `lzma_allocator`, GMP's `mp_set_memory_functions`) a test
   allocator fails each allocation in turn and the binding returns an
   error and leaks nothing; elsewhere each error return is reached by an
   input that causes it.
8. **Fuzzing**: every entry point that hands the library bytes from
   outside has a fuzz target (afl, stable).
9. **Symbols**: `bindings.list` is a subset of what the library exports,
   read by atomos's ELF reader.
10. **Miri is not used**: it needs a nightly toolchain, which atomos does
    not use (CONTRIBUTING §2), and it cannot run a foreign call
    (`-Zmiri-native-lib` is experimental and unsound). `raw` does pointer
    work of its own besides the calls (`CStr::from_ptr`,
    `slice::from_raw_parts`, `Box::from_raw` of user data); that work runs
    under AddressSanitizer in the sanitizers stage, with the instrumented
    library, which is where it meets the foreign side.

### 8. When atomos writes the function instead of binding it

A C library is bound when it carries knowledge atomos would not match at a
bearable cost (hardware quirks: libinput, Mesa; codecs: FFmpeg; a file
system: OpenZFS; arbitrary precision: GMP, MPFR; cryptography by the
owner's decision: OpenSSL), or when another component of the image needs
it anyway, so that a Rust implementation would be a second one of the same
technology (D-20261226-2153: zstd for systemd and kmod; libxkbcommon for
Chromium, fcitx5 and systemd). It is replaced by Rust when its use is
bounded, an oracle exists (the library itself, on the build hosts), and
a Rust implementation meets its speed and completeness, measured -- or
when the owner decides so (all picture formats, D-20261227-1953-3).
zlib and bzip2 are Rust underneath already: the recipes build zlib-rs and
libbz2-rs as the one shared library each, `libz.so.1` and `libbz2.so.1.0`,
through their C ABI, and atomos's Rust programs take them through that one
shared library, by a binding of atomos's own, as 0300 (plan, 2026-12-24)
says -- never compiled into a program while the C programs map the shared
library, which would be the second copy D-20261223-2358 rules out (form A
of the study compressionports, 2026-12-28).

*Amended 2027-01-01* (the brief tpmtransport, roadmap M3.425, REQ-TPM-40;
the coordinator's of 2027-01-01 on foldtrainb73's hung tests): tpm2-tss's
family is bound as esys, mu and rc, with the layout of a transmission
interface from `<tss2/tss2_tcti.h>`; its loader, tctildr, is no longer
bound, and the interface the ESAPI speaks through is atomos's own, in Rust
(`atomos-tss2`'s `transport`), though tpm2-tss's device interface still
ships in the image for systemd. The second implementation is bounded -- the
framing of one message by its header and one descriptor --, and its oracle
is the ESAPI itself on the build hosts; it is written because no binding
can mend what the library's own did: its interfaces opened their
descriptors without closing them on `exec`, so that a program another
thread started during a command held the TPM. Section 3's modules the
library loads itself no longer include the interfaces for atomos-tss2.

### 9. The checks

The rules above are held by the compiler where it can and by
atomos-conformance where it cannot, each with its breakers:

- the workspace lints at `deny` in `[workspace.lints]`:
  `unsafe_op_in_unsafe_fn`, `improper_ctypes`,
  `improper_ctypes_definitions`, and Clippy's `undocumented_unsafe_blocks`,
  `multiple_unsafe_ops_per_block`, `missing_safety_doc`,
  `macro_metavars_in_unsafe`, `borrow_as_ptr`, `ptr_as_ptr`,
  `ptr_cast_constness`, `ref_as_ptr`, `as_ptr_cast_mut`,
  `cast_ptr_alignment` -- measured over the workspace before they were set
  (2026-12-29): 118 blocks of more than one unsafe operation, 93 of them
  atomos-openssl's, every one split in this decision's block -- and five
  more that landed beside it the same day, four of atomos-openssl's and
  one of atomos-wayland's test-only binding of libwayland-server, split
  alike when the block moved onto them --, and nothing for the rest. The
  study's draft named Clippy's `unnecessary_safety_comment` too; the
  measurement found it at odds with C-UNSAFE-1, which asks a `SAFETY:`
  comment above every `unsafe` -- an `unsafe extern` block and an `unsafe
  trait` among them -- where the lint calls those needless, and it reads
  a `// SAFETY:` inside a string literal as a comment (114 sites, most of
  them these): it is left out, and C-UNSAFE-1 holds the comments;
- the `deps` job `deps/binding`: every generated `ffi.rs` and
  `handles.rs` byte for byte, and the header probe written again;
- the `unsafe` stage (C-UNSAFE-1, C-UNSAFE-2) over the crates and modules
  of the table of binding crates;
- **C-BINDING-1** (P): the members and packages that link a native library
  are exactly the binding crates of the table, each library linked by one;
  and no package in the graph of a shipped program has a build dependency
  that compiles or finds foreign code (`cc`, `cmake`, `pkg-config`,
  `bindgen`; `autocfg`, which only asks rustc, is not one) -- read from
  both locks with the table's tool rows (section 1.4) as the only other
  entries;
- **C-BINDING-2** (P): every `extern` block of a member is in a file the
  generator writes;
- **C-BINDING-3** (P): every pointer type of a binding crate is under `raw`,
  and `ffi` is private to it;
- **C-BINDING-4** (C): every `extern "C" fn` a member defines is one call of
  `atomos_foreign::contain`;
- **C-BINDING-5** (P): every `unsafe impl` of `Send` or `Sync` is in a
  generated `handles.rs`;
- **C-BINDING-6** (P): the `unsafe` stage's crates and the sanitizers
  stage's selection are the table of binding crates with the two crates of
  the C library, read from it, never written twice;
- **C-BINDING-7** (T): every binding crate has the tests of section 7
  (a precondition test per id, the header probe for its hand declarations,
  a fuzz target per untrusted entry point);
- **C-BINDING-8** (P): `bindings.list` is a subset of the library's exported
  symbols.

C-BINDING-1 to C-BINDING-8 are built by 02-bindingchecks. The crates that
do not hold them yet, every row still on `Source::Package`, and every
foreign binding crate still on a lock are rows of one debt list, each with
its carrier and its last day, which only shrinks.

## What was built first (2026-12-29, bindingstandard, roadmap M0.620)

This record, CONTRIBUTING §3's section and table; the table of binding
crates (`atomos_conformance::bindings`), which the `unsafe` stage and the
sanitizers stage read; the generator's fixed form (section 3.3 and 3.4),
`handles.list` and its `handles.rs`, the header probe with
atomos-openssl's first rows; `atomos-foreign`, with atomos-openssl's QUIC
callbacks its first user; glibc's `vsnprintf` in `atomos-syscall`; and the
workspace lints. The bindings themselves are the blocks the study names:
01-xkbcommonbinding, 01-libinputbinding, 02-graphicsbinding,
03-multiprecisionbinding, 03-giacbinding, 05-libpqbinding, and the queued
09-compressionbinding, 10-tssbinding, 02-mediacodec and 43-discburn in this
form; 04-bindingsysroot ends `Source::Package` and builds the instrumented
libraries.

## Alternatives

- **A `-sys` crate beside a safe crate** (Cargo's convention): it exists so
  that independent public crates share one link point; in one workspace it
  only doubles the crates, and the privacy that keeps a pointer live would
  stand at a crate border, where nothing enforces it. `links` gives the one
  link point without it.
- **A shared kit crate with the handle code** (a generic owner over an
  `unsafe fn free`): it would make the kit an `unsafe` crate of its own.
  The generator writes each crate's handles inside its `raw`;
  `atomos-foreign` holds only safe Rust.
- **`dlopen` for optional or newer symbols** (Jay, systemd's `.note.dlopen`):
  atomos ships the release it generates from, so no symbol is optional;
  run-time loading would be code outside the verified tree's links (46's
  class-S invariant).
- **bindgen's `--wrap-static-fns`**: compiles C of atomos's; the header
  probe holds the few hand-written macros instead.
- **ctest** (rust-lang/libc, 2025): a third-party generator for what the
  header probe does over the few hand declarations; generated declarations
  need no probe, regeneration proves them.
- **A header reader of atomos's own** (06-declarationsproof's first text):
  a second parser of C beside clang; the probe asks clang itself.
- **Valgrind memcheck**: it sees an uninstrumented library's loads and
  stores, which ASan on the Rust side alone does not; the instrumented
  build of each bound component (section 7.6) gives ASan that sight with
  the one sanitizer tool atomos already runs, at a fraction of memcheck's
  slowdown, so Valgrind would be a second memory tool for nothing more.
- **Miri**: section 7.10.
- **A library in a process of its own by default**: costs latency and
  structure where the input is trusted; the rule of two decides instead.
- **Renaming the existing binding crates to their libraries' names**: buys
  only names and churns about twenty queued briefs; the table says what
  each binds.

## Consequences

- The foreign binding crates leave both locks (`input`, `input-sys`,
  `udev`, `libudev-sys`, `xkbcommon`, `tss-esapi` with its family, `zstd`
  with `zstd-safe` and `zstd-sys`, `liblzma-sys`, `libz-sys`,
  `bzip2-sys`), each with its block; the gtk-rs and gstreamer-rs families
  leave with the own interface library (0393) and the own media engine
  (0399).
- The `Package` source of the generator ends: every bound library becomes a
  component of the sysroot, built a second time instrumented for the
  sanitizers stage.
- The sanitizers stage carries the bindings' memory and thread checks, its
  selection read from the table.
- The `unsafe` crates are a list read from one table; adding a binding
  crate is a row of that table, a row of `BINDINGS` where it is generated,
  and a row of the direction table, each in the block that makes it.
- What remains hand-written is small, named, and proven by a compiler or
  by the header probe.
