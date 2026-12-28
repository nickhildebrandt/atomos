// SPDX-License-Identifier: Apache-2.0

//! The base line's definition: its recipes, its toolchain, its recipe list
//! ([`list()`]), the keys and tag objects they name, and the proofs of
//! the libraries it ships ([`PROOFS`]). The one value of each thing every
//! recipe shares -- its baseline, its build profile and its layout --
//! describes the line, not a recipe, and is atomos-recipe's
//! (`atomos_recipe::BASE`).
//!
//! The files are in this crate's `data/` -- `recipes/<name>.yaml`,
//! `toolchain.yaml`, `list.yaml`, `finished/<name>.yaml`
//! ([`atomos_recipe::finished`]), `keys/<file>`, `tags/<file>` and
//! `proofs/<library>/<program>` -- and
//! compiled in, so that the line a release builds is the line its atomos
//! carries, keyed with its code. Each but a proof's program is read by
//! `atomos-recipe`'s reader, the one reader of the format, and held to the
//! name of its file and the line's order; a program is C, compiled where
//! its proof runs. The fragments of a kernel's configuration
//! (`configurations/<file>`) are not: they are read from the line's data
//! when the kernel is built ([`fragments`]), each held to the SHA-256 its
//! recipe pins -- and so to the recipe's key -- and never part of a
//! program atomos ships.
//!
//! The line's accounts are no file of its own: they are what the
//! sysusers.d(5) files its recipes install declare -- systemd's
//! `basic.conf` first, with every id its build switches fix (the systemd
//! recipe's `<group>-gid`, [decision 0026] as amended) -- read by the engine
//! when it lays the base.
//!
//! ```
//! use std::collections::BTreeMap;
//!
//! use atomos_recipe::BASE;
//! use atomos_recipe::key::{
//!     Compilers, Digests, Environment, Given, Issued, ModuleCertificate, closure,
//! };
//! use atomos_recipe::plan::plan;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let environment = Environment { output: [1; 32], description: [2; 32] };
//! let compilers = Compilers { clang: [3; 32], rust: Some([5; 32]) };
//! // A kernel trusts the certificate its modules are signed for: the
//! // release's, issued by its signer; here a test's.
//! let certificate = ModuleCertificate { issued: Issued::Test, sha256: [6; 32] };
//! let recipes = atomos_base_line::recipes()?;
//! for recipe in &recipes {
//!     // What it is built from: its inputs and, in turn, theirs -- its
//!     // closure -- each recipe's artefact as built: here a test's digests.
//!     let inputs: BTreeMap<String, Digests> = (closure(recipe, &recipes)?.into_iter())
//!         .map(|(input, _)| (input.to_string(), Digests { output: [7; 32], interface: [8; 32] }))
//!         .collect();
//!     let given = Given {
//!         protocol: &[0; 32],
//!         environment: &environment,
//!         root: Some(&[9; 32]),
//!         compilers: &compilers,
//!         recipes: &recipes,
//!         inputs: &inputs,
//!         module_certificate: Some(&certificate),
//!     };
//!     // Every command and variable of its build, before anything runs.
//!     let planned = plan(recipe, &BASE);
//!     // The key its result is kept under, of what its build reads: each
//!     // artefact of its closure among it.
//!     let keyed = recipe.keyed(&BASE, &given)?;
//!     assert_eq!(keyed, recipe.keyed(&BASE, &given)?);
//!     assert!(!planned.steps.is_empty());
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## Why it is a crate of its own
//!
//! The line is data of the format `atomos-recipe` owns, and changes with
//! every release a recipe takes; the code that carries a recipe's plan out
//! is keyed by its own narrow epoch, the key's `protocol` part, and links no
//! crate that holds the line's recipes (roadmap M24.4, as amended on
//! 2026-12-25). So the line is a crate of its own, which that code does not
//! link: a recipe added or changed moves no other recipe's key. While the
//! recipes lay in the format's crate, the epoch of the recipes moved 45
//! times in 100 commits ([measurement 0384]).
//!
//! [decision 0026]: ../../../docs/decisions/0026-the-accounts-debian-makes.md
//! [measurement 0384]: ../../../docs/measurements/0384-how-often-a-recipe-was-built-again-and-why.md

#![forbid(unsafe_code)]

use std::path::Path;

use atomos_graph::{Builder, Relation, Strength};
use atomos_recipe::components::{self, ComponentList};
use atomos_recipe::finished::{self, Finished};
use atomos_recipe::list::{self, ModuleRecipe, RecipeList};
use atomos_recipe::proof::{Language, Program, Proof};
use atomos_recipe::system::Build;
use atomos_recipe::toolchain::{self, Toolchain};
use atomos_recipe::value::Sha256;
use atomos_recipe::{BASE, Recipe, Refused, read_with};

/// Every image recipe's file, by its name.
const RECIPES: [(&str, &str); 64] = [
    ("brotli", include_str!("../data/recipes/brotli.yaml")),
    ("chromium", include_str!("../data/recipes/chromium.yaml")),
    ("curl", include_str!("../data/recipes/curl.yaml")),
    ("dav1d", include_str!("../data/recipes/dav1d.yaml")),
    ("elfutils", include_str!("../data/recipes/elfutils.yaml")),
    ("etcd", include_str!("../data/recipes/etcd.yaml")),
    ("expat", include_str!("../data/recipes/expat.yaml")),
    (
        "ffmpeg-corpus",
        include_str!("../data/recipes/ffmpeg-corpus.yaml"),
    ),
    ("ffmpeg", include_str!("../data/recipes/ffmpeg.yaml")),
    ("giac", include_str!("../data/recipes/giac.yaml")),
    ("glib", include_str!("../data/recipes/glib.yaml")),
    ("gmp", include_str!("../data/recipes/gmp.yaml")),
    ("gsl", include_str!("../data/recipes/gsl.yaml")),
    ("jemalloc", include_str!("../data/recipes/jemalloc.yaml")),
    ("k3s", include_str!("../data/recipes/k3s.yaml")),
    ("kbd", include_str!("../data/recipes/kbd.yaml")),
    (
        "kvazaar-main10",
        include_str!("../data/recipes/kvazaar-main10.yaml"),
    ),
    ("kvazaar", include_str!("../data/recipes/kvazaar.yaml")),
    ("lame", include_str!("../data/recipes/lame.yaml")),
    ("libbz2-rs", include_str!("../data/recipes/libbz2-rs.yaml")),
    ("libcap-ng", include_str!("../data/recipes/libcap-ng.yaml")),
    ("libcap", include_str!("../data/recipes/libcap.yaml")),
    ("libdrm", include_str!("../data/recipes/libdrm.yaml")),
    ("libffi", include_str!("../data/recipes/libffi.yaml")),
    ("libgcrypt", include_str!("../data/recipes/libgcrypt.yaml")),
    ("libglvnd", include_str!("../data/recipes/libglvnd.yaml")),
    ("libmagic", include_str!("../data/recipes/libmagic.yaml")),
    ("libogg", include_str!("../data/recipes/libogg.yaml")),
    ("libpsl", include_str!("../data/recipes/libpsl.yaml")),
    (
        "libseccomp",
        include_str!("../data/recipes/libseccomp.yaml"),
    ),
    (
        "libselinux",
        include_str!("../data/recipes/libselinux.yaml"),
    ),
    ("libsepol", include_str!("../data/recipes/libsepol.yaml")),
    ("libtheora", include_str!("../data/recipes/libtheora.yaml")),
    ("libtirpc", include_str!("../data/recipes/libtirpc.yaml")),
    ("libva", include_str!("../data/recipes/libva.yaml")),
    ("libvorbis", include_str!("../data/recipes/libvorbis.yaml")),
    ("libvpx", include_str!("../data/recipes/libvpx.yaml")),
    ("libxcrypt", include_str!("../data/recipes/libxcrypt.yaml")),
    ("linux", include_str!("../data/recipes/linux.yaml")),
    ("lz4", include_str!("../data/recipes/lz4.yaml")),
    ("mesa-clc", include_str!("../data/recipes/mesa-clc.yaml")),
    ("mesa", include_str!("../data/recipes/mesa.yaml")),
    ("mpfi", include_str!("../data/recipes/mpfi.yaml")),
    ("mpfr", include_str!("../data/recipes/mpfr.yaml")),
    ("ncurses", include_str!("../data/recipes/ncurses.yaml")),
    ("ninja", include_str!("../data/recipes/ninja.yaml")),
    ("openh264", include_str!("../data/recipes/openh264.yaml")),
    ("openssl", include_str!("../data/recipes/openssl.yaml")),
    ("opus", include_str!("../data/recipes/opus.yaml")),
    ("pcre2", include_str!("../data/recipes/pcre2.yaml")),
    ("readline", include_str!("../data/recipes/readline.yaml")),
    (
        "spirv-headers",
        include_str!("../data/recipes/spirv-headers.yaml"),
    ),
    (
        "spirv-llvm-translator",
        include_str!("../data/recipes/spirv-llvm-translator.yaml"),
    ),
    (
        "spirv-tools",
        include_str!("../data/recipes/spirv-tools.yaml"),
    ),
    ("svt-av1", include_str!("../data/recipes/svt-av1.yaml")),
    ("systemd", include_str!("../data/recipes/systemd.yaml")),
    (
        "util-linux",
        include_str!("../data/recipes/util-linux.yaml"),
    ),
    (
        "vulkan-headers",
        include_str!("../data/recipes/vulkan-headers.yaml"),
    ),
    (
        "vulkan-loader",
        include_str!("../data/recipes/vulkan-loader.yaml"),
    ),
    (
        "wayland-protocols",
        include_str!("../data/recipes/wayland-protocols.yaml"),
    ),
    ("wayland", include_str!("../data/recipes/wayland.yaml")),
    ("xz", include_str!("../data/recipes/xz.yaml")),
    ("zlib-rs", include_str!("../data/recipes/zlib-rs.yaml")),
    ("zstd", include_str!("../data/recipes/zstd.yaml")),
];

/// Every file of a recipe the toolchain builds as its passes, by its name:
/// built only by the toolchain, for no image plan of its own.
const TOOLCHAIN_RECIPES: [(&str, &str); 3] = [
    ("glibc", include_str!("../data/recipes/glibc.yaml")),
    (
        "linux-headers",
        include_str!("../data/recipes/linux-headers.yaml"),
    ),
    (
        "llvm-runtimes",
        include_str!("../data/recipes/llvm-runtimes.yaml"),
    ),
];

/// The line's toolchain, as `data/toolchain.yaml` says it.
const TOOLCHAIN: &str = include_str!("../data/toolchain.yaml");

/// The recipe list, as `data/list.yaml` says it.
const LIST: &str = include_str!("../data/list.yaml");

/// Every component list the recipes name, by its name -- its file's in
/// `data/components/`, without `.yaml` ([`atomos_recipe::components`]).
const COMPONENT_LISTS: [(&str, &str); 1] =
    [("ffmpeg", include_str!("../data/components/ffmpeg.yaml"))];

/// How many libraries the programs of atomos's that ship need that no
/// recipe of the line ships yet -- a plan's, or one a replacement still to
/// stand takes away ([`RecipeList::unbuilt`]) --, counted once
/// across the programs the effect stage builds (rule C-RECIPES-1). The
/// number may only fall (roadmap M24.8, the coordinator's ruling of
/// 2026-12-27): the effect stage fails where the programs need more, and
/// where they need fewer until it is lowered to their count, so that what
/// a recipe takes off it cannot come back unseen. Five fewer than the 25
/// the list counted on develop: gmp and zstd are recipes of this line and
/// ship `libgmp.so.10` and `libzstd.so.1`, and Mesa's and libglvnd's ship
/// `libgbm.so.1`, `libEGL.so.1` and `libGLESv2.so.2`. jemalloc's recipe
/// takes none off: no shipped program needs `libjemalloc.so.2` by its
/// `DT_NEEDED`. One more since the login daemon, atomos-login, ships as a
/// program of its own (the greeter's block, the coordinator's ruling of
/// 2026-12-27): it needs PAM's `libpam.so.0`, never counted before, and the
/// number falls again when atomos's own login replaces PAM
/// (D-20261227-1044). A library a module's recipe builds (the list's
/// `module` entries: OpenZFS's, which atomos-pools links) does not count:
/// the number is what still comes from Debian, and those are built today,
/// from their pinned release. One fewer since cut 7 landed: its tree's
/// machine test counted 20 (the open red 05da82a886), and the number
/// only falls. Three fewer since GLib is a recipe of this line (M24.22, the
/// block 02-glib): its runtime outputs declare `libgio-2.0.so.0`,
/// `libglib-2.0.so.0` and `libgobject-2.0.so.0`, which the list counted as
/// planned -- declared, as every recipe's are, though no image lays GLib's
/// yet (docs/build/recipes.md, "GLib").
pub const UNBUILT: usize = 17;

/// Every finished release's file, by its name.
const FINISHED: [(&str, &str); 3] = [
    (
        "intel-microcode",
        include_str!("../data/finished/intel-microcode.yaml"),
    ),
    (
        "linux-firmware",
        include_str!("../data/finished/linux-firmware.yaml"),
    ),
    ("sof-bin", include_str!("../data/finished/sof-bin.yaml")),
];

/// Every key the recipes, the finished releases and the build's other
/// pinned sources (OpenZFS's, `atomos-modules`' `zfs`) name, by its file's
/// name.
const KEYS: [(&str, &[u8]); 34] = [
    ("curl.asc", include_bytes!("../data/keys/curl.asc")),
    ("elfutils.asc", include_bytes!("../data/keys/elfutils.asc")),
    ("emersion.asc", include_bytes!("../data/keys/emersion.asc")),
    ("etcd.asc", include_bytes!("../data/keys/etcd.asc")),
    ("expat.asc", include_bytes!("../data/keys/expat.asc")),
    ("ffmpeg.asc", include_bytes!("../data/keys/ffmpeg.asc")),
    (
        "giac-debian.asc",
        include_bytes!("../data/keys/giac-debian.asc"),
    ),
    ("gmp.asc", include_bytes!("../data/keys/gmp.asc")),
    (
        "gnupg-dist-2020.asc",
        include_bytes!("../data/keys/gnupg-dist-2020.asc"),
    ),
    ("gsl.asc", include_bytes!("../data/keys/gsl.asc")),
    ("kbd.asc", include_bytes!("../data/keys/kbd.asc")),
    ("libcap.asc", include_bytes!("../data/keys/libcap.asc")),
    ("libpsl.asc", include_bytes!("../data/keys/libpsl.asc")),
    (
        "libseccomp.asc",
        include_bytes!("../data/keys/libseccomp.asc"),
    ),
    ("libva.asc", include_bytes!("../data/keys/libva.asc")),
    (
        "libvorbis.asc",
        include_bytes!("../data/keys/libvorbis.asc"),
    ),
    ("libvpx.asc", include_bytes!("../data/keys/libvpx.asc")),
    (
        "libxcrypt.asc",
        include_bytes!("../data/keys/libxcrypt.asc"),
    ),
    (
        "linux-firmware.asc",
        include_bytes!("../data/keys/linux-firmware.asc"),
    ),
    ("linux.asc", include_bytes!("../data/keys/linux.asc")),
    ("llvm.asc", include_bytes!("../data/keys/llvm.asc")),
    ("mesa.asc", include_bytes!("../data/keys/mesa.asc")),
    ("mpfr.asc", include_bytes!("../data/keys/mpfr.asc")),
    ("ncurses.asc", include_bytes!("../data/keys/ncurses.asc")),
    ("openssl.asc", include_bytes!("../data/keys/openssl.asc")),
    ("openzfs.asc", include_bytes!("../data/keys/openzfs.asc")),
    ("pcre2.asc", include_bytes!("../data/keys/pcre2.asc")),
    ("selinux.asc", include_bytes!("../data/keys/selinux.asc")),
    ("systemd.asc", include_bytes!("../data/keys/systemd.asc")),
    (
        "util-linux.asc",
        include_bytes!("../data/keys/util-linux.asc"),
    ),
    (
        "wayland-protocols.asc",
        include_bytes!("../data/keys/wayland-protocols.asc"),
    ),
    ("xz.asc", include_bytes!("../data/keys/xz.asc")),
    ("zlib-rs.asc", include_bytes!("../data/keys/zlib-rs.asc")),
    ("zstd.asc", include_bytes!("../data/keys/zstd.asc")),
];

/// Every file of differences to a second holder the recipes name, by its
/// file's name: written by the engine's measurement of the nearest holders
/// from a release and its holder's archive, never by hand
/// (`atomos_engine::holder`).
const HOLDERS: [(&str, &str); 1] = [("giac.tsv", include_str!("../data/holders/giac.tsv"))];

/// Every tag object the recipes name, by its file's name.
const TAGS: [(&str, &[u8]); 5] = [
    (
        "etcd-v3.7.4.tag",
        include_bytes!("../data/tags/etcd-v3.7.4.tag"),
    ),
    (
        "libbz2-rs-v0.2.8.tag",
        include_bytes!("../data/tags/libbz2-rs-v0.2.8.tag"),
    ),
    (
        "libvpx-v1.17.0.tag",
        include_bytes!("../data/tags/libvpx-v1.17.0.tag"),
    ),
    (
        "systemd-v263.tag",
        include_bytes!("../data/tags/systemd-v263.tag"),
    ),
    (
        "zlib-rs-v0.6.10.tag",
        include_bytes!("../data/tags/zlib-rs-v0.6.10.tag"),
    ),
];

/// The line's proofs: atomos's own tests of the finished system for the
/// libraries it ships (roadmap M24.92; [`atomos_recipe::proof`]), each a
/// program of `data/proofs/<library>/` -- a foreign project's own suite is
/// never run, at most read as the model of these (the owner,
/// D-20261225-0414-8). The C library's first, against the toolchain's root
/// alone; then MPFR's, laid with GMP's; then OpenSSL's; then libpsl's,
/// laid with OpenSSL's, whose SHA-1 holds the Public Suffix List the image
/// carries to the list the library compiles in (D-20261229-0227); and the
/// line's Clang's, against the root alone, for what the compiler of every
/// program gets right or wrong whatever library it calls (measurement
/// 0513), so that its red names the compiler.
pub const PROOFS: [Proof; 5] = [
    Proof {
        name: "glibc",
        laid: &[],
        programs: &[
            Program {
                file: "formatting.c",
                language: Language::C,
                text: include_str!("../data/proofs/glibc/formatting.c"),
                libraries: &[],
            },
            Program {
                file: "conversion.c",
                language: Language::C,
                text: include_str!("../data/proofs/glibc/conversion.c"),
                libraries: &[],
            },
            Program {
                file: "memory.c",
                language: Language::C,
                text: include_str!("../data/proofs/glibc/memory.c"),
                libraries: &[],
            },
            Program {
                file: "locale.c",
                language: Language::C,
                text: include_str!("../data/proofs/glibc/locale.c"),
                libraries: &[],
            },
            Program {
                file: "threads.c",
                language: Language::C,
                text: include_str!("../data/proofs/glibc/threads.c"),
                libraries: &[],
            },
            Program {
                file: "loader.c",
                language: Language::C,
                text: include_str!("../data/proofs/glibc/loader.c"),
                libraries: &[],
            },
        ],
    },
    Proof {
        name: "mpfr",
        laid: &["gmp", "mpfr"],
        programs: &[
            Program {
                file: "format.c",
                language: Language::C,
                text: include_str!("../data/proofs/mpfr/format.c"),
                libraries: &["mpfr", "gmp"],
            },
            Program {
                file: "rounding.c",
                language: Language::C,
                text: include_str!("../data/proofs/mpfr/rounding.c"),
                libraries: &["mpfr", "gmp"],
            },
        ],
    },
    Proof {
        name: "openssl",
        laid: &["openssl"],
        programs: &[
            Program {
                file: "algorithms.c",
                language: Language::C,
                text: include_str!("../data/proofs/openssl/algorithms.c"),
                libraries: &["crypto"],
            },
            Program {
                file: "handshake.c",
                language: Language::C,
                text: include_str!("../data/proofs/openssl/handshake.c"),
                libraries: &["ssl", "crypto"],
            },
        ],
    },
    Proof {
        name: "libpsl",
        laid: &["libpsl", "openssl"],
        programs: &[Program {
            file: "list.c",
            language: Language::C,
            text: include_str!("../data/proofs/libpsl/list.c"),
            libraries: &["psl", "crypto"],
        }],
    },
    Proof {
        name: "clang",
        laid: &[],
        programs: &[Program {
            file: "handed.c",
            language: Language::C,
            text: include_str!("../data/proofs/clang/handed.c"),
            libraries: &[],
        }],
    },
];

/// The place of the line's data that holds the fragments the kernel
/// recipes' configurations are made of, atomos's own
/// ([`atomos_recipe::system::Kernel`]), each by its file's name.
pub const CONFIGURATIONS: &str = "configurations";

/// The line's toolchain, held to its recipes ([`toolchain_recipes`]):
/// every pass names one of them, of a kind a pass builds, with switches its
/// build spells.
///
/// # Errors
///
/// [`Refused`], where the file is no toolchain or a recipe of it is none;
/// [`Refused::Toolchain`] where a pass cannot be planned.
pub fn toolchain() -> Result<Toolchain, Refused> {
    toolchain::read(TOOLCHAIN, &toolchain_recipes()?)
}

/// The recipe list ([`mod@list`]), held to every recipe of the line -- an
/// image's and the toolchain's -- and to every module's recipe the build
/// registers ([`module_recipes`]).
///
/// # Errors
///
/// [`list::Refused`], where a recipe of the line or a module's is refused,
/// the file is no list, or it contradicts the line.
pub fn list() -> Result<RecipeList, list::Refused> {
    let mut recipes = recipes()?;
    recipes.extend(toolchain_recipes()?);
    list::read(LIST, &recipes, &module_recipes()?, &BASE.layout)
}

/// The recipes of the build's modules a `module` entry of the list may
/// name, each with the module that builds and lays it and its release's
/// pin: OpenZFS's, which the `zfs` module builds in the build sandbox from
/// the release atomos pins ([`atomos_zfs_model::pin`], decision 0054) and
/// lays on every machine with a pool -- its libraries provided only on an
/// image that module is on ([`RecipeList::unprovided`]).
///
/// # Errors
///
/// [`atomos_recipe::value::Malformed`], where a name or a pin is none.
pub fn module_recipes() -> Result<Vec<ModuleRecipe>, atomos_recipe::value::Malformed> {
    Ok(vec![ModuleRecipe::new(
        "openzfs",
        "zfs",
        atomos_zfs_model::pin::SHA256,
    )?])
}

/// Every recipe of the line an image is built from, in the order of their
/// names: never one of the toolchain's, which only its passes build.
///
/// # Errors
///
/// [`Refused`], for the first file that is no recipe, or one whose name is
/// not its file's.
pub fn recipes() -> Result<Vec<Recipe>, Refused> {
    named(&RECIPES)
}

/// Every recipe the toolchain builds, in the order of their names: each
/// only as the passes of [`toolchain()`] place it.
///
/// # Errors
///
/// [`Refused`], as [`recipes`] says.
pub fn toolchain_recipes() -> Result<Vec<Recipe>, Refused> {
    named(&TOOLCHAIN_RECIPES)
}

/// Every finished release of the line, in the order of their names.
///
/// # Errors
///
/// [`Refused`], for the first file that is no finished release, or one
/// whose name is not its file's.
pub fn finished() -> Result<Vec<Finished>, Refused> {
    FINISHED
        .iter()
        .map(|(name, text)| {
            let release = finished::read(name, text)?;
            held_to(name, release.name.as_str())?;
            Ok(release)
        })
        .collect()
}

/// Every component list of the line, each by its name: the one list of
/// what a build of FFmpeg carries, which its recipes pass to its configure
/// and the code that binds the build compares its own table with (decision
/// 0399, point 4).
///
/// # Errors
///
/// [`components::Refused`], for the first file that is no list.
pub fn component_lists() -> Result<Vec<(&'static str, ComponentList)>, components::Refused> {
    COMPONENT_LISTS
        .iter()
        .map(|(name, text)| Ok((*name, components::read(name, text)?)))
        .collect()
}

/// The recipes `files` -- each its file's name and text, read with the
/// line's component lists -- each held to the name of its file, and their
/// inputs to the line ([`built_in_order`]).
fn named(files: &[(&str, &str)]) -> Result<Vec<Recipe>, Refused> {
    let lists = component_lists()?;
    let lists: Vec<(&str, &ComponentList)> =
        lists.iter().map(|(name, list)| (*name, list)).collect();
    let recipes = files
        .iter()
        .map(|(name, text)| {
            let recipe = read_with(name, text, &lists)?;
            held_to(name, recipe.name.as_str())?;
            Ok(recipe)
        })
        .collect::<Result<Vec<Recipe>, Refused>>()?;
    built_in_order(&recipes)?;
    Ok(recipes)
}

/// The fragments `recipe`'s kernel configuration is made of, in its
/// order, each read from the line's data directory `data` -- its place
/// [`CONFIGURATIONS`], under the file's name the recipe gives -- and held
/// to the SHA-256 the recipe pins: what a kernel's build lays is what its
/// plan, and so its key, says. None for a recipe that is no kernel's.
///
/// # Errors
///
/// [`Refused::Fragment`] for a name that is no file's of the place, or a
/// file whose SHA-256 is not the recipe's; [`Refused::FragmentUnread`]
/// for a file that cannot be read.
pub fn fragments(data: &Path, recipe: &Recipe) -> Result<Vec<Vec<u8>>, Refused> {
    let Build::Kernel(kernel) = &recipe.build else {
        return Ok(Vec::new());
    };
    (kernel.fragments().iter())
        .map(|named| {
            let file = named.file.as_str();
            let refused = |why| Refused::Fragment {
                name: recipe.name.to_string(),
                file: file.to_owned(),
                why,
            };
            if Path::new(file).file_name().and_then(|name| name.to_str()) != Some(file) {
                return Err(refused("is no file's name in the line's configurations"));
            }
            let bytes = std::fs::read(data.join(CONFIGURATIONS).join(file)).map_err(|error| {
                Refused::FragmentUnread {
                    name: recipe.name.to_string(),
                    file: file.to_owned(),
                    error,
                }
            })?;
            if Sha256::of(&bytes) == named.sha256 {
                Ok(bytes)
            } else {
                Err(refused(
                    "is carried with another SHA-256 than the recipe names",
                ))
            }
        })
        .collect()
}

/// Whether every input of `recipes` is a recipe of theirs, and they can be
/// built each after its inputs -- no recipe built, through its inputs, from
/// itself -- as the one dependency model's engine orders them (decision
/// 0159).
///
/// # Errors
///
/// [`Refused::Unlined`] for an input that names no recipe of the line,
/// [`Refused::Cyclic`] for inputs that make a cycle, each cycle named.
fn built_in_order(recipes: &[Recipe]) -> Result<(), Refused> {
    let mut graph = Builder::<String, &'static str>::new();
    for recipe in recipes {
        graph.node(recipe.name.to_string());
    }
    for recipe in recipes {
        for input in &recipe.inputs {
            graph.edge(
                recipe.name.to_string(),
                Relation::Requires(Strength::Hard),
                input.recipe.to_string(),
                input.used.word(),
            );
        }
    }
    // The engine refuses an edge to a node it was not given: an input
    // that is no recipe of the line.
    let graph = graph.build().map_err(Refused::Unlined)?;
    graph.order(|_| true).map(|_| ()).map_err(|cyclic| {
        let ways = cyclic.cycles.iter().map(|cycle| {
            let steps: Vec<String> = cycle.path.iter().map(ToString::to_string).collect();
            steps.join(", ")
        });
        Refused::Cyclic(ways.collect())
    })
}

/// Whether a file named `name` names itself so: what it `said`.
fn held_to(name: &str, said: &str) -> Result<(), Refused> {
    if said == name {
        Ok(())
    } else {
        Err(Refused::Misnamed {
            name: name.to_owned(),
            said: said.to_owned(),
        })
    }
}

/// The key carried as `file`, if the line carries it.
#[must_use]
pub fn key(file: &str) -> Option<&'static [u8]> {
    KEYS.iter()
        .find(|(name, _)| *name == file)
        .map(|(_, bytes)| *bytes)
}

/// The tag object carried as `file`, if the line carries it.
#[must_use]
pub fn tag(file: &str) -> Option<&'static [u8]> {
    TAGS.iter()
        .find(|(name, _)| *name == file)
        .map(|(_, bytes)| *bytes)
}

/// The file of differences to a second holder carried as `file`, if the
/// line carries it.
#[must_use]
pub fn holder(file: &str) -> Option<&'static str> {
    HOLDERS
        .iter()
        .find(|(name, _)| *name == file)
        .map(|(_, text)| *text)
}

/// The names of the files of each of the line's six compiled places --
/// `recipes`, `finished`, `keys`, `tags`, `components` and `holders`: what
/// the data directory must hold there, no more and no less.
#[must_use]
pub fn files() -> [Vec<String>; 6] {
    [
        {
            let mut names: Vec<String> = (RECIPES.iter().chain(&TOOLCHAIN_RECIPES))
                .map(|(name, _)| format!("{name}.yaml"))
                .collect();
            names.sort();
            names
        },
        FINISHED
            .iter()
            .map(|(name, _)| format!("{name}.yaml"))
            .collect(),
        KEYS.iter().map(|(name, _)| (*name).to_owned()).collect(),
        TAGS.iter().map(|(name, _)| (*name).to_owned()).collect(),
        COMPONENT_LISTS
            .iter()
            .map(|(name, _)| format!("{name}.yaml"))
            .collect(),
        HOLDERS.iter().map(|(name, _)| (*name).to_owned()).collect(),
    ]
}

#[cfg(test)]
mod tests {
    use atomos_recipe::Refused;

    use super::{CONFIGURATIONS, RECIPES, fragments, named};

    /// Requirement: a recipe is named as its file is, or the line is
    /// refused. Technique: error guessing -- a recipe read under another
    /// file's name. Oracle: the refusal names both.
    #[test]
    fn a_recipe_named_otherwise_than_its_file_is_refused() {
        let (_, openssl) = RECIPES
            .iter()
            .find(|(name, _)| *name == "openssl")
            .expect("the line's OpenSSL");
        let refused = named(&[("zlib", openssl)]).expect_err("misnamed");
        assert!(
            matches!(&refused, Refused::Misnamed { name, said } if name == "zlib" && said == "openssl"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Requirement: the line is read whole through the one reader, and a
    /// recipe it refuses stops it, named by its file and the field's place,
    /// never by the key written there, which may be anything (C-SECRET-1; QA's
    /// ask; the recipes' test of the line reads the repository's recipes
    /// so in every run of the crate's tests). Technique: error guessing -- the
    /// line's files with a field no recipe has written into two of them.
    /// Oracle: the refusal names the first file in the line's order and the
    /// field's line, not its key.
    #[test]
    fn the_first_recipe_the_line_refuses_stops_it_named_by_its_file_and_field() {
        let expat = with("expat", "colour: blue\n");
        let xz = with("xz", "flavour: sweet\n");
        let refused = named(&[("expat", &expat), ("xz", &xz)]).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            matches!(&refused, Refused::Read { name, .. } if name == "expat"),
            "{said}"
        );
        assert!(
            said.contains("expat") && said.contains("line ") && said.contains("unknown field"),
            "{said}"
        );
        assert!(
            !said.contains("colour") && !said.contains("flavour"),
            "{said}"
        );
    }

    /// The line's recipe `name`, as its file is written, with `more` after.
    fn with(name: &str, more: &str) -> String {
        let (_, text) = RECIPES
            .iter()
            .find(|(each, _)| *each == name)
            .expect("the line's recipe");
        format!("{text}{more}")
    }

    /// Verifies: REQ-BUILD-704. Technique: partition -- inputs that the
    /// line holds in an order, one it does not hold, and two that make a
    /// cycle. Oracle: the one dependency model's engine (decision 0159):
    /// an edge to no node of the graph is refused, a cycle named.
    #[test]
    fn a_line_s_inputs_are_its_own_recipes_each_built_after_what_it_is_built_from() {
        let link = |name: &str| format!("inputs:\n  - link: {name}\n    verified_in: [a:1]\n");
        let xz = with("xz", &link("expat"));
        let expat = with("expat", "");
        let read = named(&[("xz", &xz), ("expat", &expat)]).expect("a line");
        assert_eq!(read.len(), 2);
        let refused = named(&[("xz", &with("xz", &link("zstd")))]).expect_err("unlined");
        assert!(
            matches!(&refused, Refused::Unlined(_))
                && atomos_error::said(&refused).contains("zstd"),
            "{}",
            atomos_error::said(&refused)
        );
        let circular = with("expat", &link("xz"));
        let refused = named(&[("xz", &xz), ("expat", &circular)]).expect_err("a cycle");
        assert!(
            matches!(&refused, Refused::Cyclic(ways) if ways.len() == 1
                && ways.iter().all(|way| way.contains("expat") && way.contains("xz"))),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            refused
                .to_string()
                .starts_with("the line's inputs cannot be built")
        );
    }

    /// Verifies: REQ-BUILD-789. Technique: equivalence partitioning -- the
    /// line's own data, a copy of it, a fragment of the copy changed by a
    /// byte, a fragment missing, a name that leaves the place, a recipe of
    /// another kind. Oracle: each fragment's SHA-256 as its file's bytes
    /// give it.
    ///
    /// A kernel recipe's configuration is made of the fragments the line
    /// carries under the files' names it gives, each with the SHA-256 it
    /// pins, read from the line's data when the kernel is built and never
    /// compiled into a program (the coordinator's ruling on the review of
    /// kernelline, finding 4: line data read at build time, pinned by
    /// hash).
    #[test]
    fn a_kernel_s_fragments_are_read_from_the_line_s_data_each_with_its_pin() {
        let linux = &named(&[("linux", &with("linux", ""))]).expect("the line's kernel")[0];
        let atomos_recipe::system::Build::Kernel(kernel) = &linux.build else {
            panic!("the line's kernel builds as one");
        };
        let files: Vec<&str> = (kernel.fragments().iter())
            .map(|fragment| fragment.file.as_str())
            .collect();
        assert_eq!(
            files,
            ["platform.config", "features.config", "drivers.config"]
        );
        let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data");
        let carried = fragments(&data, linux).expect("read with their pins");
        assert_eq!(carried.len(), 3);
        let copy = tempfile::tempdir().expect("a directory of the test's own");
        let place = copy.path().join(CONFIGURATIONS);
        std::fs::create_dir(&place).expect("the place");
        for (file, bytes) in files.iter().zip(&carried) {
            std::fs::write(place.join(file), bytes).expect("the copy");
        }
        assert_eq!(
            fragments(copy.path(), linux).expect("the copy, read"),
            carried
        );
        // A byte of the second changed: its pin refuses it, by its name.
        let mut changed = carried[1].clone();
        changed.push(b'\n');
        std::fs::write(place.join(files[1]), &changed).expect("the changed copy");
        let refused = fragments(copy.path(), linux).expect_err("changed");
        let said = atomos_error::said(&refused);
        assert!(
            matches!(&refused, Refused::Fragment { name, file, .. }
                if name == "linux" && file == "features.config")
                && said.contains("is carried with another SHA-256 than the recipe names"),
            "{said}"
        );
        // The last missing: unread, with the cause.
        std::fs::remove_file(place.join(files[2])).expect("removed");
        std::fs::write(place.join(files[1]), &carried[1]).expect("mended");
        let refused = fragments(copy.path(), linux).expect_err("missing");
        assert!(
            matches!(&refused, Refused::FragmentUnread { file, error, .. }
                if file == "drivers.config" && error.kind() == std::io::ErrorKind::NotFound),
            "{}",
            atomos_error::said(&refused)
        );
        // A name that leaves the place is no file of it.
        let away = with("linux", "").replace("file: drivers.config", "file: ../recipes/linux.yaml");
        let away = &named(&[("linux", &away)]).expect("read")[0];
        let refused = fragments(&data, away).expect_err("away");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("is no file's name in the line's configurations"),
            "{said}"
        );
        // A recipe of another kind is made of no fragment.
        let expat = &named(&[("expat", &with("expat", ""))]).expect("expat")[0];
        assert_eq!(
            fragments(copy.path(), expat).expect("no kernel"),
            Vec::<Vec<u8>>::new()
        );
    }
}
