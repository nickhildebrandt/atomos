// SPDX-License-Identifier: Apache-2.0

//! A recipe's key, made of what its build reads and of nothing else, and
//! the places its build is laid with, worked out from the one value the key
//! is made of -- so that the sandbox lays exactly what the key holds, and an
//! input the key forgot cannot be laid at all.
//!
//! A key is a list of **parts**, each named and each a SHA-256, and the key
//! is the SHA-256 of that list, each name and digest framed by its length
//! (`atomos_cryptography::digest::Framed`). Its parts:
//!
//! | Part | What it holds |
//! | --- | --- |
//! | `source` | the recipe's name and version, its release's pin -- a file's SHA-256 and size, or a commit's content -- every pinned crate's SHA-256, and the pin of every release unpacked beside it |
//! | `plan` | the plan's build, printed: every variable -- the release's `SOURCE_DATE_EPOCH` among them -- every command, every output, and where the effective switches are read from |
//! | `line` | the processor's baseline and the build profile, as words |
//! | `protocol` | the epoch of the code that carries a plan out: how a step of the plan runs, what the sandbox shows the build, and how its result is taken back out (decision 0056's "the engine's code that ran it"); the narrow epoch of the runner's own crate, which links none of the line's recipes (M24.4); never a module's epoch, nor the whole engine's |
//! | `environment` | the output digest of the build environment: the tools every recipe runs |
//! | `description` | the digest of the environment's description: what a probe inside the sandbox reads of it |
//! | `root` | the output digest of the toolchain's root, laid at [`crate::plan::ROOT`]: the C library, kernel headers and compiler runtime every build is compiled and linked against; no part where a build is given no root and is compiled against its environment ([`crate::plan::Against`]) |
//! | `compiler gcc` | of a recipe GCC compiles, GCC's identity: the toolchain's artefact, which no tree of its own lays |
//! | `tool <name>` | the identity of each tree of programs laid for the build at a place of its own ([`Tool`]): the official LLVM for every build -- its Clang compiles, its `llvm-objcopy` splits every build's debug information -- and Rust's release for a cargo build |
//! | `input <recipe>` | per input, how it is used, and of a `link` input its interface digest, of a `run` input its output digest ([`crate::input`]) |
//! | `module certificate` | of a kernel's build, the certificate its modules are checked against: who issued it and its SHA-256 ([`ModuleCertificate`]) |
//!
//! Never in it: what a citation, a reason, the watch, the release's licence
//! or its tag's tree say -- but the files the plan removes first, those a
//! bootstrap makes anew and those the build needs not -- a module's epoch,
//! the host, the time, the place of a checkout. So the record of a release
//! held to its tag's tree that a result is kept with is the one of the
//! build that made it. The engine's epoch of a module is what keyed a recipe before
//! (`atomos-epoch`): a comment in the systemd module gave OpenZFS's kernel
//! module a new key and cost a compile of three minutes in every tree.
//!
//! Because the key is its parts, a key that differs from the one a record
//! kept says which of its parts changed, with both digests
//! ([`Key::changed`]) -- the reason a build gives for running a recipe
//! again.

use std::collections::BTreeMap;
use std::fmt;

use atomos_cryptography::digest::Framed;

use super::compiler::Compiler;
use super::input::Use;
use super::plan;
use super::system::Build;
use super::value::Name;
use super::{Line, Recipe};

/// A SHA-256.
pub type Digest = [u8; 32];

/// Where every input is laid for a build: each at a place of its own,
/// `/inputs/<recipe>` -- as Nix lays each at its own prefix -- so that no
/// two inputs, nor an input and the environment, ever meet at one path.
pub const INPUTS: &str = "/inputs";

/// An artefact as a key reads it: its two digests
/// ([`crate::artefact::Artefact::digests`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digests {
    /// The digest of everything it holds.
    pub output: Digest,
    /// The digest of its interface: everything it holds but the code of
    /// its shared libraries, of which their interface to a linker.
    pub interface: Digest,
}

/// The build environment: the tools every recipe runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Environment {
    /// The digest of what it holds.
    pub output: Digest,
    /// The digest of its description: what a probe inside the sandbox
    /// reads of it before a build -- the kernel's answers, the mounts, the
    /// variables, the limits.
    pub description: Digest,
}

/// The identity of each compiler the line has: the digest of the official
/// release a compiler is fetched as, or of the artefact it was built as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compilers {
    /// The official Clang and LLVM release's.
    pub clang: Digest,
    /// GCC's artefact's, built from its release.
    pub gcc: Digest,
    /// The official Rust release's: none where the line holds none, and
    /// then a cargo build is refused unkeyed, naming it.
    pub rust: Option<Digest>,
}

/// The certificate a kernel's build trusts its modules by: built into its
/// trusted keys (`CONFIG_SYSTEM_TRUSTED_KEYS`), as the kernel's own
/// reproducible signing has it (`Documentation/kbuild/reproducible-builds.rst`
/// of Linux 7.3), laid where the plan says
/// ([`crate::plan::MODULE_CERTIFICATE`]). A file by its SHA-256: the
/// release's own, issued by its signer before the build (roadmap M24.11),
/// whose key signs the modules once the build passed its tests (roadmap
/// M24.14) -- or, in a test, one said to be a test's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleCertificate {
    /// Who issued it.
    pub issued: Issued,
    /// The SHA-256 of the certificate's file, in PEM.
    pub sha256: Digest,
}

/// Who issued a [`ModuleCertificate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issued {
    /// The release's signer, for this release alone.
    Release,
    /// A test, for itself: trusted by no product kernel.
    Test,
}

impl Issued {
    /// The word a key holds of it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Test => "test",
        }
    }
}

/// Where the official Rust release is laid for a cargo build, as the
/// official LLVM is at [`crate::toolchain::LLVM`].
pub const RUST: &str = "/opt/rust";

/// A tree of programs laid for a build at a place of its own -- read-only,
/// its programs run -- with the identity it is laid by: the digest of the
/// official release it was fetched as. The line lays a build exactly the
/// tools its key holds ([`Keyed::tools`]): one list, so that a tree laid
/// and not keyed cannot be written, and a new LLVM moves the key of every
/// build it is laid in, GCC's too (buildspeed-r12-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tool {
    /// Its name, as its part of the key names it: `llvm`, `rust`.
    pub name: &'static str,
    /// Where it is laid.
    pub path: &'static str,
    /// Its identity.
    pub identity: Digest,
}

/// What a recipe's key is made of besides the recipe and its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Given<'a> {
    /// The epoch of the code that carries a plan out.
    pub protocol: &'a Digest,
    /// The build environment.
    pub environment: &'a Environment,
    /// The toolchain's root, by its output digest: what every build of the
    /// line is compiled and linked against, laid at [`crate::plan::ROOT`].
    /// None for a build compiled and linked against its environment's own
    /// headers and libraries, a part of the line built without its
    /// toolchain: then its plan is placed so ([`crate::plan::Against`]).
    pub root: Option<&'a Digest>,
    /// The line's compilers.
    pub compilers: &'a Compilers,
    /// The artefact of each input, by its recipe's name: exactly the
    /// recipe's inputs.
    pub inputs: &'a BTreeMap<String, Digests>,
    /// The certificate a kernel's build trusts its modules by; read by a
    /// kernel's build alone, as Rust is by a cargo build's.
    pub module_certificate: Option<&'a ModuleCertificate>,
}

impl Given<'_> {
    /// What a build so given is compiled and linked against: the
    /// toolchain's root where it is given one, its environment where not.
    #[must_use]
    pub fn against(&self) -> plan::Against {
        self.root
            .map_or(plan::Against::Environment, |_| plan::Against::Root)
    }
}

/// Why a recipe cannot be keyed with what it is given.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unkeyed {
    /// An input the recipe declares whose artefact is not given.
    #[error("{recipe}: its input {input} is not built, so it has no key yet")]
    Unbuilt {
        /// The recipe.
        recipe: String,
        /// The input.
        input: String,
    },
    /// An artefact given that the recipe does not declare as its input.
    #[error(
        "{recipe}: {input} is given as an input it does not declare; what is laid for a build \
         is what it declares"
    )]
    Undeclared {
        /// The recipe.
        recipe: String,
        /// The artefact's recipe.
        input: String,
    },
    /// A cargo build where the line holds no Rust release to lay for it.
    #[error(
        "{recipe}: cargo builds it, and the line holds no official Rust release to lay at \
         {RUST}: the line's Rust toolchain lays one (01-linerust)"
    )]
    Unreleased {
        /// The recipe.
        recipe: String,
    },
    /// A kernel's build given no certificate to trust its modules by.
    #[error(
        "{recipe}: a kernel is built trusting the certificate its modules are signed for, and \
         none is given: the release's signer issues it before the build (roadmap M24.11)"
    )]
    Uncertified {
        /// The recipe.
        recipe: String,
    },
}

/// One part of a key: its name and its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// Its name: `plan`, `input zlib-rs`.
    pub name: String,
    /// Its digest.
    pub digest: Digest,
}

/// A key: its parts, and the digest of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    parts: Vec<Part>,
    digest: Digest,
}

impl Key {
    /// The key of `parts`, in their order.
    fn of(kind: &str, parts: Vec<Part>) -> Self {
        let mut framed = Framed::new(kind);
        for part in &parts {
            framed.field(part.name.as_bytes()).field(&part.digest);
        }
        let digest = framed.finish();
        Self { parts, digest }
    }

    /// The key's digest: what a result is kept under.
    #[must_use]
    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    /// Its parts, in their order.
    #[must_use]
    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// Each part in which it differs from `earlier`, the key a record kept
    /// ([`changes`]). None where the two are one key.
    #[must_use]
    pub fn changed(&self, earlier: &Self) -> Vec<Change> {
        changes(&self.parts, &earlier.parts)
    }
}

/// Each part in which the parts `now` differ from `earlier`, those a
/// record kept: in `now`'s order, then each part `now` lacks, a part either
/// lacks named with none on that side. None where the two are the same.
/// What says why a key of parts moved -- a recipe's, or a cache epoch's
/// (`atomos-epoch`), which is made the same way.
#[must_use]
pub fn changes(now: &[Part], earlier: &[Part]) -> Vec<Change> {
    let before: BTreeMap<&str, &Digest> = earlier
        .iter()
        .map(|part| (part.name.as_str(), &part.digest))
        .collect();
    let after: BTreeMap<&str, &Digest> = now
        .iter()
        .map(|part| (part.name.as_str(), &part.digest))
        .collect();
    let mut changes: Vec<Change> = now
        .iter()
        .filter(|part| before.get(part.name.as_str()) != Some(&&part.digest))
        .map(|part| Change {
            part: part.name.clone(),
            earlier: before.get(part.name.as_str()).map(|digest| **digest),
            now: Some(part.digest),
        })
        .collect();
    changes.extend(
        earlier
            .iter()
            .filter(|part| !after.contains_key(part.name.as_str()))
            .map(|part| Change {
                part: part.name.clone(),
                earlier: Some(part.digest),
                now: None,
            }),
    );
    changes
}

/// A part in which two keys differ: why a recipe is built again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The part's name.
    pub part: String,
    /// Its digest in the earlier key; none where that had no such part.
    pub earlier: Option<Digest>,
    /// Its digest now; none where the key has it no more.
    pub now: Option<Digest>,
}

impl fmt::Display for Change {
    /// `its input `zlib-rs` changed: <earlier> -> <now>`, each digest in
    /// hexadecimal, `none` for a side without the part.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let side = |digest: Option<Digest>| {
            digest.map_or_else(|| "none".to_owned(), atomos_hexadecimal::encode)
        };
        let part = match self.part.split_once(' ') {
            Some((kind, name)) => format!("{kind} `{name}`"),
            None => self.part.clone(),
        };
        write!(
            formatter,
            "its {part} changed: {} -> {}",
            side(self.earlier),
            side(self.now)
        )
    }
}

/// A place the sandbox lays for a build: an input's artefact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// Where it is laid: `/inputs/<recipe>`.
    pub path: String,
    /// The recipe whose artefact it is.
    pub recipe: Name,
    /// The artefact laid, by its output digest.
    pub artefact: Digest,
    /// Whether a program may be run from it: a `run` input's alone, a
    /// `link` input laid `noexec`.
    pub executable: bool,
}

/// A recipe keyed: its key and what its build is laid with -- each worked
/// out from the one value it is given, so that what is laid is what the
/// key holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyed {
    key: Key,
    places: Vec<Place>,
    tools: Vec<Tool>,
    environment: Environment,
}

impl Keyed {
    /// The recipe's key.
    #[must_use]
    pub fn key(&self) -> &Key {
        &self.key
    }

    /// Every input's place, in the order the recipe names its inputs.
    #[must_use]
    pub fn places(&self) -> &[Place] {
        &self.places
    }

    /// Each tree of programs laid for the build: what the line lays it,
    /// and nothing besides.
    #[must_use]
    pub fn tools(&self) -> &[Tool] {
        &self.tools
    }

    /// The environment it is built in.
    #[must_use]
    pub fn environment(&self) -> &Environment {
        &self.environment
    }
}

/// The digest of `fields`, framed as one part of a key.
fn part(name: &str, fields: &[&[u8]]) -> Part {
    let mut framed = Framed::new("atomos recipe key part");
    framed.field(name.as_bytes());
    for field in fields {
        framed.field(field);
    }
    Part {
        name: name.to_owned(),
        digest: framed.finish(),
    }
}

/// The `source` part of `recipe`'s key: its name and version, its
/// release's pin, every pinned crate's SHA-256 for a cargo build, and the
/// pin of every release unpacked beside its own -- what a build unpacks.
pub(crate) fn source(recipe: &Recipe) -> Part {
    let mut framed = Framed::new("atomos recipe key part");
    framed
        .field(b"source")
        .field(recipe.name.as_str().as_bytes())
        .field(recipe.version.as_str().as_bytes());
    recipe.source.pin.keyed(&mut framed);
    if let Build::Cargo(cargo) = &recipe.build {
        for pinned in cargo.crates() {
            framed.field(pinned.sha256.bytes());
        }
    }
    for beside in recipe.build.beside() {
        beside.source.pin.keyed(&mut framed);
    }
    Part {
        name: "source".to_owned(),
        digest: framed.finish(),
    }
}

/// The `line` part of a key: the processor's baseline and the build
/// profile, as words.
pub(crate) fn line_part(line: &Line) -> Part {
    part(
        "line",
        &[
            line.baseline.word().as_bytes(),
            line.profile.canonical().as_bytes(),
        ],
    )
}

/// Each tree of programs a recipe's build is laid: the official LLVM for
/// every build -- its Clang the compiler of a recipe of `compiler: clang`,
/// its `llvm-objcopy` what splits off every build's debug information --
/// and Rust's release where cargo builds it.
fn tools(recipe: &Recipe, given: &Compilers) -> Result<Vec<Tool>, Unkeyed> {
    let mut laid = vec![Tool {
        name: "llvm",
        path: crate::toolchain::LLVM,
        identity: given.clang,
    }];
    if matches!(recipe.build, Build::Cargo(_)) {
        laid.push(Tool {
            name: "rust",
            path: RUST,
            identity: given.rust.ok_or_else(|| Unkeyed::Unreleased {
                recipe: recipe.name.to_string(),
            })?,
        });
    }
    Ok(laid)
}

/// `recipe` in `line`, keyed by what it is given.
///
/// # Errors
///
/// [`Unkeyed`]: an input it declares that is not given, an artefact given
/// that it does not declare, a cargo build with no Rust release, or a
/// kernel's with no certificate.
pub fn keyed(recipe: &Recipe, line: &Line, given: &Given<'_>) -> Result<Keyed, Unkeyed> {
    let name = recipe.name.as_str();
    if let Some(extra) = given
        .inputs
        .keys()
        .find(|input| recipe.inputs.of(input).is_none())
    {
        return Err(Unkeyed::Undeclared {
            recipe: name.to_owned(),
            input: extra.clone(),
        });
    }
    let planned = plan::planned_against(recipe, line, given.against());
    let built = planned.build_text();
    let laid = tools(recipe, given.compilers)?;
    let mut parts = vec![
        source(recipe),
        part("plan", &[built.as_bytes()]),
        line_part(line),
        part("protocol", &[given.protocol]),
        part("environment", &[&given.environment.output]),
        part("description", &[&given.environment.description]),
    ];
    if let Some(root) = given.root {
        parts.push(part("root", &[crate::plan::ROOT.as_bytes(), root]));
    }
    if let Compiler::Gcc(_) = recipe.compiler {
        parts.push(part("compiler gcc", &[&given.compilers.gcc]));
    }
    for tool in &laid {
        parts.push(part(
            &format!("tool {}", tool.name),
            &[tool.path.as_bytes(), &tool.identity],
        ));
    }
    if let Build::Kernel(_) = &recipe.build {
        let certificate = given
            .module_certificate
            .ok_or_else(|| Unkeyed::Uncertified {
                recipe: name.to_owned(),
            })?;
        parts.push(part(
            "module certificate",
            &[certificate.issued.word().as_bytes(), &certificate.sha256],
        ));
    }
    let mut places = Vec::new();
    for input in &recipe.inputs {
        let artefact = given
            .inputs
            .get(input.recipe.as_str())
            .ok_or_else(|| Unkeyed::Unbuilt {
                recipe: name.to_owned(),
                input: input.recipe.to_string(),
            })?;
        let read = match input.used {
            Use::Link => &artefact.interface,
            Use::Run => &artefact.output,
        };
        let named = format!("input {}", input.recipe);
        parts.push(part(&named, &[input.used.word().as_bytes(), read]));
        places.push(Place {
            path: format!("{INPUTS}/{}", input.recipe),
            recipe: input.recipe.clone(),
            artefact: artefact.output,
            executable: input.used == Use::Run,
        });
    }
    Ok(Keyed {
        key: Key::of("atomos recipe", parts),
        places,
        tools: laid,
        environment: *given.environment,
    })
}
