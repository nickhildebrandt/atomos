// SPDX-License-Identifier: Apache-2.0

//! A recipe's key, made of what its build reads and of nothing else, and
//! what its build is laid with, worked out from the one value the key is
//! made of -- so that the sandbox lays exactly what the key holds, and an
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
//! | `input <recipe>` | per recipe it declares as its input, and per recipe its `link` inputs reach in turn ([`closure`]), in the order of their names: how it is laid, and of one laid `link` its interface digest, of one laid `run` its output digest ([`crate::input`]) |
//! | `module certificate` | of a kernel's build, the certificate its modules are checked against: who issued it and its SHA-256 ([`ModuleCertificate`]) |
//!
//! **One root.** A build is laid with its **closure**: every recipe it
//! declares as a `link` input and, in turn, every recipe those declare as
//! theirs, each at the paths it was built for -- the line's layout, `/usr`
//! -- over the root it is compiled against, so that every `.pc` and
//! `CMake` file an input installs is true as it stands (the coordinator,
//! 2026-12-30, on brief 00-oneinputroot). An input's input is read by what
//! reads its input: a header that includes another recipe's, a `.pc` file
//! that requires another's, a library that needs another's. So every recipe
//! of the closure is a part of the key, and a change of an input's input
//! moves it. What the build links is still its own declared input
//! (`atomos_engine::line`, which holds the built files' `DT_NEEDED`
//! entries to it).
//!
//! **A `run` input at a place of its own.** A recipe declared as a `run`
//! input -- a program the build runs, or a library its own programs load --
//! is laid at [`INPUTS`]`/<recipe>`, executable, and named by that path
//! ([`Keyed::places`]): never in the one root, nor what it reads in turn,
//! so that a program the environment holds at the same path -- Debian's
//! ninja beside the line's -- stays apart from it, and the door of the one
//! root refuses nothing it would not refuse without it (the coordinator's
//! ruling of 2027-01-01 on oneinputroot's lay on cut 8, departing from the
//! brief's "every input, link and run"). Keyed by its output digest, the
//! stricter of the two, it moves the key whenever anything of it changes.
//!
//! Never in it: what a citation, a reason, the watch, the release's licence
//! or its tag's tree say -- but the files the plan removes first, those a
//! bootstrap makes anew and those the build needs not -- a module's epoch,
//! the host, the time, the place of a checkout, the order its inputs are
//! written in. So the record of a release held to its tag's tree that a
//! result is kept with is the one of the build that made it. The engine's
//! epoch of a module is what keyed a recipe before (`atomos-epoch`): a
//! comment in the systemd module gave OpenZFS's kernel module a new key and
//! cost a compile of three minutes in every tree.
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

/// Where a `run` input is laid for a build: each at a place of its own,
/// `/inputs/<recipe>` -- as Nix lays each at its own prefix -- so that no
/// run input and the environment ever meet at one path.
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
    /// The line's recipes, of which its closure is worked out.
    pub recipes: &'a [Recipe],
    /// The artefact of each recipe of its closure, by the recipe's name:
    /// exactly its closure ([`closure`]).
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

atomos_error::error! {
    /// Why a recipe cannot be keyed with what it is given.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unkeyed {
        /// A recipe of its closure whose artefact is not given.
        #[error("{recipe}: {input}, of its closure, is not built, so it has no key yet")]
        Unbuilt {
            /// The recipe.
            recipe: String,
            /// The input: one it declares, or an input of one in turn.
            input: String,
        },
        /// A recipe its closure reaches again: inputs that form a cycle.
        #[error(
            "{0}: its inputs, in turn, reach it again; a recipe is built from what was built before it"
        )]
        Cycle(String),
        /// An input of a recipe of its closure that names no recipe of the
        /// line.
        #[error("{recipe}: {input}, an input of its closure, is no recipe of the line")]
        Unknown {
            /// The recipe.
            recipe: String,
            /// The input named.
            input: String,
        },
        /// An artefact given of a recipe that is none of its closure.
        #[error(
            "{recipe}: {input} is given as an input and is none of its closure; what is laid for a \
             build is its inputs and, in turn, theirs"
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

/// A `run` input as the sandbox lays it: its artefact at a place of its
/// own, executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// Where it is laid: `/inputs/<recipe>`.
    pub path: String,
    /// The recipe whose artefact it is.
    pub recipe: Name,
    /// The artefact laid, by its output digest.
    pub artefact: Digest,
}

/// A recipe of a build's closure as the sandbox lays it: its artefact at
/// the paths it was built for, over the root the build is compiled
/// against, nothing of it run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The recipe whose artefact it is.
    pub recipe: Name,
    /// The artefact laid, by its output digest.
    pub artefact: Digest,
}

/// A recipe keyed: its key and what its build is laid with -- each worked
/// out from the one value it is given, so that what is laid is what the
/// key holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyed {
    key: Key,
    places: Vec<Place>,
    closure: Vec<Member>,
    tools: Vec<Tool>,
    environment: Environment,
}

impl Keyed {
    /// The recipe's key.
    #[must_use]
    pub fn key(&self) -> &Key {
        &self.key
    }

    /// Every `run` input's place, in the order of their names.
    #[must_use]
    pub fn places(&self) -> &[Place] {
        &self.places
    }

    /// Every recipe of its closure, in the order of their names.
    #[must_use]
    pub fn closure(&self) -> &[Member] {
        &self.closure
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

/// What `recipe` among `recipes`, the line's, is built with, each once,
/// by its name and how it is laid: `run` for each recipe it declares as a
/// `run` input, laid at a place of its own and never walked further; `link`
/// for each it declares as a `link` input and, in turn, each those declare
/// as theirs -- its closure, laid in its one root. A recipe both run and
/// reached through `link` ways is named once for each, `link` first.
///
/// # Errors
///
/// [`Unkeyed::Unknown`] for an input, of `recipe` or of a recipe of its
/// closure, that names no recipe of `recipes`; [`Unkeyed::Cycle`] where
/// the walk reaches `recipe` itself.
pub fn closure<'a>(
    recipe: &'a Recipe,
    recipes: &'a [Recipe],
) -> Result<Vec<(&'a Name, Use)>, Unkeyed> {
    let find = |name: &Name| {
        (recipes.iter())
            .find(|each| each.name == *name)
            .ok_or_else(|| Unkeyed::Unknown {
                recipe: recipe.name.to_string(),
                input: name.to_string(),
            })
    };
    let mut reached: BTreeMap<(&str, Use), &Name> = BTreeMap::new();
    let mut walk: Vec<&Name> = Vec::new();
    for input in &recipe.inputs {
        match input.used {
            Use::Run => {
                if input.recipe == recipe.name {
                    return Err(Unkeyed::Cycle(recipe.name.to_string()));
                }
                let read = find(&input.recipe)?;
                reached.insert((read.name.as_str(), Use::Run), &read.name);
            }
            Use::Link => walk.push(&input.recipe),
        }
    }
    while let Some(name) = walk.pop() {
        if *name == recipe.name {
            return Err(Unkeyed::Cycle(recipe.name.to_string()));
        }
        let read = find(name)?;
        if reached
            .insert((read.name.as_str(), Use::Link), &read.name)
            .is_some()
        {
            continue;
        }
        walk.extend(
            (read.inputs.iter())
                .filter(|input| input.used == Use::Link)
                .map(|input| &input.recipe),
        );
    }
    Ok(reached
        .into_iter()
        .map(|((_, used), name)| (name, used))
        .collect())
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
/// [`Unkeyed`]: a recipe of its closure that is not given, an input of no
/// recipe of the line, an artefact given that is none of its closure, a
/// cargo build with no Rust release, or a kernel's with no certificate.
pub fn keyed(recipe: &Recipe, line: &Line, given: &Given<'_>) -> Result<Keyed, Unkeyed> {
    let name = recipe.name.as_str();
    let reached = closure(recipe, given.recipes)?;
    if let Some(extra) = (given.inputs.keys()).find(|input| {
        !reached
            .iter()
            .any(|(reached, _)| reached.as_str() == input.as_str())
    }) {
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
    // One part per recipe, each way it is laid in turn: `link`'s before
    // `run`'s, as `reached` orders them.
    let mut ways: BTreeMap<&str, Vec<&[u8]>> = BTreeMap::new();
    let (mut places, mut members) = (Vec::new(), Vec::new());
    for (input, used) in &reached {
        let artefact = given
            .inputs
            .get(input.as_str())
            .ok_or_else(|| Unkeyed::Unbuilt {
                recipe: name.to_owned(),
                input: input.to_string(),
            })?;
        let read: &[u8] = match used {
            Use::Link => &artefact.interface,
            Use::Run => &artefact.output,
        };
        ways.entry(input.as_str())
            .or_default()
            .extend([used.word().as_bytes(), read]);
        match used {
            Use::Link => members.push(Member {
                recipe: (*input).clone(),
                artefact: artefact.output,
            }),
            Use::Run => places.push(Place {
                path: format!("{INPUTS}/{input}"),
                recipe: (*input).clone(),
                artefact: artefact.output,
            }),
        }
    }
    for (input, fields) in ways {
        parts.push(part(&format!("input {input}"), &fields));
    }
    Ok(Keyed {
        key: Key::of("atomos recipe", parts),
        places,
        closure: members,
        tools: laid,
        environment: *given.environment,
    })
}
