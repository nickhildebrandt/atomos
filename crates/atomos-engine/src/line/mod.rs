// SPDX-License-Identifier: Apache-2.0

//! The base line built (decision 0300; roadmap M24.4): the line's recipes
//! as one graph, run once, building what is stale -- on the release machine
//! the release, at a person's every recipe atomos brings found kept.
//!
//! **One graph.** Its nodes are the toolchain -- the base's GNU part, its
//! passes one after another ([`atomos_recipe::toolchain`]), whose GCC every
//! other recipe is keyed by -- and each recipe of the line; a
//! recipe waits for each input it declares ([`atomos_recipe::input`]) and
//! for the toolchain. It is ordered and its cycles named by the one
//! dependency model's engine (decision 0159), and run by its one list
//! scheduler (roadmap M3.109): the longest way to the end first (HLFET),
//! each started as a token of the run's job server comes for it
//! ([`crate::jobs`], roadmap M15.122), and holding it from its start to its
//! end -- the token its build's make, ninja or cargo runs its first job on,
//! every other job of it taken from the same pool. No second graph and no
//! second scheduler: the image's actions join this graph (roadmap M15.79).
//!
//! **What is stale is built.** A node's key is worked out once what it
//! reads is built -- its inputs' artefacts, by their output or their
//! interface digest ([`atomos_recipe::key`]) -- and looked up in the store
//! ([`crate::facility::recipe`]): kept under that key, it is taken; not
//! kept, it is built and kept. A node whose inputs were built again into
//! the same artefacts keeps its key, and nothing after it runs: the early
//! cut-off.
//!
//! **Two modes, one plan.** Where the store's recipes are served only
//! ([`crate::store::Cache::recipes_served_only`]) -- a person's machine --
//! a recipe not kept is refused by its name and key rather than built:
//! nothing atomos brings is compiled at the person's (the owner,
//! 2026-12-23 02:37). The plan, the keys and the order are the same either
//! way; only where a result comes from differs ([`Planned::text`]).
//!
//! **A kernel is handed what its key names.** The fragments of the line's
//! configuration its recipe pins ([`Definition::configurations`]) and the
//! certificate its modules are trusted by ([`Grounds::module_certificate`])
//! are laid beside its releases by their SHA-256
//! ([`atomos_recipe_runner::handed`]), the ones the plan names and the one
//! the key names: a byte of any changed is another key. A run given no
//! certificate refuses the kernel unkeyed.
//!
//! **Built against the toolchain's root.** Every recipe is compiled and
//! linked against the toolchain's destination -- the line's C library, its
//! kernel's headers and its compiler's runtime -- laid read-only at
//! [`atomos_recipe::plan::ROOT`] and named by the compile and link lines
//! ([`atomos_recipe::plan::against_the_root`]), never against the build
//! environment's; the root's output digest is a part of its key.
//!
//! **One root.** A recipe is built with its `link` inputs and, in turn,
//! theirs, its closure ([`atomos_recipe::key::closure`]), each destination
//! laid at the paths it was built for, the line's layout, over the root it
//! is compiled against: an image's recipe over the toolchain's root at
//! [`atomos_recipe::plan::ROOT`], where its compilers, pkg-config and
//! `CMake` look ([`crate::sandbox::Access::Over`]); a part's over the
//! build environment at `/`, whose compilers build it, nothing of the
//! closure run there ([`crate::sandbox::Access::OverLinked`]), as its key
//! holds its interface alone. So every `.pc` and `CMake` file an input
//! installs is true as it stands, and pkg-config and `CMake` look in the
//! line's own directories alone ([`atomos_recipe::plan`]). A `run` input is
//! none of it: it keeps its place, [`atomos_recipe::key::INPUTS`]`/<recipe>`,
//! executable and named by that path, and what it reads in turn is not
//! laid, so that the line's ninja and Debian's never meet at one path (the
//! coordinator's ruling of 2027-01-01 on oneinputroot's lay on cut 8,
//! departing from the brief's "every input, link and run"). The closure is
//! laid through one door, which refuses by name a
//! path two of it lay otherwise, or one the root beneath holds otherwise --
//! one entry they share, a directory or the same file, is one -- and, over
//! the environment, an environment that holds a package where pkg-config
//! or `CMake` looks, and one whose own directories, which its compilers
//! search first, hold a header or a library to link by the name one of the
//! closure lays ([`MULTIARCH`]).
//!
//! **Held before it is kept.** A node's result is held before the store
//! keeps it, and whenever it is taken from it, so that the store holds
//! nothing under a key its node refuses: the toolchain's root and every
//! recipe's destination to naming nothing of the environment they were
//! built in ([`crate::contamination`]), the one leak check, at one place
//! (`Holding`); a recipe's destination to what it declares
//! ([`crate::base::hold`]). Each program and library without its marks
//! for indirect branch tracking and the shadow stack is counted and named
//! ([`Made::unmarked`]), never refused, until the first cold run's count
//! is in (decisions-r11 R11-5; the coordinator, 2026-12-30 23:13). And what it
//! links is its own declared input: each library a program or a library of
//! it needs (`DT_NEEDED`, read by the one reader of ELF,
//! [`atomos_elf::read`]) is one it lays itself, one the toolchain's root
//! ships, or one of an input it declares -- never an input's input it reads
//! but does not declare, which is refused by name with the input whose it
//! is.
//!
//! **Proved as it ships.** A library the line ships is held by its proof
//! ([`atomos_recipe::proof`], roadmap M24.92): atomos's own programs,
//! never its project's suite (D-20261225-0414-8). A proof is a node of the
//! graph after the toolchain and every recipe it lays: its programs
//! compiled in the build environment against the **system** -- the
//! toolchain's root with those recipes' destinations laid over it by the
//! sandbox ([`crate::sandbox::Access::Over`]), the root borrowed and never
//! copied, a path two of them lay refused -- then run in that system as the sandbox's
//! root, as an image runs them. It is keyed apart from every build
//! ([`atomos_recipe::proof::Proof::key`]) and kept as a build is, empty:
//! a program changed runs it again and builds nothing. A program that
//! fails fails the run, naming the proof; nothing waits for a proof, so
//! the builds go on beside it.

mod packages;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use atomos_graph::{Capacity, Direction, Graph, Relation, Resources, Strength, TOKENS};
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_recipe::artefact::{self, Artefact};
use atomos_recipe::key::{self, Compilers, Digest, Digests, Environment, Given, Issued};
use atomos_recipe::proof::{self, Proof};
use atomos_recipe::system::Build;
use atomos_recipe::toolchain::{LLVM, Toolchain};
use atomos_recipe::value::Sha256;
use atomos_recipe::{Line, Recipe};

use self::packages::packaged;
use crate::sandbox::{Access, Crate, Laid, Realisation, Realised, Release};
use crate::store::Cache;

/// Debian's directory for this machine's architecture beside the line's
/// own, below the include and the library directory of the build
/// environment: its compilers search it before the line's directories, so
/// that a header or a library to link of the environment's there would be
/// taken for one of a recipe's inputs by the same name.
pub const MULTIARCH: &str = "x86_64-linux-gnu";

/// A node of the line's graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Item {
    /// The toolchain: the base's GNU part, the GCC of every recipe.
    Toolchain,
    /// A recipe of the line, by its name.
    Recipe(String),
    /// A library's proof, by the library's name.
    Proof(String),
}

impl fmt::Display for Item {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Toolchain => formatter.write_str("the toolchain"),
            Self::Recipe(name) => formatter.write_str(name),
            Self::Proof(name) => write!(formatter, "the proof of {name}"),
        }
    }
}

/// The line a run builds: its definition, its toolchain and the recipes of
/// each.
#[derive(Debug, Clone, Copy)]
pub struct Definition<'a> {
    /// The line: its baseline, profile and layout.
    pub line: &'a Line,
    /// Its toolchain.
    pub toolchain: &'a Toolchain,
    /// The recipes its passes build.
    pub toolchain_recipes: &'a [Recipe],
    /// The recipes an image is built from.
    pub recipes: &'a [Recipe],
    /// The fragments of kernel configurations the line carries, each as
    /// its file holds it: a kernel's build is handed those whose SHA-256
    /// its recipe pins (`atomos_base_line::fragments` reads them from the
    /// line's data).
    pub configurations: &'a [Vec<u8>],
    /// The proofs of the libraries it ships.
    pub proofs: &'a [Proof],
}

impl Definition<'_> {
    /// What the files of its toolchain's root may name
    /// ([`crate::contamination::Own`]).
    fn own(&self) -> crate::contamination::Own {
        crate::contamination::Own::of(self.toolchain, self.toolchain_recipes)
    }
}

/// What a run stands on that no recipe of the line builds: each given by
/// its owner, never worked out here.
#[derive(Debug, Clone, Copy)]
pub struct Grounds<'a> {
    /// The build environment: the Debian stable root the toolchain's
    /// passes and every recipe run on (D-20261224-0205).
    pub environment: &'a Rootfs,
    /// Its two digests: what it holds, and its description.
    pub digests: Environment,
    /// The official Clang and LLVM release's identity: its archive's
    /// SHA-256. GCC's is the toolchain's artefact, which this run builds.
    pub clang: Digest,
    /// The official Rust release's identity and its tree, laid at
    /// [`key::RUST`]: none where the run holds none, and then a cargo
    /// recipe is refused unkeyed, by its name.
    pub rust: Option<(Digest, &'a Rootfs)>,
    /// The official LLVM, as fetched and unpacked: laid at [`LLVM`].
    pub llvm: &'a Rootfs,
    /// Where `environment` holds an LLVM release of its own whose compilers
    /// build the recipes, below its root (`usr/lib/llvm-19`): a part's
    /// ([`Alone::llvm_at`]); none for the line, which lays the official
    /// release at [`LLVM`].
    pub own_llvm: Option<&'a str>,
    /// The digest of the code that carries a plan out.
    pub protocol: [u8; 32],
    /// The run's job server ([`crate::jobs::of_the_run`], the one every
    /// build of the run shares -- a test's a pool of its own count): a node
    /// starts as a token of it comes, and every program of its build takes
    /// its jobs from it.
    pub pool: &'a crate::jobs::Pool,
    /// The certificate a kernel's modules are trusted by, issued before
    /// the build (roadmap M24.11); none where the run is given none, and
    /// then a kernel is refused unkeyed, by its name.
    pub module_certificate: Option<CertificateFile<'a>>,
}

impl<'a> Grounds<'a> {
    /// The compilers every recipe of the line is keyed by: the official
    /// Clang and Rust, and `gcc`, the GCC the toolchain built.
    fn compilers(&self, gcc: Digest) -> Compilers {
        Compilers {
            clang: self.clang,
            gcc,
            rust: self.rust.map(|(identity, _)| identity),
        }
    }

    /// The tree `tool` of a recipe's key is laid from: the official LLVM
    /// or Rust release, as unpacked, by the identity the key holds of it.
    /// Every tool a key holds is one of these, its identity taken from them
    /// ([`Grounds::compilers`]), so none is keyed and left unlaid.
    fn tool(&self, tool: &key::Tool) -> Option<&'a Rootfs> {
        [
            (LLVM, Some((self.clang, self.llvm))),
            (key::RUST, self.rust),
        ]
        .into_iter()
        .find_map(|(path, given)| {
            given
                .filter(|(identity, _)| path == tool.path && *identity == tool.identity)
                .map(|(_, tree)| tree)
        })
    }
}

/// The certificate a kernel's modules are trusted by, as it is given to a
/// run: who issued it, and its file -- of which the key names the digest
/// ([`key::ModuleCertificate`]).
#[derive(Debug, Clone, Copy)]
pub struct CertificateFile<'a> {
    /// Who issued it: the release's signer, or a test.
    pub issued: Issued,
    /// Its file, in PEM.
    pub pem: &'a [u8],
}

atomos_error::error! {
    /// Why a run of the line stopped.
    #[derive(Debug)]
    pub enum Failure {
        /// The graph goes round.
        #[error("the line's recipes are built from themselves: {0}")]
        Cyclic(String),
        /// The toolchain cannot be planned.
        #[error("the toolchain cannot be planned")]
        Toolchain(#[source] atomos_recipe::toolchain::Unplanned),
        /// A recipe cannot be keyed.
        #[error("a recipe cannot be keyed")]
        Unkeyed(#[source] key::Unkeyed),
        /// A proof cannot be keyed.
        #[error("a proof cannot be keyed")]
        Unproved(#[source] proof::Unkeyed),
        /// An input that names no recipe of the line.
        #[error("{0} is no recipe of the line")]
        Unknown(String),
        /// No token of the run's job server could be had.
        #[error("the line's recipes could not be given their jobs")]
        Jobs(#[source] crate::jobs::Error),
        /// The run could not wait for its recipes' ends.
        #[error("the line's run could not wait for its recipes' ends")]
        Unwaited(#[source] atomos_syscall_process::Errno),
        /// A node was not made.
        #[error("{item} was not made")]
        Unmade {
            /// The node.
            item: Item,
            /// Why.
            #[source]
            cause: Box<Unmade>,
        },
    }
}

atomos_error::error! {
    /// Why a node was not made.
    #[derive(Debug)]
    pub enum Unmade {
        /// Its releases could not be had.
        #[error("its releases could not be had")]
        Releases(#[source] atomos_modulekit::sandbox::Refusal),
        /// A fragment a kernel's recipe pins is none the line carries.
        #[error(
            "the line carries no kernel configuration's fragment {file} of SHA-256 {sha256}: lay \
             the file the recipe pins into the line's configurations, or pin the one the line \
             carries"
        )]
        Unconfigured {
            /// The file its recipe names.
            file: String,
            /// The SHA-256 its recipe pins.
            sha256: Sha256,
        },
        /// Its build failed.
        #[error("its build failed: {step}")]
        Sandbox {
            /// The plan's title.
            step: String,
            /// What the sandbox said.
            #[source]
            cause: crate::sandbox::Error,
        },
        /// What it built is not what its recipe declares.
        #[error("what it built is not what its recipe declares")]
        Held(#[source] crate::base::Error),
        /// What the store keeps of it is no build's.
        #[error("what the store keeps of it is no build's result")]
        Kept(#[source] Packed),
        /// Its build ended without saying how: its thread unwound.
        #[error("its build ended without a result")]
        Ended,
        /// Two of what a proof's system lays hold the same path, and one of
        /// them no directory.
        #[error("/{path} is laid by {recipe} over another's")]
        Overlaid {
            /// The path.
            path: String,
            /// The recipe that lays it the second time.
            recipe: String,
        },
        /// Two recipes of a build's closure lay one path otherwise.
        #[error("/{path} is laid by {first} and by {second}, otherwise: one root holds one of them")]
        LaidTwice {
            /// The path.
            path: String,
            /// The recipe that lays it first, in the order of their names.
            first: String,
            /// The recipe that lays it otherwise.
            second: String,
        },
        /// A recipe of an image's recipe's closure lays a path the toolchain's
        /// root holds otherwise.
        #[error("/{path} is laid by {recipe}, and the toolchain's root holds it otherwise")]
        OverRoot {
            /// The path, below the root.
            path: String,
            /// The recipe.
            recipe: String,
        },
        /// A recipe of a build's closure lays a path the build environment
        /// holds otherwise.
        #[error("/{path} is laid by {recipe}, and the build environment holds it otherwise")]
        OverEnvironment {
            /// The path.
            path: String,
            /// The recipe.
            recipe: String,
        },
        /// The build environment holds a package (`.pc`) where pkg-config looks
        /// for a recipe's inputs, which it would find as one of them.
        #[error(
            "the build environment holds /{0}, where pkg-config looks for the recipe's inputs alone"
        )]
        Searched(String),
        /// The build environment holds a `CMake` package where `find_package`
        /// looks below the line's prefix -- anything in `lib/cmake`,
        /// `lib/<multiarch>/cmake` or `share/cmake`, a package file at every
        /// other place its config mode looks -- which it would find as one of
        /// the recipe's inputs: all but the environment's own LLVM release's,
        /// its compilers', where the closure lays no LLVM or Clang package of
        /// its own (the coordinator's ruling of 2026-12-31 on the review's
        /// decision 2, (b); the interdiff review's decision 1 (a)).
        #[error(
            "the build environment holds /{path}{}, where CMake looks for the recipe's inputs as \
             packages",
            leading(path, leads_to)
        )]
        Packaged {
            /// The path, below the root.
            path: String,
            /// What it resolves to: itself, or the path a link names.
            leads_to: String,
        },
        /// The build environment holds, where its compilers look first, a
        /// header or a library to link by the name of one a recipe of the
        /// closure lays.
        #[error(
            "the build environment holds /{environment}, which its compilers take before /{path} \
             that {recipe} lays"
        )]
        Shadowed {
            /// The environment's file.
            environment: String,
            /// The path the recipe lays.
            path: String,
            /// The recipe.
            recipe: String,
        },
        /// A result of Debian's environment -- built by [`part`], its compilers'
        /// own runtime let needed ([`Made::environment_runtime`]) -- which the
        /// line's own build or its root would take.
        #[error(
            "{recipe} was built in Debian's environment, its files let need {}, and the line takes \
             nothing built there",
            runtime.join(", ")
        )]
        BuiltInDebian {
            /// The recipe whose result it is.
            recipe: String,
            /// What its record names.
            runtime: Vec<String>,
        },
        /// A file it built needs a library that is none of its own, of the
        /// toolchain's root or of an input it declares.
        #[error("/{file} needs {library}, {whose}")]
        Undeclared {
            /// The file, in its destination.
            file: String,
            /// The library, as the file names it.
            library: String,
            /// Whose it is.
            whose: Whose,
        },
        /// A file it built is a program or a library of this machine that the
        /// one reader of ELF cannot read: what it needs cannot be said.
        #[error("/{file} cannot be read for the libraries it needs")]
        Unread {
            /// The file, in its destination.
            file: String,
            /// Why.
            #[source]
            why: atomos_elf::Error,
        },
        /// A file it built names its build environment: of the toolchain's
        /// root, or of a recipe's destination.
        #[error("/{path} of what it built")]
        Contaminated {
            /// The file.
            path: String,
            /// How it names the environment.
            #[source]
            why: crate::contamination::Contamination,
        },
        /// The store: a look, a keeping, or a refusal where its recipes are
        /// served only.
        #[error(transparent)]
        Store(#[from] atomos_modulekit::module::Error),
    }
}

/// Whose a library a built file needs is, where it is no library of the
/// recipe's own, of the toolchain's root or of an input it declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Whose {
    /// A recipe of the closure that the recipe does not declare as its
    /// input: an input's input.
    Input(String),
    /// No recipe of the closure's.
    Nobody,
}

impl fmt::Display for Whose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(recipe) => write!(
                formatter,
                "a library of {recipe}, which the recipe reads through its inputs and does not \
                 declare as its input"
            ),
            Self::Nobody => formatter.write_str(
                "which no input it declares, the toolchain's root nor the recipe itself lays",
            ),
        }
    }
}

/// A node of the line's graph as its run takes it: the toolchain, a
/// recipe of the line itself or a proof -- never a name to look up again.
#[derive(Debug, Clone, Copy)]
enum Node<'a> {
    /// The toolchain.
    Toolchain,
    /// A recipe of the line.
    Recipe(&'a Recipe),
    /// A library's proof.
    Proof(&'a Proof),
}

impl Node<'_> {
    /// What the node is called: its place in the graph's order, and in
    /// what a run says of it.
    fn item(self) -> Item {
        match self {
            Self::Toolchain => Item::Toolchain,
            Self::Recipe(recipe) => Item::Recipe(recipe.name.to_string()),
            Self::Proof(proof) => Item::Proof(proof.name.to_owned()),
        }
    }
}

impl PartialEq for Node<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.item() == other.item()
    }
}

impl Eq for Node<'_> {}

impl PartialOrd for Node<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Node<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.item().cmp(&other.item())
    }
}

impl fmt::Display for Node<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.item().fmt(formatter)
    }
}

/// The line's graph, planned: its nodes, each with its recipe, what each
/// waits for, and the order the list takes them in where every node takes
/// as long.
#[derive(Debug)]
pub struct Planned<'a> {
    graph: Graph<Node<'a>, &'static str>,
    definition: Definition<'a>,
}

/// The graph of `definition`: the toolchain, each recipe after the
/// toolchain and its inputs, each proof after the toolchain and every
/// recipe it lays.
///
/// # Errors
///
/// [`Failure::Unknown`] for an input, or a recipe a proof lays, of no
/// recipe; [`Failure::Cyclic`] for recipes built from themselves.
pub fn planned(definition: Definition<'_>) -> Result<Planned<'_>, Failure> {
    let named: BTreeMap<&str, &Recipe> = (definition.recipes.iter())
        .map(|recipe| (recipe.name.as_str(), recipe))
        .collect();
    let mut nodes = vec![Node::Toolchain];
    let mut edges = Vec::new();
    for recipe in definition.recipes {
        let node = Node::Recipe(recipe);
        nodes.push(node);
        edges.push((
            node,
            Relation::Requires(Strength::Hard),
            Node::Toolchain,
            "built in the toolchain's environment",
        ));
        for input in &recipe.inputs {
            let read = (named.get(input.recipe.as_str()))
                .ok_or_else(|| Failure::Unknown(input.recipe.to_string()))?;
            edges.push((
                node,
                Relation::Requires(Strength::Hard),
                Node::Recipe(read),
                input.used.word(),
            ));
        }
    }
    for proof in definition.proofs {
        let node = Node::Proof(proof);
        nodes.push(node);
        edges.push((
            node,
            Relation::Requires(Strength::Hard),
            Node::Toolchain,
            "its system's root",
        ));
        for laid in proof.laid {
            let read = (named.get(laid)).ok_or_else(|| Failure::Unknown((*laid).to_owned()))?;
            edges.push((
                node,
                Relation::Requires(Strength::Hard),
                Node::Recipe(read),
                "laid in its system",
            ));
        }
    }
    // Every edge's ends are nodes given -- each input and each recipe laid
    // resolved above -- and the line declares no group: a graph with
    // nothing in it to refuse.
    let graph = Graph::of_edges(nodes, edges);
    graph.order(|_| true).map_err(|cyclic| {
        let ways: Vec<String> = (cyclic.cycles.iter())
            .map(|cycle| {
                let steps: Vec<String> = cycle.path.iter().map(ToString::to_string).collect();
                steps.join(", ")
            })
            .collect();
        Failure::Cyclic(ways.join("; "))
    })?;
    Ok(Planned { graph, definition })
}

impl Planned<'_> {
    /// How many nodes read each node's tree: each node counted once by
    /// every node that reads it ([`Self::read_by`]).
    fn readers(&self) -> BTreeMap<Item, usize> {
        let mut readers: BTreeMap<Item, usize> = (self.graph.nodes())
            .map(|at| (self.graph[at].item(), 0))
            .collect();
        for at in self.graph.nodes() {
            for item in self.read_by(at) {
                *readers.entry(item).or_default() += 1;
            }
        }
        readers
    }

    /// The nodes whose trees the node `at` reads: those it depends on and,
    /// of a recipe, each recipe of its closure, laid for its build too --
    /// each once.
    fn read_by(&self, at: atomos_graph::Node) -> BTreeSet<Item> {
        let mut read: BTreeSet<Item> = (self.graph.dependencies(at))
            .map(|step| step.to.item())
            .collect();
        if let Node::Recipe(recipe) = self.graph[at] {
            read.extend(
                closure_of(recipe, self.definition.recipes)
                    .into_iter()
                    .map(Item::Recipe),
            );
        }
        read
    }

    /// Each node's bottom level where every node takes one unit: its
    /// critical path, the list's priority (the largest first).
    fn levels(&self) -> Vec<u64> {
        // Acyclic: `planned` ordered it.
        self.graph
            .bottom_levels(|_| true, Direction::Dependencies, |_| 1)
            .unwrap_or_default()
    }

    /// The order the list takes the nodes in with one token: each with its
    /// critical path and what it waits for. What a reviewer and a golden
    /// file read, the same in both modes.
    #[must_use]
    pub fn text(&self) -> String {
        let levels = self.levels();
        let resources = self
            .graph
            .resources(
                [Capacity {
                    resource: TOKENS,
                    amount: 1,
                }],
                |_| [1],
            )
            // No node asks more than the one token there is.
            .unwrap_or_default();
        let mut list = self.graph.scheduler(
            |_| true,
            Direction::Dependencies,
            |node| std::cmp::Reverse(levels.get(node.index()).copied().unwrap_or(0)),
            resources,
        );
        let mut text = String::new();
        while let Some(started) = list.start() {
            let node = started.node();
            let waits: Vec<String> = (self.graph.dependencies(node))
                .map(|step| step.to.to_string())
                .collect();
            let level = levels.get(node.index()).copied().unwrap_or(0);
            let _ = write!(text, "{} (critical path {level})", self.graph[node]);
            if !waits.is_empty() {
                let _ = write!(text, ", after {}", waits.join(", "));
            }
            text.push('\n');
            list.finish(started);
        }
        text
    }
}

/// What realises a plan: a sandbox's [`crate::sandbox::Sandbox::realise`].
pub type Realise<'a> =
    dyn Fn(&Realisation<'_>) -> Result<Realised, crate::sandbox::Error> + Sync + 'a;

/// What lets a tree go once no plan still to come lays it: a sandbox's
/// [`crate::sandbox::Sandbox::let_go`].
pub type LetGo<'a> = dyn Fn(&Rootfs) -> Result<(), crate::sandbox::Error> + Sync + 'a;

/// What one node made, as what comes after it reads it.
#[derive(Debug, Clone)]
pub struct Made {
    /// The key it is kept under.
    pub under: [u8; 32],
    /// Its destination's digests.
    pub digests: Digests,
    /// Whether it was kept or built by this run.
    pub made: atomos_modulekit::facility::Made,
    /// Each program and library it made, by its path, that is not marked
    /// for indirect branch tracking and the shadow stack, whatever it was
    /// compiled by: counted, never refused, until the cold run's count is
    /// in (decisions-r11 R11-5, the coordinator's ruling of 2026-12-30
    /// 23:13 on its review, 2 (b)) -- each recipe that stays unmarked is
    /// named to the coordinator with its reason, and the code excepts none.
    /// None of every other node.
    pub unmarked: Vec<String>,
    /// What it made: its destination, debug information and effective
    /// switches -- shared by every node that reads it.
    pub realised: std::sync::Arc<Realised>,
    /// The record of each release's file its build unpacked held to its
    /// tag's tree ([`crate::tagged::Record`]), as the build that made it
    /// kept it: each file's name on a line, its record's lines below it,
    /// indented by two spaces. Empty where it unpacked no release's file --
    /// none, or each its tag's own archive, which is its tree.
    pub tagged: String,
    /// The libraries of its environment's compilers' own runtime its files
    /// were let need ([`Alone::runtime`]), as its kept record says: none
    /// for a result of the line's own; a result that names any was built in
    /// Debian's environment by [`part`], and neither the line's root nor an
    /// image takes it ([`Unmade::BuiltInDebian`]; the coordinator's ruling
    /// of 2026-12-31 on oneinputroot's runtime).
    pub environment_runtime: Vec<String>,
}

/// `records`, by their release's file's name, as a node's result keeps
/// them ([`Made::tagged`]).
fn said(records: Vec<(String, crate::tagged::Record)>) -> String {
    let mut text = String::new();
    for (name, record) in records {
        text.push_str(&name);
        text.push('\n');
        for line in record.to_string().lines() {
            let _ = writeln!(text, "  {line}");
        }
    }
    text
}

/// The files of `released`, its records added to `tagged` where a release
/// of the same name has none there yet: a release that several of the
/// toolchain's passes unpack is said once.
fn said_once(
    released: Releases,
    tagged: &mut Vec<(String, crate::tagged::Record)>,
) -> Vec<(String, Vec<u8>)> {
    for record in released.tagged {
        if !tagged.iter().any(|(name, _)| *name == record.0) {
            tagged.push(record);
        }
    }
    released.files
}

/// The releases a node's build unpacks, each file by its name and bytes,
/// and the record of each release's file held to its tag's tree
/// ([`crate::facility::releases`]).
pub type Releases = crate::facility::Released;

/// The line built: what each node made.
pub type Built = BTreeMap<Item, Made>;

/// Run `planned` on `grounds`: every node whose key the store keeps taken,
/// every other built through `realise` and kept -- or, where the store's
/// recipes are served only, refused. `releases` has a recipe's releases:
/// its own first, then those beside it and its crates.
///
/// The toolchain, the root every recipe is built in, is made first, on a
/// token of the run's job server; then the list starts each recipe once
/// what it reads is made and a token has come for it, the most urgent
/// first, and the run waits for as many ends as it started. The list
/// starts every node of a graph [`planned`] found acyclic: a run that ends
/// without a failure has made every node.
///
/// # Errors
///
/// [`Failure`] for the first recipe that failed, or for a job server that
/// gave no token -- what was started finishes first, and nothing more
/// starts -- or, where every recipe was made, for the first proof that
/// failed: the builds go on beside a proof.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 05-pollmovers takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
pub fn run(
    planned: &Planned<'_>,
    grounds: &Grounds<'_>,
    cache: &Cache,
    releases: &(dyn Fn(&Recipe) -> Result<Releases, Unmade> + Sync),
    (realise, let_go): (&Realise<'_>, &LetGo<'_>),
) -> Result<Built, Failure> {
    let own = planned.definition.own();
    let job = Job {
        definition: planned.definition,
        grounds,
        own: &own,
        cache,
        releases,
        realise,
        let_go,
        runtime: &own.libraries,
        environment_runtime: &[],
    };
    let pool = grounds.pool;
    let toolchain = {
        let _token = pool.take().map_err(Failure::Jobs)?;
        job.toolchain()?
    };
    let compilers = grounds.compilers(toolchain.digests.output);
    let graph = &planned.graph;
    let levels = planned.levels();
    // What a node holds of the pool is a token that has come for it -- a
    // proof's one, as it compiles and runs one program at a time: the list
    // orders, the job server admits.
    let mut list = graph.scheduler(
        |_| true,
        Direction::Dependencies,
        |node| std::cmp::Reverse(levels.get(node.index()).copied().unwrap_or(0)),
        Resources::unlimited(),
    );
    let mut built: Built = BTreeMap::from([(Item::Toolchain, toolchain.clone())]);
    // How many nodes still to end read each node's tree: once none does,
    // the tree is let go.
    let mut readers = planned.readers();
    let mut failure: Option<Failure> = None;
    // The first proof that failed: the builds go on beside it.
    let mut unproved: Option<Failure> = None;
    // Each node's end, as its thread says it -- the node the list
    // started, and what it made --, and the descriptor it makes ready
    // after: what a wait for a token and a wait for an end both watch.
    let ended: Ended<'_> = std::sync::Mutex::new(Vec::new());
    let woken = atomos_syscall::event::eventfd(0, atomos_syscall::event::EventfdFlags::NONBLOCK)
        .map(std::fs::File::from)
        .map_err(Failure::Unwaited)?;
    // A failed wait ends the loop at once; what was started still ends,
    // and the scope joins it.
    let waited = std::thread::scope(|scope| -> Result<(), Failure> {
        let mut out = 0_usize;
        loop {
            heard_out(&woken);
            let heard = std::mem::take(
                &mut *ended
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            for (started, node, made) in heard {
                out -= 1;
                let at = started.node();
                list.finish(started);
                match (made, node) {
                    (Ok(made), _) => {
                        built.insert(node.item(), made);
                        let read = planned.read_by(at).into_iter();
                        if let Err(error) = let_go_unread(&mut readers, &built, read, let_go) {
                            failure.get_or_insert(error);
                        }
                    }
                    (Err(error), Node::Proof(_)) => {
                        unproved.get_or_insert(error);
                    }
                    (Err(error), _) => {
                        failure.get_or_insert(error);
                    }
                }
            }
            // A node is ready, and the list holds no resource back: it
            // starts as soon as a token comes.
            if failure.is_none()
                && list.ready().next().is_some()
                && let crate::jobs::Taken::Token(token) =
                    pool.take_or_woken(&woken).map_err(Failure::Jobs)?
                && let Some(started) = list.start()
            {
                let node = graph[started.node()];
                let Some((read, work)) = Work::of(node, planned.definition.recipes) else {
                    // The toolchain, made before the list ran.
                    list.finish(started);
                    continue;
                };
                let made = made_of(read, &built);
                let (ended, toolchain, compilers, woken) = (&ended, &toolchain, &compilers, &woken);
                out += 1;
                scope.spawn(crate::spent::accounted(move || {
                    let result = work.made(job, node, (toolchain, compilers), &made);
                    // Given back before the end is said, so that the token
                    // is free when the run hears of it.
                    drop(token);
                    (ended.lock())
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((started, node, result));
                    // An eventfd's counter takes every write short of its
                    // most, which no count of nodes reaches.
                    let _ = std::io::Write::write_all(&mut &*woken, &1_u64.to_ne_bytes());
                }));
                continue;
            }
            if out == 0 {
                break;
            }
            // Nothing to start until a node ends -- or, woken while
            // waiting for a token, the end that woke it is heard first.
            let mut waits = [atomos_syscall::event::PollFd::new(
                &woken,
                atomos_syscall::event::PollFlags::IN,
            )];
            atomos_syscall::event::poll(&mut waits, None).map_err(Failure::Unwaited)?;
        }
        Ok(())
    });
    failure.or(unproved).map_or(waited.map(|()| built), Err)
}

/// What `woken` has counted, read out: every end it said is heard by the
/// look at the ends that follows.
fn heard_out(woken: &std::fs::File) {
    let mut count = [0_u8; 8];
    // Nought counted is a read refused without waiting: nothing to hear.
    let _ = std::io::Read::read(&mut &*woken, &mut count);
}

/// What each recipe named in `read` made, by its name, as `built` has it.
fn made_of(read: Vec<String>, built: &Built) -> Vec<(String, Made)> {
    read.into_iter()
        .filter_map(|named| {
            (built.get(&Item::Recipe(named.clone()))).map(|made| (named, made.clone()))
        })
        .collect()
}

/// Count one reader of each node of `read` as ended, and let each node's
/// tree go -- through `let_go` -- that no node still to end reads: what
/// stands is what is still to be read, never the sum of every tree a line
/// made (buildpath's hand-over 2 item 5, the coordinator's ruling of
/// 2026-12-30 23:13 on its review, 5 (a)).
fn let_go_unread(
    readers: &mut BTreeMap<Item, usize>,
    built: &Built,
    read: impl Iterator<Item = Item>,
    let_go: &LetGo<'_>,
) -> Result<(), Failure> {
    for item in read {
        let left = readers.get_mut(&item).map(|left| {
            *left = left.saturating_sub(1);
            *left
        });
        if let Some(made) = (left == Some(0)).then(|| built.get(&item)).flatten() {
            let_go(&made.realised.destination).map_err(|cause| Failure::Unmade {
                cause: Box::new(unbuilt(&format!("{item}, let go"), cause)),
                item,
            })?;
        }
    }
    Ok(())
}

/// What a node the list started is made by: a recipe's build, or a
/// proof's run.
#[derive(Clone, Copy)]
enum Work<'a> {
    /// A recipe, built.
    Recipe(&'a Recipe),
    /// A proof, run.
    Proof(&'a Proof),
}

impl<'a> Work<'a> {
    /// What `node` reads, by name -- a recipe's closure among `recipes`, a
    /// proof's recipes laid, each made before the list starts it -- and
    /// what makes it; none for the toolchain, made before the list runs.
    fn of(node: Node<'a>, recipes: &[Recipe]) -> Option<(Vec<String>, Self)> {
        match node {
            Node::Toolchain => None,
            Node::Recipe(recipe) => Some((closure_of(recipe, recipes), Self::Recipe(recipe))),
            Node::Proof(proof) => Some((
                proof.laid.iter().map(|laid| (*laid).to_owned()).collect(),
                Self::Proof(proof),
            )),
        }
    }

    /// What `job` makes of it, `node` -- a recipe by `compilers`, a proof
    /// on `toolchain` -- with `made`, what it reads; an unwound build as
    /// [`Unmade::Ended`].
    fn made(
        self,
        job: Job<'_>,
        node: Node<'_>,
        (toolchain, compilers): (&Made, &Compilers),
        made: &[(String, Made)],
    ) -> Result<Made, Failure> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match self {
            Self::Recipe(recipe) => job.recipe(recipe, (compilers, Some(toolchain)), made),
            Self::Proof(proof) => job.proof(proof, toolchain, made),
        }))
        .unwrap_or_else(|_| {
            Err(Failure::Unmade {
                item: node.item(),
                cause: Box::new(Unmade::Ended),
            })
        })
    }
}

/// The names of what `recipe` is built with among `recipes`, the line's --
/// its closure and its `run` inputs ([`key::closure`]), each once: none
/// where an input names no recipe, which its key refuses by name
/// ([`key::Unkeyed::Unknown`]) -- each made before `recipe`, every way to it
/// one of the graph's ([`planned`]).
fn closure_of(recipe: &Recipe, recipes: &[Recipe]) -> Vec<String> {
    let read: BTreeSet<String> = (key::closure(recipe, recipes)
        .unwrap_or_default()
        .into_iter())
    .map(|(name, _)| name.to_string())
    .collect();
    read.into_iter().collect()
}

/// What a part of the line is built on without the line's grounds: a
/// Debian environment whose own compilers -- its Clang, its Rust -- compile
/// every recipe of the part ([`part`]).
#[derive(Debug, Clone, Copy)]
pub struct Alone<'a> {
    /// The environment the recipes' programs run in, its compilers among
    /// them.
    pub environment: &'a Rootfs,
    /// The environment's own LLVM -- its Clang and its tools, as its
    /// release lays them below one directory -- laid where the line lays the
    /// official release ([`LLVM`]), where a plan and the runner find them.
    pub llvm: &'a Rootfs,
    /// Where the environment holds that LLVM, below its root: the one
    /// directory of its release (`usr/lib/llvm-19`).
    pub llvm_at: &'a str,
    /// The libraries its compilers link a program with of their own
    /// runtime, by their file names, where the toolchain's root ships
    /// others: Debian's Clang's C++ library, `libstdc++.so.6`, for the
    /// line's `libc++.so.1`. A file a recipe built may need them as it
    /// needs the root's ([`run`]); each result records them
    /// ([`Made::environment_runtime`]), and the line takes none of it. Exact
    /// file names, each for its own reason (the coordinator's ruling of
    /// 2026-12-31 on oneinputroot's runtime); it goes when a part builds in
    /// the line's own root (01-buildpath3's cold run), no lasting way.
    pub runtime: &'a [&'a str],
    /// Its two digests: what it holds, and its description.
    pub digests: Environment,
    /// The identity of its compilers, which every recipe's key names in the
    /// place of the line's official Clang, Rust and GCC.
    pub compiler: Digest,
    /// The run's job server ([`crate::jobs::of_the_run`]): each recipe is
    /// built on a token of it, and every program of its build takes its
    /// jobs from it.
    pub pool: &'a crate::jobs::Pool,
}

/// Recipes of the line built without its toolchain: `names` and every
/// recipe they read, each after what it reads, each by its own plan, key and
/// hold as [`run`] builds it, on `alone`'s environment, whose own compilers
/// compile it, its LLVM laid where the official release is. It is how the
/// project's sysroot lays a library the line builds (`atomos-sysroot`,
/// roadmap M24.8) while the line itself cannot yet run: its official Clang
/// and Rust and its toolchain are the grounds' assembly (roadmap M24.4).
/// Each is compiled and linked against the environment's own headers and
/// libraries, not the toolchain's root, and held to what it declares, not
/// to naming nothing of the environment it is made of. The keys differ
/// from the line's by the compilers and by naming no root, so a result of
/// one is never taken for the other's.
///
/// # Errors
///
/// [`Failure::Unknown`] for a name or an input of no recipe of the line;
/// [`Failure::Cyclic`] for recipes built from themselves; and the first
/// recipe not made, as [`run`] says it.
pub fn part(
    definition: Definition<'_>,
    names: &[&str],
    alone: &Alone<'_>,
    cache: &Cache,
    releases: &(dyn Fn(&Recipe) -> Result<Releases, Unmade> + Sync),
    realise: &dyn Realiser,
) -> Result<Built, Failure> {
    let order = ordered(definition.recipes, names)?;
    // The environment's own Rust is the environment's: the tree laid for a
    // cargo build where the line lays Rust's release, by the identity its
    // key names, as its own LLVM is laid where the line lays the official
    // one.
    let grounds = Grounds {
        environment: alone.environment,
        digests: alone.digests,
        clang: alone.compiler,
        rust: Some((alone.compiler, alone.environment)),
        llvm: alone.llvm,
        own_llvm: Some(alone.llvm_at),
        protocol: atomos_recipe_runner::protocol(),
        pool: alone.pool,
        module_certificate: None,
    };
    let own = definition.own();
    let realising = |realisation: &Realisation<'_>| realise.realised(realisation);
    let letting_go = |tree: &Rootfs| realise.let_go(tree);
    let environment_runtime: Vec<String> = (alone.runtime.iter())
        .map(|library| (*library).to_owned())
        .collect();
    let mut runtime = own.libraries.clone();
    runtime.extend(environment_runtime.iter().cloned());
    let job = Job {
        definition,
        grounds: &grounds,
        own: &own,
        cache,
        releases,
        realise: &realising,
        let_go: &letting_go,
        runtime: &runtime,
        environment_runtime: &environment_runtime,
    };
    let compilers = grounds.compilers(alone.compiler);
    // How many recipes of the part still to be built read each recipe's
    // tree -- each recipe of their closures -- once none does, the tree is
    // let go.
    let mut readers: BTreeMap<Item, usize> = BTreeMap::new();
    for read in (order.iter()).flat_map(|recipe| closure_of(recipe, definition.recipes)) {
        *readers.entry(Item::Recipe(read)).or_default() += 1;
    }
    let mut built = Built::new();
    for recipe in order {
        let read = closure_of(recipe, definition.recipes);
        let inputs = made_of(read.clone(), &built);
        // One recipe at a time, each on a token of the run's job server,
        // as a node of the line holds one. No toolchain's root: compiled
        // and linked against the environment's own headers and libraries.
        let made = {
            let _token = alone.pool.take().map_err(Failure::Jobs)?;
            job.recipe(recipe, (&compilers, None), &inputs)?
        };
        built.insert(Item::Recipe(recipe.name.to_string()), made);
        let_go_unread(
            &mut readers,
            &built,
            read.into_iter().map(Item::Recipe),
            &letting_go,
        )?;
    }
    Ok(built)
}

/// What carries a recipe's plan out for a part of the line ([`part`]): the
/// build sandbox, or a test's stand-in.
pub trait Realiser: Sync {
    /// `realisation` carried out.
    ///
    /// # Errors
    ///
    /// As [`crate::sandbox::Sandbox::realise`].
    fn realised(&self, realisation: &Realisation<'_>) -> Result<Realised, crate::sandbox::Error>;

    /// `tree` let go once no plan still to come lays it, as
    /// [`crate::sandbox::Sandbox::let_go`] does; a stand-in that keeps no
    /// tree standing lets nothing go.
    ///
    /// # Errors
    ///
    /// As [`crate::sandbox::Sandbox::let_go`].
    fn let_go(&self, _: &Rootfs) -> Result<(), crate::sandbox::Error> {
        Ok(())
    }
}

impl Realiser for crate::sandbox::Sandbox {
    fn realised(&self, realisation: &Realisation<'_>) -> Result<Realised, crate::sandbox::Error> {
        self.realise(realisation)
    }

    fn let_go(&self, tree: &Rootfs) -> Result<(), crate::sandbox::Error> {
        crate::sandbox::Sandbox::let_go(self, tree)
    }
}

impl<F> Realiser for F
where
    F: Fn(&Realisation<'_>) -> Result<Realised, crate::sandbox::Error> + Sync,
{
    fn realised(&self, realisation: &Realisation<'_>) -> Result<Realised, crate::sandbox::Error> {
        self(realisation)
    }
}

/// `names` and every recipe of `recipes` they read, each after every recipe
/// it reads, in a depth-first walk of their inputs in the order each recipe
/// declares them.
fn ordered<'a>(recipes: &'a [Recipe], names: &[&str]) -> Result<Vec<&'a Recipe>, Failure> {
    let by_name: BTreeMap<&str, &Recipe> = (recipes.iter())
        .map(|recipe| (recipe.name.as_str(), recipe))
        .collect();
    let find = |name: &str| {
        by_name
            .get(name)
            .copied()
            .ok_or_else(|| Failure::Unknown(name.to_owned()))
    };
    let mut order: Vec<&Recipe> = Vec::new();
    for name in names {
        // The walk's path: each recipe and how many of its inputs are
        // taken; a recipe met again on it is built from itself.
        let mut path: Vec<(&Recipe, usize)> = vec![(find(name)?, 0)];
        while let Some((recipe, taken)) = path.pop() {
            if order.iter().any(|done| done.name == recipe.name) {
                continue;
            }
            let Some(input) = recipe.inputs.iter().nth(taken) else {
                order.push(recipe);
                continue;
            };
            path.push((recipe, taken + 1));
            let read = find(input.recipe.as_str())?;
            if path.iter().any(|(walked, _)| walked.name == read.name) {
                return Err(Failure::Cyclic(read.name.to_string()));
            }
            path.push((read, 0));
        }
    }
    Ok(order)
}

atomos_error::error! {
    /// Why the destinations of a part of the line are no one tree.
    #[derive(Debug)]
    pub enum Unjoined {
        /// Two recipes lay one path otherwise.
        #[error("/{path} is laid by {first} and by {second}, otherwise")]
        Twice {
            /// The path.
            path: String,
            /// The recipe that lays it first, in the order of their names.
            first: String,
            /// The recipe that lays it otherwise.
            second: String,
        },
        /// The destinations together are no tree, or one the line's checked
        /// door refuses: a unit in systemd's directories among them.
        #[error("the recipes' destinations together")]
        Tree(#[source] atomos_modulekit::rootfs::Error),
    }
}

/// Every recipe's destination of `built` as one tree, as a part of the
/// line ([`part`]) lays them together: each recipe's files beside those of
/// every recipe it reads, as a recipe's build is laid with them; the
/// toolchain and a proof lay nothing of it. A directory several lay is one
/// directory, and so is a file several lay the same.
///
/// # Errors
///
/// [`Unjoined::Twice`] for any other path two recipes lay, which one would
/// hide; [`Unjoined::Tree`] for entries that are no tree together.
pub fn destinations(built: &Built) -> Result<Rootfs, Unjoined> {
    let trees: Vec<(&str, &Rootfs)> = (built.iter())
        .filter_map(|(item, made)| match item {
            Item::Recipe(name) => Some((name.as_str(), &made.realised.destination)),
            Item::Toolchain | Item::Proof(_) => None,
        })
        .collect();
    let entries = laid_once(&trees).map_err(
        |LaidOtherwise {
             path,
             first,
             second,
         }| Unjoined::Twice {
            path: path.to_owned(),
            first: first.to_owned(),
            second: second.to_owned(),
        },
    )?;
    // Put in path order, each through the tree's checked door: a
    // directory before what is in it, and a hard link after the file it
    // names, which the sandbox reads back as the first of its names.
    let mut tree = Rootfs::new();
    for (path, (_, entry)) in entries {
        tree.put(&format!("/{path}"), entry.clone())
            .map_err(Unjoined::Tree)?;
    }
    Ok(tree)
}

/// A path two trees lay otherwise.
struct LaidOtherwise<'t> {
    /// The path.
    path: &'t str,
    /// The recipe that lays it first.
    first: &'t str,
    /// The recipe that lays it otherwise.
    second: &'t str,
}

/// Trees, each by the name or the place it is laid by.
type Named<'k> = Vec<(&'k str, &'k Rootfs)>;

/// Each recipe of `keyed`'s closure, by its name, and each `run` input, by
/// its place, as the key names them, with what it made: `inputs` is what
/// the key reads, which it refused otherwise.
fn laid_as_keyed<'k>(
    keyed: &'k key::Keyed,
    inputs: &'k [(String, Made)],
) -> (Named<'k>, Named<'k>) {
    let made_of = |recipe: &str| {
        (inputs.iter())
            .find(|(name, _)| name.as_str() == recipe)
            .map(|(name, made)| (name.as_str(), &made.realised.destination))
    };
    let closure = (keyed.closure().iter())
        .filter_map(|member| made_of(member.recipe.as_str()))
        .collect();
    let places = (keyed.places().iter())
        .filter_map(|place| {
            made_of(place.recipe.as_str()).map(|(_, tree)| (place.path.as_str(), tree))
        })
        .collect();
    (closure, places)
}

/// Every path `trees` lay, each recipe's tree in their order, with the
/// recipe that lays it first and its entry: one where several lay it
/// alike ([`crate::sandbox::one`]).
///
/// # Errors
///
/// The first path a tree lays otherwise than one before it.
fn laid_once<'t>(
    trees: &[(&'t str, &'t Rootfs)],
) -> Result<BTreeMap<&'t str, (&'t str, &'t atomos_modulekit::rootfs::Entry)>, LaidOtherwise<'t>> {
    let mut laid: BTreeMap<&str, (&str, &atomos_modulekit::rootfs::Entry)> = BTreeMap::new();
    for (recipe, tree) in trees {
        for (path, entry) in tree.entries() {
            match laid.get(path.as_str()) {
                Some((first, before)) if !crate::sandbox::one(before, entry) => {
                    return Err(LaidOtherwise {
                        path,
                        first,
                        second: recipe,
                    });
                }
                Some(_) => {}
                None => {
                    laid.insert(path, (recipe, entry));
                }
            }
        }
    }
    Ok(laid)
}

/// What a recipe's build is laid with of `closure` -- each recipe's name
/// and destination, in the order of their names -- over the root it is
/// compiled against, held at the door of one root: over `root`, the
/// toolchain's, at [`atomos_recipe::plan::ROOT`] where it is given one,
/// where nothing runs; over `environment` at `/` where not, each of its
/// files a program or the loader could take laid unrun. Refused by name: a
/// path two of it lay otherwise, or one the root beneath holds otherwise;
/// and over the environment, where it lays anything, an environment that
/// holds a package where pkg-config or `CMake` looks
/// ([`atomos_recipe::plan`]) or, in its own directories that its compilers
/// search first ([`MULTIARCH`]), a header or a library to link by a name
/// the closure lays. Over the toolchain's root none of these is asked:
/// pkg-config, `CMake` and the compilers look there, and the root is the
/// line's own.
fn rooted<'t>(
    (environment, root, own_llvm): (&Rootfs, Option<&Rootfs>, Option<&str>),
    layout: &atomos_recipe::Layout,
    closure: &[(&'t str, &'t Rootfs)],
) -> Result<Vec<Laid<'t>>, Unmade> {
    let laid = laid_once(closure).map_err(
        |LaidOtherwise {
             path,
             first,
             second,
         }| Unmade::LaidTwice {
            path: path.to_owned(),
            first: first.to_owned(),
            second: second.to_owned(),
        },
    )?;
    if laid.is_empty() {
        return Ok(Vec::new());
    }
    let (path, access) = if let Some(root) = root {
        let held = root.entries();
        if let Some((path, (recipe, _))) = (laid.iter()).find(|(path, (_, entry))| {
            held.get(**path)
                .is_some_and(|before| !crate::sandbox::one(before, entry))
        }) {
            return Err(Unmade::OverRoot {
                path: (*path).to_owned(),
                recipe: (*recipe).to_owned(),
            });
        }
        (atomos_recipe::plan::ROOT, Access::Over)
    } else {
        over_environment(environment, own_llvm, layout, &laid)?;
        ("/", Access::OverLinked)
    };
    Ok((closure.iter())
        .map(|(_, tree)| Laid { path, tree, access })
        .collect())
}

/// Whether `laid`, a closure's paths, lies over `environment`, a build's
/// root, at the door of one root: a path the environment holds otherwise,
/// a package where pkg-config or `CMake` looks, or a header or a library to
/// link in its own directories by a name the closure lays, refused by name.
fn over_environment(
    environment: &Rootfs,
    own_llvm: Option<&str>,
    layout: &atomos_recipe::Layout,
    laid: &BTreeMap<&str, (&str, &atomos_modulekit::rootfs::Entry)>,
) -> Result<(), Unmade> {
    let held = environment.entries();
    let top = |directory: &str| directory.trim_start_matches('/').to_owned();
    let searched = [
        format!("{}/pkgconfig/", top(layout.libraries)),
        format!("{}/share/pkgconfig/", top(layout.prefix)),
    ];
    // pkg-config finds a package by `<directory>/<name>.pc` alone; pkgconf's
    // own files below (`personality.d/`) are none.
    if let Some((path, _)) = held.iter().find(|(path, entry)| {
        !matches!(entry.content, Content::Directory)
            && searched.iter().any(|directory| {
                path.strip_prefix(directory.as_str())
                    .is_some_and(|name| !name.contains('/') && extension_is(name, "pc"))
            })
    }) {
        return Err(Unmade::Searched(path.clone()));
    }
    packaged(environment, layout, laid, own_llvm)?;
    let include = format!("{}/include/", top(layout.prefix));
    let libraries = format!("{}/", top(layout.libraries));
    for (path, (recipe, entry)) in laid {
        if held
            .get(*path)
            .is_some_and(|before| !crate::sandbox::one(before, entry))
        {
            return Err(Unmade::OverEnvironment {
                path: (*path).to_owned(),
                recipe: (*recipe).to_owned(),
            });
        }
        // What a compiler finds by its name: a header below the include
        // directory, a library to link -- its unversioned `.so`, its `.a` --
        // in the library directory; never a directory, which both may hold.
        let shadowing = if matches!(entry.content, Content::Directory) {
            None
        } else if let Some(header) = path.strip_prefix(&include) {
            Some(format!("{include}{MULTIARCH}/{header}"))
        } else {
            (path.strip_prefix(&libraries))
                .filter(|name| {
                    !name.contains('/') && (extension_is(name, "so") || extension_is(name, "a"))
                })
                .map(|name| format!("{libraries}{MULTIARCH}/{name}"))
        };
        if let Some(environment) = shadowing.filter(|shadow| held.contains_key(shadow)) {
            return Err(Unmade::Shadowed {
                environment,
                path: (*path).to_owned(),
                recipe: (*recipe).to_owned(),
            });
        }
    }
    Ok(())
}

/// What [`Unmade::Packaged`] says of where `path` leads: nothing where it
/// is itself the package, the path a link names otherwise.
fn leading(path: &str, leads_to: &str) -> String {
    if path == leads_to {
        String::new()
    } else {
        format!(", a link to /{leads_to}")
    }
}

/// Whether the file `name` ends in `.<extension>`, exactly as the tool
/// that looks for it by that name matches it: pkg-config's `<name>.pc`, a
/// linker's `lib<name>.so` and `lib<name>.a`.
fn extension_is(name: &str, extension: &str) -> bool {
    std::path::Path::new(name).extension() == Some(std::ffi::OsStr::new(extension))
}

/// Whether each program and library `destination`, `recipe`'s, holds needs
/// only libraries of its own, of the toolchain's root -- `runtime`, by
/// their file names -- or of an input `recipe` declares, each named in
/// `closure` with its destination. A file of another machine, an object
/// file and one of no ELF need nothing of the line's loader.
fn linked_as_declared(
    recipe: &Recipe,
    destination: &Rootfs,
    closure: &[(&str, &Rootfs)],
    runtime: &[String],
) -> Result<(), Unmade> {
    // Each tree's file names, read once.
    let names = |tree: &Rootfs| -> BTreeSet<String> {
        (tree.entries().keys())
            .filter_map(|path| path.rsplit('/').next())
            .map(str::to_owned)
            .collect()
    };
    let own = names(destination);
    let inputs: Vec<(&str, bool, BTreeSet<String>)> = (closure.iter())
        .map(|(name, tree)| (*name, recipe.inputs.of(name).is_some(), names(tree)))
        .collect();
    for (path, entry) in destination.entries() {
        let Content::File(bytes) = &entry.content else {
            continue;
        };
        if !atomos_elf::is_elf(bytes) {
            continue;
        }
        let object = match atomos_elf::read(bytes) {
            Ok(object) => object,
            Err(
                atomos_elf::Error::NotProgram
                | atomos_elf::Error::NotObject
                | atomos_elf::Error::Not64Bit
                | atomos_elf::Error::BigEndian
                | atomos_elf::Error::NotX86_64,
            ) => continue,
            Err(why) => {
                return Err(Unmade::Unread {
                    file: path.clone(),
                    why,
                });
            }
        };
        for library in &object.needed {
            let declared =
                (inputs.iter()).any(|(_, declared, laid)| *declared && laid.contains(library));
            if declared || runtime.contains(library) || own.contains(library) {
                continue;
            }
            let whose = (inputs.iter())
                .find(|(_, _, laid)| laid.contains(library))
                .map_or(Whose::Nobody, |(name, _, _)| {
                    Whose::Input((*name).to_owned())
                });
            return Err(Unmade::Undeclared {
                file: path.clone(),
                library: library.clone(),
                whose,
            });
        }
    }
    Ok(())
}

/// Where each node's thread says it ended: the node the list started,
/// the node and what it made -- an unwound build as [`Unmade::Ended`].
type Ended<'a> = std::sync::Mutex<Vec<(atomos_graph::Running, Node<'a>, Result<Made, Failure>)>>;

/// What a build is handed beside its releases by their SHA-256.
struct Beside<'a> {
    /// Each file, by its name under the releases' place, and its bytes.
    files: Vec<(String, &'a [u8])>,
    /// The SHA-256 of the certificate a kernel's modules are trusted by.
    certificate: Option<Sha256>,
}

/// What a node's build is done with.
#[derive(Clone, Copy)]
struct Job<'a> {
    definition: Definition<'a>,
    grounds: &'a Grounds<'a>,
    /// What the toolchain's own files may name ([`crate::contamination`]).
    own: &'a crate::contamination::Own,
    cache: &'a Cache,
    releases: &'a (dyn Fn(&Recipe) -> Result<Releases, Unmade> + Sync),
    realise: &'a Realise<'a>,
    let_go: &'a LetGo<'a>,
    /// The libraries the toolchain's root ships, by their file names
    /// ([`crate::contamination::Own::libraries`]), and a part's
    /// environment's compilers' own beside them.
    runtime: &'a [String],
    /// A part's environment's compilers' own runtime ([`Alone::runtime`]),
    /// which every result it builds records; none for the line's own run,
    /// which takes no result that records any.
    environment_runtime: &'a [String],
}

impl<'a> Job<'a> {
    /// The toolchain: its passes, each after the one before, the places
    /// each leaves carried into the next.
    fn toolchain(&self) -> Result<Made, Failure> {
        let definition = self.definition;
        let key = definition
            .toolchain
            .key(
                definition.toolchain_recipes,
                definition.line,
                (&self.grounds.digests, &self.grounds.protocol),
            )
            .map_err(Failure::Toolchain)?;
        let plans = definition
            .toolchain
            .plan(definition.toolchain_recipes, definition.line)
            .map_err(Failure::Toolchain)?;
        let passes = definition
            .toolchain
            .passes(definition.toolchain_recipes)
            .map_err(Failure::Toolchain)?;
        let item = Item::Toolchain;
        let build = || -> Result<Rootfs, Unmade> {
            let mut carried: BTreeMap<String, Rootfs> = [
                (atomos_recipe::toolchain::TOOLS, Rootfs::new()),
                (atomos_recipe::toolchain::SYSROOT, Rootfs::new()),
            ]
            .into_iter()
            .map(|(place, tree)| (place.to_owned(), tree))
            .collect();
            // What the passes made together: each pass is laid what the one
            // before it left, and the last leaves the toolchain's root, its
            // debug information and its build's record of its switches.
            let mut destination = Rootfs::new();
            let mut debug = Rootfs::new();
            let mut effective = None;
            // The records of the passes' releases, each release once,
            // however many passes unpack it.
            let mut tagged: Vec<(String, crate::tagged::Record)> = Vec::new();
            for (title, plan) in &plans {
                // The sysroot's links and the proof build no release; every
                // other plan is a pass's, in the passes' order.
                let recipe = passes
                    .iter()
                    .find(|pass| title.starts_with(&format!("{}, ", pass.recipe.name)))
                    .map(|pass| pass.recipe);
                let files = match recipe {
                    Some(recipe) => said_once((self.releases)(recipe)?, &mut tagged),
                    None => Vec::new(),
                };
                let released: Vec<Release<'_>> = (files.iter())
                    .map(|(file, bytes)| Release { file, bytes })
                    .collect();
                let mut laid = vec![
                    Laid {
                        path: LLVM,
                        tree: self.grounds.llvm,
                        access: Access::Run,
                    },
                    Laid {
                        path: atomos_recipe_runner::DEBUG,
                        tree: &debug,
                        access: Access::Carried,
                    },
                    Laid {
                        path: atomos_recipe::plan::DESTINATION,
                        tree: &destination,
                        access: Access::Carried,
                    },
                ];
                laid.extend(carried.iter().map(|(path, tree)| Laid {
                    path,
                    tree,
                    access: Access::Carried,
                }));
                let realised = (self.realise)(&Realisation {
                    recipe: title,
                    root: self.grounds.environment,
                    plan,
                    release: recipe.and(files.first().map(|(file, _)| file.as_str())),
                    releases: &released,
                    certificate: None,
                    crates: &[],
                    laid: &laid,
                    pool: self.grounds.pool,
                })
                .map_err(|error| unbuilt(title, error))?;
                // What the pass left is the next one's: its places, the
                // destination it added to and the debug information it split off.
                carried.extend(realised.carried);
                destination = realised.destination;
                debug = realised.debug;
                effective = realised.effective;
            }
            Ok(joined(
                &Realised {
                    destination,
                    debug,
                    effective,
                    carried: BTreeMap::new(),
                },
                &said(tagged),
                self.environment_runtime,
            ))
        };
        self.kept(&item, &key, build, &Holding::Toolchain(self.own))
    }

    /// A recipe of the line, compiled by `compilers` against `root`, and
    /// keyed by what it reads: `inputs`, the made artefact of each recipe of
    /// its closure. `root` is the toolchain's, which an image's recipe is
    /// compiled and linked against; none for a part of the line built alone
    /// ([`part`]), against its environment's own headers and libraries.
    fn recipe(
        &self,
        recipe: &Recipe,
        (compilers, root): (&Compilers, Option<&Made>),
        inputs: &[(String, Made)],
    ) -> Result<Made, Failure> {
        let item = Item::Recipe(recipe.name.to_string());
        let digests: BTreeMap<String, Digests> = (inputs.iter())
            .map(|(name, made)| (name.clone(), made.digests))
            .collect();
        // A recipe's programs run on the Debian environment, which is its
        // environment's part of the key; its compilers are the run's (on
        // the line, the toolchain's GCC among them). It is compiled and
        // linked against the toolchain's root, its `root`, where it is
        // given one.
        let environment = self.grounds.digests;
        // The certificate a kernel's key names, and its file by the same
        // digest: what the build is handed is what the key says.
        let certificate = (self.grounds.module_certificate).map(|given| {
            let sha256 = Sha256::of(given.pem);
            let keyed = key::ModuleCertificate {
                issued: given.issued,
                sha256: *sha256.bytes(),
            };
            (keyed, sha256, given.pem)
        });
        let given = Given {
            protocol: &self.grounds.protocol,
            environment: &environment,
            root: root.map(|root| &root.digests.output),
            compilers,
            recipes: self.definition.recipes,
            inputs: &digests,
            module_certificate: certificate.as_ref().map(|(keyed, _, _)| keyed),
        };
        let keyed = key::keyed(recipe, self.definition.line, &given).map_err(Failure::Unkeyed)?;
        let (closure, places) = laid_as_keyed(&keyed, inputs);
        // The plan its key names: against the root where it is given one.
        let plan =
            atomos_recipe::plan::planned_against(recipe, self.definition.line, given.against());
        let build = || -> Result<Rootfs, Unmade> {
            // What the line carries first: a kernel's configuration it does
            // not carry refuses the build before a release is fetched.
            let handed = self.handed(recipe, certificate.map(|(_, sha256, pem)| (sha256, pem)))?;
            let Releases { files, tagged } = (self.releases)(recipe)?;
            let (crates, mut released) = crates_of(recipe, &files);
            released.extend((handed.files.iter()).map(|(file, bytes)| Release { file, bytes }));
            // The trees of programs its key holds, each where the key says,
            // and no other: a tree laid and not keyed cannot be written.
            let mut laid: Vec<Laid<'_>> = (keyed.tools().iter())
                .filter_map(|tool| {
                    self.grounds.tool(tool).map(|tree| Laid {
                        path: tool.path,
                        tree,
                        access: Access::Run,
                    })
                })
                .collect();
            // The toolchain's root, which the key names, where the compile
            // and link lines name it: read-only, nothing in it run.
            laid.extend(root.map(|root| Laid {
                path: atomos_recipe::plan::ROOT,
                tree: &root.realised.destination,
                access: Access::Linked,
            }));
            // Each `run` input at its place, where the key says it is read,
            // its programs run.
            laid.extend(places.iter().map(|(path, tree)| Laid {
                path,
                tree,
                access: Access::Run,
            }));
            // Its closure, as its key names it, laid over the root it is
            // compiled against through the door of one root.
            laid.extend(rooted(
                (
                    self.grounds.environment,
                    root.map(|root| &root.realised.destination),
                    self.grounds.own_llvm,
                ),
                &self.definition.line.layout,
                &closure,
            )?);
            let realised = (self.realise)(&Realisation {
                recipe: recipe.name.as_str(),
                root: self.grounds.environment,
                plan: &plan,
                release: files.first().map(|(file, _)| file.as_str()),
                releases: &released,
                certificate: handed.certificate,
                crates: &crates,
                laid: &laid,
                pool: self.grounds.pool,
            })
            .map_err(|error| unbuilt(recipe.name.as_str(), error))?;
            Ok(joined(&realised, &said(tagged), self.environment_runtime))
        };
        // What its files may name, where it is built against the root: the
        // toolchain's own, and the libraries it and what it reads ship --
        // what its build was given to link against. Built against its
        // environment, it is of the environment by its making, and held to
        // what it declares alone.
        let own = root.map(|_| {
            self.own.and_shipped_by(
                std::iter::once(recipe)
                    .chain((self.definition.recipes.iter()).filter(|other| {
                        inputs.iter().any(|(name, _)| name == other.name.as_str())
                    })),
            )
        });
        // What it links is held to what it declares, of every recipe laid
        // for it: its closure and its `run` inputs.
        let linked: Vec<(&str, &Rootfs)> = (inputs.iter())
            .map(|(name, made)| (name.as_str(), &made.realised.destination))
            .collect();
        self.kept(
            &item,
            keyed.key().digest(),
            build,
            &Holding::Recipe {
                recipe,
                own: own.as_ref(),
                closure: &linked,
            },
        )
    }

    /// What `recipe`'s build is handed beside its releases, each by its
    /// SHA-256 ([`atomos_recipe_runner::handed`]): for a kernel, the
    /// fragments of the line's configuration its recipe pins and
    /// `certificate`, the one its key names; nothing for a recipe of
    /// another kind.
    fn handed(
        &self,
        recipe: &Recipe,
        certificate: Option<(Sha256, &'a [u8])>,
    ) -> Result<Beside<'a>, Unmade> {
        let mut handed = Beside {
            files: Vec::new(),
            certificate: None,
        };
        let Build::Kernel(kernel) = &recipe.build else {
            return Ok(handed);
        };
        for pinned in kernel.fragments() {
            let carried = (self.definition.configurations.iter())
                .find(|bytes| Sha256::of(bytes) == pinned.sha256)
                .ok_or_else(|| Unmade::Unconfigured {
                    file: pinned.file.to_string(),
                    sha256: pinned.sha256,
                })?;
            handed
                .files
                .push((atomos_recipe_runner::handed(&pinned.sha256), carried));
        }
        // The certificate the run was given, which the key names: a run
        // given none was refused when the kernel was keyed.
        handed
            .files
            .extend(certificate.map(|(sha256, pem)| (atomos_recipe_runner::handed(&sha256), pem)));
        handed.certificate = certificate.map(|(sha256, _)| sha256);
        Ok(handed)
    }

    /// A proof, run in the system of the toolchain's root and `laid`, each
    /// recipe it lays as made: its programs compiled in the build
    /// environment against the system, then run in the system itself as
    /// the sandbox's root -- kept, empty, under its key once every program
    /// ended 0.
    fn proof(
        &self,
        proof: &Proof,
        toolchain: &Made,
        laid: &[(String, Made)],
    ) -> Result<Made, Failure> {
        let item = Item::Proof(proof.name.to_owned());
        let definition = self.definition;
        let digests: BTreeMap<String, Digest> = (laid.iter())
            .map(|(name, made)| (name.clone(), made.digests.output))
            .collect();
        let key = proof
            .key(
                definition.line,
                definition.toolchain,
                &proof::Given {
                    protocol: &self.grounds.protocol,
                    environment: &self.grounds.digests,
                    compiler: &self.grounds.clang,
                    root: &toolchain.digests.output,
                    laid: &digests,
                },
            )
            .map_err(Failure::Unproved)?;
        let compiled = proof.compiled(definition.line, definition.toolchain);
        let ran = proof.ran();
        let build = || -> Result<Rootfs, Unmade> {
            // The system: the toolchain's root, borrowed, with each
            // recipe's destination laid over it -- as an image lays them
            // under one `/usr`, development files and all -- in their order.
            let root = &toolchain.realised.destination;
            overlaid(root, laid)?;
            let over = |at: &'static str| {
                (laid.iter()).map(move |(_, made)| Laid {
                    path: at,
                    tree: &made.realised.destination,
                    access: Access::Over,
                })
            };
            // One program at a time, on the one token the proof holds: its
            // plan runs no program that takes more of the run's job server.
            let pool = self.grounds.pool;
            let title = format!("{item}, compiled");
            let compiling: Vec<Laid<'_>> = [
                Laid {
                    path: LLVM,
                    tree: self.grounds.llvm,
                    access: Access::Run,
                },
                Laid {
                    path: proof::SYSTEM,
                    tree: root,
                    access: Access::Linked,
                },
            ]
            .into_iter()
            .chain(over(proof::SYSTEM))
            .collect();
            let programs = (self.realise)(&Realisation {
                recipe: &title,
                root: self.grounds.environment,
                plan: &compiled,
                release: None,
                releases: &[],
                certificate: None,
                crates: &[],
                laid: &compiling,
                pool,
            })
            .map_err(|error| unbuilt(&title, error))?
            .destination;
            let title = format!("{item}, run");
            let running: Vec<Laid<'_>> = over("/")
                .chain([Laid {
                    path: proof::PROGRAMS,
                    tree: &programs,
                    access: Access::Run,
                }])
                .collect();
            (self.realise)(&Realisation {
                recipe: &title,
                root,
                plan: &ran,
                release: None,
                releases: &[],
                certificate: None,
                crates: &[],
                laid: &running,
                pool,
            })
            .map_err(|error| unbuilt(&title, error))?;
            // Its programs, read by the run alone, go with it.
            (self.let_go)(&programs).map_err(|error| unbuilt(&title, error))?;
            Ok(Rootfs::new())
        };
        self.kept(&item, &key, build, &Holding::Proof)
    }

    /// The result under `key`: kept, or built by `build` and kept -- held
    /// as `holding` says before it is kept and whenever it is taken, and
    /// taken only where this job takes what its record says of its
    /// environment's runtime ([`Self::takes`]).
    fn kept(
        &self,
        item: &Item,
        key: &[u8; 32],
        build: impl FnOnce() -> Result<Rootfs, Unmade>,
        holding: &Holding<'_>,
    ) -> Result<Made, Failure> {
        let named = item.to_string();
        let failed = |cause| Failure::Unmade {
            item: item.clone(),
            cause: Box::new(cause),
        };
        let held = |kept: &Rootfs| -> Result<(Realised, Recorded, Vec<String>), Unmade> {
            let (realised, recorded) = split(kept).map_err(Unmade::Kept)?;
            self.takes(&named, &recorded.1)?;
            let unmarked = holding.held(&realised.destination, self.runtime)?;
            Ok((realised, recorded, unmarked))
        };
        let (_, found, (realised, (tagged, environment_runtime), unmarked)) =
            crate::facility::recipe(self.cache, (&named, key), build, held).map_err(failed)?;
        Ok(Made {
            under: *key,
            digests: artefact_of(&realised.destination).digests(),
            made: found.made(),
            unmarked,
            realised: std::sync::Arc::new(realised),
            tagged,
            environment_runtime,
        })
    }

    /// Whether this job takes a result of `recipe`'s that records
    /// `runtime`, its environment's let needed: the line's own run takes
    /// none of Debian's environment ([`Unmade::BuiltInDebian`]), a part
    /// every one. Asked of each result as it is kept, built or read back
    /// ([`Self::kept`]), the one way a job comes by a [`Made`]: so every
    /// input a build or a proof reads was asked before it.
    fn takes(&self, recipe: &str, runtime: &[String]) -> Result<(), Unmade> {
        taken(self.environment_runtime, recipe, runtime)
    }
}

/// Whether a build whose own environment's runtime is `own` -- none for
/// the line's root, a part's environment's otherwise -- takes `recipe`'s
/// result that records `runtime`: the line takes nothing of Debian's
/// environment, which goes when a part builds in the line's own root
/// (01-buildpath3's cold run).
///
/// # Errors
///
/// [`Unmade::BuiltInDebian`] where the line would take such a result.
fn taken(own: &[String], recipe: &str, runtime: &[String]) -> Result<(), Unmade> {
    if own.is_empty() && !runtime.is_empty() {
        return Err(Unmade::BuiltInDebian {
            recipe: recipe.to_owned(),
            runtime: runtime.to_vec(),
        });
    }
    Ok(())
}

/// What a node's result is held to before the store keeps it, and whenever
/// it is taken from it ([`Job::kept`]).
enum Holding<'a> {
    /// The toolchain's root: to naming nothing of the environment it was
    /// built in, by what its own files may name.
    Toolchain(&'a crate::contamination::Own),
    /// A recipe's destination: to what it declares; to linking what it
    /// declares alone ([`linked_as_declared`]), by each recipe of its
    /// closure with its destination; and, where it was built against the
    /// toolchain's root, to naming nothing of the environment, by what its
    /// files may name -- none for a part of the line built against its
    /// environment ([`part`]); each program and library without its
    /// control-flow marks counted.
    Recipe {
        /// The recipe.
        recipe: &'a Recipe,
        /// What its files may name, where it was built against the root.
        own: Option<&'a crate::contamination::Own>,
        /// Each recipe of its closure, by its name, with its destination.
        closure: &'a [(&'a str, &'a Rootfs)],
    },
    /// A proof's, which keeps nothing: to nothing.
    Proof,
}

impl Holding<'_> {
    /// `destination` held as this says, `runtime` the libraries the root it
    /// runs on ships: answers each program and library of it that lacks the
    /// control-flow marks.
    fn held(&self, destination: &Rootfs, runtime: &[String]) -> Result<Vec<String>, Unmade> {
        match self {
            Self::Toolchain(own) => {
                uncontaminated(destination, own)?;
                Ok(Vec::new())
            }
            Self::Recipe {
                recipe,
                own,
                closure,
            } => {
                crate::base::hold(&crate::base::Built {
                    recipe,
                    destination,
                })
                .map_err(Unmade::Held)?;
                linked_as_declared(recipe, destination, closure, runtime)?;
                if let Some(own) = own {
                    uncontaminated(destination, own)?;
                }
                Ok(unmarked(destination))
            }
            Self::Proof => Ok(Vec::new()),
        }
    }
}

/// Each program and library of `destination`, by its path, not marked for
/// indirect branch tracking and the shadow stack, as the tree's one reader
/// of hardening reads them ([`atomos_elf::hardening`]): every file it reads
/// as one, in path order. An object file, a static library and a file of
/// no ELF are none.
fn unmarked(destination: &Rootfs) -> Vec<String> {
    (destination.entries().iter())
        .filter_map(|(path, entry)| match &entry.content {
            Content::File(bytes) => atomos_elf::hardening(bytes)
                .ok()
                .filter(|hardening| !(hardening.indirect_branch_tracking && hardening.shadow_stack))
                .map(|_| path.clone()),
            _ => None,
        })
        .collect()
}

/// `root`, a node's destination, held to naming nothing of the environment
/// it was built in ([`crate::contamination`]): the leak check, before the
/// store keeps it.
fn uncontaminated(root: &Rootfs, own: &crate::contamination::Own) -> Result<(), Unmade> {
    for (path, entry) in root.entries() {
        if let Content::File(bytes) = &entry.content
            && let Some(why) = crate::contamination::contaminations(bytes, own)
                .into_iter()
                .next()
        {
            return Err(Unmade::Contaminated {
                path: path.clone(),
                why,
            });
        }
    }
    Ok(())
}

/// Whether each recipe's destination of `laid` lays over `root`, the
/// toolchain's, and over those before it, in their order: refused at the
/// first path two of them hold, but where both are directories
/// ([`crate::sandbox::clash`]) -- named by the recipe before any program
/// runs, as the sandbox refuses it too.
fn overlaid(root: &Rootfs, laid: &[(String, Made)]) -> Result<(), Unmade> {
    for (at, (recipe, made)) in laid.iter().enumerate() {
        let over = &made.realised.destination;
        let under = std::iter::once(root).chain(
            laid[..at]
                .iter()
                .map(|(_, made)| &made.realised.destination),
        );
        if let Some(path) = under
            .into_iter()
            .find_map(|tree| crate::sandbox::clash(over, tree))
        {
            return Err(Unmade::Overlaid {
                path: path.to_owned(),
                recipe: recipe.clone(),
            });
        }
    }
    Ok(())
}

/// A build's failure, `what` the plan's title.
fn unbuilt(what: &str, cause: crate::sandbox::Error) -> Unmade {
    Unmade::Sandbox {
        step: what.to_owned(),
        cause,
    }
}

/// What `recipe`'s build is handed of `files`, the releases and crates it
/// was given by their files' names: each crate its cargo build compiles, by
/// its name, version and SHA-256, with its `.crate` -- the sandbox unpacks
/// it, read-only -- and every other file a release laid under the
/// releases' place.
fn crates_of<'a>(
    recipe: &'a Recipe,
    files: &'a [(String, Vec<u8>)],
) -> (Vec<Crate<'a>>, Vec<Release<'a>>) {
    let pinned: &[atomos_recipe::system::Crate] = match &recipe.build {
        atomos_recipe::system::Build::Cargo(cargo) => cargo.crates(),
        _ => &[],
    };
    let mut crates = Vec::new();
    let mut released = Vec::new();
    for (file, bytes) in files {
        let named = pinned.iter().find(|each| {
            *file == atomos_ecosystem::cargo::file_name(each.name.as_str(), each.version.as_str())
        });
        match named {
            Some(each) => crates.push(Crate {
                name: each.name.as_str(),
                version: each.version.as_str(),
                sha256: each.sha256.to_string(),
                bytes,
            }),
            None => released.push(Release { file, bytes }),
        }
    }
    (crates, released)
}

atomos_error::error! {
    /// Why what the store keeps of a node is no build's result.
    #[derive(Debug)]
    pub enum Packed {
        /// A place none of a build's is.
        #[error("the store keeps /{0}, which is no place of a build")]
        Placeless(String),
        /// A hard link to a file of another place.
        #[error("/{path} is a link to /{first}, in another place")]
        Across {
            /// The link.
            path: String,
            /// What it names.
            first: String,
        },
    }
}

/// Where a node's destination is kept, in the tree the store keeps of it.
const DESTINATION_KEPT: &str = "destination";

/// Where its debug information is kept.
const DEBUG_KEPT: &str = "debug";

/// Where its build's record of its switches is kept: [`SWITCHES_KEPT`]
/// in it, where it has one.
const EFFECTIVE_KEPT: &str = "effective";

/// The record's file in [`EFFECTIVE_KEPT`].
const SWITCHES_KEPT: &str = "switches";

/// Where the records of the releases' files held to their tags' trees
/// are kept ([`Made::tagged`]): [`RECORDS_KEPT`] in it, where the build
/// unpacked a release's file. Never shipped, as the debug information and
/// the switches' record are not.
const TAGGED_KEPT: &str = "tagged";

/// The records' file in [`TAGGED_KEPT`].
const RECORDS_KEPT: &str = "records";

/// Where a result of Debian's environment records the libraries of its
/// compilers' own runtime its files were let need ([`Made::environment_runtime`]):
/// [`RUNTIME_KEPT`] in it, one name a line. None for the line's own.
const ENVIRONMENT_KEPT: &str = "environment";

/// The record's file in [`ENVIRONMENT_KEPT`].
const RUNTIME_KEPT: &str = "runtime";

/// The places a store keeps of a node, each a directory at the top of the
/// tree it keeps: one component each, as `Rootfs::grafted` takes them.
const KEPT: [&str; 5] = [
    DESTINATION_KEPT,
    DEBUG_KEPT,
    EFFECTIVE_KEPT,
    TAGGED_KEPT,
    ENVIRONMENT_KEPT,
];

/// `realised`, `tagged` and `runtime`, its environment's runtime let
/// needed, as the store keeps them: one tree, each place below its name.
fn joined(realised: &Realised, tagged: &str, runtime: &[String]) -> Rootfs {
    let effective = (realised.effective.as_ref())
        .map(|switches| Rootfs::holding(SWITCHES_KEPT, switches.clone(), 0o644));
    let records = (!tagged.is_empty()).then(|| Rootfs::holding(RECORDS_KEPT, tagged, 0o644));
    let environment = (!runtime.is_empty()).then(|| {
        let said: String = (runtime.iter())
            .flat_map(|library| [library.as_str(), "\n"])
            .collect();
        Rootfs::holding(RUNTIME_KEPT, said, 0o644)
    });
    let mut places = vec![
        (DESTINATION_KEPT, &realised.destination),
        (DEBUG_KEPT, &realised.debug),
    ];
    places.extend(effective.as_ref().map(|tree| (EFFECTIVE_KEPT, tree)));
    places.extend(records.as_ref().map(|tree| (TAGGED_KEPT, tree)));
    places.extend(environment.as_ref().map(|tree| (ENVIRONMENT_KEPT, tree)));
    Rootfs::grafted(places)
}

/// What a node's kept tree holds besides its realisation: its releases'
/// records ([`Made::tagged`]) and its environment's runtime let needed
/// ([`Made::environment_runtime`]).
type Recorded = (String, Vec<String>);

/// A tree the store kept, as [`joined`] wrote it, split into its places.
fn split(kept: &Rootfs) -> Result<(Realised, Recorded), Packed> {
    let mut places = kept.places().map_err(|crossing| Packed::Across {
        path: crossing.path,
        first: crossing.target,
    })?;
    if let Some(name) = places.keys().find(|name| !KEPT.contains(&name.as_str())) {
        return Err(Packed::Placeless(name.clone()));
    }
    let mut place = |name: &str| places.remove(name).unwrap_or_default();
    let destination = place(DESTINATION_KEPT);
    let debug = place(DEBUG_KEPT);
    let effective = place(EFFECTIVE_KEPT)
        .read(&format!("/{SWITCHES_KEPT}"))
        .map(<[u8]>::to_vec);
    let tagged = place(TAGGED_KEPT)
        .read(&format!("/{RECORDS_KEPT}"))
        .map_or_else(String::new, |records| {
            String::from_utf8_lossy(records).into_owned()
        });
    let runtime = place(ENVIRONMENT_KEPT)
        .read(&format!("/{RUNTIME_KEPT}"))
        .map_or_else(Vec::new, |said| {
            (String::from_utf8_lossy(said).lines())
                .map(str::to_owned)
                .collect()
        });
    Ok((
        Realised {
            destination,
            debug,
            effective,
            carried: BTreeMap::new(),
        },
        (tagged, runtime),
    ))
}

/// `tree` as an artefact, whose digests a key reads: every file with its
/// mode and bytes -- a hard link as the file it names -- every link with
/// its target, every directory with its mode.
#[must_use]
pub fn artefact_of(tree: &Rootfs) -> Artefact {
    let mut artefact = Artefact::new();
    for (path, entry) in tree.entries() {
        let content = match &entry.content {
            Content::Directory => artefact::Content::Directory { mode: entry.mode },
            Content::File(bytes) => artefact::Content::File {
                mode: entry.mode,
                bytes: bytes.clone(),
            },
            Content::Symlink(target) => artefact::Content::Link {
                target: target.clone(),
            },
            Content::HardLink(first) => match tree.entries().get(first) {
                Some(named) => match &named.content {
                    Content::File(bytes) => artefact::Content::File {
                        mode: named.mode,
                        bytes: bytes.clone(),
                    },
                    _ => continue,
                },
                None => continue,
            },
        };
        artefact.insert(path.clone(), content);
    }
    artefact
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
    use atomos_recipe::plan::ROOT;

    use super::{
        Access, KEPT, Packed, RECORDS_KEPT, RUNTIME_KEPT, SWITCHES_KEPT, Unmade, Whose, joined,
        linked_as_declared, rooted, split, taken,
    };

    /// A tree of `files`, each a file of mode 0644.
    fn tree_of(files: &[(&str, &[u8])]) -> Rootfs {
        let mut tree = Rootfs::new();
        for (path, bytes) in files {
            tree.write(path, bytes, 0o644).expect("a file");
        }
        tree
    }

    /// The line's layout.
    const LAYOUT: atomos_recipe::Layout = atomos_recipe::BASE.layout;

    /// Verifies: REQ-BUILD-704.
    /// Requirement (brief 00-oneinputroot): a build's closure is laid over
    /// its root through one door -- a path two recipes lay otherwise
    /// refused naming both, the same file twice and a directory they share
    /// one; over the environment at `/`, nothing of it run, a path the
    /// environment holds otherwise refused naming the recipe, and one it
    /// holds alike one; over the toolchain's root at its place where the
    /// build is given one (the coordinator's ruling of 2027-01-01 on
    /// oneinputroot's lay on cut 8, (1)), a path the root holds otherwise
    /// refused, and the environment beneath not asked. Technique:
    /// equivalence partitioning over the pairs of entries at one path, and
    /// over the two roots. Oracle: the brief's door, the ruling, and the
    /// refusals' parts.
    #[test]
    fn a_closure_is_laid_over_its_root_through_one_door() {
        let environment = tree_of(&[("/usr/bin/cc", b"cc"), ("/usr/share/misc/a", b"a")]);
        let ogg = tree_of(&[
            ("/usr/include/ogg/ogg.h", b"ogg"),
            ("/usr/lib/pkgconfig/ogg.pc", b"ogg"),
        ]);
        let vorbis = tree_of(&[
            ("/usr/include/vorbis/codec.h", b"vorbis"),
            ("/usr/include/ogg/ogg.h", b"ogg"),
            ("/usr/share/misc/a", b"a"),
        ]);
        let closure = [("libogg", &ogg), ("libvorbis", &vorbis)];
        let laid_as = |root: Option<&Rootfs>| -> Vec<(&str, Access, usize)> {
            let laid = rooted((&environment, root, None), &LAYOUT, &closure)
                .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
            (laid.iter())
                .map(|each| (each.path, each.access, each.tree.entries().len()))
                .collect()
        };
        assert_eq!(
            laid_as(None),
            [
                ("/", Access::OverLinked, ogg.entries().len()),
                ("/", Access::OverLinked, vorbis.entries().len()),
            ]
        );
        let root = tree_of(&[
            ("/usr/include/stdio.h", b"libc"),
            ("/usr/share/misc/a", b"a"),
        ]);
        assert_eq!(
            laid_as(Some(&root)),
            [
                (ROOT, Access::Over, ogg.entries().len()),
                (ROOT, Access::Over, vorbis.entries().len()),
            ]
        );
        let other = tree_of(&[("/usr/include/ogg/ogg.h", b"another")]);
        for root in [None, Some(&root)] {
            let twice = rooted(
                (&environment, root, None),
                &LAYOUT,
                &[("libogg", &ogg), ("libvorbis", &other)],
            )
            .expect_err("another file at one path");
            assert_eq!(
                twice.to_string(),
                "/usr/include/ogg/ogg.h is laid by libogg and by libvorbis, otherwise: one root \
                 holds one of them"
            );
        }
        let over = tree_of(&[("/usr/bin/cc", b"another cc")]);
        let refused = rooted((&environment, None, None), &LAYOUT, &[("tcc", &over)])
            .expect_err("over the environment's");
        assert!(
            matches!(&refused, Unmade::OverEnvironment { path, recipe }
                if path == "usr/bin/cc" && recipe == "tcc"),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "/usr/bin/cc is laid by tcc, and the build environment holds it otherwise"
        );
        rooted(
            (&environment, Some(&root), None),
            &LAYOUT,
            &[("tcc", &over)],
        )
        .expect("over the toolchain's root, the environment beneath not asked");
        let libc = tree_of(&[("/usr/include/stdio.h", b"another libc")]);
        let refused = rooted(
            (&environment, Some(&root), None),
            &LAYOUT,
            &[("tcc", &libc)],
        )
        .expect_err("over the root's");
        assert!(
            matches!(&refused, Unmade::OverRoot { path, recipe }
                if path == "usr/include/stdio.h" && recipe == "tcc"),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "/usr/include/stdio.h is laid by tcc, and the toolchain's root holds it otherwise"
        );
        for root in [None, Some(&root)] {
            assert!(
                rooted((&environment, root, None), &LAYOUT, &[])
                    .expect("nothing laid")
                    .is_empty(),
                "nothing laid, nothing held"
            );
        }
    }

    /// Verifies: REQ-BUILD-704.
    /// Requirement (brief 00-oneinputroot): pkg-config looks for a recipe's
    /// inputs in the line's own directories, and finds nothing of the
    /// environment's there; nor does a compiler take, by the name of a
    /// header or a library to link one of the closure lays, a file of the
    /// environment's own directories, which it searches first. Technique:
    /// equivalence partitioning -- a package in each of pkg-config's two
    /// directories and a file of pkgconf's own below one; a header, an
    /// unversioned and a static library, and a versioned library the loader
    /// alone reads, each under the environment's multiarch directories.
    /// Oracle: the refusals' parts.
    #[test]
    fn an_environment_that_would_be_found_for_an_input_is_refused() {
        let ogg = tree_of(&[
            ("/usr/include/ogg/ogg.h", b"ogg"),
            ("/usr/lib/libogg.so", b"ogg"),
            ("/usr/lib/libogg.a", b"ogg"),
            ("/usr/lib/libogg.so.0", b"ogg"),
        ]);
        for found in ["/usr/lib/pkgconfig/zlib.pc", "/usr/share/pkgconfig/bash.pc"] {
            let environment = tree_of(&[(found, b"pc")]);
            let refused = rooted((&environment, None, None), &LAYOUT, &[("libogg", &ogg)])
                .expect_err("a file where pkg-config looks");
            assert_eq!(
                refused.to_string(),
                format!(
                    "the build environment holds {found}, where pkg-config looks for the \
                     recipe's inputs alone"
                )
            );
        }
        for (shadow, laid) in [
            (
                "/usr/include/x86_64-linux-gnu/ogg/ogg.h",
                "usr/include/ogg/ogg.h",
            ),
            ("/usr/lib/x86_64-linux-gnu/libogg.so", "usr/lib/libogg.so"),
            ("/usr/lib/x86_64-linux-gnu/libogg.a", "usr/lib/libogg.a"),
        ] {
            let environment = tree_of(&[(shadow, b"theirs")]);
            let refused = rooted((&environment, None, None), &LAYOUT, &[("libogg", &ogg)])
                .expect_err("shadowed");
            assert!(
                matches!(&refused, Unmade::Shadowed { environment, path, recipe }
                    if *environment == shadow[1..] && path == laid && recipe == "libogg"),
                "{refused:?}"
            );
            assert_eq!(
                refused.to_string(),
                format!(
                    "the build environment holds {shadow}, which its compilers take before \
                     /{laid} that libogg lays"
                )
            );
        }
        let loaded = tree_of(&[("/usr/lib/x86_64-linux-gnu/libogg.so.0", b"theirs")]);
        rooted((&loaded, None, None), &LAYOUT, &[("libogg", &ogg)])
            .expect("a library the loader reads by its name, the linker in the line's first");
        let personality = tree_of(&[(
            "/usr/share/pkgconfig/personality.d/x86_64-linux-gnu.personality",
            b"Triplet: x86_64-linux-gnu",
        )]);
        rooted((&personality, None, None), &LAYOUT, &[("libogg", &ogg)])
            .expect("a file of pkgconf's own, which it finds no package by");
    }

    /// Verifies: REQ-BUILD-704.
    /// Requirement (the coordinator's ruling of 2026-12-31 on oneinputroot's
    /// runtime, bound 2): a result built in Debian's environment, its
    /// compilers' runtime let needed, is taken by a part and never by the
    /// line's own build or root. Technique: the four pairs of a build's own
    /// runtime and a result's record, the line's taking one as the breaker.
    /// Oracle: the ruling, and the refusal's parts.
    #[test]
    fn the_line_takes_no_result_of_debian_s_environment() {
        let debian = vec!["libstdc++.so.6".to_owned()];
        taken(&[], "zstd", &[]).expect("the line's own, by the line");
        taken(&debian, "zstd", &[]).expect("the line's own, by a part");
        taken(&debian, "openh264", &debian).expect("Debian's, by a part");
        let refused = taken(&[], "openh264", &debian).expect_err("Debian's, by the line");
        assert!(
            matches!(&refused, Unmade::BuiltInDebian { recipe, runtime }
                if recipe == "openh264" && *runtime == debian),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "openh264 was built in Debian's environment, its files let need libstdc++.so.6, and \
             the line takes nothing built there"
        );
    }

    /// Verifies: REQ-BUILD-704.
    /// Requirement (brief 00-oneinputroot): what a recipe links is its own
    /// declared input -- each library a program or a library it built needs
    /// is its own, the toolchain's root's or a declared input's -- and a
    /// file the line's loader never loads needs nothing of it. Technique:
    /// equivalence partitioning over whose a needed library is, and over
    /// the kinds of file. Oracle: the refusals' parts.
    #[test]
    fn what_a_recipe_links_is_its_declared_input() {
        let recipe: atomos_recipe::Recipe = (atomos_base_line::recipes().expect("the line"))
            .into_iter()
            .find(|recipe| recipe.name.as_str() == "libvorbis")
            .expect("libvorbis, which links libogg");
        let needing = |library: &str| {
            let mut elf = atomos_testkit::elf::Builder::new();
            elf.named(1, library);
            elf.bytes()
        };
        let ogg = tree_of(&[("/usr/lib/libogg.so.0", b"ogg")]);
        let opus = tree_of(&[("/usr/lib/libopus.so.0", b"opus")]);
        let closure = [("libogg", &ogg), ("opus", &opus)];
        let runtime = ["libc.so.6".to_owned()];
        let built = |library: &str| {
            tree_of(&[
                ("/usr/lib/libvorbis.so.0", &needing(library)),
                ("/usr/lib/libvorbisenc.so.2", &needing("libvorbis.so.0")),
                ("/usr/lib/libvorbis.a", b"!<arch>\n"),
                (
                    "/usr/lib/vorbis.o",
                    &atomos_testkit::elf::Builder::relocatable().bytes(),
                ),
            ])
        };
        for library in ["libogg.so.0", "libc.so.6", "libvorbisenc.so.2"] {
            linked_as_declared(&recipe, &built(library), &closure, &runtime)
                .unwrap_or_else(|refused| panic!("{library}: {}", atomos_error::said(&refused)));
        }
        let refused = linked_as_declared(&recipe, &built("libopus.so.0"), &closure, &runtime)
            .expect_err("an input's input");
        assert!(
            matches!(&refused, Unmade::Undeclared { file, library, whose: Whose::Input(input) }
                if file == "usr/lib/libvorbis.so.0" && library == "libopus.so.0" && input == "opus"),
            "{refused:?}"
        );
        let refused = linked_as_declared(&recipe, &built("libm.so.6"), &closure, &runtime)
            .expect_err("nobody's");
        assert!(
            matches!(
                &refused,
                Unmade::Undeclared {
                    whose: Whose::Nobody,
                    ..
                }
            ),
            "{refused:?}"
        );
        let mut cut = needing("libogg.so.0");
        cut.truncate(70);
        let unread = tree_of(&[("/usr/lib/libvorbis.so.0", &cut)]);
        let refused =
            linked_as_declared(&recipe, &unread, &closure, &runtime).expect_err("unreadable");
        assert!(
            matches!(&refused, Unmade::Unread { file, .. } if file == "usr/lib/libvorbis.so.0"),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "/usr/lib/libvorbis.so.0 cannot be read for the libraries it needs"
        );
    }

    /// A hard link to the file `first`, a key of the tree it is put in.
    fn hard_link_to(first: &str) -> Entry {
        Entry {
            content: Content::HardLink(first.to_owned()),
            ..Entry::file(Vec::new(), 0o644)
        }
    }

    // Requirement (roadmap M24.4): what the store keeps of a node is taken
    // only as a build's result -- every path in one of the places a build
    // is kept in, and a hard link to a file of its own place -- so that a
    // kept tree no build wrote is refused rather than laid. Technique:
    // equivalence partitioning -- a path in no place, a link across two
    // places, a link within one. Oracle: the refusal's kind and path, and
    // the place the link within one comes back in.
    #[test]
    fn a_kept_tree_is_taken_only_as_a_builds_places() {
        let mut elsewhere = Rootfs::new();
        elsewhere
            .write("/elsewhere/file", b"x", 0o644)
            .expect("a file");
        assert!(
            matches!(split(&elsewhere), Err(Packed::Placeless(name)) if name == "elsewhere"),
            "a path in no place"
        );

        let mut across = Rootfs::new();
        across
            .write("/destination/usr/lib/a", b"a", 0o644)
            .expect("a file");
        across
            .put("/debug/b", hard_link_to("destination/usr/lib/a"))
            .expect("a hard link");
        let refused = split(&across);
        assert!(
            matches!(&refused, Err(Packed::Across { path, first })
                if path == "debug/b" && first == "destination/usr/lib/a"),
            "{:?}",
            refused.as_ref().err()
        );

        let mut within = Rootfs::new();
        within
            .write("/debug/usr/lib/debug/a.debug", b"a", 0o644)
            .expect("a file");
        within
            .put(
                "/debug/usr/lib/debug/b.debug",
                hard_link_to("debug/usr/lib/debug/a.debug"),
            )
            .expect("a hard link");
        let (realised, (tagged, runtime)) = split(&within).expect("a build's places");
        assert_eq!(tagged, "", "no release's file held");
        assert_eq!(runtime, Vec::<String>::new(), "the line's own");
        assert_eq!(
            realised
                .debug
                .entries()
                .get("usr/lib/debug/b.debug")
                .map(|entry| &entry.content),
            Some(&Content::HardLink("usr/lib/debug/a.debug".to_owned())),
            "the link names its file in its own place"
        );
        assert!(realised.destination.entries().is_empty());
        assert_eq!(realised.effective, None);
    }

    // Requirement (roadmap M24.4): the names a node's places are kept under
    // are one component each, as `Rootfs::grafted` takes them unchecked, and
    // what `joined` keeps `split` takes back whole, the records of its
    // releases' files held to their tags' trees among them (M24.86), and
    // the runtime of Debian's environment it was let need (the
    // coordinator's ruling of 2026-12-31 on oneinputroot's runtime).
    // Technique: the names
    // themselves, and a round trip held to the checked way into a tree.
    // Oracle: `Rootfs::seeded`, and the realised trees given.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_nodes_places_are_kept_under_names_of_one_component() {
        for name in KEPT
            .into_iter()
            .chain([SWITCHES_KEPT, RECORDS_KEPT, RUNTIME_KEPT])
        {
            assert!(
                !name.is_empty() && !name.contains('/') && name != "." && name != "..",
                "{name}"
            );
        }
        let mut destination = Rootfs::new();
        destination
            .write("/usr/lib/a", b"a", 0o644)
            .expect("a file");
        let realised = super::Realised {
            destination,
            debug: Rootfs::new(),
            effective: Some(b"--disable-static\n".to_vec()),
            carried: std::collections::BTreeMap::new(),
        };
        let records = super::said(vec![
            (
                "one.tar.xz".to_owned(),
                crate::tagged::Record::Absent("no git".to_owned()),
            ),
            (
                "two.tar.gz".to_owned(),
                crate::tagged::Record::Absent("none".to_owned()),
            ),
        ]);
        assert_eq!(
            records,
            "one.tar.xz\n  no tag's tree: no git\ntwo.tar.gz\n  no tag's tree: none\n"
        );
        let runtime = vec!["libstdc++.so.6".to_owned()];
        let kept = joined(&realised, &records, &runtime);
        Rootfs::seeded(kept.entries().clone()).expect("a tree");
        let (back, (tagged, recorded)) = split(&kept).expect("a build's places");
        assert_eq!(back.destination.entries(), realised.destination.entries());
        assert_eq!(back.effective, realised.effective);
        assert_eq!(tagged, records);
        assert_eq!(recorded, runtime);
        let (_, (_, none)) = split(&joined(&realised, &records, &[])).expect("the line's own");
        assert_eq!(none, Vec::<String>::new());
    }
}
