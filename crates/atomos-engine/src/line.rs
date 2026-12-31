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
//! **Held before it is kept.** A recipe's destination is held to what it
//! declares ([`crate::base::hold`]) before the store keeps it, so that the
//! store holds nothing under a key its recipe refuses.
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

use std::collections::BTreeMap;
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

use crate::sandbox::{Access, Crate, Laid, Realisation, Realised, Release};
use crate::store::Cache;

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
    /// The official Rust release's identity.
    pub rust: Digest,
    /// The official LLVM, as fetched and unpacked: laid at [`LLVM`].
    pub llvm: &'a Rootfs,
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

impl Grounds<'_> {
    /// The compilers every recipe of the line is keyed by: the official
    /// Clang and Rust, and `gcc`, the GCC the toolchain built.
    fn compilers(&self, gcc: Digest) -> Compilers {
        Compilers {
            clang: self.clang,
            gcc,
            rust: self.rust,
        }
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

/// Why a run of the line stopped.
#[derive(Debug, thiserror::Error)]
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

/// Why a node was not made.
#[derive(Debug, thiserror::Error)]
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
    /// A file the toolchain's root holds names its build environment.
    #[error("/{path} of the toolchain's root")]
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

/// What one node made, as what comes after it reads it.
#[derive(Debug, Clone)]
pub struct Made {
    /// The key it is kept under.
    pub under: [u8; 32],
    /// Its destination's digests.
    pub digests: Digests,
    /// Whether it was kept or built by this run.
    pub made: atomos_modulekit::facility::Made,
    /// What it made: its destination, debug information and effective
    /// switches -- shared by every node that reads it.
    pub realised: std::sync::Arc<Realised>,
    /// The record of each release's file its build unpacked held to its
    /// tag's tree ([`crate::tagged::Record`]), as the build that made it
    /// kept it: each file's name on a line, its record's lines below it,
    /// indented by two spaces. Empty where it unpacked no release's file --
    /// none, or each its tag's own archive, which is its tree.
    pub tagged: String,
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
pub fn run(
    planned: &Planned<'_>,
    grounds: &Grounds<'_>,
    cache: &Cache,
    releases: &(dyn Fn(&Recipe) -> Result<Releases, Unmade> + Sync),
    realise: &(dyn Fn(&Realisation<'_>) -> Result<Realised, crate::sandbox::Error> + Sync),
) -> Result<Built, Failure> {
    let job = Job {
        definition: planned.definition,
        grounds,
        cache,
        releases,
        realise,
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
                list.finish(started);
                match (made, node) {
                    (Ok(made), _) => {
                        built.insert(node.item(), made);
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
                let Some((read, work)) = Work::of(node) else {
                    // The toolchain, made before the list ran.
                    list.finish(started);
                    continue;
                };
                let made: Vec<(String, Made)> = read
                    .into_iter()
                    .filter_map(|named| {
                        built
                            .get(&Item::Recipe(named.clone()))
                            .map(|made| (named, made.clone()))
                    })
                    .collect();
                let (ended, toolchain, compilers, woken) = (&ended, &toolchain, &compilers, &woken);
                out += 1;
                scope.spawn(atomos_journal::event::inherited(move || {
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
    /// What `node` reads, by name -- a recipe's inputs, a proof's recipes
    /// laid, each made before the list starts it -- and what makes it; none
    /// for the toolchain, made before the list runs.
    fn of(node: Node<'a>) -> Option<(Vec<String>, Self)> {
        match node {
            Node::Toolchain => None,
            Node::Recipe(recipe) => Some((
                (recipe.inputs.iter())
                    .map(|input| input.recipe.to_string())
                    .collect(),
                Self::Recipe(recipe),
            )),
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
            Self::Recipe(recipe) => job.recipe(recipe, compilers, made),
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
/// The keys differ from the line's by the compilers, so a result of one is
/// never taken for the other's.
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
    let grounds = Grounds {
        environment: alone.environment,
        digests: alone.digests,
        clang: alone.compiler,
        rust: alone.compiler,
        llvm: alone.llvm,
        protocol: atomos_recipe_runner::protocol(),
        pool: alone.pool,
        module_certificate: None,
    };
    let realising = |realisation: &Realisation<'_>| realise.realised(realisation);
    let job = Job {
        definition,
        grounds: &grounds,
        cache,
        releases,
        realise: &realising,
    };
    let compilers = Compilers {
        clang: alone.compiler,
        gcc: alone.compiler,
        rust: alone.compiler,
    };
    let mut built = Built::new();
    for recipe in order {
        let inputs: Vec<(String, Made)> = (recipe.inputs.iter())
            .filter_map(|input| {
                let read = input.recipe.to_string();
                built
                    .get(&Item::Recipe(read.clone()))
                    .map(|made| (read, made.clone()))
            })
            .collect();
        // One recipe at a time, each on a token of the run's job server,
        // as a node of the line holds one.
        let made = {
            let _token = alone.pool.take().map_err(Failure::Jobs)?;
            job.recipe(recipe, &compilers, &inputs)?
        };
        built.insert(Item::Recipe(recipe.name.to_string()), made);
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
}

impl Realiser for crate::sandbox::Sandbox {
    fn realised(&self, realisation: &Realisation<'_>) -> Result<Realised, crate::sandbox::Error> {
        self.realise(realisation)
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

/// Why the destinations of a part of the line are no one tree.
#[derive(Debug, thiserror::Error)]
pub enum Unjoined {
    /// Two recipes lay one path, not a directory of both.
    #[error("two recipes lay /{0}")]
    Twice(String),
    /// The destinations together are no tree, or one the line's checked
    /// door refuses: a unit in systemd's directories among them.
    #[error("the recipes' destinations together")]
    Tree(#[source] atomos_modulekit::rootfs::Error),
}

/// Every destination of `built` as one tree, as a part of the line
/// ([`part`]) lays them together: each recipe's files beside those of every
/// recipe it reads. A directory several lay is one directory.
///
/// # Errors
///
/// [`Unjoined::Twice`] for any other path two recipes lay, which one would
/// hide; [`Unjoined::Tree`] for entries that are no tree together.
pub fn destinations(built: &Built) -> Result<Rootfs, Unjoined> {
    let mut entries: BTreeMap<String, atomos_modulekit::rootfs::Entry> = BTreeMap::new();
    for made in built.values() {
        for (path, entry) in made.realised.destination.entries() {
            if let Some(before) = entries.insert(path.clone(), entry.clone())
                && !(matches!(before.content, Content::Directory)
                    && matches!(entry.content, Content::Directory))
            {
                return Err(Unjoined::Twice(path.clone()));
            }
        }
    }
    // Put in path order, each through the tree's checked door: a
    // directory before what is in it, and a hard link after the file it
    // names, which the sandbox reads back as the first of its names.
    let mut tree = Rootfs::new();
    for (path, entry) in entries {
        tree.put(&format!("/{path}"), entry)
            .map_err(Unjoined::Tree)?;
    }
    Ok(tree)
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
    cache: &'a Cache,
    releases: &'a (dyn Fn(&Recipe) -> Result<Releases, Unmade> + Sync),
    realise: &'a (dyn Fn(&Realisation<'_>) -> Result<Realised, crate::sandbox::Error> + Sync),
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
        let own = crate::contamination::Own::of(definition.toolchain, definition.toolchain_recipes);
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
            uncontaminated(&destination, &own)?;
            Ok(joined(
                &Realised {
                    destination,
                    debug,
                    effective,
                    carried: BTreeMap::new(),
                },
                &said(tagged),
            ))
        };
        self.kept(&item, &key, build, None)
    }

    /// A recipe of the line, compiled by `compilers` and keyed by what it
    /// reads: `inputs`, each input's made artefact, in its recipe's order.
    fn recipe(
        &self,
        recipe: &Recipe,
        compilers: &Compilers,
        inputs: &[(String, Made)],
    ) -> Result<Made, Failure> {
        let item = Item::Recipe(recipe.name.to_string());
        let digests: BTreeMap<String, Digests> = (inputs.iter())
            .map(|(name, made)| (name.clone(), made.digests))
            .collect();
        // A recipe's programs run on the Debian environment, which is its
        // environment's part of the key; its compilers are the run's (on
        // the line, the toolchain's GCC among them). Once a recipe builds
        // against the toolchain's root, that root joins its environment.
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
        let keyed = key::keyed(
            recipe,
            self.definition.line,
            &Given {
                protocol: &self.grounds.protocol,
                environment: &environment,
                compilers,
                inputs: &digests,
                module_certificate: certificate.as_ref().map(|(keyed, _, _)| keyed),
            },
        )
        .map_err(Failure::Unkeyed)?;
        let plan = atomos_recipe::plan::plan(recipe, self.definition.line);
        let build = || -> Result<Rootfs, Unmade> {
            // What the line carries first: a kernel's configuration it does
            // not carry refuses the build before a release is fetched.
            let handed = self.handed(recipe, certificate.map(|(_, sha256, pem)| (sha256, pem)))?;
            let Releases { files, tagged } = (self.releases)(recipe)?;
            let (crates, mut released) = crates_of(recipe, &files);
            released.extend((handed.files.iter()).map(|(file, bytes)| Release { file, bytes }));
            let mut laid = vec![Laid {
                path: LLVM,
                tree: self.grounds.llvm,
                access: Access::Run,
            }];
            // The key's places are its recipe's inputs, in their order, as
            // `inputs` is: each laid where the key says it is read.
            for (place, (_, made)) in keyed.places().iter().zip(inputs) {
                laid.push(Laid {
                    path: &place.path,
                    tree: &made.realised.destination,
                    access: if place.executable {
                        Access::Run
                    } else {
                        Access::Linked
                    },
                });
            }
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
            Ok(joined(&realised, &said(tagged)))
        };
        self.kept(&item, keyed.key().digest(), build, Some(recipe))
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
            Ok(Rootfs::new())
        };
        self.kept(&item, &key, build, None)
    }

    /// The result under `key`: kept, or built by `build` and kept -- held,
    /// for a recipe, to what it declares.
    fn kept(
        &self,
        item: &Item,
        key: &[u8; 32],
        build: impl FnOnce() -> Result<Rootfs, Unmade>,
        recipe: Option<&Recipe>,
    ) -> Result<Made, Failure> {
        let named = item.to_string();
        let failed = |cause| Failure::Unmade {
            item: item.clone(),
            cause: Box::new(cause),
        };
        let held = |kept: &Rootfs| -> Result<(Realised, String), Unmade> {
            let (realised, tagged) = split(kept).map_err(Unmade::Kept)?;
            if let Some(recipe) = recipe {
                crate::base::hold(&crate::base::Built {
                    recipe,
                    destination: &realised.destination,
                })
                .map_err(Unmade::Held)?;
            }
            Ok((realised, tagged))
        };
        let (_, found, (realised, tagged)) =
            crate::facility::recipe(self.cache, (&named, key), build, held).map_err(failed)?;
        Ok(Made {
            under: *key,
            digests: artefact_of(&realised.destination).digests(),
            made: found.made(),
            realised: std::sync::Arc::new(realised),
            tagged,
        })
    }
}

/// `root`, the toolchain's, held to naming nothing of the environment it
/// was built in ([`crate::contamination`]): the leak check, before the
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

/// Why what the store keeps of a node is no build's result.
#[derive(Debug, thiserror::Error)]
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

/// The places a store keeps of a node, each a directory at the top of the
/// tree it keeps: one component each, as `Rootfs::grafted` takes them.
const KEPT: [&str; 4] = [DESTINATION_KEPT, DEBUG_KEPT, EFFECTIVE_KEPT, TAGGED_KEPT];

/// `realised` and `tagged` as the store keeps them: one tree, each place
/// below its name.
fn joined(realised: &Realised, tagged: &str) -> Rootfs {
    let effective = (realised.effective.as_ref())
        .map(|switches| Rootfs::holding(SWITCHES_KEPT, switches.clone(), 0o644));
    let records = (!tagged.is_empty()).then(|| Rootfs::holding(RECORDS_KEPT, tagged, 0o644));
    let mut places = vec![
        (DESTINATION_KEPT, &realised.destination),
        (DEBUG_KEPT, &realised.debug),
    ];
    places.extend(effective.as_ref().map(|tree| (EFFECTIVE_KEPT, tree)));
    places.extend(records.as_ref().map(|tree| (TAGGED_KEPT, tree)));
    Rootfs::grafted(places)
}

/// A tree the store kept, as [`joined`] wrote it, split into its places.
fn split(kept: &Rootfs) -> Result<(Realised, String), Packed> {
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
    Ok((
        Realised {
            destination,
            debug,
            effective,
            carried: BTreeMap::new(),
        },
        tagged,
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

    use super::{KEPT, Packed, RECORDS_KEPT, SWITCHES_KEPT, joined, split};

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
        let (realised, tagged) = split(&within).expect("a build's places");
        assert_eq!(tagged, "", "no release's file held");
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
    // releases' files held to their tags' trees among them (M24.86).
    // Technique: the names
    // themselves, and a round trip held to the checked way into a tree.
    // Oracle: `Rootfs::seeded`, and the realised trees given.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_nodes_places_are_kept_under_names_of_one_component() {
        for name in KEPT.into_iter().chain([SWITCHES_KEPT, RECORDS_KEPT]) {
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
        let kept = joined(&realised, &records);
        Rootfs::seeded(kept.entries().clone()).expect("a tree");
        let (back, tagged) = split(&kept).expect("a build's places");
        assert_eq!(back.destination.entries(), realised.destination.entries());
        assert_eq!(back.effective, realised.effective);
        assert_eq!(tagged, records);
    }
}
