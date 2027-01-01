// SPDX-License-Identifier: Apache-2.0

//! The base line run as one graph (roadmap M24.4, decision 0300): the
//! line's own recipes and toolchain, every build answered by a stand-in
//! for the sandbox that makes what each recipe declares, so that what is
//! tested is the graph run -- its plan, its keys, the store asked, the two
//! modes -- and not a compiler.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};

use atomos_engine::jobs::Pool;
use atomos_engine::line::{self, CertificateFile, Definition, Failure, Grounds, Item, Unmade};
use atomos_engine::sandbox::{self, Access, Realisation, Realised};
use atomos_engine::store::{Cache, RECIPES_SERVED_ONLY};
use atomos_modulekit::facility::Made;
use atomos_modulekit::rootfs::{Content, Entry, Mark, Rootfs};
use atomos_recipe::input::Use;
use atomos_recipe::key::{Environment, Issued};
use atomos_recipe::outputs::Kind;
use atomos_recipe::proof::Proof;
use atomos_recipe::system::Build;
use atomos_recipe::toolchain::Toolchain;
use atomos_recipe::value::Sha256;
use atomos_recipe::{Line, Recipe};
use atomos_testkit::timeout::Timeout;

/// The line as it is written: its definition, its toolchain, both sets
/// of recipes, the fragments of the kernel configurations it carries and
/// its proofs.
struct Written {
    line: Line,
    toolchain: Toolchain,
    toolchain_recipes: Vec<Recipe>,
    recipes: Vec<Recipe>,
    configurations: Vec<Vec<u8>>,
    proofs: Vec<Proof>,
}

fn written() -> Written {
    let recipes = atomos_base_line::recipes().expect("the line's recipes");
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-base-line/data");
    let configurations = (recipes.iter())
        .flat_map(|recipe| {
            atomos_base_line::fragments(&data, recipe).expect("the line's fragments")
        })
        .collect();
    Written {
        line: atomos_recipe::BASE,
        toolchain: atomos_base_line::toolchain().expect("the line's toolchain"),
        toolchain_recipes: atomos_base_line::toolchain_recipes().expect("its recipes"),
        recipes,
        configurations,
        proofs: atomos_base_line::PROOFS.to_vec(),
    }
}

impl Written {
    fn definition(&self) -> Definition<'_> {
        Definition {
            line: &self.line,
            toolchain: &self.toolchain,
            toolchain_recipes: &self.toolchain_recipes,
            recipes: &self.recipes,
            configurations: &self.configurations,
            proofs: &self.proofs,
        }
    }
}

/// The certificate a test's kernel's modules are trusted by.
const CERTIFICATE: &[u8] = b"-----BEGIN CERTIFICATE-----\na test's\n-----END CERTIFICATE-----\n";

/// What a run stands on: trees and digests of the test's own, a test's
/// certificate for the kernel's modules, and `pool`'s tokens.
fn grounds<'a>(environment: &'a Rootfs, llvm: &'a Rootfs, pool: &'a Pool) -> Grounds<'a> {
    Grounds {
        environment,
        digests: Environment {
            output: [1; 32],
            description: [2; 32],
        },
        clang: [3; 32],
        // The official Rust release, a tree of its own in a real run; here
        // the stand-in LLVM's, which no test reads.
        rust: Some(([4; 32], llvm)),
        llvm,
        own_llvm: None,
        protocol: [5; 32],
        pool,
        module_certificate: Some(CertificateFile {
            issued: Issued::Test,
            pem: CERTIFICATE,
        }),
    }
}

/// What `recipe`'s build would install: each declared output as declared
/// -- a file holding its path and `salt`, one declared to open no
/// libraries an object that takes nothing, its path and `salt` in a
/// section of its own (no `.comment`: no compiler's name, which the leak
/// check holds to the line's own), a directory holding one header -- and
/// each path left out: a package's own tree, its units among them.
#[expect(
    clippy::disallowed_methods,
    reason = "a recipe's destination is a package's own tree, holding its units as a package does (ci/owners.tsv)"
)]
fn as_declared(recipe: &Recipe, salt: &str) -> Rootfs {
    let mut tree = Rootfs::payload();
    for output in recipe.outputs.all() {
        let path = output.path.to_string();
        match &output.kind {
            Kind::File {
                opens_no_libraries: Some(_),
                ..
            } => tree
                .put(
                    &path,
                    Entry::file(
                        atomos_testkit::elf::Builder::new()
                            .section(
                                ".salt",
                                atomos_testkit::elf::SHT_PROGBITS,
                                format!("{path}{salt}").as_bytes(),
                            )
                            .bytes(),
                        0o644,
                    ),
                )
                .expect("a library"),
            Kind::File { .. } => tree
                .put(
                    &path,
                    Entry::file(format!("{path}{salt}").into_bytes(), 0o644),
                )
                .expect("a file"),
            Kind::Link { target } => tree.link(&path, target.as_str()).expect("a link"),
            Kind::Directory => {
                tree.put(&path, Entry::directory(0o755))
                    .expect("a directory");
                tree.put(&format!("{path}/one.h"), Entry::file(b"h".to_vec(), 0o644))
                    .expect("a header");
            }
        }
    }
    // Each path left out a directory holding one file, as a build's
    // directory left out holds what it installed: another recipe's output
    // below it, or the same left out by another, lays that directory too.
    for left in &recipe.outputs.left_out {
        let path = left.path.to_string();
        tree.put(
            &format!("{path}/left-out"),
            Entry::file(path.as_bytes().to_vec(), 0o644),
        )
        .expect("a file left out");
    }
    tree
}

/// What a plan's build was handed: its own release's file, every release
/// by its file and with its bytes, every crate by its name, version and
/// SHA-256, the certificate its kernel's modules are trusted by, each tree
/// laid with how it is laid, and the paths of the root it runs in and of
/// each place a tree is laid at -- each with the trees laid over it, as the
/// sandbox lays them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Handed {
    release: Option<String>,
    releases: Vec<String>,
    bytes: BTreeMap<String, Vec<u8>>,
    certificate: Option<Sha256>,
    crates: Vec<String>,
    laid: Vec<(String, Access)>,
    root: BTreeSet<String>,
    trees: BTreeMap<String, BTreeSet<String>>,
    /// Where in memory the root it was handed is, and each tree laid: the
    /// same tree handed twice is one address.
    root_at: usize,
    laid_at: Vec<usize>,
    /// The job server its programs take their jobs from.
    pool: PathBuf,
}

/// A stand-in for the sandbox: each plan it was asked to realise, by its
/// title, what it was handed, and what it makes of each -- a recipe of
/// `recipes` what it declares, with `salted`'s salt where it names it and
/// `effective` as its record of its switches; a toolchain's pass its
/// carried places as given and `passes_make` in its destination; a
/// proof's compiled plan a file named by the plan's title; and
/// `debug_linked`'s debug information, a file and a hard link to it -- or
/// refuses where `failing` names it, or unwinds where `unwinding` does.
/// Where it is to see `meet` recipes at once, each recipe's build holds
/// until they have met, or [`MEETING`] has passed.
struct Builder<'a> {
    recipes: &'a [Recipe],
    salted: BTreeMap<&'a str, &'a str>,
    failing: Option<&'a str>,
    unwinding: Option<&'a str>,
    passes_make: Vec<(&'a str, &'a [u8])>,
    effective: Option<&'a [u8]>,
    debug_linked: bool,
    /// Each recipe every file of whose destination holds these bytes in
    /// place of its path and salt.
    made_as: BTreeMap<&'a str, Vec<u8>>,
    /// A file a recipe's build makes a library that needs another, by the
    /// recipe's name: the file, one it declares, and the library needed.
    needing: BTreeMap<&'a str, (&'a str, &'a str)>,
    /// A file a recipe's build makes beside what it declares, by the
    /// recipe's name: its path and its bytes.
    adding: BTreeMap<&'a str, (&'a str, &'a [u8])>,
    asked: Mutex<Vec<String>>,
    handed: Mutex<BTreeMap<String, Handed>>,
    /// How many plans it builds at once now, and the most it ever did.
    at_once: Mutex<(usize, usize)>,
    /// How many recipes' builds are to meet, each holding until they have.
    meet: usize,
    /// Told each time one more plan builds.
    started: Condvar,
    /// What the sandbox was asked, in one order: each plan's trees laid,
    /// each tree let go.
    standing: Mutex<Vec<Standing>>,
    /// Whether the sandbox's warden fails to take a tree let go away.
    keeping: bool,
}

/// One thing the stand-in sandbox was asked about the trees it lays.
#[derive(Debug, Clone)]
enum Standing {
    /// A plan realised, by its title, and the trees it laid.
    Laid(String, Vec<Mark>),
    /// A tree let go.
    LetGo(Mark),
}

/// How long a recipe's build holds for the others it is to meet: another
/// thread of the run answering, far longer than the line takes to start
/// them.
const MEETING: Timeout = Timeout::Answer;

impl<'a> Builder<'a> {
    fn new(recipes: &'a [Recipe]) -> Self {
        Self {
            recipes,
            salted: BTreeMap::new(),
            failing: None,
            unwinding: None,
            passes_make: Vec::new(),
            effective: None,
            debug_linked: false,
            made_as: BTreeMap::new(),
            needing: BTreeMap::new(),
            adding: BTreeMap::new(),
            asked: Mutex::new(Vec::new()),
            handed: Mutex::new(BTreeMap::new()),
            at_once: Mutex::new((0, 0)),
            meet: 0,
            started: Condvar::new(),
            standing: Mutex::new(Vec::new()),
            keeping: false,
        }
    }

    /// The most plans it built at once.
    fn most_at_once(&self) -> usize {
        self.at_once.lock().expect("the count").1
    }

    /// The sandbox's own: a tree let go, recorded.
    fn let_go(&self, tree: &Rootfs) -> Result<(), sandbox::Error> {
        let mut standing = self.standing.lock().expect("the record");
        standing.push(Standing::LetGo(tree.mark()));
        if self.keeping {
            return Err(sandbox::Error::Refused {
                program: "the warden".to_owned(),
                status: "the tree's directory is not taken away".to_owned(),
            });
        }
        Ok(())
    }

    fn standing(&self) -> Vec<Standing> {
        self.standing.lock().expect("the record").clone()
    }

    fn handed_to(&self, title: &str) -> Handed {
        self.handed.lock().expect("the record")[title].clone()
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("the record").clone()
    }

    fn realise(&self, realisation: &Realisation<'_>) -> Result<Realised, sandbox::Error> {
        {
            let mut at_once = self.at_once.lock().expect("the count");
            at_once.0 += 1;
            at_once.1 = at_once.1.max(at_once.0);
            self.started.notify_all();
            // A recipe holds until `meet` recipes have built at once: the
            // line, given the tokens, starts them while it holds.
            let recipe =
                (self.recipes.iter()).any(|recipe| recipe.name.as_str() == realisation.recipe);
            if recipe {
                let (_met, _) = self
                    .started
                    .wait_timeout_while(at_once, MEETING.duration(), |count| count.1 < self.meet)
                    .expect("the count");
            }
        }
        let _leaving = Leaving(&self.at_once);
        self.realised(realisation)
    }

    /// What the stand-in makes of the recipe `name`, `recipe` where it is
    /// one of the line's: its declared outputs, salted and made as the test
    /// says; a proof's programs; or a toolchain pass's files.
    fn made(&self, recipe: Option<&Recipe>, name: &str) -> Rootfs {
        if let Some(recipe) = recipe {
            let mut made = as_declared(recipe, self.salted.get(name).copied().unwrap_or(""));
            if let Some(bytes) = self.made_as.get(name) {
                let files: Vec<String> = (made.entries().iter())
                    .filter(|(_, entry)| matches!(entry.content, Content::File(_)))
                    .map(|(path, _)| format!("/{path}"))
                    .collect();
                for path in files {
                    made.write(&path, bytes, 0o644).expect("a file");
                }
            }
            if let Some((file, library)) = self.needing.get(name) {
                let mut library_of = atomos_testkit::elf::Builder::new();
                library_of.named(1, library);
                made.put(file, Entry::file(library_of.bytes(), 0o644))
                    .expect("a library");
            }
            if let Some((path, bytes)) = self.adding.get(name) {
                made.write(path, bytes, 0o644).expect("a file");
            }
            made
        } else if let Some(proof) = name.strip_suffix(", compiled") {
            // A proof's programs: a tree of their own, the root's paths none of it.
            let mut made = Rootfs::new();
            made.write(&format!("/{proof} programs"), b"compiled", 0o755)
                .expect("a file");
            made
        } else {
            let mut made = Rootfs::new();
            for (path, bytes) in &self.passes_make {
                made.write(path, bytes, 0o644).expect("a file");
            }
            made
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn realised(&self, realisation: &Realisation<'_>) -> Result<Realised, sandbox::Error> {
        self.asked
            .lock()
            .expect("the record")
            .push(realisation.recipe.to_owned());
        self.standing
            .lock()
            .expect("the record")
            .push(Standing::Laid(
                realisation.recipe.to_owned(),
                (realisation.laid.iter())
                    .map(|laid| laid.tree.mark())
                    .collect(),
            ));
        self.handed.lock().expect("the record").insert(
            realisation.recipe.to_owned(),
            Handed {
                release: realisation.release.map(str::to_owned),
                releases: (realisation.releases.iter())
                    .map(|release| release.file.to_owned())
                    .collect(),
                bytes: (realisation.releases.iter())
                    .map(|release| (release.file.to_owned(), release.bytes.to_vec()))
                    .collect(),
                certificate: realisation.certificate,
                crates: (realisation.crates.iter())
                    .map(|each| format!("{} {} {}", each.name, each.version, each.sha256))
                    .collect(),
                laid: (realisation.laid.iter())
                    .map(|laid| (laid.path.to_owned(), laid.access))
                    .collect(),
                root: (realisation.laid.iter())
                    .filter(|laid| laid.path == "/" && laid.access.over())
                    .map(|laid| laid.tree)
                    .chain([realisation.root])
                    .flat_map(|tree| tree.entries().keys().cloned())
                    .collect(),
                trees: (realisation.laid.iter()).fold(BTreeMap::new(), |mut trees, laid| {
                    let paths: &mut BTreeSet<String> =
                        trees.entry(laid.path.to_owned()).or_default();
                    paths.extend(laid.tree.entries().keys().cloned());
                    trees
                }),
                root_at: std::ptr::from_ref(realisation.root).addr(),
                laid_at: (realisation.laid.iter())
                    .map(|laid| std::ptr::from_ref(laid.tree).addr())
                    .collect(),
                pool: realisation.pool.path().to_owned(),
            },
        );
        assert!(
            self.unwinding != Some(realisation.recipe),
            "{} unwinds",
            realisation.recipe
        );
        if self.failing == Some(realisation.recipe) {
            return Err(sandbox::Error::Refused {
                program: "the plan".to_owned(),
                status: "step 1 of the plan failed".to_owned(),
            });
        }
        // As the sandbox reads them back: a carried place apart from the
        // destination and the debug information, which come back as such.
        let carried = (realisation.laid.iter())
            .filter(|laid| {
                laid.access == Access::Carried && !["/destination", "/debug"].contains(&laid.path)
            })
            .map(|laid| {
                let tree = Rootfs::seeded(laid.tree.entries().clone()).expect("a tree");
                (laid.path.to_owned(), tree)
            })
            .collect();
        let recipe =
            (self.recipes.iter()).find(|recipe| recipe.name.as_str() == realisation.recipe);
        let destination = self.made(recipe, realisation.recipe);
        let mut debug = Rootfs::new();
        if self.debug_linked {
            debug
                .write("/usr/lib/debug/a.debug", b"debug", 0o644)
                .expect("a file");
            debug
                .put(
                    "/usr/lib/debug/b.debug",
                    Entry {
                        content: Content::HardLink("usr/lib/debug/a.debug".to_owned()),
                        ..Entry::file(Vec::new(), 0o644)
                    },
                )
                .expect("a hard link");
        }
        Ok(Realised {
            destination,
            debug,
            effective: recipe.and(self.effective).map(<[u8]>::to_vec),
            carried,
        })
    }
}

/// A job server of the test's own, of `count` tokens, in `directory`.
fn pool_in(directory: &Path, count: usize) -> Pool {
    Pool::own(directory, count).expect("a job server")
}

/// A plan's build leaving the stand-in, however it leaves: one fewer at
/// once.
struct Leaving<'b>(&'b Mutex<(usize, usize)>);

impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        let mut at_once = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        at_once.0 -= 1;
    }
}

/// A store of the test's own at `directory`.
fn cache(directory: &Path) -> Cache {
    Cache::at(directory).expect("a usable cache")
}

/// The line run on `cache`, built by `builder`, no release fetched.
fn run_line(
    written: &Written,
    cache: &Cache,
    builder: &Builder<'_>,
) -> Result<line::Built, Failure> {
    run_line_releasing(written, cache, builder, &|_| Ok(releasing(Vec::new())))
}

/// `files`, a recipe's releases, none held to a tag's tree.
fn releasing(files: Vec<(String, Vec<u8>)>) -> line::Releases {
    line::Releases {
        files,
        tagged: Vec::new(),
    }
}

/// The line run on `cache`, built by `builder`, each recipe's releases as
/// `releases` has them.
fn run_line_releasing(
    written: &Written,
    cache: &Cache,
    builder: &Builder<'_>,
    releases: &(dyn Fn(&Recipe) -> Result<line::Releases, Unmade> + Sync),
) -> Result<line::Built, Failure> {
    let (environment, llvm) = (Rootfs::new(), Rootfs::new());
    let tokens = tempfile::tempdir().expect("a directory");
    let pool = pool_in(tokens.path(), 16);
    run_line_on(
        written,
        &grounds(&environment, &llvm, &pool),
        cache,
        builder,
        releases,
    )
}

/// The line run on `grounds` and `cache`, built by `builder`, each
/// recipe's releases as `releases` has them.
fn run_line_on(
    written: &Written,
    grounds: &Grounds<'_>,
    cache: &Cache,
    builder: &Builder<'_>,
    releases: &(dyn Fn(&Recipe) -> Result<line::Releases, Unmade> + Sync),
) -> Result<line::Built, Failure> {
    let planned = line::planned(written.definition()).expect("the line is a graph");
    line::run(
        &planned,
        grounds,
        cache,
        releases,
        (&|realisation| builder.realise(realisation), &|tree| {
            builder.let_go(tree)
        }),
    )
}

/// Each node's key, by its name.
fn keys(built: &line::Built) -> BTreeMap<String, [u8; 32]> {
    (built.iter())
        .map(|(item, made)| (item.to_string(), made.under))
        .collect()
}

/// buildpath's hand-over 2 item 5, the coordinator's ruling of 2026-12-30
/// 23:13 on its review, 5 (a) (requirement: the tree a node made is let go
/// once no node still to end lays it -- never before a plan that lays it,
/// once, and only where a plan laid it -- so that what stands is what is
/// still to be read; technique: state transition over the whole line run
/// cold, the stand-in sandbox recording each plan's trees laid and each
/// tree let go in one order; oracle: that order, against what each node
/// made).
#[test]
fn a_tree_is_let_go_once_its_last_reader_is_made() {
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let builder = Builder::new(&written.recipes);
    let built = run_line(&written, &cache(directory.path()), &builder).expect("the line built");
    let standing = builder.standing();
    let laid_by = |mark: Mark, among: &[Standing]| -> Vec<String> {
        (among.iter())
            .filter_map(|each| match each {
                Standing::Laid(title, marks) if marks.contains(&mark) => Some(title.clone()),
                _ => None,
            })
            .collect()
    };
    let mut let_go = Vec::new();
    for (at, each) in standing.iter().enumerate() {
        let Standing::LetGo(mark) = each else {
            continue;
        };
        let (before, after) = standing.split_at(at);
        assert!(
            !laid_by(*mark, before).is_empty(),
            "a tree let go no plan laid: {mark:?}"
        );
        assert_eq!(
            laid_by(*mark, after),
            Vec::<String>::new(),
            "laid after it was let go"
        );
        let_go.push(*mark);
    }
    let mut read = 0_usize;
    for (item, made) in &built {
        let mark = made.realised.destination.mark();
        let readers = laid_by(mark, &standing);
        let times = let_go.iter().filter(|gone| **gone == mark).count();
        assert_eq!(
            times,
            usize::from(!readers.is_empty()),
            "{item}, laid by {readers:?}, let go {times} times"
        );
        read += usize::from(!readers.is_empty());
    }
    assert!(read > 2, "the toolchain and the recipes read: {read}");
    let compiled = (standing.iter())
        .filter(|each| matches!(each, Standing::Laid(title, _) if title.ends_with(", compiled")))
        .count();
    assert_eq!(
        let_go.len(),
        read + compiled,
        "each tree read let go, and each proof's programs once its run is"
    );
}

/// The same (technique: error guessing -- a warden that cannot take a
/// tree let go away; oracle: the failure): the run fails, naming the node
/// whose tree was let go and the step, never going on with a directory it
/// believes gone.
#[test]
fn a_tree_that_cannot_be_let_go_fails_the_run() {
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let mut builder = Builder::new(&written.recipes);
    builder.keeping = true;
    match run_line(&written, &cache(directory.path()), &builder) {
        Err(Failure::Unmade { item, cause }) => assert!(
            matches!(&*cause, Unmade::Sandbox { step, .. } if *step == format!("{item}, let go")),
            "{item}: {cause:?}"
        ),
        other => panic!("{other:?}"),
    }
}

/// The golden's path.
fn golden() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/line/plan.txt")
}

/// Verifies: REQ-BUILD-782. Technique: boundary values of the run's job
/// server -- one token, two, more than the line is wide at once -- each
/// recipe's build holding until two have met where the pool has two
/// tokens. Oracle: the protocol's invariant -- no more recipes build at
/// once than the pool has tokens, and as many as two do once it has two;
/// every node is made whatever the pool, and every token is the pool's
/// again once the run has ended.
#[test]
fn the_line_builds_no_more_recipes_at_once_than_the_pool_has_tokens() {
    let written = written();
    let (environment, llvm) = (Rootfs::new(), Rootfs::new());
    for count in [1, 2, 64] {
        let (directory, tokens) = (tempfile::tempdir(), tempfile::tempdir());
        let (directory, tokens) = (
            directory.expect("a directory"),
            tokens.expect("a directory"),
        );
        let pool = pool_in(tokens.path(), count);
        let builder = Builder {
            meet: count.min(2),
            ..Builder::new(&written.recipes)
        };
        let built = run_line_on(
            &written,
            &grounds(&environment, &llvm, &pool),
            &cache(directory.path()),
            &builder,
            &|_| Ok(releasing(Vec::new())),
        )
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
        assert_eq!(
            built.len(),
            written.recipes.len() + written.proofs.len() + 1,
            "every node"
        );
        assert!(
            (count.min(2)..=count).contains(&builder.most_at_once()),
            "{} at once on {count} tokens",
            builder.most_at_once()
        );
        let mut free = Vec::new();
        while let Some(token) = pool.try_take().expect("a pool that reads") {
            free.push(token);
        }
        assert_eq!(free.len(), count, "every token given back");
    }
}

/// Roadmap M24.4 (requirement: one golden plan -- the graph of the line's
/// toolchain and recipes, in the order its one list scheduler takes it
/// with one token, each node with its critical path and what it waits
/// for; technique: golden file, blessed by `ATOMOS_BLESS=1`; oracle: the
/// reviewed golden, `tests/golden/line/plan.txt`).
#[test]
fn the_line_has_one_plan() {
    let written = written();
    let text = line::planned(written.definition())
        .expect("the line is a graph")
        .text();
    atomos_testkit::golden::held(golden(), text);
}

/// Verifies: M24.86. Technique: state-transition. Oracle: specification.
/// The record of each release's file held to its tag's tree is kept with
/// the result of the recipe whose build unpacked it -- the toolchain's of
/// each pass's release, once -- and given back with the result where it is
/// kept: built, then kept in a store whose recipes are served only; the
/// records as the line says those handed in.
#[test]
fn the_records_of_a_recipe_s_releases_held_to_their_tag_s_trees_are_kept_with_its_result() {
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let released = |recipe: &Recipe| -> Result<line::Releases, Unmade> {
        let file = format!("{}.tar.gz", recipe.name);
        Ok(line::Releases {
            files: vec![(file.clone(), b"own".to_vec())],
            tagged: vec![(
                file,
                atomos_engine::tagged::Record::Absent(format!("{} keeps no git", recipe.name)),
            )],
        })
    };
    let built = run_line_releasing(
        &written,
        &cache(directory.path()),
        &Builder::new(&written.recipes),
        &released,
    )
    .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    let curl = Item::Recipe("curl".to_owned());
    assert_eq!(
        built[&curl].tagged,
        "curl.tar.gz\n  no tag's tree: curl keeps no git\n"
    );
    let toolchain = &built[&Item::Toolchain].tagged;
    for name in ["binutils", "gcc", "glibc"] {
        assert_eq!(
            toolchain.matches(&format!("{name}.tar.gz\n")).count(),
            1,
            "{name}'s release, once: {toolchain}"
        );
    }

    std::fs::write(directory.path().join(RECIPES_SERVED_ONLY), b"").expect("the flag");
    let unfetched = |_: &Recipe| -> Result<line::Releases, Unmade> {
        panic!("a release fetched for a result the store keeps")
    };
    let kept = run_line_releasing(
        &written,
        &cache(directory.path()),
        &Builder::new(&written.recipes),
        &unfetched,
    )
    .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    for (item, made) in &kept {
        assert_eq!(made.tagged, built[item].tagged, "{item}: kept with it");
    }
}

/// Roadmap M24.4 and decision 0300 (requirement: the release's graph and
/// the person's differ only in where results come from -- the release
/// builds every node and keeps it, a person's store whose recipes are
/// served only takes every node from it under the same keys and builds
/// none, and refuses, by its name and key, a node it does not hold;
/// technique: the requirement's own scenario, one store run in both
/// modes, and a person's store that holds nothing; oracle: the stand-in's
/// record of what it built, and the keys of both runs).
#[test]
fn the_release_and_a_persons_build_differ_only_in_where_results_come_from() {
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let released = {
        let builder = Builder::new(&written.recipes);
        let built = run_line(&written, &cache(directory.path()), &builder)
            .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
        assert!(built.values().all(|made| made.made == Made::Built));
        assert_eq!(
            built.len(),
            written.recipes.len() + written.proofs.len() + 1,
            "every recipe, every proof and the toolchain"
        );
        let asked = builder.asked();
        for recipe in &written.recipes {
            assert_eq!(
                asked
                    .iter()
                    .filter(|title| *title == recipe.name.as_str())
                    .count(),
                1,
                "{} built once",
                recipe.name
            );
        }
        built
    };

    std::fs::write(directory.path().join(RECIPES_SERVED_ONLY), b"").expect("the flag");
    let builder = Builder::new(&written.recipes);
    let persons = run_line(&written, &cache(directory.path()), &builder)
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    assert!(
        builder.asked().is_empty(),
        "a person's build builds nothing"
    );
    assert!(persons.values().all(|made| made.made == Made::Kept));
    assert_eq!(keys(&persons), keys(&released), "the same keys");
    for (item, made) in &persons {
        let release = released.get(item).expect("the same nodes");
        assert_eq!(made.digests, release.digests, "{item}: the same artefact");
    }

    let empty = tempfile::tempdir().expect("a directory");
    std::fs::write(empty.path().join(RECIPES_SERVED_ONLY), b"").expect("the flag");
    let builder = Builder::new(&written.recipes);
    match run_line(&written, &cache(empty.path()), &builder) {
        Err(Failure::Unmade {
            item: Item::Toolchain,
            cause,
        }) => match *cause {
            Unmade::Store(atomos_modulekit::module::Error::Unserved { key, .. }) => {
                assert_eq!(
                    key,
                    atomos_hexadecimal::encode(released[&Item::Toolchain].under),
                    "named by its key"
                );
            }
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
    assert!(
        builder.asked().is_empty(),
        "nothing built where nothing is kept"
    );
}

/// Roadmap M24.4 (requirement: a node's key is worked out from what its
/// inputs built, so that what changed rebuilds what reads it and nothing
/// else; technique: the requirement's own scenario, a recipe given a `run`
/// input whose artefact differs between two runs; oracle: the keys).
#[test]
fn a_node_is_keyed_by_what_its_inputs_built() {
    let mut written = written();
    let (reader, read, other) = ("curl", "zstd", "xz");
    let input: atomos_recipe::input::Inputs =
        atomos_yaml::read(&format!("- run: {read}\n  verified_in: [\"README:1\"]\n"))
            .expect("an input");
    (written.recipes.iter_mut())
        .find(|recipe| recipe.name.as_str() == reader)
        .expect("the reader")
        .inputs = input;
    let mut keyed = Vec::new();
    for salt in ["", " again"] {
        let directory = tempfile::tempdir().expect("a directory");
        let mut builder = Builder::new(&written.recipes);
        builder.salted.insert(read, salt);
        let built = run_line(&written, &cache(directory.path()), &builder)
            .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
        let asked = builder.asked();
        let at = |title: &str| asked.iter().position(|asked| asked == title).expect(title);
        assert!(at(read) < at(reader), "the input is built first");
        keyed.push(keys(&built));
    }
    let (first, second) = (&keyed[0], &keyed[1]);
    assert_eq!(
        first[read], second[read],
        "the input's own key is its recipe's"
    );
    assert_ne!(
        first[reader], second[reader],
        "what reads it is keyed by what it built"
    );
    assert_eq!(first[other], second[other], "what does not read it is not");
    assert_eq!(first["the toolchain"], second["the toolchain"]);
}

/// A library as the one writer of a test's ELF files writes one: marked
/// for indirect branch tracking and the shadow stack where `marked`, by
/// the property note (`NT_GNU_PROPERTY_TYPE_0`, its x86 feature
/// `GNU_PROPERTY_X86_FEATURE_1_AND` of IBT and SHSTK) a link under the
/// profile's `-fcf-protection=full` gives it.
fn library(marked: bool) -> Vec<u8> {
    let mut library = atomos_testkit::elf::Builder::new();
    if marked {
        let mut property = 0xc000_0002_u32.to_le_bytes().to_vec();
        property.extend_from_slice(&4_u32.to_le_bytes());
        property.extend_from_slice(&3_u32.to_le_bytes());
        property.resize(16, 0);
        let note = atomos_testkit::elf::note(b"GNU", 5, &property, 8);
        let at = library.blob(&note);
        library.segment(0x6474_e553, at, note.len() as u64, 8);
    }
    library.bytes()
}

/// buildpath's hand-over 2 item 4 (requirement: every recipe is compiled
/// and linked against the toolchain's root -- laid read-only at
/// `/sysroot`, named by the compile and link lines, its output digest in
/// the key; technique: the requirement's own scenario, the line run with
/// two toolchains' roots; oracle: the stand-in's record of what each build
/// was laid and its plan, and the keys).
#[test]
fn every_recipe_is_built_against_the_toolchain_s_root() {
    let written = written();
    let run = |made: &'static [u8]| {
        let directory = tempfile::tempdir().expect("a directory");
        let mut builder = Builder::new(&written.recipes);
        builder.passes_make = vec![("/usr/lib/notes.txt", made)];
        let built = run_line(&written, &cache(directory.path()), &builder)
            .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
        for recipe in &written.recipes {
            let handed = builder.handed_to(recipe.name.as_str());
            assert!(
                handed
                    .laid
                    .contains(&("/sysroot".to_owned(), Access::Linked)),
                "{}: {:?}",
                recipe.name,
                handed.laid
            );
            assert_eq!(
                handed
                    .trees
                    .get("/sysroot")
                    .map(|paths| paths.contains("usr/lib/notes.txt")),
                Some(true),
                "{}: the toolchain's root",
                recipe.name
            );
        }
        keys(&built)
    };
    let (first, other) = (run(b"one root"), run(b"another root"));
    for recipe in &written.recipes {
        let name = recipe.name.as_str();
        assert_ne!(first[name], other[name], "{name}: keyed by the root");
    }
    let curl = written
        .recipes
        .iter()
        .find(|recipe| recipe.name.as_str() == "curl")
        .expect("curl");
    let planned = atomos_recipe::plan::plan(curl, &written.line);
    let flags: BTreeMap<&str, &str> = (planned.environment.iter())
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    for (variable, word) in [
        ("CFLAGS", "--sysroot=/sysroot"),
        ("CFLAGS", "--target=x86_64-pc-linux-gnu"),
        ("LDFLAGS", "--sysroot=/sysroot"),
        ("LDFLAGS", "-resource-dir=/sysroot/usr/lib/clang/23"),
        ("LDFLAGS", "--rtlib=compiler-rt"),
        ("LDFLAGS", "--unwindlib=libgcc"),
    ] {
        assert!(
            flags[variable].split(' ').any(|said| said == word),
            "{variable}: {}",
            flags[variable]
        );
    }
}

/// decisions-r11 R11-5 (requirement: every recipe's destination is held by
/// the one leak check before the store keeps it, as the toolchain's root
/// is -- a library linked against the environment's `libc6-dev` refused,
/// naming the file and the directory it names; technique: error guessing,
/// the breaker the finding names; oracle: the refusal, and the store, which
/// kept nothing of it: a run after builds it again).
#[test]
fn a_recipe_that_names_its_environment_is_refused_before_it_is_kept() {
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let mut builder = Builder::new(&written.recipes);
    builder
        .salted
        .insert("zstd", " -L/usr/lib/x86_64-linux-gnu -lc");
    match run_line(&written, &cache(directory.path()), &builder) {
        Err(Failure::Unmade {
            item: Item::Recipe(name),
            cause,
        }) if name == "zstd" => match *cause {
            Unmade::Contaminated { path, why } => {
                assert!(path.starts_with("usr/"), "{path}");
                assert_eq!(
                    why,
                    atomos_engine::contamination::Contamination::Path("/x86_64-linux-gnu")
                );
            }
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
    let builder = Builder::new(&written.recipes);
    run_line(&written, &cache(directory.path()), &builder)
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    assert!(
        builder.asked().iter().any(|title| title == "zstd"),
        "nothing was kept of it"
    );
}

/// decisions-r11 R11-5, the coordinator's ruling of 2026-12-30 23:13, 2
/// (b) (requirement: the control-flow marks are counted by the tree's one
/// reader of hardening, never held before the first cold run's count --
/// a library compiled under the profile's `-fcf-protection=full` and one
/// of a cargo build each named where unmarked, neither refused, none
/// excepted; technique: decision table, compiled under the protection or
/// not, marked or not; oracle: `Made::unmarked`, and the run that ends).
#[test]
fn a_library_without_its_control_flow_marks_is_counted_never_refused() {
    let written = written();
    let cargo = (written.recipes.iter())
        .find(|recipe| matches!(recipe.build, Build::Cargo(_)))
        .expect("a cargo recipe")
        .name
        .as_str();
    let protected = "zstd";
    let run = |made_as: &[(&str, bool)]| {
        let directory = tempfile::tempdir().expect("a directory");
        let mut builder = Builder::new(&written.recipes);
        for (recipe, marked) in made_as {
            builder.made_as.insert(recipe, library(*marked));
        }
        run_line(&written, &cache(directory.path()), &builder)
            .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)))
    };
    let unmarked = |built: &line::Built, recipe: &str| {
        built[&Item::Recipe(recipe.to_owned())].unmarked.clone()
    };
    let marked = run(&[(protected, true), (cargo, false)]);
    assert_eq!(unmarked(&marked, protected), Vec::<String>::new());
    assert!(
        !unmarked(&marked, cargo).is_empty(),
        "{cargo}'s unmarked library is named"
    );
    let counted = run(&[(protected, false), (cargo, true)]);
    let named = unmarked(&counted, protected);
    assert!(
        !named.is_empty() && named.iter().all(|path| path.starts_with("usr/")),
        "{protected}, compiled for the marks and built without them, is named: {named:?}"
    );
    assert_eq!(unmarked(&counted, cargo), Vec::<String>::new());
}

/// buildspeed-r12-4 (requirement: every tree laid into a recipe's build
/// is in its key -- the official LLVM, whose `llvm-objcopy` splits off
/// every build's debug information, in a build GCC compiles too -- laid
/// from the one list the key holds; technique: metamorphic, the line run
/// three times, LLVM's identity the same and then another; oracle: the
/// keys, and the stand-in's record of what each build was laid).
#[test]
fn a_build_gcc_compiles_is_laid_and_keyed_by_the_llvm_of_its_run() {
    let written = written();
    let (environment, llvm) = (Rootfs::new(), Rootfs::new());
    let gcc = (written.recipes.iter())
        .find(|recipe| matches!(recipe.compiler, atomos_recipe::compiler::Compiler::Gcc(_)))
        .expect("a recipe GCC compiles")
        .name
        .to_string();
    let tokens = tempfile::tempdir().expect("a directory");
    let pool = pool_in(tokens.path(), 16);
    let run = |clang: [u8; 32]| {
        let directory = tempfile::tempdir().expect("a directory");
        let builder = Builder::new(&written.recipes);
        let grounds = Grounds {
            clang,
            ..grounds(&environment, &llvm, &pool)
        };
        let built = run_line_on(
            &written,
            &grounds,
            &cache(directory.path()),
            &builder,
            &|_| Ok(releasing(Vec::new())),
        )
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
        assert!(
            (builder.handed_to(&gcc).laid.iter())
                .any(|laid| *laid == ("/opt/llvm".to_owned(), Access::Run)),
            "{gcc} is laid the LLVM"
        );
        keys(&built)
    };
    let (first, again, other) = (run([3; 32]), run([3; 32]), run([13; 32]));
    assert_eq!(first[&gcc], again[&gcc], "the same LLVM, the same key");
    assert_ne!(first[&gcc], other[&gcc], "another LLVM, another key");
}

/// Roadmap M24.4 (requirement: a node whose build fails ends the run,
/// named by the node, and nothing that reads it starts; technique:
/// equivalence partitioning -- a failing toolchain, a failing recipe;
/// oracle: the failure's node and the stand-in's record).
#[test]
fn a_failed_node_ends_the_run() {
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let mut builder = Builder::new(&written.recipes);
    builder.failing = Some("probe");
    match run_line(&written, &cache(directory.path()), &builder) {
        Err(Failure::Unmade {
            item: Item::Toolchain,
            cause,
        }) => assert!(
            matches!(&*cause, Unmade::Sandbox { step, .. } if step == "probe"),
            "{cause:?}"
        ),
        other => panic!("{other:?}"),
    }
    let asked = builder.asked();
    assert!(
        written
            .recipes
            .iter()
            .all(|recipe| !asked.iter().any(|title| title == recipe.name.as_str())),
        "no recipe starts before the toolchain it is built in: {asked:?}"
    );

    // curl reads zstd: zstd's failure ends the run before curl starts.
    let mut written = written;
    let input: atomos_recipe::input::Inputs =
        atomos_yaml::read("- run: zstd\n  verified_in: [\"README:1\"]\n").expect("an input");
    (written.recipes.iter_mut())
        .find(|recipe| recipe.name.as_str() == "curl")
        .expect("curl")
        .inputs = input;
    let mut builder = Builder::new(&written.recipes);
    builder.failing = Some("zstd");
    match run_line(&written, &cache(directory.path()), &builder) {
        Err(Failure::Unmade {
            item: Item::Recipe(name),
            cause,
        }) => {
            assert_eq!(name, "zstd");
            assert!(matches!(*cause, Unmade::Sandbox { .. }), "{cause:?}");
        }
        other => panic!("{other:?}"),
    }
    assert!(
        !builder.asked().iter().any(|title| title == "curl"),
        "what reads a failed node never starts"
    );
}

/// Roadmap M24.13 (requirement: a kernel is keyed by the certificate its
/// modules are trusted by, so a run given none refuses the line's kernel
/// before it is built, unkeyed and by its name, never building it
/// unsigned; technique: the requirement's own scenario, the whole line run
/// without a certificate; oracle: the failure's kind and recipe, and the
/// stand-in's record, which holds no kernel).
#[test]
fn a_kernel_given_no_certificate_is_refused_unkeyed_by_name() {
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let builder = Builder::new(&written.recipes);
    let (environment, llvm) = (Rootfs::new(), Rootfs::new());
    let tokens = tempfile::tempdir().expect("a directory");
    let pool = pool_in(tokens.path(), 16);
    let uncertified = Grounds {
        module_certificate: None,
        ..grounds(&environment, &llvm, &pool)
    };
    let ran = run_line_on(
        &written,
        &uncertified,
        &cache(directory.path()),
        &builder,
        &|_| Ok(releasing(Vec::new())),
    );
    match ran {
        Err(Failure::Unkeyed(atomos_recipe::key::Unkeyed::Uncertified { recipe })) => {
            assert_eq!(recipe, "linux");
        }
        other => panic!("{other:?}"),
    }
    assert!(!builder.asked().iter().any(|title| title == "linux"));
}

/// Roadmap M24.13, M24.106, 02-buildpath2's first item (requirement: a
/// kernel's build is handed the fragments of the configuration its recipe
/// pins, as the line carries them, and the certificate its key was given,
/// each beside its releases by its SHA-256, so that the key changes with
/// every byte of any; a
/// recipe of another kind is handed neither; technique: the
/// requirement's own scenario, the line run with two certificates; oracle:
/// what the stand-in was handed, and the keys of both runs).
#[test]
fn a_kernel_s_build_is_handed_its_fragments_and_certificate_by_their_digests() {
    let written = written();
    let (environment, llvm) = (Rootfs::new(), Rootfs::new());
    let linux = written
        .recipes
        .iter()
        .find(|recipe| matches!(recipe.build, Build::Kernel(_)))
        .expect("the line's kernel");
    let Build::Kernel(kernel) = &linux.build else {
        panic!("a kernel")
    };
    let pinned: Vec<Sha256> = (kernel.fragments().iter())
        .map(|fragment| fragment.sha256)
        .collect();
    assert_eq!(
        pinned.len(),
        3,
        "the platform's, the features' and the drivers'"
    );
    let certified = Sha256::of(CERTIFICATE);
    let directory = tempfile::tempdir().expect("a directory");
    let builder = Builder::new(&written.recipes);
    let built = run_line(&written, &cache(directory.path()), &builder)
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    let handed = builder.handed_to(linux.name.as_str());
    assert_eq!(handed.certificate, Some(certified));
    let mut beside: Vec<String> = pinned.iter().map(atomos_recipe_runner::handed).collect();
    beside.push(atomos_recipe_runner::handed(&certified));
    assert_eq!(
        handed.releases, beside,
        "each beside its releases, by its digest, in the recipe's order"
    );
    for (sha256, carried) in pinned.iter().zip(&written.configurations) {
        assert_eq!(
            handed.bytes[&atomos_recipe_runner::handed(sha256)],
            *carried,
            "each fragment as the line carries it"
        );
    }
    assert_eq!(
        handed.bytes[&atomos_recipe_runner::handed(&certified)],
        CERTIFICATE
    );
    let zstd = builder.handed_to("zstd");
    assert_eq!(
        (zstd.certificate, zstd.releases.len()),
        (None, 0),
        "a recipe of another kind is handed neither"
    );

    // Another certificate: the kernel's key moves, and nothing else's.
    let other = b"-----BEGIN CERTIFICATE-----\nanother\n-----END CERTIFICATE-----\n";
    let (directory, tokens) = (tempfile::tempdir(), tempfile::tempdir());
    let (directory, tokens) = (
        directory.expect("a directory"),
        tokens.expect("a directory"),
    );
    let pool = pool_in(tokens.path(), 16);
    let recertified = Grounds {
        module_certificate: Some(CertificateFile {
            issued: Issued::Test,
            pem: other,
        }),
        ..grounds(&environment, &llvm, &pool)
    };
    let again = run_line_on(
        &written,
        &recertified,
        &cache(directory.path()),
        &Builder::new(&written.recipes),
        &|_| Ok(releasing(Vec::new())),
    )
    .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    let (first, second) = (keys(&built), keys(&again));
    for (name, key) in &first {
        if name == linux.name.as_str() {
            assert_ne!(second[name], *key, "the kernel is keyed by its certificate");
        } else {
            assert_eq!(second[name], *key, "{name} is not");
        }
    }
}

/// Roadmap M24.13, M24.106 (requirement: a line that carries no fragment
/// of the SHA-256 its kernel's recipe pins refuses the kernel by the file
/// it names and what can be done, before its releases are fetched and
/// before any build of it; technique: the requirement's own scenario, the
/// line run without its recipe's last fragment; oracle: the failure's
/// node and words, the releases asked for, and the stand-in's record).
#[test]
fn a_kernel_whose_fragment_the_line_lacks_is_refused_before_its_releases() {
    let written = written();
    let linux = written
        .recipes
        .iter()
        .find(|recipe| matches!(recipe.build, Build::Kernel(_)))
        .expect("the line's kernel");
    let Build::Kernel(kernel) = &linux.build else {
        panic!("a kernel")
    };
    let lacked = kernel.fragments().last().expect("a fragment");
    let pinned = lacked.sha256;
    let mut unconfigured = self::written();
    unconfigured
        .configurations
        .retain(|bytes| Sha256::of(bytes) != pinned);
    assert_eq!(
        unconfigured.configurations.len(),
        2,
        "the others are carried"
    );
    let directory = tempfile::tempdir().expect("a directory");
    let builder = Builder::new(&unconfigured.recipes);
    let fetched = Mutex::new(Vec::new());
    let fetching = |recipe: &Recipe| -> Result<line::Releases, Unmade> {
        fetched
            .lock()
            .expect("the record")
            .push(recipe.name.to_string());
        Ok(releasing(Vec::new()))
    };
    match run_line_releasing(&unconfigured, &cache(directory.path()), &builder, &fetching) {
        Err(Failure::Unmade { item, cause }) => {
            assert_eq!(item, Item::Recipe(linux.name.to_string()));
            assert_eq!(
                cause.to_string(),
                format!(
                    "the line carries no kernel configuration's fragment {} of SHA-256 \
                     {pinned}: lay the file the recipe pins into the line's configurations, or \
                     pin the one the line carries",
                    lacked.file
                )
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(
        !builder
            .asked()
            .iter()
            .any(|title| title == linux.name.as_str())
    );
    let fetched = fetched.into_inner().expect("the record");
    assert!(
        !fetched.iter().any(|name| name == linux.name.as_str()),
        "no release of the kernel fetched: {fetched:?}"
    );
    assert!(!fetched.is_empty(), "the others' releases were");
}

/// Roadmap M24.4 (requirement: the line's recipes are a graph a build can
/// run -- an input of no recipe and recipes built from themselves are
/// refused before anything runs; technique: equivalence partitioning;
/// oracle: the failure's kind).
#[test]
fn a_line_that_is_no_graph_is_refused() {
    let input = |name: &str| -> atomos_recipe::input::Inputs {
        atomos_yaml::read(&format!("- run: {name}\n  verified_in: [\"README:1\"]\n"))
            .expect("an input")
    };
    let mut written = written();
    let set = |written: &mut Written, reader: &str, read: &str| {
        (written.recipes.iter_mut())
            .find(|recipe| recipe.name.as_str() == reader)
            .expect("a recipe")
            .inputs = input(read);
    };
    set(&mut written, "curl", "no-such-recipe");
    assert!(matches!(
        line::planned(written.definition()),
        Err(Failure::Unknown(name)) if name == "no-such-recipe"
    ));
    set(&mut written, "curl", "zstd");
    written.proofs.push(Proof {
        name: "nothing",
        laid: &["no-such-library"],
        programs: &[],
    });
    assert!(matches!(
        line::planned(written.definition()),
        Err(Failure::Unknown(name)) if name == "no-such-library"
    ));
    written.proofs.pop();
    set(&mut written, "curl", "zstd");
    set(&mut written, "zstd", "curl");
    match line::planned(written.definition()) {
        Err(Failure::Cyclic(ways)) => {
            assert!(ways.contains("curl") && ways.contains("zstd"), "{ways}");
        }
        other => panic!("{other:?}"),
    }
}

/// Roadmap M24.4 (requirement: each node's build is handed its releases --
/// its recipe's own first, then those beside it -- a toolchain's pass its
/// recipe's and a plan of no recipe none, and each input it reads laid
/// where its key says: one it links against not to be run; technique:
/// the requirement's own scenario, a recipe given a `link` input; oracle:
/// what the stand-in was handed).
#[test]
fn each_build_is_handed_its_releases_and_its_inputs_where_they_are_read() {
    let mut written = written();
    let input: atomos_recipe::input::Inputs =
        atomos_yaml::read("- link: zstd\n  verified_in: [\"README:1\"]\n").expect("an input");
    (written.recipes.iter_mut())
        .find(|recipe| recipe.name.as_str() == "curl")
        .expect("curl")
        .inputs = input;
    let directory = tempfile::tempdir().expect("a directory");
    let builder = Builder::new(&written.recipes);
    // A cargo recipe's crates come beside its releases, each by the file
    // crates.io serves it as: handed as a crate, never as a release.
    let released = |recipe: &Recipe| -> Result<line::Releases, Unmade> {
        let mut files = vec![
            (format!("{}.tar.gz", recipe.name), b"own".to_vec()),
            ("beside.tar.xz".to_owned(), b"beside".to_vec()),
        ];
        if let Build::Cargo(cargo) = &recipe.build {
            files.extend(cargo.crates().iter().map(|each| {
                (
                    atomos_ecosystem::cargo::file_name(each.name.as_str(), each.version.as_str()),
                    b"crate".to_vec(),
                )
            }));
        }
        Ok(releasing(files))
    };
    run_line_releasing(&written, &cache(directory.path()), &builder, &released)
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));

    let curl = builder.handed_to("curl");
    assert_eq!(
        curl.release.as_deref(),
        Some("curl.tar.gz"),
        "its own first"
    );
    assert_eq!(curl.releases, ["curl.tar.gz", "beside.tar.xz"]);
    assert_eq!(curl.crates, Vec::<String>::new(), "no cargo recipe");
    let zlib = builder.handed_to("zlib-rs");
    assert_eq!(zlib.releases, ["zlib-rs.tar.gz", "beside.tar.xz"]);
    assert_eq!(
        zlib.crates,
        ["libc 0.2.172 d750af042f7ef4f724306de029d18836c26c1765a54a6a3f094cbd23a7267ffa"],
        "its one crate, by its pin"
    );
    // zstd's destination laid over the root curl is compiled against, the
    // toolchain's, as it was built, nothing of it run; nothing over the
    // build environment.
    let zstd = (written.recipes.iter())
        .find(|recipe| recipe.name.as_str() == "zstd")
        .expect("zstd");
    let rooted = &curl.trees[atomos_recipe::plan::ROOT];
    for output in zstd.outputs.all() {
        let path = output.path.to_string();
        assert!(
            rooted.contains(path.trim_start_matches('/')),
            "{path} over curl's toolchain root"
        );
    }
    assert_eq!(
        (curl.laid.iter())
            .filter(|(path, access)| path == atomos_recipe::plan::ROOT || access.over())
            .collect::<Vec<_>>(),
        [
            &(atomos_recipe::plan::ROOT.to_owned(), Access::Linked),
            &(atomos_recipe::plan::ROOT.to_owned(), Access::Over),
        ],
        "a linked input is laid over the toolchain's root, where nothing runs, and only so"
    );

    let mut passes = 0;
    for title in builder.asked() {
        if written
            .recipes
            .iter()
            .any(|recipe| recipe.name.as_str() == title)
        {
            continue;
        }
        let handed = builder.handed_to(&title);
        if title.starts_with("the proof of ") {
            assert_eq!(
                (handed.release, handed.releases),
                (None, Vec::new()),
                "{title} builds no release"
            );
            continue;
        }
        match title.split_once(", ") {
            Some((recipe, _)) => {
                passes += 1;
                let own = format!("{recipe}.tar.gz");
                assert_eq!(handed.release.as_deref(), Some(own.as_str()), "{title}");
                assert_eq!(handed.releases, [own.as_str(), "beside.tar.xz"], "{title}");
            }
            None => assert_eq!(
                (handed.release, handed.releases),
                (None, Vec::new()),
                "{title} builds no release"
            ),
        }
    }
    assert!(passes > 0, "the toolchain's passes were handed theirs");
}

/// Roadmap M24.5 (requirement: the toolchain's root is held to naming
/// nothing of the environment it was built in before the store keeps it --
/// a root of the line's own files kept, one that names the environment's
/// tools refused, named by its file, and no recipe built in it; technique:
/// equivalence partitioning; oracle: the failure's node, cause and path,
/// and the stand-in's record).
#[test]
fn a_toolchain_that_names_its_environment_is_refused_before_it_is_kept() {
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let mut builder = Builder::new(&written.recipes);
    builder.passes_make = vec![("/usr/lib/notes.txt", b"made by the line")];
    let built = run_line(&written, &cache(directory.path()), &builder)
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    assert_eq!(
        built[&Item::Toolchain]
            .realised
            .destination
            .read("/usr/lib/notes.txt"),
        Some(&b"made by the line"[..]),
        "the last pass's root is the toolchain's"
    );

    let directory = tempfile::tempdir().expect("a directory");
    let mut builder = Builder::new(&written.recipes);
    builder.passes_make = vec![("/usr/lib/gcc/specs", b"-L/tools/lib -rpath /tools/lib")];
    match run_line(&written, &cache(directory.path()), &builder) {
        Err(Failure::Unmade {
            item: Item::Toolchain,
            cause,
        }) => assert!(
            matches!(&*cause, Unmade::Contaminated { path, .. } if path.ends_with("usr/lib/gcc/specs")),
            "{cause:?}"
        ),
        other => panic!("{other:?}"),
    }
    let asked = builder.asked();
    assert!(
        (written.recipes.iter())
            .all(|recipe| !asked.iter().any(|title| title == recipe.name.as_str())),
        "no recipe is built in it: {asked:?}"
    );
}

/// Roadmap M24.4 (requirement: what a node made comes back from the store
/// as it was made -- its record of its switches, and its debug information
/// with a hard link in it -- so that a person's build reads what the
/// release built; technique: the requirement's own scenario, one store
/// built into and then served from; oracle: the made and the kept trees
/// and record, equal).
#[test]
fn what_a_node_made_comes_back_from_the_store_as_it_was_made() {
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let mut builder = Builder::new(&written.recipes);
    builder.effective = Some(b"--disable-static\n");
    builder.debug_linked = true;
    let released = run_line(&written, &cache(directory.path()), &builder)
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));

    std::fs::write(directory.path().join(RECIPES_SERVED_ONLY), b"").expect("the flag");
    let builder = Builder::new(&written.recipes);
    let persons = run_line(&written, &cache(directory.path()), &builder)
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    let zstd = Item::Recipe("zstd".to_owned());
    let (made, kept) = (&released[&zstd].realised, &persons[&zstd].realised);
    assert_eq!(persons[&zstd].made, Made::Kept);
    assert_eq!(kept.effective.as_deref(), Some(&b"--disable-static\n"[..]));
    assert_eq!(kept.effective, made.effective);
    assert_eq!(
        kept.debug
            .entries()
            .get("usr/lib/debug/b.debug")
            .map(|entry| &entry.content),
        Some(&Content::HardLink("usr/lib/debug/a.debug".to_owned())),
        "the hard link kept as one"
    );
    assert_eq!(kept.debug.entries(), made.debug.entries());
    assert_eq!(kept.destination.entries(), made.destination.entries());
}

/// Roadmap M24.4 (requirement: an artefact is what its files hold -- a hard
/// link counts as the file it names, so that a tree and its copy whose
/// files are linked rather than copied are one artefact; technique: two
/// trees of the same files, one linked; oracle: their digests, equal, and
/// unequal to a tree whose second file differs).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_hard_link_is_the_file_it_names_in_an_artefact() {
    let mut copied = Rootfs::new();
    copied.write("/usr/lib/a", b"bytes", 0o755).expect("a file");
    copied.write("/usr/lib/b", b"bytes", 0o755).expect("a file");
    let mut linked = Rootfs::new();
    linked.write("/usr/lib/a", b"bytes", 0o755).expect("a file");
    linked
        .put(
            "/usr/lib/b",
            Entry {
                content: Content::HardLink("usr/lib/a".to_owned()),
                ..Entry::file(Vec::new(), 0o644)
            },
        )
        .expect("a hard link");
    let mut other = Rootfs::new();
    other.write("/usr/lib/a", b"bytes", 0o755).expect("a file");
    other.write("/usr/lib/b", b"other", 0o755).expect("a file");
    let digests = |tree: &Rootfs| line::artefact_of(tree).digests();
    assert_eq!(
        digests(&linked),
        digests(&copied),
        "the link is its file, mode and all"
    );
    assert_ne!(digests(&other), digests(&copied));

    // A hard link whose file was taken out of the tree since, or whose
    // name is now a directory's, names no file: the artefact holds nothing
    // for it.
    let mut alone = Rootfs::new();
    alone.write("/usr/lib/c", b"c", 0o644).expect("a file");
    let mut dangling = Rootfs::seeded(alone.entries().clone()).expect("a copy");
    dangling
        .write("/usr/lib/a", b"bytes", 0o755)
        .expect("a file");
    dangling
        .put(
            "/usr/lib/b",
            Entry {
                content: Content::HardLink("usr/lib/a".to_owned()),
                ..Entry::file(Vec::new(), 0o644)
            },
        )
        .expect("a hard link");
    let mut to_a_directory = Rootfs::seeded(dangling.entries().clone()).expect("a copy");
    dangling.remove("/usr/lib/a").expect("taken out");
    assert_eq!(digests(&dangling), digests(&alone), "a link to nothing");
    to_a_directory.remove("/usr/lib/a").expect("taken out");
    to_a_directory
        .put("/usr/lib/a", Entry::directory(0o755))
        .expect("a directory");
    let mut with_the_directory = Rootfs::seeded(alone.entries().clone()).expect("a copy");
    with_the_directory
        .put("/usr/lib/a", Entry::directory(0o755))
        .expect("a directory");
    assert_eq!(
        digests(&to_a_directory),
        digests(&with_the_directory),
        "a link to what is no file"
    );
}

/// Roadmap M24.4 (requirement: a node whose build ends without a result --
/// its thread unwinding -- ends the run as that node not made, rather than
/// leaving it waiting, and nothing that reads it starts; technique: fault
/// injection, the stand-in unwinding on one recipe; oracle: the failure's
/// node and cause, and the stand-in's record).
#[test]
fn a_build_that_unwinds_ends_the_run() {
    let mut written = written();
    let input: atomos_recipe::input::Inputs =
        atomos_yaml::read("- run: zstd\n  verified_in: [\"README:1\"]\n").expect("an input");
    (written.recipes.iter_mut())
        .find(|recipe| recipe.name.as_str() == "curl")
        .expect("curl")
        .inputs = input;
    let directory = tempfile::tempdir().expect("a directory");
    let mut builder = Builder::new(&written.recipes);
    builder.unwinding = Some("zstd");
    match run_line(&written, &cache(directory.path()), &builder) {
        Err(Failure::Unmade {
            item: Item::Recipe(name),
            cause,
        }) => {
            assert_eq!(name, "zstd");
            assert!(matches!(*cause, Unmade::Ended), "{cause:?}");
        }
        other => panic!("{other:?}"),
    }
    let asked = builder.asked();
    assert!(asked.iter().any(|title| title == "zstd"));
    assert!(
        !asked.iter().any(|title| title == "curl"),
        "what reads it never starts: {asked:?}"
    );
}

/// The paths of a tree `writes` makes, as a stand-in's build makes them.
fn paths_of(writes: &[(&str, &[u8])]) -> BTreeSet<String> {
    let mut tree = Rootfs::new();
    for (path, bytes) in writes {
        tree.write(path, bytes, 0o644).expect("a file");
    }
    tree.entries().keys().cloned().collect()
}

/// Verifies: REQ-BUILD-745. Technique: scenario. Oracle: specification.
///
/// Each proof of the line runs once every recipe it lays is built: its
/// programs compiled in the build environment, the official LLVM laid to
/// be run and the system -- the toolchain's root with the recipes' trees
/// laid over it -- not to be run; then run with that very system as the
/// sandbox's root, the programs compiled laid to be run; and kept. The
/// root and the recipes' trees are the built ones themselves, borrowed,
/// never a copy of their bytes.
#[test]
fn a_library_is_proved_in_the_system_its_recipes_lay() {
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let root: &[(&str, &[u8])] = &[("/usr/lib/libc.so.6", b"the root's own")];
    let mut builder = Builder::new(&written.recipes);
    builder.passes_make = root.to_vec();
    let built = run_line(&written, &cache(directory.path()), &builder)
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    let asked = builder.asked();
    let at = |title: &str| asked.iter().position(|asked| asked == title).expect(title);
    assert_eq!(
        written.proofs.len(),
        4,
        "glibc's, MPFR's, OpenSSL's and the line's Clang's"
    );
    let toolchain_root = std::ptr::from_ref(&built[&Item::Toolchain].realised.destination).addr();
    for proof in &written.proofs {
        let item = Item::Proof(proof.name.to_owned());
        assert_eq!(built[&item].made, Made::Built, "{item}");
        let (compiled, ran) = (format!("{item}, compiled"), format!("{item}, run"));
        assert!(at(&compiled) < at(&ran), "{item}: compiled, then run");
        for laid in proof.laid {
            assert!(at(laid) < at(&compiled), "{laid} built before {item}");
            assert_eq!(
                builder.handed_to(laid).pool,
                builder.handed_to(&compiled).pool,
                "the run's one job server: {laid}"
            );
        }
        let over = |at: &'static str| {
            proof
                .laid
                .iter()
                .map(move |_| (at.to_owned(), Access::Over))
        };
        let compiling = builder.handed_to(&compiled);
        assert_eq!(
            compiling.laid,
            [
                ("/opt/llvm".to_owned(), Access::Run),
                ("/system".to_owned(), Access::Linked)
            ]
            .into_iter()
            .chain(over("/system"))
            .collect::<Vec<_>>(),
            "{item}"
        );
        let running = builder.handed_to(&ran);
        assert_eq!(
            running.laid,
            over("/")
                .chain([("/programs".to_owned(), Access::Run)])
                .collect::<Vec<_>>(),
            "{item}"
        );
        // On the one token a proof holds, of the run's one job server.
        assert_eq!(compiling.pool, running.pool, "{item}");
        // The toolchain's root and each recipe's tree as built, borrowed:
        // the system is laid by the sandbox, never put together as a copy.
        let destinations: Vec<usize> = (proof.laid.iter())
            .map(|laid| {
                let made = &built[&Item::Recipe((*laid).to_owned())];
                std::ptr::from_ref(&made.realised.destination).addr()
            })
            .collect();
        assert_eq!(running.root_at, toolchain_root, "{item}");
        assert_eq!(compiling.laid_at[1], toolchain_root, "{item}");
        assert_eq!(compiling.laid_at[2..], destinations, "{item}");
        assert_eq!(
            running.laid_at[..destinations.len()],
            destinations,
            "{item}"
        );
        assert_eq!(
            running.trees["/programs"],
            BTreeSet::from([format!("{item} programs")]),
            "{item}: run what was compiled, and nothing else"
        );
        let system = &compiling.trees["/system"];
        assert_eq!(
            &running.root, system,
            "{item}: run in the system compiled against"
        );
        assert!(
            system.is_superset(&paths_of(root)),
            "{item}: the toolchain's root"
        );
        for laid in proof.laid {
            let recipe = (written.recipes.iter())
                .find(|recipe| recipe.name.as_str() == *laid)
                .expect("a recipe of the line");
            for output in recipe.outputs.all() {
                let path = output.path.to_string();
                assert!(
                    system.contains(path.trim_start_matches('/')),
                    "{item}: {laid}'s {path}"
                );
            }
        }
        if proof.laid.is_empty() {
            assert_eq!(system, &paths_of(root), "{item}: the root alone");
        }
    }
}

/// Verifies: REQ-BUILD-745. Technique: partition, fault-injection. Oracle: specification.
///
/// A proof whose programs do not compile, or one of which fails when run,
/// fails the line's run, named by its library and the plan that failed;
/// a program not compiled is never run, and every recipe is built all the
/// same: the builds go on beside a proof.
#[test]
fn a_proof_that_fails_ends_the_run_named_by_its_library() {
    let written = written();
    for (library, plan) in [("glibc", "compiled"), ("mpfr", "run")] {
        let directory = tempfile::tempdir().expect("a directory");
        let failing = format!("the proof of {library}, {plan}");
        let mut builder = Builder::new(&written.recipes);
        builder.failing = Some(&failing);
        match run_line(&written, &cache(directory.path()), &builder) {
            Err(Failure::Unmade {
                item: Item::Proof(name),
                cause,
            }) => {
                assert_eq!(name, library);
                assert!(
                    matches!(&*cause, Unmade::Sandbox { step, .. } if *step == failing),
                    "{cause:?}"
                );
            }
            other => panic!("{other:?}"),
        }
        if plan == "compiled" {
            let ran = format!("the proof of {library}, run");
            assert!(!builder.asked().contains(&ran), "{ran} never started");
        }
        let asked = builder.asked();
        for recipe in &written.recipes {
            assert!(
                asked.iter().any(|title| title == recipe.name.as_str()),
                "{} built though the proof of {library} failed",
                recipe.name
            );
        }
    }
}

/// Verifies: REQ-BUILD-746. Technique: metamorphic. Oracle: relation.
///
/// A proof is keyed apart from every build: a recipe it lays built into
/// other bytes keys it anew, and nothing else does -- the proofs that lay
/// nothing of it keep their keys -- and a line run again as it was runs no
/// proof again.
#[test]
fn a_proof_is_keyed_by_what_it_lays_and_run_again_only_then() {
    let written = written();
    let mut keyed = Vec::new();
    for salt in ["", " built again"] {
        let directory = tempfile::tempdir().expect("a directory");
        let mut builder = Builder::new(&written.recipes);
        builder.salted.insert("mpfr", salt);
        let built = run_line(&written, &cache(directory.path()), &builder)
            .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
        let builder = Builder::new(&written.recipes);
        let again = run_line(&written, &cache(directory.path()), &builder)
            .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
        assert!(builder.asked().is_empty(), "nothing built or run again");
        assert!(again.values().all(|made| made.made == Made::Kept));
        assert_eq!(keys(&again), keys(&built));
        keyed.push(keys(&built));
    }
    let (first, second) = (&keyed[0], &keyed[1]);
    assert_ne!(
        first["the proof of mpfr"], second["the proof of mpfr"],
        "keyed by what it lays"
    );
    for other in [
        "the proof of glibc",
        "the proof of openssl",
        "the proof of clang",
    ] {
        assert_eq!(first[other], second[other], "{other}");
    }
}

/// Verifies: REQ-BUILD-745. Technique: partition. Oracle: specification.
///
/// A proof's system lays no path twice: a file the toolchain's root holds
/// and a recipe it lays holds too refuses the proof before anything is
/// compiled, naming the path and the recipe; directories both hold are
/// one directory.
#[test]
fn a_proof_s_system_refuses_a_path_laid_twice() {
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let mut builder = Builder::new(&written.recipes);
    builder.passes_make = vec![("/usr/lib/libmpfr.so.6.2.2", b"the root's own")];
    // Refused where the path is first laid twice: by the proof's system, or
    // by the door of the one root of a build that links mpfr (MPFI, Giac),
    // laying it over the toolchain's root -- whichever the run reaches first.
    match run_line(&written, &cache(directory.path()), &builder) {
        Err(Failure::Unmade {
            item: Item::Proof(name),
            cause,
        }) => {
            assert_eq!(name, "mpfr");
            assert!(
                matches!(&*cause, Unmade::Overlaid { path, recipe }
                    if path == "usr/lib/libmpfr.so.6.2.2" && recipe == "mpfr"),
                "{cause:?}"
            );
        }
        Err(Failure::Unmade {
            item: Item::Recipe(name),
            cause,
        }) if name == "mpfi" || name == "giac" => {
            assert!(
                matches!(&*cause, Unmade::OverRoot { path, recipe }
                    if path == "usr/lib/libmpfr.so.6.2.2" && recipe == "mpfr"),
                "{cause:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(
        !builder
            .asked()
            .iter()
            .any(|title| title.starts_with("the proof of mpfr")),
        "nothing compiled"
    );
}

/// The libraries the test environment's compilers link with of their own
/// runtime, as a Debian environment's Clang does its C++ library.
const ENVIRONMENT_RUNTIME: &[&str] = &["libstdc++.so.6"];

/// A part of the line, `names` and what they read, built on the test's
/// grounds by `builder` with `compiler` as its compilers' identity, no
/// release fetched.
fn part_of_the_line(
    written: &Written,
    names: &[&str],
    compiler: [u8; 32],
    cache: &Cache,
    builder: &Builder<'_>,
) -> Result<line::Built, Failure> {
    part_with_runtime(
        written,
        (names, compiler),
        cache,
        builder,
        ENVIRONMENT_RUNTIME,
    )
}

/// [`part_of_the_line`], its environment's compilers linking with
/// `runtime` of their own.
fn part_with_runtime(
    written: &Written,
    (names, compiler): (&[&str], [u8; 32]),
    cache: &Cache,
    builder: &Builder<'_>,
    runtime: &[&str],
) -> Result<line::Built, Failure> {
    let (environment, llvm) = (Rootfs::new(), Rootfs::new());
    let tokens = tempfile::tempdir().expect("a directory");
    let pool = pool_in(tokens.path(), 16);
    line::part(
        written.definition(),
        names,
        &line::Alone {
            environment: &environment,
            llvm: &llvm,
            llvm_at: "usr/lib/llvm-19",
            runtime,
            digests: Environment {
                output: [1; 32],
                description: [2; 32],
            },
            compiler,
            pool: &pool,
        },
        cache,
        &|_| Ok(releasing(Vec::new())),
        &|realisation: &Realisation<'_>| builder.realise(realisation),
    )
}

/// Roadmap M24.8 (requirement: a part of the line -- FFmpeg and every
/// recipe it reads -- is built without the toolchain, each recipe once and
/// after every recipe it reads, laid each input where its key says and no
/// toolchain's root, and keyed apart from the line by its compiler;
/// technique: the line's own FFmpeg, a stand-in sandbox, and the same part
/// built twice with two compilers; oracle: the recipes' declared inputs,
/// read independently here).
#[test]
fn a_part_of_the_line_is_built_after_what_it_reads_without_the_toolchain() {
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let store = cache(directory.path());
    let builder = Builder::new(&written.recipes);
    let built = part_of_the_line(&written, &["ffmpeg"], [9; 32], &store, &builder)
        .expect("the part is built");
    let asked = builder.asked();
    // What FFmpeg reads, and what that reads, by the recipes' own data.
    let recipe = |name: &str| {
        (written.recipes.iter())
            .find(|recipe| recipe.name.as_str() == name)
            .unwrap_or_else(|| panic!("{name} is a recipe"))
    };
    let mut closure = vec!["ffmpeg".to_owned()];
    let mut at = 0;
    while let Some(name) = closure.get(at).cloned() {
        for input in &recipe(&name).inputs {
            if !closure.iter().any(|known| known == input.recipe.as_str()) {
                closure.push(input.recipe.to_string());
            }
        }
        at += 1;
    }
    let mut sorted = asked.clone();
    sorted.sort();
    closure.sort();
    assert_eq!(sorted, closure, "each recipe of the closure once, no pass");
    assert!(closure.len() > 2, "FFmpeg reads others: {closure:?}");
    assert_eq!(asked.last().map(String::as_str), Some("ffmpeg"));
    let position = |name: &str| {
        (asked.iter())
            .position(|title| title == name)
            .unwrap_or_else(|| panic!("{name} is built"))
    };
    // What each recipe of the part reads, in turn, through `link` ways: its
    // root holds the outputs of each, at the paths they were built for -- libvorbis's
    // libogg in FFmpeg's, whose `.pc` FFmpeg's configure reads through
    // `vorbis.pc`, and libdrm's headers in libva's.
    let linked = |name: &str| -> Vec<String> {
        (recipe(name).inputs.iter())
            .filter(|input| input.used == Use::Link)
            .map(|input| input.recipe.to_string())
            .collect()
    };
    let reads = |name: &str| {
        let mut read: Vec<String> = Vec::new();
        let mut walk = linked(name);
        while let Some(next) = walk.pop() {
            if !read.contains(&next) {
                walk.extend(linked(&next));
                read.push(next);
            }
        }
        read
    };
    for name in &asked {
        for input in &recipe(name).inputs {
            assert!(
                position(input.recipe.as_str()) < position(name),
                "{name} after {}",
                input.recipe
            );
        }
        assert!(
            !(builder.handed_to(name).laid.iter())
                .any(|(path, _)| path == atomos_recipe::plan::ROOT),
            "{name} is built against its environment, laid no root"
        );
        laid_as_its_key_says(
            &written.recipes,
            name,
            &builder.handed_to(name),
            &reads(name),
        );
    }
    assert!(reads("ffmpeg").contains(&"libogg".to_owned()));
    assert!(
        (recipe("dav1d").inputs.iter()).any(|input| input.used == Use::Run),
        "a recipe of the part runs an input: the line's ninja"
    );
    for (name, path) in [
        ("ffmpeg", "usr/lib/pkgconfig/ogg.pc"),
        ("libva", "usr/include/libdrm"),
    ] {
        assert!(
            builder.handed_to(name).root.contains(path),
            "{name}: {path}"
        );
    }
    let mut names: Vec<String> = keys(&built).into_keys().collect();
    names.sort();
    assert_eq!(names, closure);
    // Another compiler, another key for every recipe.
    let other = Builder::new(&written.recipes);
    let again = part_of_the_line(&written, &["ffmpeg"], [8; 32], &store, &other)
        .expect("the part is built");
    for (name, key) in keys(&built) {
        assert_ne!(keys(&again).get(&name), Some(&key), "{name}");
    }
    // Every destination of the part as one tree: each recipe's declared
    // outputs, the directories they share once.
    let tree = line::destinations(&built).expect("one tree");
    for name in &closure {
        for output in recipe(name).outputs.all() {
            let path = output.path.to_string();
            assert!(tree.exists(&path), "{name}'s {path}");
        }
    }
}

/// Whether `name`, among `recipes`, was laid as its key says: its one root,
/// `handed`'s, holds the outputs of each recipe of its closure, `reads`;
/// and each `run` input is laid at its own place, and no output of it, nor
/// of any recipe it reads in turn, lies in that root but where the closure
/// lays the same path (the coordinator's ruling of 2027-01-01 on
/// oneinputroot's lay on cut 8).
fn laid_as_its_key_says(recipes: &[Recipe], name: &str, handed: &Handed, reads: &[String]) {
    let recipe = |name: &str| {
        (recipes.iter())
            .find(|recipe| recipe.name.as_str() == name)
            .unwrap_or_else(|| panic!("{name} is a recipe"))
    };
    for read in reads {
        for output in recipe(read).outputs.all() {
            let path = output.path.to_string();
            assert!(
                handed.root.contains(path.trim_start_matches('/')),
                "{name}'s root holds {read}'s {path}"
            );
        }
    }
    for input in (recipe(name).inputs.iter()).filter(|input| input.used == Use::Run) {
        let place = format!("/inputs/{}", input.recipe);
        assert!(
            handed.laid.iter().any(|(path, _)| *path == place),
            "{name} lays {place}"
        );
        // The run input and every recipe it reads in turn, by any way.
        let mut ran = vec![input.recipe.to_string()];
        let mut at = 0;
        while let Some(next) = ran.get(at).cloned() {
            for further in &recipe(&next).inputs {
                if !ran.iter().any(|known| known == further.recipe.as_str()) {
                    ran.push(further.recipe.to_string());
                }
            }
            at += 1;
        }
        for of in &ran {
            for output in recipe(of).outputs.all() {
                let path = output.path.to_string();
                let closure_lays = (reads.iter()).any(|read| {
                    (recipe(read).outputs.all()).any(|other| other.path == output.path)
                });
                assert!(
                    closure_lays || !handed.root.contains(path.trim_start_matches('/')),
                    "{name}'s root holds {of}'s {path}, read by its run input {}",
                    input.recipe
                );
            }
        }
    }
}

/// Verifies: REQ-BUILD-704. Technique: a breaker. Oracle: specification.
///
/// Brief 00-oneinputroot (requirement: libva is built against libdrm, whose
/// `.pc` says `-I${includedir}/libdrm` with `includedir=/usr/include`): laid
/// in one root, libva's root holds `/usr/include/libdrm/drm.h` where the
/// `.pc` names it; the same destination laid as the line laid an input
/// before, at a place of its own (`/inputs/libdrm`, linked), leaves that
/// path out of libva's root -- the stand-in of the failure mediacodec
/// measured on a VM on 2026-12-30, libva's build finding no `drm.h`, which
/// the coordinator's answer to it sent to this brief.
#[test]
fn libdrm_at_a_place_of_its_own_leaves_libva_without_the_header_its_pc_names() {
    const DRM_H: &str = "usr/include/libdrm/drm.h";
    let written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let mut builder = Builder::new(&written.recipes);
    builder
        .adding
        .insert("libdrm", ("/usr/include/libdrm/drm.h", b"/* drm.h */\n"));
    let built = part_of_the_line(
        &written,
        &["libva"],
        [9; 32],
        &cache(directory.path()),
        &builder,
    )
    .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    assert!(builder.handed_to("libva").root.contains(DRM_H), "one root");
    // The breaker: libdrm's destination laid at a place of its own.
    let libdrm = &built[&Item::Recipe("libdrm".to_owned())]
        .realised
        .destination;
    let libva = (written.recipes.iter())
        .find(|recipe| recipe.name.as_str() == "libva")
        .expect("libva");
    let plan = atomos_recipe::plan::plan(libva, &atomos_recipe::BASE);
    let environment = Rootfs::new();
    let before = Builder::new(&written.recipes);
    let tokens = tempfile::tempdir().expect("a directory");
    let pool = pool_in(tokens.path(), 1);
    before
        .realise(&Realisation {
            recipe: "libva",
            root: &environment,
            plan: &plan,
            release: None,
            releases: &[],
            certificate: None,
            crates: &[],
            laid: &[sandbox::Laid {
                path: "/inputs/libdrm",
                tree: libdrm,
                access: Access::Linked,
            }],
            pool: &pool,
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let handed = before.handed_to("libva");
    assert!(!handed.root.contains(DRM_H), "{:?}", handed.root);
    assert!(
        handed.trees["/inputs/libdrm"].contains(DRM_H),
        "laid, at a place of its own"
    );
}

/// Roadmap M24.8 (requirement: a part's destinations are one tree, one
/// recipe never hiding another's file, and none laying a unit; technique:
/// two results sharing a directory beside the toolchain's, which lays
/// nothing of a part, then a third laying a file of the first alike, then
/// a fourth laying it otherwise, then one laying a unit as a package's tree
/// may; oracle: the paths written here).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a recipe's destination is a package's own tree, holding its units as a package does (ci/owners.tsv)"
)]
fn a_file_two_recipes_of_a_part_lay_is_refused_and_a_shared_directory_is_one() {
    let made = |path: &str, bytes: &[u8]| {
        let mut destination = Rootfs::payload();
        destination.write(path, bytes, 0o644).expect("a file");
        line::Made {
            under: [0; 32],
            digests: line::artefact_of(&destination).digests(),
            made: Made::Built,
            unmarked: Vec::new(),
            realised: std::sync::Arc::new(Realised {
                destination,
                debug: Rootfs::new(),
                effective: None,
                carried: BTreeMap::new(),
            }),
            tagged: String::new(),
            environment_runtime: Vec::new(),
        }
    };
    let mut built = line::Built::from([
        (
            Item::Recipe("opus".to_owned()),
            made("/usr/include/opus/opus.h", b"opus"),
        ),
        (
            Item::Recipe("libogg".to_owned()),
            made("/usr/include/ogg/ogg.h", b"ogg"),
        ),
        (
            Item::Toolchain,
            made("/usr/include/ogg/ogg.h", b"the toolchain's"),
        ),
    ]);
    let tree = line::destinations(&built).expect("one tree");
    assert_eq!(tree.read("/usr/include/opus/opus.h"), Some(&b"opus"[..]));
    assert_eq!(
        tree.read("/usr/include/ogg/ogg.h"),
        Some(&b"ogg"[..]),
        "the toolchain lays nothing of a part"
    );
    assert!(matches!(
        tree.entry("/usr/include").map(|entry| &entry.content),
        Some(Content::Directory)
    ));
    built.insert(
        Item::Recipe("libtheora".to_owned()),
        made("/usr/include/ogg/ogg.h", b"ogg"),
    );
    let tree = line::destinations(&built).expect("the same file twice is one");
    assert_eq!(tree.read("/usr/include/ogg/ogg.h"), Some(&b"ogg"[..]));
    built.insert(
        Item::Recipe("libvorbis".to_owned()),
        made("/usr/include/ogg/ogg.h", b"another"),
    );
    let refused = line::destinations(&built).expect_err("another file at one path");
    assert!(
        matches!(&refused, line::Unjoined::Twice { path, first, second }
            if path == "usr/include/ogg/ogg.h" && first == "libogg" && second == "libvorbis"),
        "{refused:?}"
    );
    assert_eq!(
        refused.to_string(),
        "/usr/include/ogg/ogg.h is laid by libogg and by libvorbis, otherwise"
    );
    let unit = BTreeMap::from([(
        Item::Recipe("libdrm".to_owned()),
        made("/usr/lib/systemd/system/a.service", b"[Unit]\n"),
    )]);
    assert!(matches!(
        line::destinations(&unit),
        Err(line::Unjoined::Tree(_))
    ));
}

/// Verifies: REQ-BUILD-704. Technique: partition. Oracle: specification.
///
/// Brief 00-oneinputroot (requirement: what a recipe links is its own
/// declared input -- a library its build made that needs a library of an
/// input's input it does not declare is refused by name, the recipe, the
/// file, the library and the input whose it is, before the store keeps it;
/// one of no recipe of its closure is refused as nobody's; declared, it
/// passes; technique: the line's own FFmpeg, its libavcodec made by the
/// stand-in to need libogg's library, which FFmpeg reads through
/// libvorbis; oracle: the failure's parts, and the recipes' data).
#[test]
fn a_library_needing_an_input_s_input_is_refused_until_it_is_declared() {
    const LIBAVCODEC: &str = "/usr/lib/libavcodec.so.63.24.100";
    let mut written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let store = cache(directory.path());
    let refused = |written: &Written, library: &str| {
        let mut builder = Builder::new(&written.recipes);
        builder.needing.insert("ffmpeg", (LIBAVCODEC, library));
        match part_of_the_line(written, &["ffmpeg"], [9; 32], &store, &builder) {
            Err(Failure::Unmade {
                item: Item::Recipe(name),
                cause,
            }) if name == "ffmpeg" => *cause,
            other => panic!("{other:?}"),
        }
    };
    let undeclared = refused(&written, "libogg.so.0");
    assert!(
        matches!(&undeclared, Unmade::Undeclared { file, library, whose: line::Whose::Input(input) }
            if file == LIBAVCODEC.trim_start_matches('/') && library == "libogg.so.0" && input == "libogg"),
        "{undeclared:?}"
    );
    assert_eq!(
        undeclared.to_string(),
        "/usr/lib/libavcodec.so.63.24.100 needs libogg.so.0, a library of libogg, which the \
         recipe reads through its inputs and does not declare as its input"
    );
    let nobody = refused(&written, "libnothing.so.1");
    assert!(
        matches!(
            &nobody,
            Unmade::Undeclared {
                whose: line::Whose::Nobody,
                ..
            }
        ),
        "{nobody:?}"
    );
    assert_eq!(
        nobody.to_string(),
        "/usr/lib/libavcodec.so.63.24.100 needs libnothing.so.1, which no input it declares, \
         the toolchain's root nor the recipe itself lays"
    );
    // Declared, FFmpeg's libavcodec links libogg's library as its own input.
    let ffmpeg = (written.recipes.iter_mut())
        .find(|recipe| recipe.name.as_str() == "ffmpeg")
        .expect("FFmpeg");
    let mut inputs: String = (ffmpeg.inputs.iter())
        .map(|input| {
            format!(
                "- {}: {}\n  verified_in: [\"configure:1\"]\n",
                input.used.word(),
                input.recipe
            )
        })
        .collect::<Vec<String>>()
        .concat();
    inputs.push_str("- link: libogg\n  verified_in: [\"configure:1\"]\n");
    ffmpeg.inputs = atomos_yaml::read(&inputs).expect("its inputs");
    // A library of the toolchain's root, and one of its own, too. Each in
    // a store of its own: what a store keeps is never checked again.
    for library in ["libogg.so.0", "libc.so.6", "libavutil.so.61"] {
        let directory = tempfile::tempdir().expect("a directory");
        let store = cache(directory.path());
        let mut builder = Builder::new(&written.recipes);
        builder.needing.insert("ffmpeg", (LIBAVCODEC, library));
        let built = part_of_the_line(&written, &["ffmpeg"], [9; 32], &store, &builder)
            .unwrap_or_else(|failure| panic!("{library}: {}", atomos_error::said(&failure)));
        assert_eq!(
            built[&Item::Recipe("ffmpeg".to_owned())].made,
            Made::Built,
            "{library}"
        );
    }
}

/// Verifies: REQ-BUILD-704. Technique: a breaker. Oracle: specification.
///
/// Brief 00-oneinputroot (requirement: a library a recipe built needs only
/// its own, its declared inputs' and its root's): a part's root is its
/// environment, whose compilers link a C++ program with their own C++
/// library -- Debian's Clang `libstdc++.so.6`, where the line's root
/// ships `libc++.so.1` -- as `OpenH264`'s library needed it in the sweep of
/// the review's fix round 1 (2026-12-31). The environment's runtime named,
/// it passes, and each result records it, kept and given back; named none,
/// the same library is refused as nobody's.
#[test]
fn a_library_needing_the_environment_s_cxx_runtime_passes_only_where_it_is_named() {
    const LIBAVCODEC: &str = "/usr/lib/libavcodec.so.63.24.100";
    let written = written();
    let mut builder = Builder::new(&written.recipes);
    builder
        .needing
        .insert("ffmpeg", (LIBAVCODEC, "libstdc++.so.6"));
    let directory = tempfile::tempdir().expect("a directory");
    let refused = part_with_runtime(
        &written,
        (&["ffmpeg"], [9; 32]),
        &cache(directory.path()),
        &builder,
        &[],
    );
    match refused {
        Err(Failure::Unmade { item, cause }) => {
            assert_eq!(item, Item::Recipe("ffmpeg".to_owned()));
            assert!(
                matches!(&*cause, Unmade::Undeclared { library, whose: line::Whose::Nobody, .. }
                    if library == "libstdc++.so.6"),
                "{cause:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    let directory = tempfile::tempdir().expect("a directory");
    let store = cache(directory.path());
    let built = part_with_runtime(
        &written,
        (&["ffmpeg"], [9; 32]),
        &store,
        &builder,
        &["libstdc++.so.6"],
    )
    .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    assert_eq!(built[&Item::Recipe("ffmpeg".to_owned())].made, Made::Built);
    // Each result records it was built in Debian's environment, and so does
    // what the store gives back of it (the coordinator's ruling of
    // 2026-12-31 on the runtime, bound 2); none built with no runtime does.
    let again = part_with_runtime(
        &written,
        (&["ffmpeg"], [9; 32]),
        &store,
        &builder,
        &["libstdc++.so.6"],
    )
    .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    for made in built.values().chain(again.values()) {
        assert_eq!(made.environment_runtime, ["libstdc++.so.6"]);
    }
    assert!(again.values().all(|made| made.made == Made::Kept));
    let plain = Builder::new(&written.recipes);
    let directory = tempfile::tempdir().expect("a directory");
    let line_s = part_with_runtime(
        &written,
        (&["libogg"], [9; 32]),
        &cache(directory.path()),
        &plain,
        &[],
    )
    .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
    assert!(
        line_s
            .values()
            .all(|made| made.environment_runtime.is_empty())
    );
}

/// Roadmap M24.8 (requirement: a part names recipes of the line, and the
/// line's recipes are no circle; technique: a name of no recipe, an input
/// of none, and two recipes made to read each other; oracle: the failures
/// `line::planned` gives for the same faults).
#[test]
fn a_part_of_no_recipe_or_of_a_circle_is_refused_before_anything_is_built() {
    let input = |name: &str| -> atomos_recipe::input::Inputs {
        atomos_yaml::read(&format!("- link: {name}\n  verified_in: [\"README:1\"]\n"))
            .expect("an input")
    };
    let mut written = written();
    let directory = tempfile::tempdir().expect("a directory");
    let store = cache(directory.path());
    let builder = Builder::new(&written.recipes);
    assert!(matches!(
        part_of_the_line(&written, &["no-such-recipe"], [9; 32], &store, &builder),
        Err(Failure::Unknown(name)) if name == "no-such-recipe"
    ));
    let set = |written: &mut Written, reader: &str, read: &str| {
        (written.recipes.iter_mut())
            .find(|recipe| recipe.name.as_str() == reader)
            .expect("a recipe")
            .inputs = input(read);
    };
    set(&mut written, "libogg", "no-such-recipe");
    let builder = Builder::new(&written.recipes);
    assert!(matches!(
        part_of_the_line(&written, &["libvorbis"], [9; 32], &store, &builder),
        Err(Failure::Unknown(name)) if name == "no-such-recipe"
    ));
    set(&mut written, "libogg", "libvorbis");
    let builder = Builder::new(&written.recipes);
    match part_of_the_line(&written, &["libvorbis"], [9; 32], &store, &builder) {
        Err(Failure::Cyclic(name)) => assert_eq!(name, "libvorbis"),
        other => panic!("{other:?}"),
    }
    assert!(builder.asked().is_empty(), "{:?}", builder.asked());
}
