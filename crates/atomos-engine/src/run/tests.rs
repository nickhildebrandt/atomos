// SPDX-License-Identifier: Apache-2.0

//! What a build gives its steps' programs in place of a network (§15.5).
#![expect(
    clippy::disallowed_methods,
    reason = "made here: the tests of what a build gives its programs run the dpkg step and a recipe through it (§7a rule 17)"
)]

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_modulekit::build::Build;
use atomos_modulekit::download::{Downloads, Entry, Laid, Pin, Wanted as WantedDownload};
use atomos_modulekit::facility::{self, Facility};
use atomos_modulekit::limit::Limit;
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::packages::{Installation, VARIABLES};
use atomos_modulekit::recipes::{OpenZfs, Recipe, XdpIngress};
use atomos_modulekit::room::Room;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Grant, Holder, Refusal, SOURCE_DATE_EPOCH, Sandbox, Wanted};
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;
use atomos_modulekit::written::Written;

use super::{Supplied, Supplies, Unadmitted, Watched};
use crate::index::Catalogue;
use crate::manifest::digest;

/// A sandbox that keeps the programs it was asked to run, and under whose
/// grant.
#[derive(Default)]
struct Answering {
    ran: Mutex<Vec<(Holder, Vec<String>)>>,
    given: Mutex<Vec<BTreeMap<String, String>>>,
    /// The room each grant it was lent to run came with.
    rooms: Mutex<Vec<Option<Room>>>,
}

impl Sandbox for Answering {
    fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        self.rooms
            .lock()
            .expect("held by nobody")
            .push(grant.room());
        let commands = grant.commands();
        let environment = grant.variables();
        self.ran.lock().expect("held by nobody").extend(
            commands
                .iter()
                .map(|command| (grant.holder(), command.clone())),
        );
        self.given
            .lock()
            .expect("held by nobody")
            .push(environment.clone());
        Ok(())
    }
    /// The grant's commands kept as a run's, under its holder, and its
    /// variables as given: nothing built.
    fn build(&self, _: &facility::Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
        self.ran.lock().expect("held by nobody").extend(
            grant
                .commands()
                .iter()
                .map(|command| (grant.holder(), command.clone())),
        );
        self.given
            .lock()
            .expect("held by nobody")
            .push(grant.variables().clone());
        Ok(Rootfs::new())
    }
    fn running(&self, with: &mut dyn FnMut(&[u32])) {
        with(&[41, 42]);
    }
}

/// A recipe whose programs are given a moment of their own, zero.
const DATED_BY_ITSELF: OpenZfs<'static> = OpenZfs {
    tarball: "r.tar.gz",
    unpacked: "r",
    aside: "modules",
    kernel_modules: &["m"],
    headers: Some(("/common", "/object")),
    runtime: "r",
    released: 0,
};

/// A recipe whose programs are given no moment of their own.
const UNDATED: XdpIngress<'static> = XdpIngress {
    compiler: "clang-19",
    source: "s.c",
    object: "s.o",
};

/// A recipe a step builds reaches the sandbox the environment is laid
/// in through the facility's door, every command under the build
/// facility's grant, its programs stamping the archive's moment as a
/// run's do, and leaves the step unmarked: its programs wrote nothing of
/// the image, so the step is held to what it declares it writes
/// (requirement M24.6, a recipe built through the facility; CONTRIBUTING
/// §15.11; Q-277, Q-106; technique: one path per wrapper -- the
/// facility, the environment's sandbox, the build's; oracle: what the
/// sandbox was given, under whose grant, and the step's mark).
#[test]
fn a_recipe_is_built_under_the_facility_s_grant_stamped_leaving_the_step_unmarked() {
    let answering = Answering::default();
    let fetch = |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(Vec::new()) };
    let catalogue = catalogue();
    let usage = atomos_cache::usage::Usage::new();
    let universe = crate::resolve::Universe::of(&catalogue);
    let dated = || Supplies {
        catalogue: &catalogue,
        universe: &universe,
        fetch: &fetch,
        epoch: Some(1_796_774_400),
        admitted: None,
        recipes: None,
        downloads: None,
        usage: &usage,
    };
    let watched = Watched {
        module: ModuleId::new("zfs"),
        supplied: Supplied {
            sandbox: &answering,
            supplies: None,
            room: None,
        },
        used: AtomicBool::new(false),
        environment: Some(Unadmitted {
            sandbox: &answering,
            supplies: dated(),
            room: None,
        }),
        downloads: &[],
    };
    let facility: &dyn Facility = &watched;
    let root = Rootfs::new();
    let over = facility::Recipe {
        root: &root,
        sources: &[],
        declared: &BTreeMap::new(),
    };
    // Ordering: Relaxed -- a mark that publishes no data, read on the thread that made
    // it, before anything borrowed `watched`.
    assert!(!watched.used.load(Ordering::Relaxed));
    let built = UNDATED.build(facility, &over).expect("built");
    assert!(built.entries().is_empty());
    // Ordering: Relaxed -- a mark that publishes no data; every store happened on this
    // thread, or on one that borrowed `watched` and so ended before `build` returned.
    assert!(
        !watched.used.load(Ordering::Relaxed),
        "no program of the step's ran over the image"
    );
    // A recipe's own moment stands, as a step's does.
    DATED_BY_ITSELF.build(facility, &over).expect("built");
    let commands = |recipe: Recipe<'_>| {
        (recipe.commands().expect("its commands").into_iter())
            .map(|command| (Holder::BuildFacility, command))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        answering.ran.lock().expect("held by nobody").as_slice(),
        [
            commands(Recipe::XdpIngress(UNDATED)),
            commands(Recipe::OpenZfs(DATED_BY_ITSELF))
        ]
        .concat()
    );
    let mut stamped = Recipe::XdpIngress(UNDATED).variables();
    stamped.insert(SOURCE_DATE_EPOCH.to_owned(), "1796774400".to_owned());
    assert_eq!(
        answering.given.lock().expect("held by nobody").as_slice(),
        [stamped, Recipe::OpenZfs(DATED_BY_ITSELF).variables()]
    );
}

#[test]
fn a_build_that_gives_no_recipe_lays_no_environment_for_one() {
    // The build's own facility, where the build gives no step anything
    // to build from source with: the environment refused by the build's
    // name, nothing laid and nothing run.
    let answering = Answering::default();
    let facility: &dyn Facility = &Supplied {
        sandbox: &answering,
        supplies: None,
        room: None,
    };
    let refused = facility
        .kept_environment((&["make".to_owned()][..], &[][..]), &|_, _, _| {
            panic!("laid without a recipe's supplies")
        })
        .expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("this build gives no step anything to build from source with"),
        "{said}"
    );
    assert!(answering.ran.lock().expect("held by nobody").is_empty());
}

/// Verifies: Q-308. Technique: partition (room, none; image, environment). Oracle: specification (the room the step declared).
/// Every run held to its step's room: what a step runs, in the image or in
/// the environment the facility gives it, reaches the sandbox under the
/// step's room, dated as before; a sandbox lent no room lends none.
#[test]
fn every_program_a_step_runs_is_held_to_its_step_s_room() {
    let answering = Answering::default();
    let room = Room::mebibytes(64, 4096);
    let fetch = |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(Vec::new()) };
    let catalogue = catalogue();
    let dated = Supplies {
        catalogue: &catalogue,
        universe: &crate::resolve::Universe::of(&catalogue),
        fetch: &fetch,
        epoch: Some(1_796_774_400),
        admitted: None,
        recipes: None,
        downloads: None,
        usage: &atomos_cache::usage::Usage::new(),
    };
    let mut image = Rootfs::new();
    let held = Supplied {
        sandbox: &answering,
        supplies: Some(&dated),
        room: Some(room),
    };
    Installation::default()
        .installed(&held, &mut image)
        .expect("ran");
    let environment = super::Unadmitted {
        sandbox: &answering,
        supplies: Supplies {
            admitted: None,
            ..dated
        },
        room: Some(room),
    };
    Installation::default()
        .installed(&environment, &mut image)
        .expect("ran");
    let unheld = Supplied {
        sandbox: &answering,
        supplies: None,
        room: None,
    };
    Installation::default()
        .installed(&unheld, &mut image)
        .expect("ran");
    assert_eq!(
        answering.rooms.lock().expect("held by nobody").as_slice(),
        [Some(room), Some(room), None]
    );
    assert_eq!(
        answering.given.lock().expect("held by nobody")[0].get(SOURCE_DATE_EPOCH),
        Some(&"1796774400".to_owned()),
        "and dated as every grant is"
    );
}

#[test]
fn every_program_is_given_the_archive_s_moment_unless_its_step_gives_one() {
    // Q-277: the date of the release's own suite, as SOURCE_DATE_EPOCH,
    // to every program run and every recipe built -- and a step's own
    // value stands.
    let answering = Answering::default();
    let fetch = |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(Vec::new()) };
    let catalogue = catalogue();
    let dated = Supplies {
        catalogue: &catalogue,
        universe: &crate::resolve::Universe::of(&catalogue),
        fetch: &fetch,
        epoch: Some(1_796_774_400),
        admitted: None,
        recipes: None,
        downloads: None,
        usage: &atomos_cache::usage::Usage::new(),
    };
    let supplied = Supplied {
        sandbox: &answering,
        supplies: Some(&dated),
        room: None,
    };
    let mut image = Rootfs::new();
    Installation::default()
        .installed(&supplied, &mut image)
        .expect("ran");
    let own: BTreeMap<String, String> = (VARIABLES.iter())
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    let facility: &dyn Facility = &supplied;
    let root = Rootfs::new();
    let over = facility::Recipe {
        root: &root,
        sources: &[],
        declared: &BTreeMap::new(),
    };
    DATED_BY_ITSELF.build(facility, &over).expect("built");
    let undated: &dyn Facility = &Supplied {
        sandbox: &answering,
        supplies: None,
        room: None,
    };
    UNDATED.build(undated, &over).expect("built");
    let given = answering.given.lock().expect("held by nobody");
    let dated = |mut variables: BTreeMap<String, String>| {
        variables.insert(SOURCE_DATE_EPOCH.to_owned(), "1796774400".to_owned());
        variables
    };
    assert_eq!(
        given.as_slice(),
        [
            dated(own),
            Recipe::OpenZfs(DATED_BY_ITSELF).variables(),
            Recipe::XdpIngress(UNDATED).variables(),
        ]
    );
    assert_eq!(
        Recipe::OpenZfs(DATED_BY_ITSELF).variables()[SOURCE_DATE_EPOCH],
        "0"
    );
    // Each under the grant of the door it came through, passed on as
    // it was given.
    let recipe = |recipe: Recipe<'_>| {
        (recipe.commands().expect("its commands").into_iter())
            .map(|command| (Holder::BuildFacility, command))
            .collect::<Vec<_>>()
    };
    let mut through = vec![(
        Holder::PackageModule,
        vec!["/usr/bin/dpkg".to_owned(), "--audit".to_owned()],
    )];
    through.extend(recipe(Recipe::OpenZfs(DATED_BY_ITSELF)));
    through.extend(recipe(Recipe::XdpIngress(UNDATED)));
    assert_eq!(
        answering.ran.lock().expect("held by nobody").as_slice(),
        through
    );
}

/// A sandbox that stands for a build of a known moment, and runs
/// nothing.
struct Dated;

impl Sandbox for Dated {
    fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
        Ok(())
    }
    fn moment(&self) -> Option<u64> {
        Some(1_700_000_000)
    }
}

#[test]
fn a_module_reads_the_archive_s_moment_through_every_wrapper_and_a_test_s_beneath() {
    // Q-277: the image's date a module writes -- the time service's
    // bound (decision 0207) -- is the moment the programs stamp, through
    // the step's sandbox and an environment's alike; a test's sandbox,
    // standing for a build with no state, answers its own.
    let fetch = |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(Vec::new()) };
    let catalogue = catalogue();
    let universe = crate::resolve::Universe::of(&catalogue);
    let usage = atomos_cache::usage::Usage::new();
    let dated = |epoch| Supplies {
        catalogue: &catalogue,
        universe: &universe,
        fetch: &fetch,
        epoch,
        admitted: None,
        recipes: None,
        downloads: None,
        usage: &usage,
    };
    let known = dated(Some(1_796_774_400));
    let watched = |supplies, sandbox: &'static dyn Sandbox| Watched {
        module: ModuleId::new("zfs"),
        supplied: Supplied {
            sandbox,
            supplies,
            room: None,
        },
        used: AtomicBool::new(false),
        environment: None,
        downloads: &[],
    };
    assert_eq!(watched(Some(&known), &Dated).moment(), Some(1_796_774_400));
    assert_eq!(watched(None, &Dated).moment(), Some(1_700_000_000));
    let unknown = dated(None);
    assert_eq!(
        watched(Some(&unknown), &Dated).moment(),
        Some(1_700_000_000)
    );
    let environment = super::Unadmitted {
        sandbox: &Dated,
        supplies: dated(Some(1_796_774_400)),
        room: None,
    };
    assert_eq!(environment.moment(), Some(1_796_774_400));
    assert_eq!(
        Supplied {
            sandbox: &Answering::default(),
            supplies: None,
            room: None,
        }
        .moment(),
        None
    );
}

#[test]
fn a_step_s_programs_reach_the_sandbox_and_mark_the_step() {
    // A step that ran a program in the image can have written
    // anywhere, and is held to having said so: it marks the step, and
    // reaches the sandbox as it was given.
    let answering = Answering::default();
    let watched = || Watched {
        module: ModuleId::new("packages"),
        supplied: Supplied {
            sandbox: &answering,
            supplies: None,
            room: None,
        },
        used: AtomicBool::new(false),
        environment: None,
        downloads: &[],
    };
    let mut image = Rootfs::new();
    let running = watched();
    Installation::default()
        .installed(&running, &mut image)
        .expect("ran");
    // Ordering: Relaxed -- the mark is set and read on this same thread.
    assert!(running.used.load(Ordering::Relaxed));
    assert_eq!(
        answering.ran.lock().expect("held by nobody").as_slice(),
        [(
            Holder::PackageModule,
            vec!["/usr/bin/dpkg".to_owned(), "--audit".to_owned()]
        )]
    );
    // What the programs want fetched is the build's to fetch, and this
    // one read no index: refused, and nothing ran for it.
    let fetching = watched();
    assert!(
        fetching
            .fetch(&[wanted()])
            .expect_err("refused")
            .to_string()
            .contains("reach no network themselves")
    );
    // Ordering: Relaxed -- the mark would be set and is read on this same thread.
    assert!(!fetching.used.load(Ordering::Relaxed));
    // What the watchdog ends at a step's limit is the sandbox's own runs,
    // through every wrapper (decision 0051): not the default of none,
    // which would let a step run on past its limit.
    let mut handed = Vec::new();
    watched().running(&mut |helpers| handed.extend_from_slice(helpers));
    assert_eq!(handed, [41, 42]);
}

#[test]
fn a_step_of_a_build_that_gives_nothing_to_build_from_source_with_is_refused_its_recipe() {
    // Technique: error guessing -- the facility's recipe asked of a
    // build that gives none, which `facility` never hands a step: the
    // refusal names the recipe and the module that asked -- the step's,
    // or the build's own where its programs asked -- and nothing is
    // built for it. Oracle: `Supplied::made`, its one refusal.
    use atomos_modulekit::facility::Facility as _;
    let answering = Answering::default();
    let watched = Watched {
        module: ModuleId::new("zfs"),
        supplied: Supplied {
            sandbox: &answering,
            supplies: None,
            room: None,
        },
        used: AtomicBool::new(false),
        environment: None,
        downloads: &[],
    };
    assert!(
        atomos_modulekit::sandbox::Sandbox::facility(&watched).is_none(),
        "no facility handed out"
    );
    let refused = watched
        .recipe(("the test's recipe", &[1; 32]), &mut || {
            panic!("built for a build that gives nothing to build with")
        })
        .expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        "zfs: the test's recipe: this build gives no step anything to build from source with"
    );
    let refused = watched
        .supplied
        .recipe(("the test's recipe", &[1; 32]), &mut || {
            panic!("built for a build that gives nothing to build with")
        })
        .expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        "build: the test's recipe: this build gives no step anything to build from source with"
    );
}

/// A step whose module has no legacy part reaches no module: the build
/// refuses it, naming the step, the module and what it was asked, and
/// runs nothing for it (requirement: a module that plans no legacy
/// step has nothing to run, `Module::legacy`; technique: fault-injection
/// -- a step no plan of the module's makes; oracle: the refusal's
/// words, the sandbox asked nothing and the image untouched).
#[test]
fn a_step_of_a_module_with_no_legacy_part_is_refused_and_nothing_runs() {
    struct Declaring;
    impl atomos_modulekit::module::Module for Declaring {
        fn id(&self) -> ModuleId {
            ModuleId::new("declaring")
        }
    }
    let planned = crate::plan::Planned {
        step: atomos_modulekit::step::Step::new(
            ModuleId::new("declaring"),
            "write something",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        module: ModuleId::new("declaring"),
        key: crate::keys::Key::root(),
        own: crate::keys::Key::root(),
        installs: false,
    };
    let answering = Answering::default();
    let mut image = Rootfs::new();
    let record = image.recorded();
    let registry = atomos_modulekit::registry::Registry::new(Vec::new(), |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("registered");
    let refused = super::ran(
        &Declaring,
        &planned,
        (1, 1),
        (&mut image, &record),
        (
            &atomos_modulekit::sources::Sources::new(std::path::PathBuf::new()),
            &[],
            &registry,
        ),
        (&answering, None),
        &atomos_modulekit::written::Written::default(),
    )
    .expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        "step 1 of 1, \"write something\": declaring: it plans no legacy step, and was asked \
         to run \"write something\""
    );
    assert!(
        answering.ran.lock().expect("held by nobody").is_empty(),
        "nothing ran"
    );
    assert!(image.is_empty(), "the image untouched");
}

/// A sandbox that runs nothing and keeps its packages in a directory,
/// its archives beside its pool.
struct Keeping(std::path::PathBuf);

impl Sandbox for Keeping {
    fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
        Ok(())
    }
    fn kept_packages(&self) -> Option<std::path::PathBuf> {
        Some(self.0.clone())
    }
    fn archives(&self) -> Option<std::path::PathBuf> {
        Some(self.0.join("archives"))
    }
}

/// A sandbox that keeps packages and has no archives to hand them over
/// in.
struct Archiveless(std::path::PathBuf);

impl Sandbox for Archiveless {
    fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
        Ok(())
    }
    fn kept_packages(&self) -> Option<std::path::PathBuf> {
        Some(self.0.clone())
    }
}

const DEB: &[u8] = b"a package";

fn directory(name: &str) -> tempfile::TempDir {
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-fetch-{name}-"))
        .tempdir()
        .expect("a directory of the test's own");
    let path = temporary.path();
    std::fs::create_dir_all(path.join("archives")).expect("a directory");
    temporary
}

fn catalogue() -> Catalogue {
    Catalogue::of(
        &format!(
            "libc6\t2.41-12+deb13u4\tamd64\t{}\tpool/main/g/glibc/libc6_2.41-12+deb13u4_amd64.deb\t0\t0\t\t\t\tno\t\t\t\t\n",
            digest(DEB)
        ),
        "debian",
        Some(crate::index::Component::Main),
    )
    .expect("a kept table")
}

fn wanted() -> Wanted {
    Wanted {
        path: "debian/pool/main/g/glibc/libc6_2.41-12+deb13u4_amd64.deb".to_owned(),
        file: "libc6_2.41-12+deb13u4_amd64.deb".to_owned(),
        size: DEB.len() as u64,
    }
}

#[test]
fn a_file_a_verified_index_names_is_fetched_for_the_programs_once() {
    let temporary = directory("once");
    let at = temporary.path();
    let catalogue = catalogue();
    let asked = Mutex::new(Vec::new());
    let fetch = |url: &str, most: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> {
        asked
            .lock()
            .expect("held by nobody")
            .push((url.to_owned(), most));
        Ok(DEB.to_vec())
    };
    let usage = atomos_cache::usage::Usage::new();
    let supplies = Supplies {
        catalogue: &catalogue,
        universe: &crate::resolve::Universe::of(&catalogue),
        fetch: &fetch,
        epoch: None,
        admitted: None,
        recipes: None,
        downloads: None,
        usage: &usage,
    };
    let keeping = Keeping(at.to_path_buf());
    let watched = Supplied {
        sandbox: &keeping,
        supplies: Some(&supplies),
        room: None,
    };
    // Where the sandbox keeps them, whose pool they are fetched to, and
    // its archives, where they are handed over.
    assert_eq!(watched.kept_packages(), Some(at.to_path_buf()));
    assert_eq!(watched.archives(), Some(at.join("archives")));
    watched.fetch(&[wanted()]).expect("fetched");
    assert_eq!(
        std::fs::read(at.join("archives/libc6_2.41-12+deb13u4_amd64.deb")).expect("there"),
        DEB
    );
    assert_eq!(
        std::fs::read(at.join(format!("pool/{}.deb", digest(DEB)))).expect("kept"),
        DEB
    );
    // By the path the index names, and no larger than apt said.
    assert_eq!(
        asked.lock().expect("held by nobody").as_slice(),
        [(
            "debian/pool/main/g/glibc/libc6_2.41-12+deb13u4_amd64.deb".to_owned(),
            DEB.len() as u64
        )]
    );
    // There already, with the bytes named: not fetched again.
    watched.fetch(&[wanted()]).expect("fetched");
    assert_eq!(asked.lock().expect("held by nobody").len(), 1);
    // Noted as the build's, by its name in the pool, each time.
    assert_eq!(
        usage.used(),
        [atomos_cache::usage::Reference::new(
            atomos_cache::places::POOL,
            &format!("{}.deb", digest(DEB))
        )]
        .into_iter()
        .collect()
    );
    // What it holds, for whoever looks at it in a log: the catalogue.
    assert!(format!("{watched:?}").contains("catalogue"), "{watched:?}");
}

#[test]
fn a_build_held_to_its_lock_list_hands_over_nothing_it_does_not_pin() {
    let temporary = directory("locked");
    let at = temporary.path();
    let catalogue = catalogue();
    let fetch =
        |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(DEB.to_vec()) };
    let keeping = Keeping(at.to_path_buf());
    let handed = |sha256: String| {
        let admitted = crate::lock::Admitted {
            image: "gw".to_owned(),
            sha256: std::collections::BTreeSet::from([sha256]),
        };
        let supplies = Supplies {
            catalogue: &catalogue,
            universe: &crate::resolve::Universe::of(&catalogue),
            fetch: &fetch,
            epoch: None,
            admitted: Some(&admitted),
            recipes: None,
            downloads: None,
            usage: &atomos_cache::usage::Usage::new(),
        };
        Supplied {
            sandbox: &keeping,
            supplies: Some(&supplies),
            room: None,
        }
        .fetch(&[wanted()])
        .map_err(|refused| atomos_error::said(&refused))
    };
    let handed_over = at.join("archives/libc6_2.41-12+deb13u4_amd64.deb");
    // Another package pinned for the image, and not this one: refused
    // before anything is fetched or handed over.
    let why = handed("0".repeat(64)).expect_err("refused");
    assert!(
        why.contains("not as locked: the programs want ")
            && why.contains("which the lock list does not pin for gw"),
        "{why}"
    );
    assert!(!handed_over.exists(), "nothing handed over");
    // This one pinned: handed over as to any build.
    handed(digest(DEB)).expect("handed over");
    assert_eq!(std::fs::read(&handed_over).expect("there"), DEB);
}

#[test]
fn nothing_but_the_file_a_verified_index_names_is_handed_to_the_programs() {
    let temporary = directory("refused");
    let at = temporary.path();
    let catalogue = catalogue();
    let keeping = Keeping(at.to_path_buf());
    let refused = |fetched: &'static [u8], wanted: Wanted| {
        let fetch = move |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> {
            Ok(fetched.to_vec())
        };
        let supplies = Supplies {
            catalogue: &catalogue,
            universe: &crate::resolve::Universe::of(&catalogue),
            fetch: &fetch,
            epoch: None,
            admitted: None,
            recipes: None,
            downloads: None,
            usage: &atomos_cache::usage::Usage::new(),
        };
        Supplied {
            sandbox: &keeping,
            supplies: Some(&supplies),
            room: None,
        }
        .fetch(&[wanted])
        .expect_err("refused")
        .to_string()
    };
    // Other bytes than the index names, as many or more of them; or
    // the bytes it names, and apt asking for a size they are not.
    for (fetched, size) in [
        (&b"something else"[..], DEB.len()),
        (&b"a packagf"[..], DEB.len()),
        (DEB, DEB.len() + 1),
    ] {
        assert!(
            refused(
                fetched,
                Wanted {
                    size: size as u64,
                    ..wanted()
                }
            )
            .contains("is not the file the index"),
            "{fetched:?} as {size} bytes"
        );
    }
    // A file no index this build verified names.
    let elsewhere = Wanted {
        path: "debian/pool/main/e/evil.deb".to_owned(),
        ..wanted()
    };
    assert!(
        refused(DEB, elsewhere).contains("which no index this build verified names"),
        "another path"
    );
    assert!(
        !at.join("archives/libc6_2.41-12+deb13u4_amd64.deb").exists(),
        "nothing written"
    );
    assert!(
        !at.join(format!("pool/{}.deb", digest(DEB))).exists(),
        "nothing kept"
    );

    // A build that read no index fetches nothing, and wanting nothing
    // needs nothing.
    let unsupplied = Supplied {
        sandbox: &keeping,
        supplies: None,
        room: None,
    };
    assert!(unsupplied.fetch(&[]).is_ok());
    assert!(
        unsupplied
            .fetch(&[wanted()])
            .expect_err("refused")
            .to_string()
            .contains("reach no network themselves")
    );
}

#[test]
fn a_fetch_with_nowhere_to_put_the_file_or_no_address_is_refused_and_says_why() {
    use std::os::unix::fs::PermissionsExt;
    let catalogue = catalogue();
    let fetch =
        |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(DEB.to_vec()) };
    let supplies = Supplies {
        catalogue: &catalogue,
        universe: &crate::resolve::Universe::of(&catalogue),
        fetch: &fetch,
        epoch: None,
        admitted: None,
        recipes: None,
        downloads: None,
        usage: &atomos_cache::usage::Usage::new(),
    };
    let refused = |sandbox: &dyn Sandbox, wanted: Wanted| {
        Supplied {
            sandbox,
            supplies: Some(&supplies),
            room: None,
        }
        .fetch(&[wanted])
        .expect_err("refused")
        .to_string()
    };
    // A sandbox that keeps no packages has nowhere to fetch them to.
    let said = refused(&Answering::default(), wanted());
    assert!(said.contains("keeps no packages to fetch into"), "{said}");
    // Nor has one that has no archives to hand them over in.
    let temporary = directory("nowhere");
    let at = temporary.path();
    let said = refused(&Archiveless(at.to_path_buf()), wanted());
    assert!(said.contains("keeps no packages to fetch into"), "{said}");
    // Where the packages would go is a file.
    std::fs::remove_dir(at.join("archives")).expect("emptied");
    std::fs::write(at.join("archives"), b"").expect("a file in its place");
    let said = refused(&Keeping(at.to_path_buf()), wanted());
    assert!(said.contains("archives: "), "{said}");
    std::fs::remove_file(at.join("archives")).expect("taken away");
    std::fs::create_dir(at.join("archives")).expect("a directory again");
    // A directory nothing may be written into: the file it would have
    // been is named.
    let archives = at.join("archives");
    std::fs::set_permissions(&archives, std::fs::Permissions::from_mode(0o500)).expect("closed");
    let said = refused(&Keeping(at.to_path_buf()), wanted());
    std::fs::set_permissions(&archives, std::fs::Permissions::from_mode(0o700))
        .expect("open again");
    assert!(said.contains("libc6_2.41-12+deb13u4_amd64.deb: "), "{said}");
}

#[test]
fn the_extractor_lays_only_the_file_the_index_names_where_it_was_handed_over() {
    use atomos_modulekit::packages::{Chosen, Packages, Variant};

    let temporary = directory("laid");
    let at = temporary.path();
    let catalogue = catalogue();
    let fetch =
        |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(DEB.to_vec()) };
    let supplies = Supplies {
        catalogue: &catalogue,
        universe: &crate::resolve::Universe::of(&catalogue),
        fetch: &fetch,
        epoch: None,
        admitted: None,
        recipes: None,
        downloads: None,
        usage: &atomos_cache::usage::Usage::new(),
    };
    let libc6 = Chosen {
        name: "libc6".to_owned(),
        version: "2.41-12+deb13u4".to_owned(),
        architecture: "amd64".to_owned(),
        file: wanted(),
    };
    let said = |refused: Result<Vec<String>, Refusal>| refused.expect_err("refused").to_string();
    let keeping = Keeping(at.to_path_buf());
    let laying = Supplied {
        sandbox: &keeping,
        supplies: Some(&supplies),
        room: None,
    };
    let handed_over = at.join("archives").join(&libc6.file.file);

    // Not handed over: the path it was looked for at.
    let not_there = said(laying.extract(&mut Rootfs::new(), std::slice::from_ref(&libc6)));
    assert!(not_there.contains(&libc6.file.file), "{not_there}");
    // Handed over, and not the bytes the index names.
    std::fs::write(&handed_over, b"something else").expect("written");
    let other = said(laying.extract(&mut Rootfs::new(), std::slice::from_ref(&libc6)));
    assert!(
        other.contains("not the package the index names, by its SHA-256"),
        "{other}"
    );
    // The bytes it names -- which are no package -- said by the reader.
    std::fs::write(&handed_over, DEB).expect("written");
    let unread = said(laying.extract(&mut Rootfs::new(), std::slice::from_ref(&libc6)));
    assert!(unread.contains(&libc6.file.file), "{unread}");
    // A package no index this build verified names.
    let unnamed = Chosen {
        version: "9".to_owned(),
        ..libc6.clone()
    };
    let unnamed = said(laying.extract(&mut Rootfs::new(), &[unnamed]));
    assert!(
        unnamed.contains("libc6 9: no index this build verified names it"),
        "{unnamed}"
    );
    // A name the resolver does not know.
    let unknown = laying
        .resolve(&Rootfs::new(), &["emacs".to_owned()])
        .expect_err("refused");
    assert!(
        unknown.to_string().contains("emacs"),
        "{}",
        atomos_error::said(&unknown)
    );

    // An environment's sandbox chooses as the image's does.
    let environment = super::Unadmitted {
        sandbox: &keeping,
        supplies,
        room: None,
    };
    assert!(Sandbox::packages(&environment).is_some());
    assert_eq!(
        Packages::root(&environment, Variant::Required)
            .expect_err("no essential package")
            .to_string(),
        laying
            .root(Variant::Required)
            .expect_err("no essential package")
            .to_string()
    );
    let chosen =
        Packages::resolve(&environment, &Rootfs::new(), &["libc6".to_owned()]).expect("resolved");
    assert_eq!(
        chosen
            .iter()
            .flatten()
            .map(|chosen| chosen.name.as_str())
            .collect::<Vec<_>>(),
        ["libc6"]
    );
    assert_eq!(
        said(Packages::extract(
            &environment,
            &mut Rootfs::new(),
            std::slice::from_ref(&libc6)
        )),
        unread
    );
}

#[test]
fn an_extractor_with_nothing_to_choose_from_or_nowhere_to_look_says_so() {
    use atomos_modulekit::packages::{Chosen, Packages, Variant};

    let temporary = directory("nothing");
    let at = temporary.path();
    let catalogue = catalogue();
    let fetch =
        |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(DEB.to_vec()) };
    let supplies = Supplies {
        catalogue: &catalogue,
        universe: &crate::resolve::Universe::of(&catalogue),
        fetch: &fetch,
        epoch: None,
        admitted: None,
        recipes: None,
        downloads: None,
        usage: &atomos_cache::usage::Usage::new(),
    };
    let libc6 = Chosen {
        name: "libc6".to_owned(),
        version: "2.41-12+deb13u4".to_owned(),
        architecture: "amd64".to_owned(),
        file: wanted(),
    };
    let said = |refused: Result<Vec<String>, Refusal>| refused.expect_err("refused").to_string();
    let keeping = Keeping(at.to_path_buf());
    // A sandbox that hands nothing over.
    let archiveless = Archiveless(at.to_path_buf());
    let nowhere = Supplied {
        sandbox: &archiveless,
        supplies: Some(&supplies),
        room: None,
    };
    let none = said(nowhere.extract(&mut Rootfs::new(), std::slice::from_ref(&libc6)));
    assert!(none.contains("hands over no packages"), "{none}");

    // No supplies: nothing to choose from, whatever is asked.
    let unsupplied = Supplied {
        sandbox: &keeping,
        supplies: None,
        room: None,
    };
    let nothing = "this build verified no index to choose packages from";
    assert!(
        unsupplied
            .root(Variant::Required)
            .expect_err("refused")
            .to_string()
            .contains(nothing)
    );
    assert!(
        unsupplied
            .resolve(&Rootfs::new(), &[])
            .expect_err("refused")
            .to_string()
            .contains(nothing)
    );
    assert!(said(unsupplied.extract(&mut Rootfs::new(), &[])).contains(nothing));
}

/// A sandbox that gives every download as a test's build gives its steps'
/// downloads -- its name and `DE` -- and runs no program.
struct Giving;

impl Sandbox for Giving {
    fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
        Err(Refusal("no program runs here".to_owned()))
    }

    fn downloads(&self) -> Option<&dyn Downloads> {
        Some(self)
    }
}

impl Downloads for Giving {
    fn downloaded(&self, name: &str, _: Laid) -> Result<Vec<u8>, Refusal> {
        Ok(format!("{name},DE").into_bytes())
    }
}

#[test]
fn a_test_s_build_lays_the_download_its_sandbox_gives_held_to_the_pin() {
    // Requirement: in a test's build, which gives its programs nothing, a
    // step lays the download its sandbox gives, held to the file the plan
    // pinned all the same (REQ-SEC-281). Technique: example and breakers --
    // the bytes pinned; other bytes than the pin's; a sandbox that gives no
    // download. Oracle: the pin's SHA-256 and size, and the bytes given.
    let wanted = WantedDownload {
        name: "countries",
        template: "https://example.org/countries.csv",
        most: 1 << 10,
        sha256: None,
        git: None,
        version: None,
        purl: None,
        carried: None,
        module: None,
    };
    let pinned = |bytes: &[u8]| {
        let mut step = Step::new(
            ModuleId::new("threats"),
            "lay the countries",
            Limit::minutes(1),
        )
        .laying(wanted, "/usr/share/countries.csv", 0o644);
        let pin = Pin {
            url: wanted.template.to_owned(),
            sha256: digest(bytes),
            size: bytes.len() as u64,
        };
        assert!(step.pin(wanted.name, &pin));
        step
    };
    let laid = |step: &Step, sandbox: &dyn Sandbox| {
        let watched = Watched {
            module: step.module,
            supplied: Supplied {
                sandbox,
                supplies: None,
                room: None,
            },
            used: AtomicBool::new(false),
            environment: None,
            downloads: &step.downloads,
        };
        let (mut image, sources, written) = (Rootfs::new(), Sources::new("."), Written::default());
        let mut build = Build {
            image: &mut image,
            sources: &sources,
            sandbox: &watched,
            written: &written,
        };
        build
            .lay(step, "countries")
            .map_err(|error| atomos_error::said(&error))
    };
    let given = b"countries,DE";
    assert_eq!(laid(&pinned(given), &Giving).as_deref(), Ok(&given[..]));
    let why = laid(&pinned(b"countries,FR"), &Giving).expect_err("refused");
    assert!(
        why.contains(&format!(
            "https://example.org/countries.csv is 12 bytes with the SHA-256 {}, and atomos pins \
             12 bytes with {}",
            digest(given),
            digest(b"countries,FR")
        )),
        "{why}"
    );
    let why = laid(&pinned(given), &Answering::default()).expect_err("refused");
    assert!(
        why.contains("this build gives no step a download, and this one asks for countries"),
        "{why}"
    );
}

#[test]
fn a_step_is_given_only_what_its_plan_lays_whatever_step_its_module_hands_the_build() {
    // Requirement: a module has a download's bytes, or a file's of one, only
    // as its planned step lays them, so that the record, made from the
    // plan, names every one (REQ-SEC-281). Technique: breakers -- a step of
    // the module's own making that lays the archive whole, and one that
    // lays another file of it -- and the planned file, which passes on to
    // the build's downloads. Oracle: the plan's layings.
    let wanted = WantedDownload {
        name: "a-face",
        template: "https://example.org/AFace-v1.zip",
        most: 1 << 10,
        sha256: None,
        git: None,
        version: None,
        purl: None,
        carried: None,
        module: None,
    };
    let face = Entry {
        name: "AFace/AFace[wght].ttf",
        size: 6,
        sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    };
    let step = || Step::new(ModuleId::new("faces"), "lay a face", Limit::minutes(1));
    let mut planned = step().laying_entry(wanted, face, "/usr/share/fonts/AFace.ttf", 0o644);
    assert!(planned.pin(
        wanted.name,
        &Pin {
            url: wanted.template.to_owned(),
            sha256: "a".repeat(64),
            size: 64,
        }
    ));
    let watched = Watched {
        module: planned.module,
        supplied: Supplied {
            sandbox: &Giving,
            supplies: None,
            room: None,
        },
        used: AtomicBool::new(false),
        environment: None,
        downloads: &planned.downloads,
    };
    let (mut image, sources, written) = (Rootfs::new(), Sources::new("."), Written::default());
    let mut build = Build {
        image: &mut image,
        sources: &sources,
        sandbox: &watched,
        written: &written,
    };
    let whole = step().laying(wanted, "/var/tmp/AFace-v1.zip", 0o644);
    let why = build
        .lay(&whole, wanted.name)
        .map_err(|error| atomos_error::said(&error))
        .expect_err("not laid whole");
    assert!(
        why.contains("the step lays no download a-face whole, only files of it"),
        "{why}"
    );
    let other = Entry {
        name: "LICENSE",
        ..face
    };
    let elsewhere = step().laying_entry(wanted, other, "/var/tmp/LICENSE", 0o644);
    let why = build
        .lay_entry(&elsewhere, wanted.name, &other)
        .map_err(|error| atomos_error::said(&error))
        .expect_err("no such file laid");
    assert!(
        why.contains("the step lays no file LICENSE of its download a-face as it pins it"),
        "{why}"
    );
    // The planned file passes on to the build's downloads, which read no
    // archive here.
    let why = build
        .lay_entry(&planned, wanted.name, &face)
        .map_err(|error| atomos_error::said(&error))
        .expect_err("no archive read");
    assert!(
        why.contains("this build reads no archive, and the step asks for AFace/AFace[wght].ttf"),
        "{why}"
    );
    assert!(image.changes().is_empty(), "nothing laid");
}
