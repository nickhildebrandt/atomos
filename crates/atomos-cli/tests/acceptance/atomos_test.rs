// SPDX-License-Identifier: Apache-2.0

//! What `atomos test` is run with and what it said: the claims it held when
//! first told, the providers it stood in front of, and what a breaking run broke.

#![expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::time::Duration;

use atomos_provider_simulator::{Concentrator, Proof};
use atomos_testkit::qemu::{Machine, Said};
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, nothing_failed_to_start, reported, tail};
use super::building::{every_machine_keyed, project_keys, signing_keys, the_project_keyed};

/// The most `atomos test` gives the machine of an image whose
/// configuration sets no floor (`updates: hardware`) and whose build's
/// record asks for no more, in mebibytes: what the system needs of a UKI
/// half the ESP -- two fit it, the running version's and the next
/// (`atomos_boot_disk::disk::ESP`) -- by the rule `atomos test` sizes the
/// machine of an image by (`atomos_config::requirements::memory`). What a
/// test whose boots `atomos test` starts declares the image's machine at,
/// where neither raises it (`atomos_testkit::qemu::Machines`).
pub(crate) fn image_at_most() -> std::num::NonZeroU64 {
    let bytes = atomos_config::requirements::memory(atomos_boot_disk::disk::ESP / 2);
    std::num::NonZeroU64::MIN.saturating_add((bytes >> 20).saturating_sub(1))
}

/// The memory `atomos test` gives the machine of a project's Management
/// Plane at the least: the plane's floor (Q-513,
/// [`atomos_config::requirements::PLANE_MEMORY`]), which its build's record
/// holds it to.
pub(crate) const PLANE: std::num::NonZeroU64 =
    atomos_qemu::machine::mebibytes(atomos_config::requirements::PLANE_MEMORY >> 20);

/// The prober's machine, which `atomos test` starts beside an image on a
/// wire, as it gives it ([`atomos_test_world::PROBER_MEMORY`]), declared.
pub(crate) fn prober() -> atomos_testkit::qemu::Machines {
    atomos_testkit::qemu::Machines::of(
        1,
        atomos_test_world::PROBER_MEMORY,
        atomos_qemu::machine::Display::None,
    )
}

/// One machine of an image that `atomos test` boots as it sizes it where
/// nothing raises it ([`image_at_most`]), and the prober beside it
/// ([`prober`]), declared: what a test that boots one image by `atomos
/// test` at a time declares.
pub(crate) fn a_boot_of_atomos_test() -> atomos_testkit::qemu::Machines {
    atomos_testkit::qemu::Machines::of(
        1,
        image_at_most(),
        atomos_qemu::machine::Display::OF_A_MACHINE,
    )
    .and(prober())
}

/// What `atomos test` gives the machine of a project's Management Plane at
/// most: the floor the plane is held to (Q-513,
/// [`atomos_config::requirements::PLANE_MEMORY`]), or what its image needs
/// where that is more ([`image_at_most`]).
pub(crate) fn plane_at_most() -> std::num::NonZeroU64 {
    PLANE.max(image_at_most())
}

/// The machine of a project's Management Plane, as `atomos test` boots it
/// beside another of the project's or as the one tested
/// ([`plane_at_most`]), declared.
pub(crate) fn the_plane() -> atomos_testkit::qemu::Machines {
    atomos_testkit::qemu::Machines::of(
        1,
        plane_at_most(),
        atomos_qemu::machine::Display::OF_A_MACHINE,
    )
}

/// What `atomos test` of a project of a router and one machine more boots
/// at once at most: each machine's test boots the router, which runs the
/// project's plane, the other machine and the prober beside it, and both
/// tests run at once where the host carries them (M0.146).
pub(crate) fn both_tests_of_a_router_and_its_neighbour() -> atomos_testkit::qemu::Machines {
    let each = the_plane().and(a_boot_of_atomos_test());
    each.and(each)
}

/// The one machine an update starts (`acceptance::slots::Updated::started`):
/// the flipped machine, given the harness's memory, raised to what its
/// build's record asks, which a UKI that fits its half of the ESP asks no
/// more than ([`image_at_most`]); what a test of it declares.
pub(crate) fn flipped_as_updated() -> atomos_testkit::qemu::Machines {
    atomos_testkit::qemu::Machines::of(
        1,
        atomos_testkit::qemu::MEMORY.max(image_at_most()),
        atomos_qemu::machine::Display::OF_A_MACHINE,
    )
}

/// What `atomos test` gives a member of a site's cluster at most: what its
/// image needs where nothing raises it ([`image_at_most`]), and k3s's share
/// beside it, which its build's record counts in its minimum (decision 0148,
/// [`atomos_config::requirements::K3S`]).
pub(crate) fn member_at_most() -> std::num::NonZeroU64 {
    image_at_most().saturating_add(atomos_config::requirements::K3S.share(1) >> 20)
}

/// `atomos test` on an image, as an operator runs it: with the init and the
/// daemon a release puts beside the program, and a cache of its own, where
/// the prober is built. What it printed, and whether it passed. A degraded
/// link's rounds left out: they are the project test's to prove
/// (`atomos_test_boots_a_project_s_machines_beside_each_other`), and what is
/// asked here is the run around the machine.
pub(crate) fn atomos_test(image: &Path, at: &Path) -> (String, bool) {
    atomos_test_told(
        image,
        at,
        &[
            "--leave-out",
            "breaking",
            "--leave-out",
            "disk",
            "--leave-out",
            "delay",
            "--leave-out",
            "loss",
        ],
        &[],
    )
}

/// Whether this run is the release tier's (Q-189, F11), which leaves out
/// nothing a test leaves out in a merge to save its time: every disturbance,
/// every claim, every variant. What a test leaves out because another test
/// asks it stays out in every tier ([`atomos_test_narrowed`]): the release
/// tier asks each once.
pub(crate) fn release_tier() -> bool {
    std::env::var_os("ATOMOS_TIER").is_some_and(|tier| tier == "release")
}

/// What every breaking test but the gateway's answers and does not break in
/// a merge (measurement 0073): a scan of every port of a network, twice for
/// each, which the threat feed's router test breaks on every network its
/// gateway has (`BROKEN_WITH_THE_FEEDS`, measurement 0342) and the release
/// tier on every machine.
pub(crate) const FIREWALL_ANSWERS: &str = "firewall:answers/";

/// What every breaking test but the flagship's asks and does not break in a
/// merge: the layers' claims (decision 0152), the same on every image,
/// which the flagship's breaking test breaks
/// (`the_flagship_bound_by_atomos_test_holds_every_claim`) and the release
/// tier on every machine.
pub(crate) const THE_FLAGSHIP_BREAKS: &str = "layers:";

/// What every test but the flagship's leaves out in a merge: the catalogue
/// of exhaustion attacks (decision 0152), the same on every image, a fifth
/// of a minute each time it is asked and an attack again for each breaker
/// -- which the flagship's tests ask and break once for all, and the
/// release tier on every machine. Asked in the vaulted machine's scenario as
/// well, the catalogue took it past its quarter of an hour (2026-12-21).
pub(crate) const THE_FLAGSHIP_ATTACKS: &str = "exhaustion:";

/// How many machines told `claim` as held when it was first answered --
/// the line that says how many of all it was, after the note that says
/// they are said as they are answered -- and not as it was asked again
/// after a disturbance, nor as it was broken, which the release tier adds and
/// counts as well.
pub(crate) fn held_when_first_told(said: &str, claim: &str) -> usize {
    let marked = format!("\u{2713} {claim} [");
    let mut answering = false;
    let mut held = 0;
    for line in said.lines() {
        if line.contains("claims, each said as it is ") {
            answering = line.contains("as it is answered");
            continue;
        }
        let mut words = line.trim_end().rsplit(' ');
        let (total, of, told) = (words.next(), words.next(), words.next());
        let counted = of == Some("of")
            && [total, told]
                .iter()
                .all(|word| word.is_some_and(|word| word.parse::<usize>().is_ok()));
        if answering && counted && line.contains(&marked) {
            held += 1;
        }
    }
    held
}

/// What each run `said` tells told of `claim` when it was first answered
/// -- in the section said as the claims are answered, not as one is asked
/// again after a disturbance nor as it is broken -- its line and the
/// lines it is wrapped onto, as one, its spaces collapsed: one a machine
/// whose report told it, whatever it told.
pub(crate) fn told_when_first_answered(said: &str, claim: &str) -> Vec<String> {
    let named = format!("{claim} [");
    let mut answering = false;
    let mut found = Vec::new();
    let mut lines = said.lines().peekable();
    while let Some(line) = lines.next() {
        if line.contains("claims, each said as it is ") {
            answering = line.contains("as it is answered");
            continue;
        }
        // Its mark, then its name whole: `storage:zfs_device [` is not
        // `storage:zfs_device_kind [`.
        let told = line
            .trim_start()
            .split_once(' ')
            .is_some_and(|(_, rest)| rest.starts_with(&named));
        if !answering || !told {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let mut whole = line.trim().to_owned();
        while let Some(next) = lines.next_if(|next| {
            let rest = next.trim_start();
            next.len() - rest.len() > indent && !rest.is_empty()
        }) {
            whole.push(' ');
            whole.push_str(next.trim());
        }
        found.push(whole.split_ascii_whitespace().collect::<Vec<_>>().join(" "));
    }
    found
}

/// Why each breaking run `said` tells says `claim` failed while it was
/// broken: its check-marked line -- a claim that failed while broken and
/// held once mended -- and the lines its reason is wrapped onto, as one,
/// its spaces collapsed. One a breaking run that broke it.
pub(crate) fn broken_because(said: &str, claim: &str) -> Vec<String> {
    let marked = format!("\u{2713} {claim} [");
    let mut breaking = false;
    let mut found = Vec::new();
    let mut lines = said.lines().peekable();
    while let Some(line) = lines.next() {
        if line.contains("claims, each said as it is ") {
            breaking = line.contains("as it is broken");
            continue;
        }
        if !breaking || !line.contains(&marked) {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let mut because = line.trim().to_owned();
        while let Some(next) = lines.next_if(|next| {
            let rest = next.trim_start();
            next.len() - rest.len() > indent && !rest.is_empty()
        }) {
            because.push(' ');
            because.push_str(next.trim());
        }
        found.push(
            because
                .split_ascii_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
        );
    }
    found
}

/// `arguments` without what they leave out, or leave unbroken: what a merge
/// says of them, as the release tier hands it on.
fn leaving_nothing_out<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    let mut kept = Vec::new();
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        if *argument == "--leave-out" || *argument == "--unbroken" {
            arguments.next();
        } else {
            kept.push(*argument);
        }
    }
    kept
}

/// A test's `cache`, with the downloads and recipe results every run and
/// test shares -- the shared recipes served only, never built by a test;
/// a test that made a store of recipe results of its own in `cache` before
/// builds its recipes there -- and the
/// prober every acceptance test stands up: one directory all of a run's
/// tests share, under `target/`, which the prober builds in with a cache of
/// its own (measurement 0069). It is the test's, not what is
/// tested: the machine is still built from nothing but its downloads, and
/// the prober's build is a lock's turn each, warm after the first.
pub(crate) fn shared_with_every_test(cache: &Path) {
    let shared = Path::new(env!("CARGO_TARGET_TMPDIR")).join("acceptance-prober");
    std::fs::create_dir_all(&shared).expect("a place for the prober");
    std::fs::create_dir_all(cache).expect("a cache");
    // The downloads, shared across runs and tests (Q-081) -- and so the
    // prober's, which it links to where they really are.
    let downloads = Path::new(env!("CARGO_TARGET_TMPDIR")).join("acceptance-downloads");
    // And what recipes built, kept under keys of their inputs alone, nothing
    // of a machine's: the first test that builds a pool compiles OpenZFS for
    // every other (docs/build/cache.md). The steps' results are shared only
    // within a run, by the tests that ask for it ([`steps_of_the_run`],
    // D-20261229-1656), never across runs: here, none.
    let recipes = Path::new(env!("CARGO_TARGET_TMPDIR")).join("acceptance-recipes");
    for (kept, shared) in [
        ("blobs", downloads.join("blobs")),
        ("sources", downloads.join("sources")),
        ("packages", downloads.join("packages")),
        ("recipes", recipes.clone()),
    ] {
        std::fs::create_dir_all(&shared).expect("a place for what is shared");
        if std::fs::symlink_metadata(cache.join(kept)).is_err() {
            std::os::unix::fs::symlink(&shared, cache.join(kept))
                .expect("what is shared, linked in");
        }
    }
    let prober = cache.join("prober");
    if std::fs::symlink_metadata(&prober).is_err() {
        std::os::unix::fs::symlink(&shared, &prober).expect("the prober, linked in");
    }
    // The shared recipes are served and never kept: only the effect stage's
    // recipes job keeps them (atomos_ci::recipes), so that a recipe it did
    // not build fails the test that asked at once, by its key, and no test
    // builds one (atomos_engine::store::RECIPES_SERVED_ONLY). A store of the
    // test's own (carried's, two machines each compiling OpenZFS) is built
    // into as a person's is.
    let linked = std::fs::read_link(cache.join(atomos_cache::places::RECIPES))
        .is_ok_and(|target| target == recipes);
    if linked {
        std::fs::write(cache.join(atomos_engine::store::RECIPES_SERVED_ONLY), b"")
            .expect("the recipes served only");
    }
}

/// The steps' results of the run this test is part of, and the index
/// tables and compressed blocks with them, shared with the cache at
/// `cache` -- or compared, by the nightly run that shares nothing -- where
/// the runner that started the run names it
/// ([`atomos_testkit::steps_of_the_run`], D-20261229-1656,
/// D-20261230-1927-17): a link in the cache to the run's directory, and the
/// test's name, which the run's notes call its builds by. Outside such a
/// run -- a person's `cargo test` -- nothing, and every step runs, and
/// every table and block is made, in the test's own cache.
///
/// Called by the builders of the tests that share (`built`, `built_as`,
/// `atomos test` through [`atomos_test_run`]); never by those whose builds
/// are to run every step: the double builds, compared byte for byte
/// (`built_alone`), and the examples' first builds (warmed's `built_once`),
/// each of which holds its cache to [`its_steps_are_its_own`].
pub(crate) fn steps_of_the_run(cache: &Path) {
    let named = atomos_testkit::steps_of_the_run::of_this_run();
    let Some(steps) = named.unwrap_or_else(|both| panic!("{}", atomos_error::said(&both))) else {
        return;
    };
    std::fs::create_dir_all(cache).expect("a cache");
    let (link, directory) = match steps {
        atomos_testkit::steps_of_the_run::Steps::Shared(directory) => {
            (atomos_engine::store::STEPS_SHARED, directory)
        }
        atomos_testkit::steps_of_the_run::Steps::Compared(directory) => {
            (atomos_engine::store::STEPS_COMPARED, directory)
        }
    };
    if std::fs::symlink_metadata(cache.join(link)).is_err() {
        // The runner's, made by it; made here too where the runner named
        // one it has not made yet, which it takes away all the same.
        std::fs::create_dir_all(&directory).expect("the run's directory of steps");
        std::os::unix::fs::symlink(&directory, cache.join(link))
            .expect("the run's steps, linked in");
    }
    // The test's own thread, which the harness names for it; a thread the
    // test started is unnamed, and its builds are then called by the
    // cache's path.
    if let Some(test) = std::thread::current().name().filter(|name| *name != "main") {
        std::fs::write(cache.join(atomos_engine::store::STEPS_NOTED_AS), test)
            .expect("the test's name, for the run's notes");
    }
}

/// Whether the cache at `cache` is its own alone: it names no run's share
/// of steps nor a run's comparison of them, so that every step of a build
/// into it runs, and every index table and compressed block of it is made
/// or served from its own store, whatever the run shares
/// ([`steps_of_the_run`]; the link is the one way into a run's share for
/// all three, D-20261230-1927-17).
pub(crate) fn its_steps_are_its_own(cache: &Path) -> bool {
    [
        atomos_engine::store::STEPS_SHARED,
        atomos_engine::store::STEPS_COMPARED,
    ]
    .iter()
    .all(|link| std::fs::symlink_metadata(cache.join(link)).is_err())
}

/// That the build into the cache at `cache`, recorded in `records`, made
/// its index tables and compressed blocks there, its own, whatever the run
/// shares (D-20261230-1927-17): the table of every index a record names
/// is in the cache's own store, and so are blocks its compressor made. A
/// build served them from the run's share, or that kept them there, holds
/// none of them. `what` names the build in what fails.
pub(crate) fn its_tables_and_blocks_are_its_own(
    cache: &Path,
    records: &[atomos_json::Value],
    what: &str,
) {
    let own = atomos_engine::store::Cache::at(cache).expect("the build's cache");
    let listed = |value: &atomos_json::Value| value.as_array().cloned().unwrap_or_default();
    let indexes: Vec<String> = records
        .iter()
        .flat_map(|record| listed(&record["archive"]["releases"]))
        .flat_map(|release| listed(&release["indexes"]))
        .filter_map(|index| index["sha256"].as_str().map(str::to_owned))
        .collect();
    assert!(
        !indexes.is_empty(),
        "{what}: its record names the indexes it read"
    );
    for sha256 in &indexes {
        assert!(
            own.index_table(sha256).is_some(),
            "{what}: the table of the index {sha256} is not in its own cache"
        );
    }
    assert!(
        blocks_kept(&cache.join(atomos_cache::places::STEPS)) > 0,
        "{what}: no compressed block in its own cache"
    );
}

/// How many entries of the store at `store` are compressed blocks as the
/// image's compressor makes them: a Zstandard frame, by its magic number,
/// after the hash the engine notes in front of every entry -- read through
/// the store, which keeps a header of its own before each payload, and only
/// as far as that.
fn blocks_kept(store: &Path) -> usize {
    /// The hash in front of every entry (`atomos_engine::store`'s `NOTED`).
    const NOTED: usize = 32;
    /// How a Zstandard frame begins (RFC 8878, 3.1.1).
    const FRAME: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
    let kept = atomos_cache::Store::open(store).expect("the cache's store of steps");
    let names = |directory: &Path| -> Vec<String> {
        std::fs::read_dir(directory)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect()
    };
    // The store's folders by a key's first two digits, each entry's name
    // the rest of its key; its staging folder is none of them.
    names(store)
        .into_iter()
        .filter(|head| head.len() == 2 && store.join(head).is_dir())
        .flat_map(|head| {
            names(&store.join(&head))
                .into_iter()
                .map(move |rest| format!("{head}{rest}"))
        })
        .filter(|key| {
            let mut start = [0_u8; NOTED + FRAME.len()];
            kept.reader(key).ok().flatten().is_some_and(|mut payload| {
                std::io::Read::read_exact(&mut payload, &mut start).is_ok()
                    && start[NOTED..] == FRAME
            })
        })
        .count()
}

/// Whether the cache at `cache` names the run's share of steps, which
/// serves what another test of the run ran ([`steps_of_the_run`]); a run's
/// comparison of them serves nothing.
pub(crate) fn its_steps_are_shared(cache: &Path) -> bool {
    std::fs::symlink_metadata(cache.join(atomos_engine::store::STEPS_SHARED)).is_ok()
}

/// The same, with more said on its command line and `typed` on its standard
/// input, a line each.
pub(crate) fn atomos_test_told(
    image: &Path,
    at: &Path,
    arguments: &[&str],
    typed: &[&str],
) -> (String, bool) {
    atomos_test_narrowed(image, at, (arguments, &[]), typed)
}

/// The same, `elsewhere` said beside `arguments` in every tier: what the test
/// leaves out, or leaves unbroken, because another test asks it, which the
/// release tier asks there and not twice. `arguments` are as a merge says
/// them ([`atomos_test_told`]).
pub(crate) fn atomos_test_narrowed(
    image: &Path,
    at: &Path,
    (arguments, elsewhere): (&[&str], &[&str]),
    typed: &[&str],
) -> (String, bool) {
    atomos_test_narrowed_keeping(image, at, ((arguments, elsewhere), typed), None)
}

/// The same, the run's machines' consoles -- each serial log, test daemon's
/// transcript and journal as the machine wrote it -- kept in the directory
/// `consoles` where it names one (`ATOMOS_TEST_CONSOLES`, the manual's "The
/// machines' consoles"), whether the run passed or failed.
pub(crate) fn atomos_test_narrowed_keeping(
    image: &Path,
    at: &Path,
    ((arguments, elsewhere), typed): ((&[&str], &[&str]), &[&str]),
    consoles: Option<&Path>,
) -> (String, bool) {
    let told = in_the_tier((arguments, elsewhere), release_tier());
    atomos_test_run(image, at, (&told, typed), ("real", consoles))
}

/// What [`atomos_test_narrowed`] hands `atomos test` in the tier `release`
/// says: `arguments` as a merge says them, or without what they leave out
/// in the release tier ([`leaving_nothing_out`]), and `elsewhere` in
/// either.
pub(crate) fn in_the_tier<'a>(
    (arguments, elsewhere): (&[&'a str], &[&'a str]),
    release: bool,
) -> Vec<&'a str> {
    let mut told = if release {
        leaving_nothing_out(arguments)
    } else {
        arguments.to_vec()
    };
    told.extend_from_slice(elsewhere);
    told
}

/// Every machine `atomos test` of `image` with `arguments` boots keyed to
/// be tested under Secure Boot (M0.47). A configuration is built by the
/// test, so its keys may be made here: the keys named, where they are --
/// their db key laid in the project's keys too, where every build of the
/// project reads it (Q-405) -- or, where none are named, the project's db
/// key and each machine's PCR policy key, of the project named or the one
/// beside the machine named; a key of the test's own where there is none.
/// An image was built already: it is tested under the keys it was built
/// with, which the caller names with `--keys` -- its machine's keys in its
/// project's, `atomos.project.keys/<machine>/`, the project's db
/// certificate its boot loader was signed under in the directory above.
/// Where the keys named are the test's one directory of them
/// ([`signing_keys`]), its certificate is laid above them, as a project
/// lays it out; never keys made here, which signed nothing of it and which
/// the test refuses before anything boots.
fn keyed(image: &Path, arguments: &[&str]) {
    let named = arguments
        .iter()
        .position(|&word| word == "--keys")
        .and_then(|at| arguments.get(at + 1))
        .map(Path::new);
    let project = if image.is_dir() {
        Some(image)
    } else if image.extension().is_some_and(|ending| ending == "yaml") {
        image.parent()
    } else {
        None
    };
    match (named, project) {
        (Some(keys), Some(project)) => {
            signing_keys(keys);
            the_project_keyed(
                keys,
                &project_keys(&project.join(atomos_config::project::FILE)),
            );
        }
        (None, Some(project)) => every_machine_keyed(project),
        (Some(keys), None) => {
            let above = keys
                .parent()
                .expect("the project's keys above the machine's");
            let certificate = keys.join("secure-boot-db.crt");
            if certificate.is_file() {
                std::fs::copy(&certificate, above.join("secure-boot-db.crt"))
                    .expect("the project's certificate laid above");
            }
            assert!(
                above.join("secure-boot-db.crt").is_file(),
                "{} is an image: name the keys it was built with, below the project's whose db \
                 certificate its boot loader is signed under, with --keys",
                image.display()
            );
        }
        (None, None) => panic!(
            "{} is an image: name the keys it was built with, with --keys",
            image.display()
        ),
    }
}

/// `atomos test` of `image` with `arguments`, as [`atomos_test_run`]
/// starts it -- its keys made, its cache shared, every program handed --
/// to be started by its test and driven while it runs: the command, its
/// standard input, output and error the caller's to set, in a process
/// group of its own, as a shell runs a command in the foreground, so that
/// a signal to that group is what a person's Ctrl-C sends it and reaches
/// nothing of the test's.
pub(crate) fn atomos_test_command(
    image: &Path,
    at: &Path,
    arguments: &[&str],
) -> std::process::Command {
    shared_with_every_test(&at.join("cache"));
    keyed(image, arguments);
    let mut command = atomos_testkit::run::command(crate::common::released::alone());
    command
        .env(atomos_testkit::run::STATE_HOME, crate::common::state())
        .env("ATOMOS_ADMIN_KEY", super::vaulted::administrator_key_file())
        .env("ATOMOS_TEST_CLOCK", "real")
        .args(["test".as_ref(), image.as_os_str()])
        .args(["--cache".as_ref(), at.join("cache").as_os_str()])
        .args(crate::common::released::programs())
        .args(arguments)
        .process_group(0);
    command
}

/// The flag that names standard input as the source of `typed`'s one line,
/// as a script hands `atomos test <arguments>` a secret (CLI-026): the
/// passphrase of the vault `--vault` names, or else of the administrator
/// key -- which a project's vault, `atomos.project.vault`, is opened with
/// too (realuse-r17-4). None where nothing is typed.
fn standard_input_named<'a>(arguments: &[&str], typed: &[&str]) -> Vec<&'a str> {
    let vault = arguments
        .iter()
        .position(|&word| word == "--vault")
        .and_then(|at| arguments.get(at + 1))
        .map(Path::new);
    match typed {
        [] => Vec::new(),
        [_] if vault.is_some_and(|vault| !vault.ends_with("atomos.project.vault")) => {
            vec!["--vault-passphrase-file", "-"]
        }
        [_] => vec!["--passphrase-file", "-"],
        more => panic!(
            "a script hands one secret on standard input, not {}",
            more.len()
        ),
    }
}

/// `atomos test` of `image`, its machine keeping the clock `clock` names
/// (`ATOMOS_TEST_CLOCK`), with `arguments` said as they are -- what the long
/// tier leaves out of others is the test's to leave out here -- and `typed`
/// on its standard input, named by its flag ([`standard_input_named`]),
/// its machines' consoles kept in `consoles` where it names a directory:
/// what it said, and whether it passed.
pub(crate) fn atomos_test_run(
    image: &Path,
    at: &Path,
    (arguments, typed): (&[&str], &[&str]),
    (clock, consoles): (&str, Option<&Path>),
) -> (String, bool) {
    atomos_test_ran(image, at, (arguments, typed), (clock, None, consoles))
}

/// The most hours [`atomos_test_lived`] lets a long run live: what
/// [`Timeout::LongRun`] holds beside the hour its machines' boots and its
/// rounds of claims before and after them take. `atomos test` itself takes
/// up to a day (`ATOMOS_TEST_LONG_RUN`), which no test waits for.
pub(crate) const LIVED_AT_MOST: u32 = 8;

/// [`atomos_test_run`] on the real clock, its machine living the long run
/// of `hours` (`ATOMOS_TEST_LONG_RUN`) beside its neighbours, within
/// [`Timeout::LongRun`].
///
/// # Panics
///
/// Where `hours` is none, or more than [`LIVED_AT_MOST`]: a run its
/// timeout would kill before its verdict, refused before it starts.
pub(crate) fn atomos_test_lived(
    image: &Path,
    at: &Path,
    (arguments, typed): (&[&str], &[&str]),
    hours: u32,
) -> (String, bool) {
    assert!(
        (1..=LIVED_AT_MOST).contains(&hours),
        "a long run of {hours} hours does not fit its timeout, Timeout::LongRun: it takes 1 to \
         {LIVED_AT_MOST}"
    );
    atomos_test_ran(image, at, (arguments, typed), ("real", Some(hours), None))
}

/// [`atomos_test_run`], on the clock `clock`, the long run of the hours
/// `long_run` where one is said, and its machines' consoles kept in
/// `consoles` where it names a directory.
fn atomos_test_ran(
    image: &Path,
    at: &Path,
    (arguments, typed): (&[&str], &[&str]),
    (clock, long_run, consoles): (&str, Option<u32>, Option<&Path>),
) -> (String, bool) {
    shared_with_every_test(&at.join("cache"));
    steps_of_the_run(&at.join("cache"));
    keyed(image, arguments);
    let mut command = crate::common::atomos()
        .env("ATOMOS_ADMIN_KEY", super::vaulted::administrator_key_file())
        .env("ATOMOS_TEST_CLOCK", clock);
    if let Some(hours) = long_run {
        command = command.env("ATOMOS_TEST_LONG_RUN", hours.to_string());
    }
    if let Some(kept) = consoles {
        command = command.env("ATOMOS_TEST_CONSOLES", kept);
    }
    // A command that needed nothing has stopped listening, which is no
    // failure of its: a run takes no unread input for one.
    let out = command
        .args(["test".as_ref(), image.as_os_str()])
        .args(["--cache".as_ref(), at.join("cache").as_os_str()])
        .args(crate::common::released::programs())
        .args(arguments)
        .args(standard_input_named(arguments, typed))
        .stdin(
            typed
                .iter()
                .flat_map(|line| [*line, "\n"])
                .collect::<String>(),
        )
        .timeout(if long_run.is_some() {
            Timeout::LongRun
        } else {
            Timeout::Acceptance
        })
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        out.status.success(),
    )
}

/// A virtual machine with two services of its operator's on a network, one
/// of which a test of the project's asks (roadmap M3.154).
pub(crate) const SERVED_CONFIGURATION: &str = "data/machines/served/served.atomos.yaml";

/// A virtual machine of nothing else, built and tested by one command
/// (`atomos build --test`, Q-185).
pub(crate) const TESTED_CONFIGURATION: &str = "data/machines/tested/tested.atomos.yaml";

/// `atomos test` of `configuration`, copied to a directory of its own: the
/// image it describes built into the cache under `at`, tested, and nothing
/// placed beside it or left in the cache once it passed.
pub(crate) fn tested_elsewhere_it_places_nothing(at: &Path, configuration: &Path) {
    let elsewhere = at.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).expect("a directory of its own");
    let moved = elsewhere.join("tested.atomos.yaml");
    std::fs::copy(configuration, &moved).expect("the machine");
    std::fs::copy(
        configuration.with_file_name(atomos_config::project::FILE),
        elsewhere.join(atomos_config::project::FILE),
    )
    .expect("its project");
    // The machine's keys made before the run, as `atomos_test` would make
    // them, so that what the run does to them is seen: each by its SHA-256,
    // which says a key changed without saying the key.
    super::building::every_machine_keyed(&elsewhere);
    let signing = super::building::machine_keys(&elsewhere, "tested");
    let project_keys = super::building::project_keys(&moved);
    let before = (digests_in(&signing), digests_in(&project_keys));
    let (said, passed) = atomos_test(&moved, at);
    assert!(passed, "the configuration's image did not pass:\n{said}");
    assert!(
        said.contains("Build complete") && said.contains("Test passed"),
        "{said}"
    );
    // Beside the project and its machine only the project's lock list, which
    // a build without one writes for every project (M15.22) and which is
    // read back as atomos writes it -- and the project's keys, which the
    // operator keeps there as `atomos init` makes them (Q-405, Q-223, behind
    // the `.gitignore` lines it writes), and which this test made before
    // the run, as `atomos_test` makes them for every machine of a project.
    // The run added nothing to them and changed none: its machine's
    // directory holds the keys the test made, each as it was, and no key of
    // the run's. Beside the db key and its certificate lies the lock the pair
    // was laid under, `secure-boot-db.lock`, which `atomos init` leaves there
    // as the test did: the pair is two files, and two commands at once that
    // each found neither would otherwise each lay one half of its own.
    let lock = "atomos.project.lock";
    let keys = Path::new(atomos_config::project::FILE).with_extension("keys");
    let keys = keys.to_str().expect("a name");
    assert_eq!(
        names_in(&elsewhere),
        [
            keys,
            lock,
            atomos_config::project::FILE,
            "tested.atomos.yaml"
        ],
        "nothing but the lock list placed beside the project and its machine"
    );
    assert_eq!(
        names_in(&elsewhere.join(keys)),
        [
            "secure-boot-db.crt",
            "secure-boot-db.key",
            "secure-boot-db.lock",
            "tested"
        ],
        "the project's db key in its keys, above its machine's own (Q-405)"
    );
    assert_eq!(
        (
            before.0.keys().map(String::as_str).collect::<Vec<_>>(),
            before.1.keys().map(String::as_str).collect::<Vec<_>>()
        ),
        (
            vec!["pcr-policy-ready.key", "pcr-policy.key"],
            vec![
                "secure-boot-db.crt",
                "secure-boot-db.key",
                "secure-boot-db.lock"
            ]
        ),
        "the test made the operator's keys"
    );
    assert_eq!(
        (digests_in(&signing), digests_in(&project_keys)),
        before,
        "the run kept nothing of its own among the operator's keys, and changed none of them"
    );
    let written = std::fs::read_to_string(elsewhere.join(lock)).expect("the lock list");
    atomos_engine::lock::read(&written).unwrap_or_else(|error| {
        panic!(
            "the lock list reads back: {}
{written}",
            atomos_error::said(&error)
        )
    });
    // And nothing kept of the run once it passed: the image built for it
    // was in the run's own directory.
    assert_eq!(
        names_in(&at.join("cache/test")),
        Vec::<String>::new(),
        "a run that passed leaves nothing behind"
    );
}

/// That the breaking run `said` tells passed (Q-239), and each of `claims`,
/// by its id, was broken, asked failing and mended in it: told held -- a
/// check mark -- after the run counts what it breaks, as only a claim that
/// failed while broken and held once mended is.
pub(crate) fn broken_and_mended(said: &str, claims: &[&str]) {
    assert!(said.contains("Breaking passed"), "{said}");
    let Some((_, broken)) = said.split_once("each said as it is broken") else {
        panic!("no breaking run was told:\n{said}");
    };
    for claim in claims {
        assert!(
            broken.contains(&format!("\u{2713} {claim} [")),
            "{claim} was not broken, asked failing and mended:\n{said}"
        );
    }
}

/// That the breaking run `said` tells the claim of the pods a node creates
/// (`k3s:node_pods`) failed while broken for the harm its breaker lets in:
/// the node's mirror pod, admitted with the policy bound to warn alone,
/// made and read as a ready endpoint of a workload's `Service` at the
/// address the node said of it -- never merely for a wait run out.
pub(crate) fn a_node_s_pod_was_a_ready_endpoint_while_broken(said: &str) {
    let because = broken_because(said, "k3s:node_pods");
    assert!(
        !because.is_empty()
            && because.iter().all(|why| {
                why.contains("admitted to the node, its mirror pod a ready endpoint of the Service")
                    && why.contains("=192.0.2.1/true")
            }),
        "k3s:node_pods failed while broken for another reason: {because:?}\n{said}"
    );
}

/// Each file `directory` holds, by name, with its SHA-256 in hexadecimal.
fn digests_in(directory: &Path) -> std::collections::BTreeMap<String, String> {
    names_in(directory)
        .into_iter()
        .filter(|name| directory.join(name).is_file())
        .map(|name| {
            let bytes = std::fs::read(directory.join(&name)).expect("the file");
            (
                name,
                atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
            )
        })
        .collect()
}

/// The image made from `uki`, placed at `placed`, for a test by the
/// shipped daemon, kept in the cache at `cache` for the next test of the
/// same build to boot (Q-184) -- and counted there as what the cache keeps:
/// the one test image, under the name its inputs give it, sealed whole and
/// fitted for a test; reached by the root anchored at the image placed,
/// which alone reaches it, so that no collection takes it while the image
/// is what it was (decision 0091) -- as `atomos cache show` says it.
pub(crate) fn the_test_image_is_kept_for_the_image_placed(cache: &Path, placed: &Path, uki: &[u8]) {
    // The one image made for the test, in the cache, whole under the seal
    // every entry of the cache carries (Q-080).
    let directory = cache.join(atomos_cache::places::TESTS);
    let names = names_in(&directory);
    let [name] = names.as_slice() else {
        panic!("the image made for the test, alone in the cache: {names:?}");
    };
    let kept = std::fs::read(directory.join(name)).expect("the test image");
    let fitted =
        atomos_engine::store::opened_test_image(name, &kept).expect("the test image, whole");
    // Named as `fitted_for_a_test` keeps it -- of the shipped UKI and the
    // whole test fitting: the daemon, no stand-in for atomos Setup, as the tested machine
    // has no vault for one to stage, and the certificates a version is
    // admitted by its layer lays, the run's own key's among them (roadmap
    // M8.51), which only the image says.
    let initrd = |image| {
        atomos_boot_disk::uki::carried(image, atomos_boot_disk::uki::Section::Initrd)
            .expect("its initrd")
    };
    // The shipped initrd without the `ready` phase's key the build laid at
    // its end (decision 0065), which a test image lays no more.
    let layer = &initrd(fitted)[atomos_image::pcr::unlaid(initrd(uki)).len()..];
    let signers = super::building::newc_members(layer)
        .into_iter()
        .find(|(path, _)| {
            path.strip_prefix(atomos_engine::deliver::TEST_LAYER)
                == Some(atomos_image::admission::SIGNERS)
        })
        .map(|(_, bytes)| std::str::from_utf8(bytes).expect("PEM").to_owned())
        .expect("the certificates a version is admitted by, in the test's layer");
    let testd = std::fs::read(super::building::shipped("atomos-testd")).expect("the daemon");
    assert_eq!(
        *name,
        atomos_test_image::kept_as(
            uki,
            &atomos_test_image::fitting::TestFitting {
                signers: Some(&signers),
                ..atomos_test_image::fitting::TestFitting::alone(&testd)
            }
        )
        .expect("a fitting that is kept"),
        "the image made for the test, under the name its inputs give it"
    );
    assert_eq!(
        atomos_image::signed_data::Vouching::read_pem(&signers)
            .expect("certificates")
            .signatories()
            .count(),
        2,
        "the project's and the run's own:\n{signers}"
    );
    let cmdline = atomos_boot_disk::uki::carried(fitted, atomos_boot_disk::uki::Section::Cmdline)
        .expect("its cmdline");
    assert!(
        atomos_image_names::fitted_for_a_test(std::str::from_utf8(cmdline).expect("text")),
        "the image kept is the one made for a test"
    );
    // The bill `atomos cache show` reads: what each place keeps, and what
    // each root reaches.
    let survey = atomos_cache::places::domain(cache)
        .survey(&atomos_cache::collection::Policy::reached(None));
    let images = survey
        .places
        .iter()
        .find(|(place, _)| *place == atomos_cache::places::TESTS)
        .map(|(_, standing)| *standing)
        .expect("the test images' place");
    assert_eq!(
        (
            images.kept.entries,
            images.recent.entries,
            images.unreached.entries
        ),
        (1, 0, 0),
        "{images:?}"
    );
    let anchored = std::path::absolute(placed).expect("an absolute path");
    let root = survey
        .roots
        .iter()
        .find(|root| root.anchor == atomos_cache::roots::Anchor::File(anchored.clone()))
        .unwrap_or_else(|| panic!("no root anchored at {}", anchored.display()));
    assert!(root.live, "{root:?}");
    assert_eq!(
        (root.references, root.exclusive.entries),
        (1, 1),
        "{root:?}"
    );
}

/// What a directory holds, by name, in order.
pub(crate) fn names_in(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap_or_else(|why| panic!("{}: {why}", directory.display()))
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// What `atomos test` `said` of a project of two machines, each disturbed
/// by a delayed and then a lossy link (M3.175): both profiles named on both
/// machines' summaries, what the links did to the frames they were handed,
/// every claim held meanwhile, and one test whose bound the delay rules out,
/// said apart with why -- which begins `ruled_out` -- and never failed. Read
/// from the summaries' columns, each unwrapped (`columns`).
pub(crate) fn held_through_a_degraded_link(said: &str, ruled_out: &str) {
    let columns = columns(said);
    let why = format!(
        "{ruled_out}, where the link alone may take 260 ms there and back (ITU-T Y.1541 class 0)"
    );
    for (what, times) in [
        (
            "every wired segment's frames held 75 to 125 ms (ITU-T Y.1541 class 0)",
            2,
        ),
        (
            "every wired segment's frames lost at 1.0% (3GPP TS 23.203 QCI 1)",
            2,
        ),
        // What the links did, said: frames handed to them, held or lost.
        (" ms on average; every claim held meanwhile", 2),
        (" frames lost, ", 2),
        ("every claim held meanwhile", 4),
        ("1 cannot on such a link", 1),
        (why.as_str(), 1),
    ] {
        assert_eq!(columns.matches(what).count(), times, "{what}:\n{said}");
    }
    assert_eq!(
        said.matches("Not to hold on a degraded link").count(),
        1,
        "{said}"
    );
    for nothing in [" 0 frames held", "of 0 frames lost"] {
        assert!(
            !columns.contains(nothing),
            "a link nothing crossed:\n{said}"
        );
    }
}

/// The text of every summary's rows, column by column: a summary's table
/// wraps each cell within its column, so a row read across interleaves
/// the cells beside it. Each piece of a row -- after the frame, set apart
/// from the next by two spaces or more -- joins the others that begin in
/// the same place, in order; the columns follow each other.
pub(crate) fn columns(said: &str) -> String {
    let mut columns = std::collections::BTreeMap::<usize, Vec<String>>::new();
    for row in said.lines().filter_map(|line| {
        line.trim_end()
            .strip_prefix('\u{2502}')
            .and_then(|row| row.strip_suffix('\u{2502}'))
    }) {
        let characters: Vec<char> = row.chars().collect();
        let mut at = 0;
        while at < characters.len() {
            if characters[at] == ' ' {
                at += 1;
                continue;
            }
            let start = at;
            while at < characters.len()
                && !(characters[at] == ' ' && characters.get(at + 1).is_none_or(|c| *c == ' '))
            {
                at += 1;
            }
            columns
                .entry(start)
                .or_default()
                .push(characters[start..at].iter().collect());
        }
    }
    columns
        .into_values()
        .map(|pieces| pieces.join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What leaves a machine that neither dials nor joins a WLAN two
/// disturbances: its power lost -- the reset button -- and its writable
/// layer and pool filled and emptied (Q-265). The journal outlives the full
/// pool since Q-287 is built: its dataset keeps room of its own, a
/// `reservation`, which nothing else written to the pool takes, so journald
/// goes on writing this boot to it (`journal:boot_kept`).
pub(crate) const LOSES_ITS_POWER: &[&str] = &[
    "--leave-out",
    "delay",
    "--leave-out",
    "loss",
    "--leave-out",
    "cables",
    "--leave-out",
    "dhcp",
    "--leave-out",
    "routes",
    "--leave-out",
    "dns",
    "--leave-out",
    "reboot",
];

/// The operator's own tests the kept machine asks (Q-186, Q-254, Q-256),
/// each once: one of each kind it answers of itself.
pub(crate) const KEPT_TESTS: &[&str] = &[
    "hostname-written",
    "no-telnet",
    "ssh-configured",
    "home-mounted",
    "sshd-active",
    "sshd-running",
    "not-forwarding",
    "zfs-loaded",
    "ada-known",
    "systemd-ran",
    "sudo-known",
    "systemd-installed",
    "machine-id-linked",
    "sshd-listening",
    "memory-to-spare",
    "room-at-home",
];

/// A machine that dials its provider (Q-157).
pub(crate) const DIALLING_CONFIGURATION: &str = "data/machines/dialing/dialing.atomos.yaml";

/// Wait until the provider saw `step`, or fail with what it saw.
pub(crate) fn provider_saw(provider: &Concentrator, step: &str, patience: Duration) {
    let started = std::time::Instant::now();
    while !provider.seen().iter().any(|seen| seen == step) {
        assert!(
            started.elapsed() < patience,
            "the provider did not see {step:?} within {patience:?}: {:?}",
            provider.seen()
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the stand-in provider's record of a PPP step, read again every second; the event it should wait on instead: the step itself, a condition variable atomos_provider_simulator's Concentrator signals as it records one"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// That in what the provider `seen` of a session, it asked for `declined`
/// first and the machine declined it -- never agreeing to it -- then proved
/// itself by `then` (the cryptography standard of 2026-12-13: MS-CHAPv1 and
/// EAP-MD5 are refused always).
pub(crate) fn declined_for(seen: &[String], declined: Proof, then: Proof) {
    for step in [
        format!("LCP declined {declined}"),
        format!("{then} accepted"),
    ] {
        assert!(seen.contains(&step), "{step}: {seen:?}");
    }
    let agreed = |saw: &String| saw.starts_with("LCP: the machine agreed to");
    assert!(!seen.iter().any(agreed), "{seen:?}");
}

/// What the provider `seen` from its first hang-up on: the session dialled
/// after it.
pub(crate) fn hung_up(seen: &[String]) -> Vec<String> {
    let after = seen
        .iter()
        .position(|step| step == "hung up session 1")
        .unwrap_or_else(|| panic!("never hung up: {seen:?}"));
    seen[after..].to_vec()
}

/// That the prober held every claim it makes about itself, as `atomos test`
/// said in `said` -- it warns where one did not: `updates:blessed` among
/// them, which holds only where its own disk starts it as a machine's does,
/// by its systemd-boot under the version's name (stage 3 of 46a2735c).
pub(crate) fn the_prober_held_its_own_claims(said: &str) {
    assert!(
        !said.contains("the prober's claims about itself did not all hold"),
        "{said}"
    );
}

/// Every claim of k3s, and of the dataset it keeps its data on, held on
/// the member a cluster's test boots: shown with its check mark in what
/// `atomos test` said.
pub(crate) fn every_claim_of_the_member_held(said: &str) {
    let claims = [
        "k3s:release",
        "k3s:running",
        "k3s:ready",
        "k3s:node",
        "k3s:voters",
        "k3s:memory",
        "k3s:started",
        "k3s:below_the_base",
        "k3s:controllers",
        "k3s:with_its_authorities",
        "k3s:apart_from_the_start",
        "k3s:tls/api",
        "k3s:tls/kubelet",
        "k3s:tls/etcd",
        "k3s:tls/etcd_peers",
        "k3s:pod_security_labels",
        "k3s:workload_objects",
        "k3s:node_pods",
        "k3s:workload_bounds",
        "k3s:pod_sources",
        "k3s:pods_resolver",
        "k3s:granted_devices",
        "k3s:pods_tasks",
        "storage:owned/var/lib/rancher/k3s",
    ];
    for claim in claims {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim}:\n{said}"
        );
    }
}

/// The claims the breaking run of `said` answered and did not break, each by
/// its id, with the `--unbroken` that said so: a line each, `<id> [<origin>]
/// <n> of <all>: answered, and not broken in this run: --unbroken <it>`.
pub(crate) fn left_unbroken(said: &str) -> std::collections::BTreeMap<String, String> {
    said.lines()
        .filter_map(|line| {
            let (told, selector) =
                line.split_once(": answered, and not broken in this run: --unbroken ")?;
            let id = told.split(" [").next()?.split_whitespace().last()?;
            Some((id.to_owned(), selector.trim_end().to_owned()))
        })
        .collect()
}

/// The run `said` asked every claim but the catalogue's attacks it left out
/// (`--leave-out` [`THE_FLAGSHIP_ATTACKS`]): each claim not asked one of
/// them, said left out by that, and one at least. In the release tier,
/// which leaves nothing out ([`atomos_test_told`]) and asks the catalogue
/// on every machine, every claim asked, the catalogue's among them.
pub(crate) fn only_the_flagship_s_attacks_not_asked(said: &str) {
    let unasked = not_asked(said);
    if release_tier() {
        assert!(
            unasked.is_empty() && said.contains(&format!("\u{2713} {THE_FLAGSHIP_ATTACKS}")),
            "not asked in the release tier, which leaves nothing out: {unasked:?}\n{said}"
        );
        return;
    }
    let left_out = format!("left out: --leave-out {THE_FLAGSHIP_ATTACKS}");
    assert!(
        !unasked.is_empty()
            && unasked
                .iter()
                .all(|(id, row)| id.starts_with(THE_FLAGSHIP_ATTACKS) && row.contains(&left_out)),
        "not asked: {unasked:?}\n{said}"
    );
}

/// The claims the run `said` tells as not asked, in its summary's "Not
/// asked" table, each by its id with the rest of its row after it, its
/// wrapped lines joined: its origin, and why it was not asked. The table's
/// first line names its columns, and is no claim.
pub(crate) fn not_asked(said: &str) -> std::collections::BTreeMap<String, String> {
    let mut rows = std::collections::BTreeMap::<String, String>::new();
    let mut within = false;
    let mut header = false;
    let mut last: Option<String> = None;
    for line in said.lines() {
        if line.starts_with("\u{251c}\u{2500} Not asked ") {
            within = true;
            header = true;
            continue;
        }
        if !within {
            continue;
        }
        let Some(row) = line.strip_prefix("\u{2502} ") else {
            within = false;
            continue;
        };
        let text = row.trim_end_matches([' ', '\u{2502}']);
        if std::mem::take(&mut header)
            && text
                .split("  ")
                .map(str::trim)
                .filter(|cell| !cell.is_empty())
                .eq(["Claim", "Derived from", "Why"])
        {
            continue;
        }
        // A row's later lines go on where its reason began, and begin with
        // a space.
        match text.split_once(' ') {
            Some((id, rest)) if !id.is_empty() => {
                rows.insert(id.to_owned(), rest.trim().to_owned());
                last = Some(id.to_owned());
            }
            _ => {
                if let Some(row) = last.as_ref().and_then(|id| rows.get_mut(id)) {
                    row.push(' ');
                    row.push_str(text.trim());
                }
            }
        }
    }
    rows
}

/// That a machine booted to break what it claims (Q-230) held first what it
/// should, as the same machine booted to hold them does: every claim it
/// makes about itself but those `not_built` excuses, each with its reason
/// ([`every_claim_it_makes_about_itself`]), and nothing failed to start
/// ([`nothing_failed_to_start`], its stops read from the journal
/// `machine` handed out) -- a claim that failed there is one no
/// breaker is asked of, and a unit that failed takes what hangs on it out
/// of the run unseen. Then that it said so of each, and as it should: none
/// held while broken, none was left unmended, and none was without a
/// breaker -- a claim its module says is unbreakable says why. What the
/// machine `said`: its console, and its daemon's transcript.
pub(crate) fn broke_as_it_should(said: &Said, machine: &Machine, not_built: &[(&str, &str)]) {
    broke_as_it_should_on(said, machine, not_built, &[]);
}

/// [`broke_as_it_should`], on hardware where the claims `unbreakable` hold
/// whatever their breaker takes, each with why: each of them held while
/// broken, as it must there -- so that the list holds no claim that broke --
/// and every other claim broke.
pub(crate) fn broke_as_it_should_on(
    said: &Said,
    machine: &Machine,
    not_built: &[(&str, &str)],
    unbreakable: &[(&str, &str)],
) {
    // What the daemon said until its first summary: every claim asked once
    // before anything was broken.
    let transcript = said.transcript();
    let holding = transcript
        .find("TESTD summary ")
        .and_then(|at| {
            transcript[at..]
                .find('\n')
                .map(|end| transcript.before(at + end + 1))
        })
        .unwrap_or_else(|| {
            panic!(
                "the daemon did not report before it broke:\n{}",
                tail(transcript)
            )
        });
    every_claim_it_makes_about_itself(&holding, not_built, 20);
    // What the console said until the journal's copy of that summary: the
    // boot, before anything was broken. The cut is the one place the
    // console is read for a line of the daemon's, as its place alone: the
    // console holds no line of its own where the breaking run begins.
    let console = said.console();
    let booted = console
        .find("TESTD summary ")
        .and_then(|at| console[at..].find('\n').map(|end| &console[..at + end]))
        .unwrap_or_else(|| {
            panic!(
                "the console holds no copy of the daemon's summary, where the breaking run \
                 begins:\n{}",
                tail(console)
            )
        });
    nothing_failed_to_start(booted, machine);
    // Each line once, by its words.
    let lines: Vec<&str> = reported(said)
        .into_iter()
        .filter(|line| line.starts_with("TESTD broken "))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("TESTD broken summary ")),
        "the breaking run did not end:\n{}",
        tail(transcript)
    );
    // For whoever runs it by hand, with --nocapture: what was broken how.
    println!("{}", lines.join("\n"));
    let held_here = |line: &str| {
        unbreakable
            .iter()
            .any(|(claim, _)| line.starts_with(&format!("TESTD broken held {claim} ")))
    };
    for (claim, why) in unbreakable {
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with(&format!("TESTD broken held {claim} "))),
            "{claim} is not unbreakable here, where {why}:\n{}",
            lines.join("\n")
        );
    }
    let wrong: Vec<&&str> = lines
        .iter()
        .filter(|line| {
            (line.starts_with("TESTD broken held ") && !held_here(line))
                || line.starts_with("TESTD broken unmended ")
        })
        .collect();
    let unbroken: Vec<&&str> = lines
        .iter()
        .filter(|line| {
            // Why, after the tab, escaped as the daemon writes it.
            line.starts_with("TESTD broken none ")
                && line.split_once('\t').is_some_and(|(_, why)| {
                    atomos_test_world::unescape(why).starts_with("no breaker for a ")
                })
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} claim(s) held while broken, or were not mended:\n{}\nall of it:\n{}",
        wrong.len(),
        wrong
            .iter()
            .map(|line| format!("  {line}"))
            .collect::<Vec<_>>()
            .join("\n"),
        lines.join("\n")
    );
    assert!(
        unbroken.is_empty(),
        "claims without a breaker, or a reason why none:\n{}",
        unbroken
            .iter()
            .map(|line| format!("  {line}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// That `atomos test` said it started the machine under Secure Boot, on
/// firmware enrolling its db certificate (M0.47) -- a key of the test's own,
/// which [`atomos_test_run`] makes -- and that OpenZFS's module, its build
/// signed it with, loaded there under `module.sig_enforce=1`: the ARC is
/// what it was loaded with, and the pool is imported.
pub(crate) fn zfs_loaded_under_secure_boot(said: &str) {
    assert!(
        said.contains("starts under Secure Boot"),
        "not started under Secure Boot:\n{said}"
    );
    for claim in ["storage:arc", "storage:imported/data"] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold, so zfs.ko did not load:\n{said}"
        );
    }
}

/// The four reports `--report` asks for, in `directory`, by their format's
/// word: the arguments that ask for every one of them.
pub(crate) fn every_report(directory: &Path) -> Vec<String> {
    ["ctrf", "junit", "tap", "events"]
        .into_iter()
        .flat_map(|format| {
            [
                "--report".to_owned(),
                format!("{format}={}", directory.join(format).display()),
            ]
        })
        .collect()
}

/// What libxml2's `xmllint` says of `file` asked with `arguments`: its
/// output, its last line break taken off -- or, where it refused, why.
fn xmllint(file: &Path, arguments: &[&str]) -> Result<String, String> {
    let read = atomos_testkit::run::Run::new("xmllint")
        .args(arguments)
        .args([file])
        .output()
        .map_err(|error| atomos_error::said(&error))?;
    if read.status.success() && read.stderr.is_empty() {
        Ok(String::from_utf8_lossy(&read.stdout)
            .trim_end_matches('\n')
            .to_owned())
    } else {
        Err(String::from_utf8_lossy(&read.stderr).into_owned())
    }
}

/// Every report a run that passed wrote in `directory` ([`every_report`]),
/// each held to its format by its oracle -- CTRF's schema and CTRF Stream's
/// lifecycle (`atomos-report-oracles`), TAP 14's grammar, and libxml2's
/// reading of the JUnit XML -- and all four saying the same tests: each
/// claim of each of `machines`, one entry a phase, none failed, and `place`
/// -- the project's own test named first, then its file's name -- at its
/// file, line and column.
pub(crate) fn reported_alike(directory: &Path, machines: &[&str], place: (&str, &str)) {
    let read = |format: &str| {
        std::fs::read_to_string(directory.join(format))
            .unwrap_or_else(|error| panic!("the {format} report: {}", atomos_error::said(&error)))
    };
    // CTRF 0.4: its schema, and the testId of each test.
    let ctrf: atomos_json::Value = atomos_json::from_str(&read("ctrf")).expect("CTRF's JSON");
    assert_eq!(atomos_report_oracles::ctrf::report(&ctrf), Ok(()));
    let tests = ctrf["results"]["tests"].as_array().expect("its tests");
    let summary = &ctrf["results"]["summary"];
    assert_eq!(summary["tests"].as_u64(), u64::try_from(tests.len()).ok());
    assert_eq!(summary["failed"], 0, "{summary}");
    let ids: std::collections::BTreeSet<String> = tests
        .iter()
        .map(|test| {
            let id = test["testId"].as_str().expect("a testId").to_owned();
            let machine = id.split_once('/').map(|(machine, _)| machine);
            assert!(
                machine.is_some_and(|machine| machines.contains(&machine)),
                "{id}"
            );
            id
        })
        .collect();
    assert_eq!(ids.len(), tests.len(), "each test once");
    let (own, file) = place;
    let declared = tests
        .iter()
        .find(|test| test["name"] == own)
        .unwrap_or_else(|| panic!("{own} is not reported"));
    assert!(
        declared["filePath"]
            .as_str()
            .is_some_and(|path| path.ends_with(file)),
        "{declared}"
    );
    assert!(declared["line"].as_u64().is_some(), "{declared}");
    assert!(
        declared["extra"]["de.ts13.atomos.test"]["place"]["column"]
            .as_u64()
            .is_some(),
        "{declared}"
    );
    // CTRF Stream: complete, every record of the run's, each test's
    // execution finished once.
    let stream = read("events");
    assert_eq!(
        atomos_report_oracles::stream::read(&stream),
        Ok(atomos_report_oracles::stream::Ended::Complete)
    );
    let events: Vec<atomos_json::Value> = stream
        .lines()
        .map(|line| atomos_json::from_str(line).expect("a record a line"))
        .collect();
    let streamed: Vec<String> = events
        .iter()
        .filter(|event| event["event"] == "execution.finished")
        .map(|event| event["testId"].as_str().expect("a testId").to_owned())
        .collect();
    assert_eq!(streamed.len(), ids.len(), "each test once");
    assert_eq!(
        streamed
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
        ids
    );
    assert!(events.iter().all(|event| event["runId"] == ctrf["runId"]));
    // TAP 14, read by its grammar: a test point each, none failed, none
    // bailed out.
    let tap = read("tap");
    let points = atomos_report_oracles::tap::read(&tap)
        .unwrap_or_else(|why| panic!("TAP 14 does not read it: {why}"));
    assert_eq!(points.planned, ids.len());
    assert!(points.bailed.is_empty(), "{:?}", points.bailed);
    assert!(points.points.iter().all(|point| point.ok), "{tap}");
    assert_eq!(
        points
            .points
            .iter()
            .map(|point| point.description.clone())
            .collect::<std::collections::BTreeSet<_>>(),
        ids
    );
    junit_read_alike(directory, machines, ids.len(), place);
    told((own, declared, summary), (&stream, &tap, &read("junit")));
}

/// The JUnit report in `directory`, read by libxml2 as a CI's reader reads
/// it: well-formed, a suite each of `machines`, a case each of its `tests`,
/// no failure and no error, and `place` -- the project's own test, then its
/// file's name -- where it was declared.
fn junit_read_alike(directory: &Path, machines: &[&str], tests: usize, (own, file): (&str, &str)) {
    let junit = directory.join("junit");
    xmllint(&junit, &["--noout"]).unwrap_or_else(|why| panic!("not well-formed XML: {why}"));
    let asked = |expression: &str| {
        xmllint(&junit, &["--xpath", expression])
            .unwrap_or_else(|why| panic!("{expression}: {why}"))
    };
    assert_eq!(
        asked("count(/testsuites/testsuite)"),
        machines.len().to_string()
    );
    assert_eq!(
        asked("concat(count(//testcase), ' ', /testsuites/@tests)"),
        format!("{tests} {tests}")
    );
    assert_eq!(asked("count(//failure | //error)"), "0");
    assert!(
        asked(&format!("string(//testcase[@name='{own}']/@file)")).ends_with(file),
        "{own}"
    );
}

/// What each report said of the test `own` -- CTRF's `test` of it and the
/// run's `summary`, the event stream's `events`, `tap` and `junit` -- read
/// back into the test's output: what a reader of the run looks at first.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn told(
    (own, test, summary): (&str, &atomos_json::Value, &atomos_json::Value),
    (events, tap, junit): (&str, &str, &str),
) {
    let named = format!("/{own}");
    let point: Vec<&str> = tap
        .lines()
        .skip_while(|line| !line.ends_with(&named))
        .take_while(|line| *line != "  ...")
        .collect();
    let of = |text: &str, said: &str| -> String {
        text.lines()
            .filter(|line| line.contains(said))
            .collect::<Vec<_>>()
            .join("\n")
    };
    eprintln!(
        "CTRF summary: {summary}\nCTRF test:\n{}\nevents:\n{}\nTAP:\n{}\n  ...\nJUnit:\n{}",
        atomos_json::to_string_pretty(test).expect("JSON"),
        of(events, &format!("{named}\"")),
        point.join("\n"),
        of(junit, &format!("name=\"{own}\"")),
    );
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_testkit::timeout::Timeout;

    use super::{LIVED_AT_MOST, atomos_test_lived};

    /// Verifies: M0.785 (the long run's eight hours within nine).
    /// Technique: boundary. Oracle: the coordinator's ruling of 2026-12-31
    /// on the eight-hour router -- nine hours its limit, the hour beside
    /// the eight its boot's and its rounds'.
    #[test]
    fn the_long_run_s_hours_and_the_hour_of_its_rounds_are_its_timeout() {
        let hour = Timeout::LongRun.duration() / (LIVED_AT_MOST + 1);
        assert_eq!(hour.as_secs(), 60 * 60);
    }

    /// Verifies: M0.785. Technique: boundary -- one hour past the most,
    /// and none. Oracle: [`Timeout::LongRun`], which would kill the run in
    /// its ninth hour, with no verdict (review of releasereds, finding 5).
    #[test]
    fn a_long_run_longer_than_its_timeout_holds_is_refused_before_it_starts() {
        for hours in [0, LIVED_AT_MOST + 1] {
            let refused = std::panic::catch_unwind(|| {
                atomos_test_lived(
                    Path::new("/nonexistent"),
                    Path::new("/nonexistent"),
                    (&[], &[]),
                    hours,
                )
            })
            .expect_err("refused");
            let said = refused
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default();
            assert_eq!(
                said,
                format!(
                    "a long run of {hours} hours does not fit its timeout, Timeout::LongRun: it \
                     takes 1 to 8"
                )
            );
        }
    }
}
