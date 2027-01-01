// SPDX-License-Identifier: Apache-2.0

//! Every unit of every example machine's real build is the unit builder's,
//! a package's, or a link every image keeps (archreview-r16 R16-5, brief item
//! 3); and what its packages laid in systemd's and udev's directories is
//! the machine's golden (archreview-r107 R107-5 (2)).
//!
//! Each machine of each example project is assembled whole -- on a root
//! of Debian's packages, in the real sandbox, from the real archive at the
//! state the oracles' lock list pins (`ci/oracles/packages.lock`, which
//! pins systemd's packages), its packages' scripts run -- and every file
//! and link in systemd's directories of what came out
//! ([`atomos_objects::in_systemd_s_directories`]) is held to three
//! enumerations, which together are to be it, and none of which reads the
//! tree it is held to:
//!
//! - **the unit builder's record** ([`Rootfs::placed_units`]): each of its
//!   entries in the image as the builder placed it -- the same bytes or
//!   target, mode and owner;
//! - **what a package ships**, by the lists dpkg keeps of every package it
//!   installed (`/var/lib/dpkg/info/<package>.list`), each path read
//!   through the links the root has (`/lib` to `usr/lib`);
//! - **the links a package's script makes that every image keeps**:
//!   systemd's own ([`atomos_modules::systemd::OWN`]) and what the root's
//!   packages enable and is left as Debian enables it
//!   ([`atomos_modules::apt::ROOT_UNITS`]), the named sets
//!   neither of the others holds.
//!
//! A unit, a drop-in or a link in none of them is one a step wrote beside
//! the builder: what the in-process oracle (`units_are_the_builders`) does
//! not see, because no package step, no package's script and no tree of a
//! package's is in a build on the stand-in.
//!
//! The same composed tree is held to the image's seventeenth rule, with
//! the machine's own persistent places -- its datasets, its mounts, the
//! ESP (`atomos_engine::tmpfiles::reach::persistent`): no line a package's
//! `tmpfiles.d` file brings, and no command of a package's service that
//! runs, sets one of them again at every start (REQ-PERM-279). A build
//! asks that of the tree it ships; `assemble` stops before it, so this is
//! where a vendor's file is met on the machines that have the place it
//! reaches -- systemd's `home.conf` on a machine with a dataset at `/srv`,
//! which every image masks (`atomos_modules::tmpfiles::MASKED`), and,
//! with the mask taken away again, refuses. `/home` and `/srv` are in every
//! tree, root's, `0755`, as base-files makes them.
//!
//! And each hard need -- `Requires=`, `Requisite=`, `BindsTo=`, a link of a
//! `.requires` directory -- of what the builder placed names a unit the
//! real image holds (REQ-BUILD-794): the image's audit asks it of every
//! build ([`atomos_engine::audit::unheld_needs`]), and only here of the
//! packages' units the stand-in lacks.
//!
//! **systemd's and udev's parts, per machine.** Every file and link a
//! package laid in systemd's and udev's directories, with the package, as
//! the build's record names them
//! ([`atomos_engine::manifest::systemd_and_udev`]), is held to the
//! machine's golden (`tests/golden/systemd-and-udev/`, one file a machine):
//! a change of the lock list that adds or drops a unit, a generator, a rule
//! or a program of systemd's or udev's changes the golden in the same
//! reviewed commit, so that it is seen before a release carries it
//! (D-20261228-0305-2). `ATOMOS_BLESS=1` writes the goldens anew, the one
//! way they are written.
//!
//! Both halves in one binary, as the apt test: with the sentinel it is the
//! inside of a sandbox. Behind the `network` feature: it talks to a
//! registry and a Debian mirror. The machines are built a few at a time, in
//! one store, so that what they share -- OpenZFS's build, the ingress
//! program's -- is made once.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Mutex;

use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

/// What this binary answers to when it is the inside of a sandbox.
const SENTINEL: &str = "__sandbox";

/// How many machines are built at once: enough that the step ends within
/// its deadline, few enough that each build's own stages keep theirs.
const AT_ONCE: usize = 3;

/// Where dpkg keeps the list of what each package it installed ships, as
/// the image keys it.
const LISTS: &str = "var/lib/dpkg/info/";

/// The lock list the machines are built by: the oracles', which pins the
/// state of Debian's archive and systemd's packages in it.
const LOCK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../ci/oracles/packages.lock"
);

/// Where each machine's golden of systemd's and udev's parts is: one file a
/// machine, `<project>-<machine>.txt`.
const GOLDENS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/systemd-and-udev");

#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = std::path::PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_error::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    every_example_machine_s_units_are_the_builder_s_a_package_s_or_kept()
}

/// Verifies: REQ-BUILD-808. Technique: scenario. Oracle: approved.
/// Build every example machine, [`AT_ONCE`] at a time, by the oracles' lock
/// list, and hold each one's units to the three enumerations -- and each
/// hard need of a unit the builder placed to a unit the image holds, as the
/// image's audit asks it (`audit::unheld_needs`, REQ-BUILD-794), of the real
/// image, whose packages' units the stand-in of the in-process tests lacks
/// -- and what its packages laid in systemd's and udev's directories to its
/// golden.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn every_example_machine_s_units_are_the_builder_s_a_package_s_or_kept() -> ExitCode {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-example-units-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let machines = common::example_machines();
    assert!(
        machines.len() >= 9,
        "the examples' machines are read: {machines:?}"
    );
    let waiting = Mutex::new(machines.clone());
    let judged = Mutex::new(BTreeMap::new());
    std::thread::scope(|scope| {
        for worker in 0..AT_ONCE {
            let (waiting, judged, at) = (&waiting, &judged, temporary.path());
            scope.spawn(move || {
                loop {
                    let Some(machine) = waiting.lock().expect("the list").pop() else {
                        break;
                    };
                    let said =
                        assembled_for_real(at, worker, &machine).map(|(config, mut image)| {
                            // What the packages laid, read before the audit's
                            // breaker takes the masks away again.
                            let parts = parts(&image);
                            let mut refused = held(&image);
                            refused.extend(
                                atomos_engine::audit::unheld_needs(&image)
                                    .iter()
                                    .map(|carried| atomos_error::said(carried)),
                            );
                            let (audit, broken) = audited(&config, &mut image);
                            refused.extend(audit);
                            (refused, broken, parts)
                        });
                    judged.lock().expect("the verdicts").insert(machine, said);
                }
            });
        }
    });

    let (mut passed, mut failed, mut broken) = (0, 0, 0);
    for (machine, said) in judged.into_inner().expect("the verdicts") {
        match said {
            Err(why) => {
                println!("FAILED: {machine} builds: {why}");
                failed += 1;
            }
            Ok((refused, broke, parts)) => {
                if refused.is_empty() {
                    broken += usize::from(broke);
                    println!(
                        "ok: every unit of {machine} is the builder's, a package's or one every image keeps"
                    );
                    passed += 1;
                } else {
                    for why in refused {
                        println!("FAILED: {machine}: {why}");
                    }
                    failed += 1;
                }
                match parts_held(&machine, &parts) {
                    Ok(held) => {
                        println!("ok: systemd's and udev's parts of {machine} are {held}");
                        passed += 1;
                    }
                    Err(why) => {
                        println!("FAILED: systemd's and udev's parts of {machine}: {why}");
                        failed += 1;
                    }
                }
            }
        }
    }
    // The breaker ran on a machine with a dataset at /srv or /home: the
    // flagship's gateway keeps one at /srv.
    if broken == 0 {
        println!(
            "FAILED: no example machine has a dataset home.conf reaches: the breaker ran nowhere"
        );
        failed += 1;
    }
    let strays = goldens_of_no_machine(&machines);
    if strays.is_empty() {
        println!("ok: every golden of systemd's and udev's parts is an example machine's");
        passed += 1;
    }
    for stray in strays {
        println!(
            "FAILED: {GOLDENS}/{stray} is the golden of no example machine: remove it with the machine"
        );
        failed += 1;
    }
    if failed == 0 {
        println!("test result: ok. {passed} passed; 0 failed;");
        ExitCode::SUCCESS
    } else {
        println!("test result: FAILED. {passed} passed; {failed} failed;");
        ExitCode::FAILURE
    }
}

/// `machine`, `<project>/<file>`, assembled whole in a sandbox of
/// `worker`'s own under `at`, in the store all of them share.
fn assembled_for_real(
    at: &Path,
    worker: usize,
    machine: &str,
) -> Result<(atomos_config::schema::Config, Rootfs), String> {
    let (config, sources) = common::assembled_as_built(machine);
    let registry = atomos_modules::registry().map_err(|error| atomos_error::said(&error))?;
    let cache = atomos_engine::store::Cache::at(at).map_err(|error| atomos_error::said(&error))?;
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        at.join(format!("sandbox-{worker}")),
        at.join("packages"),
        std::env::current_exe().map_err(|error| atomos_error::said(&error))?,
        SENTINEL,
    )
    .map_err(|error| atomos_error::said(&error))?;
    let signing = atomos_engine::signing::Signing::new(
        atomos_build_signer::Keys::of_a_test_run()
            .map_err(|error| atomos_error::said(&error))?
            .on_a_thread()
            .map_err(|error| atomos_error::said(&error))?,
    );
    let text = std::fs::read_to_string(LOCK).map_err(|error| atomos_error::said(&error))?;
    let locking = atomos_engine::lock::Locking {
        lock: atomos_engine::lock::read(&text).map_err(|error| atomos_error::said(&error))?,
        at: Some(LOCK.into()),
        image: config.name.value.to_string(),
        mode: atomos_engine::lock::Mode::Kept,
    };
    atomos_engine::build::assemble_locked(
        (&config.clone().into(), &registry, &sources),
        (&sandbox, &signing),
        &cache,
        (&atomos_engine::material::Given::new(), Some(locking)),
        &atomos_engine::progress::Silent,
        common::checked(),
    )
    .map(|assembled| (config, assembled.rootfs))
    .map_err(|error| atomos_error::said(&error))
}

/// What of `image`, built of `config`, the seventeenth rule refuses with
/// the machine's persistent places, whether `/home` and `/srv` are not in
/// it as base-files makes them, and whether systemd's `home.conf` is not
/// masked; and whether the breaker ran: on a machine with a persistent
/// place at `/home` or `/srv` -- where `home.conf`'s lines act, at their
/// paths alone (`Q`, `q`), so a place below them is not reached -- or
/// above them, the tree with the mask taken away again, the last thing
/// asked of it, must be refused, naming the file.
fn audited(config: &atomos_config::schema::Config, image: &mut Rootfs) -> (Vec<String>, bool) {
    const HOME_CONF: &str = "/usr/lib/tmpfiles.d/home.conf";
    let places = atomos_engine::tmpfiles::reach::persistent(config, image);
    let own = atomos_engine::tmpfiles::set_again::Own::of(config);
    let mut refused = Vec::new();
    if let Err(carries) =
        atomos_engine::tmpfiles::set_again::nothing_set_again_at_start(image, &places, &own)
    {
        refused.push(atomos_error::said(&carries));
    }
    for path in ["/home", "/srv"] {
        let laid = image.entry(path).is_some_and(|entry| {
            matches!(entry.content, Content::Directory)
                && entry.mode & 0o7777 == 0o755
                && entry.owner == atomos_modulekit::rootfs::Owner::ROOT
        });
        if !laid {
            refused.push(format!(
                "{path} is not in the tree as base-files makes it: root's, 0755"
            ));
        }
    }
    let masks: Vec<String> = atomos_modules::tmpfiles::MASKED
        .iter()
        .map(|masked| format!("{}/{}", atomos_modules::tmpfiles::DIRECTORY, masked.name))
        .collect();
    for mask in &masks {
        let leads = image.entry(mask).map(|entry| &entry.content);
        if leads != Some(&Content::Symlink("/dev/null".to_owned())) {
            refused.push(format!(
                "{mask} is no link to /dev/null in the tree: {leads:?}"
            ));
        }
    }
    let reached = places.iter().any(|place| {
        ["/srv", "/home"].iter().any(|line| {
            place.path == "/"
                || line
                    .strip_prefix(place.path.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    });
    if !reached || !image.exists(HOME_CONF) {
        return (refused, false);
    }
    for mask in &masks {
        if let Err(error) = image.remove(mask) {
            refused.push(format!(
                "{mask} cannot be taken away: {}",
                atomos_error::said(&error)
            ));
        }
    }
    match atomos_engine::tmpfiles::set_again::nothing_set_again_at_start(image, &places, &own) {
        Err(atomos_engine::audit::Carries::SetAgain { file, .. }) if file == HOME_CONF => {}
        other => refused.push(format!(
            "unmasked, {HOME_CONF} is not refused on a machine with a place it reaches: {other:?}"
        )),
    }
    (refused, true)
}

/// What of `image`'s units is in none of the three enumerations, and what
/// of the builder's record is not in the image as it placed it: empty
/// where the image's units are exactly their union.
fn held(image: &Rootfs) -> Vec<String> {
    let units: BTreeMap<&String, &Entry> = image
        .entries()
        .iter()
        .filter(|(path, entry)| {
            !matches!(entry.content, Content::Directory)
                && atomos_objects::in_systemd_s_directories(path)
        })
        .collect();
    let record = image.placed_units();
    let shipped = shipped(image);
    let mut refused = Vec::new();
    for (path, entry) in &units {
        let own = kept_as_every_image_keeps_it(path, entry);
        match record.get(*path) {
            Some(placed) if placed != *entry => refused.push(format!(
                "/{path} is not what the builder placed: {entry:?}, where it placed {placed:?}"
            )),
            Some(_) => {}
            None if shipped.contains(path.as_str()) || own => {}
            None => refused.push(format!(
                "/{path} ({}) is neither the builder's, a package's, nor one every image keeps",
                what(entry)
            )),
        }
    }
    for path in record.keys() {
        if !units.contains_key(path) {
            refused.push(format!(
                "/{path} is in the builder's record and no file or link of the image"
            ));
        }
    }
    refused
}

/// Whether `entry` at `path` is one of the links every image keeps, where a
/// package's script makes it: in a target's `.wants` directory of the
/// system's manager, named for one of the named units, and pointing at that
/// unit's file -- its template's, `getty@.service`, for an instance.
fn kept_as_every_image_keeps_it(path: &str, entry: &Entry) -> bool {
    let Content::Symlink(target) = &entry.content else {
        return false;
    };
    let Some((directory, name)) = path.rsplit_once('/') else {
        return false;
    };
    let named = atomos_modules::systemd::OWN
        .iter()
        .chain(&atomos_modules::apt::ROOT_UNITS)
        .any(|shipped| shipped.unit == name);
    let file = match name.split_once('@') {
        Some((template, rest)) => {
            let kind = rest.rsplit_once('.').map_or("", |(_, kind)| kind);
            format!("{template}@.{kind}")
        }
        None => name.to_owned(),
    };
    named
        && directory
            .strip_prefix("etc/systemd/system/")
            .and_then(|wants| wants.strip_suffix(".wants"))
            .is_some_and(|unit| !unit.is_empty() && !unit.contains('/'))
        && target.rsplit_once('/').is_some_and(|(_, at)| at == file)
}

/// Every path a package installed ships, by dpkg's lists, as the image
/// keys it: each read through the links at the root (`/lib` to `usr/lib`),
/// as the package manager laid it.
fn shipped(image: &Rootfs) -> BTreeSet<String> {
    let entries = image.entries();
    let mut shipped = BTreeSet::new();
    for (path, entry) in entries.range(LISTS.to_owned()..) {
        if !path.starts_with(LISTS) {
            break;
        }
        let Content::File(list) = &entry.content else {
            continue;
        };
        if path.strip_suffix(".list").is_none() {
            continue;
        }
        for line in String::from_utf8_lossy(list).lines() {
            let key = line.trim_start_matches('/');
            let (first, rest) = key.split_once('/').unwrap_or((key, ""));
            let through = match entries.get(first).map(|entry| &entry.content) {
                Some(Content::Symlink(target)) if !rest.is_empty() => {
                    format!("{}/{rest}", target.trim_start_matches('/'))
                }
                _ => key.to_owned(),
            };
            shipped.insert(through);
        }
    }
    shipped
}

/// What `image`'s packages laid in systemd's and udev's directories, as the
/// build's record names it: a line a file or a link, its path and its
/// package.
fn parts(image: &Rootfs) -> String {
    let mut text = String::new();
    for packaged in atomos_engine::manifest::systemd_and_udev(image) {
        text.push_str(&packaged.path);
        text.push(' ');
        text.push_str(&packaged.package);
        text.push('\n');
    }
    text
}

/// The name of `machine`'s golden (`<project>/<file>`) in [`GOLDENS`]:
/// `<project>-<machine>.txt`.
fn golden_of(machine: &str) -> String {
    let (project, file) = machine.split_once('/').unwrap_or(("", machine));
    let name = file.strip_suffix(".atomos.yaml").unwrap_or(file);
    format!("{project}-{name}.txt")
}

/// Every file of [`GOLDENS`] that is the golden of none of `machines`, by
/// its name: one a renamed or removed machine left, which nothing holds
/// any more. None where there is no directory yet.
fn goldens_of_no_machine(machines: &[String]) -> Vec<String> {
    let goldens: BTreeSet<String> = machines.iter().map(|machine| golden_of(machine)).collect();
    let mut strays: Vec<String> = std::fs::read_dir(GOLDENS)
        .into_iter()
        .flatten()
        .map(|entry| {
            entry
                .expect("an entry of the goldens' directory")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| !goldens.contains(name))
        .collect();
    strays.sort();
    strays
}

/// `parts`, `machine`'s (`<project>/<file>`), held to its golden, or
/// written as it where the run blesses: what holding it found, or where it
/// does not hold, that it does not -- what differs said by the golden's
/// panic, caught so that every other machine is held all the same.
fn parts_held(machine: &str, parts: &str) -> Result<atomos_testkit::golden::Held, String> {
    let golden = Path::new(GOLDENS).join(golden_of(machine));
    std::panic::catch_unwind(|| atomos_testkit::golden::held(&golden, parts)).map_err(|_| {
        format!(
            "{} does not hold; what differs is said above",
            golden.display()
        )
    })
}

/// What an entry is, for a refusal: a link with its target, or a file.
fn what(entry: &Entry) -> String {
    match &entry.content {
        Content::Symlink(target) => format!("a link to {target}"),
        Content::File(bytes) => format!("a file of {} bytes", bytes.len()),
        Content::HardLink(target) => format!("a hard link to /{target}"),
        Content::Directory => "a directory".to_owned(),
    }
}
