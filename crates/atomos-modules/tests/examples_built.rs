// SPDX-License-Identifier: Apache-2.0

//! Every example machine built whole, once, and its tree judged twice: its
//! units (archreview-r16 R16-5) and its D-Bus policies (roadmap M22.37,
//! REQ-PERM-115).
//!
//! Each machine of each example project ([`common::example_machines`]) is
//! assembled whole -- [`atomos_engine::build::assemble`], every step on a
//! root of Debian's packages, in the real sandbox, from the real archive,
//! its packages' scripts run -- a few at a time, in one store, so that what
//! they share -- OpenZFS's build, the ingress program's -- is made once.
//! Both judgements are made on the one tree each build leaves, each with
//! its own lines of what holds and what fails; a build that fails fails
//! both.
//!
//! **Its units.** Every file and link in systemd's directories of what came
//! out ([`atomos_objects::in_systemd_s_directories`]) is held to
//! three enumerations, which together are to be it, and none of which reads
//! the tree it is held to:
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
//!   ([`atomos_modules::apt::ROOT_UNITS`]), the named sets neither of the
//!   others holds.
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
//! **Its bus policies.** The build's audit refuses an image whose bus would
//! not start for its policy (`atomos_engine::audit::every_bus_policy_compiles`):
//! every file of the system bus's and the session bus's, compiled by the
//! bus's own compiler with the image's own accounts. The files are mostly
//! Debian's -- systemd's, polkit's, NetworkManager's with its limits,
//! BlueZ's -- and a build in process lays none of them, so a form a package
//! really ships and the compiler refuses would pass every other test unseen
//! and stop every build of an image that carries it. So the finished tree
//! is held to the audit's rule, and each bus's compiled policy, rule by rule
//! with its origin and what was set aside, to its approved copy under
//! `tests/golden/bus-policy/`: one per distinct policy, named for what it
//! serves, and the examples whose policy it is named in one index,
//! [`APPROVED`] (`ATOMOS_BLESS=1` writes them again). Each example an
//! approved copy names is asserted to compile to the policy of the first it
//! names, which alone is held to the copy. The files are the ones Debian's
//! packages put there, the accounts the ones the image's own `/etc/passwd`
//! and `/etc/group` hold after the packages' scripts made theirs; what the
//! build lays after its steps -- atomos's programs, the manual, the
//! desktop's files -- writes no bus policy.
//!
//! **Nothing of it stays.** Its directory in the target is taken away whole
//! at its end, and it fails where that cannot be done: each build's
//! sandbox takes its own tree away by its warden, which is given the
//! subordinate ids its files are owned by, so that the rest is the
//! program's own to remove.
//!
//! Both halves in one binary, as the apt test: with the sentinel it is the
//! inside of a sandbox. Behind the `network` feature: it talks to a
//! registry and a Debian mirror.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Mutex;

use atomos_bus_policy::Scope;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

/// What this binary answers to when it is the inside of a sandbox.
const SENTINEL: &str = "__sandbox";

/// How many machines are built at once: enough that the program ends
/// within its deadline, few enough that each build's own stages keep
/// theirs.
const AT_ONCE: usize = 3;

/// Where dpkg keeps the list of what each package it installed ships, as
/// the image keys it.
const LISTS: &str = "var/lib/dpkg/info/";

/// Where the examples' golden copies are, below the crate's golden
/// directory.
const GOLDEN: &str = "bus-policy";

/// The approved policies, each its golden copy's name under [`GOLDEN`] and
/// the example machines, as `<project>/<machine>.atomos.yaml`, whose buses
/// compile to it: one copy a distinct policy, so that a change of a policy
/// many examples share is one file to read. An example whose buses come to
/// a policy no copy holds is named under a name of its own, and its copy
/// blessed so.
const APPROVED: &[(&str, &[&str])] = &[
    // A machine on the networks it declares: NetworkManager's policy and its
    // helper's beside systemd's -- the servers, the gateways, the kiosk, and
    // a laptop without a desktop.
    (
        "networked",
        &[
            "company/files.atomos.yaml",
            "company/gw-berlin.atomos.yaml",
            "company/gw-vienna.atomos.yaml",
            "company/gw-zurich.atomos.yaml",
            "company/laptop.atomos.yaml",
            "lobby/kiosk01.atomos.yaml",
            "office/files.atomos.yaml",
            "office/gw01.atomos.yaml",
            "studio/desk.atomos.yaml",
            "studio/files.atomos.yaml",
            "studio/intranet.atomos.yaml",
            "studio/router.atomos.yaml",
        ],
    ),
    // A person's desktop on Wi-Fi: the realtime kit's and the Wi-Fi
    // supplicant's policies besides.
    ("desktop", &["laptop-desktop/kq7zvx.atomos.yaml"]),
    // A machine that declares no network: no NetworkManager.
    ("without-networks", &["ci/runner.atomos.yaml"]),
];

#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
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
    every_example_machine_built_once_holds_its_units_and_its_bus_policies()
}

/// What one example's build came to, both judgements of its tree.
struct Judged {
    /// How long its build took, in seconds.
    seconds: f64,
    /// What of its units is in none of the three enumerations, and what of
    /// the builder's record is not in it ([`held`]); each hard need of the
    /// builder's no unit of the image holds; and what the seventeenth rule
    /// refuses of it ([`set_again`]): empty where they hold.
    units: Vec<String>,
    /// Whether the breaker of the seventeenth rule ran on it
    /// ([`set_again`]).
    broken: bool,
    /// What the build's audit of the bus policies said: nothing, or why.
    audited: Result<(), String>,
    /// Both buses' policies as the golden copy holds them, or why they do
    /// not compile.
    written: Result<String, String>,
    /// What was set aside, a line each, both buses'.
    set_aside: Vec<String>,
}

/// Verifies: M22.37, REQ-PERM-115; M4.103 (archreview-r16 R16-5), REQ-PERM-279, REQ-BUILD-794. Technique: a whole build of every example image from the real archive, once, its units held to three enumerations, its tree to the seventeenth rule with a breaker, and its bus policies compiled and compared as golden files. Oracle: the unit builder's record, dpkg's lists and systemd's own links; the image's audit, `unheld_needs` and `nothing_set_again_at_start`; the build's own audit, `every_bus_policy_compiles`, and the approved golden copies under `tests/golden/bus-policy/`, read against dbus-daemon(1).
/// Every example machine builds, [`AT_ONCE`] at a time; every unit of its
/// tree is the builder's, a package's or one every image keeps, each hard
/// need of the builder's names a unit the image holds, and nothing is set
/// again at every start ([`set_again`]), whose breaker runs on one example
/// at least; its system bus's and its session bus's policy compile as the
/// build's audit asks, and each compiles to the approved one; and the
/// program's directory is taken away whole.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn every_example_machine_built_once_holds_its_units_and_its_bus_policies() -> ExitCode {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-examples-built-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let examples = common::example_machines();
    assert!(
        examples.len() >= 9,
        "the examples' machines are read: {examples:?}"
    );
    let judged = built_and_judged_every(&examples, temporary.path());

    let (mut passed, mut failed) = (0, 0);
    let mut claim = |holds: bool, said: String| {
        if holds {
            println!("ok: {said}");
            passed += 1;
        } else {
            println!("FAILED: {said}");
            failed += 1;
        }
    };
    let mut written: Vec<(String, String)> = Vec::new();
    let mut broken = 0;
    for (example, said) in judged {
        let judged = match said {
            Ok(judged) => judged,
            Err(why) => {
                claim(false, format!("{example} builds: {why}"));
                continue;
            }
        };
        claim(
            true,
            format!("{example} builds, in {:.0} s", judged.seconds),
        );
        broken += usize::from(judged.broken);
        if judged.units.is_empty() {
            claim(
                true,
                format!(
                    "every unit of {example} is the builder's, a package's or one every image keeps"
                ),
            );
        }
        for why in judged.units {
            claim(false, format!("{example}: {why}"));
        }
        claim(
            judged.audited.is_ok(),
            format!(
                "{example}: the build's audit finds every bus policy compiles{}",
                judged
                    .audited
                    .as_ref()
                    .err()
                    .map_or_default(|why| format!(": {why}"))
            ),
        );
        for aside in &judged.set_aside {
            println!("   {example}: set aside: {aside}");
        }
        match judged.written {
            Ok(policies) => written.push((example, policies)),
            Err(why) => claim(false, format!("{example}: its bus policies compile: {why}")),
        }
    }
    // The breaker ran on a machine with a dataset at /srv or /home: the
    // flagship's gateway keeps one at /srv.
    claim(
        broken > 0,
        "an example machine has a dataset home.conf reaches, so the breaker ran".to_owned(),
    );
    for (holds, said) in held_to_the_index(&examples, &written) {
        claim(holds, said);
    }
    // Every sandbox is gone with its build: what is left is the program's
    // own, which its own remover takes away whole, or says why not.
    let closed = temporary.close();
    claim(
        closed.is_ok(),
        format!(
            "the program's directory is taken away whole{}",
            closed
                .as_ref()
                .err()
                .map_or_default(|error| format!(": {}", atomos_error::said(error)))
        ),
    );
    if failed == 0 {
        println!("test result: ok. {passed} passed; 0 failed;");
        ExitCode::SUCCESS
    } else {
        println!("test result: FAILED. {passed} passed; {failed} failed;");
        ExitCode::FAILURE
    }
}

/// Every one of `examples` built and judged ([`built_and_judged`]),
/// [`AT_ONCE`] at a time, each worker in sandboxes of its own under `at`,
/// and how long all of them took said: each example's verdict, or why it
/// has none.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn built_and_judged_every(
    examples: &[String],
    at: &Path,
) -> BTreeMap<String, Result<Judged, String>> {
    let started = std::time::Instant::now();
    let waiting = Mutex::new(examples.to_vec());
    let judged = Mutex::new(BTreeMap::new());
    std::thread::scope(|scope| {
        for worker in 0..AT_ONCE {
            let (waiting, judged) = (&waiting, &judged);
            scope.spawn(move || {
                loop {
                    let Some(machine) = waiting.lock().expect("the list").pop() else {
                        break;
                    };
                    // A panic fails this example alone, said where it
                    // happened; the others are judged all the same.
                    let said = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        built_and_judged(at, worker, &machine)
                    }))
                    .unwrap_or_else(|_| Err("its build panicked, as said above".to_owned()));
                    judged.lock().expect("the verdicts").insert(machine, said);
                }
            });
        }
    });
    println!(
        "{} examples built, {AT_ONCE} at a time, in {:.0} s",
        examples.len(),
        started.elapsed().as_secs_f64()
    );
    judged.into_inner().expect("the verdicts")
}

/// `machine`, `<project>/<file>`, assembled whole in a sandbox of
/// `worker`'s own under `at`, in the store all of them share, and its tree
/// judged: its bus policies audited and compiled ([`compiled_buses`]), its
/// units held ([`held`]) with the builder's hard needs, and, last, as it
/// takes the masks away for its breaker, the seventeenth rule
/// ([`set_again`]).
fn built_and_judged(at: &Path, worker: usize, machine: &str) -> Result<Judged, String> {
    let started = std::time::Instant::now();
    let (config, sources) = common::assembled_as_built(machine);
    let registry = atomos_modules::registry().map_err(|error| atomos_error::said(&error))?;
    let cache = atomos_engine::store::Cache::at(at.join("store"))
        .map_err(|error| format!("a store: {}", atomos_error::said(&error)))?;
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        at.join(format!("sandbox-{worker}")),
        at.join("packages"),
        std::env::current_exe().map_err(|error| atomos_error::said(&error))?,
        SENTINEL,
    )
    .map_err(|error| format!("a sandbox: {}", atomos_error::said(&error)))?;
    let signing = atomos_engine::signing::Signing::new(
        atomos_build_signer::Keys::of_a_test_run()
            .map_err(|error| atomos_error::said(&error))?
            .on_a_thread()
            .map_err(|error| atomos_error::said(&error))?,
    );
    let mut image = atomos_engine::build::assemble(
        (&config.clone().into(), &registry, &sources),
        (&sandbox, &signing),
        &cache,
        &atomos_engine::material::Given::new(),
        &atomos_engine::progress::Silent,
        common::checked(),
    )
    .map(|assembled| assembled.rootfs)
    .map_err(|error| atomos_error::said(&error))?;
    let seconds = started.elapsed().as_secs_f64();
    let audited = atomos_engine::audit::every_bus_policy_compiles(&image)
        .map_err(|error| atomos_error::said(&error));
    let (written, set_aside) = match compiled_buses(&image) {
        Ok((written, set_aside)) => (Ok(written), set_aside),
        Err(why) => (Err(why), Vec::new()),
    };
    let mut units = held(&image);
    units.extend(
        atomos_engine::audit::unheld_needs(&image)
            .iter()
            .map(|carried| atomos_error::said(carried)),
    );
    let (refused, broken) = set_again(&config, &mut image);
    units.extend(refused);
    Ok(Judged {
        seconds,
        units,
        broken,
        audited,
        written,
        set_aside,
    })
}

/// What of `image`, built of `config`, the seventeenth rule refuses with
/// the machine's persistent places, whether `/home` and `/srv` are not in
/// it as base-files makes them, and whether systemd's `home.conf` is not
/// masked; and whether the breaker ran: on a machine with a persistent
/// place at `/home` or `/srv` -- where `home.conf`'s lines act, at their
/// paths alone (`Q`, `q`), so a place below them is not reached -- or
/// above them, the tree with the mask taken away again, the last thing
/// asked of it, must be refused, naming the file.
fn set_again(config: &atomos_config::schema::Config, image: &mut Rootfs) -> (Vec<String>, bool) {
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

/// What an entry is, for a refusal: a link with its target, or a file.
fn what(entry: &Entry) -> String {
    match &entry.content {
        Content::Symlink(target) => format!("a link to {target}"),
        Content::File(bytes) => format!("a file of {} bytes", bytes.len()),
        Content::HardLink(target) => format!("a hard link to /{target}"),
        Content::Directory => "a directory".to_owned(),
    }
}

/// The system bus's policy, then the session bus's, of `image` as the golden
/// copy holds them -- each after a line naming it, the rules with their
/// origins, then what was set aside -- and the set-aside lines alone.
fn compiled_buses(image: &Rootfs) -> Result<(String, Vec<String>), String> {
    use atomos_bus_policy::{Accounts, compile};

    let sources = atomos_engine::audit::BusPolicyFiles(image);
    let accounts = Accounts::read(&sources)
        .map_err(|error| format!("its accounts: {}", atomos_error::said(&error)))?;
    let mut written = String::new();
    let mut set_aside = Vec::new();
    for scope in [Scope::System, Scope::Session] {
        let compiled = compile(scope, &sources, &accounts)
            .map_err(|error| format!("the {} bus: {}", scope.word(), atomos_error::said(&error)))?;
        let _ = writeln!(written, "the {} bus:", scope.word());
        written.push_str(&compiled.policy.to_string());
        for aside in &compiled.set_aside {
            let _ = writeln!(written, "set aside: {aside}");
            set_aside.push(format!("the {} bus: {aside}", scope.word()));
        }
    }
    Ok((written, set_aside))
}

/// The policies `written`, each example's of `examples`, held to the
/// index [`APPROVED`]: every name given once and to an example at least,
/// every example named once and every one it names an example; each
/// example of a name compiled to the policy of the name's first, which is
/// held to the golden copy of that name; and every golden copy a name of
/// it. What each claim says, and whether it holds.
fn held_to_the_index(examples: &[String], written: &[(String, String)]) -> Vec<(bool, String)> {
    let mut claims = Vec::new();
    let names: Vec<&str> = APPROVED.iter().map(|(name, _)| *name).collect();
    let given_again: Vec<&str> = names
        .iter()
        .enumerate()
        .filter(|(at, name)| names[..*at].contains(name))
        .map(|(_, name)| *name)
        .collect();
    claims.push((
        given_again.is_empty(),
        format!("every name of the index is given once: {given_again:?}"),
    ));
    let of_no_example: Vec<&str> = APPROVED
        .iter()
        .filter(|(_, named)| named.is_empty())
        .map(|(name, _)| *name)
        .collect();
    claims.push((
        of_no_example.is_empty(),
        format!("every name of the index names an example: {of_no_example:?}"),
    ));
    let (none, not_once) = index_against(examples);
    claims.push((
        not_once.is_empty(),
        format!("every example is named in the index once: {not_once:?}"),
    ));
    claims.push((
        none.is_empty(),
        format!("every example the index names is one: {none:?}"),
    ));
    for (name, named) in APPROVED {
        let mut alike = written
            .iter()
            .filter(|(example, _)| named.contains(&example.as_str()));
        let Some((first, policies)) = alike.next() else {
            claims.push((
                false,
                format!("the approved {name} policies are compared: none of its examples compiled"),
            ));
            continue;
        };
        for (example, other) in alike {
            claims.push((
                other == policies,
                format!(
                    "{example}: both buses' policies are {first}'s{}",
                    if other == policies {
                        String::new()
                    } else {
                        format!(
                            "; one meant to differ is named under a copy of its own:\n{}",
                            atomos_testkit::golden::difference(
                                Path::new(name),
                                policies.as_bytes(),
                                other.as_bytes()
                            )
                        )
                    }
                ),
            ));
        }
        let compared = std::panic::catch_unwind(|| {
            common::golden_text(&format!("{GOLDEN}/{name}"), policies);
        });
        claims.push((
            compared.is_ok(),
            format!("{first}: both buses' policies are the approved {name} ones"),
        ));
    }
    let orphans = golden_copies_of_no_name();
    claims.push((
        orphans.is_empty(),
        format!("every golden copy is named in the index: {orphans:?}"),
    ));
    claims
}

/// The index against `examples`: the examples [`APPROVED`] names that are
/// none of them, and those of them it does not name exactly once.
fn index_against(examples: &[String]) -> (Vec<&'static str>, Vec<&String>) {
    let named: Vec<&'static str> = APPROVED
        .iter()
        .flat_map(|(_, named)| named.iter().copied())
        .collect();
    let none = named
        .iter()
        .copied()
        .filter(|example| !examples.iter().any(|one| one == example))
        .collect();
    let not_once = examples
        .iter()
        .filter(|example| named.iter().filter(|one| **one == example.as_str()).count() != 1)
        .collect();
    (none, not_once)
}

/// The golden copies under [`GOLDEN`] whose name [`APPROVED`] does not
/// give.
fn golden_copies_of_no_name() -> Vec<String> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(GOLDEN);
    let Ok(files) = std::fs::read_dir(&directory) else {
        return Vec::new();
    };
    let mut orphans: Vec<String> = files
        .map(|file| {
            let file = file.expect("an entry").file_name();
            let file = file.to_string_lossy();
            file.strip_suffix(".txt").unwrap_or(&file).to_owned()
        })
        .filter(|case| !APPROVED.iter().any(|(name, _)| name == case))
        .collect();
    orphans.sort();
    orphans
}
