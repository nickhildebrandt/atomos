// SPDX-License-Identifier: Apache-2.0

//! Every example image's D-Bus policy, compiled from a real build (roadmap
//! M22.37, REQ-PERM-115).
//!
//! The build's audit refuses an image whose bus would not start for its
//! policy (`atomos_engine::audit::every_bus_policy_compiles`): every file of
//! the system bus's and the session bus's, compiled by the bus's own
//! compiler with the image's own accounts. The files are mostly Debian's --
//! systemd's, polkit's, NetworkManager's with its limits, BlueZ's -- and a
//! build in process lays none of them, so a form a package really ships and
//! the compiler refuses would pass every other test unseen and stop every
//! build of an image that carries it. So every example machine of
//! `examples/` is built whole -- [`atomos_engine::build::assemble`], every
//! step on a root of Debian's packages, in the real sandbox, from the real
//! archive -- and the finished tree is held to the audit's rule, and each
//! bus's compiled policy, rule by rule with its origin and what was set
//! aside, to its approved copy under `tests/golden/bus-policy/`: one per
//! distinct policy, named for what it serves, and the examples whose
//! policy it is named in one index, [`APPROVED`] (`ATOMOS_BLESS=1` writes
//! them again). Each example an approved copy names is asserted to compile
//! to the policy of the first it names, which alone is held to the copy.
//! The files are the ones Debian's packages put there, the accounts the
//! ones the image's own
//! `/etc/passwd` and `/etc/group` hold after the packages' scripts made
//! theirs; what the build lays after its steps -- atomos's programs, the
//! manual, the desktop's files -- writes no bus policy.
//!
//! The examples are built side by side, each in a sandbox of its own, all
//! sharing one pool of Debian's packages and one store, so that a recipe
//! two of them ask for -- OpenZFS's module -- is built once.
//!
//! Both halves in one binary, as the apt test: with the sentinel it is the
//! inside of a sandbox. Behind the `network` feature: it talks to a Debian
//! mirror.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_bus_policy::Scope;

mod common;

/// What this binary answers to when it is the inside of a sandbox.
const SENTINEL: &str = "__sandbox";

/// Where the examples' golden copies are, below the crate's golden
/// directory.
const GOLDEN: &str = "bus-policy";

/// The ending of a machine's file in an example project.
const MACHINE_FILE: &str = ".atomos.yaml";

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
        let work = PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_error::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    every_example_image_s_bus_policies_compile_to_the_approved_ones()
}

/// What one example's build came to.
struct Compiled {
    /// How long its build took, in seconds.
    seconds: f64,
    /// What the build's audit of the bus policies said: nothing, or why.
    audited: Result<(), String>,
    /// Both buses' policies as the golden copy holds them, or why they do
    /// not compile.
    written: Result<String, String>,
    /// What was set aside, a line each, both buses'.
    set_aside: Vec<String>,
}

/// Verifies: M22.37, REQ-PERM-115. Technique: a whole build of every example image from the real archive, its bus policies compiled and compared as golden files. Oracle: the build's own audit, `every_bus_policy_compiles`, and the approved golden copies under `tests/golden/bus-policy/`, read against dbus-daemon(1).
/// Every example machine builds, its system bus's and its session bus's
/// policy compile as the build's audit asks, and each compiles to the
/// approved one.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn every_example_image_s_bus_policies_compile_to_the_approved_ones() -> ExitCode {
    let examples = example_machines();
    let temporary = tempfile::Builder::new()
        .prefix("atomos-bus-policies-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let started = std::time::Instant::now();
    let built: Vec<(&String, std::thread::Result<Result<Compiled, String>>)> =
        std::thread::scope(|scope| {
            let running: Vec<_> = examples
                .iter()
                .map(|example| (example, scope.spawn(|| built_and_compiled(example, at))))
                .collect();
            running
                .into_iter()
                .map(|(example, running)| (example, running.join()))
                .collect()
        });
    println!(
        "{} examples built side by side in {:.0} s",
        examples.len(),
        started.elapsed().as_secs_f64()
    );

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
    let mut written: Vec<(&String, String)> = Vec::new();
    for (example, outcome) in built {
        let compiled = match outcome {
            Ok(Ok(compiled)) => compiled,
            Ok(Err(why)) => {
                claim(false, format!("{example} builds: {why}"));
                continue;
            }
            Err(_) => {
                claim(false, format!("{example} builds: its thread panicked"));
                continue;
            }
        };
        claim(
            true,
            format!("{example} builds, in {:.0} s", compiled.seconds),
        );
        claim(
            compiled.audited.is_ok(),
            format!(
                "{example}: the build's audit finds every bus policy compiles{}",
                compiled
                    .audited
                    .as_ref()
                    .err()
                    .map_or_default(|why| format!(": {why}"))
            ),
        );
        for aside in &compiled.set_aside {
            println!("   {example}: set aside: {aside}");
        }
        match compiled.written {
            Ok(policies) => written.push((example, policies)),
            Err(why) => claim(false, format!("{example}: its bus policies compile: {why}")),
        }
    }
    for (holds, said) in held_to_the_index(&examples, &written) {
        claim(holds, said);
    }
    if failed == 0 {
        println!("test result: ok. {passed} passed; 0 failed;");
        ExitCode::SUCCESS
    } else {
        println!("test result: FAILED. {passed} passed; {failed} failed;");
        ExitCode::FAILURE
    }
}

/// The policies `written`, each example's of `examples`, held to the
/// index [`APPROVED`]: every name given once and to an example at least,
/// every example named once and every one it names an example; each
/// example of a name compiled to the policy of the name's first, which is
/// held to the golden copy of that name; and every golden copy a name of
/// it. What each claim says, and whether it holds.
fn held_to_the_index(examples: &[String], written: &[(&String, String)]) -> Vec<(bool, String)> {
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

/// The repository's `examples/`.
fn examples_directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples")
}

/// Every machine of every example project, as `<project>/<machine>.atomos.yaml`,
/// in order.
fn example_machines() -> Vec<String> {
    let read = |path: &Path| {
        std::fs::read_dir(path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
            .map(|entry| entry.expect("an entry").path())
    };
    let mut machines: Vec<String> = read(&examples_directory())
        .filter(|project| project.join(atomos_config::project::FILE).is_file())
        .flat_map(|project| {
            let name = project
                .file_name()
                .expect("a project's name")
                .to_string_lossy()
                .into_owned();
            read(&project)
                .filter_map(|file| {
                    let file = file.file_name()?.to_string_lossy().into_owned();
                    (file.ends_with(MACHINE_FILE) && file != atomos_config::project::FILE)
                        .then(|| format!("{name}/{file}"))
                })
                .collect::<Vec<_>>()
        })
        .collect();
    machines.sort();
    assert!(!machines.is_empty(), "the examples hold machines");
    machines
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

/// `example` built whole in a sandbox of its own beside the others in `at`,
/// its bus policies audited and compiled.
fn built_and_compiled(example: &str, at: &Path) -> Result<Compiled, String> {
    let started = std::time::Instant::now();
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        at.join("sandbox"),
        at.join("packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .map_err(|error| format!("a sandbox: {}", atomos_error::said(&error)))?;
    let cache = atomos_engine::store::Cache::at(at.join("store"))
        .map_err(|error| format!("a store: {}", atomos_error::said(&error)))?;
    let (config, sources) = common::assembled_as_built(example);
    let registry = atomos_modules::registry().expect("the modules");
    let assembled = atomos_engine::build::assemble(
        (&config.clone().into(), &registry, &sources),
        (
            &sandbox,
            &atomos_engine::signing::Signing::new(
                atomos_build_signer::Keys::of_a_test_run()
                    .expect("keys of the run's own")
                    .on_a_thread()
                    .expect("a thread"),
            ),
        ),
        &cache,
        &atomos_engine::material::Given::new(),
        &atomos_engine::progress::Silent,
        common::checked(),
    )
    .map_err(|error| atomos_error::said(&error))?;
    let seconds = started.elapsed().as_secs_f64();
    let image = &assembled.rootfs;
    let audited = atomos_engine::audit::every_bus_policy_compiles(image)
        .map_err(|error| atomos_error::said(&error));
    let (written, set_aside) = match compiled_buses(image) {
        Ok((written, set_aside)) => (Ok(written), set_aside),
        Err(why) => (Err(why), Vec::new()),
    };
    Ok(Compiled {
        seconds,
        audited,
        written,
        set_aside,
    })
}

/// The system bus's policy, then the session bus's, of `image` as the golden
/// copy holds them -- each after a line naming it, the rules with their
/// origins, then what was set aside -- and the set-aside lines alone.
fn compiled_buses(
    image: &atomos_modulekit::rootfs::Rootfs,
) -> Result<(String, Vec<String>), String> {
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
