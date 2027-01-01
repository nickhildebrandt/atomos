// SPDX-License-Identifier: Apache-2.0

//! An administrator a test admits to its project, as `atomos admin init`
//! admits a person, with a key many tests share: made once, by the first of
//! them, however many start at once.

use std::path::Path;

use atomos_testkit::timeout::Timeout;

/// The administrator with the key at `key` admitted to the project `project`
/// -- a project's directory or one of its files -- as `atomos admin init`
/// admits a person, `passphrase` read for the key from standard input
/// (`--passphrase-file -`): made where it is not there, opened where it is.
/// What `atomos` said.
///
/// Made once, whichever test comes first, however many start at once. Two
/// `atomos admin init` that each find no key each make one, and the second
/// refuses to put its own over the first, as it would a person's ("made
/// meanwhile; run this again"): 16 of 21 tests failed so in a checkout of
/// their own (2026-12-17). So a test that finds no key admits its
/// administrator holding the lock beside it ([`held`]), and one that comes
/// meanwhile waits for the lock, lets it go at once where the key was made
/// meanwhile, and opens it: so a test waits for one `atomos admin init` at
/// the most, the one that makes the key, never for a queue of them. One
/// that finds the key whole needs no lock: its public half is put in place
/// whole, and only once the private half is there (`atomos admin init`'s
/// `keep_key`), so a test that sees it sees both.
///
/// # Panics
///
/// Where the lock is not had within the longest one `atomos admin init` is
/// waited for ([`held`]), or `atomos admin init` does not succeed within
/// [`Timeout::Start`] of its own time ([`atomos_testkit::run`]).
pub(crate) fn admitted_at(key: &Path, project: &std::ffi::OsStr, passphrase: &str) -> String {
    let public = {
        let mut name = key.as_os_str().to_owned();
        name.push(".pub");
        std::path::PathBuf::from(name)
    };
    let _held = (!public.exists())
        .then(|| held(key))
        .filter(|_| !public.exists());
    let out = super::atomos()
        .env("ATOMOS_ADMIN_KEY", key)
        .args([
            "admin".as_ref(),
            "init".as_ref(),
            project,
            "tester".as_ref(),
            "--mail".as_ref(),
            "tester@example.org".as_ref(),
            "--passphrase-file".as_ref(),
            "-".as_ref(),
        ])
        .stdin(format!("{passphrase}\n"))
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "atomos admin init {} failed:\n{said}",
        project.display()
    );
    said
}

/// Every machine of the project whose file is `file`, assembled as
/// `atomos validate` assembles it, with the path of its file.
pub(crate) fn every_machine(
    file: &Path,
) -> Vec<(std::path::PathBuf, atomos_config::schema::Config)> {
    use atomos_config::project;
    let shown = file.display().to_string();
    let source = std::fs::read_to_string(file).expect("the project's file");
    let read = project::read(&shown, &source)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let directory = file.parent().expect("the project's directory");
    let machines = read
        .machines
        .iter()
        .map(|machine| {
            let path = directory.join(machine.file());
            let source = std::fs::read_to_string(&path).expect("the machine's file");
            let display = path.display().to_string();
            let read = project::image(&display, &source)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (machine, display, read)
        })
        .collect();
    project::assemble_every(&read, &shown, machines)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .into_iter()
        .map(|(_, display, config)| (std::path::PathBuf::from(display), config))
        .collect()
}

/// Every held finding the machines of the project in the directory `at`
/// raise acknowledged, for the reason `because`, in the file whose line
/// raises it and of its subject (decision 0154): a test of something else
/// than the findings -- the vault, the keys -- on a machine that is right
/// for its test, as its bench builds it. Once each, where two machines
/// raise one at the project's line.
pub(crate) fn held_acknowledged(at: &Path, because: &str) {
    let project = at.join(atomos_config::project::FILE);
    let mut written = std::collections::BTreeSet::new();
    for (file, config) in every_machine(&project) {
        let said = atomos_config::warnings::said(
            &config,
            atomos_config::warnings::of_the_configuration(&config.clone().into()),
            None,
        );
        for held in said
            .iter()
            .filter(|said| atomos_config::warnings::stops(said))
        {
            let file = if atomos_config::warnings::of_the_project(&config, &held.warning) {
                project.clone()
            } else {
                file.clone()
            };
            let subject = held.warning.subject.clone();
            if written.insert((file.clone(), held.warning.id(), subject.clone())) {
                acknowledged(&file, &held.warning, because);
            }
        }
    }
}

/// A held finding a test's machine raises and acknowledges, by its
/// identifier, with why the machine is right anyway for its test: written
/// by [`acknowledging`] as the finding raised says it -- the digest of its
/// facts among it -- never a copy, so that a change of the facts changes
/// the acknowledgement with them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Acknowledged {
    /// The finding's identifier.
    pub(crate) warning: &'static str,
    /// Why the test's machine is right anyway.
    pub(crate) because: &'static str,
}

/// Each of `findings` that the machine of the file `file` in
/// the project at `at` raises, acknowledged as `atomos validate` raises it
/// and says it to copy ([`atomos_config::warnings::Warning::acknowledgement_item`]),
/// in the file whose line raises it: the machine's, or the project's. Every
/// finding of each identifier, where an entry raises one for each of
/// several subjects: one acknowledged, its siblings held still, would be
/// refused as none acknowledged is. A project's file that acknowledges a
/// finding already -- handed over from an earlier build of the same
/// project, as `one_project` hands it -- is left as it is: a finding
/// acknowledged twice is refused, as `atomos validate` refuses it.
///
/// # Panics
///
/// Where the machine raises one of them not: a test that acknowledges
/// what nothing raises is refused, as `atomos validate` refuses it.
pub(crate) fn acknowledging(at: &Path, file: &str, findings: &[Acknowledged]) {
    let project = at.join(atomos_config::project::FILE);
    for one in findings {
        let (path, config) = every_machine(&project)
            .into_iter()
            .find(|(path, _)| path.ends_with(file))
            .unwrap_or_else(|| panic!("{file} is no machine of {}", project.display()));
        let raised: Vec<_> = atomos_config::warnings::of_the_configuration(&config.clone().into())
            .into_iter()
            .filter(|warning| warning.id() == one.warning)
            .collect();
        assert!(!raised.is_empty(), "{file} raises no {}", one.warning);
        for warning in raised {
            let into = if atomos_config::warnings::of_the_project(&config, &warning) {
                if atomos_config::warnings::acknowledgement(&config, &warning).is_some() {
                    continue;
                }
                project.clone()
            } else {
                path.clone()
            };
            acknowledged(&into, &warning, one.because);
        }
    }
}

/// The file `file` -- a project's, or a machine's where the finding is
/// raised at a line of its own -- acknowledging the finding `warning`, of
/// its subject where it has one and by the digest of its facts, as its
/// refusal says them to copy, for the reason `because`: beside what it
/// acknowledges already, or in a list of its own.
pub(crate) fn acknowledged(file: &Path, warning: &atomos_config::warnings::Warning, because: &str) {
    let text = std::fs::read_to_string(file).expect("the file to acknowledge in");
    let entry =
        warning
            .acknowledgement_item(because)
            .lines()
            .fold(String::new(), |mut listed, line| {
                listed.push_str("  ");
                listed.push_str(line);
                listed.push('\n');
                listed
            });
    let text = match text.split_once("\nacknowledge:\n") {
        Some((before, after)) => format!("{before}\nacknowledge:\n{entry}{after}"),
        None => format!("{text}\nacknowledge:\n{entry}"),
    };
    std::fs::write(file, text).expect("the file acknowledges");
}

/// `atomos <arguments>` as the administrator whose key is at `key`, handed
/// these lines as a person or a script hands them ([`super::given`]), done
/// within [`Timeout::Start`] of its own time ([`atomos_testkit::run`]): what
/// it said.
pub(crate) fn atomos_typed_as(
    key: &Path,
    arguments: &[&std::ffi::OsStr],
    typed: &[&str],
) -> String {
    atomos_typed_within(key, arguments, typed, Timeout::Start)
}

/// [`atomos_typed_as`], done within `within`: what a command that builds
/// is given, [`Timeout::Build`].
pub(crate) fn atomos_typed_within(
    key: &Path,
    arguments: &[&std::ffi::OsStr],
    typed: &[&str],
    within: Timeout,
) -> String {
    let out = super::given(
        super::atomos().env("ATOMOS_ADMIN_KEY", key),
        arguments,
        typed,
        None::<fn(&str) -> atomos_testkit::run::Answer>,
    )
    .timeout(within)
    .output()
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = super::said(&out);
    assert!(out.status.success(), "atomos {arguments:?} failed:\n{said}");
    said
}

/// `atomos vault set <project> <entry> --file -` as the administrator whose
/// key is at `key`, within [`Timeout::Start`]: `passphrase` read from the
/// file `--passphrase-file` names, and `secret` on standard input, to its
/// end -- with no newline after it, which would be the secret's own.
/// Standard input gives one secret of a run (CLI-026). What it said.
pub(crate) fn atomos_stored_as(
    key: &Path,
    (project, entry): (&std::ffi::OsStr, &str),
    (passphrase, secret): (&str, &str),
) -> String {
    atomos_given_as(
        key,
        &[
            "vault".as_ref(),
            "set".as_ref(),
            project,
            entry.as_ref(),
            "--file".as_ref(),
            "-".as_ref(),
        ],
        (passphrase, secret),
    )
}

/// `atomos vpn add <name> --network <network> --key <public>
/// --preshared-key - -p <project>` as the administrator whose key is at
/// `key`, as [`atomos_stored_as`] runs `vault set`: `passphrase` read from
/// the file `--passphrase-file` names, and `preshared` on standard input --
/// the preshared key of a device the project lets in by `public` already,
/// kept anew. What it said.
pub(crate) fn atomos_vpn_added_as(
    key: &Path,
    project: &std::ffi::OsStr,
    (name, network, public): (&str, &str, &str),
    (passphrase, preshared): (&str, &str),
) -> String {
    atomos_given_as(
        key,
        &[
            "vpn".as_ref(),
            "add".as_ref(),
            name.as_ref(),
            "--network".as_ref(),
            network.as_ref(),
            "--key".as_ref(),
            public.as_ref(),
            "--preshared-key".as_ref(),
            "-".as_ref(),
            "-p".as_ref(),
            project,
        ],
        (passphrase, preshared),
    )
}

/// `atomos <arguments>` as the administrator whose key is at `key`, within
/// [`Timeout::Start`]: `passphrase` read from the file `--passphrase-file`
/// names, and `secret` on standard input, to its end. What it said.
fn atomos_given_as(
    key: &Path,
    arguments: &[&std::ffi::OsStr],
    (passphrase, secret): (&str, &str),
) -> String {
    let held = tempfile::Builder::new()
        .prefix("atomos-cli-passphrase-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the run's own");
    let file = held.path().join("passphrase");
    std::fs::write(&file, format!("{passphrase}\n")).expect("the passphrase written");
    let out = super::atomos()
        .env("ATOMOS_ADMIN_KEY", key)
        .args(arguments)
        .args([std::ffi::OsStr::new("--passphrase-file"), file.as_os_str()])
        .stdin(secret)
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = super::said(&out);
    assert!(out.status.success(), "atomos {arguments:?} failed:\n{said}");
    said
}

/// The lock beside the key at `key`, held: its directory made as `atomos
/// admin init` makes it, the person's alone, and the lock waited for until
/// it is let go -- an event -- but no longer than the longest one `atomos
/// admin init` is waited for by the clock ([`atomos_testkit::run::ceiling`]
/// of [`Timeout::Start`]): the test that holds it holds it for one, which
/// [`atomos_testkit::run`] ends by then, and lets it go by name when it is
/// done ([`atomos_syscall_process::locked::Locked`]), or as it panics. A test that waited
/// finds the key made and lets the lock go at once; where the holder failed
/// to make it, the next makes it, waited for as long.
///
/// A lock `flock` takes, of the open file: two tests of one process exclude
/// each other as two processes do -- but where `target/` is on NFS, where
/// Linux takes it as a POSIX lock, which tests of one process share.
fn held(key: &Path) -> atomos_syscall_process::locked::Locked {
    use std::os::unix::fs::DirBuilderExt as _;

    let directory = key.parent().expect("the key's directory");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .expect("the key's directory");
    let lock = std::fs::File::create(directory.join("lock")).expect("the lock beside the key");
    // Taken on a thread of its own, which the kernel wakes the moment the
    // lock is let go; the wait for it has the clock's end.
    let (taken, waited) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = taken.send(atomos_syscall_process::locked::Locked::exclusive(lock));
    });
    let longest = atomos_testkit::run::ceiling(Timeout::Start.duration());
    match waited.recv_timeout(longest) {
        Ok(Ok(held)) => held,
        Ok(Err(error)) => panic!(
            "the lock beside {}: {}",
            key.display(),
            atomos_error::said(&error)
        ),
        Err(error) => panic!(
            "the lock beside {} was held past {longest:?}, the longest one `atomos admin init` \
             is waited for: {}",
            key.display(),
            atomos_error::said(&error)
        ),
    }
}
