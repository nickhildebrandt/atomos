// SPDX-License-Identifier: Apache-2.0

//! What the cli's tests share.

pub(crate) mod administrator;
pub(crate) mod budgets;
pub(crate) mod command_lines;
pub(crate) mod fixtures;
pub(crate) mod founding;
pub(crate) mod guarding;
pub(crate) mod manual;
pub(crate) mod recovery;
pub(crate) mod released;
pub(crate) mod selinux_first;
pub(crate) mod summary;
pub(crate) mod transcript;
pub(crate) mod variants;
pub(crate) mod vault;

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use atomos_testkit::network_namespace::Resolver;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The resolvers of the network of a target's own whose program asks the
/// resolvers its configuration names (CONTRIBUTING §5d rule 33,
/// `atomos_testkit::network_namespace`): those the documentation's and the
/// examples' configurations name, each answering -- Quad9's two, which the
/// examples and the tests' own name, and the two the reference project's
/// gateway names (`docs/schema/reference/reference.atomos.yaml`, `dns`);
/// and one that never answers, at an address of the documentation's range
/// (RFC 5737), for the test of the note a silence is said as.
pub(crate) const RESOLVERS: [Resolver; 5] = [
    Resolver::Answering(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
    Resolver::Answering(IpAddr::V4(Ipv4Addr::new(149, 112, 112, 112))),
    Resolver::Answering(IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14))),
    Resolver::Answering(IpAddr::V4(Ipv4Addr::new(94, 140, 15, 15))),
    Resolver::Silent(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))),
];

/// A time to the microsecond as bash's `EPOCHREALTIME` and `stat(1)`'s
/// `%.6Y` write it, `1766443200.123456`, in microseconds since 1970.
pub(crate) fn microseconds(read: &str) -> Option<i128> {
    let (seconds, fraction) = read.split_once('.')?;
    if fraction.len() != 6 {
        return None;
    }
    Some(seconds.parse::<i128>().ok()? * 1_000_000 + fraction.parse::<i128>().ok()?)
}

/// A directory of one test's own, gone when the test is.
///
/// Its name ends in letters of chance, so that two runs of the suite at once
/// -- a coverage run beside an ordinary one -- never share one.
pub(crate) struct Workspace(tempfile::TempDir);

impl Workspace {
    pub(crate) fn new(name: &str) -> Self {
        Self(
            tempfile::Builder::new()
                .prefix(&format!("atomos-cli-{name}-"))
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own"),
        )
    }
}

impl std::ops::Deref for Workspace {
    type Target = Path;

    fn deref(&self) -> &Path {
        self.0.path()
    }
}

/// The keys a build of the machine whose keys directory is `keys` signs
/// with, of the test's own, as `atomos init` makes a project's first
/// machine's: the project's db key and its certificate (Q-405) in the
/// project's keys directory, the one `keys` lies in --
/// `atomos.project.keys/` of `atomos.project.keys/<machine>/` -- and the
/// machine's two PCR policy keys (decision 0065) in `keys`; each unless one
/// is there already: every build signs with them, and none builds without
/// them. The directories and the keys the builder's alone.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
pub(crate) fn signing_keys(keys: &Path) {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

    let directory = |path: &Path| {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .expect("a keys directory");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).expect("its own");
    };
    for policy in ["pcr-policy.key", "pcr-policy-ready.key"].map(|file| keys.join(file)) {
        if policy.exists() {
            continue;
        }
        directory(keys);
        let made = atomos_build_signer::pcr_policy::PolicyKey::generate()
            .expect("a key of the test's own");
        std::fs::write(
            &policy,
            made.private_pem()
                .expect("written")
                .expose_secret()
                .as_bytes(),
        )
        .expect("the policy key");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the kit gives the policy key it just wrote its private mode"
        )]
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).expect("its own");
    }
    let project = keys
        .parent()
        .expect("a machine's keys lie in its project's");
    if project.join("secure-boot-db.key").exists() {
        return;
    }
    let (private, certificate) = atomos_build_signer::secure_boot::made_for_a_project("test")
        .expect("a key of the test's own");
    db_pair_laid(project, (private.expose_secret(), &certificate));
}

/// The db key `key` and its certificate `certificate` laid in the keys
/// directory `keys` -- a project's, or a test's own -- where no pair is
/// there: the one way a test lays a db key pair, as `atomos init` does
/// (`crate::material::secure_boot_made`): under the lock every command
/// that makes the pair holds, `secure-boot-db.lock`, each half a file made
/// new and never over one, so that builds at once of one project's
/// machines lay one pair and each reads that one. The pair that lies there
/// after, the key and its certificate: the one laid, or the one found.
/// Half a pair there is a test's fault, and stops it.
pub(crate) fn db_pair_laid(keys: &Path, (key, certificate): (&str, &str)) -> (String, String) {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(keys)
        .expect("a keys directory");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(keys.join("secure-boot-db.lock"))
        .expect("the pair's lock");
    let _held = atomos_syscall_process::locked::Locked::exclusive(lock).expect("the pair's lock");
    let halves = [
        ("secure-boot-db.key", key, 0o600),
        ("secure-boot-db.crt", certificate, 0o644),
    ];
    let there = halves.map(|(name, _, _)| keys.join(name).exists());
    match there {
        [true, true] => {}
        [false, false] => {
            for (name, contents, mode) in halves {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(mode)
                    .open(keys.join(name))
                    .and_then(|mut file| file.write_all(contents.as_bytes()))
                    .unwrap_or_else(|why| panic!("{name} laid in {}: {why}", keys.display()));
            }
        }
        _ => panic!("half a db key pair in {}: {there:?}", keys.display()),
    }
    let read = |name: &str| std::fs::read_to_string(keys.join(name)).expect("the pair laid");
    (read("secure-boot-db.key"), read("secure-boot-db.crt"))
}

/// The state directory every `atomos` the tests start keeps its state in
/// (`XDG_STATE_HOME`): the journal key atomos seals what it writes beside a
/// file under (decision 0101), in a directory of the build's tests' own --
/// never the home of the person or the gate running the tests, which
/// another program may have made first, as the CI's driver once made
/// `~/.local/state/atomos` at 0755 and every `atomos admin init` failed
/// (roadmap M0.125). One for every test of the build: atomos makes it at
/// 0700 and its key once, by `RENAME_NOREPLACE`, however many make it at
/// once, and a test's commands share their key as one person's do -- a
/// write one of them leaves behind is the next one's own, not foreign.
pub(crate) fn state() -> std::path::PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("atomos-cli-state")
}

/// The value of the line `name=` of `said`: what a script a test runs
/// prints as `<name>=<value>`, as `systemctl show` does.
pub(crate) fn value_of<'a>(said: &'a str, name: &str) -> &'a str {
    said.lines()
        .find_map(|line| line.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name}= in:\n{said}"))
}

/// The tests' `atomos`, alone in a directory of its own
/// ([`released::alone`]), with its state in [`state`]: the way a test
/// starts it, so that it finds beside it no program its test did not hand
/// it, and reads and writes no state of the person running the tests. A
/// program a test drives while it runs, started by
/// `atomos_testkit::run::command`, is handed [`state`] where it starts.
/// One started past both keeps its state nowhere: the testkit gives every
/// program it starts a state directory nothing can be made in
/// ([`atomos_testkit::run::NO_STATE`]) unless its test names one, and
/// atomos refuses there what it would keep (roadmap M0.144).
///
/// In the effect stage it writes its timeline into a file of its own in
/// the stage's directory for them, which the stage sums by phase once its
/// tests ended ([`atomos_testkit::timelines`]): every image a test builds
/// and every machine it tests, step by step.
pub(crate) fn atomos() -> Run {
    let run = Run::new(released::alone()).env(atomos_testkit::run::STATE_HOME, state());
    match atomos_testkit::timelines::file() {
        Some(timeline) => run.env("ATOMOS_TIMINGS", timeline),
        None => run,
    }
}

/// Where a test's administrator key is, in `at`: never the key of the
/// person running the tests, in their home.
pub(crate) fn administrator_key(at: &Path) -> std::path::PathBuf {
    at.join(".administrator/id_atomos")
}

/// The passphrase a test keeps its administrator keys under.
pub(crate) const PHRASE: &str = "a passphrase for a test";

/// The administrator key at `file`, opened with [`PHRASE`].
pub(crate) fn opened(file: &Path) -> atomos_vault::administrator::PrivateKey {
    atomos_vault::administrator::PrivateKey::read(
        &std::fs::read_to_string(file).expect("the key"),
        &atomos_secret::SecretBox::new(Box::from(PHRASE)),
    )
    .expect("it opens")
}

/// Run `atomos <arguments>` in `at`, handed these lines as a person or a
/// script hands them ([`given`]):
/// whether it succeeded, and what it said on standard output and error,
/// done within [`Timeout::Start`] of its own time ([`atomos_testkit::run`]).
/// Its administrator key is the one in `at`, [`administrator_key`].
pub(crate) fn run(
    at: &Path,
    arguments: &[impl AsRef<std::ffi::OsStr>],
    typed: &[&str],
) -> (bool, String) {
    run_as(at, &administrator_key(at), arguments, typed)
}

/// [`run`], with the administrator key at `key`.
pub(crate) fn run_as(
    at: &Path,
    key: &Path,
    arguments: &[impl AsRef<std::ffi::OsStr>],
    typed: &[&str],
) -> (bool, String) {
    let (code, said) = exited_as(at, key, arguments, typed);
    (code == Some(0), said)
}

/// What a run at a terminal did ([`at_a_terminal`]).
pub(crate) struct AtATerminal {
    /// Whether it ended by itself within [`Timeout::Start`]: a run that
    /// asked on the terminal waits there, and is ended at the bound.
    pub(crate) ended: bool,
    /// Whether it succeeded.
    pub(crate) ok: bool,
    /// What it said on standard output.
    pub(crate) said: String,
    /// What it wrote on the terminal, read to the end.
    pub(crate) shown: String,
}

/// Run `atomos <arguments>` in `at` as [`run_as`] runs it, with the
/// administrator key at `key` -- but with its standard input and its
/// standard error the terminal side of a pseudo-terminal, plain lines on it
/// (`NO_COLOR`, `TERM=dumb`), and nothing typed there.
pub(crate) fn at_a_terminal(
    at: &Path,
    key: &Path,
    arguments: &[impl AsRef<std::ffi::OsStr>],
) -> AtATerminal {
    at_a_terminal_in(at, key, arguments, &[])
}

/// [`at_a_terminal`], with each variable of `environment` set to its
/// value, or taken away where it has none, as [`exited_in`] sets them.
pub(crate) fn at_a_terminal_in(
    at: &Path,
    key: &Path,
    arguments: &[impl AsRef<std::ffi::OsStr>],
    environment: &[(&str, Option<&Path>)],
) -> AtATerminal {
    at_a_terminal_answering(at, key, arguments, environment, &[])
}

/// [`at_a_terminal`], where a person answers: each answer's line typed on
/// the terminal once what the run shows there, after the answer before it,
/// holds the answer's question -- never before, as a question throws away
/// what was typed before it was asked (`atomos_tui::confirm`). Where the
/// questions are not all shown within [`Timeout::Start`] of the run's
/// start, or the run closes the terminal first, nothing more is typed; the
/// run then has [`Timeout::Start`] more to end in.
pub(crate) fn answered_at_a_terminal(
    at: &Path,
    key: &Path,
    arguments: &[impl AsRef<std::ffi::OsStr>],
    answers: &[(&str, &str)],
) -> AtATerminal {
    at_a_terminal_answering(at, key, arguments, &[], answers)
}

/// What [`answered_at_a_terminal`] and [`at_a_terminal_in`] do: the run in
/// `environment`, `answers` typed as their questions are shown.
fn at_a_terminal_answering(
    at: &Path,
    key: &Path,
    arguments: &[impl AsRef<std::ffi::OsStr>],
    environment: &[(&str, Option<&Path>)],
    answers: &[(&str, &str)],
) -> AtATerminal {
    use std::io::Read as _;
    use std::os::fd::OwnedFd;
    use std::process::Stdio;

    use atomos_syscall::fs::{Mode, OFlags};

    let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
    let side = || {
        atomos_syscall::fs::open(
            terminal.path().as_path(),
            OFlags::RDWR | OFlags::NOCTTY,
            Mode::empty(),
        )
        .expect("its terminal side")
    };
    let mut command = atomos_testkit::run::command(released::alone());
    command
        .env(atomos_testkit::run::STATE_HOME, state())
        .env("ATOMOS_ADMIN_KEY", key)
        .env("NO_COLOR", "1")
        .env("TERM", "dumb");
    for (name, value) in environment {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    let mut child = command
        .current_dir(at)
        .args(arguments)
        .stdin(Stdio::from(side()))
        .stdout(Stdio::piped())
        .stderr(Stdio::from(side()))
        .spawn()
        .expect("started");
    drop(command);
    let mut controller = std::fs::File::from(terminal.controller);
    let mut shown = typed_as_asked(&mut controller, answers);
    let ended = atomos_testkit::run::ended(&child, Timeout::Start).expect("waited");
    // A run that did not end was killed with its descendants; whatever else
    // still holds its output or the terminal open is not waited for: its
    // output is what had come, and the controller reads what is there now.
    let out = if ended {
        child.wait_with_output().expect("its end")
    } else {
        let mut said = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            atomos_syscall::fs::fcntl_setfl(&stdout, OFlags::NONBLOCK).expect("not blocking");
            let _ = std::io::Read::read_to_end(
                &mut std::fs::File::from(OwnedFd::from(stdout)),
                &mut said,
            );
        }
        std::process::Output {
            status: child.wait().expect("its end"),
            stdout: said,
            stderr: Vec::new(),
        }
    };
    if !ended {
        atomos_syscall::fs::fcntl_setfl(&controller, OFlags::NONBLOCK).expect("not blocking");
    }
    // The terminal side closed with the run: the controller reads what is
    // left, then fails.
    let mut buffer = [0_u8; 4096];
    while let Ok(read @ 1..) = controller.read(&mut buffer) {
        shown.extend_from_slice(&buffer[..read]);
    }
    AtATerminal {
        ended,
        ok: out.status.success(),
        said: String::from_utf8_lossy(&out.stdout).into_owned(),
        shown: String::from_utf8_lossy(&shown).into_owned(),
    }
}

/// What a run showed on the terminal whose controller is `controller`
/// while `answers` were typed there: each answer's line once its question
/// is shown after the answer before it, within [`Timeout::Start`] of this
/// call. A question not shown by then, or a terminal the run closed first,
/// ends the typing.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn typed_as_asked(controller: &mut std::fs::File, answers: &[(&str, &str)]) -> Vec<u8> {
    use std::io::{Read as _, Write as _};

    use atomos_syscall::event::{PollFd, PollFlags, poll};
    use atomos_syscall::time::Timespec;

    let deadline = std::time::Instant::now() + Timeout::Start.duration();
    let mut shown = Vec::new();
    let mut buffer = [0_u8; 4096];
    let mut from = 0;
    for (question, line) in answers {
        while !String::from_utf8_lossy(&shown[from..]).contains(question) {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let ready = poll(
                &mut [PollFd::new(controller, PollFlags::IN)],
                Some(&Timespec::from(left)),
            )
            .expect("a wait");
            let read = if ready == 0 {
                0
            } else {
                controller.read(&mut buffer).unwrap_or(0)
            };
            if read == 0 {
                return shown;
            }
            shown.extend_from_slice(&buffer[..read]);
        }
        from = shown.len();
        controller
            .write_all(format!("{line}\n").as_bytes())
            .expect("typed");
    }
    shown
}

/// `atomos admin init <name> --mail <name>@example.org` in `at`, as the
/// person whose key is to be at `key`, under `phrase`: their entry, asking
/// to be admitted -- or, in a project with no administrator yet, its first.
pub(crate) fn asks(at: &Path, key: &Path, name: &str, phrase: &str) {
    let (ok, said) = run_as(
        at,
        key,
        &[
            "admin",
            "init",
            name,
            "--mail",
            &format!("{name}@example.org"),
        ],
        &[phrase, phrase],
    );
    assert!(ok, "{said}");
}

/// [`run_as`], with the code it exited with where a signal did not end it:
/// for a command whose codes say more than whether it succeeded.
pub(crate) fn exited_as(
    at: &Path,
    key: &Path,
    arguments: &[impl AsRef<std::ffi::OsStr>],
    typed: &[&str],
) -> (Option<i32>, String) {
    exited_in(at, key, arguments, typed, &[])
}

/// [`exited_as`], with each variable of `environment` set to its value, or
/// taken away where it has none: a person's home, a state directory not
/// named.
pub(crate) fn exited_in(
    at: &Path,
    key: &Path,
    arguments: &[impl AsRef<std::ffi::OsStr>],
    typed: &[&str],
    environment: &[(&str, Option<&Path>)],
) -> (Option<i32>, String) {
    answered_in(
        at,
        (key, arguments),
        (typed, vec![recovery::right()]),
        environment,
    )
}

/// [`exited_in`], a new recovery key's words asked back answered with each
/// of `answers` in turn ([`recovery::typing_back_as`]).
pub(crate) fn answered_in(
    at: &Path,
    (key, arguments): (&Path, &[impl AsRef<std::ffi::OsStr>]),
    (typed, answers): (&[&str], Vec<recovery::Typed>),
    environment: &[(&str, Option<&Path>)],
) -> (Option<i32>, String) {
    followed_through(at, (key, arguments), (typed, answers), environment, |run| {
        run
    })
}

/// [`run_as`], `hearer` told all the command said on standard error so
/// far each time it said more ([`Run::hearing`]): where it has come to,
/// while it runs.
pub(crate) fn run_hearing(
    at: &Path,
    (key, arguments): (&Path, &[impl AsRef<std::ffi::OsStr>]),
    typed: &[&str],
    hearer: impl FnMut(&str) + Send + 'static,
) -> (bool, String) {
    let (code, said) = followed_through(
        at,
        (key, arguments),
        (typed, vec![recovery::right()]),
        &[],
        |run| run.hearing(hearer),
    );
    (code == Some(0), said)
}

/// `atomos <arguments>` in `at` as the person whose key is at `key`, each
/// variable of `environment` set or taken away, handed `typed` as a person
/// or a script hands it ([`given`]) and a new recovery key's words asked
/// back answered with each of `answers` in turn, `then` made of the run
/// before it starts: followed to its end within [`Timeout::Start`], how it
/// ended, and what it said on standard output and error.
fn followed_through(
    at: &Path,
    (key, arguments): (&Path, &[impl AsRef<std::ffi::OsStr>]),
    (typed, answers): (&[&str], Vec<recovery::Typed>),
    environment: &[(&str, Option<&Path>)],
    then: impl FnOnce(Run) -> Run,
) -> (Option<i32>, String) {
    let mut run = atomos().current_dir(at).env("ATOMOS_ADMIN_KEY", key);
    for (name, value) in environment {
        run = match value {
            Some(value) => run.env(name, value),
            None => run.env_remove(name),
        };
    }
    let mut arguments: Vec<&std::ffi::OsStr> = arguments.iter().map(AsRef::as_ref).collect();
    // A script's new recovery key: written to a file and read back from it,
    // in a directory of the run's own where the test names none.
    let paper = recovery::scripted(&arguments);
    if let Some(paper) = &paper {
        arguments.extend(paper.iter().map(std::ffi::OsString::as_os_str));
    }
    let words: Vec<&str> = arguments
        .iter()
        .filter_map(|argument| argument.to_str())
        .collect();
    let typing_back = recovery::typing_back_as(at, &words, answers);
    // A command that refuses before it reads ends with its input unread:
    // what it says and how it ends are what is asked, not that it read, and
    // a run takes no unread input for a failure.
    let produced = then(given(run, &arguments, typed, typing_back))
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(paper);
    (produced.status.code(), said(&produced))
}

/// `atomos vault set <arguments> --file -` in `at`, as [`run`] runs it: the
/// passphrase `phrase` read from the file `--passphrase-file` names, and
/// `secret` on standard input, to its end -- with no newline after it, which
/// would be the secret's own. Standard input gives one secret of a run
/// (CLI-026), so the passphrase comes from a file of the run's own.
pub(crate) fn stored(
    at: &Path,
    arguments: &[&str],
    (phrase, secret): (&str, &str),
) -> (bool, String) {
    let (_held, file) = passphrase_file(phrase);
    let produced = atomos()
        .current_dir(at)
        .env("ATOMOS_ADMIN_KEY", administrator_key(at))
        .args(arguments)
        .args(["--file", "-", "--passphrase-file"])
        .args([&file])
        .stdin(secret)
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (produced.status.code() == Some(0), said(&produced))
}

/// `phrase` written to a file of its own, its one line, in a directory of
/// the run's own that is taken away when the first is dropped: the file a
/// script names with `--passphrase-file`.
pub(crate) fn passphrase_file(phrase: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let held = tempfile::Builder::new()
        .prefix("atomos-cli-passphrase-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the run's own");
    let file = held.path().join("passphrase");
    std::fs::write(&file, format!("{phrase}\n")).expect("the passphrase written");
    (held, file)
}

/// `run`, `atomos <arguments>`, handed `typed` as a person or a script hands
/// a command what it asks for (CLI-026): under `--yes` -- or `--yes=<name>`,
/// the name an irreversible act confirms -- a script's: the
/// passphrase, `typed`'s one line, on standard input named by
/// `--passphrase-file -` -- and otherwise a person's, each line typed on a
/// terminal once a prompt asks for it ([`prompted`]), then `typing_back`
/// answering. A run that is handed nothing reads nothing, on no terminal.
pub(crate) fn given(
    run: Run,
    arguments: &[&std::ffi::OsStr],
    typed: &[&str],
    typing_back: Option<impl FnMut(&str) -> atomos_testkit::run::Answer + Send + 'static>,
) -> Run {
    let scripted = arguments.iter().any(|argument| {
        argument
            .to_str()
            .is_some_and(|argument| argument == "--yes" || argument.starts_with("--yes="))
    });
    if scripted || (typed.is_empty() && typing_back.is_none()) {
        assert!(
            typing_back.is_none() || !scripted,
            "a script names the file a new recovery key's words are read back from: \
             --recovery-key-file"
        );
        return match typed {
            [] => run.args(arguments),
            // The passphrase, and the same again where a new key's is asked
            // twice on a terminal: from a file, it is read once.
            [passphrase, again @ ..] if again.iter().all(|line| line == passphrase) => run
                .args(arguments)
                .args(["--passphrase-file", "-"])
                .stdin(format!("{passphrase}\n")),
            more => panic!("a script hands one passphrase on standard input, not {more:?}"),
        };
    }
    run.args(arguments)
        .on_a_terminal()
        .env("TERM", "dumb")
        .answering(prompted(typed, typing_back))
}

/// What a person types on the terminal: each of `typed` once a prompt asks
/// for it -- what was said ends in one's `: ` and grew since the last line
/// typed, since a prompt that turns the echo off throws away what was typed
/// before it -- then `then`'s answers, or the terminal's end of input at the
/// next prompt.
pub(crate) fn prompted(
    typed: &[&str],
    mut then: Option<impl FnMut(&str) -> atomos_testkit::run::Answer + Send + 'static>,
) -> impl FnMut(&str) -> atomos_testkit::run::Answer + Send + 'static {
    use atomos_testkit::run::Answer;
    let mut lines: std::collections::VecDeque<String> =
        typed.iter().map(|line| format!("{line}\n")).collect();
    let mut heard = 0;
    move |said: &str| {
        if lines.is_empty()
            && let Some(then) = then.as_mut()
        {
            return then(said);
        }
        if said.len() <= heard || !prompting(said) {
            return Answer::Waiting;
        }
        heard = said.len();
        // Past the last line, the end of input typed at the prompt that asks
        // for more: typed before it, the prompt would throw it away.
        lines
            .pop_front()
            .map_or(Answer::Last(String::new()), Answer::Typed)
    }
}

/// Whether what a command said so far ends in a prompt, waiting for what is
/// typed: every prompt of atomos-tui's ends in `: `.
pub(crate) fn prompting(said: &str) -> bool {
    said.ends_with(": ")
}

/// What a run said on standard output and error, as one text: on a
/// terminal, its lines ended as the program ended them, the terminal's
/// carriage returns taken out.
pub(crate) fn said(produced: &std::process::Output) -> String {
    let mut said = String::from_utf8_lossy(&produced.stdout).replace("\r\n", "\n");
    said.push_str(&String::from_utf8_lossy(&produced.stderr));
    said
}

/// Whether `said` says `phrase`, wherever a summary's frame wrapped it: its
/// borders and every space and line break taken out of both. The frame
/// breaks a cell's text between words, never inside one, and sets a cell
/// with a word wider than its column -- a path -- on lines of its own, from
/// its left edge (decision 0028), so neither where a line ends nor how long a
/// path is decides what a test finds. A cell in the last column of its row: a
/// column after it would be read between the lines of the cell.
pub(crate) fn says_whole(said: &str, phrase: &str) -> bool {
    unframed(said).contains(&unframed(phrase))
}

/// `text` as [`says_whole`] reads it: a summary's borders and every space
/// and line break taken out.
pub(crate) fn unframed(text: &str) -> String {
    text.chars()
        .filter(|character| {
            !character.is_whitespace() && !('\u{2500}'..='\u{257f}').contains(character)
        })
        .collect()
}

/// Whether `said` holds `command` as a summary's block (decision 0028,
/// 2026-12-28): a line of the frame of its own, the command alone on it a
/// step in -- whole, to be copied, never wrapped into a sentence.
pub(crate) fn commanded(said: &str, command: &str) -> bool {
    said.lines().any(|line| {
        line.strip_prefix("\u{2502}   ")
            .and_then(|rest| rest.strip_suffix('\u{2502}'))
            .is_some_and(|rest| rest.trim_end() == command)
    })
}

/// The value of `property` in what `systemctl show -p` printed.
pub(crate) fn shown_property<'a>(shown: &'a str, property: &str) -> &'a str {
    shown
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{property}=")))
        .unwrap_or_else(|| panic!("no {property} in:\n{shown}"))
}

/// A file the build takes for one of the programs it ships: a static
/// x86-64 executable with nothing in it, as the one writer of a test's ELF
/// files makes one -- as far as a build that stops before it runs one reads
/// it.
pub(crate) fn a_static_program() -> Vec<u8> {
    atomos_testkit::elf::Builder::new()
        .file_type(2)
        .statically_linked()
        .bytes()
}

/// A directory of atomos's programs in `at`, as `--programs` names one,
/// each of `names` in it the smallest program the build takes
/// ([`a_static_program`]), laid as every test lays one
/// ([`atomos_testkit::programs::laid`]): for a build that stops before it
/// runs one. Named by what it holds ([`stand_ins_named`]), and laid once: a
/// test that builds again in `at` with the same programs is handed the same
/// directory.
pub(crate) fn stand_ins(at: &Path, names: &[&str]) -> String {
    let program = at.join("program");
    std::fs::write(&program, a_static_program()).expect("a program");
    let directory = at.join(stand_ins_named(names));
    if !directory.is_dir() {
        let _ = atomos_testkit::programs::laid(
            &directory,
            names.iter().map(|name| (*name, program.as_path())),
        );
    }
    directory
        .into_os_string()
        .into_string()
        .expect("a path that is text")
}

/// The name of [`stand_ins`]' directory of `names`: `programs-` and the
/// first eight bytes of the SHA-256 of the names, one a line, in hex -- one
/// name for one set of programs, of one length however many the table
/// holds, far below the 255 bytes a name may have (`NAME_MAX`).
pub(crate) fn stand_ins_named(names: &[&str]) -> String {
    let lines = names.join("\n");
    let digest = atomos_cryptography::digest::content(lines.as_bytes());
    format!("programs-{}", atomos_hexadecimal::encode(&digest[..8]))
}

/// [`stand_ins`] of every program of atomos's own an image takes -- the
/// init and every program a machine's modules may run, the table's
/// ([`atomos_programs::beside`]) but the daemon a test lays -- but those
/// `left_out`: a directory missing exactly them.
pub(crate) fn stand_ins_but(at: &Path, left_out: &[&str]) -> String {
    let names: Vec<&str> = atomos_programs::beside()
        .into_iter()
        .filter(|program| **program != atomos_programs::TESTD)
        .map(|program| program.name)
        .filter(|name| !left_out.contains(name))
        .collect();
    stand_ins(at, &names)
}

/// What a build that [`stopping`] gives its words says where it stops: the
/// init there, a link that leads nowhere, which it cannot read.
pub(crate) const STOPPED: &str = "programs-stopping/atomos-init";

/// The words after `atomos build <machine>`, `machine` a machine's file of
/// the project in `at`, that make a build stop before anything is fetched
/// and after it made what the vault lacks, and the keys it signs with laid
/// ([`signing_keys`]): every program of atomos's own an image takes there
/// ([`stand_ins_but`]), so that nothing it lacks stops it before it begins
/// -- but its init a link that leads nowhere, which is there to be looked
/// for and which the build cannot read where it reads it, after what it
/// makes of the vault, before its cache ([`STOPPED`]).
pub(crate) fn stopping(at: &Path, machine: &str) -> Vec<String> {
    let name = machine.strip_suffix(".atomos.yaml").unwrap_or(machine);
    signing_keys(&at.join("atomos.project.keys").join(name));
    let program = at.join("program");
    std::fs::write(&program, a_static_program()).expect("a program");
    let nowhere = at.join("atomos-init-is-not-here");
    let directory = at.join("programs-stopping");
    if !directory.is_dir() {
        let _ = atomos_testkit::programs::laid(
            &directory,
            atomos_programs::beside()
                .into_iter()
                .filter(|program| **program != atomos_programs::TESTD)
                .map(|shipped| {
                    let to = if *shipped == atomos_programs::INIT {
                        nowhere.as_path()
                    } else {
                        program.as_path()
                    };
                    (shipped.name, to)
                }),
        );
    }
    vec![
        "--programs".to_owned(),
        directory.display().to_string(),
        "--cache".to_owned(),
        "cache".to_owned(),
    ]
}

/// `atomos build` of the machine `machine` in `at`, the project's passphrase
/// typed: a build that stops before anything is fetched -- at a network
/// bound to no socket, or at its init, which it cannot read ([`stopping`])
/// -- after what the vault lacks is made.
pub(crate) fn built_until_it_stops(at: &Path, machine: &str) -> String {
    let mut arguments = vec!["--yes".to_owned(), "build".to_owned(), machine.to_owned()];
    arguments.extend(stopping(at, machine));
    let (ok, said) = run(at, &arguments, &[PHRASE]);
    assert!(!ok, "{said}");
    assert!(!at.join("cache").exists(), "nothing was fetched: {said}");
    said
}

/// The name `from` moved to `to`, where nothing is: the one way a name is
/// moved (§5d rule 52).
pub(crate) fn moved(from: &Path, to: &Path) {
    use atomos_syscall_process::replacement::{Existing, Name, moved};
    moved(Name::path(from), Name::path(to), Existing::Refused).expect("moved");
}

/// The directory `from` copied into `to`, every file of it, each keeping
/// its mode, a link as the link it is -- one that leads nowhere among them
/// ([`stopping`]) -- and every directory made the builder's alone.
pub(crate) fn copied(from: &Path, to: &Path) {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(to)
        .expect("a directory for the copy");
    for entry in std::fs::read_dir(from).expect("the directory") {
        let entry = entry.expect("an entry");
        let (path, into) = (entry.path(), to.join(entry.file_name()));
        let kind = entry.file_type().expect("its type");
        if kind.is_dir() {
            copied(&path, &into);
        } else if kind.is_symlink() {
            let to = std::fs::read_link(&path).expect("where it leads");
            std::os::unix::fs::symlink(to, &into).expect("the link");
        } else {
            std::fs::copy(&path, &into).expect("the file");
        }
    }
}

/// The project's file in `at` given a variable `name`, whose command makes
/// a file of its own in `runs/<name>` beside it each time it runs
/// (`mktemp`): how often a command read the project ([`runs_of`]).
pub(crate) fn counting_variable(at: &Path, name: &str) {
    let file = at.join("atomos.project.yaml");
    std::fs::create_dir_all(at.join("runs").join(name)).expect("made");
    let entry = format!("  - name: {name}\n    command: [/usr/bin/mktemp, -p, runs/{name}]\n");
    let written = std::fs::read_to_string(&file).expect("the project");
    let counted = match written.split_once("\nvariables:\n") {
        Some((before, after)) => format!("{before}\nvariables:\n{entry}{after}"),
        None => format!("{written}variables:\n{entry}"),
    };
    std::fs::write(&file, counted).expect("its variable");
}

/// The files the command of [`counting_variable`]'s `name` made in `at`:
/// how often it ran.
pub(crate) fn runs_of(at: &Path, name: &str) -> usize {
    std::fs::read_dir(at.join("runs").join(name)).map_or(0, Iterator::count)
}

/// `text` as systemd-boot's variables hold it: UTF-16, little-endian, a
/// nought after it.
pub(crate) fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// Everything under `at`, sorted by path: each directory and file with its
/// mode, a file with its bytes, a link with what it points to -- what a
/// command that changes nothing leaves as it found it.
pub(crate) fn every_file(at: &Path) -> Vec<(std::path::PathBuf, u32, Vec<u8>)> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut found = Vec::new();
    for entry in std::fs::read_dir(at).expect("the directory") {
        let path = entry.expect("an entry").path();
        let metadata = std::fs::symlink_metadata(&path).expect("its metadata");
        let mode = metadata.permissions().mode();
        if metadata.is_dir() {
            found.push((path.clone(), mode, Vec::new()));
            found.extend(every_file(&path));
        } else if metadata.is_symlink() {
            let target = std::fs::read_link(&path).expect("its target");
            found.push((path, mode, target.into_os_string().into_encoded_bytes()));
        } else {
            let bytes = std::fs::read(&path).expect("its bytes");
            found.push((path, mode, bytes));
        }
    }
    found.sort();
    found
}

/// What `registry`'s modules answer `config`
/// ([`atomos_engine::plan::Answers`]), asked as a command of its own asks:
/// its claims derived of it once, no proof of its ruleset made before.
pub(crate) fn answers(
    config: &atomos_config::schema::Config,
    registry: &atomos_modulekit::registry::Registry,
    generated: &atomos_modulekit::material::Generated,
) -> Result<atomos_engine::plan::Answers, atomos_engine::plan::Error> {
    let claimed = atomos_config::expectations::Claimed::new(config.clone());
    let proofs = atomos_modulekit::proofs::Kept::new();
    atomos_engine::plan::Answers::of(
        &atomos_modulekit::module::Asking::new(&claimed, &proofs),
        registry,
        generated,
    )
}
