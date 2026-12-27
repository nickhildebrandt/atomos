// SPDX-License-Identifier: Apache-2.0

//! A program held mid-run in a sandbox, at a pipe in its tree: what the
//! sandbox's processes carry on their command lines while it runs, and a
//! layer below the programs changed while it is held.

use std::path::Path;

use atomos_engine::sandbox;

use super::{Ran as _, SENTINEL, directories, path_only, processes, sandbox_in, with_a_shell};

/// The word [`super::on_no_command_line`] looks for, before what makes
/// it this run's.
const CARRIED: &str = "a-word-no-command-line-of-the-sandbox-carries";

/// The word a run in `work` carries: [`CARRIED`] and the name of the run's
/// own directory, which no other run in the same temporary directory has
/// while this one runs, and a run in another only by a chance of one in
/// 62^6 -- a second guard, behind finding the program by descent, against
/// taking a program another run holds for this one's. Each part's command
/// line names the directory, never [`CARRIED`] before it: the word stays
/// one no part carries but where its directory is made to.
pub(super) fn carried_in(work: &Path) -> String {
    let name = work.file_name().expect("a directory of its own");
    format!("{CARRIED}-{}", name.to_string_lossy())
}

/// The name, in the programs' tree, of the pipe the program is held at.
const HELD: &str = "/held";

/// How many programs this process held so far: each hold's mark.
static HOLDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// What was seen of the sandbox's processes while its program was held.
pub(super) struct Seen {
    /// The parts of the sandbox running then.
    pub(super) parts: usize,
    /// The command line of each part that carried the word, then or before.
    pub(super) carrying: Vec<Vec<String>>,
}

/// Every process this test started read while a program carrying `carried`
/// runs in a sandbox in `work`.
///
/// Held, not timed: the program makes a pipe in its tree, holds it open,
/// says so, and waits to read a line from it, and the line is written from
/// out here only once every process has been read -- so each part of the
/// sandbox, which starts before the program and ends after it, is running
/// while it is read, however loaded the machine. It is found among the
/// processes this test started ([`atomos_testkit::processes`]), never among
/// the machine's, where another run of this test holds a program of its
/// own: by the word it carries, and its pipe through its root in `/proc`,
/// as any process of the person building's can be.
pub(super) fn seen_while_held(work: &Path, carried: &str) -> Seen {
    let sandbox = sandbox_in(work);
    let directory = work.display().to_string();
    // This hold's own mark on the program's line: a line a hold before it
    // in this process said, carrying the same word, is heard already, and
    // would be taken for this program's before it runs.
    // Ordering: Relaxed -- a sequence that only makes the marks unique; nothing else is
    // published through it.
    let hold_mark = format!(
        "hold-{}",
        HOLDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    // The sandbox's log, which it says its programs' lines on: listened to
    // on this thread, which runs the sandbox, before anything is run.
    let log = atomos_testkit::heard::listen();
    std::thread::scope(|scope| {
        let watching = scope.spawn(|| hold(&directory, carried, &hold_mark, &log, &|| {}));
        let ran = sandbox.ran(
            with_a_shell(),
            &[vec![
                "/usr/bin/busybox".to_owned(),
                "sh".to_owned(),
                "-c".to_owned(),
                // Open for reading and writing, which does not wait for a
                // writer (fifo(7)), so that a writer from out here finds a
                // reader once the program has said it holds, by the word it
                // carries ($0). Held a start's bound at most: the program
                // holds the pipe's writing end too, and a watcher that failed
                // before it wrote would leave it held for ever.
                format!(
                    "mkfifo {HELD} && exec 3<>{HELD} && echo \"held $0 $2\" \
                     && read -t {} -r go <&3 && rm {HELD} && echo \"$1\" > /said",
                    atomos_testkit::timeout::Timeout::Start.duration().as_secs()
                ),
                carried.to_owned(),
                ";;".to_owned(),
                hold_mark.clone(),
            ]],
            &path_only(),
        );
        let watched = watching.join();
        // How the run ended says most, then why the watcher failed, if it did.
        let tree = ran.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let seen = watched.unwrap_or_else(|failed| std::panic::resume_unwind(failed));
        assert_eq!(
            tree.read("/said"),
            Some(b";;\n".as_slice()),
            "the mark, carried as any other word"
        );
        seen
    })
}

/// Read every process this test started once the program carrying
/// `carried` has said it holds its pipe -- its line, marked `hold_mark`,
/// which the sandbox logs as its programs say it, heard by `log`
/// ([`atomos_testkit::heard`]) -- do `while_held`, and let it go.
///
/// The program cannot end before this lets it, so what is read is read
/// while every part runs. The line is written before anything read is
/// judged, so that a watcher that fails after it opened the pipe lets the
/// program go all the same; one that fails before gives the program up to
/// its own bound. A program that does not say it holds within a start's
/// bound is a failure, said by the run or here.
fn hold(
    directory: &str,
    carried: &str,
    hold_mark: &str,
    log: &atomos_testkit::heard::Heard,
    while_held: &dyn Fn(),
) -> Seen {
    use std::io::Write as _;

    let mut carrying = Vec::new();
    let mut read = |processes: Vec<(u32, Vec<String>)>| {
        let (mut parts, mut program) = (0, None);
        for (process, words) in processes {
            let ours = words.get(1).map(String::as_str) == Some(SENTINEL)
                && words.get(2).is_some_and(|at| at.starts_with(directory));
            if ours {
                parts += 1;
                if words.iter().any(|word| word.contains(carried)) && !carrying.contains(&words) {
                    carrying.push(words);
                }
            } else if words.iter().any(|word| word == carried) {
                program = Some(process);
            }
        }
        (parts, program)
    };
    let patience = atomos_testkit::timeout::Timeout::Start;
    let holding = format!("held {carried} {hold_mark}");
    assert!(
        log.awaited(|line| line.trim() == holding, patience),
        "the program has not said it holds its pipe within {patience:?}"
    );
    let (_, Some(program)) = read(processes()) else {
        panic!("the program said it holds its pipe, and is not among this test's processes");
    };
    let pipe = atomos_syscall::fs::open(
        format!("/proc/{program}/root{HELD}"),
        atomos_syscall::fs::OFlags::WRONLY
            | atomos_syscall::fs::OFlags::NONBLOCK
            | atomos_syscall::fs::OFlags::CLOEXEC,
        atomos_syscall::fs::Mode::empty(),
    )
    .unwrap_or_else(|error| panic!("the program's pipe: {}", atomos_error::said(&error)));
    let (parts, still) = read(processes());
    while_held();
    std::fs::File::from(pipe)
        .write_all(b"go\n")
        .expect("the program let go");
    assert_eq!(still, Some(program), "the program, held, is running");
    Seen { parts, carrying }
}

/// A run during which the layer below the programs changed keeps nothing,
/// and says the first name that changed (M15.6). What the
/// programs did is trusted only where the layer they ran on stayed as it
/// was. Technique: state transition -- a file laid in the tree on disk
/// while the program is held mid-run. Oracle: the tree on disk before and
/// after the run, which the test changed by one name.
pub(super) fn the_layer_below_changed(work: &Path) {
    let sandbox = sandbox_in(work);
    let own = directories(work);
    assert_eq!(own.len(), 1, "a sandbox makes one directory");
    let laid = own[0].join("root").join("base").join("laid-from-outside");
    let carried = carried_in(work);
    let directory = work.display().to_string();
    // Ordering: Relaxed -- a sequence that only makes the marks unique; nothing else is
    // published through it.
    let hold_mark = format!(
        "hold-{}",
        HOLDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let log = atomos_testkit::heard::listen();
    let ran = std::thread::scope(|scope| {
        let watching = scope.spawn(|| {
            hold(&directory, &carried, &hold_mark, &log, &|| {
                std::fs::write(&laid, b"not the image's").expect("laid below the programs");
            })
        });
        let ran = sandbox.ran(
            with_a_shell(),
            &[vec![
                "/usr/bin/busybox".to_owned(),
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "mkfifo {HELD} && exec 3<>{HELD} && echo \"held $0 $1\" \
                     && read -t {} -r go <&3 && rm {HELD} && touch /made",
                    atomos_testkit::timeout::Timeout::Start.duration().as_secs()
                ),
                carried.clone(),
                hold_mark.clone(),
            ]],
            &path_only(),
        );
        watching
            .join()
            .unwrap_or_else(|failed| std::panic::resume_unwind(failed));
        ran
    });
    match ran {
        // Said with what the programs held of their room (Q-308), the
        // layer's change the failure beneath it.
        Err(sandbox::Error::Held { failed, .. }) => match *failed {
            sandbox::Error::LowerLayerChanged { difference } => {
                assert!(difference.contains("laid-from-outside"), "{difference}");
            }
            other => panic!("another failure: {}", atomos_error::said(&other)),
        },
        Err(other) => panic!("another failure: {}", atomos_error::said(&other)),
        Ok(_) => panic!("a run whose layer below changed was kept"),
    }
}
