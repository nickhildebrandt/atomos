// SPDX-License-Identifier: Apache-2.0

//! The instrument held to programs whose keeping is known: this test binary
//! started again under memcheck as a worker that, for each line it is
//! sent, keeps the line's text, a descriptor or a thread -- or keeps
//! nothing, the text made and dropped -- and says the line back once it is
//! done. What it keeps for each line is found where it was allocated,
//! grown in every round -- a collection that only grows, by doubling, is
//! said and not kept --; what it keeps not, nowhere -- and so where the
//! worker made itself undumpable first, as the compositor does, which the
//! kernel then guards from its parent's `ptrace(2)` and the parent's
//! reading of its descriptors.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::fd::AsFd as _;
use std::process::{ChildStdout, Stdio};

use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::process::Pid;
use atomos_testkit::retained::{Kept, LEAST_WARM_UP, Memcheck, ROUND, ROUNDS, Retention, WITHIN};
use atomos_testkit::run;
use atomos_testkit::timeout::Timeout;

/// The variable that makes this binary the worker, and says what it keeps.
const CHILD: &str = "ATOMOS_TESTKIT_RETAINED_CHILD";

/// The test that is the worker's part.
const WORKER: &str = "the_worker_keeps_for_each_line_what_its_variable_says_when_it_is_one";

/// The words of [`CHILD`] before what the worker keeps that make it
/// undumpable before it reads its first line.
const UNDUMPABLE: &str = "undumpable ";

/// The words of [`CHILD`] before the numbers of the lines the worker
/// keeps a descriptor for, and for no other.
const DESCRIPTOR_AT: &str = "descriptor at ";

/// The first line of the worker's part in this file: its frames are found
/// by their place (`the_worker_s`).
const WORKER_BEGINS: u32 = line!();

/// The worker's part: for each line of its standard input, keep what
/// [`CHILD`] says -- `text`, a `byte`, a `descriptor`, a `thread`, or
/// `nothing`; or a descriptor for the lines [`DESCRIPTOR_AT`] numbers
/// alone; after [`UNDUMPABLE`] where it is to be undumpable -- then say
/// the line back.
#[test]
fn the_worker_keeps_for_each_line_what_its_variable_says_when_it_is_one() {
    let Some(asked) = std::env::var_os(CHILD) else {
        return;
    };
    let asked = asked.into_string().expect("what it keeps, in words");
    let keeping = match asked.strip_prefix(UNDUMPABLE) {
        Some(keeping) => {
            atomos_syscall::process::set_dumpable(false).expect("made undumpable");
            keeping
        }
        None => asked.as_str(),
    };
    let mut texts: Vec<String> = Vec::new();
    let mut bytes: Vec<u8> = Vec::new();
    let mut descriptors = Vec::new();
    let mut threads = Vec::new();
    let numbered: Vec<String> = keeping
        .strip_prefix(DESCRIPTOR_AT)
        .map_or_default(|numbers| {
            numbers
                .split(' ')
                .map(|number| format!("line {number}"))
                .collect()
        });
    for line in std::io::stdin().lines() {
        let line = line.expect("a line");
        if numbered.contains(&line) {
            descriptors.push(std::fs::File::open("/dev/null").expect("opened"));
        }
        match keeping {
            "text" => texts.push(line.repeat(64)),
            "byte" => bytes.push(line.len().to_le_bytes()[0]),
            "descriptor" => {
                descriptors.push(std::fs::File::open("/dev/null").expect("opened"));
            }
            "thread" => {
                // Each thread waits for a message that never comes, until
                // the worker ends: its sender is kept.
                let (sender, receiver) = std::sync::mpsc::channel::<()>();
                std::thread::spawn(move || receiver.recv());
                threads.push(sender);
            }
            _ => drop(line.repeat(64)),
        }
        // A line of standard output is written whole when it ends.
        println!("done {line}");
    }
    std::process::exit(0);
}

/// The last line of the worker's part in this file.
const WORKER_ENDS: u32 = line!();

/// What the worker under memcheck keeps of each line when it keeps
/// `keeping`, and memcheck's log.
fn retained(keeping: &str, warm_up: u32) -> (Retention, String) {
    let memcheck = Memcheck::new().expect("the instrument");
    let mut worker = memcheck
        .command(std::env::current_exe().expect("this binary"))
        .args(["--exact", WORKER, "--test-threads=1", "--nocapture"])
        .env(CHILD, keeping)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the worker started");
    let pid = Pid::from_child(worker.id()).expect("its process");
    let process = pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd");
    let mut input = worker.stdin.take().expect("its input");
    let mut output = BufReader::new(worker.stdout.take().expect("its output"));
    let mut sent = 0_u32;
    // The first line waits for memcheck to start the worker as well.
    let mut within = WITHIN;
    let retention = memcheck.retention(worker.id(), warm_up, || {
        sent += 1;
        writeln!(input, "line {sent}").expect("sent");
        input.flush().expect("sent");
        let answer = run::watched(process.as_fd(), within, || {
            line_said_back(&mut output, sent)
        })
        .expect("waited for");
        assert!(
            answer,
            "the worker ended before line {sent}: {}",
            memcheck.said()
        );
        within = Timeout::Answer;
    });
    drop(input);
    assert!(
        run::ended(&worker, WITHIN).expect("its end waited for"),
        "the worker did not end"
    );
    let status = worker.wait().expect("its status");
    assert!(status.success(), "{status}: {}", memcheck.said());
    let retention = retention
        .unwrap_or_else(|error| panic!("{}: {}", atomos_error::said(&error), memcheck.said()));
    (retention, memcheck.said())
}

/// Whether the worker said line `sent` back before its output ended,
/// passing over what libtest says around it -- the first answer comes
/// after libtest's `test <name> ... `, on the same line.
fn line_said_back(output: &mut BufReader<ChildStdout>, sent: u32) -> bool {
    let wanted = format!("done line {sent}\n");
    let mut line = String::new();
    loop {
        line.clear();
        match output.read_line(&mut line) {
            Ok(0) | Err(_) => return false,
            Ok(_) if line.ends_with(&wanted) => return true,
            Ok(_) => {}
        }
    }
}

#[test]
fn text_kept_for_each_line_is_found_where_the_worker_allocated_it() {
    // A breaker of the instrument: a place that keeps for every
    // repetition, in a collection that also only grows.
    let (retention, log) = retained("text", 2);
    let places: Vec<&Vec<String>> = retention
        .kept
        .iter()
        .filter_map(|kept| match kept {
            Kept::Memory(site) => Some(&site.frames),
            _ => None,
        })
        .collect();
    assert!(
        places.iter().any(|frames| the_worker_s(frames)),
        "{retention}{log}"
    );
    // 2 repetitions of warm-up asked, 8 done -- the least -- then the
    // rounds.
    let repetitions: Vec<u32> = retention
        .checkpoints
        .iter()
        .map(|checkpoint| checkpoint.repetitions)
        .collect();
    assert_eq!(repetitions, after_each_round(|done| done));
    assert!(
        retention.slope().is_some_and(|slope| slope > 0.0),
        "{retention}"
    );
}

/// What `counted` makes of the repetitions done after the least warm-up and
/// after each round.
fn after_each_round<T>(counted: impl Fn(u32) -> T) -> Vec<T> {
    (0..=ROUNDS)
        .map(|round| counted(LEAST_WARM_UP + round * ROUND))
        .collect()
}

/// Whether one of `frames` -- memcheck's `<function> (<file>:<line>)` --
/// is the worker's part, by its place: this file, between
/// [`WORKER_BEGINS`] and [`WORKER_ENDS`]. Not by its function's name: a
/// coverage build keeps a record of each function, `__covrec_<hash>`, in a
/// section never loaded, whose symbols' values are offsets into that
/// section; memcheck reads them as addresses of the program's text, and
/// where the records are many enough, names the worker's frames by them.
fn the_worker_s(frames: &[String]) -> bool {
    let file = file!().rsplit('/').next().unwrap_or(file!());
    let at = format!(" ({file}:");
    frames.iter().any(|frame| {
        frame
            .strip_suffix(')')
            .and_then(|frame| frame.rsplit_once(&at))
            .and_then(|(_, line)| line.parse::<u32>().ok())
            .is_some_and(|line| (WORKER_BEGINS..=WORKER_ENDS).contains(&line))
    })
}

/// Technique: partition -- a frame named by the function, and by a
/// coverage build's record. Oracle: memcheck's frames as it said them.
/// Escape: ESC-115.
#[test]
fn the_worker_s_frames_are_found_by_their_place_whatever_names_them() {
    // The frames of a kept line's text, as memcheck said them of a coverage
    // build (the driver's coverage on 878c9bf1473) and of a plain one: the
    // worker's by its place, under either name; not the allocator's, a line
    // of this file past the worker's, another file's line of the same
    // number, nor a frame unclosed.
    let worker = WORKER_BEGINS + 30;
    let past = WORKER_ENDS + 1;
    for name in [
        "__covrec_C31B685833B48FFE",
        "retained::the_worker_keeps_for_each_line_what_its_variable_says_when_it_is_one",
    ] {
        assert!(the_worker_s(&[
            "realloc (vg_replace_malloc.c:1801)".to_owned(),
            format!("{name} (retained.rs:{worker})"),
        ]));
        assert!(!the_worker_s(&[
            "realloc (vg_replace_malloc.c:1801)".to_owned(),
            format!("{name} (retained.rs:{past})"),
            format!("{name} (mod.rs:{worker})"),
            format!("{name} (retained.rs:{worker}"),
        ]));
    }
}

#[test]
fn a_descriptor_and_a_thread_kept_for_each_line_are_counted_dumpable_or_not() {
    for undumpable in ["", UNDUMPABLE] {
        let (descriptors, log) = retained(&format!("{undumpable}descriptor"), LEAST_WARM_UP);
        // Named by the stack that opened them: one more each line, from
        // the warm-up's list on.
        assert!(
            descriptors.kept.iter().any(|kept| matches!(
                kept,
                Kept::Descriptors(opening)
                    if the_worker_s(&opening.frames)
                        && opening.kind == "file descriptor"
                        && opening.on == "/dev/null"
                        && opening.counts == after_each_round(|done| usize::try_from(done).expect("a count"))
            )),
            "{undumpable}{descriptors}{log}"
        );
        let (threads, log) = retained(&format!("{undumpable}thread"), LEAST_WARM_UP);
        assert!(
            threads
                .kept
                .iter()
                .any(|kept| matches!(kept, Kept::Threads(_))),
            "{undumpable}{threads}{log}"
        );
    }
}

#[test]
fn a_descriptor_kept_in_the_first_and_the_last_round_alone_is_counted() {
    // A breaker of the later lists held to the first: a leak in some rounds
    // only, as on an error or a race. After the warm-up's 8 lines, a
    // descriptor is kept for the first line of the first round and of the
    // last: one more after the first round, none until the last, one after
    // it -- grown in two rounds alone.
    let last = LEAST_WARM_UP + (ROUNDS - 1) * ROUND + 1;
    let (retention, log) = retained(
        &format!("{DESCRIPTOR_AT}{} {last}", LEAST_WARM_UP + 1),
        LEAST_WARM_UP,
    );
    let counts: Vec<usize> = after_each_round(|done| match done {
        done if done == LEAST_WARM_UP => 0,
        done if done < last => 1,
        _ => 2,
    });
    assert!(
        retention.kept.iter().any(|kept| matches!(
            kept,
            Kept::Descriptors(opening)
                if the_worker_s(&opening.frames) && opening.counts == counts
        )),
        "{retention}{log}"
    );
}

#[test]
fn descriptors_a_worker_keeps_for_lives_of_its_warm_up_alone_are_said_and_not_kept() {
    // A breaker of the warm-up's list as the measure: a cache bounded at
    // three, filled by the warm-up's second to fourth lines. The later
    // lists hold no more than the warm-up's, so nothing is kept; the list
    // after one life holds none of them, so the three are said, with the
    // stack that opened them.
    let (retention, log) = retained(&format!("{DESCRIPTOR_AT}2 3 4"), LEAST_WARM_UP);
    assert_eq!(retention.kept, [], "{retention}{log}");
    assert!(
        retention
            .filled
            .iter()
            .any(|opening| the_worker_s(&opening.frames)
                && opening.on == "/dev/null"
                && opening.counts == [0, 3]),
        "{retention}{log}"
    );
}

#[test]
fn a_worker_that_keeps_nothing_is_found_to_keep_nothing_dumpable_or_not() {
    // The passer: the same work, its text dropped at once.
    for undumpable in ["", UNDUMPABLE] {
        let (retention, log) = retained(&format!("{undumpable}nothing"), LEAST_WARM_UP);
        assert_eq!(retention.kept, [], "{undumpable}{retention}{log}");
        assert_eq!(retention.filled, [], "{undumpable}{retention}{log}");
        assert_eq!(retention.spread, [], "{undumpable}{retention}{log}");
    }
}

#[test]
fn a_collection_of_bytes_that_gains_one_for_each_line_is_said_and_not_kept() {
    // The edge of what the instrument finds (the module's words): a
    // `Vec<u8>` that gains a byte for each line is reallocated as its
    // length doubles -- at the 9th, 17th, 33rd, 65th, 129th and 257th line,
    // in rounds 1, 2, 4, 8 and 16 of sixteen lines after a warm-up of eight
    // -- so its stack grows in fewer than half of the rounds: said with its
    // count, never judged.
    let (retention, log) = retained("byte", 4);
    assert!(
        !retention.kept.iter().any(|kept| match kept {
            Kept::Memory(site) => the_worker_s(&site.frames),
            _ => false,
        }),
        "{retention}{log}"
    );
    assert!(
        retention
            .grew
            .iter()
            .any(|site| the_worker_s(&site.frames) && site.grown() == 5),
        "{retention}{log}"
    );
}
