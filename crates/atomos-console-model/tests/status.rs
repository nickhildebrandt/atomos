// SPDX-License-Identifier: GPL-3.0-or-later

//! What runs in a terminal: another user's rights, another machine, a
//! container -- decided from the processes of its session as the kernel
//! describes them.

use atomos_console_model::status::{
    Indicator, MAX_ARGUMENTS, MAX_CMDLINE, MAX_STATUS, MAX_TITLE, Process, Status, Unreadable,
};
use proptest::prelude::*;

const STATUS: &[u8] = include_bytes!("fixtures/status/bash");

fn process(user: u32, arguments: &[&str]) -> Process {
    Process {
        effective_user: user,
        arguments: arguments
            .iter()
            .map(|argument| (*argument).to_owned())
            .collect(),
    }
}

#[test]
fn a_process_is_read_from_what_the_kernel_says() {
    let read = Process::read(STATUS, b"/bin/bash\0--login\0").expect("read");
    assert_eq!(read, process(1000, &["/bin/bash", "--login"]));
    assert_eq!(read.program(), Some("bash"));
    // The effective user is the second of four.
    let sudo = b"Name:\tsudo\nUid:\t1000\t0\t0\t0\n";
    assert_eq!(
        Process::read(sudo, b"sudo\0-i\0")
            .expect("read")
            .effective_user,
        0
    );
    // A kernel thread, or a process ending, has no arguments.
    let empty = Process::read(STATUS, b"").expect("read");
    assert_eq!(empty.arguments, Vec::<String>::new());
    assert_eq!(empty.program(), None);
    // Arguments without the last NUL, and bytes that are no UTF-8.
    assert_eq!(
        Process::read(STATUS, b"ssh\0h\xff")
            .expect("read")
            .arguments,
        ["ssh", "h\u{fffd}"]
    );
}

/// Technique: partition -- no `Uid:` line, one of too few IDs, one of
/// IDs that are no numbers, a status too long. Oracle: `proc_pid_status(5)`:
/// `Uid:` and four decimal user IDs, each after a tab; each refusal keeps
/// the one reader's own cause (`atomos_peer::status::Error`).
#[test]
fn a_status_that_names_no_user_is_unreadable() {
    use atomos_peer::status::{Error, Line};
    assert_eq!(
        Process::read(b"Name:\tbash\n", b"bash\0"),
        Err(Unreadable::NoUser(Error::Missing(Line::Uid)))
    );
    assert_eq!(
        Process::read(b"Uid:\t1000\t1000\n", b"bash\0"),
        Err(Unreadable::NoUser(Error::Malformed(Line::Uid)))
    );
    assert_eq!(
        Process::read(b"Uid:\ta\tb\tc\td\n", b"bash\0"),
        Err(Unreadable::NoUser(Error::Malformed(Line::Uid)))
    );
    assert_eq!(
        Process::read(&vec![b' '; MAX_STATUS + 1], b""),
        Err(Unreadable::TooLong)
    );
    let missing = Unreadable::NoUser(Error::Missing(Line::Uid));
    assert_eq!(missing.to_string(), "the process's status names no user");
    assert_eq!(
        std::error::Error::source(&missing).map(ToString::to_string),
        Some("the process's status has no Uid line".to_owned())
    );
}

#[test]
fn only_the_start_of_long_arguments_is_read() {
    let mut cmdline = b"ssh\0".to_vec();
    cmdline.extend(std::iter::repeat_n(b'a', MAX_ARGUMENTS));
    let read = Process::read(STATUS, &cmdline).expect("read");
    assert_eq!(read.arguments.len(), 2);
    assert_eq!(read.arguments[1].len(), MAX_ARGUMENTS - 4);
    assert!(read.is_remote());
}

/// What a person's arguments, the bound and the reader make of each other.
fn read(cmdline: &[u8]) -> Vec<usize> {
    let read = Process::read(STATUS, cmdline).expect("read");
    assert!(read.arguments.iter().map(String::len).sum::<usize>() <= MAX_ARGUMENTS);
    read.arguments.iter().map(String::len).collect()
}

/// Technique: boundary value analysis -- the arguments at the bound, a
/// byte over it, a character the bound splits, an argument just past it.
/// Oracle: specification -- every argument kept whole within
/// [`MAX_ARGUMENTS`] bytes; the one that does not fit cut short on a
/// character, or none of it kept.
#[test]
fn arguments_are_kept_to_their_bound_and_cut_short_on_a_character() {
    let at = |length: usize, after: &[u8]| {
        let mut cmdline = vec![b'a'; length];
        cmdline.extend_from_slice(after);
        cmdline
    };
    assert_eq!(read(&at(MAX_ARGUMENTS, b"\0")), vec![MAX_ARGUMENTS]);
    assert_eq!(read(&at(MAX_ARGUMENTS, b"")), vec![MAX_ARGUMENTS]);
    assert_eq!(read(&at(MAX_ARGUMENTS + 1, b"\0")), vec![MAX_ARGUMENTS]);
    // A two-byte character the bound splits is left out, not read as
    // U+FFFD.
    let split = Process::read(STATUS, &at(MAX_ARGUMENTS - 1, "\u{e9}\0".as_bytes())).expect("read");
    assert_eq!(split.arguments, ["a".repeat(MAX_ARGUMENTS - 1)]);
    // A character the bound splits that begins an argument: neither it
    // nor an empty argument kept.
    let split =
        Process::read(STATUS, &at(MAX_ARGUMENTS - 2, "\0\u{e9}\0".as_bytes())).expect("read");
    assert_eq!(split.arguments, ["a".repeat(MAX_ARGUMENTS - 2)]);
    // Bytes that are no UTF-8 before the bound, and a zero after them:
    // read as U+FFFD, as anywhere, not as a character the bound split.
    let mut cmdline = b"a\0".to_vec();
    cmdline.extend(std::iter::repeat_n(b'a', MAX_ARGUMENTS - 4));
    cmdline.extend_from_slice(b"\xc3\0b");
    let invalid = Process::read(STATUS, &cmdline).expect("read");
    assert_eq!(
        invalid.arguments,
        [
            "a".to_owned(),
            format!("{}\u{fffd}", "a".repeat(MAX_ARGUMENTS - 4))
        ]
    );
    // An argument the bound ends at or right before: none of it kept.
    assert_eq!(read(&at(MAX_ARGUMENTS, b"\0b\0")), vec![MAX_ARGUMENTS]);
    assert_eq!(
        read(&at(MAX_ARGUMENTS - 1, b"\0b\0")),
        vec![MAX_ARGUMENTS - 1]
    );
    // The host reads the bound, the last argument's zero and a byte more.
    assert_eq!(MAX_CMDLINE, MAX_ARGUMENTS + 2);
}

/// Technique: error guessing -- the crashes of the continuous fuzzing
/// (`read_console_process`, 2026-12-28): bytes that are no UTF-8, each
/// kept as U+FFFD, three bytes. Oracle: specification -- the bound counts
/// what is kept, not what is given.
#[test]
fn bytes_that_are_no_utf_8_count_as_kept_toward_the_bound() {
    let mut cmdline = b"ssh\0".to_vec();
    cmdline.extend(std::iter::repeat_n(0xff, MAX_ARGUMENTS - 4));
    let kept = Process::read(STATUS, &cmdline).expect("read");
    assert_eq!(kept.arguments[0], "ssh");
    assert_eq!(
        kept.arguments[1],
        "\u{fffd}".repeat((MAX_ARGUMENTS - 3) / 3),
        "cut on a character"
    );
    // The bound met exactly, and an argument after it: none of it kept.
    let mut cmdline = vec![b'a'; MAX_ARGUMENTS - 6];
    cmdline.extend_from_slice(b"\0\xff\xff\0b\0");
    assert_eq!(read(&cmdline), vec![MAX_ARGUMENTS - 6, 6]);
}

#[test]
fn remote_programs_are_upstream_s() {
    for program in ["ssh", "/usr/bin/telnet", "mosh-client", "mosh", "et"] {
        assert!(process(1000, &[program, "host"]).is_remote(), "{program}");
    }
    assert!(process(1000, &["waypipe", "-c", "lz4", "ssh", "host"]).is_remote());
    assert!(process(1000, &["waypipe", "telnet"]).is_remote());
    assert!(!process(1000, &["waypipe", "server"]).is_remote());
    assert!(!process(1000, &["sshd"]).is_remote());
    assert!(
        !process(1000, &["bash", "ssh"]).is_remote(),
        "an argument is no program"
    );
    assert!(!process(1000, &[]).is_remote());
}

#[test]
fn containers_are_toolbox_and_distrobox_entered() {
    assert!(process(1000, &["/usr/bin/toolbox", "enter"]).is_container());
    assert!(!process(1000, &["toolbox", "list"]).is_container());
    assert!(!process(1000, &["toolbox"]).is_container());
    assert!(process(1000, &["/bin/sh", "/usr/bin/distrobox", "enter", "box"]).is_container());
    assert!(!process(1000, &["/bin/sh", "/usr/bin/distrobox", "list"]).is_container());
    assert!(!process(1000, &["/bin/sh", "/usr/bin/distrobox"]).is_container());
}

#[test]
fn a_session_s_status_is_what_any_of_its_processes_gives() {
    let shell = process(1000, &["bash"]);
    assert_eq!(Status::of([&shell]), Status::default());
    assert_eq!(Status::of([&shell]).indicator(), None);
    let root = process(0, &["bash"]);
    let ssh = process(1000, &["ssh", "server"]);
    let toolbox = process(1000, &["toolbox", "enter"]);
    let privileged = Status::of([&shell, &root]);
    assert!(privileged.privileged && !privileged.remote && !privileged.container);
    assert_eq!(privileged.indicator(), Some(Indicator::Privileged));
    assert_eq!(
        Status::of([&root, &toolbox]).indicator(),
        Some(Indicator::Container)
    );
    let all = Status::of([&root, &toolbox, &ssh]);
    assert_eq!(
        all.indicator(),
        Some(Indicator::Remote),
        "remote comes first, as upstream's icon"
    );
    assert_eq!(
        all.bits(),
        Status::REMOTE | Status::PRIVILEGED | Status::CONTAINER
    );
}

#[test]
fn a_status_is_sent_as_upstream_s_bits() {
    assert_eq!(
        (Status::REMOTE, Status::PRIVILEGED, Status::CONTAINER),
        (1, 2, 4)
    );
    assert_eq!(Status::default().bits(), 0);
    let remote = Status::from_bits(Status::REMOTE | 1 << 7);
    assert!(
        remote.remote && !remote.privileged && !remote.container,
        "an unknown bit is passed over"
    );
    for bits in 0..8 {
        assert_eq!(Status::from_bits(bits).bits(), bits);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever the files hold, reading them ends, and arguments read are
    /// never longer than what was given.
    #[test]
    fn any_files_are_read_or_refused(status in proptest::collection::vec(any::<u8>(), 0..256), cmdline in proptest::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(read) = Process::read(&status, &cmdline) {
            let kept: usize = read.arguments.iter().map(|argument| argument.split('\u{fffd}').map(str::len).sum::<usize>()).sum();
            prop_assert!(kept <= cmdline.len());
        }
    }
}

#[test]
fn a_title_is_the_words_cut_at_the_longest_on_a_character() {
    assert_eq!(process(1000, &[]).title(), None);
    assert_eq!(
        process(1000, &["vim", "notes.txt"]).title().as_deref(),
        Some("vim notes.txt")
    );
    let exact = "a".repeat(MAX_TITLE);
    assert_eq!(process(1000, &[&exact]).title(), Some(exact.clone()));
    // A long word of two-byte characters is cut on a character's start.
    let long = "\u{e4}".repeat(MAX_TITLE);
    let title = process(1000, &["cat", &long]).title().expect("a title");
    let (cut, ellipsis) = title.split_at(title.len() - '\u{2026}'.len_utf8());
    assert_eq!(ellipsis, "\u{2026}");
    assert!(
        cut.len() <= MAX_TITLE && cut.len() >= MAX_TITLE - 1,
        "{}",
        cut.len()
    );
    assert!(cut.starts_with("cat \u{e4}"));
}

#[test]
fn a_program_is_its_first_argument_s_last_part_as_glib_reads_it() {
    assert_eq!(process(1000, &["/usr/bin/ssh"]).program(), Some("ssh"));
    assert_eq!(process(1000, &["ssh/"]).program(), Some("ssh"));
    assert_eq!(process(1000, &["/"]).program(), Some("/"));
    assert_eq!(process(1000, &["//"]).program(), Some("/"));
    assert_eq!(process(1000, &[""]).program(), Some(""));
}
