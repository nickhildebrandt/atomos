// SPDX-License-Identifier: Apache-2.0

//! The tests of the sandbox's own parts: what the inside takes on its
//! command line, how a run ended, what it notices and says, and what the
//! log says of a recipe it built, without a namespace -- beside the real
//! sandbox's tests in `tests/sandbox.rs`. Apart from the sandbox so that
//! each file stays within CONTRIBUTING.md 5d rule 10's 3,000 lines.

#![cfg(test)]

#[test]
fn the_inside_takes_nothing_but_its_marks_on_its_command_line() {
    let work = std::path::Path::new("/nonexistent/atomos-sandbox");
    for arguments in [
        vec!["echo".to_owned()],
        vec![super::MARK.to_owned(), "echo".to_owned()],
        vec![super::MARK.to_owned(); 4],
    ] {
        let Err(refused) = super::inside(work, &arguments) else {
            panic!("{arguments:?} was taken");
        };
        assert!(
            atomos_error::said(&refused).contains("takes its commands on its standard input"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}

/// How many of this process's descriptors are of the socket `inode`, as
/// proc(5) links them: `socket:[<inode>]`.
fn held(inode: u64) -> usize {
    let name = format!("socket:[{inode}]");
    std::fs::read_dir("/proc/self/fd")
        .expect("this process's descriptors")
        .flatten()
        .filter(|entry| {
            std::fs::read_link(entry.path()).is_ok_and(|link| link.as_os_str() == name.as_str())
        })
        .count()
}

/// Verifies: REQ-SEC-11 (docs/build/sandbox-security.md, R5). Technique:
/// scenario (the handover as the part that makes the namespaces does it,
/// with the network this test runs in, whose loopback is up). Oracle:
/// proc(5) -- the descriptors of the handed socket this process holds,
/// counted before and after.
#[test]
fn the_build_lets_the_programs_network_go_as_soon_as_their_loopback_is_up() {
    use atomos_syscall::net::{AddressFamily, SocketType};
    let (build, sandbox) =
        atomos_syscall::net::socketpair(AddressFamily::UNIX, SocketType::STREAM, None)
            .expect("a pair");
    let network = atomos_syscall::net::socket(AddressFamily::INET, SocketType::DGRAM, None)
        .expect("a socket of this test's network");
    let inode = atomos_syscall::fs::fstat(&network)
        .expect("its status")
        .st_ino;
    super::action::hand_the_network_out(&sandbox).expect("handed out");
    // The sender's own; the one in flight the kernel holds.
    assert_eq!(held(inode), 1);
    super::action::loopback_raised(&build).expect("raised");
    assert_eq!(held(inode), 1, "the build kept the programs' network");
    drop(network);
    assert_eq!(held(inode), 0);
}

/// Verifies: REQ-SEC-11. Technique: equivalence partitioning (the
/// loopback's flags with `IFF_UP`, without it). Oracle: netdevice(7) --
/// `IFF_UP` says the card is up; the runner goes no further without it.
#[test]
fn the_runner_goes_on_only_over_a_loopback_that_is_up() {
    use atomos_syscall_process::netdevice::InterfaceFlags;
    super::action::up_or_refused(InterfaceFlags::LOOPBACK | InterfaceFlags::UP).expect("up");
    let Err(refused) = super::action::up_or_refused(InterfaceFlags::LOOPBACK) else {
        panic!("a loopback that is down was taken");
    };
    assert!(
        atomos_error::said(&refused).contains(
            "the programs' loopback is down: the build raises it before the sandbox goes on"
        ),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Verifies: SC-7. Technique: equivalence partitioning (flags read
/// before the set, with `IFF_LOOPBACK` and without; read back after it,
/// with `IFF_UP` and without; the network this test runs in, whose
/// loopback is up, so that nothing is set). Oracle: netdevice(7) --
/// `IFF_LOOPBACK` says the card is a loopback, and what the kernel took is
/// what it reads back.
#[test]
fn only_a_loopback_is_raised_and_only_a_flag_read_back_is_raised() {
    use atomos_syscall::net::{AddressFamily, SocketType};
    use atomos_syscall_process::netdevice::InterfaceFlags;

    use super::action::{NotRaised, a_loopback, raise, raised};
    let up = InterfaceFlags::LOOPBACK | InterfaceFlags::UP;
    assert_eq!(a_loopback(up), Ok(up));
    assert_eq!(a_loopback(InterfaceFlags::UP), Err(NotRaised::NoLoopback));
    assert_eq!(raised(up), Ok(up));
    assert_eq!(raised(InterfaceFlags::LOOPBACK), Err(NotRaised::StillDown));
    // The machine's loopback, or the gate's: up, so nothing is set, which
    // a test without the right to would be refused.
    let socket = atomos_syscall::net::socket(AddressFamily::INET, SocketType::DGRAM, None)
        .expect("a socket of this test's network");
    let flags =
        atomos_syscall_process::netdevice::interface_flags(&socket, "lo").expect("its flags");
    assert!(flags.contains(up), "{flags:?}");
    assert_eq!(raise(&socket), Ok(flags));
}

/// Verifies: REQ-SEC-11. Technique: error guessing (a handover without a
/// socket; the set refused). Oracle: the sentence the build says, naming
/// the step and the kernel's refusal.
#[test]
fn a_loopback_not_raised_is_said_with_its_step() {
    use atomos_syscall::net::{AddressFamily, SendFlags, SocketType};
    let (build, sandbox) =
        atomos_syscall::net::socketpair(AddressFamily::UNIX, SocketType::STREAM, None)
            .expect("a pair");
    atomos_syscall::net::sendmsg(&sandbox, b"n", &[], SendFlags::NOSIGNAL).expect("sent");
    let Err(refused) = super::action::loopback_raised(&build) else {
        panic!("raised with no socket");
    };
    assert!(
        atomos_error::said(&refused).contains("handed the build no socket"),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = super::unavailable(
        "the build could not bring the programs' loopback up",
        &super::action::NotRaised::Setting(atomos_syscall_process::Errno::PERM),
    );
    assert!(
        atomos_error::said(&refused).contains(
            "the build could not bring the programs' loopback up: the loopback's flags could \
             not be set (SIOCSIFFLAGS): Operation not permitted (os error 1)"
        ),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_failure_on_the_way_in_is_said_with_what_the_system_said() {
    // A full disk under the tree (2026-12-14): the error's own message is
    // the place, and the cause is its source, said once, by `said`.
    let full = super::Error::Io {
        path: "/var/tmp/atomos-sandbox/2330087-0".to_owned(),
        source: std::io::Error::from_raw_os_error(28),
    };
    assert_eq!(
        full.to_string(),
        "the sandbox at /var/tmp/atomos-sandbox/2330087-0"
    );
    assert_eq!(
        atomos_error::said(&full),
        "the sandbox at /var/tmp/atomos-sandbox/2330087-0: No space left on device (os error \
         28)"
    );
}

/// Verifies: Q-308. Technique: scenario (a failure with a cause, wrapped by what the programs held). Oracle: specification (§5d rule 39: a message says its whole chain).
/// A run that failed is said with what its programs held of their room,
/// and the failure with every cause beneath it: the system's word under
/// the place is not lost to the room's.
#[test]
fn a_failed_run_says_its_failure_s_causes_and_then_what_its_programs_held() {
    let held = super::Error::Held {
        failed: Box::new(super::Error::Io {
            path: "/var/tmp/atomos-sandbox/2330087-0".to_owned(),
            source: std::io::Error::from_raw_os_error(28),
        }),
        said: "What the programs wrote held nothing in 0 files of the 1MiB in 8 files their \
               step may write (Q-308)"
            .to_owned(),
    };
    assert_eq!(
        atomos_error::said(&held),
        "the sandbox at /var/tmp/atomos-sandbox/2330087-0: No space left on device (os error \
         28). What the programs wrote held nothing in 0 files of the 1MiB in 8 files their step \
         may write (Q-308)"
    );
}

#[test]
fn how_a_run_ended_is_read_from_what_the_inside_wrote_down() {
    use std::os::unix::process::ExitStatusExt as _;
    let status = std::process::ExitStatus::from_raw(1 << 8);
    let heard = super::Heard::default();
    let ended = |inner: &str| super::why_it_failed(inner, "dpkg".to_owned(), status, &heard);
    // The first process's own finding, over what the programs' wrote.
    assert!(matches!(
        ended("lower-layer-changed\t/usr/bin was changed\n"),
        super::Error::LowerLayerChanged { difference } if difference == "/usr/bin was changed"
    ));
    // Typed by the step, as every failure after the mapping is: a part
    // that ended without saying its step is one inside the namespaces,
    // and a failure after the programs is the tree's handing back.
    assert!(matches!(
        ended(""),
        super::Error::SetUp { step: super::Step::Inside, errno: None, why }
            if why.contains("stopped before it ran dpkg")
    ));
    assert!(matches!(
        ended("ran"),
        super::Error::SetUp { step: super::Step::HandedBack, errno: None, why }
            if why.contains("failed afterwards")
    ));
    assert!(matches!(
        ended("dpkg --configure -a exit status: 1"),
        super::Error::Refused { program, status }
            if program == "dpkg" && status == "dpkg --configure -a exit status: 1"
    ));
}

/// Verifies: REQ-OUT-2. Technique: decision-table (a notice carrying a
/// line feed, a carriage return and ESC, one carrying none, and lines
/// that are no notice). Oracle: round trip (what the build reads back
/// is what the sandbox said).
/// Requirement: the log says of a recipe built in the sandbox each
/// command under the grant's holder, by name, then its outcome -- the
/// output handed back, or the refusal with what the programs said last
/// (CONTRIBUTING §15.11; roadmap M24.6; the coordinator's 2026-12-27
/// ruling (A') on grantdoorsthree's fold). Technique: one outcome of each
/// kind, as the sandbox makes them: an output tree, and the refusal
/// `why_it_failed` makes of a program that wrote on both its streams and
/// failed. Oracle: the whole logged text.
#[test]
fn a_recipe_s_build_is_said_under_its_holder_with_how_it_ended() {
    use std::os::unix::process::ExitStatusExt as _;
    const HOLDER: &str = "the build facility's grant (CONTRIBUTING §15.11)";
    let commands = [vec![
        "env".to_owned(),
        "-C".to_owned(),
        "/build".to_owned(),
        "clang-19".to_owned(),
        "-c".to_owned(),
        "s.c".to_owned(),
        "-o".to_owned(),
        "/out/s.o".to_owned(),
    ]];
    let took = std::time::Duration::from_millis(1200);
    let mut output = super::Rootfs::new();
    output
        .write("/s.o", b"\x7fELF", 0o644)
        .expect("a tree the image can hold");
    assert_eq!(
        super::recipe_said(&HOLDER, &commands, &Ok(output), took),
        [
            "in the recipe's sandbox, under the build facility's grant (CONTRIBUTING \
             §15.11): env -C /build clang-19 -c s.c -o /out/s.o",
            "the recipe's sandbox handed back its output, 1 path, in 1.2s",
        ]
    );
    // The inside writes down the command and how it ended; the
    // programs' standard output and error both reach the sandbox's, the
    // last of their lines kept.
    let heard = super::Heard {
        programs: [
            "s.c:1: written on standard output",
            "s.c:2: error: written on standard error",
        ]
        .map(str::to_owned)
        .into(),
        own: Vec::new(),
        failed: None,
    };
    let failed = super::why_it_failed(
        "env -C /build clang-19 -c s.c -o /out/s.o exit status: 1",
        "env".to_owned(),
        std::process::ExitStatus::from_raw(1 << 8),
        &heard,
    );
    assert_eq!(
        super::recipe_said(&HOLDER, &commands, &Err(failed), took),
        [
            "in the recipe's sandbox, under the build facility's grant (CONTRIBUTING \
             §15.11): env -C /build clang-19 -c s.c -o /out/s.o",
            "the recipe's sandbox refused in 1.2s: env in the sandbox: env -C /build clang-19 \
             -c s.c -o /out/s.o exit status: 1; the last the programs said:\n    s.c:1: \
             written on standard output\n    s.c:2: error: written on standard error",
        ]
    );
}

#[test]
fn a_notice_is_one_line_whatever_it_carries_and_read_back_as_it_was() {
    // The line as `notice` writes it.
    let noticed = |text: &str| {
        format!(
            "{}{}",
            super::NOTICE,
            atomos_terminal_text::Foreign::from(text).quoted()
        )
    };
    let forged = "/tmp/a\natomos: forged\r\u{1b}[2J tab\there";
    let line = noticed(forged);
    assert_eq!(
        line,
        "atomos: \"/tmp/a\\natomos: forged\\r\\x1b[2J tab\\there\""
    );
    assert_eq!(super::notice_of(&line).as_deref(), Some(forged.as_bytes()));
    let plain = noticed("plain /path, \u{e9}");
    assert_eq!(plain, "atomos: \"plain /path, \u{e9}\"");
    assert_eq!(super::notice_of("atomos: unquoted"), None);
    assert_eq!(super::notice_of("error: \"quoted\""), None);
}

#[test]
fn a_sandbox_that_cannot_have_its_directory_says_where() {
    // A failure on the way in names the place and what the
    // system said. Technique: equivalence partition of the directory
    // asked for -- one no path names, and one the person building may
    // not write in. Oracle: path::absolute's contract (an empty path has
    // no absolute form) and mkdir(2)'s EACCES for a directory without
    // write permission.
    let Err(super::Error::Io { path, source }) =
        super::Sandbox::with_helper("", "/nonexistent/packages", "/nonexistent/helper", "unused")
    else {
        panic!("a sandbox beside no directory");
    };
    assert_eq!(path, "the sandbox's directory");
    assert_eq!(source.kind(), std::io::ErrorKind::InvalidInput);

    // Root may write anywhere, its permissions or not: what follows only
    // where this is not root.
    if atomos_syscall::process::geteuid().is_root() {
        return;
    }
    let temporary = tempfile::Builder::new()
        .prefix("atomos-shut-")
        .tempdir()
        .expect("a directory of the test's own");
    let beside = temporary.path().join("sandboxes");
    std::fs::create_dir(&beside).expect("a directory");
    // The lock the sandboxes share is there, and nothing more may be.
    std::fs::write(beside.join(super::LOCK), b"").expect("a lock");
    atomos_testkit::mode::set(&beside, 0o555).expect("shut");
    let claimed = super::Sandbox::with_helper(
        &beside,
        "/nonexistent/packages",
        "/nonexistent/helper",
        "unused",
    );
    atomos_testkit::mode::set(&beside, 0o755).expect("opened again");
    let Err(super::Error::Io { path, source }) = claimed else {
        panic!("a sandbox claimed a directory where none may be made");
    };
    assert_eq!(path, beside.display().to_string());
    assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn what_a_sandbox_says_is_kept_to_its_last_lines_and_its_notices_are_not_why() {
    // Decision 0023: the programs' last lines end an
    // error, the sandbox's own lines say why it failed, and a notice is
    // logged rather than taken for why. Technique: boundary values on
    // the bound `LAST` -- ten lines past it on each stream -- and a
    // partition of the sandbox's own lines (notice, not). Oracle: the
    // bound, counted by hand.
    let script = format!(
        "for n in $(seq 1 {total}); do echo program-$n; echo own-$n >&2; done; \
         echo '{notice}waiting' >&2",
        total = super::LAST + 10,
        notice = super::NOTICE
    );
    let mut child = atomos_testkit::run::command("sh")
        .arg("-c")
        .arg(&script)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("a shell");
    let heard = super::Said::listen(&mut child).heard();
    assert!(
        atomos_testkit::run::reaped(&mut child, atomos_testkit::timeout::Timeout::Answer)
            .expect("ended")
            .success()
    );
    let programs: Vec<String> = (11..=super::LAST + 10)
        .map(|n| format!("program-{n}"))
        .collect();
    assert_eq!(heard.programs, programs);
    let own: Vec<String> = (1..=super::LAST).map(|n| format!("own-{n}")).collect();
    assert_eq!(heard.own, own);
}

#[test]
fn a_namespace_the_kernel_refuses_is_said_with_what_may_refuse_one() {
    // A namespace the kernel will not give is said with
    // its words and what on this machine may refuse one. Technique:
    // equivalence partition of the caller -- one the kernel refuses a
    // user namespace by rule: a process of more than one thread, kept so
    // by a thread of the test's own while it asks. Oracle: unshare(2),
    // `EINVAL` for `CLONE_NEWUSER` asked by a threaded process.
    let (tell, told) = std::sync::mpsc::channel::<()>();
    let refused = std::thread::scope(|scope| {
        scope.spawn(move || told.recv());
        let refused = super::own_namespaces(atomos_syscall_process::thread::UnshareFlags::NEWUSER);
        drop(tell);
        refused
    });
    let why = match refused {
        Err(super::Error::SetUp {
            step: super::Step::Namespaces,
            errno: Some(errno),
            why,
        }) if errno == atomos_syscall_process::Errno::INVAL.raw_os_error() => why,
        other => panic!("a threaded process was given a user namespace: {other:?}"),
    };
    assert!(
        why.starts_with("this process cannot have a namespace of its own: "),
        "{why}"
    );
    assert!(
        why.contains("a kernel with unprivileged user namespaces turned off is the usual reason"),
        "{why}"
    );
}

#[test]
fn a_part_of_the_sandbox_takes_its_sentinel_and_one_started_without_it_is_refused() {
    // The sentinel a part is started again with is the first argument after
    // its program; started without one, the process is no part of the
    // sandbox, and what it was to start is said as what could not be done.
    // Technique: equivalence partition of the command line -- the program
    // alone, and the program and its sentinel. Oracle: the parts' command
    // line as the sandbox starts them ([`super::Start`]).
    let started = |arguments: &[&str]| {
        super::sentinel_of(
            arguments.iter().map(std::ffi::OsString::from),
            "the sandbox could not start its first process",
        )
    };
    assert_eq!(
        started(&["/proc/self/exe", "atomos-sandbox-sentinel", "--mark"]).ok(),
        Some("atomos-sandbox-sentinel".into())
    );
    let refused = started(&["/proc/self/exe"]).expect_err("no sentinel");
    assert_eq!(
        atomos_error::said(&refused),
        "the sandbox could not be set up: the sandbox could not start its first process: this \
         process was not started as the sandbox"
    );
}

#[test]
fn what_the_inside_takes_down_and_reads_first_is_refused_where_it_cannot_be() {
    // Each refusal of the inside's own that comes before anything is mounted:
    // an upper layer nothing mounted that cannot be taken down, a mount point
    // made that is no longer there to take away, and the room handed over
    // that does not read. Technique: error guessing, a place of the test's
    // own in which nothing is mounted. Oracle: umount2(2) and unlinkat(2),
    // which refuse what is not there, and the room's own form ([`super::room`]).
    let temporary = tempfile::Builder::new()
        .prefix("atomos-sandbox-refused-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let gone = at.join("gone");
    super::discard(&gone).expect_err("nothing there to take down");
    let refused = super::take_away_what_was_made(at, &["gone".to_owned()])
        .expect_err("nothing there to take away");
    assert!(
        atomos_error::said(&refused).contains(&gone.display().to_string()),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = super::mount_the_system(at, &gone, "no room")
        .map(drop)
        .expect_err("a room that does not read");
    assert!(
        matches!(refused, super::Error::Unavailable { .. }),
        "{refused:?}"
    );
}

/// Verifies: REQ-PERM-192. Technique: boundary value analysis (a file
/// within the bound, one that reaches it inside a line, one that reaches
/// it with no whole line; one that cannot be read). Oracle: the record's
/// own rule -- read to the bound at most, to the last whole line within
/// it, and nothing where it cannot be read.
#[test]
fn what_was_left_is_read_to_its_bound_and_no_further_than_a_whole_line() {
    /// A file whose read fails.
    struct Unreadable;
    impl std::io::Read for Unreadable {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("unreadable"))
        }
    }
    assert_eq!(super::read_to_a_bound(&b"a\nb\n"[..], 8), b"a\nb\n");
    assert_eq!(super::read_to_a_bound(&b"a\nbcdefgh\n"[..], 4), b"a\n");
    assert_eq!(super::read_to_a_bound(&b"abcdefgh\n"[..], 4), b"");
    assert_eq!(super::read_to_a_bound(Unreadable, 4), b"");
}
