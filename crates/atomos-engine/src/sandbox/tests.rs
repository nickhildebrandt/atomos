// SPDX-License-Identifier: Apache-2.0

//! The tests of the sandbox's own parts: what the inside takes on its
//! command line, and the rest it reads and decides without a namespace.
//! Apart from the sandbox so that each file stays within CONTRIBUTING.md
//! 5d rule 10's 3,000 lines.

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
    assert!(matches!(
        ended(""),
        super::Error::Unavailable { why } if why.contains("stopped before it ran dpkg")
    ));
    assert!(matches!(
        ended("ran"),
        super::Error::Unavailable { why } if why.contains("failed afterwards")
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
fn the_kernel_lets_a_sandbox_be_made_unless_a_switch_or_apparmor_says_no() {
    // A build machine whose kernel would refuse the sandbox
    // is said to be one before anything starts, naming the setting.
    // Technique: state partition over what the kernel's files say --
    // nothing said, each switch at 0, Ubuntu's switch with an unconfined
    // process read from either label file. Oracle: user_namespaces(7)
    // and the kernel's sysctl documentation of the two switches, and
    // `restricted_by_apparmor`'s rule.
    let machine = |files: &'static [(&'static str, &'static str)]| {
        move |path: &str| {
            files
                .iter()
                .find(|(name, _)| *name == path)
                .map(|(_, value)| (*value).to_owned())
        }
    };
    assert!(super::the_kernel_lets_one(&machine(&[])).is_ok());
    assert!(
        super::the_kernel_lets_one(&machine(&[(
            "/proc/sys/user/max_user_namespaces",
            "63432\n"
        )]))
        .is_ok()
    );
    for (switch, means) in [
        (
            "/proc/sys/kernel/unprivileged_userns_clone",
            "unprivileged user namespaces are turned off",
        ),
        (
            "/proc/sys/user/max_user_namespaces",
            "no user namespaces may be made",
        ),
    ] {
        let files: &'static [(&'static str, &'static str)] = if switch.ends_with("clone") {
            &[("/proc/sys/kernel/unprivileged_userns_clone", "0\n")]
        } else {
            &[("/proc/sys/user/max_user_namespaces", "0\n")]
        };
        let Err(super::Error::Unavailable { why }) = super::the_kernel_lets_one(&machine(files))
        else {
            panic!("{switch} at 0 let a sandbox be made");
        };
        assert!(why.starts_with(&format!("{switch} is 0: {means}")), "{why}");
    }
    // AppArmor's own file, or on a kernel without it the one every
    // security module shares: unconfined either way.
    for label in [
        "/proc/self/attr/apparmor/current",
        "/proc/self/attr/current",
    ] {
        let files: &'static [(&'static str, &'static str)] = if label.contains("apparmor/") {
            &[
                (super::APPARMOR_RESTRICTS, "1\n"),
                ("/proc/self/attr/apparmor/current", "unconfined\n"),
            ]
        } else {
            &[
                (super::APPARMOR_RESTRICTS, "1\n"),
                ("/proc/self/attr/current", "unconfined\n"),
            ]
        };
        let Err(super::Error::Unavailable { why }) = super::the_kernel_lets_one(&machine(files))
        else {
            panic!("{label}: an unconfined process under Ubuntu's switch was let through");
        };
        assert!(why.contains("runs as \"unconfined\""), "{label}: {why}");
    }
    // And as a module's step hears it.
    let Err(atomos_modulekit::sandbox::Refusal(said)) = super::the_kernel_lets_one(&machine(&[(
        "/proc/sys/kernel/unprivileged_userns_clone",
        "0\n",
    )]))
    .map_err(atomos_modulekit::sandbox::Refusal::from) else {
        panic!("refused above");
    };
    assert!(
        said.starts_with("the sandbox could not be set up: /proc/sys/kernel/"),
        "{said}"
    );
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
        Err(super::Error::Unavailable { why }) => why,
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
