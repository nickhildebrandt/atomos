// SPDX-License-Identifier: Apache-2.0

//! Where a system service's session lives (DQ-3): a unit with `User=` and
//! `PAMName=`, the kiosk, whose `pam_systemd` opens a logind session for it.
//! The kiosk example, with root reachable over SSH by the key its build
//! makes, booted until the compositor and Chromium run -- the compositor in
//! the session, Chromium in a unit of its own beside it; then read, as root,
//! what systemd and logind say of the session's unit and its session, which
//! cgroup holds which of its processes -- the compositor, its leader, and
//! what else runs in its scope, read rather than assumed -- and whether the
//! session's own user may make a cgroup below its scope.
//!
//! What it reads is printed, each part under a line that starts with
//! [`READ`], and logind's records and the scope's `cgroup.procs` are copied
//! into the workspace under the machine's own paths, for a matcher to judge
//! identities against.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_qemu::machine::{self, Display};
use atomos_testkit::qemu::{Machine, NETWORK_CARD, booted_from, card, described, plain};
use atomos_testkit::served::Served;
use atomos_testkit::timeout::Timeout;

use super::booted::{it_handed_over, tail};
use super::building::{Starting, around, build_for_with_its_compositor, enrolled_firmware, output};
use super::kept::with_ssh_forwarded;
use super::kiosk::{KIOSK_CONFIGURATION, KIOSK_PAGE, PAGE};
use super::login::logged_in_as;
use crate::common::fixtures::edited;

/// What starts every line that names a part of the readout.
pub(crate) const READ: &str = "READ DQ-3";

/// The kiosk's unit.
const UNIT: &str = "atomos-kiosk.service";

/// The account the kiosk's unit -- its compositor, which holds the session
/// -- runs as: the compositor's own, which the kiosk module makes; the
/// example's account runs the program beside it.
const ACCOUNT: &str = "atomos-kiosk-screen";

/// The office's range as QEMU's user network hands it out, which SSH is
/// accepted from: a network the internet is behind names the subnet an
/// inward service is accepted from.
pub(crate) const OFFICE_RANGE: &str = "10.0.2.0/24";

/// The kiosk example booted, root logged in over SSH by the key its build
/// made: what root runs there.
pub(crate) struct Kiosk {
    /// The machine, kept running while the value lives.
    machine: Machine,
    /// The page it shows, served while the value lives.
    _served: Served,
    /// The port its SSH is reached at.
    port: u16,
    /// root's key.
    root: PathBuf,
}

impl Kiosk {
    /// What `script` says, run by root; the test fails where it fails.
    fn as_root(&self, script: &str) -> String {
        let (ran, said) = logged_in_as("root", self.port, &self.root, script);
        assert!(ran, "root: {script}:\n{said}");
        said
    }

    /// The one line `script` prints, trimmed.
    fn value(&self, script: &str) -> String {
        self.as_root(script).trim().to_owned()
    }
}

/// The kiosk example in `at`, showing a page served from there, its project's
/// office given its range and root reachable over SSH by a key its build
/// makes; built, booted with a screen, and once root logs in, waited for
/// until its unit is active, its account has a session and Chromium runs.
pub(crate) fn a_kiosk_to_log_in_to(at: &Path) -> Kiosk {
    let served_from = at.join("served");
    std::fs::create_dir_all(&served_from).expect("a directory to serve");
    std::fs::write(served_from.join("kiosk.html"), PAGE).expect("the page");
    let served = Served::start(&served_from);

    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join(KIOSK_CONFIGURATION);
    let project = example.with_file_name(atomos_config::project::FILE);
    std::fs::write(
        at.join(atomos_config::project::FILE),
        edited(
            &std::fs::read_to_string(&project).expect("the example's project"),
            "    internet: outbound\n",
            &format!("    internet: outbound\n    range: {OFFICE_RANGE}\n"),
        ),
    )
    .expect("the project");
    let configuration = at.join("kiosk01.atomos.yaml");
    std::fs::write(
        &configuration,
        edited(
            &std::fs::read_to_string(&example).expect("the example"),
            &format!("url: {KIOSK_PAGE}\n"),
            &format!("url: {}\n", served.url("kiosk.html")),
        ) + "\nssh:\n  reachable_from: [office]\n  users:\n    - user: root\n      \
             keys: [generate]\nacknowledge:\n  - warning: root-over-ssh\n    because: \
             the test reads the kiosk's session as root, with the key its build made\n",
    )
    .expect("the configuration");

    let image = build_for_with_its_compositor(
        at,
        configuration.to_str().expect("a path that is text"),
        &format!(
            "hostname: kiosk01\nnetworks:\n  - network: office\n    socket: \
             {NETWORK_CARD}\n    tagged: false\n"
        ),
    );
    assert_eq!(&image[..2], b"MZ", "what came out is a PE image");
    let disk = at.join("kiosk.qcow2");
    around(&disk, &image, &[], Starting::Built(&output(at, "efi")));
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &machine::Machine {
                disks: vec![booted_from(&disk)],
                cards: vec![card(NETWORK_CARD, None, network)],
                display: Display::for_screen(true),
                ..described(at)
            },
        )
    });
    let said = plain(&machine.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration(),
    ));
    it_handed_over(&said);

    let kiosk = Kiosk {
        machine,
        _served: served,
        port,
        root: at.join("keys/ssh-root"),
    };
    let until = std::time::Instant::now() + Timeout::Boot.duration();
    while !logged_in_as("root", kiosk.port, &kiosk.root, "true").0 {
        assert!(
            std::time::Instant::now() < until,
            "root could not log in:\n{}",
            tail(&plain(&kiosk.machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): root's login over ssh after the boot, asked again every three seconds; the event it should wait on instead: sshd's readiness as the guest says it -- `Started ssh.service`, its unit's READY=1, on the serial console (the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once) -- after which the login is asked once"
        )]
        std::thread::sleep(Duration::from_secs(3));
    }
    let until = std::time::Instant::now() + Timeout::Boot.duration();
    loop {
        let state = kiosk.as_root(&format!(
            "echo \"$(systemctl is-active {UNIT})\" \
             \"$(loginctl show-user {ACCOUNT} -p Sessions --value 2>/dev/null | wc -w)\" \
             \"$(cat /proc/[0-9]*/comm 2>/dev/null | grep -c '^chromium$')\""
        ));
        let words: Vec<&str> = state.split_whitespace().collect();
        if let ["active", sessions, browsers] = words[..]
            && sessions != "0"
            && browsers != "0"
        {
            break;
        }
        assert!(
            std::time::Instant::now() < until,
            "the kiosk is not running (unit, sessions, chromium processes): {state}\n{}",
            tail(&plain(&kiosk.machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the kiosk running -- its unit active, the account's session, a chromium process -- asked again over ssh every two seconds; the event it should wait on instead: the unit's start and logind's SessionNew for the account on the system bus, watched by one `busctl monitor` over a single ssh session"
        )]
        std::thread::sleep(Duration::from_secs(2));
    }
    kiosk
}

/// What root runs to read the unit, its session and its scope, every part
/// under a line of its own: the names it reads them by, first.
const READOUT: &str = include_str!("../../../../ci/session-scope-readout.sh");

/// The part of the readout `said` titled `title`: what its commands printed
/// and their exit status, to the next part.
fn part<'said>(said: &'said str, title: &str) -> &'said str {
    let heading = format!("{READ} {title}\n");
    let start = said
        .find(&heading)
        .unwrap_or_else(|| panic!("the readout has no part {title:?}:\n{said}"))
        + heading.len();
    let rest = &said[start..];
    rest.find(&format!("\n{READ} "))
        .map_or(rest, |end| &rest[..end])
}

/// Reads the kiosk's session, prints it, and copies logind's records of it
/// and its scope's `cgroup.procs` into `at`'s `readout` directory under the
/// machine's paths, with the unit's main process in `main-pid`, the
/// account's user in `uid`, and one process of the scope that is not its
/// leader in `other-pid`, where it holds one. Answers the readout
/// directory.
pub(crate) fn read_out(at: &Path) -> PathBuf {
    let kiosk = a_kiosk_to_log_in_to(at);
    let main = kiosk.value(&format!("systemctl show -p MainPID --value {UNIT}"));
    let unit_cgroup = kiosk.value(&format!("systemctl show -p ControlGroup --value {UNIT}"));
    let uid = kiosk.value(&format!("id -u {ACCOUNT}"));
    let gid = kiosk.value(&format!("id -g {ACCOUNT}"));
    // Every session of the account: the kiosk's own, which has a scope, and
    // the one logind opens for the account's service manager, which has none.
    let sessions = kiosk.value(&format!("loginctl show-user {ACCOUNT} -p Sessions --value"));
    let recorded: Vec<(String, String)> = sessions
        .split_whitespace()
        .map(|id| {
            (
                id.to_owned(),
                kiosk.as_root(&format!("cat /run/systemd/sessions/{id}")),
            )
        })
        .collect();
    let (session, record) = recorded
        .iter()
        .find(|(_, record)| record.lines().any(|line| line.starts_with("SCOPE=")))
        .unwrap_or_else(|| panic!("no session of {ACCOUNT} has a scope: {recorded:?}"));
    let session_path = format!("/run/systemd/sessions/{session}");
    let field = |name: &str| {
        record
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("{session_path} holds no {name}:\n{record}"))
            .to_owned()
    };
    let scope = field("SCOPE");
    let leader = field("LEADER");
    let scope_cgroup = kiosk.value(&format!("systemctl show -p ControlGroup --value {scope}"));

    println!(
        "{READ} names: unit {UNIT}, MainPID {main}, unit cgroup {unit_cgroup}, account \
         {ACCOUNT} uid {uid} gid {gid}, its sessions {sessions}, the kiosk's session \
         {session}, scope {scope}, scope cgroup \
         {scope_cgroup}, LEADER {leader}, LEADER == MainPID: {}",
        leader == main
    );
    let said = kiosk.as_root(&format!(
        "READ='{READ}' UNIT={UNIT} MAIN={main} UNIT_CG='{unit_cgroup}' SESSION={session} \
         SESSIONS='{sessions}' ACCOUNT_UID={uid} ACCOUNT_GID={gid} SCOPE={scope} SCOPE_CG='{scope_cgroup}'; \
         export READ UNIT MAIN UNIT_CG SESSION SESSIONS ACCOUNT_UID ACCOUNT_GID SCOPE SCOPE_CG; {READOUT}"
    ));
    println!("{said}");

    // The records, copied as the machine holds them.
    let readout = at.join("readout");
    let procs_path = format!("/sys/fs/cgroup{scope_cgroup}/cgroup.procs");
    let mut procs = String::new();
    let paths = recorded
        .iter()
        .map(|(id, _)| format!("/run/systemd/sessions/{id}"))
        .chain([format!("/run/systemd/users/{uid}"), procs_path.clone()]);
    for path in paths {
        let held = kiosk.as_root(&format!("cat {path}"));
        let copy = readout.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(copy.parent().expect("a file's directory"))
            .expect("a directory for the copy");
        std::fs::write(&copy, &held).expect("the copy");
        println!("{READ} copied: {path} -> {}\n{held}", copy.display());
        if path == procs_path {
            procs = held;
        }
    }
    std::fs::write(readout.join("main-pid"), format!("{main}\n")).expect("the main pid");
    // Whether the session's own user may make a group below its scope: as
    // root's namespace shows the hierarchy, and as the unit's own does.
    let made = [
        (
            "mkdir-root-namespace",
            format!("mkdir as uid {uid}, in root's namespace"),
        ),
        (
            "mkdir-unit-namespace",
            format!("mkdir as uid {uid}, in the unit's mount namespace"),
        ),
    ];
    for (name, title) in made {
        std::fs::write(readout.join(name), part(&said, &title)).expect("a part");
    }
    std::fs::write(
        readout.join("delegate"),
        kiosk.value(&format!("systemctl show -p Delegate --value {scope}")),
    )
    .expect("the scope's delegation");
    std::fs::write(readout.join("uid"), format!("{uid}\n")).expect("the account's user");
    let other = procs
        .split_whitespace()
        .find(|&pid| pid != leader && pid != main);
    if let Some(other) = other {
        std::fs::write(readout.join("other-pid"), format!("{other}\n")).expect("another pid");
    }
    println!(
        "{READ} recorded: main-pid {main}, other-pid {}, in {}",
        other.unwrap_or("(none: the scope holds only its leader)"),
        readout.display()
    );
    readout
}
