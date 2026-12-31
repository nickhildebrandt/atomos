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

use atomos_qemu::machine::Display;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_machines::qemu::{ClaimsTold, Machine, Workspace, plain};
use atomos_testkit_servers::served::Served;

use super::booted::{it_handed_over, tail};
use super::building::{Starting, around, built_for, output};
use super::kept::{SSHD, with_ssh_forwarded};
use super::kiosk::{KIOSK_PAGE, PAGE};
use super::kiosk_world;
use super::login::logged_in_as;
use crate::common::fixtures::{
    KIOSK_CONFIGURATION, ROOT_OVER_SSH, edited, lobby_kiosk_reached_as_root,
    office_left_to_the_settings,
};

/// What starts every line that names a part of the readout.
pub(crate) const READ: &str = "READ DQ-3";

/// The kiosk's unit.
const UNIT: &str = "atomos-kiosk.service";

/// The account the kiosk's unit -- its compositor, which holds the session
/// -- runs as: the compositor's own, which the kiosk module makes; the
/// example's account runs the program beside it.
const ACCOUNT: &str = "atomos-kiosk-screen";

/// The kiosk example booted, root logged in over SSH by the key its build
/// made: what root runs there.
pub(crate) struct Kiosk {
    /// The machine, kept running while the value lives.
    pub(crate) machine: Machine,
    /// The world it goes out to, kept standing while the value lives.
    _world: Machine,
    /// The page it shows, served while the value lives.
    served: Served,
    /// The port its SSH is reached at.
    port: u16,
    /// root's key.
    root: PathBuf,
    /// Where its files are.
    at: PathBuf,
    /// The proof that the machine's claims were told before the value was
    /// made, as one of them restarts the session: held, never read.
    _told: ClaimsTold,
}

impl Kiosk {
    /// What `script` says, run by root; the test fails where it fails.
    pub(crate) fn as_root(&self, script: &str) -> String {
        let (ran, said) = logged_in_as("root", self.port, &self.root, script);
        assert!(ran, "root: {script}:\n{said}");
        said
    }

    /// The one line `script` prints, trimmed.
    pub(crate) fn value(&self, script: &str) -> String {
        self.as_root(script).trim().to_owned()
    }
}

/// The kiosk example in a directory of `workspace`, showing a page served
/// from there on its intranet, from where root reaches it over SSH by a key
/// its build makes ([`lobby_kiosk_reached_as_root`]), and its world in
/// another ([`kiosk_world`]); built, booted with a screen once its world
/// stands, and once root logs in, waited for until its unit is active, its
/// account has a session and Chromium runs.
pub(crate) fn a_kiosk_to_log_in_to(workspace: &Workspace) -> Kiosk {
    let (kiosk_at, world_at) = (workspace.directory("kiosk"), workspace.directory("world"));
    let at = kiosk_at.as_path();
    let served_from = at.join("served");
    std::fs::create_dir_all(&served_from).expect("a directory to serve");
    std::fs::write(served_from.join("kiosk.html"), PAGE).expect("the page");
    let served = Served::start(&served_from);

    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join(KIOSK_CONFIGURATION);
    let shown = edited(
        &office_left_to_the_settings(&std::fs::read_to_string(&example).expect("the example")),
        &format!("url: {KIOSK_PAGE}\n"),
        &format!("url: {}\n", served.url("kiosk.html")),
    );
    let configuration = lobby_kiosk_reached_as_root(at, &format!("{shown}\n{ROOT_OVER_SSH}"));

    let image = kiosk_world::built_beside_its_world(&world_at, || {
        built_for(
            at,
            configuration.to_str().expect("a path that is text"),
            &kiosk_world::settings(),
        )
    });
    assert_eq!(&image[..2], b"MZ", "what came out is a PE image");
    let disk = at.join("kiosk.qcow2");
    around(&disk, &image, &[], Starting::Built(&output(at, "efi")));
    let world = kiosk_world::the_world_standing(&world_at, &configuration);
    let (machine, port) = with_ssh_forwarded(|intranet| {
        kiosk_world::the_kiosk_started((at, &world_at), &disk, Display::OF_A_MACHINE, intranet)
    });
    let told = machine.claims_told();
    it_handed_over(&plain(told.said()));
    let kiosk = Kiosk {
        machine,
        _world: world,
        served,
        port,
        root: at.join("keys/ssh-root"),
        at: kiosk_at.clone(),
        _told: told,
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

/// Reads the kiosk's session ([`a_kiosk_to_log_in_to`]), prints it, and
/// copies logind's records of it and its scope's `cgroup.procs` into the
/// `readout` directory of `workspace` under the machine's paths, with the
/// unit's main process in `main-pid`, the account's user in `uid`, and one
/// process of the scope that is not its leader in `other-pid`, where it
/// holds one; the kiosk having sent on its intranet to the test's host
/// alone ([`kiosk_world::sent_to_the_host_alone`]). Answers the readout
/// directory.
pub(crate) fn read_out(workspace: &Workspace) -> PathBuf {
    let kiosk = a_kiosk_to_log_in_to(workspace);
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
    let readout = workspace.join("readout");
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
    kiosk_world::sent_to_the_host_alone(
        &kiosk.at,
        kiosk_world::OfTheTest {
            served: &[kiosk.served.port()],
            forwarded: &[SSHD],
        },
    );
    readout
}

/// What starts every line that names a part of logind's state read both
/// ways.
pub(crate) const BOTH: &str = "READ logind";

/// The `name=value` lines of `said`, as `loginctl show-*` prints a
/// property: `value` where `said` has the line, the empty text where the
/// property says nothing.
fn logind_property<'said>(said: &'said str, name: &str) -> &'said str {
    said.lines()
        .find_map(|line| line.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("logind said no {name}:\n{said}"))
}

/// The record of a session or a person, what `loginctl` printed of it after
/// `---`: both halves of `said`.
fn halves(said: &str) -> (&str, &str) {
    said.split_once("---\n")
        .unwrap_or_else(|| panic!("no record and answer in:\n{said}"))
}

/// The account that lingers: `nobody`, which every Debian system has, its
/// service manager kept running with no session of its own.
const LINGERING: &str = "nobody";

/// logind's state on the kiosk read both ways -- its records, read by
/// `atomos-peer` as sd-login reads them, and logind's own answers on its
/// bus (`org.freedesktop.login1`, through `loginctl`) -- for the kiosk's
/// session in front of the seat, root's session over SSH that reads them,
/// and a lingering account; every field `atomos-peer` reads held to
/// logind's answer. Answers how many sessions and persons were compared.
pub(crate) fn logind_read_both_ways(kiosk: &Kiosk) -> (usize, usize) {
    // The account made to linger, waited for by its event: `systemctl
    // start` of its service manager returns once the start job is done,
    // and logind has started the account before it answers
    // `SetUserLinger` (its `user_start`).
    let lingering = kiosk.value(&format!(
        "loginctl enable-linger {LINGERING} && \
         systemctl start \"user@$(id -u {LINGERING}).service\" && \
         loginctl show-user {LINGERING} -p State --value"
    ));
    assert_eq!(
        lingering,
        "lingering",
        "{LINGERING} does not linger: {}",
        kiosk.as_root(&format!(
            "loginctl show-user {LINGERING}; loginctl list-users"
        ))
    );
    // Each session's record and logind's answer, read in one login -- the
    // reader's own session among them, as `XDG_SESSION_ID` names it --,
    // the record read again after the answer: a session that changed or
    // closed in between is no comparison.
    let show = "-p State -p Class -p Seat -p Remote -p Service -p Leader -p Active";
    let sessions = kiosk.as_root(&format!(
        "for id in $(loginctl list-sessions --no-legend | awk '{{print $1}}'); do \
         echo \"{BOTH} session $id\"; cat /run/systemd/sessions/$id; echo ---; \
         loginctl show-session $id {show}; echo ---; cat /run/systemd/sessions/$id; done; \
         echo \"{BOTH} own $XDG_SESSION_ID\"; \
         echo \"{BOTH} seat0 $(loginctl show-seat seat0 -p ActiveSession --value)\""
    ));
    println!("{sessions}");
    let own = logind_property(&sessions.replace(&format!("{BOTH} own "), "own="), "own").to_owned();
    let front = logind_property(
        &sessions.replace(&format!("{BOTH} seat0 "), "seat0="),
        "seat0",
    )
    .to_owned();
    let mut compared = 0;
    let mut remote_seen = false;
    let mut front_seen = false;
    for part in sessions.split(&format!("{BOTH} session ")).skip(1) {
        let (id, rest) = part.split_once('\n').expect("the session's ID");
        let rest = rest.split(&format!("{BOTH} ")).next().unwrap_or_default();
        let (record, rest) = halves(rest);
        let (answer, again) = halves(rest);
        if record.is_empty() || record != again {
            println!("{BOTH} session {id} changed while it was read; not compared");
            continue;
        }
        let read = atomos_peer::session::read(record).unwrap_or_else(|error| {
            panic!("session {id}: {}:\n{record}", atomos_error::said(&error))
        });
        assert_eq!(
            logind_property(answer, "State"),
            read.state.word(),
            "session {id}"
        );
        assert_eq!(logind_property(answer, "Class"), read.class, "session {id}");
        assert_eq!(
            logind_property(answer, "Service"),
            read.service,
            "session {id}"
        );
        assert_eq!(
            logind_property(answer, "Leader"),
            read.leader.to_string(),
            "session {id}"
        );
        assert_eq!(
            logind_property(answer, "Seat"),
            read.seat.as_deref().unwrap_or_default(),
            "session {id}"
        );
        assert_eq!(
            Some(logind_property(answer, "Remote") == "yes"),
            read.remote,
            "session {id}"
        );
        // An active session is logind's active one; a seatless session is
        // active to logind in any state (`session_is_active()`).
        if read.state == atomos_peer::session::State::Active {
            assert_eq!(logind_property(answer, "Active"), "yes", "session {id}");
        }
        // The session in front of the seat is the one logind makes active
        // there, and only it, opened at the machine.
        assert_eq!(
            read.in_front(),
            *id == front,
            "session {id} (seat0's: {front})"
        );
        remote_seen |= *id == own && read.remote == Some(true) && read.seat.is_none();
        front_seen |= read.in_front();
        compared += 1;
    }
    assert!(
        remote_seen,
        "root's session over SSH was not read as remote:\n{sessions}"
    );
    assert!(front_seen, "no session was in front of seat0:\n{sessions}");
    (compared, people_read_both_ways(kiosk))
}

/// Each person's record on the kiosk read both ways, as
/// [`logind_read_both_ways`] reads the sessions: the kiosk's account, root
/// in its session over SSH, and the account that lingers. Answers how many
/// were compared.
fn people_read_both_ways(kiosk: &Kiosk) -> usize {
    let mut people = 0;
    for account in [ACCOUNT, "root", LINGERING] {
        let said = kiosk.as_root(&format!(
            "uid=$(id -u {account}); cat /run/systemd/users/$uid; echo ---; \
             loginctl show-user $uid -p State -p Display"
        ));
        println!("{BOTH} person {account}\n{said}");
        let (record, answer) = halves(&said);
        let state = atomos_peer::logind::read(record)
            .unwrap_or_else(|error| panic!("{account}: {}:\n{record}", atomos_error::said(&error)));
        // Whether the person is logged in -- all a rule asks of the record
        // -- is logind's own answer, always.
        let answered = logind_property(answer, "State");
        assert_eq!(
            state.logged_in(),
            matches!(answered, "online" | "active"),
            "{account}: {answered} answered, {} recorded",
            state.word()
        );
        // The state itself, but where logind answers `lingering`: it
        // computes that from the linger file and the manager's unit, which
        // change without its saving the record (systemd 263,
        // `user_get_state()` in src/login/logind-user.c :863-893; the
        // record is saved on a session's changes alone), so the record --
        // and sd-login's `sd_uid_get_state(3)`, which reads it -- may still
        // say the state it had before. Measured on the kiosk: `closing`
        // recorded, `lingering` answered.
        if answered == "lingering" {
            println!(
                "{BOTH} {account}: logind answers lingering, its record says {}",
                state.word()
            );
            assert!(!state.logged_in(), "{account}");
        } else {
            assert_eq!(answered, state.word(), "{account}");
        }
        assert_eq!(
            logind_property(answer, "Display"),
            atomos_peer::logind::display(record).unwrap_or_default(),
            "{account}"
        );
        people += 1;
    }
    people
}
