// SPDX-License-Identifier: Apache-2.0

//! The login wired into the desktop (roadmap M22.16, M22.17): the login
//! daemon's unit and its account, the PAM services every session on the
//! seat is opened through and the daemon judges a password through -- each
//! a row of one table, the one place a `PAMName=` is taken from -- and the
//! boot to the login screen.
//!
//! - **The login daemon**, `atomos-login.service`: the one program that
//!   sees a person's password (decision 0270), a service account of its
//!   own, its unit in `shadow`, at the unit baseline with no exception
//!   (`Type=notify`, no `PrivatePIDs=`), started at boot -- the login
//!   screen and every program that asks a password through PAM ask it --,
//!   its failed attempts kept in a place of their own beside the persons'
//!   records' (REQ-LOGIN-15: neither a restart of the daemon nor a start
//!   of the machine buys an attempt), its socket
//!   in its runtime directory, and none of its memory swapped or dumped:
//!   it holds the password it judges.
//! - **The PAM services** ([`SERVICES`]): the person's session's, the login
//!   screen's -- each opened by a unit with `PAMName=`, asking nothing --
//!   and the daemon's own, which authenticates.
//! - **The login screen's units** ([`greeter_session`], [`login_screen`]):
//!   its compositor's, a session of the greeter class -- on the second
//!   console, after the session that opens as the machine starts failed for
//!   good, or on the first, once the machine starts to it -- and the
//!   greeter's own, the daemon's client.

use atomos_config::schema::desktop::{CONSOLES_UNIT, SCHEMAS};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::step::Step;
use atomos_objects::Name;
use atomos_program_manifest::{
    Device, Enforcement, Kind, NO_ACCESSIBILITY, Network, Patience, ProgramManifest,
    RUNTIME_DIRECTORY, Recovery, Restart, SCHEMA_DIRECTORY, SESSION_CLASS, SESSION_DESKTOP,
    SESSION_TYPE, Screen, Session, Slice, User, WAYLAND_DISPLAY,
};

use super::{
    COMPOSITOR_FILES, Consoles, DRAWING, DRAWING_FILE, GREETER as GREETER_ACCOUNT,
    GREETER_RESTARTED_AFTER, GREETER_SESSION, GREETER_SOCKET, GREETER_STARTS, ID, LOGIN_SOCKET,
    PART, SESSION_OOM_SCORE_ADJUST, compositor_reads,
};
use crate::systemd::{self, Service, Stage, TpmRole};
use crate::systemfile::{self, SystemFile};
use crate::tries::{SESSION_STOPPED, TRIED};

/// A PAM service an image of the desktop carries: its name, which is the
/// file's in `/etc/pam.d` and the `PAMName=` of the unit that opens it, and
/// its stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PamService {
    /// Its name.
    pub name: &'static str,
    /// What its file holds.
    pub stack: &'static str,
    /// What opens it, for its file's header.
    pub because: &'static str,
}

impl PamService {
    /// Its file in `/etc/pam.d`.
    #[must_use]
    pub fn path(&self) -> String {
        format!("/etc/pam.d/{}", self.name)
    }

    /// Its file, as the image carries it.
    #[must_use]
    pub fn file(&self) -> SystemFile {
        SystemFile {
            path: self.path(),
            contents: self.stack.to_owned(),
            because: self.because.to_owned(),
        }
    }
}

/// The stack of a session a unit opens on the seat, which asks for nothing:
/// the account checked as `login` checks it, and a session logind knows of
/// -- which is what gives it the screen.
const SESSION_STACK: &str = "account  required  pam_unix.so\n\
                             session  required  pam_unix.so\n\
                             session  required  pam_systemd.so\n";

/// The person's session: opened by the person's unit, `atomos-desktop@`
/// and the person's account, which the login daemon starts once it judged
/// the person's password; the class and service every service that judges
/// a desktop's caller reads it by (`atomos_peer::DESKTOP_SESSION`).
pub(super) const DESKTOP: PamService = PamService {
    name: atomos_peer::DESKTOP_SESSION.service,
    stack: SESSION_STACK,
    because: "a person's session of the desktop, opened by its unit once the login daemon \
              judged the person's password (desktop)",
};

/// The login screen's session: opened by its compositor's unit
/// (`atomos-greeter-session.service`) as the greeter's account, which
/// logs nobody in -- the login daemon alone authenticates.
pub(super) const GREETER: PamService = PamService {
    name: "atomos-greeter",
    stack: SESSION_STACK,
    because: "the login screen's session, opened by its compositor's unit (desktop)",
};

/// The login daemon's own: `pam_unix` authenticates and checks the account
/// (docs/desktop/login.md, "PAM"), without `nullok` -- an account whose
/// password field is empty signs nobody in --, and nothing hands the
/// password on: the daemon's stack never includes the delegation every
/// other service's does (decision 0270), nor anything `@include`d. Only the
/// two facilities the daemon calls (`pam_authenticate`, `pam_acct_mgmt`)
/// do anything, and each ends in `pam_deny`, which `pam_unix`'s answer
/// never reaches (`success=done`, `default=die`): a line lost, or a module
/// that does not load, ends in a refusal, never in a pass. The two it
/// never calls, `password` and `session`, are `pam_deny` alone: Linux-PAM
/// takes a facility a service's file lacks from `other`
/// (`libpam/pam_dispatch.c`, whose chain of `handlers.conf` falls back to
/// `handlers.other`), which is not this file's to answer for (acts-r33,
/// the coordinator's ruling on tpmtransport, 2027-01-01).
pub(super) const LOGIN: PamService = PamService {
    name: "atomos-login",
    stack: "auth      [success=done default=die]  pam_unix.so\n\
            auth      required                    pam_deny.so\n\
            account   [success=done default=die]  pam_unix.so\n\
            account   required                    pam_deny.so\n\
            password  required                    pam_deny.so\n\
            session   required                    pam_deny.so\n",
    because: "the login daemon's judgement of a person's password (desktop, decision 0270)",
};

/// Every PAM service the desktop writes, and so every `PAMName=` its units
/// take: one table, which a removal of PAM empties in one place.
pub const SERVICES: [PamService; 3] = [DESKTOP, GREETER, LOGIN];

/// The login daemon's unit's name without `.service`, its account's and
/// its program's.
pub(super) const DAEMON: &str = atomos_programs::LOGIN.name;

/// Its runtime directory under `/run`, which its socket is bound in
/// ([`LOGIN_SOCKET`]).
const RUNTIME: &str = "atomos-login";

/// The file of every account's failed attempts: the login daemon's own
/// file, in its own kept place (`atomos_config::state::ATTEMPTS`, the
/// dataset `atomos-login` where the machine has a pool, under the early key
/// as every kept place is), not among the persons' records, so that
/// neither a restart of the daemon nor a start of the machine buys an
/// attempt (REQ-LOGIN-15; the coordinator's ruling of 2026-12-31 13:1x on
/// coretech-r121, and his ruling 1 on greeter2's review, decision 2).
pub const ATTEMPTS: &str = "/var/lib/atomos-login/attempts";

/// The file of every account's line of tries at the TPM, beside
/// [`ATTEMPTS`] in the same kept place (`atomos_login::offline::OFFLINE`,
/// personledger): a start of the machine buys no try at the TPM either.
const OFFLINE: &str = "/var/lib/atomos-login/offline";

/// The group whose members read the passwords' hashes, which `pam_unix`'s
/// helper reads them through (base-passwd's `shadow`): the daemon's unit's
/// supplementary group, as the TPM's group is its role's -- an account
/// atomos makes is a member of no group but where `users.groups` declares it
/// (C-COMPOSITION-11).
const SHADOW: &str = "shadow";

/// Its two kept places, the persons' records' and its attempts'
/// ([`ATTEMPTS`]), each reached by its path, which the unit may write
/// (`ReadWritePaths=`) and whose mount it requires (`RequiresMountsFor=`),
/// and no `StateDirectory=`: so that the unit waits for each place's
/// dataset, stops before it is unmounted, and gives neither its owner and
/// mode again at each start -- the storage module's rule of each place
/// does, as the state model writes them (`atomos_config::state::Reach::
/// Mounted`; the coordinator's ruling of 2027-01-02 09:24).
const PLACES: [&atomos_config::state::Place; 2] = [
    &atomos_config::state::PERSONS,
    &atomos_config::state::ATTEMPTS,
];

/// The waits before the daemon is started again after a failure: from a
/// second to a minute, and never given up -- a machine whose daemon
/// stopped for good would let nobody in.
const RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// The step of the login daemon.
pub(super) const LOGIN_PART: &str = "login";

/// The login daemon's unit: the daemon serving its socket in its runtime
/// directory, its attempts and the persons' records each in its kept
/// place, reached by path ([`atomos_config::state::Reach::Mounted`]), as
/// its own account -- in `shadow` by its unit (`SupplementaryGroups=`) --
/// reaching local sockets alone and the TPM in its
/// role ([`TpmRole::PersonsRecords`]), up once it serves (`Type=notify`),
/// at boot, at the baseline with no exception, none of its memory
/// swapped or dumped, and under its own `AppArmor` profile enforced: a
/// daemon that judges every password on the machine reads no person's home
/// (coretech-r116 B116-1; the coordinator's ruling of 2026-12-31 on it).
#[must_use]
pub fn daemon() -> Service {
    let mut program = ProgramManifest::new(
        DAEMON,
        "The atomos Desktop's login daemon: a person's password judged, and their session started",
    )
    .program(
        &atomos_programs::LOGIN,
        &[
            "serve",
            "--socket",
            LOGIN_SOCKET,
            "--attempts",
            ATTEMPTS,
            "--offline",
            OFFLINE,
        ],
    )
    // Its socket, the system bus to systemd and logind, and PAM's helper's
    // pipe: local sockets alone.
    .reaching(Network::Unix);
    program.kind = Kind::Notify;
    program.user = User::Fixed(DAEMON.to_owned());
    program.groups.push(SHADOW.to_owned());
    program.restart = Restart::Recovering(RECOVERY);
    program.directories.runtime.push(RUNTIME.to_owned());
    // Every person's record, sealed under their password and the TPM
    // (decision 0316 point 4), which it reaches in its role, and its
    // attempts, in a place of their own: each written by its path, the
    // daemon's alone to enter as the storage module makes it (0700).
    program
        .writable
        .extend(PLACES.iter().map(|place| place.path.to_owned()));
    let mut program = TpmRole::PersonsRecords.granted(program);
    // It holds a person's password while it judges it: never on a swap
    // device, never in a core (the vault's keyring's and the SSH agent's
    // walls).
    program.limits.unswapped = true;
    // Its profile, from this manifest and the trace of a person signing
    // in at the login screen (PAM's reads, `pam_unix`'s helper, the system
    // bus), loaded by the one loader of every enforced profile before
    // it starts: it never runs unconfined.
    program.apparmor = Enforcement::Enforced;
    let mut service = Service::declared(program).at_boot(
        Stage::MultiUser,
        "the login screen and every program that asks a person's password through PAM ask it",
    );
    // Each place's mount, which it starts after and cannot run without,
    // and stops before: its stop is where 02-throttleclocks has it write
    // the running time its lines served, which must reach the dataset, not
    // the layer beneath it (throttleclocks' note of 2027-01-01 19:21).
    service.mounts = PLACES.iter().map(|place| place.path.to_owned()).collect();
    service
}

/// The step that lays the login daemon, declared by the block at `declared`:
/// its PAM service and its unit, run as the account the module declares
/// (`accounts::declared`), which the accounts' composer makes before this
/// step. `person` names the step as the session's does; the daemon is the
/// machine's.
///
/// # Errors
///
/// [`Error::Unsupported`] where the vocabulary refuses the account's name.
pub(super) fn step(person: &str, declared: atomos_config::error::Location) -> Result<Step, Error> {
    let account = Name::read(atomos_config::accounts::LOGIN.name)
        .map_err(Error::vocabulary(ID, "the login daemon's account's name"))?;
    let step = systemd::presets::deciding(Step::new(
        ID,
        "Install the login daemon: its PAM service and its unit",
        crate::limits::WRITES,
    ))
    .reading_account(&account);
    Ok(systemd::written_by(&daemon())
        .into_iter()
        .chain([Place::path(LOGIN.path())])
        .chain(PLACES.iter().map(|place| Place::path(place.path)))
        .fold(step, Step::writes)
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, LOGIN_PART))
}

/// The login daemon laid into the image, in the one step that installs it
/// ([`step`]): its PAM service ([`lay_pam_service`]), its two places
/// ([`lay_places`]) and its unit. The service is laid here and nowhere
/// later, so that no image carries the daemon's unit without the stack it
/// authenticates through -- where the file is missing, Linux-PAM answers
/// for the daemon by `other`.
pub(super) fn laid(build: &mut Build<'_>) -> Result<(), Error> {
    lay_pam_service(build.image)?;
    lay_places(build.image)?;
    systemd::install(build.image, ID, &daemon())
}

/// The daemon's two places ([`PLACES`]) in `image`, each a directory of
/// the daemon's account, `0700`, as the state model writes it: set once,
/// as the image is built, so that the daemon finds its places where
/// nothing is mounted over them -- a machine whose places are in memory,
/// whose writable layer starts from the image's -- with no unit making
/// them again at a start, as the clock's place is laid
/// (`crate::time`'s). Where a pool keeps them, each dataset is mounted
/// over its directory and the storage module's rule of the place gives it
/// its owner and mode.
///
/// # Errors
///
/// [`Error::Unsupported`] where the image has no account of the daemon's
/// -- the accounts' composer makes it before this step -- and where a
/// directory cannot be laid.
fn lay_places(image: &mut atomos_modulekit::rootfs::Rootfs) -> Result<(), Error> {
    let owner = crate::account::owner(image, DAEMON)?.ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: format!(
            "the image has no account {DAEMON:?} to keep the persons' records and the \
             attempts: the accounts' composer makes it before this step"
        ),
    })?;
    for place in PLACES {
        image
            .directory(place.path, place.mode, owner)
            .map_err(|error| {
                Error::tree(
                    ID,
                    format!("the login daemon's place {}", place.path),
                    error,
                )
            })?;
    }
    Ok(())
}

/// The login daemon's PAM service ([`LOGIN`]) written into `image`, as
/// `/etc/pam.d/atomos-login`.
///
/// # Errors
///
/// Where the file cannot be written.
pub(super) fn lay_pam_service(image: &mut atomos_modulekit::rootfs::Rootfs) -> Result<(), Error> {
    systemfile::install(image, &LOGIN.file())
}

/// The greeter's word that the machine's automatic sign-in failed
/// (`atomos-greeter`'s command line), which its list of people then says:
/// where the machine opens its person's session as it starts, the login
/// screen starts only once her session failed for good
/// ([`greeter_session`]).
pub(super) const AUTOMATIC_LOGIN_FAILED: &str = "--automatic-login-failed";

/// The login screen's compositor's unit: a session of the greeter class on
/// its console ([`Consoles`]), as the login screen's account and through its PAM
/// service, and the compositor in it serving the login screen's unit alone
/// (`--greeter`), which it starts and ends with -- each bound to the other
/// (`BindsTo=`): the login screen's end, or its failure past its start
/// limit, stops the compositor, and the compositor's stop stops the login
/// screen. A login screen that crashed is started again alone, its
/// compositor kept. A compositor that crashed is started again directly
/// (`RestartMode=direct`, as it starts others on its failure), which
/// systemd passes to no unit bound to it: the login screen ends of itself,
/// its display gone -- GTK exits at a lost connection --, and is started
/// again after the compositor, two of its three starts: the compositor's
/// start asks it while it waits to start again, which systemd counts, and
/// restarts it at once, which it counts again; one that cannot start
/// puts the consoles back on the screen, as the person's session does
/// (decision 0269). It starts no program of its own: the system manager
/// starts both (Q-652 answered 2026-12-25).
pub(super) fn greeter_session(automatic: bool) -> Service {
    let mut program = ProgramManifest::new(
        GREETER_SESSION,
        "The atomos Desktop's login screen, its compositor in a session of its own",
    )
    // No network: the login screen reaches it by its socket, and udev says
    // over netlink that a screen or a keyboard came or went.
    .reaching(Network::Kernel);
    program.start = vec![
        atomos_programs::COMPOSITOR.path.to_owned(),
        "--greeter".to_owned(),
    ];
    // Up once it serves (`READY=1`): the login screen, ordered after it,
    // finds its socket there.
    program.kind = Kind::Notify;
    // A compositor that never serves is given up after its tries, and the
    // consoles take the screen (`OnFailure=`), rather than started again
    // for ever before a black one -- as the person's session's is given
    // up, to the login screen.
    program.start_patience = Some(Patience::Tried(TRIED));
    program.stopped = SESSION_STOPPED;
    program.limits.files = Some(COMPOSITOR_FILES);
    program.user = User::Fixed(GREETER_ACCOUNT.to_owned());
    program.oom_score_adjust = Some(SESSION_OOM_SCORE_ADJUST);
    program.restart = Restart::OnFailure;
    program.session = Some(Session {
        pam: GREETER.name.to_owned(),
        console: Consoles::of(automatic).greeter,
        screen: Screen::NodesFromLogind,
    });
    program.directories.runtime.push(GREETER_SESSION.to_owned());
    compositor_reads(&mut program);
    program.environment = [
        // A session of the login screen's on the seat: logind's greeter
        // class, which no person's account is.
        (SESSION_CLASS, "greeter"),
        (SESSION_TYPE, "wayland"),
        (SESSION_DESKTOP, "atomos"),
    ]
    .into_iter()
    .map(|(name, value)| (name, value.to_owned()))
    .collect();
    // What it draws with, as the person's session's compositor finds it.
    program.environment_file = Some(DRAWING_FILE.to_owned());
    // Where the machine opens its person's session as it starts, which
    // holds the first console then, it is started once her session failed
    // for good ([`Service::on_failure`]), on the second console, which its
    // console's holder brings to the front; once the machine starts to the
    // login screen (M22.17), at boot on the first.
    let mut service = Service::declared(program);
    if !automatic {
        service = service.at_boot(
            Stage::MultiUser,
            "the machine starts to its login screen, on its first console",
        );
    }
    service.on_failure = vec![CONSOLES_UNIT.to_owned()];
    let screen = format!("{GREETER_ACCOUNT}.service");
    service.wants.push(screen.clone());
    service.bound_to.push(screen);
    let drawing = format!("{DRAWING}.service");
    service.requires.push(drawing.clone());
    service.after.push(drawing);
    // After the power service, as the person's session is: the row of the
    // boot is written before the boot's first frame, whichever compositor
    // draws it (roadmap M5.27, M12.50).
    service
        .after
        .push(format!("{}.service", crate::sleep::power::SERVICE));
    service
}

/// The login screen's unit, for its account of the id `uid` where the
/// account is made: the greeter, as that account, in the account's session
/// slice -- the place by which the login daemon and the greeter's
/// compositor know it (`atomos_peer::Rule::SystemUnit`), which
/// no other process of the account's is in. A client of its compositor by
/// the compositor's socket, and of the login daemon by the daemon's;
/// started again when it failed, three times in a minute at most, and
/// failed then (DQ-18), which puts the consoles back on the screen;
/// started and stopped with its compositor. Where the machine opens its
/// person's session as it starts, `automatic`, it comes only once her
/// session failed for good, and says so ([`AUTOMATIC_LOGIN_FAILED`]).
pub(super) fn login_screen(uid: Option<u32>, automatic: bool) -> Service {
    let mut program = ProgramManifest::new(GREETER_ACCOUNT, "The atomos Desktop's login screen")
        // Its sockets are local ones alone: its compositor's and the login
        // daemon's.
        .reaching(Network::Unix);
    program.start = vec![
        atomos_programs::GREETER.path.to_owned(),
        "--login-socket".to_owned(),
        LOGIN_SOCKET.to_owned(),
    ];
    if automatic {
        program.start.push(AUTOMATIC_LOGIN_FAILED.to_owned());
    }
    program.kind = Kind::Exec;
    program.user = User::Fixed(GREETER_ACCOUNT.to_owned());
    // Started again a second after it failed: a compositor that crashed,
    // which ends it too, is started again directly after 100 ms, and the
    // login screen's start, ordered after its compositor's, then waits for
    // it rather than finding no socket and spending another of its starts.
    // And alone (`RestartMode=direct`): its compositor, bound to it, keeps
    // its session -- in systemd's normal mode a restart of the login screen
    // would restart every unit bound to it.
    program.restart = Restart::OnFailureAfter(GREETER_RESTARTED_AFTER);
    program.directories.runtime.push(GREETER_ACCOUNT.to_owned());
    program.directories.alone.runtime = true;
    // It draws on the GPU's render node, where the machine has one.
    program.devices.push(Device::GraphicsCompute);
    // Its runtime directory its own, where GTK keeps what it keeps for a
    // run; its compositor's socket named by its path; and GTK without its
    // accessibility, as every GTK program of a person's session is
    // (`atomos_program_manifest::NO_ACCESSIBILITY`).
    let runtime = format!("/run/{GREETER_ACCOUNT}");
    program.environment = [
        (WAYLAND_DISPLAY, GREETER_SOCKET),
        (SESSION_TYPE, "wayland"),
        (RUNTIME_DIRECTORY, runtime.as_str()),
        (SCHEMA_DIRECTORY, SCHEMAS),
        NO_ACCESSIBILITY,
    ]
    .into_iter()
    .map(|(variable, value)| (variable, value.to_owned()))
    .collect();
    program.environment_file = Some(DRAWING_FILE.to_owned());
    if let Some(uid) = uid {
        program.slice = Slice::Session(uid);
        program.oom_score_adjust = Some(SESSION_OOM_SCORE_ADJUST);
    }
    let mut service = Service::declared(program);
    service.starts = GREETER_STARTS;
    // Failed for good, past its start limit, it stops its compositor, which
    // is stopped then, not failed: its own failure is the one that puts the
    // consoles back on the screen -- where nobody signs in
    // (D-20261226-1715), atomos Setup the one way out -- rather than a
    // screen left to no session (decision 0269). No person's session ends
    // there (the coordinator's note of 2027-01-01 08:3x).
    service.on_failure = vec![CONSOLES_UNIT.to_owned()];
    let compositor = format!("{GREETER_SESSION}.service");
    service.bound_to.push(compositor.clone());
    service.after.push(compositor);
    // And after the login daemon, which says it is ready once its socket is
    // bound and served (`Type=notify`): started together, the login screen
    // connects to a socket there, rather than finding none and spending its
    // starts. An order alone -- the daemon's unit and its start are the login
    // wiring's -- and one on a unit not installed orders nothing.
    service
        .after
        .push(format!("{}.service", atomos_programs::LOGIN.name));
    service.after.push(format!("{DRAWING}.service"));
    service
}

#[cfg(test)]
mod tests {
    //! What the login's part writes, by itself.

    use atomos_program_manifest::{Kind, Restart, User};

    use super::super::LOGIN_SOCKET;
    use super::{ATTEMPTS, DAEMON, DESKTOP, GREETER, LOGIN, OFFLINE, SERVICES, SHADOW, daemon};

    /// Verifies: REQ-LOGIN-35, M22.16. Technique: equivalence partitioning
    /// over the table's rows. Oracle: pam.conf(5)'s module types, and the
    /// login's page ("PAM"). Every PAM service the desktop writes is a row
    /// of the one table, each named once, the session's two asking nothing
    /// and the daemon's alone authenticating (decision 0270; the clibsleft
    /// addendum: one place to remove).
    #[test]
    fn every_pam_service_is_a_row_of_one_table_and_the_daemon_s_alone_authenticates() {
        let names: Vec<&str> = SERVICES.iter().map(|service| service.name).collect();
        assert_eq!(names, ["atomos-desktop", "atomos-greeter", "atomos-login"]);
        for session in [DESKTOP, GREETER] {
            assert!(
                session
                    .stack
                    .lines()
                    .all(|line| line.starts_with("account") || line.starts_with("session")),
                "{session:?}"
            );
            assert!(session.stack.contains("pam_systemd.so"), "{session:?}");
        }
        // The daemon's: the two facilities it calls, each `pam_unix`
        // without `nullok` and then `pam_deny`, and the two it never calls
        // `pam_deny` alone, so that `other` answers for none of them.
        let lines: Vec<Vec<&str>> = LOGIN
            .stack
            .lines()
            .map(|line| line.split_whitespace().collect())
            .collect();
        assert_eq!(
            lines,
            [
                vec!["auth", "[success=done", "default=die]", "pam_unix.so"],
                vec!["auth", "required", "pam_deny.so"],
                vec!["account", "[success=done", "default=die]", "pam_unix.so"],
                vec!["account", "required", "pam_deny.so"],
                vec!["password", "required", "pam_deny.so"],
                vec!["session", "required", "pam_deny.so"],
            ]
        );
        assert!(!LOGIN.stack.contains("nullok"), "{LOGIN:?}");
        assert!(!LOGIN.stack.contains('@'), "{LOGIN:?}");
        assert_eq!(LOGIN.path(), "/etc/pam.d/atomos-login");
        assert_eq!(LOGIN.file().contents, LOGIN.stack);
    }

    /// Verifies: REQ-LOGIN-15, M22.16. Technique: inspection of the declared
    /// program against each requirement. Oracle: the login's page ("The
    /// daemon's unit, at the baseline") and the socket the login screen's
    /// unit names. The daemon's unit runs its program as its own account,
    /// up once it serves, its attempts in a kept place of their own beside
    /// the persons' records' place, and its socket in its runtime
    /// directory, restarted after
    /// a failure and never given up, none of its memory swapped or
    /// dumped (archreview-r49 R49-10), and its profile enforced
    /// (coretech-r116 B116-1).
    #[test]
    fn the_daemon_s_unit_keeps_its_attempts_on_the_disk_and_its_memory_to_itself() {
        let service = daemon();
        let program = &service.program;
        assert_eq!(program.name, DAEMON);
        assert_eq!(
            program.argv(),
            [
                atomos_programs::LOGIN.path,
                "serve",
                "--socket",
                LOGIN_SOCKET,
                "--attempts",
                ATTEMPTS,
                "--offline",
                OFFLINE
            ]
        );
        // The attempts in a place of their own, the persons' records in
        // theirs: each a place the state model keeps on the pool, under the
        // early key -- the count outlives a start of the machine, not only
        // a restart of the daemon.
        let (persons, tries) = (
            &atomos_config::state::PERSONS,
            &atomos_config::state::ATTEMPTS,
        );
        assert_eq!(ATTEMPTS, format!("{}/attempts", tries.path));
        assert_eq!(OFFLINE, format!("{}/offline", tries.path));
        // Each reached by its path, written out, and no state directory:
        // a place the storage module gives its owner and mode, and the
        // model reads back as kept (the coordinator's ruling of 2027-01-02
        // 09:24; his ruling 1 on the review, decision 2).
        assert_eq!(program.directories.state, Vec::<String>::new());
        assert!(!program.directories.alone.state);
        assert_eq!(program.writable, [persons.path, tries.path]);
        assert_eq!(service.mounts, [persons.path, tries.path]);
        for place in [persons, tries] {
            assert_eq!(place.reach, atomos_config::state::Reach::Mounted);
            assert_eq!(
                atomos_config::state::class(place.directory()),
                Some(atomos_config::state::Class::Kept(place))
            );
            assert_eq!(
                (place.user, place.group, place.mode),
                (DAEMON, DAEMON, 0o700)
            );
        }
        // As the unit says it: the mounts ordered before the daemon and
        // required, so that it starts after them and stops before them
        // (throttleclocks' note of 2027-01-01 19:21), and nothing that
        // makes a state directory again at its start.
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        crate::systemd::install(&mut rootfs, crate::systemd::ID, &service).expect("installed");
        let text = String::from_utf8_lossy(
            rootfs
                .read("/etc/systemd/system/atomos-login.service")
                .expect("its unit"),
        )
        .into_owned();
        let both = "/var/lib/atomos-persons /var/lib/atomos-login";
        for line in [
            format!("ReadWritePaths={both}"),
            format!("RequiresMountsFor={both}"),
        ] {
            assert!(text.lines().any(|said| said == line), "{line}:\n{text}");
        }
        assert!(!text.contains("StateDirectory"), "{text}");
        // The TPM in its role, and nothing else of the devices.
        assert_eq!(program.devices, [atomos_program_manifest::Device::Tpm]);
        assert_eq!(program.groups, [SHADOW, crate::systemd::TPM_GROUP]);
        assert_eq!(program.directories.runtime, ["atomos-login"]);
        assert!(
            LOGIN_SOCKET.starts_with("/run/atomos-login/"),
            "the socket in the daemon's runtime directory"
        );
        assert_eq!(program.kind, Kind::Notify);
        assert_eq!(program.user, User::Fixed("atomos-login".to_owned()));
        assert!(matches!(program.restart, Restart::Recovering(_)));
        assert!(program.limits.unswapped);
        assert_eq!(program.exception, None);
        // Under its own profile, enforced, as the claims hold it.
        assert_eq!(
            program.apparmor,
            atomos_program_manifest::Enforcement::Enforced
        );
        assert!(atomos_config::expectations::is_enforced(
            "atomos-login.service"
        ));
    }
}
