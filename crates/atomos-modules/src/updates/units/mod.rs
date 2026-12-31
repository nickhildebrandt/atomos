// SPDX-License-Identifier: Apache-2.0

//! The units of `atomos-update` (decisions 0067, 0078, 0097, 0098, 0099),
//! each written through the unit module under the baseline every unit of
//! atomos's carries (§12): the receiver's socket an administrator's
//! `atomos publish` reaches and the receiver it starts, each slot's socket
//! the receiver hands a pushed version to and the writer it starts, the
//! report's socket and its reporter, the velocity brake's clock -- where
//! versions are pushed -- and on every machine an administrator signs
//! versions for, the fallback and its deadline, the restart's wait for its
//! moment and the reboot, the minimum's two, the hardware's and the one
//! that says what holds the machine back. Those of root's run as the unit
//! module's case [`Root::Update`]: each to its end, alone in a PID
//! namespace of its own, with no capability and local sockets alone. The
//! restart's wait, which reads logind on the system bus (M9.63), is no
//! root's: it runs as an account of its own, under its own `AppArmor`
//! profile, enforced (roadmap M4.9).

use atomos_config::layers::Layer;
use atomos_config::schema::update::{
    ADMISSION, ADMISSION_STANDING, BRAKE_CLOCK, BRAKE_KEEP, CHECK_FAILED, ETCD_CREDENTIALS,
    FALLBACK, FALLBACK_TIMER, FLOOR, FLOOR_TIMEOUT, HARDWARE, HELD_BACK, HELD_BACK_STATUS,
    NETWORKS, NETWORKS_ACCOUNT, PROGRAM, QUORUM_ACCOUNT, RAISE, RAISE_TIMEOUT, REBOOT,
    RECEIVE_ACCOUNT, RECEIVE_PORT, RECEIVER, RECEIVER_CONNECTIONS, RECEIVER_KEY, RECEIVING, REJOIN,
    REJOIN_STANDING, RENEWAL, REPORTED_AT, REPORTER, RESTART, RESTART_ACCOUNT, RESTARTER, SLOTS,
    SOCKETS, TAKE_REFUSED, TRIAL_REASON, TRIAL_RESTART, TRIAL_WINDOW, WAITING, pushed_at, writer,
};
use atomos_config::schema::vault::{GIVE, KEYRING_UNIT};
use atomos_hardware::inventory::RECORDED as HARDWARE_RECORDED;
use atomos_program_manifest::{
    ClockAccess, Command, DevSeen, Device, Kind, Network, Pids, ProgramManifest, Recovery, Restart,
    Root, Shown, Succeeding, User,
};

use crate::signer::BOOT;
use crate::systemd::{
    Accepting, Address, Answers, Deadline, Ordering, Service, Stage, Starts, Together,
};

/// The memory one instance of the receiver may take, in mebibytes: the
/// program, OpenSSL and a piece of a file in flight are a few megabytes; a
/// connection that makes it take more is cut, and no other's is.
const RECEIVER_MEBIBYTES: u32 = 64;

/// The tasks one instance of the receiver may run: it runs one, and starts
/// none.
const RECEIVER_TASKS: u32 = 4;

/// What all the receiver's instances hold at once, on every interface it
/// listens on together: what [`RECEIVER_CONNECTIONS`] of them hold, 1 GiB
/// and 64 tasks -- decision 0098's total, whatever the number of networks
/// `updates.reachable_from` names (roadmap M9.61).
const RECEIVER_TOGETHER: Together = Together {
    mebibytes: RECEIVER_MEBIBYTES * RECEIVER_CONNECTIONS.0,
    tasks: RECEIVER_TASKS * RECEIVER_CONNECTIONS.0,
};

/// How long a push's writer and the receiver relaying it may run: a day,
/// the free slot without a version meanwhile.
const A_PUSH: &str = "1d";

/// The updater's services where versions are pushed to the machine, its
/// receiver listening on the interfaces `listened` alone
/// ([`atomos_config::openings::received_on`]) -- none where versions are
/// taken by stick alone -- but the timed one that keeps the brake's ledger
/// ([`brake_keep`]), which its timer writes; and where something it reaches
/// can set its clock, `settable`
/// ([`atomos_config::schema::time::settable`]): where nothing can, the
/// minimum's read and the raise ask the time service once, its first
/// answer ([`clock_said`]) -- a wait would delay that verdict and never
/// change it. On a server of a site's cluster, `clustered`, a restart into
/// a version written -- or the trial's into the version before -- is
/// admitted first, a start holds the cluster's turn it restarted on again,
/// and gives it back once marked good (roadmap M5.244).
pub(super) fn services(listened: &[String], settable: bool, clustered: bool) -> Vec<Service> {
    let pushed = !listened.is_empty();
    let mut services = Vec::new();
    if pushed {
        services.push(receiver(listened));
        services.extend(SLOTS.into_iter().map(|slot| slot_writer(slot, clustered)));
        services.push(brake_clock());
        services.push(reporter(clustered));
        if clustered {
            services.push(admission().with(TRIAL_RESTART, TRIAL_RESTARTED));
            services.push(renewal());
            services.push(rejoin());
        }
    }
    services.push(fallback());
    services.push(restarter(pushed && clustered));
    let reboot = reboot();
    services.push(if pushed && clustered {
        reboot
    } else {
        reboot.with(TRIAL_RESTART, TRIAL_RESTARTED)
    });
    services.push(floor(settable));
    services.push(raise(settable));
    services.push(hardware());
    services.push(held_back());
    services
}

/// The fallback's deadline: the fallback started
/// [`atomos_config::schema::update::TRIAL_WINDOW`] after the vault is open,
/// for a boot that hangs (decision 0067).
pub(super) fn fallback_deadline() -> Deadline<'static> {
    Deadline {
        service: name_of(FALLBACK_TIMER, ".timer"),
        description: "Start a version on trial again whose boot did not complete",
        after: &[KEYRING_UNIT],
        span: TRIAL_WINDOW,
        because: "a version on trial whose boot never completes runs out of tries (decision 0067)",
    }
}

/// Why the unit the trial's reason starts is wanted by [`TRIAL_RESTART`]:
/// [`REBOOT`], or on a server of a cluster that takes pushed versions
/// [`ADMISSION`], which starts it on its own success (roadmap M9.103).
const TRIAL_RESTARTED: &str = "a version on trial whose boot did not complete starts again once \
                               the trial left its reason, never once its unit is counted done";

/// The target the trial's reason reaches ([`TRIAL_RESTART`]), on every
/// machine an administrator signs versions for: a path unit on
/// [`TRIAL_REASON`], the file `atomos-update trial` leaves last, and a
/// target that stays active once reached, so that it starts what it wants
/// once, and again only as a reload starts the target anew
/// (`systemd::Marked`, measurement 0415: an admission that refused is asked
/// again then). The fallback's own state is never what starts the machine
/// again: systemd 257 may count `atomos-update trial` as done while it
/// still runs, and with `RemainAfterExit=no` kill it before its reason
/// (roadmap M9.103).
pub(super) const fn trial_restart() -> crate::systemd::Marked<'static> {
    crate::systemd::Marked {
        target: TRIAL_RESTART,
        description: "A version on trial whose boot did not complete starts again",
        file: TRIAL_REASON,
    }
}

/// A unit's name without its `suffix`.
fn name_of<'a>(unit: &'a str, suffix: &str) -> &'a str {
    unit.strip_suffix(suffix).unwrap_or(unit)
}

/// A service of root's for the updater ([`Root::Update`]): a oneshot run to
/// its end, never started again by itself, in a network namespace of its
/// own and with no socket of any family to open. The firmware's variables
/// and the ESP it reads inside it; a connection systemd accepted for it is
/// handed in, never opened: a socket it could open would reach
/// `/run/systemd/private`, where systemd takes root for an administrator.
/// Nothing of the updater's asks systemd: where one decides that the
/// machine starts again, it leaves its reason ([`deciding_a_restart`]).
fn of_root(name: &str, description: &str) -> ProgramManifest {
    let mut program = ProgramManifest::new(name_of(name, ".service"), description);
    program.kind = Kind::Oneshot;
    program.user = User::Root(Root::Update);
    program.restart = Restart::Never;
    program.network = Network::None;
    program
}

/// The unit of `program`, which decides whether the machine starts again:
/// where it does, it leaves its reason in [`RESTART`] ([`leaving_a_reason`]),
/// and once it succeeded systemd starts [`RESTARTER`], which waits for the
/// moment the machine starts again where a reason is there and is skipped
/// by its condition where none is (M9.63).
fn deciding_a_restart(program: ProgramManifest) -> Service {
    let mut service = Service::declared(leaving_a_reason(program)).in_layer(Layer::Agent);
    service.then_starts = Some(name_of(RESTARTER, ".service").to_owned());
    service
}

/// `program`, which leaves a reason to start the machine again in
/// [`RESTART`], its runtime directory, kept past its run.
fn leaving_a_reason(mut program: ProgramManifest) -> ProgramManifest {
    program.directories.runtime = vec![RESTART.trim_start_matches("/run/").to_owned()];
    program.directories.runtime_preserved = atomos_program_manifest::Preserved::Yes;
    program
}

/// What the units that reach the TPM share: its resource manager their one
/// device -- `/dev/tpmrm0`, which Debian's `tpm-udev` gives the group
/// [`crate::systemd::TPM_GROUP`] (0660), opened as its member rather than by
/// a capability that passes every file's mode -- leaving what they read in
/// `directory` of `/run`, kept past their run for the writer, which is
/// shown it read-only.
fn reaching_the_tpm(mut program: ProgramManifest, directory: &str) -> ProgramManifest {
    program.devices = vec![Device::Tpm];
    program.groups = vec![crate::systemd::TPM_GROUP.to_owned()];
    program.directories.runtime = vec![directory.trim_start_matches("/run/").to_owned()];
    program.directories.runtime_preserved = atomos_program_manifest::Preserved::Yes;
    program
}

/// The receiver and its sockets (decision 0098): on [`RECEIVE_PORT`] of the
/// interfaces `listened` alone, those of the networks
/// `updates.reachable_from` names (roadmap M9.61) -- a socket on each, bound
/// to it -- and open there alone besides (the firewall's opening), as many
/// at once on each as [`RECEIVER_CONNECTIONS`] says, all of them together
/// held to [`RECEIVER_TOGETHER`]. The receiver
/// runs as its account with no capability and none to gain, in a network
/// namespace of its own -- the connection systemd accepted is the one it
/// serves -- and a PID namespace of its own, so that one taken over before
/// its handshake cannot signal another administrator's push away; opening
/// local sockets alone, the push's and the report's, the one directory of
/// `/run` it sees beside its own; given the key its project made for the
/// machine by the keyring, in memory; and for a day at most, as long as a
/// push is written. Its own, [`RECEIVING`], kept past each instance's run
/// and shared by all, holds the lock one publication at a time is carried
/// under (decision 0098, amended 2026-12-26).
fn receiver(listened: &[String]) -> Service {
    let (connections, per_source) = RECEIVER_CONNECTIONS;
    let name = name_of(RECEIVER, "@.service");
    let mut program = ProgramManifest::new(
        name,
        "Receive what an administrator's atomos publish sends, over mutual TLS",
    )
    .running(&[PROGRAM, "receive"])
    .reaching(Network::Unix);
    program.user = User::Fixed(RECEIVE_ACCOUNT.to_owned());
    program.pids = Pids::Own;
    program.restart = Restart::Never;
    program.credentials = vec![(RECEIVER_KEY.to_owned(), GIVE.to_owned())];
    program.own_run = Some(vec![Shown {
        needed: true,
        ..Shown::read(SOCKETS)
    }]);
    program.directories.runtime = vec![RECEIVING.trim_start_matches("/run/").to_owned()];
    program.directories.runtime_preserved = atomos_program_manifest::Preserved::Yes;
    program.limits.time = Some(A_PUSH.to_owned());
    program.limits.memory = Some(format!("{RECEIVER_MEBIBYTES}M"));
    program.limits.tasks = Some(RECEIVER_TASKS);
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.accepting = Some(Accepting {
        at: Address::Port {
            port: RECEIVE_PORT,
            per_source,
            interfaces: listened.to_vec(),
        },
        connections,
        answers: Answers::InTheJournal,
        together: Some(RECEIVER_TOGETHER),
    });
    // The key it answers with is the vault's, which the keyring gives once
    // the vault is open: it waits for that, and does not start without it.
    service
}

/// The writer of a push into `slot` and its socket (decision 0098): each
/// slot's own, rather than one template whose instance names the slot, as
/// a socket's instances are named by the connection and each slot's are
/// allowed its own two partitions alone. It reaches the receiver's account
/// alone, which hands it an administrator's connection once it admitted it.
///
/// After the version that runs, where it was on trial, is marked good: the
/// slot it would write is the one the machine falls back to -- the program
/// holds it to that itself, by the UKI's name on the ESP. After the minimum
/// version is read and raised, whose units wait for the clock at a boot.
/// The writer asks the time service itself, as the push arrives, whether
/// the clock is set -- what it judges a manifest and an administrator's key
/// by -- over its interface, from inside its sandbox
/// ([`asking_the_time_service`]), and believes it set only where the
/// kernel's flag agrees ([`believing_the_clock_for_what_cannot_be_undone`]): a version
/// older than one taken is not written by a clock set back. After the
/// hardware the machine has is read again, which it holds a version to,
/// and the boot and the TPM's clock for the velocity brake
/// (decision 0097) -- wanted, not required: a push without them counts no
/// time as gone, and says so. The machine started again into what it
/// wrote by [`REBOOT`], once [`RESTARTER`] found its moment, on the reason
/// it left ([`deciding_a_restart`]) --
/// a refusal ends [`TAKE_REFUSED`], a success too, and leaves none.
///
/// Root's, alone in a PID namespace of its own, killed at once at a stop,
/// for a day at most; its slot's two partitions -- not the other slot's,
/// nor the disk, whose table no update writes -- its one device, on a
/// read-only `/dev`; of `/run` an empty one, with what the units before it
/// left read-only ([`crate::systemd::KEPT_BY_THE_UPDATER`]), the time
/// service's socket and its reason's directory; `/efi` the one path it
/// writes.
fn slot_writer(slot: &'static str, clustered: bool) -> Service {
    let name = name_of(&writer(slot), "@.service").to_owned();
    let mut program = of_root(
        &name,
        &format!("Write a version an administrator pushes into slot {slot}"),
    )
    .running(&[PROGRAM, "take", slot]);
    program.declared_status = Some(TAKE_REFUSED);
    program.devices = vec![Device::Slot(slot)];
    program.dev = DevSeen::ReadOnly;
    // The minimum's and the hardware's directories each left out where it
    // is not there: their units are wanted or ordered before it, not
    // required, and one that did not run left none -- which the program
    // says, and refuses the push by (`atomos_update::machine`'s `Floor`,
    // `Unfloored` and `Read`). The brake's never: the brake's clock unit,
    // which makes it as it starts and keeps it past its run, is required
    // (decision 0327 as amended 2026-12-28).
    program.own_run = Some(vec![
        Shown::read(atomos_version_floor::DIRECTORY),
        Shown::read(HARDWARE_RECORDED),
        Shown {
            needed: true,
            ..Shown::read(atomos_brake::clock::DIRECTORY)
        },
    ]);
    program.writable = vec!["/efi".to_owned()];
    program.limits.time = Some(A_PUSH.to_owned());
    // What it wrote and held at most, said as it stops: the one account
    // of a writer the reboot after it leaves (measurement 0240).
    program.limits.io_counted = true;
    let mut service = deciding_a_restart(believing_the_clock_for_what_cannot_be_undone(
        asking_the_time_service(program),
    ));
    service.accepting = Some(Accepting {
        at: Address::Path {
            path: pushed_at(slot),
            account: RECEIVE_ACCOUNT.to_owned(),
        },
        connections: 1,
        answers: Answers::OverTheConnection,
        together: None,
    });
    service.wants = vec![HARDWARE.to_owned()];
    // The anchor kept and read before the pass, or no pass.
    service.requires = vec![BRAKE_CLOCK.to_owned()];
    service.after = [
        "boot-complete.target",
        "systemd-bless-boot.service",
        FLOOR,
        RAISE,
        HARDWARE,
        BRAKE_CLOCK,
    ]
    .map(str::to_owned)
    .to_vec();
    // After a rejoin still running, so that the rejoin never gives back
    // the turn this push's admission takes.
    if clustered {
        service.after.push(REJOIN.to_owned());
    }
    service
}

/// The unit that waits for the moment the machine starts again where the
/// updater left a reason to (M9.63; decisions 0067 and 0098): each
/// writer's `OnSuccess=`, started on a condition of systemd's alone, that a
/// reason is in [`RESTART`] -- a writer that refused leaves none, and it is
/// skipped. It runs `atomos-update restart`, which decides when, never
/// whether: for a version on trial -- the fallback's reason, left while it
/// waits -- at once, for a version a push wrote at the moment a
/// person in front of it and logind's block inhibitors allow, until its
/// deadline where it has one -- which the writer left with its reason, a
/// version marked security-critical's alone -- reading logind on the
/// system bus and the wall clock until then; where a
/// later push's writer takes the reason away as it begins to overwrite
/// the version, it waits for the one that writer leaves, keeping the
/// earlier deadline and the warning said (decision 0067, amended
/// 2026-12-29). It ends in success at that moment alone, and its
/// `OnSuccess=` starts [`REBOOT`] -- on a server of a site's cluster,
/// `clustered`, [`ADMISSION`] first, which starts [`REBOOT`] once the
/// cluster keeps its quorum without it (roadmap M5.244): the moment is
/// waited for before the cluster's turn is taken, as the turn is held under
/// a lease of half an hour (`atomos_etcd::turn::HELD_FOR`), which a wait
/// for a person or an inhibitor would outlast. Every other end -- what it
/// decides by unread, logind or the bus failing it, a crash, a kill -- is
/// a failure, which starts nothing, and after which systemd starts it again
/// ([`RESTARTER_RECOVERY`]) where its condition still holds.
///
/// No root's: it reads what any account may -- the reasons and the
/// update's settings, each readable by all, logind's
/// sessions and inhibitors -- as an account of its own,
/// [`RESTART_ACCOUNT`], since Debian's system bus closes a user of the
/// moment's connection as the networks check found ([`NETWORKS_ACCOUNT`]).
/// So it asks nothing of logind or of systemd's manager it could not as
/// anybody: root on the system bus could ask systemd's manager for
/// anything. It sees the machine's `/run`, as the networks check does --
/// the unit module shows the bus in a `/run` of a unit's own to a case of
/// root's alone, and what an account of its own may reach there is
/// anybody's; local sockets alone, in a network namespace of its own,
/// writing nothing; the first of a PID namespace of its own, so that a
/// stop -- a shutdown's among them -- ends it by `SIGKILL` at once, which
/// no oneshot counts a success, and starts nothing.
///
/// Under its own `AppArmor` profile, enforced (roadmap M4.9; the
/// coordinator's ruling of 2027-01-01): loaded by the one loader of the
/// machine's enforced profiles before it starts, attached without `-`,
/// so that it never runs unconfined, and granting what it reads beside
/// the bus and no more ([`restarter_reads`]) -- no capability, nothing
/// written but its own temporary files and the mark that it waits.
///
/// That mark is the one file of a runtime directory of its own
/// ([`WAITING`]), which the program leaves as it begins and systemd
/// removes at each of the unit's ends -- a failure, a kill, a start
/// refused before the program ran, as one for want of its profile -- so
/// that the report says of a version written whether anything waits for
/// its restart ([`reporter`]; the coordinator's choice A of 2027-01-01).
fn restarter(clustered: bool) -> Service {
    let mut program = ProgramManifest::new(
        name_of(RESTARTER, ".service"),
        "Wait for the moment this machine starts again, as its person or its inhibitors allow",
    )
    .running(&[PROGRAM, "restart"])
    .reaching(Network::Unix);
    program.kind = Kind::Oneshot;
    program.user = User::Fixed(RESTART_ACCOUNT.to_owned());
    program.pids = Pids::Own;
    program.restart = Restart::Recovering(RESTARTER_RECOVERY);
    program.directories.runtime =
        vec![directory_of(WAITING).trim_start_matches("/run/").to_owned()];
    // What it reads beside the bus, said here so that its profile,
    // enforced, grants it and nothing more (decision 0411).
    program.readable = restarter_reads();
    program.apparmor = atomos_program_manifest::Enforcement::Enforced;
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.conditions = vec![("ConditionDirectoryNotEmpty".to_owned(), RESTART.to_owned())];
    service.then_starts =
        Some(name_of(if clustered { ADMISSION } else { REBOOT }, ".service").to_owned());
    service
}

/// The waits before the restart's wait is started again after a failure
/// (M9.63): a minute after the first -- a crash, a kill, logind or the bus
/// failing the run, which the program keeps no pause of its own for --
/// growing to 16 minutes where it fails again and again -- what it decides
/// by unread, said at each start -- and never given up, so that no version
/// written is left unrun by a run that ended. Each start warns a person
/// anew: a restart past its deadline comes a minute and a quarter of an
/// hour after a single failure, and later by each further one.
const RESTARTER_RECOVERY: Recovery = Recovery {
    first: "1min",
    steps: 4,
    last: "16min",
};

/// What the restart's wait reads beside logind on the system bus, each
/// said in its manifest, which its profile, enforced, grants and no more
/// (decision 0411): the reasons the updater left ([`RESTART`]), whose
/// presence starts it; the update's settings
/// (`atomos_update::settings::FILE`), which say how the machine
/// restarts; and the peak of its own memory, which it says as it ends
/// ([`restarter_peak`]).
fn restarter_reads() -> Vec<String> {
    vec![
        RESTART.to_owned(),
        atomos_update::settings::FILE.to_owned(),
        restarter_peak(),
    ]
}

/// Where the kernel keeps the peak of the restart's wait's memory, which
/// the program reads by the group `/proc/self/cgroup` names
/// (`atomos_peer::peak`): its unit's group, in the agents' slice beneath
/// the base's ([`Layer::Agent`]). With `-`: a kernel without the file
/// starts it all the same, and the program says no peak.
fn restarter_peak() -> String {
    format!(
        "-/sys/fs/cgroup/{}/{}/{RESTARTER}/memory.peak",
        atomos_config::layers::BASE,
        Layer::Agent.slice()
    )
}

/// The unit that starts the machine again where the updater decided it
/// (decisions 0067 and 0098): the `OnSuccess=` of the restart's wait
/// ([`restarter`]) -- on a server of a site's cluster, of its admission --
/// and wanted by the target the trial's reason reaches ([`trial_restart`]),
/// running nothing -- systemd starts the machine again as it succeeds --
/// and started on a condition of systemd's alone, that a reason is in
/// [`RESTART`]. A writer that refused, a version not on trial, leave none,
/// and it is skipped; so is a wait whose reason a later push took away.
fn reboot() -> Service {
    let mut program = of_root(
        name_of(REBOOT, ".service"),
        "Start this machine again where the updater left a reason to",
    );
    program.succeeding = Succeeding::Restarts;
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.conditions = vec![("ConditionDirectoryNotEmpty".to_owned(), RESTART.to_owned())];
    service
}

/// The unit that reads the boot's identifier and the TPM's clock before each
/// writer's pass, for the velocity brake (decision 0097), and keeps the
/// ledger's anchor in the TPM
/// (`atomos_cryptography::tpm_policy::nv::NvIndex::LedgerAnchor`): a oneshot
/// that does not stay active, so that each writer started starts it again, and
/// requires it.
///
/// Its first command, `atomos-update brake clock`, reads the TPM's clock
/// through `atomos_cryptography::tpm` and leaves it beside the boot's
/// identifier systemd hands it (`%b`): a TPM that does not answer leaves the
/// boot's identifier alone, said, which the writer reads as a clock of one
/// boot; a boot not handed, or what was read not left, fails the unit.
/// Its second, `atomos-update brake anchor`, reads the
/// anchor and the record of the count it was begun at beside it through
/// `atomos-tpm`, each held to its Name, does what the ledger asks of it --
/// begins or raises it -- and leaves what it holds for the pass; a TPM that
/// refuses fails the unit, the cause said, and with it the writer's start.
/// Ordered after the TPM's resource manager's device and `tpm2.target`.
/// Nothing is waited out: a busy TPM is said, and the next pass's start
/// asks again. Started again by every writer, so never held back by
/// systemd's limit of five starts in ten seconds (`StartLimitIntervalSec=0`,
/// decision 0099 as for the hardware's reader): a writer requires it
/// (decision 0327 as amended 2026-12-28), and a start the limit refused
/// would fail an administrator's push of several in ten seconds.
fn brake_clock() -> Service {
    let directory = atomos_brake::clock::DIRECTORY;
    let mut program = reaching_the_tpm(
        of_root(
            BRAKE_CLOCK,
            "Read the boot and the TPM's clock, and keep the ledger's anchor, for the velocity \
             brake",
        ),
        directory,
    );
    program.boot_in = Some(BOOT);
    program.commands = vec![
        Command::of(&[PROGRAM, "brake", "clock"]),
        Command::of(&[PROGRAM, "brake", "anchor"]),
    ];
    // `atomos-update brake anchor` asks nothing of the clocks: what the
    // anchor is to be is the ledger's and the counter's alone.
    program.limits.time = Some("3min".to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.wants = vec!["tpm2.target".to_owned(), "dev-tpmrm0.device".to_owned()];
    service.after = vec!["tpm2.target".to_owned(), "dev-tpmrm0.device".to_owned()];
    service.starts = Starts::Unlimited;
    service
}

/// How often the velocity brake's ledger is kept ([`brake_keep`]): within
/// an hour of its period's end, as the journal is (decision 0295) -- a tenth
/// of the shortest period, a day, is 2.4 hours.
pub(super) const BRAKE_KEPT_EVERY: &str = "hourly";

/// How far each round is put off at random.
pub(super) const BRAKE_KEPT_SPREAD: &str = "5min";

/// The unit that keeps the velocity brake's ledger for `days`, the
/// project's `retention.security_evidence` (decisions 0160 and 0307):
/// `atomos-update brake keep`, a oneshot of root's as the writers are, run
/// by its timer ([`BRAKE_KEPT_EVERY`]) after the brake's clock unit read
/// the boot and the TPM's clock -- which it wants, as each writer does --
/// writing `/efi` alone, where the ledger is, and reading what the clock
/// unit left, for ten minutes at most. It reads no minimum: it keeps the
/// ledger by its own clocks, and by the time service's first answer on
/// whether the wall clock is set, asked over its interface from inside its
/// sandbox ([`asking_the_time_service`]) -- believed only with the kernel's
/// flag beside it, as what it takes away is gone for good
/// ([`believing_the_clock_for_what_cannot_be_undone`]). Where nothing can set the clock
/// (`settable`, decision 0207) it is told so (`unsettable`), and keeps what
/// no authenticated time proves old without failing.
pub(super) fn brake_keep(days: u64, settable: bool) -> Service {
    let days = days.to_string();
    let mut command = vec![PROGRAM, "brake", "keep", &days];
    if !settable {
        command.push("unsettable");
    }
    let mut program = of_root(
        BRAKE_KEEP,
        "Keep the velocity brake's ledger for the security evidence's period",
    )
    .running(&command);
    // Left out where it is not there: the brake's clock unit is wanted, not
    // required, and one that did not start left none, which the program
    // says as the reading it could not take, and why
    // (`atomos_update::machine::Machine::reading`; decision 0327 as amended
    // 2026-12-28).
    program.own_run = Some(vec![Shown::read(atomos_brake::clock::DIRECTORY)]);
    program.writable = vec!["/efi".to_owned()];
    program.limits.time = Some("10min".to_owned());
    let mut service = Service::declared(believing_the_clock_for_what_cannot_be_undone(
        asking_the_time_service(program),
    ))
    .in_layer(Layer::Agent);
    service.wants = vec![BRAKE_CLOCK.to_owned()];
    service.after = vec![BRAKE_CLOCK.to_owned()];
    service
}

/// The report's socket and the reporter it starts, one instance a
/// connection: root, reading what the writer reads -- the ESP, the minimum
/// and the verified root's identifier the kernel shows -- the reasons a
/// writer left (M9.63), the mark of the restart's wait, and, where a
/// version is written and no wait marked, the journal's files its last
/// words are read from (`atomos_update::waited`), writing nothing, for a
/// minute at most.
fn reporter(clustered: bool) -> Service {
    let name = name_of(REPORTER, "@.service");
    let mut program = of_root(
        name,
        "Say this machine's report: its version, proven or not, and its boot",
    )
    .running(&[PROGRAM, "report"]);
    // The reasons a writer left, with the version written and its
    // deadline, which the report says is pending (M9.63) -- and, on a
    // server of a cluster, which a standing said before is no word on; on a
    // server of a cluster, how its restart's admission and its look once
    // started again stand, each in its unit's runtime directory. Each left
    // out where it is not there: the report is asked at any time, before
    // the minimum's unit, a writer, a restart's admission or a rejoin ran,
    // and says what it did not find -- a minimum not read, nothing pending,
    // a standing not asked (`atomos_update::machine`'s `Floor`,
    // `atomos_update::quorum`'s `Unasked`; decision 0327 as amended
    // 2026-12-28).
    let standings = [ADMISSION_STANDING, REJOIN_STANDING]
        .into_iter()
        .map(directory_of)
        .filter(|_| clustered);
    // The restart's wait's runtime directory, which is there only while
    // the wait runs -- left out where it is not, which the report says as
    // nothing waiting -- and the journal's files in memory, where the
    // wait's last words may be before journald moved onto the pool.
    program.own_run = Some(
        [
            atomos_version_floor::DIRECTORY,
            RESTART,
            directory_of(WAITING),
            atomos_config::schema::journal::VOLATILE_DIRECTORY,
        ]
        .into_iter()
        .chain(standings)
        .map(Shown::read)
        .collect(),
    );
    // No clock: a unit of root's that asks the time service shows nothing
    // of `/run` but that socket and what the updater's units keep (section
    // 12b), and the report shows more; what holds the machine back is
    // judged with the clock not known, a release's days said by the unit
    // that says the rest once the clock is set ([`held_back`]).
    program.limits.time = Some("1min".to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.accepting = Some(Accepting {
        at: Address::Path {
            path: REPORTED_AT.to_owned(),
            account: RECEIVE_ACCOUNT.to_owned(),
        },
        connections: 4,
        answers: Answers::OverTheConnection,
        together: None,
    });
    service.after = vec![FLOOR.to_owned()];
    service
}

/// The directory a file at `path` is in.
fn directory_of(path: &str) -> &str {
    path.rsplit_once('/')
        .map_or(path, |(directory, _)| directory)
}

/// The program of a unit that asks the cluster's etcd for the updater
/// (roadmap M5.244): `atomos-update <mode>` as [`QUORUM_ACCOUNT`] -- an
/// account of its own, as how it stands is kept past its run, which a user
/// of the moment may not (§12b) -- the loopback alone -- etcd's listener
/// for HTTP clients and its client port are the loopback's -- k3s's client
/// of etcd handed as its credentials, which systemd reads, none of them
/// needed to start (a server whose k3s has not made them is refused by the
/// program, saying so), and where it says how it `stands`, in a runtime
/// directory of its own, kept past its run for the report.
fn asking_etcd(unit: &str, description: &str, mode: &str, stands: Option<&str>) -> ProgramManifest {
    let mut program =
        ProgramManifest::new(name_of(unit, ".service"), description).running(&[PROGRAM, mode]);
    program.kind = Kind::Oneshot;
    program.user = User::Fixed(QUORUM_ACCOUNT.to_owned());
    program.restart = Restart::Never;
    program.network = Network::Loopback;
    program.credentials = ETCD_CREDENTIALS
        .iter()
        .map(|(name, file)| ((*name).to_owned(), (*file).to_owned()))
        .collect();
    program.optional_credentials = ETCD_CREDENTIALS
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect();
    if let Some(standing) = stands {
        program.directories.runtime = vec![
            directory_of(standing)
                .trim_start_matches("/run/")
                .to_owned(),
        ];
        program.directories.runtime_preserved = atomos_program_manifest::Preserved::Yes;
    }
    // One start of k3s waited for, and the questions after its last look.
    program.limits.time = Some(ADMISSION_TIME.to_owned());
    program
}

/// How long the admission and the rejoin may run: the start of k3s they
/// wait for, four minutes (`atomos_etcd::turn::WITHIN`), and what follows
/// its last look -- a pause of two seconds, the members, the turn's lease
/// and its two transactions, the members' streams, and the turn given back,
/// ten seconds each at most -- within six minutes, so that systemd never
/// stops one holding the turn it would give back.
const ADMISSION_TIME: &str = "6min";

/// How often the admission may be started: five times within four
/// minutes, one start of k3s (`atomos_etcd::turn::WITHIN`), the bound of
/// its own wait. A reload starts the target the trial's reason reaches
/// anew, and so an admission that refused (decision 0148, amended
/// 2026-12-28); a storm of reloads meets this limit rather than ask the
/// cluster's etcd, and take and give back its turn, at every one. At the
/// limit systemd refuses the start (`start-limit-hit`) and does nothing
/// more -- no `StartLimitAction=` -- so the admission is never given up
/// while its reason stands: the first start asked after the four minutes,
/// a reload's or a push's, asks again; the standing stays what the last ask
/// left, which the report reads, and what it says in the journal one line
/// a change (`atomos_update::quorum::admission`).
const ADMISSION_STARTS: Starts = Starts::AtMost {
    starts: 5,
    seconds: 240,
};

/// The unit that admits a restart of a server of a site's cluster
/// (roadmap M5.244; decision 0148, amended 2026-12-26): the success of the
/// restart's wait ([`restarter`]) once its moment came, after each
/// writer's success, and wanted by the target the trial's reason reaches
/// ([`trial_restart`]) -- the trial's start again into the version before,
/// which the machine decides alone, takes no second voter either -- on
/// systemd's condition that a reason to start the machine again is
/// there; the reboot started on its own success alone -- where it is not
/// admitted, it fails, and the machine stays. Ordered after nothing of the
/// cluster's: a boot that hangs is started out of by the fallback, which a
/// rejoin waiting for that boot's completion would hold for ever; each
/// writer is ordered after the rejoin instead.
fn admission() -> Service {
    let mut program = asking_etcd(
        ADMISSION,
        "Admit a restart of this server while the cluster keeps its quorum",
        "admission",
        Some(ADMISSION_STANDING),
    );
    // Never left out: the unit starts only on systemd's condition that a
    // reason is in it, checked before any bind is made (decision 0327 as
    // amended 2026-12-28).
    program.own_run = Some(vec![Shown {
        needed: true,
        ..Shown::read(RESTART)
    }]);
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.conditions = vec![("ConditionDirectoryNotEmpty".to_owned(), RESTART.to_owned())];
    service.then_starts = Some(name_of(REBOOT, ".service").to_owned());
    service.starts = ADMISSION_STARTS;
    service
}

/// The unit that, at every start of a server of a site's cluster once k3s
/// started, puts the cluster's turn again under a lease of its own where
/// this server holds it (roadmap M5.244; decision 0148, amended
/// 2026-12-26): the turn it restarted on outlasts its trial and its rejoin
/// however long its start took. It says how it went in the journal alone,
/// and fails never -- a failed unit would fail the boot's check, and start
/// the machine out of its trial. Shown no socket of `/run`'s.
///
/// Waited for by nothing ([`Ordering::Unwaited`]): ordered after k3s, whose
/// start ends once its cluster answers, it would with systemd's default
/// dependencies hold `multi-user.target` -- and the boot's mark of good
/// after it -- until the cluster's quorum, which no start of the machine
/// waits for (decision 0148, amended 2026-12-27, Q-623). Nothing of the
/// turn waits for that mark: the rejoin, after this unit and k3s, gives
/// the turn back only once this server is back and the quorum whole. After
/// `basic.target`, which it needs.
fn renewal() -> Service {
    let mut program = asking_etcd(
        RENEWAL,
        "Hold the cluster's turn this server restarted on again, under a lease of its own",
        "renew",
        None,
    );
    program.own_run = Some(Vec::new());
    let mut service = Service::declared(program).in_layer(Layer::Agent).at_boot(
        Stage::MultiUser,
        "the cluster's turn this server restarted on is held under a lease of its own at every \
         start, however long the start took",
    );
    service.ordering = Ordering::Unwaited;
    service.after = ["basic.target", atomos_config::project::K3S_UNIT]
        .map(str::to_owned)
        .to_vec();
    service
}

/// The unit that, at every start of a server of a site's cluster once k3s
/// started and the boot is marked good, gives the cluster's turn back where
/// its member is back and the quorum whole (roadmap M5.244): a version on
/// trial may still be started out of, and holds the turn until it is
/// marked good -- a boot that does not complete gives nothing back, its
/// start out of the trial admitted with the turn it holds. Shown no socket
/// of `/run`'s.
///
/// No default dependencies: `multi-user.target`, which wants it, would be
/// ordered after it and so after `boot-complete.target` -- a cycle with
/// `systemd-boot-check-no-failures`, after the default target, on every
/// counted start, which systemd would break by dropping the check or this
/// unit (as [`raise`]). After `basic.target`, which it needs, and after the
/// renewal, so that a turn given back is not put again.
fn rejoin() -> Service {
    let mut program = asking_etcd(
        REJOIN,
        "Give the cluster's turn back once this server is back and the quorum whole",
        "rejoin",
        Some(REJOIN_STANDING),
    );
    program.own_run = Some(Vec::new());
    let mut service = Service::declared(program).in_layer(Layer::Agent).at_boot(
        Stage::MultiUser,
        "the cluster's turn is given back at every start, once this server is back and the \
         quorum whole",
    );
    service.ordering = Ordering::Unwaited;
    service.requires = ["basic.target", "boot-complete.target"]
        .map(str::to_owned)
        .to_vec();
    service.after = [
        "basic.target",
        atomos_config::project::K3S_UNIT,
        RENEWAL,
        "boot-complete.target",
        "systemd-bless-boot.service",
    ]
    .map(str::to_owned)
    .to_vec();
    service
}

/// The unit that decides whether the machine starts again where the
/// version that runs is on trial and its boot did not complete -- at once
/// for a check that failed for good, wanted by the target the unit
/// module's checks reach by their `OnFailure=` ([`check_failed`]) -- and
/// on trial and not marked good -- `systemd-bless-boot`
/// marks it once `boot-complete.target` is reached, which a failed unit
/// holds back -- and a version's UKI keeping a try: where none does, a
/// start again starts what has no try left, for ever, and the machine
/// stays, said, the unit failed. Confined, reading the firmware's variable
/// and the ESP itself (`atomos-update trial`), its decision the reason it
/// leaves last ([`leaving_a_reason`], [`TRIAL_REASON`]), which reaches
/// [`TRIAL_RESTART`] ([`trial_restart`]) and with it [`REBOOT`] -- or on a
/// server of a site's cluster that takes pushed versions the admission
/// first, as a writer's restart is ([`admission`]): a start again decided
/// on the machine alone takes no second voter either (decision 0148,
/// amended 2026-12-26). With `atomos-trial-generator` and its drop-in for a
/// unit that stops the machine, a version that never completes a boot runs
/// out of tries (decision 0067).
///
/// Active once it ran (`RemainAfterExit=yes`), and starting nothing by its
/// own success: systemd 257 may count `atomos-update trial` as done while it
/// still runs, and a oneshot that does not stay active is then stopped, the
/// program killed before its reason (roadmap M9.103). A check's failure
/// that starts it again finds it active after a run that ended well, and
/// its first verdict stands; a run that failed leaves it failed, and the
/// next failed check runs it again.
///
/// Ordered after `sysinit.target` and `basic.target`, as systemd's default
/// dependencies order a service, but requiring neither: a check that fails
/// before `sysinit.target` is reached -- `nftables.service`, which the
/// target wants -- starts this unit through its `OnFailure=` while the target's
/// start is still queued, and a requirement on the target would add the
/// target's start, and with it every unit it wants, to that transaction
/// again: the failed check started anew, failing and starting this unit
/// again, until its start limit. A check's first verdict stands, and its
/// one start is its only one.
fn fallback() -> Service {
    let mut program = leaving_a_reason(
        of_root(
            FALLBACK,
            "Start a version on trial again whose boot did not complete",
        )
        .running(&[PROGRAM, "trial"]),
    );
    program.kind = Kind::Standing;
    let mut service = Service::declared(program)
        .in_layer(Layer::Agent)
        .with(CHECK_FAILED, CHECKED_FALLS_BACK);
    service.ordering = Ordering::Early;
    service.after = vec!["sysinit.target".to_owned(), "basic.target".to_owned()];
    service
}

/// Why [`FALLBACK`] is wanted by [`CHECK_FAILED`].
const CHECKED_FALLS_BACK: &str =
    "a version on trial whose check of the boot's assessment failed for good falls back at once";

/// The target every check of the boot's assessment that falls back reaches
/// as it fails for good ([`CHECK_FAILED`], `Failed::FallsBack`), which
/// wants [`FALLBACK`] alone ([`fallback`]): no unit names the fallback in
/// its `OnFailure=`, so that systemd 257 never weighs which of several
/// failed checks started it -- with two failed it said "multiple trigger
/// source candidates for exit status propagation" at every start of the
/// fallback, its timer's too. Each start of the target starts the fallback
/// where it is not active: a run that ended well stands, and a run that
/// failed is run again by the next check that fails, as a check's
/// `OnFailure=` started it before (measurement
/// 0573). Nothing is ordered after it.
pub(super) const fn check_failed() -> crate::systemd::Reached<'static> {
    crate::systemd::Reached {
        name: CHECK_FAILED,
        description: "A check of the boot's assessment failed for good",
        because: "the target every check of the boot's assessment that falls back reaches as it \
                  fails, which wants the fallback alone (decision 0078)",
    }
}

/// What the minimum's units share (decision 0078): the TPM's, their
/// directory [`atomos_version_floor::DIRECTORY`], and the time service asked
/// whether the clock is set ([`asking_the_time_service`]).
fn of_the_minimum(name: &str, description: &str) -> ProgramManifest {
    asking_the_time_service(reaching_the_tpm(
        of_root(name, description),
        atomos_version_floor::DIRECTORY,
    ))
}

/// `program`, of root's, whose program asks the time service's interface
/// over its socket whether the clock is set (D-20261224-1329-4; the
/// owner's D-20261225-0926-5, the updater may always ask the time service
/// of its machine): local sockets alone, in a network namespace of its own,
/// and of `/run` one of its own, shown the interface's socket and, beside
/// it, only what the updater's own units left there
/// ([`crate::systemd::KEPT_BY_THE_UPDATER`]) -- its own directories systemd
/// mounts in it -- so that no socket of systemd's or D-Bus's is there for
/// root to reach (section 12b); and beyond `/run`, every tree where another
/// daemon keeps its state and may listen hidden whole
/// ([`crate::systemd::HIDDEN_FROM_THE_UPDATER`]), as root reaches a socket
/// by its path on a read-only mount too -- the kubelet's under `/var/lib`
/// on a server of a cluster among them -- none of which the updater reads.
/// The socket shown where it is: a machine
/// without it is told so by the program, which takes the clock as not set
/// or fails, as its judgement says. Ordered after the socket by nothing of
/// its own: the socket
/// listens before `sockets.target`, which `basic.target` and so the
/// minimum's read come after, and the raise comes after the read -- and
/// nothing new holds the start up (decision 0078, as amended 2026-12-26),
/// as the clock is asked only where the verdict needs it.
fn asking_the_time_service(mut program: ProgramManifest) -> ProgramManifest {
    program.network = Network::Unix;
    program
        .own_run
        .get_or_insert_with(Vec::new)
        .push(Shown::read(
            &atomos_time::program::Context::of_the_machine()
                .interface
                .display()
                .to_string(),
        ));
    program.hidden.extend(
        crate::systemd::HIDDEN_FROM_THE_UPDATER
            .iter()
            .map(|tree| (*tree).to_owned()),
    );
    program
}

/// `program`, whose verdict cannot be undone -- one that lets a version
/// older than one already taken run or be written, the minimum's check,
/// the raise's last step, which judges as the check does, and each push's
/// writer, or that takes the velocity brake's evidence away for its age,
/// the ledger's keeper -- granted the reading of the kernel's discipline of the clock and nothing
/// to change it ([`ClockAccess::Read`]: no `ProtectClock=`, `@clock`
/// allowed, no `CAP_SYS_TIME`): it believes the time service's word that
/// the clock is synchronised only where the kernel's flag agrees
/// (`atomos_time_interface::client::for_what_cannot_be_undone`; decision 0078 as
/// amended 2026-12-31, the coordinator's rulings on clockjudge), the flag
/// the guard against a service that faces the internet and lies. Each mode
/// such a unit starts says so (`atomos_update::program::Mode::reads_clocks`).
/// The brake's clock unit, which judges nothing by the wall clock, asks
/// nothing, and keeps `ProtectClock=yes`.
fn believing_the_clock_for_what_cannot_be_undone(mut program: ProgramManifest) -> ProgramManifest {
    program.clock = ClockAccess::Read;
    program
}

/// The unit that reads the minimum version from the TPM (decision 0078)
/// and holds the version that runs to it, one command and one process
/// (`atomos-update floor check`; roadmap M9.102): the pass an earlier run
/// left taken away; the counter and the record of the last version marked
/// good beside it read through `atomos-tpm`, each held to its Name, once --
/// defining, counting and writing nothing, as atomos Setup defined both and
/// counted the counter -- and what it read, or why not, left for what
/// comes after; then the version that runs held to it, its pass left on a
/// passing verdict alone, which `boot-complete.target` asserts (roadmap
/// M9.101), the clock asked of the time service by the program itself
/// where its verdict needs it and only there -- a version of an earlier day
/// than the minimum, followed two minutes at most
/// ([`atomos_version_floor::CLOCK_PATIENCE`]), asked once where nothing can
/// set it (`settable`, [`clock_said`]) -- so that a version of the
/// minimum's day or later is held at once and its trial completes without
/// a clock (decision 0078, as amended 2026-12-26); a version on trial
/// falling back where it is below the minimum or no clock was set to tell
/// a minimum ahead by -- a check of `boot-complete.target`, which the
/// updates module makes it, ordered there after the TPM's device
/// (`FLOOR_CHECKED`); staying active once it ran. Its program says itself
/// that its act is done ([`Kind::Act`], roadmap M24.107): `READY=1`, heard
/// by the manager, once its verdict passed and its pass is left, and never
/// otherwise -- so that systemd counting the check done while it still
/// runs (roadmap M24.79) fails its start (`Result=protocol`), the version
/// not marked good and the fallback started, where a oneshot's start would
/// pass in silence. The program asks the time service's interface whether
/// the clock is set, from inside the sandbox ([`asking_the_time_service`]),
/// and believes it set only where the kernel's flag agrees
/// ([`believing_the_clock_for_what_cannot_be_undone`]), with no capability.
fn floor(settable: bool) -> Service {
    let mut program = believing_the_clock_for_what_cannot_be_undone(of_the_minimum(
        FLOOR,
        "Read this machine's minimum version from its TPM",
    ))
    .program(
        &atomos_programs::UPDATE,
        &["floor", "check", clock_said(settable)],
    );
    program.kind = Kind::Act;
    program.limits.time = Some(format!("{FLOOR_TIMEOUT}s"));
    // Of `/run`, which a program that says its act done sees one of its own
    // of (decision 0327), the time service's interface alone beside the
    // notify socket ([`asking_the_time_service`]): the wait for the clock
    // is the interface's, which says each change of the clock as it comes.
    Service::declared(program).in_layer(Layer::Agent).at_boot(
        Stage::MultiUser,
        "the version that runs is held to the minimum the TPM keeps at every start",
    )
}

/// The unit that raises the minimum version to the version marked good
/// (decision 0078), the clock set -- the time service followed five
/// minutes at most (`atomos-update floor clocked <clock>`,
/// [`atomos_version_floor::RAISE_CLOCK_PATIENCE`], asked once where nothing
/// can set it, `settable`), inside the sandbox as the minimum's read asks
/// it, a pass skipped where it is not set, and the unit failed where the
/// service would not say -- after `boot-complete.target`, so that no trial
/// waits for it -- and the rest of its time to spare: the record of the
/// last version marked good beside it first, in the TPM as well
/// (`atomos-update floor record`, decision 0094), where nothing else keeps
/// it from one start to the next, then the counter (`atomos-update floor
/// raise`), each through `atomos-tpm`. Marked good on this
/// boot, or never on trial, as `atomos-update marked-good` reads the boot's
/// assessment, confined -- the firmware's variables read through the
/// read-only `/sys` `ProtectKernelTunables=` leaves, the ESP through the
/// read-only `/efi` -- a version on trial raises nothing, and where the
/// assessment cannot be read, the unit fails, said at an alert's priority,
/// rather than skip as on trial: a minimum never raised and nobody told
/// would be no minimum.
///
/// A pass the clock skipped leaves the raise outstanding: after every
/// pass, however it ended -- `ExecStopPost=`, which systemd runs after a
/// skip too -- `atomos-update floor outstanding <clock>` says so, a
/// warning, while the clock is not set and the version marked good is of a
/// later day than the minimum, with what makes it happen as the
/// configuration says it: the clock as it comes (`settable`), or a time
/// source the configuration does not give it (`unsettable`). And the clock that comes later starts it again in the same
/// start: wanted by the target the time service's word that the clock is
/// synchronised reaches (`atomos_config::schema::time::SYNCHRONISED_TARGET`),
/// once -- with no new privilege, as its waiter's success starts it. The minimum's
/// read it needs, never starts: `Requisite=`, so that a read that failed at
/// boot -- its verdict final, its fallback started -- is not run again by
/// the clock's later start, which fails at once instead; at boot, in the
/// one transaction with the read, it waits for the read as `Requires=`
/// would (measurement 0415).
///
/// No default dependencies: `multi-user.target`, which wants it, would be
/// ordered after it and so after `boot-complete.target` -- a cycle with
/// `systemd-boot-check-no-failures`, after the default target, on every
/// counted start. After `basic.target` through the minimum's read.
fn raise(settable: bool) -> Service {
    // Its last step, `floor held`, judges the version that runs by the
    // minimum it raised as the minimum's check does, and where that
    // verdict needs the clock, believes the time service's word only with
    // the kernel's flag beside it: the flag read, as the check reads it.
    let mut program = believing_the_clock_for_what_cannot_be_undone(of_the_minimum(
        RAISE,
        "Raise this machine's minimum version to the version marked good",
    ));
    program.commands = vec![
        Command::of(&[PROGRAM, "floor", "record"]),
        Command::of(&[PROGRAM, "floor", "raise"]),
        Command::of(&[PROGRAM, "floor", "held", clock_said(settable)]),
    ];
    // Active once it ran (`RemainAfterExit=yes`): the clock's target,
    // started again -- as a path unit's reload started it, seven of ten
    // reloads in measurement 0415, or as its waiter is started again by
    // hand -- starts what it wants anew where that is inactive, and a raise
    // that ran would run again at each one, to its start limit. A pass its
    // condition skipped stays inactive, for the clock to start.
    program.kind = Kind::Standing;
    program.stop_after = vec![vec![
        PROGRAM.to_owned(),
        "floor".to_owned(),
        "outstanding".to_owned(),
        // What makes a raise held back happen, as the configuration says
        // it: the clock as it comes, or a time source it does not have.
        clock_said(settable).to_owned(),
    ]];
    program.limits.time = Some(format!("{RAISE_TIMEOUT}s"));
    let mut service = Service::declared(program)
        .in_layer(Layer::Agent)
        .at_boot(
            Stage::MultiUser,
            "each start raises the minimum version to the version marked good, after the start is \
             complete, so that no trial waits for it",
        )
        .with(
            atomos_config::schema::time::SYNCHRONISED_TARGET,
            "a raise the clock held back runs once the clock is synchronised",
        );
    service.ordering = Ordering::Unwaited;
    service.requisite = vec![FLOOR.to_owned()];
    service.after = vec![
        FLOOR.to_owned(),
        "boot-complete.target".to_owned(),
        "systemd-bless-boot.service".to_owned(),
    ];
    // Its condition's wait for the clock ends by its own time or the clock
    // set, never by the clock's keeper stopping: nothing binds the raise to
    // the keeper, and the wait watches the keeper's directory anew where it
    // is made again. A restart asked while the wait runs -- as
    // `updates:clock_wait_unprivileged` asks one, the keeper stopped, to
    // find the wait among its processes (realuse-r11-10) -- stops it by
    // `SIGKILL`, the first process of a PID namespace of its own that
    // answers no `SIGTERM` (`crate::systemd`'s `stopping`): that run fails
    // with result `signal`, as systemd records a step its stop killed, and
    // the run it starts waits its whole patience again. A pass its condition
    // skips records no failure (`exec-condition`), and the layers' claims
    // count it as the base kept serving.
    service.run_if = vec![
        Command::of(&[PROGRAM, "marked-good"]),
        Command::of(&[PROGRAM, "floor", "clocked", clock_said(settable)]),
    ];
    service
}

/// The unit that reads the hardware the machine has and records it in
/// [`atomos_hardware::inventory::RECORDED`] for the writer, which it is
/// shown read-only, then holds it to the floor the image carries
/// (`atomos-update hardware`, decision 0099 as amended 2026-12-26, Q-513): the writer sees neither the
/// machine's network interfaces, which its own network namespace hides,
/// nor the inventory whole. At every start -- a reader's fault, or Secure
/// Boot turned off, said at the highest priority on every machine, pushed
/// to or not -- and again before each of the writer's instances, never
/// held back by systemd's limit of five starts in ten seconds. After the
/// minimum's unit, whose record names the version that runs; `ProcSubset=pid`
/// kept, as the processor's capabilities are read with CPUID, and the
/// kernel's command line -- whether it was started with `mitigations=off`,
/// which decides a processor's flaw the kernel says -- is handed to it by
/// its manager, read from `/proc/cmdline` as it starts it
/// ([`atomos_hardware::vulnerability::COMMAND_LINE_HANDED`]); in the machine's
/// network namespace, whose interfaces it lists and never opens, with no
/// socket at all.
fn hardware() -> Service {
    let mut program = of_root(
        HARDWARE,
        "Record the hardware this machine has, and hold it to its floor",
    )
    .running(&[PROGRAM, "hardware"])
    .reaching(Network::Interfaces);
    program.directories.runtime = vec![HARDWARE_RECORDED.trim_start_matches("/run/").to_owned()];
    program.directories.runtime_preserved = atomos_program_manifest::Preserved::Yes;
    program.proc_reads = vec![atomos_hardware::vulnerability::COMMAND_LINE.to_owned()];
    program.credentials = vec![(
        atomos_hardware::vulnerability::COMMAND_LINE_HANDED.to_owned(),
        atomos_hardware::vulnerability::COMMAND_LINE.to_owned(),
    )];
    let mut service = Service::declared(program).in_layer(Layer::Agent).at_boot(
        Stage::MultiUser,
        "a reader's fault or Secure Boot turned off is said at every start, on every machine",
    );
    service.after = vec![FLOOR.to_owned()];
    service.starts = Starts::Unlimited;
    service
}

/// The unit that says what holds the machine back from its updates
/// (`atomos-update held-back`, decision 0067 as amended 2026-12-30, Q-383):
/// a pin, a version that did not start here, a line of the refused list,
/// the version that runs below its floor, an expired release, an older
/// version chosen at the menu -- each into the journal, which the machine
/// ships to its project's receiver where it has one. At every start, after
/// the minimum's read, whose record it judges the floor by, and after
/// `boot-complete.target`, so that no trial waits for it or fails by it --
/// and with no default dependencies, as the raise, for the same cycle; its
/// exit where something holds the machine back, [`HELD_BACK_STATUS`], a
/// success. And again once the clock is set, by the target the time
/// service reaches once it says so, so that an expired release, judged by a clock
/// its keeper set alone, is said in the start it is found in. Inactive
/// once it ran, unlike the raise: the clock's target, which systemd starts
/// anew on most reloads (measurement 0415), starts it again then, and what
/// still holds the machine back is said again -- each state is to be said
/// whenever it holds, and a reload is a moment one may have come in, a
/// `loader.conf` laid or a variable set; a run reads and says, nothing
/// more, so it has no start limit. Reading what
/// the writer reads -- the ESP, the firmware's variables, the minimum's
/// directory, the verified root -- and writing nothing.
fn held_back() -> Service {
    let mut program = of_root(
        HELD_BACK,
        "Say what holds this machine back from its updates",
    )
    .running(&[PROGRAM, "held-back"]);
    program.declared_status = Some(HELD_BACK_STATUS);
    // The minimum's directory left out where it is not there: its unit
    // that did not run left none, which that unit's own failure says.
    program.own_run = Some(vec![Shown::read(atomos_version_floor::DIRECTORY)]);
    // The clock as the time service says it stands, its first answer: what
    // it says can be undone, so the kernel's flag is not read beside it.
    let mut program = asking_the_time_service(program);
    program.limits.time = Some("1min".to_owned());
    let mut service = Service::declared(program)
        .in_layer(Layer::Agent)
        .at_boot(
            Stage::MultiUser,
            "what holds the machine back from its updates is said at every start (Q-383)",
        )
        .with(
            atomos_config::schema::time::SYNCHRONISED_TARGET,
            "an expired release is judged by a clock its keeper set, and said once it is",
        );
    service.ordering = Ordering::Unwaited;
    service.after = vec![
        "basic.target".to_owned(),
        FLOOR.to_owned(),
        "boot-complete.target".to_owned(),
    ];
    service.starts = Starts::Unlimited;
    service
}

/// The unit that checks at every start that the version's own
/// administration and update networks come up, as NetworkManager says it
/// (`atomos-update networks held <networks>`, REQ-UPDATE-247): `networks`
/// each `<network>:<uuid>` of its profile, apart by commas. Its own account
/// ([`NETWORKS_ACCOUNT`]: Debian's system bus refuses a user of the
/// moment), with no capability, local sockets alone -- the system bus, over
/// which it asks NetworkManager and nothing else -- and nothing to write.
/// After NetworkManager, never after `network-online.target`: what it
/// judges is NetworkManager's word of each network, not the network's
/// answer, and a network that never answers holds no boot (REQ-UPDATE-242).
/// No default dependencies, so that `multi-user.target`, which wants it,
/// waits not for it, and after `basic.target`: only `boot-complete.target`,
/// which a version on trial waits for, waits for its verdict -- up to its
/// bound where a cable is out or a card away
/// (`atomos_update::networks::PATIENCE`, 20 s), with room for its
/// questions. A oneshot that stays active: its failure is the boot's.
pub(super) fn networks(networks: &str) -> Service {
    let mut program = ProgramManifest::new(
        name_of(NETWORKS, ".service"),
        "Check that this version's administration and update networks come up",
    )
    .running(&[PROGRAM, "networks", "held", networks])
    .reaching(Network::Unix);
    program.kind = Kind::Standing;
    program.user = User::Fixed(NETWORKS_ACCOUNT.to_owned());
    program.restart = Restart::Never;
    program.limits.memory = Some("64M".to_owned());
    program.limits.tasks = Some(4);
    program.limits.time = Some("2min".to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Agent).at_boot(
        Stage::MultiUser,
        "a version's own administration and update networks are checked at every start, as a \
         version on trial is judged by them",
    );
    service.ordering = Ordering::Unwaited;
    service.after = vec![
        "basic.target".to_owned(),
        "dbus.service".to_owned(),
        "NetworkManager.service".to_owned(),
    ];
    service.requires = vec!["basic.target".to_owned()];
    service
}

/// The word that tells `atomos-update floor check`, `floor held`, `floor
/// clocked` and `floor outstanding` whether something can set the
/// machine's clock, as the configuration has it (`settable`,
/// [`atomos_config::schema::time::settable`]):
/// [`atomos_version_floor::SETTABLE`] or [`atomos_version_floor::UNSETTABLE`]
/// -- where nothing can, the program asks the time service once, its first
/// answer: the service, given every server the project names, those this
/// machine has no way to among them, would say only that the clock is not
/// set yet.
fn clock_said(settable: bool) -> &'static str {
    if settable {
        atomos_version_floor::SETTABLE
    } else {
        atomos_version_floor::UNSETTABLE
    }
}

#[cfg(test)]
mod tests;
