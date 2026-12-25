// SPDX-License-Identifier: Apache-2.0

//! The units of `atomos-update` (decisions 0067, 0078, 0097, 0098, 0099),
//! each written through the unit module under the baseline every unit of
//! atomos's carries (§12): the receiver's socket an administrator's
//! `atomos publish` reaches and the receiver it starts, each slot's socket
//! the receiver hands a pushed version to and the writer it starts, the
//! report's socket and its reporter, the velocity brake's clock -- where
//! versions are pushed -- and on every machine an administrator signs
//! versions for, the fallback and its deadline, the reboot, the minimum's
//! two and the hardware's. Those of root's run as
//! the unit module's case [`Root::Update`]: each to its end, alone in a PID
//! namespace of its own, with no capability and local sockets alone.

use atomos_config::layers::Layer;
use atomos_config::schema::update::{
    ADMISSION, ADMISSION_STANDING, BRAKE_CLOCK, BRAKE_KEEP, ETCD_CREDENTIALS, FALLBACK,
    FALLBACK_TIMER, FLOOR, HARDWARE, PROGRAM, QUORUM_ACCOUNT, RAISE, RAISE_TIMEOUT, REBOOT,
    RECEIVE_ACCOUNT, RECEIVE_PORT, RECEIVER, RECEIVER_CONNECTIONS, RECEIVER_KEY, RECEIVING, REJOIN,
    REJOIN_STANDING, RENEWAL, REPORTED_AT, REPORTER, RESTART, SLOTS, SOCKETS, TAKE_REFUSED,
    TRIAL_WINDOW, pushed_at, writer,
};
use atomos_config::schema::vault::{GIVE, KEYRING_UNIT};
use atomos_hardware::inventory::RECORDED as HARDWARE_RECORDED;
use atomos_program_manifest::{
    Command, DevSeen, Device, Kind, Network, Pids, ProgramManifest, Restart, Root, Shown, Stopped,
    Succeeding, User,
};

use crate::systemd::{Accepting, Address, Answers, Deadline, Service, Starts};

/// The variable the velocity brake's clock is handed the boot's identifier
/// in ([`ProgramManifest::boot_in`]).
const BOOT: &str = "ATOMOS_BOOT";

/// The memory one instance of the receiver may take: the program, OpenSSL
/// and a piece of a file in flight are a few megabytes; a connection that
/// makes it take more is cut, and no other's is.
const RECEIVER_MEMORY: &str = "64M";

/// The tasks one instance of the receiver may run: it runs one, and starts
/// none.
const RECEIVER_TASKS: u32 = 4;

/// How long a push's writer and the receiver relaying it may run: a day,
/// the free slot without a version meanwhile.
const A_PUSH: &str = "1d";

/// The updater's services where the machine `pushed` -- versions pushed,
/// not taken by stick alone -- but the timed one that keeps the brake's
/// ledger ([`brake_keep`]), which its timer writes; and where something it
/// reaches can set its clock (`settable`): where nothing can, the minimum's
/// read and the raise ask the time service once, its first answer
/// ([`clock_said`]). On a server of a site's cluster, `clustered`, a
/// restart into a version written -- or the trial's into the version before
/// -- is admitted first, a start holds the cluster's turn it restarted on
/// again, and gives it back once marked good (roadmap M5.244).
pub(super) fn services(pushed: bool, settable: bool, clustered: bool) -> Vec<Service> {
    let mut services = Vec::new();
    if pushed {
        services.push(receiver());
        services.extend(SLOTS.into_iter().map(|slot| slot_writer(slot, clustered)));
        services.push(brake_clock());
        services.push(reporter(clustered));
        if clustered {
            services.push(admission());
            services.push(renewal());
            services.push(rejoin());
        }
    }
    services.push(fallback(pushed && clustered));
    services.push(reboot());
    services.push(floor(settable));
    services.push(raise(settable));
    services.push(hardware());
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
/// where it does, it leaves its reason in [`RESTART`], its runtime
/// directory, kept past its run, and once it succeeded systemd starts
/// [`REBOOT`], which starts the machine again where a reason is there and
/// is skipped by its condition where none is.
fn deciding_a_restart(mut program: ProgramManifest) -> Service {
    program.directories.runtime = vec![RESTART.trim_start_matches("/run/").to_owned()];
    program.directories.runtime_preserved = true;
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.then_starts = Some(REBOOT.to_owned());
    service
}

/// A command run by `/bin/sh`.
fn shell(script: &str) -> Command {
    Command::of(&["/bin/sh", "-c", script])
}

/// What the units that reach the TPM share: its resource manager their one
/// device -- `/dev/tpmrm0`, which Debian's `tpm-udev` gives the group `tss`
/// (0660), opened as its member rather than by a capability that passes
/// every file's mode -- named to `tpm2-tools`, leaving what they read in
/// `directory` of `/run`, kept past their run for the writer, which is
/// shown it read-only.
fn reaching_the_tpm(mut program: ProgramManifest, directory: &str) -> ProgramManifest {
    program
        .environment
        .insert("TPM2TOOLS_TCTI".to_owned(), "device:/dev/tpmrm0".to_owned());
    program.devices = vec![Device::Tpm];
    program.groups = vec!["tss".to_owned()];
    program.directories.runtime = vec![directory.trim_start_matches("/run/").to_owned()];
    program.directories.runtime_preserved = true;
    program
}

/// The receiver and its socket (decision 0098): on [`RECEIVE_PORT`], open
/// on the networks `updates.reachable_from` says alone (the firewall's
/// opening), as many at once as [`RECEIVER_CONNECTIONS`] says. The receiver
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
fn receiver() -> Service {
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
        path: SOCKETS.to_owned(),
        needed: true,
    }]);
    program.directories.runtime = vec![RECEIVING.trim_start_matches("/run/").to_owned()];
    program.directories.runtime_preserved = true;
    program.limits.time = Some(A_PUSH.to_owned());
    program.limits.memory = Some(RECEIVER_MEMORY.to_owned());
    program.limits.tasks = Some(RECEIVER_TASKS);
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.accepting = Some(Accepting {
        at: Address::Port {
            port: RECEIVE_PORT,
            per_source,
        },
        connections,
        answers: Answers::InTheJournal,
    });
    // The key it answers with is the vault's, which the keyring gives.
    service.after = vec![KEYRING_UNIT.to_owned()];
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
/// ([`asking_the_time_service`]). After the
/// hardware the machine has is read again, which it holds a version to,
/// and the boot and the TPM's clock for the velocity brake
/// (decision 0097) -- wanted, not required: a push without them counts no
/// time as gone, and says so. The machine started again into what it
/// wrote by [`REBOOT`], on the reason it left ([`deciding_a_restart`]) --
/// a refusal ends [`TAKE_REFUSED`], a success too, and leaves none.
///
/// Root's, alone in a PID namespace of its own, killed at once at a stop,
/// for a day at most; its slot's two partitions -- not the other slot's,
/// nor the disk, whose table no update writes -- its one device, on a
/// read-only `/dev`; of `/run` an empty one, with what the units before it
/// left read-only, the time service's socket and its reason's directory;
/// `/efi` the one path it writes.
fn slot_writer(slot: &'static str, clustered: bool) -> Service {
    let name = name_of(&writer(slot), "@.service").to_owned();
    let mut program = of_root(
        &name,
        &format!("Write a version an administrator pushes into slot {slot}"),
    )
    .running(&[PROGRAM, "take", slot]);
    program.refused_status = Some(TAKE_REFUSED);
    program.devices = vec![Device::Slot(slot)];
    program.dev = DevSeen::ReadOnly;
    program.stopped = Stopped::AtOnce;
    program.own_run = Some(
        crate::systemd::KEPT_BY_THE_UPDATER
            .into_iter()
            .map(|path| Shown {
                path: path.to_owned(),
                needed: false,
            })
            .collect(),
    );
    program.writable = vec!["/efi".to_owned()];
    program.limits.time = Some(A_PUSH.to_owned());
    // What it wrote and held at most, said as it stops: the one account
    // of a writer the reboot after it leaves (measurement 0240).
    program.limits.io_counted = true;
    let mut service = deciding_a_restart(asking_the_time_service(program));
    // On a server of a cluster, the restart admitted first, which starts
    // the reboot on its own success (roadmap M5.244).
    if clustered {
        service.then_starts = Some(ADMISSION.to_owned());
    }
    service.accepting = Some(Accepting {
        at: Address::Path {
            path: pushed_at(slot),
            account: RECEIVE_ACCOUNT.to_owned(),
        },
        connections: 1,
        answers: Answers::OverTheConnection,
    });
    service.wants = vec![HARDWARE.to_owned(), BRAKE_CLOCK.to_owned()];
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

/// The unit that starts the machine again where the updater decided it
/// (decisions 0067 and 0098): each writer's and the fallback's
/// `OnSuccess=`, running nothing -- systemd starts the machine again as it
/// succeeds -- and started on a condition of systemd's alone, that a reason
/// is in [`RESTART`]. A writer that refused, a version not on trial, leave
/// none, and it is skipped.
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

/// The unit that reads the boot's identifier and the TPM's clock before
/// each writer's pass, for the velocity brake (decision 0097), and keeps the
/// ledger's anchor in the TPM ([`atomos_image::floor::LEDGER_ANCHOR`]): a
/// oneshot that does not stay active, so that each writer started starts it
/// again.
///
/// Its first command reads the clocks and never fails: a TPM that does not
/// answer leaves the boot's identifier alone, which the writer reads as a
/// clock of one boot. Its second, which may fail without failing the unit,
/// reads the anchor where the TPM holds one, and the record of the count it
/// was begun at beside it -- defining nothing -- asks the program what the
/// ledger wants of it (`atomos-update brake anchor`) and does that: `begin`,
/// the record reset, the counter defined and counted once, and the record
/// filled with its count; a count, the record filled where it is not yet,
/// and the counter raised to that count, one above the last, and read again;
/// `none`, nothing ([`atomos_image::floor::first`]). No TPM device leaves the
/// refusal recorded at once, rather than tried for. Up to seven steps of ten
/// seconds' tries -- the counter and the record peeked; read, the record
/// read, written and read again; raised -- each sleeping 15 s at most, and
/// what reads them.
fn brake_clock() -> Service {
    use atomos_image::floor::{
        ANCHOR_PATIENCE, COUNT, FAILED, PUBLIC, UNDEFINED, anchor_peek_commands,
        anchor_raise_commands, anchor_read_commands,
    };
    let directory = atomos_brake::clock::DIRECTORY;
    let anchor = atomos_brake::clock::ANCHOR;
    let sense = atomos_brake::clock::sense_commands(directory, &format!("\"${BOOT}\""));
    let read = anchor_read_commands(anchor, ANCHOR_PATIENCE);
    let raise = anchor_raise_commands(anchor, "echo \"$what\"", ANCHOR_PATIENCE);
    let anchored = format!(
        "mkdir -p {anchor}; \
         if [ ! -e /dev/tpmrm0 ]; then \
         rm -f {anchor}/{PUBLIC} {anchor}/{COUNT} {anchor}/{UNDEFINED}; printf \"reached\\n/dev/tpmrm0 is not there\\n\" >{anchor}/{FAILED}; \
         exit 0; fi; \
         {}; \
         what=$({PROGRAM} brake anchor) || what=none; \
         case \"$what\" in \
         none) ;; \
         begin) {read} ;; \
         *) {read}; {raise} ;; \
         esac",
        anchor_peek_commands(anchor, ANCHOR_PATIENCE)
    );
    let mut program = reaching_the_tpm(
        of_root(
            BRAKE_CLOCK,
            "Read the boot and the TPM's clock, and keep the ledger's anchor, for the velocity \
             brake",
        ),
        directory,
    );
    program.boot_in = Some(BOOT.to_owned());
    program.commands = vec![shell(&sense), shell(&anchored).may_fail()];
    program.limits.time = Some("3min".to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.after = vec!["tpm2.target".to_owned()];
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
/// ledger by its own clocks, asking the time service once whether the clock
/// is set ([`asking_the_time_service`]). Where nothing can set the clock (`settable`, decision 0207)
/// it is told so (`unsettable`), and keeps what no authenticated time
/// proves old without failing.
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
    program.own_run = Some(vec![Shown {
        path: atomos_brake::clock::DIRECTORY.to_owned(),
        needed: false,
    }]);
    program.writable = vec!["/efi".to_owned()];
    program.limits.time = Some("10min".to_owned());
    let program = asking_the_time_service(program);
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.wants = vec![BRAKE_CLOCK.to_owned()];
    service.after = vec![BRAKE_CLOCK.to_owned()];
    service
}

/// The report's socket and the reporter it starts, one instance a
/// connection: root, reading what the writer reads -- the ESP, the minimum
/// and the verified root's identifier the kernel shows -- and writing
/// nothing, for a minute at most.
fn reporter(clustered: bool) -> Service {
    let name = name_of(REPORTER, "@.service");
    let mut program = of_root(
        name,
        "Say this machine's report: its version, proven or not, and its boot",
    )
    .running(&[PROGRAM, "report"]);
    // On a server of a cluster, how its restart's admission and its look
    // once started again stand, each in its unit's runtime directory; and
    // the reasons a writer left, which a standing said before is no word on.
    let standings = [ADMISSION_STANDING, REJOIN_STANDING]
        .into_iter()
        .map(directory_of)
        .chain([RESTART])
        .filter(|_| clustered);
    program.own_run = Some(
        std::iter::once(atomos_image::floor::DIRECTORY)
            .chain(standings)
            .map(|path| Shown {
                path: path.to_owned(),
                needed: false,
            })
            .collect(),
    );
    program.limits.time = Some("1min".to_owned());
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.accepting = Some(Accepting {
        at: Address::Path {
            path: REPORTED_AT.to_owned(),
            account: RECEIVE_ACCOUNT.to_owned(),
        },
        connections: 4,
        answers: Answers::OverTheConnection,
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
        program.directories.runtime_preserved = true;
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

/// The unit that admits a restart of a server of a site's cluster
/// (roadmap M5.244; decision 0148, amended 2026-12-26): each writer's
/// success, and the fallback's -- the trial's start again into the version
/// before, which the machine decides alone, takes no second voter either --
/// on systemd's condition that a reason to start the machine again is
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
    program.own_run = Some(vec![Shown {
        path: RESTART.to_owned(),
        needed: false,
    }]);
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.conditions = vec![("ConditionDirectoryNotEmpty".to_owned(), RESTART.to_owned())];
    service.then_starts = Some(REBOOT.to_owned());
    service
}

/// The unit that, at every start of a server of a site's cluster once k3s
/// started, puts the cluster's turn again under a lease of its own where
/// this server holds it (roadmap M5.244; decision 0148, amended
/// 2026-12-26): the turn it restarted on outlasts its trial and its rejoin
/// however long its start took. It says how it went in the journal alone,
/// and fails never -- a failed unit would fail the boot's check, and start
/// the machine out of its trial. Shown no socket of `/run`'s.
fn renewal() -> Service {
    let mut program = asking_etcd(
        RENEWAL,
        "Hold the cluster's turn this server restarted on again, under a lease of its own",
        "renew",
        None,
    );
    program.own_run = Some(Vec::new());
    let mut service = Service::declared(program)
        .in_layer(Layer::Agent)
        .wanted_by("multi-user.target");
    service.after = vec![atomos_config::project::K3S_UNIT.to_owned()];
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
    let mut service = Service::declared(program)
        .in_layer(Layer::Agent)
        .wanted_by("multi-user.target");
    service.early = true;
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
/// for a check that failed for good, the unit module's checks'
/// `OnFailure=` -- and on trial and not marked good -- `systemd-bless-boot`
/// marks it once `boot-complete.target` is reached, which a failed unit
/// holds back -- and a version's UKI keeping a try: where none does, a
/// start again starts what has no try left, for ever, and the machine
/// stays, said, the unit failed. Confined, reading the firmware's variable
/// and the ESP itself (`atomos-update trial`), its decision the reason it
/// leaves for [`REBOOT`] ([`deciding_a_restart`]). With
/// `atomos-trial-generator` and its drop-in for a unit that stops the
/// machine, a version that never completes a boot runs out of tries
/// (decision 0067).
///
/// On a server of a site's cluster that takes pushed versions,
/// `clustered`, the restart is admitted first, as a writer's is ([`admission`]):
/// a start again decided on the machine alone takes no second voter either
/// (decision 0148, amended 2026-12-26).
fn fallback(clustered: bool) -> Service {
    let mut service = deciding_a_restart(
        of_root(
            FALLBACK,
            "Start a version on trial again whose boot did not complete",
        )
        .running(&[PROGRAM, "trial"]),
    );
    if clustered {
        service.then_starts = Some(ADMISSION.to_owned());
    }
    service
}

/// What the minimum's units share (decision 0078): the TPM's, their
/// directory [`atomos_image::floor::DIRECTORY`], and the time service asked
/// whether the clock is set ([`asking_the_time_service`]).
fn of_the_minimum(name: &str, description: &str) -> ProgramManifest {
    asking_the_time_service(reaching_the_tpm(
        of_root(name, description),
        atomos_image::floor::DIRECTORY,
    ))
}

/// `program`, of root's, whose program asks the time service's interface
/// over its socket whether the clock is set (D-20261224-1329-4; the owner's
/// D-20261225-0926-5, the updater may always ask the time service of its
/// machine): local sockets alone, in a network namespace of its own, and of
/// `/run` one of its own, shown the interface's socket and, beside it, only
/// what the updater's own units left there -- its own directories systemd
/// mounts in it -- so that no socket of systemd's or D-Bus's is there for
/// root to reach (§12b). The socket shown where it is: a machine without it
/// is told so by the program, which judges without the clock.
fn asking_the_time_service(mut program: ProgramManifest) -> ProgramManifest {
    program.network = Network::Unix;
    program.own_run.get_or_insert_with(Vec::new).push(Shown {
        path: atomos_time::program::Context::of_the_machine()
            .interface
            .display()
            .to_string(),
        needed: false,
    });
    program
}

/// The unit that reads the minimum version from the TPM (decision 0078):
/// the record of the last version marked good made where the counter was never
/// counted, the counter defined where the TPM has none, counted where it
/// never was, and read, the record beside it -- what the TPM refused
/// recorded; the version that runs held to it (`atomos-update floor
/// held <clock>`), by the clock where the time service says it is set -- asked
/// only where the version is of a day before the minimum, and followed two
/// minutes at most ([`atomos_image::floor::CLOCK_PATIENCE`]), the program's
/// own wait inside the sandbox ([`asking_the_time_service`]) -- a version
/// on trial falling back where it is not: a version of the minimum's day
/// or later is held at once and its trial completes without a clock
/// (decision 0078, as amended 2026-12-26) -- a check of
/// `boot-complete.target`, after the TPM's device, a minute of tries
/// ([`atomos_image::floor::READ_PATIENCE`]), staying active once it ran.
/// Where nothing the machine reaches can set its clock (`settable` false),
/// the clock asked once ([`clock_said`]).
fn floor(settable: bool) -> Service {
    use atomos_image::floor::{DIRECTORY, READ_PATIENCE};
    let mut program = of_the_minimum(FLOOR, "Read this machine's minimum version from its TPM");
    program.kind = Kind::Standing;
    program.commands = vec![
        shell(&atomos_image::floor::read_commands(
            DIRECTORY,
            READ_PATIENCE,
        )),
        Command::of(&[PROGRAM, "floor", "held", clock_said(settable)]),
    ];
    // A minute of tries, two minutes for the clock where a version below
    // the minimum waits for it, and what reads them.
    program.limits.time = Some("5min".to_owned());
    let mut service = Service::declared(program)
        .in_layer(Layer::Agent)
        .wanted_by("multi-user.target");
    service.wants = vec!["tpm2.target".to_owned(), "dev-tpmrm0.device".to_owned()];
    service.after = service.wants.clone();
    service.before = vec!["boot-complete.target".to_owned()];
    service
}

/// The unit that raises the minimum version to the version marked good
/// (decision 0078), the clock set -- the time service followed five
/// minutes at most (`atomos-update floor clocked <clock>`,
/// [`atomos_image::floor::RAISE_CLOCK_PATIENCE`]), inside the sandbox as the
/// minimum's read asks it, a pass skipped where it is not set, and the unit
/// failed where the service would not say -- after `boot-complete.target`,
/// so that no trial waits for it -- five of
/// tries for the record and five for the counting, and five to spare: the
/// record of the last version marked good beside it first, in the
/// TPM as well ([`atomos_image::floor::proven`], decision 0094), where
/// nothing else keeps it from one start to the next. Marked good on this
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
/// counted start. After `basic.target` through the minimum's read. Where
/// nothing the machine reaches can set its clock (`settable` false), the
/// clock asked once ([`clock_said`]): the pass skipped at once.
fn raise(settable: bool) -> Service {
    use atomos_image::floor::{DIRECTORY, RAISE_PATIENCE};
    let mut program = of_the_minimum(
        RAISE,
        "Raise this machine's minimum version to the version marked good",
    );
    program.commands = vec![
        Command::of(&[PROGRAM, "floor", "record"]),
        shell(&atomos_image::floor::proven::record_commands(
            DIRECTORY,
            RAISE_PATIENCE,
        )),
        shell(&atomos_image::floor::raise_commands(
            DIRECTORY,
            &format!("{PROGRAM} floor raise"),
            RAISE_PATIENCE,
        )),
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
        .wanted_by("multi-user.target")
        .wanted_by(atomos_config::schema::time::SYNCHRONISED_TARGET);
    service.early = true;
    service.requisite = vec![FLOOR.to_owned()];
    service.after = vec![
        FLOOR.to_owned(),
        "boot-complete.target".to_owned(),
        "systemd-bless-boot.service".to_owned(),
    ];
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
/// kept, as the processor's capabilities are read with CPUID; in the
/// machine's network namespace, whose interfaces it lists and never opens,
/// with no socket at all.
fn hardware() -> Service {
    let mut program = of_root(
        HARDWARE,
        "Record the hardware this machine has, and hold it to its floor",
    )
    .running(&[PROGRAM, "hardware"])
    .reaching(Network::Interfaces);
    program.directories.runtime = vec![HARDWARE_RECORDED.trim_start_matches("/run/").to_owned()];
    program.directories.runtime_preserved = true;
    let mut service = Service::declared(program)
        .in_layer(Layer::Agent)
        .wanted_by("multi-user.target");
    service.after = vec![FLOOR.to_owned()];
    service.starts = Starts::Unlimited;
    service
}

/// The word that tells `atomos-update floor held`, `floor clocked` and
/// `floor outstanding`
/// whether something can set the machine's clock, as the configuration has
/// it (`settable`, [`atomos_config::schema::time::settable`]):
/// [`atomos_image::floor::SETTABLE`] or [`atomos_image::floor::UNSETTABLE`].
fn clock_said(settable: bool) -> &'static str {
    if settable {
        atomos_image::floor::SETTABLE
    } else {
        atomos_image::floor::UNSETTABLE
    }
}

#[cfg(test)]
mod tests {
    //! The units of `atomos-update` as the step that writes them leaves them
    //! (decisions 0067, 0078, 0094, 0097, 0098, 0099), read back as systemd
    //! reads a unit: each command line unquoted by systemd.service(5)'s rules
    //! for command lines, each list by systemd.unit(5)'s, the confinement held
    //! to the baseline of CONTRIBUTING section 12. The oracles that hand the
    //! units to `systemd-analyze verify` are ignored here and run by the
    //! mechanism stage.

    use std::collections::BTreeMap;

    use atomos_config::schema::Config;
    use atomos_config::schema::update::{
        ADMISSION, BRAKE_CLOCK, BRAKE_KEEP, BRAKE_KEEP_TIMER, ETCD_CREDENTIALS, FALLBACK,
        FALLBACK_TIMER, FLOOR, HARDWARE, ON_TRIAL, ON_TRIAL_NAMED, PROGRAM, Published, RAISE,
        REBOOT, RECEIVER, RECEIVER_SOCKET, REJOIN, RENEWAL, REPORT_SOCKET, REPORTER,
        RESCUED_ON_TRIAL, SLOT_RULES, SLOTS, push_socket, writer,
    };
    use atomos_modulekit::build::Build;
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::rootfs::{Content, Rootfs};
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::written::Written;

    use crate::systemd::{BOOT_CHECK, DIRECTORY};
    use crate::updates::units;
    use crate::updates::{PUSHED, Updates, units_step};

    /// The baseline of CONTRIBUTING section 12, line by line, as every unit of
    /// atomos's carries it.
    const BASELINE: &[&str] = &[
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=disconnected",
        "TemporaryFileSystem=/dev/shm:mode=1777",
        "ProtectProc=invisible",
        "ProcSubset=pid",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "RestrictSUIDSGID=yes",
        "RemoveIPC=yes",
        "RestrictRealtime=yes",
        "RestrictNamespaces=yes",
        "LockPersonality=yes",
        "SystemCallArchitectures=native",
        "SystemCallFilter=@system-service",
        "SystemCallErrorNumber=EPERM",
        "MemoryDenyWriteExecute=yes",
        "UMask=0077",
        "DevicePolicy=closed",
    ];

    /// `config` made a machine of a project that admits an administrator
    /// (decision 0098), on a network the project runs -- its own, which it
    /// provides -- its vault opened at boot and so giving the receiver its key,
    /// and versions pushed to it from that network where `reachable`; taken by
    /// stick alone, `updates.reachable_from: []`, where not.
    fn pushed_to(config: &mut Config, reachable: bool) {
        let provider = atomos_config::recommended::assembled(
            atomos_config::project::FILE,
            "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
             10\nname: office\nmachines:\n  - name: gw\n    instances: one\n",
            &[(
                "gw",
                "gw.atomos.yaml",
                "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
            )],
        )
        .expect("it assembles")
        .remove(0);
        config.networks = provider.networks;
        config.published = Some(Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
            entries: atomos_brake::kept::Kept::default(),
        });
        let written = atomos_config::project::image(
            "gw.atomos.yaml",
            "vault:\n  unlock: passphrase\nupdates: { reachable_from: [lan] }\n",
        )
        .expect("it reads");
        config.vault = written.vault;
        config.updates = written.updates;
        if !reachable {
            let defined = config.name.defined;
            config.updates = Some(atomos_yaml::Spanned::new(
                atomos_config::schema::update::Updates {
                    reachable_from: atomos_yaml::Spanned::new(Vec::new(), defined),
                },
                defined,
            ));
        }
    }

    /// The machine `gw`, signed for: a virtual machine -- whose hypervisor's
    /// clock may set its clock, so that its units wait for the clock as long
    /// as they may ([`atomos_config::schema::time::settable`]) -- where `settable`,
    /// one whose one network is its own where not; pushed to where `pushed`.
    fn machine(settable: bool, pushed: bool) -> Config {
        let source = if settable { "target: vm\n" } else { "" };
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", source).expect("it reads");
        pushed_to(&mut config, pushed);
        assert_eq!(atomos_config::schema::time::settable(&config), settable);
        assert_eq!(config.receives_pushes(), pushed);
        config
    }

    /// What the step that writes the updater's units leaves for the machine
    /// [`machine`] says, run as a build runs a step.
    fn written(settable: bool, pushed: bool) -> Rootfs {
        written_of(&machine(settable, pushed))
    }

    /// [`machine`] pushed to, its clock settable, made a server of the
    /// site's cluster `berlin`.
    fn clustered() -> Config {
        let mut config = machine(true, true);
        config.cluster = Some(atomos_config::project::Cluster {
            name: "berlin".to_owned(),
            network: "lan".to_owned(),
            network_written: false,
            members: Vec::new(),
            address: "192.168.10.2".to_owned(),
            entered: atomos_config::error::Location { line: 1, column: 1 },
            objects: String::new(),
        });
        config
    }

    /// What the step that writes the updater's units leaves for `config`.
    fn written_of(config: &Config) -> Rootfs {
        let step = units_step(config, config.published.as_ref().expect("signed for"));
        assert!(step.inputs.contains_key(PUSHED), "{:?}", step.inputs);
        let mut image = Rootfs::new();
        let (sources, written) = (Sources::new("."), Written::default());
        Updates
            .run(
                &step,
                &mut Build {
                    image: &mut image,
                    sources: &sources,
                    sandbox: &Refusing,
                    written: &written,
                },
            )
            .expect("written");
        image
    }

    /// The file at `path` in `rootfs`, as text.
    fn text(rootfs: &Rootfs, path: &str) -> String {
        String::from_utf8(
            rootfs
                .read(path)
                .unwrap_or_else(|| panic!("{path} is written"))
                .to_vec(),
        )
        .expect("text")
    }

    /// The unit `name` in the units' directory, as text.
    fn unit(rootfs: &Rootfs, name: &str) -> String {
        text(rootfs, &format!("{DIRECTORY}/{name}"))
    }

    /// What is at `path`, unresolved.
    fn link(rootfs: &Rootfs, path: &str) -> Option<Content> {
        rootfs
            .entries()
            .get(&path[1..])
            .map(|entry| entry.content.clone())
    }

    /// A link beside `file`, as `systemctl enable` makes one.
    fn beside(file: &str) -> Content {
        Content::Symlink(format!("../{file}"))
    }

    /// Whether `text` has `line`, whole.
    fn has(text: &str, line: &str) -> bool {
        text.lines().any(|written| written == line)
    }

    /// The units a list `directive` of `text` names, over all its lines:
    /// systemd.unit(5) adds each line's to the ones before.
    fn listed(text: &str, directive: &str) -> Vec<String> {
        let key = format!("{directive}=");
        text.lines()
            .filter_map(|line| line.strip_prefix(key.as_str()))
            .flat_map(str::split_whitespace)
            .map(str::to_owned)
            .collect()
    }

    /// The values of `directive` in `text`, a line each.
    fn values<'a>(text: &'a str, directive: &str) -> Vec<&'a str> {
        let key = format!("{directive}=");
        text.lines()
            .filter_map(|line| line.strip_prefix(key.as_str()))
            .collect()
    }

    /// The command lines of `directive` in `text`, each its prefixes and the
    /// words the program receives.
    fn commands(text: &str, directive: &str) -> Vec<(String, Vec<String>)> {
        values(text, directive)
            .into_iter()
            .map(command_line)
            .collect()
    }

    /// A command line as systemd.service(5) reads one: its prefixes (`-`,
    /// `+`, `@`, `:`, `!`), then words split on spaces, a word in double or
    /// single quotes taken whole, C escapes resolved, and `%%` and `$$` read
    /// as one character each. A lone `%` or `$` -- a specifier or a variable
    /// systemd would replace -- is no word written as it is meant, and fails.
    fn command_line(line: &str) -> (String, Vec<String>) {
        let rest = line.trim_start_matches(['-', '+', '@', ':', '!']);
        let prefix = line[..line.len() - rest.len()].to_owned();
        let mut chars = rest.chars().peekable();
        let mut words = Vec::new();
        loop {
            while chars.next_if_eq(&' ').is_some() {}
            let Some(first) = chars.peek().copied() else {
                break;
            };
            let quote = matches!(first, '"' | '\'').then(|| {
                chars.next();
                first
            });
            let mut word = String::new();
            loop {
                match (chars.next(), quote) {
                    (None | Some(' '), None) => break,
                    (None, Some(_)) => panic!("a quote left open: {line}"),
                    (Some(c), Some(open)) if c == open => {
                        assert!(
                            chars.peek().is_none_or(|next| *next == ' '),
                            "a word goes on past its quote: {line}"
                        );
                        break;
                    }
                    (Some('\\'), _) => word.push(unescaped(chars.next(), line)),
                    (Some(c @ ('$' | '%')), _) => {
                        assert_eq!(chars.next(), Some(c), "a lone {c} systemd replaces: {line}");
                        word.push(c);
                    }
                    (Some(c), _) => word.push(c),
                }
            }
            words.push(word);
        }
        (prefix, words)
    }

    /// The character a C escape of systemd.service(5)'s names.
    fn unescaped(escaped: Option<char>, line: &str) -> char {
        match escaped {
            Some(c @ ('\\' | '"' | '\'' | ';')) => c,
            Some('n') => '\n',
            Some('t') => '\t',
            other => panic!("an escape this reader does not resolve, {other:?}: {line}"),
        }
    }

    /// The words of a command, owned.
    fn words(argv: &[&str]) -> Vec<String> {
        argv.iter().map(|word| (*word).to_owned()).collect()
    }

    /// The words of `script` run by `/bin/sh`.
    fn shell(script: &str) -> Vec<String> {
        words(&["/bin/sh", "-c", script])
    }

    /// A command run as the unit is, inside its confinement.
    fn inside(argv: Vec<String>) -> (String, Vec<String>) {
        (String::new(), argv)
    }

    /// The units whose program asks the time service whether the clock is
    /// set (D-20261224-1329-4): the minimum's read and raise, each push's
    /// writer, and the velocity brake's keeper.
    fn asks_the_time_service(name: &str) -> bool {
        [FLOOR, RAISE, BRAKE_KEEP].contains(&name) || SLOTS.iter().any(|slot| name == writer(slot))
    }

    /// That the unit `name`, `text`, is written by atomos and carries the
    /// whole baseline, `ProtectClock=` among it -- none of the updater's
    /// reads the clock's discipline, as the time service says whether the
    /// clock is set -- with no capability.
    fn assert_confined(name: &str, text: &str) {
        assert!(text.starts_with("# Written by atomos: "), "{name}:\n{text}");
        for line in BASELINE.iter().chain(&["CapabilityBoundingSet="]) {
            assert!(has(text, line), "{name} lacks {line}:\n{text}");
        }
        assert!(!has(text, "SystemCallFilter=@clock"), "{name}:\n{text}");
        assert!(!text.contains("AmbientCapabilities"), "{name}:\n{text}");
    }

    /// Verifies: REQ-UPDATE-7. Technique: exhaustive. Oracle: specification (CONTRIBUTING
    /// section 12b: every unit of root's opens no socket of any family,
    /// `RestrictAddressFamilies=none`, or local ones alone with a `/run` of its own,
    /// `TemporaryFileSystem=/run`, and every one but the hardware's runs in a network
    /// namespace of its own).
    ///
    /// CONTRIBUTING section 12b -- a process of root's that reaches systemd's
    /// private socket or D-Bus is taken for an administrator, so a unit of
    /// root's may open a socket only where it answers or asks over one, or
    /// where its `/run` is its own: none of the updater's does but those
    /// whose program asks the time service's interface whether the clock is
    /// set (D-20261224-1329-4, D-20261225-0926-5) -- the minimum's two and
    /// each push's writer, local sockets alone, and of `/run` one of their
    /// own -- (systemd starts the machine again as one succeeds, the boot
    /// loader's variables are read inside, and the connections are handed
    /// in). Over every service the updates module writes, on each kind of
    /// machine (the clock settable or not, pushed to or not); the hardware's
    /// unit lists the machine's interfaces.
    #[test]
    fn no_unit_of_root_s_the_updater_writes_may_open_a_socket_but_with_a_run_of_its_own() {
        for (settable, pushed) in [(true, true), (true, false), (false, true), (false, false)] {
            let rootfs = written(settable, pushed);
            let mut of_root = 0;
            for (path, entry) in rootfs.entries() {
                let Content::File(bytes) = &entry.content else {
                    continue;
                };
                let text = String::from_utf8_lossy(bytes);
                if !path.ends_with(".service") || !has(&text, "User=root") {
                    continue;
                }
                of_root += 1;
                let asks = asks_the_time_service(path.rsplit('/').next().unwrap_or(path));
                assert!(
                    if asks {
                        has(&text, "RestrictAddressFamilies=AF_UNIX")
                            && has(&text, "TemporaryFileSystem=/run")
                    } else {
                        has(&text, "RestrictAddressFamilies=none")
                    },
                    "/{path}:\n{text}"
                );
                assert_eq!(
                    has(&text, "PrivateNetwork=yes"),
                    !path.ends_with(HARDWARE),
                    "/{path}:\n{text}"
                );
            }
            // The writers of the two slots, the reboot, the report, the
            // brake's clock, the fallback, the minimum's read and raise,
            // and the hardware's, where the machine is pushed to.
            assert!(
                of_root >= if pushed { 9 } else { 1 },
                "{of_root} units of root's, settable {settable}, pushed {pushed}"
            );
        }
    }

    /// Verifies: REQ-UPDATE-10, REQ-UPDATE-138, REQ-UPDATE-6. Technique: partition.
    /// Oracle: specification (decision 0098, systemd.socket(5) `Accept=yes` and the socket's
    /// owner and mode, systemd.exec(5) the streams of a socket's instance and
    /// `RuntimeDirectory=`, systemd.unit(5) `OnSuccess=`).
    ///
    /// Each slot's writer of a push, against the other's.
    ///
    /// Decision 0098 -- a push into a slot is written by a writer
    /// of that slot's own, started for a connection its socket accepts, the
    /// receiver's account's alone and one at a time; it reads the push and
    /// answers over it, reaches its own slot's two partitions and nothing else,
    /// runs nothing outside its sandbox, leaves its reason to start the
    /// machine again in a directory of its own, and starts the reboot as it
    /// succeeds. The two slots, each held to the other's absence.
    #[test]
    fn each_slot_s_writer_is_started_for_a_connection_on_a_socket_of_its_own() {
        let rootfs = written(true, true);
        for (slot, other) in [("a", "b"), ("b", "a")] {
            let name = writer(slot);
            let text = unit(&rootfs, &name);
            assert_confined(&name, &text);
            for line in [
                "PrivateNetwork=yes",
                "IPAddressDeny=any",
                "RestrictAddressFamilies=AF_UNIX",
                "BindReadOnlyPaths=-/run/atomos-time/de.ts13.atomos.Time",
            ] {
                assert!(has(&text, line), "{line}:\n{text}");
            }
            let streams: Vec<&str> = text
                .lines()
                .filter(|line| line.starts_with("Standard"))
                .collect();
            assert_eq!(
                streams,
                [
                    "StandardInput=socket",
                    "StandardOutput=socket",
                    "StandardError=journal"
                ],
                "{text}"
            );
            assert_eq!(
                commands(&text, "ExecStart"),
                [inside(words(&[PROGRAM, "take", slot]))]
            );
            assert!(commands(&text, "ExecCondition").is_empty(), "{text}");
            // A refusal a success, as the program ends it.
            assert!(has(&text, "SuccessExitStatus=3"), "{text}");
            // Nothing of the writer's runs outside its sandbox: its /run is
            // empty for every command of it (stage 3 at 0ee0371e).
            assert!(has(&text, "TemporaryFileSystem=/run"), "{text}");
            assert!(!text.contains("=+") && !text.contains("=-+"), "{text}");
            assert!(!text.contains("# Outside the sandbox"), "{text}");
            assert_eq!(
                values(&text, "DeviceAllow"),
                [
                    format!("/dev/disk/atomos/{slot} rw"),
                    format!("/dev/disk/atomos/{slot}-verity rw"),
                ],
                "{text}"
            );
            assert!(
                !text.contains(&format!("/dev/disk/atomos/{other}")),
                "{text}"
            );
            assert_eq!(listed(&text, "OnSuccess"), [REBOOT]);
            for line in [
                "RuntimeDirectory=atomos-update-restart",
                "RuntimeDirectoryPreserve=yes",
            ] {
                assert!(has(&text, line), "{line}:\n{text}");
            }
            let socket = unit(&rootfs, &push_socket(slot));
            let listens = format!("ListenStream=/run/atomos-update/push-{slot}");
            for line in [
                listens.as_str(),
                "Accept=yes",
                "SocketUser=atomos-receive",
                "SocketGroup=atomos-receive",
                "SocketMode=0600",
                "DirectoryMode=0755",
                "MaxConnections=1",
                "WantedBy=sockets.target",
            ] {
                assert!(has(&socket, line), "{line}:\n{socket}");
            }
            assert_eq!(
                link(
                    &rootfs,
                    &format!("{DIRECTORY}/sockets.target.wants/{}", push_socket(slot))
                ),
                Some(beside(&push_socket(slot)))
            );
        }
    }

    /// Verifies: REQ-UPDATE-135, REQ-PERM-60, REQ-UPDATE-141. Technique: partition.
    /// Oracle: specification (decision 0098, with systemd.socket(5) `MaxConnectionsPerSource=`
    /// and systemd.exec(5) `LoadCredential=`, `PrivatePIDs=`, `TemporaryFileSystem=`).
    ///
    /// The receiver.
    ///
    /// Decision 0098 and the review of 2026-12-16, L4 -- a
    /// connection on the receiver's port starts an instance of its own, as an
    /// account with no capability, in a network namespace with no interface but
    /// the loopback, a PID namespace of its own, of /run its sockets alone,
    /// bounded in what it takes, given the key the project made for the machine
    /// by the keyring; and a machine updated by stick alone listens for none.
    /// Each directive, and the class of `reachable_from: []`.
    #[test]
    fn the_receiver_runs_as_its_own_account_with_no_capability_on_the_connection_alone() {
        let rootfs = written(true, true);
        let socket = unit(&rootfs, RECEIVER_SOCKET);
        assert!(
            socket.contains(
                "\nListenStream=7443\nAccept=yes\nMaxConnections=16\nMaxConnectionsPerSource=4\n"
            ),
            "{socket}"
        );
        assert_eq!(
            link(
                &rootfs,
                &format!("{DIRECTORY}/sockets.target.wants/{RECEIVER_SOCKET}")
            ),
            Some(beside(RECEIVER_SOCKET))
        );
        let receiver = unit(&rootfs, RECEIVER);
        assert_confined(RECEIVER, &receiver);
        assert_eq!(
            commands(&receiver, "ExecStart"),
            [inside(words(&[PROGRAM, "receive"]))]
        );
        for line in [
            "StandardInput=socket",
            "StandardOutput=journal",
            "User=atomos-receive",
            "Group=atomos-receive",
            "After=atomos-keyring.service",
            "LoadCredential=receiver.key:/run/atomos-keyring/give",
            "PrivateNetwork=yes",
            "IPAddressDeny=any",
            "RestrictAddressFamilies=AF_UNIX",
            "PrivatePIDs=yes",
            "TemporaryFileSystem=/run",
            "BindReadOnlyPaths=/run/atomos-update",
            // Its own directory, shared by every instance and kept past
            // each: the lock of the one publication carried at a time.
            "RuntimeDirectory=atomos-update-receiving",
            "RuntimeDirectoryPreserve=yes",
            "MemoryMax=64M",
            "TasksMax=4",
            "RuntimeMaxSec=1d",
            "Restart=no",
        ] {
            assert!(has(&receiver, line), "{line}:\n{receiver}");
        }
        assert!(!receiver.contains("User=root"), "{receiver}");
        let alone = written(true, false);
        for gone in [RECEIVER, RECEIVER_SOCKET] {
            assert!(
                alone.read(&format!("{DIRECTORY}/{gone}")).is_none(),
                "{gone}"
            );
        }
    }

    /// Verifies: REQ-UPDATE-45. Technique: partition. Oracle: specification
    /// (systemd.unit(5) `SuccessAction=`, `ConditionDirectoryNotEmpty=`; measurement 0234: a
    /// unit skipped by its `ExecCondition=` triggers its `OnSuccess=`, one skipped by a
    /// condition of systemd's does not; decision 0098).
    ///
    /// The reboot and the reporter.
    ///
    /// Decisions 0067 and 0098 -- the machine is started again
    /// after a write, or a fallback, alone: by a unit that runs nothing and
    /// is started on the reason the unit that decided left, which a writer
    /// that refused and a version not on trial leave none of; the reporter
    /// reads, as root, writes nothing and reaches no device, on a socket of
    /// the receiving account's, a few connections at a time.
    #[test]
    fn the_reboot_follows_a_write_alone_and_the_reporter_reads_alone() {
        let rootfs = written(true, true);
        let reboot = unit(&rootfs, REBOOT);
        assert_confined(REBOOT, &reboot);
        for line in [
            "Type=oneshot",
            "SuccessAction=reboot",
            "ConditionDirectoryNotEmpty=/run/atomos-update-restart",
        ] {
            assert!(has(&reboot, line), "{line}:\n{reboot}");
        }
        assert_eq!(
            reboot
                .lines()
                .filter(|line| line.starts_with("Exec"))
                .collect::<Vec<_>>(),
            Vec::<&str>::new(),
            "{reboot}"
        );
        let reporter = unit(&rootfs, REPORTER);
        assert_confined(REPORTER, &reporter);
        assert_eq!(
            commands(&reporter, "ExecStart"),
            [inside(words(&[PROGRAM, "report"]))]
        );
        for line in [
            "StandardInput=socket",
            "StandardOutput=socket",
            "StandardError=journal",
            "TemporaryFileSystem=/run",
            "User=root",
            "PrivatePIDs=yes",
            "TimeoutStartSec=1min",
        ] {
            assert!(has(&reporter, line), "{line}:\n{reporter}");
        }
        for absent in [
            "ReadWritePaths",
            "DeviceAllow",
            "BindReadOnlyPaths=/dev\n",
            "=+",
        ] {
            assert!(!reporter.contains(absent), "{absent}:\n{reporter}");
        }
        let socket = unit(&rootfs, REPORT_SOCKET);
        for line in [
            "ListenStream=/run/atomos-update/report",
            "Accept=yes",
            "SocketUser=atomos-receive",
            "MaxConnections=4",
        ] {
            assert!(has(&socket, line), "{line}:\n{socket}");
        }
        assert_eq!(
            link(
                &rootfs,
                &format!("{DIRECTORY}/sockets.target.wants/{REPORT_SOCKET}")
            ),
            Some(beside(REPORT_SOCKET))
        );
    }

    /// A server of a site's cluster's restart into a version written.
    ///
    /// Requirement: roadmap M5.244 -- a member restarts into a new version
    /// only while the other voters keep the quorum without it, decided on
    /// the machine; a start gives the cluster's turn back; no new privilege
    /// but k3s's client of etcd, which systemd reads. Technique:
    /// equivalence partitioning, a server of a cluster against a machine of
    /// none. Oracle: systemd.unit(5) (`OnSuccess=`, `Condition...=`),
    /// systemd.exec(5) (`User=`, `LoadCredential=`/`SetCredential=`,
    /// `RuntimeDirectoryPreserve=`) and systemd.resource-control(5)
    /// (`IPAddressAllow=`/`IPAddressDeny=`).
    #[test]
    fn a_server_of_a_cluster_restarts_once_its_admission_succeeds_and_gives_the_turn_back() {
        let config = clustered();
        // The program told the cluster, which it asks the administrator's
        // word on the quorum for, read by its own reader.
        let published = config.published.as_ref().expect("signed for");
        let told = atomos_update::settings::read(&crate::updates::settings(&config, published))
            .expect("read");
        assert_eq!(told.cluster.as_deref(), Some("berlin"));
        let rootfs = written_of(&config);
        for slot in SLOTS {
            assert_eq!(
                listed(&unit(&rootfs, &writer(slot)), "OnSuccess"),
                [ADMISSION]
            );
        }
        let admission = unit(&rootfs, ADMISSION);
        assert_eq!(listed(&admission, "OnSuccess"), [REBOOT]);
        assert_eq!(
            commands(&admission, "ExecStart"),
            [inside(words(&[PROGRAM, "admission"]))]
        );
        let rejoin = unit(&rootfs, REJOIN);
        assert_eq!(
            commands(&rejoin, "ExecStart"),
            [inside(words(&[PROGRAM, "rejoin"]))]
        );
        assert!(
            has(
                &admission,
                "ConditionDirectoryNotEmpty=/run/atomos-update-restart"
            ),
            "{admission}"
        );
        for (text, directory) in [
            (&admission, "atomos-update-admission"),
            (&rejoin, "atomos-update-rejoin"),
        ] {
            for line in [
                "User=atomos-quorum".to_owned(),
                "IPAddressDeny=any".to_owned(),
                "IPAddressAllow=127.0.0.0/8".to_owned(),
                "RuntimeDirectoryPreserve=yes".to_owned(),
                format!("RuntimeDirectory={directory}"),
                "TimeoutStartSec=6min".to_owned(),
                "TemporaryFileSystem=/run".to_owned(),
            ]
            .into_iter()
            .chain(ETCD_CREDENTIALS.iter().flat_map(|(name, file)| {
                [
                    format!("LoadCredential={name}:{file}"),
                    format!("SetCredential={name}:"),
                ]
            })) {
                assert!(has(text, &line), "{line}:\n{text}");
            }
            assert!(!has(text, "User=root"), "{text}");
        }
        // The report reads how each stands, and the reasons a writer left.
        let reporter = unit(&rootfs, REPORTER);
        for directory in [
            "/run/atomos-update-admission",
            "/run/atomos-update-rejoin",
            "/run/atomos-update-restart",
        ] {
            assert!(reporter.contains(directory), "{directory}:\n{reporter}");
        }
        // A machine of no cluster restarts as its writer succeeds, or its
        // fallback, and has none of the units.
        let alone = written(true, true);
        for slot in SLOTS {
            assert_eq!(listed(&unit(&alone, &writer(slot)), "OnSuccess"), [REBOOT]);
            assert!(!listed(&unit(&alone, &writer(slot)), "After").contains(&REJOIN.to_owned()));
        }
        assert_eq!(listed(&unit(&alone, FALLBACK), "OnSuccess"), [REBOOT]);
        for name in [ADMISSION, RENEWAL, REJOIN] {
            assert!(alone.read(&format!("{DIRECTORY}/{name}")).is_none());
        }
        assert!(!unit(&alone, REPORTER).contains("/run/atomos-update-admission"));
    }

    /// A server of a site's cluster back from its restart.
    ///
    /// Requirement: roadmap M5.244 -- the turn renewed once k3s started,
    /// so that it does not lapse while the version is on trial; given back
    /// once the boot is marked good, never while a push's admission runs;
    /// the trial's start again admitted as a writer's restart is; no
    /// ordering cycle with the boot's own check. Technique:
    /// specification-based, the units a server of a cluster starts at its
    /// start read against the order systemd gives them. Oracle:
    /// systemd.unit(5) (`DefaultDependencies=`,
    /// `Requires=`, `After=`, `OnSuccess=`), systemd.special(7)
    /// (`boot-complete.target`) and systemd-boot-check-no-failures.service(8).
    #[test]
    fn a_server_back_renews_the_turn_and_gives_it_back_once_its_start_is_marked_good() {
        let rootfs = written_of(&clustered());
        let admission = unit(&rootfs, ADMISSION);
        let rejoin = unit(&rootfs, REJOIN);
        // The turn given back once k3s started, the turn renewed and the
        // boot is marked good -- a boot that does not complete gives none
        // back -- and never while a push's admission runs: each writer
        // waits for the rejoin. No default dependencies, which would order
        // multi-user.target after it and so after boot-complete.target: a
        // cycle with systemd-boot-check-no-failures, after multi-user.target
        // and before boot-complete.target, on every counted start.
        assert!(has(&rejoin, "DefaultDependencies=no"), "{rejoin}");
        assert_eq!(
            listed(&rejoin, "Requires"),
            ["basic.target", "boot-complete.target"]
        );
        assert_eq!(
            listed(&rejoin, "After"),
            [
                "basic.target",
                atomos_config::project::K3S_UNIT,
                RENEWAL,
                "boot-complete.target",
                "systemd-bless-boot.service"
            ]
        );
        assert_eq!(listed(&rejoin, "Conflicts"), ["shutdown.target"]);
        assert_eq!(listed(&rejoin, "Before"), ["shutdown.target"]);
        for slot in SLOTS {
            assert!(
                listed(&unit(&rootfs, &writer(slot)), "After").contains(&REJOIN.to_owned()),
                "{slot}"
            );
        }
        // The admission waits for nothing of the cluster's: the fallback of a
        // boot that hangs starts it too, and a rejoin waits for that boot.
        assert!(listed(&admission, "After").is_empty(), "{admission}");
        // The trial's start again admitted as a writer's is.
        assert_eq!(listed(&unit(&rootfs, FALLBACK), "OnSuccess"), [ADMISSION]);
        // The turn renewed once k3s started, at every start, as the same
        // account and with the same credentials, keeping nothing past its
        // run.
        let renewal = unit(&rootfs, RENEWAL);
        assert_eq!(
            commands(&renewal, "ExecStart"),
            [inside(words(&[PROGRAM, "renew"]))]
        );
        assert_eq!(
            listed(&renewal, "After"),
            [atomos_config::project::K3S_UNIT]
        );
        assert!(!has(&renewal, "DefaultDependencies=no"), "{renewal}");
        assert!(!renewal.contains("RuntimeDirectory"), "{renewal}");
        for name in [RENEWAL, REJOIN] {
            assert_eq!(
                link(
                    &rootfs,
                    &format!("{DIRECTORY}/multi-user.target.wants/{name}")
                ),
                Some(beside(name))
            );
        }
        for line in [
            "User=atomos-quorum",
            "IPAddressDeny=any",
            "IPAddressAllow=127.0.0.0/8",
            "TimeoutStartSec=6min",
            "TemporaryFileSystem=/run",
        ] {
            assert!(has(&renewal, line), "{line}:\n{renewal}");
        }
        for (name, file) in ETCD_CREDENTIALS {
            assert!(
                has(&renewal, &format!("LoadCredential={name}:{file}")),
                "{renewal}"
            );
        }
    }

    /// Verifies: REQ-UPDATE-10. Technique: partition. Oracle: specification (the
    /// Discoverable Partitions Specification's type GUIDs for an x86-64 root and its verity,
    /// and udev(7) `IMPORT{program}`, `$env{}`).
    ///
    /// The slots' udev rules.
    ///
    /// Decision 0067 -- the slots' partitions are linked by where
    /// they lie, udev asking the program of the partitions of a root's and a
    /// root verity's type alone, under the names the writer is allowed by.
    /// The two rules that decide.
    #[test]
    fn the_slots_are_linked_by_rules_that_ask_the_program() {
        let rules = text(&written(true, true), SLOT_RULES);
        assert!(
            rules.contains(
                "ENV{DEVTYPE}==\"partition\", ENV{ID_PART_ENTRY_TYPE}==\"\
                 4f68bce3-e8cd-4db1-96e7-fbcaf984b709|2c7357ed-ebd2-46d9-aec1-23d437ec2bf5\", \
                 IMPORT{program}=\"/usr/lib/atomos/atomos-update slot-of %k\"\n"
            ),
            "{rules}"
        );
        assert!(
            rules
                .contains("ENV{ATOMOS_SLOT}==\"?*\", SYMLINK+=\"disk/atomos/$env{ATOMOS_SLOT}\"\n"),
            "{rules}"
        );
        assert!(rules.starts_with("# Written by atomos: updates"), "{rules}");
    }

    /// Every question of the clock.
    ///
    /// Decisions 0078, 0098 and 0207, D-20261224-1329-4, and the finding of
    /// 2026-12-23 (`ingress:privilege_unheld`: the raise's wait held every
    /// capability, run with `+`) -- whether the clock is set is asked by the
    /// updater's own program of the time service's interface, inside the
    /// sandbox of the unit whose judgement needs it: no other program asks
    /// it for the updater, no shell around it, no `+`, no mark left for
    /// another unit to read, no unit of its own; no unit of the updater's
    /// reads the clock's discipline, and the units that ask open local
    /// sockets alone and see of `/run` the interface's socket and what the
    /// updater's own units left -- whether anything the machine reaches can
    /// set its clock or not, where the minimum's units ask the same way,
    /// once. The cases: every unit the updates module writes, on each kind
    /// of machine (the clock settable or not, pushed to or not); decided by
    /// the decisions, and systemd.exec(5) (`+` lifts the bounding set;
    /// `ProtectClock=` refuses `@clock`; `RestrictAddressFamilies=` refuses
    /// every family it does not name).
    #[test]
    fn every_question_of_the_clock_is_the_updater_s_own_inside_its_unit_s_sandbox() {
        let socket = "BindReadOnlyPaths=-/run/atomos-time/de.ts13.atomos.Time";
        for (settable, pushed) in [(true, true), (true, false), (false, true), (false, false)] {
            let rootfs = written(settable, pushed);
            let mut asking = Vec::new();
            for (path, entry) in rootfs.entries() {
                let Content::File(bytes) = &entry.content else {
                    continue;
                };
                let text = String::from_utf8_lossy(bytes);
                if !path.ends_with(".service") {
                    continue;
                }
                assert!(has(&text, "ProtectClock=yes"), "/{path}:\n{text}");
                let name = path.rsplit('/').next().unwrap_or(path);
                for directive in ["ExecCondition", "ExecStartPre", "ExecStart"] {
                    for (prefix, argv) in commands(&text, directive) {
                        assert_ne!(
                            argv.first().map(String::as_str),
                            Some(atomos_config::schema::time::PROGRAM),
                            "/{path}"
                        );
                        let words = argv.get(1..).unwrap_or_default().join(" ");
                        let asks = argv.first().map(String::as_str) == Some(PROGRAM)
                            && ([
                                "floor held settable",
                                "floor clocked settable",
                                "floor held unsettable",
                                "floor clocked unsettable",
                            ]
                            .contains(&words.as_str())
                                || words.starts_with("take ")
                                || words.starts_with("brake keep "));
                        if !asks {
                            continue;
                        }
                        assert!(!prefix.contains('+'), "/{path}: {prefix}{argv:?}");
                        assert!(asks_the_time_service(name), "/{path}");
                        asking.push(name.to_owned());
                        // The time service asked over its interface's
                        // socket: local sockets, and nothing else -- and of
                        // `/run` that socket and the updater's own, no socket
                        // of systemd's or D-Bus's for root to reach (§12b).
                        assert!(
                            has(&text, "RestrictAddressFamilies=AF_UNIX")
                                && has(&text, "TemporaryFileSystem=/run")
                                && has(&text, socket),
                            "/{path}:\n{text}"
                        );
                    }
                }
            }
            asking.dedup();
            let mut expected = vec![FLOOR.to_owned(), RAISE.to_owned()];
            if pushed {
                expected.extend(SLOTS.map(writer));
                expected.push(BRAKE_KEEP.to_owned());
            }
            asking.sort();
            expected.sort();
            assert_eq!(asking, expected, "pushed {pushed}");
            // The minimum's check, which asks in its own program where its
            // verdict needs the clock, told whether anything can set it.
            let floor = unit(&rootfs, FLOOR);
            let said = if settable { "settable" } else { "unsettable" };
            assert_eq!(
                commands(&floor, "ExecStart").last(),
                Some(&inside(words(&[PROGRAM, "floor", "held", said]))),
                "{floor}"
            );
        }
        let rootfs = written(true, true);
        let pushed = unit(&rootfs, &writer("a"));
        assert!(
            !pushed.contains("time-sync") && !pushed.contains("time-wait"),
            "{pushed}"
        );
    }

    /// Verifies: REQ-UPDATE-6, REQ-UPDATE-24, REQ-UPDATE-150. Technique: partition.
    /// Oracle: specification (decisions 0078 and 0098, systemd.unit(5) `Wants=` against
    /// `Requires=`).
    ///
    /// What the writer waits for, and how it is held.
    ///
    /// Decisions 0078 and 0098 -- the writer starts after the
    /// minimum is read and raised, whose units wait for the clock at a boot,
    /// wanting the hardware and the velocity brake's clock without requiring
    /// them, never held back by a unit failed since the version was marked
    /// good; alone in a PID namespace, `/dev` read-only by a bind of its own,
    /// stopped at once, a day at most, `/efi` the one path it writes, the
    /// clock's discipline closed to it, as it asks the time service, and its
    /// reads and writes counted so that it says what it held as it stops
    /// (measurement 0240, systemd.resource-control(5) `IOAccounting=`). The
    /// lists and directives, each; `/dev` bound read-only rather than
    /// `ReadOnlyPaths=/dev`, which a PID namespace mounts writable (stage 3
    /// at 0ee0371e).
    #[test]
    fn the_writer_waits_for_the_minimum_and_stops_at_once() {
        let rootfs = written(true, true);
        let pushed = unit(&rootfs, &writer("a"));
        assert!(listed(&pushed, "Requires").is_empty(), "{pushed}");
        assert_eq!(listed(&pushed, "Wants"), [HARDWARE, BRAKE_CLOCK]);
        assert_eq!(
            listed(&pushed, "After"),
            [
                "boot-complete.target",
                "systemd-bless-boot.service",
                FLOOR,
                RAISE,
                HARDWARE,
                BRAKE_CLOCK
            ]
        );
        for line in [
            "User=root",
            "ProtectClock=yes",
            "PrivatePIDs=yes",
            "BindReadOnlyPaths=/dev",
            "KillSignal=SIGKILL",
            "TimeoutStartSec=1d",
            "ReadWritePaths=/efi",
            "IOAccounting=yes",
        ] {
            assert!(has(&pushed, line), "{line}:\n{pushed}");
        }
        assert!(!pushed.contains("\nReadOnlyPaths=/dev"), "{pushed}");
    }

    /// Verifies: REQ-UPDATE-62, REQ-UPDATE-64, REQ-UPDATE-60. Technique: partition.
    /// Oracle: specification (decision 0067, systemd.timer(5) `OnActiveSec=`, `Unit=`, default
    /// dependencies, and systemd.unit(5) `FailureAction=`, `SuccessAction=`, `OnSuccess=`).
    ///
    /// The fallback and its deadline.
    ///
    /// Decision 0067 -- a version on trial whose boot did not
    /// complete within the trial window is started again, and nothing else is;
    /// the window counted from when the vault is open, the boot not held back
    /// for it; what decides runs confined; a unit that would stop the machine
    /// starts it again on trial, and emergency and rescue mode do too within
    /// the window. The fallback, the timer and the two drop-ins
    /// `atomos-trial-generator` lays.
    #[test]
    fn a_version_on_trial_whose_boot_does_not_complete_falls_back_by_itself() {
        let rootfs = written(true, true);
        let fallback = unit(&rootfs, FALLBACK);
        assert_confined(FALLBACK, &fallback);
        for line in [
            "PrivateNetwork=yes",
            "RestrictAddressFamilies=none",
            "PrivatePIDs=yes",
        ] {
            assert!(has(&fallback, line), "{line}:\n{fallback}");
        }
        // It decides, confined, and leaves its reason for the reboot.
        assert_eq!(
            commands(&fallback, "ExecStart"),
            [inside(words(&[PROGRAM, "trial"]))]
        );
        assert!(
            commands(&fallback, "ExecCondition").is_empty(),
            "{fallback}"
        );
        assert_eq!(listed(&fallback, "OnSuccess"), [REBOOT]);
        for line in [
            "Type=oneshot",
            "RuntimeDirectory=atomos-update-restart",
            "RuntimeDirectoryPreserve=yes",
        ] {
            assert!(has(&fallback, line), "{line}:\n{fallback}");
        }
        let timer = unit(&rootfs, FALLBACK_TIMER);
        assert!(
            timer.contains(
                "\nDefaultDependencies=no\nRequires=sysinit.target\nAfter=sysinit.target \
                 atomos-keyring.service\n"
            ),
            "{timer}"
        );
        for line in [
            "OnActiveSec=15min",
            "Unit=atomos-update-fallback.service",
            "WantedBy=multi-user.target",
        ] {
            assert!(has(&timer, line), "{line}:\n{timer}");
        }
        assert_eq!(
            link(
                &rootfs,
                &format!("{DIRECTORY}/multi-user.target.wants/{FALLBACK_TIMER}")
            ),
            Some(beside(FALLBACK_TIMER))
        );
        let on_trial = text(&rootfs, ON_TRIAL);
        assert!(
            on_trial.ends_with("\n[Unit]\nFailureAction=reboot\n"),
            "{on_trial}"
        );
        let rescued = text(&rootfs, RESCUED_ON_TRIAL);
        assert!(
            rescued.ends_with(
                "\n[Unit]\nSuccessAction=reboot\nFailureAction=reboot\n\n[Service]\n\
                 RuntimeMaxSec=15min\n"
            ),
            "{rescued}"
        );
        // And the generator that lays both, which systemd runs before it
        // loads a unit.
        assert_eq!(
            link(
                &rootfs,
                "/etc/systemd/system-generators/atomos-trial-generator"
            ),
            Some(Content::Symlink(
                atomos_config::schema::update::TRIAL_GENERATOR.to_owned()
            ))
        );
    }

    /// The paths of `text`, a unit, that systemd listens on under one of
    /// the directories the updater's units keep for one another
    /// ([`crate::systemd::KEPT_BY_THE_UPDATER`]): each `ListenStream=`,
    /// `ListenSequentialPacket=` and `ListenDatagram=` of a path.
    fn listened_in_the_kept(text: &str) -> Vec<String> {
        text.lines()
            .filter_map(|line| {
                [
                    "ListenStream=",
                    "ListenSequentialPacket=",
                    "ListenDatagram=",
                ]
                .iter()
                .find_map(|directive| line.strip_prefix(directive))
            })
            .filter(|path| {
                crate::systemd::KEPT_BY_THE_UPDATER
                    .iter()
                    .any(|kept| std::path::Path::new(path).starts_with(kept))
            })
            .map(str::to_owned)
            .collect()
    }

    /// No socket in what the updater's units keep for one another.
    ///
    /// Requirement: CONTRIBUTING section 12b, D-20261225-0926-5 -- a writer
    /// of a push, root, holding the disk and local sockets, is shown the
    /// directories the updater's units keep beside the time service's
    /// socket, which §12b admits only as no socket is there to reach: no
    /// socket systemd listens on for any unit the step writes lies in
    /// them, on any kind of machine. Technique: exhaustive over every file
    /// the step writes, the clock settable or not, pushed to or not, with a
    /// mutant -- a socket put in each directory -- that the reading catches.
    /// Oracle: systemd.socket(5) (`ListenStream=`, `ListenSequentialPacket=`,
    /// `ListenDatagram=` of an absolute path, a socket in the file system).
    #[test]
    fn no_socket_is_listened_on_where_the_updater_s_units_keep_their_files() {
        let mut listened = 0;
        for (settable, pushed) in [(true, true), (true, false), (false, true), (false, false)] {
            let rootfs = written(settable, pushed);
            for (path, entry) in rootfs.entries() {
                let Content::File(bytes) = &entry.content else {
                    continue;
                };
                let text = String::from_utf8_lossy(bytes);
                listened += text
                    .lines()
                    .filter(|line| line.starts_with("Listen"))
                    .count();
                assert_eq!(
                    listened_in_the_kept(&text),
                    Vec::<String>::new(),
                    "/{path}, settable {settable}, pushed {pushed}"
                );
            }
        }
        // Read where sockets are: the receiver's, the writers' and the
        // report's.
        assert!(listened > 0);
        for kept in crate::systemd::KEPT_BY_THE_UPDATER {
            for directive in ["ListenStream", "ListenSequentialPacket", "ListenDatagram"] {
                assert_eq!(
                    listened_in_the_kept(&format!("[Socket]\n{directive}={kept}/socket\n")),
                    [format!("{kept}/socket")],
                    "{directive}"
                );
            }
        }
    }

    /// The names `atomos-init`, `atomos-trial-generator`, the
    /// configuration's claims and the units share.
    ///
    /// Decisions 0067 and 0098 -- `atomos-trial-generator`
    /// lays the drop-ins where the build carries them, over the units where
    /// the build writes them; each socket starts the template the
    /// configuration names beside it. The cases: each name against the one
    /// its reader holds; decided by the readers' own constants
    /// (`atomos_init::slot`) and systemd.socket(5) (a socket with
    /// `Accept=yes` named `<name>.socket` starts `<name>@.service`).
    #[test]
    fn the_names_atomos_init_and_the_configuration_read_are_the_ones_written() {
        assert_eq!(&DIRECTORY[1..], atomos_init::slot::UNITS);
        assert_eq!(&ON_TRIAL[1..], atomos_init::slot::ON_TRIAL);
        assert_eq!(ON_TRIAL_NAMED, atomos_init::slot::ON_TRIAL_NAMED);
        assert_eq!(&RESCUED_ON_TRIAL[1..], atomos_init::slot::RESCUED_ON_TRIAL);
        let accepting: Vec<(String, String)> = units::services(true, true, true)
            .into_iter()
            .filter(|service| service.accepting.is_some())
            .map(|service| {
                (
                    format!("{}@.service", service.program.name),
                    format!("{}.socket", service.program.name),
                )
            })
            .collect();
        let mut named = vec![(RECEIVER.to_owned(), RECEIVER_SOCKET.to_owned())];
        named.extend(SLOTS.map(|slot| (writer(slot), push_socket(slot))));
        named.push((REPORTER.to_owned(), REPORT_SOCKET.to_owned()));
        assert_eq!(accepting, named);
        let deadline = units::fallback_deadline();
        assert_eq!(format!("{}.timer", deadline.service), FALLBACK_TIMER);
        assert_eq!(format!("{}.service", deadline.service), FALLBACK);
    }

    /// What `systemd-analyze verify` says of `units`, each written by its
    /// name into a directory of the test's own -- the lines that say a setting
    /// it could not read, or a unit it would not start for one.
    fn unread_settings(units: &[(String, String)]) -> Vec<String> {
        let temporary = tempfile::tempdir().expect("a directory");
        let paths: Vec<std::path::PathBuf> = units
            .iter()
            .map(|(name, text)| {
                let path = temporary.path().join(name);
                std::fs::write(&path, text).expect("written");
                path
            })
            .collect();
        let argv = atomos_testkit::systemd::verify(&paths);
        let out = atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .output()
            .expect("systemd-analyze runs");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .lines()
        .filter(|line| {
            ["ignoring", "bad unit file setting", "fatal error"]
                .iter()
                .any(|said| line.contains(said))
        })
        .map(str::to_owned)
        .collect()
    }

    /// Verifies: REQ-UPDATE-71, REQ-UPDATE-78, REQ-UPDATE-106. Technique: partition.
    /// Oracle: reference (`systemd-analyze verify`, systemd's own reader).
    ///
    /// The units that ask the clock, read by systemd.
    ///
    /// Decisions 0078 and 0098 -- the minimum's read, its raise, the
    /// velocity brake's clock and its keeper are loaded whole, whether
    /// something can set the clock or not: a line systemd cannot read once
    /// left the raise a unit it would not load, and so no raise at all. The
    /// clock settable and not, and a mutant -- a misspelled directive -- that
    /// proves the check reads.
    #[test]
    #[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
    fn systemd_verifies_every_line_of_the_units_that_ask_the_clock() {
        for settable in [true, false] {
            let rootfs = written(settable, true);
            let units: Vec<(String, String)> = [FLOOR, RAISE, BRAKE_CLOCK, BRAKE_KEEP]
                .into_iter()
                .map(|name| (name.to_owned(), unit(&rootfs, name)))
                .collect();
            assert_eq!(unread_settings(&units), Vec::<String>::new(), "{settable}");
        }
        let rootfs = written(true, true);
        let broken = [
            (FLOOR.to_owned(), unit(&rootfs, FLOOR)),
            (
                RAISE.to_owned(),
                unit(&rootfs, RAISE).replace("ExecCondition=", "ExecConditon="),
            ),
        ];
        let said = unread_settings(&broken);
        assert!(
            said.iter()
                .any(|line| line.contains(RAISE) && line.contains("ExecConditon")),
            "{said:?}"
        );
    }

    /// The units that decide whether the machine starts again, and the one
    /// that does, read by systemd.
    ///
    /// Verifies: REQ-UPDATE-45, REQ-UPDATE-60. Technique: partition. Oracle: reference
    /// (`systemd-analyze verify`, systemd's own reader).
    ///
    /// Decisions 0067 and 0098 -- the reboot, which runs no
    /// command, the fallback and a writer, which leave its reason, are loaded
    /// whole: a oneshot with no command but `SuccessAction=` is one systemd
    /// takes. Every unit of the restart, and a mutant -- a misspelled
    /// condition -- that proves the check reads.
    #[test]
    #[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
    fn systemd_verifies_every_line_of_the_units_that_start_the_machine_again() {
        let rootfs = written(true, true);
        let units: Vec<(String, String)> = [REBOOT, FALLBACK]
            .into_iter()
            .map(str::to_owned)
            .chain([writer("a")])
            .map(|name| {
                let text = unit(&rootfs, &name);
                (name, text)
            })
            .collect();
        assert_eq!(unread_settings(&units), Vec::<String>::new());
        let broken = [(
            REBOOT.to_owned(),
            unit(&rootfs, REBOOT).replace("ConditionDirectoryNotEmpty=", "ConditionDirectoryEmty="),
        )];
        let said = unread_settings(&broken);
        assert!(
            said.iter()
                .any(|line| line.contains(REBOOT) && line.contains("ConditionDirectoryEmty")),
            "{said:?}"
        );
    }

    /// Verifies: REQ-UPDATE-64. Technique: partition. Oracle: reference (`systemd-analyze
    /// verify` over Debian's own `emergency.service` and `rescue.service`).
    ///
    /// The drop-in laid over emergency and rescue mode, read by systemd.
    ///
    /// Decision 0067 -- a version on trial in emergency or rescue
    /// mode starts the machine again within the trial window; laid as
    /// `atomos-trial-generator` lays it over the units Debian's systemd
    /// ships, every word of it read. The drop-in laid over both units, and a
    /// mutant that proves the drop-in is read.
    #[test]
    #[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
    fn systemd_verifies_what_is_laid_over_emergency_and_rescue_mode() {
        let rescued = text(&written(true, true), RESCUED_ON_TRIAL);
        let temporary = tempfile::tempdir().expect("a directory");
        let directory = temporary.path();
        let units: Vec<std::path::PathBuf> = atomos_init::slot::RESCUE_UNITS
            .iter()
            .map(|name| {
                let unit = directory.join(name);
                atomos_testkit::mode::copied(
                    std::path::Path::new(atomos_testkit::systemd::VENDOR_UNITS).join(name),
                    &unit,
                )
                .expect("Debian's unit");
                let drop_ins = directory.join(format!("{name}.d"));
                std::fs::create_dir_all(&drop_ins).expect("made");
                std::fs::write(drop_ins.join(ON_TRIAL_NAMED), &rescued).expect("written");
                unit
            })
            .collect();
        let verified = |units: &[std::path::PathBuf]| {
            let argv = atomos_testkit::systemd::verify(units);
            let out = atomos_testkit::run::command(&argv[0])
                .args(&argv[1..])
                .output()
                .expect("systemd-analyze runs");
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        };
        let said = verified(&units);
        assert!(said.trim().is_empty(), "systemd-analyze verify:\n{said}");
        std::fs::write(
            directory
                .join(format!("{}.d", atomos_init::slot::RESCUE_UNITS[0]))
                .join(ON_TRIAL_NAMED),
            rescued.replace("SuccessAction", "SuccesAction"),
        )
        .expect("written");
        assert!(verified(&units).contains("SuccesAction"));
    }

    /// Verifies: REQ-UPDATE-71, REQ-UPDATE-60, REQ-UPDATE-142. Technique: partition.
    /// Oracle: specification (decision 0078 and systemd.unit(5) `OnFailure=`, `.requires/`).
    ///
    /// The minimum's read, a check of the boot's assessment.
    ///
    /// Decision 0078 -- the read of the minimum is a check
    /// `boot-complete.target` requires and is ordered after, whose failure for
    /// good starts the fallback at once; the raise, after the target, is none;
    /// and a machine nobody signs versions for has no units of the updater's,
    /// and so no fallback to start. The drop-in's `[Unit]` and the link, and
    /// the class of a machine nobody signs for.
    #[test]
    fn the_minimum_s_read_is_a_check_whose_failure_starts_the_fallback() {
        let rootfs = written(true, true);
        let drop_in = |unit: &str| {
            rootfs
                .read(&format!("{DIRECTORY}/{unit}.d/{BOOT_CHECK}"))
                .map(|text| String::from_utf8(text.to_vec()).expect("text"))
        };
        let check = drop_in(FLOOR).expect("the minimum's read is a check");
        let ordered: Vec<&str> = check
            .lines()
            .skip_while(|line| *line != "[Unit]")
            .take_while(|line| !line.is_empty())
            .collect();
        for line in [
            "Before=boot-complete.target",
            "OnFailure=atomos-update-fallback.service",
        ] {
            assert!(ordered.contains(&line), "{line}:\n{check}");
        }
        assert_eq!(
            rootfs
                .entries()
                .get(&format!("{}/{FLOOR}.d/{BOOT_CHECK}", &DIRECTORY[1..]))
                .map(|entry| entry.mode),
            Some(0o644)
        );
        let required = link(
            &rootfs,
            &format!("{DIRECTORY}/boot-complete.target.requires/{FLOOR}"),
        );
        let unit_file = format!("/{FLOOR}");
        assert!(
            matches!(&required, Some(Content::Symlink(target)) if target.ends_with(&unit_file)),
            "{required:?}"
        );
        assert_eq!(drop_in(RAISE), None, "after the target, no check of it");
        let unsigned =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let steps = Updates
            .steps(&unsigned, &Generated::default())
            .expect("planned");
        assert!(
            steps.iter().all(|step| !step.inputs.contains_key(PUSHED)),
            "{steps:?}"
        );
    }

    /// Verifies: REQ-UPDATE-103. Technique: specification-based checks of
    /// the unit and its timer, on each kind of machine. Oracle: the
    /// program's own mode (`atomos-update brake keep <days>`) and
    /// systemd.timer(5) (`OnCalendar=hourly`, `Persistent=`, `Unit=`).
    ///
    /// Where versions are pushed, the velocity brake's ledger is kept every
    /// hour for the project's `retention.security_evidence` (decision 0160)
    /// by `atomos-update brake keep`, after the brake's clock unit read the
    /// clocks, writing the ESP alone and reading what the clock unit left,
    /// confined as every unit of the updater's; nowhere else.
    #[test]
    fn the_velocity_brake_s_ledger_is_kept_every_hour_for_the_security_evidence_s_period() {
        let rootfs = written(true, true);
        let keep = unit(&rootfs, BRAKE_KEEP);
        assert_confined(BRAKE_KEEP, &keep);
        assert_eq!(
            commands(&keep, "ExecStart"),
            [inside(
                [PROGRAM, "brake", "keep", "90"].map(str::to_owned).to_vec()
            )]
        );
        assert_eq!(listed(&keep, "Wants"), [BRAKE_CLOCK]);
        assert!(
            listed(&keep, "After")
                .iter()
                .any(|unit| unit == BRAKE_CLOCK),
            "{keep}"
        );
        assert!(has(&keep, "ReadWritePaths=/efi"), "{keep}");
        assert!(
            has(
                &keep,
                &format!("BindReadOnlyPaths=-{}", atomos_brake::clock::DIRECTORY)
            ),
            "{keep}"
        );
        assert!(has(&keep, "TimeoutStartSec=10min"), "{keep}");
        // It reads no minimum: it keeps the ledger by its own clocks.
        assert!(!keep.contains(atomos_image::floor::DIRECTORY), "{keep}");
        // Where nothing can set the clock, it is told so.
        let unsettable = unit(&written(false, true), BRAKE_KEEP);
        assert_eq!(
            commands(&unsettable, "ExecStart"),
            [inside(
                [PROGRAM, "brake", "keep", "90", "unsettable"]
                    .map(str::to_owned)
                    .to_vec()
            )]
        );
        let timer = unit(&rootfs, BRAKE_KEEP_TIMER);
        for line in [
            "OnCalendar=hourly",
            "RandomizedDelaySec=5min",
            "Persistent=yes",
            &format!("Unit={BRAKE_KEEP}"),
        ] {
            assert!(has(&timer, line), "{line}:\n{timer}");
        }
        assert_eq!(
            link(
                &rootfs,
                &format!("{DIRECTORY}/timers.target.wants/{BRAKE_KEEP_TIMER}")
            ),
            Some(beside(BRAKE_KEEP_TIMER))
        );
        // Where no version is pushed, the brake keeps no ledger to keep.
        let taken = written(true, false);
        for absent in [BRAKE_KEEP, BRAKE_KEEP_TIMER] {
            assert!(
                taken.read(&format!("{DIRECTORY}/{absent}")).is_none(),
                "{absent}"
            );
        }
    }

    /// Verifies: REQ-UPDATE-106, REQ-UPDATE-82, REQ-UPDATE-24. Technique: partition.
    /// Oracle: specification (decision 0097, the commands `atomos_image::floor`'s own oracle
    /// holds to a software TPM, systemd.exec(5) `%b` and systemd.service(5) the `-` prefix).
    ///
    /// The velocity brake's clocks.
    ///
    /// Decision 0097 -- the writer reaches no TPM, so the boot and
    /// the TPM's clock are read by a oneshot the writer wants, started again
    /// before each pass, into a directory shown the writer read-only; its
    /// second command, which may fail alone, keeps the ledger's anchor as the
    /// program says. The anchor's commands compared with the ones
    /// `atomos_image::floor` writes.
    #[test]
    fn the_velocity_brake_s_clocks_are_read_by_a_unit_of_their_own_before_each_pass() {
        let rootfs = written(true, true);
        let (clock, pushed) = (unit(&rootfs, BRAKE_CLOCK), unit(&rootfs, &writer("a")));
        let directory = atomos_brake::clock::DIRECTORY;
        assert!(
            listed(&pushed, "Wants")
                .iter()
                .any(|unit| unit == BRAKE_CLOCK),
            "{pushed}"
        );
        assert!(
            listed(&pushed, "After")
                .iter()
                .any(|unit| unit == BRAKE_CLOCK),
            "{pushed}"
        );
        assert!(
            has(&pushed, &format!("BindReadOnlyPaths=-{directory}")),
            "{pushed}"
        );
        assert!(!pushed.contains("tpmrm0") && !pushed.contains("SupplementaryGroups"));
        let ran = commands(&clock, "ExecStart");
        assert_eq!(ran.len(), 2, "{clock}");
        assert!(has(&clock, "Environment=ATOMOS_BOOT=%b"), "{clock}");
        assert_eq!(
            ran[0],
            inside(shell(&atomos_brake::clock::sense_commands(
                directory,
                "\"$ATOMOS_BOOT\""
            )))
        );
        let anchor = atomos_brake::clock::ANCHOR;
        let (peek, read, raise) = {
            use atomos_image::floor::{
                ANCHOR_PATIENCE, anchor_peek_commands, anchor_raise_commands, anchor_read_commands,
            };
            (
                anchor_peek_commands(anchor, ANCHOR_PATIENCE),
                anchor_read_commands(anchor, ANCHOR_PATIENCE),
                anchor_raise_commands(anchor, "echo \"$what\"", ANCHOR_PATIENCE),
            )
        };
        // The raise says "the velocity brake's ledger anchor", whose quote
        // once ended the word systemd read (`sh: ledger: 3: Syntax error`):
        // read back as systemd splits the line, the script is one word.
        assert!(raise.contains("brake's ledger anchor"), "{raise}");
        let (prefix, anchored) = &ran[1];
        assert_eq!(prefix, "-");
        assert_eq!(anchored[..2], ["/bin/sh", "-c"]);
        assert!(
            anchored[2].starts_with(&format!(
                "mkdir -p {anchor}; if [ ! -e /dev/tpmrm0 ]; then "
            )),
            "{anchored:?}"
        );
        assert!(
            anchored[2].ends_with(&format!(
                "exit 0; fi; {peek}; what=$({PROGRAM} brake anchor) || what=none; case \"$what\" \
                 in none) ;; begin) {read} ;; *) {read}; {raise} ;; esac"
            )),
            "{anchored:?}"
        );
        assert_confined(BRAKE_CLOCK, &clock);
        assert!(!clock.contains("RemainAfterExit"), "{clock}");
        for line in [
            "Type=oneshot",
            "After=tpm2.target",
            "RuntimeDirectory=atomos-brake",
            "RuntimeDirectoryPreserve=yes",
            "DeviceAllow=/dev/tpmrm0 rw",
            "SupplementaryGroups=tss",
            "Environment=TPM2TOOLS_TCTI=device:/dev/tpmrm0",
            "PrivateNetwork=yes",
            "PrivatePIDs=yes",
            "TimeoutStartSec=3min",
        ] {
            assert!(has(&clock, line), "{line}:\n{clock}");
        }
        assert!(!clock.contains("=+") && !clock.contains("=-+"), "{clock}");
    }

    /// Verifies: REQ-UPDATE-85. Technique: partition. Oracle: specification (decision 0094
    /// and the commands `atomos_image::floor`'s own oracle holds to a software TPM).
    ///
    /// The record of the last version marked good.
    ///
    /// Decision 0094 -- left by the program, written into the TPM
    /// before the counter is raised, and nothing kept in `/var`, which is
    /// memory; five minutes each for the record, the clock and the counter.
    /// The raise's commands compared, in order, with the ones
    /// `atomos_image::floor` writes.
    #[test]
    fn the_record_of_the_last_version_proven_is_raised_before_the_minimum() {
        let rootfs = written(true, true);
        let (floor, raise) = (unit(&rootfs, FLOOR), unit(&rootfs, RAISE));
        let directory = atomos_image::floor::DIRECTORY;
        assert_eq!(
            commands(&raise, "ExecStart"),
            [
                inside(words(&[PROGRAM, "floor", "record"])),
                inside(shell(&atomos_image::floor::proven::record_commands(
                    directory, 300
                ))),
                inside(shell(&atomos_image::floor::raise_commands(
                    directory,
                    "/usr/lib/atomos/atomos-update floor raise",
                    300
                ))),
                inside(words(&[PROGRAM, "floor", "held", "settable"])),
            ]
        );
        for text in [&floor, &raise] {
            assert!(!text.contains("StateDirectory="), "{text}");
        }
        assert!(has(&raise, "TimeoutStartSec=1200s"), "{raise}");
    }

    /// The raise the clock holds back: said, and done once the clock comes.
    ///
    /// Requirement: the brief raiseunsaid -- after every pass of the raise,
    /// skipped by its condition among them, what is outstanding of it is
    /// judged in its sandbox (`floor outstanding`, after its steps, and
    /// never failing the unit for it), and the clock synchronised later in
    /// the same start starts it again: it is wanted by the time service's
    /// target of the clock synchronised, beside `multi-user.target`, and
    /// its condition still waits for the clock as before. Technique:
    /// specification-based checks of the unit's lines. Oracle:
    /// systemd.service(5) -- `ExecStopPost=` runs after a pass
    /// `ExecCondition=` skipped -- and systemd.unit(5)'s `WantedBy=`, as
    /// measured on systemd 257 (measurement 0415).
    #[test]
    fn a_raise_the_clock_held_back_is_judged_after_each_pass_and_started_as_the_clock_comes() {
        for (settable, pushed) in [(true, true), (true, false), (false, true), (false, false)] {
            let rootfs = written(settable, pushed);
            let raise = unit(&rootfs, RAISE);
            // What makes it happen, as the configuration says: the clock's
            // to raise, or a time source's it lacks (the coordinator's
            // ruling of 2026-12-26 on the review, 3 b).
            let clock = if settable {
                atomos_image::floor::SETTABLE
            } else {
                atomos_image::floor::UNSETTABLE
            };
            assert_eq!(
                commands(&raise, "ExecStopPost"),
                [inside(words(&[PROGRAM, "floor", "outstanding", clock]))],
                "{raise}"
            );
            assert!(
                has(
                    &raise,
                    &format!(
                        "WantedBy=multi-user.target {}",
                        atomos_config::schema::time::SYNCHRONISED_TARGET
                    )
                ),
                "{raise}"
            );
            // Active once it ran, so that the target's start again runs it
            // no more (measurement 0415: seven of ten reloads of a path unit
            // that started the target ran a oneshot that did not stay).
            assert!(has(&raise, "RemainAfterExit=yes"), "{raise}");
            let wanted = format!(
                "/etc/systemd/system/{}.wants/{RAISE}",
                atomos_config::schema::time::SYNCHRONISED_TARGET
            );
            assert_eq!(
                rootfs.entry(&wanted).map(|entry| entry.content.clone()),
                Some(beside(RAISE)),
                "{wanted}"
            );
        }
    }

    /// Verifies: REQ-UPDATE-71, REQ-UPDATE-78, REQ-UPDATE-82. Technique: partition.
    /// Oracle: specification (decision 0078, `atomos_image::floor`'s commands, and
    /// systemd.service(5) `$` expanded in a command line, `ExecCondition=`).
    ///
    /// The minimum's two units.
    ///
    /// Decision 0078 -- the counter read through tpm2-tools before
    /// `boot-complete.target`, after the TPM's device, a minute of tries under
    /// a deadline, then held to by the program, which asks the time service
    /// itself where its verdict needs the clock alone (as amended
    /// 2026-12-26: no step of the unit waits for a clock a version's trial
    /// does not need); raised once the version is marked good and the clock
    /// set -- the program's own condition, inside the sandbox too -- with
    /// no default dependencies -- with them `multi-user.target`, which wants
    /// it, would be ordered after it, a cycle with
    /// `systemd-boot-check-no-failures` on a counted start. The commands
    /// compared with the ones `atomos_image::floor` writes, and every `$`
    /// held doubled.
    #[test]
    fn the_minimum_version_is_read_before_boot_complete_and_raised_once_marked_good() {
        let rootfs = written(true, true);
        let (floor, raise) = (unit(&rootfs, FLOOR), unit(&rootfs, RAISE));
        let directory = atomos_image::floor::DIRECTORY;
        assert_eq!(
            commands(&floor, "ExecStart"),
            [
                inside(shell(&atomos_image::floor::read_commands(directory, 60))),
                inside(words(&[PROGRAM, "floor", "held", "settable"])),
            ]
        );
        for (name, text) in [(FLOOR, &floor), (RAISE, &raise)] {
            assert_confined(name, text);
            for line in [
                "Environment=TPM2TOOLS_TCTI=device:/dev/tpmrm0",
                "RuntimeDirectory=atomos-update-floor",
                "RuntimeDirectoryPreserve=yes",
                "DeviceAllow=/dev/tpmrm0 rw",
                "SupplementaryGroups=tss",
                "PrivateNetwork=yes",
                // The program asks the time service's interface: local
                // sockets, and of `/run` its socket alone (§12b).
                "RestrictAddressFamilies=AF_UNIX",
                "TemporaryFileSystem=/run",
                "BindReadOnlyPaths=-/run/atomos-time/de.ts13.atomos.Time",
                "User=root",
                "PrivatePIDs=yes",
            ] {
                assert!(has(text, line), "{line}:\n{text}");
            }
            assert!(
                listed(text, "WantedBy").contains(&"multi-user.target".to_owned()),
                "{text}"
            );
            assert!(!text.replace("$$", "").contains('$'), "{text}");
            assert_eq!(
                link(
                    &rootfs,
                    &format!("{DIRECTORY}/multi-user.target.wants/{name}")
                ),
                Some(beside(name))
            );
        }
        assert_eq!(
            listed(&floor, "Wants"),
            ["tpm2.target", "dev-tpmrm0.device"]
        );
        assert_eq!(
            listed(&floor, "After"),
            ["tpm2.target", "dev-tpmrm0.device"]
        );
        assert_eq!(listed(&floor, "Before"), ["boot-complete.target"]);
        for line in [
            "Type=oneshot",
            "RemainAfterExit=yes",
            "TimeoutStartSec=5min",
        ] {
            assert!(has(&floor, line), "{line}:\n{floor}");
        }
        assert!(has(&raise, "DefaultDependencies=no"), "{raise}");
        assert_eq!(listed(&raise, "Requisite"), [FLOOR]);
        assert!(listed(&raise, "Requires").is_empty(), "{raise}");
        assert_eq!(
            listed(&raise, "After"),
            [FLOOR, "boot-complete.target", "systemd-bless-boot.service"]
        );
        assert_eq!(listed(&raise, "Conflicts"), ["shutdown.target"]);
        assert_eq!(listed(&raise, "Before"), ["shutdown.target"]);
        assert_eq!(
            commands(&raise, "ExecCondition"),
            [
                inside(words(&[PROGRAM, "marked-good"])),
                inside(words(&[PROGRAM, "floor", "clocked", "settable"]))
            ]
        );
    }

    /// Verifies: REQ-UPDATE-24, REQ-UPDATE-150. Technique: partition. Oracle: specification
    /// (decision 0078, measurement 0227 and systemd.exec(5) `BindReadOnlyPaths=` with `-`, a
    /// path that may be missing).
    ///
    /// What the writer and the reporter judge by.
    ///
    /// Decision 0078 (as amended 2026-12-23) -- the writer
    /// judges by what the minimum's units read, after them, shown it
    /// read-only, and never reaches the TPM; the report says the same, after
    /// the read. Of `/run` each is shown exactly what it reads there: the
    /// root hash the system was verified against is read from `/sys`, which
    /// every unit sees read-only (`ProtectKernelTunables=yes`), not from
    /// `/run`. The lists and the paths shown, each list whole.
    #[test]
    fn the_writer_judges_by_the_minimum_after_its_units_and_never_reaches_the_tpm() {
        let rootfs = written(true, true);
        let (pushed, reporter) = (unit(&rootfs, &writer("b")), unit(&rootfs, REPORTER));
        let after = listed(&pushed, "After");
        for unit in [FLOOR, RAISE] {
            assert!(
                after.iter().any(|written| written == unit),
                "{unit}: {pushed}"
            );
        }
        assert_eq!(listed(&reporter, "After"), [FLOOR]);
        assert_eq!(
            values(&pushed, "BindReadOnlyPaths"),
            [
                "-/run/atomos-update-floor",
                "-/run/atomos-update-hardware",
                "-/run/atomos-brake",
                "-/run/atomos-time/de.ts13.atomos.Time",
                "/dev",
            ],
            "{pushed}"
        );
        // Beside the time service's socket, what the writer is shown of
        // `/run` is what the updater's own units of root's keep there, each
        // its runtime directory: no other unit's, and so no socket of
        // systemd's or D-Bus's (§12b).
        let kept: Vec<String> = rootfs
            .entries()
            .iter()
            .filter(|(path, _)| path.ends_with(".service"))
            .filter_map(|(_, entry)| match &entry.content {
                Content::File(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
                _ => None,
            })
            .filter(|text| has(text, "User=root"))
            .flat_map(|text| {
                values(&text, "RuntimeDirectory")
                    .into_iter()
                    .map(|directory| format!("-/run/{directory}"))
                    .collect::<Vec<_>>()
            })
            .collect();
        for shown in &values(&pushed, "BindReadOnlyPaths")[..3] {
            assert!(
                kept.iter().any(|directory| directory == shown),
                "{shown}: {kept:?}"
            );
        }
        assert_eq!(
            values(&reporter, "BindReadOnlyPaths"),
            ["-/run/atomos-update-floor"],
            "{reporter}"
        );
        for text in [&pushed, &reporter] {
            assert!(has(text, "TemporaryFileSystem=/run"), "{text}");
            assert!(has(text, "ProtectKernelTunables=yes"), "{text}");
            assert!(!text.contains("tpmrm0"), "{text}");
        }
    }

    /// Verifies: REQ-UPDATE-141. Technique: partition. Oracle: specification (decision 0098).
    ///
    /// A machine updated by stick alone.
    ///
    /// Decision 0098 -- `updates.reachable_from: []` keeps the
    /// minimum read and raised, the fallback, its deadline and the reboot it
    /// starts, and the hardware's record, and writes no socket, writer, clock
    /// or report. The empty list against the units a pushed machine has.
    #[test]
    fn a_machine_updated_by_stick_alone_keeps_the_minimum_and_listens_for_no_push() {
        let rootfs = written(true, false);
        let units: Vec<&String> = rootfs
            .entries()
            .keys()
            .filter(|path| path.starts_with(&DIRECTORY[1..]))
            .collect();
        for kept in [FLOOR, RAISE, FALLBACK, FALLBACK_TIMER, REBOOT, HARDWARE] {
            assert!(
                units.iter().any(|path| path.ends_with(&format!("/{kept}"))),
                "{kept}: {units:?}"
            );
        }
        for absent in [
            "push",
            "report",
            "receive",
            BRAKE_CLOCK,
            BRAKE_KEEP,
            BRAKE_KEEP_TIMER,
            "sockets.target",
        ] {
            assert!(
                !units.iter().any(|path| path.contains(absent)),
                "{absent}: {units:?}"
            );
        }
    }

    /// The counter the claims read.
    ///
    /// Decision 0078 -- the claims of the configuration, which
    /// cannot reach `atomos-image`, read the TPM's index and epoch the units
    /// keep, and the files the minimum's read leaves where it leaves them.
    /// The cases: each claimed constant against the counter's; decided by
    /// `atomos_image::floor`, the counter's own definition.
    #[test]
    fn the_claim_reads_the_counter_the_units_keep() {
        use atomos_config::schema::update as claimed;
        use atomos_image::floor as kept;
        assert_eq!(claimed::FLOOR_INDEX, kept::INDEX);
        assert_eq!(claimed::PROVEN_INDEX, kept::proven::INDEX);
        assert_eq!(claimed::FLOOR_EPOCH_DAY, kept::EPOCH_DAY);
        for (claim, file) in [
            (claimed::FLOOR_READ_COUNT, kept::COUNT),
            (claimed::FLOOR_READ_RECORD, kept::proven::VALUE),
            (claimed::FLOOR_READ_NO_RECORD, kept::proven::ABSENT),
            (claimed::FLOOR_READ_RECORD_PUBLIC, kept::proven::PUBLIC),
            (claimed::FLOOR_READ_COUNT_REFUSED, kept::FAILED),
            (claimed::FLOOR_READ_RECORD_REFUSED, kept::proven::FAILED),
        ] {
            assert_eq!(claim, format!("{}/{file}", kept::DIRECTORY));
        }
    }

    /// Decisions 0098 and 0207 -- the claims of the configuration,
    /// which cannot reach `atomos-time`, tell a clock not set from a reading
    /// refused by the status its wait ends with. The case: the claimed status
    /// against the program's; decided by `atomos_time::waiting`, the wait's
    /// own definition.
    #[test]
    fn the_claim_reads_the_status_the_wait_ends_with() {
        assert_eq!(
            atomos_config::schema::time::NOT_YET,
            atomos_time::waiting::NOT_YET
        );
    }

    /// Requirement: decision 0207 and §12b -- the claims of the
    /// configuration, which cannot reach `atomos-time`, find the one socket
    /// a unit of the updater's sees, the time service's, where the program
    /// listens. Technique: equality of the claimed path to the program's.
    /// Oracle: `atomos_time::program::Context::of_the_machine`, the program's
    /// own places.
    #[test]
    fn the_claims_find_the_time_service_s_socket_where_it_is() {
        assert_eq!(
            std::path::Path::new(atomos_config::schema::time::INTERFACE),
            atomos_time::program::Context::of_the_machine().interface
        );
    }

    /// Verifies: REQ-UPDATE-149, REQ-UPDATE-150. Technique: partition. Oracle: specification
    /// (decision 0099 and systemd.unit(5) `StartLimitIntervalSec=0`).
    ///
    /// The hardware's record.
    ///
    /// Decision 0099 and the review of 2026-12-17, H4 -- the
    /// hardware is read by a unit of its own, in the machine's network
    /// namespace with no IP and the whole baseline kept, `ProcSubset=pid` among
    /// it, on every machine, pushed to or not, never held back by systemd's
    /// limit of starts; every writer wants it and reads its record read-only.
    /// Pushed and not.
    #[test]
    fn the_hardware_is_read_where_it_is_seen_and_shown_the_writer_read_only() {
        for pushed in [false, true] {
            let rootfs = written(true, pushed);
            let hardware = unit(&rootfs, HARDWARE);
            assert_confined(HARDWARE, &hardware);
            assert_eq!(listed(&hardware, "After"), [FLOOR]);
            assert_eq!(
                commands(&hardware, "ExecStart"),
                [inside(words(&[PROGRAM, "hardware"]))]
            );
            for line in [
                "StartLimitIntervalSec=0",
                "Type=oneshot",
                "RuntimeDirectory=atomos-update-hardware",
                "RuntimeDirectoryPreserve=yes",
                "IPAddressDeny=any",
                "PrivatePIDs=yes",
                "WantedBy=multi-user.target",
            ] {
                assert!(has(&hardware, line), "{line}:\n{hardware}");
            }
            assert!(!hardware.contains("PrivateNetwork"), "{hardware}");
            assert!(
                values(&hardware, "RestrictAddressFamilies")
                    .iter()
                    .all(|families| !families.contains("AF_INET")),
                "{hardware}"
            );
            if pushed {
                let recorded = format!(
                    "BindReadOnlyPaths=-{}",
                    atomos_hardware::inventory::RECORDED
                );
                for slot in SLOTS {
                    let text = unit(&rootfs, &writer(slot));
                    assert!(listed(&text, "Wants").iter().any(|unit| unit == HARDWARE));
                    assert!(listed(&text, "After").iter().any(|unit| unit == HARDWARE));
                    assert!(has(&text, &recorded), "{text}");
                }
            }
        }
    }

    /// Verifies: REQ-UPDATE-77. Technique: metamorphic. Oracle: relation (the two images
    /// differ in the minimum's read and the raise alone; decision 0078's two and five
    /// minutes against once).
    ///
    /// A machine whose clock nothing can set.
    ///
    /// Decisions 0078 and 0098 -- nothing the machine reaches can set its
    /// clock: the minimum's check and the raise ask the time service once,
    /// its first answer (`unsettable`), where a machine whose clock something
    /// can set follows it -- the check where its verdict needs the clock
    /// alone -- and the brake's keeper is told so; every other file is the
    /// same, its patience the one difference. The two images compared file
    /// by file.
    #[test]
    fn a_machine_nothing_can_set_the_clock_of_asks_once_and_waits_for_nothing() {
        let (waiting, asking) = (written(true, true), written(false, true));
        let files = |rootfs: &Rootfs| -> BTreeMap<String, Content> {
            rootfs
                .entries()
                .iter()
                .map(|(path, entry)| (path.clone(), entry.content.clone()))
                .collect()
        };
        let (waits, asks) = (files(&waiting), files(&asking));
        assert_eq!(
            waits.keys().collect::<Vec<_>>(),
            asks.keys().collect::<Vec<_>>()
        );
        for (path, waited) in &waits {
            // The keeper differs too: told that nothing sets the clock.
            let asks_the_clock = [FLOOR, RAISE, BRAKE_KEEP]
                .iter()
                .any(|unit| *path == format!("{}/{unit}", &DIRECTORY[1..]));
            assert_eq!(waited != &asks[path], asks_the_clock, "{path}");
        }
        let (floor, raise) = (unit(&asking, FLOOR), unit(&asking, RAISE));
        assert_eq!(
            commands(&floor, "ExecStart")[1],
            inside(words(&[PROGRAM, "floor", "held", "unsettable"]))
        );
        assert_eq!(
            commands(&raise, "ExecCondition")[1],
            inside(words(&[PROGRAM, "floor", "clocked", "unsettable"]))
        );
        assert_eq!(
            commands(&raise, "ExecStart").last(),
            Some(&inside(words(&[PROGRAM, "floor", "held", "unsettable"])))
        );
        // Each the same unit but for that word, and the raise's word for
        // what makes a raise held back happen.
        for name in [FLOOR, RAISE] {
            assert_eq!(
                unit(&waiting, name)
                    .replace(" floor held settable\n", " floor held unsettable\n")
                    .replace(" floor clocked settable\n", " floor clocked unsettable\n")
                    .replace(
                        &format!(" floor outstanding {}\n", atomos_image::floor::SETTABLE),
                        &format!(" floor outstanding {}\n", atomos_image::floor::UNSETTABLE),
                    ),
                unit(&asking, name),
                "{name}"
            );
        }
    }

    /// The words `text` starts the program with wherever it names it: each
    /// word after [`PROGRAM`] on its line up to the first that is not one
    /// -- what a shell's `)`, `;` or quote ends.
    fn programs_started(text: &str) -> Vec<Vec<String>> {
        text.match_indices(PROGRAM)
            .map(|(at, _)| {
                let mut words = Vec::new();
                let rest = &text[at + PROGRAM.len()..];
                let line = rest.split('\n').next().unwrap_or_default();
                for token in line.split_whitespace() {
                    let word: String = token
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '%'))
                        .collect();
                    let whole = word.len() == token.len();
                    if !word.is_empty() {
                        words.push(word);
                    }
                    if !whole {
                        break;
                    }
                }
                words
            })
            .collect()
    }

    /// Whether `words` start the program in `mode`: each word its own, or
    /// any where the mode names one its starter gives (`<slot>`).
    fn in_mode(words: &[String], mode: &atomos_update::program::Mode) -> bool {
        words.len() == mode.words().len()
            && words
                .iter()
                .zip(mode.words())
                .all(|(word, named)| named.starts_with('<') || word == named)
    }

    /// Decisions 0067, 0078, 0097, 0098 and 0099 -- every way
    /// `atomos-update` is started is a mode it has, and every mode it has is
    /// started by a unit or a rule the step writes, or is a person's: no
    /// mode is left that nothing starts, and no unit starts one the program
    /// does not have. The cases: the closure of the two sets over every file
    /// the step writes, on a machine pushed to and one taken by stick alone,
    /// each with its clock settable and not, and on a server of a cluster,
    /// and the units of the telemetry module's providers that start it;
    /// decided by the program's own list of its modes, by which it dispatches
    /// (`atomos_update::program::MODES`), and who it says starts each -- a
    /// udev rule (`*.rules`) or a unit, as the file that starts it is one.
    #[test]
    fn every_mode_of_the_program_is_started_by_a_unit_a_rule_or_a_person_and_none_else() {
        use atomos_update::program::{MODES, Starter};
        let mut started: Vec<(String, Vec<String>)> = Vec::new();
        // Where nothing can set the clock as well: the keeper is told so.
        for rootfs in [
            written(true, true),
            written(true, false),
            written(false, true),
            written(false, false),
            written_of(&clustered()),
        ] {
            for (path, entry) in rootfs.entries() {
                let Content::File(bytes) = &entry.content else {
                    continue;
                };
                let text = String::from_utf8_lossy(bytes);
                started.extend(
                    programs_started(&text)
                        .into_iter()
                        .map(|words| (path.clone(), words)),
                );
            }
        }
        // The telemetry module's instances of a provider of
        // `io.systemd.Metrics`, each started by the command its row names
        // (`atomos_config::schema::telemetry::PROVIDERS`): the brake's.
        started.extend(
            atomos_config::schema::telemetry::PROVIDERS
                .iter()
                .filter_map(|provider| {
                    let (program, words) = provider.command.split_first()?;
                    (*program == PROGRAM).then(|| {
                        (
                            format!("etc/systemd/system/{}@.service", provider.unit),
                            words.iter().map(|word| (*word).to_owned()).collect(),
                        )
                    })
                }),
        );
        let starting = |path: &str| {
            if std::path::Path::new(path)
                .extension()
                .is_some_and(|extension| extension == "rules")
            {
                Starter::Udev
            } else {
                Starter::Unit
            }
        };
        for (path, words) in &started {
            assert!(
                MODES
                    .iter()
                    .any(|mode| mode.starter() == starting(path) && in_mode(words, mode)),
                "/{path} starts the program as {words:?}, which is no mode of its {:?}",
                starting(path)
            );
        }
        for mode in MODES {
            let by_us = started
                .iter()
                .any(|(path, words)| starting(path) == mode.starter() && in_mode(words, mode));
            assert_eq!(
                by_us,
                mode.starter() != Starter::Person,
                "{:?}, started by {:?}",
                mode.words(),
                mode.starter()
            );
        }
    }

    /// Every unit the updater's units pull in.
    ///
    /// Decision 0098 -- a unit required that the image does not
    /// carry fails every start of the unit that requires it, as
    /// `systemd-time-wait-sync` did, which ships in the timesyncd no atomos
    /// image carries; ordering alone needs none. The cases: every directive
    /// that pulls a unit in, the drop-ins' among them; decided by
    /// systemd.unit(5) (`Requires=`, `Wants=`, `BindsTo=`, `Requisite=`,
    /// `Upholds=`, `OnSuccess=`, `OnFailure=`, a template's instance) and
    /// systemd.timer(5) (`Unit=`).
    #[test]
    fn every_unit_the_updater_s_units_require_or_want_is_one_it_writes_or_systemd_s() {
        let rootfs = written(true, true);
        let under = format!("{}/", &DIRECTORY[1..]);
        let files: Vec<(&str, String)> = rootfs
            .entries()
            .iter()
            .filter_map(|(path, entry)| match &entry.content {
                Content::File(bytes) => Some((
                    path.strip_prefix(under.as_str())?,
                    String::from_utf8(bytes.clone()).expect("text"),
                )),
                _ => None,
            })
            .collect();
        let written: Vec<&str> = files
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| !name.contains('/'))
            .collect();
        let systemd_s = ["sysinit.target", "tpm2.target", "dev-tpmrm0.device"];
        let pulling = [
            "Requires",
            "Wants",
            "BindsTo",
            "Requisite",
            "Upholds",
            "OnSuccess",
            "OnFailure",
            "Unit",
        ];
        for (name, text) in &files {
            for needed in pulling.iter().flat_map(|directive| listed(text, directive)) {
                // An instance is its template's.
                let file = match (needed.split_once('@'), needed.rsplit_once('.')) {
                    (Some((template, _)), Some((_, kind))) => format!("{template}@.{kind}"),
                    _ => needed.clone(),
                };
                assert!(
                    written.contains(&file.as_str()) || systemd_s.contains(&file.as_str()),
                    "{name} needs {needed}, which the image may not carry"
                );
            }
        }
    }
}
