// SPDX-License-Identifier: Apache-2.0

//! What a machine is told of its updates, and the names its updater's
//! units, files and sockets go by (decisions 0067, 0078 and 0098).
//!
//! A project's file says nothing of where its updates come from: there are
//! two ways (decision 0098, the owner's of 2026-12-16), and neither is a
//! field. Without a Management Server, an administrator's `atomos publish`
//! builds each machine and pushes its image to it, over mutual TLS, to the
//! machine's receiver, which hands it to its writer; with one, the
//! Management Server builds and rolls out, and machines fetch from it (not
//! built: M9.2). So every machine of a project that admits an
//! administrator -- someone who can sign a version -- takes updates; one of
//! a project with none takes none, as nobody could sign one.
//!
//! One block says how versions reach a machine, `updates`, and its one
//! field the networks an administrator's `atomos publish` reaches the
//! machine's receiver from, `reachable_from` -- a choice written wherever
//! it applies (decision 0100), whose recommendation is decision 0098's
//! rule: the networks the project runs that the machine is on, but one the
//! internet reaches into, one whose DHCP pool hands an address to any
//! device -- a network for guests, until `for: guests` names one -- and one
//! whose clients are kept apart where it has no address of its own
//! ([`crate::choices`]). Written empty, no network reaches it, and
//! versions reach the machine by an installer stick alone, which weakens it
//! (`updates-by-stick-alone`) and so is acknowledged with why.

use atomos_yaml::Spanned;

use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// Where versions reach a machine of a project that admits an
/// administrator from (decision 0098): a block of one field, a choice
/// written wherever it applies (decision 0100), and read by
/// [`crate::schema::Config::pushed_from`].
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Updates {
    /// The networks the machine's receiver answers on ([`RECEIVER`], on
    /// [`RECEIVE_PORT`]), where an administrator's `atomos publish`
    /// reaches it from. Written empty, none: by an installer stick alone --
    /// no receiver, no account, no opening, and every version, a fix of a
    /// flaw among them, waits for somebody at the machine. Where the list
    /// itself was written, too, so that an empty one can be pointed at.
    pub reachable_from: Spanned<Vec<Spanned<String>>>,
}

impl Described for Updates {
    const BLOCK: &'static Block = {
        let (reachable_from,) = match None::<&Self> {
            Some(Self { reachable_from }) => (Some(reachable_from),),
            None => (None,),
        };
        &Block {
            name: "Updates",
            help: "Where versions reach a machine of a project that admits an administrator from \
                (decision 0098): a block of one field, a choice written wherever it applies \
                (decision 0100), and read by `crate::schema::Config::pushed_from`.",
            closed: true,
            fields: &[Field::of(
                reachable_from,
                "reachable_from",
                Kind::Opening,
                Absence::Refused(
                    "the block's one field: `updates` written says where its receiver answers; \
                        written empty, nowhere, and versions reach the machine by stick alone \
                        (`updates-by-stick-alone`)",
                ),
                "The networks the machine's receiver answers on (`RECEIVER`, on `RECEIVE_PORT`), \
                    where an administrator's `atomos publish` reaches it from. Written empty, \
                    none: by an installer stick alone -- no receiver, no account, no opening, and \
                    every version, a fix of a flaw among them, waits for somebody at the machine. \
                    Where the list itself was written, too, so that an empty one can be pointed \
                    at.",
            )],
        }
    };
}

/// Where an image carries `atomos-update`, which writes a newer version into
/// the machine's free slot.
pub const PROGRAM: &str = atomos_programs::UPDATE.path;

/// Where an image that takes updates carries `atomos-trial-generator`, the
/// generator that lays [`ON_TRIAL`] and [`RESCUED_ON_TRIAL`] over their
/// units on a boot systemd-boot counts (decision 0067).
pub const TRIAL_GENERATOR: &str = atomos_programs::TRIAL_GENERATOR.path;

/// Where the build lists the administrators whose signature it takes.
pub const ADMINISTRATORS: &str = "/etc/atomos/administrators";

/// Where the build writes the velocity brake's limits the writer counts an
/// update by (decision 0097).
pub const BRAKE: &str = atomos_brake::limits::IN_IMAGE;

/// Where the build writes the entries that keep the workloads' data the
/// version keeps (roadmap M5.87, decision 0097).
pub const ENTRIES: &str = atomos_brake::kept::IN_IMAGE;

/// Where the build writes the public half of the project's recovery key,
/// on every machine of a project that has one (decision 0097; decision 0258
/// as amended 2026-12-24): the updater's, and what atomos Setup escrows a
/// machine's own key to.
pub const RECOVERY: &str = "/etc/atomos/recovery";

/// The socket a push into slot `slot` comes in on, which [`RECEIVER`]
/// alone reaches, as [`RECEIVE_ACCOUNT`]: systemd accepts each connection
/// and starts an instance of [`writer`] for it.
#[must_use]
pub fn push_socket(slot: &str) -> String {
    format!("atomos-update-push-{slot}.socket")
}

/// The writer of a push into slot `slot`: a template whose instance systemd
/// starts for each connection [`push_socket`] accepts, the connection its
/// standard input and output, allowed its own slot's two partitions alone
/// (`atomos_program_manifest::facts::SLOT_LINKS`). [`REBOOT`] starts the machine again where it wrote.
#[must_use]
pub fn writer(slot: &str) -> String {
    format!("atomos-update-push-{slot}@.service")
}

/// The directory the push sockets and the report's are bound in: of `/run`,
/// what the receiver sees, read-only, in the empty one it is given.
pub const SOCKETS: &str = "/run/atomos-update";

/// Where [`push_socket`] listens for slot `slot`.
#[must_use]
pub fn pushed_at(slot: &str) -> String {
    format!("{SOCKETS}/push-{slot}")
}

/// The socket the machine's report is asked on, which [`RECEIVER`] alone
/// reaches, as [`RECEIVE_ACCOUNT`]: systemd starts an instance of
/// [`REPORTER`] for each connection.
pub const REPORT_SOCKET: &str = "atomos-update-report.socket";

/// The template that says the machine's report on each connection.
pub const REPORTER: &str = "atomos-update-report@.service";

/// Where [`REPORT_SOCKET`] listens, in [`SOCKETS`].
pub const REPORTED_AT: &str = "/run/atomos-update/report";

/// What a push's writer exits with where it took nothing and nothing is
/// wrong with the machine -- what was pushed refused, a connection cut --
/// which its unit counts as a success, so that a refused push fails no unit
/// and no trial: `atomos_update::program::REFUSED`.
pub const TAKE_REFUSED: u8 = 3;

/// The unit that waits for the moment the machine starts again where a
/// push's writer left a reason to in [`RESTART`] (M9.63): the
/// `OnSuccess=` of each writer, started on a condition of systemd's alone,
/// that a reason is there. It runs `atomos-update restart` as
/// [`RESTART_ACCOUNT`], which decides when and never whether -- as a
/// person's session in front of the machine and logind's block inhibitors
/// allow, within the deadline of a version marked security-critical, at
/// once where nobody is and nothing holds it -- and ends in success at that
/// moment alone, whereupon it starts [`REBOOT`], on a server of a site's
/// cluster [`ADMISSION`] first. Every other end is a failure, which starts
/// nothing.
pub const RESTARTER: &str = "atomos-update-restart.service";

/// The account [`RESTARTER`] runs as (M9.63): a service account, no
/// password, no home, no shell, and no capability, which reads logind's
/// sessions and inhibitors on the system bus -- as no root, which could ask
/// systemd's manager there for anything; and not a user of the moment,
/// whose connection Debian's system bus closes as it opens (as
/// [`NETWORKS_ACCOUNT`] found).
pub const RESTART_ACCOUNT: &str = "atomos-restart";

/// The unit that starts the machine again where the updater left a reason
/// to in [`RESTART`] (decisions 0067 and 0098): the `OnSuccess=` of
/// [`RESTARTER`] -- on a server of a site's cluster of [`ADMISSION`] --
/// once the moment came, and wanted by [`TRIAL_RESTART`] for
/// [`FALLBACK`]'s reason, with no command of its own -- systemd starts the
/// machine again as it succeeds (`SuccessAction=reboot`) -- and started on
/// a condition of systemd's alone, that a reason is there. A command of
/// its own that decided, or an `ExecCondition=`, would end it in success
/// whatever it said, and start the machine again for a push refused
/// (measurement 0234, systemd 257: a unit skipped by its
/// `ExecCondition=` triggers its `OnSuccess=` too, one skipped by a
/// condition of systemd's does not).
pub const REBOOT: &str = "atomos-update-reboot.service";

/// Where a reason to start the machine again is left
/// (`atomos_update::machine::RESTART`): the runtime directory of the units
/// that decide it -- each writer, where it wrote a version, and
/// [`FALLBACK`], where the version on trial falls back -- each reason a
/// file of its own, read by [`RESTARTER`]'s and [`REBOOT`]'s conditions and
/// by [`RESTARTER`] itself. Of `/run`, so that a
/// reason lasts the boot it was left in and no longer.
pub const RESTART: &str = "/run/atomos-update-restart";

/// Where [`RESTARTER`] marks that it waits (`atomos_update::machine::WAITING`):
/// the one file of its own runtime directory, which systemd removes at each
/// of its ends -- a failure, a kill, a start refused before its program ran
/// -- so that the report says of a version written whether anything waits
/// for its restart (the coordinator's choice A of 2027-01-01).
pub const WAITING: &str = "/run/atomos-update-waiting/waiting";

/// The unit that admits a restart of a server of a site's cluster into a
/// version written (roadmap M5.244): each writer's `OnSuccess=` there, and
/// wanted by [`TRIAL_RESTART`] for the trial's reason, in place of
/// [`REBOOT`], which it starts on its own success -- only while
/// the other voters of the cluster's etcd keep the quorum without this
/// one, the cluster's turn held, or where the administrator risked it --
/// and started on the same condition of systemd's as [`REBOOT`], that a
/// reason is in [`RESTART`].
pub const ADMISSION: &str = "atomos-update-admission.service";

/// The unit that, at every start of a server of a site's cluster once k3s
/// started and the boot is marked good, gives the cluster's turn back where
/// this server holds it and its member is back with the quorum whole
/// (roadmap M5.244).
pub const REJOIN: &str = "atomos-update-rejoin.service";

/// The unit that, at every start of a server of a site's cluster once k3s
/// started, puts the cluster's turn again under a lease of its own where
/// this server holds it -- it restarted on it -- so that the turn outlasts
/// its trial and its rejoin however long the start took (roadmap M5.244;
/// decision 0148, amended 2026-12-26).
pub const RENEWAL: &str = "atomos-update-renewal.service";

/// Where [`ADMISSION`] says how it stands, its runtime directory's: what
/// the machine's report says (`atomos_update::quorum::ADMISSION`).
pub const ADMISSION_STANDING: &str = "/run/atomos-update-admission/standing";

/// Where [`REJOIN`] says how it stands, as [`ADMISSION_STANDING`]
/// (`atomos_update::quorum::REJOIN`).
pub const REJOIN_STANDING: &str = "/run/atomos-update-rejoin/standing";

/// k3s's client of its etcd, which [`ADMISSION`], [`RENEWAL`] and [`REJOIN`]
/// are handed as their credentials -- each its name among them
/// (`atomos_update::quorum::ETCD_FILES`), atomos's own by its prefix, and
/// the file k3s keeps it in (`atomos_etcd::client::K3S`): the cluster's
/// authority every member's certificate is taken by, the client's
/// certificate and its key, under k3s's data ([`crate::project::K3S_TLS`]).
/// Each unit loads them from k3s's file by its path
/// (`LoadCredential=<name>:<file>`), never by a name alone, which systemd
/// would look up first in what the machine was handed at its start
/// (decision 0337); systemd reads them as root into each unit's own
/// credentials, in memory: the units run as [`QUORUM_ACCOUNT`], and read
/// no other file of k3s's. Beside each stands its default,
/// [`atomos_secret::credential::NOT_GIVEN`] (`SetCredential=`), which systemd
/// hands where k3s has not made the file: the unit starts, and the program
/// says which file k3s has not made, rather than systemd failing the unit
/// before it ran (`243/CREDENTIALS`, systemd.exec(5)).
pub const ETCD_CREDENTIALS: [(&str, &str); 3] = [
    (
        "atomos.etcd-server-ca.crt",
        "/var/lib/rancher/k3s/server/tls/etcd/server-ca.crt",
    ),
    (
        "atomos.etcd-client.crt",
        "/var/lib/rancher/k3s/server/tls/etcd/client.crt",
    ),
    (
        "atomos.etcd-client.key",
        "/var/lib/rancher/k3s/server/tls/etcd/client.key",
    ),
];

/// The unit the claim `updates:quorum_uncredentialed` reads what the
/// units that ask the cluster's etcd are handed in: a copy of [`RENEWAL`]
/// under `/run/systemd/system`, its command the test daemon's
/// `read-credentials`. On a test image alone -- the test daemon is laid
/// by the test image's layer, after the build -- and for the length of the
/// check alone: no image the build makes carries it, which the build's
/// audit holds (its sixth rule refuses a service whose program the image
/// does not have).
pub const CREDENTIALS_ASKED: &str = "atomos-asked-quorum-credentials.service";

/// The socket an administrator's `atomos publish` reaches the machine on
/// over the interface `interface` (decision 0098, roadmap M9.61): bound to
/// it, systemd accepts each connection on [`RECEIVE_PORT`] there, so many
/// at a time and from one address at a time, and starts an instance of
/// [`RECEIVER`] for it. One on each interface the receiver listens on
/// (`crate::openings::received_on`), and on no other.
#[must_use]
pub fn receiver_socket(interface: &str) -> String {
    format!("atomos-update-receive@{interface}.socket")
}

/// The receiver: a template whose instance systemd starts for each
/// connection a [`receiver_socket`] accepts, the connection its standard
/// input -- `atomos-update receive`, as [`RECEIVE_ACCOUNT`], with no
/// capability. It completes mutual TLS before it reads anything of the
/// connection's, admits an administrator's certificate for one of the
/// machine's two principals alone, and hands the connection to the free
/// slot's [`push_socket`] or to [`REPORT_SOCKET`], each its alone to reach.
pub const RECEIVER: &str = "atomos-update-receive@.service";

/// How many connections each [`receiver_socket`] takes at once, and how
/// many from one address: a push and the reports an administrator's
/// `atomos publish` asks while it waits are one connection each, one after
/// the other, so four from one address leave room for a second
/// administrator, a client whose last connection is still closing, and
/// nothing an address alone can hold the rest of (§12, a limit counted per
/// source). Counted on each interface, so that a flood on one network
/// takes none of another's connections; and held in all to what sixteen
/// instances may hold, so that decision 0098's bound holds whatever the
/// number of interfaces. Of them, one at a time carries a publication
/// ([`RECEIVING`]); the rest are what comes before a handshake is made,
/// which a stranger may hold.
pub const RECEIVER_CONNECTIONS: (u32, u32) = (16, 4);

/// The runtime directory of [`RECEIVER`], kept past each instance's run
/// (decision 0098, amended 2026-12-26): its one file, `publication`, the
/// lock a receiver holds while it carries a publication -- a push, or a
/// report asked -- and in it the name of the administrator who began it,
/// so that a second administrator's connection, once admitted, is refused
/// at once with who began the one under way
/// (`atomos_update::machine::PUBLICATION`).
pub const RECEIVING: &str = "/run/atomos-update-receiving";

/// The TCP port the receiver answers on. Not 22, which is SSH's, nor 443,
/// which is the Web's: a port of its own, so that the firewall opens it
/// for this alone.
pub const RECEIVE_PORT: u16 = 7443;

/// The name the receiver's key is given to it under, as its credential:
/// the key its project made for the machine, which the keyring gives from
/// the vault ([`crate::schema::vault::receiver_entry`]).
pub const RECEIVER_KEY: &str = "receiver.key";

/// The keyring's table of the receiver's key: the `updates` module's part
/// of the keyring's.
#[must_use]
pub fn receiver_table() -> String {
    format!("{}/updates", atomos_vault::CREDENTIAL_TABLES)
}

/// The account the receiver runs as (decision 0098): a service account,
/// no password, no home, no shell, and no capability -- the one that may
/// reach the push sockets and the report's, each its own.
pub const RECEIVE_ACCOUNT: &str = "atomos-receive";

/// The account a server of a site's cluster asks its etcd as, for
/// [`ADMISSION`], [`RENEWAL`] and [`REJOIN`] (roadmap M5.244): a service
/// account, no password, no home, no shell, no capability -- k3s's client
/// of etcd handed to it by systemd, and how each stands kept in a runtime
/// directory it owns past its run, for the report, which a user of the
/// moment may not keep (§12b).
pub const QUORUM_ACCOUNT: &str = "atomos-quorum";

/// The account the check of the version's own networks asks NetworkManager
/// as ([`NETWORKS`], REQ-UPDATE-247): a service account, no password, no
/// home, no shell, no capability. Not a user of the moment: Debian's system
/// bus closed the connection of one as it opened, at every start of the
/// check in QEMU on 2026-12-28 and for `busctl` run as one by hand, though
/// the name service found its name and group; `nobody` and this account it
/// lets in.
pub const NETWORKS_ACCOUNT: &str = "atomos-networks";

/// The slots, by where they lie on the disk: the writer's instances, and
/// the names their partitions are linked by under
/// `atomos_program_manifest::facts::SLOT_LINKS`.
pub const SLOTS: [&str; 2] = ["a", "b"];

/// The udev rules that make those links.
pub const SLOT_RULES: &str = "/etc/udev/rules.d/70-atomos-slots.rules";

/// The unit that starts the machine again where the version that runs is on
/// trial and its boot did not complete: a try of it counted off each time,
/// until systemd-boot starts the version before -- no person needed.
/// Started by its timer for a boot that hangs, and at once by a check of
/// the boot's assessment that failed, through [`CHECK_FAILED`]. It
/// decides, confined (`atomos-update trial`), and leaves its reason in
/// [`RESTART`], [`TRIAL_REASON`], which reaches
/// [`TRIAL_RESTART`]; staying active once it ran, so that its program runs
/// to its end whatever systemd counted of it (roadmap M9.103).
pub const FALLBACK: &str = "atomos-update-fallback.service";

/// The target of atomos's own that a check of the boot's assessment that
/// failed for good reaches (the unit module's checks' `OnFailure=`), and
/// which wants [`FALLBACK`] alone: so that no unit names [`FALLBACK`] in
/// its `OnFailure=`, and systemd 257 never weighs which of several failed
/// checks started it -- it said "multiple trigger source candidates for
/// exit status propagation" at every start of [`FALLBACK`], its timer's
/// too, once two checks had failed (measurement 0573). Its every start
/// starts [`FALLBACK`] where it is not active: a run that ended well
/// stands, a run that failed is run again by the next check that fails.
/// Nothing is ordered after it.
pub const CHECK_FAILED: &str = "atomos-update-check-failed.target";

/// The reason [`FALLBACK`] leaves where the version on trial starts again
/// (`atomos_update::machine::Restart::Trial`), its last act: in [`RESTART`],
/// [`REBOOT`]'s condition, as every reason.
pub const TRIAL_REASON: &str = "/run/atomos-update-restart/trial";

/// The target of atomos's own that a path unit reaches once
/// [`TRIAL_REASON`] is there (`PathExists=`), and which wants [`REBOOT`] -- or, on a server of a
/// site's cluster that takes pushed versions, [`ADMISSION`], which starts
/// it on its own success: the trial's start again started by its reason,
/// never by [`FALLBACK`]'s state, which systemd 257 may count as done while
/// the trial still runs (roadmap M9.103). A target stays active once
/// reached, so a reason starts it once; a reload starts it anew as it
/// re-reads the path unit, which starts its wants again where they are
/// inactive (measurement 0415) -- an admission that refused is asked again
/// then, while the reason stands, five starts within four minutes at most
/// and one line in the journal a change of its standing (decision 0148).
pub const TRIAL_RESTART: &str = "atomos-update-trial-restart.target";

/// The timer that starts [`FALLBACK`], once, a while after the vault is
/// open -- a person typing its passphrase may take any time.
pub const FALLBACK_TIMER: &str = "atomos-update-fallback.timer";

/// The unit that reads the minimum version the machine's TPM holds
/// (decision 0078) -- the counter atomos Setup defined, a machine whose TPM
/// has none said (decision 0094 as amended 2026-12-26) -- and holds the
/// version that runs to it: one of the checks `boot-complete.target` waits
/// for, so that a version that cannot read the minimum, which no update is
/// written without, falls back.
pub const FLOOR: &str = "atomos-update-floor.service";

/// The unit that checks, at every start, that the version's own
/// administration and update networks come up as NetworkManager says it
/// (`atomos-update networks held`; REQ-UPDATE-247, the archreview-r78
/// addendum): one of the checks `boot-complete.target` waits for, so that
/// a version whose network configuration is broken falls back, while a
/// network that never answers, a cable out or a card away fails nothing.
pub const NETWORKS: &str = "atomos-update-networks.service";

/// The claim that the version that runs is held to the minimum ([`FLOOR`]):
/// claimed on every machine that takes updates, and on no other.
pub const FLOOR_CLAIM: &str = "updates:floor";

/// The unit that reads the hardware the machine has and records it for the
/// writer, which is confined from the processor's flags and the machine's
/// network interfaces (the owner's decision of 2026-12-16): wanted by each
/// writer's instance and started before it, so that a version is held to
/// what the machine has at the moment it would be written.
pub const HARDWARE: &str = "atomos-update-hardware.service";

/// The unit that raises the minimum to the version that runs, once
/// `systemd-bless-boot` marked it good: on every boot that is not on trial.
pub const RAISE: &str = "atomos-update-raise.service";

/// How long [`FLOOR`] may take, in seconds, as its `TimeoutStartSec=`
/// says: two minutes for the clock where a version below the minimum
/// waits for it, the TPM read once before, and the rest to spare. What the
/// claim of the check's pass waits for it at the most (roadmap M9.101).
pub const FLOOR_TIMEOUT: u32 = 300;

/// How long [`RAISE`] may take, in seconds, as its `TimeoutStartSec=`
/// says: five minutes for the clock, five of tries for the record and five
/// for the counting, and five to spare. What the claims that read the
/// counter and the record wait for it at the most, its end not seen.
pub const RAISE_TIMEOUT: u32 = 1200;

/// The unit that reads the boot's identifier and the TPM's clock for the
/// velocity brake (decision 0097) before each writer's pass, where the
/// writer reads them: the writer reaches no TPM, and nothing its `+`
/// commands leave in its `/run` outlasts them.
pub const BRAKE_CLOCK: &str = "atomos-update-brake-clock.service";

/// The unit that keeps the velocity brake's ledger for the security
/// evidence's period (decisions 0097, 0160 and 0307): `atomos-update brake
/// keep`, every hour from its timer of the same name, after [`BRAKE_CLOCK`]
/// read the clocks -- so that a machine no update reaches still takes away
/// what is past the period, by authenticated time.
pub const BRAKE_KEEP: &str = "atomos-update-brake-keep.service";

/// The timer that starts [`BRAKE_KEEP`] every hour.
pub const BRAKE_KEEP_TIMER: &str = "atomos-update-brake-keep.timer";

/// The day a count of 1 stands for, as days since 1970-01-01,
/// `atomos_image::floor::EPOCH_DAY`, held to it the same way.
pub const FLOOR_EPOCH_DAY: i64 = 20_454;

/// Where the unit that reads the minimum leaves the counter's eight bytes
/// as it read them at boot, `atomos_image::floor::DIRECTORY` and its
/// `COUNT`, held to them the same way: what a machine whose clock nothing
/// can set still holds, as nothing raised it since.
pub const FLOOR_READ_COUNT: &str = "/run/atomos-update-floor/count";

/// And the record's beside it, `atomos_image::floor::proven::VALUE`, held
/// to it the same way.
pub const FLOOR_READ_RECORD: &str = "/run/atomos-update-floor/proven";

/// And the mark it leaves where the TPM holds no record,
/// `atomos_image::floor::proven::ABSENT`, held to it the same way.
pub const FLOOR_READ_NO_RECORD: &str = "/run/atomos-update-floor/proven-absent";

/// And the mark it leaves where the TPM holds a record never written,
/// `atomos_image::floor::proven::UNWRITTEN`, held to it the same way.
pub const FLOOR_READ_RECORD_UNWRITTEN: &str = "/run/atomos-update-floor/proven-unwritten";

/// And the mark it leaves where the TPM holds an index of the record's shape
/// under another write policy, `atomos_image::floor::proven::UNBOUND`, held
/// to it the same way.
pub const FLOOR_READ_RECORD_UNBOUND: &str = "/run/atomos-update-floor/proven-unbound";

/// And the marks it leaves where the TPM refused it the counter,
/// `atomos_image::floor::FAILED`, or the record,
/// `atomos_image::floor::proven::FAILED`, held to them the same way: a half
/// read as none for a refusal is no half read at all.
pub const FLOOR_READ_COUNT_REFUSED: &str = "/run/atomos-update-floor/failed";

/// See [`FLOOR_READ_COUNT_REFUSED`].
pub const FLOOR_READ_RECORD_REFUSED: &str = "/run/atomos-update-floor/proven-failed";

/// What a unit of atomos's that stops the machine when it fails is given on
/// a boot systemd-boot counts, under `/run/systemd/generator/<unit>.d/`: a
/// failure starts the machine again, a try counted off, until systemd-boot
/// starts the version before (decision 0067). The image carries it here;
/// [`TRIAL_GENERATOR`] lays it over each such unit where the boot is
/// counted.
pub const ON_TRIAL: &str = "/usr/lib/atomos/on-trial.conf";

/// The name [`ON_TRIAL`] is laid over a unit under, in
/// `/run/systemd/generator/<unit>.d/`: after every drop-in atomos writes,
/// so that what it says holds (`atomos_init::slot::ON_TRIAL_NAMED`).
pub const ON_TRIAL_NAMED: &str = "99-atomos-on-trial.conf";

/// What [`TRIAL_GENERATOR`] lays over emergency and rescue mode on a boot
/// systemd-boot counts, beside [`ON_TRIAL`]: their message's end -- Enter
/// pressed -- starts the machine again, and so does [`TRIAL_WINDOW`] in it
/// (decision 0067). The image carries it here.
pub const RESCUED_ON_TRIAL: &str = "/usr/lib/atomos/rescued-on-trial.conf";

/// How long a boot on trial has to be marked good before the machine is
/// started again, a try counted off (decision 0067): the fallback timer's
/// `OnActiveSec=`, from the vault opened, and the longest a shell in
/// emergency or rescue mode is left on trial. The rule: a version is rolled
/// back only where its boot has not reached good by then. The window guards
/// against a hang, not against a slow start -- a version that is healthy
/// and slow is never rolled back for its slowness -- so it lies well above
/// the longest boot measured, which a hang far outlasts.
pub const TRIAL_WINDOW: &str = "15min";

/// What a machine of the project is told of its updates, from the project
/// file it is assembled with: present where the project admits an owner,
/// who can sign a version (decision 0096).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The project's name, which a manifest is signed for.
    pub project: String,
    /// Where the project file lists its administrators.
    pub at: crate::error::Location,
    /// The project's owners, the administrators it admits with `full`
    /// (decision 0096): whose signature a version is taken under, and whose
    /// certificate the receiver admits.
    pub administrators: Vec<atomos_vault::administrator::Administrator>,
    /// The velocity brake's limits the machine counts an update by
    /// (decision 0097): the project's `brake` block, over atomos's
    /// defaults.
    pub brake: atomos_brake::limits::Limits,
    /// The entries that keep the workloads' data the version keeps, where
    /// the machine is a member of the cluster that runs them (roadmap
    /// M5.87): each one a newer version no longer keeps is a deletion the
    /// machine counts before it writes that version (decision 0097).
    pub entries: atomos_brake::kept::Kept,
    /// The table of standing of a project without a plane that keeps an
    /// admission register: compiled by its command line from the register
    /// its store keeps as it builds the image, in the form
    /// `atomos-revocation-project` writes, carried by the image and
    /// installed as the machine's at every start ([`STANDING`]; decisions
    /// 0379 item 15 and 0415 item 6, as amended on 2026-12-31) -- the
    /// table, never the register's log, whose grants name the
    /// administrators' keys (D-20261230-0023). The project's file says
    /// nothing of it, so the configuration's reader leaves it out.
    pub standing: Option<Vec<u8>>,
}

/// The unit that installs the table of standing the image carries as the
/// machine's, at every start, before anything reads it (`atomos-update
/// standing`; decisions 0379 and 0415).
pub const STANDING: &str = "atomos-update-standing.service";

/// The public half of the project's recovery key, and where the project
/// file writes it: what may give any approval of the velocity brake alone
/// (decision 0097), and what a machine whose TPM opens its vault has its own
/// key escrowed to (decision 0258 as amended 2026-12-24) -- the machine's
/// [`crate::schema::Config::recovery`], read apart from [`Published`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryKey {
    /// The key.
    pub key: atomos_vault::administrator::PublicKey,
    /// Where its `key` is written.
    pub at: crate::error::Location,
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{Administrator, PrivateKey};

    use super::{push_socket, pushed_at, writer};
    use crate::project::read;

    /// A project of one machine, its one administrator `nick` -- admitted
    /// by himself where `admitted` says -- and `more` after it.
    fn project(more: &str, admitted: bool) -> Result<crate::project::Project, String> {
        let key = PrivateKey::generate().expect("a key");
        let record = Administrator {
            name: "nick".to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-12".parse().expect("a day"),
            expires: "2027-12-12".parse().expect("a day"),
        };
        let mut entry = format!(
            "  - name: nick\n    mail: nick@example.org\n    key: {}\n    created: 2026-12-12\n    \
             expires: 2027-12-12\n",
            record.key
        );
        if admitted {
            let owner = atomos_vault::administrator::Appointment {
                mail: "nick@example.org".to_owned(),
                external: false,
                rights: atomos_vault::administrator::rights::Grants::full(),
            };
            let signature = record
                .admitted_by(&key, &owner)
                .expect("signed")
                .to_string();
            entry.push_str(
                "    rights:\n      - right: full\n    admitted:\n      by: nick\n      signature: \
                 |\n",
            );
            for line in signature.lines() {
                entry.push_str("        ");
                entry.push_str(line);
                entry.push('\n');
            }
        }
        read(
            "atomos.project.yaml",
            &format!(
                "name: office\nsites:\n  - name: office\n    timezone: Europe/Berlin\nmachines:\n  \
                 - name: gw\n    instances: one\nadministrators:\n{entry}{more}"
            ),
        )
        .map_err(|error| atomos_error::said(&error))
    }

    #[test]
    fn a_project_says_nothing_of_where_its_updates_come_from() {
        // Removed with the push (decision 0098): no address, no block.
        let why = project(
            "update:\n  from: https://images.example.net/office/\n",
            true,
        )
        .expect_err("refused");
        assert!(why.contains("update"), "{why}");
    }

    #[test]
    fn a_machine_of_a_project_with_an_administrator_is_told_its_project_and_who_signs() {
        let assembled = |admitted: bool| {
            let mut read = project("", admitted).expect("it reads");
            let machine = crate::project::image("gw.atomos.yaml", "").expect("read");
            let mut files = vec![(0, "gw.atomos.yaml".to_owned(), machine)];
            crate::recommended::fill(&mut read, "atomos.project.yaml", &mut files).expect("filled");
            let read_files = files
                .into_iter()
                .map(|(index, path, file)| (&read.machines[index], path, file))
                .collect();
            crate::project::assemble_every(&read, "atomos.project.yaml", read_files)
                .expect("assembled")
                .remove(0)
                .2
        };
        let told = assembled(true).published.expect("told");
        assert_eq!(told.project, "office");
        assert!(told.at.line > 1);
        assert_eq!(
            told.administrators
                .iter()
                .map(|administrator| administrator.name.as_str())
                .collect::<Vec<_>>(),
            ["nick"]
        );
        // Nobody admitted, nobody to sign a version: no update taken.
        assert_eq!(assembled(false).published, None);
    }

    #[test]
    fn each_slot_has_its_push_socket_and_its_writer() {
        assert_eq!(push_socket("a"), "atomos-update-push-a.socket");
        assert_eq!(writer("b"), "atomos-update-push-b@.service");
        assert_eq!(pushed_at("a"), "/run/atomos-update/push-a");
    }
}
