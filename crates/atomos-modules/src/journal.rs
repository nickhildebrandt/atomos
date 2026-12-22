// SPDX-License-Identifier: Apache-2.0

//! `journal` — where everything a machine runs is logged, and for how long
//! (Q-136).
//!
//! Everything logs to the journal: the owner's rule, and no field turns it
//! off. journald is systemd's and is there on every machine; what this module
//! decides is where it keeps what it is told, how long, and that it hands
//! none of it to a syslog daemon there is none of.
//!
//! ## What this module decides, and no configuration can
//!
//! - **On the state pool, where there is one**: in a dataset of its own,
//!   `atomos-journal`, which the pool is made with and the `storage` module
//!   mounts at `/var/log/journal`. Until it is mounted, and on a machine with
//!   no pool at all, the journal is in memory.
//! - **In memory, at most 64 MiB.** Memory is the machine's; that is not a
//!   field.
//! - **Nothing is forwarded to syslog.** Debian's systemd ships a drop-in that
//!   has journald hand every line to a syslog daemon; an atomos machine has
//!   none, and the build refuses an image that would. A file of the same name
//!   in `/etc` takes the place of Debian's, which stays as it is (§12a).
//! - **A journal kept on a pool is sealed** (Q-439, decisions 0083 and
//!   0255): journald's Forward Secure Sealing, an epoch a minute
//!   ([`atomos_vault::sealing::INTERVAL`]), from the moment the machine's
//!   clock is trusted until it stops. At the machine's first start, once the
//!   clock is trusted, a unit of root's
//!   ([`atomos_config::schema::journal::SEALING`]) has `journalctl
//!   --setup-keys` make the key pair and pipes the verification key into
//!   `atomos-keyring escrow`, which moves the sealing key into a dataset of
//!   its own that nothing snapshots or backs up
//!   ([`atomos_config::schema::journal::SEALING_DATASET`]), links it from
//!   where journald reads it through a directory under `/run`
//!   ([`atomos_config::schema::journal::PRESENTED`]), escrows the
//!   verification key to every administrator and the recovery key
//!   ([`atomos_config::schema::journal::RECIPIENTS`]), keeps it nowhere on
//!   the machine, and says the escrow's SHA-256 on the console. Then, at
//!   every start, a second unit of root's
//!   ([`atomos_config::schema::journal::SEALED`]) presents the key there and
//!   has journald begin a new file, which journald seals; before the machine
//!   stops it withdraws the key and has journald begin another, unsealed.
//!   journald copies the boot it held in memory to the pool without a seal
//!   of its own, and appends to a sealed file it reopens a seal of an epoch
//!   it sealed already -- systemd 257 fails both at verification -- so the
//!   key is never there for either: every boot's start, until its clock is
//!   trusted, and every stop are kept unsealed, in a file of their own.
//!   journald writes what it holds every minute, as often as an epoch
//!   begins, so that a seal follows the last entry of a quiet minute within
//!   the next. Where it seals, it installs `libgcrypt20`, which systemd 257
//!   opens only when asked to seal. A machine whose image carries no
//!   keyring -- one whose vault does not open at boot -- or whose project
//!   has nobody to escrow to keeps its journal unsealed, and every command
//!   says so (`unbuilt-journal-sealing`).
//!
//! What a configuration says is how long an entry is kept, `journal.keep`,
//! which every machine writes (decision 0100). How much of the pool the
//! journal may take is journald's own share, a tenth of the pool at most
//! 4 GiB, and no field.

use std::fmt::Write as _;

use atomos_config::schema::journal::{
    DIRECTORY, IN_MEMORY, PRESENTED, RECIPIENTS, SEALED, SEALING, SEALING_DIRECTORY, for_journald,
};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;
use atomos_vault::sealing::{
    ESCROW, INTERVAL, PRESENTED_LINE, SEALING_KEY, WITHDRAWN_LINE, recipients_written,
};

use crate::apt::{self, Request};
use crate::systemd::{
    self, Checked, DaemonSocket, Exception, Kind, Network, Output, Restart, Root, Service, User,
};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "journal";

/// Where journald reads what this project decides.
const CONFIGURATION: &str = "/etc/systemd/journald.conf.d/atomos.conf";

/// The file that takes the place of Debian's
/// `/usr/lib/systemd/journald.conf.d/syslog.conf`: the same name, in `/etc`.
const NOT_TO_SYSLOG: &str = "/etc/systemd/journald.conf.d/syslog.conf";

/// The input saying how many days an entry is kept.
const KEEP: &str = "keep";

/// The input naming the pool the journal is kept on, or nothing for memory.
const POOL: &str = "pool";

/// The input listing the keys the verification key is escrowed to, one
/// OpenSSH line each, or nothing for a journal that is not sealed.
const ESCROWED_TO: &str = "escrowed to";

/// Where the image carries the keyring, whose `escrow` takes the
/// verification key.
const KEYRING: &str = "/usr/lib/atomos/atomos-keyring";

/// The library systemd seals and verifies with: Debian 13's systemd 257
/// opens it only when it is asked to (`dlopen`), so it is no dependency of
/// systemd's and comes with nothing else -- without it `journalctl
/// --setup-keys` fails with "Operation not supported", and journald seals
/// nothing. Measured at boot, 2026-12-15.
const GCRYPT: &str = "libgcrypt20";

/// How often journald writes what it holds, and with it the seal of the
/// epoch that ended, where the journal is sealed: as often as an epoch
/// begins ([`INTERVAL`]), where journald's own default is five minutes. On
/// a quiet machine an entry is otherwise not sealed, nor the sealing key
/// stepped on, until the next entry -- or the next sync, five epochs on.
const SYNCED_EVERY: &str = "1m";

/// How long making the key pair and escrowing it may take: the primes of
/// the key pair are found in about a second.
const SEALING_LIMIT: &str = "2min";

/// What systemd reaches once the machine's clock is set by a source that
/// proved itself: the time service's to say, and nothing seals before it.
/// The units here are ordered after it and never pull it in: systemd.special
/// leaves that to the service that synchronises the clock, so a machine
/// with none seals right after the boot's flush.
const TIME_TRUSTED: &str = "time-sync.target";

/// The unit that moves the journal onto the pool at every start, and back
/// into memory before the pool goes: systemd's own.
const FLUSH: &str = "systemd-journal-flush.service";

/// journald itself, whose restart the sealing follows.
const JOURNALD: &str = "systemd-journald.service";

/// What `journalctl` is, where the units run it.
const JOURNALCTL: &str = "/usr/bin/journalctl";

/// What says a line into the journal from a unit's command: its output is
/// the unit's, which journald tags with the unit's name.
const ECHO: &str = "/bin/echo";

/// The module.
#[derive(Debug)]
pub struct Journal;

impl Module for Journal {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // The conventions it writes and installs through have to be
        // registered, or the declaration that this module calls them is only
        // a comment. Where its steps run is worked out from what they read
        // and write (Q-106).
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let days = config.journal_keeps();
        let pool = config.journal_pool().map(|pool| pool.name.value.clone());
        let sealed = config
            .seals_its_journal()
            .then(|| recipients_written(&config.recipients));
        let summary = match (&pool, &sealed) {
            (Some(pool), Some(_)) => {
                format!("Configure the journal: on the pool {pool}, sealed, {days} days")
            }
            (Some(pool), None) => format!("Configure the journal: on the pool {pool}, {days} days"),
            (None, _) => format!("Configure the journal: in memory, {days} days"),
        };
        // Not conditional: every machine logs, and this is where to.
        // Where it seals, the library it seals with, in a step of its own
        // that the plan can put first: a journal kept longer is not a
        // package installed again (Q-106).
        let installed = config
            .journal_pool()
            .filter(|_| sealed.is_some())
            .map(|pool| {
                apt::installing(
                    Step::new(
                        ID,
                        "Install the libgcrypt journald seals the journal with",
                        crate::limits::INSTALLS,
                    ),
                    [GCRYPT],
                )
                .declared("pools.name", at(&pool.name))
            });
        let mut step = Step::new(ID, summary, crate::limits::WRITES)
            .reads_nothing()
            .writes(Place::path(NOT_TO_SYSLOG))
            .writes(Place::path(CONFIGURATION))
            .with(KEEP, days.to_string())
            .with(POOL, pool.unwrap_or_default())
            .with(ESCROWED_TO, sealed.clone().unwrap_or_default());
        if sealed.is_some() {
            step = step.writes(Place::path(RECIPIENTS));
            for place in systemd::written_by(&sealing())
                .into_iter()
                .chain(systemd::written_by(&presentation()))
            {
                step = step.writes(place);
            }
        }
        Ok(installed.into_iter().chain([step]).collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if !step.installs.is_empty() {
            return apt::install(build, &Request::declared(step)?);
        }
        let input = |name: &str| {
            step.inputs.get(name).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!("a step without its {name}, which the planner always gives it"),
            })
        };
        let (keep, pool) = (input(KEEP)?, input(POOL)?);
        let escrowed_to = input(ESCROWED_TO)?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: NOT_TO_SYSLOG.to_owned(),
                contents: "[Journal]\n\
                           # No syslog daemon to hand a line to: everything stays in the \
                           journal.\n\
                           # This file takes the place of Debian's of the same name.\n\
                           ForwardToSyslog=no\n"
                    .to_owned(),
                because: "an atomos machine has no syslog daemon".to_owned(),
            },
        )?;
        let mut contents = String::from("[Journal]\n");
        if pool.is_empty() {
            contents.push_str("# No pool: the journal is lost at every boot.\nStorage=volatile\n");
        } else {
            let _ = writeln!(
                contents,
                "# Kept on the pool {pool}, in the dataset mounted here.\nStorage=persistent"
            );
        }
        if !escrowed_to.is_empty() {
            // journald's own default, said rather than inherited: it seals
            // with the key atomos-journal-seal makes, and only with one. And
            // one file for everybody (decision 0255): journald seals the file
            // it keeps for each person with the same mapping of the key's
            // state as its own, which steps on while the person's is idle --
            // measured, that file fails. So only root and the
            // administrators read the journal, and a person without
            // administration reads none of their own entries.
            let _ = writeln!(
                contents,
                "# Sealed (Q-439): verified with the key escrowed to the administrators,\n\
                 # and each epoch's seal written within the next.\n\
                 Seal=yes\nSyncIntervalSec={SYNCED_EVERY}\n\
                 # One sealed file for everybody: a person's own would share the key's state.\n\
                 SplitMode=none"
            );
        }
        let _ = writeln!(contents, "RuntimeMaxUse={}", for_journald(IN_MEMORY));
        // journald's own default, said rather than inherited: what is kept is
        // compressed where it is long enough to gain from it.
        contents.push_str("Compress=yes\n");
        let _ = writeln!(contents, "MaxRetentionSec={keep}d");
        systemfile::install(
            build.image,
            &SystemFile {
                path: CONFIGURATION.to_owned(),
                contents,
                because: "journal.keep, and where the journal is kept".to_owned(),
            },
        )?;
        if escrowed_to.is_empty() {
            return Ok(());
        }
        systemfile::install(
            build.image,
            &SystemFile {
                path: RECIPIENTS.to_owned(),
                contents: escrowed_to.clone(),
                because: "whom the journal's verification key is escrowed to".to_owned(),
            },
        )?;
        systemd::install(build.image, &sealing())?;
        systemd::install(build.image, &presentation())
    }
}

/// The unit that makes the journal's key pair: at the machine's first start
/// -- at any start whose journal has no escrow beside it in the directory of
/// this machine's ID, a pair made before whose escrow was never written
/// among them -- once the clock is trusted and journald writes to the pool,
/// it has `journalctl --setup-keys` make a new key pair and pipes the
/// verification key into `atomos-keyring escrow`, which moves the sealing
/// key into [`SEALING_DIRECTORY`], links it from where journald reads it to
/// its name in [`PRESENTED`], escrows the verification key to the keys
/// [`RECIPIENTS`] lists and says the escrow's SHA-256 on the console -- and
/// takes all of it away again where any step fails, `journalctl`'s own among
/// them (`pipefail`). The key passes through a pipe, never a file.
///
/// After trusted time, so that the key's first epoch begins at the right
/// moment: made by a clock that ran ahead, its first epoch would lie in the
/// future, and journald could seal nothing until the clock reached it. The
/// key is not there for journald until [`presentation`] presents it, so
/// journald seals nothing with it before.
///
/// Run as root ([`Root::JournalSealing`]), with no capability: the sealing
/// key is root's alone, read by journald. It may write the journal's
/// directory and the sealing key's, and nothing else; it opens no socket.
/// Of the baseline it is spared `ProcSubset=pid` alone
/// ([`Exception::JournalSealing`], §15.13): `journalctl` reads the boot ID
/// from `/proc/sys`.
fn sealing() -> Service {
    let directory = format!("{DIRECTORY}/$(cat /etc/machine-id)");
    let script = format!(
        "set -o pipefail; directory={directory} && mkdir -p \"$directory\" && \
         journalctl --setup-keys --force --interval={interval}s | \
         {KEYRING} escrow {RECIPIENTS} \"$directory\" {SEALING_DIRECTORY} {PRESENTED}",
        interval = INTERVAL.as_secs()
    );
    let mut service = Service::new(
        SEALING,
        "Make the journal's sealing key, and escrow the key that verifies it",
    )
    .running(&["/bin/sh", "-c", &script])
    .excepted(Exception::JournalSealing);
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    service.user = User::Root(Root::JournalSealing);
    service.writable = vec![DIRECTORY.to_owned(), SEALING_DIRECTORY.to_owned()];
    service.mounts = vec![DIRECTORY.to_owned(), SEALING_DIRECTORY.to_owned()];
    service.after = vec![TIME_TRUSTED.to_owned(), FLUSH.to_owned()];
    // This machine's ID, as journald names its directory: an escrow of
    // another ID's -- the machine's ID changed -- seals nothing here.
    service.conditions = vec![(
        "ConditionPathExists".to_owned(),
        Checked::AroundMachineId(format!("!{DIRECTORY}/"), format!("/{ESCROW}")),
    )];
    // The escrow's SHA-256 leaves the machine as it is said.
    service.standard_error = Output::JournalAndConsole;
    service.limits.time = Some(SEALING_LIMIT.to_owned());
    service
}

/// The unit that seals the journal (decision 0255): once the machine's
/// clock is trusted and journald writes to the pool, it presents the
/// sealing key in [`PRESENTED`], where the link journald reads leads, and
/// has journald begin a new file -- `journalctl --flush` first, for a boot
/// whose flush found the file it was to write in sealed and kept the boot in
/// memory, then `journalctl --rotate` -- which journald seals from its first
/// entry, every entry in it written while the key was there. At its stop,
/// before journald leaves the pool as the machine stops, it withdraws the
/// key and has journald begin a file again, unsealed: so that the file
/// journald finds at the next start, and copies that boot's memory into, is
/// never a sealed one. Each of the two says so in a line of its own, written
/// while the key is presented and so sealed: [`PRESENTED_LINE`] after the
/// rotation that begins the sealed file, [`WITHDRAWN_LINE`] before the key
/// goes -- synced into the file, as journald reads a unit's output when it
/// gets to it. They are where the verifier finds a boot's sealing begin and
/// end: a file with no seal before a boot's sealed files is one it accepts
/// only where those files hold the beginning, and after them only where they
/// hold the end -- so sealed files taken away and written again unsealed
/// beside the rest are found out. systemd 257 fails both at verification -- a sealed
/// file a flush copied a boot into, its entries unsealed under the epoch
/// of its first seal, and a sealed file reopened, sealed twice in one
/// epoch (decision 0255). journald restarted takes it along
/// (`PartOf=`), stopped before and started after.
///
/// Run as root ([`Root::JournalPresentation`]), with no capability:
/// journald answers `Rotate` and `FlushToVar` for root alone, and the link
/// to the key is root's. It reaches journald's varlink socket and nothing
/// else ([`DaemonSocket::Journal`], §12b): its `/run` holds that socket and
/// its own directory alone.
fn presentation() -> Service {
    let key = format!("{SEALING_DIRECTORY}/{SEALING_KEY}");
    let presented = format!("{PRESENTED}/{SEALING_KEY}");
    let mut service = Service::new(
        SEALED,
        "Seal the journal from the moment the clock is trusted until the machine stops",
    )
    .running(&[JOURNALCTL, "--flush"])
    .wanted_by("multi-user.target");
    service.start_before = vec![vec![
        "/bin/ln".to_owned(),
        "-s".to_owned(),
        key,
        presented.clone(),
    ]];
    service.start_after = vec![
        vec![JOURNALCTL.to_owned(), "--rotate".to_owned()],
        vec![ECHO.to_owned(), PRESENTED_LINE.to_owned()],
    ];
    // The end said, and journald made to have written it, while the key is
    // still there. Then the sealed file put away, and journald's files synced: systemd 257
    // writes a file's final seal as it rotates and again as it closes it,
    // which fails once the file is archived -- but succeeds, a second seal
    // of one epoch, should journald close it while it is still being
    // archived, as it does when it stops right after (decision 0255).
    service.stop_after = vec![
        vec![ECHO.to_owned(), WITHDRAWN_LINE.to_owned()],
        vec![JOURNALCTL.to_owned(), "--sync".to_owned()],
        vec!["/bin/rm".to_owned(), "-f".to_owned(), presented],
        vec![JOURNALCTL.to_owned(), "--rotate".to_owned()],
        vec![JOURNALCTL.to_owned(), "--sync".to_owned()],
    ];
    service.kind = Kind::Standing;
    service.restart = Restart::Never;
    service.user = User::Root(Root::JournalPresentation);
    service.network = Network::Unix;
    service.daemon_socket = Some(DaemonSocket::Journal);
    service.directories.runtime = vec![PRESENTED.trim_start_matches("/run/").to_owned()];
    service.mounts = vec![DIRECTORY.to_owned(), SEALING_DIRECTORY.to_owned()];
    service.wants = vec![format!("{SEALING}.service")];
    service.after = vec![
        TIME_TRUSTED.to_owned(),
        JOURNALD.to_owned(),
        FLUSH.to_owned(),
        format!("{SEALING}.service"),
    ];
    service.part_of = vec![JOURNALD.to_owned()];
    service
}
