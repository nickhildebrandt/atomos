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
//! - **Each person reads their own entries** (Q-557, systemd's standard):
//!   `SplitMode=uid`, said rather than inherited -- journald keeps the
//!   entries of a person's programs in a file of their own, which they read
//!   with plain `journalctl`, and administrators, through the group `adm`,
//!   read all of it. Only a journal kept on a pool is split so: in memory,
//!   journald keeps one file, which administrators alone read.
//! - **Nothing is sealed** (`Seal=no`): journald's Forward Secure Sealing
//!   broke by itself and proved nothing, so a machine's journal is not
//!   tamper-evident until atomos seals it itself (roadmap M4.123), and every
//!   command says so of a machine that keeps it on a pool
//!   (`unbuilt-journal-sealing`).
//! - **The days are kept by the clock as the time service set it**
//!   (decision 0295): journald keeps nothing by age (`MaxRetentionSec=0`),
//!   which would judge an entry by the clock as it read when the entry came
//!   -- a clock that started a year behind had journald remove the boot's
//!   beginning the moment the time service stepped it. `atomos-time
//!   retain-journal` ([`RETENTION`]), hourly from its timer, removes the
//!   archives whose newest entry was written more than the security
//!   evidence's days ago, each dated by the clock as the steerer recorded it set
//!   ([`atomos_time::retention`]); journald begins a new file after a tenth
//!   of the days at most (`MaxFileSec=`), so an entry outlives its days by
//!   no more than that tenth. A run that kept the journal so says it last
//!   ([`atomos_time::program::kept`]), and `journal:keep` reads that
//!   verdict from the run's own lines, never the unit's `Result=`: systemd
//!   257 may count the run done while it still runs, kill it and record a
//!   success.
//!
//! - **A stop keeps every record sent before journald leaves the pool**
//!   (REQ-OBSERVE-391): as the machine stops, systemd's
//!   `systemd-journal-flush.service` asks journald to leave the pool before
//!   the journal's dataset is unmounted, and journald serves that request
//!   before the records waiting on its sockets -- whatever it reads after
//!   goes to memory, which the restart empties. Where the journal is kept on
//!   a pool, the unit's stop has journald synchronise first
//!   (`journalctl --sync`, which answers once every record sent before it is
//!   written), then leave. Each command is bounded by the unit's own stop
//!   timeout, 90 s: a journald that does not answer never holds the
//!   machine's restart longer -- journalctl is ended, systemd says so, the
//!   rest of the stop is not run, and the machine stops on. Every restart
//!   the machine orders itself -- a restore's, an update's, a trial's --
//!   keeps so its end.
//!
//! - **Files of 16 MiB at most** (`SystemMaxFileSize=`): journald makes each
//!   file with a hash table sized for the file at its most and writes it at
//!   once, and on a full pool OpenZFS charges what is in flight many times
//!   over against the journal's room; the room is proven for files of this
//!   size (`atomos_journal::room::FILE_MOST`, decision 0094).
//!
//! - **The detail an image raises** ([`crate::diagnostics`], decision
//!   0352): where its `diagnostics` block names components, their services
//!   are given systemd's `DEBUG_INVOCATION=1`, and journald's namespace
//!   `atomos-record`, the diagnostic record their debug entries go to,
//!   listens beside the journal.
//!
//! How long an entry is kept is the security evidence's period, which the
//! project's `retention` writes once for every machine (decision 0160): the
//! journal is security evidence. How much of the pool the journal may take
//! is journald's own share, a tenth of the pool at most 4 GiB, and no
//! field.

use std::fmt::Write as _;

use atomos_config::layers::Layer;
use atomos_config::schema::Config;
use atomos_config::schema::journal::{
    BACK, DIRECTORY, FLUSH, IN_MEMORY, JOURNALCTL, RECORD, RECORD_DAYS, RECORD_DIRECTORY,
    RETENTION, SYNCHRONISED_STOP, VOLATILE_DIRECTORY, for_journald,
};
use atomos_config::schema::time;
use atomos_journal::room::{FILE_MOST, FILLED_MOST};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    ClockAccess, Disconnected, Kind, Network, ProgramManifest, Restart, Root, Shown, USER_DATABASE,
    User, Variable,
};

use crate::systemd::{self, First, Service, Timer};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("journal");

/// Where journald reads what this project decides.
const CONFIGURATION: &str = "/etc/systemd/journald.conf.d/atomos.conf";

/// The file that takes the place of Debian's
/// `/usr/lib/systemd/journald.conf.d/syslog.conf`: the same name, in `/etc`.
const NOT_TO_SYSLOG: &str = "/etc/systemd/journald.conf.d/syslog.conf";

/// Where `journalctl -x` finds atomos's messages explained: the catalogue
/// of `atomos-journal`, as systemd's message catalogue (decision 0256), which
/// the build compiles with systemd's own into the image's database
/// (`docs/build/image-caches.md`, roadmap M15.102).
const CATALOGUE: &str = "/usr/lib/systemd/catalog/atomos.catalog";

/// The drop-in over [`FLUSH`], without `.conf`, that has journald
/// synchronise before it leaves the pool.
const SYNCHRONISED: &str = "20-atomos-synchronised";

/// The drop-in over the journal's mount, without `.conf`, by which it
/// wants [`BACK`].
const BROUGHT_BACK: &str = "20-atomos-journal-back";

/// How long [`BACK`]'s start, and each command of its stop, may take:
/// journald answers a flush once what it keeps in memory is written, at
/// most [`IN_MEMORY`] -- as systemd's own flush, whose 90 s bound it keeps
/// below.
const BACK_WITHIN: &str = "1min";

/// The input saying how many days an entry is kept.
const KEEP: &str = "keep";

/// The input naming the pool the journal is kept on, or nothing for memory.
const POOL: &str = "pool";

/// The input saying what keeps the machine's clock, as the retention is
/// told it ([`atomos_time::program::Keeper`]).
const KEEPER: &str = "keeper";

/// The input naming the days the diagnostic record keeps, where the image
/// raises detail (decision 0352): the retention keeps its namespace beside
/// the journal. Absent where it does not.
const RECORDED: &str = "recorded";

/// When the retention runs: every hour, so that an entry is gone within an
/// hour of its file's days.
const RETAINED_EVERY: &str = "hourly";

/// How far each run is put off at random.
const RETAINED_SPREAD: &str = "5min";

/// How long a run of the retention may take: it reads the newest entry of
/// each file, and the steerer's records through the files' hash tables,
/// never every entry.
const RETAINED_WITHIN: &str = "10min";

/// journald's own `MaxFileSec=`, a month as systemd counts one
/// (`USEC_PER_MONTH`), in seconds: the longest a file is written.
const MONTH: u64 = 2_629_800;

/// What part of the days kept a file is written for at most: a tenth, so
/// that an entry, removed with its file once the file's newest entry has
/// passed its days, outlives them by no more than a tenth.
const FILE_SHARE: u64 = 10;

/// How many journals -- the system's, and each person's (`SplitMode=uid`)
/// -- journald's count of files is made for, on the pool and in memory, as
/// its own default of a hundred files is: the count never removes a file
/// before its days.
const JOURNALS: u64 = 100;

/// The module.
#[derive(Debug)]
pub struct Journal;

impl Module for Journal {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The convention it writes through has to be registered, or the
        // declaration that this module calls it is only a comment. Where its
        // step runs is worked out from what it reads and writes (Q-106).
        &[systemfile::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Journal {
    fn steps(&self, config: &Config, generated: &Generated) -> Result<Vec<Step>, Error> {
        let days = config.journal_keeps();
        let pool = config.journal_pool().map(|pool| pool.name.value.clone());
        let summary = match &pool {
            Some(pool) => format!("Configure the journal: on the pool {pool}, {days} days"),
            None => format!("Configure the journal: in memory, {days} days"),
        };
        let keeper = if time::settable(config) {
            atomos_time::program::STEERED
        } else {
            atomos_time::program::UNSETTABLE
        };
        // Not conditional: every machine logs, and this is where to.
        let mut step = Step::new(ID, summary, crate::limits::WRITES)
            .reads_nothing()
            .writes(Place::path(NOT_TO_SYSLOG))
            .writes(Place::path(CONFIGURATION))
            .writes(Place::path(CATALOGUE))
            .with(KEEP, days.to_string())
            .with(POOL, pool.clone().unwrap_or_default())
            .with(KEEPER, keeper.to_owned());
        let recorded = config.diagnostics.as_ref().map(|_| RECORD_DAYS.to_string());
        if let Some(days) = &recorded {
            step = step.with(RECORDED, days.clone());
        }
        let kept = Kept {
            days: &days.to_string(),
            keeper,
            pooled: pool.is_some(),
            recorded: recorded.as_deref(),
        };
        for place in systemd::written_by(&retention(&kept)) {
            step = step.writes(place);
        }
        if pool.is_some() {
            step = step.writes(Place::path(format!(
                "{}/{FLUSH}.d/{SYNCHRONISED}.conf",
                systemd::DIRECTORY
            )));
            for place in systemd::written_by(&back()) {
                step = step.writes(place);
            }
            if let Some(mount) = kept_on_the_pool() {
                step = step.writes(Place::path(format!(
                    "{}/{mount}.d/{BROUGHT_BACK}.conf",
                    systemd::DIRECTORY
                )));
            }
        }
        if pool.is_some() {
            step = step.writes(Place::path(format!(
                "{}/{FLUSH}.d/10-atomos.conf",
                systemd::DIRECTORY
            )));
        }
        for timer in [
            format!("{RETENTION}.timer"),
            format!("timers.target.wants/{RETENTION}.timer"),
        ] {
            step = step.writes(Place::path(format!("{}/{timer}", systemd::DIRECTORY)));
        }
        // The timer's line in the preset, added to the preset as the steps
        // before it left it (Q-106); then the detail the image raises, where
        // it raises any (decision 0352).
        let mut steps = vec![systemd::presets::deciding(step)];
        steps.extend(crate::diagnostics::step(ID, config, generated)?);
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if step.inputs.contains_key(crate::diagnostics::UNITS) {
            return crate::diagnostics::run(ID, step, build);
        }
        let input = |name: &str| {
            step.inputs.get(name).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!("a step without its {name}, which the planner always gives it"),
            })
        };
        let (keep, pool, keeper) = (input(KEEP)?, input(POOL)?, input(KEEPER)?);
        let recorded = step.inputs.get(RECORDED).map(String::as_str);
        let days: u64 = keep.parse().map_err(|_| Error::Unsupported {
            module: ID,
            problem: format!("a step with no number of days kept in it: {keep}"),
        })?;
        unconfigured(build.image)?;
        let mut contents = String::from("[Journal]\n");
        if pool.is_empty() {
            contents.push_str("# No pool: the journal is lost at every boot.\nStorage=volatile\n");
        } else {
            let _ = writeln!(
                contents,
                "# Kept on the pool {pool}, in the dataset mounted here.\nStorage=persistent"
            );
        }
        // journald's own defaults, said rather than inherited (Q-557, the
        // owner, 2026-12-22): each person's entries in a file of their own,
        // which they read -- where the journal is kept on a disk -- and no
        // seal, which journald's sealing would only pretend (roadmap M4.123).
        contents.push_str(
            "# Kept on a disk, each person's entries are a file they read; administrators read all.\n\
             SplitMode=uid\n\
             # Not sealed: not tamper-evident until atomos seals the journal itself.\n\
             Seal=no\n",
        );
        let _ = writeln!(contents, "RuntimeMaxUse={}", for_journald(IN_MEMORY));
        // The largest file journald writes: what the journal's room on a
        // full pool was proven at, whose hash tables a rotation writes at
        // once (`atomos_journal::room::FILE_MOST`).
        let _ = write!(
            contents,
            "# Files no larger than the journal's room on a full pool was proven at.\n\
             SystemMaxFileSize={}\n",
            for_journald(FILE_MOST)
        );
        // journald's own default, said rather than inherited: what is kept is
        // compressed where it is long enough to gain from it.
        contents.push_str("Compress=yes\n");
        // journald's own limit by age judges an entry by the clock as it
        // read when the entry came, and is said to be none: the journal is
        // kept for the security evidence's period by the clock as the time
        // service set it, by
        // atomos-time-retain-journal (decision 0295), file by file -- each
        // written for a tenth of the days at most, and as many files as the
        // days need for every journal.
        let (file_for, files) = files_kept(days);
        if !pool.is_empty() {
            kept_in_memory_unless_mounted(build.image)?;
        }
        let _ = write!(
            contents,
            "# Kept for retention.security_evidence by the clock as the time service set it, by\n\
             # atomos-time-retain-journal: never by the clock as it read when an entry came.\n\
             MaxRetentionSec=0\n\
             # A file spans a tenth of those days at most: no entry outlives them by more.\n\
             MaxFileSec={file_for}s\n\
             # Files enough for those days in every journal and the most cut by size: none goes by count.\n\
             SystemMaxFiles={files}\n\
             RuntimeMaxFiles={files}\n"
        );
        systemfile::install(
            build.image,
            &SystemFile {
                path: CONFIGURATION.to_owned(),
                contents,
                because: "where the journal is kept, that journald removes nothing by age, and \
                          how long a file is written for the security evidence's period \
                          (retention.security_evidence)"
                    .to_owned(),
            },
        )?;
        if !pool.is_empty() {
            synchronised_before_it_leaves(build)?;
            systemd::install(build.image, ID, &back())?;
            wanted_by_its_mount(build)?;
        }
        systemd::timer(
            build.image,
            ID,
            &Timer {
                service: &retention(&Kept {
                    days: keep,
                    keeper,
                    pooled: !pool.is_empty(),
                    recorded,
                }),
                description: "Keep the journal for the security evidence's period by the clock \
                              the time service set, every hour",
                calendar: RETAINED_EVERY,
                spread: RETAINED_SPREAD,
                first: First::AtItsDate,
            },
        )
    }
}

/// [`FLUSH`]'s stop laid over as [`SYNCHRONISED_STOP`] says, where the
/// journal is kept on a pool (REQ-OBSERVE-391): journald serves a client's
/// request before the records waiting on its sockets -- its Varlink server
/// at systemd's normal priority, its native socket five below (systemd
/// v263, `src/journal/journald-varlink.c`, `journald-native.c`) -- so the
/// package's stop alone, asked while records wait, has journald leave the
/// pool at once and write them to memory, which the restart empties.
/// `journalctl --sync` answers once every record sent before it is written
/// (`src/journal/journald-sync.c`), the stop's own records up to it among
/// them. Each command is bounded by the package's `TimeoutSec=90s`, which
/// systemd sets anew for each: one that outlasts it is ended, systemd says
/// so, the commands after it are not run, and the stop goes on -- journald,
/// never asked to leave, writes on to the pool until the machine's last
/// step ends it.
fn synchronised_before_it_leaves(build: &mut Build<'_>) -> Result<(), Error> {
    systemd::change(
        build.image,
        &systemd::Changed {
            unit: FLUSH,
            name: SYNCHRONISED,
            layer: None,
            because: &[
                "journald synchronised before it leaves the pool (REQ-OBSERVE-391): it serves",
                "a request before the records waiting on its sockets, so that, asked to leave",
                "while records wait, it writes them to memory, which the restart empties --",
                "a stop's last records, a restore's among them. journalctl --sync answers once",
                "every record sent before it is written; the unit's TimeoutSec= bounds each.",
            ],
            description: None,
            requires: &[],
            after: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            start: &[],
            then: &[],
            stop: &SYNCHRONISED_STOP,
            credentials: &[],
            environment: &[],
            groups: &[],
            reloaded: &[],
            reload_cleared: false,
            logs: None,
        },
    )
}

/// The mount unit of the journal's dataset, [`DIRECTORY`]: what [`FLUSH`]
/// requires (`RequiresMountsFor=`, systemd's own unit), and what wants
/// [`BACK`].
/// [`DIRECTORY`] is a path without a `..` part, which always has one.
fn kept_on_the_pool() -> Option<String> {
    atomos_config::schema::storage::mount_point::mount_unit(DIRECTORY)
}

/// The variable that names every part of the C library's locale at once.
const LOCALE: Variable = match Variable::new("LC_ALL") {
    Ok(variable) => variable,
    Err(_) => panic!("LC_ALL is a variable a unit sets"),
};

/// [`BACK`]'s locale: C, the C library's own, read from no file.
/// `journalctl` sets its locale from the environment as it starts, and the
/// machine's `LANG=C.UTF-8`, which systemd hands every unit, has glibc read
/// the files of `/usr/lib/locale/C.utf8` and the locales' aliases, none of
/// which its profile names nor its work needs: it asks journald to flush,
/// to synchronise and to leave the pool, and says no text of a locale.
/// Measured on Debian's systemd 257.13 and glibc 2.41-12+deb13u6 under
/// strace (2027-01-01): `journalctl --flush` with `LANG=C.UTF-8` opened
/// `locale.alias` and the files of `C.utf8`, and with `LC_ALL=C` beside it
/// no file of a locale.
pub const BACK_LOCALE: &str = "C";

/// [`BACK`]: journald written to the pool again once the journal's mount
/// is back (ESC-57). A stop of anything the mount requires -- the pool's
/// import, the barrier before the pools, the mount itself -- takes
/// [`FLUSH`] with it (`RequiresMountsFor=`), whose stop has journald leave
/// the pool for memory; a start of the mount pulls in nothing that
/// requires it, so journald kept writing to memory, at most [`IN_MEMORY`],
/// and lost its oldest entries to the next flood or power loss, unsaid.
///
/// The mount wants this unit ([`wanted_by_its_mount`]); it pulls nothing in
/// itself: it is ordered after the mount, stopped with it (`PartOf=`), and
/// skipped where the mount is not there (`ConditionPathIsMountPoint=`) --
/// neither of which adds a job. So no job of the mount's is kept alive by
/// one of its own: a transaction that starts an unrelated unit, and pulls
/// in the mount of a pool that did not import through `sysinit.target`,
/// drops both as garbage once `sysinit.target`'s job is redundant, as it
/// does with no unit of this; a mount and a flush that each pulled in the
/// other kept each other, and the early unit with them (ESC-57). Without a
/// pool there is no such mount, and no unit of this.
///
/// It asks journald over its Varlink socket to flush (`journalctl
/// --flush`), and its stop asks journald to synchronise and leave the pool,
/// as [`FLUSH`]'s stop does ([`SYNCHRONISED_STOP`]), before the mount goes:
/// root's ([`Root::JournalBack`]), its `/run` that socket alone of
/// journald's, no capability, the local sockets alone, a minute for each.
/// A flush that fails fails this unit and nothing else: nothing requires
/// it, and the journal stays in memory as before, said by systemd.
fn back() -> Service {
    let mount = kept_on_the_pool();
    let mut program = ProgramManifest::new(
        BACK.trim_end_matches(".service"),
        "Write the journal to the pool again once its mount is back",
    )
    .running(&[JOURNALCTL, "--flush"]);
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Root(Root::JournalBack);
    program.network = Network::Unix;
    program.private_devices = true;
    program.stop_after = SYNCHRONISED_STOP
        .iter()
        .map(|command| command.iter().map(|word| (*word).to_owned()).collect())
        .collect();
    program.limits.time = Some(BACK_WITHIN.to_owned());
    // The C library's own locale ([`BACK_LOCALE`]): no file of a locale
    // read.
    program.environment = [(LOCALE, BACK_LOCALE.to_owned())].into();
    // `journalctl`, as systemd's other clients of a Varlink socket in the
    // same walls -- its own PID namespace and its own `/run` -- asks the
    // kind of what no mount of its namespace holds as it ends (QA's router
    // trace on 3ee34bd7e3f, 2027-01-01, pid 784): read where its profile
    // attaches such names, and nowhere else (the coordinator's ruling of
    // 2026-12-30 14:55).
    program.disconnected = Some(Disconnected::SystemdAtItsEnd);
    let mut service = Service::declared(program).in_layer(Layer::Storage);
    service.ordering = systemd::Ordering::Early;
    service.after = mount
        .iter()
        .cloned()
        .chain(["systemd-journald.service".to_owned(), FLUSH.to_owned()])
        .collect();
    service.part_of = mount.into_iter().collect();
    // Kept out of Setup as the pool's own units are: its mount, skipped
    // there, still pulls it in (systemd.unit(5), Conditions).
    service.conditions = vec![
        systemd::outside_setup(),
        ("ConditionPathIsMountPoint".to_owned(), DIRECTORY.to_owned()),
    ];
    service
}

/// The journal's mount wanting [`BACK`], by a drop-in over it: started
/// with the mount, each time it is.
fn wanted_by_its_mount(build: &mut Build<'_>) -> Result<(), Error> {
    let Some(unit) = kept_on_the_pool() else {
        return Ok(());
    };
    systemd::change(
        build.image,
        &systemd::Changed {
            unit: &unit,
            name: BROUGHT_BACK,
            layer: None,
            because: &[
                "journald back on the pool as soon as its place is (ESC-57): a stop of anything",
                "the journal's mount requires takes systemd's flush with it, whose stop has",
                "journald leave the pool for memory, and a start pulls in nothing that requires",
                "the started unit. The unit it wants pulls nothing in itself.",
            ],
            description: None,
            requires: &[],
            after: &[],
            bound_to: &[],
            wants: &[BACK],
            part_of: &[],
            start_before: &[],
            start: &[],
            then: &[],
            stop: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            reloaded: &[],
            reload_cleared: false,
            logs: None,
        },
    )
}

/// The file of atomos's catalogue of messages, `written` by the one
/// catalogue's writer: a message it cannot say is atomos's own mistake --
/// atomos-journal's tests refuse it of every message before it is built --
/// which the build names rather than writing a catalogue `journalctl` would
/// read wrong.
fn written(written: Result<String, atomos_catalogue::journal::Unsayable>) -> Result<String, Error> {
    written.map_err(|unsayable| Error::Unsupported {
        module: ID,
        problem: format!(
            "atomos's catalogue of messages cannot say the {} of the entry {}: it is to be one \
             line that does not begin with `--`",
            unsayable.part, unsayable.entry
        ),
    })
}

/// The journal kept in memory for a start whose journal's dataset is not
/// mounted -- its key not loaded, the vault or the early key shut (Q-499;
/// decision 0152 §7 as amended 2026-12-30): systemd's own unit that moves
/// it onto the disk, [`FLUSH`], asked whether the journal's directory is
/// a mount point as well as its package's condition. A mount skipped
/// satisfies what requires it, and the move would write the journal into
/// the directory beneath, on the root's writable layer; skipped too, the
/// journal stays where journald keeps it until the move, in `/run`, under
/// `RuntimeMaxUse=` -- what this module allows it in memory -- for that
/// start, as on a machine with no pool.
fn kept_in_memory_unless_mounted(
    image: &mut atomos_modulekit::rootfs::Rootfs,
) -> Result<(), Error> {
    systemd::condition(
        image,
        &systemd::Conditions {
            unit: FLUSH,
            because: &[
                "The journal is moved onto its dataset only where that dataset is mounted:",
                "where its key was not loaded, it stays in memory for the start (Q-499).",
            ],
            asked: &[
                // The packaged unit's own, asked again (systemd 257.13).
                ("ConditionPathExists", "!/etc/initrd-release"),
                ("ConditionPathIsMountPoint", DIRECTORY),
            ],
        },
    )
}

/// For an entry kept `days`: how many seconds journald writes a file for
/// -- a tenth of the days, at most its own month, and so at least 2.4 hours
/// -- and how many files it keeps, enough for the days in each of
/// [`JOURNALS`] journals -- the files the days span, and the one written --
/// and for the files journald's most is cut into by their size besides:
/// 256, 4 GiB in files of
/// [`FILE_MOST`](atomos_journal::room::FILE_MOST) (decision 0094
/// as amended 2026-12-25), which a busy machine closes before their days.
fn files_kept(days: u64) -> (u64, u64) {
    let kept = days.saturating_mul(86_400);
    let file_for = (kept / FILE_SHARE).min(MONTH);
    let files = kept.div_ceil(file_for.max(1)).saturating_add(1);
    (
        file_for,
        files
            .saturating_mul(JOURNALS)
            .saturating_add(FILLED_MOST / FILE_MOST),
    )
}

/// What the retention keeps: the journal for `days`, told what keeps the
/// clock (`keeper`), on a pool where it is kept on one (`pooled`), and the
/// diagnostic record beside it for the days `recorded` says, where the
/// image raises detail.
#[derive(Debug, Clone, Copy)]
struct Kept<'a> {
    days: &'a str,
    keeper: &'a str,
    pooled: bool,
    recorded: Option<&'a str>,
}

/// The files every image's journal has, whatever its configuration: no
/// syslog daemon to hand a line to, and the catalogue of atomos's
/// messages.
fn unconfigured(image: &mut Rootfs) -> Result<(), Error> {
    systemfile::install(
        image,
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
    systemfile::install(
        image,
        &SystemFile {
            path: CATALOGUE.to_owned(),
            contents: written(atomos_journal::message::catalogue())?,
            because: "what atomos's messages mean and what to do about them, for journalctl -x"
                .to_owned(),
        },
    )
}

/// The unit that keeps the journal for `days` (the security evidence's
/// period, `retention.security_evidence`) by the
/// clock as the time service set it (decision 0295): `atomos-time
/// retain-journal`, told what keeps the machine's clock (`keeper`), over
/// the directory of this machine's journal on the pool -- which must be
/// there where the journal is kept on one (`pooled`), and is said where it
/// is not -- and in memory, which journald empties once it moved the
/// journal to the pool, and so is named by `--optional` there
/// ([`atomos_time::command_line::OPTIONAL`]). journald gives its
/// directories to root, so root removes the files
/// (`Root::JournalRetention`), with no capability, its own PIDs, and of
/// the network the local sockets alone: it asks systemd's user database
/// for the steerer's account's number (decision 0317), over the
/// multiplexer's socket, the one thing its own `/run` shows it
/// ([`USER_DATABASE`]). It may write those two directories alone, and
/// read the kernel's discipline of the clock. Run by its timer
/// ([`RETAINED_EVERY`]).
fn retention(kept: &Kept<'_>) -> Service {
    let Kept {
        days,
        keeper,
        pooled,
        recorded,
    } = *kept;
    let memory = if pooled {
        format!(
            "{}={VOLATILE_DIRECTORY}",
            atomos_time::command_line::OPTIONAL.spelled()
        )
    } else {
        VOLATILE_DIRECTORY.to_owned()
    };
    // The diagnostic record beside the journal, for its own days, where the
    // image keeps one (decision 0352).
    let record = recorded.map(|days| {
        format!(
            "{}={RECORD}={days}",
            atomos_time::command_line::NAMESPACE.spelled()
        )
    });
    // The options before the operands, as GNU reads them in either order:
    // under `POSIXLY_CORRECT` the first operand ends the options.
    let mut arguments = vec![atomos_time::program::RETAIN_JOURNAL];
    if let Some(record) = &record {
        arguments.push(record);
    }
    if pooled {
        arguments.extend([memory.as_str(), days, keeper, DIRECTORY]);
    } else {
        arguments.extend([days, keeper, memory.as_str()]);
    }
    let mut program = ProgramManifest::new(
        RETENTION,
        "Keep the journal for the security evidence's period by the clock the time service set",
    )
    .program(&atomos_programs::TIME, &arguments);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.user = User::Root(Root::JournalRetention);
    program.clock = ClockAccess::Read;
    program.private_devices = true;
    program.network = Network::Unix;
    // Its `/run` is its own, as every case of root's that opens a local
    // socket's: in it the user database's multiplexer, which its socket
    // unit makes early in every boot, before the timer's first run
    // (decision 0317 point 7), and journald's directory in memory, to
    // write, which journald makes as it starts and keeps for the boot,
    // its files moved out of it where the journal is on the pool.
    program.own_run = Some(vec![
        Shown {
            path: USER_DATABASE.to_owned(),
            needed: true,
            writable: false,
        },
        Shown {
            path: VOLATILE_DIRECTORY.to_owned(),
            needed: true,
            writable: true,
        },
    ]);
    // The pool's may be missing to systemd, which then starts the unit all
    // the same: the program says a directory the journal must be in and is
    // not.
    program.writable = if pooled {
        vec![format!("-{DIRECTORY}")]
    } else {
        Vec::new()
    };
    // The record's directory in the journal's is a link to its dataset.
    if pooled && recorded.is_some() {
        program.writable.push(format!("-{RECORD_DIRECTORY}"));
    }
    program.limits.time = Some(RETAINED_WITHIN.to_owned());
    Service::declared(program).in_layer(Layer::Agent)
}

#[cfg(test)]
mod tests {
    use atomos_catalogue::journal::Unsayable;
    use atomos_modulekit::module::Error;

    use super::written;

    /// Verifies: review onecatalogue 1, finding 4. Technique: partition.
    /// Oracle: specification. A catalogue written is installed as it is; a
    /// message it cannot say stops the build, naming the module, the entry
    /// and its part.
    #[test]
    fn a_message_the_catalogue_cannot_say_stops_the_build_by_name() {
        assert_eq!(written(Ok("text".to_owned())).ok().as_deref(), Some("text"));
        let refused = written(Err(Unsayable {
            entry: "some-message",
            part: "title",
        }));
        assert!(
            matches!(
                &refused,
                Err(Error::Unsupported { module, problem })
                    if *module == super::ID
                        && problem
                            == "atomos's catalogue of messages cannot say the title of the entry \
                                some-message: it is to be one line that does not begin with `--`"
            ),
            "{:?}",
            refused.ok()
        );
    }
}
