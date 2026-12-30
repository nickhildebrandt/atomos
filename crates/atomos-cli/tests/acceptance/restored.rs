// SPDX-License-Identifier: Apache-2.0

//! A restore carried through a machine's starts on real ZFS (Q-300, Q-454,
//! decision 0058; roadmap M10.31, M10.43): the backed-up project's hub,
//! `keeper`, and the machine it pulls, `files`, each booted beside the other
//! on a wire of their own, each one's vault opened by its TPM -- and
//! `files` handed later versions of itself that carry an `atomos restore`
//! order, as an operator's next image carries one: published to its
//! receiver by `atomos publish`, or laid on a disk made anew, as a machine
//! whose pool is lost is installed again.
//!
//! What a restore is, is read beside it: root logs in at `files` over SSH
//! on the network it is administered on ([`files_administered`]), writes a
//! witness into the dataset a restore puts back, snapshots the pool and
//! changes the witness, and reads afterwards what the dataset holds, which
//! datasets, snapshots and bookmarks the pool holds by their GUIDs, and
//! whether the machine's signature holds the moment now in place. The
//! order's own steps -- its fetch, its check and the restart -- are read
//! from what systemd says of their units, which are the pool form's (M10.31
//! replaces them with its per-service executor's steps): which ended and
//! when, whether the restart's condition held, and what the fetch said it
//! refused. The hub pulls `files` when the test asks its daemon for its
//! claim that it did -- [`pulled_claim`] -- as `atomos test` asks a hub
//! beside the machine it tests: while `files` starts, whose own claims fetch
//! back what they snapshot, and once the witness is snapshotted.
//!
//! What a test boots is built here, each build of the project in a
//! directory of its own: `keeper` once, `files` first as the version on
//! its disk, its system in slot A, and then once for each order, every
//! build of `files` signing with the first's keys and carrying the first's
//! vault, whose key every pool of `files` is opened with. Each build of
//! `files` is asked its version, a minute after the one before
//! ([`Site::next_version`]): an order changes the configuration alone, and
//! equal inputs are one version (Q-325 as amended 2026-12-23), which no
//! machine takes as an update of itself.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::{Duration, SystemTime};

use atomos_backup_moment::SNAPSHOT_PREFIX;
use atomos_backup_moment::keeping::{
    ALLOWED_SIGNERS, MOMENT, NAMESPACE, ORDERED, PLACED, REFUSED, RESTORED, SETTINGS, SIGNED,
    STAGING,
};
use atomos_config::schema::backup::{
    REPLACED, check_unit, fetch_unit, order_check_unit, order_fetch_unit, order_restart_unit,
    pulled_claim, release_unit, restore_unit,
};
use atomos_config::schema::update::RECEIVE_PORT;
use atomos_modules::backup::programs::RESTORE_PROGRAM;
use atomos_qemu::machine::{self, Forward, Network};
use atomos_testkit::listening::{self, Transport};
use atomos_testkit::qemu::{
    Machine, Said, Workspace, asked, bench, booted_from, card, described, enclosing, plain,
};
use atomos_testkit::timeout::Timeout;
use atomos_vault::deposit::{CARRIED, Deposit};

use super::booted::tail;
use super::building::{
    after_sealing, built_answering, built_as, enrolled_firmware, output, setup_credential,
    started_from, the_keys_of,
};
use super::connection::admitted_by_its_firewall;
use super::kept::machine_own;
use super::login::{handed_as, logged_in_as};
use super::pooled::as_root;
use super::projects::BACKED_UP;
use super::slots::{Publishing, publishable, starting};
use super::vaulted::admitted;
use crate::common::administrator::{Acknowledged, acknowledging};
use crate::common::fixtures::{
    ROOT_READS_FILES, SEALED_ACKNOWLEDGES, backed_up_administered, edited, files_administered,
    keeper_opened_by_its_tpm,
};

/// The machine a restore is ordered for, as its project names it.
pub(crate) const FILES: &str = "files";

/// The line [`Site::deposits_kept`] parts the public half the image carries
/// from the pool's properties by.
const PROPERTIES: &str = "==properties";

/// The hub.
const KEEPER: &str = "keeper";

/// The pool of `files` a restore puts back.
pub(crate) const POOL: &str = "data";

/// The dataset of [`POOL`] the witness lies in, and where it is mounted.
pub(crate) const DATASET: (&str, &str) = ("data/srv", "/srv");

/// The witness: a file of the dataset a restore puts back, written by root
/// before the backup is taken and changed after it.
const WITNESS: &str = "/srv/witness";

/// A moment no snapshot of a test's is taken at -- the epoch's first second,
/// which no machine's clock reads -- so that no hub holds a backup of it.
pub(crate) const NEVER_TAKEN: &str = "19700101T000000Z";

/// The daemon's claim that a pool's backups fetched back are of the moment
/// asked, as the marker each took with its data says.
const MOMENT_CLAIM: &str = "backup:moment/data";

/// What the witness says as the backup takes it.
pub(crate) const BACKED_UP_WITNESS: &str = "as the backup took it";

/// What it says once changed after the backup.
pub(crate) const CHANGED_WITNESS: &str = "as it was changed since";

/// The cards: `keeper`'s on the wire, `files`' on the wire, in the slot
/// its file names `lab` by, and on the network it is administered on, in
/// the slot that names that.
const KEEPER_CARD: &str = "52:54:00:00:0b:02";
/// `keeper`'s card on the network it is administered on, where a test
/// reaches the hub as root ([`Hub::Reached`]), in the slot that names it.
const KEEPER_ADMINISTERED_CARD: (&str, u8) = ("52:54:00:00:0b:03", 0x11);
const FILES_LAB_CARD: (&str, u8) = ("52:54:00:00:0b:14", 0x10);
const FILES_ADMINISTERED_CARD: (&str, u8) = ("52:54:00:00:0b:15", 0x11);

/// The memory each machine is given, in mebibytes: `atomos test`'s own for
/// a machine whose image names none, room for ZFS's cache beside what the
/// daemon asks -- what a test of them declares each at
/// (`atomos_testkit::qemu::Machines`).
pub(crate) const MEMORY: std::num::NonZeroU64 = machine::mebibytes(3584);

/// How many minutes before the site is built the first version of `files`
/// is: each later build of it is the minute after the one before, and a
/// test builds it fewer times than this ([`Site::next_version`]), so that
/// no version is later than the clock its machine keeps.
const FIRST_VERSION_BACK: u64 = 10;

/// The hub and the machine beside it, the project they are built from and
/// where the test keeps its runs.
pub(crate) struct Site {
    /// The test's own directory, every build and run below it.
    at: PathBuf,
    /// Whether root reaches the hub too, and where: its SSH's port of the
    /// loopback as it runs now.
    hub: Hub,
    /// The project, copied with its vault made and `files` administered.
    project: PathBuf,
    /// The hub.
    keeper: Machine,
    /// The directory of the hub's start as it runs now, its journal in it.
    keeper_run: PathBuf,
    /// The number its pulls take their turns by ([`asked_to_pull`]).
    endpoint: u16,
    /// The machine, as it runs now.
    files: Files,
    /// How many times `files` was started on a disk of its own, so that
    /// each run keeps its own directory.
    runs: usize,
    /// The moment of the version `files` was first built as.
    first_moment: SystemTime,
    /// How many times `files` was built again since, each for an order.
    rebuilt: u64,
}

/// Whether a test reaches the hub, `keeper`, as root: never, as the
/// restore's tests read nothing of it beside what its units say; or over
/// SSH on the network it is administered on, by the key its build made, at
/// a port of the loopback QEMU forwards -- what a test of what the hub
/// holds reads and changes it by (the owner's D-20261225-0413-3, roadmap
/// M19.73).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hub {
    /// Not reached.
    Unreached,
    /// Reached as root at this port.
    Reached(u16),
}

/// `files`, running: its machine, the ports of the loopback its SSH and its
/// receiver are forwarded from, and the directory of its run.
struct Files {
    machine: Machine,
    ssh: u16,
    receiver: u16,
    run: PathBuf,
}

/// A version of `files` built for an order: the build's directory, its
/// image as the machine starts it, and its version.
pub(crate) struct Ordered {
    /// Where it was built, its keys beside it.
    pub(crate) at: PathBuf,
    /// The test image of it, signed as the build was.
    pub(crate) fitted: Vec<u8>,
    /// Its version.
    pub(crate) version: String,
}

/// The project in `at/project`: the backed-up fixture, `files` administered
/// on a network of its own and both machines' vaults opened by their TPM
/// -- `keeper` administered there too where `reached` -- and then its vault
/// made of the machines as they are built, the acceptance tests'
/// administrator admitted, who publishes the versions of `files`, and what
/// root reaching either and `keeper`'s vault raise acknowledged.
fn the_project(at: &Path, reached: bool) -> PathBuf {
    let project = at.join("project");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    let keeper: fn(&str) -> String = if reached {
        keeper_administered
    } else {
        keeper_opened_by_its_tpm
    };
    for (file, changed) in [
        (
            atomos_config::project::FILE,
            backed_up_administered as fn(&str) -> String,
        ),
        ("files.atomos.yaml", files_administered),
        ("keeper.atomos.yaml", keeper),
    ] {
        let text =
            std::fs::read_to_string(Path::new(BACKED_UP).join(file)).expect("the fixture's file");
        std::fs::write(project.join(file), changed(&text)).expect("the file, changed");
    }
    admitted(project.as_os_str());
    acknowledging(&project, "files.atomos.yaml", ROOT_READS_FILES);
    acknowledging(&project, "keeper.atomos.yaml", SEALED_ACKNOWLEDGES);
    if reached {
        acknowledging(&project, "keeper.atomos.yaml", ROOT_READS_THE_HUB);
    }
    project
}

/// The backed-up project's hub, its vault opened by its TPM
/// ([`keeper_opened_by_its_tpm`]), on the network it is administered
/// on as well, where root reaches it over SSH by a key its build makes:
/// what a test of what the hub holds reads and changes it by. Its versions
/// still reach it from `lab`.
fn keeper_administered(fixture: &str) -> String {
    let wired = edited(
        &keeper_opened_by_its_tpm(fixture),
        "    tagged: false\n\npools:\n",
        "    tagged: false\n  - network: admin\n    socket: pci-0000:00:11.0\n    tagged: \
         false\n\npools:\n",
    );
    edited(
        &wired,
        "updates:\n  reachable_from: [lab]\n",
        "updates:\n  reachable_from: [lab]\nssh:\n  reachable_from: [admin]\n  users:\n    - \
         user: root\n      keys: [generate]\n",
    )
}

/// What [`keeper_administered`] raises, and why its test builds it anyway.
const ROOT_READS_THE_HUB: &[Acknowledged] = &[Acknowledged {
    warning: "root-over-ssh",
    because: "the test reads and changes what the hub holds as root, with the key its build made",
}];

/// The machine `name` of `project` built for a test in `at`: the test image
/// of it, signed as its build was, and an overlay of the disk its installer
/// writes, around it ([`started_from`]) -- its pool's partitions on it,
/// blank -- and the version its record names: `asked`, where it asks one,
/// and otherwise the moment of its inputs.
fn versioned(project: &Path, name: &str, at: &Path, asked: Option<&str>) -> (Vec<u8>, String) {
    let file = project.join(format!("{name}.atomos.yaml"));
    let configuration = file.display().to_string();
    let fitted = match asked {
        Some(version) => built_as(at, &configuration, true, version),
        None => built_answering(at, &configuration, (true, None), &[]),
    };
    let record = std::fs::read_to_string(output(at, "manifest.json")).expect("the record");
    let version = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    (fitted, version)
}

/// [`versioned`] of `files` as the version `asked`: its test image, which
/// says its version in its signed `.osrel` (decision 0078, amended
/// 2026-12-23), and that version.
fn files_built(project: &Path, at: &Path, asked: &str) -> Ordered {
    let (fitted, version) = versioned(project, FILES, at, Some(asked));
    assert_eq!(
        version, asked,
        "the record names another version than asked"
    );
    Ordered {
        at: at.to_owned(),
        fitted,
        version,
    }
}

/// A wire's end: the datagram socket of `own` in `wires`, sending to
/// `other`'s. A machine started again binds its own end anew, and the other
/// end needs no connection kept to it.
fn end(wires: &Path, own: &str, other: &str) -> Network {
    Network::Datagram {
        local: wires.join(format!("{own}.sock")),
        remote: wires.join(format!("{other}.sock")),
    }
}

/// `keeper`, built in `at`, started in `run` from its disk, its card on the
/// wire, its line to its daemon open, its vault opened by its TPM
/// ([`keeper_opened_by_its_tpm`]) -- kept in `at`, beside its disk, as a
/// machine started again keeps its own -- sealed to it at its first start by
/// the test's stand-in for atomos Setup with the unlock key its own
/// passphrase `own` gives of its own vault `vault`: its real-time clock at
/// `clock` where one is given, and the hypervisor hidden where `hidden` --
/// no clock of the hypervisor's to set it by, and no time server on the
/// wire. Where `reached`, its card on the network it is administered on too
/// -- QEMU's, its SSH forwarded from a port of the loopback, proven QEMU's
/// by [`listening::started`] -- and that port.
fn keeper_started(
    (at, run): (&Path, &Path),
    wires: &Path,
    (vault, own): (&str, &str),
    (clock, hidden): (Option<&machine::Moment>, bool),
    reached: bool,
) -> (Machine, Hub) {
    std::fs::create_dir_all(run).expect("a directory for the run");
    // A start before this one bound the hub's end of the wire: its file goes
    // with it, by its name.
    let own_end = wires.join(format!("{KEEPER}.sock"));
    if own_end.exists() {
        std::fs::remove_file(&own_end).expect("the end of the start before");
    }
    let start = |administered: Option<u16>| {
        let wire = card(KEEPER_CARD, Some(0x10), end(wires, KEEPER, FILES));
        let cards = match administered {
            Some(ssh) => vec![
                wire,
                card(
                    KEEPER_ADMINISTERED_CARD.0,
                    Some(KEEPER_ADMINISTERED_CARD.1),
                    Network::User {
                        forwards: vec![Forward {
                            host: ssh,
                            guest: 22,
                        }],
                        address: None,
                    },
                ),
            ],
            None => vec![wire],
        };
        Machine::start(
            &enrolled_firmware(&at.join("keys"), run),
            run,
            &machine::Machine {
                memory: MEMORY,
                clock: clock.cloned(),
                identity: if hidden {
                    bench(run)
                } else {
                    described(run).identity
                },
                disks: vec![booted_from(&started_from(at))],
                cards,
                // The image's key the stand-in for atomos Setup installs its
                // vault with at the first start, sealed to the TPM, the
                // machine then starting again (D-20261224-0120).
                credentials: vec![setup_credential(at, vault, own)],
                ports: vec![asked(run)],
                tpm: described(at).tpm,
                directory: enclosing(&[at, run, wires]),
                ..described(run)
            },
        )
    };
    if !reached {
        return (start(None), Hub::Unreached);
    }
    // Its SSH's port drawn and proven held by QEMU, started again on the
    // next candidate where QEMU does not hold it (CONTRIBUTING.md §5d rule
    // 37).
    let (machine, ssh) = listening::started(
        Transport::Tcp,
        |ssh| Ok::<_, std::io::Error>(start(Some(ssh))),
        Machine::pid,
    )
    .expect("QEMU forwards a port of its own to the hub's SSH");
    (machine, Hub::Reached(ssh))
}

/// `keeper` once its daemon has said its first round's summary: it reads what
/// it is asked once it has said it, which answers the pull's claim too --
/// asked before, an answer of that round's would be taken for the answer to
/// the ask. Two starts at most before it: at the first, the one the stand-in
/// for atomos Setup seals in, and the one after.
fn rounded(keeper: &mut Machine) {
    let round = keeper.waiting_for(
        "its daemon's first round to end",
        Timeout::Boot.duration() * 2,
        |said| said.transcript().contains("TESTD summary"),
    );
    assert!(
        round.transcript().contains("TESTD summary"),
        "{KEEPER} did not end its daemon's first round:\n{}",
        tail(&plain(&round))
    );
}

/// `files` started in `run` from `disk`, by the firmware that enrols the
/// db key of the build in `first`: its card on the wire, its card on the
/// network it is administered on -- QEMU's, its SSH and its receiver
/// forwarded from ports of the loopback -- its vault opened by its TPM, and
/// its line to its daemon open. The TPM is the installation's on `disk`,
/// kept in the disk's directory as a machine started again keeps its own:
/// the one the test's stand-in for atomos Setup sealed the vault to at that
/// installation's first start, with the unlock key its own passphrase `own`
/// gives; each run keeps the rest of what QEMU keeps of it. The SSH port is
/// proven QEMU's by [`listening::started`]; the receiver's, drawn beside it,
/// is QEMU's because QEMU binds every port it forwards as it starts, and
/// ends where one is another's -- which `listening::started` sees, and starts
/// it again on others.
fn files_started(
    first: &Path,
    (run, wires): (&Path, &Path),
    disk: &Path,
    (vault, own): (&str, &str),
) -> Files {
    std::fs::create_dir_all(run).expect("a directory for the run");
    let installation = disk.parent().expect("the directory the disk is in");
    // A run before this one bound the machine's end of the wire: its file
    // goes with it, by its name.
    let own_end = wires.join(format!("{FILES}.sock"));
    if own_end.exists() {
        std::fs::remove_file(&own_end).expect("the end of the run before");
    }
    // Both ports QEMU forwards are drawn and proven held by it: the
    // receiver's inside the SSH port's start, each started again on the
    // next candidate where QEMU does not hold it (CONTRIBUTING.md §5d rule
    // 37).
    let ((machine, receiver), ssh) = listening::started(
        Transport::Tcp,
        |ssh| {
            listening::started(
                Transport::Tcp,
                |receiver| {
                    Ok(Machine::start(
                        &enrolled_firmware(&first.join("keys"), run),
                        run,
                        &machine::Machine {
                            memory: MEMORY,
                            disks: vec![booted_from(disk)],
                            cards: vec![
                                card(
                                    FILES_LAB_CARD.0,
                                    Some(FILES_LAB_CARD.1),
                                    end(wires, FILES, KEEPER),
                                ),
                                card(
                                    FILES_ADMINISTERED_CARD.0,
                                    Some(FILES_ADMINISTERED_CARD.1),
                                    Network::User {
                                        forwards: vec![
                                            Forward {
                                                host: ssh,
                                                guest: 22,
                                            },
                                            Forward {
                                                host: receiver,
                                                guest: RECEIVE_PORT,
                                            },
                                        ],
                                        address: None,
                                    },
                                ),
                            ],
                            // The image's key the stand-in for atomos Setup
                            // installs its vault with at an installation's
                            // first start, sealed to the TPM, the machine
                            // then starting again (D-20261224-0120).
                            credentials: vec![setup_credential(first, vault, own)],
                            ports: vec![asked(run)],
                            tpm: described(installation).tpm,
                            directory: enclosing(&[run, wires, installation]),
                            ..described(run)
                        },
                    ))
                },
                Machine::pid,
            )
            .map_err(|error| std::io::Error::other(atomos_error::said(&error)))
        },
        |(machine, _)| machine.pid(),
    )
    .expect("QEMU forwards ports of its own to the machine's SSH and receiver");
    // A machine started: a connection kept to an earlier one on the port
    // ended, its firewall reckoned whole.
    super::connection::anew(ssh, super::connection::Again::Started);
    Files {
        machine,
        ssh,
        receiver,
        run: run.to_owned(),
    }
}

/// Sets its flag as it goes, however the scope it is held in ends: what
/// ends the hub's pulls once what they were asked beside has ended, by an
/// answer or by a panic.
struct Over<'a>(&'a AtomicBool);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        // Ordering: Release -- pairs with the pulls' Acquire load: what was
        // done beside them is seen once they see the flag.
        self.0.store(true, Ordering::Release);
    }
}

/// How many sites this process started: the next one's number, by which the
/// limit at its endpoint is reckoned. The reckoning is by port, and these
/// numbers are below every port of the loopback a machine is given.
static ENDPOINTS: AtomicU16 = AtomicU16::new(1);

/// `keeper` asked once to pull `files`, as its claim asks it: its answer,
/// waited for. A pull is one connection to the endpoint of `files`, whose
/// firewall lets one client start as many as it lets one of SSH's
/// ([`BACKUP`](atomos_config::openings::BACKUP)): it takes its turn in that
/// limit first, as a test's own connection does -- pulls asked back to back
/// spend what the next needs, and it is reset (2027-01-01, on lj-cut8).
/// The turns are its site's, `endpoint` ([`ENDPOINTS`]).
fn asked_to_pull(keeper: &mut Machine, endpoint: u16) -> String {
    let _until_it_ended = admitted_by_its_firewall(endpoint);
    keeper
        .asked_once(&pulled_claim(FILES), Timeout::Scenario.duration())
        .to_string()
}

/// `keeper` asked to pull `files` again and again -- an ask once the last
/// was answered, each a run of its pull ([`asked_to_pull`]) -- while `meanwhile` runs, as a hub
/// pulls on its own clock: what `meanwhile` answers, and every answer the
/// hub gave that was not a pull's success, which the evidence keeps. A
/// panic of either is the test's, once both have ended.
fn pulled_meanwhile<T>(
    (keeper, endpoint): (&mut Machine, u16),
    meanwhile: impl FnOnce() -> T,
) -> (T, Vec<String>) {
    let over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let pulling = scope.spawn(|| {
            let mut refused = Vec::new();
            // Ordering: Acquire -- pairs with `Over`'s Release store as the meanwhile ends.
            while !over.load(Ordering::Acquire) {
                let answer = asked_to_pull(keeper, endpoint);
                if !answer.starts_with("TESTD ok ") {
                    refused.push(answer);
                }
            }
            refused
        });
        let answered = {
            let _over = Over(&over);
            meanwhile()
        };
        let refused = pulling
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        (answered, refused)
    })
}

/// What `machine`'s console said from `from` on -- a byte of what it said,
/// before any of it is made plain -- once it had started `version` `starts`
/// times and its daemon said its summary after the last: asserted, within
/// a boot's time for each start and one more.
///
/// The summary is read in the daemon's transcript from where it ended as
/// the console first said the last start's version: atomos-init says it
/// early in the start, the daemon of the start before is gone with that
/// start, and this start's daemon, ordered after multi-user.target, has
/// said nothing yet.
fn started_times(machine: &Machine, from: usize, version: &str, starts: usize) -> String {
    let started = starting(version);
    // The starts the console has said so far, and the transcript's length
    // as it said the last of them.
    let last = std::cell::Cell::new((0, 0));
    let enough = |said: &Said| {
        let count = plain(since(said, from)).matches(&started).count();
        if count > last.get().0 {
            last.set((count, said.transcript().len()));
        }
        count >= starts
            && said
                .transcript()
                .get(last.get().1..)
                .is_some_and(|own| own.contains("TESTD summary"))
    };
    let raw = machine.waiting_for(
        &format!("{version} started {starts} times to its daemon's summary"),
        Timeout::Boot.duration() * u32::try_from(starts + 1).unwrap_or(u32::MAX),
        enough,
    );
    let said = plain(since(&raw, from));
    assert!(
        enough(&raw),
        "{version} was not started {starts} times to its daemon's summary:\n{}",
        tail(&said)
    );
    said
}

/// What `said` holds from its byte `from` on, or from the first character
/// that begins after it: a console is read as UTF-8 with what is not made
/// a replacement, so a character cut where it was last read is read anew
/// as another length.
fn since(said: &str, from: usize) -> &str {
    (from..=said.len())
        .find_map(|at| said.get(at..))
        .unwrap_or_default()
}

/// What a machine said, and every answer of the hub's meanwhile that was
/// not a pull's success: what the evidence keeps of a start.
fn meanwhile(said: &str, refused: &[String]) -> String {
    format!(
        "{said}\n===== the hub's answers meanwhile that were no pull's success\n{}",
        refused.join("\n")
    )
}

/// How the restart's condition stood in a start, as systemd says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Condition {
    /// Whether it was checked at all.
    pub(crate) checked: bool,
    /// Whether it held: the check's mark was there.
    pub(crate) held: bool,
}

impl Site {
    /// The site built and started in `workspace`: the project made, `keeper`
    /// and the first version of `files` built, both started beside each
    /// other, `keeper` pulling `files` while it starts; then the witness
    /// written as [`BACKED_UP_WITNESS`] says, the pool snapshotted and the
    /// hub asked to pull it. The site, and the moment of that snapshot,
    /// which the hub holds.
    pub(crate) fn backed_up(workspace: &Workspace) -> (Self, String) {
        Self::backed_up_reaching(workspace, false)
    }

    /// [`Site::backed_up`], root reaching the hub as well where `reached`
    /// ([`Hub::Reached`], [`Site::hub_root`]).
    pub(crate) fn backed_up_reaching(workspace: &Workspace, reached: bool) -> (Self, String) {
        let at = workspace.directory("site");
        let project = the_project(&at, reached);
        let keeper_at = at.join(KEEPER);
        let first = at.join("first");
        versioned(&project, KEEPER, &keeper_at, None);
        let first_moment = SystemTime::now() - Duration::from_secs(60 * FIRST_VERSION_BACK);
        let files = files_built(
            &project,
            &first,
            &atomos_engine::moment::versioned(first_moment),
        );
        let first_version = files.version.clone();
        let wires = at.join("wires");
        std::fs::create_dir_all(&wires).expect("a directory for the wire");
        let (keeper_s, keeper_s_own) = machine_own(&project, KEEPER);
        let (mut keeper, hub) = keeper_started(
            (&keeper_at, &keeper_at),
            &wires,
            (&keeper_s, &keeper_s_own),
            (None, false),
            reached,
        );
        let run = at.join("files-1");
        let (files_s, files_s_own) = machine_own(&project, FILES);
        let files = files_started(
            &first,
            (&run, &wires),
            &started_from(&files.at),
            (&files_s, &files_s_own),
        );
        // The hub's daemon reads what it is asked once it has said its first
        // round, which answers the pull's claim too: asked before, an answer
        // of that round's would be taken for the answer to the ask.
        rounded(&mut keeper);
        // Ordering: Relaxed -- a number of its own is all it gives.
        let endpoint = ENDPOINTS.fetch_add(1, Ordering::Relaxed);
        let (said, refused) = pulled_meanwhile((&mut keeper, endpoint), || {
            started_times(&files.machine, 0, &first_version, 1)
        });
        let mut site = Self {
            at,
            hub,
            project,
            keeper,
            keeper_run: keeper_at,
            endpoint,
            files,
            runs: 1,
            first_moment,
            rebuilt: 0,
        };
        site.kept("started", &meanwhile(&said, &refused));
        site.root(&format!(
            "printf '%s\\n' '{BACKED_UP_WITNESS}' > {WITNESS} && sync"
        ));
        let moment = site.snapshotted();
        site.pulled();
        site.kept("backed up", &moment);
        (site, moment)
    }

    /// `keeper` powered off and started again from its disk, in the directory
    /// `name` of its own: its real-time clock at `clock` where one is given,
    /// and the hypervisor hidden where `hidden` -- no time it can trust --
    /// once its daemon said its first round's summary.
    pub(crate) fn keeper_restarted(
        &mut self,
        name: &str,
        (clock, hidden): (Option<&machine::Moment>, bool),
    ) {
        self.keeper
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{KEEPER} did not power off: {why}"));
        let at = self.at.join(KEEPER);
        let run = at.join(name);
        let (vault, own) = machine_own(&self.project, KEEPER);
        (self.keeper, self.hub) = keeper_started(
            (&at, &run),
            &self.at.join("wires"),
            (&vault, &own),
            (clock, hidden),
            self.hub != Hub::Unreached,
        );
        self.keeper_run = run;
        rounded(&mut self.keeper);
    }

    /// What `script` says, run by root on `keeper`, its key the one its
    /// build made: for a site built [`Site::backed_up_reaching`] the hub.
    ///
    /// # Panics
    ///
    /// For a site whose hub root does not reach, or a script that did not
    /// run.
    pub(crate) fn hub_root(&self, script: &str) -> String {
        let Hub::Reached(port) = self.hub else {
            panic!("root does not reach {KEEPER} on this site: built without reaching it")
        };
        as_root(port, &self.at.join(KEEPER).join("keys/ssh-root"), script)
    }

    /// Whether `script`, run by root on `keeper`, ended 0: what it said, and
    /// that. A script that may fail -- a unit started that is to fail --
    /// is asked through this, never through [`Site::hub_root`], which holds
    /// every script to its success.
    pub(crate) fn hub_root_ended(&self, script: &str) -> (bool, String) {
        let Hub::Reached(port) = self.hub else {
            panic!("root does not reach {KEEPER} on this site: built without reaching it")
        };
        logged_in_as(
            "root",
            port,
            &self.at.join(KEEPER).join("keys/ssh-root"),
            script,
        )
    }

    /// The messages `unit` of `keeper` wrote to its journal in its start as
    /// it runs now, a line each, as the journal QEMU keeps of it holds them
    /// ([`atomos_testkit::qemu::JOURNAL`]): looked at again each time QEMU
    /// writes to it, for a start's time at most, until `enough` holds of
    /// them -- the journal leaves the machine after the unit wrote it.
    pub(crate) fn hub_said(&self, unit: &str, enough: impl Fn(&str) -> bool) -> String {
        let path = self.keeper_run.join(atomos_testkit::qemu::JOURNAL);
        let read = || -> String {
            let written = std::fs::read(&path).unwrap_or_default();
            atomos_journal_export::forwarded(&written)
                .iter()
                .filter(|entry| entry.text("_SYSTEMD_UNIT") == Some(unit))
                .filter_map(|entry| entry.value("MESSAGE"))
                .flat_map(|message| [String::from_utf8_lossy(message), "\n".into()])
                .collect()
        };
        atomos_testkit::watched::until(&self.keeper_run, Timeout::Start.duration(), || {
            enough(&read())
        });
        read()
    }

    /// What `script` says, run by root on `files`, its key the one the first
    /// build made.
    pub(crate) fn root(&self, script: &str) -> String {
        as_root(self.files.ssh, &self.at.join("first/keys/ssh-root"), script)
    }

    /// The witness, as `files` reads it now -- none where its dataset holds
    /// none -- its dataset asserted the one mounted where it is read.
    pub(crate) fn witness(&self) -> Option<String> {
        let said = self.root(&format!(
            "findmnt -n -o SOURCE {}; if [ -e {WITNESS} ]; then cat {WITNESS}; fi",
            DATASET.1
        ));
        let mut lines = said.lines();
        assert_eq!(lines.next(), Some(DATASET.0), "{said}");
        lines.next().map(str::to_owned)
    }

    /// The pool snapshotted by its unit, as its claim asks it: the moment
    /// of the newest snapshot of the witness's dataset afterwards.
    pub(crate) fn snapshotted(&mut self) -> String {
        let claim = format!("backup:snapshotted/{POOL}");
        let answer = self
            .files
            .machine
            .asked_once(&claim, Timeout::Scenario.duration());
        assert!(answer.starts_with("TESTD ok "), "{answer}");
        self.newest()
    }

    /// The moment of the newest snapshot of the witness's dataset.
    fn newest(&self) -> String {
        let newest = self.root(&format!(
            "zfs list -H -o name -t snapshot -s createtxg -d 1 {} | tail -n 1",
            DATASET.0
        ));
        newest
            .trim()
            .strip_prefix(&format!("{}@{SNAPSHOT_PREFIX}", DATASET.0))
            .unwrap_or_else(|| panic!("a snapshot of the backup's: {newest}"))
            .to_owned()
    }

    /// An older backup handed to the hub under a newer moment's name: the
    /// daemon's breaker of [`MOMENT_CLAIM`] -- each snapshot the pool takes
    /// replaced by the oldest under its name, the endpoint stopped until it
    /// is -- set while the claim is asked once, the hub pulling meanwhile,
    /// and mended. The claim is refused, as the snapshot the hub then holds
    /// is of another moment than its name; that name's moment, which the
    /// hub holds.
    pub(crate) fn replayed(&mut self) -> String {
        let patience = Timeout::Scenario.duration();
        let broke = self.files.machine.broke(MOMENT_CLAIM, patience);
        // Its breaker's outcome, another answer (expectations/backup.rs,
        // `moment`).
        assert_eq!(
            broke.trim_end(),
            format!(
                "TESTD broke {MOMENT_CLAIM} {}",
                atomos_test_world::answer::Outcome::Otherwise.word()
            )
        );
        let machine = &mut self.files.machine;
        let (answer, refused) = pulled_meanwhile((&mut self.keeper, self.endpoint), || {
            machine.asked_once(MOMENT_CLAIM, patience)
        });
        let mended = self.files.machine.mended(MOMENT_CLAIM, patience);
        assert_eq!(mended.trim_end(), format!("TESTD mended {MOMENT_CLAIM}"));
        self.kept("replayed", &meanwhile(&answer, &refused));
        assert!(
            answer.starts_with("TESTD failed ")
                && answer.contains("as a snapshot of another moment"),
            "{MOMENT_CLAIM} was not refused for the replayed snapshot: {answer}"
        );
        self.newest()
    }

    /// The hub asked once to pull `files`, as its claim asks it.
    pub(crate) fn pulled(&mut self) {
        let answer = asked_to_pull(&mut self.keeper, self.endpoint);
        assert!(answer.starts_with("TESTD ok "), "{answer}");
    }

    /// The witness changed as [`CHANGED_WITNESS`] says, and the pool
    /// snapshotted again: that moment.
    pub(crate) fn changed(&mut self) -> String {
        self.root(&format!(
            "printf '%s\\n' '{CHANGED_WITNESS}' > {WITNESS} && sync"
        ));
        self.snapshotted()
    }

    /// A version of `files` built in `self.at/<name>` from the keys of the
    /// build `from`, `atomos restore` first told `told` of it -- `--at` a
    /// moment, or `--confirm` -- which writes its order beside those keys:
    /// the image carries it, as the version after the last one built
    /// ([`Site::next_version`]).
    pub(crate) fn ordered(&mut self, from: &Path, name: &str, told: &[&str]) -> Ordered {
        let at = self.at.join(name);
        std::fs::create_dir_all(&at).expect("a directory for the build");
        the_keys_of(from, &at);
        let file = self.project.join("files.atomos.yaml");
        let out = crate::common::atomos()
            .args(["restore".as_ref(), file.as_os_str()])
            .args(["--keys".as_ref(), at.join("keys").as_os_str()])
            .args(told)
            .timeout(Timeout::Start)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "atomos restore {told:?}:\n{said}");
        let version = self.next_version();
        files_built(&self.project, &at, &version)
    }

    /// The version the next build of `files` is asked: the minute after the
    /// one built last, so that each order's image is newer than every one
    /// before it, whatever the archive did meanwhile.
    fn next_version(&mut self) -> String {
        self.rebuilt += 1;
        assert!(
            self.rebuilt < FIRST_VERSION_BACK,
            "files is built more often than its versions leave minutes for"
        );
        atomos_engine::moment::versioned(self.first_moment + Duration::from_secs(60 * self.rebuilt))
    }

    /// The build of the first version of `files`, whose keys every later
    /// one is built from.
    pub(crate) fn first(&self) -> PathBuf {
        self.at.join("first")
    }

    /// `ordered` published to `files` by `atomos publish`, and the machine
    /// watched from then until it said its daemon's summary after it
    /// started that version for the `starts`th time: what it said from the
    /// publication on, and what the publication said, which ended well.
    pub(crate) fn published(&mut self, ordered: &Ordered, starts: usize) -> String {
        let from = self.files.machine.said().len();
        let image = publishable(&ordered.at, &ordered.fitted, false);
        let publishing = Publishing::of_keyed(
            &self.project.join("files.atomos.yaml"),
            &ordered.at.join("keys"),
            &image,
            self.files.receiver,
        );
        let keeper = &mut self.keeper;
        let machine = &self.files.machine;
        let (said, refused) = pulled_meanwhile((keeper, self.endpoint), || {
            started_times(machine, from, &ordered.version, starts)
        });
        // Started again on the version: its connections made anew.
        super::connection::anew(self.files.ssh, super::connection::Again::Started);
        let (published, publication) = publishing.ended(Timeout::Scenario);
        assert!(published, "{publication}");
        assert!(
            publication.contains(&format!("{FILES} runs {}, marked good", ordered.version)),
            "{publication}"
        );
        self.kept(
            &format!("published {}", ordered.version),
            &meanwhile(&said, &refused),
        );
        said
    }

    /// `files` powered off and started on a disk made anew around
    /// `ordered`, as a machine whose pool is lost is installed again from
    /// the image an order travels with -- its pool's partition blank, so
    /// that its first start makes the pool anew -- and watched until it
    /// said its daemon's summary after it started that version for the
    /// `starts`th time after the start the test's stand-in for atomos Setup
    /// ends by starting it again, its vault sealed to the new installation's
    /// TPM, the hub pulling it meanwhile: what it said from the start after
    /// Setup's on.
    pub(crate) fn started_anew(&mut self, ordered: &Ordered, starts: usize) -> String {
        self.files
            .machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("files did not stop: {why}"));
        self.runs += 1;
        let run = self.at.join(format!("files-{}", self.runs));
        let (vault, own) = machine_own(&self.project, FILES);
        self.files = files_started(
            &self.first(),
            (&run, &self.at.join("wires")),
            &started_from(&ordered.at),
            (&vault, &own),
        );
        let keeper = &mut self.keeper;
        let machine = &self.files.machine;
        let (said, refused) = pulled_meanwhile((keeper, self.endpoint), || {
            started_times(machine, 0, &ordered.version, starts + 1)
        });
        self.kept(
            &format!("started anew on {}", ordered.version),
            &meanwhile(&said, &refused),
        );
        after_sealing(&said).to_owned()
    }

    /// `files` powered off and started again on the disk of the
    /// installation that made its backups -- the first build's, as its last
    /// start there left it, its pool and the key of its installation its
    /// own (D-20261224-0120) -- and watched, the hub pulling it meanwhile,
    /// until it said its daemon's summary after it started the first
    /// version: what it said.
    pub(crate) fn started_on_its_installation(&mut self) -> String {
        self.files
            .machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("files did not stop: {why}"));
        self.runs += 1;
        let run = self.at.join(format!("files-{}", self.runs));
        let first = self.first();
        let (vault, own) = machine_own(&self.project, FILES);
        self.files = files_started(
            &first,
            (&run, &self.at.join("wires")),
            &started_from(&first),
            (&vault, &own),
        );
        let version = atomos_engine::moment::versioned(self.first_moment);
        let keeper = &mut self.keeper;
        let machine = &self.files.machine;
        let (said, refused) = pulled_meanwhile((keeper, self.endpoint), || {
            started_times(machine, 0, &version, 1)
        });
        self.kept(
            &format!("started again on its installation, {version}"),
            &meanwhile(&said, &refused),
        );
        said
    }

    /// `files` started again by root, as it runs `version` -- the start
    /// asked a moment after root's script has ended, so that the script's
    /// answer is not cut by the stop -- and watched, the hub pulling it
    /// meanwhile, until it said its daemon's summary after that start: what
    /// it said from the ask on.
    pub(crate) fn restarted(&mut self, version: &str) -> String {
        let from = self.files.machine.said().len();
        self.root("systemd-run -q --no-block --on-active=2 systemctl reboot");
        let keeper = &mut self.keeper;
        let machine = &self.files.machine;
        let (said, refused) = pulled_meanwhile((keeper, self.endpoint), || {
            started_times(machine, from, version, 1)
        });
        super::connection::anew(self.files.ssh, super::connection::Again::Started);
        self.kept(
            &format!("started {version} again"),
            &meanwhile(&said, &refused),
        );
        said
    }

    /// The value `property` holds on `dataset` of [`POOL`] as its own --
    /// none where it holds it from nowhere but its parents or ZFS's default.
    pub(crate) fn own_property(&self, dataset: &str, property: &str) -> Option<String> {
        let said = self.root(&format!(
            "zfs get -H -o value -s local {property} {dataset}"
        ));
        let value = said.trim_end_matches('\n');
        (!value.is_empty()).then(|| value.to_owned())
    }

    /// The public half of the project's backup key as the image of `files`
    /// carries it, and each property set on a file system of [`POOL`] that
    /// keeps a deposit of a key -- named as one, or whose value reads as a
    /// deposit's words -- as `<file system> <property>`.
    pub(crate) fn deposits_kept(&self) -> (String, Vec<String>) {
        let said = self.root(&format!(
            "cat {CARRIED}; echo {PROPERTIES}; zfs get -H -o name,property,value -s local \
             -t filesystem,volume -r all {POOL}"
        ));
        let (carried, properties) = said
            .split_once(&format!("\n{PROPERTIES}\n"))
            .unwrap_or((&said, ""));
        let kept = properties
            .lines()
            .filter_map(|line| {
                let [name, property, value] = line.splitn(3, '\t').collect::<Vec<_>>()[..] else {
                    return Some(format!("a line not of `zfs get`: {line:?}"));
                };
                (property.starts_with("atomos:backup-deposit") || Deposit::read(value).is_ok())
                    .then(|| format!("{name} {property}"))
            })
            .collect();
        (carried.to_owned(), kept)
    }

    /// What the order's check marked last on [`POOL`] itself -- its order,
    /// its moment and each GUID it read whole -- as ZFS's own history of the
    /// pool records the property the check set ([`ORDERED`]): what the
    /// restore takes away once the order is in place. The check sets it
    /// through libzfs, never by `zfs`, so the history records no command:
    /// the kernel's own record of the set is read (`zpool history -i`,
    /// `<date> [txg:<n>] set <dataset> (<id>) <property>=<value>`).
    pub(crate) fn marked(&self) -> String {
        let history = self.root(&format!("zpool history -i {POOL}"));
        let on_the_pool = format!("] set {POOL} (");
        let set = format!(") {ORDERED}=");
        history
            .lines()
            .rev()
            .filter(|line| line.contains(&on_the_pool))
            .find_map(|line| line.split_once(&set).map(|(_, value)| value))
            .unwrap_or_else(|| panic!("the pool's history records no mark of a check:\n{history}"))
            .to_owned()
    }

    /// `text` -- the restore program the image carries
    /// ([`Site::restore_program`]), a stop written into it -- run by `sh`
    /// as root for [`POOL`], from a file of `/run`, which goes with the
    /// start: every command it runs is the image's own. What it said, and
    /// last the status it ended with, as `ended <status>`.
    pub(crate) fn restore_run_from(&self, text: &str) -> String {
        let file = "/run/atomos-restore-as-written";
        self.written(file, text);
        self.root(&format!(
            "sh {file} {POOL}; echo \"ended $?\"; rm -f {file}"
        ))
    }

    /// `text` written by root on `files` as the file `file`, its directory
    /// there already.
    pub(crate) fn written(&self, file: &str, text: &str) {
        let (ran, said) = handed_as(
            "root",
            self.files.ssh,
            &self.at.join("first/keys/ssh-root"),
            &format!("cat > {file}"),
            text.as_bytes(),
        );
        assert!(ran, "{file} was not written: {said}");
    }

    /// The restore program the image carries, as it is.
    pub(crate) fn restore_program(&self) -> String {
        self.root(&format!("cat {RESTORE_PROGRAM}"))
    }

    /// `unit`'s own lines in this start, those of `priority` and above
    /// (`debug` for every line): none where it said nothing.
    pub(crate) fn said(&self, unit: &str, priority: &str) -> String {
        self.root(&format!(
            "journalctl -b -q --no-pager -o cat -p {priority} _SYSTEMD_UNIT={unit}"
        ))
    }

    /// How `unit` ended in this start, as systemd says its result:
    /// `success`, or why it failed (`exit-code`).
    pub(crate) fn result(&self, unit: &str) -> String {
        self.root(&format!("systemctl show --property=Result --value {unit}"))
            .trim()
            .to_owned()
    }

    /// The datasets of [`POOL`] and every snapshot and bookmark of them, a
    /// line each: name, GUID.
    pub(crate) fn held(&self) -> String {
        self.root(&format!(
            "zfs list -H -p -o name,guid -t filesystem,snapshot,bookmark -r {POOL}"
        ))
    }

    /// What [`Site::held`] holds below [`REPLACED`]: what a restore keeps
    /// aside until it is confirmed, wherever below it.
    pub(crate) fn kept_aside(&self) -> Vec<String> {
        let below = format!("{POOL}/{REPLACED}/");
        self.held()
            .lines()
            .filter(|line| line.starts_with(&below))
            .map(str::to_owned)
            .collect()
    }

    /// The snapshots of the witness's dataset [`POOL`] received below
    /// [`STAGING`] since it was made, by their names, as ZFS's own history
    /// of the pool records each receive it finished (`zpool history -i`):
    /// what a fetch received for a check, which a later fetch -- the
    /// daemon's own claims fetch as a start ends -- takes away again.
    pub(crate) fn received(&self) -> Vec<String> {
        let history = self.root(&format!("zpool history -i {POOL}"));
        // A receive into a dataset it makes finishes on that dataset's own
        // name, one into one that is there on a temporary one below it.
        let staged = format!(
            "finish receiving {POOL}/{STAGING}/{}",
            DATASET.0.trim_start_matches(&format!("{POOL}/"))
        );
        history
            .lines()
            .filter(|line| {
                line.split_once(&staged)
                    .is_some_and(|(_, after)| after.starts_with([' ', '/']))
            })
            .filter_map(|line| {
                line.split_whitespace()
                    .find_map(|word| word.strip_prefix(&format!("snap={SNAPSHOT_PREFIX}")))
            })
            .map(str::to_owned)
            .collect()
    }

    /// The datasets of [`POOL`] the configuration of `files` has its backup
    /// send (`Config::backed_up`), each as a hub names it,
    /// `<pool>/<dataset>`.
    pub(crate) fn sent(&self) -> BTreeSet<String> {
        super::vm::assembled(&self.project.join(format!("{FILES}.atomos.yaml")))
            .backed_up(POOL)
            .into_iter()
            .map(|(name, _)| format!("{POOL}/{name}"))
            .collect()
    }

    /// What `keeper`'s claim that the backups of `files` are current printed
    /// as it held, asked once (`backup:current/files`): it judges by what
    /// the hub holds of `files` and the list of its datasets the last pull
    /// read, and prints a line of each -- said by the daemon by its length
    /// and SHA-256, as it says a command's output.
    pub(crate) fn current(&mut self) -> Option<atomos_test_world::answer::Said> {
        let answer = self.keeper.asked_once(
            &format!("backup:current/{FILES}"),
            Timeout::Scenario.duration(),
        );
        assert!(answer.starts_with("TESTD ok "), "{answer}");
        answer
            .lines()
            .find_map(atomos_test_world::answer::Answer::read)
            .and_then(|read| read.raw)
    }

    /// The GUID of the dataset, snapshot or bookmark `name` of [`POOL`],
    /// as [`Site::held`] lists it -- none where the pool holds no `name`.
    pub(crate) fn guid(&self, name: &str) -> Option<String> {
        self.held()
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}\t")))
            .map(str::to_owned)
    }

    /// The live dataset of the witness, and its snapshot of `moment`, by
    /// name.
    pub(crate) fn witnessed(moment: &str) -> (String, String) {
        (
            DATASET.0.to_owned(),
            format!("{}@{SNAPSHOT_PREFIX}{moment}", DATASET.0),
        )
    }

    /// Whether the machine's own signature, as its snapshot of `moment`
    /// carries it ([`SIGNED`]), holds that snapshot's name and GUID, as
    /// OpenSSH verifies it against the machine's key ([`ALLOWED_SIGNERS`]):
    /// what makes a backup the machine's own where it keeps no bookmark of
    /// it.
    pub(crate) fn signed(&self, moment: &str) -> bool {
        let (_, snapshot) = Self::witnessed(moment);
        let said = self.root(&format!(
            "guid=$(zfs get -H -p -o value guid {snapshot}) && signed=$(zfs get -H -o value -s \
             local {SIGNED} {snapshot}) && . {SETTINGS} && \
             signature=$(mktemp) && {{ echo '-----BEGIN SSH SIGNATURE-----'; printf '%s\\n' \
             \"$signed\" | fold -w 70; echo '-----END SSH SIGNATURE-----'; }} > \"$signature\" && \
             printf '%s\\n' \"{NAMESPACE} $machine {snapshot} $guid\" | ssh-keygen -q -Y verify -f \
             {ALLOWED_SIGNERS} -I \"$machine\" -n {NAMESPACE} -s \"$signature\" >/dev/null && echo \
             verified; rm -f \"$signature\""
        ));
        said.trim() == "verified"
    }

    /// The journal of the order's units -- its fetch, its check and the
    /// restart -- of the start `boot` (`0` this one, `-1` the one before),
    /// as JSON, an entry a line: what their own lines are read from
    /// ([`own_lines`]), which a restart's stop keeps since journald is
    /// synchronised before it leaves the pool (REQ-OBSERVE-391).
    pub(crate) fn order_journal(&self, boot: i32) -> String {
        self.root(&format!(
            "journalctl -b {boot} -q --no-pager -o json -u {} -u {} -u {}",
            order_fetch_unit(POOL),
            order_check_unit(POOL),
            order_restart_unit(POOL)
        ))
    }

    /// The errors `unit` said in this start, its own lines alone.
    pub(crate) fn refused(&self, unit: &str) -> String {
        self.said(unit, "err")
    }

    /// The restart's condition in this start, as systemd says it.
    pub(crate) fn restart_condition(&self) -> Condition {
        let said = self.root(&format!(
            "systemctl show --property=ConditionTimestampMonotonic --property=ConditionResult {}",
            order_restart_unit(POOL)
        ));
        let value = |property: &str| {
            said.lines()
                .find_map(|line| line.strip_prefix(&format!("{property}=")))
                .unwrap_or_else(|| panic!("systemd says no {property}: {said}"))
                .trim()
                .to_owned()
        };
        Condition {
            checked: value("ConditionTimestampMonotonic") != "0",
            held: value("ConditionResult") == "yes",
        }
    }

    /// How the order's fetch and check ended in this start, as systemd says
    /// each unit's result: `success`, or why it failed (`exit-code`).
    pub(crate) fn fetched_and_checked(&self) -> (String, String) {
        (
            self.result(&order_fetch_unit(POOL)),
            self.result(&order_check_unit(POOL)),
        )
    }

    /// `text` kept in the run's evidence under `title`, with what the pool
    /// holds now and what the restore's units said in this start and the
    /// one before -- the pool and the units' lines said on the test's
    /// output too, which a run that passed keeps where its workspace goes.
    #[expect(
        clippy::disallowed_macros,
        clippy::print_stderr,
        reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's log or fixture appended: no state of a machine (§5d rule 52)"
    )]
    pub(crate) fn kept(&self, title: &str, text: &str) {
        use std::io::Write as _;
        let held = self.held();
        let units = [
            restore_unit(POOL),
            order_fetch_unit(POOL),
            order_check_unit(POOL),
            order_restart_unit(POOL),
            fetch_unit(POOL),
            check_unit(POOL),
            release_unit(POOL),
        ]
        .map(|unit| format!("-u {unit}"))
        .join(" ");
        let said = self.root(&format!(
            "for boot in -1 0; do journalctl -b $boot -q --no-pager -o short-monotonic {units} \
             2>/dev/null; done"
        ));
        let mut evidence = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.files.run.join("evidence.txt"))
            .expect("the evidence, writable");
        writeln!(
            evidence,
            "===== {title}\n{text}\n===== what {POOL} holds\n{held}\n===== what the restore's units said\n{said}"
        )
        .expect("the evidence, written");
        eprintln!(
            "===== {title}: what {POOL} holds\n{held}\n===== what the restore's units said\n{said}"
        );
    }
}

/// Where a stop -- the restore program's `SIGKILL` of itself, as a stop of
/// its unit ends it -- is written into the program the image carries
/// ([`Site::restore_program`]), beside its line that records the order
/// carried out ([`RESTORED`]).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Stop {
    /// Right after the record, in place: wherever the program keeps it.
    AfterTheRecord,
    /// Right before the record, in place.
    BeforeTheRecord,
    /// Right before the record, the record moved after the lines that take
    /// the check's mark ([`ORDERED`]), the fetch's moment ([`MOMENT`]) and
    /// the records of what is in place ([`PLACED`]) and what was refused
    /// ([`REFUSED`]) away: the order of the records until 2026-12-26, the
    /// breaker.
    BeforeTheRecordRecordedLast,
}

impl Stop {
    /// `program` with this stop written into it. The program holds its
    /// record and the four lines that take away once each, in whatever
    /// order.
    pub(crate) fn written_into(self, program: &str) -> String {
        let killed = "kill -KILL $$\n";
        let recorded = format!("zfs set \"{RESTORED}=$order\" \"$pool\"\n");
        let taken_away = format!(
            "zfs inherit {ORDERED} \"$pool\"\nzfs inherit {MOMENT} \"$staged\"\n\
             zfs inherit {PLACED} \"$pool\"\nzfs inherit {REFUSED} \"$pool\"\n"
        );
        assert_eq!(program.matches(&recorded).count(), 1, "{program}");
        assert_eq!(program.matches(&taken_away).count(), 1, "{program}");
        match self {
            Self::AfterTheRecord => program.replacen(&recorded, &format!("{recorded}{killed}"), 1),
            Self::BeforeTheRecord => program.replacen(&recorded, &format!("{killed}{recorded}"), 1),
            Self::BeforeTheRecordRecordedLast => program.replacen(&recorded, "", 1).replacen(
                &taken_away,
                &format!("{taken_away}{killed}{recorded}"),
                1,
            ),
        }
    }
}

/// Where `said` -- what a machine said on its console ([`Site::published`])
/// -- first says systemd finished starting `unit`: the unit's own line,
/// `systemd[1]: Finished <unit> - <its description>.`, its place in the
/// transcript, which holds systemd's lines in the order it said them. None
/// where it never said it: a unit skipped for its condition, or one that
/// never ended. Read from the console, never from the journal of the start
/// before, which a prompt restart may cut before journald wrote its last
/// seconds (the red of 2026-12-31 on 98eda24223a: the order's three units
/// finished on the console, and the journal of that start held none).
pub(crate) fn finished_at(said: &str, unit: &str) -> Option<usize> {
    said.find(&format!("systemd[1]: Finished {unit} - "))
}

/// The console of the red of 2026-12-31 on 98eda24223a, around the start
/// that carried out the order: the fetch, the check and the restart
/// finished, one after the other, a kernel line run into one of systemd's
/// and systemd-shutdown's said before the restart's own last line.
const ORDER_FINISHED: &str = "\
    [   16.549029] systemd[1]: Starting atomos-restore-order-fetch-data.service - \
    Fetch what the pool data's restore order asks for from the hub...\n\
    [   16.590193] systemd[1]: atomos-restore-order-fetch-data.service: \
    Deactivated successfully.\n\
    [   16.592460] systemd[1]: Finished atomos-restore-order-fetch-data.service - \
    Fetch what the pool data's restore order asks for from the hub.\n\
    [   16.595722] systemd[1]: Starting atomos-restore-order-check-data.service - \
    Check what the pool data's restore order fetched, and mark it for it...\n\
    [   16.599200] systemd[1]: Finished atomos-restore-order-check-data.service - \
    Check what the pool data's restore order fetched, and mark it for it.\n\
    [   16.606212] systemd[1]: atomos-restore-order-restart-data.service: \
    Deactivated successfully.[   17.058742] watchdog: watchdog0: watchdog did not \
    stop!\n\
    [   17.066399] systemd-shutdown[1]: Using hardware watchdog 'iTCO_wdt', \
    version 2, device /dev/watchdog0\n\
    \n\
    [   16.625615] systemd[1]: Finished atomos-restore-order-restart-data.service \
    - Start the machine again to put the pool data's checked backups in place.\n";

/// Technique: example -- the console of a run whose journal lost the start
/// before's last seconds. Oracle: that console, read by eye: fetched, then
/// checked, then restarted; and a unit it never says finished is none.
#[test]
fn the_order_s_units_are_read_finished_in_the_order_the_console_said_them() {
    let at = |unit: String| finished_at(ORDER_FINISHED, &unit);
    let (fetched, checked, restarted) = (
        at(order_fetch_unit(POOL)).expect("the fetch finished"),
        at(order_check_unit(POOL)).expect("the check finished"),
        at(order_restart_unit(POOL)).expect("the restart finished"),
    );
    assert!(fetched < checked && checked < restarted);
    // Starting, or deactivated, is not finished.
    assert_eq!(at(restore_unit(POOL)), None);
    assert_eq!(
        finished_at(
            &ORDER_FINISHED.replace(": Finished atomos-restore-order-check", ": Started x"),
            &order_check_unit(POOL)
        ),
        None
    );
}

/// What `unit`'s own processes said in `journal` ([`Site::order_journal`]),
/// a message each, in the order they said it: never systemd's records of
/// the unit, which PID 1 says from its own unit.
pub(crate) fn own_lines(journal: &str, unit: &str) -> Vec<String> {
    journal
        .lines()
        .filter_map(|line| atomos_json::from_str::<atomos_json::Value>(line).ok())
        .filter(|entry| {
            entry
                .get("_SYSTEMD_UNIT")
                .and_then(atomos_json::Value::as_str)
                == Some(unit)
        })
        .filter_map(|entry| {
            entry
                .get("MESSAGE")
                .and_then(atomos_json::Value::as_str)
                .map(str::to_owned)
        })
        .collect()
}
