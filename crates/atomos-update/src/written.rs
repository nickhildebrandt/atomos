// SPDX-License-Identifier: Apache-2.0

//! The writer: a newer version, as an administrator signed it, written into
//! the machine's free slot (decision 0067).
//!
//! In this order, each step only once every one before it held:
//!
//! 0. **The slot asked for is the free one**: the writer is started for
//!    the connection on one slot's socket, by its name, and the receiver
//!    hands a push to the free slot's alone; the writer holds it to that
//!    again, so that one started for the slot the machine runs from writes
//!    nothing.
//! 1. **The manifest**, taken whole, its signatures split off and held to an
//!    administrator's key over its raw bytes before any line of it is read,
//!    then held to this project and machine, to its day, and to the system
//!    and the version that run ([`newest`]) -- the version that runs as its signed
//!    image says it, in the running root's `os-release`
//!    ([`crate::release::Stated`]); where it is refused, the minimum alone -- the
//!    version that runs not on trial,
//!    as the slot written is the one the machine falls back to; a version
//!    whose system entry is on the ESP with no tries left did not start
//!    here, and
//!    one whose bytes were not the manifest's is not taken again; while the
//!    boot loader is told to start another entry, or an older version chosen
//!    at its menu runs beside a newer one marked good, nothing is written --
//!    each judged as the machine says what holds it back
//!    ([`crate::held_back`]); and **the
//!    velocity brake** passed it ([`crate::braked`], decision
//!    0097): what it does to the administrators the machine trusts, counted
//!    against the limits the running image carries, or an approval that
//!    names it -- once it **follows the publication this machine took
//!    last**, or is that one pushed again ([`crate::published`]): one
//!    signed from an older read is refused uncounted.
//! 2. **The room**: the free slot's partitions hold the parts the manifest
//!    names, and the ESP the new UKI beside the running one's -- asked
//!    before anything is taken away.
//! 3. **The UKI admitted** before a byte of the version is written (roadmap
//!    M8.51): asked once the room is, and held in memory whole, its size
//!    and SHA-256 held to the manifest as it comes, then judged by the
//!    running image ([`atomos_image::admission`]) -- signed by a key whose
//!    certificate the running image names as its project's, as atomos
//!    signs, never another project's, unsigned or damaged, and saying its
//!    version in its signed
//!    `.osrel` -- and what it says in its signed sections held to what the
//!    manifest is signed for ([`starts_its_system`]): the root hash its
//!    command line names, the version its `.osrel` says, which step 1 held
//!    to the minimum, and the digest of what its image declares of whom its
//!    machine trusts and how it brakes, so that a manifest that understates
//!    it is refused before anything is written (decisions 0078 and 0097,
//!    amended 2026-12-23). The bytes judged are the bytes staged in step 6:
//!    nothing is asked again between the judgement and the writing. A UKI
//!    refused here leaves the slot and the ESP as they were, but for a
//!    version whose UKI is not what the manifest is signed for, which is
//!    noted, not taken again (decision 0097); one the running image does
//!    not admit notes nothing, and a push again is judged again and said
//!    why. Then **the version ranked first** (`ranked_first`, decision
//!    0067, amended 2026-12-30): its system entry, named and written as
//!    step 7 writes it, is one systemd-boot ranks before its own atomos
//!    Setup's and every entry of the running version -- by their sort keys
//!    first, then their versions -- or the version is refused, the entry
//!    before it and both sort keys said, and nothing written.
//! 4. **Nothing starts the free slot**: first the reasons to start the
//!    machine again earlier runs left taken away
//!    (`/run/atomos-update-restart`, decision 0067 as amended 2026-12-29)
//!    -- here, as the free slot first changes, and no sooner, so that a
//!    push refused at any step before leaves a version written earlier and
//!    its restart alone; then the entries and the UKI of every version but
//!    the running one taken away -- the one the free slot held would
//!    otherwise start what is being written over -- the ESP's directories
//!    synced, and
//!    the free slot's verity partition's top block cleared, so that a
//!    power cut from here on finds neither a UKI nor a slot to start.
//! 5. **The system, then its verity partition**, each streamed into its
//!    partition, its size and SHA-256 held to the manifest as it comes, and
//!    read back from the disk once synced, past the kernel's cache, which
//!    keeps none of it afterwards. The
//!    verity partition last: a slot is known by its top block
//!    (`atomos-init`), which so is there only once the system beneath it
//!    is. A failure from here on leaves both partitions' first and last
//!    mebibyte zeroed -- no superblock, no top block -- and a version whose
//!    bytes were not the manifest's noted on the ESP, not taken again;
//!    but a connection cut while the system is written leaves what was
//!    written of it, synced and noted on the ESP, and the verity partition
//!    alone cleared, so that the next push takes the system up where it
//!    was cut ([`crate::prefix`]) -- read back from the disk and held to
//!    the note first, and the whole held to the manifest as before.
//! 6. **The UKI** admitted in step 3 written onto the ESP under a name
//!    nothing starts, held to the manifest and read back past the cache.
//! 7. **The UKI put in place** under its version's name, once, then its
//!    two entries written beside it (`atomos_image::entries`, roadmap
//!    M8.32) -- atomos Setup's, which counts nothing, where the ESP is
//!    atomos's own, and the system's with three tries to count, last --
//!    and the staged files of any write cut short taken away: from here
//!    systemd-boot starts the new version, as it starts the newest version
//!    a system entry says first, and one with no tries left last
//!    ([`atomos_image::boot_entries`]) -- three times, and then the running
//!    one, whose system entry counts no boots. The system's entry is the
//!    last file the write makes -- the tidy after it only takes files away
//!    -- and a power cut before it leaves no entry that starts the new UKI
//!    -- the running version starts, and the next pass, which finds the
//!    version not in place, writes it again; one cut short is no entry
//!    this version is in place by. Every rename of the system entry's name
//!    after it is systemd-boot's and `systemd-bless-boot`'s: a cut in one
//!    leaves both names on one chain, which `atomos-init` makes one at the
//!    next start, or, its long name's pieces lost, the entry's alias
//!    (`ATOMOS~1.CON`), which systemd-boot lists as no entry: the next boot
//!    is the version before's, uncounted, and the new version is no longer
//!    in place, so the next pass writes it again
//!    (`atomos_boot_disk::esp::trial`).
//!    A pass that finds the new version in place and never started, the
//!    running one counting no boots -- the machine not started again since,
//!    or a person who started the running one at the boot loader's menu --
//!    writes nothing and starts the machine again into it, as after a write
//!    ([`Newest::Unstarted`]).
//!
//! No step changes the disk's table: each slot's partitions keep the names
//! and identifiers they were given when the disk was laid out, and a
//! version is found by its root hash. What runs is never touched: the
//! running slot is neither written nor opened, and its partitions are held
//! by dm-verity, so that the free slot's are opened exclusively.

use std::io::Seek as _;
use std::os::unix::fs::{FileTypeExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use atomos_fat::medium::Medium;
use atomos_init::direct::{Alignment, Direct};
use atomos_vault::administrator::Day;

use crate::braked::{self, Blocked, Passed, Publish, Trusting};
use crate::esp::{Esp, Pinner, Unheld, hash_held, streamed};
use crate::held_back::{Facts, HeldBack, Unread, held_back};
use crate::judged::{Refusal, Running, Verdict, judged};
use crate::machine::{self, Machine, SlotName};
use crate::manifest::{self, Manifest, Part};
use crate::prefix::{Begun, Prefix, hashed_from_the_disk};
use crate::source::{Request, Source, read_request};
use crate::verifier::{Ed25519, Verifier, Vouched};

/// When a pass of the writer's judges what it is offered: the day a
/// manifest's and its signer's days are held to, and the clocks the
/// velocity brake counts elapsed time by (decision 0097).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
    /// Today, by the clock.
    pub today: Day,
    /// The clocks the program reads itself, now.
    pub now: braked::Clocks,
}

/// What the newest version offered is to this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Newest {
    /// Newer than what runs, signed by an administrator, and passed by
    /// the velocity brake: to be written.
    Newer {
        /// What to write.
        manifest: Box<Manifest>,
        /// Who signed it.
        signer: String,
        /// What the machine's hardware says of it, to be said as it is
        /// written.
        hardware: Hardware,
        /// What the brake decided of it.
        braked: Passed,
    },
    /// Newer than what runs and signed by an administrator, and blocked by
    /// the velocity brake (decision 0097): not written until an approval
    /// names it.
    Blocked {
        /// It.
        version: String,
        /// Who signed it.
        signer: String,
        /// What the brake decided of it.
        blocked: Blocked,
    },
    /// The version that runs.
    Running {
        /// It.
        version: String,
    },
    /// A newer version not written for what holds it ([`crate::held_back`]):
    /// it did not start here -- its system entry has no tries left -- or a
    /// line of the ESP's refused list names it; or the boot loader started
    /// an entry under another version's name, which it would start before
    /// any version written.
    Held(HeldBack),
    /// A newer version written and in place with tries left, and another
    /// running ([`Esp::in_place`]): neither written again nor started again
    /// by the updater -- started since and fallen back from, or the version
    /// that runs counted ([`Newest::Unstarted`] otherwise). One marked good
    /// while an older one runs is [`Error::Waiting`]'s.
    Passed {
        /// It.
        version: String,
        /// The version that runs.
        running: String,
        /// Whether it was started ([`Esp::started`]): the machine went back to
        /// the version that runs after it -- or never into it, the restart
        /// not made or the boot loader choosing another.
        tried: bool,
    },
    /// A newer version written and in place, never started -- all its tries
    /// left -- and the version that runs counting no boots
    /// ([`Esp::counts_none`]): the machine not started again since the write,
    /// or a person who chose the version that runs at the boot loader's menu
    /// once, a choice that start's alone, or a restart into it not made --
    /// on a server of a cluster, not admitted while the other voters did
    /// not keep the quorum without it (roadmap M5.244). Only as the very
    /// image signed for now: another of the same version, built anew, is
    /// [`Newest::Passed`]. The writer writes nothing and starts the machine
    /// again into it, as after a write (decision 0067); a choice that is to
    /// hold is `bootctl set-default` ([`Error::Pinned`]).
    Unstarted {
        /// It.
        version: String,
        /// Who signed it.
        signer: String,
        /// The version that runs.
        running: String,
        /// When it must be running, as the manifest signed for now says
        /// (M9.63).
        deadline: Option<crate::deadline::Deadline>,
    },
}

/// What the machine's hardware says of a version that is written
/// (decision 0099): where the machine falls short of what it recommends, a
/// warning each, and -- at the highest priority -- why it was not read at
/// all.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hardware {
    /// The version held to the machine as it was read.
    pub held: atomos_hardware::judged::Judgement,
    /// Why the hardware's record was not read, where it was not: the
    /// version is then held to nothing the machine has, and written only
    /// where it asks nothing of it.
    pub unread: Option<String>,
}

/// What was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The version, now in the free slot.
    pub version: String,
    /// When it must be running, as its manifest signs it: what the reason
    /// to start the machine again into it carries (M9.63).
    pub deadline: Option<crate::deadline::Deadline>,
    /// What the machine's hardware says of it.
    pub hardware: Hardware,
    /// Who signed it.
    pub signer: String,
    /// Where its partitions are.
    pub system: PathBuf,
    /// Where its UKI is.
    pub uki: PathBuf,
    /// What could not be tidied away on the ESP, said and left.
    pub untidy: Vec<String>,
    /// What the velocity brake decided of it, as it passed (decision
    /// 0097): nothing to say of a write finished that passed before.
    pub braked: Passed,
    /// Where its system was taken up ([`crate::prefix`]).
    pub taken_up: TakenUp,
}

/// Where a pass took its system up ([`crate::prefix`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TakenUp {
    /// At its start: nothing noted for it.
    #[default]
    Start,
    /// At this byte: what a push cut short left, read back as it was
    /// written.
    At(u64),
    /// At its start, a note there for it that did not hold: why.
    Unheld(String),
}

/// Why nothing was written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The machine could not be read.
    #[error(transparent)]
    Machine(#[from] machine::Error),
    /// The reasons to start the machine again earlier runs left could not
    /// be taken away as the free slot was first to change: nothing is
    /// changed, so that no reason of a version overwritten starts the
    /// machine again ([`Machine::restart_cleared`]).
    #[error(
        "a reason to start the machine again an earlier run left is not taken away, so this \
         push changes nothing and fails"
    )]
    Uncleared(#[source] machine::Error),
    /// The version that runs is on trial.
    #[error(
        "{version}, which runs, is on trial: nothing is written until a boot of it completes \
         and it is marked good, as the slot an update writes is the one the machine falls back \
         to"
    )]
    OnTrial {
        /// It.
        version: String,
    },
    /// No UKI on the ESP is under the name of the version that runs, as its
    /// image says it, with a system entry that starts it.
    #[error(
        "{version} runs, as its image says, and no UKI on the ESP is under its name with a \
         system entry that starts it: the UKI that started was laid or renamed under another \
         version's, or its entry taken away, and nothing is written, as tidying the ESP around \
         {version} would take away what starts it"
    )]
    Unplaced {
        /// It.
        version: String,
    },
    /// The source could not be asked, or did not answer: the
    /// administrator's command that pushes.
    #[error("asking for the {asked}, and nothing is written")]
    Asked {
        /// What was asked for.
        asked: String,
        /// What the way to it said.
        #[source]
        source: std::io::Error,
    },
    /// The source stopped answering while the system was written: what
    /// was written of it is kept for the next push ([`crate::prefix`]).
    #[error(
        "asking for the {asked}, cut after {} of its {} bytes: those are kept in the free \
         slot for the next push to take up, and nothing starts the slot",
        written.bytes,
        system.bytes
    )]
    Cut {
        /// What was asked for.
        asked: String,
        /// The system, as the manifest holds it.
        system: manifest::Held,
        /// What of it is written and synced, and their SHA-256.
        written: manifest::Held,
        /// What the way to it said.
        #[source]
        source: std::io::Error,
    },
    /// A part taken up past what a push cut short left, whose rest does not
    /// complete it as the manifest says: refused, never stitched.
    #[error(
        "the {part} taken up at byte {from}, past what a push cut short left, does not \
         complete it as the manifest says: it is not taken, the slot is left cleared, and the \
         next push writes it whole"
    )]
    Resumed {
        /// Which part.
        part: &'static str,
        /// Where it was taken up.
        from: u64,
        /// What its whole was, or what stopped it before a byte more came.
        #[source]
        source: Box<Error>,
    },
    /// The manifest does not read.
    #[error("the manifest handed over, and nothing is written")]
    Manifest(#[from] manifest::Error),
    /// The manifest does not hold.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// It follows another publication than the one this machine took last
    /// ([`crate::published`]).
    #[error("{superseded}")]
    Superseded {
        /// Which publication it follows, and which the machine took last.
        superseded: crate::published::Superseded,
        /// What the brake's pass knew of the ledger and the clocks, said
        /// whatever it decided -- nothing where no pass was made.
        kept: Box<braked::Kept>,
    },
    /// The velocity brake could not judge it.
    #[error("the velocity brake could not judge the newest version, and nothing is written")]
    Braked(#[from] braked::Error),
    /// The boot's clock, `CLOCK_BOOTTIME`, which the velocity brake judges
    /// by, did not read.
    #[error("reading the boot's clock for the velocity brake, and nothing is written")]
    Clock(#[from] atomos_syscall_process::Errno),
    /// Asked to write into the slot the machine runs from.
    #[error(
        "slot {slot} is the one the machine runs from: an update is written only into the free \
         one, {free}, and nothing is written"
    )]
    Running {
        /// The slot asked for.
        slot: SlotName,
        /// The free one.
        free: SlotName,
    },
    /// The boot loader told to start another entry than the newest version
    /// ([`Esp::pinned`], [`HeldBack::Pinned`]).
    #[error(
        "{version} is not written: {by} tells the boot loader to start {}, so a version \
         written would not be started, or not kept -- where it was not set on purpose, {}",
        entry.escape_debug(),
        by.lifted()
    )]
    Pinned {
        /// The newest version.
        version: String,
        /// Where the boot loader is told.
        by: Pinner,
        /// What it is told to start.
        entry: String,
    },
    /// An older version than one marked good on the ESP runs, chosen at the
    /// boot loader's menu ([`HeldBack::ChosenOlder`]): the free slot holds
    /// the newest version marked good, and nothing is written over it --
    /// said as what the version offered is to it: newer, the same, or older.
    #[error("{}", waiting(version, running, good))]
    Waiting {
        /// The newest version offered.
        version: String,
        /// The version that runs.
        running: String,
        /// The newest version marked good.
        good: String,
    },
    /// Newer and signed, and blocked by the velocity brake (decision
    /// 0097): not written until an approval names its acts.
    #[error(
        "{version}, signed by {signer}, is not written: the velocity brake holds it until an \
         approval names its acts (`atomos approve {}`)",
        atomos_hexadecimal::encode(blocked.statement)
    )]
    Blocked {
        /// It.
        version: String,
        /// Who signed it.
        signer: String,
        /// What the brake decided of it.
        blocked: Box<Blocked>,
    },
    /// Asked to write, and there is nothing newer to write.
    #[error("there is no newer version to write: {why}")]
    Nothing {
        /// What there is instead.
        why: String,
    },
    /// A part larger than the partition it goes into.
    #[error(
        "the {part} is {bytes} bytes, and the free slot's partition {} holds {holds}: nothing \
         is written",
        device.display()
    )]
    TooLarge {
        /// Which part.
        part: &'static str,
        /// How large it is.
        bytes: u64,
        /// The partition.
        device: PathBuf,
        /// What it holds.
        holds: u64,
    },
    /// A device refused something.
    #[error("{what} {}", path.display())]
    Device {
        /// What was being done.
        what: &'static str,
        /// To what.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// A partition the kernel takes no I/O past its page cache on.
    #[error(transparent)]
    PastTheCache(#[from] atomos_init::direct::Error),
    /// What came is not what the manifest says.
    #[error(transparent)]
    Unheld(#[from] Unheld),
    /// What was written is not what reads back.
    #[error(
        "{what} on {} does not read back as it was written: the disk is failing, and the slot \
         is left cleared",
        path.display()
    )]
    ReadBack {
        /// What.
        what: &'static str,
        /// Where.
        path: PathBuf,
    },
    /// The ESP refused something.
    #[error(transparent)]
    Esp(#[from] crate::esp::Error),
    /// The UKI pushed is not one the running image admits (roadmap M8.51).
    #[error("the UKI pushed for {version}: {refusal}")]
    Unadmitted {
        /// The version the manifest is signed for.
        version: String,
        /// What the UKI was found to be.
        refusal: atomos_image::admission::Refusal,
    },
    /// The UKI starts another system than the manifest names.
    #[error(
        "the UKI's command line names the root hash {said}, and the manifest {named}: it starts \
         another system than the manifest is signed for, and nothing is written"
    )]
    RootHash {
        /// What the UKI's command line says: `none` where it is no UKI with
        /// one.
        said: String,
        /// What the manifest names.
        named: String,
    },
    /// The UKI says another version than the manifest is signed for, or
    /// none.
    #[error(
        "the UKI's signed os-release says the version {said}, and the manifest is signed for \
         {named}: an image is the version it says, an image that says none is no version, and \
         nothing is written (decision 0078)"
    )]
    OtherVersion {
        /// What the UKI's `.osrel` says: `none` where it says none.
        said: String,
        /// The version the manifest is signed for.
        named: String,
    },
    /// The UKI's image declares other administrators, another recovery key
    /// or other limits than the manifest does.
    #[error(
        "the UKI's signed os-release carries the declaration {said}, and the manifest declares \
         {named}: its image carries other administrators, another recovery key or other limits \
         of the velocity brake than the manifest declares, which the brake counted it by, and \
         nothing is written (decision 0097)"
    )]
    Understated {
        /// The digest the UKI's `.osrel` carries: `none` where it carries
        /// none.
        said: String,
        /// The digest of what the manifest declares.
        named: String,
    },
    /// systemd-boot makes no entry of the system entry the version pushed
    /// would be written with (`ranked_first`).
    #[error(
        "the system entry {version} would be written with is no entry systemd-boot lists, so it \
         would never start the version, and nothing is written"
    )]
    Unentered {
        /// The version pushed.
        version: String,
    },
    /// systemd-boot would not start the version pushed first, put in place
    /// beside the version that runs (`ranked_first`).
    #[error(
        "systemd-boot would start {before} before the system entry of {version}, which is sorted \
         by the key {key} and {before} by {before_key}: the boot loader would never start the \
         version by itself, and nothing is written"
    )]
    RankedBehind {
        /// The version pushed.
        version: String,
        /// The entry systemd-boot would rank before it: its file.
        before: String,
        /// The sort key its system entry says: `none` where it says none.
        key: String,
        /// The sort key of the entry before it: `none` where it says none.
        before_key: String,
    },
}

/// The newer version `manifest`, signed by `signer` as `read` -- the
/// bytes `handed` -- says, judged by the velocity brake (decision 0097)
/// against what the version that runs trusts: to be written, with what the
/// machine's `hardware` says of it, where it passes, held where it is
/// blocked.
///
/// # Errors
///
/// [`Error`]: the brake unable to judge it.
fn braked_newer(
    (machine, source): (&Machine, &dyn Source),
    (manifest, signer, handed): (Box<Manifest>, String, &[u8]),
    hardware: Hardware,
    trusting: Trusting<'_>,
) -> Result<Newest, Error> {
    let publish = Publish {
        statement: atomos_cryptography::digest::content(handed),
        signer: &signer,
        version: &manifest.version,
        follows: manifest.follows,
        declared: &manifest.declared,
    };
    Ok(match braked::braked(machine, source, publish, trusting)? {
        braked::Verdict::Passed(braked) => Newest::Newer {
            manifest,
            signer,
            hardware,
            braked,
        },
        braked::Verdict::Blocked(blocked) => Newest::Blocked {
            version: manifest.version,
            signer,
            blocked,
        },
        braked::Verdict::Superseded { superseded, kept } => {
            return Err(Error::Superseded {
                superseded,
                kept: Box::new(kept),
            });
        }
    })
}

/// The clock a pass judges by, as `pass` read it: its day where the kernel
/// says the clock is set.
const fn clock(pass: Pass) -> crate::floor::Clock {
    if pass.now.synchronised {
        crate::floor::Clock::Synchronised(pass.today)
    } else {
        crate::floor::Clock::Unsynchronised
    }
}

impl From<Unread> for Error {
    fn from(unread: Unread) -> Self {
        match unread {
            Unread::Machine(error) => Self::Machine(error),
            Unread::Esp(error) => Self::Esp(error),
        }
    }
}

/// The manifest `handed` holds, opened in the order of decision 0067
/// (REQ-SIGN-215): its signatures held apart from its lines by their mark
/// alone, checked by `verifier` over the lines' raw bytes on `today`, and
/// only then the lines `read` -- [`manifest::read`], which takes nothing a
/// verifier did not vouch for -- so that a manifest no administrator of the
/// image signed reaches no reader of its lines. The one way a manifest
/// handed to a machine is opened, by the writer and by whatever stands in
/// for it.
///
/// # Errors
///
/// [`Error::Manifest`] for signatures that do not read or lines that do
/// not, [`Error::Refused`] for signatures that do not hold.
pub fn verified_then_read<'a, T>(
    handed: &'a [u8],
    verifier: &'a impl Verifier,
    today: Day,
    read: impl FnOnce(&Vouched<'a>) -> Result<T, manifest::Error>,
) -> Result<T, Error> {
    let apart = manifest::separated(handed)?;
    let vouched = verifier.signer(&apart, today)?;
    Ok(read(&vouched)?)
}

/// What the newest version offered is to the machine `machine`, asked of
/// `source` and judged as `pass` says.
///
/// # Errors
///
/// [`Error`]: the machine's facts unread, the source unasked, the manifest
/// unread or refused, the brake unable to judge it.
pub fn newest(machine: &Machine, source: &dyn Source, pass: Pass) -> Result<Newest, Error> {
    let Pass { today, now } = pass;
    let settings = machine.settings()?;
    let trusted = machine.declared()?;
    let administrators = &trusted.administrators;
    // The minimum the TPM holds, read before anything is asked: without it
    // no version is judged, and nothing is written.
    let floor = machine.minimum(today)?.enforced();
    // The version that runs, as its image says it (decision 0078).
    let running = machine.version()?;
    let root_hash = machine.root_hash()?;
    let esp = Esp::at(&machine.esp());
    if esp.on_trial(&running)? {
        return Err(Error::OnTrial { version: running });
    }
    // The version that runs, as its image says it, is the UKI on the ESP
    // under its own name, and the system entry that starts it: what the ESP
    // is tidied around, and what the new version falls back to. A UKI that
    // says another version than its name -- laid under another's, or
    // renamed and started by hand -- would be taken away as no version's
    // that is kept (decision 0078, amended 2026-12-23).
    if !esp.in_place(&running)? {
        return Err(Error::Unplaced { version: running });
    }
    let handed = read_request(source, &Request::Manifest, atomos_statement::LONGEST as u64)
        .map_err(|source| Error::Asked {
            asked: Request::Manifest.file(),
            source,
        })?;
    let verifier = Ed25519 { administrators };
    let offered = verified_then_read(&handed, &verifier, today, manifest::read)?;
    // What the hardware's unit recorded last: none where it could not read
    // the machine, which then is held to nothing it has, and said why.
    let hardware = machine.hardware();
    let judging = Running {
        version: &running,
        root_hash: &root_hash,
        floor,
        hardware: hardware.as_ref().ok(),
    };
    match judged(&offered, (&settings, judging), today)? {
        Verdict::Running => Ok(Newest::Running { version: running }),
        Verdict::Newer {
            manifest,
            signer,
            hardware: held,
        } => {
            // An older version chosen at the menu waits once the version
            // offered is not M9.84's, written and never started.
            let waiting = match holding(machine, pass, &manifest.version)? {
                Holding::Held(kept) => return Ok(Newest::Held(kept)),
                Holding::Waiting(waiting) => waiting,
            };
            if esp.in_place(&manifest.version)? {
                let tried = esp.started(&manifest.version)?;
                // Taken again only as the very image signed for now:
                // another of the same version, built anew, is not the one
                // laid (roadmap M5.244).
                if !tried && esp.counts_none(&running)? && laid_as_signed(&esp, &manifest)? {
                    followed_as_laid(machine, &settings.machine, (&manifest, &handed))?;
                    return Ok(Newest::Unstarted {
                        version: manifest.version,
                        signer,
                        running,
                        deadline: manifest.deadline,
                    });
                }
                if waiting.is_none() {
                    return Ok(Newest::Passed {
                        tried,
                        version: manifest.version,
                        running,
                    });
                }
            }
            if let Some(good) = waiting {
                return Err(Error::Waiting {
                    version: manifest.version,
                    running,
                    good,
                });
            }
            let trusting = Trusting {
                running: &trusted,
                project: &settings.project,
                machine: &settings.machine,
                today,
                now,
            };
            let hardware = Hardware {
                held,
                unread: hardware.err().map(|error| atomos_error::said(&error)),
            };
            braked_newer(
                (machine, source),
                (manifest, signer, &handed),
                hardware,
                trusting,
            )
        }
    }
}

/// What holds `machine` back from writing the version `offered`
/// ([`holding`]).
enum Holding {
    /// A state that keeps it from being written: said as it is.
    Held(HeldBack),
    /// None, or an older version chosen at the menu runs: the newest
    /// version marked good, which the update waits for.
    Waiting(Option<String>),
}

/// What holds `machine` back from writing the version `offered`, judged as
/// its report judges it ([`held_back`]) by the clock `pass` read: a version
/// that did not start here or that the refused list names, or an entry
/// under another version's name, first; then a pin; then an older version
/// chosen at the menu.
///
/// # Errors
///
/// [`Error::Pinned`] where a pin holds it; and what [`Facts::read`] does
/// not read.
fn holding(machine: &Machine, pass: Pass, offered: &str) -> Result<Holding, Error> {
    let holding = held_back(&Facts::read(machine, clock(pass))?);
    if let Some(kept) = holding.iter().find(|held| match held {
        HeldBack::OutOfTries { version } | HeldBack::Refused { version } => version == offered,
        // An entry under another version's name, which the boot loader
        // starts before any written: none is written.
        HeldBack::Misnamed { .. } => true,
        _ => false,
    }) {
        return Ok(Holding::Held(kept.clone()));
    }
    if let Some(HeldBack::Pinned { pin, .. }) = holding
        .iter()
        .find(|held| matches!(held, HeldBack::Pinned { .. }))
    {
        return Err(Error::Pinned {
            version: offered.to_owned(),
            by: pin.by,
            entry: pin.entry.clone(),
        });
    }
    Ok(Holding::Waiting(holding.into_iter().find_map(
        |held| match held {
            HeldBack::ChosenOlder { good, .. } => Some(good),
            _ => None,
        },
    )))
}

/// That `manifest`, handed over as `handed` to `machine`, named `name`,
/// follows the publication the machine took last -- what the brake's pass
/// holds a version to be written to ([`braked::braked`]), held for one
/// laid already and only started into, which no pass is made for: read
/// from the ledger as a report reads it, none where it does not read.
///
/// # Errors
///
/// [`Error::Superseded`] where it follows another, nothing kept to say;
/// [`Error::Braked`] where the ESP does not let the ledger be read.
fn followed_as_laid(
    machine: &Machine,
    name: &str,
    (manifest, handed): (&Manifest, &[u8]),
) -> Result<(), Error> {
    let last = crate::ledger::read(&machine.esp())
        .map_err(braked::Error::from)?
        .ok()
        .and_then(|ledger| crate::published::Published::last(&ledger));
    crate::published::followed(
        (name, &manifest.version),
        (
            &atomos_cryptography::digest::content(handed),
            manifest.follows.as_ref(),
        ),
        last.as_ref(),
    )
    .map_err(|superseded| Error::Superseded {
        superseded,
        kept: Box::default(),
    })
}

/// What [`Error::Waiting`] says of `version`, offered while `running`,
/// chosen at the menu, runs and `good` is the newest version marked good:
/// the version marked good itself starts at the next start; a newer one is
/// written by the pass after it; an older one is not written then either,
/// as it is older than the version that then runs.
fn waiting(version: &str, running: &str, good: &str) -> String {
    match version.cmp(good) {
        std::cmp::Ordering::Greater => format!(
            "{version} is not written now: {running} runs, chosen at the boot loader's menu, \
             and {good}, newer and marked good, is in the free slot, which a version written \
             would take away -- the machine starts {good} at its next start, whatever its \
             cause, and the pass after it writes {version}"
        ),
        std::cmp::Ordering::Equal => format!(
            "{version} is written already and marked good, and {running} runs, chosen at the \
             boot loader's menu: nothing is written while it runs, and the machine starts \
             {version} at its next start, whatever its cause"
        ),
        std::cmp::Ordering::Less => format!(
            "{version} is not written: {running} runs, chosen at the boot loader's menu, and \
             {good}, newer than it and marked good, is in the free slot, which a version \
             written would take away -- the machine starts {good} at its next start, whatever \
             its cause, and {version}, older than {good}, is not written then either"
        ),
    }
}

/// A slot's partition as the writer writes it: opened exclusively -- what
/// something else holds, the running slot's under dm-verity among them, the
/// kernel refuses -- and past the kernel's page cache, as the installer
/// opens a device ([`atomos_init::direct`]): nothing written into it or read
/// back from it stays in the cache to push a small machine's services out
/// of memory (measurement 0371), and what is read back is the disk's. A
/// file that stands for a partition, as in a test, is written through the
/// cache, as the installer writes one.
#[derive(Debug)]
pub struct Partition {
    file: std::fs::File,
    alignment: Alignment,
    length: u64,
}

impl Partition {
    /// The partition at `path`, opened to be read and written.
    ///
    /// # Errors
    ///
    /// [`Error::Device`] where it cannot be opened or measured, and
    /// [`Error::PastTheCache`] for a device the kernel takes no I/O past its
    /// cache on.
    pub fn opened(path: &Path) -> Result<Self, Error> {
        let flags = atomos_syscall::fs::OFlags::EXCL;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(flags.bits().cast_signed())
            .open(path)
            .map_err(device_failed("opening", path))?;
        let device = file
            .metadata()
            .map_err(device_failed("asking the kind of", path))?
            .file_type()
            .is_block_device();
        let alignment = atomos_init::direct::device_past_the_cache(&file, device, path)?;
        // A block device's metadata says no length; its end does.
        let length = file
            .seek(std::io::SeekFrom::End(0))
            .map_err(device_failed("asking the size of", path))?;
        Ok(Self {
            file,
            alignment,
            length,
        })
    }

    /// How many bytes it holds.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// It, read and written in whole blocks as its alignment asks.
    #[must_use]
    pub fn medium(&self) -> Direct<'_> {
        Direct::new(&self.file, self.alignment)
    }
}

/// Nothing taken away or written while names a cut rename may have left on
/// one chain are on the ESP -- a staged UKI under its alias
/// ([`Esp::aliased`]), or `version` staged beside a name of its that may
/// share its chain ([`Esp::doubled`]): the next start makes them one.
fn clear_of_a_cut_rename(esp: &Esp, version: &str) -> Result<(), Error> {
    if let Some(path) = esp.aliased().into_iter().next() {
        return Err(Error::Esp(crate::esp::Error::Aliased { path }));
    }
    if esp.doubled(version) {
        return Err(Error::Esp(crate::esp::Error::Doubled {
            staged: esp.staged(version),
            version: version.to_owned(),
        }));
    }
    Ok(())
}

/// The newest version offered, written into the slot `slot` of `machine`
/// from `source`, judged as `pass` says -- where `slot` is the free one.
///
/// # Errors
///
/// [`Error::Running`] for the slot the machine runs from; [`Error`], at the
/// first step that does not hold: nothing on the ESP starts the free slot,
/// and a slot written into in part is left cleared.
pub fn written(
    machine: &Machine,
    source: &dyn Source,
    pass: Pass,
    slot: SlotName,
) -> Result<Written, Error> {
    let free = machine.free_slot()?;
    if slot != free {
        return Err(Error::Running { slot, free });
    }
    let (manifest, signer, hardware, braked) = match newest(machine, source, pass)? {
        Newest::Newer {
            manifest,
            signer,
            hardware,
            braked,
        } => (manifest, signer, hardware, braked),
        Newest::Blocked {
            version,
            signer,
            blocked,
        } => {
            return Err(Error::Blocked {
                version,
                signer,
                blocked: Box::new(blocked),
            });
        }
        Newest::Unstarted {
            version,
            signer,
            deadline,
            ..
        } => return laid(machine, slot, (version, signer), deadline),
        Newest::Running { version } => return Err(nothing(format!("{version} runs already"))),
        Newest::Held(held) => return Err(nothing(held.to_string())),
        Newest::Passed {
            version,
            running,
            tried,
        } => {
            return Err(nothing(if tried {
                format!("{version} is written already, and {running} was started after it")
            } else {
                format!("{version} is written already, and was never started: {running} runs")
            }));
        }
    };
    write_newer(machine, source, slot, (*manifest, signer)).map(|written| Written {
        hardware,
        braked,
        ..written
    })
}

/// `manifest`, signed by `signer`, written into the free slot `slot` of
/// `machine` from `source`: the room asked, the UKI asked and admitted,
/// held in memory, before anything is written or taken away; then the
/// partitions, then that UKI staged and put in place. What the machine's
/// hardware and the brake said of it is the caller's to add: both were
/// judged before this was asked.
///
/// # Errors
///
/// [`Error`], at the first step that does not hold: nothing on the ESP
/// starts the free slot, and a slot written into in part is left cleared.
fn write_newer(
    machine: &Machine,
    source: &dyn Source,
    slot: SlotName,
    (manifest, signer): (Manifest, String),
) -> Result<Written, Error> {
    let running = machine.version()?;
    let esp = Esp::at(&machine.esp());
    let paths = machine.partitions(slot);
    // Exclusively: a partition something holds -- the running slot's,
    // which dm-verity holds -- is refused by the kernel, whatever this was
    // told.
    let partitions = [Partition::opened(&paths[0])?, Partition::opened(&paths[1])?];
    let devices = [partitions[0].medium(), partitions[1].medium()];
    let lengths = partitions.each_ref().map(Partition::length);
    let parts = [Part::System, Part::Verity];
    held_by(&manifest, (lengths, &paths))?;
    clear_of_a_cut_rename(&esp, &manifest.version)?;
    let kept = [running.as_str(), running.as_str()];
    esp.has_room(manifest.uki.bytes, kept)?;
    // Admitted before anything is written or taken away, the bytes held
    // for the ESP.
    let uki = uki_admitted(machine, (&esp, source), &manifest)?;
    ranked_first(&esp, &manifest.version, &running)?;
    // The reasons to start the machine again earlier runs left, taken away
    // as the free slot first changes, and no sooner: from here on the
    // version they name is overwritten, and a push refused before leaves
    // it and its restart alone (decision 0067, amended 2026-12-29).
    machine.restart_cleared().map_err(Error::Uncleared)?;
    let mut untidy = said(esp.tidied(kept));
    // What a push cut short left of this system in this slot, read back
    // before anything is written.
    let (begun, taken_up) = taken_up(&esp, slot, &manifest, (&devices[0], &paths[0]))?;
    // What was taken away on the disk, and the free slot's top block gone,
    // before a byte of the system is written: a power cut from here on
    // leaves no UKI that starts the free slot, nor a slot atomos-init finds.
    esp.settled()?;
    cleared(&devices[1], lengths[1]).map_err(device_failed("clearing", &paths[1]))?;
    let undone = |error: &Error| refused(&esp, (slot, &manifest), (&devices, lengths), error);
    for (((part, device), path), begun) in parts
        .into_iter()
        .zip(&devices)
        .zip(&paths)
        .zip([begun, Begun::default()])
    {
        part_written((device, path), &manifest, part, source, begun).inspect_err(undone)?;
    }
    esp.stage(&manifest.version, manifest.uki, &mut uki.as_slice())
        .map_err(Error::from)
        .inspect_err(undone)?;
    let placed = esp
        .put_in_place(&manifest.version)
        .map_err(Error::from)
        .inspect_err(undone)?;
    untidy.extend(said(
        esp.tidied([running.as_str(), manifest.version.as_str()]),
    ));
    Ok(Written {
        version: manifest.version,
        deadline: manifest.deadline,
        hardware: Hardware::default(),
        signer,
        system: paths[0].clone(),
        uki: placed,
        untidy,
        braked: Passed::default(),
        taken_up,
    })
}

/// Where the system of `manifest` is taken up in `slot`: what the ESP
/// notes a push cut short left of it there, read back from `device` at
/// `path` past the cache and held to the note -- the system from its start
/// where nothing of it is noted, and where what is noted does not hold,
/// said why. The note is taken away once read, before the disk is: a
/// beginning is taken up once at most, and one the disk fails to read
/// back stops this pass alone.
///
/// # Errors
///
/// [`Error::Esp`] for a note there that cannot be read or taken away,
/// [`Error::Device`] for a partition that cannot be read back.
fn taken_up(
    esp: &Esp,
    slot: SlotName,
    manifest: &Manifest,
    (device, path): (&dyn Medium, &Path),
) -> Result<(Begun, TakenUp), Error> {
    let system = manifest.held(Part::System);
    let noted = esp.prefix()?;
    esp.forget_prefix()?;
    let prefix = match noted {
        Some(Ok(prefix)) if prefix.begins(slot, system) => prefix,
        Some(Err(unread)) => {
            return Ok((
                Begun::default(),
                TakenUp::Unheld(format!(
                    "{}: the system is written from its start",
                    atomos_error::said(&unread)
                )),
            ));
        }
        // Of another system, or of the other slot: begun by a push before a
        // newer version was published, or before the machine started the
        // other slot -- nothing of this one.
        Some(Ok(_)) | None => return Ok((Begun::default(), TakenUp::Start)),
    };
    let held = crate::prefix::taken_up(device, &prefix).map_err(device_failed(
        "reading back what a push cut short left on",
        path,
    ))?;
    Ok(match held {
        Some(begun) => {
            let at = begun.bytes;
            (begun, TakenUp::At(at))
        }
        None => (
            Begun::default(),
            TakenUp::Unheld(format!(
                "the first {} bytes of the system on {}, which a push cut short left, do not read \
                 back as they were written: the system is written from its start",
                prefix.written.bytes,
                path.display()
            )),
        ),
    })
}

/// Whether the UKI in place under `manifest`'s version is the image
/// `manifest` is signed for ([`starts_its_system`]).
///
/// # Errors
///
/// [`Error::Esp`] where the ESP's UKIs do not list, and [`Error::Device`]
/// where the UKI does not read.
fn laid_as_signed(esp: &Esp, manifest: &Manifest) -> Result<bool, Error> {
    let laid = esp
        .images_of_versions()?
        .into_iter()
        .find_map(|(of, path)| (of == manifest.version).then_some(path))
        .unwrap_or_default();
    let uki = std::fs::read(&laid).map_err(device_failed("reading the UKI laid", &laid))?;
    Ok(starts_its_system(&uki, manifest).is_ok())
}

/// `version`, signed by `signer`, in place in `slot` of `machine` and
/// never started, beside the version that runs counting no boots
/// ([`Newest::Unstarted`]), taken as written: nothing written, its UKI as
/// the ESP holds it, and the slot's system, what the machine is started
/// again into by `deadline`, the manifest's signed for now. Judged when it
/// was written, and said then.
///
/// # Errors
///
/// [`Error::Esp`] where the ESP's UKIs do not list.
fn laid(
    machine: &Machine,
    slot: SlotName,
    (version, signer): (String, String),
    deadline: Option<crate::deadline::Deadline>,
) -> Result<Written, Error> {
    let uki = Esp::at(&machine.esp())
        .images_of_versions()?
        .into_iter()
        .find_map(|(of, path)| (of == version).then_some(path))
        .unwrap_or_default();
    let [system, _] = machine.partitions(slot);
    Ok(Written {
        version,
        deadline,
        hardware: Hardware::default(),
        signer,
        system,
        uki,
        untidy: Vec::new(),
        braked: Passed::default(),
        taken_up: TakenUp::Start,
    })
}

/// Whether each part of `manifest` fits the free slot's partition it goes
/// into, of `lengths`, at `paths`.
///
/// # Errors
///
/// [`Error::TooLarge`].
fn held_by(manifest: &Manifest, (lengths, paths): ([u64; 2], &[PathBuf; 2])) -> Result<(), Error> {
    for ((part, holds), path) in [Part::System, Part::Verity]
        .into_iter()
        .zip(lengths)
        .zip(paths)
    {
        let bytes = manifest.held(part).bytes;
        if bytes > holds {
            return Err(Error::TooLarge {
                part: part.word(),
                bytes,
                device: path.clone(),
                holds,
            });
        }
    }
    Ok(())
}

/// [`Error::Nothing`], for `why`.
fn nothing(why: String) -> Error {
    Error::Nothing { why }
}

/// What could not be tidied away, as each says it.
fn said(tidied: Vec<Result<PathBuf, crate::esp::Error>>) -> Vec<String> {
    tidied
        .into_iter()
        .filter_map(|tidied| tidied.err().map(|error| atomos_error::said(&error)))
        .collect()
}

/// How much of each end of a partition is cleared where what was written
/// into it is not the manifest's: a mebibyte, which holds a verity
/// partition's superblock and top block and a filesystem's own.
pub const CLEARED: u64 = 1 << 20;

/// What a write that failed on `error` leaves: both partitions' ends
/// cleared, so that nothing takes what was written in part for a system --
/// `atomos-init` believes a slot's verity partition's top block alone, and
/// none is left -- and a version whose bytes were not what it was signed as
/// noted, not to be taken again. A disk that reads back otherwise, or a
/// connection cut, is no fault of the version's: it is taken again when it
/// is pushed again -- where the connection was cut in the system, from
/// what was written of it, the verity partition alone cleared and the
/// system's beginning noted ([`crate::prefix`]); where that cannot be
/// noted, from its start. A part taken up whose whole is not the
/// manifest's may be one source's beginning and another's rest: cleared,
/// and the version not noted.
fn refused(
    esp: &Esp,
    (slot, manifest): (SlotName, &Manifest),
    (devices, lengths): (&[Direct<'_>; 2], [u64; 2]),
    error: &Error,
) {
    if let Error::Cut {
        system, written, ..
    } = error
    {
        let prefix = Prefix {
            slot,
            system: *system,
            written: *written,
        };
        if cleared(&devices[1], lengths[1]).is_ok() && esp.keep_prefix(&prefix).is_ok() {
            return;
        }
        // Not noted, or written and not settled: none left to name bytes
        // the slot no longer holds.
        let _ = esp.forget_prefix();
    }
    for (device, length) in devices.iter().zip(lengths) {
        let _ = cleared(device, length);
    }
    // A part whose bytes were not the manifest's. The UKI's were held to it
    // as they came, before anything was written ([`uki_admitted`]): one the
    // ESP reads back otherwise is the ESP's fault, not the version's.
    if let Error::Unheld(_) = error {
        let _ = esp.refuse(&manifest.version);
    }
}

/// What makes what a device at `path` said, doing `what`, an
/// [`Error::Device`].
fn device_failed(what: &'static str, path: &Path) -> impl Fn(std::io::Error) -> Error + use<> {
    let path = path.to_path_buf();
    move |source| Error::Device {
        what,
        path: path.clone(),
        source,
    }
}

/// The first and the last [`CLEARED`] bytes of `device`, of `length`,
/// zeroed, and settled.
///
/// # Errors
///
/// What the device said.
pub fn cleared(device: &dyn Medium, length: u64) -> Result<(), std::io::Error> {
    let zeros = vec![0u8; usize::try_from(CLEARED.min(length)).unwrap_or(0)];
    device.store(&zeros, 0)?;
    device.store(&zeros, length.saturating_sub(CLEARED))?;
    device.settled()
}

/// The UKI of `manifest`, asked of `source` and held in memory whole -- its
/// size and SHA-256 held to the manifest as it comes -- then admitted by
/// the running image of `machine` ([`atomos_image::admission::admitted`],
/// roadmap M8.51) and held to what the manifest is signed for
/// ([`starts_its_system`]): its bytes, which are the ones written. Nothing
/// is written but, for a UKI that is not what the manifest is signed for,
/// the note on `esp` that its version is not taken again ([`noted`]).
///
/// # Errors
///
/// [`Error::Asked`] for a UKI `source` could not give, [`Error::Unheld`]
/// for one that is not the manifest's, [`Error::Machine`] where the running
/// image's certificates do not read, [`Error::Unadmitted`], and
/// [`starts_its_system`]'s.
fn uki_admitted(
    machine: &Machine,
    (esp, source): (&Esp, &dyn Source),
    manifest: &Manifest,
) -> Result<Vec<u8>, Error> {
    let request = Request::Part {
        version: manifest.version.clone(),
        part: Part::Uki,
        from: 0,
    };
    let unasked = |source| Error::Asked {
        asked: request.file(),
        source,
    };
    let mut uki = Vec::with_capacity(usize::try_from(manifest.uki.bytes).unwrap_or_default());
    let mut reader = source.open(&request).map_err(unasked)?;
    streamed(
        ("UKI", manifest.uki),
        &mut Begun::default(),
        &mut *reader,
        |bytes, _| {
            uki.extend_from_slice(bytes);
            Ok::<(), Error>(())
        },
        unasked,
    )
    .inspect_err(|error| noted(esp, manifest, error))?;
    let signers = machine.signers()?;
    atomos_image::admission::admitted(&uki, &signers).map_err(|refusal| Error::Unadmitted {
        version: manifest.version.clone(),
        refusal,
    })?;
    starts_its_system(&uki, manifest).inspect_err(|error| noted(esp, manifest, error))?;
    Ok(uki)
}

/// That systemd-boot starts the system entry of `version` first once
/// [`Esp::put_in_place`] wrote it ([`Esp::to_be_placed`], on trial) beside
/// the entries of `running`, the version that runs -- before each of them
/// and before its own atomos Setup's -- as the one model of its menu ranks
/// them ([`atomos_image::boot_entries::compare`]): asked before anything is
/// written. A version ranked after the one that runs would never start by
/// itself, and the machine would run the older for ever: the sort key comes
/// before the version (decision 0067, amended 2026-12-30), and every
/// version's system entry is written with one, `atomos`
/// ([`atomos_image::entries::SYSTEM_SORT_KEY`]), but an entry on the ESP
/// may say another. The same version is no newer one, and is refused
/// before ([`crate::judged::Refusal::Older`]).
///
/// # Errors
///
/// [`Error::Unentered`] where systemd-boot makes no entry of its system
/// entry at all, [`Error::Esp`] where the running version's entries do not
/// read, and [`Error::RankedBehind`], naming the entry ranked before it and
/// both sort keys.
fn ranked_first(esp: &Esp, version: &str, running: &str) -> Result<(), Error> {
    let mut placed = esp.to_be_placed(version)?.into_iter();
    let Some(system) = placed.next().filter(|entry| entry.profile == 0) else {
        return Err(Error::Unentered {
            version: version.to_owned(),
        });
    };
    let before = placed.chain(esp.entries_of(running)?).find(|other| {
        atomos_image::boot_entries::compare(&system, other) != std::cmp::Ordering::Less
    });
    let said = |key: Option<&String>| key.map_or_else(|| "none".to_owned(), Clone::clone);
    before.map_or(Ok(()), |before| {
        Err(Error::RankedBehind {
            version: version.to_owned(),
            before: before.file.clone(),
            key: said(system.sort_key.as_ref()),
            before_key: said(before.sort_key.as_ref()),
        })
    })
}

/// The version of `manifest` noted on `esp` as not to be taken again where
/// `error` says its UKI is not what the manifest is signed for -- other
/// bytes, another system, another version or another declaration (decisions
/// 0078 and 0097): taken again, it would only be refused again.
fn noted(esp: &Esp, manifest: &Manifest, error: &Error) {
    if let Error::Unheld(_)
    | Error::RootHash { .. }
    | Error::OtherVersion { .. }
    | Error::Understated { .. } = error
    {
        let _ = esp.refuse(&manifest.version);
    }
}

/// `part` of `manifest`, asked of `source` from where `begun` ends --
/// its start, or past what a push cut short left, read back already --
/// written onto the partition `device` at `path`, held to the manifest as
/// it comes and again as the disk reads it back, its beginning among it;
/// and nothing of it left in the kernel's cache.
///
/// # Errors
///
/// [`Error::Asked`], [`Error::Cut`] for the system cut short with some of
/// it written, [`Error::Unheld`], [`Error::Resumed`] for a part taken up
/// whose whole is not the manifest's, [`Error::Device`] and
/// [`Error::ReadBack`].
pub fn part_written(
    (device, path): (&dyn Medium, &Path),
    manifest: &Manifest,
    part: Part,
    source: &dyn Source,
    begun: Begun,
) -> Result<(), Error> {
    let held = manifest.held(part);
    let request = Request::Part {
        version: manifest.version.clone(),
        part,
        from: begun.bytes,
    };
    let failed = |what| device_failed(what, path);
    let unasked = |source| Error::Asked {
        asked: request.file(),
        source,
    };
    let before = begun.clone();
    let mut streaming = begun;
    let came = source
        .open(&request)
        .map_err(unasked)
        .and_then(|mut reader| {
            streamed(
                (part.word(), held),
                &mut streaming,
                &mut *reader,
                |bytes, at| device.store(bytes, at).map_err(failed("writing")),
                unasked,
            )
        });
    match came {
        Ok(()) => {}
        // Cut with more of the system written than it began with and some
        // still to come: a system that all came, cut before its end was
        // said, is no beginning, and is cleared with the slot.
        Err(Error::Asked { asked, source })
            if part == Part::System
                && streaming.bytes > before.bytes
                && streaming.bytes < held.bytes =>
        {
            device.settled().map_err(failed("settling"))?;
            return Err(Error::Cut {
                asked,
                system: held,
                written: manifest::Held {
                    bytes: streaming.bytes,
                    sha256: streaming.hasher.finish(),
                },
                source,
            });
        }
        // Taken up, and a whole that is not the manifest's, or not a byte
        // further: never stitched, nor noted again to be taken up at the
        // next push as it was at this one.
        Err(error @ (Error::Unheld(_) | Error::Asked { .. })) if before.bytes > 0 => {
            return Err(Error::Resumed {
                part: part.word(),
                from: before.bytes,
                source: Box::new(error),
            });
        }
        Err(error) => return Err(error),
    }
    device.settled().map_err(failed("settling"))?;
    // The beginning taken up was read from the disk already: the rest
    // alone is read back, its hash fed on from that one's.
    let hasher = hashed_from_the_disk(device, (before.bytes, held.bytes), before.hasher)
        .map_err(failed("reading back"))?;
    hash_held(part.word(), held, hasher.finish()).map_err(|_| Error::ReadBack {
        what: part.word(),
        path: path.to_path_buf(),
    })
}

/// Whether the UKI `uki` is the image `manifest` is signed for, as its
/// signed sections say: the root hash its command line names, the version
/// its `.osrel` says, and the digest of what its image declares
/// ([`crate::release`], decisions 0078 and 0097).
///
/// # Errors
///
/// [`Error::RootHash`] where it names another root hash, or none;
/// [`Error::OtherVersion`] where it says another version, or none; and
/// [`Error::Understated`] where its image declares other than the manifest,
/// or carries no declaration.
pub fn starts_its_system(uki: &[u8], manifest: &Manifest) -> Result<(), Error> {
    let said = crate::release::root_hash(uki);
    if said != Some(manifest.root_hash) {
        return Err(Error::RootHash {
            said: said.map_or_else(|| "none".to_owned(), atomos_hexadecimal::encode),
            named: atomos_hexadecimal::encode(manifest.root_hash),
        });
    }
    let stated = crate::release::Stated::of_uki(uki);
    let version = stated.as_ref().and_then(|stated| stated.version.as_deref());
    if version != Some(manifest.version.as_str()) {
        return Err(Error::OtherVersion {
            said: version.unwrap_or("none").to_owned(),
            named: manifest.version.clone(),
        });
    }
    let declared = manifest.declared.declaration().digest();
    let carried = stated.and_then(|stated| stated.declaration);
    if carried != Some(declared) {
        return Err(Error::Understated {
            said: carried.map_or_else(|| "none".to_owned(), atomos_hexadecimal::encode),
            named: atomos_hexadecimal::encode(declared),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use atomos_vault::administrator::{
        Administrator, Day, Malformed, PrivateKey, Schemed, Signature,
    };

    use super::{Error, verified_then_read};
    use crate::judged::Refusal;
    use crate::manifest::{self, Declared, Held, Manifest, NAMESPACE, Signed};
    use crate::verifier::{Ed25519, Vouched};

    /// The reader's stand-in: it counts each call, then reads as the
    /// manifest's reader does.
    #[derive(Default)]
    struct Counted {
        /// How often it was called.
        calls: Cell<usize>,
    }

    impl Counted {
        fn read<'a>(&self, vouched: &Vouched<'a>) -> Result<Signed<'a>, manifest::Error> {
            self.calls.set(self.calls.get() + 1);
            manifest::read(vouched)
        }
    }

    fn administrator(key: &PrivateKey) -> Administrator {
        Administrator {
            name: "nick".to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        }
    }

    /// A manifest the image's administrator, `key`'s, declares.
    fn manifest(key: &PrivateKey) -> Manifest {
        let held = Held {
            bytes: 4096,
            sha256: [7; 32],
        };
        Manifest {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            version: "20261213t1200z".to_owned(),
            requires: None,
            follows: None,
            root_hash: [9; 32],
            system: held,
            verity: held,
            uki: held,
            requirements: atomos_hardware::requirements::Requirements::default(),
            expires: "2027-01-12".parse().expect("a day"),
            deadline: None,
            declared: Declared::administrators(vec![administrator(key)]),
        }
    }

    fn today() -> Day {
        "2026-12-13".parse().expect("a day")
    }

    /// What the writer comes to with `handed`, the image listing
    /// `administrators`, on `today`: the signer's name, or why not -- and
    /// how often the reader was called.
    fn opened(
        handed: &[u8],
        administrators: &[Administrator],
        today: Day,
    ) -> (Result<String, Error>, usize) {
        let reader = Counted::default();
        let verifier = Ed25519 { administrators };
        let opened = verified_then_read(handed, &verifier, today, |vouched| reader.read(vouched))
            .map(|signed| signed.signer().name.clone());
        (opened, reader.calls.get())
    }

    /// What `opened` came to: the signer's name, or the failure said.
    fn outcome(opened: &Result<String, Error>) -> String {
        opened
            .as_ref()
            .map_or_else(|error| atomos_error::said(error), Clone::clone)
    }

    /// `statement` signed by `key` for an update, its signature after it.
    fn signed_by(statement: &[u8], key: &PrivateKey) -> Vec<u8> {
        let signature = Signature::made(key, NAMESPACE, statement).expect("signed");
        [
            statement,
            Schemed::Ed25519(signature).to_string().as_bytes(),
        ]
        .concat()
    }

    /// Verifies: REQ-SIGN-215. Technique: partition. Oracle: specification.
    /// A manifest the image's administrator signed reaches the reader once, and
    /// what it reads is what was signed.
    #[test]
    fn a_manifest_an_administrator_signed_reaches_the_reader_once() {
        let key = PrivateKey::generate().expect("a key");
        let administrators = [administrator(&key)];
        let written = manifest(&key).signed(&key).expect("signed");
        let reader = Counted::default();
        let verifier = Ed25519 {
            administrators: &administrators,
        };
        let signed = verified_then_read(written.as_bytes(), &verifier, today(), |vouched| {
            reader.read(vouched)
        })
        .expect("opened");
        assert_eq!(reader.calls.get(), 1);
        assert_eq!(signed.manifest(), &manifest(&key));
        assert_eq!(signed.signer().name, "nick");
        // Lines that do not read, signed all the same, reach it once too --
        // after the signature held -- and are refused there.
        let unread = signed_by(
            b"atomos-statement\nnamespace atomos-update/manifest\nproject Office\n",
            &key,
        );
        let (opened, calls) = opened(&unread, &administrators, today());
        assert_eq!(calls, 1);
        assert!(
            matches!(
                opened,
                Err(Error::Manifest(manifest::Error::Line { line: 3, .. }))
            ),
            "{}",
            outcome(&opened)
        );
    }

    /// Verifies: REQ-SIGN-215. Technique: fault-injection. Oracle: specification.
    /// A manifest badly signed -- a byte of its lines changed, a key the image
    /// does not hold, a key past its days, a signature cut short, more
    /// signatures than the form carries, more bytes than it holds, none at
    /// all -- is refused, and the reader is never called.
    #[test]
    fn a_badly_signed_manifest_never_reaches_the_reader() {
        let key = PrivateKey::generate().expect("a key");
        let stranger = PrivateKey::generate().expect("a key");
        let administrators = [administrator(&key)];
        let written = manifest(&key).signed(&key).expect("signed");
        let statement = manifest(&key).statement().expect("a statement").text();
        let signature = &written[statement.len()..];
        let refused = |handed: &[u8], today: Day| {
            let (opened, calls) = opened(handed, &administrators, today);
            assert_eq!(calls, 0, "{}", outcome(&opened));
            opened.expect_err("refused")
        };
        // One byte of the lines changed.
        let changed = written.replacen("machine gw", "machine gx", 1);
        assert!(matches!(
            refused(changed.as_bytes(), today()),
            Error::Refused(Refusal::Tampered(_))
        ));
        // Signed by a key the image does not hold, over the very lines.
        let strangers = manifest(&key).signed(&stranger).expect("signed");
        assert!(matches!(
            refused(strangers.as_bytes(), today()),
            Error::Refused(Refusal::Signer(_))
        ));
        // By the administrator's key, on a day after it expired.
        assert!(matches!(
            refused(written.as_bytes(), "2027-12-02".parse().expect("a day")),
            Error::Refused(Refusal::Signer(_))
        ));
        // A signature cut short: its armour ends nowhere, or within.
        let cut = &written[..written.len() - 10];
        assert!(matches!(
            refused(cut.as_bytes(), today()),
            Error::Manifest(manifest::Error::Form(atomos_statement::Error::Signatures(
                Malformed::Line { .. }
            )))
        ));
        let mut armour: Vec<&str> = signature.lines().collect();
        armour.remove(2);
        let shortened = format!("{statement}{}\n", armour.join("\n"));
        assert!(matches!(
            refused(shortened.as_bytes(), today()),
            Error::Manifest(manifest::Error::Form(atomos_statement::Error::Signatures(
                Malformed::Signature(_)
            )))
        ));
        // More signatures than the form carries, the administrator's first
        // among them.
        let many = signature.repeat(atomos_statement::SIGNATURES + 1);
        let long = format!("{statement}{many}");
        assert!(matches!(
            refused(long.as_bytes(), today()),
            Error::Manifest(manifest::Error::Form(atomos_statement::Error::Many { .. }))
        ));
        // More bytes than the form holds, the administrator's signature
        // after lines padded past it.
        let padded = written.replacen(
            "expires ",
            &format!("x{}\nexpires ", " ".repeat(atomos_statement::LONGEST)),
            1,
        );
        assert!(matches!(
            refused(padded.as_bytes(), today()),
            Error::Manifest(manifest::Error::Form(atomos_statement::Error::Long { .. }))
        ));
        // None at all.
        assert!(matches!(
            refused(statement.as_bytes(), today()),
            Error::Manifest(manifest::Error::Form(atomos_statement::Error::Unsigned))
        ));
        // Lines that are no manifest, signed by nobody the image lists.
        let nonsense = signed_by(b"\xffnot a manifest\n", &stranger);
        assert!(matches!(
            refused(&nonsense, today()),
            Error::Refused(Refusal::Signer(_))
        ));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SIGN-215. Technique: property. Oracle: specification.
        /// Whatever the lines, and whatever follows them that no administrator
        /// of the image signed over them -- a stranger's signature, the
        /// administrator's over other lines, or any bytes after a signature's
        /// mark -- the reader is never called.
        #[test]
        fn lines_no_administrator_signed_never_reach_the_reader(
            body: Vec<u8>,
            other: Vec<u8>,
            tail: Vec<u8>,
        ) {
            let key = PrivateKey::generate().expect("a key");
            let stranger = PrivateKey::generate().expect("a key");
            let administrators = [administrator(&key)];
            let theirs = |signed: &[u8]| {
                Schemed::Ed25519(Signature::made(&key, NAMESPACE, signed).expect("signed"))
                    .to_string()
            };
            // Lines, each ended, none of them a signature's: the signature
            // after them begins a line, and is what the verifier is given.
            let lines = [body.as_slice(), b"\n"].concat();
            proptest::prop_assume!(
                !lines.starts_with(b"signature ")
                    && !lines.windows(11).any(|window| window == b"\nsignature ")
            );
            proptest::prop_assume!(lines != other);
            // A stranger's signature over the very lines, and the
            // administrator's over other lines: each held by the verifier,
            // and refused there.
            let (strangers, calls) = opened(&signed_by(&lines, &stranger), &administrators, today());
            proptest::prop_assert_eq!(calls, 0, "{}", outcome(&strangers));
            proptest::prop_assert!(
                matches!(strangers, Err(Error::Refused(Refusal::Signer(_)))),
                "{}",
                outcome(&strangers)
            );
            let over_other = [lines.as_slice(), theirs(&other).as_bytes()].concat();
            let (tampered, calls) = opened(&over_other, &administrators, today());
            proptest::prop_assert_eq!(calls, 0, "{}", outcome(&tampered));
            proptest::prop_assert!(
                matches!(tampered, Err(Error::Refused(Refusal::Tampered(_)))),
                "{}",
                outcome(&tampered)
            );
            // Any bytes after a signature's mark: refused however they are.
            let marked = [lines.as_slice(), b"signature ed25519\n", &tail].concat();
            let (opened, calls) = opened(&marked, &administrators, today());
            proptest::prop_assert_eq!(calls, 0, "{}", outcome(&opened));
        }
    }

    /// Whether systemd-boot starts the version pushed first, beside the
    /// entries of the version that runs on the ESP: `ranked_first`.
    mod ranked {
        use atomos_image::entries::{self, Kind, Version};

        use super::super::{Error, ranked_first};
        use crate::esp::Esp;

        /// The running version, and the one pushed.
        const RUNNING: &str = "20261228t2118z";
        const NEWER: &str = "20261229t2352z";

        /// An ESP atomos owns holding the running version's two entries,
        /// its system's sort key `key`.
        fn esp_running(key: &str) -> (tempfile::TempDir, Esp) {
            let at = tempfile::tempdir().expect("a directory");
            let running = Version::new(RUNNING).expect("a moment");
            std::fs::create_dir_all(at.path().join(entries::ENTRIES)).expect("made");
            for kind in [Kind::System, Kind::Setup] {
                let text = entries::installed(running, kind).replace(
                    &format!("sort-key {}\n", entries::SYSTEM_SORT_KEY),
                    &format!("sort-key {key}\n"),
                );
                std::fs::write(at.path().join(entries::path(running, kind)), text)
                    .expect("written");
            }
            std::fs::write(at.path().join(entries::LOADER_CONF), entries::loader_conf())
                .expect("written");
            let esp = Esp::at(at.path());
            (at, esp)
        }

        /// Verifies: REQ-BOOT-258. Technique: partition, fault-injection. Oracle: specification. Escape: ESC-21.
        #[test]
        fn a_version_is_refused_by_the_entry_systemd_boot_would_start_before_it() {
            // The running version's entries sorted by `atomos`, as every
            // entry is written: the newer first. Sorted by a key before
            // it -- a machine's name, as the UKIs of images built before
            // every entry was sorted by `atomos` were -- the running
            // system's entry would start first, and the newer is refused.
            let (_at, esp) = esp_running(entries::SYSTEM_SORT_KEY);
            ranked_first(&esp, NEWER, RUNNING).expect("first");
            let (_at, aardvark) = esp_running("aardvark");
            let error = ranked_first(&aardvark, NEWER, RUNNING).expect_err("after");
            assert!(
                matches!(&error, Error::RankedBehind { before, key, before_key, .. }
                    if *before == format!("atomos_{RUNNING}.conf")
                        && key == "atomos"
                        && before_key == "aardvark"),
                "{}",
                atomos_error::said(&error)
            );
            // A version that is no moment: said, never passed.
            assert!(matches!(
                ranked_first(&esp, "NEWER+1", RUNNING),
                Err(Error::Esp(_))
            ));
            // The running version's entry not to be read: said, never
            // passed.
            let (at, unread) = esp_running(entries::SYSTEM_SORT_KEY);
            let running = at.path().join(entries::path(
                Version::new(RUNNING).expect("a moment"),
                Kind::System,
            ));
            std::fs::remove_file(&running).expect("removed");
            std::fs::create_dir(&running).expect("made");
            assert!(matches!(
                ranked_first(&unread, NEWER, RUNNING),
                Err(Error::Esp(_))
            ));
            // The entries' directory not to be listed: said, never passed.
            let listed = at.path().join(entries::ENTRIES);
            std::fs::remove_dir(&running).expect("removed");
            std::fs::remove_file(at.path().join(entries::path(
                Version::new(RUNNING).expect("a moment"),
                Kind::Setup,
            )))
            .expect("removed");
            std::fs::remove_dir(&listed).expect("removed");
            std::fs::write(&listed, b"no directory").expect("written");
            assert!(matches!(
                ranked_first(&unread, NEWER, RUNNING),
                Err(Error::Esp(_))
            ));
        }
    }
}
