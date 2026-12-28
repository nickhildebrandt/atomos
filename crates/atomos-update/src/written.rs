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
//!    whose UKI is on the ESP with no tries left did not start here, and
//!    one whose bytes were not the manifest's is not taken again; and **the
//!    velocity brake** passed it ([`crate::braked`], decision
//!    0097): what it does to the administrators the machine trusts, counted
//!    against the limits the running image carries, or an approval that
//!    names it.
//! 2. **The room**: the free slot's partitions hold the parts the manifest
//!    names, and the ESP the new UKI beside the running one's -- asked
//!    before anything is taken away.
//! 3. **Nothing starts the free slot**: the UKI of every version but the
//!    running one taken away -- the one the free slot held would otherwise
//!    start what is being written over -- the ESP's directory synced, and
//!    the free slot's verity partition's top block cleared, so that a
//!    power cut from here on finds neither a UKI nor a slot to start.
//! 4. **The system, then its verity partition**, each streamed into its
//!    partition, its size and SHA-256 held to the manifest as it comes, and
//!    read back from the disk once synced, past the kernel's cache. The
//!    verity partition last: a slot is known by its top block
//!    (`atomos-init`), which so is there only once the system beneath it
//!    is. A failure from here on leaves both partitions' first and last
//!    mebibyte zeroed -- no superblock, no top block -- and a version whose
//!    bytes were not the manifest's noted on the ESP, not taken again.
//! 5. **The UKI** written onto the ESP under a name nothing starts, held to
//!    the manifest, read back past the cache, and what it says in its
//!    signed sections held to what the manifest is signed for
//!    ([`starts_its_system`]): the root hash its command line names, the
//!    version its `.osrel` says -- an image that says none is refused --
//!    and the digest of what its image declares of whom its machine trusts
//!    and how it brakes, so that a manifest that understates it is refused
//!    before the version can start (decisions 0078 and 0097, amended
//!    2026-12-23).
//! 6. **The UKI put in place** under its version's name with three tries to
//!    count, and the staged files of any write cut short taken away.
//! 7. **The running version ranked below it**: given its fallback boot to
//!    count, as systemd-boot would otherwise rank it above the new one
//!    ([`crate::esp::Esp::ranked_below`]); from here systemd-boot starts the
//!    new one. Last, so that a power cut before or in it leaves the new
//!    version's UKI whole beside the running one, which still starts:
//!    the next pass finds the new one in place, never started, and the
//!    running one counting none -- the ranking cut short -- and ranks it
//!    ([`Newest::Unranked`]). Where the ranking fails, the new UKI is taken
//!    away again and the running one's name given back.
//!
//! No step changes the disk's table: each slot's partitions keep the names
//! and identifiers they were given when the disk was laid out, and a
//! version is found by its root hash. What runs is never touched: the
//! running slot is neither written nor opened, and its partitions are held
//! by dm-verity, so that the free slot's are opened exclusively.

use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use atomos_vault::administrator::Day;

use crate::braked::{self, Blocked, Passed, Publish, Trusting};
use crate::esp::{Esp, Unheld, hash_held, streamed};
use crate::judged::{Refusal, Running, Verdict, judged};
use crate::machine::{self, Machine, SlotName};
use crate::manifest::{self, LARGEST, Manifest, Part};
use crate::settled::{Device, Settling, read_back};
use crate::source::{Request, Source, bounded};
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
    /// A newer version that did not start here: its UKI has no tries left.
    Failed {
        /// It.
        version: String,
    },
    /// A newer version written and in place, with tries left or marked
    /// good, and another running ([`Esp::in_place`]): neither written again
    /// nor started again by the updater.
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
    /// A newer version written and in place, never started, and the version
    /// that runs counting no boots ([`Esp::counts_none`]): not ranked below
    /// it -- a power cut between the two last steps of a write, or a person
    /// who started the version before at the boot loader's menu once, which
    /// counted off its one try and marked it good again. The writer ranks
    /// it, and the machine starts again into the new version, as after any
    /// write: a choice at the menu is that start's alone, and one that is
    /// to hold is `bootctl set-default` ([`Error::Pinned`]).
    Unranked {
        /// It.
        version: String,
        /// Who signed it.
        signer: String,
        /// The version that runs.
        running: String,
    },
    /// A newer version written and in place, never started, and the version
    /// that runs ranked below it: the restart into it was not made -- on a
    /// server of a cluster, not admitted while the other voters did not keep
    /// the quorum without it (roadmap M5.244). The version stays laid, and a
    /// push of it again restarts the machine into it, nothing written again.
    Laid {
        /// It.
        version: String,
        /// Who signed it.
        signer: String,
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
}

/// Why nothing was written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The machine could not be read.
    #[error(transparent)]
    Machine(#[from] machine::Error),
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
    /// image says it.
    #[error(
        "{version} runs, as its image says, and no UKI on the ESP is under its name: the UKI \
         that started was laid or renamed under another version's, and nothing is written, as \
         tidying the ESP around {version} would take away the UKI that runs"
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
    /// The manifest does not read.
    #[error("the manifest handed over, and nothing is written")]
    Manifest(#[from] manifest::Error),
    /// The manifest does not hold.
    #[error(transparent)]
    Refused(#[from] Refusal),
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
    /// ([`Esp::pinned`]).
    #[error(
        "{version} is not written: {by} tells the boot loader to start {entry}, so a version \
         written would not be started, or not kept -- `bootctl set-default ''` and \
         `bootctl set-oneshot ''` let the newest version start, and so does a `default` \
         taken out of loader.conf"
    )]
    Pinned {
        /// The newest version.
        version: String,
        /// Where the boot loader is told.
        by: String,
        /// What it is told to start.
        entry: String,
    },
    /// Newer and signed, and blocked by the velocity brake (decision
    /// 0097): not written until an approval names its acts.
    #[error(
        "{version}, signed by {signer}, is not written: the velocity brake holds it until an \
         approval names its acts (`atomos approve {}`)",
        hex::encode(blocked.statement)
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
        statement: atomos_cryptography::digest::sha256(handed),
        signer: &signer,
        version: &manifest.version,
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
    })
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
    let esp = Esp::at(&machine.path(machine::ESP));
    if esp.on_trial(&running)? {
        return Err(Error::OnTrial { version: running });
    }
    // The version that runs, as its image says it, is the UKI on the ESP
    // under its own name: what the ESP is tidied around and the new version
    // ranked above. A UKI that says another version than its name -- laid
    // under another's, or renamed and started by hand -- would be taken
    // away as no version's that is kept (decision 0078, amended
    // 2026-12-23).
    if !esp.in_place(&running)? {
        return Err(Error::Unplaced { version: running });
    }
    let handed = bounded(source, &Request::Manifest, LARGEST).map_err(|source| Error::Asked {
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
            if esp.failed(&manifest.version)? {
                return Ok(Newest::Failed {
                    version: manifest.version,
                });
            }
            if let Some(pin) = esp.pinned(&machine.path(machine::EFIVARS)) {
                return Err(Error::Pinned {
                    version: manifest.version,
                    by: pin.by,
                    entry: pin.entry,
                });
            }
            if esp.in_place(&manifest.version)? {
                let started = esp.started(&manifest.version)?;
                // Under two names, a rename cut short: a start repairs it,
                // and nothing is done before.
                let doubled = esp.doubled(&manifest.version);
                if !started && !doubled {
                    if esp.counts_none(&running)? {
                        return Ok(Newest::Unranked {
                            version: manifest.version,
                            signer,
                            running,
                        });
                    }
                    // Taken again only as the very image signed for now:
                    // another of the same version, built anew, is not the
                    // one laid.
                    if laid_as_signed(&esp, &manifest)? {
                        return Ok(Newest::Laid {
                            version: manifest.version,
                            signer,
                        });
                    }
                }
                return Ok(Newest::Passed {
                    tried: started,
                    version: manifest.version,
                    running,
                });
            }
            let trusting = Trusting {
                running: &trusted,
                project: &settings.project,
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
        Newest::Unranked {
            version,
            signer,
            running,
        } => return ranked(machine, slot, (version, signer), &running),
        Newest::Laid { version, signer } => return laid(machine, slot, (version, signer)),
        Newest::Running { version } => return Err(nothing(format!("{version} runs already"))),
        Newest::Failed { version } => {
            return Err(nothing(format!(
                "{version} did not start here, or was not what it was signed as, and is not \
                 tried again"
            )));
        }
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
/// `machine` from `source`: the partitions, then the UKI staged and put in
/// place, then the version that runs ranked below it. What the machine's hardware and the brake said of
/// it is the caller's to add: both were judged before this was asked.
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
    let paths = slot.links().map(|link| machine.link(&link));
    // Exclusively: a partition something holds -- the running slot's,
    // which dm-verity holds -- is refused by the kernel, whatever this was
    // told.
    let devices = [opened(&paths[0])?, opened(&paths[1])?];
    let parts = [Part::System, Part::Verity];
    held_by(&manifest, (&devices, &paths))?;
    let esp = Esp::at(&machine.path(machine::ESP));
    clear_of_a_cut_rename(&esp, &manifest.version)?;
    let kept = [running.as_str(), running.as_str()];
    esp.has_room(manifest.uki.bytes, kept)?;
    let mut untidy = said(esp.tidied(kept));
    // What was taken away on the disk, and the free slot's top block gone,
    // before a byte of the system is written: a power cut from here on
    // leaves no UKI that starts the free slot, nor a slot atomos-init finds.
    esp.settled()?;
    cleared(&devices[1]).map_err(device_failed("clearing", &paths[1]))?;
    let undone = |error: &Error| refused(&esp, &manifest, &devices, error);
    for ((part, device), path) in parts.into_iter().zip(&devices).zip(&paths) {
        part_written((device, path), &manifest, part, source).inspect_err(undone)?;
    }
    let uki = uki_staged(&esp, source, &manifest).inspect_err(undone)?;
    starts_its_system(&uki, &manifest).inspect_err(|error| {
        esp.unstaged(&manifest.version);
        undone(error);
    })?;
    let placed = esp
        .put_in_place(&manifest.version)
        .map_err(Error::from)
        .inspect_err(undone)?;
    untidy.extend(said(
        esp.tidied([running.as_str(), manifest.version.as_str()]),
    ));
    // Then the version that runs ranked below the new one: a power cut
    // before or in it leaves the new UKI whole beside it, the update ranked
    // at the next pass. Where it fails, the new UKI is taken away and the
    // running one's name given back, so that its next start is no trial.
    esp.ranked_below(&running)
        .map_err(Error::from)
        .inspect_err(|error| {
            let _ = std::fs::remove_file(&placed);
            let _ = esp.unranked(&running);
            let _ = esp.settled();
            undone(error);
        })?;
    Ok(Written {
        version: manifest.version,
        hardware: Hardware::default(),
        signer,
        system: paths[0].clone(),
        uki: placed,
        untidy,
        braked: Passed::default(),
    })
}

/// The write of `version`, signed by `signer`, in `slot` of `machine` --
/// its UKI in place, never started -- finished: the version that runs,
/// `running`, ranked below it ([`Newest::Unranked`]).
///
/// # Errors
///
/// [`Error::Esp`] where an alias a cut power left is on the ESP, or the
/// ranking is refused.
fn ranked(
    machine: &Machine,
    slot: SlotName,
    (version, signer): (String, String),
    running: &str,
) -> Result<Written, Error> {
    let esp = Esp::at(&machine.path(machine::ESP));
    clear_of_a_cut_rename(&esp, &version)?;
    esp.ranked_below(running)?;
    laid(machine, slot, (version, signer))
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
/// ranked, taken as written: its UKI as the ESP holds it, and the slot's
/// system. Judged when it was written, and said then.
///
/// # Errors
///
/// [`Error::Esp`] where the ESP's UKIs do not list.
fn laid(
    machine: &Machine,
    slot: SlotName,
    (version, signer): (String, String),
) -> Result<Written, Error> {
    let uki = Esp::at(&machine.path(machine::ESP))
        .images_of_versions()?
        .into_iter()
        .find_map(|(of, path)| (of == version).then_some(path))
        .unwrap_or_default();
    let [system, _] = slot.links().map(|link| machine.link(&link));
    Ok(Written {
        version,
        hardware: Hardware::default(),
        signer,
        system,
        uki,
        untidy: Vec::new(),
        braked: Passed::default(),
    })
}

/// Whether each part of `manifest` fits the free slot's partition it goes
/// into, `devices` at `paths`.
///
/// # Errors
///
/// [`Error::TooLarge`], and [`Error::Device`] where a size is not said.
fn held_by(
    manifest: &Manifest,
    (devices, paths): (&[std::fs::File; 2], &[PathBuf; 2]),
) -> Result<(), Error> {
    for ((part, device), path) in [Part::System, Part::Verity]
        .into_iter()
        .zip(devices)
        .zip(paths)
    {
        let bytes = manifest.held(part).bytes;
        let holds = device
            .length()
            .map_err(device_failed("asking the size of", path))?;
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
/// is pushed again.
fn refused(esp: &Esp, manifest: &Manifest, devices: &[std::fs::File; 2], error: &Error) {
    for device in devices {
        let _ = cleared(device);
    }
    if let Error::Unheld(_)
    | Error::RootHash { .. }
    | Error::OtherVersion { .. }
    | Error::Understated { .. }
    | Error::Esp(crate::esp::Error::Unheld(_)) = error
    {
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

/// The first and the last [`CLEARED`] bytes of `device` zeroed, and
/// settled.
///
/// # Errors
///
/// What the device said.
pub fn cleared(device: &dyn Device) -> Result<(), std::io::Error> {
    let length = device.length()?;
    let zeros = vec![0u8; usize::try_from(CLEARED.min(length)).unwrap_or(0)];
    device.store(&zeros, 0)?;
    device.store(&zeros, length.saturating_sub(CLEARED))?;
    device.settled(0, None)
}

/// The partition at `path`, opened to be read and written, exclusively:
/// where something else holds it, the kernel refuses.
fn opened(path: &Path) -> Result<std::fs::File, Error> {
    let flags = atomos_syscall::fs::OFlags::EXCL;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
        .map_err(device_failed("opening", path))
}

/// The UKI of `manifest`, asked of `source` and staged on `esp` beside
/// the UKIs there, held to its size and SHA-256: its bytes.
///
/// # Errors
///
/// [`Error::Asked`] for a UKI `source` could not give, [`Error::Esp`] for
/// one that does not hold or could not be staged.
fn uki_staged(esp: &Esp, source: &dyn Source, manifest: &Manifest) -> Result<Vec<u8>, Error> {
    asked(source, manifest, Part::Uki).and_then(|mut reader| {
        esp.stage(&manifest.version, manifest.uki, &mut *reader)
            .map_err(|error| match error {
                crate::esp::Error::Asked(source) => Error::Asked {
                    asked: Part::Uki.file(&manifest.version),
                    source,
                },
                error => Error::Esp(error),
            })
    })
}

/// What `source` hands over for `part` of `manifest`.
fn asked(
    source: &dyn Source,
    manifest: &Manifest,
    part: Part,
) -> Result<Box<dyn std::io::Read>, Error> {
    let request = Request::Part {
        version: manifest.version.clone(),
        part,
    };
    source.open(&request).map_err(|source| Error::Asked {
        asked: request.file(),
        source,
    })
}

/// `part` of `manifest`, asked of `source`, written onto the partition
/// `device` at `path` from its start, held to the manifest as it comes and
/// again as the disk reads it back.
///
/// # Errors
///
/// [`Error::Asked`], [`Error::Unheld`], [`Error::Device`] and
/// [`Error::ReadBack`].
pub fn part_written(
    (device, path): (&dyn Device, &Path),
    manifest: &Manifest,
    part: Part,
    source: &dyn Source,
) -> Result<(), Error> {
    let held = manifest.held(part);
    let request = Request::Part {
        version: manifest.version.clone(),
        part,
    };
    let failed = |what| device_failed(what, path);
    // Settled a piece at a time as it comes, and forgotten as it is read
    // back: the writer holds a few mebibytes of the kernel's cache, never
    // the part (measurement 0240).
    let mut settling = Settling::of(device);
    streamed(
        part.word(),
        held,
        &mut *asked(source, manifest, part)?,
        |bytes, at| {
            settling
                .store(bytes, at)
                .map_err(|(step, error)| failed(step.word())(error))
        },
        |source| Error::Asked {
            asked: request.file(),
            source,
        },
    )?;
    settling.finished().map_err(failed("settling"))?;
    let mut hasher = atomos_cryptography::digest::Sha256::new();
    read_back(device, held.bytes, |bytes| hasher.update(bytes)).map_err(failed("reading back"))?;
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
            said: said.map_or_else(|| "none".to_owned(), hex::encode),
            named: hex::encode(manifest.root_hash),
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
            said: carried.map_or_else(|| "none".to_owned(), hex::encode),
            named: hex::encode(declared),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use atomos_vault::administrator::{Administrator, Day, PrivateKey, Schemed, Signature};

    use super::{Error, verified_then_read};
    use crate::judged::Refusal;
    use crate::manifest::{self, Declared, Held, LARGEST_SIGNATURES, Manifest, NAMESPACE, Signed};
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
            version: "20261213T1200Z".to_owned(),
            requires: None,
            root_hash: [9; 32],
            system: held,
            verity: held,
            uki: held,
            requirements: atomos_hardware::requirements::Requirements::default(),
            expires: "2027-01-12".parse().expect("a day"),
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
        let unread = signed_by(b"atomos-update\nproject Office\n", &key);
        let (opened, calls) = opened(&unread, &administrators, today());
        assert_eq!(calls, 1);
        assert!(
            matches!(
                opened,
                Err(Error::Manifest(manifest::Error::Line { line: 2, .. }))
            ),
            "{}",
            outcome(&opened)
        );
    }

    /// Verifies: REQ-SIGN-215. Technique: fault-injection. Oracle: specification.
    /// A manifest badly signed -- a byte of its lines changed, a key the image
    /// does not hold, a key past its days, a signature cut short, signatures
    /// past their bound, none at all -- is refused, and the reader is never
    /// called.
    #[test]
    fn a_badly_signed_manifest_never_reaches_the_reader() {
        let key = PrivateKey::generate().expect("a key");
        let stranger = PrivateKey::generate().expect("a key");
        let administrators = [administrator(&key)];
        let written = manifest(&key).signed(&key).expect("signed");
        let statement = manifest(&key).statement();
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
            Error::Manifest(manifest::Error::Line { .. })
        ));
        let mut armour: Vec<&str> = signature.lines().collect();
        armour.remove(2);
        let shortened = format!("{statement}{}\n", armour.join("\n"));
        assert!(matches!(
            refused(shortened.as_bytes(), today()),
            Error::Manifest(manifest::Error::Signature(_))
        ));
        // Signatures past their bound, the administrator's first among them.
        let many = signature.repeat(LARGEST_SIGNATURES / signature.len() + 1);
        let long = format!("{statement}{many}");
        assert!(matches!(
            refused(long.as_bytes(), today()),
            Error::Manifest(manifest::Error::Long { .. })
        ));
        // None at all.
        assert!(matches!(
            refused(statement.as_bytes(), today()),
            Error::Manifest(manifest::Error::Unsigned)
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
}
