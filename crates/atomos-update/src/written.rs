// SPDX-License-Identifier: Apache-2.0

//! The writer: a newer version, as an administrator signed it, written into
//! the machine's free slot (decision 0067).
//!
//! In this order, each step only once every one before it held:
//!
//! 0. **The slot asked for is the free one**: the writer's unit is started
//!    for one slot, by its name, and systemd starts it only for the free one
//!    (its `ExecCondition=`); the writer holds it to that again, so that an
//!    instance started for the slot the machine runs from writes nothing.
//! 1. **The manifest**, read whole, held to an administrator's signature, to
//!    this project and machine, to its day, and to the system and the
//!    version that run ([`newest`]) -- the version that runs proven by the
//!    manifest beside its UKI, or, where none is there and the minimum is
//!    not anchored, its name; where it is refused, the minimum alone -- the
//!    version that runs not on trial,
//!    as the slot written is the one the machine falls back to; a version
//!    whose UKI is on the ESP with no tries left did not start here, one
//!    whose bytes were not the manifest's is not fetched again, and one
//!    whose writing failed otherwise waits the longer the more often it did;
//!    and **the velocity brake** passed it ([`crate::braked`], decision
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
//!    bytes were not the manifest's noted on the ESP, not fetched again.
//! 5. **The UKI** written onto the ESP under a name nothing starts, held to
//!    the manifest, read back past the cache, and its signed command line
//!    held to the root hash the manifest names.
//! 6. **The manifest kept beside it**, as it was signed: what proves the
//!    version the UKI is once it runs, as no byte of it says
//!    ([`crate::proof`], decision 0078).
//! 7. **The UKI put in place** under its version's name with three tries to
//!    count, and the staged files of any write cut short taken away.
//! 8. **The running version ranked below it**: given its fallback boot to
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

use std::io::Seek as _;
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use atomos_vault::administrator::Day;

use crate::braked::{self, Blocked, Passed, Publish, Trusting};
use crate::esp::{Esp, Unheld, hash_held, streamed};
use crate::fetch::Request;
use crate::judged::{Refusal, Running, Verdict, judged};
use crate::machine::{self, Machine, SlotName};
use crate::manifest::{self, LARGEST, Manifest, Part};
use crate::source::{Source, bounded};
use crate::verifier::Ed25519;

/// How a version reaches the writer: what decides whether a version whose
/// writing failed before waits before it is tried again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Fetched by the machine on its own: a version whose writing failed
    /// for what was no fault of its waits the longer the more often it did,
    /// rather than the whole slot being written at every pass.
    Fetched,
    /// Pushed by an administrator, who is there and asked for it now: tried
    /// at once (decision 0098).
    Pushed,
}

/// When and how a pass of the writer's judges what it is offered: the day
/// a manifest's and its signer's days are held to, the clocks the velocity
/// brake counts elapsed time by (decision 0097), and how the version came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
    /// Today, by the clock.
    pub today: Day,
    /// The clocks the program reads itself, now.
    pub now: braked::Clocks,
    /// How the version reaches the writer.
    pub delivery: Delivery,
}

/// What the newest version offered is to this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Newest {
    /// Newer than what runs, signed by an administrator, and passed by
    /// the velocity brake: to be written.
    Newer {
        /// What to write.
        manifest: Box<Manifest>,
        /// It and its signatures, as read ([`manifest::Signed::text`]): what
        /// is kept beside its UKI, and proves the version it is once it runs
        /// ([`Esp::keep_manifest`], decision 0078).
        text: String,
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
    /// A newer version whose writing failed for what was no fault of its,
    /// waiting to be tried again ([`Esp::waiting`]).
    Waiting {
        /// It.
        version: String,
        /// The day it is tried again.
        until: Day,
    },
}

/// What the machine's hardware says of a version that is written
/// (decision 0099): where the machine falls short of what it recommends, a
/// warning each, and -- at the highest priority -- what it was read to lack
/// of what the version that runs needs, and why it was not read at all.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hardware {
    /// The version held to the machine, beyond what runs.
    pub held: atomos_hardware::judged::Update,
    /// Why the hardware's record was not read, where it was not: the
    /// version is then held to what the version that runs needs.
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
    /// The source could not be asked, or did not answer: the fetcher, or
    /// the administrator's command that pushes.
    #[error("asking for the {asked}, and nothing is written")]
    Asked {
        /// What was asked for.
        asked: String,
        /// What the way to it said.
        #[source]
        source: std::io::Error,
    },
    /// The manifest does not read.
    #[error("the manifest fetched, and nothing is written")]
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
}

/// The newer version `manifest`, signed by `signer` as `read` -- the
/// bytes `fetched` -- says, judged by the velocity brake (decision 0097)
/// against what the version that runs trusts: to be written, with what the
/// machine's `hardware` says of it, where it passes, held where it is
/// blocked.
///
/// # Errors
///
/// [`Error`]: the brake unable to judge it.
fn braked_newer(
    (machine, source): (&Machine, &dyn Source),
    (manifest, signer, read, fetched): (Box<Manifest>, String, &manifest::Signed, &[u8]),
    hardware: Hardware,
    trusting: Trusting<'_>,
) -> Result<Newest, Error> {
    let publish = Publish {
        statement: atomos_cryptography::digest::sha256(fetched),
        signer: &signer,
        version: &manifest.version,
        declared: &manifest.declared,
    };
    Ok(match braked::braked(machine, source, publish, trusting)? {
        braked::Verdict::Passed(braked) => Newest::Newer {
            manifest,
            text: read.text(),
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

/// The version that runs, `runs`, where an update wrote it and a manifest
/// proves it: the publish the brake's ledger holds of it, by whoever signed
/// that manifest (decision 0097). None for a version an installation laid,
/// or one no manifest proves.
fn ran_by_update<'a>(machine: &Machine, runs: &'a machine::Runs) -> Option<braked::Ran<'a>> {
    let proof = runs.proof.as_ref().ok()?;
    Esp::at(&machine.path(machine::ESP))
        .by_update(&runs.version)
        .then_some(braked::Ran {
            version: &runs.version,
            signer: &proof.administrator,
        })
}

/// What the newest version offered is to the machine `machine`, asked of
/// `source` and judged as `pass` says.
///
/// # Errors
///
/// [`Error`]: the machine's facts unread, the fetcher unasked, the manifest
/// unread or refused, the brake unable to judge it.
pub fn newest(machine: &Machine, source: &dyn Source, pass: Pass) -> Result<Newest, Error> {
    let Pass {
        today,
        now,
        delivery,
    } = pass;
    let settings = machine.settings()?;
    let trusted = machine.declared()?;
    let administrators = &trusted.administrators;
    let runs = machine.runs()?;
    // Proven by the manifest beside its UKI, or with none there and the
    // minimum not anchored -- the manifest taken away before the first boot
    // was marked good -- held to its
    // name and the minimum, as nothing else says which version it is. One
    // refused, or none once anchored, is no version an update is judged
    // against: the update is held to the minimum alone, and proves itself
    // by its own manifest on its trial -- what a manifest lost from the ESP
    // is mended by, rather than every update refused until the machine is
    // installed again (decision 0078). The name stays what the ESP knows
    // the running UKI by.
    let believed = match &runs.proof {
        Ok(_) => Some(runs.version.as_str()),
        Err(unproven) if unproven.absent() => Some(runs.version.as_str()),
        Err(_) => None,
    };
    let ran = ran_by_update(machine, &runs);
    let running = runs.version.clone();
    let root_hash = machine.root_hash()?;
    let esp = Esp::at(&machine.path(machine::ESP));
    if esp.on_trial(&running)? {
        return Err(Error::OnTrial { version: running });
    }
    let fetched = bounded(source, &Request::Manifest, LARGEST).map_err(|source| Error::Asked {
        asked: Request::Manifest.file(),
        source,
    })?;
    let signed = manifest::read(&fetched)?;
    let verifier = Ed25519 { administrators };
    // What the hardware's unit recorded last: none where it could not read
    // the machine, which then is held to what the version that runs needs
    // -- proven by the manifest beside its UKI -- and said why.
    let hardware = machine.hardware();
    let judging = Running {
        version: believed,
        root_hash: &root_hash,
        floor: machine.minimum(today)?.enforced(),
        hardware: hardware.as_ref().ok(),
        proven: runs.proof.as_ref().ok().map(|proof| &proof.minimum),
    };
    match judged(&signed, &verifier, (&settings, judging), today)? {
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
                if !started && !doubled && esp.counts_none(&running)? {
                    return Ok(Newest::Unranked {
                        version: manifest.version,
                        signer,
                        running,
                    });
                }
                return Ok(Newest::Passed {
                    tried: started,
                    version: manifest.version,
                    running,
                });
            }
            if let Some(until) = esp
                .waiting(&manifest.version, today)?
                .filter(|_| delivery == Delivery::Fetched)
            {
                return Ok(Newest::Waiting {
                    version: manifest.version,
                    until,
                });
            }
            let trusting = Trusting {
                running: &trusted,
                project: &settings.project,
                today,
                now,
                ran,
            };
            let hardware = Hardware {
                held,
                unread: hardware.err().map(|error| atomos_error::said(&error)),
            };
            braked_newer(
                (machine, source),
                (manifest, signer, &signed, &fetched),
                hardware,
                trusting,
            )
        }
    }
}

/// A device the writer writes and reads back: a disk's or a partition's,
/// or what a test stands in for one.
pub trait Device {
    /// `bytes` written at byte `at`.
    ///
    /// # Errors
    ///
    /// What the device said.
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error>;

    /// `bytes` filled from byte `at`.
    ///
    /// # Errors
    ///
    /// What the device said.
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error>;

    /// What was written on the disk, and what the kernel keeps of it in its
    /// cache dropped, so that what is read next is the disk's.
    ///
    /// # Errors
    ///
    /// What the device said.
    fn settled(&self) -> Result<(), std::io::Error>;

    /// How many bytes it holds.
    ///
    /// # Errors
    ///
    /// What the device said.
    fn length(&self) -> Result<u64, std::io::Error>;
}

impl Device for std::fs::File {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        self.write_all_at(bytes, at)
    }

    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.read_exact_at(bytes, at)
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        self.sync_all()?;
        atomos_syscall::fs::fadvise(self, 0, None, atomos_syscall::fs::Advice::DontNeed)
            .map_err(Into::into)
    }

    fn length(&self) -> Result<u64, std::io::Error> {
        // A block device's metadata says no length; its end does.
        let mut file = self;
        file.seek(std::io::SeekFrom::End(0))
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
    let (manifest, text, signer, hardware, braked) = match newest(machine, source, pass)? {
        Newest::Newer {
            manifest,
            text,
            signer,
            hardware,
            braked,
        } => (manifest, text, signer, hardware, braked),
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
        Newest::Running { version } => return Err(nothing(format!("{version} runs already"))),
        Newest::Failed { version } => {
            return Err(nothing(format!(
                "{version} did not start here, or was not what it was signed as, and is not \
                 tried again"
            )));
        }
        Newest::Waiting { version, until } => {
            return Err(nothing(format!(
                "writing {version} failed, and it is tried again on {until}"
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
    write_newer(
        machine,
        source,
        slot,
        (*manifest, &text, signer),
        pass.today,
    )
    .map(|written| Written {
        hardware,
        braked,
        ..written
    })
}

/// `manifest`, read from `text` and signed by `signer`, written into the
/// free slot `slot` of `machine` from `source`, judged on `today`: the
/// partitions, then the UKI staged and put in place, then the version that
/// runs ranked below it. What the machine's hardware and the brake said of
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
    (manifest, text, signer): (Manifest, &str, String),
    today: Day,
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
    let undone = |error: &Error| refused(&esp, &manifest, (&devices, today), error);
    for ((part, device), path) in parts.into_iter().zip(&devices).zip(&paths) {
        part_written((device, path), &manifest, part, source).inspect_err(undone)?;
    }
    let uki = uki_staged(&esp, source, &manifest).inspect_err(undone)?;
    starts_its_system(&uki, &manifest).inspect_err(|error| {
        esp.unstaged(&manifest.version);
        undone(error);
    })?;
    // What proves the version once it runs, before its UKI is in place.
    esp.keep_manifest(&manifest.version, text)
        .map_err(Error::from)
        .inspect_err(|error| {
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
    let uki = esp
        .images_of_versions()?
        .into_iter()
        .find_map(|(of, path)| (of == version).then_some(path))
        .unwrap_or_default();
    let [system, _] = slot.links().map(|link| machine.link(&link));
    // Judged when it was written, and said then.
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

/// What a write that failed on `error` on `today` leaves: both partitions'
/// ends cleared, so that nothing takes what was written in part for a
/// system -- `atomos-init` believes a slot's verity partition's top block
/// alone, and none is left -- and a version whose bytes were not what it
/// was signed as noted, not to be fetched again. A disk that reads back
/// otherwise, or an address cut off, is no fault of the version's: it is
/// tried again, once it waited the longer the more often it failed
/// ([`Esp::waiting`]).
fn refused(
    esp: &Esp,
    manifest: &Manifest,
    (devices, today): (&[std::fs::File; 2], Day),
    error: &Error,
) {
    for device in devices {
        let _ = cleared(device);
    }
    if let Error::Unheld(_) | Error::RootHash { .. } | Error::Esp(crate::esp::Error::Unheld(_)) =
        error
    {
        let _ = esp.refuse(&manifest.version);
    } else {
        let _ = esp.failed_once_more(&manifest.version, today);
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
    device.settled()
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
    streamed(
        part.word(),
        held,
        &mut *asked(source, manifest, part)?,
        |bytes, at| device.store(bytes, at).map_err(failed("writing")),
        |source| Error::Asked {
            asked: request.file(),
            source,
        },
    )?;
    device.settled().map_err(failed("settling"))?;
    let mut hasher = atomos_cryptography::digest::Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    let mut at = 0u64;
    while at < held.bytes {
        let length = buffer
            .len()
            .min(usize::try_from(held.bytes - at).unwrap_or(usize::MAX));
        device
            .load(&mut buffer[..length], at)
            .map_err(failed("reading back"))?;
        hasher.update(&buffer[..length]);
        at += length as u64;
    }
    hash_held(part.word(), held, hasher.finish()).map_err(|_| Error::ReadBack {
        what: part.word(),
        path: path.to_path_buf(),
    })
}

/// Whether the UKI `uki` starts the system `manifest` names: the root hash
/// its signed command line carries.
///
/// # Errors
///
/// [`Error::RootHash`] where it names another, or none.
pub fn starts_its_system(uki: &[u8], manifest: &Manifest) -> Result<(), Error> {
    let said = crate::proof::named_root_hash(uki);
    if said == Some(manifest.root_hash) {
        return Ok(());
    }
    Err(Error::RootHash {
        said: said.map_or_else(|| "none".to_owned(), hex::encode),
        named: hex::encode(manifest.root_hash),
    })
}
