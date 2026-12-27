// SPDX-License-Identifier: Apache-2.0

//! The disks of a pool the machine is to create at its first start (Q-370,
//! §15's twelfth exception): which partitions are its members, whether each
//! is there, empty and the right size, and what `zpool create` is to be
//! given -- or why it is not to be created.
//!
//! `atomos-pools create <pool> <disks> <survives>
//! <internal|external>` is what the pool's creating unit runs at every
//! start: this crate decides ([`creation`]), and the program creates
//! through ZFS's libraries. A partition is a member of
//! the pool `data` only where the build or the installer marked it so -- the
//! GPT type [`MEMBER_TYPE`], atomos's own, and the name `data:<n>`, its
//! number among the pool's [`member`]s -- and listed it, by its partition
//! GUID, on the ESP ([`members`]) -- a GUID nobody foresees, as the build
//! derives it from the machine's own key and the installer draws it at
//! random -- and what carried its disk as it was marked, internal or
//! external. A GUID is no secret against whoever holds the disk, so a
//! member is taken only where it is carried as listed ([`atomos_hardware::transport::external`]) and
//! its GUID is on no other partition: a copy of it, on a stick or another
//! disk, refuses the pool, each partition named and none read. Whether a
//! member may be external at all -- on USB, an SD card, behind a port the
//! firmware calls external -- is the pool's configuration's, which the
//! image carries signed, and never the list's, which nothing signs: a pool
//! that does not say `external` refuses such a member, the reason named and
//! the partition never read, whatever the list says of it; one that does
//! takes it and says so at the journal's notice level. One marked
//! and not listed is named at its warning level and never read. A member is
//! taken only where it is empty. What becomes of the pool is one of three
//! ([`Creation`]):
//!
//! - recorded: the machine created the pool already, and keeps its GUID
//!   ([`record`]): nothing is done, and the import takes that pool from the
//!   members' devices and no other, each a listed member every look of the
//!   creation's takes, once no other partition carries the pool's labels of
//!   that GUID;
//! - made: no GUID is kept, and a member carries the pool, of its name and
//!   last had by this machine's host ID -- created here, the GUID not kept
//!   before the start ended -- whose GUID is kept now;
//! - create: every member is there and empty, and the pool is created on
//!   them, laid out as [`layout`] lays it out, and its GUID kept
//!   ([`kept`]) before it is imported.
//!
//! Anything else is said at the journal's error level and fails the unit:
//! a member missing once [`PATIENCE`] has passed -- a pool is never created
//! without one of its disks, degraded -- a member that holds anything but
//! this machine's own pool of that name, two partitions marked as one
//! member, a member too small or, in a mirror, of another size than the
//! rest, a machine without a host ID, or one whose ESP is not there to keep
//! the GUID on.
//!
//! `atomos-pools recorded <pool> <internal|external>` says the GUID kept
//! and the members' devices ([`importable`]), as a claim of the pool's asks
//! it -- a verb of its own, as an act's, so that no pool's name, `internal`
//! or `external` among them, reads as another question.
//!
//! The pool's units ask the program for an act ([`acts`]) -- its creation,
//! its import, by the GUID kept and from the members' devices
//! ([`importable`]) and from nothing else, the room its datasets keep, its
//! keys, its scrub, its trim, the check of its health and of its room --
//! which it does through ZFS's own libraries (`atomos-zfs`), never a shell
//! and never `zpool` or `zfs`. Those calls are the program's own crate,
//! `atomos-pools`: this library decides, and links no ZFS, so that the
//! build and the installer, which link it for its names and its list, link
//! none either -- nor need the sysroot ZFS's libraries are linked from,
//! which the build lays.
//!
//! The pool a creating unit asks for, `create data 2 1 internal`, and what
//! becomes of it as its members are seen: waited for while one is missing,
//! then created as the one mirror of both:
//!
//! ```
//! use atomos_pools_model::{Content, Pool, Seen, Verdict, verdict};
//! use atomos_zfs_model::vdev::{Top, Tree};
//!
//! let arguments = ["data", "2", "1", "internal"].map(str::to_owned);
//! let pool = Pool::of(&arguments)?;
//! assert_eq!((pool.disks, pool.survives, pool.external), (2, 1, false));
//! let empty = |number: u32, device: &str| Seen {
//!     number,
//!     device: device.to_owned(),
//!     bytes: 1 << 30,
//!     content: Content::Empty,
//! };
//! let hostid = 0x2a5f_0c11;
//! assert_eq!(
//!     verdict(&pool, hostid, &[empty(1, "vda4")]),
//!     Verdict::Waiting(vec![2])
//! );
//! assert_eq!(
//!     verdict(&pool, hostid, &[empty(1, "vda4"), empty(2, "vdb1")]),
//!     Verdict::Create(Tree {
//!         top: vec![Top::Mirror(vec![
//!             "/dev/vda4".to_owned(),
//!             "/dev/vdb1".to_owned(),
//!         ])],
//!     })
//! );
//! # Ok::<(), atomos_pools_model::Unasked>(())
//! ```
//!
//! ## Why it is a crate of its own
//!
//! It was `atomos-init`'s, which reads a GPT already to find the ESP. A
//! label's checksum is a SHA-256, and every hash atomos takes is OpenSSL's
//! (§4): PID 1 links the C library alone, which its initramfs carries, and
//! never OpenSSL. So the check is a program of its own, on the target side
//! (§5), linked against Debian's OpenSSL as the keyring is, and reading a
//! table's entries with `atomos-init`'s own reader. It runs no other program
//! (§3): what libblkid would say of a member, it says itself ([`signatures`]);
//! what `zpool` and `zfs` would do, it asks ZFS's libraries.
//!
//! ## A creation a crash cut short
//!
//! `zpool create` writes each member's labels first and commits the pool
//! once they are written. A machine that stops in between leaves labels of a
//! pool that never committed a transaction -- [`Content::Unfinished`] -- which
//! hold nothing, and which `zpool create` would refuse without `-f`, which
//! atomos never says, once their configuration was synced. They are the
//! trace of this machine's own creation, cut short, so they are cleared, the
//! four places ZFS keeps its labels written with noughts as `zpool
//! labelclear` writes them, and the pool created again. A member whose label
//! committed one is a pool ([`Content::Pool`]), never cleared; one that holds
//! anything else, never taken.
//!
//! Clearing fails closed, on two checks independent of each other. The first
//! is [`content`]'s: every one of the four places is noughts or a label as
//! `zpool create` writes it -- noughts where ZFS writes nothing, and its boot
//! environment, configuration and uberblock ring each with ZFS's embedded
//! checksum, which holds -- at least one is, and no uberblock in any is past
//! transaction group nought. The checksum is OpenZFS's for a label: the
//! SHA-256 of the block, its checksum's words replaced by the block's place
//! on the device, the digest OpenSSL's. The second is [`signatures`]': no
//! file system, encrypted volume, RAID member, swap area or partition table
//! of a format it knows is on the member, by its magic where libblkid looks
//! for it. Either finding anything else makes the member
//! [`Content::Other`], never cleared and never taken. The clearing is cut
//! short safely too: a marker of atomos's own first, then noughts, then the
//! marker gone, each step flushed, so that whatever a lost power leaves is
//! read as a creation cut short again ([`cleared`]).

#![forbid(unsafe_code)]

pub mod acts;
pub mod arc;
pub mod configuration;
mod creating;
mod labels;
pub mod members;
pub mod record;
pub mod signatures;
mod tables;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_hardware::redundancy::{self, Layout};
use atomos_zfs_model::vdev::Tree;

use configuration::Identity;
use tables::{Shown, shown};

pub use creating::{
    AskedAgain, Creation, LEAST_ASHIFT, MOST_ASHIFT, Uncommitted, Waiting, ashift, committed,
    creation, kept, layout, readied, uncommitted, unmarked, unreadied, waits_for,
};
pub use labels::{Content, LABEL, content, label_places};
pub use tables::{Entry, entry};

/// Where an image that creates pools carries this program, under its root.
pub const PROGRAM: &str = "usr/lib/atomos/atomos-pools";

/// The GPT type of a partition that is a member of an atomos pool, created
/// on the machine at its first start (Q-370): atomos's own, drawn once.
pub const MEMBER_TYPE: &str = "a9bfc33b-a71f-4296-b2bf-445dbabb14dc";

/// [`MEMBER_TYPE`] in the order a GPT stores it: its first three groups
/// backwards.
pub const MEMBER_TYPE_STORED: [u8; 16] = [
    0x3b, 0xc3, 0xbf, 0xa9, 0x1f, 0xa7, 0x96, 0x42, 0xb2, 0xbf, 0x44, 0x5d, 0xba, 0xbb, 0x14, 0xdc,
];

/// The longest name of a pool whose members' names a GPT entry holds: an
/// entry holds 36 characters, and a member's name is the pool's, a colon and
/// its number, at most two digits.
pub const LONGEST_POOL: usize = 32;

/// The least a member may be, in bytes: what `zpool create` takes at the
/// least, `SPA_MINDEVSIZE`.
pub const SMALLEST: u64 = 64 << 20;

/// How far apart the members of a mirror or a RAIDZ may be in size, in
/// bytes: `zpool create` refuses such a device of disks further apart than
/// that without `-f` (`ZPOOL_FUZZ`).
pub const MEMBERS_APART: u64 = 16 << 20;

/// How often the members are looked for while they are waited for.
pub const AGAIN: Duration = Duration::from_secs(1);

/// How long the members are waited for: what a disk takes to appear, with
/// room -- the import's own patience for a pool it does not see.
pub const PATIENCE: Duration = Duration::from_mins(1);

/// The name of the `number`th member of the pool `pool`, counted from one:
/// what the build and the installer write as its partition's name.
#[must_use]
pub fn member(pool: &str, number: u32) -> String {
    format!("{pool}:{number}")
}

/// The pool and the number a partition's name says it is a member of, or
/// nothing for a name that is no member's.
#[must_use]
pub fn member_of(name: &str) -> Option<(&str, u32)> {
    let (pool, number) = name.rsplit_once(':')?;
    let number: u32 = number.parse().ok().filter(|number| *number > 0)?;
    (!pool.is_empty() && number.to_string().len() == name.len() - pool.len() - 1)
        .then_some((pool, number))
}

/// The pool asked about: its name, how many disks it is to have, how many
/// of them it survives, and whether its members may be on disks anybody can
/// take out -- as its creating unit gives them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pool {
    /// Its name.
    pub name: String,
    /// How many members it has.
    pub disks: u32,
    /// How many of its disks it may lose and keep its data: the layout of
    /// its members ([`Layout`]).
    pub survives: u8,
    /// Whether its members may be on disks anybody can take out: the
    /// configuration's `external`, which the image carries signed (Q-370),
    /// and never the list on the ESP, which nothing signs.
    pub external: bool,
}

/// Whether a pool's members may be on disks anybody can take out, as a unit
/// says it: `external`, or `internal`, the machine's own alone.
fn carried(word: &str) -> Option<bool> {
    match word {
        "external" => Some(true),
        "internal" => Some(false),
        _ => None,
    }
}

/// The arguments a unit gives, not as the program takes them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "asked {0:?}; the ARC's most is written by `arc`, and an act is asked for, as the crate's \
     page names each -- the pool created at the first start as `create <name> <disks> \
     <survives> <internal|external>`, the name at most 32 characters, between 1 and 64 disks \
     and surviving from none to one less than its disks, three at most -- or the GUID kept, \
     as `recorded <name> <internal|external>`"
)]
pub struct Unasked(pub Vec<String>);

/// What a claim of the pool's asks: the GUID kept for the pool of this
/// name, and the members its import may take, whether its members may be
/// on disks anybody can take out ([`importable`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The pool's name.
    pub pool: String,
    /// Whether its members may be on disks anybody can take out.
    pub external: bool,
}

/// The verb of the question a claim asks: the GUID kept and the members'
/// devices ([`Asked`]).
pub const RECORDED: &str = "recorded";

/// The word of the ARC's unit: the most the ARC holds written ([`arc`]).
pub const ARC: &str = "arc";

/// The directory under `/run` of the unit that imports the pool `pool`
/// (`RuntimeDirectory=`): its own, root's, made as it first starts and kept
/// until the machine stops (`RuntimeDirectoryPreserve=yes`), so that an
/// import run again within the boot knows it is not the boot's first.
#[must_use]
pub fn import_directory(pool: &str) -> String {
    format!("atomos-pool-import-{pool}")
}

/// The mark that the pool `pool` was created at this start, under `/run`
/// ([`import_directory`]): an empty file the boot's first import leaves
/// where this kernel created the pool and has held it since -- its initial
/// load time zero, which ZFS sets at every load and never at a creation --
/// and nowhere else ([`created_marked`]). What is made at the start that
/// creates its pool alone -- the device vault (decision 0033 as amended
/// 2026-12-27) -- is conditioned on it (`ConditionPathExists=`). The one
/// name both read.
#[must_use]
pub fn created_mark(pool: &str) -> String {
    format!("{}/created", import_directory(pool))
}

/// What an import leaves in its directory beside [`created_mark`]: that the
/// boot's first import of the pool began. Read by the import alone.
const IMPORTED: &str = "imported";

/// Whether this import of the pool `pool` on `machine` is the boot's first:
/// its word laid in the import's directory as it begins, where none is
/// there yet. Every later one -- an import run again within the boot --
/// takes the mark of [`created_mark`] away first, before anything else it
/// does, so that it is never left by any import but the first, whatever
/// becomes of a later one. Where the word cannot be laid, the import is
/// not taken for the first: nothing is ever taken for created that is not
/// known to be.
///
/// # Errors
///
/// Where the import's directory cannot be written, or the mark not taken
/// away.
pub fn first_import(machine: &Machine, pool: &str) -> Result<bool, std::io::Error> {
    let directory = machine.run.join(import_directory(pool));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(IMPORTED))
    {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            match std::fs::remove_file(machine.run.join(created_mark(pool))) {
                Ok(()) => Ok(false),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

/// The mark of [`created_mark`] laid on `machine` by the boot's first
/// import of the pool `pool` ([`first_import`]), once it is imported,
/// where `loaded` is false -- this kernel created the pool, at this start,
/// and did not load it from its disks; whether it is laid. A first import
/// that ends before it got here lays none.
///
/// # Errors
///
/// Where the mark cannot be written.
pub fn created_marked(machine: &Machine, pool: &str, loaded: bool) -> Result<bool, std::io::Error> {
    if loaded {
        return Ok(false);
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(machine.run.join(created_mark(pool)))?;
    Ok(true)
}

/// Whether `name` is a pool's that a member's name can hold.
fn named(name: &str) -> bool {
    !name.is_empty() && name.len() <= LONGEST_POOL && !name.contains(':')
}

impl Asked {
    /// What `arguments` -- the program's, after its name -- ask, where they
    /// ask the claim's question.
    ///
    /// # Errors
    ///
    /// [`Unasked`] for arguments that ask nothing of it.
    pub fn of(arguments: &[String]) -> Result<Self, Unasked> {
        match arguments {
            [verb, name, on] if verb == RECORDED && named(name) => carried(on)
                .map(|external| Self {
                    pool: name.clone(),
                    external,
                })
                .ok_or_else(|| Unasked(arguments.to_vec())),
            _ => Err(Unasked(arguments.to_vec())),
        }
    }
}

impl Pool {
    /// The pool `arguments` -- the program's, after its name -- ask about.
    ///
    /// # Errors
    ///
    /// [`Unasked`] for arguments that ask about no pool.
    pub fn of(arguments: &[String]) -> Result<Self, Unasked> {
        let unasked = || Unasked(arguments.to_vec());
        let [name, disks, survives, on] = arguments else {
            return Err(unasked());
        };
        let external = carried(on).ok_or_else(unasked)?;
        let disks: u32 = disks.parse().map_err(|_| unasked())?;
        let survives: u8 = survives
            .parse()
            .ok()
            .filter(|number: &u8| number.to_string() == *survives)
            .ok_or_else(unasked)?;
        if !named(name) || !(1..=64).contains(&disks) || survives > redundancy::most(disks) {
            return Err(unasked());
        }
        Ok(Self {
            name: name.clone(),
            disks,
            survives,
            external,
        })
    }
}

/// A partition marked as a member of the pool that the list on the ESP
/// does not name ([`members`]). Named, never looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passed {
    /// The member it is marked as.
    pub number: u32,
    /// Its device, as `/dev` names it.
    pub device: String,
}

impl Passed {
    /// What the journal is told of it, of the pool `pool`.
    #[must_use]
    pub fn said(&self, pool: &str) -> String {
        format!(
            "/dev/{} is marked as the member {} of the pool {pool}, and it is not on the list \
             of this machine's members on its ESP: it is never a member -- a pool is created on \
             and imported from the partitions atomos gave the machine alone, never one anybody \
             can put in",
            self.device, self.number
        )
    }
}

/// A member of the pool whose disk is one anybody can put in or take out
/// ([`atomos_hardware::transport::external`]), of a pool that says `external`: taken, as the list on
/// the ESP names it, and said, as a machine whose pool is on a disk on USB
/// is one somebody may carry its pool away from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transported {
    /// The member it is.
    pub number: u32,
    /// Its device, as `/dev` names it.
    pub device: String,
    /// What carries its disk, as [`atomos_hardware::transport::external`] says it.
    pub how: &'static str,
}

impl Transported {
    /// What the journal is told of it, of the pool `pool`.
    #[must_use]
    pub fn said(&self, pool: &str) -> String {
        format!(
            "/dev/{} is the member {} of the pool {pool}, and {}: it is taken as the list on \
             the ESP names it",
            self.device, self.number, self.how
        )
    }
}

/// What the journal is told besides the answer, each once.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Noticed {
    /// At the warning level: each partition marked as a member and passed
    /// over ([`Passed`]).
    pub passed: BTreeSet<String>,
    /// At the notice level: each member on a disk anybody can put in or take
    /// out ([`Transported`]).
    pub transported: BTreeSet<String>,
}

/// What the machine shows of the pool's members: those it may take, with
/// what each holds, and which of them are on a disk anybody can put in or
/// take out; those it passes over; and why a listed partition is not what
/// the list says it is, which refuses the pool.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Found {
    /// The listed partitions, of the type and the name the list says.
    pub members: Vec<Seen>,
    /// Those of them on a disk anybody can put in or take out.
    pub transported: Vec<Transported>,
    /// The partitions passed over, never read.
    pub passed: Vec<Passed>,
    /// Each listed partition whose table says another type or name.
    pub unlike: Vec<String>,
}

/// A member of the pool, as it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Its number among the pool's members.
    pub number: u32,
    /// Its device, as `/dev` names it: `vdb1`.
    pub device: String,
    /// How large it is, in bytes.
    pub bytes: u64,
    /// What it holds.
    pub content: Content,
}

/// What is to become of the pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// A member carries the pool already, of its name and this machine's
    /// host ID: the import's to take, by this GUID.
    Made(u64),
    /// Every member is there and empty: created, laid out as this.
    Create(Tree),
    /// Not every member is there yet.
    Waiting(Vec<u32>),
    /// Never to be created as it is, and why.
    Refused(String),
}

/// What is to become of `pool`, its members `seen` as they are now, on the
/// machine of the host ID `hostid`: made only where every member that holds
/// a pool holds this one -- of its name, last had by this machine, one GUID.
#[must_use]
pub fn verdict(pool: &Pool, hostid: u32, seen: &[Seen]) -> Verdict {
    let name = &pool.name;
    let pools: Vec<(&Seen, &Identity)> = seen
        .iter()
        .filter_map(|one| match &one.content {
            Content::Pool(identity) => Some((one, identity)),
            _ => None,
        })
        .collect();
    if let Some((_, first)) = pools.first() {
        let ours = Some(u64::from(hostid));
        if let Some((foreign, identity)) = pools
            .iter()
            .find(|(_, identity)| identity.name != *name || identity.hostid != ours)
        {
            let whose = match identity.hostid {
                Some(theirs) if Some(theirs) == ours => "this machine had last".to_owned(),
                Some(theirs) => format!(
                    "the machine of the host ID {theirs:08x} had last, not this one, \
                     {hostid:08x}"
                ),
                None => "a machine without a host ID had last".to_owned(),
            };
            return Verdict::Refused(format!(
                "/dev/{} is marked as the member {} of the pool {name}, and holds the pool {}, \
                 which {whose}: it is never imported nor written over -- a pool is this \
                 machine's only where it created it",
                foreign.device, foreign.number, identity.name
            ));
        }
        if let Some((other, identity)) = pools.iter().find(|(_, one)| one.guid != first.guid) {
            return Verdict::Refused(format!(
                "/dev/{} holds the pool {name} with the GUID {}, and another member with {}: \
                 which is meant is a person's to say",
                other.device, identity.guid, first.guid
            ));
        }
        return Verdict::Made(first.guid);
    }
    if let Some((other, format)) = seen.iter().find_map(|one| match one.content {
        Content::Other(format) => Some((one, format)),
        _ => None,
    }) {
        return Verdict::Refused(format!(
            "/dev/{} is marked as the member {} of the pool {name}, and holds {}: it is never \
             written over -- empty it, and the machine creates the pool at its next start",
            other.device,
            other.number,
            format.map_or_else(
                || "something that is no pool".to_owned(),
                |format| format!("{format}, by its signature")
            )
        ));
    }
    if let Some(small) = seen.iter().find(|one| one.bytes < SMALLEST) {
        return Verdict::Refused(format!(
            "/dev/{} is {} bytes, and a member of the pool {name} is {SMALLEST} at least",
            small.device, small.bytes
        ));
    }
    let mut members: Vec<&Seen> = Vec::new();
    for number in 1..=pool.disks {
        let marked: Vec<&Seen> = seen.iter().filter(|one| one.number == number).collect();
        if let [first, second, ..] = marked[..] {
            return Verdict::Refused(format!(
                "/dev/{} and /dev/{} are both marked as the member {number} of the pool {name}: \
                 which disk is meant is a person's to say",
                first.device, second.device
            ));
        }
        members.extend(marked);
    }
    let missing: Vec<u32> = (1..=pool.disks)
        .filter(|number| !members.iter().any(|one| one.number == *number))
        .collect();
    if !missing.is_empty() {
        return Verdict::Waiting(missing);
    }
    let (least, most) = members.iter().fold((u64::MAX, 0), |(least, most), one| {
        (least.min(one.bytes), most.max(one.bytes))
    });
    let laid = Layout::of(pool.disks, pool.survives);
    if laid.survives() > 0 && most - least > MEMBERS_APART {
        return Verdict::Refused(format!(
            "the members of the pool {name}, {}, are {least} to {most} bytes, and the disks of \
             a mirror or a RAIDZ are {MEMBERS_APART} bytes apart at most",
            laid.said()
        ));
    }
    let devices: Vec<String> = members
        .iter()
        .map(|one| format!("/dev/{}", one.device))
        .collect();
    Verdict::Create(layout(&devices, laid))
}

/// Where the machine shows its disks -- the kernel's block devices, and the
/// devices' own files -- its host ID, and where it keeps the GUID of each
/// pool it created.
#[derive(Debug, Clone)]
pub struct Machine {
    /// `/sys/class/block`.
    pub block: PathBuf,
    /// `/dev`.
    pub dev: PathBuf,
    /// `/etc/hostid`, which `atomos-init` writes at every start, of the
    /// machine's ID, and which ZFS writes into every label of a pool the
    /// machine creates or imports.
    pub hostid: PathBuf,
    /// [`record::FILE`].
    pub record: PathBuf,
    /// [`members::FILE`].
    pub members: PathBuf,
    /// [`arc::SHARE`].
    pub arc_share: PathBuf,
    /// [`arc::PARAMETER`].
    pub arc_parameter: PathBuf,
    /// `/run`, where the import leaves the mark of a pool created at this
    /// start ([`created_mark`]).
    pub run: PathBuf,
}

impl Machine {
    /// The machine this runs on.
    #[must_use]
    pub fn this() -> Self {
        Self {
            block: PathBuf::from("/sys/class/block"),
            dev: PathBuf::from("/dev"),
            hostid: PathBuf::from("/etc/hostid"),
            record: PathBuf::from(record::FILE),
            members: PathBuf::from(members::FILE),
            arc_share: PathBuf::from(arc::SHARE),
            arc_parameter: PathBuf::from(arc::PARAMETER),
            run: PathBuf::from("/run"),
        }
    }
}

/// The host ID of `machine`, which ZFS's module reads from the same file:
/// whose a pool found on its devices is, as the import asks it.
///
/// # Errors
///
/// [`Unanswered::NoHostId`].
pub fn hostid(machine: &Machine) -> Result<u32, Unanswered> {
    hostid_in(&machine.hostid).ok_or_else(|| Unanswered::NoHostId {
        path: machine.hostid.clone(),
    })
}

/// The host ID in the file at `path`, as `gethostid(3)` reads it: four
/// bytes in the machine's own order. Nothing for a file that is not there,
/// not four bytes, or nought.
fn hostid_in(path: &Path) -> Option<u32> {
    let bytes: [u8; 4] = std::fs::read(path).ok()?.try_into().ok()?;
    Some(u32::from_ne_bytes(bytes)).filter(|hostid| *hostid != 0)
}

/// Why the disks could not be looked at.
#[derive(Debug, thiserror::Error)]
#[error("{}", path.display())]
pub struct Unread {
    /// What could not be read or written.
    pub path: PathBuf,
    /// What the system said.
    #[source]
    pub source: std::io::Error,
}

/// `path`'s error, as [`Unread`].
fn at(path: &Path) -> impl FnOnce(std::io::Error) -> Unread + '_ {
    move |source| Unread {
        path: path.to_owned(),
        source,
    }
}

/// A small file of sysfs, as a number.
fn number_in(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Why `pool` is neither created nor imported, where a GUID `listed` gives
/// one of its members is on more than one partition `shown`: one of them is
/// a copy, and none is picked -- each named.
fn copied(shown: &[Shown], pool: &str, listed: &[members::Listed]) -> Option<String> {
    listed.iter().find_map(|one| {
        let carrying: Vec<String> = shown
            .iter()
            .filter(|partition| partition.entry.partition == one.partition)
            .map(|partition| format!("/dev/{}", partition.name))
            .collect();
        (carrying.len() > 1).then(|| {
            format!(
                "the GUID listed for the member {} of the pool {pool} is on {}: one of them is a \
                 copy, and the pool is neither created nor imported on either -- which is the \
                 machine's is a person's to say",
                one.number,
                carrying.join(" and ")
            )
        })
    })
}

/// The members of `pool` the machine shows now, `listed` the members the
/// list on its ESP gives the pool: every partition whose GUID is listed,
/// whose GPT entry has [`MEMBER_TYPE`] and the [`member`]'s name the list
/// says, on a disk carried as the list says ([`atomos_hardware::transport::external`]), with what it
/// holds -- and of those, each on a disk anybody can put in or take out.
/// Passed over, never read: a partition marked as one of the pool's and not
/// listed. And each listed partition whose type, name or transport is other
/// than the list says, one on a disk anybody can take out of a pool that
/// does not say `external` ([`Pool::external`]), and a listed GUID on more
/// than one partition, which refuse the pool, the partitions never read.
///
/// # Errors
///
/// [`Unread`] for a disk or a partition that is there and cannot be read.
pub fn seen(machine: &Machine, pool: &Pool, listed: &[members::Listed]) -> Result<Found, Unread> {
    checked(machine, (&pool.name, pool.external), listed)
}

/// [`seen`], of the pool named `pool`, whose members may be on disks anybody
/// can take out where it is `external`: the creation's look at the members,
/// and the import's.
fn checked(
    machine: &Machine,
    (pool, external): (&str, bool),
    listed: &[members::Listed],
) -> Result<Found, Unread> {
    let mut found = Found::default();
    let shown = shown(machine)?;
    if let Some(why) = copied(&shown, pool, listed) {
        found.unlike.push(why);
        return Ok(found);
    }
    for Shown {
        name,
        here,
        disk,
        entry: marked,
    } in shown
    {
        let marked_as = member_of(&marked.name)
            .filter(|(named, _)| *named == pool)
            .map(|(_, number)| number)
            .filter(|_| marked.kind == MEMBER_TYPE_STORED);
        let on_the_list = listed.iter().find(|one| one.partition == marked.partition);
        let (member, recorded) = match (on_the_list, marked_as) {
            (None, None) => continue,
            (None, Some(number)) => {
                found.passed.push(Passed {
                    number,
                    device: name,
                });
                continue;
            }
            (Some(one), Some(marked)) if marked == one.number => (one.number, one.transport),
            (Some(one), _) => {
                found.unlike.push(format!(
                    "/dev/{name} is listed as the member {} of the pool {}, and its table \
                     says it is {}, named {:?}: a member is of atomos's member type and named \
                     {} -- which is meant is a person's to say",
                    one.number,
                    pool,
                    if marked.kind == MEMBER_TYPE_STORED {
                        "of atomos's member type"
                    } else {
                        "of another type"
                    },
                    marked.name,
                    member(pool, one.number)
                ));
                continue;
            }
        };
        let how = atomos_hardware::transport::external(&here, &machine.block.join(&disk));
        if let Some(how) = how.filter(|_| !external) {
            found.unlike.push(foreign(&name, (pool, member), how));
            continue;
        }
        let carried = if how.is_some() {
            members::Transport::External
        } else {
            members::Transport::Internal
        };
        if carried != recorded {
            found.unlike.push(format!(
                "/dev/{name} is listed as the member {member} of the pool {} on a disk {}, and \
                 is found on one {}: a copy of a member's GUID on another disk is no member, \
                 and it is never read -- which is meant is a person's to say",
                pool,
                recorded.word(),
                carried.word()
            ));
            continue;
        }
        if let Some(how) = how {
            found.transported.push(Transported {
                number: member,
                device: name.clone(),
                how,
            });
        }
        // Its size, in the 512-byte sectors sysfs counts in whatever the
        // disk's blocks.
        let bytes = number_in(&here.join("size")).unwrap_or(0) * 512;
        let content = content_of(&machine.dev.join(&name), bytes)?;
        found.members.push(Seen {
            number: member,
            device: name,
            bytes,
            content,
        });
    }
    Ok(found)
}

/// Why `/dev/<name>`, listed as the `member` of the pool `pool`, is never
/// read: `how` it is carried, on a disk anybody can take out, and the pool's
/// configuration does not say `external` -- what the image carries signed,
/// whatever the list on the ESP, which nothing signs, says of it (Q-370).
fn foreign(name: &str, (pool, member): (&str, u32), how: &str) -> String {
    format!(
        "/dev/{name} is listed as the member {member} of the pool {pool}, and {how}: the pool's \
         configuration, which the image carries signed, keeps its members on the machine's own \
         disks, whatever the list on the ESP says -- it is never read; a pool whose disks may be \
         ones anybody can take out says external: true"
    )
}

/// What the partition at `device`, of `bytes`, holds: where ZFS keeps its
/// labels, and -- but for a pool, which is never written -- what
/// [`signatures`] find on it, anything they do making it something else.
fn content_of(device: &Path, bytes: u64) -> Result<Content, Unread> {
    if label_places(bytes).is_none() {
        // Too small to hold a pool, which the verdict says.
        return Ok(Content::Empty);
    }
    let content = labels::on(device, bytes)?;
    if matches!(content, Content::Pool(_)) {
        return Ok(content);
    }
    let mut file = std::fs::File::open(device).map_err(at(device))?;
    let format = signatures::on(&mut file, bytes).map_err(at(device))?;
    Ok(format.map_or(content, |format| Content::Other(Some(format))))
}

/// The labels of each member in `seen` that a creation cut short left --
/// [`Content::Unfinished`] -- cleared, in the steps of
/// `labels::clearing`, the device flushed after each, so that a power
/// lost during it leaves what the next start clears again. Each such member
/// is empty after.
///
/// # Errors
///
/// [`Unread`] for a device that could not be written.
pub fn cleared(machine: &Machine, seen: &mut [Seen]) -> Result<(), Unread> {
    for one in seen
        .iter_mut()
        .filter(|one| one.content == Content::Unfinished)
    {
        let places = label_places(one.bytes).unwrap_or_default();
        labels::written(
            &machine.dev.join(&one.device),
            labels::Holding::Unfinished,
            &labels::clearing(places),
        )?;
        one.content = Content::Empty;
    }
    Ok(())
}

/// What became of the pool, once nothing is waited for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decided {
    /// A member carries the pool already, this machine's, of this GUID.
    Made(u64),
    /// Created, laid out as this.
    Create(Tree),
    /// Not created, and why.
    Refused(String),
    /// Not created yet: the unit was asked to stop while a member was
    /// waited for, and nothing was written.
    Stopped,
}

/// The list on the ESP names no member of a number the pool has.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the list of this machine's members on its ESP names no {member} -- a pool is created on the \
     partitions atomos gave the machine alone: write the disk again, or let the installer"
)]
pub struct Unlisted {
    /// The member's name, [`member`]'s.
    pub member: String,
}

/// What `listed` -- the list on the ESP -- gives the members of `pool`.
///
/// # Errors
///
/// [`Unlisted`], naming the first member of a number the pool has that the
/// list does not name: a pool is created on listed partitions alone.
pub fn listed_for(
    pool: &Pool,
    listed: &[members::Listed],
) -> Result<Vec<members::Listed>, Unlisted> {
    let ours: Vec<members::Listed> = listed
        .iter()
        .filter(|one| one.pool == pool.name)
        .cloned()
        .collect();
    match (1..=pool.disks).find(|number| !ours.iter().any(|one| one.number == *number)) {
        Some(number) => Err(Unlisted {
            member: member(&pool.name, number),
        }),
        None => Ok(ours),
    }
}

/// What is to become of `pool` on `machine`, of the host ID `hostid`, its
/// members the partitions `listed` gives: looked at once a second until each
/// is there, or one carries the pool, or `until` -- what a creation cut
/// short left cleared, and every member marked, before it is created; a
/// pool made, its members' markers taken away before its GUID is kept. A member still missing then is a
/// refusal: never created degraded; and where `waiting`, handed the
/// numbers of the members waited for once a round and never while anything
/// is written ([`waits_for`] says them), says the unit is to stop, the wait
/// ends with nothing written; and so is a listed partition that is
/// not what the list says. What is passed over, and each member on a disk
/// anybody can put in or take out, is put in `noticed`, once each.
///
/// # Errors
///
/// [`Unread`] for a disk that could not be read, or a label not cleared.
pub fn decided(
    machine: &Machine,
    (pool, hostid, listed): (&Pool, u32, &[members::Listed]),
    (until, waiting): (Instant, Waiting<'_>),
    noticed: &mut Noticed,
) -> Result<Decided, Unread> {
    loop {
        let found = seen(machine, pool, listed)?;
        noticed
            .passed
            .extend(found.passed.iter().map(|one| one.said(&pool.name)));
        noticed
            .transported
            .extend(found.transported.iter().map(|one| one.said(&pool.name)));
        if let Some(why) = found.unlike.into_iter().next() {
            return Ok(Decided::Refused(why));
        }
        let mut seen = found.members;
        match verdict(pool, hostid, &seen) {
            Verdict::Waiting(missing) if waiting(&missing) => return Ok(Decided::Stopped),
            Verdict::Waiting(missing) if Instant::now() >= until => {
                let numbers: Vec<String> = missing.iter().map(u32::to_string).collect();
                return Ok(Decided::Refused(format!(
                    "the member {} of the pool {} is on no disk this machine has, and a pool is \
                     never created without one: put in the disk marked {}",
                    numbers.join(", "),
                    pool.name,
                    member(&pool.name, missing[0])
                )));
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of the disks for the pool's missing members; the event would be \
                          the kernel's uevent of a block device added, on NETLINK_KOBJECT_UEVENT"
            )]
            Verdict::Waiting(_) => std::thread::sleep(AGAIN),
            Verdict::Create(layout) => {
                cleared(machine, &mut seen)?;
                labels::each(machine, &seen, (labels::Holding::Nothing, labels::marking))?;
                return Ok(Decided::Create(layout));
            }
            Verdict::Made(guid) => {
                labels::each(
                    machine,
                    &seen,
                    (labels::Holding::Markers, labels::unmarking),
                )?;
                return Ok(Decided::Made(guid));
            }
            Verdict::Refused(why) => return Ok(Decided::Refused(why)),
        }
    }
}

/// Why the program says nothing on its standard output, and fails.
#[derive(Debug, thiserror::Error)]
pub enum Unanswered {
    /// The arguments ask about no pool.
    #[error(transparent)]
    Unasked(#[from] Unasked),
    /// The pool is not to be created as it is, and why.
    #[error("{0}")]
    Refused(String),
    /// Its disks could not be read, or a label not cleared.
    #[error("the disks of the pool {pool} could not be read")]
    Unread {
        /// The pool.
        pool: String,
        /// What could not be read.
        #[source]
        source: Unread,
    },
    /// The GUIDs kept could not be read, or the pool's not kept.
    #[error("the GUIDs of the pools this machine created are not read or kept")]
    Unrecorded(#[from] record::Unrecorded),
    /// The machine has no host ID.
    #[error(
        "this machine has no host ID in {}, which tells its own pool from another's: none is \
         created or taken without it",
        path.display()
    )]
    NoHostId {
        /// Where it is read.
        path: PathBuf,
    },
    /// The list of its members is not on the ESP.
    #[error(
        "{} is not there: the machine was not given the list of the partitions it may create \
         its pools on, and creates none -- write the image to its disks again",
        path.display()
    )]
    NoList {
        /// Where it is read.
        path: PathBuf,
    },
    /// The list could not be read.
    #[error("{}", path.display())]
    ListUnread {
        /// Where it is read.
        path: PathBuf,
        /// What the system said.
        source: std::io::Error,
    },
    /// The list holds a line that is no member's.
    #[error("{} lists no members a pool is created on", path.display())]
    ListMalformed {
        /// Where it is read.
        path: PathBuf,
        /// The line.
        source: members::Malformed,
    },
    /// The list names no member of a number the pool has.
    #[error(transparent)]
    Unlisted(#[from] Unlisted),
    /// The import was asked for a pool the machine never created.
    #[error(
        "the pool {pool} is not among the pools this machine created, in {}: none of that name \
         is imported",
        path.display()
    )]
    Unknown {
        /// The pool.
        pool: String,
        /// The record.
        path: PathBuf,
    },
    /// The ARC's most was not written: it keeps OpenZFS's own.
    #[error("the ARC's most is OpenZFS's own")]
    Arc(#[from] arc::Unlimited),
}

/// What the program says, asked `arguments` -- the claim's question
/// ([`Asked`]): `recorded <guid> <device>...`, the GUID kept and the
/// members' devices ([`importable`]).
///
/// # Errors
///
/// [`Unanswered`], for the journal's error level: the arguments ask nothing
/// of it, the ARC's most could not be written ([`arc`]), or [`importable`]'s.
pub fn answered(arguments: &[String], machine: &Machine) -> Result<String, Unanswered> {
    if arguments == [ARC] {
        return arc::here(&machine.arc_share, &machine.arc_parameter)
            .map(|arc| arc.to_string())
            .map_err(Unanswered::from);
    }
    let asked = Asked::of(arguments)?;
    importable(machine, (&asked.pool, asked.external))
        .map(|(guid, devices)| recorded(guid, &devices))
}

/// The list of the members on `machine`'s ESP.
///
/// # Errors
///
/// [`Unanswered::NoList`], [`Unanswered::ListUnread`] or
/// [`Unanswered::ListMalformed`].
fn list(machine: &Machine) -> Result<Vec<members::Listed>, Unanswered> {
    let path = machine.members.clone();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Unanswered::NoList { path });
        }
        Err(source) => return Err(Unanswered::ListUnread { path, source }),
    };
    members::read(&text).map_err(|source| Unanswered::ListMalformed { path, source })
}

/// The GUID kept for the pool `pool`, which the machine created it with,
/// and the members its import may take, by their devices -- `/dev/<name>`,
/// each a partition the list on the ESP gives the pool and every look of
/// the creation's takes, where no other partition carries the pool's labels
/// of that GUID: what the import asks again each time a disk comes or goes.
///
/// # Errors
///
/// [`Unanswered::Unknown`] for a pool the machine never created;
/// [`Unanswered::Unrecorded`] where the GUIDs kept cannot be read;
/// [`Unanswered::Refused`], naming what the creation would refuse or the
/// partition that carries the pool beside its members; the list's errors;
/// or [`Unanswered::Unread`], for a member, or any partition, whose labels
/// cannot be read.
pub fn importable(
    machine: &Machine,
    (pool, external): (&str, bool),
) -> Result<(u64, Vec<String>), Unanswered> {
    let Some(guid) = record::recorded(&machine.record, pool)? else {
        return Err(Unanswered::Unknown {
            pool: pool.to_owned(),
            path: machine.record.clone(),
        });
    };
    takeable(machine, (pool, external), guid).map(|devices| (guid, devices))
}

/// The members of the pool `pool` that its import may take, by their
/// devices -- `/dev/<name>`, each a partition the list on `machine`'s ESP
/// gives the pool and every look of the creation's ([`seen`]) takes, which
/// the import hands ZFS one by one, so that it looks at no other -- where no partition but those carries the pool's labels of the
/// GUID `guid` kept for it ([`labels::elsewhere`]). None where no member is there
/// yet: the import waits, and never looks anywhere else.
///
/// # Errors
///
/// [`Unanswered::Refused`], naming what the creation would refuse or the
/// partition that carries the pool beside its members; the list's errors
/// ([`list`]); or [`Unanswered::Unread`], for a member, or any partition,
/// whose labels cannot be read -- never taken as one that holds none.
fn takeable(
    machine: &Machine,
    (pool, external): (&str, bool),
    guid: u64,
) -> Result<Vec<String>, Unanswered> {
    let listed: Vec<members::Listed> = list(machine)?
        .into_iter()
        .filter(|one| one.pool == pool)
        .collect();
    let unread = |source| Unanswered::Unread {
        pool: pool.to_owned(),
        source,
    };
    let found = checked(machine, (pool, external), &listed).map_err(unread)?;
    if let Some(why) = found.unlike.into_iter().next() {
        return Err(Unanswered::Refused(why));
    }
    let devices: Vec<String> = found.members.into_iter().map(|one| one.device).collect();
    if let Some(why) = labels::elsewhere(machine, (pool, guid), &devices).map_err(unread)? {
        return Err(Unanswered::Refused(why));
    }
    Ok(devices
        .iter()
        .map(|device| format!("/dev/{device}"))
        .collect())
}

/// The creating unit's answer for a pool created already: the GUID kept,
/// and the devices it is taken from.
fn recorded(guid: u64, devices: &[String]) -> String {
    std::iter::once(format!("recorded {guid}"))
        .chain(devices.iter().cloned())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests;
