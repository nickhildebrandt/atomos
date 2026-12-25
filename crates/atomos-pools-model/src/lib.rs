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
    AskedAgain, Creation, LEAST_ASHIFT, Uncommitted, Waiting, ashift, committed, creation, kept,
    layout, uncommitted, unmarked, waits_for,
};
pub use labels::{Content, LABEL, content, label_places};
pub use tables::{Entry, entry};

/// Where an image that creates pools carries this program, under its root:
/// what `atomos-init` looks for before it mounts the ESP for the running
/// machine at `/efi`, where the GUIDs are kept ([`record`]).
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
    "asked {0:?}; an act is asked for, as the crate's page names each -- the pool created \
     at the first start as `create <name> <disks> <survives> <internal|external>`, \
     the name at most 32 characters, between 1 and 64 disks and surviving from none to \
     one less than its disks, three at most -- or the GUID kept, as \
     `recorded <name> <internal|external>`"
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
        labels::written(&machine.dev.join(&one.device), &labels::clearing(places))?;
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
                labels::each(machine, &seen, labels::marking)?;
                return Ok(Decided::Create(layout));
            }
            Verdict::Made(guid) => {
                labels::each(machine, &seen, labels::unmarking)?;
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
}

/// What the program says, asked `arguments` -- the claim's question
/// ([`Asked`]): `recorded <guid> <device>...`, the GUID kept and the
/// members' devices ([`importable`]).
///
/// # Errors
///
/// [`Unanswered`], for the journal's error level: the arguments ask nothing
/// of it, or [`importable`]'s.
pub fn answered(arguments: &[String], machine: &Machine) -> Result<String, Unanswered> {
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
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::time::Instant;

    use atomos_hardware::redundancy::Layout;
    use atomos_journal::Priority;
    use atomos_zfs_model::vdev::{Top, Tree};

    use super::configuration::Identity;
    use super::{
        AGAIN, Content, Creation, Decided, Entry, LABEL, MEMBER_TYPE, MEMBER_TYPE_STORED, Machine,
        Passed, Pool, Seen, Unanswered, Unasked, Verdict, content, entry, label_places, layout,
        member, member_of, verdict,
    };

    /// The host ID of the test's machine.
    const HOSTID: u32 = 0xe5f6_0718;

    /// The GUID of the pool the test's machine created.
    const GUID: u64 = 0x1111_2222_3333_4444;

    /// The pool of the test's machine, as its labels say it.
    pub(crate) fn ours() -> Identity {
        Identity {
            name: "data".to_owned(),
            guid: GUID,
            hostid: Some(u64::from(HOSTID)),
        }
    }

    /// What is decided of `pool` on `machine`, of [`HOSTID`].
    fn decided(machine: &Machine, pool: &Pool, until: Instant) -> Result<Decided, super::Unread> {
        let listed = listed_on(machine, pool);
        super::decided(
            machine,
            (pool, HOSTID, &listed),
            (until, &mut |_| false),
            &mut super::Noticed::default(),
        )
    }

    /// What the list on `machine`'s ESP gives the members of `pool`.
    fn listed_on(machine: &Machine, pool: &Pool) -> Vec<super::members::Listed> {
        let text = std::fs::read_to_string(&machine.members).unwrap_or_default();
        super::members::read(&text)
            .expect("a list")
            .into_iter()
            .filter(|one| one.pool == pool.name)
            .collect()
    }

    /// The members of `pool` seen on `machine`, none passed.
    pub(crate) fn seen(machine: &Machine, pool: &Pool) -> Result<Vec<Seen>, super::Unread> {
        let found = super::seen(machine, pool, &listed_on(machine, pool))?;
        assert_eq!(found.passed, []);
        assert_eq!(found.unlike, Vec::<String>::new());
        Ok(found.members)
    }

    /// A partition's GUID, stored as a GPT stores it, written as the kernel
    /// says it.
    fn written_guid(stored: [u8; 16]) -> String {
        let number = |bytes: &[u8]| {
            bytes
                .iter()
                .fold(0u64, |out, byte| (out << 8) | u64::from(*byte))
        };
        let reversed = |bytes: &[u8]| number(&bytes.iter().rev().copied().collect::<Vec<u8>>());
        format!(
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            reversed(&stored[..4]),
            reversed(&stored[4..6]),
            reversed(&stored[6..8]),
            number(&stored[8..10]),
            number(&stored[10..])
        )
    }

    /// The tree `zpool create`'s command line `said` lays out, the oracle's
    /// form: `mirror` or `raidz<n>` and every partition after it as one
    /// device, else each partition alone.
    fn laid(said: Vec<String>) -> Tree {
        let mut said = said.into_iter();
        let Some(first) = said.next() else {
            return Tree { top: Vec::new() };
        };
        let rest: Vec<String> = said.collect();
        let top = if first == "mirror" {
            vec![Top::Mirror(rest)]
        } else if let Some(parity) = first.strip_prefix("raidz") {
            vec![Top::Raidz {
                parity: parity.parse().expect("a parity"),
                members: rest,
            }]
        } else {
            std::iter::once(first)
                .chain(rest)
                .map(Top::Partition)
                .collect()
        };
        Tree { top }
    }

    /// What `arguments` ask on `machine`, nothing noticed, as the units'
    /// words said it before the creation was an act -- the oracle's form:
    /// `<pool> <disks> <layout> <carried>` the creation, its answer
    /// `recorded <guid> <device>...`, `made <guid>` or `create <tree>`;
    /// the same and a GUID, the GUID kept, `recorded <guid>`; and the
    /// claim's question.
    pub(crate) fn answered(
        arguments: &[String],
        machine: &Machine,
        until: Instant,
    ) -> Result<String, Unanswered> {
        let mut noticed = super::Noticed::default();
        let answered = match arguments.len() {
            4 => {
                let pool = Pool::of(arguments)?;
                super::creation(&pool, machine, (until, &mut |_| false), &mut noticed).map(
                    |creation| match creation {
                        Creation::Recorded(guid, devices) => super::recorded(guid, &devices),
                        Creation::Made(guid) => format!("made {guid}"),
                        Creation::Create(tree) => format!("create {}", tree.words().join(" ")),
                        Creation::Stopped => "stopped".to_owned(),
                    },
                )
            }
            5 => {
                let pool = Pool::of(&arguments[..4])?;
                let guid = arguments[4].parse().expect("a GUID");
                super::kept(machine, &pool.name, guid).map(|()| format!("recorded {guid}"))
            }
            _ => super::answered(arguments, machine),
        };
        assert_eq!(noticed, super::Noticed::default());
        answered
    }

    proptest::proptest! {
        #[test]
        fn whatever_a_disk_holds_is_read_without_a_panic(
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..4096),
            number in 0u32..40,
            size in 0u32..300,
        ) {
            let _ = entry(&bytes, size, number);
            let _ = content(&[(0, &bytes), (LABEL, &bytes[bytes.len() / 2..])]);
            let _ = member_of(&String::from_utf8_lossy(&bytes));
        }

        #[test]
        fn every_member_s_name_reads_back_as_its_pool_and_number(
            pool in "[a-z][a-z0-9-]{0,31}",
            number in 1u32..=64,
        ) {
            let name = member(&pool, number);
            proptest::prop_assert!(name.encode_utf16().count() <= 36);
            proptest::prop_assert_eq!(member_of(&name), Some((pool.as_str(), number)));
        }
    }

    #[test]
    fn atomos_init_mounts_the_esp_where_the_image_carries_this_program() {
        assert_eq!(super::PROGRAM, atomos_init::esp::POOLS_PROGRAM);
    }

    #[test]
    fn the_member_type_is_stored_as_a_gpt_stores_its_guid() {
        assert_eq!(
            atomos_init::esp::guid(MEMBER_TYPE),
            Some(MEMBER_TYPE_STORED)
        );
    }

    #[test]
    fn this_machine_shows_its_disks_where_the_kernel_does() {
        let machine = Machine::this();
        assert_eq!(machine.block, Path::new("/sys/class/block"));
        assert_eq!(machine.dev, Path::new("/dev"));
    }

    #[test]
    fn a_name_that_is_no_member_s_is_read_as_none() {
        for name in [
            "data", "data:", ":1", "data:0", "data:01", "data:x", "data:+1",
        ] {
            assert_eq!(member_of(name), None, "{name}");
        }
        assert_eq!(member_of("a:b:2"), Some(("a:b", 2)));
    }

    /// A GPT entry of `kind`, named `name`.
    pub(crate) fn written_entry(kind: [u8; 16], name: &str) -> Vec<u8> {
        let mut entry = vec![0u8; 128];
        entry[..16].copy_from_slice(&kind);
        for (index, unit) in name.encode_utf16().enumerate() {
            entry[56 + index * 2..58 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        entry
    }

    #[test]
    fn an_entry_is_read_by_its_number_counted_from_one() {
        let mut entries = written_entry([1; 16], "first");
        entries.extend(vec![0u8; 128]);
        let mut third = written_entry(MEMBER_TYPE_STORED, "data:1");
        third[16..32].copy_from_slice(&[9; 16]);
        entries.extend(third);
        assert_eq!(
            entry(&entries, 128, 3),
            Some(Entry {
                kind: MEMBER_TYPE_STORED,
                partition: [9; 16],
                name: "data:1".to_owned()
            })
        );
        assert_eq!(
            entry(&entries, 128, 1).map(|entry| entry.name),
            Some("first".to_owned())
        );
        // Unused, past the end, nought, too small an entry, a name that is
        // no UTF-16.
        assert_eq!(entry(&entries, 128, 2), None);
        assert_eq!(entry(&entries, 128, 4), None);
        assert_eq!(entry(&entries, 128, 0), None);
        assert_eq!(entry(&entries, 64, 1), None);
        let mut broken = written_entry([1; 16], "");
        broken[56..58].copy_from_slice(&0xD800u16.to_le_bytes());
        assert_eq!(entry(&broken, 128, 1), None);
    }

    #[test]
    fn the_labels_are_two_at_the_start_and_two_at_the_whole_end() {
        let mib = 1 << 20;
        assert_eq!(
            label_places(64 * mib + 1000),
            Some([0, LABEL, 64 * mib - 2 * LABEL, 64 * mib - LABEL])
        );
        assert_eq!(
            label_places(4 * LABEL),
            Some([0, LABEL, 2 * LABEL, 3 * LABEL])
        );
        assert_eq!(label_places(4 * LABEL - 1), None);
    }

    /// A string as XDR writes one: its length, its bytes, noughts to four.
    fn xdr(text: &str) -> Vec<u8> {
        let mut out = u32::try_from(text.len())
            .expect("short")
            .to_be_bytes()
            .to_vec();
        out.extend(text.as_bytes());
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// One pair of a packed list, as `nvlist_pack` writes it in XDR: its
    /// sizes, its name, its type, one element, and the value.
    fn pair(name: &str, kind: u32, value: &[u8]) -> Vec<u8> {
        let mut body = xdr(name);
        body.extend(kind.to_be_bytes());
        body.extend(1u32.to_be_bytes());
        body.extend(value);
        let mut out = (u32::try_from(body.len()).expect("short") + 8)
            .to_be_bytes()
            .to_vec();
        out.extend(0u32.to_be_bytes());
        out.extend(body);
        out
    }

    /// A `uint64` pair, `DATA_TYPE_UINT64`.
    fn number(name: &str, value: u64) -> Vec<u8> {
        pair(name, 8, &value.to_be_bytes())
    }

    /// A list of `pairs`, unique by name, closed by two noughts.
    fn list(pairs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = [0u32.to_be_bytes(), 1u32.to_be_bytes()].concat();
        out.extend(pairs.concat());
        out.extend([0u8; 8]);
        out
    }

    /// The configuration `zpool create` writes in a member's label on the
    /// test's machine: the pool `data`, active, its transaction group `txg`
    /// -- nought before the first one synced it -- and the disk's own tree.
    fn configuration(txg: u64) -> Vec<u8> {
        configured(&ours(), txg)
    }

    /// The configuration of a member of the pool `whose`, of `txg`.
    fn configured(whose: &Identity, txg: u64) -> Vec<u8> {
        let tree = list(&[
            pair("type", 9, &xdr("disk")),
            number("id", 0),
            number("guid", 0x5555),
            pair("path", 9, &xdr("/dev/vdb1")),
            number("whole_disk", 0),
            number("ashift", 12),
            number("asize", 1 << 30),
            number("create_txg", 4),
        ]);
        let mut out = vec![1, 1, 0, 0];
        let mut pairs = vec![
            number("version", 5000),
            pair("name", 9, &xdr(&whose.name)),
            number("state", 0),
            number("txg", txg),
            number("pool_guid", whose.guid),
            number("errata", 0),
        ];
        if let Some(hostid) = whose.hostid {
            pairs.push(number("hostid", hostid));
            pairs.push(pair("hostname", 9, &xdr("box")));
        }
        pairs.extend([
            number("top_guid", 0x5555),
            number("guid", 0x5555),
            pair("vdev_tree", 19, &tree),
            number("create_txg", 4),
        ]);
        out.extend(list(&pairs));
        out
    }

    /// `block`, the block at `at` on its device, with ZFS's embedded
    /// checksum at its end, written as a machine of either byte order
    /// writes it.
    fn embedded(block: &mut [u8], at: u64, little: bool) {
        let ordered = |word: u64| {
            if little {
                word.to_le_bytes()
            } else {
                word.to_be_bytes()
            }
        };
        let end = block.len() - 40;
        block[end..end + 8].copy_from_slice(&ordered(0x0210_da7a_b10c_7a11));
        block[end + 8..end + 16].copy_from_slice(&ordered(at));
        block[end + 16..].fill(0);
        let sum = atomos_cryptography::digest::sha256(block);
        for (index, word) in sum.as_chunks::<8>().0.iter().enumerate() {
            let from = end + 8 + index * 8;
            block[from..from + 8].copy_from_slice(&ordered(u64::from_be_bytes(*word)));
        }
    }

    /// The label `zpool create` writes at `at` before the pool commits --
    /// `vdev_label_init`: nothing where ZFS writes nothing, its boot
    /// environment noughts and checksummed, its configuration of `txg`
    /// checksummed, and its ring the uberblock of no transaction group,
    /// checksummed whole.
    fn uncommitted(at: u64, txg: u64, little: bool) -> Vec<u8> {
        uncommitted_of(at, &configuration(txg), little)
    }

    /// [`uncommitted`], its configuration `written`.
    fn uncommitted_of(at: u64, written: &[u8], little: bool) -> Vec<u8> {
        let ordered = |word: u64| {
            if little {
                word.to_le_bytes()
            } else {
                word.to_be_bytes()
            }
        };
        let mut label = vec![0u8; usize::try_from(LABEL).expect("a label's size")];
        let (environment, configured, ring) = (8 << 10, 16 << 10, 128 << 10);
        embedded(&mut label[environment..configured], at + 8192, little);
        label[configured..configured + written.len()].copy_from_slice(written);
        embedded(&mut label[configured..ring], at + 16384, little);
        label[ring..ring + 8].copy_from_slice(&ordered(0x00ba_b10c));
        label[ring + 8..ring + 16].copy_from_slice(&ordered(5000));
        embedded(&mut label[ring..], at + 131_072, little);
        label
    }

    /// The four labels of a member of `bytes` a creation cut short left,
    /// each at its place: their configuration of `txg`.
    pub(crate) fn cut_short(bytes: u64, txg: u64) -> Vec<(u64, Vec<u8>)> {
        cut_short_of(bytes, &ours(), txg)
    }

    /// [`cut_short`], of the pool `whose`.
    fn cut_short_of(bytes: u64, whose: &Identity, txg: u64) -> Vec<(u64, Vec<u8>)> {
        label_places(bytes)
            .expect("room for four")
            .into_iter()
            .map(|at| (at, uncommitted_of(at, &configured(whose, txg), true)))
            .collect()
    }

    /// The four labels of a member of `bytes` of the pool `whose`, one of
    /// them committed.
    pub(crate) fn committed_of(bytes: u64, whose: &Identity) -> Vec<(u64, Vec<u8>)> {
        let mut labels = cut_short_of(bytes, whose, 4);
        let place = labels[0].0;
        synced(&mut labels[0].1, place, (4, 4), true);
        labels
    }

    /// The uberblock of the transaction group `txg` in the slot `slot` of
    /// `label`'s ring, the label at `place`, as a pool's sync writes one: a
    /// slot of 4 KiB, checksummed at its end, by a machine of either order.
    fn synced(label: &mut [u8], place: u64, (slot, txg): (usize, u64), little: bool) {
        let at = (128 << 10) + slot * 4096;
        let ordered = |word: u64| {
            if little {
                word.to_le_bytes()
            } else {
                word.to_be_bytes()
            }
        };
        label[at..at + 4096].fill(0);
        label[at..at + 8].copy_from_slice(&ordered(0x00ba_b10c));
        label[at + 16..at + 24].copy_from_slice(&ordered(txg));
        embedded(&mut label[at..at + 4096], place + at as u64, little);
    }

    /// What `labels` hold, as the checker reads them.
    fn read(labels: &[(u64, Vec<u8>)]) -> Content {
        let labels: Vec<(u64, &[u8])> = labels
            .iter()
            .map(|(at, label)| (*at, label.as_slice()))
            .collect();
        content(&labels)
    }

    #[test]
    fn what_a_member_holds_is_told_by_its_labels_and_their_checksums() {
        let bytes = 80 * MIB;
        let nothing = vec![0u8; usize::try_from(LABEL).expect("a label's size")];
        let places = label_places(bytes).expect("room");
        let empty: Vec<(u64, Vec<u8>)> = places.iter().map(|at| (*at, nothing.clone())).collect();
        assert_eq!(read(&empty), Content::Empty);
        assert_eq!(read(&[]), Content::Empty);
        // What `zpool create` wrote, cut short before the pool committed --
        // its configuration synced once or never -- at every place or at
        // some: a creation cut short.
        let unfinished = cut_short(bytes, 4);
        assert_eq!(read(&unfinished), Content::Unfinished);
        assert_eq!(read(&cut_short(bytes, 0)), Content::Unfinished);
        let half: Vec<(u64, Vec<u8>)> = unfinished
            .iter()
            .enumerate()
            .map(|(index, (at, label))| {
                (
                    *at,
                    if index % 2 == 0 {
                        label.clone()
                    } else {
                        nothing.clone()
                    },
                )
            })
            .collect();
        assert_eq!(read(&half), Content::Unfinished);
        // Written by a machine of the other byte order, and by a ZFS that
        // left its boot environment noughts.
        let big = vec![(0, uncommitted(0, 4, false))];
        assert_eq!(read(&big), Content::Unfinished);
        let mut older = unfinished.clone();
        older[0].1[8 << 10..16 << 10].fill(0);
        assert_eq!(read(&older), Content::Unfinished);

        // A label whose magic is there and whose checksums hold, with
        // anything else in its place -- where ZFS writes nothing, or in the
        // ring past the uberblock -- is something else.
        let changed = |at: usize, byte: u8| {
            let mut labels = unfinished.clone();
            labels[1].1[at] ^= byte;
            read(&labels)
        };
        assert_eq!(changed(100, 0x53), Content::Other(None));
        assert_eq!(changed((200 << 10) + 7, 0x01), Content::Other(None));
        // A checksum that does not hold: the configuration changed, the
        // checksum itself, the boot environment, or a label moved to
        // another place than the one it was written for.
        assert_eq!(changed((16 << 10) + 40, 0x01), Content::Other(None));
        assert_eq!(changed((128 << 10) - 1, 0x80), Content::Other(None));
        assert_eq!(changed((8 << 10) + 3, 0x01), Content::Other(None));
        assert_eq!(read(&[(0, unfinished[1].1.clone())]), Content::Other(None));
        // The magic alone, data beside a label, a piece too short to hold
        // one: something else.
        let mut magic = nothing.clone();
        let end = (128 << 10) - 40;
        magic[end..end + 8].copy_from_slice(&0x0210_da7a_b10c_7a11_u64.to_le_bytes());
        assert_eq!(read(&[(0, magic)]), Content::Other(None));
        let mut beside = unfinished.clone();
        beside[3].1 = vec![0x53; 2048];
        assert_eq!(read(&beside), Content::Other(None));
        let mut short = vec![0u8; 10 << 10];
        short[9 << 10] = 1;
        assert_eq!(read(&[(0, short)]), Content::Other(None));

        // An uberblock past the first transaction group, in a label whose
        // configuration's checksum holds: a pool -- in either byte order.
        let mut committed = unfinished.clone();
        let place = committed[2].0;
        synced(&mut committed[2].1, place, (5, 5), true);
        assert_eq!(read(&committed), Content::Pool(ours()));
        let mut committed_big = uncommitted(0, 4, false);
        synced(&mut committed_big, 0, (1, 9), false);
        assert_eq!(read(&[(0, committed_big.clone())]), Content::Pool(ours()));
        // Torn -- its checksum not holding -- it committed nothing.
        committed_big[(128 << 10) + 4096 + 512] ^= 1;
        assert_eq!(read(&[(0, committed_big)]), Content::Other(None));
        // One in a place whose configuration does not hold: something
        // else, not a pool.
        let mut stray = nothing.clone();
        synced(&mut stray, 0, (3, 7), true);
        assert_eq!(read(&[(0, stray.clone())]), Content::Other(None));
        let mut stray_beside = unfinished.clone();
        stray_beside[0].1 = stray;
        assert_eq!(read(&stray_beside), Content::Other(None));
        // Two committed labels that say two pools, and one whose
        // configuration says no pool's: something else.
        let theirs = Identity {
            name: "data".to_owned(),
            guid: 7,
            hostid: None,
        };
        let mut two = committed.clone();
        two[3].1 = uncommitted_of(two[3].0, &configured(&theirs, 4), true);
        let place = two[3].0;
        synced(&mut two[3].1, place, (2, 6), true);
        assert_eq!(read(&two[3..]), Content::Pool(theirs));
        assert_eq!(read(&two), Content::Other(None));
        let mut nameless =
            uncommitted_of(0, &[1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0], true);
        synced(&mut nameless, 0, (2, 6), true);
        assert_eq!(read(&[(0, nameless)]), Content::Other(None));
    }

    pub(crate) fn arguments(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn the_pool_is_asked_about_by_name_disks_layout_and_the_disks_it_may_be_on() {
        assert_eq!(
            Pool::of(&arguments(&["data", "2", "1", "external"])),
            Ok(Pool {
                name: "data".to_owned(),
                disks: 2,
                survives: 1,
                external: true,
            })
        );
        assert_eq!(
            Pool::of(&arguments(&["data", "1", "0", "internal"]))
                .map(|pool| (pool.survives, pool.external)),
            Ok((0, false))
        );
        // Every number a layout of its disks keeps, and no other: the
        // boundaries of one less than the disks, and of three.
        for (disks, most) in [("1", 0), ("2", 1), ("3", 2), ("4", 3), ("64", 3)] {
            for survives in 0..=4u8 {
                let asked = arguments(&["data", disks, &survives.to_string(), "internal"]);
                assert_eq!(
                    Pool::of(&asked).is_ok(),
                    survives <= most,
                    "{disks} {survives}"
                );
            }
        }
        let long = "l".repeat(33);
        for refused in [
            vec!["data", "2", "0"],
            vec!["pools", "data", "2", "0", "internal"],
            vec!["data", "two", "0", "internal"],
            vec!["data", "0", "0", "internal"],
            vec!["data", "65", "0", "internal"],
            vec!["data", "2", "raidz", "internal"],
            vec!["data", "2", "01", "internal"],
            vec!["data", "2", "+1", "internal"],
            vec!["data", "2", "mirrored", "internal"],
            vec!["data", "2", "0", "usb"],
            vec!["", "2", "0", "internal"],
            vec!["da:ta", "2", "0", "internal"],
            vec![&long, "2", "0", "internal"],
        ] {
            let asked = arguments(&refused);
            assert_eq!(Pool::of(&asked), Err(Unasked(asked.clone())), "{refused:?}");
        }
        assert!(
            Unasked(Vec::new())
                .to_string()
                .contains("`create <name> <disks> <survives> <internal|external>`")
        );
    }

    pub(crate) fn pool(disks: u32, survives: u8) -> Pool {
        Pool {
            name: "data".to_owned(),
            disks,
            survives,
            external: false,
        }
    }

    /// The same, its members allowed on disks anybody can take out.
    fn outside(disks: u32, survives: u8) -> Pool {
        Pool {
            external: true,
            ..pool(disks, survives)
        }
    }

    fn one(number: u32, device: &str, bytes: u64, content: Content) -> Seen {
        Seen {
            number,
            device: device.to_owned(),
            bytes,
            content,
        }
    }

    const GIB: u64 = 1 << 30;

    #[test]
    fn a_pool_is_created_only_on_every_member_empty_and_of_its_size() {
        let both = [
            one(2, "vdc1", GIB, Content::Empty),
            one(1, "vdb1", GIB + (8 << 20), Content::Empty),
        ];
        assert_eq!(
            verdict(&pool(2, 1), HOSTID, &both),
            Verdict::Create(laid(vec![
                "mirror".to_owned(),
                "/dev/vdb1".to_owned(),
                "/dev/vdc1".to_owned()
            ]))
        );
        // One there: waited for. One a pool already: made.
        assert_eq!(
            verdict(&pool(2, 1), HOSTID, &both[..1]),
            Verdict::Waiting(vec![1])
        );
        assert_eq!(
            verdict(
                &pool(2, 1),
                HOSTID,
                &[one(1, "vdb1", GIB, Content::Pool(ours())), both[0].clone()]
            ),
            Verdict::Made(GUID)
        );
        // Something else on one, two marked as one, one too small, a mirror
        // of two sizes: refused, each saying which.
        let refused = |seen: &[Seen], survives: u8| match verdict(&pool(2, survives), HOSTID, seen)
        {
            Verdict::Refused(why) => why,
            other => panic!("{other:?}"),
        };
        let why = refused(&[one(1, "vdb1", GIB, Content::Other(None))], 1);
        assert!(
            why.starts_with("/dev/vdb1 is marked as the member 1"),
            "{why}"
        );
        let why = refused(
            &[
                one(1, "vdb1", GIB, Content::Empty),
                one(1, "vdd1", GIB, Content::Empty),
            ],
            1,
        );
        assert!(why.starts_with("/dev/vdb1 and /dev/vdd1 are both"), "{why}");
        let why = refused(&[one(1, "vdb1", 1 << 20, Content::Empty)], 1);
        assert!(why.starts_with("/dev/vdb1 is 1048576 bytes"), "{why}");
        let apart = [
            one(1, "vdb1", GIB, Content::Empty),
            one(2, "vdc1", 2 * GIB, Content::Empty),
        ];
        assert!(refused(&apart, 1).contains("are 1073741824 to 2147483648 bytes"));
        // Surviving none, two sizes are two disks of the pool.
        assert_eq!(
            verdict(&pool(2, 0), HOSTID, &apart),
            Verdict::Create(laid(vec!["/dev/vdb1".to_owned(), "/dev/vdc1".to_owned()]))
        );
    }

    #[test]
    fn the_members_are_laid_out_in_one_device_that_survives_what_is_asked() {
        // Each class of layout, every member in it and none a spare.
        let devices: Vec<String> = (1..=5).map(|n| format!("/dev/d{n}")).collect();
        for (members, survives, said) in [
            (1, 0, "/dev/d1"),
            (3, 0, "/dev/d1 /dev/d2 /dev/d3"),
            (2, 1, "mirror /dev/d1 /dev/d2"),
            (3, 2, "mirror /dev/d1 /dev/d2 /dev/d3"),
            (3, 1, "raidz1 /dev/d1 /dev/d2 /dev/d3"),
            (4, 2, "raidz2 /dev/d1 /dev/d2 /dev/d3 /dev/d4"),
            (5, 3, "raidz3 /dev/d1 /dev/d2 /dev/d3 /dev/d4 /dev/d5"),
        ] {
            let tree = layout(&devices[..members as usize], Layout::of(members, survives));
            assert_eq!(tree.words().join(" "), said);
            assert_eq!(laid(tree.words()), tree);
        }
    }

    /// A machine of the test's own: a disk `disk` with a GPT of 512-byte
    /// blocks whose entries are `entries`, and a partition of it per
    /// `(name, number, bytes, labels)`, its labels' places holding those.
    pub(crate) struct Faked {
        directory: tempfile::TempDir,
    }

    impl Faked {
        pub(crate) fn new() -> Self {
            let directory = tempfile::tempdir().expect("a directory");
            for place in ["sys", "dev", "etc", "efi/EFI/atomos"] {
                std::fs::create_dir_all(directory.path().join(place)).expect("made");
            }
            std::fs::write(directory.path().join("etc/hostid"), HOSTID.to_ne_bytes())
                .expect("written");
            std::fs::write(directory.path().join("efi/EFI/atomos/members.id"), "")
                .expect("written");
            Self { directory }
        }

        /// The line of the list for `member` saying it is carried so: as the
        /// one who marked it saw it.
        fn carried(&self, member: &str, transport: &str) {
            let path = self.machine().members;
            let text: String = std::fs::read_to_string(&path)
                .expect("read")
                .lines()
                .map(|line| match line.strip_prefix(&format!("{member} ")) {
                    Some(rest) => {
                        let guid = rest.split(' ').next().expect("a GUID");
                        format!("{member} {guid} {transport}\n")
                    }
                    None => format!("{line}\n"),
                })
                .collect();
            std::fs::write(path, text).expect("written");
        }

        /// `line` added to the list of members on the ESP.
        fn list(&self, line: &str) {
            let path = self.machine().members;
            let mut text = std::fs::read_to_string(&path).expect("read");
            text.push_str(line);
            text.push('\n');
            std::fs::write(path, text).expect("written");
        }

        /// The partition GUID the `index`th entry of `disk` is given.
        fn partition_guid(disk: &str, index: usize) -> [u8; 16] {
            let mut out = [0x5a; 16];
            for (at, byte) in disk.bytes().take(12).enumerate() {
                out[at] = byte;
            }
            out[15] = u8::try_from(index).expect("few");
            out
        }

        pub(crate) fn machine(&self) -> Machine {
            Machine {
                block: self.directory.path().join("sys"),
                dev: self.directory.path().join("dev"),
                hostid: self.directory.path().join("etc/hostid"),
                record: self.directory.path().join("efi/EFI/atomos/pools.id"),
                members: self.directory.path().join("efi/EFI/atomos/members.id"),
            }
        }

        /// What the machine keeps of the pools it created.
        fn recorded(&self) -> String {
            std::fs::read_to_string(self.machine().record).unwrap_or_default()
        }

        /// The partition `name` with `labels` written at their places.
        pub(crate) fn labelled(&self, name: &str, labels: &[(u64, Vec<u8>)]) {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(self.device(name))
                .expect("opened");
            for (at, label) in labels {
                std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(*at)).expect("sought");
                std::io::Write::write_all(&mut file, label).expect("written");
            }
        }

        /// The disk `disk` with `entries`, each a partition GUID of its own,
        /// every member it marks listed on the ESP -- but one of a member
        /// listed already -- as the build lists what it marks.
        pub(crate) fn disk(&self, disk: &str, entries: &[Vec<u8>]) {
            self.disk_under(disk, None, entries);
        }

        /// [`Faked::disk`], its device in sysfs under `above` where it hangs
        /// off one -- a port of the bus named, its subsystem that -- as the
        /// kernel nests it, and linked where the kernel lists block devices.
        fn disk_under(&self, disk: &str, above: Option<(&str, &str)>, entries: &[Vec<u8>]) {
            let listed = self.directory.path().join("sys").join(disk);
            let sys = match above {
                Some((above, bus)) => {
                    let devices = self.directory.path().join("devices");
                    let port = devices.join(above);
                    std::fs::create_dir_all(&port).expect("made");
                    let subsystem = devices.join("bus").join(bus);
                    std::fs::create_dir_all(&subsystem).expect("made");
                    std::os::unix::fs::symlink(&subsystem, port.join("subsystem")).expect("linked");
                    let real = port.join("host6/block").join(disk);
                    std::fs::create_dir_all(&real).expect("made");
                    std::os::unix::fs::symlink(&real, &listed).expect("linked");
                    real
                }
                None => listed,
            };
            std::fs::create_dir_all(sys.join("queue")).expect("made");
            std::fs::write(sys.join("queue/logical_block_size"), "512\n").expect("written");
            std::fs::write(sys.join("queue/physical_block_size"), "512\n").expect("written");
            let mut bytes = vec![0u8; 512];
            let mut header = vec![0u8; 512];
            header[..8].copy_from_slice(b"EFI PART");
            header[72..80].copy_from_slice(&2u64.to_le_bytes());
            header[80..84].copy_from_slice(&4u32.to_le_bytes());
            header[84..88].copy_from_slice(&128u32.to_le_bytes());
            bytes.extend(header);
            for index in 0..4 {
                let mut entry = entries
                    .get(index)
                    .cloned()
                    .unwrap_or_else(|| vec![0u8; 128]);
                if entry[..16] != [0; 16] {
                    let partition = Self::partition_guid(disk, index);
                    entry[16..32].copy_from_slice(&partition);
                    let name = super::entry(&entry, 128, 1).map(|one| one.name);
                    let marked = name
                        .filter(|name| super::member_of(name).is_some())
                        .filter(|_| entry[..16] == MEMBER_TYPE_STORED);
                    let listed = std::fs::read_to_string(self.machine().members).expect("read");
                    // As the marker saw it carried: by the bus it hangs off.
                    let carried = match above {
                        Some((_, "usb" | "mmc" | "thunderbolt" | "firewire" | "ieee1394")) => {
                            "external"
                        }
                        _ => "internal",
                    };
                    if let Some(name) = marked
                        && !listed
                            .lines()
                            .any(|line| line.starts_with(&format!("{name} ")))
                    {
                        self.list(&format!("{name} {} {carried}", written_guid(partition)));
                    }
                }
                bytes.extend(entry);
            }
            std::fs::write(self.directory.path().join("dev").join(disk), bytes).expect("written");
        }

        pub(crate) fn partition(
            &self,
            disk: &str,
            (name, number): (&str, u32),
            bytes: u64,
            first: &[u8],
        ) {
            let sys = self.directory.path().join("sys");
            let real = std::fs::canonicalize(sys.join(disk))
                .unwrap_or_else(|_| sys.join(disk))
                .join(name);
            std::fs::create_dir_all(&real).expect("made");
            std::fs::write(real.join("partition"), format!("{number}\n")).expect("written");
            std::fs::write(real.join("size"), format!("{}\n", bytes / 512)).expect("written");
            std::os::unix::fs::symlink(&real, sys.join(name)).expect("linked");
            let device = self.directory.path().join("dev").join(name);
            std::fs::write(&device, first).expect("written");
            std::fs::OpenOptions::new()
                .write(true)
                .open(&device)
                .and_then(|file| file.set_len(bytes))
                .expect("sized");
        }

        pub(crate) fn device(&self, name: &str) -> std::path::PathBuf {
            self.directory.path().join("dev").join(name)
        }
    }

    pub(crate) const MIB: u64 = 1 << 20;

    #[test]
    fn the_members_are_the_marked_partitions_of_the_pool_and_no_other() {
        let faked = Faked::new();
        faked.disk(
            "vdb",
            &[
                written_entry([7; 16], "EFI System"),
                written_entry(MEMBER_TYPE_STORED, "data:1"),
                written_entry(MEMBER_TYPE_STORED, "cache:1"),
                written_entry([7; 16], "data:2"),
            ],
        );
        for (name, number) in [("vdb1", 1), ("vdb2", 2), ("vdb3", 3), ("vdb4", 4)] {
            faked.partition("vdb", (name, number), 80 * MIB, &[]);
        }
        // A disk with no GPT, and a partition whose disk is gone.
        faked.disk("vdc", &[]);
        std::fs::write(faked.device("vdc"), b"short").expect("written");
        faked.partition("vdc", ("vdc1", 1), 80 * MIB, &[]);
        // A disk whose second block is no GPT's header, and one whose table
        // runs past its end.
        faked.disk("vdd", &[]);
        std::fs::write(faked.device("vdd"), vec![0u8; 4096]).expect("written");
        faked.partition("vdd", ("vdd1", 1), 80 * MIB, &[]);
        faked.disk("vde", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
        let cut = std::fs::read(faked.device("vde")).expect("read")[..1100].to_vec();
        std::fs::write(faked.device("vde"), cut).expect("written");
        faked.partition("vde", ("vde1", 1), 80 * MIB, &[]);
        let found = seen(&faked.machine(), &pool(2, 1)).expect("seen");
        assert_eq!(found, [one(1, "vdb2", 80 * MIB, Content::Empty)]);
        // A machine that shows no disks shows no members.
        let nowhere = Machine {
            block: Path::new("/nonexistent/sys").to_owned(),
            dev: Path::new("/nonexistent/dev").to_owned(),
            hostid: Path::new("/nonexistent/hostid").to_owned(),
            record: Path::new("/nonexistent/pools.id").to_owned(),
            members: Path::new("/nonexistent/members.id").to_owned(),
        };
        assert_eq!(seen(&nowhere, &pool(1, 0)).expect("seen"), []);
    }

    #[test]
    fn a_creation_cut_short_is_cleared_and_created_again_and_a_pool_is_made() {
        let faked = Faked::new();
        faked.disk(
            "vdb",
            &[
                written_entry(MEMBER_TYPE_STORED, "data:1"),
                written_entry(MEMBER_TYPE_STORED, "data:2"),
            ],
        );
        faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        faked.labelled("vdb1", &cut_short(80 * MIB, 4));
        faked.partition("vdb", ("vdb2", 2), 80 * MIB, &[]);
        let past = Instant::now();
        assert_eq!(
            decided(&faked.machine(), &pool(2, 1), past).expect("decided"),
            Decided::Create(laid(vec![
                "mirror".to_owned(),
                "/dev/vdb1".to_owned(),
                "/dev/vdb2".to_owned()
            ]))
        );
        assert!(
            super::labels::tests::readied(&faked.device("vdb1")),
            "cleared and marked"
        );
        assert_eq!(
            answered(
                &arguments(&["data", "2", "1", "internal"]),
                &faked.machine(),
                past
            )
            .ok(),
            Some("create mirror /dev/vdb1 /dev/vdb2".to_owned())
        );
        // Committed once, its GUID not kept: made, never cleared, and its
        // GUID kept now -- and asked again, kept, nothing looked at.
        let committed = committed_of(80 * MIB, &ours());
        faked.labelled("vdb1", &committed);
        let asked = arguments(&["data", "2", "1", "internal"]);
        assert_eq!(
            answered(&asked, &faked.machine(), past).ok(),
            Some(format!("made {GUID}"))
        );
        assert_eq!(
            std::fs::read(faked.device("vdb1")).expect("read")[..committed[0].1.len()],
            committed[0].1[..]
        );
        assert_eq!(faked.recorded(), format!("data {GUID}\n"));
        assert_eq!(
            answered(&asked, &faked.machine(), past).ok(),
            Some(format!("recorded {GUID} /dev/vdb1 /dev/vdb2"))
        );
        // A member the kernel shows and that cannot be read: never taken as
        // one that holds nothing.
        std::fs::remove_file(faked.device("vdb1")).expect("removed");
        let why = answered(&asked, &faked.machine(), past).expect_err("unread");
        assert!(matches!(why, Unanswered::Unread { .. }), "{why:?}");
    }

    #[test]
    fn a_stop_ends_the_wait_for_a_member_and_never_a_clearing() {
        // Member 1 carries labels a creation cut short left, member 2 is on
        // no disk: asked to stop, the wait ends at its first round, nothing
        // cleared; with both there, the question is never asked.
        let faked = Faked::new();
        let entries = [1, 2].map(|n| written_entry(MEMBER_TYPE_STORED, &format!("data:{n}")));
        faked.disk("vdb", &entries);
        faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        let labels = cut_short(80 * MIB, 4);
        faked.labelled("vdb1", &labels);
        let pool = pool(2, 1);
        let asked = std::cell::Cell::new(0);
        let missing = std::cell::RefCell::new(Vec::new());
        let stopped = || {
            let started = Instant::now();
            let mut ask = |waited: &[u32]| {
                missing.borrow_mut().push(waited.to_vec());
                asked.replace(asked.get() + 1) < u32::MAX
            };
            let waited = (
                started + super::PATIENCE,
                &mut ask as &mut dyn FnMut(&[u32]) -> bool,
            );
            let noticed = &mut super::Noticed::default();
            let created = super::creation(&pool, &faked.machine(), waited, noticed);
            (created.expect("decided"), started.elapsed())
        };
        let (created, took) = stopped();
        assert_eq!((created, asked.take()), (Creation::Stopped, 1));
        // Handed the member waited for, which the act says at the notice
        // level.
        assert_eq!(missing.take(), [vec![2]]);
        assert_eq!(
            super::waits_for("data", &[2]),
            "the pool data waits for its member 2, which is on no disk this machine has yet: put \
             in the disk marked data:2"
        );
        assert_eq!(
            super::waits_for("data", &[3, 4]),
            "the pool data waits for its members 3, 4, which are on no disk this machine has \
             yet: put in the disk marked data:3"
        );
        assert!(took < AGAIN, "never slept a round");
        let still = std::fs::read(faked.device("vdb1")).expect("read");
        assert!(still.starts_with(&labels[0].1), "nothing cleared");
        faked.partition("vdb", ("vdb2", 2), 80 * MIB, &[]);
        let (created, _) = stopped();
        assert!(matches!(created, Creation::Create(_)), "{created:?}");
        assert_eq!(asked.get(), 0, "never asked while nothing is waited for");
        assert_eq!(missing.take(), Vec::<Vec<u32>>::new());
    }

    #[test]
    fn a_member_with_a_signature_beside_its_labels_is_never_cleared_nor_taken() {
        let faked = Faked::new();
        faked.disk(
            "vdb",
            &[
                written_entry(MEMBER_TYPE_STORED, "data:1"),
                written_entry(MEMBER_TYPE_STORED, "data:2"),
            ],
        );
        // Cut short on both; past the last whole label of the other, an md
        // RAID member's superblock, 1.0, which is at its end.
        faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        let first = cut_short(80 * MIB, 4);
        faked.labelled("vdb1", &first);
        let bytes = 80 * MIB + (100 << 10);
        faked.partition("vdb", ("vdb2", 2), bytes, &[]);
        let raid = cut_short(bytes, 4);
        faked.labelled("vdb2", &raid);
        let superblock = (bytes - (8 << 10)) / 4096 * 4096;
        faked.labelled("vdb2", &[(superblock, vec![0xfc, 0x4e, 0x2b, 0xa9])]);
        let found = seen(&faked.machine(), &pool(2, 0)).expect("seen");
        assert_eq!(
            found
                .iter()
                .map(|one| one.content.clone())
                .collect::<Vec<_>>(),
            [
                Content::Unfinished,
                Content::Other(Some("a Linux RAID member (md 1.0)"))
            ]
        );
        let why = answered(
            &arguments(&["data", "2", "0", "internal"]),
            &faked.machine(),
            Instant::now(),
        )
        .expect_err("refused")
        .to_string();
        assert!(
            why.starts_with(
                "/dev/vdb2 is marked as the member 2 of the pool data, and holds a Linux RAID \
                 member (md 1.0), by its signature: it is never written over"
            ),
            "{why}"
        );
        // Nothing cleared on either.
        let still = std::fs::read(faked.device("vdb1")).expect("read");
        assert_eq!(still[..first[0].1.len()], first[0].1[..]);
        let still = std::fs::read(faked.device("vdb2")).expect("read");
        assert_eq!(still[..raid[0].1.len()], raid[0].1[..]);
        // The superblock gone: both cleared, and created on.
        faked.labelled("vdb2", &[(superblock, vec![0; 4])]);
        assert_eq!(
            decided(&faked.machine(), &pool(2, 0), Instant::now()).expect("decided"),
            Decided::Create(laid(vec!["/dev/vdb1".to_owned(), "/dev/vdb2".to_owned()]))
        );
        for device in ["vdb1", "vdb2"] {
            assert!(
                super::labels::tests::readied(&faked.device(device)),
                "{device}"
            );
        }
        // An empty member with a signature where no label is: something
        // else too.
        faked.labelled("vdb2", &[(superblock, vec![0xfc, 0x4e, 0x2b, 0xa9])]);
        let found = seen(&faked.machine(), &pool(2, 0)).expect("seen");
        assert_eq!(
            found[1].content,
            Content::Other(Some("a Linux RAID member (md 1.0)"))
        );
    }

    /// A machine whose disk `vdb` holds the member 1 of the pool `data`,
    /// 80 MiB, its labels `labels`.
    fn with_one_member(labels: &[(u64, Vec<u8>)]) -> Faked {
        let faked = Faked::new();
        faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
        faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        faked.labelled("vdb1", labels);
        faked
    }

    #[test]
    fn a_pool_of_another_machine_or_name_is_never_made_nor_cleared() {
        // A foreign host ID, none, another name: refused, each named, and
        // nothing kept or written.
        let foreign = [
            (
                Identity {
                    hostid: Some(0x0a0b_0c0d),
                    ..ours()
                },
                "holds the pool data, which the machine of the host ID 0a0b0c0d had last, not \
                 this one, e5f60718: it is never imported nor written over",
            ),
            (
                Identity {
                    hostid: None,
                    ..ours()
                },
                "holds the pool data, which a machine without a host ID had last",
            ),
            (
                Identity {
                    name: "tank".to_owned(),
                    ..ours()
                },
                "holds the pool tank, which this machine had last",
            ),
        ];
        let single = arguments(&["data", "1", "0", "internal"]);
        for (whose, said) in foreign {
            let labels = committed_of(80 * MIB, &whose);
            let faked = with_one_member(&labels);
            let why = answered(&single, &faked.machine(), Instant::now())
                .expect_err("refused")
                .to_string();
            assert!(
                why.starts_with("/dev/vdb1 is marked as the member 1 of the pool data, and ")
                    && why.contains(said),
                "{why}"
            );
            assert_eq!(faked.recorded(), "");
            let still = std::fs::read(faked.device("vdb1")).expect("read");
            assert_eq!(still[..labels[0].1.len()], labels[0].1[..]);
        }
        // Two members of two pools of this machine's of the name: refused.
        let faked = Faked::new();
        faked.disk(
            "vdb",
            &[
                written_entry(MEMBER_TYPE_STORED, "data:1"),
                written_entry(MEMBER_TYPE_STORED, "data:2"),
            ],
        );
        faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        faked.partition("vdb", ("vdb2", 2), 80 * MIB, &[]);
        faked.labelled("vdb1", &committed_of(80 * MIB, &ours()));
        let again = Identity { guid: 9, ..ours() };
        faked.labelled("vdb2", &committed_of(80 * MIB, &again));
        let why = answered(
            &arguments(&["data", "2", "1", "internal"]),
            &faked.machine(),
            Instant::now(),
        )
        .expect_err("refused")
        .to_string();
        assert!(
            why.starts_with("/dev/vdb2 holds the pool data with the GUID 9, and another member"),
            "{why}"
        );
        // A machine without a host ID creates and takes nothing.
        let faked = with_one_member(&[]);
        std::fs::write(faked.machine().hostid, [0u8; 4]).expect("written");
        let why = answered(&single, &faked.machine(), Instant::now()).expect_err("no host ID");
        assert!(matches!(why, Unanswered::NoHostId { .. }), "{why:?}");
        assert!(
            why.to_string()
                .starts_with("this machine has no host ID in "),
            "{why}"
        );
    }

    /// A machine of eight disks, each with the member of `data` its number
    /// is: on USB, an MMC card, Thunderbolt, IEEE 1394 under both its names,
    /// behind a PCI port the firmware calls external, removable itself, and
    /// fixed in the machine.
    fn on_every_transport() -> Faked {
        let faked = Faked::new();
        let marked = |number: u32| vec![written_entry(MEMBER_TYPE_STORED, &member("data", number))];
        for (disk, number, bus) in [
            ("sda", 1, ("pci0000:00/0000:00:14.0/usb2/2-1", "usb")),
            ("mmcblk0", 2, ("mmc_host/mmc0/mmc0:0001", "mmc")),
            ("sdc", 3, ("domain0/0-0/0-1", "thunderbolt")),
            ("sdd", 4, ("fw0/fw0.0", "firewire")),
            ("sde", 5, ("fw1/fw1.0", "ieee1394")),
        ] {
            faked.disk_under(disk, Some(bus), &marked(number));
            faked.partition(disk, (&format!("{disk}p1"), 1), 80 * MIB, &[]);
        }
        // An NVMe disk behind a port the firmware calls external -- a
        // Thunderbolt tunnel's PCI device says it is removable -- and a disk
        // that is removable itself.
        faked.disk_under(
            "nvme0n1",
            Some(("pci0000:00/0000:00:1c.0", "pci")),
            &marked(6),
        );
        std::fs::write(
            faked
                .directory
                .path()
                .join("devices/pci0000:00/0000:00:1c.0/removable"),
            "removable\n",
        )
        .expect("written");
        faked.partition("nvme0n1", ("nvme0n1p1", 1), 80 * MIB, &[]);
        faked.disk("sdf", &marked(7));
        std::fs::write(faked.directory.path().join("sys/sdf/removable"), "1\n").expect("written");
        faked.partition("sdf", ("sdf1", 1), 80 * MIB, &[]);
        // Both listed as external, as whoever marked them saw them.
        faked.carried("data:6", "external");
        faked.carried("data:7", "external");
        // And one of the machine's own, whose PCI device is fixed.
        faked.disk_under("vdb", Some(("pci0000:00/0000:00:04.0", "pci")), &marked(8));
        std::fs::write(
            faked
                .directory
                .path()
                .join("devices/pci0000:00/0000:00:04.0/removable"),
            "fixed\n",
        )
        .expect("written");
        std::fs::write(faked.directory.path().join("sys/vdb/removable"), "0\n").expect("written");
        faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        faked
    }

    #[test]
    fn a_listed_member_on_any_transport_of_an_external_pool_is_taken_and_said() {
        // The list decides which, and the pool's configuration whether
        // external (Q-370): listed, every one, as a member of `data`, a pool
        // that says external, on a bus anybody can put a disk on, behind a
        // port the firmware calls external, removable, or fixed -- taken,
        // each, and all but the fixed one said at the notice level, by what
        // carries it.
        let faked = on_every_transport();
        let eight = outside(8, 0);
        let found = super::seen(
            &faked.machine(),
            &eight,
            &listed_on(&faked.machine(), &eight),
        )
        .expect("seen");
        let taken: Vec<(u32, &str)> = found
            .members
            .iter()
            .map(|seen| (seen.number, seen.device.as_str()))
            .collect();
        assert_eq!(
            taken,
            [
                (2, "mmcblk0p1"),
                (6, "nvme0n1p1"),
                (1, "sdap1"),
                (3, "sdcp1"),
                (4, "sddp1"),
                (5, "sdep1"),
                (7, "sdf1"),
                (8, "vdb1"),
            ]
        );
        assert_eq!(found.passed, []);
        let how: Vec<(&str, &str)> = found
            .transported
            .iter()
            .map(|one| (one.device.as_str(), one.how))
            .collect();
        assert_eq!(
            how,
            [
                ("mmcblk0p1", "its disk is an MMC or SD card"),
                (
                    "nvme0n1p1",
                    "its disk is behind a port the firmware says is external"
                ),
                ("sdap1", "its disk is on USB"),
                ("sdcp1", "its disk is on Thunderbolt"),
                ("sddp1", "its disk is on FireWire"),
                ("sdep1", "its disk is on FireWire"),
                ("sdf1", "its disk is removable"),
            ]
        );
        // The pool is created on all eight, and each member anybody can put
        // in said once, at the notice level.
        let mut noticed = super::Noticed::default();
        let answered = super::creation(
            &Pool::of(&arguments(&["data", "8", "0", "external"])).expect("a pool"),
            &faked.machine(),
            (Instant::now(), &mut |_| false),
            &mut noticed,
        )
        .expect("decided");
        assert!(matches!(answered, Creation::Create(_)), "{answered:?}");
        assert_eq!(noticed.passed, BTreeSet::new());
        let noticed: Vec<String> = noticed.transported.into_iter().collect();
        assert_eq!(noticed.len(), 7, "{noticed:?}");
        assert_eq!(
            noticed[2],
            "/dev/sdap1 is the member 1 of the pool data, and its disk is on USB: it is taken as \
             the list on the ESP names it"
        );
        let mut told = super::acts::Told::default();
        told.noticed(&super::Noticed {
            passed: BTreeSet::new(),
            transported: BTreeSet::from([noticed[2].clone()]),
        });
        assert_eq!(told.lines(), [(Priority::Notice, noticed[2].clone())]);
    }

    #[test]
    fn a_partition_passed_over_is_said_by_its_device_its_number_and_why() {
        let found = super::Found {
            passed: vec![Passed {
                number: 1,
                device: "vdb1".to_owned(),
            }],
            ..super::Found::default()
        };
        assert_eq!(
            found.passed[0].said("data"),
            "/dev/vdb1 is marked as the member 1 of the pool data, and it is not on the list of \
             this machine's members on its ESP: it is never a member -- a pool is created on and \
             imported from the partitions atomos gave the machine alone, never one anybody can \
             put in"
        );
    }

    #[test]
    fn a_member_listed_as_internal_and_found_on_usb_is_refused_and_never_read() {
        // Q-370: a GUID is in the disk's table and on the ESP for anybody
        // who holds the disk to copy -- so a member listed as fixed in the
        // machine and found on USB is a copy: the pool refused, naming both,
        // and the partition never read.
        let faked = Faked::new();
        faked.disk_under(
            "sda",
            Some(("pci0000:00/0000:00:14.0/usb2/2-1", "usb")),
            &[written_entry(MEMBER_TYPE_STORED, "data:1")],
        );
        faked.partition("sda", ("sdap1", 1), 80 * MIB, &[]);
        faked.labelled("sdap1", &committed_of(80 * MIB, &ours()));
        faked.carried("data:1", "internal");
        let found = super::seen(
            &faked.machine(),
            &outside(1, 0),
            &listed_on(&faked.machine(), &outside(1, 0)),
        )
        .expect("seen");
        assert_eq!((found.members, found.transported), (vec![], vec![]));
        assert_eq!(
            found.unlike,
            [
                "/dev/sdap1 is listed as the member 1 of the pool data on a disk internal, and is \
              found on one external: a copy of a member's GUID on another disk is no member, and \
              it is never read -- which is meant is a person's to say"
            ]
        );
        let why = answered(
            &arguments(&["data", "1", "0", "external"]),
            &faked.machine(),
            Instant::now(),
        )
        .expect_err("refused");
        assert!(matches!(why, Unanswered::Refused(_)), "{why:?}");
        assert_eq!(faked.recorded(), "");
        // And one listed as external found fixed in the machine, the same.
        let fixed = Faked::new();
        fixed.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
        fixed.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        fixed.carried("data:1", "external");
        let why = answered(
            &arguments(&["data", "1", "0", "external"]),
            &fixed.machine(),
            Instant::now(),
        )
        .expect_err("refused")
        .to_string();
        assert!(
            why.starts_with(
                "/dev/vdb1 is listed as the member 1 of the pool data on a disk external, and \
                 is found on one internal"
            ),
            "{why}"
        );
    }

    #[test]
    fn a_member_on_usb_of_a_pool_that_does_not_say_external_is_refused_whatever_the_list_says() {
        // Q-370: the list on the ESP is anybody's who can write the ESP, and
        // says external of the stick they put in; the pool's configuration,
        // signed with the image, says whether a member may be there at all
        // -- refused, the reason named, the partition never read, at the
        // first start and at every import. Where it says external, taken.
        let faked = Faked::new();
        faked.disk_under(
            "sda",
            Some(("pci0000:00/0000:00:14.0/usb2/2-1", "usb")),
            &[written_entry(MEMBER_TYPE_STORED, "data:1")],
        );
        faked.partition("sda", ("sdap1", 1), 80 * MIB, &[]);
        assert!(
            std::fs::read_to_string(faked.machine().members)
                .expect("listed")
                .ends_with(" external\n")
        );
        let found = super::seen(
            &faked.machine(),
            &pool(1, 0),
            &listed_on(&faked.machine(), &pool(1, 0)),
        )
        .expect("seen");
        assert_eq!((found.members, found.transported), (vec![], vec![]));
        let said = "/dev/sdap1 is listed as the member 1 of the pool data, and its disk is on \
                    USB: the pool's configuration, which the image carries signed, keeps its \
                    members on the machine's own disks, whatever the list on the ESP says -- it \
                    is never read; a pool whose disks may be ones anybody can take out says \
                    external: true";
        assert_eq!(found.unlike, [said]);
        let internal = arguments(&["data", "1", "0", "internal"]);
        let why = answered(&internal, &faked.machine(), Instant::now()).expect_err("refused");
        assert_eq!(why.to_string(), said);
        assert_eq!(faked.recorded(), "");
        let mut journal = Vec::new();
        let (_, code) = crate::acts::told(Err(why), &mut journal);
        let error = String::from_utf8_lossy(&journal).into_owned();
        assert_eq!((error, code), (format!("<3>atomos-pools: {said}\n"), 1));
        // Created already, by an image that said external: imported by none
        // that does not.
        std::fs::write(faked.machine().record, "data 17\n").expect("written");
        for asked in [internal, arguments(&["recorded", "data", "internal"])] {
            let why = answered(&asked, &faked.machine(), Instant::now()).expect_err("refused");
            assert_eq!(why.to_string(), said);
        }
        // Said external, the same member is the pool's.
        assert_eq!(
            answered(
                &arguments(&["recorded", "data", "external"]),
                &faked.machine(),
                Instant::now()
            )
            .ok(),
            Some("recorded 17 /dev/sdap1".to_owned())
        );
        std::fs::write(faked.machine().record, "").expect("written");
        let mut noticed = super::Noticed::default();
        let created = super::creation(
            &Pool::of(&arguments(&["data", "1", "0", "external"])).expect("a pool"),
            &faked.machine(),
            (Instant::now(), &mut |_| false),
            &mut noticed,
        )
        .expect("decided");
        assert!(matches!(created, Creation::Create(_)), "{created:?}");
        assert_eq!(noticed.transported.len(), 1, "{noticed:?}");
    }

    #[test]
    fn a_listed_guid_on_two_partitions_is_a_copy_and_neither_is_created_nor_imported() {
        // One of them is a clone: named, both, never picked between -- at the
        // first start, and at the import of a pool created already.
        let faked = Faked::new();
        faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
        faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        faked.disk("vdc", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
        faked.partition("vdc", ("vdc1", 1), 80 * MIB, &[]);
        // The second disk's table, the first's GUID: a copy of it.
        let mut copy = std::fs::read(faked.device("vdb")).expect("read");
        copy.truncate(1024 + 128);
        let mut table = std::fs::read(faked.device("vdc")).expect("read");
        table[1024..1024 + 128].copy_from_slice(&copy[1024..1024 + 128]);
        std::fs::write(faked.device("vdc"), table).expect("written");
        let said = "the GUID listed for the member 1 of the pool data is on /dev/vdb1 and \
                    /dev/vdc1: one of them is a copy, and the pool is neither created nor \
                    imported on either -- which is the machine's is a person's to say";
        let single = arguments(&["data", "1", "0", "internal"]);
        let why = answered(&single, &faked.machine(), Instant::now()).expect_err("refused");
        assert_eq!(why.to_string(), said);
        assert_eq!(faked.recorded(), "");
        std::fs::write(faked.machine().record, "data 17\n").expect("written");
        for asked in [single, arguments(&["recorded", "data", "internal"])] {
            let why = answered(&asked, &faked.machine(), Instant::now()).expect_err("refused");
            assert_eq!(why.to_string(), said);
        }
        // The copy gone, the pool kept is imported again, from its member
        // alone.
        std::fs::remove_file(faked.directory.path().join("sys/vdc1")).expect("removed");
        assert_eq!(
            answered(
                &arguments(&["recorded", "data", "internal"]),
                &faked.machine(),
                Instant::now()
            )
            .ok(),
            Some("recorded 17 /dev/vdb1".to_owned())
        );
    }

    #[test]
    fn a_partition_beside_the_members_that_carries_the_pool_is_never_imported_beside_them() {
        // ZFS, looking at every device, would take into the pool any that
        // carries its labels: a member copied onto a stick under another
        // partition GUID, or onto a whole disk with no table. The import
        // names the members alone, and is refused while such a copy is there.
        let faked = with_one_member(&committed_of(80 * MIB, &ours()));
        std::fs::write(faked.machine().record, format!("data {GUID}\n")).expect("written");
        let import = arguments(&["recorded", "data", "internal"]);
        let asked = |faked: &Faked| answered(&import, &faked.machine(), Instant::now());
        assert_eq!(
            asked(&faked).ok(),
            Some(format!("recorded {GUID} /dev/vdb1"))
        );
        // Another pool's labels, an empty drive, a partition too small for
        // any: none of them the pool's.
        faked.disk("vdc", &[written_entry([7; 16], "other")]);
        faked.partition("vdc", ("vdc1", 1), 80 * MIB, &[]);
        faked.labelled(
            "vdc1",
            &committed_of(
                80 * MIB,
                &Identity {
                    guid: GUID + 1,
                    ..ours()
                },
            ),
        );
        // Too small to hold the four labels at all.
        faked.partition("vdc", ("vdc2", 2), MIB / 2, &[]);
        let empty = faked.directory.path().join("sys/sr0");
        std::fs::create_dir_all(&empty).expect("made");
        std::fs::write(empty.join("size"), "0\n").expect("written");
        assert_eq!(
            asked(&faked).ok(),
            Some(format!("recorded {GUID} /dev/vdb1"))
        );
        // The pool's own labels on a partition that is no member.
        faked.disk("sdx", &[written_entry([7; 16], "stick")]);
        faked.partition("sdx", ("sdx1", 1), 80 * MIB, &[]);
        faked.labelled("sdx1", &committed_of(80 * MIB, &ours()));
        let why = asked(&faked).expect_err("refused");
        assert_eq!(
            why.to_string(),
            format!(
                "/dev/sdx1 carries the labels of the pool data, {GUID}, and is none of its \
                 members: a copy of one, which ZFS would take into the pool -- the pool is not \
                 imported while it is there, and which is the machine's is a person's to say"
            )
        );
        // And on a whole disk with no partition.
        std::fs::remove_file(faked.directory.path().join("sys/sdx1")).expect("removed");
        std::fs::remove_dir_all(faked.directory.path().join("sys/sdx")).expect("removed");
        let whole = faked.directory.path().join("sys/sdy");
        std::fs::create_dir_all(&whole).expect("made");
        std::fs::write(whole.join("size"), format!("{}\n", 80 * MIB / 512)).expect("written");
        std::fs::File::create(faked.device("sdy"))
            .and_then(|file| file.set_len(80 * MIB))
            .expect("sized");
        faked.labelled("sdy", &committed_of(80 * MIB, &ours()));
        let why = asked(&faked).expect_err("refused").to_string();
        assert!(
            why.starts_with("/dev/sdy carries the labels of the pool data"),
            "{why}"
        );
        // One the unit may not open is one ZFS in it cannot open either:
        // passed.
        std::fs::set_permissions(
            faked.device("sdy"),
            std::os::unix::fs::PermissionsExt::from_mode(0o000),
        )
        .expect("closed");
        if std::fs::File::open(faked.device("sdy")).is_err() {
            assert_eq!(
                asked(&faked).ok(),
                Some(format!("recorded {GUID} /dev/vdb1"))
            );
        }
        // One that cannot be read is never taken for one that holds nothing.
        std::fs::remove_file(faked.device("sdy")).expect("removed");
        let why = asked(&faked).expect_err("unread");
        assert!(matches!(why, Unanswered::Unread { .. }), "{why:?}");
        std::fs::remove_dir_all(&whole).expect("removed");
        assert_eq!(
            asked(&faked).ok(),
            Some(format!("recorded {GUID} /dev/vdb1"))
        );
        // A disk whose logical block sysfs does not say, or says as no
        // number: its table is never read at a guessed 512.
        let sectors = faked
            .directory
            .path()
            .join("sys/vdb/queue/logical_block_size");
        std::fs::remove_file(&sectors).expect("removed");
        let why = asked(&faked).expect_err("unread");
        let said = atomos_error::said(&why);
        assert!(
            matches!(&why, Unanswered::Unread { .. })
                && said.contains("sys/vdb/queue/logical_block_size: No such file or directory"),
            "{said}"
        );
        std::fs::write(&sectors, "many\n").expect("written");
        let said = atomos_error::said(&asked(&faked).expect_err("unread"));
        assert!(
            said.ends_with("sys/vdb/queue/logical_block_size: \"many\" is no number of bytes"),
            "{said}"
        );
        std::fs::write(&sectors, "512\n").expect("written");
        assert_eq!(
            asked(&faked).ok(),
            Some(format!("recorded {GUID} /dev/vdb1"))
        );
        // A machine that shows no disks: no member to take the pool from,
        // and none looked for anywhere else.
        std::fs::remove_dir_all(faked.directory.path().join("sys")).expect("removed");
        assert_eq!(asked(&faked).ok(), Some(format!("recorded {GUID}")));
    }

    #[test]
    fn a_list_without_the_transport_creates_and_imports_nothing() {
        let faked = Faked::new();
        faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
        faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        let line = format!("data:1 {}", written_guid(Faked::partition_guid("vdb", 0)));
        std::fs::write(faked.machine().members, format!("{line}\n")).expect("written");
        let why = answered(
            &arguments(&["data", "1", "0", "internal"]),
            &faked.machine(),
            Instant::now(),
        )
        .expect_err("old");
        assert!(
            matches!(
                &why,
                Unanswered::ListMalformed {
                    source: super::members::Malformed::Line(old),
                    ..
                } if *old == line
            ),
            "{why:?}"
        );
        std::fs::write(faked.machine().record, "data 17\n").expect("written");
        let why = answered(
            &arguments(&["recorded", "data", "internal"]),
            &faked.machine(),
            Instant::now(),
        )
        .expect_err("old");
        assert!(matches!(why, Unanswered::ListMalformed { .. }), "{why:?}");
    }

    #[test]
    fn a_marked_partition_not_listed_is_passed_over_and_a_listed_one_unlike_its_line_refused() {
        // Marked as the member 1 of `data`, and not listed: passed over,
        // never read -- its labels a pool of this machine's, and still no
        // member.
        let faked = Faked::new();
        faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
        faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        faked.labelled("vdb1", &committed_of(80 * MIB, &ours()));
        std::fs::write(faked.machine().members, "").expect("emptied");
        let one_disk = pool(1, 0);
        let found = super::seen(&faked.machine(), &one_disk, &[]).expect("seen");
        assert_eq!(found.members, []);
        assert_eq!(
            found.passed,
            [Passed {
                number: 1,
                device: "vdb1".to_owned(),
            }]
        );
        // Listed under another number than it is marked as, or of another
        // type: refused, naming it, nothing read or written.
        let partition = Faked::partition_guid("vdb", 0);
        let listed = super::members::Listed {
            pool: "data".to_owned(),
            number: 2,
            partition,
            transport: super::members::Transport::Internal,
        };
        let found = super::seen(&faked.machine(), &pool(2, 0), &[listed]).expect("seen");
        assert_eq!(found.members, []);
        assert!(
            found.unlike[0].starts_with(
                "/dev/vdb1 is listed as the member 2 of the pool data, and its table says it is \
                 of atomos's member type, named \"data:1\""
            ),
            "{:?}",
            found.unlike
        );
        let other = Faked::new();
        other.disk("vdb", &[written_entry([7; 16], "data:1")]);
        other.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        other.list(&format!("data:1 {} internal", written_guid(partition)));
        let why = answered(
            &arguments(&["data", "1", "0", "internal"]),
            &other.machine(),
            Instant::now(),
        )
        .expect_err("refused")
        .to_string();
        assert!(
            why.starts_with(
                "/dev/vdb1 is listed as the member 1 of the pool data, and its table says it is \
                 of another type, named \"data:1\": a member is of atomos's member type and named \
                 data:1"
            ),
            "{why}"
        );
        assert_eq!(other.recorded(), "");
        // A list that names no member of a number the pool has: refused at
        // once.
        let why = answered(
            &arguments(&["data", "2", "0", "internal"]),
            &other.machine(),
            Instant::now(),
        )
        .expect_err("refused")
        .to_string();
        assert!(
            why.starts_with("the list of this machine's members on its ESP names no data:2"),
            "{why}"
        );
        // No list: nothing created.
        std::fs::remove_file(other.machine().members).expect("removed");
        let why = answered(
            &arguments(&["data", "1", "0", "internal"]),
            &other.machine(),
            Instant::now(),
        )
        .expect_err("no list");
        assert!(matches!(why, Unanswered::NoList { .. }), "{why:?}");
        assert!(
            why.to_string()
                .contains("is not there: the machine was not given the list"),
            "{why}"
        );
        // A list that is not one, or cannot be read.
        std::fs::write(other.machine().members, "nonsense\n").expect("written");
        let why = answered(
            &arguments(&["data", "1", "0", "internal"]),
            &other.machine(),
            Instant::now(),
        )
        .expect_err("unreadable");
        assert!(
            atomos_error::said(&why).ends_with(
                "lists no members a pool is created on: \"nonsense\" is no member, its \
                 partition's GUID and what carries its disk, listed once"
            ),
            "{}",
            atomos_error::said(&why)
        );
        std::fs::remove_file(other.machine().members).expect("removed");
        std::fs::create_dir(other.machine().members).expect("made");
        let why = answered(
            &arguments(&["data", "1", "0", "internal"]),
            &other.machine(),
            Instant::now(),
        )
        .expect_err("unread");
        assert!(matches!(why, Unanswered::ListUnread { .. }), "{why:?}");
    }

    #[test]
    fn a_pool_s_guid_is_kept_once_created_and_said_to_its_import() {
        let faked = with_one_member(&[]);
        let machine = faked.machine();
        // Asked by the import before it was ever created: none imported.
        let why = answered(
            &arguments(&["recorded", "data", "internal"]),
            &machine,
            Instant::now(),
        )
        .expect_err("never created");
        assert!(
            why.to_string()
                .starts_with("the pool data is not among the pools this machine created, in "),
            "{why}"
        );
        let single = arguments(&["data", "1", "0", "internal"]);
        assert_eq!(
            answered(&single, &machine, Instant::now()).ok(),
            Some("create /dev/vdb1".to_owned())
        );
        // Created: its GUID kept, and said to the import.
        let created = arguments(&["data", "1", "0", "internal", "17"]);
        assert_eq!(
            answered(&created, &machine, Instant::now()).ok(),
            Some("recorded 17".to_owned())
        );
        assert_eq!(faked.recorded(), "data 17\n");
        // Said to the import with the one device it is taken from.
        assert_eq!(
            answered(
                &arguments(&["recorded", "data", "internal"]),
                &machine,
                Instant::now()
            )
            .ok(),
            Some("recorded 17 /dev/vdb1".to_owned())
        );
        // Kept, it is never created again, whatever its member holds now --
        // nothing, or no member at all.
        assert_eq!(
            answered(&single, &machine, Instant::now()).ok(),
            Some("recorded 17 /dev/vdb1".to_owned())
        );
        std::fs::remove_file(faked.device("vdb")).expect("removed");
        // A disk the kernel shows and that cannot be read: not imported,
        // as no copy of a member can be ruled out on it.
        let why = answered(
            &arguments(&["recorded", "data", "internal"]),
            &machine,
            Instant::now(),
        )
        .expect_err("unread");
        assert!(matches!(why, Unanswered::Unread { .. }), "{why:?}");
        std::fs::remove_file(faked.directory.path().join("sys/vdb1")).expect("removed");
        std::fs::remove_dir_all(faked.directory.path().join("sys/vdb")).expect("removed");
        assert_eq!(
            answered(&single, &machine, Instant::now()).ok(),
            Some("recorded 17".to_owned())
        );
        // Never kept over with another GUID.
        let why = answered(
            &arguments(&["data", "1", "0", "internal", "18"]),
            &machine,
            Instant::now(),
        )
        .expect_err("kept already");
        assert!(matches!(why, Unanswered::Unrecorded(_)), "{why:?}");
        // Without the ESP, nothing is created, kept or said.
        std::fs::remove_dir_all(faked.directory.path().join("efi")).expect("removed");
        for asked in [
            &single,
            &created,
            &arguments(&["recorded", "data", "internal"]),
        ] {
            let why = answered(asked, &machine, Instant::now()).expect_err("no ESP");
            assert!(
                atomos_error::said(&why)
                    .contains("so the ESP the machine booted from is not at /efi"),
                "{why}"
            );
        }
    }

    #[test]
    fn a_member_missing_past_the_patience_or_unreadable_is_refused_loudly() {
        // Listed, the first and the third on no disk the machine has.
        let faked = Faked::new();
        faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:2")]);
        faked.partition("vdb", ("vdb1", 1), 80 * MIB, &[]);
        faked.list(&format!("data:1 {} internal", written_guid([1; 16])));
        faked.list(&format!("data:3 {} internal", written_guid([3; 16])));
        let asked = arguments(&["data", "3", "2", "internal"]);
        let why = answered(&asked, &faked.machine(), Instant::now())
            .expect_err("missing")
            .to_string();
        assert!(
            why.starts_with("the member 1, 3 of the pool data is on no disk")
                && why.ends_with("put in the disk marked data:1"),
            "{why}"
        );
        // Looked for again until the patience is past.
        let started = Instant::now();
        assert!(answered(&asked, &faked.machine(), started + AGAIN).is_err());
        assert!(started.elapsed() >= AGAIN);
        // Arguments that ask about no pool, a refusal, and a disk that is
        // not there to read.
        let unasked = answered(&arguments(&["pools", "data"]), &faked.machine(), started)
            .expect_err("no pool asked about");
        assert!(
            unasked
                .to_string()
                .starts_with("asked [\"pools\", \"data\"]"),
            "{}",
            atomos_error::said(&unasked)
        );
        let small = Faked::new();
        small.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
        small.partition("vdb", ("vdb1", 1), MIB / 2, &[]);
        let why = answered(
            &arguments(&["data", "1", "0", "internal"]),
            &small.machine(),
            started,
        )
        .expect_err("too small")
        .to_string();
        assert!(why.contains("is 524288 bytes"), "{why}");
        std::fs::remove_file(faked.device("vdb")).expect("removed");
        let why = answered(&asked, &faked.machine(), started).expect_err("unread");
        assert!(matches!(why, super::Unanswered::Unread { .. }), "{why:?}");
        let said = atomos_error::said(&why);
        assert!(
            said.starts_with("the disks of the pool data could not be read: "),
            "{said}"
        );
    }
}
