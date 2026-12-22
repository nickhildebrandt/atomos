// SPDX-License-Identifier: Apache-2.0

//! A journal file verified as `journalctl --verify` verifies it: systemd
//! 257.13's `journal_file_verify` (`src/libsystemd/sd-journal/
//! journal-verify.c`), ported check by check, and the HMAC of its seals
//! (`journal-authenticate.c`).
//!
//! The walk has two passes, as systemd's has:
//!
//! 1. **Every object, in the order of the file**, from the end of the
//!    header to the tail object: each one's own checks, the counts the
//!    header keeps, the entries' sequence numbers and times -- and every
//!    **tag**: its sequence number, its epoch following the last one's
//!    where the file says it was sealed continuously, the entries since the
//!    last tag inside the tag's epoch, and its HMAC-SHA-256, keyed with the
//!    epoch's key ([`Epochs`]), over the header's sealed fields (the first
//!    tag) and every object since the tag before it, each over the fields
//!    journald never changes once it wrote them.
//! 2. **Everything the file reaches from its two entry points**: the data
//!    hash table -- every chain without a cycle, every data object in the
//!    bucket its hash says, its entries sorted and each an entry -- and the
//!    main entry array -- sorted, every entry in it, every data object of an
//!    entry in the data hash table and linking the entry back.
//!
//! **What it proves** ([`Proof`]): the entries up to the last tag, sealed
//! -- and the entries after it, which nothing proves, apart: journald
//! seals at the end of an epoch, so the file it still writes always ends
//! in entries no tag covers yet, and one it puts away does where its final
//! tag could not be written (`journal_file_write_final_tag` is best-effort:
//! a file at its size limit, a pool at its free-space floor). A verdict
//! never takes those entries for proved.
//!
//! **A file journald was still writing** -- any state but `ARCHIVED` -- is
//! verified the same way, every seal held, with what journald changes in
//! place as it writes left out: the header's counts and its tail entry,
//! which a copy taken while journald appended catches a step apart, and
//! every link beyond the last object the header names, which a copy
//! catches newer than the header. Every link below it, every sealed entry
//! in the main entry array -- its first items, in the order of the file --
//! and every data object of a sealed entry linking it back, is held as in
//! a file put away.
//!
//! **Where it departs from systemd, on purpose**, each one stricter:
//!
//! - **A data or field object's hash is not computed again** from its
//!   payload, so no payload is decompressed and no hash function of the
//!   format is written here. The seal covers both the hash and the payload
//!   of every object up to the last tag, so a payload changed there fails
//!   the tag; after the last tag nothing is proved either way, and the
//!   verdict says so.
//! - **The walk is linear in the file.** The data hash table is walked once,
//!   before the main entry array, and what it found answers whether an
//!   entry's data object is in the table and links the entry back; systemd
//!   walks a bucket's chain and a data object's entry arrays again for
//!   every item of every entry, which a forged file of long chains makes
//!   quadratic -- and a chain that loops back, endless. And **an entry array
//!   belongs to one data object**: journald gives each its own chain, and
//!   one reached from a second is refused, where systemd walks it again for
//!   each.
//! - **Every bound is checked before a read**, and the walk ends: each
//!   step moves forward by an object's size, each chain by a count the file
//!   cannot exceed.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime};

use atomos_cryptography::fsprg::{self, MasterKey, State};
use atomos_cryptography::{mac, policy, secret};
use atomos_journal::file::{
    self, Broken, COMPRESSED, COMPRESSIONS, Kind, OBJECT_HEADER, Object, aligned, at, broken,
    compatible, data, entry, entry_array, padded, tag,
};

use super::file::Journal;
use super::{BootEntries, Entries, Mark, Marked, Marker, Proof};

/// The key of every epoch a journal was sealed in, from its verification
/// key: the master key its seed gives, made once. Nothing of one file's
/// verification is kept for the next: the state of the epoch a walk asked
/// last is the walk's own ([`Walk`]), so a file's verdict never depends on
/// which file was verified before it.
pub(super) struct Epochs {
    /// The seed.
    seed: secret::Bytes,
    /// The master key the seed gives.
    master: MasterKey,
    /// When the first epoch began, in microseconds since 1970
    /// (`fss_start_usec`).
    start: u64,
    /// How long an epoch is, in microseconds (`fss_interval_usec`).
    interval: u64,
}

impl std::fmt::Debug for Epochs {
    /// The epochs, and nothing of the seed or a key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Epochs")
            .field("start", &self.start)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// How many epochs ahead of the state asked last a key is had by evolving
/// it, one squaring modulo the 1536-bit `n` each, rather than by seeking
/// from the seed: a seek raises two residues modulo the 768-bit primes to
/// exponents of their size, some 450 such squarings' work. So a tag costs
/// the verifier no more than the squarings it cost whoever sealed it, or one
/// seek: a forged file of many tags, each a few epochs on, is not a seek
/// apiece.
const EVOLVED_AHEAD: u64 = 256;

/// The key of an epoch could not be had: OpenSSL refused.
#[derive(Debug, thiserror::Error)]
#[error("the key of an epoch could not be derived")]
pub struct Underived(#[from] atomos_cryptography::fsprg::Error);

impl Epochs {
    /// The epochs of the seed `seed`, starting at `start` microseconds since
    /// 1970 and `interval` microseconds long.
    ///
    /// # Errors
    ///
    /// [`Underived`], where OpenSSL refused.
    pub(super) fn new(seed: secret::Bytes, start: u64, interval: u64) -> Result<Self, Underived> {
        let master = MasterKey::generated(&seed, fsprg::SECURITY)?;
        Ok(Self {
            seed,
            master,
            start,
            interval,
        })
    }

    /// When `epoch` begins and ends, in microseconds since 1970: none for
    /// an epoch that ends after any time an entry can hold
    /// (`VALID_REALTIME`). systemd computes it in arithmetic that wraps, so
    /// a tag of an epoch far enough ahead -- one squaring an epoch from
    /// the state an intruder holds -- would claim a past span; refused
    /// here instead.
    fn span(&self, epoch: u64) -> Option<(u64, u64)> {
        let begins = epoch
            .checked_mul(self.interval)
            .and_then(|offset| self.start.checked_add(offset))?;
        let ends = begins.checked_add(self.interval)?;
        file::valid_realtime(ends).then_some((begins, ends))
    }

    /// The HMAC key of `epoch`, for the tag at `at`: its state's first 256
    /// bits (`journal_file_hmac_start`), HMAC-SHA-256 as the format fixes it
    /// ([`policy::JOURNAL_SEAL`]). `last` is the state of the epoch asked
    /// last, from which the next is one squaring away
    /// (`journal_file_fsprg_seek`), and becomes this one's.
    pub(super) fn key(
        &self,
        last: &mut Option<State>,
        epoch: u64,
        at: u64,
    ) -> Result<mac::Key, Broken> {
        let derived = (|| -> Result<mac::Key, fsprg::Error> {
            let state = match last.take() {
                Some(mut state)
                    if epoch
                        .checked_sub(state.epoch())
                        .is_some_and(|ahead| ahead <= EVOLVED_AHEAD) =>
                {
                    while state.epoch() < epoch {
                        state.evolve()?;
                    }
                    state
                }
                _ => self.master.seek(epoch, &self.seed)?,
            };
            let key = state.key(secret::KEY, 0);
            *last = Some(state);
            mac::Key::of(&key?, &policy::JOURNAL_SEAL).map_err(|refused| refused.why.into())
        })();
        derived.or_else(|error| broken(at, atomos_error::said(&error)))
    }
}

/// The offsets of every object of one kind, in the order of the file:
/// sorted, so that whether one is among them is a bisection
/// (`contains_uint64`).
#[derive(Debug, Default)]
struct Offsets(Vec<u64>);

impl Offsets {
    /// Whether `offset` is among them.
    fn contains(&self, offset: u64) -> bool {
        self.0.binary_search(&offset).is_ok()
    }

    /// How many there are.
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
}

/// What the first pass gathered for the second.
#[derive(Debug, Default)]
struct Gathered {
    /// Every data object's offset.
    data: Offsets,
    /// Every entry's.
    entries: Offsets,
    /// Every entry array's.
    entry_arrays: Offsets,
}

/// `journal` verified with `epochs`, where it is sealed (`journal_file_verify`
/// with a key): what it proves -- the entries its tags seal, and those
/// after its last tag, which nothing proves (`journalctl --verify`'s
/// "Validated from ... to ..., final ... entries not sealed"). A file
/// journald put away is held whole; one it was writing without what it
/// changes as it writes (the module's words).
///
/// # Errors
///
/// [`Broken`]: where the file is not as the format says, or a tag fails.
pub(super) fn verified(journal: &Journal<'_>, epochs: &Epochs) -> Result<Proof, Broken> {
    if journal.header().compatible() & !compatible::SUPPORTED != 0 {
        return broken(0, "cannot verify a file with unknown extensions");
    }
    if let Some(reserved) = journal
        .header()
        .header_bytes(at::RESERVED, at::FILE_ID)
        .iter()
        .position(|byte| *byte != 0)
    {
        return broken(
            (at::RESERVED + reserved) as u64,
            "reserved field is non-zero",
        );
    }
    let mut walk = Walk::new(journal, epochs);
    let horizon = walk.objects()?;
    walk.counted()?;
    let gathered = std::mem::take(&mut walk.gathered);
    let second = Second {
        journal,
        gathered: &gathered,
        buckets: buckets(journal),
        open: walk.open,
        horizon,
        sealed: walk.sealed.map_or(0, |sealed| sealed.count),
    };
    let chained = second.data_hash_table()?;
    let marked = second.entry_array(&chained)?;
    let mut sequence = [0u8; 16];
    sequence.copy_from_slice(
        journal
            .header()
            .header_bytes(at::SEQNUM_ID, at::HEADER_SIZE),
    );
    Ok(Proof {
        sequence,
        sealed: walk.sealed,
        unsealed: walk.pending,
        last_seal: walk
            .last_tag_end
            .map(|end| SystemTime::UNIX_EPOCH + Duration::from_micros(end)),
        boots: walk.boots,
        marked,
    })
}

/// `entries` with the entry `mark` after them.
fn followed(entries: Option<Entries>, mark: Mark) -> Entries {
    match entries {
        None => Entries {
            first: mark,
            last: mark,
            count: 1,
        },
        Some(entries) => Entries {
            last: mark,
            count: entries.count + 1,
            ..entries
        },
    }
}

/// The first pass: every object in the order of the file.
struct Walk<'j, 'a, 'e> {
    /// The file.
    journal: &'j Journal<'a>,
    /// Its epochs' keys.
    epochs: &'e Epochs,
    /// The state of the epoch a key was derived for last.
    state: Option<State>,
    /// Whether journald was still writing it: any state but `ARCHIVED`.
    open: bool,
    /// The entries the tags so far seal.
    sealed: Option<Entries>,
    /// The entries since the last tag.
    pending: Option<Entries>,
    /// Every entry, boot by boot, each boot where its first entry came.
    boots: Vec<BootEntries>,
    /// Where each boot is among them: a lookup, so that a forged file of
    /// many boots is walked in linear time.
    boot_at: HashMap<[u8; 16], usize>,
    /// The offsets gathered for the second pass.
    gathered: Gathered,
    /// Objects of each count the header keeps.
    objects: u64,
    /// Fields.
    fields: u64,
    /// Data hash tables.
    data_hash_tables: u64,
    /// Field hash tables.
    field_hash_tables: u64,
    /// Tags.
    tags: u64,
    /// The last tag's epoch.
    last_epoch: u64,
    /// Where the object after the last tag starts; nought before the first.
    last_tag: u64,
    /// The start of the last tag's epoch, in microseconds since 1970.
    last_tag_realtime: u64,
    /// The end of it, once there was a tag.
    last_tag_end: Option<u64>,
    /// The last entry's sequence number, once there was one.
    entry_seqnum: Option<u64>,
    /// The last entry's monotonic time and boot ID, once there was one.
    entry_monotonic: Option<(u64, [u8; 16])>,
    /// The last entry's wall-clock time, once there was one.
    entry_realtime: Option<u64>,
    /// The earliest wall-clock time of an entry since the last tag.
    min_entry_realtime: u64,
    /// The latest of any entry yet.
    max_entry_realtime: u64,
    /// Whether the main entry array was found.
    main_entry_array: bool,
}

impl<'j, 'a, 'e> Walk<'j, 'a, 'e> {
    /// A walk of `journal` with `epochs`, at its start.
    fn new(journal: &'j Journal<'a>, epochs: &'e Epochs) -> Self {
        Self {
            journal,
            epochs,
            state: None,
            open: journal.header().state() != file::State::Archived,
            sealed: None,
            pending: None,
            boots: Vec::new(),
            boot_at: HashMap::new(),
            gathered: Gathered::default(),
            objects: 0,
            fields: 0,
            data_hash_tables: 0,
            field_hash_tables: 0,
            tags: 0,
            last_epoch: 0,
            last_tag: 0,
            last_tag_realtime: 0,
            last_tag_end: None,
            entry_seqnum: None,
            entry_monotonic: None,
            entry_realtime: None,
            min_entry_realtime: u64::MAX,
            max_entry_realtime: 0,
            main_entry_array: false,
        }
    }

    /// Every object from the end of the header to the tail object: where
    /// the last of them ends. A sealed file holds a tag: journald seals a
    /// file as it makes it.
    fn objects(&mut self) -> Result<u64, Broken> {
        let tail = self.journal.header().tail_object_offset();
        let offset = self.journal.header().header_size();
        let end = if tail == 0 {
            offset
        } else {
            self.walked(offset, tail)?
        };
        if self.journal.header().sealed() && self.tags == 0 {
            return broken(offset, "sealed, and not one seal in it");
        }
        Ok(end)
    }

    /// The objects from `offset` to the tail object at `tail`: where the
    /// last of them ends. A tail that is no object's start is passed over,
    /// and refused.
    fn walked(&mut self, mut offset: u64, tail: u64) -> Result<u64, Broken> {
        loop {
            let object = self
                .journal
                .object(offset, None)
                .map_err(|refused| Broken {
                    at: offset,
                    why: format!("invalid object: {}", refused.why),
                })?;
            self.objects += 1;
            object_verified(self.journal, &object)?;
            self.one(&object)?;
            let next = offset + padded(object.size());
            if offset == tail {
                return Ok(next);
            }
            if next > tail {
                return broken(
                    at::TAIL_OBJECT_OFFSET as u64,
                    format!("invalid tail object pointer ({next} > {tail})"),
                );
            }
            offset = next;
        }
    }

    /// What one object adds to the walk, by its kind.
    fn one(&mut self, object: &Object<'_>) -> Result<(), Broken> {
        let offset = object.offset();
        match object.kind() {
            Kind::Data => self.gathered.data.0.push(offset),
            Kind::Field => self.fields += 1,
            Kind::Entry => self.entry(object)?,
            Kind::DataHashTable => {
                self.data_hash_tables = hash_table_verified(
                    object,
                    self.data_hash_tables,
                    self.journal.header().field(at::DATA_HASH_TABLE_OFFSET),
                    self.journal.header().field(at::DATA_HASH_TABLE_SIZE),
                )?;
            }
            Kind::FieldHashTable => {
                self.field_hash_tables = hash_table_verified(
                    object,
                    self.field_hash_tables,
                    self.journal.header().field(at::FIELD_HASH_TABLE_OFFSET),
                    self.journal.header().field(at::FIELD_HASH_TABLE_SIZE),
                )?;
            }
            Kind::EntryArray => {
                self.gathered.entry_arrays.0.push(offset);
                self.main_entry_array |= offset == self.journal.header().entry_array_offset();
            }
            Kind::Tag => self.tag(object)?,
        }
        Ok(())
    }

    /// An entry: after the first tag, no older than the last tag's epoch,
    /// its sequence number and times following the entry's before it.
    fn entry(&mut self, object: &Object<'_>) -> Result<(), Broken> {
        let offset = object.offset();
        if self.journal.header().sealed() && self.tags == 0 {
            return broken(offset, "first entry before first tag");
        }
        self.gathered.entries.0.push(offset);
        let realtime = object.field(entry::REALTIME);
        if realtime < self.last_tag_realtime {
            return broken(
                offset,
                format!(
                    "older entry after newer tag ({realtime} < {})",
                    self.last_tag_realtime
                ),
            );
        }
        let seqnum = object.field(entry::SEQNUM);
        match self.entry_seqnum {
            None if seqnum != self.journal.header().field(at::HEAD_ENTRY_SEQNUM) => {
                return broken(
                    offset,
                    format!(
                        "head entry sequence number incorrect ({seqnum} != {})",
                        self.journal.header().field(at::HEAD_ENTRY_SEQNUM)
                    ),
                );
            }
            Some(last) if last >= seqnum => {
                return broken(
                    offset,
                    format!("entry sequence number out of synchronisation ({last} >= {seqnum})"),
                );
            }
            _ => {}
        }
        self.entry_seqnum = Some(seqnum);
        let monotonic = object.field(entry::MONOTONIC);
        let mut boot = [0u8; 16];
        boot.copy_from_slice(&object.bytes()[entry::BOOT_ID..entry::BOOT_ID + 16]);
        if let Some((last, last_boot)) = self.entry_monotonic
            && last_boot == boot
            && last > monotonic
        {
            return broken(
                offset,
                format!("entry timestamp out of synchronisation ({last} > {monotonic})"),
            );
        }
        self.entry_monotonic = Some((monotonic, boot));
        if self.entry_realtime.is_none() && realtime != self.journal.header().head_entry_realtime()
        {
            return broken(
                offset,
                format!(
                    "head entry realtime timestamp incorrect ({realtime} != {})",
                    self.journal.header().head_entry_realtime()
                ),
            );
        }
        self.entry_realtime = Some(realtime);
        self.max_entry_realtime = self.max_entry_realtime.max(realtime);
        self.min_entry_realtime = self.min_entry_realtime.min(realtime);
        let mark = Mark {
            seqnum,
            realtime: SystemTime::UNIX_EPOCH + Duration::from_micros(realtime),
        };
        self.pending = Some(followed(self.pending, mark));
        self.booted(boot, mark);
        Ok(())
    }

    /// The entry `mark` counted with the entries of the boot `boot`.
    fn booted(&mut self, boot: [u8; 16], mark: Mark) {
        if let Some(&at) = self.boot_at.get(&boot) {
            let held = &mut self.boots[at];
            held.entries = followed(Some(held.entries), mark);
        } else {
            self.boot_at.insert(boot, self.boots.len());
            self.boots.push(BootEntries {
                boot,
                entries: followed(None, mark),
            });
        }
    }

    /// A tag: in a sealed file, its sequence number the next, its epoch the
    /// next where the file says it was sealed continuously, the entries
    /// since the last tag inside its epoch -- and its HMAC the one the
    /// epoch's key gives over everything since the last tag.
    fn tag(&mut self, object: &Object<'_>) -> Result<(), Broken> {
        let offset = object.offset();
        if !self.journal.header().sealed() {
            return broken(offset, "tag object in file without sealing");
        }
        let seqnum = object.field(tag::SEQNUM);
        if seqnum != self.tags + 1 {
            return broken(
                offset,
                format!(
                    "tag sequence number out of synchronisation ({seqnum} != {})",
                    self.tags + 1
                ),
            );
        }
        let epoch = object.field(tag::EPOCH);
        if self.journal.header().sealed_continuously() {
            let follows = self.tags == 0
                || (self.tags == 1 && epoch == self.last_epoch)
                || Some(epoch) == self.last_epoch.checked_add(1);
            if !follows {
                return broken(
                    offset,
                    format!(
                        "epoch sequence not continuous ({epoch} vs {})",
                        self.last_epoch
                    ),
                );
            }
        } else if epoch < self.last_epoch {
            return broken(
                offset,
                format!(
                    "epoch sequence out of synchronisation ({epoch} < {})",
                    self.last_epoch
                ),
            );
        }
        let Some((begins, ends)) = self.epochs.span(epoch) else {
            return broken(
                offset,
                format!("tag epoch {epoch} ends after any time a journal holds"),
            );
        };
        if let Some(realtime) = self.entry_realtime
            && realtime >= ends
        {
            return broken(
                offset,
                format!(
                    "tag/entry realtime timestamp out of synchronisation ({realtime} >= {ends})"
                ),
            );
        }
        if self.max_entry_realtime >= ends {
            return broken(
                offset,
                format!(
                    "entry realtime ({}) is too late with respect to tag ({ends})",
                    self.max_entry_realtime
                ),
            );
        }
        if self.min_entry_realtime < begins {
            return broken(
                offset,
                format!(
                    "entry realtime ({}) is too early with respect to tag ({begins})",
                    self.min_entry_realtime
                ),
            );
        }
        self.min_entry_realtime = u64::MAX;
        self.sealed_by(object, epoch)?;
        if let Some(pending) = self.pending.take() {
            self.sealed = Some(match self.sealed {
                None => pending,
                Some(sealed) => Entries {
                    last: pending.last,
                    count: sealed.count + pending.count,
                    ..sealed
                },
            });
        }
        self.last_tag_realtime = begins;
        self.last_tag_end = Some(ends);
        self.last_tag = offset + padded(object.size());
        self.last_epoch = epoch;
        self.tags += 1;
        Ok(())
    }

    /// Whether the tag `object` is the HMAC of everything since the last
    /// tag under the key of `epoch`: the header's sealed fields before the
    /// first, then every object up to and with the tag, each over the
    /// fields it seals (`journal_file_hmac_put_header`,
    /// `journal_file_hmac_put_object`).
    fn sealed_by(&mut self, object: &Object<'_>, epoch: u64) -> Result<(), Broken> {
        let key = self.epochs.key(&mut self.state, epoch, object.offset())?;
        let journal = self.journal;
        let mut parts: Vec<&[u8]> = Vec::new();
        let mut from = self.last_tag;
        if from == 0 {
            parts.extend(header_parts(journal));
            from = journal.header().header_size();
        }
        while from <= object.offset() {
            let sealed = journal.object(from, None)?;
            parts.extend(sealed_parts(journal, &sealed));
            from += padded(sealed.size());
        }
        let mac = &object.bytes()[tag::MAC..tag::MAC + 32];
        // A MAC OpenSSL would not compute proves nothing: refused as one
        // that does not hold.
        if matches!(key.verify_parts(parts, mac), Ok(true)) {
            Ok(())
        } else {
            broken(object.offset(), "Tag failed verification")
        }
    }

    /// The counts the header keeps, and its tail entry's fields, held to
    /// what the walk found -- in a file journald was writing, only that
    /// the main entry array it names is one, and holds every sealed entry.
    fn counted(&self) -> Result<(), Broken> {
        let journal = self.journal;
        let gathered = &self.gathered;
        if !self.main_entry_array && journal.header().entry_array_offset() != 0 {
            return broken(0, "missing main entry array");
        }
        if self.open {
            let sealed = self.sealed.map_or(0, |sealed| sealed.count);
            if journal.header().entries() < sealed {
                return broken(
                    at::ENTRIES as u64,
                    format!(
                        "sealed entries missing from the main entry array ({} < {sealed})",
                        journal.header().entries()
                    ),
                );
            }
            return Ok(());
        }
        let mismatch = |field: usize, what: &str, counted: u64| {
            let said = journal.header().field(field);
            if counted == said {
                Ok(())
            } else {
                broken(
                    field as u64,
                    format!("{what} number mismatch ({counted} != {said})"),
                )
            }
        };
        mismatch(at::OBJECTS, "object", self.objects)?;
        mismatch(at::ENTRIES, "entry", gathered.entries.len())?;
        for (field, what, counted) in [
            (at::DATA, "data", gathered.data.len()),
            (at::FIELDS, "field", self.fields),
            (at::TAGS, "tag", self.tags),
            (at::ENTRY_ARRAYS, "entry array", gathered.entry_arrays.len()),
        ] {
            if journal.header().contains(field, 8) {
                mismatch(field, what, counted)?;
            }
        }
        if let Some(seqnum) = self.entry_seqnum
            && seqnum != journal.header().field(at::TAIL_ENTRY_SEQNUM)
        {
            return broken(
                at::TAIL_ENTRY_SEQNUM as u64,
                format!(
                    "tail entry sequence number incorrect ({seqnum} != {})",
                    journal.header().field(at::TAIL_ENTRY_SEQNUM)
                ),
            );
        }
        if let Some((monotonic, boot)) = self.entry_monotonic
            && boot
                == journal
                    .header()
                    .header_bytes(at::TAIL_ENTRY_BOOT_ID, at::SEQNUM_ID)
            && journal
                .header()
                .has_compatible(compatible::TAIL_ENTRY_BOOT_ID)
            && monotonic != journal.header().tail_entry_monotonic()
        {
            return broken(
                0,
                format!(
                    "invalid tail monotonic timestamp ({monotonic} != {})",
                    journal.header().tail_entry_monotonic()
                ),
            );
        }
        if let Some(realtime) = self.entry_realtime
            && realtime != journal.header().tail_entry_realtime()
        {
            return broken(
                0,
                format!(
                    "invalid tail realtime timestamp ({realtime} != {})",
                    journal.header().tail_entry_realtime()
                ),
            );
        }
        Ok(())
    }
}

/// The parts of the header the first tag seals: all but the state and
/// what journald changes as it writes -- the tail entry's boot ID, the
/// arena's size, the tail object and every count
/// (`journal_file_hmac_put_header`).
pub(super) fn header_parts<'a>(journal: &'a Journal<'_>) -> [&'a [u8]; 4] {
    [
        journal.header().header_bytes(at::SIGNATURE, at::STATE),
        journal
            .header()
            .header_bytes(at::FILE_ID, at::TAIL_ENTRY_BOOT_ID),
        journal.header().header_bytes(at::SEQNUM_ID, at::ARENA_SIZE),
        journal
            .header()
            .header_bytes(at::DATA_HASH_TABLE_OFFSET, at::TAIL_OBJECT_OFFSET),
    ]
}

/// The parts of `object` a tag seals: its own header, then what journald
/// never changes once it wrote it -- a data or field object's hash and
/// payload, all of an entry, a tag's sequence number and epoch, nothing of
/// a hash table or an entry array (`journal_file_hmac_put_object`).
pub(super) fn sealed_parts<'a>(journal: &Journal<'_>, object: &Object<'a>) -> Vec<&'a [u8]> {
    let bytes = object.bytes();
    let header = &bytes[..16];
    match object.kind() {
        Kind::Data => vec![
            header,
            &bytes[data::HASH..data::HASH + 8],
            object_from(bytes, journal.header().data_payload_offset()),
        ],
        Kind::Field => vec![
            header,
            &bytes[file::field::HASH..file::field::HASH + 8],
            object_from(bytes, file::field::PAYLOAD),
        ],
        Kind::Entry => vec![header, &bytes[entry::SEQNUM..]],
        Kind::DataHashTable | Kind::FieldHashTable | Kind::EntryArray => vec![header],
        Kind::Tag => vec![header, &bytes[tag::SEQNUM..tag::MAC]],
    }
}

/// `bytes` from `from` on: an object's payload, after fields its size was
/// checked to hold.
fn object_from(bytes: &[u8], from: u64) -> &[u8] {
    bytes
        .get(usize::try_from(from).unwrap_or(usize::MAX)..)
        .unwrap_or_default()
}

/// A hash table, where the header says it is and as large as it says, and
/// the first of its kind: the count of its kind after it
/// (`verify_hash_table`, which lets a second one through to the check of
/// its offset; refused here as what it is).
fn hash_table_verified(
    object: &Object<'_>,
    before: u64,
    offset: u64,
    size: u64,
) -> Result<u64, Broken> {
    let what = object.kind().word();
    if before > 0 {
        return broken(object.offset(), format!("more than one {what}"));
    }
    if offset != object.offset() + OBJECT_HEADER {
        return broken(
            object.offset(),
            format!(
                "header offset for {what} invalid ({offset} != {})",
                object.offset() + OBJECT_HEADER
            ),
        );
    }
    if size != object.size() - OBJECT_HEADER {
        return broken(
            object.offset(),
            format!(
                "header size for {what} invalid ({size} != {})",
                object.size() - OBJECT_HEADER
            ),
        );
    }
    Ok(before + 1)
}

/// The superficial checks of one object, which follow no reference
/// (`journal_file_object_verify`), and its compression flags.
fn object_verified(journal: &Journal<'_>, object: &Object<'_>) -> Result<(), Broken> {
    let offset = object.offset();
    let compressed = object.flags() & COMPRESSED;
    if compressed != 0 && object.kind() != Kind::Data {
        return broken(
            offset,
            format!(
                "found compressed object of type {} that isn't of type data",
                object.kind().word()
            ),
        );
    }
    if compressed.count_ones() > 1 {
        return broken(
            offset,
            format!(
                "object has multiple compression flags set (flags: {:#x})",
                object.flags()
            ),
        );
    }
    for (flag, needed, name) in COMPRESSIONS {
        if compressed & flag != 0 && journal.header().incompatible() & needed == 0 {
            return broken(
                offset,
                format!("{name} compressed object in file without {name} compression"),
            );
        }
    }
    match object.kind() {
        Kind::Entry => {
            if let Some(item) = object
                .entry_items()
                .position(|item| item == 0 || !aligned(item))
            {
                return broken(offset, format!("invalid entry item ({item}) offset"));
            }
        }
        Kind::DataHashTable | Kind::FieldHashTable => {
            for (index, (head, tail)) in object.hash_items().enumerate() {
                if (head != 0 && !aligned(head))
                    || (tail != 0 && !aligned(tail))
                    || (head != 0) != (tail != 0)
                {
                    return broken(
                        offset,
                        format!(
                            "invalid {} item ({index}): {head:06x} {tail:06x}",
                            object.kind().word()
                        ),
                    );
                }
            }
        }
        Kind::EntryArray => {
            if let Some(index) = (0..object.entry_array_len()).find(|index| {
                let item = object.entry_array_item(*index);
                item != 0 && !aligned(item)
            }) {
                return broken(offset, format!("invalid object entry array item ({index})"));
            }
        }
        Kind::Data | Kind::Field | Kind::Tag => {}
    }
    Ok(())
}

/// The second pass: what the file reaches from its entry points.
struct Second<'j, 'a, 'g> {
    /// The file.
    journal: &'j Journal<'a>,
    /// The offsets the first pass gathered.
    gathered: &'g Gathered,
    /// The data hash table's buckets: each chain's head and tail.
    buckets: Vec<(u64, u64)>,
    /// Whether journald was still writing the file.
    open: bool,
    /// Where the last object the header names ends: in a file journald
    /// was writing, a link at or beyond it is to an object newer than the
    /// header, and ends the chain it is in -- journald only ever appends
    /// to a chain, in the order of the file.
    horizon: u64,
    /// How many entries the tags seal: the first of the file, in its order.
    sealed: u64,
}

/// The data hash table's items (`journal_file_map_data_hash_table`), each
/// bucket's head and tail: inside the arena, as the header's checks hold.
fn buckets(journal: &Journal<'_>) -> Vec<(u64, u64)> {
    let offset = journal.header().field(at::DATA_HASH_TABLE_OFFSET);
    let size = journal.header().field(at::DATA_HASH_TABLE_SIZE);
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let end = usize::try_from(offset.saturating_add(size)).unwrap_or(usize::MAX);
    journal
        .bytes()
        .get(start..end)
        .unwrap_or_default()
        .as_chunks::<8>()
        .0
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[head, tail]| (u64::from_le_bytes(*head), u64::from_le_bytes(*tail)))
        .collect()
}

/// What one walk of the data hash table found: every data object its
/// bucket's chain reaches, by offset, and the last entry it links --
/// nought where it links none.
type Chained = HashMap<u64, u64>;

impl Second<'_, '_, '_> {
    /// Whether a link to `offset` is beyond what the header names, in a
    /// file journald was writing: where the chain it is in ends.
    fn beyond(&self, offset: u64) -> bool {
        self.open && offset >= self.horizon
    }

    /// The main entry array: a chain of arrays without a cycle, as long as
    /// the header's count of entries, every item an entry, in the order of
    /// the file, and every entry verified (`verify_entry_array`). The
    /// presenting unit's markers among the entries the tags seal, each
    /// once its entry is verified.
    fn entry_array(&self, chained: &Chained) -> Result<Vec<Marked>, Broken> {
        let journal = self.journal;
        let total = journal.header().entries();
        let mut array = journal.header().entry_array_offset();
        let (mut index, mut last) = (0u64, 0u64);
        let mut marked = Vec::new();
        while index < total {
            if array == 0 {
                return broken(
                    array,
                    format!("array chain too short at {index} of {total}"),
                );
            }
            if !self.gathered.entry_arrays.contains(array) {
                return broken(array, format!("invalid array {index} of {total}"));
            }
            // An array's next one lies after it, as reading it checked: the
            // chain ends.
            let object = journal.object(array, Some(Kind::EntryArray))?;
            let next = object.field(entry_array::NEXT);
            let length = object.entry_array_len();
            let mut item = 0;
            while index < total && item < length {
                let offset = object.entry_array_item(item);
                if offset <= last {
                    return broken(
                        array,
                        format!("entry array not sorted at {index} of {total}"),
                    );
                }
                last = offset;
                if !self.gathered.entries.contains(offset) {
                    return broken(array, format!("invalid array entry at {index} of {total}"));
                }
                // The sealed entries first, each of them: an array sorted
                // and of entries alone could otherwise leave one out for a
                // newer entry where journald was still writing the file and
                // its count is not held. Put away, the count holds it, and
                // a failure is said as journalctl says it.
                if self.open
                    && index < self.sealed
                    && usize::try_from(index)
                        .ok()
                        .and_then(|at| self.gathered.entries.0.get(at))
                        != Some(&offset)
                {
                    return broken(
                        array,
                        format!("sealed entry {index} missing from the main entry array"),
                    );
                }
                let entry = journal.object(offset, Some(Kind::Entry))?;
                self.entry(chained, &entry, index + 1 == total)?;
                if index < self.sealed {
                    marked.extend(self.marked(&entry));
                }
                index += 1;
                item += 1;
            }
            array = next;
        }
        Ok(marked)
    }

    /// The marker the verified entry `entry` is, if it is one
    /// ([`Marker::of`]): by its data objects' payloads -- those journald
    /// stored as they are; a compressed one is no marker's.
    fn marked(&self, entry: &Object<'_>) -> Option<Marked> {
        let payloads = entry
            .entry_items()
            .filter_map(|offset| self.journal.object(offset, Some(Kind::Data)).ok())
            .filter(|data| data.flags() & COMPRESSED == 0)
            .map(|data| data.payload());
        let marker = Marker::of(payloads)?;
        let mut boot = [0u8; 16];
        boot.copy_from_slice(&entry.bytes()[entry::BOOT_ID..entry::BOOT_ID + 16]);
        Some(Marked {
            boot,
            seqnum: entry.field(entry::SEQNUM),
            marker,
        })
    }

    /// An entry: every data object it names is one, in the data hash table,
    /// and links back to it -- but for the last entry, whose links journald
    /// may not have finished as the file filled (`verify_entry`). The data
    /// object's links were found sorted, each an entry, as the table was
    /// walked: it links the entry where its last link is the entry or one
    /// after it (`journal_file_move_to_entry_by_offset_for_data`).
    fn entry(&self, chained: &Chained, entry: &Object<'_>, last: bool) -> Result<(), Broken> {
        for offset in entry.entry_items() {
            if !self.gathered.data.contains(offset) {
                return broken(entry.offset(), "invalid data object of entry");
            }
            let Some(&linked) = chained.get(&offset) else {
                return broken(entry.offset(), "data object missing from hash table");
            };
            if linked < entry.offset() && !last {
                return broken(
                    entry.offset(),
                    format!("entry object not referenced by linked data object at {offset:06x}"),
                );
            }
        }
        Ok(())
    }

    /// The data hash table: every bucket's chain without a cycle, its data
    /// objects of the bucket their hash says, each verified, and its tail
    /// the last of the chain (`verify_data_hash_table`). A chain ends at
    /// the first data object of another bucket, so each data object is
    /// verified once.
    fn data_hash_table(&self) -> Result<Chained, Broken> {
        let mut chained = Chained::new();
        let mut walked = HashSet::new();
        let count = self.buckets.len() as u64;
        for (index, &(head, tail)) in (0u64..).zip(&self.buckets) {
            let (mut at, mut last) = (head, 0);
            while at != 0 && !self.beyond(at) {
                if !self.gathered.data.contains(at) {
                    return broken(
                        at,
                        format!("invalid data object at hash entry {index} of {count}"),
                    );
                }
                let data = self.journal.object(at, Some(Kind::Data))?;
                let next = data.field(data::NEXT_HASH_OFFSET);
                if next != 0 && next <= at {
                    return broken(
                        at,
                        format!("hash chain has a cycle in hash entry {index} of {count}"),
                    );
                }
                if data.field(data::HASH) % count != index {
                    return broken(
                        at,
                        format!("hash value mismatch in hash entry {index} of {count}"),
                    );
                }
                chained.insert(at, self.data(&data, &mut walked)?);
                last = at;
                at = next;
            }
            if last != tail && !self.beyond(tail) {
                return broken(
                    at,
                    format!("tail hash pointer mismatch in hash table ({last} != {tail})"),
                );
            }
        }
        Ok(chained)
    }

    /// A data object's entries: its own and its arrays', sorted, each an
    /// entry of the main array (`verify_data`) -- and its arrays its own,
    /// none of them `walked` for another data object. The last entry it
    /// links, nought for none.
    fn data(&self, data: &Object<'_>, walked: &mut HashSet<u64>) -> Result<u64, Broken> {
        let at = data.offset();
        let total = data.field(data::ENTRIES);
        let mut array = data.field(data::ENTRY_ARRAY_OFFSET);
        if array != 0 && total < 2 && !self.open {
            return broken(
                at,
                format!(
                    "entry array present (entry_array_offset={array:06x}, but n_entries={total})"
                ),
            );
        }
        let mut last = data.field(data::ENTRY_OFFSET);
        if total == 0 || self.beyond(last) {
            return Ok(0);
        }
        self.linked_entry(at, last)?;
        let mut index = 1;
        while index < total {
            if self.open && (array == 0 || self.beyond(array)) {
                // journald links a new array before it counts its item.
                break;
            }
            if array == 0 {
                return broken(at, "array chain too short");
            }
            if !self.gathered.entry_arrays.contains(array) {
                return broken(at, format!("invalid array offset {array:06x}"));
            }
            if !walked.insert(array) {
                return broken(
                    at,
                    format!("entry array {array:06x} of more than one data object"),
                );
            }
            let object = self.journal.object(array, Some(Kind::EntryArray))?;
            let next = object.field(entry_array::NEXT);
            let length = object.entry_array_len();
            let mut item = 0;
            while index < total && item < length {
                let offset = object.entry_array_item(item);
                if self.beyond(offset) {
                    return Ok(last);
                }
                if offset <= last {
                    return broken(
                        at,
                        format!("data object's entry array not sorted ({offset} <= {last})"),
                    );
                }
                last = offset;
                self.linked_entry(at, offset)?;
                index += 1;
                item += 1;
            }
            array = next;
        }
        Ok(last)
    }

    /// The entry at `offset` a data object at `at` links: an entry -- and
    /// so in the main entry array, which the first pass counted every entry
    /// of and [`Self::entry_array`] found each one in (systemd asks the
    /// main array again, `entry object doesn't exist in the main entry
    /// array`, which cannot fail here).
    fn linked_entry(&self, at: u64, offset: u64) -> Result<(), Broken> {
        if self.gathered.entries.contains(offset) {
            Ok(())
        } else {
            broken(
                at,
                format!("data object references invalid entry at {offset:06x}"),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::file::{Kind, at, compatible, data, entry, entry_array, tag};

    use super::super::tests::forging::{
        ACTIVE, ARCHIVED, Forged, RESTARTED, UNSEALED, WIDE, begins, epochs, failed, items, judged,
        number, of_kind, of_the_last_entry_alone, realtime_of, sealed_by_tag,
    };
    use super::super::{Proof, Unverified, Verdict};
    use super::{Journal, verified};

    /// What `bytes` prove, verified with the fixtures' key.
    fn proved(bytes: &[u8]) -> Proof {
        verified(&Journal::read(bytes).expect("a header"), &epochs()).expect("verified")
    }

    /// Whether `bytes` pass their verification with the fixtures' key.
    fn passes(bytes: &[u8]) -> bool {
        verified(&Journal::read(bytes).expect("a header"), &epochs()).is_ok()
    }

    /// Each forged file fails, saying what its line says.
    fn each_fails(cases: Vec<(&str, Forged)>) {
        for (said, forged) in cases {
            let why = failed(&forged.0);
            assert!(why.contains(said), "said {why:?}, not {said:?}");
        }
    }

    /// The offset of a header's field.
    fn field(offset: usize) -> u64 {
        offset as u64
    }

    /// The field of `offset` in the object at `object`.
    fn in_object(object: u64, offset: usize) -> u64 {
        object + offset as u64
    }

    /// The tag `number` (from one) of `bytes`: where it is and its epoch.
    fn tag_of(bytes: &[u8], number_of: usize) -> (u64, u64) {
        let offset = of_kind(bytes, Kind::Tag)[number_of - 1];
        (offset, number(bytes, in_object(offset, tag::EPOCH), 8))
    }

    /// Where the data hash table's item for the data object at `offset`
    /// is: its bucket's head, and its tail eight bytes after it.
    fn bucket_of(bytes: &[u8], offset: u64) -> u64 {
        let table = number(bytes, field(at::DATA_HASH_TABLE_OFFSET), 8);
        let count = number(bytes, field(at::DATA_HASH_TABLE_SIZE), 8) / 16;
        table + number(bytes, in_object(offset, data::HASH), 8) % count * 16
    }

    /// The first bucket of `bytes` that holds no data object: its index,
    /// and where it is.
    fn empty_bucket(bytes: &[u8]) -> (u64, u64) {
        let table = number(bytes, field(at::DATA_HASH_TABLE_OFFSET), 8);
        let count = number(bytes, field(at::DATA_HASH_TABLE_SIZE), 8) / 16;
        (0..count)
            .map(|index| (index, table + index * 16))
            .find(|(_, offset)| number(bytes, *offset, 8) == 0)
            .expect("an empty bucket")
    }

    /// The data objects at the end of their buckets' chains.
    fn chain_ends(bytes: &[u8]) -> Vec<u64> {
        of_kind(bytes, Kind::Data)
            .into_iter()
            .filter(|offset| number(bytes, in_object(*offset, data::NEXT_HASH_OFFSET), 8) == 0)
            .collect()
    }

    #[test]
    fn the_epochs_say_when_they_are_and_nothing_of_their_seed() {
        let shown = format!("{:?}", epochs());
        assert!(
            shown.starts_with("Epochs { start: ") && shown.ends_with("interval: 1000000, .. }"),
            "{shown}"
        );
    }

    #[test]
    fn a_key_evolved_ahead_is_the_key_sought_from_the_seed() {
        let signed =
            |key: atomos_cryptography::mac::Key| key.sign_parts([&b"sealed"[..]]).expect("a MAC");
        let epochs = epochs();
        let mut evolving = None;
        // The first sought, the next as far ahead as is evolved, and the
        // last one further, sought again.
        for epoch in [1, 1 + super::EVOLVED_AHEAD, 2 + 2 * super::EVOLVED_AHEAD] {
            assert_eq!(
                signed(epochs.key(&mut evolving, epoch, 0).expect("a key")),
                signed(epochs.key(&mut None, epoch, 0).expect("a key")),
            );
            assert_eq!(
                evolving
                    .as_ref()
                    .map(atomos_cryptography::fsprg::State::epoch),
                Some(epoch)
            );
        }
    }

    #[test]
    fn journald_s_own_files_verify_compact_and_wide_and_a_restarted_one_does_not() {
        for bytes in [ARCHIVED, ACTIVE, WIDE, UNSEALED] {
            assert!(passes(bytes));
        }
        assert!(failed(RESTARTED).contains("Tag failed verification"));
        // Every entry's items read as the file lays them out: four bytes in
        // a compact file, sixteen in a wide one -- each a data object.
        for bytes in [ARCHIVED, WIDE] {
            let data = of_kind(bytes, Kind::Data);
            for entry in of_kind(bytes, Kind::Entry) {
                assert!(items(bytes, entry).iter().all(|item| data.contains(item)));
            }
        }
    }

    #[test]
    fn the_header_outside_the_seal_is_held_to_what_the_walk_found() {
        let tags = of_kind(ARCHIVED, Kind::Tag);
        let last = *tags.last().expect("a tag");
        let file = || Forged::of(ARCHIVED);
        each_fails(vec![
            (
                "cannot verify a file with unknown extensions",
                file().changed(field(at::COMPATIBLE), |flags| flags | 1 << 5),
            ),
            (
                "000011: reserved field is non-zero",
                file().byte(field(at::RESERVED), 1),
            ),
            (
                "object number mismatch",
                file().changed(field(at::OBJECTS), |count| count - 1),
            ),
            (
                "entry number mismatch",
                file().changed(field(at::ENTRIES), |count| count - 1),
            ),
            (
                "data number mismatch",
                file().changed(field(at::DATA), |count| count + 1),
            ),
            (
                "missing main entry array",
                file().put(
                    field(at::ENTRY_ARRAY_OFFSET),
                    of_kind(ARCHIVED, Kind::Entry)[0],
                ),
            ),
            (
                "tail entry sequence number incorrect",
                file().changed(field(at::TAIL_ENTRY_SEQNUM), |seqnum| seqnum + 1),
            ),
            (
                "invalid tail monotonic timestamp",
                file().changed(field(at::TAIL_ENTRY_MONOTONIC), |time| time + 1),
            ),
            (
                "invalid tail realtime timestamp",
                file().changed(field(at::TAIL_ENTRY_REALTIME), |time| time + 1),
            ),
            (
                "head entry sequence number incorrect",
                file().changed(field(at::HEAD_ENTRY_SEQNUM), |seqnum| seqnum + 5),
            ),
            (
                "head entry realtime timestamp incorrect",
                file().changed(field(at::HEAD_ENTRY_REALTIME), |time| time + 1),
            ),
            (
                "invalid tail object pointer",
                file().put(field(at::TAIL_OBJECT_OFFSET), last + 8),
            ),
        ]);
    }

    #[test]
    fn every_object_is_held_to_its_kind_as_the_walk_reaches_it() {
        let entries = of_kind(ARCHIVED, Kind::Entry);
        let first_data = of_kind(ARCHIVED, Kind::Data)[0];
        let field_table = of_kind(ARCHIVED, Kind::FieldHashTable)[0];
        let data_table = of_kind(ARCHIVED, Kind::DataHashTable)[0];
        let array = of_kind(ARCHIVED, Kind::EntryArray)[0];
        let file = || Forged::of(ARCHIVED);
        each_fails(vec![
            ("an object of invalid type (9)", file().byte(entries[0], 9)),
            (
                "found compressed object of type entry",
                file().byte(entries[0] + 1, 1),
            ),
            (
                "multiple compression flags set (flags: 0x3)",
                file().byte(first_data + 1, 3),
            ),
            (
                "XZ compressed object in file without XZ compression",
                file().byte(first_data + 1, 1),
            ),
            (
                "invalid entry item (0) offset",
                file().set(entries[0] + 64, 4, 0),
            ),
            (
                "invalid field hash table item (0)",
                file().put(field_table + 16, 1),
            ),
            (
                "invalid object entry array item (0)",
                file().set(array + 24, 4, 3),
            ),
            (
                "header offset for data hash table invalid",
                file().byte(field_table, 4),
            ),
            ("more than one field hash table", file().byte(data_table, 5)),
            (
                "header size for data hash table invalid",
                file().changed(field(at::DATA_HASH_TABLE_SIZE), |size| size - 16),
            ),
        ]);
    }

    #[test]
    fn a_sealed_file_is_sealed_from_its_header_to_its_last_object() {
        let second = of_kind(ARCHIVED, Kind::Entry)[1];
        each_fails(vec![
            (
                "sealed, and not one seal in it",
                Forged::of(ARCHIVED).emptied(),
            ),
            (
                "first entry before first tag",
                Forged::of(UNSEALED).changed(field(at::COMPATIBLE), |flags| {
                    flags | u64::from(compatible::SEALED)
                }),
            ),
            (
                "tag object in file without sealing",
                Forged::of(ARCHIVED).changed(field(at::COMPATIBLE), |flags| {
                    flags & !u64::from(compatible::SEALED)
                }),
            ),
            (
                "Tag failed verification",
                Forged::of(ARCHIVED).changed(realtime_of(second), |time| time ^ 1),
            ),
        ]);
        // A file never sealed, nothing in it: verified, and not sealed --
        // its header as short as the first format's, counting no data,
        // fields, tags or entry arrays.
        let empty = Forged::of(UNSEALED).emptied();
        assert!(passes(&empty.0));
        assert!(passes(&empty.clone().put(field(at::HEADER_SIZE), 208).0));
        let Verdict::Plain(nothing) = judged(&empty.0) else {
            panic!("a file with no seal and no entry is not said as one with no seal");
        };
        assert_eq!(
            (nothing.sealed, nothing.unsealed, nothing.boots),
            (None, None, Vec::new())
        );
        // And the file journald puts away before its first entry: sealed,
        // with nothing in it to prove.
        let sealed_empty = Forged::of(ARCHIVED).sealed_empty();
        assert_eq!(judged(&sealed_empty.0), Verdict::Empty);
    }

    #[test]
    fn the_entries_after_the_last_seal_are_proved_by_none_and_said_apart() {
        let header = |bytes: &[u8], offset: usize| number(bytes, field(offset), 8);
        let whole = proved(ARCHIVED);
        let sealed = whole.sealed.expect("sealed entries");
        assert_eq!(whole.unsealed, None, "journald sealed it to its last entry");
        assert_eq!(sealed.count, 8);
        assert_eq!(sealed.first.seqnum, header(ARCHIVED, at::HEAD_ENTRY_SEQNUM));
        assert_eq!(sealed.last.seqnum, header(ARCHIVED, at::TAIL_ENTRY_SEQNUM));
        assert_eq!(
            sealed.last.realtime,
            std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_micros(header(ARCHIVED, at::TAIL_ENTRY_REALTIME))
        );
        assert_eq!(whole.sequence[..], ARCHIVED[at::SEQNUM_ID..at::HEADER_SIZE]);
        // Put away without its final seals, as journald leaves a file whose
        // final tag it could not write: every seal holds, and the last entry
        // is proved by none.
        let cut = atomos_testkit::sealed::final_seal_cut(ARCHIVED);
        let short = proved(&cut);
        let (sealed_short, unsealed) = (
            short.sealed.expect("sealed entries"),
            short.unsealed.expect("an entry after the last seal"),
        );
        assert_eq!((sealed_short.count, unsealed.count), (7, 1));
        assert_eq!(sealed_short.first, sealed.first);
        assert_eq!(unsealed.last, sealed.last);
        assert!(matches!(judged(&cut), Verdict::Unsealed(proof) if proof == short));
        // The file journald still wrote, under a name it never gives it:
        // its unsealed entry is said as the rest are, proved by none.
        assert!(matches!(
            judged(&atomos_testkit::sealed::final_seal_cut(ACTIVE)),
            Verdict::Unsealed(_)
        ));
    }

    #[test]
    fn every_entry_is_counted_with_its_boot_sealed_or_not_in_the_order_of_the_file() {
        // One boot, its every entry: those the seals cover and the one
        // after the last seal alike.
        let cut = proved(&atomos_testkit::sealed::final_seal_cut(ARCHIVED));
        let [one] = cut.boots.as_slice() else {
            panic!("not one boot: {:?}", cut.boots);
        };
        let (sealed, unsealed) = (
            cut.sealed.expect("sealed entries"),
            cut.unsealed.expect("an entry after the last seal"),
        );
        assert_eq!(
            one.boot[..],
            ARCHIVED[at::TAIL_ENTRY_BOOT_ID..at::SEQNUM_ID]
        );
        assert_eq!(
            (one.entries.first, one.entries.last, one.entries.count),
            (sealed.first, unsealed.last, 8)
        );
        // A file with no seal whose middle entry another boot wrote: each
        // boot once, where its first entry comes, the first boot's entries
        // on both sides of the other's counted together.
        let entries = of_kind(UNSEALED, Kind::Entry);
        let boot = in_object(entries[1], entry::BOOT_ID);
        let other = Forged::of(UNSEALED).put(boot, 7).put(boot + 8, 7);
        let proof = proved(&other.0);
        let seqnums: Vec<(u64, u64, u64)> = proof
            .boots
            .iter()
            .map(|held| {
                (
                    held.entries.first.seqnum,
                    held.entries.last.seqnum,
                    held.entries.count,
                )
            })
            .collect();
        assert_eq!(seqnums, [(8, 10, 2), (9, 9, 1)]);
        assert_eq!(
            proof.boots[1].boot,
            [7, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            proof.boots[0].boot[..],
            UNSEALED[at::TAIL_ENTRY_BOOT_ID..at::SEQNUM_ID]
        );
    }

    #[test]
    fn a_file_journald_was_writing_is_verified_up_to_its_last_seal() {
        let still = atomos_testkit::sealed::final_seal_cut(ACTIVE);
        let proof = proved(&still);
        assert_eq!(
            (
                proof.sealed.map(|sealed| sealed.count),
                proof.unsealed.map(|unsealed| unsealed.count)
            ),
            (Some(2), Some(1))
        );
        // An entry it sealed, changed: failed at its tag, whatever its name
        // and its state say.
        let entries = of_kind(&still, Kind::Entry);
        let changed = Forged(still.clone()).changed(realtime_of(entries[1]), |time| time ^ 1);
        assert!(failed(&changed.0).contains("Tag failed verification"));
        // Its header copied before journald wrote the last entry: what the
        // header names ends at the last seal, and the links journald wrote
        // since -- the new data objects in their buckets, the entry in the
        // older data objects' arrays -- reach beyond it, and end there.
        let tags = of_kind(&still, Kind::Tag);
        let main = number(&still, field(at::ENTRY_ARRAY_OFFSET), 8);
        let older = Forged(still.clone())
            .put(field(at::TAIL_OBJECT_OFFSET), *tags.last().expect("a tag"))
            .put(field(at::ENTRIES), 2)
            .put(field(at::TAIL_ENTRY_OFFSET), entries[1])
            .set(field(at::TAIL_ENTRY_ARRAY_OFFSET), 4, main)
            .set(field(at::TAIL_ENTRY_ARRAY_ENTRIES), 4, 2);
        let older_proof = proved(&older.0);
        assert_eq!(older_proof.sealed, proof.sealed);
        assert_eq!(older_proof.unsealed, None);
        // The same file put away is held whole: its counts and its links.
        assert!(failed(&older.byte(field(at::STATE), 2).0).contains("number mismatch"));
        // And every sealed entry is in its main entry array, even in a
        // file journald was writing.
        let hidden = Forged(still.clone()).put(field(at::ENTRIES), 1).set(
            field(at::TAIL_ENTRY_ARRAY_ENTRIES),
            4,
            1,
        );
        assert!(failed(&hidden.0).contains("sealed entries missing from the main entry array"));
        // Nor is a sealed entry left out for a newer one: the array's
        // items are outside the seal, and its count held to the sealed
        // entries alone would let the second be swapped for the third.
        let items = main + 24;
        assert_eq!(number(&still, items + 4, 4), entries[1], "a compact array");
        let swapped = Forged(still.clone())
            .put(field(at::ENTRIES), 2)
            .set(field(at::TAIL_ENTRY_ARRAY_ENTRIES), 4, 2)
            .set(items + 4, 4, entries[2]);
        assert!(
            failed(&swapped.0).contains("sealed entry 1 missing from the main entry array"),
            "{}",
            failed(&swapped.0)
        );
        // The entry after the last seal may be left out: nothing proves it.
        let unsealed_left_out =
            Forged(still)
                .put(field(at::ENTRIES), 2)
                .set(field(at::TAIL_ENTRY_ARRAY_ENTRIES), 4, 2);
        assert_eq!(proved(&unsealed_left_out.0).sealed, proof.sealed);
    }

    #[test]
    fn tags_follow_one_another_in_their_sequence_and_their_epochs() {
        let file = || Forged::of(ARCHIVED);
        let (second, _) = tag_of(ARCHIVED, 2);
        let (third, _) = tag_of(ARCHIVED, 3);
        // The first tag whose epoch is not its predecessor's.
        let later = (2..=of_kind(ARCHIVED, Kind::Tag).len())
            .find(|number_of| tag_of(ARCHIVED, *number_of).1 > tag_of(ARCHIVED, number_of - 1).1)
            .expect("a later epoch");
        let discontinuous = || {
            file().changed(field(at::COMPATIBLE), |flags| {
                flags & !u64::from(compatible::SEALED_CONTINUOUS)
            })
        };
        each_fails(vec![
            (
                "tag sequence number out of synchronisation (5 != 2)",
                file().put(in_object(second, tag::SEQNUM), 5),
            ),
            (
                "tag epoch 18014398509481984 ends after any time a journal holds",
                file().put(in_object(tag_of(ARCHIVED, 1).0, tag::EPOCH), 1 << 54),
            ),
            (
                "ends after any time a journal holds",
                file().put(
                    in_object(tag_of(ARCHIVED, 1).0, tag::EPOCH),
                    (1 << 55) / 1_000_000,
                ),
            ),
            (
                "epoch sequence not continuous",
                file().changed(in_object(third, tag::EPOCH), |epoch| epoch + 2),
            ),
            (
                "epoch sequence out of synchronisation",
                discontinuous().resealed().put(
                    in_object(of_kind(ARCHIVED, Kind::Tag)[later], tag::EPOCH),
                    0,
                ),
            ),
        ]);
        // Sealed, but not epoch after epoch: verified, every seal holding,
        // and not proved sealed without a gap.
        assert!(matches!(
            judged(&discontinuous().resealed().0),
            Verdict::Unverified(Unverified::Discontinuous { .. })
        ));
    }

    #[test]
    fn every_entry_lies_in_the_epoch_of_the_tag_that_seals_it() {
        let file = || Forged::of(ARCHIVED);
        let entries = of_kind(ARCHIVED, Kind::Entry);
        let tags = of_kind(ARCHIVED, Kind::Tag).len();
        // A tag of a later epoch than the one before it, and the entries it
        // seals.
        let (later, sealed) = (2..=tags)
            .map(|number_of| (number_of, sealed_by_tag(ARCHIVED, number_of)))
            .find(|(number_of, sealed)| {
                !sealed.is_empty()
                    && tag_of(ARCHIVED, *number_of).1 > tag_of(ARCHIVED, number_of - 1).1
            })
            .expect("a tag of a later epoch, sealing an entry");
        let (_, epoch) = tag_of(ARCHIVED, later);
        let (_, before) = tag_of(ARCHIVED, later - 1);
        // A tag sealing two entries or more, the file's first entry not
        // among them.
        let (crowded, two) = (1..=tags)
            .map(|number_of| (number_of, sealed_by_tag(ARCHIVED, number_of)))
            .find(|(_, sealed)| sealed.len() >= 2 && sealed[0] != entries[0])
            .expect("a tag sealing two entries");
        let (_, crowded_epoch) = tag_of(ARCHIVED, crowded);
        let last_sealed = *sealed.last().expect("an entry");
        each_fails(vec![
            (
                "entry sequence number out of synchronisation",
                file().put(in_object(entries[1], entry::SEQNUM), 1),
            ),
            (
                "entry timestamp out of synchronisation",
                file().put(in_object(entries[1], entry::MONOTONIC), 0),
            ),
            (
                "tag/entry realtime timestamp out of synchronisation",
                file().put(realtime_of(last_sealed), begins(epoch + 1)),
            ),
            (
                "is too late with respect to tag",
                file().put(realtime_of(two[0]), begins(crowded_epoch + 1)),
            ),
            (
                "is too early with respect to tag",
                file().put(realtime_of(sealed[0]), begins(before)),
            ),
        ]);
        // An entry after a tag older than the tag's epoch: the first entry
        // after a tag whose epoch began later than the file's first.
        let after = (2..=tags)
            .filter(|number_of| tag_of(ARCHIVED, *number_of).1 > 0)
            .find_map(|number_of| {
                let (offset, _) = tag_of(ARCHIVED, number_of);
                entries.iter().copied().find(|entry| *entry > offset)
            })
            .expect("an entry after a later tag");
        each_fails(vec![(
            "older entry after newer tag",
            file().put(realtime_of(after), begins(0)),
        )]);
    }

    #[test]
    fn the_main_entry_array_holds_every_entry_in_the_order_of_the_file() {
        let file = || Forged::of(ARCHIVED);
        let main = number(ARCHIVED, field(at::ENTRY_ARRAY_OFFSET), 8);
        let entries = of_kind(ARCHIVED, Kind::Entry);
        let first_data = of_kind(ARCHIVED, Kind::Data)[0];
        let item = |index: u64| main + 24 + index * 4;
        each_fails(vec![
            (
                "array chain too short",
                file().put(in_object(main, entry_array::NEXT), 0),
            ),
            (
                "invalid array",
                file().put(
                    in_object(main, entry_array::NEXT),
                    *entries.last().expect("an entry"),
                ),
            ),
            (
                "entry array not sorted",
                file()
                    .set(item(0), 4, entries[1])
                    .set(item(1), 4, entries[0]),
            ),
            ("invalid array entry", file().set(item(0), 4, first_data)),
        ]);
    }

    #[test]
    fn every_data_object_of_an_entry_is_found_by_its_hash_and_links_the_entry_back() {
        let file = || Forged::of(ARCHIVED);
        let entries = of_kind(ARCHIVED, Kind::Entry);
        let arrays = of_kind(ARCHIVED, Kind::EntryArray);
        let named = items(ARCHIVED, entries[0])[0];
        // A data object of two entries, the second of them not the file's
        // last: what links the second is its entry array's one item.
        let twice = of_kind(ARCHIVED, Kind::Data)
            .into_iter()
            .find(|offset| {
                let array = number(ARCHIVED, in_object(*offset, data::ENTRY_ARRAY_OFFSET), 8);
                number(ARCHIVED, in_object(*offset, data::ENTRIES), 8) == 2
                    && number(ARCHIVED, array + 24, 4) != *entries.last().expect("an entry")
            })
            .expect("a data object of two entries");
        each_fails(vec![
            (
                "invalid data object of entry",
                file().set(entries[0] + 64, 4, arrays[0]).resealed(),
            ),
            (
                "data object missing from hash table",
                file()
                    .put(bucket_of(ARCHIVED, named), 0)
                    .put(bucket_of(ARCHIVED, named) + 8, 0),
            ),
            // Its links cut short at its first entry: sorted, each an
            // entry, and the second entry not among them.
            (
                "entry object not referenced by linked data object",
                file()
                    .put(in_object(twice, data::ENTRY_ARRAY_OFFSET), 0)
                    .put(in_object(twice, data::ENTRIES), 1),
            ),
        ]);
    }

    #[test]
    fn the_data_hash_table_chains_every_data_object_to_entries_of_the_file() {
        let file = || Forged::of(ARCHIVED);
        let entries = of_kind(ARCHIVED, Kind::Entry);
        let arrays = of_kind(ARCHIVED, Kind::EntryArray);
        let (index, empty) = empty_bucket(ARCHIVED);
        let end = chain_ends(ARCHIVED)[0];
        let alone = of_the_last_entry_alone(ARCHIVED)[0];
        let tags = of_kind(ARCHIVED, Kind::Tag);
        // A data object whose entry array has room left: counted past its
        // items, the last one counted is nought.
        let roomy = of_kind(ARCHIVED, Kind::Data)
            .into_iter()
            .find(|offset| {
                let array = number(ARCHIVED, in_object(*offset, data::ENTRY_ARRAY_OFFSET), 8);
                let total = number(ARCHIVED, in_object(*offset, data::ENTRIES), 8);
                array != 0
                    && number(ARCHIVED, in_object(array, entry_array::NEXT), 8) == 0
                    && (number(ARCHIVED, array + 8, 8) - 24) / 4 > total - 1
            })
            .expect("an entry array with room");
        let roomy_array = number(ARCHIVED, in_object(roomy, data::ENTRY_ARRAY_OFFSET), 8);
        // Two data objects of two entries each: the second given the
        // first's links, its entry array with them.
        let twice: Vec<u64> = of_kind(ARCHIVED, Kind::Data)
            .into_iter()
            .filter(|offset| number(ARCHIVED, in_object(*offset, data::ENTRIES), 8) == 2)
            .collect();
        let shared = |field| {
            (
                in_object(twice[1], field),
                number(ARCHIVED, in_object(twice[0], field), 8),
            )
        };
        let room = (number(ARCHIVED, roomy_array + 8, 8) - 24) / 4;
        each_fails(vec![
            (
                &format!("invalid data object at hash entry {index} of"),
                file().put(empty, entries[0]).put(empty + 8, entries[0]),
            ),
            (
                "hash chain has a cycle in hash entry",
                file().put(in_object(end, data::NEXT_HASH_OFFSET), end),
            ),
            (
                &format!("hash value mismatch in hash entry {index} of"),
                file().put(empty, end).put(empty + 8, end),
            ),
            (
                "tail hash pointer mismatch in hash table",
                file().put(bucket_of(ARCHIVED, end) + 8, 8),
            ),
            (
                "entry array present",
                file().put(in_object(alone, data::ENTRY_ARRAY_OFFSET), arrays[0]),
            ),
            (
                "array chain too short",
                file().put(in_object(alone, data::ENTRIES), 2),
            ),
            (
                "invalid array offset",
                file()
                    .put(in_object(alone, data::ENTRIES), 2)
                    .put(in_object(alone, data::ENTRY_ARRAY_OFFSET), entries[0]),
            ),
            (
                "data object's entry array not sorted",
                file()
                    .put(in_object(alone, data::ENTRIES), 2)
                    .put(in_object(alone, data::ENTRY_ARRAY_OFFSET), arrays[0]),
            ),
            (
                "data object references invalid entry",
                file().put(in_object(alone, data::ENTRY_OFFSET), tags[tags.len() - 1]),
            ),
            (
                "data object's entry array not sorted",
                file().put(in_object(roomy, data::ENTRIES), 1 + room),
            ),
            ("of more than one data object", {
                let ((own, its), (array, their)) =
                    (shared(data::ENTRY_OFFSET), shared(data::ENTRY_ARRAY_OFFSET));
                file().put(own, its).put(array, their)
            }),
        ]);
        // A data object of the last entry alone, its links cut: nothing in
        // the file needs them, and it is sealed as it was.
        let unlinked = file()
            .put(in_object(alone, data::ENTRY_OFFSET), 0)
            .put(in_object(alone, data::ENTRIES), 0);
        assert!(matches!(judged(&unlinked.0), Verdict::Sealed(_)));
    }
}
