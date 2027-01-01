// SPDX-License-Identifier: Apache-2.0

//! A record's entries as one value ([`Record`]): each machine's file once,
//! each intended file once by its path -- in any case, as FAT names it, and
//! none at a directory of another's --, the boot entry once, each
//! setting's selection once, every entry of a kind not known kept. They are
//! grouped by kind, in the order of their kinds, and within a kind kept in
//! the order they were read or put: a body read is written again grouped
//! so -- the same bytes where its writer grouped them, as every writer of
//! this code does -- and a newer kind's list keeps its order among them
//! (REQ-BOOT-252).

use crate::entry::{BootEntry, Entry, File, Intended, Malformed, Selection, Setting, Unknown};

/// A record's entries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Record {
    /// Its entries, each [`Entry::bounded`], in their kinds' order and,
    /// within a kind, in their own.
    entries: Vec<Entry>,
}

/// The vault's files of one copy, which open only together: this ESP's
/// seal and the wraps it opens (decision 0258, amended 2026-12-24 and
/// 2026-12-27).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Vault {
    /// The seal to the TPM.
    pub seal: Vec<u8>,
    /// The master wrap.
    pub master: Option<Vec<u8>>,
    /// The key's escrow.
    pub escrow: Option<Vec<u8>>,
    /// The passphrase wrap.
    pub unlock: Option<Vec<u8>>,
}

atomos_error::error! {
    /// Two entries a record holds once.
    #[error("the record holds {what} twice")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Twice {
        /// What it holds twice.
        pub what: String,
    }
}

atomos_error::error! {
    /// Why an entry is not put in a record.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unput {
        /// It is past its kind's bound, or no entry of its kind.
        #[error(transparent)]
        Malformed(#[from] Malformed),
        /// It would be one with an entry the record holds besides the one it
        /// replaces: an intended file at a directory of another's.
        #[error(transparent)]
        Twice(#[from] Twice),
    }
}

/// What makes two entries one -- the same file, the same intended path in
/// any case, the boot entry, the same setting -- so that a record holds one
/// of them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Identity {
    /// A machine's file.
    File(File),
    /// An intended file, by its path in small letters: FAT matches a name
    /// in any case ([`atomos_fat::names::matches`]).
    Intended(String),
    /// The boot entry.
    Boot,
    /// A setting's selection.
    Selected(Setting),
}

/// What `entry` is one with; none for an entry of a kind not known, which
/// a record keeps however many there are.
fn identity(entry: &Entry) -> Option<Identity> {
    match entry {
        Entry::File(file, _) => Some(Identity::File(*file)),
        Entry::Intended(intended) => Some(Identity::Intended(intended.path.to_ascii_lowercase())),
        Entry::Boot(_) => Some(Identity::Boot),
        Entry::Selected(selection) => Some(Identity::Selected(selection.setting)),
        Entry::Unknown(_) => None,
    }
}

/// The first of `intended` whose path lies in a directory that is, in any
/// case, the path of another of them: one name FAT holds once in its
/// directory, as a file or as a directory, so that no writer writes both.
fn within<'a>(intended: impl Iterator<Item = &'a Intended> + Clone) -> Option<Twice> {
    let files: std::collections::BTreeMap<String, &str> = intended
        .clone()
        .map(|file| (file.path.to_ascii_lowercase(), file.path.as_str()))
        .collect();
    intended.into_iter().find_map(|file| {
        let path = file.path.to_ascii_lowercase();
        path.match_indices('/')
            .find_map(|(at, _)| files.get(&path[..at]))
            .map(|directory| Twice {
                what: format!(
                    "the name {directory:?}, an intended file and a directory of the intended file \
                     {:?},",
                    file.path
                ),
            })
    })
}

/// The intended files among `entries`.
fn intended(entries: &[Entry]) -> impl Iterator<Item = &Intended> + Clone {
    entries.iter().filter_map(|entry| match entry {
        Entry::Intended(intended) => Some(intended),
        _ => None,
    })
}

/// What an entry is, as [`Twice`] says it.
fn what(entry: &Entry) -> String {
    match entry {
        Entry::File(file, _) => file.what().to_owned(),
        Entry::Intended(intended) => format!("the intended file {:?}", intended.path),
        Entry::Boot(_) => "atomos's boot entry".to_owned(),
        Entry::Selected(selection) => format!("the selection of {:?}", selection.setting),
        Entry::Unknown(unknown) => format!("an entry of the kind {:#06x}", unknown.kind),
    }
}

impl Record {
    /// A record of no entries.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The record of `entries`, in any order, each [`Entry::bounded`] as
    /// [`Entry::read`] reads one.
    ///
    /// # Errors
    ///
    /// [`Twice`], where two entries are one -- two of a file, two intended
    /// files at one path in any case, two boot entries or two selections of
    /// a setting -- or an intended file lies in a directory that is
    /// another's path.
    pub(crate) fn of(mut entries: Vec<Entry>) -> Result<Self, Twice> {
        entries.sort_by_key(Entry::kind);
        let mut held = std::collections::BTreeSet::new();
        if let Some(twice) = entries
            .iter()
            .find(|entry| identity(entry).is_some_and(|one| !held.insert(one)))
        {
            return Err(Twice { what: what(twice) });
        }
        if let Some(twice) = within(intended(&entries)) {
            return Err(twice);
        }
        Ok(Self { entries })
    }

    /// Its entries, in their order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// `entry` put in: in the place of the entry it is one with, or else
    /// last of its kind.
    ///
    /// # Errors
    ///
    /// [`Unput::Malformed`], where `entry` is past its kind's bound, or is
    /// put as of a kind not known whose kind is known; [`Unput::Twice`],
    /// where it is an intended file whose path lies in another's, or
    /// another's in its.
    pub fn put(&mut self, entry: Entry) -> Result<(), Unput> {
        let entry = entry.bounded()?;
        let one = identity(&entry);
        let same = |kept: &Entry| one.is_some() && identity(kept) == one;
        if let Entry::Intended(file) = &entry {
            let others = intended(&self.entries).filter(|kept| {
                !matches!(&one, Some(Identity::Intended(path)) if kept.path.eq_ignore_ascii_case(path))
            });
            if let Some(twice) = within(others.chain(std::iter::once(file))) {
                return Err(twice.into());
            }
        }
        if let Some(kept) = self.entries.iter_mut().find(|kept| same(kept)) {
            *kept = entry;
        } else {
            let at = self
                .entries
                .partition_point(|kept| kept.kind() <= entry.kind());
            self.entries.insert(at, entry);
        }
        Ok(())
    }

    /// The file `file` taken out; nothing where it holds none.
    pub fn take_out(&mut self, file: File) {
        self.entries
            .retain(|kept| !matches!(kept, Entry::File(held, _) if *held == file));
    }

    /// Its intent, every intended file replaced by `intended`, in its
    /// order, a later file at a path in any case taking an earlier one's
    /// place; nothing replaced where one of them is refused.
    ///
    /// # Errors
    ///
    /// [`Unput::Malformed`], where a path is no path of the volume;
    /// [`Unput::Twice`], where one lies in a directory that is another's
    /// path.
    pub fn intend(&mut self, intended: Vec<Intended>) -> Result<(), Unput> {
        let mut next = self.clone();
        next.entries
            .retain(|kept| !matches!(kept, Entry::Intended(_)));
        for file in intended {
            next.put(Entry::Intended(file))?;
        }
        *self = next;
        Ok(())
    }

    /// The bytes of `file`; none where it holds none.
    #[must_use]
    pub fn file(&self, file: File) -> Option<&[u8]> {
        self.entries.iter().find_map(|entry| match entry {
            Entry::File(held, bytes) if *held == file => Some(bytes.as_slice()),
            _ => None,
        })
    }

    /// The files its intent names, in their order.
    pub fn intended(&self) -> impl Iterator<Item = &Intended> {
        intended(&self.entries)
    }

    /// atomos's `Boot####` entry; none where it holds none.
    #[must_use]
    pub fn boot_entry(&self) -> Option<&BootEntry> {
        self.entries.iter().find_map(|entry| match entry {
            Entry::Boot(boot) => Some(boot),
            _ => None,
        })
    }

    /// The selection of `setting`; none where it holds none.
    #[must_use]
    pub fn selection(&self, setting: Setting) -> Option<&Selection> {
        self.entries.iter().find_map(|entry| match entry {
            Entry::Selected(selection) if selection.setting == setting => Some(selection),
            _ => None,
        })
    }

    /// Its entries of kinds not known here, kept as they were read.
    pub fn unknown(&self) -> impl Iterator<Item = &Unknown> {
        self.entries.iter().filter_map(|entry| match entry {
            Entry::Unknown(unknown) => Some(unknown),
            _ => None,
        })
    }

    /// The vault's files of this copy, where it holds a seal.
    #[must_use]
    pub fn vault(&self) -> Option<Vault> {
        let file = |file| self.file(file).map(<[u8]>::to_vec);
        Some(Vault {
            seal: file(File::VaultSeal)?,
            master: file(File::VaultMaster),
            escrow: file(File::VaultEscrow),
            unlock: file(File::VaultUnlock),
        })
    }

    /// Its entries on the medium: each its kind, its length and its value.
    #[must_use]
    pub(crate) fn body(&self) -> Vec<u8> {
        let mut body = Vec::new();
        for entry in &self.entries {
            let value = entry.value();
            body.extend_from_slice(&entry.kind().to_le_bytes());
            // Every value is bounded far below 4 GiB: by its kind, or, an
            // unknown one, by the copy it was read from.
            body.extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_le_bytes());
            body.extend_from_slice(&value);
        }
        body
    }
}

atomos_error::error! {
    /// Why a copy's entries are not a record.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unrecorded {
        /// An entry's head or value runs past the body's end.
        #[error("an entry at byte {at} of the body runs past its end")]
        Cut {
            /// Where the entry begins in the body.
            at: usize,
        },
        /// An entry is not one of its kind.
        #[error("the entry at byte {at} of the body is malformed")]
        Malformed {
            /// Where the entry begins in the body.
            at: usize,
            /// Why.
            #[source]
            why: Malformed,
        },
        /// Two entries are one, or an intended file lies in a directory that
        /// is another's path.
        #[error(transparent)]
        Twice(#[from] Twice),
    }
}

impl Record {
    /// The record whose entries are `body`, in any order.
    ///
    /// # Errors
    ///
    /// [`Unrecorded`], naming the first entry that is not one of its kind
    /// whole, or the entry held twice.
    pub(crate) fn read(body: &[u8]) -> Result<Self, Unrecorded> {
        let mut entries = Vec::new();
        let mut at = 0;
        while at < body.len() {
            let head = body.get(at..at + 6).ok_or(Unrecorded::Cut { at })?;
            let kind = u16::from_le_bytes([head[0], head[1]]);
            let length = u32::from_le_bytes([head[2], head[3], head[4], head[5]]);
            let start = at + 6;
            let value = usize::try_from(length)
                .ok()
                .and_then(|length| body.get(start..start.checked_add(length)?))
                .ok_or(Unrecorded::Cut { at })?;
            entries
                .push(Entry::read(kind, value).map_err(|why| Unrecorded::Malformed { at, why })?);
            at = start + value.len();
        }
        Ok(Self::of(entries)?)
    }
}

#[cfg(test)]
mod tests {
    use super::{Record, Twice, Unput, Unrecorded, Vault};
    use crate::entry::{
        BootEntry, Count, Entry, File, Intended, Malformed, Selection, Setting, Unknown,
    };

    /// An intended file at `path`.
    fn intended(path: &str, sha: u8) -> Intended {
        Intended {
            path: path.to_owned(),
            size: 10,
            sha256: [sha; 32],
            count: Count::Uncounted,
        }
    }

    /// Verifies: REQ-BOOT-253. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_holds_each_entry_once_and_put_replaces_it() {
        let mut record = Record::new();
        record
            .put(Entry::File(File::MachineId, b"a\n".to_vec()))
            .expect("put");
        record
            .put(Entry::File(File::MachineId, b"b\n".to_vec()))
            .expect("put");
        assert_eq!(record.file(File::MachineId), Some(b"b\n".as_slice()));
        record
            .put(Entry::Boot(BootEntry {
                number: 1,
                position: 0,
                option: Vec::new(),
            }))
            .expect("put");
        record
            .put(Entry::Boot(BootEntry {
                number: 2,
                position: 1,
                option: Vec::new(),
            }))
            .expect("put");
        assert_eq!(record.boot_entry().map(|boot| boot.number), Some(2));
        record.take_out(File::MachineId);
        record.take_out(File::Settings);
        // Entries of a kind not known: each kept, the later last.
        for byte in [2, 1] {
            record
                .put(Entry::Unknown(Unknown {
                    kind: 0x9000,
                    bytes: vec![byte],
                }))
                .expect("put");
        }
        let unknown: Vec<u8> = record.unknown().map(|unknown| unknown.bytes[0]).collect();
        assert_eq!(unknown, [2, 1]);
        assert_eq!(
            record.put(Entry::Unknown(Unknown {
                kind: 0x0005,
                bytes: vec![1]
            })),
            Err(Unput::Malformed(Malformed::Known { kind: 5 }))
        );
        assert_eq!(record.file(File::MachineId), None);
        assert_eq!(
            record.put(Entry::File(File::MachineId, vec![0; 34])),
            Err(Unput::Malformed(Malformed::Long {
                what: "the machine's ID",
                length: 34,
                most: 33
            }))
        );
    }

    /// Verifies: REQ-BOOT-253. Technique: partition. Oracle: specification.
    #[test]
    fn the_intent_is_replaced_whole_a_later_file_at_a_path_in_the_earlier_s_place() {
        let mut record = Record::new();
        record
            .intend(vec![intended("b", 1), intended("a", 1), intended("b", 2)])
            .expect("intended");
        let paths: Vec<(&str, u8)> = record
            .intended()
            .map(|file| (file.path.as_str(), file.sha256[0]))
            .collect();
        assert_eq!(paths, [("b", 2), ("a", 1)]);
        record.intend(vec![intended("c", 3)]).expect("intended");
        assert_eq!(record.intended().count(), 1);
        // One refused leaves the intent as it was.
        assert!(
            record
                .intend(vec![intended("d", 4), intended("/c", 3)])
                .is_err()
        );
        let paths: Vec<&str> = record.intended().map(|file| file.path.as_str()).collect();
        assert_eq!(paths, ["c"]);
    }

    /// Verifies: REQ-BOOT-253. Technique: partition (one path in two
    /// cases; a file at a directory of another's, either put first; a
    /// sibling that only begins alike). Oracle: specification (FAT matches
    /// a name in any case and holds it once in its directory, as a file or
    /// a directory: `atomos_fat::write` refuses both).
    #[test]
    fn an_intended_path_is_one_in_any_case_and_no_file_is_another_s_directory() {
        let mut record = Record::new();
        record
            .intend(vec![
                intended("EFI/Linux/a.efi", 1),
                intended("efi/linux/A.EFI", 2),
            ])
            .expect("intended");
        let paths: Vec<(&str, u8)> = record
            .intended()
            .map(|file| (file.path.as_str(), file.sha256[0]))
            .collect();
        assert_eq!(paths, [("efi/linux/A.EFI", 2)]);
        for (first, second) in [("EFI/x", "efi/X/y.efi"), ("efi/X/y.efi", "EFI/x")] {
            assert_eq!(
                record.intend(vec![intended(first, 1), intended(second, 2)]),
                Err(Unput::Twice(Twice {
                    what: "the name \"EFI/x\", an intended file and a directory of the intended \
                           file \"efi/X/y.efi\","
                        .to_owned()
                }))
            );
            assert_eq!(record.intended().count(), 1, "{first} {second}");
        }
        record
            .put(Entry::Intended(intended("EFI/x", 3)))
            .expect("put");
        assert!(matches!(
            record.put(Entry::Intended(intended("efi/x/y", 4))),
            Err(Unput::Twice(_))
        ));
        // A file whose name only begins as another's lies in no directory
        // of it; one at a path replaces the file there, in another case.
        record
            .put(Entry::Intended(intended("EFI/xy/z", 5)))
            .expect("put");
        record
            .put(Entry::Intended(intended("efi/X", 6)))
            .expect("put");
        let paths: Vec<&str> = record.intended().map(|file| file.path.as_str()).collect();
        assert_eq!(paths, ["efi/linux/A.EFI", "efi/X", "EFI/xy/z"]);
        // As read from a body: the same.
        assert_eq!(
            Record::of(vec![
                Entry::Intended(intended("EFI/a.efi", 1)),
                Entry::Intended(intended("efi/A.efi", 1)),
            ]),
            Err(Twice {
                what: "the intended file \"efi/A.efi\"".to_owned()
            })
        );
        assert_eq!(
            Record::of(vec![
                Entry::Intended(intended("EFI/a/b", 1)),
                Entry::Intended(intended("EFI/A", 1)),
            ])
            .map_err(|twice| twice.to_string()),
            Err(
                "the record holds the name \"EFI/A\", an intended file and a directory of the \
                 intended file \"EFI/a/b\", twice"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-BOOT-248, REQ-BOOT-252. Technique: partition (a body
    /// of two kinds in the order of their kinds and in the other). Oracle:
    /// specification (the module's documentation: a body is written again
    /// grouped by kind, the same bytes where its writer grouped it).
    #[test]
    fn a_body_is_written_again_grouped_by_kind_the_same_bytes_where_it_was() {
        let seal = Entry::File(File::VaultSeal, vec![3]);
        let unknown = Entry::Unknown(Unknown {
            kind: 0x9000,
            bytes: vec![1],
        });
        let body = |entries: &[&Entry]| {
            let mut body = Vec::new();
            for entry in entries {
                let value = entry.value();
                body.extend_from_slice(&entry.kind().to_le_bytes());
                body.extend_from_slice(&u32::try_from(value.len()).expect("short").to_le_bytes());
                body.extend_from_slice(&value);
            }
            body
        };
        let grouped = body(&[&seal, &unknown]);
        let other = body(&[&unknown, &seal]);
        assert_eq!(Record::read(&grouped).expect("a record").body(), grouped);
        let read = Record::read(&other).expect("a record");
        assert_eq!(read.body(), grouped);
        assert_ne!(read.body(), other);
    }

    /// Verifies: REQ-BOOT-248, REQ-BOOT-253. Technique: partition.
    /// Oracle: specification.
    #[test]
    fn a_record_read_from_its_body_is_the_record_in_any_order_it_was_put() {
        let entries = vec![
            Entry::Unknown(Unknown {
                kind: 0x9000,
                bytes: vec![1],
            }),
            Entry::Selected(Selection {
                setting: Setting::Keyboard,
                value: "de".to_owned(),
                actor: "admin".to_owned(),
                time: 5,
                client: "atomos-settings".to_owned(),
            }),
            Entry::Intended(intended("EFI/BOOT/BOOTX64.EFI", 4)),
            Entry::File(File::VaultSeal, vec![3; 100]),
            Entry::Unknown(Unknown {
                kind: 0x9000,
                bytes: vec![0],
            }),
        ];
        let record = Record::of(entries.clone()).expect("a record");
        assert_eq!(Record::read(&record.body()), Ok(record.clone()));
        // Within a kind, the order read: the newer kind's two entries as
        // they came.
        let unknown: Vec<&[u8]> = record
            .unknown()
            .map(|unknown| unknown.bytes.as_slice())
            .collect();
        assert_eq!(unknown, [&[1][..], &[0][..]]);
        let mut reversed = entries;
        reversed.reverse();
        let reversed = Record::of(reversed).expect("a record");
        let unknown: Vec<&[u8]> = reversed
            .unknown()
            .map(|unknown| unknown.bytes.as_slice())
            .collect();
        assert_eq!(unknown, [&[0][..], &[1][..]]);
        assert_eq!(
            record
                .selection(Setting::Keyboard)
                .map(|selection| selection.value.as_str()),
            Some("de")
        );
        assert_eq!(record.selection(Setting::TimeZone), None);
        assert_eq!(record.intended().count(), 1);
        assert_eq!(record.boot_entry(), None);
        // The kinds' order: the seal (5), the intent (0x101), the
        // selection (0x201), the unknown kind (0x9000) twice.
        let kinds: Vec<u16> = record.entries().iter().map(Entry::kind).collect();
        assert_eq!(kinds, [0x0005, 0x0101, 0x0201, 0x9000, 0x9000]);
    }

    /// Verifies: REQ-BOOT-248. Technique: partition. Oracle: specification.
    #[test]
    fn a_body_of_an_entry_twice_or_cut_or_malformed_is_no_record() {
        let twice = [
            Entry::File(File::Pools, vec![1]),
            Entry::File(File::Pools, vec![2]),
        ];
        assert_eq!(
            Record::of(twice.to_vec()),
            Err(Twice {
                what: "the record of the pools".to_owned()
            })
        );
        let mut body = Vec::new();
        for entry in &twice {
            body.extend_from_slice(&entry.kind().to_le_bytes());
            body.extend_from_slice(&1_u32.to_le_bytes());
            body.extend_from_slice(&entry.value());
        }
        assert_eq!(
            Record::read(&body).expect_err("twice").to_string(),
            "the record holds the record of the pools twice"
        );
        // Every cut of a body of one entry, but the empty body and the
        // whole.
        let whole = Record::of(vec![Entry::File(File::Pools, vec![7; 9])])
            .expect("a record")
            .body();
        for cut in 1..whole.len() {
            assert_eq!(Record::read(&whole[..cut]), Err(Unrecorded::Cut { at: 0 }));
        }
        assert_eq!(Record::read(&[]), Ok(Record::new()));
        assert_eq!(
            Unrecorded::Cut { at: 6 }.to_string(),
            "an entry at byte 6 of the body runs past its end"
        );
        // A length past the body, and one no `usize` holds on any target.
        let mut long = vec![0x03, 0x00];
        long.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(Record::read(&long), Err(Unrecorded::Cut { at: 0 }));
        // A malformed entry after a whole one, said with its place.
        let mut malformed = whole;
        malformed.extend_from_slice(&[0x01, 0x00, 34, 0, 0, 0]);
        malformed.extend_from_slice(&[0; 34]);
        assert_eq!(
            Record::read(&malformed).expect_err("malformed").to_string(),
            "the entry at byte 15 of the body is malformed"
        );
        for (what, entry) in [
            ("the intended file \"a\"", Entry::Intended(intended("a", 0))),
            (
                "atomos's boot entry",
                Entry::Boot(BootEntry {
                    number: 0,
                    position: 0,
                    option: Vec::new(),
                }),
            ),
            (
                "the selection of TimeZone",
                Entry::Selected(Selection {
                    setting: Setting::TimeZone,
                    value: String::new(),
                    actor: String::new(),
                    time: 0,
                    client: String::new(),
                }),
            ),
        ] {
            assert_eq!(
                Record::of(vec![entry.clone(), entry]),
                Err(Twice {
                    what: what.to_owned()
                })
            );
        }
        assert_eq!(
            super::what(&Entry::Unknown(Unknown {
                kind: 0x9000,
                bytes: Vec::new()
            })),
            "an entry of the kind 0x9000"
        );
    }

    /// Verifies: REQ-BOOT-249. Technique: partition. Oracle: specification
    /// (0258: a seal and the wraps it opens, of one ESP).
    #[test]
    fn the_vault_s_files_are_one_set_and_none_without_a_seal() {
        let mut record = Record::new();
        record
            .put(Entry::File(File::VaultMaster, vec![2]))
            .expect("put");
        assert_eq!(record.vault(), None);
        record
            .put(Entry::File(File::VaultSeal, vec![1]))
            .expect("put");
        record
            .put(Entry::File(File::VaultEscrow, vec![3]))
            .expect("put");
        assert_eq!(
            record.vault(),
            Some(Vault {
                seal: vec![1],
                master: Some(vec![2]),
                escrow: Some(vec![3]),
                unlock: None,
            })
        );
    }
}
