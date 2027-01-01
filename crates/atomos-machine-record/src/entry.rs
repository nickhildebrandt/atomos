// SPDX-License-Identifier: Apache-2.0

//! A record's entries, typed and bounded (REQ-BOOT-253): the machine's
//! files the ESP kept and keeps no more ([`File`]), the intent of the ESP's
//! content -- each file its tree must hold ([`Intended`]) and atomos's
//! `Boot####` entry ([`BootEntry`]) -- and the machine's selections
//! ([`Selection`]); and an entry of a kind this code does not know
//! ([`Unknown`]), kept unread (REQ-BOOT-252).
//!
//! On the medium an entry is its kind, two bytes, its length, four, and
//! that many bytes of value, little-endian as FAT is. Each kind has its
//! bound; a value past it, or one its kind does not read whole, is
//! malformed, and a copy holding it is none (REQ-BOOT-248).
//!
//! **A kind's layout and bound are fixed for as long as the kind is
//! written.** An older image reads a newer one's copy after a fallback: a
//! field added to a kind, or a bound raised, would have it refuse the whole
//! copy, the vault's files with it. What a kind needs beyond its layout is
//! a new kind, which every older reader keeps unread. The layouts are held
//! byte by byte to this module's documentation by known answers written by
//! hand (the tests' `every_kind_is_laid_out_as_documented`):
//!
//! | Kind | Value |
//! | --- | --- |
//! | `0x0001` to `0x000B`, a [`File`] | its bytes |
//! | `0x0101`, an [`Intended`] file | its path (a text), its size (8 bytes), its SHA-256 (32), its count's flag (1: 0 uncounted, 1 counted) and, counted, the tries left and done (4 each) |
//! | `0x0102`, the [`BootEntry`] | its number (2), its place in `BootOrder` (2), its load option (the rest) |
//! | `0x0201`, `0x0202`, a [`Selection`] of the keyboard, of the time zone | its value, its actor and its client (texts), its time (8) |
//!
//! A text is its length in two bytes and that many bytes of UTF-8.

/// The longest path of an intended file, in bytes: the record's bound,
/// far above the longest atomos writes (a version's UKI under `EFI/Linux/`
/// with its count, under 64); each of its names is held to the FAT
/// writers' own rule besides ([`atomos_fat::names::spelled`]).
pub const PATH: usize = 255;

/// The longest load option a `Boot####` variable holds here, in bytes.
pub const LOAD_OPTION: usize = 4 << 10;

/// The longest text of a selection -- its value, its actor or its client --
/// in bytes.
pub const SELECTION_TEXT: usize = 256;

/// The length of a SHA-256 digest.
pub const SHA256: usize = 32;

/// A machine's file, which the ESP's FAT tree held and the record holds
/// instead (decision 0304 §3; 0258 and Q-130 as amended by it), each with
/// its bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum File {
    /// The machine's ID (Q-130): 32 hexadecimal digits and a line's end,
    /// as `machine-id(5)` writes it.
    MachineId,
    /// The pool members the installation laid out (`MEMBERS.ID`).
    Members,
    /// The machine's record of its pools (`pools.id`).
    Pools,
    /// The machine's settings as installed (`SETTINGS.YML`), the boot set's
    /// serials among them.
    Settings,
    /// The vault's seal to the TPM (decision 0258), this ESP's.
    VaultSeal,
    /// The vault's master wrap, which this ESP's seal opens
    /// (D-20261224-0120).
    VaultMaster,
    /// The vault key's escrow to the project's recovery key, beside this
    /// ESP's master wrap.
    VaultEscrow,
    /// The key wrap of a machine opened by a passphrase, beside this ESP's
    /// master wrap (0258, amended 2026-12-27).
    VaultUnlock,
    /// The SSH host key, sealed to the TPM.
    SshHostKey,
    /// The versions the updater refused (decision 0067).
    UpdateRefused,
    /// The beginning of a system a push cut short, as the updater notes it
    /// (`EFI/ATOMOS/update-prefix`, roadmap M9.82): which slot holds it and
    /// what of it is written, so that the next push takes it up.
    UpdatePrefix,
}

impl File {
    /// Every file, in the order of their kinds.
    pub const ALL: [Self; 11] = [
        Self::MachineId,
        Self::Members,
        Self::Pools,
        Self::Settings,
        Self::VaultSeal,
        Self::VaultMaster,
        Self::VaultEscrow,
        Self::VaultUnlock,
        Self::SshHostKey,
        Self::UpdateRefused,
        Self::UpdatePrefix,
    ];

    /// Its kind on the medium.
    #[must_use]
    pub const fn kind(self) -> u16 {
        match self {
            Self::MachineId => 0x0001,
            Self::Members => 0x0002,
            Self::Pools => 0x0003,
            Self::Settings => 0x0004,
            Self::VaultSeal => 0x0005,
            Self::VaultMaster => 0x0006,
            Self::VaultEscrow => 0x0007,
            Self::VaultUnlock => 0x0008,
            Self::SshHostKey => 0x0009,
            Self::UpdateRefused => 0x000A,
            Self::UpdatePrefix => 0x000B,
        }
    }

    /// The most bytes it holds: the machine's ID its 33; the settings a
    /// mebibyte; every other 64 KiB, the most a reader of a sealed key on
    /// the ESP ever took (`atomos-init`'s sealed key, `LARGEST`).
    #[must_use]
    pub const fn most(self) -> usize {
        match self {
            Self::MachineId => 33,
            Self::Settings => 1 << 20,
            Self::Members
            | Self::Pools
            | Self::VaultSeal
            | Self::VaultMaster
            | Self::VaultEscrow
            | Self::VaultUnlock
            | Self::SshHostKey
            | Self::UpdateRefused
            | Self::UpdatePrefix => 64 << 10,
        }
    }

    /// Where the ESP's FAT tree keeps it until the record does, its path
    /// from the volume's root as its writer writes it -- the path its
    /// owner's constant gives it, which `atomos-modules`' test of the ESP's
    /// files holds each to: what a writer moves into the record, and the
    /// file a start reads where no copy is (decision 0304 §3).
    #[must_use]
    pub const fn tree(self) -> &'static str {
        match self {
            Self::MachineId => "EFI/ATOMOS/MACHINE.ID",
            Self::Members => "EFI/ATOMOS/MEMBERS.ID",
            Self::Pools => "EFI/ATOMOS/pools.id",
            Self::Settings => "EFI/ATOMOS/SETTINGS.YML",
            Self::VaultSeal => "EFI/ATOMOS/vault/vault.tpm",
            Self::VaultMaster => "EFI/ATOMOS/vault/master",
            Self::VaultEscrow => "EFI/ATOMOS/vault/escrow",
            Self::VaultUnlock => "EFI/ATOMOS/vault/unlock",
            Self::SshHostKey => "EFI/ATOMOS/ssh/host.tpm",
            Self::UpdateRefused => "EFI/ATOMOS/update-refused",
            Self::UpdatePrefix => "EFI/ATOMOS/update-prefix",
        }
    }

    /// What it is, as a sentence names it.
    #[must_use]
    pub const fn what(self) -> &'static str {
        match self {
            Self::MachineId => "the machine's ID",
            Self::Members => "the pool members installed",
            Self::Pools => "the record of the pools",
            Self::Settings => "the settings installed",
            Self::VaultSeal => "the vault's seal",
            Self::VaultMaster => "the vault's master wrap",
            Self::VaultEscrow => "the vault key's escrow",
            Self::VaultUnlock => "the vault's passphrase wrap",
            Self::SshHostKey => "the sealed SSH host key",
            Self::UpdateRefused => "the versions refused",
            Self::UpdatePrefix => "the note of a system's beginning",
        }
    }

    /// The file of `kind`; none where no file is of it.
    #[must_use]
    pub fn of(kind: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|file| file.kind() == kind)
    }
}

/// How systemd-boot counts a version's starts, in its file's name
/// (`+LEFT-DONE`, the Boot Loader Specification's boot counting).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Count {
    /// Not counted: a version marked good, or one never counted.
    Uncounted,
    /// Counted: the tries left and the tries done.
    Counted {
        /// The tries left.
        left: u32,
        /// The tries done.
        done: u32,
    },
}

/// A file the ESP's tree must hold, as the intent names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Intended {
    /// Its path from the volume's root, `/`-separated, without its count.
    pub path: String,
    /// Its length in bytes.
    pub size: u64,
    /// The SHA-256 of its bytes.
    pub sha256: [u8; SHA256],
    /// Its count, which its name carries.
    pub count: Count,
}

/// atomos's entry among the firmware's boot options.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BootEntry {
    /// Its number, the `####` of `Boot####`.
    pub number: u16,
    /// Where it stands in `BootOrder`, from its first place.
    pub position: u16,
    /// Its `EFI_LOAD_OPTION`, as the variable holds it (UEFI 2.10, §3.1.3).
    pub option: Vec<u8>,
}

/// A setting of the machine an administrator selects at the machine
/// (the owner's words of 2026-12-28 03:05: keyboards and time zones alone).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Setting {
    /// The keyboard's layout.
    Keyboard,
    /// The time zone.
    TimeZone,
}

impl Setting {
    /// Both, in the order of their kinds: the bound of the selections.
    pub const ALL: [Self; 2] = [Self::Keyboard, Self::TimeZone];

    /// Its kind on the medium.
    #[must_use]
    pub const fn kind(self) -> u16 {
        match self {
            Self::Keyboard => 0x0201,
            Self::TimeZone => 0x0202,
        }
    }

    /// The setting of `kind`; none where no setting is of it.
    #[must_use]
    pub fn of(kind: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|setting| setting.kind() == kind)
    }
}

/// A setting's value as an administrator selected it, with who, when and
/// through what.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Selection {
    /// The setting.
    pub setting: Setting,
    /// Its value, as the setting's schema writes it.
    pub value: String,
    /// Who selected it: the account's name.
    pub actor: String,
    /// When: seconds since 1970-01-01 00:00 UTC.
    pub time: u64,
    /// The client it was selected through.
    pub client: String,
}

/// An entry of a kind this code does not know -- a newer image's, read by
/// an older one after a fallback -- kept as it was read and written again
/// unchanged (REQ-BOOT-252; no format number, D-20261223-0809).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Unknown {
    /// Its kind.
    pub kind: u16,
    /// Its value, unread.
    pub bytes: Vec<u8>,
}

/// One entry of a record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Entry {
    /// A machine's file and its bytes.
    File(File, Vec<u8>),
    /// A file the ESP's tree must hold.
    Intended(Intended),
    /// atomos's `Boot####` entry.
    Boot(BootEntry),
    /// A setting's selection.
    Selected(Selection),
    /// An entry of a kind not known here.
    Unknown(Unknown),
}

/// The kind of an intended file.
pub(crate) const INTENDED: u16 = 0x0101;

/// The kind of atomos's `Boot####` entry.
pub(crate) const BOOT: u16 = 0x0102;

atomos_error::error! {
    /// Why an entry's value is not one of its kind.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// Longer than its kind's bound.
        #[error("{what} of {length} bytes is longer than its {most}")]
        Long {
            /// What it is.
            what: &'static str,
            /// Its length.
            length: usize,
            /// Its bound.
            most: usize,
        },
        /// Its value ended before its kind's fields.
        #[error("{what} ends before its fields")]
        Short {
            /// What it is.
            what: &'static str,
        },
        /// Bytes past its kind's fields.
        #[error("{what} holds {extra} bytes past its fields")]
        Trailing {
            /// What it is.
            what: &'static str,
            /// How many.
            extra: usize,
        },
        /// A path that is no path of the volume as atomos's FAT writers write
        /// one.
        #[error(
            "the intended path {path:?} is no path of the volume: names of one to 255 ASCII letters, \
             digits, '.', '_', '+' and '-', none beginning or ending with a dot, apart by '/', 255 \
             bytes at most"
        )]
        Path {
            /// The path, as read (lossily, where it is no UTF-8).
            path: String,
        },
        /// A text that is no UTF-8.
        #[error("{what} is no UTF-8")]
        Text {
            /// What it is.
            what: &'static str,
        },
        /// A count's flag that is neither of its two.
        #[error("an intended file's count is flagged {flag}, neither 0 nor 1")]
        Count {
            /// The flag.
            flag: u8,
        },
        /// An entry put as of a kind not known whose kind is known: written,
        /// every reader would read it as that kind.
        #[error("an entry of the kind {kind:#06x} is put as unknown, and that kind is known")]
        Known {
            /// The kind.
            kind: u16,
        },
    }
}

/// A little reader of an entry's value, field by field.
struct Fields<'a> {
    /// What the value is, for its errors.
    what: &'static str,
    /// What is left of it.
    rest: &'a [u8],
}

impl<'a> Fields<'a> {
    /// The next `n` bytes.
    fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        if self.rest.len() < n {
            return Err(Malformed::Short { what: self.what });
        }
        let (taken, rest) = self.rest.split_at(n);
        self.rest = rest;
        Ok(taken)
    }

    /// The next `N` bytes, as an array.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        let mut array = [0; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    /// A text: its length in two bytes, then its UTF-8, `most` at most.
    fn text(&mut self, what: &'static str, most: usize) -> Result<String, Malformed> {
        let length = usize::from(u16::from_le_bytes(self.array()?));
        if length > most {
            return Err(Malformed::Long { what, length, most });
        }
        String::from_utf8(self.take(length)?.to_vec()).map_err(|_| Malformed::Text { what })
    }

    /// The end: nothing left.
    fn end(self) -> Result<(), Malformed> {
        match self.rest.len() {
            0 => Ok(()),
            extra => Err(Malformed::Trailing {
                what: self.what,
                extra,
            }),
        }
    }
}

/// Whether this code reads entries of `kind`.
fn known(kind: u16) -> bool {
    File::of(kind).is_some() || Setting::of(kind).is_some() || kind == INTENDED || kind == BOOT
}

/// Appends a text: its length in two bytes, then its bytes. Only a
/// [`Entry::bounded`] entry's texts are written, none past 256 bytes, so
/// that the length's two bytes hold every one.
fn put_text(out: &mut Vec<u8>, text: &str) {
    let length = u16::try_from(text.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(text.as_bytes());
}

/// Whether `path` is a path of the volume as atomos's FAT writers write
/// one: [`PATH`] bytes at most, its names apart by `/`, each one they write
/// ([`atomos_fat::names::spelled`]).
#[must_use]
pub fn path_of_the_volume(path: &str) -> bool {
    path.len() <= PATH
        && path
            .split('/')
            .all(|name| atomos_fat::names::spelled(name).is_some())
}

impl Entry {
    /// Its kind on the medium.
    #[must_use]
    pub fn kind(&self) -> u16 {
        match self {
            Self::File(file, _) => file.kind(),
            Self::Intended(_) => INTENDED,
            Self::Boot(_) => BOOT,
            Self::Selected(selection) => selection.setting.kind(),
            Self::Unknown(unknown) => unknown.kind,
        }
    }

    /// Itself, where its kind's bounds hold it.
    ///
    /// # Errors
    ///
    /// [`Malformed`], naming the bound it is past or the path it is not.
    pub fn bounded(self) -> Result<Self, Malformed> {
        let long = |what, length, most| {
            if length > most {
                Err(Malformed::Long { what, length, most })
            } else {
                Ok(())
            }
        };
        match &self {
            Self::File(file, bytes) => long(file.what(), bytes.len(), file.most())?,
            Self::Intended(intended) => {
                if !path_of_the_volume(&intended.path) {
                    return Err(Malformed::Path {
                        path: intended.path.clone(),
                    });
                }
            }
            Self::Boot(boot) => long("a load option", boot.option.len(), LOAD_OPTION)?,
            Self::Selected(selection) => {
                long("a selection's value", selection.value.len(), SELECTION_TEXT)?;
                long("a selection's actor", selection.actor.len(), SELECTION_TEXT)?;
                long(
                    "a selection's client",
                    selection.client.len(),
                    SELECTION_TEXT,
                )?;
            }
            Self::Unknown(unknown) => {
                if known(unknown.kind) {
                    return Err(Malformed::Known { kind: unknown.kind });
                }
            }
        }
        Ok(self)
    }

    /// Its value on the medium, where it is [`Self::bounded`]: a record
    /// holds no other.
    #[must_use]
    pub(crate) fn value(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::File(_, bytes) | Self::Unknown(Unknown { bytes, .. }) => {
                out.extend_from_slice(bytes);
            }
            Self::Intended(intended) => {
                put_text(&mut out, &intended.path);
                out.extend_from_slice(&intended.size.to_le_bytes());
                out.extend_from_slice(&intended.sha256);
                match intended.count {
                    Count::Uncounted => out.push(0),
                    Count::Counted { left, done } => {
                        out.push(1);
                        out.extend_from_slice(&left.to_le_bytes());
                        out.extend_from_slice(&done.to_le_bytes());
                    }
                }
            }
            Self::Boot(boot) => {
                out.extend_from_slice(&boot.number.to_le_bytes());
                out.extend_from_slice(&boot.position.to_le_bytes());
                out.extend_from_slice(&boot.option);
            }
            Self::Selected(selection) => {
                put_text(&mut out, &selection.value);
                put_text(&mut out, &selection.actor);
                put_text(&mut out, &selection.client);
                out.extend_from_slice(&selection.time.to_le_bytes());
            }
        }
        out
    }

    /// The entry of `kind` whose value is `value`: an [`Unknown`] where
    /// this code knows no such kind.
    ///
    /// # Errors
    ///
    /// [`Malformed`], where a known kind's value is not one of it whole or
    /// is past its bound.
    pub fn read(kind: u16, value: &[u8]) -> Result<Self, Malformed> {
        if let Some(file) = File::of(kind) {
            return Self::File(file, value.to_vec()).bounded();
        }
        if let Some(setting) = Setting::of(kind) {
            let mut fields = Fields {
                what: "a selection",
                rest: value,
            };
            let value = fields.text("a selection's value", SELECTION_TEXT)?;
            let actor = fields.text("a selection's actor", SELECTION_TEXT)?;
            let client = fields.text("a selection's client", SELECTION_TEXT)?;
            let time = u64::from_le_bytes(fields.array()?);
            fields.end()?;
            return Ok(Self::Selected(Selection {
                setting,
                value,
                actor,
                time,
                client,
            }));
        }
        match kind {
            INTENDED => {
                let mut fields = Fields {
                    what: "an intended file",
                    rest: value,
                };
                let path = fields.text("an intended path", PATH)?;
                let size = u64::from_le_bytes(fields.array()?);
                let sha256 = fields.array()?;
                let count = match fields.array::<1>()? {
                    [0] => Count::Uncounted,
                    [1] => Count::Counted {
                        left: u32::from_le_bytes(fields.array()?),
                        done: u32::from_le_bytes(fields.array()?),
                    },
                    [flag] => return Err(Malformed::Count { flag }),
                };
                fields.end()?;
                Self::Intended(Intended {
                    path,
                    size,
                    sha256,
                    count,
                })
                .bounded()
            }
            BOOT => {
                let mut fields = Fields {
                    what: "atomos's boot entry",
                    rest: value,
                };
                let number = u16::from_le_bytes(fields.array()?);
                let position = u16::from_le_bytes(fields.array()?);
                Self::Boot(BootEntry {
                    number,
                    position,
                    option: fields.rest.to_vec(),
                })
                .bounded()
            }
            _ => Ok(Self::Unknown(Unknown {
                kind,
                bytes: value.to_vec(),
            })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BootEntry, Count, Entry, File, Intended, LOAD_OPTION, Malformed, Selection, Setting,
        Unknown, path_of_the_volume,
    };

    /// One entry of every known kind and an unknown one.
    fn every_kind() -> Vec<Entry> {
        let mut entries: Vec<Entry> = File::ALL
            .into_iter()
            .map(|file| Entry::File(file, vec![0x5a; file.most().min(40)]))
            .collect();
        entries.extend([
            Entry::Intended(Intended {
                path: "EFI/Linux/atomos_20261229t1200z.efi".to_owned(),
                size: 41 << 20,
                sha256: [7; 32],
                count: Count::Counted { left: 2, done: 1 },
            }),
            Entry::Intended(Intended {
                path: "EFI/BOOT/BOOTX64.EFI".to_owned(),
                size: 120_000,
                sha256: [9; 32],
                count: Count::Uncounted,
            }),
            Entry::Boot(BootEntry {
                number: 3,
                position: 0,
                option: vec![1, 0, 0, 0, 0x2a, 0],
            }),
            Entry::Selected(Selection {
                setting: Setting::TimeZone,
                value: "Europe/Berlin".to_owned(),
                actor: "admin".to_owned(),
                time: 1_798_531_200,
                client: "atomos-settings".to_owned(),
            }),
            Entry::Unknown(Unknown {
                kind: 0x7777,
                bytes: vec![1, 2, 3],
            }),
        ]);
        entries
    }

    /// Verifies: REQ-BOOT-253. Technique: partition (every kind).
    /// Oracle: specification (each kind's fields, as the module writes
    /// them).
    #[test]
    fn every_kind_reads_back_as_it_was_written() {
        for entry in every_kind() {
            assert_eq!(Entry::read(entry.kind(), &entry.value()), Ok(entry.clone()));
        }
    }

    /// Verifies: REQ-BOOT-253. Technique: boundary. Oracle: specification.
    #[test]
    fn a_file_is_held_to_its_bound_and_not_one_byte_past_it() {
        for file in File::ALL {
            assert!(Entry::File(file, vec![0; file.most()]).bounded().is_ok());
            assert_eq!(
                Entry::read(file.kind(), &vec![0; file.most() + 1]),
                Err(Malformed::Long {
                    what: file.what(),
                    length: file.most() + 1,
                    most: file.most()
                })
            );
            assert_eq!(File::of(file.kind()), Some(file));
        }
        assert_eq!(File::of(0), None);
        assert_eq!(
            File::MachineId.most(),
            "0123456789abcdef0123456789abcdef\n".len()
        );
        assert_eq!(
            Entry::read(super::BOOT, &[0; 4 + LOAD_OPTION + 1])
                .expect_err("long")
                .to_string(),
            "a load option of 4097 bytes is longer than its 4096"
        );
    }

    /// Verifies: REQ-BOOT-248, REQ-BOOT-253. Technique: boundary (every cut
    /// of a value). Oracle: specification.
    #[test]
    fn a_known_kind_cut_short_or_trailing_is_malformed() {
        for entry in every_kind() {
            let value = entry.value();
            let fixed = matches!(entry, Entry::Intended(_) | Entry::Selected(_));
            if fixed {
                for cut in 0..value.len() {
                    assert!(
                        Entry::read(entry.kind(), &value[..cut]).is_err(),
                        "{entry:?} cut at {cut}"
                    );
                }
                let mut longer = value.clone();
                longer.push(0);
                assert_eq!(
                    Entry::read(entry.kind(), &longer)
                        .expect_err("trailing")
                        .to_string()
                        .rsplit_once(" holds ")
                        .map(|(_, tail)| tail.to_owned()),
                    Some("1 bytes past its fields".to_owned())
                );
            }
        }
        assert_eq!(
            Entry::read(super::BOOT, &[1, 0, 0]),
            Err(Malformed::Short {
                what: "atomos's boot entry"
            })
        );
    }

    /// Verifies: REQ-BOOT-253. Technique: partition. Oracle: specification.
    #[test]
    fn an_intended_path_is_a_path_of_the_volume() {
        for path in [
            "EFI/BOOT/BOOTX64.EFI",
            "loader/entries/atomos+3-0.conf",
            "a",
        ] {
            assert!(path_of_the_volume(path), "{path}");
        }
        for path in [
            "",
            "/EFI",
            "EFI//BOOT",
            "EFI/./BOOT",
            "EFI/../BOOT",
            "EFI\\BOOT",
            "EFI/BO OT",
            "EFI/\u{e9}",
            // Names FAT forbids, or its writers refuse, though graphic ASCII.
            "EFI/x:y",
            "EFI/a*b",
            "EFI/what?",
            "EFI/a\"b",
            "EFI/a|b",
            "EFI/a<b>",
            "EFI/.hidden",
            "EFI/trailing.",
            &"a".repeat(256),
        ] {
            assert!(!path_of_the_volume(path), "{path:?}");
        }
        let entry = Entry::Intended(Intended {
            path: "EFI/../x".to_owned(),
            size: 0,
            sha256: [0; 32],
            count: Count::Uncounted,
        });
        assert_eq!(
            Entry::read(entry.kind(), &entry.value()),
            Err(Malformed::Path {
                path: "EFI/../x".to_owned()
            })
        );
    }

    /// Verifies: REQ-BOOT-253. Technique: partition. Oracle: specification.
    #[test]
    fn a_count_flag_or_a_text_out_of_its_form_is_malformed() {
        let entry = Entry::Intended(Intended {
            path: "a".to_owned(),
            size: 0,
            sha256: [0; 32],
            count: Count::Uncounted,
        });
        let mut value = entry.value();
        let flag = value.len() - 1;
        value[flag] = 2;
        assert_eq!(
            Entry::read(entry.kind(), &value),
            Err(Malformed::Count { flag: 2 })
        );
        // A selection's value of bytes no UTF-8 holds.
        let mut value = vec![1, 0, 0xff];
        value.extend([0; 4 + 8]);
        assert_eq!(
            Entry::read(Setting::Keyboard.kind(), &value),
            Err(Malformed::Text {
                what: "a selection's value"
            })
        );
        // A selection's text past its bound, by its length alone.
        assert_eq!(
            Entry::read(Setting::Keyboard.kind(), &[0x01, 0x01]),
            Err(Malformed::Long {
                what: "a selection's value",
                length: 257,
                most: 256
            })
        );
        let long = Entry::Selected(Selection {
            setting: Setting::Keyboard,
            value: "de".to_owned(),
            actor: "a".repeat(257),
            time: 0,
            client: String::new(),
        });
        assert!(long.bounded().is_err());
        let long = Entry::Selected(Selection {
            setting: Setting::Keyboard,
            value: "de".to_owned(),
            actor: String::new(),
            time: 0,
            client: "c".repeat(257),
        });
        assert!(long.bounded().is_err());
        assert_eq!(Setting::of(0x0203), None);
        assert_eq!(Setting::of(0x0201), Some(Setting::Keyboard));
    }

    /// Verifies: REQ-BOOT-252. Technique: partition. Oracle: specification.
    #[test]
    fn a_kind_not_known_is_kept_as_it_was_read() {
        for kind in [0x0000, 0x000C, 0x0100, 0x0103, 0x0200, 0x0203, 0xFFFF] {
            let read = Entry::read(kind, &[9, 8, 7]).expect("kept");
            assert_eq!(
                read,
                Entry::Unknown(Unknown {
                    kind,
                    bytes: vec![9, 8, 7]
                })
            );
            assert_eq!(read.kind(), kind);
            assert_eq!(read.value(), [9, 8, 7]);
        }
    }

    /// Verifies: REQ-BOOT-253. Technique: partition. Oracle: specification.
    #[test]
    fn every_file_is_said_by_what_it_is() {
        let said: Vec<&str> = File::ALL.into_iter().map(File::what).collect();
        let mut unique = said.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), said.len());
        assert!(said.iter().all(|what| what.starts_with("the ")));
    }

    /// Verifies: REQ-BOOT-253. Technique: partition (every file). Oracle:
    /// specification (the machine files the ESP's tree holds today, each by
    /// the constant it is written under: `atomos_init::esp::ID_FILE`,
    /// `atomos_pools_model`'s `members::FILE` and `record::FILE`,
    /// `atomos_installer`'s `SETTINGS_ON_THE_ESP`, the vault's `SEALED`
    /// with `atomos_tpm::device`'s `MASTER`, `ESCROW` and `WRAPPED` beside
    /// it, `SSH_HOST_KEY_SEALED`, `atomos_update::esp`'s `REFUSED` and
    /// `PREFIX`; the version tried went with the fetcher).
    #[test]
    fn every_file_is_one_the_esp_s_tree_keeps_today() {
        let trees: Vec<&str> = File::ALL.into_iter().map(File::tree).collect();
        assert_eq!(
            trees,
            [
                "EFI/ATOMOS/MACHINE.ID",
                "EFI/ATOMOS/MEMBERS.ID",
                "EFI/ATOMOS/pools.id",
                "EFI/ATOMOS/SETTINGS.YML",
                "EFI/ATOMOS/vault/vault.tpm",
                "EFI/ATOMOS/vault/master",
                "EFI/ATOMOS/vault/escrow",
                "EFI/ATOMOS/vault/unlock",
                "EFI/ATOMOS/ssh/host.tpm",
                "EFI/ATOMOS/update-refused",
                "EFI/ATOMOS/update-prefix",
            ]
        );
        assert_eq!(File::of(0x000B), Some(File::UpdatePrefix));
        assert!(trees.iter().all(|tree| super::path_of_the_volume(tree)));
    }

    /// Verifies: REQ-BOOT-252, REQ-BOOT-253. Technique: partition (every
    /// kind). Oracle: specification (the module's table of layouts, its
    /// bytes written here by hand).
    #[test]
    fn every_kind_is_laid_out_as_documented() {
        let intended = Entry::Intended(Intended {
            path: "EFI/a".to_owned(),
            size: 0x0102,
            sha256: [0xAB; 32],
            count: Count::Counted { left: 3, done: 1 },
        });
        let mut laid = vec![
            5, 0, b'E', b'F', b'I', b'/', b'a', 0x02, 0x01, 0, 0, 0, 0, 0, 0,
        ];
        laid.extend([0xAB; 32]);
        laid.extend([1, 3, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!((intended.kind(), intended.value()), (0x0101, laid));
        let uncounted = Entry::Intended(Intended {
            path: "b".to_owned(),
            size: 0,
            sha256: [0; 32],
            count: Count::Uncounted,
        });
        let mut laid = vec![1, 0, b'b'];
        laid.extend([0; 8 + 32]);
        laid.push(0);
        assert_eq!(uncounted.value(), laid);
        let boot = Entry::Boot(BootEntry {
            number: 0x0003,
            position: 0x0100,
            option: vec![9, 8],
        });
        assert_eq!(
            (boot.kind(), boot.value()),
            (0x0102, vec![3, 0, 0, 1, 9, 8])
        );
        let selection = Entry::Selected(Selection {
            setting: Setting::Keyboard,
            value: "de".to_owned(),
            actor: "a".to_owned(),
            time: 0x0102_0304,
            client: "c".to_owned(),
        });
        assert_eq!(
            (selection.kind(), selection.value()),
            (
                0x0201,
                vec![
                    2, 0, b'd', b'e', 1, 0, b'a', 1, 0, b'c', 4, 3, 2, 1, 0, 0, 0, 0
                ]
            )
        );
        assert_eq!(Setting::TimeZone.kind(), 0x0202);
        let kinds: Vec<u16> = File::ALL.into_iter().map(File::kind).collect();
        assert_eq!(kinds, (0x0001..=0x000B).collect::<Vec<u16>>());
        assert_eq!(Entry::File(File::Pools, vec![7, 7]).value(), [7, 7]);
    }

    /// Verifies: REQ-BOOT-252. Technique: partition. Oracle: specification
    /// (an entry of a known kind is never written as unknown).
    #[test]
    fn an_unknown_entry_of_a_known_kind_is_refused() {
        for kind in [0x0001, 0x000B, 0x0101, 0x0102, 0x0201, 0x0202] {
            let unknown = Entry::Unknown(Unknown {
                kind,
                bytes: vec![1],
            });
            assert_eq!(unknown.bounded(), Err(Malformed::Known { kind }));
        }
        assert!(
            Entry::Unknown(Unknown {
                kind: 0x0103,
                bytes: vec![1]
            })
            .bounded()
            .is_ok()
        );
    }

    /// Verifies: REQ-BOOT-248. Technique: partition (every refusal).
    /// Oracle: specification (each says what it is and where).
    #[test]
    fn every_refusal_of_an_entry_says_what_it_is() {
        for (refused, said) in [
            (
                Malformed::Short {
                    what: "a selection",
                },
                "a selection ends before its fields",
            ),
            (
                Malformed::Trailing {
                    what: "a selection",
                    extra: 2,
                },
                "a selection holds 2 bytes past its fields",
            ),
            (
                Malformed::Path {
                    path: "a/../b".to_owned(),
                },
                "the intended path \"a/../b\" is no path of the volume: names of one to 255 ASCII \
                 letters, digits, '.', '_', '+' and '-', none beginning or ending with a dot, apart \
                 by '/', 255 bytes at most",
            ),
            (Malformed::Text { what: "an actor" }, "an actor is no UTF-8"),
            (
                Malformed::Count { flag: 7 },
                "an intended file's count is flagged 7, neither 0 nor 1",
            ),
            (
                Malformed::Known { kind: 5 },
                "an entry of the kind 0x0005 is put as unknown, and that kind is known",
            ),
        ] {
            assert_eq!(refused.to_string(), said);
        }
    }
}
