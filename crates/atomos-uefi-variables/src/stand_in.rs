// SPDX-License-Identifier: Apache-2.0

//! A directory that stands for efivarfs in tests, under the kernel's rules
//! and the firmware's, as Linux 6.12's `fs/efivarfs` and UEFI 2.10's
//! `SetVariable` (section 8.2.1) make them, so that what a writer of
//! atomos does is refused where a machine would refuse it:
//!
//! - every write gives the attributes first, at least their four bytes
//!   (`efivarfs_file_write`), and no bit outside `EFI_VARIABLE_MASK`;
//! - a write's data replaces the variable's whole, or with
//!   `EFI_VARIABLE_APPEND_WRITE` is added to it; empty data deletes it;
//! - the firmware refuses runtime access without boot-service access, a
//!   variable written again under other attributes, a boot order of an odd
//!   length (the kernel's `validate_boot_order`), and data past the most
//!   one variable holds, all as an invalid argument; the store's room
//!   exhausted as no space;
//! - a write under the authentication by time stamp gives an
//!   `EFI_VARIABLE_AUTHENTICATION_2` first, whose `dwLength` the stand-in
//!   follows to the data, or is refused as a security violation -- its
//!   signature is judged by no stand-in: the firmware's, in QEMU, judges;
//! - a variable the kernel does not know -- one not on `variable_validate`'s
//!   list -- is immutable once made (`efivarfs_create`): neither opened to
//!   be written nor removed, until its flag is lifted by a process that
//!   may (`CAP_LINUX_IMMUTABLE`);
//! - a variable made and not yet written is an empty file.
//!
//! A variable that the firmware held before a test is laid by the test
//! ([`StandIn::laid`]), whatever the rules; a file laid by hand is a
//! variable all the same.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use atomos_syscall::fs::InodeFlags;
use atomos_syscall_process::Errno;
use atomos_uefi_identifiers::{Variable, Vendor, known};

use crate::value::{APPEND_WRITE, Attributes, Value};
use crate::variables::{Flagged, Opened, Store, Variables};

/// The bits a write's attributes may have (`EFI_VARIABLE_MASK`).
const MASK: u32 = 0x7f;

/// The known variables whose data is one `u16` (`validate_uint16`).
const SIXTEEN_BITS: [&str; 2] = ["BootNext", "Timeout"];

/// The size of `EFI_TIME`, which an `EFI_VARIABLE_AUTHENTICATION_2` begins
/// with.
const TIME: usize = 16;

/// The size of `WIN_CERTIFICATE_UEFI_GUID` before its certificate's data:
/// `dwLength`, `wRevision`, `wCertificateType` and the type's GUID.
const CERTIFICATE_HEADER: usize = 4 + 2 + 2 + 16;

/// A directory standing for efivarfs, and the rules it is held to.
#[derive(Debug, Clone)]
pub struct StandIn {
    at: PathBuf,
    rules: Rules,
}

/// The rules of a stand-in, shared by everything opened in it.
#[derive(Debug, Clone)]
struct Rules(Arc<Mutex<State>>);

/// What a stand-in holds beside its files.
#[derive(Debug)]
struct State {
    /// The directory.
    at: PathBuf,
    /// The immutable flag of each file whose flag was set, by its file's
    /// name; every other file's is the kernel's.
    flags: BTreeMap<String, bool>,
    /// The most bytes of data one variable holds.
    largest: usize,
    /// The bytes of data every variable together holds at most.
    room: usize,
    /// How many changes of the immutable flag the writer may still make:
    /// none for a writer without `CAP_LINUX_IMMUTABLE`, every one where
    /// there is no count.
    changes: Option<u32>,
}

/// A variable's file opened in a stand-in.
#[derive(Debug)]
struct Handle {
    rules: Rules,
    file: PathBuf,
}

impl StandIn {
    /// The most bytes of data one variable holds, as EDK II's OVMF bounds
    /// it (`PcdMaxVariableSize`), unless a test says another.
    pub const LARGEST: usize = 0x2000;

    /// The room of every variable together, as OVMF's store of 256 KiB
    /// gives it, unless a test says another.
    pub const ROOM: usize = 0x4_0000;

    /// The directory `at` standing for efivarfs, its writer holding
    /// `CAP_LINUX_IMMUTABLE`.
    #[must_use]
    pub fn at(at: impl Into<PathBuf>) -> Self {
        let at = at.into();
        Self {
            at: at.clone(),
            rules: Rules(Arc::new(Mutex::new(State {
                at: at.clone(),
                flags: BTreeMap::new(),
                largest: Self::LARGEST,
                room: Self::ROOM,
                changes: None,
            }))),
        }
    }

    /// The variables it holds, under its rules.
    #[must_use]
    pub fn variables(&self) -> Variables {
        Variables::of(self.at.clone(), Arc::new(self.rules.clone()))
    }

    /// `value` laid as `variable`, as the firmware held it before the test,
    /// whatever the rules.
    ///
    /// # Errors
    ///
    /// A file that cannot be written.
    pub fn laid(&self, variable: &Variable, value: &Value) -> Result<(), std::io::Error> {
        std::fs::write(self.at.join(variable.file_name()), value.bytes())
    }

    /// `variable`'s immutable flag laid or lifted, as somebody with
    /// `CAP_LINUX_IMMUTABLE` would before the test.
    pub fn set_immutable(&self, variable: &Variable, immutable: bool) {
        self.rules
            .state()
            .flags
            .insert(variable.file_name(), immutable);
    }

    /// Whether `variable`'s file is immutable.
    #[must_use]
    pub fn immutable(&self, variable: &Variable) -> bool {
        self.rules.immutable(&variable.file_name())
    }

    /// The most bytes of data one variable holds, and every variable
    /// together, set to `largest` and `room`.
    pub fn bounded(&self, largest: usize, room: usize) {
        let mut state = self.rules.state();
        state.largest = largest;
        state.room = room;
    }

    /// How many changes of the immutable flag the writer may still make:
    /// `Some(0)` for one without `CAP_LINUX_IMMUTABLE`, `None` for one
    /// with it.
    pub fn capable_for(&self, changes: Option<u32>) {
        self.rules.state().changes = changes;
    }
}

impl Rules {
    /// What the stand-in holds; a test that failed while holding it left
    /// nothing half-changed that a later test could take for a rule.
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the file named `name` is immutable: as it was set, or as the
    /// kernel lays the flag.
    fn immutable(&self, name: &str) -> bool {
        self.state()
            .flags
            .get(name)
            .copied()
            .unwrap_or_else(|| !known(name))
    }

    /// `file` handed out as opened.
    fn handed(&self, file: &Path) -> Box<dyn Opened> {
        Box::new(Handle {
            rules: self.clone(),
            file: file.to_path_buf(),
        })
    }
}

impl Store for Rules {
    fn made(&self, file: &Path) -> Result<Option<Box<dyn Opened>>, std::io::Error> {
        if file.exists() {
            return Ok(None);
        }
        std::fs::write(file, [])?;
        Ok(Some(self.handed(file)))
    }

    /// Refused where the file is immutable.
    fn opened(&self, file: &Path) -> Result<Box<dyn Opened>, std::io::Error> {
        if file.exists() {
            if self.immutable(&named(file)) {
                return Err(Errno::PERM.into());
            }
        } else {
            std::fs::write(file, [])?;
        }
        Ok(self.handed(file))
    }

    /// Refused where the file is immutable.
    fn unlinked(&self, file: &Path) -> Result<bool, std::io::Error> {
        if !file.exists() {
            return Ok(false);
        }
        let name = named(file);
        if self.immutable(&name) {
            return Err(Errno::PERM.into());
        }
        std::fs::remove_file(file)?;
        self.state().flags.remove(&name);
        Ok(true)
    }

    fn flags(&self, file: &Path) -> Result<Option<Flagged>, std::io::Error> {
        if !file.exists() {
            return Ok(None);
        }
        let flags = if self.immutable(&named(file)) {
            InodeFlags::IMMUTABLE
        } else {
            InodeFlags::empty()
        };
        Ok(Some((self.handed(file), flags)))
    }
}

impl Opened for Handle {
    /// `bytes` -- attributes, then data -- written as efivarfs hands them
    /// to the firmware, and as the firmware takes them.
    fn wrote(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        let Some((flags, data)) = bytes.split_first_chunk::<4>() else {
            return Err(Errno::INVAL.into());
        };
        let flags = u32::from_le_bytes(*flags);
        let attributes = Attributes::from_bits_retain(flags & !APPEND_WRITE);
        let append = flags & APPEND_WRITE != 0;
        let name = named(&self.file);
        // A file taken away under its descriptor is no variable: the
        // firmware holds none, as efivarfs finds when it writes.
        let held = match std::fs::read(&self.file) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            read => read?,
        };
        let held = Value::read(&held).map_err(|_| Errno::IO)?;
        if flags & !MASK != 0
            || (attributes.contains(Attributes::RUNTIME_ACCESS)
                && !attributes.contains(Attributes::BOOTSERVICE_ACCESS))
            || (name == Variable::BOOT_ORDER.file_name() && data.len() % 2 != 0)
            || (SIXTEEN_BITS
                .iter()
                .any(|sixteen| name == format!("{sixteen}-{}", Vendor::GLOBAL.word()))
                && !append
                && !data.is_empty()
                && data.len() != 2)
        {
            return Err(Errno::INVAL.into());
        }
        let data = if attributes.contains(Attributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS) {
            authenticated(data)?
        } else {
            data
        };
        if data.is_empty() && !append {
            if held.is_none() {
                // UEFI's EFI_NOT_FOUND, which efivarfs answers with EIO.
                return Err(Errno::IO.into());
            }
            std::fs::remove_file(&self.file)?;
            self.rules.state().flags.remove(&name);
            return Ok(());
        }
        let mut whole = match &held {
            Some(held) if held.attributes() != attributes => return Err(Errno::INVAL.into()),
            Some(held) if append => held.data().to_vec(),
            _ => Vec::new(),
        };
        whole.extend(data);
        let state = self.rules.state();
        if whole.len() > state.largest {
            return Err(Errno::INVAL.into());
        }
        let others = held_besides(&state.at, &self.file)?;
        if others + whole.len() > state.room {
            return Err(Errno::NOSPC.into());
        }
        drop(state);
        std::fs::write(&self.file, Value::new(attributes, whole).bytes())
    }

    /// Efivarfs takes the immutable flag alone, and a change of it only
    /// from a writer that may.
    fn flagged(&self, flags: InodeFlags) -> Result<(), std::io::Error> {
        if !InodeFlags::IMMUTABLE.contains(flags) {
            return Err(Errno::OPNOTSUPP.into());
        }
        let name = named(&self.file);
        let immutable = flags.contains(InodeFlags::IMMUTABLE);
        if self.rules.immutable(&name) != immutable {
            let mut state = self.rules.state();
            match state.changes {
                Some(0) => return Err(Errno::PERM.into()),
                Some(left) => state.changes = Some(left - 1),
                None => {}
            }
            state.flags.insert(name, immutable);
        }
        Ok(())
    }
}

/// The data an authenticated write's `data` carries past its
/// `EFI_VARIABLE_AUTHENTICATION_2`, whose `dwLength` counts its
/// certificate; refused as the firmware refuses a write it cannot
/// authenticate, `EFI_SECURITY_VIOLATION`, which efivarfs answers with
/// `EACCES`.
fn authenticated(data: &[u8]) -> Result<&[u8], std::io::Error> {
    data.get(TIME..TIME + 4)
        .and_then(|length| <[u8; 4]>::try_from(length).ok())
        .map(u32::from_le_bytes)
        .and_then(|length| usize::try_from(length).ok())
        .filter(|length| *length >= CERTIFICATE_HEADER)
        .and_then(|length| data.get(TIME + length..))
        .ok_or_else(|| Errno::ACCESS.into())
}

/// The bytes of data every variable in the directory `at` holds but
/// `file`'s.
fn held_besides(at: &Path, file: &Path) -> Result<usize, std::io::Error> {
    let mut held = 0;
    for found in std::fs::read_dir(at)? {
        let found = found?;
        if found.path() != file {
            held += usize::try_from(found.metadata()?.len())
                .unwrap_or(usize::MAX)
                .saturating_sub(4);
        }
    }
    Ok(held)
}

/// The name of `file`, as efivarfs names a variable's.
fn named(file: &Path) -> String {
    file.file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use atomos_syscall::fs::InodeFlags;
    use atomos_syscall_process::Errno;
    use atomos_uefi_identifiers::{Name, Variable, Vendor};

    use super::StandIn;
    use crate::variables::Store as _;
    use crate::{Attributes, Value};

    /// The error number `result` failed with.
    fn errno<T: std::fmt::Debug>(result: Result<T, std::io::Error>) -> Option<Errno> {
        Errno::from_io_error(&result.expect_err("refused"))
    }

    #[test]
    fn a_write_gives_its_attributes_first_and_the_firmware_s_rules_hold() {
        // Requirement: the stand-in refuses what a machine refuses.
        // Technique: one case of each refusal. Oracle: Linux 6.12's
        // efivarfs_file_write and validate_boot_order; UEFI 2.10 section
        // 8.2.1's SetVariable; EDK II's bounds.
        let directory = tempfile::tempdir().expect("a directory");
        let stand_in = StandIn::at(directory.path());
        let variables = stand_in.variables();
        let rules = &stand_in.rules;
        let file = variables.file(&Variable::BOOT_ORDER);
        let mut order = rules.opened(&file).expect("opened");
        assert_eq!(errno(order.wrote(&[7, 0])), Some(Errno::INVAL), "short");
        assert_eq!(
            errno(order.wrote(&[0x80, 0, 0, 0, 1, 0])),
            Some(Errno::INVAL),
            "a bit outside the mask"
        );
        assert_eq!(
            errno(order.wrote(&[4, 0, 0, 0, 1, 0])),
            Some(Errno::INVAL),
            "runtime without boot services"
        );
        assert_eq!(
            errno(order.wrote(&[7, 0, 0, 0, 1])),
            Some(Errno::INVAL),
            "odd"
        );
        assert_eq!(
            errno(order.wrote(&[7, 0, 0, 0])),
            Some(Errno::IO),
            "nothing to delete"
        );
        order.wrote(&[7, 0, 0, 0, 1, 0]).expect("written");
        // An append adds; an empty one changes nothing.
        order.wrote(&[0x47, 0, 0, 0, 2, 0]).expect("appended");
        order.wrote(&[0x47, 0, 0, 0]).expect("appended nothing");
        assert_eq!(
            std::fs::read(&file).expect("read"),
            [7, 0, 0, 0, 1, 0, 2, 0]
        );
        assert_eq!(
            errno(order.wrote(&[3, 0, 0, 0, 1, 0])),
            Some(Errno::INVAL),
            "other attributes"
        );
        // An append to a variable not there makes it.
        let next = rules
            .opened(&variables.file(&Variable::BOOT_NEXT))
            .expect("opened");
        let mut next = next;
        next.wrote(&[0x47, 0, 0, 0, 3, 0]).expect("made");
        assert_eq!(
            variables.read(&Variable::BOOT_NEXT).expect("read"),
            Some(Value::new(Attributes::PERSISTENT_RUNTIME, vec![3, 0]))
        );
        // The bounds: one variable's data, and the store's room.
        stand_in.bounded(4, 5);
        assert_eq!(
            errno(order.wrote(&[7, 0, 0, 0, 1, 0, 2, 0, 3, 0])),
            Some(Errno::INVAL)
        );
        assert_eq!(
            errno(order.wrote(&[7, 0, 0, 0, 1, 0, 2, 0])),
            Some(Errno::NOSPC)
        );
        stand_in.bounded(StandIn::LARGEST, StandIn::ROOM);
        // A file laid shorter than its attributes is no variable to write.
        std::fs::write(&file, [7]).expect("cut");
        assert_eq!(errno(order.wrote(&[7, 0, 0, 0, 1, 0])), Some(Errno::IO));
        // One that is no file at all is said as the system says it.
        std::fs::remove_file(&file).expect("removed");
        std::fs::create_dir(&file).expect("made");
        assert_eq!(errno(order.wrote(&[7, 0, 0, 0, 1, 0])), Some(Errno::ISDIR));
        // A variable of sixteen bits is written whole.
        assert_eq!(
            errno(next.wrote(&[7, 0, 0, 0, 3, 0, 0])),
            Some(Errno::INVAL),
            "BootNext of three bytes"
        );
        next.wrote(&[7, 0, 0, 0, 4, 0]).expect("BootNext of two");
    }

    #[test]
    fn an_authenticated_write_gives_its_descriptor_first() {
        // Oracle: UEFI 2.10 section 8.2.2 -- EFI_TIME's 16 bytes, then a
        // WIN_CERTIFICATE_UEFI_GUID of at least its 24 bytes of header.
        let directory = tempfile::tempdir().expect("a directory");
        let stand_in = StandIn::at(directory.path());
        let variables = stand_in.variables();
        let mut database = stand_in
            .rules
            .opened(&variables.file(&Variable::SIGNATURES))
            .expect("opened");
        let with = |length: u32, rest: &[u8]| {
            let mut bytes = vec![0x27, 0, 0, 0];
            bytes.extend([0; 16]);
            bytes.extend(length.to_le_bytes());
            bytes.extend([0; 20]);
            bytes.extend(rest);
            bytes
        };
        assert_eq!(
            errno(database.wrote(&[0x27, 0, 0, 0, 1])),
            Some(Errno::ACCESS)
        );
        assert_eq!(errno(database.wrote(&with(23, b"x"))), Some(Errno::ACCESS));
        assert_eq!(errno(database.wrote(&with(64, b"x"))), Some(Errno::ACCESS));
        database.wrote(&with(24, b"list")).expect("written");
        assert_eq!(
            variables
                .read(&Variable::SIGNATURES)
                .expect("read")
                .map(Value::into_data),
            Some(b"list".to_vec())
        );
        // Deleted by an authenticated write of no data.
        database.wrote(&with(24, b"")).expect("deleted");
        assert_eq!(variables.read(&Variable::SIGNATURES).expect("read"), None);
    }

    #[test]
    fn an_immutable_variable_is_neither_written_nor_removed_until_its_flag_is_lifted() {
        // Oracle: efivarfs_create and efivarfs_fileattr_set in Linux
        // 6.12's fs/efivarfs/inode.c; may_open and may_delete for an
        // immutable inode.
        let directory = tempfile::tempdir().expect("a directory");
        let stand_in = StandIn::at(directory.path());
        let variables = stand_in.variables();
        let rules = &stand_in.rules;
        let selected = Variable::LOADER_ENTRY_SELECTED;
        let file = variables.file(&selected);
        assert!(rules.flags(&file).expect("asked").is_none());
        assert!(!rules.unlinked(&file).expect("nothing there"));
        let mut made = rules.made(&file).expect("made").expect("new");
        assert!(rules.made(&file).expect("asked").is_none(), "there");
        made.wrote(&Value::text_of(Attributes::PERSISTENT_RUNTIME, "a").bytes())
            .expect("written through what made it");
        assert_eq!(errno(rules.opened(&file)), Some(Errno::PERM));
        assert_eq!(errno(rules.unlinked(&file)), Some(Errno::PERM));
        let (flagged, flags) = rules.flags(&file).expect("read").expect("there");
        assert_eq!(flags, InodeFlags::IMMUTABLE);
        assert_eq!(
            errno(flagged.flagged(InodeFlags::from_bits_retain(0x80))),
            Some(Errno::OPNOTSUPP)
        );
        // The flag as it is takes no capability.
        stand_in.capable_for(Some(0));
        flagged.flagged(InodeFlags::IMMUTABLE).expect("unchanged");
        assert_eq!(
            errno(flagged.flagged(InodeFlags::empty())),
            Some(Errno::PERM)
        );
        stand_in.capable_for(None);
        flagged.flagged(InodeFlags::empty()).expect("lifted");
        assert!(!stand_in.immutable(&selected));
        assert!(rules.unlinked(&file).expect("removed"));
        // Somebody's flag on a variable the kernel knows.
        let entry = Variable::new(Name::boot_entry(7), Vendor::GLOBAL);
        stand_in
            .laid(&entry, &Value::new(Attributes::PERSISTENT_RUNTIME, vec![1]))
            .expect("laid");
        assert!(!stand_in.immutable(&entry));
        stand_in.set_immutable(&entry, true);
        assert_eq!(
            errno(rules.opened(&variables.file(&entry))),
            Some(Errno::PERM)
        );
        assert!(format!("{stand_in:?}").contains("Boot0007"));
    }
}
