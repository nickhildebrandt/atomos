// SPDX-License-Identifier: Apache-2.0

//! The boot entry an installation -- `atomos install`, atomos Setup's --
//! writes into the firmware of the machine it runs on (decisions 0061 and
//! 0102): a `Boot####` that names atomos's systemd-boot on an ESP
//! ([`atomos_image::load_option`]) and hands it no load options, put first
//! in `BootOrder` ([`atomos_image::boot_order`]) -- through the firmware's
//! variables' one place ([`atomos_uefi_variables::Variables`]), which
//! hands each value to the firmware whole.
//!
//! atomos's entry that names the same loader on the same partition already
//! -- an earlier installation's, one in the short form, or one somebody
//! gave load options -- is taken again, its value written anew only where
//! it differs; otherwise the first number no entry has. An entry of anybody
//! else's is never written -- the firmware's own for the disk among them,
//! whose optional data EDK2's boot manager marks as its own: rewritten, the
//! firmware would no longer know it, and make another. Every other entry
//! stays as it was, and so does the order of the rest: none is ever
//! deleted.
//!
//! What each write wrote over is kept, and [`BootEntries::undo`] puts it
//! back, the last first: the value a variable held, or no variable where
//! there was none -- every one it can, whichever fails, each failure said.
//!
//! Nothing clears an immutable flag: the kernel lays none on `Boot####` or
//! `BootOrder`, which are on its own list of the variables it knows
//! (`variable_validate` and `efivar_variable_is_removable`, in
//! `fs/efivarfs/vars.c` since Linux 6.1). One a person laid is a write the
//! variables' one place refuses ([`atomos_uefi_variables::Error::Pinned`],
//! which says how the flag is lifted): said, and undone (decision 0061).

use std::cell::RefCell;

use atomos_image::boot_order;
use atomos_image::gpt::Guid;
use atomos_image::load_option::{self, LoadOption};
use atomos_uefi_identifiers::{Name, Variable, Vendor};
use atomos_uefi_variables::{Attributes, Value, Variables};

atomos_error::error! {
    /// Why the firmware's boot entries were not read or written.
    #[derive(Debug)]
    pub enum Error {
        /// A variable could not be read or written.
        #[error(transparent)]
        Variables(#[from] atomos_uefi_variables::Error),
        /// No number is free for another entry.
        #[error("every boot entry from Boot0000 to BootFFFF is taken in {}", at.display())]
        Taken {
            /// Where efivarfs has the variables.
            at: std::path::PathBuf,
        },
        /// atomos's entry does not fit a load option.
        #[error("atomos's boot entry is longer than a load option holds")]
        Long(#[source] load_option::Error),
        /// The boot order is no list of entries.
        #[error(
            "the firmware's boot order in {} is no list of entries, and nothing of it was changed",
            at.display()
        )]
        Order {
            /// Where efivarfs has the variables.
            at: std::path::PathBuf,
            /// What the reader of a boot order said.
            #[source]
            source: boot_order::Error,
        },
    }
}

/// The firmware's boot entries in its variables, and what was written into
/// them.
#[derive(Debug)]
pub struct BootEntries<'a> {
    variables: &'a Variables,
    /// Each variable written, in order, with what it held before: its
    /// value, or nothing where there was no variable.
    kept: RefCell<Vec<(Variable, Option<Value>)>>,
}

impl<'a> BootEntries<'a> {
    /// The boot entries among `variables`, nothing written yet.
    #[must_use]
    pub const fn of(variables: &'a Variables) -> Self {
        Self {
            variables,
            kept: RefCell::new(Vec::new()),
        }
    }

    /// `option`, the entry that starts atomos's `loader` on the ESP whose
    /// unique GUID is `esp`, first in the boot order ([`Self::all_first`]).
    /// Its number.
    ///
    /// # Errors
    ///
    /// As [`Self::all_first`].
    pub fn first(&self, option: &LoadOption, (esp, loader): (Guid, &str)) -> Result<u16, Error> {
        let number = self.entry(option, (esp, loader))?;
        self.ordered(&[number])?;
        Ok(number)
    }

    /// Each of `options`, an entry that starts atomos's `loader` on the ESP
    /// whose unique GUID is beside it, first in the boot order, in their
    /// order -- the boot order written once, and only where it changes:
    /// each under the number of atomos's entry that names that loader there
    /// already -- called [`load_option::DESCRIPTION`]; an entry of anybody
    /// else's, the firmware's own for the disk among them, is never taken --
    /// or the first number no entry has. Their numbers.
    ///
    /// # Errors
    ///
    /// A variable that cannot be read or written, every number taken, or a
    /// boot order that is no list of numbers -- what was written before
    /// kept, for [`Self::undo`].
    pub fn all_first(
        &self,
        options: &[(LoadOption, Guid)],
        loader: &str,
    ) -> Result<Vec<u16>, Error> {
        let numbers = options
            .iter()
            .map(|(option, esp)| self.entry(option, (*esp, loader)))
            .collect::<Result<Vec<u16>, Error>>()?;
        self.ordered(&numbers)?;
        Ok(numbers)
    }

    /// `option` written as atomos's entry of `loader` on `esp`, where it
    /// differs: its number.
    fn entry(&self, option: &LoadOption, (esp, loader): (Guid, &str)) -> Result<u16, Error> {
        let entries = self.entries()?;
        let taken: Vec<u16> = entries.iter().map(|(number, _)| *number).collect();
        let number = entries
            .iter()
            .find(|(_, value)| {
                load_option::read(value).is_ok_and(|found| {
                    found.description == load_option::DESCRIPTION && found.names(esp, loader)
                })
            })
            .map(|(number, _)| *number)
            .or_else(|| boot_order::free(&taken))
            .ok_or_else(|| Error::Taken {
                at: self.variables.place().to_path_buf(),
            })?;
        let value = option.bytes().map_err(Error::Long)?;
        if !entries
            .iter()
            .any(|(taken, held)| *taken == number && *held == value)
        {
            self.stored(
                &Variable::new(Name::boot_entry(number), Vendor::GLOBAL),
                &value,
            )?;
        }
        Ok(number)
    }

    /// The boot order with `numbers` first, in their order, written where
    /// it changes.
    fn ordered(&self, numbers: &[u16]) -> Result<(), Error> {
        let order = match self.variables.read(&Variable::BOOT_ORDER)? {
            Some(held) => boot_order::read(held.data()).map_err(|source| Error::Order {
                at: self.variables.place().to_path_buf(),
                source,
            })?,
            None => Vec::new(),
        };
        let first = boot_order::with_first(&order, numbers);
        if first != order {
            self.stored(&Variable::BOOT_ORDER, &boot_order::bytes(&first))?;
        }
        Ok(())
    }

    /// Every variable written put back as it was, the last first: the value
    /// it held, or no variable where there was none -- one already gone, as
    /// a variable whose write failed may never have been made, is taken
    /// away already. Each is put back whatever became of the one after it,
    /// and every one that could not be written back or taken away is
    /// returned, said: nothing where all were put back.
    #[must_use]
    pub fn undo(&self) -> Vec<String> {
        let mut kept = self.kept.borrow_mut();
        let mut failed = Vec::new();
        while let Some((variable, held)) = kept.pop() {
            let undone = match held {
                Some(held) => self
                    .variables
                    .replace(&variable, held.attributes(), held.data()),
                None => self.variables.delete(&variable).map(drop),
            };
            if let Err(error) = undone {
                failed.push(atomos_error::said(&error));
            }
        }
        failed
    }

    /// Every boot entry, by its number, with its data, the lowest first.
    ///
    /// # Errors
    ///
    /// The variables that cannot be listed, or one that cannot be read.
    pub fn entries(&self) -> Result<Vec<(u16, Vec<u8>)>, Error> {
        let mut entries = Vec::new();
        for name in self.variables.names(Vendor::GLOBAL)? {
            let Some(number) = Name::boot_entry_number(name.as_str()) else {
                continue;
            };
            if let Some(value) = self.variables.read(&Variable::new(name, Vendor::GLOBAL))? {
                entries.push((number, value.into_data()));
            }
        }
        Ok(entries)
    }

    /// The number of an entry the firmware made itself
    /// ([`LoadOption::made_by_the_firmware`]) whose path starts with `disk`
    /// and ends there -- as EDK2's boot manager names a disk it can start --
    /// or goes on with a partition's node, as firmware that names the file
    /// on the disk too may: nothing else.
    ///
    /// # Errors
    ///
    /// The firmware's variables that cannot be read.
    pub fn named_by_the_firmware(&self, disk: &[load_option::Node]) -> Result<Option<u16>, Error> {
        Ok(self.entries()?.into_iter().find_map(|(number, value)| {
            load_option::read(&value)
                .is_ok_and(|entry| {
                    entry.made_by_the_firmware()
                        && entry.path.starts_with(disk)
                        && matches!(
                            entry.path.get(disk.len()),
                            None | Some(load_option::Node::HardDrive(_))
                        )
                })
                .then_some(number)
        }))
    }

    /// `data` written as `variable`, under the attributes of a boot entry
    /// and the boot order, what it held before kept -- unless a person's
    /// immutable flag refused the write before anything was written, which
    /// leaves nothing to put back, and nothing that could be.
    fn stored(&self, variable: &Variable, data: &[u8]) -> Result<(), Error> {
        let before = self.variables.read(variable)?;
        self.kept.borrow_mut().push((variable.clone(), before));
        let written = self
            .variables
            .replace(variable, Attributes::PERSISTENT_RUNTIME, data);
        if matches!(written, Err(atomos_uefi_variables::Error::Pinned { .. })) {
            self.kept.borrow_mut().pop();
        }
        Ok(written?)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_image::boot_order;
    use atomos_image::gpt::Guid;
    use atomos_image::load_option::{self, HardDrive, LoadOption};
    use atomos_uefi_identifiers::{Name, Variable, Vendor};
    use atomos_uefi_variables::{Attributes, StandIn, Value, Variables};

    use super::BootEntries;

    /// The global vendor's GUID, as efivarfs writes it.
    const VENDOR: &str = Vendor::GLOBAL.word();

    /// A test's directory and the stand-in for efivarfs in it.
    fn stand_in() -> (tempfile::TempDir, StandIn) {
        let directory = tempfile::tempdir().expect("a directory");
        let stand_in = StandIn::at(directory.path());
        (directory, stand_in)
    }

    /// The ESP's unique GUID the entries below name.
    fn esp() -> Guid {
        Guid::from_bytes([3; 16])
    }

    /// atomos's entry for that ESP.
    fn ours() -> LoadOption {
        LoadOption::atomos(
            &[],
            HardDrive::of_a_gpt(1, esp(), 2048, 2_097_152),
            load_option::LOADER,
        )
    }

    /// The variable `name` written into `at` as efivarfs has it: its
    /// attributes, then `value`.
    fn variable(at: &Path, name: &str, value: &[u8]) {
        let mut whole = 7u32.to_le_bytes().to_vec();
        whole.extend(value);
        std::fs::write(at.join(format!("{name}-{VENDOR}")), whole).expect("written");
    }

    /// What the variable `name` in `at` holds, its attributes with it.
    fn read(at: &Path, name: &str) -> Option<Vec<u8>> {
        std::fs::read(at.join(format!("{name}-{VENDOR}"))).ok()
    }

    /// Another system's entry, as `efibootmgr` writes one.
    fn theirs() -> Vec<u8> {
        LoadOption {
            description: "debian".to_owned(),
            ..LoadOption::atomos(
                &[],
                HardDrive::of_a_gpt(1, Guid::from_bytes([4; 16]), 2048, 1024),
                load_option::LOADER,
            )
        }
        .bytes()
        .expect("small")
    }

    #[test]
    fn atomos_s_entry_goes_under_the_first_free_number_and_first_in_the_boot_order() {
        let (directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        let at = directory.path();
        variable(at, "Boot0000", &theirs());
        variable(at, "Boot0002", b"an entry nobody can read");
        variable(at, "BootOrder", &boot_order::bytes(&[2, 0]));
        variable(at, "BootCurrent", &[0, 0]);
        // Another vendor's variable of the same name, and a file that is no
        // variable's.
        std::fs::write(
            at.join("Boot0001-ec87d643-eba4-4bb5-a1e5-3f3e36b20da9"),
            b"x",
        )
        .expect("written");
        std::fs::write(at.join("Boot0001"), b"x").expect("written");
        // And one deleted between being listed and being read, as the
        // firmware's variables may change under a reader: passed over.
        std::os::unix::fs::symlink(at.join("deleted"), at.join(format!("Boot0003-{VENDOR}")))
            .expect("linked");
        let efivars = BootEntries::of(&variables);
        assert_eq!(
            efivars
                .first(&ours(), (esp(), load_option::LOADER))
                .expect("written"),
            1
        );
        let mut written = 7u32.to_le_bytes().to_vec();
        written.extend(ours().bytes().expect("small"));
        assert_eq!(read(at, "Boot0001"), Some(written));
        assert_eq!(
            read(at, "BootOrder"),
            Some([7, 0, 0, 0, 1, 0, 2, 0, 0, 0].to_vec())
        );
        assert_eq!(
            read(at, "Boot0000").map(|held| held[4..].to_vec()),
            Some(theirs())
        );
        // Undone: the entry gone, the order as it was.
        assert_eq!(efivars.undo(), Vec::<String>::new());
        assert_eq!(read(at, "Boot0001"), None);
        assert_eq!(
            read(at, "BootOrder"),
            Some([7, 0, 0, 0, 2, 0, 0, 0].to_vec())
        );
        assert_eq!(efivars.undo(), Vec::<String>::new(), "nothing left to undo");
    }

    #[test]
    fn a_boot_order_somebody_made_immutable_is_refused_said_and_undone() {
        // Requirement: decision 0061 -- no flag is cleared: a boot order a
        // person pinned with `chattr +i` is a write refused, said with how
        // the flag is lifted, and what was written before it undone.
        // Technique: fault injection on the stand-in. Oracle: the order and
        // the entries as they were, the person's flag still laid.
        let (directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        let at = directory.path();
        variable(at, "Boot0000", &theirs());
        variable(at, "BootOrder", &boot_order::bytes(&[0]));
        stand_in.set_immutable(&Variable::BOOT_ORDER, true);
        let efivars = BootEntries::of(&variables);
        let refused = efivars
            .first(&ours(), (esp(), load_option::LOADER))
            .expect_err("pinned");
        let file = variables.file(&Variable::BOOT_ORDER);
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{} is immutable by a flag somebody laid, which the kernel never lays on it: \
                 atomos leaves it so and writes nothing; `chattr -i {}` lifts it",
                file.display(),
                file.display()
            )
        );
        assert!(
            read(at, "Boot0001").is_some(),
            "the entry was written first"
        );
        assert_eq!(efivars.undo(), Vec::<String>::new());
        assert_eq!(read(at, "Boot0001"), None);
        assert_eq!(read(at, "BootOrder"), Some([7, 0, 0, 0, 0, 0].to_vec()));
        assert!(
            stand_in.immutable(&Variable::BOOT_ORDER),
            "the person's flag"
        );
    }

    #[test]
    fn an_entry_that_names_atomos_s_loader_already_is_taken_again() {
        // An earlier installation's, already first: nothing is written. One
        // made inactive since, and not first: made active again, and first.
        let (directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        let at = directory.path();
        variable(at, "Boot0003", &ours().bytes().expect("small"));
        variable(at, "BootOrder", &boot_order::bytes(&[3, 0]));
        let efivars = BootEntries::of(&variables);
        assert_eq!(
            efivars
                .first(&ours(), (esp(), load_option::LOADER))
                .expect("found"),
            3
        );
        assert!(efivars.kept.borrow().is_empty(), "nothing written");
        let inactive = LoadOption {
            attributes: 0,
            ..ours()
        };
        variable(at, "Boot0003", &inactive.bytes().expect("small"));
        variable(at, "BootOrder", &boot_order::bytes(&[0, 3]));
        assert_eq!(
            efivars
                .first(&ours(), (esp(), load_option::LOADER))
                .expect("found"),
            3
        );
        assert_eq!(
            read(at, "Boot0003").map(|held| held[4..].to_vec()),
            Some(ours().bytes().expect("small"))
        );
        assert_eq!(
            read(at, "BootOrder"),
            Some([7, 0, 0, 0, 3, 0, 0, 0].to_vec())
        );
        assert_eq!(efivars.undo(), Vec::<String>::new());
        assert_eq!(
            read(at, "Boot0003").map(|held| held[4..].to_vec()),
            Some(inactive.bytes().expect("small"))
        );
    }

    #[test]
    fn atomos_s_entry_that_hands_load_options_is_written_again_and_nobody_else_s_is_touched() {
        // An entry of atomos's for its loader that passes a command line to
        // what it starts (decision 0102): taken again under its number, its
        // optional data gone; an entry of the same loader on another ESP,
        // or of another loader, is not atomos's -- and nor is the
        // firmware's own entry for the disk's fallback path, which is left
        // byte for byte, atomos's taking a number of its own before it.
        let (directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        let at = directory.path();
        let handing = LoadOption {
            optional: b"\x4e\xac\x08\x81".to_vec(),
            ..ours()
        };
        let elsewhere = LoadOption::atomos(
            &[],
            HardDrive::of_a_gpt(1, Guid::from_bytes([5; 16]), 2048, 2_097_152),
            load_option::LOADER,
        );
        let fallback = LoadOption::atomos(
            &[],
            HardDrive::of_a_gpt(1, esp(), 2048, 2_097_152),
            load_option::FALLBACK,
        );
        // As EDK2's boot manager makes an entry for a device: its GUID
        // first in the optional data.
        let firmware_s = LoadOption {
            description: "SanDisk Portable SSD".to_owned(),
            optional: vec![
                0x4e, 0xac, 0x08, 0x81, 0x11, 0x9f, 0x59, 0x4d, 0x85, 0x0e, 0xe2, 0x1a, 0x52, 0x2c,
                0x59, 0xb2,
            ],
            ..fallback.clone()
        };
        variable(at, "Boot0000", &elsewhere.bytes().expect("small"));
        variable(at, "Boot0001", &firmware_s.bytes().expect("small"));
        variable(at, "Boot0002", &handing.bytes().expect("small"));
        variable(at, "BootOrder", &boot_order::bytes(&[0, 1, 2]));
        let efivars = BootEntries::of(&variables);
        assert_eq!(
            efivars
                .first(&ours(), (esp(), load_option::LOADER))
                .expect("written"),
            2
        );
        assert_eq!(
            read(at, "Boot0002").map(|held| held[4..].to_vec()),
            Some(ours().bytes().expect("small"))
        );
        assert_eq!(
            read(at, "BootOrder"),
            Some([7, 0, 0, 0, 2, 0, 0, 0, 1, 0].to_vec())
        );
        // On a disk of atomos's own: the firmware's entry for its fallback
        // path left as it was, atomos's written under a number of its own,
        // first; and taken again the next time.
        for _ in 0..2 {
            assert_eq!(
                efivars
                    .first(&fallback, (esp(), load_option::FALLBACK))
                    .expect("written"),
                3
            );
        }
        assert_eq!(
            read(at, "Boot0001").map(|held| held[4..].to_vec()),
            Some(firmware_s.bytes().expect("small"))
        );
        assert_eq!(
            read(at, "Boot0003").map(|held| held[4..].to_vec()),
            Some(fallback.bytes().expect("small"))
        );
        assert_eq!(
            read(at, "BootOrder"),
            Some([7, 0, 0, 0, 3, 0, 2, 0, 0, 0, 1, 0].to_vec())
        );
    }

    #[test]
    fn firmware_without_a_boot_order_is_given_one_and_a_bad_one_is_refused() {
        let (directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        let at = directory.path();
        let efivars = BootEntries::of(&variables);
        assert_eq!(
            efivars
                .first(&ours(), (esp(), load_option::LOADER))
                .expect("written"),
            0
        );
        assert_eq!(read(at, "BootOrder"), Some([7, 0, 0, 0, 0, 0].to_vec()));
        assert_eq!(efivars.undo(), Vec::<String>::new());
        assert_eq!(std::fs::read_dir(at).expect("there").count(), 0);
        // A boot order of an odd length: refused, and the entry written
        // before it undone by whoever undoes.
        variable(at, "BootOrder", &[1, 0, 2]);
        let refused = efivars
            .first(&ours(), (esp(), load_option::LOADER))
            .expect_err("no list");
        assert!(
            atomos_error::said(&refused).contains("is no list of entries"),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(efivars.undo(), Vec::<String>::new());
        assert_eq!(read(at, "Boot0000"), None);
        // A variable cut short of its attributes is said.
        std::fs::write(at.join(format!("Boot0000-{VENDOR}")), [7, 0]).expect("written");
        let cut = atomos_error::said(&efivars.entries().expect_err("cut short"));
        assert!(
            cut.ends_with("2 bytes, fewer than a variable's four bytes of attributes"),
            "{cut}"
        );
    }

    #[test]
    fn a_firmware_that_refuses_the_entry_leaves_its_boot_order_as_it_was() {
        // Breaker of the writer: a firmware without room for atomos's entry
        // refuses it; the refusal is said, the boot order is left as it
        // was, and taking back what was begun leaves nothing behind.
        // Technique: fault injection on the stand-in for efivarfs. Oracle:
        // the kernel's ENOSPC.
        let (_directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        let order = boot_order::bytes(&[5]);
        let held = Value::new(Attributes::PERSISTENT_RUNTIME, order.clone());
        stand_in.laid(&Variable::BOOT_ORDER, &held).expect("laid");
        stand_in.bounded(StandIn::LARGEST, 16);
        let entries = BootEntries::of(&variables);
        let refused = entries
            .first(&ours(), (esp(), load_option::LOADER))
            .expect_err("no room");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with("writing the firmware's variable ")
                && said.ends_with(": No space left on device (os error 28)"),
            "{said}"
        );
        assert_eq!(entries.undo(), Vec::<String>::new());
        let left: Vec<String> = variables
            .names(Vendor::GLOBAL)
            .expect("listed")
            .iter()
            .map(|name| name.as_str().to_owned())
            .collect();
        assert_eq!(left, ["BootOrder"]);
        assert_eq!(
            variables.read(&Variable::BOOT_ORDER).expect("read"),
            Some(held)
        );
    }

    #[test]
    fn every_number_taken_and_what_cannot_be_read_or_written_are_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let missing = at.join("missing");
        let said = |error: super::Error| atomos_error::said(&error);
        assert!(
            said(
                BootEntries::of(&Variables::at(&missing))
                    .first(&ours(), (esp(), load_option::LOADER))
                    .expect_err("none")
            )
            .starts_with("listing the firmware's variables in"),
        );
        let full = at.join("full");
        std::fs::create_dir(&full).expect("made");
        for number in 0..=u16::MAX {
            std::fs::write(
                full.join(format!("{}-{VENDOR}", Name::boot_entry(number))),
                [7, 0, 0, 0],
            )
            .expect("written");
        }
        assert!(
            said(
                BootEntries::of(&Variables::at(&full))
                    .first(&ours(), (esp(), load_option::LOADER))
                    .expect_err("full")
            )
            .starts_with("every boot entry from Boot0000 to BootFFFF is taken"),
        );
        // A variable's file that is a directory: neither read nor written.
        let odd = at.join("odd");
        std::fs::create_dir_all(odd.join(format!("BootOrder-{VENDOR}"))).expect("made");
        let odd = Variables::at(&odd);
        let efivars = BootEntries::of(&odd);
        let unreadable = said(
            efivars
                .first(&ours(), (esp(), load_option::LOADER))
                .expect_err("a directory"),
        );
        assert!(unreadable.starts_with("reading"), "{unreadable}");
        let entry = at.join("entry");
        std::fs::create_dir_all(entry.join(format!("Boot0000-{VENDOR}"))).expect("made");
        let unreadable = said(
            BootEntries::of(&Variables::at(&entry))
                .first(&ours(), (esp(), load_option::LOADER))
                .expect_err("a directory"),
        );
        assert!(unreadable.starts_with("reading"), "{unreadable}");
        // Written, then both files made directories: neither put back, each
        // said, and the one tried after the first failed all the same.
        let back = at.join("back");
        std::fs::create_dir(&back).expect("made");
        variable(&back, "BootOrder", &boot_order::bytes(&[5]));
        let back = StandIn::at(&back).variables();
        let efivars = BootEntries::of(&back);
        efivars
            .first(&ours(), (esp(), load_option::LOADER))
            .expect("written");
        for name in ["BootOrder", "Boot0000"] {
            let file = back.place().join(format!("{name}-{VENDOR}"));
            std::fs::remove_file(&file).expect("removed");
            std::fs::create_dir(&file).expect("made");
        }
        let failed = efivars.undo();
        assert_eq!(failed.len(), 2, "{failed:?}");
        assert!(
            failed[0].starts_with("writing the firmware's variable")
                && failed[1].starts_with("deleting the firmware's variable"),
            "{failed:?}"
        );
        assert_eq!(efivars.undo(), Vec::<String>::new(), "nothing left to undo");
    }

    #[test]
    fn an_entry_never_made_is_taken_away_already_and_the_rest_put_back() {
        // The entry's write failed before the kernel made its file, as a
        // write efivarfs refuses may: its undoing finds nothing to take
        // away, and puts back the boot order written before it all the same.
        let (directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        let at = directory.path();
        variable(at, "BootOrder", &boot_order::bytes(&[2]));
        let efivars = BootEntries::of(&variables);
        assert_eq!(
            efivars
                .first(&ours(), (esp(), load_option::LOADER))
                .expect("written"),
            0
        );
        std::fs::remove_file(at.join(format!("Boot0000-{VENDOR}"))).expect("removed");
        assert_eq!(efivars.undo(), Vec::<String>::new());
        assert_eq!(read(at, "BootOrder"), Some([7, 0, 0, 0, 2, 0].to_vec()));
        assert_eq!(read(at, "Boot0000"), None);
    }
}
