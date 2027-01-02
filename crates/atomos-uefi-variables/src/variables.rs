// SPDX-License-Identifier: Apache-2.0

//! The firmware's variables as efivarfs has them at a place, and the five
//! calls atomos makes of them: one reads, one makes a variable and keeps
//! it open to be spent, one replaces, one appends with an authentication,
//! one deletes. Each call that replaces, appends to or deletes a variable
//! there lifts the immutable flag the kernel laid and lays it again itself
//! (`efivarfs_create`; the kernel's `variable_validate` lists the
//! variables it leaves without it), as systemd's `efi_set_variable` does;
//! a variable made is written and spent through the descriptor that made
//! it, which needs no lifting. A flag on a variable the kernel knows is
//! none it laid but a person's, who pinned the variable so: it is never
//! lifted, and the write is refused, naming the variable and how its
//! flag is lifted (decision 0061).

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_syscall::fs::InodeFlags;
use atomos_uefi_identifiers::{Name, Variable, Vendor};

use crate::value::{APPEND_WRITE, Attributes, Value, written};

/// The most a variable's read takes: by far more than any firmware keeps of
/// one variable -- EDK II's bound for an authenticated one is 64 KiB -- so
/// that a machine's tree read offline hands a reader no more.
pub const LONGEST_FILE: u64 = 1 << 20;

/// What a writing call was doing when it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doing {
    /// Making a variable ([`Variables::make`]).
    Making,
    /// Writing a variable's value ([`Variables::replace`]).
    Replacing,
    /// Appending to a variable ([`Variables::append`]).
    Appending,
    /// Deleting a variable ([`Variables::delete`]).
    Deleting,
    /// Spending a variable made and kept open ([`Held::spent`]).
    Spending,
}

impl std::fmt::Display for Doing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Making => "making the firmware's variable",
            Self::Replacing => "writing the firmware's variable",
            Self::Appending => "appending to the firmware's variable",
            Self::Deleting => "deleting the firmware's variable",
            Self::Spending => "spending the firmware's variable",
        })
    }
}

atomos_error::error! {
    /// Why the firmware's variables were not read or written.
    #[derive(Debug)]
    pub enum Error {
        /// The variables could not be listed.
        #[error("listing the firmware's variables in {}", at.display())]
        Listed {
            /// Where efivarfs has them.
            at: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// A variable could not be read.
        #[error("reading {}", file.display())]
        Read {
            /// The variable's file.
            file: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// A variable's file was longer than [`LONGEST_FILE`].
        #[error(
            "reading {}: longer than {LONGEST_FILE} bytes, more than a firmware keeps of a variable",
            file.display()
        )]
        Large {
            /// The variable's file.
            file: PathBuf,
        },
        /// A variable's file was shorter than its attributes.
        #[error("reading {}", file.display())]
        Truncated {
            /// The variable's file.
            file: PathBuf,
            /// How short it was.
            #[source]
            source: crate::value::Truncated,
        },
        /// The immutable flag of a variable could not be read or lifted, and
        /// nothing was written.
        #[error("lifting the immutable flag of {}", file.display())]
        Lifted {
            /// The variable's file.
            file: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// A variable could not be made, written, appended to, deleted or
        /// spent.
        #[error(
            "{doing} {}{}",
            file.display(),
            unlaid.as_ref().map_or_else(String::new, |why| format!(
                ", and its immutable flag, lifted for it, is not laid again ({why})"
            ))
        )]
        Written {
            /// What was done.
            doing: Doing,
            /// The variable's file.
            file: PathBuf,
            /// Why the immutable flag, lifted for the call, was not laid again,
            /// where it was not.
            unlaid: Option<String>,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// A variable the kernel knows, which it makes without the immutable
        /// flag, carries one a person laid: nothing was written.
        #[error(
            "{} is immutable by a flag somebody laid, which the kernel never lays on it: atomos \
             leaves it so and writes nothing; `chattr -i {}` lifts it",
            file.display(),
            file.display()
        )]
        Pinned {
            /// The variable's file.
            file: PathBuf,
        },
        /// A variable was written, and the immutable flag lifted for it could
        /// not be laid again.
        #[error("laying the immutable flag of {} again", file.display())]
        Laid {
            /// The variable's file.
            file: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
    }
}

impl Error {
    /// The place it names: the variables' directory where they were not
    /// listed, else the variable's file.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::Listed { at, .. } => at,
            Self::Read { file, .. }
            | Self::Large { file }
            | Self::Pinned { file }
            | Self::Truncated { file, .. }
            | Self::Lifted { file, .. }
            | Self::Written { file, .. }
            | Self::Laid { file, .. } => file,
        }
    }
}

/// The firmware's variables, as efivarfs has them at a place: on a machine
/// UEFI started, [`crate::EFIVARS`].
#[derive(Debug, Clone)]
pub struct Variables {
    at: PathBuf,
    store: Arc<dyn Store>,
}

/// What holds the variables at a place, one call of the kernel's each:
/// efivarfs, or a directory standing for it.
pub(crate) trait Store: std::fmt::Debug + Send + Sync {
    /// `file` made new and opened to be written: nothing where it is there
    /// already.
    fn made(&self, file: &Path) -> Result<Option<Box<dyn Opened>>, std::io::Error>;

    /// `file` opened to be written, made where it is not there.
    fn opened(&self, file: &Path) -> Result<Box<dyn Opened>, std::io::Error>;

    /// `file` removed: whether it was there.
    fn unlinked(&self, file: &Path) -> Result<bool, std::io::Error>;

    /// `file`'s inode flags, and what they were read through: nothing
    /// where there is no such file.
    fn flags(&self, file: &Path) -> Result<Option<Flagged>, std::io::Error>;
}

/// A variable's file opened, and its inode's flags read through it.
pub(crate) type Flagged = (Box<dyn Opened>, InodeFlags);

/// A variable's file opened, to write it or to set its flags.
pub(crate) trait Opened: std::fmt::Debug + Send {
    /// `bytes` written at once: efivarfs hands the firmware what one write
    /// gives it.
    fn wrote(&mut self, bytes: &[u8]) -> Result<(), std::io::Error>;

    /// The inode's flags set to `flags`.
    fn flagged(&self, flags: InodeFlags) -> Result<(), std::io::Error>;
}

impl Variables {
    /// The variables efivarfs has at `at`.
    #[must_use]
    pub fn at(at: impl Into<PathBuf>) -> Self {
        Self::of(at.into(), Arc::new(crate::efivarfs::Efivarfs))
    }

    /// The variables efivarfs has under `root`, a machine's tree whose
    /// variables are at [`crate::EFIVARS`] in it.
    #[must_use]
    pub fn under(root: &Path) -> Self {
        Self::at(root.join(crate::EFIVARS.trim_start_matches('/')))
    }

    /// The variables `store` holds at `at`.
    pub(crate) fn of(at: PathBuf, store: Arc<dyn Store>) -> Self {
        Self { at, store }
    }

    /// Where they are.
    #[must_use]
    pub fn place(&self) -> &Path {
        &self.at
    }

    /// The file of `variable`.
    #[must_use]
    pub fn file(&self, variable: &Variable) -> PathBuf {
        self.at.join(variable.file_name())
    }

    /// The value of `variable`: nothing where there is none, or it was made
    /// and is not yet written.
    ///
    /// # Errors
    ///
    /// A variable there that cannot be read, or whose file is shorter than
    /// its attributes or longer than [`LONGEST_FILE`].
    pub fn read(&self, variable: &Variable) -> Result<Option<Value>, Error> {
        let file = self.file(variable);
        let unread = |source| Error::Read {
            file: file.clone(),
            source,
        };
        let opened = match std::fs::File::open(&file) {
            Ok(opened) => opened,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(unread(source)),
        };
        let mut bytes = Vec::new();
        opened
            .take(LONGEST_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(unread)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > LONGEST_FILE {
            return Err(Error::Large { file });
        }
        Value::read(&bytes).map_err(|source| Error::Truncated { file, source })
    }

    /// The names of `vendor`'s variables, in their order.
    ///
    /// # Errors
    ///
    /// The variables that cannot be listed.
    pub fn names(&self, vendor: Vendor) -> Result<Vec<Name>, Error> {
        let suffix = format!("-{}", vendor.word());
        let listed: Vec<std::fs::DirEntry> = std::fs::read_dir(&self.at)
            .and_then(Iterator::collect)
            .map_err(|source| Error::Listed {
                at: self.at.clone(),
                source,
            })?;
        let mut names: Vec<Name> = listed
            .iter()
            .filter_map(|found| {
                found
                    .file_name()
                    .to_str()
                    .and_then(|file| file.strip_suffix(&suffix))
                    .and_then(Name::new)
            })
            .collect();
        names.sort();
        Ok(names)
    }

    /// `variable` made, holding `data` under `attributes`, and kept open
    /// to be spent ([`Held::spent`]); nothing where it is there already --
    /// made by somebody else, whose it is.
    ///
    /// # Errors
    ///
    /// A variable that cannot be made or written.
    pub fn make(
        &self,
        variable: &Variable,
        attributes: Attributes,
        data: &[u8],
    ) -> Result<Option<Held>, Error> {
        let file = self.file(variable);
        let failed = |source| Error::Written {
            doing: Doing::Making,
            file: file.clone(),
            unlaid: None,
            source,
        };
        let Some(mut opened) = self.store.made(&file).map_err(failed)? else {
            return Ok(None);
        };
        opened
            .wrote(&written(attributes.bits(), data))
            .map_err(failed)?;
        Ok(Some(Held {
            file,
            opened,
            attributes,
        }))
    }

    /// `variable` made to hold `data` under `attributes`, made where it is
    /// not there; the attributes those of the variable there, which the
    /// firmware refuses a write under others of. A variable whose writes
    /// the firmware authenticates is written so with `data` an
    /// `EFI_VARIABLE_AUTHENTICATION_2` and the value after it. Empty data
    /// deletes the variable, as UEFI's `SetVariable` does.
    ///
    /// # Errors
    ///
    /// The immutable flag that cannot be lifted or laid again, or one a
    /// person laid ([`Error::Pinned`]), or a variable the firmware does not
    /// take.
    pub fn replace(
        &self,
        variable: &Variable,
        attributes: Attributes,
        data: &[u8],
    ) -> Result<(), Error> {
        let deleting = data.is_empty();
        self.lifted(variable, Doing::Replacing, |store, file| {
            store
                .opened(file)?
                .wrote(&written(attributes.bits(), data))
                .map(|()| deleting)
        })
    }

    /// `authenticated` -- an `EFI_VARIABLE_AUTHENTICATION_2`, signed for
    /// the variable by a key the firmware holds for it, then the data --
    /// added to `variable`'s data (UEFI 2.10 section 8.2.2,
    /// `EFI_VARIABLE_APPEND_WRITE`), the variable made where it is not
    /// there: a signature database's entries added to it. `attributes` are
    /// the variable's; the call adds the authentication by time stamp,
    /// which the signature databases are written under (UEFI 2.10 section
    /// 32.6.1). An append to a variable without an authentication is none
    /// atomos makes.
    ///
    /// # Errors
    ///
    /// The immutable flag that cannot be lifted or laid again, or one a
    /// person laid ([`Error::Pinned`]), or an append the firmware refuses: one whose signature it does not
    /// verify among them.
    pub fn append(
        &self,
        variable: &Variable,
        attributes: Attributes,
        authenticated: &[u8],
    ) -> Result<(), Error> {
        let flags = attributes
            .union(Attributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS)
            .bits()
            | APPEND_WRITE;
        self.lifted(variable, Doing::Appending, |store, file| {
            store
                .opened(file)?
                .wrote(&written(flags, authenticated))
                .map(|()| false)
        })
    }

    /// `variable` deleted: whether it was there.
    ///
    /// # Errors
    ///
    /// The immutable flag that cannot be lifted, or one a person laid
    /// ([`Error::Pinned`]), or a variable the firmware does not delete --
    /// its flag then laid again.
    pub fn delete(&self, variable: &Variable) -> Result<bool, Error> {
        let mut was = false;
        self.lifted(variable, Doing::Deleting, |store, file| {
            was = store.unlinked(file)?;
            Ok(was)
        })?;
        Ok(was)
    }

    /// `act` done on `variable`'s file -- the immutable flag lifted before
    /// it where the kernel laid it, and laid again after it unless it took
    /// the variable away, which `act` answers -- as `doing`; nothing done
    /// where a person laid it.
    fn lifted(
        &self,
        variable: &Variable,
        doing: Doing,
        act: impl FnOnce(&dyn Store, &Path) -> Result<bool, std::io::Error>,
    ) -> Result<(), Error> {
        let file = self.file(variable);
        let lift = |source| Error::Lifted {
            file: file.clone(),
            source,
        };
        let lifted = match self.store.flags(&file).map_err(lift)? {
            Some((_, flags))
                if flags.contains(InodeFlags::IMMUTABLE) && !variable.made_immutable() =>
            {
                return Err(Error::Pinned { file });
            }
            Some((opened, flags)) if flags.contains(InodeFlags::IMMUTABLE) => {
                opened
                    .flagged(flags.difference(InodeFlags::IMMUTABLE))
                    .map_err(lift)?;
                Some((opened, flags))
            }
            _ => None,
        };
        let done = act(self.store.as_ref(), &file);
        let unlaid = lifted
            .filter(|_| !matches!(done, Ok(true)))
            .and_then(|(opened, flags)| opened.flagged(flags).err());
        match (done, unlaid) {
            (Ok(_), None) => Ok(()),
            (Ok(_), Some(source)) => Err(Error::Laid { file, source }),
            (Err(source), unlaid) => Err(Error::Written {
                doing,
                file,
                unlaid: unlaid.map(|why| why.to_string()),
                source,
            }),
        }
    }
}

/// A variable made ([`Variables::make`]) and kept open: spent through what
/// made it, which an immutable flag the kernel laid does not stop.
#[derive(Debug)]
pub struct Held {
    file: PathBuf,
    opened: Box<dyn Opened>,
    attributes: Attributes,
}

impl Held {
    /// The variable deleted through what made it: a write of its
    /// attributes alone, which efivarfs hands the firmware as the
    /// variable's deletion (`efivarfs_file_write`).
    ///
    /// # Errors
    ///
    /// Where the firmware does not take it away.
    pub fn spent(mut self) -> Result<(), Error> {
        self.opened
            .wrote(&written(self.attributes.bits(), &[]))
            .map_err(|source| Error::Written {
                doing: Doing::Spending,
                file: self.file,
                unlaid: None,
                source,
            })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;

    use atomos_uefi_identifiers::{Name, Variable, Vendor};
    use proptest::prelude::*;

    use super::{Doing, Error, Variables};
    use crate::{Attributes, StandIn, Value};

    /// A test's directory and the stand-in for efivarfs in it.
    fn stand_in() -> (tempfile::TempDir, StandIn) {
        let directory = tempfile::tempdir().expect("a directory");
        let stand_in = StandIn::at(directory.path());
        (directory, stand_in)
    }

    /// What `error` says, its causes after it.
    fn said(error: &Error) -> String {
        let mut said = error.to_string();
        let mut cause = std::error::Error::source(error);
        while let Some(found) = cause {
            write!(said, ": {found}").expect("written");
            cause = found.source();
        }
        said
    }

    /// systemd's text `text`, as a value of its variables.
    fn text(text: &str) -> Value {
        Value::text_of(Attributes::PERSISTENT_RUNTIME, text)
    }

    #[test]
    fn a_variable_is_read_whole_and_one_not_there_or_not_yet_written_is_none() {
        // Requirement: a reader is told a variable's attributes and data,
        // and nothing where there is none. Technique: partition -- there,
        // absent, made and unwritten, cut short, unreadable. Oracle:
        // efivarfs_file_read.
        let (directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        assert_eq!(variables.place(), directory.path());
        assert_eq!(variables.read(&Variable::SECURE_BOOT).expect("read"), None);
        let on = Value::new(
            Attributes::BOOTSERVICE_ACCESS | Attributes::RUNTIME_ACCESS,
            vec![1],
        );
        stand_in.laid(&Variable::SECURE_BOOT, &on).expect("laid");
        assert_eq!(
            variables.read(&Variable::SECURE_BOOT).expect("read"),
            Some(on)
        );
        std::fs::write(variables.file(&Variable::SETUP_MODE), []).expect("made");
        assert_eq!(variables.read(&Variable::SETUP_MODE).expect("read"), None);
        std::fs::write(variables.file(&Variable::BOOT_NEXT), [7, 0]).expect("cut");
        let cut = variables.read(&Variable::BOOT_NEXT).expect_err("cut short");
        assert!(matches!(cut, Error::Truncated { .. }));
        assert_eq!(cut.path(), variables.file(&Variable::BOOT_NEXT));
        assert_eq!(
            said(&cut),
            format!(
                "reading {}: 2 bytes, fewer than a variable's four bytes of attributes",
                variables.file(&Variable::BOOT_NEXT).display()
            )
        );
        std::fs::create_dir(variables.file(&Variable::BOOT_ORDER)).expect("made");
        let unreadable = variables
            .read(&Variable::BOOT_ORDER)
            .expect_err("a directory");
        assert!(matches!(unreadable, Error::Read { .. }), "{unreadable:?}");
        assert_eq!(unreadable.path(), variables.file(&Variable::BOOT_ORDER));
        let beneath = Variables::at(variables.file(&Variable::BOOT_NEXT));
        let unopened = beneath
            .read(&Variable::BOOT_NEXT)
            .expect_err("beneath a file");
        assert!(matches!(unopened, Error::Read { .. }), "{unopened:?}");
        // One longer than any firmware keeps, refused at its bound.
        let large = variables.file(&Variable::SIGNATURES);
        let bound = usize::try_from(super::LONGEST_FILE).expect("small");
        std::fs::write(&large, vec![7; bound]).expect("written");
        assert_eq!(
            variables
                .read(&Variable::SIGNATURES)
                .expect("at the bound")
                .map(|value| value.data().len()),
            Some(bound - 4)
        );
        std::fs::write(&large, vec![7; bound + 1]).expect("written");
        let refused = variables.read(&Variable::SIGNATURES).expect_err("past it");
        assert_eq!(refused.path(), large);
        assert_eq!(
            said(&refused),
            format!(
                "reading {}: longer than 1048576 bytes, more than a firmware keeps of a variable",
                large.display()
            )
        );
        assert_eq!(
            Variables::under(std::path::Path::new("/machine")).place(),
            std::path::Path::new("/machine/sys/firmware/efi/efivars")
        );
    }

    #[test]
    fn a_vendor_s_names_are_listed_in_their_order_and_nothing_else() {
        let (directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        for variable in [
            Variable::new(Name::boot_entry(2), Vendor::GLOBAL),
            Variable::BOOT_ORDER,
            Variable::new(Name::boot_entry(1), Vendor::GLOBAL),
            Variable::SIGNATURES,
        ] {
            stand_in.laid(&variable, &text("x")).expect("laid");
        }
        // A file that is no variable's, and one whose name efivarfs could
        // not have made.
        std::fs::write(directory.path().join("Boot0003"), b"x").expect("written");
        std::fs::write(
            directory
                .path()
                .join(format!("a b-{}", Vendor::GLOBAL.word())),
            b"x",
        )
        .expect("written");
        let names: Vec<String> = variables
            .names(Vendor::GLOBAL)
            .expect("listed")
            .iter()
            .map(|name| name.as_str().to_owned())
            .collect();
        assert_eq!(names, ["Boot0001", "Boot0002", "BootOrder"]);
        let databases = variables
            .names(Vendor::IMAGE_SECURITY_DATABASE)
            .expect("listed");
        assert_eq!(databases, std::slice::from_ref(Variable::SIGNATURES.name()));
        let nowhere = Variables::at(directory.path().join("nowhere"));
        let refused = nowhere.names(Vendor::GLOBAL).expect_err("not there");
        assert_eq!(refused.path(), nowhere.place());
        assert!(
            said(&refused).starts_with("listing the firmware's variables in "),
            "{}",
            said(&refused)
        );
    }

    #[test]
    fn a_variable_made_is_left_where_it_is_there_and_spent_through_what_made_it() {
        // Requirement: a variable atomos makes and keeps open -- atomos
        // Setup's LoaderEntryOneShot -- is spent through what made it,
        // though the kernel made it immutable; one somebody made already is
        // theirs. Technique: state transition on the stand-in. Oracle:
        // efivarfs_create (the flag), efivarfs_file_write (a write of the
        // attributes alone deletes).
        let (_directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        let one_shot = Variable::LOADER_ENTRY_ONE_SHOT;
        let entry = text("atomos_20261223t0900z-setup.conf");
        let held = variables
            .make(&one_shot, entry.attributes(), entry.data())
            .expect("made")
            .expect("new");
        assert_eq!(
            variables.read(&one_shot).expect("read"),
            Some(entry.clone())
        );
        assert!(stand_in.immutable(&one_shot), "the kernel's flag");
        assert!(
            variables
                .make(&one_shot, entry.attributes(), entry.data())
                .expect("asked")
                .is_none(),
            "somebody's"
        );
        held.spent().expect("spent");
        assert_eq!(variables.read(&one_shot).expect("read"), None);
        assert!(!variables.file(&one_shot).exists());
        // A write the firmware refuses: runtime access without boot
        // services'. The file stays, made and not written.
        let refused = variables
            .make(&one_shot, Attributes::RUNTIME_ACCESS, b"x")
            .expect_err("refused");
        assert!(
            matches!(
                refused,
                Error::Written {
                    doing: Doing::Making,
                    ..
                }
            ),
            "{refused:?}"
        );
        assert!(said(&refused).starts_with("making the firmware's variable "));
        assert_eq!(variables.read(&one_shot).expect("read"), None);
        // Spent twice -- the variable gone under it -- is said.
        std::fs::remove_file(variables.file(&one_shot)).expect("removed");
        let held = variables
            .make(&one_shot, entry.attributes(), entry.data())
            .expect("made")
            .expect("new");
        std::fs::remove_file(variables.file(&one_shot)).expect("removed");
        let spent = held.spent().expect_err("gone");
        assert!(said(&spent).starts_with("spending the firmware's variable "));
        let nowhere = Variables::at("/nonexistent/efivars")
            .make(&one_shot, entry.attributes(), entry.data())
            .expect_err("nowhere");
        assert!(said(&nowhere).starts_with("making the firmware's variable "));
    }

    #[test]
    fn a_replacement_lifts_the_immutable_flag_and_lays_it_again() {
        // Requirement: the flag is lifted and laid again by the call that
        // writes (the brief firmwarevariables). Technique: state
        // transition -- a known variable without the flag, an unknown one
        // with it, the writer without the capability, the capability lost
        // after the lift. Oracle: systemd's efi_set_variable, which does
        // the same; the stand-in's rules.
        let (_directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        let order = Variable::BOOT_ORDER;
        variables
            .replace(&order, Attributes::PERSISTENT_RUNTIME, &[1, 0])
            .expect("made");
        assert!(!stand_in.immutable(&order), "the kernel knows it");
        variables
            .replace(&order, Attributes::PERSISTENT_RUNTIME, &[2, 0, 1, 0])
            .expect("replaced");
        assert_eq!(
            variables.read(&order).expect("read").map(Value::into_data),
            Some(vec![2, 0, 1, 0])
        );
        let default = Variable::LOADER_ENTRY_DEFAULT;
        stand_in.laid(&default, &text("a.conf")).expect("laid");
        assert!(stand_in.immutable(&default));
        let b = text("b.conf");
        variables
            .replace(&default, b.attributes(), b.data())
            .expect("replaced");
        assert_eq!(variables.read(&default).expect("read"), Some(b.clone()));
        assert!(stand_in.immutable(&default), "laid again");
        // Without the capability: nothing written.
        stand_in.capable_for(Some(0));
        let c = text("c.conf");
        let refused = variables
            .replace(&default, c.attributes(), c.data())
            .expect_err("no capability");
        assert!(matches!(refused, Error::Lifted { .. }), "{refused:?}");
        assert_eq!(refused.path(), variables.file(&default));
        assert!(said(&refused).starts_with("lifting the immutable flag of "));
        assert_eq!(variables.read(&default).expect("read"), Some(b.clone()));
        // The capability lost after the lift: written, the flag not laid.
        stand_in.capable_for(Some(1));
        let unlaid = variables
            .replace(&default, c.attributes(), c.data())
            .expect_err("not laid");
        assert!(matches!(unlaid, Error::Laid { .. }), "{unlaid:?}");
        assert_eq!(unlaid.path(), variables.file(&default));
        assert!(said(&unlaid).starts_with("laying the immutable flag of "));
        assert_eq!(variables.read(&default).expect("read"), Some(c.clone()));
        assert!(!stand_in.immutable(&default));
        // A write the firmware refuses -- other attributes -- with the flag
        // not laid again after it: both said.
        stand_in.set_immutable(&default, true);
        stand_in.capable_for(Some(1));
        let both = variables
            .replace(&default, Attributes::NON_VOLATILE, b"x")
            .expect_err("refused");
        assert_eq!(
            said(&both),
            format!(
                "writing the firmware's variable {}, and its immutable flag, lifted for it, is \
                 not laid again (Operation not permitted (os error 1)): Invalid argument (os \
                 error 22)",
                variables.file(&default).display()
            )
        );
        // With it, a refused write leaves the flag laid again.
        stand_in.capable_for(None);
        stand_in.set_immutable(&default, true);
        let refused = variables
            .replace(&default, Attributes::NON_VOLATILE, b"x")
            .expect_err("refused");
        assert!(
            matches!(
                refused,
                Error::Written {
                    doing: Doing::Replacing,
                    unlaid: None,
                    ..
                }
            ),
            "{refused:?}"
        );
        assert!(stand_in.immutable(&default));
        assert_eq!(refused.path(), variables.file(&default));
        // Empty data deletes, and there is nothing to lay the flag on.
        variables
            .replace(&default, c.attributes(), &[])
            .expect("deleted");
        assert_eq!(variables.read(&default).expect("read"), None);
    }

    #[test]
    fn a_flag_a_person_laid_on_a_variable_the_kernel_knows_is_never_lifted() {
        // Requirement: decision 0061 -- the kernel never makes `BootOrder`
        // or a `Boot####` immutable, so a flag on one is a person's, who
        // pinned it: refused, said with how it is lifted, nothing written.
        // Technique: state transition -- each writing call on a pinned
        // variable, then the flag lifted by its owner. Oracle:
        // variable_validate in Linux 6.12; the stand-in's flags.
        let (_directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        let order = Variable::BOOT_ORDER;
        let held = Value::new(Attributes::PERSISTENT_RUNTIME, vec![2, 0, 0, 0]);
        stand_in.laid(&order, &held).expect("laid");
        stand_in.set_immutable(&order, true);
        let file = variables.file(&order);
        let refused = [
            variables
                .replace(&order, Attributes::PERSISTENT_RUNTIME, &[1, 0])
                .expect_err("pinned"),
            variables
                .append(&order, Attributes::PERSISTENT_RUNTIME, &[1, 0])
                .expect_err("pinned"),
            variables.delete(&order).expect_err("pinned"),
        ];
        for refused in refused {
            assert!(matches!(refused, Error::Pinned { .. }), "{refused:?}");
            assert_eq!(refused.path(), file);
            assert_eq!(
                said(&refused),
                format!(
                    "{} is immutable by a flag somebody laid, which the kernel never lays on \
                     it: atomos leaves it so and writes nothing; `chattr -i {}` lifts it",
                    file.display(),
                    file.display()
                )
            );
            assert_eq!(variables.read(&order).expect("read"), Some(held.clone()));
            assert!(stand_in.immutable(&order), "the person's flag stays");
        }
        // Lifted by its owner, the write is made, and no flag laid after.
        stand_in.set_immutable(&order, false);
        variables
            .replace(&order, Attributes::PERSISTENT_RUNTIME, &[1, 0])
            .expect("written");
        assert!(!stand_in.immutable(&order));
    }

    #[test]
    fn an_authenticated_append_adds_to_the_variable_and_one_not_authenticated_is_refused() {
        // Requirement: a signature database's entries are appended under
        // the authentication by time stamp (05-dbxappend's writes).
        // Technique: example and a refusal. Oracle: UEFI 2.10 section
        // 8.2.2: EFI_VARIABLE_AUTHENTICATION_2 -- EFI_TIME, then
        // WIN_CERTIFICATE_UEFI_GUID whose dwLength counts itself -- then
        // the data.
        let (_directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        let forbidden = Variable::FORBIDDEN_SIGNATURES;
        let authenticated =
            Attributes::PERSISTENT_RUNTIME | Attributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
        stand_in
            .laid(&forbidden, &Value::new(authenticated, b"held".to_vec()))
            .expect("laid");
        let signed = |data: &[u8]| {
            let mut bytes = vec![0; 16];
            bytes.extend(28_u32.to_le_bytes());
            bytes.extend([0, 2, 0xf1, 0x0e]);
            bytes.extend([0x9d; 16]);
            bytes.extend([1, 2, 3, 4]);
            bytes.extend(data);
            bytes
        };
        variables
            .append(&forbidden, Attributes::PERSISTENT_RUNTIME, &signed(b"+one"))
            .expect("appended");
        assert_eq!(
            variables.read(&forbidden).expect("read"),
            Some(Value::new(authenticated, b"held+one".to_vec()))
        );
        assert!(stand_in.immutable(&forbidden), "laid again");
        let refused = variables
            .append(&forbidden, Attributes::PERSISTENT_RUNTIME, b"short")
            .expect_err("not authenticated");
        assert!(
            said(&refused).starts_with("appending to the firmware's variable ")
                && said(&refused).ends_with("Permission denied (os error 13)"),
            "{}",
            said(&refused)
        );
    }

    #[test]
    fn a_deletion_lifts_the_flag_and_one_the_firmware_refuses_lays_it_again() {
        let (_directory, stand_in) = stand_in();
        let variables = stand_in.variables();
        let default = Variable::LOADER_ENTRY_DEFAULT;
        assert!(!variables.delete(&default).expect("nothing there"));
        stand_in.laid(&default, &text("a.conf")).expect("laid");
        assert!(variables.delete(&default).expect("deleted"));
        assert_eq!(variables.read(&default).expect("read"), None);
        assert!(
            stand_in.immutable(&default),
            "a new one gets the kernel's flag"
        );
        // A file that cannot be removed -- a directory in its place.
        std::fs::create_dir(variables.file(&default)).expect("made");
        let refused = variables.delete(&default).expect_err("a directory");
        assert!(
            matches!(
                refused,
                Error::Written {
                    doing: Doing::Deleting,
                    unlaid: None,
                    ..
                }
            ),
            "{refused:?}"
        );
        assert!(said(&refused).starts_with("deleting the firmware's variable "));
        assert!(stand_in.immutable(&default), "laid again");
    }

    #[test]
    fn efivarfs_s_calls_are_made_on_a_directory_of_files_as_they_are() {
        // Requirement: the calls of a place of efivarfs reach the kernel's
        // file system as they are. Technique: each call on the test's own
        // file system, whose files carry no immutable flag. Oracle: the
        // files' bytes.
        let directory = tempfile::tempdir().expect("a directory");
        let variables = Variables::at(directory.path());
        let order = Variable::BOOT_ORDER;
        variables
            .replace(&order, Attributes::PERSISTENT_RUNTIME, &[1, 0])
            .expect("written");
        assert_eq!(
            std::fs::read(variables.file(&order)).expect("read"),
            [7, 0, 0, 0, 1, 0]
        );
        let held = variables
            .make(
                &Variable::BOOT_NEXT,
                Attributes::PERSISTENT_RUNTIME,
                &[1, 0],
            )
            .expect("made")
            .expect("new");
        assert!(format!("{held:?}").contains("BootNext"));
        held.spent().expect("written");
        assert_eq!(
            std::fs::read(variables.file(&Variable::BOOT_NEXT)).expect("read"),
            [7, 0, 0, 0, 1, 0, 7, 0, 0, 0],
            "a file system of files keeps what each write gave it"
        );
        let forbidden = Variable::FORBIDDEN_SIGNATURES;
        variables
            .append(&forbidden, Attributes::PERSISTENT_RUNTIME, b"signed")
            .expect("written");
        assert_eq!(
            std::fs::read(variables.file(&forbidden)).expect("read"),
            b"\x67\0\0\0signed",
            "an append under the authentication by time stamp"
        );
        assert!(variables.delete(&order).expect("deleted"));
        assert!(!variables.delete(&order).expect("gone"));
    }

    /// One call of the property below: on the boot order (a variable the
    /// kernel knows), on systemd-boot's default entry (one it makes
    /// immutable), or on `dbx` (one it makes immutable, written under the
    /// authentication by time stamp); or a person's flag laid on the boot
    /// order, or lifted.
    #[derive(Debug, Clone)]
    enum Call {
        /// [`Variables::replace`] of the variable numbered so, with data.
        Replace(usize, Vec<u8>),
        /// [`Variables::append`] to `dbx`, with data.
        Append(Vec<u8>),
        /// [`Variables::delete`] of the variable numbered so.
        Delete(usize),
        /// A person's flag on the boot order laid, or lifted.
        Pinned(bool),
    }

    /// The variables the property calls on, by their number in [`Call`].
    fn called() -> [Variable; 3] {
        [
            Variable::BOOT_ORDER,
            Variable::LOADER_ENTRY_DEFAULT,
            Variable::FORBIDDEN_SIGNATURES,
        ]
    }

    /// `data` after an `EFI_VARIABLE_AUTHENTICATION_2` the stand-in follows.
    fn signed(data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 16];
        bytes.extend(24_u32.to_le_bytes());
        bytes.extend([0; 20]);
        bytes.extend(data);
        bytes
    }

    /// Any call: data of whole `u16`s on the boot order, as the kernel
    /// takes it; never an empty append, which UEFI leaves undefined.
    fn call() -> impl Strategy<Value = Call> {
        let data = proptest::collection::vec(any::<u8>(), 0..6);
        prop_oneof![
            proptest::collection::vec(any::<u16>(), 0..3).prop_map(|numbers| Call::Replace(
                0,
                numbers
                    .iter()
                    .flat_map(|number| number.to_le_bytes())
                    .collect()
            )),
            (1..3_usize, data.clone()).prop_map(|(at, data)| Call::Replace(at, data)),
            proptest::collection::vec(any::<u8>(), 1..6).prop_map(Call::Append),
            (0..3_usize).prop_map(Call::Delete),
            any::<bool>().prop_map(Call::Pinned),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn any_calls_read_back_as_a_model_of_them_and_leave_the_flags_as_they_were(
            calls in proptest::collection::vec(call(), 0..24),
        ) {
            // Requirement: what the five calls write reads back, the flag
            // the kernel laid is laid again after every write, and a
            // person's flag is never lifted (REQ-BOOT-260). Technique:
            // property, write then read, over any sequence of calls.
            // Oracle: a map of each variable's value -- UEFI's SetVariable:
            // a write replaces, an append adds, empty data deletes and
            // fails where there is nothing -- and the flags efivarfs_create
            // lays.
            let (_directory, stand_in) = stand_in();
            let variables = stand_in.variables();
            let called = called();
            let authenticated = Attributes::PERSISTENT_RUNTIME
                | Attributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
            let attributes = [
                Attributes::PERSISTENT_RUNTIME,
                Attributes::PERSISTENT_RUNTIME,
                authenticated,
            ];
            let mut model: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            // The variables whose file is there: those held, and those a
            // refused first write left empty, as efivarfs keeps one.
            let mut files: BTreeSet<usize> = BTreeSet::new();
            let mut pinned = false;
            for call in calls {
                let refused = pinned && matches!(call, Call::Replace(0, _) | Call::Delete(0));
                let done = match &call {
                    Call::Replace(at, data) => {
                        let written = if *at == 2 { signed(data) } else { data.clone() };
                        let done = variables.replace(&called[*at], attributes[*at], &written);
                        let fails = refused || (data.is_empty() && !model.contains_key(at));
                        if !refused {
                            if data.is_empty() && model.remove(at).is_some() {
                                files.remove(at);
                            } else {
                                // Written, or a refused first write's
                                // empty file left.
                                files.insert(*at);
                                if !data.is_empty() {
                                    model.insert(*at, data.clone());
                                }
                            }
                        }
                        (done, fails)
                    }
                    Call::Append(data) => {
                        let done =
                            variables.append(&called[2], Attributes::PERSISTENT_RUNTIME, &signed(data));
                        model.entry(2).or_default().extend(data);
                        files.insert(2);
                        (done, false)
                    }
                    Call::Delete(at) => {
                        let done = variables.delete(&called[*at]);
                        if !refused {
                            model.remove(at);
                            let was = files.remove(at);
                            prop_assert_eq!(done.as_ref().ok(), Some(&was), "{:?}", call);
                        }
                        (done.map(drop), refused)
                    }
                    Call::Pinned(laid) => {
                        if model.contains_key(&0) {
                            stand_in.set_immutable(&called[0], *laid);
                            pinned = *laid;
                        }
                        (Ok(()), false)
                    }
                };
                let (done, fails) = done;
                prop_assert_eq!(done.is_err(), fails, "{:?}: {:?}", call, done);
                if refused {
                    prop_assert!(
                        matches!(done, Err(Error::Pinned { .. })),
                        "{:?}: {:?}",
                        call,
                        done
                    );
                }
                if !model.contains_key(&0) {
                    pinned = false;
                }
                for (at, variable) in called.iter().enumerate() {
                    let read = variables.read(variable).expect("read");
                    let expected = model
                        .get(&at)
                        .map(|data| Value::new(attributes[at], data.clone()));
                    prop_assert_eq!(&read, &expected, "{:?} after {:?}", variable, call);
                    if read.is_some() {
                        prop_assert_eq!(
                            stand_in.immutable(variable),
                            if at == 0 { pinned } else { true },
                            "{:?} after {:?}",
                            variable,
                            call
                        );
                    }
                }
            }
        }
    }
}
