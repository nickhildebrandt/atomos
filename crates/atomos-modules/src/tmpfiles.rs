// SPDX-License-Identifier: Apache-2.0

//! `tmpfiles` -- the one writer of the `tmpfiles.d(5)` files atomos lays,
//! by which a line can be written only for a volatile place.
//!
//! `systemd-tmpfiles` applies every line at every start. On a place in
//! memory -- `/run`, `/tmp`, `/dev`, `/proc`, `/sys` -- that is how the
//! place comes to be at all, and what systemd's facility is for. On a place
//! that outlives the start -- a dataset, a filesystem of `mounts`, the ESP,
//! a home one of them holds -- it sets an owner or a mode again that a
//! person changed, and makes a place again that was deleted or lost with
//! its dataset, without a word: a repair of a departure, which atomos never
//! does by itself (the owner, D-20261226-1659, D-20261226-1701,
//! D-20261223-0423-2). There the state is set once, by what makes the
//! place.
//!
//! So a line is built only for a [`Place`], and a place is built only by
//! [`Place::volatile`], for a path below one of [`VOLATILE`] -- or, for a
//! repair the closed list [`atomos_config::repairs::RepairDebt`] still
//! names, by [`File::owed_directory`] on that member's own file, the one
//! way a line on a persistent place is written. A persistent place has no
//! constructor any crate can call. A file is
//! written by [`install`] alone: [`crate::systemfile`] refuses a path in a
//! directory `systemd-tmpfiles` reads, and no other module writes there. The
//! image's audit reads every such file of a finished image, a package's
//! too (`atomos_engine::audit`).
//!
//! A vendor's file whose lines set a persistent place again is left out of
//! every image by systemd's own way ([`MASKED`], [`mask`]): a link of its
//! name in `/etc/tmpfiles.d` that leads to `/dev/null`, which replaces it
//! (`tmpfiles.d(5)`), and which the audit reads as no file.

use std::fmt::Write as _;

use atomos_config::repairs::RepairDebt;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;

use crate::systemfile::{self, ID, SystemFile, SystemLink};

/// The places in memory a line may be written below: the runtime
/// directory, the temporary one, and the kernel's devices, processes and
/// objects (`file-hierarchy(7)`).
pub const VOLATILE: [&str; 5] = ["/run", "/tmp", "/dev", "/proc", "/sys"];

/// Where atomos writes its `tmpfiles.d` files: systemd's directory of the
/// machine's own, which masks a package's file of the same name.
pub const DIRECTORY: &str = "/etc/tmpfiles.d";

/// A place a line may be written for. Another crate builds one by
/// [`Place::volatile`] alone; a repair's place is built inside
/// [`File::owed_directory`], so no crate builds a persistent one:
///
/// ```compile_fail
/// use atomos_modules::tmpfiles::Place;
/// // REQ-PERM-278: a persistent place is no crate's to build.
/// let _ = Place::owed("/srv/x");
/// ```
///
/// Its twin, the same text with a place in memory, compiles: the block
/// above, a call of the constructor's own form, fails for its privacy
/// alone.
///
/// ```
/// use atomos_modules::tmpfiles::Place;
/// // REQ-PERM-278: a persistent place is no crate's to build.
/// let _ = Place::volatile("/run/x");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// Its path, absolute, as the line writes it.
    path: String,
}

impl Place {
    /// The place at `path`, below one of [`VOLATILE`].
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a path below none of them, or one a line
    /// cannot carry as it is (`written`).
    pub fn volatile(path: &str) -> Result<Self, Error> {
        let path = written(path)?;
        if !VOLATILE.iter().any(|root| below(&path, root)) {
            return Err(refused(&format!(
                "{path} is no place in memory -- below none of {} -- and a tmpfiles.d line sets \
                 its state again at every start: a persistent place's state is set once, by what \
                 makes it (D-20261226-1659)",
                VOLATILE.join(", ")
            )));
        }
        Ok(Self { path })
    }

    /// The persistent place at `path`, for a repair's file alone: built by
    /// [`File::owed_directory`] and nowhere else.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a path a line cannot carry as it is.
    fn owed(path: &str) -> Result<Self, Error> {
        Ok(Self {
            path: written(path)?,
        })
    }

    /// Its path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

/// Whether `path` is `root` or below it.
fn below(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// `path` as a line carries it: absolute, of components that are neither
/// empty, `.` nor `..`, and of characters that need no quoting and no
/// escape and are no specifier -- a letter, a digit, `-`, `_`, `.`, `@`,
/// `+` or `/`.
fn written(path: &str) -> Result<String, Error> {
    let plain = path.starts_with('/')
        && path.len() > 1
        && path[1..]
            .split('/')
            .all(|component| !matches!(component, "" | "." | ".."))
        && path.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '-' | '_' | '.' | '@' | '+' | '/')
        });
    if plain {
        Ok(path.to_owned())
    } else {
        Err(refused(&format!(
            "{path:?} is no path a tmpfiles.d line carries as it is: absolute, no empty, `.` or \
             `..` component, and letters, digits and `-_.@+/` alone"
        )))
    }
}

/// When a line's mode and owner are set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    /// At every start, on what is there too.
    Always,
    /// Only as the line creates the place (`:`).
    OnCreation,
}

/// A directory's line, `d`: made where it is not there, of `mode`, `user`
/// and `group`, set as `setting` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    /// Where.
    pub place: Place,
    /// Its mode.
    pub mode: u32,
    /// Its user.
    pub user: String,
    /// Its group.
    pub group: String,
    /// When they are set.
    pub setting: Setting,
}

impl Directory {
    /// The line, as `tmpfiles.d(5)` reads it.
    fn line(&self) -> String {
        let colon = match self.setting {
            Setting::Always => "",
            Setting::OnCreation => ":",
        };
        format!(
            "d {} {colon}{:04o} {colon}{} {colon}{} -",
            self.place.path, self.mode, self.user, self.group
        )
    }
}

/// A `tmpfiles.d` file of atomos's: where it is, why, and its lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// Its path.
    path: String,
    /// Why, for the file's head and the build log.
    because: String,
    /// The repair it is written for, where it is one.
    owed: Option<RepairDebt>,
    /// Its lines.
    lines: Vec<Directory>,
}

impl File {
    /// The file `/etc/tmpfiles.d/atomos-<name>.conf`, for places in memory,
    /// `because` its reason.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a name that is no word of letters, digits
    /// and `-`.
    pub fn volatile(name: &str, because: &str) -> Result<Self, Error> {
        if name.is_empty()
            || !name.chars().all(|character| {
                character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
            })
        {
            return Err(refused(&format!(
                "{name:?} is no name of a tmpfiles.d file of atomos's"
            )));
        }
        Ok(Self {
            path: format!("{DIRECTORY}/atomos-{name}.conf"),
            because: because.to_owned(),
            owed: None,
            lines: Vec::new(),
        })
    }

    /// The file of the repair `debt`, the closed list's member's own,
    /// `because` its reason.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a member whose files are none of
    /// atomos's own.
    pub fn owed(debt: RepairDebt, because: &str) -> Result<Self, Error> {
        let record = debt.record();
        let Some(path) = record.files.iter().find(|file| below(file, DIRECTORY)) else {
            return Err(refused(&format!(
                "{debt:?} covers no file of atomos's own in {DIRECTORY}"
            )));
        };
        Ok(Self {
            path: (*path).to_owned(),
            because: because.to_owned(),
            owed: Some(debt),
            lines: Vec::new(),
        })
    }

    /// Its path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Whether it has no line.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// `directory`'s line added, for a place in memory in a file of places
    /// in memory -- the only place another crate can build.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a repair's file, which takes its lines by
    /// [`Self::owed_directory`] alone.
    pub fn directory(&mut self, directory: Directory) -> Result<(), Error> {
        if let Some(debt) = self.owed {
            return Err(refused(&format!(
                "{} is the file of {debt:?}, and {} a place in memory: a repair's file takes \
                 its lines by owed_directory alone, each on the repair's own place",
                self.path, directory.place.path
            )));
        }
        self.lines.push(directory);
        Ok(())
    }

    /// A directory's line for the place at `path` owed to the file's own
    /// repair -- the one way a line on a persistent place is written, and
    /// the one form a repair's file holds, so its line cannot stand in
    /// another's file -- with its `mode`, `user` and `group`, set as
    /// `setting` says.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a file of places in memory, or a path a
    /// line cannot carry as it is.
    pub fn owed_directory(
        &mut self,
        path: &str,
        setting: Setting,
        (mode, user, group): (u32, &str, &str),
    ) -> Result<(), Error> {
        if self.owed.is_none() {
            return Err(refused(&format!(
                "{} is a file of places in memory, and {path} is no place owed to a repair in it",
                self.path
            )));
        }
        self.lines.push(Directory {
            place: Place::owed(path)?,
            mode,
            user: user.to_owned(),
            group: group.to_owned(),
            setting,
        });
        Ok(())
    }

    /// Its contents, as `tmpfiles.d(5)` reads them.
    #[must_use]
    pub fn contents(&self) -> String {
        let mut contents = String::new();
        for line in &self.lines {
            let _ = writeln!(contents, "{}", line.line());
        }
        contents
    }
}

/// Write `file` into `rootfs`, as every system file is written: `0644`,
/// root's, under the head that says why.
///
/// # Errors
///
/// [`Error::Tree`] naming the path.
pub fn install(rootfs: &mut Rootfs, file: &File) -> Result<(), Error> {
    systemfile::install_tmpfiles(
        rootfs,
        &SystemFile {
            path: file.path.clone(),
            contents: file.contents(),
            because: file.because.clone(),
        },
        Writer(()),
    )
}

/// A vendor's `tmpfiles.d` file every image leaves out, and why, until the
/// roadmap row whose work makes the mask unneeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Masked {
    /// Its name, as `systemd-tmpfiles` keys it: the mask is the file of
    /// this name in [`DIRECTORY`].
    pub name: &'static str,
    /// Why no image applies it, in a line.
    pub because: &'static str,
    /// The roadmap row whose work removes the mask.
    pub until: &'static str,
}

/// The vendors' `tmpfiles.d` files every image leaves out.
///
/// systemd's `home.conf`: its two lines, `Q /home 0755` and `q /srv 0755`,
/// make the two places and set their mode again at every start, on the
/// dataset or the mount a machine has there -- a repair of a persistent
/// place, which no image ships (D-20261226-1701). Both are in every image's
/// tree already, as base-files makes them: root's, `0755`. The line's
/// systemd recipe leaves the file out of its build
/// (`data/recipes/systemd.yaml`, `left_out`); the images carry Debian's
/// systemd until M24.4 lays the recipe's in its place -- then this mask
/// goes (the coordinator's ruling of 2026-12-29).
pub const MASKED: &[Masked] = &[Masked {
    name: "home.conf",
    because: "systemd's lines make /home and /srv and set their mode again at every start, on \
              the dataset or the mount a machine has there; the tree holds both (D-20261226-1701)",
    until: "M24.4",
}];

/// Where a mask leads: `tmpfiles.d(5)`'s word for a file left out.
const NOWHERE: &str = "/dev/null";

/// Leave each of [`MASKED`] out of `rootfs`: a link of its name in
/// [`DIRECTORY`] that leads to `/dev/null`.
///
/// # Errors
///
/// [`Error::Tree`] naming the path.
pub fn mask(rootfs: &mut Rootfs) -> Result<(), Error> {
    for masked in MASKED {
        systemfile::link_tmpfiles(
            rootfs,
            &SystemLink {
                path: format!("{DIRECTORY}/{}", masked.name),
                target: NOWHERE.to_owned(),
                because: format!("{}; until {}", masked.because, masked.until),
            },
            Writer(()),
        )?;
    }
    Ok(())
}

/// What makes [`systemfile::install_tmpfiles`] and
/// [`systemfile::link_tmpfiles`] this module's: a value only [`install`] and
/// [`mask`] make, as the unit builder's `Builder` is the unit module's.
#[derive(Debug)]
pub(crate) struct Writer(());

/// The error of `problem`.
fn refused(problem: &str) -> Error {
    Error::Unsupported {
        module: ID,
        problem: problem.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    /// The `compile_fail` block on `Place` fails for the constructor
    /// alone: it is its compiling twin but for that call.
    #[test]
    fn the_refused_constructor_is_its_twin_but_for_the_call() {
        let source = include_str!("tmpfiles.rs");
        // Spelt apart, so this test's own text holds no fence.
        let fence = concat!("/// ", "```");
        let blocks: Vec<String> = source
            .split(fence)
            .skip(1)
            .step_by(2)
            .map(|block| {
                block
                    .lines()
                    .skip(1)
                    .map(|line| line.trim_start().trim_start_matches("///"))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .collect();
        let [refused, twin] = blocks.as_slice() else {
            panic!("two blocks, the refused and its twin: {blocks:?}");
        };
        assert_eq!(
            refused.replace("Place::owed(\"/srv/x\")", "Place::volatile(\"/run/x\")"),
            *twin
        );
        assert_ne!(refused, twin);
    }
}
