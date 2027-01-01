// SPDX-License-Identifier: Apache-2.0

//! Which drivers would take an interface, by family: the kernel's own
//! tables of the modules it was built with -- `modules.alias` and
//! `modules.builtin.alias`, each a pattern a `modalias` is matched against
//! and the module it names, and `modules.dep` and `modules.builtin`, where
//! each module lies in the kernel's tree (`kmod(8)`, `depmod(8)`).
//!
//! Five families, by where a driver lies in the kernel's tree:
//!
//! - **input**, under `drivers/hid/` or `drivers/input/`: what turns a
//!   device into keys, pointers and touches;
//! - **hub**, under `drivers/usb/core/`: the hub driver built into
//!   `usbcore`;
//! - **display**, under `drivers/gpu/` or `drivers/video/`: a screen behind
//!   USB, such as `udl`'s;
//! - **storage**, under `drivers/usb/storage/`: `usb-storage`, `uas` and
//!   the card readers' drivers beside them;
//! - **other**: everything else.
//!
//! The tables are read by the one reader of them both sides of the
//! workspace share ([`atomos_kernel_modules`], roadmap M15.71).
//!
//! A driver is matched by the `modalias` alone, the way the kernel and
//! `kmod` match it, whether it binds to interfaces or to whole devices.
//! Many match a device's IDs rather than its class, which is why the
//! decision asks both: what the interface says it is, and that no driver
//! of another family would take it. The drivers on the HID bus beneath
//! `usbhid` are chosen by the IDs a device gives and are not decided here
//! (the residual the study names; the bridges among them are the
//! blocklist's to leave out).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_kernel_modules::aliases::Aliases;
use atomos_kernel_modules::{Name, aliases, builtin, dependencies};

use crate::boot::ModuleTable;

/// How many drivers of each family match an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Matched {
    /// Input drivers.
    pub input: usize,
    /// The hub driver.
    pub hub: usize,
    /// Display drivers.
    pub display: usize,
    /// Storage drivers.
    pub storage: usize,
    /// Drivers of any other family.
    pub other: usize,
}

impl Matched {
    /// Each family's count.
    fn counts(self) -> [(Family, usize); 5] {
        [
            (Family::Input, self.input),
            (Family::Hub, self.hub),
            (Family::Display, self.display),
            (Family::Storage, self.storage),
            (Family::Other, self.other),
        ]
    }

    /// How many drivers of families other than `family` match.
    #[must_use]
    pub fn beside(self, family: Family) -> usize {
        self.counts()
            .iter()
            .filter(|(each, _)| *each != family)
            .map(|(_, count)| count)
            .sum()
    }

    /// Whether some driver matches, and every one that does is of the
    /// families `allowed` says.
    #[must_use]
    pub fn only(self, allowed: impl Fn(Family) -> bool) -> bool {
        let counts = self.counts();
        counts.iter().any(|(_, count)| *count > 0)
            && counts
                .iter()
                .all(|(family, count)| *count == 0 || allowed(*family))
    }
}

/// A family of drivers, by where they lie in the kernel's tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    /// Under `drivers/hid/` or `drivers/input/`.
    Input,
    /// Under `drivers/usb/core/`.
    Hub,
    /// Under `drivers/gpu/` or `drivers/video/`.
    Display,
    /// Under `drivers/usb/storage/`.
    Storage,
    /// Anywhere else.
    Other,
}

/// The kernel's tables, read once. The default is a kernel with none of
/// them, whose drivers match nothing.
#[derive(Debug, Clone, Default)]
pub struct Families {
    /// `modules.alias`, then `modules.builtin.alias`.
    aliases: [Aliases; 2],
    families: BTreeMap<Name, Family>,
}

atomos_error::error! {
    /// Why the kernel's tables in a directory are not read ([`Families::read`]).
    #[derive(Debug)]
    pub enum Error {
        /// A table the kernel has could not be read; only a table it does not
        /// have (`ENOENT`) is read as empty.
        #[error("the kernel's table {path} could not be read", path = path.display())]
        Unread {
            /// The table's file.
            path: PathBuf,
            /// What reading it failed with.
            #[source]
            source: std::io::Error,
        },
        /// A table is of no form its reader knows.
        #[error(transparent)]
        Unformed(#[from] Unformed),
    }
}

atomos_error::error! {
    /// Why the kernel's tables are not read: one of them is of no form its
    /// reader knows.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unformed {
        /// `modules.alias`.
        #[error(transparent)]
        Aliases(#[from] aliases::Error),
        /// `modules.builtin.alias`, of `modules.alias`'s form, whose reader's
        /// words name that file.
        #[error("modules.builtin.alias is not of modules.alias's form")]
        BuiltinAliases(#[source] aliases::Error),
        /// `modules.dep`.
        #[error(transparent)]
        Dependencies(#[from] dependencies::Error),
        /// `modules.builtin`.
        #[error(transparent)]
        Builtin(#[from] builtin::Error),
    }
}

impl Families {
    /// The tables out of the four files' texts: `modules.alias`,
    /// `modules.builtin.alias`, `modules.dep` and `modules.builtin`. A file
    /// the kernel does not have is an empty text: no module of it matches.
    ///
    /// # Errors
    ///
    /// [`Unformed`], where a text is not of its file's form.
    pub fn of(
        alias: &str,
        builtin_alias: &str,
        dependencies: &str,
        builtin: &str,
    ) -> Result<Self, Unformed> {
        let aliases = [
            aliases::read(alias)?,
            aliases::read(builtin_alias).map_err(Unformed::BuiltinAliases)?,
        ];
        let dependencies = dependencies::read(dependencies)?;
        let builtin = builtin::read(builtin)?;
        let families = dependencies
            .modules()
            .map(|module| module.path.as_str())
            .chain(builtin.places())
            .map(|path| (Name::of_path(path), family(path)))
            .collect();
        Ok(Self { aliases, families })
    }

    /// The tables of the kernel's modules in `directory`, each by its
    /// file's name; a file the kernel does not have (`ENOENT`) is an empty
    /// table, so that no module of it matches ([`Families::of`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] where a table the kernel has could not be read,
    /// and [`Error::Unformed`] where a table is not of its file's form.
    pub fn read(directory: &Path) -> Result<Self, Error> {
        let read = |table: ModuleTable| {
            let path = directory.join(table.word());
            match std::fs::read_to_string(&path) {
                Ok(text) => Ok(text),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
                Err(source) => Err(Error::Unread { path, source }),
            }
        };
        Ok(Self::of(
            &read(ModuleTable::Aliases)?,
            &read(ModuleTable::BuiltinAliases)?,
            &read(ModuleTable::Dependencies)?,
            &read(ModuleTable::Builtin)?,
        )?)
    }

    /// How many drivers of each family match `modalias`, each module once.
    #[must_use]
    pub fn matched(&self, modalias: &str) -> Matched {
        let modules: BTreeSet<&Name> = self
            .aliases
            .iter()
            .flat_map(|aliases| aliases.modules(modalias))
            .collect();
        let mut matched = Matched::default();
        for module in modules {
            let count = match self.families.get(module).copied().unwrap_or(Family::Other) {
                Family::Input => &mut matched.input,
                Family::Hub => &mut matched.hub,
                Family::Display => &mut matched.display,
                Family::Storage => &mut matched.storage,
                Family::Other => &mut matched.other,
            };
            *count += 1;
        }
        matched
    }
}

/// The family of the module at `path` in the kernel's tree.
fn family(path: &str) -> Family {
    let path = path.strip_prefix("kernel/").unwrap_or(path);
    let under = |places: &[&str]| places.iter().any(|place| path.starts_with(place));
    if under(&["drivers/hid/", "drivers/input/"]) {
        Family::Input
    } else if under(&["drivers/usb/core/"]) {
        Family::Hub
    } else if under(&["drivers/gpu/", "drivers/video/"]) {
        Family::Display
    } else if under(&["drivers/usb/storage/"]) {
        Family::Storage
    } else {
        Family::Other
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Families, Family, Matched, Unformed};

    /// Debian 6.12's lines for the drivers the tests match, word for word.
    const ALIAS: &str = "\
alias usb:v*p*d*dc*dsc*dp*ic03isc*ip*in* usbhid
alias usb:v03EBp2002d*dc*dsc*dp*ic*isc*ip*in* usb_storage
alias usb:v*p*d*dc*dsc*dp*ic08isc06ip50in* usb_storage
alias usb:v*p*d*dc*dsc*dp*icFFisc5Dip01in* xpad
alias usb:v05ACp0262d*dc*dsc*dp*ic*isc*ip*in* bcm5974
alias usb:v17E9p*d*dc*dsc*dp*icFFisc00ip00in* udl
alias usb:v0BDAp8153d*dc*dsc*dp*icFFiscFFip00in* r8152
";
    const BUILTIN_ALIAS: &str = "alias usb:v*p*d*dc*dsc*dp*ic09isc*ip*in* usbcore\n";
    const DEPENDENCIES: &str = "\
kernel/drivers/hid/usbhid/usbhid.ko.xz: kernel/drivers/hid/hid.ko.xz
kernel/drivers/hid/hid.ko.xz:
kernel/drivers/usb/storage/usb-storage.ko.xz: kernel/drivers/scsi/scsi_mod.ko.xz
kernel/drivers/input/joystick/xpad.ko.xz: kernel/drivers/input/ff-memless.ko.xz
kernel/drivers/input/mouse/bcm5974.ko.xz:
kernel/drivers/gpu/drm/udl/udl.ko.xz: kernel/drivers/gpu/drm/drm.ko.xz
kernel/drivers/net/usb/r8152.ko.xz: kernel/drivers/net/mii.ko.xz
kernel/drivers/scsi/scsi_mod.ko.xz:
kernel/drivers/input/ff-memless.ko.xz:
kernel/drivers/gpu/drm/drm.ko.xz:
kernel/drivers/net/mii.ko.xz:

";
    const BUILTIN: &str = "kernel/drivers/usb/core/usbcore.ko\n";

    fn families() -> Families {
        Families::of(ALIAS, BUILTIN_ALIAS, DEPENDENCIES, BUILTIN).expect("the tables")
    }

    fn matched([input, hub, display, storage, other]: [usize; 5]) -> Matched {
        Matched {
            input,
            hub,
            display,
            storage,
            other,
        }
    }

    /// Verifies: REQ-PERIPHERAL-3. Technique: partition. Oracle: specification.
    /// Partition of interfaces by the families that match them; specification -- the kernel's
    /// tables above, matched by hand.
    #[test]
    fn each_interface_counts_the_drivers_of_each_family_that_match_it() {
        let families = families();
        let cases = [
            // A keyboard: usbhid alone.
            (
                "usb:v046DpC31Cd6400dc00dsc00dp00ic03isc01ip01in00",
                matched([1, 0, 0, 0, 0]),
            ),
            // The study's C6: a HID interface usb-storage takes as well.
            (
                "usb:v03EBp2002d0100dc00dsc00dp00ic03isc00ip00in00",
                matched([1, 0, 0, 1, 0]),
            ),
            // A stick.
            (
                "usb:v0781p5567d0100dc00dsc00dp00ic08isc06ip50in00",
                matched([0, 0, 0, 1, 0]),
            ),
            // A gamepad of the vendor's class, and a touchpad by its IDs.
            (
                "usb:v045Ep028Ed0114dcFFdscFFdpFFicFFisc5Dip01in00",
                matched([1, 0, 0, 0, 0]),
            ),
            (
                "usb:v05ACp0262d0222dc00dsc00dp00ic03isc00ip00in00",
                matched([2, 0, 0, 0, 0]),
            ),
            // A hub, by the driver built into usbcore.
            (
                "usb:v1D6Bp0002d0612dc09dsc00dp01ic09isc00ip00in00",
                matched([0, 1, 0, 0, 0]),
            ),
            // A "hub" usb-storage takes by its IDs (the review's C1).
            (
                "usb:v03EBp2002d0100dc09dsc00dp00ic09isc02ip00in00",
                matched([0, 1, 0, 1, 0]),
            ),
            // A DisplayLink screen.
            (
                "usb:v17E9p4301d0100dcEFdsc02dp01icFFisc00ip00in00",
                matched([0, 0, 1, 0, 0]),
            ),
            // A dock's network adapter: another family.
            (
                "usb:v0BDAp8153d3100dc00dsc00dp00icFFiscFFip00in00",
                matched([0, 0, 0, 0, 1]),
            ),
            // Nothing.
            (
                "usb:v1234p5678d0100dc00dsc00dp00icFFiscFFipFFin00",
                Matched::default(),
            ),
        ];
        for (modalias, matched) in cases {
            assert_eq!(families.matched(modalias), matched, "{modalias}");
        }
    }

    /// Verifies: REQ-PERIPHERAL-3. Technique: partition. Oracle: specification.
    /// Decision-table of `only` over the families allowed; specification -- some driver matches,
    /// and none outside the allowed families.
    #[test]
    fn only_needs_a_match_and_none_outside_the_families_allowed() {
        let input = |family| family == Family::Input;
        assert!(matched([1, 0, 0, 0, 0]).only(input));
        assert!(!matched([1, 0, 0, 0, 1]).only(input));
        assert!(!matched([0, 1, 0, 0, 0]).only(input));
        assert!(!Matched::default().only(input));
        assert!(!Matched::default().only(|_| true));
        assert!(matched([1, 1, 1, 0, 1]).only(|_| true));
        assert!(matched([0, 0, 1, 0, 0]).only(|family| family == Family::Display));
        assert!(matched([0, 0, 0, 2, 0]).only(|family| family == Family::Storage));
        assert_eq!(matched([1, 2, 3, 4, 5]).beside(Family::Storage), 11);
        assert_eq!(matched([1, 0, 0, 0, 0]).beside(Family::Input), 0);
    }

    /// Verifies: REQ-PERIPHERAL-3. Technique: boundary, partition. Oracle: specification.
    /// Partition at the boundary of the tables -- a kernel with none of the files; specification --
    /// nothing matches what no table names.
    #[test]
    fn a_kernel_without_its_tables_matches_nothing() {
        let families = Families::of("", "", "", "").expect("no tables");
        assert_eq!(
            families.matched("usb:v046DpC31Cd6400dc00dsc00dp00ic03isc01ip01in00"),
            Matched::default()
        );
        let families = Families::default();
        assert_eq!(
            families.matched("usb:v046DpC31Cd6400dc00dsc00dp00ic03isc01ip01in00"),
            Matched::default()
        );
    }

    /// Verifies: REQ-PERIPHERAL-3. Technique: partition (each table absent,
    /// unreadable, malformed). Oracle: specification -- only a table the
    /// kernel does not have is empty; one that cannot be read is said by its
    /// path and its cause, one of another form by its reader.
    #[test]
    fn a_table_that_cannot_be_read_is_said_never_read_as_empty() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-tables-")
            .tempdir()
            .expect("a directory of the test's own");
        let families = Families::read(directory.path()).expect("no tables: none matches");
        assert_eq!(
            families.matched("usb:v046DpC31Cd6400dc00dsc00dp00ic03isc01ip01in00"),
            Matched::default()
        );
        for table in [
            "modules.alias",
            "modules.builtin.alias",
            "modules.dep",
            "modules.builtin",
        ] {
            let path = directory.path().join(table);
            std::fs::create_dir(&path).expect("a directory where the table is");
            let error = Families::read(directory.path()).expect_err("unread");
            let said = atomos_error::said(&error);
            assert!(
                matches!(&error, Error::Unread { path: unread, source }
                    if *unread == path && source.kind() == std::io::ErrorKind::IsADirectory),
                "{said}"
            );
            assert!(
                said.starts_with(&format!(
                    "the kernel's table {} could not be read: ",
                    path.display()
                )),
                "{said}"
            );
            std::fs::remove_dir(&path).expect("removed");
        }
        std::fs::write(directory.path().join("modules.builtin"), "usbcore\n").expect("a table");
        assert!(matches!(
            Families::read(directory.path()),
            Err(Error::Unformed(Unformed::Builtin(_)))
        ));
    }

    /// Verifies: REQ-PERIPHERAL-3. Technique: error guessing. Oracle: specification.
    /// A table of another form is refused, by the table, never read as one that names less.
    #[test]
    fn a_table_of_another_form_is_refused_by_its_reader() {
        assert!(matches!(
            Families::of("usbhid\n", "", "", ""),
            Err(Unformed::Aliases(_))
        ));
        assert!(matches!(
            Families::of("", "alias usb:v[1* usbcore\n", "", ""),
            Err(Unformed::BuiltinAliases(_))
        ));
        assert!(matches!(
            Families::of("", "", "/kernel/hid.ko:\n", ""),
            Err(Unformed::Dependencies(_))
        ));
        assert!(matches!(
            Families::of("", "", "", "usbcore\n"),
            Err(Unformed::Builtin(_))
        ));
    }
}
