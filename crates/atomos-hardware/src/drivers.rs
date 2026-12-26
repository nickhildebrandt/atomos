// SPDX-License-Identifier: Apache-2.0

//! Which drivers would take a device, by family: the kernel's own tables
//! of the modules it was built with -- `modules.alias` and the built-in
//! modules' aliases, each a pattern a `modalias` is matched against and
//! the module it names, and `modules.dep` and `modules.builtin`, where
//! each module lies in the kernel's tree (`kmod(8)`, `depmod(8)`). The
//! built-in modules' aliases are `modules.builtin.alias` where a kernel has
//! that text, and otherwise their `alias` entries in
//! `modules.builtin.modinfo`, which Kbuild writes for every kernel: `depmod`
//! lists them in `modules.builtin.alias.bin` alone, and Debian's kernels
//! carry no text of them.
//!
//! The one reader of an image's driver tables, and two users: the decision
//! of decision 0310 -- which interface of a USB device gets its driver,
//! made by PID 1 while it looks for the system and by `atomos-hotplug` --
//! and the judgement of a device the image has no driver for
//! ([`crate::devices`], M8.46), which matches a PCI function's or a USB
//! interface's `modalias` the same way.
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

    /// Whether any driver matches, of any family.
    #[must_use]
    pub fn any(self) -> bool {
        self.counts().iter().any(|(_, count)| *count > 0)
    }

    /// Whether some driver matches, and every one that does is of the
    /// families `allowed` says.
    #[must_use]
    pub fn only(self, allowed: impl Fn(Family) -> bool) -> bool {
        let counts = self.counts();
        self.any()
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

/// The file of the aliases of the modules built into the kernel, of
/// `modules.alias`'s form (`modules.builtin.alias`).
const BUILTIN_ALIASES: &str = "modules.builtin.alias";

/// What the modules built into the kernel say of themselves, as Kbuild
/// writes it: `module.key=value`, each entry ended by a zero byte
/// (`scripts/Makefile.vmlinux_o`, `modules.builtin.modinfo`).
const BUILTIN_MODINFO: &str = "modules.builtin.modinfo";

/// The kernel's tables, read once. The default is a kernel with none of
/// them, whose drivers match nothing.
#[derive(Debug, Clone, Default)]
pub struct Families {
    /// `modules.alias`, then `modules.builtin.alias`.
    aliases: [Aliases; 2],
    families: BTreeMap<Name, Family>,
}

/// Why the kernel's tables in a directory are not read ([`Families::read`]).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A table the kernel has could not be read; only a table it does not
    /// have (`ENOENT`) is read as empty.
    #[error("the kernel's table {path} could not be read")]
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

/// Why the kernel's tables are not read: one of them is of no form its
/// reader knows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unformed {
    /// An entry of `modules.builtin.modinfo` that is not text.
    #[error("an entry of modules.builtin.modinfo is not UTF-8")]
    BuiltinModinfo,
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
    /// table, so that no module of it matches ([`Families::of`]). The
    /// built-in modules' aliases are `modules.builtin.alias`'s where it is
    /// there, and otherwise those `modules.builtin.modinfo` says.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] where a table the kernel has could not be read or
    /// is not text, and [`Error::Unformed`] where a table is not of its
    /// file's form.
    pub fn read(directory: &Path) -> Result<Self, Error> {
        let read = |name: &str| {
            let path = directory.join(name);
            match std::fs::read(&path) {
                Ok(bytes) => Ok(Some((path, bytes))),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(source) => Err(Error::Unread { path, source }),
            }
        };
        let text = |table: Option<(PathBuf, Vec<u8>)>| {
            table.map_or_else(
                || Ok(String::new()),
                |(path, bytes)| {
                    String::from_utf8(bytes).map_err(|error| Error::Unread {
                        path,
                        source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
                    })
                },
            )
        };
        let builtin_aliases = match read(BUILTIN_ALIASES)? {
            Some(table) => text(Some(table))?,
            None => builtin_aliases(
                &read(BUILTIN_MODINFO)?
                    .map(|(_, bytes)| bytes)
                    .unwrap_or_default(),
            )?,
        };
        Ok(Self::of(
            &text(read(aliases::FILE)?)?,
            &builtin_aliases,
            &text(read(dependencies::FILE)?)?,
            &text(read(builtin::FILE)?)?,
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

/// The aliases of the modules built into the kernel that `modinfo`, the
/// bytes of `modules.builtin.modinfo`, says -- each `module.alias=pattern`
/// entry -- written as `modules.alias` writes them, `alias pattern module`
/// a line.
///
/// # Errors
///
/// [`Unformed::BuiltinModinfo`], where an entry is not text.
fn builtin_aliases(modinfo: &[u8]) -> Result<String, Unformed> {
    let mut written = String::new();
    for entry in modinfo.split(|byte| *byte == 0) {
        let entry = std::str::from_utf8(entry).map_err(|_| Unformed::BuiltinModinfo)?;
        let Some((module, said)) = entry.split_once('.') else {
            continue;
        };
        if let Some(pattern) = said.strip_prefix("alias=") {
            for part in ["alias ", pattern, " ", module, "\n"] {
                written.push_str(part);
            }
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::{
        BUILTIN_ALIASES, BUILTIN_MODINFO, Error, Families, Family, Matched, Unformed, aliases,
        builtin, builtin_aliases, dependencies,
    };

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
        for (counts, any) in [
            ([0; 5], false),
            ([0, 0, 0, 0, 1], true),
            ([1, 0, 0, 0, 0], true),
        ] {
            assert_eq!(matched(counts).any(), any, "{counts:?}");
        }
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

    /// Verifies: REQ-PERIPHERAL-122 and M8.46. Technique: partition by the
    /// files a kernel's directory has. Oracle: Kbuild's
    /// `modules.builtin.modinfo` (`module.key=value`, each ended by a zero
    /// byte; Debian 6.12 carries it and no text `modules.builtin.alias`,
    /// seen on a build VM 2026-12-26) and `depmod(8)`. The built-in
    /// modules' aliases are read from their modinfo where no text lists
    /// them, and from the text where it does; a table that is there and
    /// does not read is refused, never read as empty, so that a device is
    /// never judged by less than its kernel has.
    #[test]
    fn the_built_in_aliases_are_read_from_their_modinfo_and_an_unread_table_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = |file: &str| directory.path().join(file);
        std::fs::write(at("modules.builtin"), BUILTIN).expect("written");
        std::fs::write(
            at(BUILTIN_MODINFO),
            b"usbcore.license=GPL\0usbcore.alias=usb:v*p*d*dc*dsc*dp*ic09isc*ip*in*\0\
              nvme.alias=pci:v*d*sv*sd*bc01sc08i02*\0nvme.file=drivers/nvme/host/nvme\0",
        )
        .expect("written");
        let hub = "usb:v1D6Bp0002d0612dc09dsc00dp01ic09isc00ip00in00";
        let read = Families::read(directory.path()).expect("the tables");
        assert_eq!(read.matched(hub), matched([0, 1, 0, 0, 0]));
        assert!(
            read.matched("pci:v0000144Dd0000A808sv0000144Dsd0000A801bc01sc08i02")
                .any()
        );
        // A text of them is read in their modinfo's place.
        std::fs::write(at(BUILTIN_ALIASES), "").expect("written");
        let read = Families::read(directory.path()).expect("the tables");
        assert_eq!(read.matched(hub), Matched::default());
        // The breaker: a table that is there and does not read.
        std::fs::create_dir(at(aliases::FILE)).expect("a directory in its place");
        assert!(matches!(
            Families::read(directory.path()),
            Err(Error::Unread { path, .. }) if path == at(aliases::FILE)
        ));
        std::fs::remove_dir(at(aliases::FILE)).expect("removed");
        std::fs::write(at(dependencies::FILE), b"\xff\n").expect("written");
        assert!(matches!(
            Families::read(directory.path()),
            Err(Error::Unread { path, source })
                if path == at(dependencies::FILE)
                    && source.kind() == std::io::ErrorKind::InvalidData
        ));
        assert_eq!(
            builtin_aliases(b"x.alias=\xff\0"),
            Err(Unformed::BuiltinModinfo)
        );
        assert_eq!(
            builtin_aliases(b"nonsense\0usbcore.alias=usb:v*\0").as_deref(),
            Ok("alias usb:v* usbcore\n")
        );
    }

    /// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-3 and REQ-PERIPHERAL-122.
    /// Technique: equivalence partitioning over a HID interface and a hub,
    /// on a real kernel's tables. Oracle: Debian 6.12.122's own files, read
    /// on a build VM 2026-12-26 -- its `modules.builtin.modinfo` says ten
    /// aliases, none a PCI or USB device's (explicit `MODULE_ALIAS` lines:
    /// `platform:`, `xen:`, `spi:`, `cxl:`, a device's number, `devname:`),
    /// `usbcore` and `usbhid` are modules, and `mac_hid` is built in. Read
    /// with the built-in modules' aliases, a keyboard is still input's
    /// alone and a hub the hub driver's: decision 0310's verdicts on that
    /// kernel are what they were before they were read.
    #[test]
    fn debian_s_built_in_aliases_change_no_verdict_of_a_keyboard_or_a_hub() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = |file: &str| directory.path().join(file);
        std::fs::write(
            at(aliases::FILE),
            "alias usb:v*p*d*dc*dsc*dp*ic03isc*ip*in* usbhid\n\
             alias usb:v*p*d*dc09dsc*dp*ic*isc*ip*in* usbcore\n\
             alias usb:v*p*d*dc*dsc*dp*ic09isc*ip*in* usbcore\n",
        )
        .expect("written");
        std::fs::write(
            at(dependencies::FILE),
            "kernel/drivers/hid/usbhid/usbhid.ko.xz: kernel/drivers/usb/core/usbcore.ko.xz\n\
             kernel/drivers/usb/core/usbcore.ko.xz:\n",
        )
        .expect("written");
        std::fs::write(at(builtin::FILE), "kernel/drivers/macintosh/mac_hid.ko\n")
            .expect("written");
        std::fs::write(
            at(BUILTIN_MODINFO),
            b"fuse.alias=devname:fuse\0pwm_crc.alias=platform:crystal_cove_pwm\0\
              xen_fbfront.alias=xen:vfb\08250.alias=char-major-4-*\0\
              8250_dw.alias=platform:dw-apb-uart\0cxl_core.alias=cxl:t6*\0\
              cxl_port.alias=cxl:t3*\0spidev.alias=spi:spidev\0\
              xen_kbdfront.alias=xen:vkbd\0rtc_cmos.alias=platform:rtc_cmos\0",
        )
        .expect("written");
        let read = Families::read(directory.path()).expect("the tables");
        let keyboard = "usb:v046DpC31Cd6400dc00dsc00dp00ic03isc01ip01in00";
        assert_eq!(read.matched(keyboard), matched([1, 0, 0, 0, 0]));
        assert!(
            read.matched(keyboard)
                .only(|family| family == Family::Input)
        );
        let hub = "usb:v1D6Bp0002d0612dc09dsc00dp01ic09isc00ip00in00";
        assert_eq!(read.matched(hub), matched([0, 1, 0, 0, 0]));
        assert!(
            !read
                .matched("pci:v00001AF4d00001050sv00001AF4sd00001100bc03sc80i00")
                .any()
        );
    }
}
