// SPDX-License-Identifier: Apache-2.0

//! The boot entries atomos writes, as the Boot Loader Specification's first
//! type writes one: a file under [`ENTRIES`] on the ESP that names a UKI
//! (`efi`), the profile it starts in (`options @<profile>`), its title, its
//! version and the key systemd-boot sorts it by -- written by one function,
//! [`text`], for an installed version's two entries and an installer
//! medium's ([`crate::installer`]).
//!
//! **An installed version has two entries of one UKI** (roadmap M8.32): its
//! system's, `atomos_<version>.conf` ([`Kind::System`]), and atomos Setup's,
//! `atomos_<version>-setup.conf` ([`Kind::Setup`]). The UKI lies once,
//! under `EFI/ATOMOS/` ([`atomos_boot_disk::disk::boot_image`]), outside `EFI/Linux/`,
//! so that systemd-boot lists no entry of its own for it beside these two.
//! systemd-boot counts a version's tries in the name of the file it starts
//! (automatic boot assessment): an update writes the system's entry with
//! its tries (`atomos_<version>+3-0.conf`), and never Setup's, whose name
//! carries no `+` ([`id`]) -- so Setup's start counts no try of the
//! version, and needs nothing given back, and `LoaderEntryOneShot` names it
//! on a version that counts, as an uncounted entry's ID is its file's name.
//!
//! **Order** (systemd-boot 257, `boot_entry_compare`): an entry with no try
//! left goes after every other; then entries by their sort key, then the
//! newest version first. Every system's entry has the sort key
//! [`SYSTEM_SORT_KEY`], every Setup's [`SETUP_SORT_KEY`], which sorts after
//! it, so the entry systemd-boot starts where nothing is chosen is the
//! newest version's system with a try left -- after a failed update, the
//! version before's, never a Setup. A version is a moment written with
//! letters and digits alone (Q-325, [`Version`]): no name made of one
//! carries anything systemd-boot reads as a count.

use crate::pcr::{SETUP_PROFILE, SYSTEM_PROFILE};

/// Where systemd-boot reads the entries on the ESP, one file each: the
/// directory `atomos-init` reads them in ([`atomos_boot_disk::esp::ENTRIES`]).
pub const ENTRIES: &str = atomos_boot_disk::esp::ENTRIES;

/// What an entry's file name ends with, as the one reader of its count
/// reads it ([`atomos_boot_disk::esp::boot_count::ENDING`]).
pub const ENDING: &str = atomos_boot_disk::esp::boot_count::ENDING;

/// What Setup's entry's name says after the version's name, before
/// [`ENDING`] ([`atomos_boot_disk::esp::SETUP_ENTRY`]).
pub const SETUP: &str = atomos_boot_disk::esp::SETUP_ENTRY;

/// The sort key of every version's system entry.
pub const SYSTEM_SORT_KEY: &str = "atomos";

/// The sort key of every version's Setup entry: after [`SYSTEM_SORT_KEY`]
/// as systemd-boot compares them (`strcmp16`), so that no Setup entry
/// comes before a system's that has a try left.
pub const SETUP_SORT_KEY: &str = "atomos-setup";

/// A version, as a name made of it carries it: a moment in small letters
/// (Q-325, [`atomos_boot_disk::esp::is_version`]), which holds nothing
/// systemd-boot reads as a count of tries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version<'a>(&'a str);

impl<'a> Version<'a> {
    /// `version`, where it is one.
    ///
    /// # Errors
    ///
    /// [`Unversioned`] for a text that is no moment as
    /// [`atomos_boot_disk::esp::is_version`] reads one -- a `+`, which
    /// systemd-boot would read a count after, among them.
    pub fn new(version: &'a str) -> Result<Self, Unversioned> {
        if atomos_boot_disk::esp::is_version(version) {
            Ok(Self(version))
        } else {
            Err(Unversioned {
                version: version.to_owned(),
            })
        }
    }

    /// The version, as written.
    #[must_use]
    pub const fn as_str(self) -> &'a str {
        self.0
    }
}

/// A text that is no version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{version:?} is no version: a version is a moment in small letters, 20261209t0130z \
     (Q-325), so that no file named after it carries what systemd-boot reads as a count of tries"
)]
pub struct Unversioned {
    /// The text.
    pub version: String,
}

/// Which of a version's two entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// The system's, in the UKI's first profile: counted while the version
    /// is on trial.
    System,
    /// atomos Setup's, in its profile ([`SETUP_PROFILE`]): never counted.
    Setup,
}

/// The ID of `version`'s entry of `kind`, uncounted: its file's name,
/// `atomos_20261209t0130z.conf` or `atomos_20261209t0130z-setup.conf` --
/// what `LoaderEntryOneShot` names it by, and `LoaderEntrySelected` says
/// it started.
#[must_use]
pub fn id(version: Version<'_>, kind: Kind) -> String {
    let stem = atomos_boot_disk::disk::version_name(version.as_str());
    match kind {
        Kind::System => format!("{stem}{ENDING}"),
        Kind::Setup => format!("{stem}{SETUP}{ENDING}"),
    }
}

/// Where `version`'s entry of `kind` lies on the ESP, uncounted:
/// `loader/entries/atomos_20261209t0130z.conf` ([`id`]).
#[must_use]
pub fn path(version: Version<'_>, kind: Kind) -> String {
    format!("{ENTRIES}/{}", id(version, kind))
}

/// What an entry starts, as its title names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act<'a> {
    /// The installed system.
    System,
    /// atomos Setup, of the installed version.
    Setup,
    /// atomos Setup on an installation medium, which installs `machine` over
    /// the disks its settings name: the person's choice of the entry is
    /// the consent to it.
    Install {
        /// The machine.
        machine: &'a str,
    },
}

/// The title systemd-boot shows for an entry that starts `act` in
/// `version`: what it starts, then the version in the one form
/// `atomos-init`, `atomos` and Settings say it in -- `atomos, the version
/// is 20261226t2017z`.
#[must_use]
pub fn title(act: Act<'_>, version: Version<'_>) -> String {
    let started = match act {
        Act::System => "atomos".to_owned(),
        Act::Setup => "atomos Setup".to_owned(),
        Act::Install { machine } => format!("atomos Setup installing {machine} over its disks"),
    };
    format!("{started}, the version is {}", version.as_str())
}

/// One entry, as [`text`] writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    /// What it starts.
    pub act: Act<'a>,
    /// The version it starts.
    pub version: Version<'a>,
    /// The key systemd-boot sorts it by, before its version.
    pub sort_key: &'a str,
    /// The UKI it starts, its path on the ESP.
    pub efi: &'a str,
    /// The UKI's profile it starts in.
    pub profile: u32,
}

/// The text of `entry`: its title ([`title`]), sort key and version, in
/// any profile but the first the load options `@<profile>`, which systemd's
/// stub reads as the profile to start before it reads, or under Secure Boot
/// drops, any other option (decision 0260), and which systemd-boot
/// measures into PCR 12, so that nothing sealed to the system opens -- and
/// last the UKI it starts as an EFI program, which the firmware holds to
/// the db as it loads it. Last, so that an entry a cut power left short is
/// no entry at all, as systemd-boot lists none that names no program
/// (`boot_entry_add_type1`), and never one whole but for its profile. The
/// system's entry has no options: its PCR 12 stays noughts.
#[must_use]
pub fn text(entry: &Entry<'_>) -> String {
    let options = if entry.profile == SYSTEM_PROFILE {
        String::new()
    } else {
        format!("options @{}\n", entry.profile)
    };
    format!(
        "title {}\nsort-key {}\nversion {}\n{options}efi /{}\n",
        title(entry.act, entry.version),
        entry.sort_key,
        entry.version.as_str(),
        entry.efi
    )
}

/// The text of an installed `version`'s entry of `kind`, which starts its
/// UKI at [`atomos_boot_disk::disk::boot_image`].
#[must_use]
pub fn installed(version: Version<'_>, kind: Kind) -> String {
    let uki = atomos_boot_disk::disk::boot_image(version.as_str());
    let (act, sort_key, profile) = match kind {
        Kind::System => (Act::System, SYSTEM_SORT_KEY, SYSTEM_PROFILE),
        Kind::Setup => (Act::Setup, SETUP_SORT_KEY, SETUP_PROFILE),
    };
    text(&Entry {
        act,
        version,
        sort_key,
        efi: &uki,
        profile,
    })
}

/// Whether `text`, an entry as it is on the ESP, starts the UKI of
/// `version`: its `efi` line, as systemd-boot reads the last one
/// ([`crate::boot_entries`]), names [`atomos_boot_disk::disk::boot_image`], in any
/// case, as FAT and systemd-boot match names. Read by that line alone, and
/// not held to [`installed`]'s whole text, so that an entry an older version
/// wrote -- under another title -- still counts as the version's; and one
/// cut short before the `efi` line is whole -- the system's entry ends
/// there -- does not.
#[must_use]
pub fn starts(text: &str, version: Version<'_>) -> bool {
    let uki = format!("/{}", atomos_boot_disk::disk::boot_image(version.as_str()));
    crate::boot_entries::value(text.as_bytes(), "efi")
        .is_some_and(|path| path.eq_ignore_ascii_case(&uki))
}

/// Where systemd-boot reads its own settings on the ESP (loader.conf(5)).
pub const LOADER_CONF: &str = "loader/loader.conf";

/// The pattern `default` names in [`LOADER_CONF`] on an ESP atomos owns:
/// every version's system entry and no Setup's. systemd-boot starts the
/// first entry in its order whose ID the pattern takes
/// ([`crate::boot_entries::started`]), so where no system entry has a try
/// left the newest version's system starts again, never a Setup entry,
/// which counts no try and so sorts before every entry out of tries -- a
/// machine is never written over by Setup because power was cut at the
/// wrong moment. A version is a moment in small letters (Q-325) and ends in
/// a digit and `z`, as the ID of its system entry does before `.conf`,
/// counted or not; Setup's ends in `p` after `u`.
pub const DEFAULT: &str = "atomos_*[0-9]z.conf";

/// The staged name `atomos install --beside` writes a version's system
/// entry under before it renames it in place: no entry systemd-boot reads,
/// as it does not end in [`ENDING`], and a name `atomos-init`'s repair
/// takes away where a cut left it ([`STAGED`]).
pub const STAGED_SYSTEM: &str = "loader/entries/SYSTEM.NEW";

/// Every name an install stages an entry under in [`ENTRIES`], which a cut
/// may leave there.
pub const STAGED: [&str; 1] = [STAGED_SYSTEM];

/// The system entries' IDs [`unpinned`] holds a pattern to: those of the
/// earliest and the latest moment a version can name, between which a
/// pattern of `*`, `?` and sets cannot leave a version out without one of
/// them.
pub const SYSTEM_PROBES: [&str; 2] = ["atomos_20000101t0000z.conf", "atomos_99991231t2359z.conf"];

/// The Setup entries' IDs [`unpinned`] holds a pattern to, of the same two
/// moments as [`SYSTEM_PROBES`].
pub const SETUP_PROBES: [&str; 2] = [
    "atomos_20000101t0000z-setup.conf",
    "atomos_99991231t2359z-setup.conf",
];

/// Whether `pattern`, as systemd-boot takes an entry's ID for it
/// ([`crate::boot_entries::matched`]) -- `LoaderEntryOneShot`,
/// `LoaderEntryDefault` or the `default` of [`LOADER_CONF`] -- leaves the
/// choice to the versions' order, as [`DEFAULT`] does: it takes every
/// version's system entry ([`SYSTEM_PROBES`]) and no Setup entry
/// ([`SETUP_PROBES`]). `*` and `atomos_*` take Setup's entries too: where no
/// system entry has a try left, the first entry they take is a Setup entry,
/// which counts no try and so sorts before them, and systemd-boot starts
/// Setup unasked -- they pin. The one judge of a pin: the updater's, the
/// `updates:unpinned` claim's and the hardware harness's.
#[must_use]
pub fn unpinned(pattern: &str) -> bool {
    SYSTEM_PROBES
        .iter()
        .all(|id| crate::boot_entries::matched(pattern, id))
        && !SETUP_PROBES
            .iter()
            .any(|id| crate::boot_entries::matched(pattern, id))
}

/// [`LOADER_CONF`] as atomos writes it on an ESP it owns: its `default`,
/// [`DEFAULT`], alone.
#[must_use]
pub fn loader_conf() -> String {
    format!("default {DEFAULT}\n")
}

/// Whether `conf`, a [`LOADER_CONF`] as it is on the ESP, names [`DEFAULT`]
/// as the default -- its last `default` line, as systemd-boot reads it
/// ([`crate::boot_entries`]): an ESP atomos owns, the one kind a Setup
/// entry is laid on.
#[must_use]
pub fn guarded(conf: &str) -> bool {
    crate::boot_entries::value(conf.as_bytes(), "default").as_deref() == Some(DEFAULT)
}

#[cfg(test)]
mod tests {
    use super::{
        Act, DEFAULT, Kind, SETUP_SORT_KEY, SYSTEM_SORT_KEY, Unversioned, Version, guarded, id,
        installed, loader_conf, path, starts, title, unpinned,
    };
    use crate::boot_entries::matched;

    /// Verifies: REQ-BOOT-239 (roadmap M8.32) -- loader.conf's default on an
    /// ESP atomos owns names every version's system entry, counted or not,
    /// by the ID systemd-boot gives it, and no Setup entry. Technique:
    /// partition -- each kind, uncounted and counted at each count, moments
    /// at either end. Oracle: specification -- systemd-boot 257's
    /// `efi_fnmatch` ([`crate::boot_entries::matched`]) over the ID its
    /// `boot_entry_parse_tries` gives ([`crate::boot_entries::of_conf`]).
    #[test]
    fn the_default_names_every_system_entry_and_no_setup_entry() {
        for moment in ["20000101t0000z", "20261228t1919z", "99991231t2359z"] {
            let version = Version::new(moment).expect("a moment");
            for (kind, named) in [(Kind::System, true), (Kind::Setup, false)] {
                let id = id(version, kind);
                let stem = id.strip_suffix(super::ENDING).expect("an entry's name");
                for file in [
                    id.clone(),
                    format!("{stem}+3-0.conf"),
                    format!("{stem}+1-2.conf"),
                    format!("{stem}+0-3.conf"),
                    format!("{stem}+1.conf"),
                ] {
                    let entry = crate::boot_entries::of_conf(
                        &file,
                        installed(version, kind).as_bytes(),
                        |_| true,
                    )
                    .expect("an entry");
                    assert_eq!(matched(DEFAULT, &entry.identifier), named, "{file}");
                }
            }
        }
        assert!(!matched(DEFAULT, "atomos-rollback-trial.conf"));
        assert!(!matched(DEFAULT, "other.conf"));
        assert_eq!(loader_conf(), format!("default {DEFAULT}\n"));
    }

    /// Verifies: REQ-BOOT-239, REQ-UPDATE-39 -- a pattern leaves the choice
    /// to the versions' order only where it takes every version's system
    /// entry and no Setup entry; `*` and `atomos_*`, which take Setup's too,
    /// pin (review of setupentrylay, finding 1). Technique: partition --
    /// atomos's own, its equals in other case and form, the two that take
    /// Setup's, a version's, Setup's, another system's. Oracle:
    /// specification -- systemd-boot 257's `efi_fnmatch`
    /// ([`crate::boot_entries::matched`]) over the IDs of
    /// `boot_entry_parse_tries`.
    #[test]
    fn a_pattern_is_no_pin_only_where_it_takes_every_system_entry_and_no_setup_entry() {
        for free in [
            DEFAULT,
            "ATOMOS_*[0-9]Z.CONF",
            "atomos_*z.conf",
            "atomos_????????t????z.conf",
        ] {
            assert!(unpinned(free), "{free}");
            // Every version's system entry, counted or not, and none of
            // its Setup's, as the menu names them.
            for version in ["20261209t0130z", "20000101t0000z", "99991231t2359z"] {
                let named = Version::new(version).expect("a moment");
                assert!(matched(free, &id(named, Kind::System)), "{free} {version}");
                assert!(!matched(free, &id(named, Kind::Setup)), "{free} {version}");
            }
        }
        for pin in [
            "*",
            "atomos_*",
            "*.conf",
            "atomos_????????t????z*",
            "atomos_20261209t0130z.conf",
            "atomos_2*z.conf",
            "*-setup.conf",
            "@saved",
            "debian*",
            "",
        ] {
            assert!(!unpinned(pin), "{pin}");
        }
    }

    /// Verifies: REQ-BOOT-239 -- an ESP counts as atomos's own where the
    /// last `default` of its loader.conf is [`DEFAULT`], as systemd-boot
    /// reads the last. Technique: partition -- atomos's, another's after
    /// it, atomos's after another's, none, an empty one, words around it.
    /// Oracle: specification (loader.conf(5)).
    #[test]
    fn an_esp_is_atomos_s_own_where_loader_conf_names_its_default_last() {
        assert!(guarded(&loader_conf()));
        assert!(guarded(&format!(
            "timeout 3\ndefault @saved\n{}",
            loader_conf()
        )));
        assert!(guarded(&format!("  default   {DEFAULT}  \n")));
        assert!(!guarded(&format!("{}default @saved\n", loader_conf())));
        assert!(!guarded("timeout 3\n"));
        assert!(!guarded(""));
        assert!(!guarded("default\n"));
        assert!(!guarded(&format!("default {DEFAULT} more\n")));
        assert!(!guarded(&format!("#default {DEFAULT}\n")));
    }

    /// Verifies: an entry counts as its version's by the UKI it starts,
    /// whatever its title. Technique: equivalence partitioning -- as
    /// written, under an older title, in other case, cut short at every
    /// byte, and naming another version's UKI. Oracle: specification.
    #[test]
    fn an_entry_starts_its_version_by_its_efi_line_alone() {
        let named = version("20261213t1200z");
        for kind in [Kind::System, Kind::Setup] {
            assert!(starts(&installed(named, kind), named));
        }
        let older = "title atomos 0.1.0 (system)\nefi /EFI/atomos/ATOMOS_20261213T1200Z.EFI\n";
        assert!(starts(older, named));
        assert!(starts("efi\t/EFI/ATOMOS/atomos_20261213t1200z.efi", named));
        // Each entry cut short at every byte starts the version only once
        // its last line, the `efi`, is whole: Setup's never without its
        // profile's options before it.
        for kind in [Kind::System, Kind::Setup] {
            let written = installed(named, kind);
            let whole = written.trim_end().len();
            for cut in 0..written.len() {
                let part = &written[..cut];
                assert_eq!(starts(part, named), cut >= whole, "{kind:?} {cut}");
                if kind == Kind::Setup && starts(part, named) {
                    assert!(part.contains("options @1\n"), "{cut}");
                }
            }
        }
        let written = installed(named, Kind::System);
        assert!(!starts(&written, version("20261213t1300z")));
        assert!(!starts(
            "efi /EFI/ATOMOS/atomos_20261213t1200z.efi @1\n",
            named
        ));
        assert!(!starts(
            "linux /EFI/ATOMOS/atomos_20261213t1200z.efi\n",
            named
        ));
    }

    fn version(text: &str) -> Version<'_> {
        Version::new(text).expect("a version")
    }

    #[test]
    fn a_version_s_two_entries_are_named_after_it_and_setup_s_counts_nothing() {
        let version = version("20261209t0130z");
        assert_eq!(id(version, Kind::System), "atomos_20261209t0130z.conf");
        assert_eq!(id(version, Kind::Setup), "atomos_20261209t0130z-setup.conf");
        assert_eq!(
            path(version, Kind::Setup),
            "loader/entries/atomos_20261209t0130z-setup.conf"
        );
    }

    #[test]
    fn a_text_that_is_no_moment_names_no_entry() {
        // The breaker: a version that would carry a count into Setup's name.
        for text in [
            "",
            "20261209t0130z+3-0",
            "2026 12",
            "a-b",
            "a.b",
            "20261209t0130z+1",
            "20261209T0130Z",
        ] {
            assert_eq!(
                Version::new(text),
                Err(Unversioned {
                    version: text.to_owned()
                }),
                "{text}"
            );
        }
        assert!(
            Version::new("x+1")
                .expect_err("refused")
                .to_string()
                .starts_with("\"x+1\" is no version")
        );
    }

    /// Verifies: REQ-BOOT-233. Technique: partition -- the two kinds.
    /// Oracle: the Boot Loader Specification's type #1 keys.
    #[test]
    fn the_system_s_entry_starts_the_first_profile_and_setup_s_its_own() {
        let version = version("20261209t0130z");
        assert_eq!(
            installed(version, Kind::System),
            "title atomos, the version is 20261209t0130z\nsort-key atomos\nversion \
             20261209t0130z\nefi /EFI/ATOMOS/atomos_20261209t0130z.efi\n"
        );
        assert_eq!(
            installed(version, Kind::Setup),
            "title atomos Setup, the version is 20261209t0130z\nsort-key atomos-setup\nversion \
             20261209t0130z\noptions @1\nefi /EFI/ATOMOS/atomos_20261209t0130z.efi\n"
        );
    }

    /// Verifies: REQ-BOOT-237. Technique: partition -- each act. Oracle:
    /// specification, the version in its one form.
    #[test]
    fn every_title_names_what_it_starts_and_the_version() {
        let version = version("20261226t2017z");
        assert_eq!(
            title(Act::Install { machine: "gw" }, version),
            "atomos Setup installing gw over its disks, the version is 20261226t2017z"
        );
        for act in [Act::System, Act::Setup, Act::Install { machine: "gw" }] {
            assert!(
                title(act, version).ends_with(", the version is 20261226t2017z"),
                "{act:?}"
            );
        }
    }

    /// Verifies: REQ-BOOT-236. Technique: boundary. Oracle: systemd-boot
    /// 257's `boot_entry_compare`.
    #[test]
    fn every_setup_entry_sorts_after_every_system_entry() {
        // As systemd-boot 257 compares sort keys: strcmp16.
        assert!(SYSTEM_SORT_KEY < SETUP_SORT_KEY);
    }
}
