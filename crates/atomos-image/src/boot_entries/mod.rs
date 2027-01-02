// SPDX-License-Identifier: Apache-2.0

//! The boot loader's entries, as systemd-boot 257 makes them of the files
//! on an ESP: which file is an entry, the order it ranks them in, the one
//! it starts where nothing names another, and the title its menu shows
//! each. The one model of that order in atomos (roadmap M9.84): whoever
//! needs to know which UKI a disk starts asks it -- [`crate::read`] for
//! `atomos test`, which lays its test image over that UKI -- and nothing
//! else ranks by a file's name.
//!
//! Every rule is systemd-boot's: the model behaves as systemd-boot 257
//! (Debian's, the one every image carries) does, and is held to it by the
//! QEMU cases that let systemd-boot itself choose (`qemu::ranked`):
//!
//! - **Which file is an entry** ([`of_uki`], [`of_conf`]): a Type #2 entry
//!   is a file under `EFI/Linux/` ending in `.efi` in any case, not hidden
//!   and not `auto-`, that is a PE image for this machine
//!   ([`crate::uki::native`]) and carries an `.osrel` naming the system --
//!   one entry per profile that does (`boot_entry_add_type2`). A Type #1
//!   entry is a `.conf` under `loader/entries/` naming a program that is
//!   there (`boot_entry_add_type1`). A file with no `.osrel` is no entry.
//! - **What an entry is compared by**: its sort key -- the `.osrel`'s
//!   `IMAGE_ID`, else `ID` -- its version -- `IMAGE_VERSION`, else
//!   `VERSION`, `VERSION_ID`, `BUILD_ID` (`bootspec_pick_name_version_sort_key`)
//!   -- and its ID, the file's name folded to lower case; but where the name
//!   counts boots (`+<left>-<done>`), systemd-boot writes the ID anew from the
//!   name without its counter, its case kept (`boot_entry_parse_tries`), and
//!   for a profile above nought it compares the whole name folded, its
//!   counter kept. Every atomos version's system entry is a `.conf` that
//!   says one sort key, the same for every machine and version
//!   ([`crate::entries::SYSTEM_SORT_KEY`]), so that its versions rank by
//!   their version alone, a machine's name whatever it is.
//! - **The order** ([`compare`], [`ranked`]): no tries left last; then an
//!   entry with a sort key before one without; then the sort key, the
//!   machine ID and the version, the newest first, in the UAPI Group's
//!   version order ([`version::compare`]); then the ID, the latest first;
//!   then the profile; then, only where both count their boots, the more
//!   tries left and the fewer done. Where either counts none they are
//!   equal, and the stable insertion sort leaves them as the directory
//!   lists them -- so the order is no total one, and the menu is what
//!   systemd-boot's sort (`sort_pointer_array()`) makes of it: each entry
//!   in turn moved before every entry ahead of it that ranks after it,
//!   stopping at the first that does not.
//! - **The one it starts** ([`started`]): where no variable names another,
//!   the first of the menu whose ID the settings' `default` pattern takes
//!   ([`matched`], `efi_fnmatch`), else the first of the menu
//!   (`config_select_default_entry`) -- on an ESP atomos owns, a version's
//!   system entry, never Setup's ([`crate::entries::DEFAULT`]). Where
//!   another entry the pattern takes as well is equal to it, only the
//!   directory's order decided, which a rename changes: that is taken only
//!   where both files hold the same bytes, and refused otherwise
//!   ([`Error::Tie`]).
//! - **The title shown** ([`titles`]): the entry's title -- the `.osrel`'s
//!   `PRETTY_NAME`, else `IMAGE_ID`, `NAME`, `ID`, with a profile's `TITLE`
//!   or ID after it; a `.conf`'s `title`, else its ID -- and where two
//!   titles are the same, the version after each, then the machine ID's
//!   first eight characters, then the ID (`generate_boot_entry_titles`).
//!
//! What systemd 263 changes, measured against its source for decision 0067
//! (amended 2026-12-24): it compares the profile right after the version
//! where both entries have a sort key, which leaves the order of atomos's
//! entries as it is -- each a `.conf` of profile nought with its own sort
//! key -- and it chooses a `preferred` or `sysfail` entry before the
//! default, which atomos names nowhere. bootctl's userland order
//! (`src/shared/bootspec.c`) compares tries otherwise and sorts unstably:
//! it is no model of the loader's.

pub mod version;

use std::cmp::Ordering;

use atomos_fnmatch::Flags;
use atomos_init::esp::boot_count;

use crate::uki::{self, Section};

/// Where systemd-boot finds the Type #2 entries, the UKIs, on an ESP --
/// where atomos lays none of its own ([`crate::disk::BOOT_IMAGES`]).
pub const UNIFIED: &str = "EFI/Linux";

/// Where systemd-boot finds the Type #1 entries, the `.conf` files: where
/// atomos lays every entry of its own ([`crate::entries`]).
pub const DESCRIBED: &str = crate::entries::ENTRIES;

/// The most profiles systemd-boot reads of one UKI
/// (`UNIFIED_PROFILES_MAX`).
const PROFILES: u32 = 256;

/// The one architecture an entry's `architecture` may name: x86-64's, as
/// UEFI names it (`EFI_MACHINE_TYPE_NAME`) -- the one machine atomos builds
/// for, whose systemd-boot is `BOOTX64.EFI`.
const ARCHITECTURE: &str = "x64";

/// Which of the Boot Loader Specification's two types an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Type #2: a UKI under [`UNIFIED`], one entry for each of its profiles
    /// that says what it is.
    Unified,
    /// Type #1: a `.conf` under [`DESCRIBED`], which names the program it
    /// starts.
    Described,
}

/// The tries an entry counts in its file's name, `+<left>-<done>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tries {
    /// The tries left before systemd-boot ranks it last.
    pub left: u32,
    /// The starts counted so far.
    pub done: u32,
}

/// One entry of systemd-boot's menu, as it reads the file: what it ranks
/// it by, and what it shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The file it is read from, its name as the directory lists it.
    pub file: String,
    /// Its type.
    pub kind: Kind,
    /// The ID it is compared by: the file's name folded to lower case --
    /// with `@<profile>` after it for a profile above nought -- or, where
    /// the name counts boots, the name without its counter, its case kept.
    pub identifier: String,
    /// What a profile above nought is compared by in place of
    /// [`Self::identifier`]: the file's whole name folded, its counter kept.
    pub file_identifier: Option<String>,
    /// The sort key, where it has one.
    pub sort_key: Option<String>,
    /// The machine ID a `.conf` names, where it does.
    pub machine_id: Option<String>,
    /// The version, where it says one.
    pub version: Option<String>,
    /// The profile of its UKI, counted from nought; nought for a `.conf`.
    pub profile: u32,
    /// The tries its name counts, where it counts them.
    pub tries: Option<Tries>,
    /// Its title, before the menu makes titles that are the same apart.
    pub title: Option<String>,
}

atomos_error::error! {
    /// Why the entry systemd-boot starts is not known.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Two entries of different files that systemd-boot ranks the same,
        /// first in its menu: which of them starts is the order the ESP's
        /// directory lists them in, which any rename changes, and the files are
        /// not the same bytes.
        #[error(
            "systemd-boot ranks {one} and {other} the same, and which of them it starts is only \
             the order the ESP's directory lists them in, which a rename changes: they are not the \
             same bytes, so which version starts is not known"
        )]
        Tie {
            /// The file the directory lists first.
            one: String,
            /// The other.
            other: String,
        },
    }
}

/// The keys of a UKI's `.osrel` systemd-boot takes an entry's sort key
/// from, the first it finds assigned: `IMAGE_ID`, else `ID`
/// (`bootspec_pick_name_version_sort_key`).
const SORT_KEYS: [&str; 2] = ["IMAGE_ID", "ID"];

/// The entries systemd-boot makes of the UKI named `file` under
/// [`UNIFIED`], whose bytes are `image` (`boot_entry_add_type2`): one for
/// each profile whose `.osrel` names the system, in the profiles' order;
/// none for a name it passes over ([`unified`]), a file that is no PE image
/// for this machine, or one no profile of which says what it is.
#[must_use]
pub fn of_uki(file: &str, image: &[u8]) -> Vec<Entry> {
    if !unified(file) || !uki::native(image) {
        return Vec::new();
    }
    let carried = uki::profiles(image).unwrap_or(1).min(PROFILES);
    let counted = boot_count::counted(file, UNIFIED_ENDING);
    (0..carried)
        .filter_map(|profile| {
            let release = uki::carried_in(image, Section::OsRelease, profile).ok()?;
            let picked = Picked::of(&assignments(release, b"="))?;
            let said = uki::carried_in(image, Section::Profile, profile)
                .map_or_else(|_| Vec::new(), |metadata| assignments(metadata, b"="));
            let (id, said_title) = (last(&said, "ID"), last(&said, "TITLE"));
            let named = match (profile, id) {
                (0, _) => file.to_owned(),
                (_, Some(id)) => format!("{file}@{id}"),
                (_, None) => format!("{file}@{profile}"),
            };
            let title = match (said_title, profile, id) {
                (Some(title), _, _) => format!("{} ({title})", picked.name),
                (None, 0, _) => picked.name.clone(),
                (None, _, Some(id)) => format!("{} ({id})", picked.name),
                (None, _, None) => format!("{} (Profile #{})", picked.name, profile + 1),
            };
            let mut entry = Entry {
                file: file.to_owned(),
                kind: Kind::Unified,
                identifier: named.to_ascii_lowercase(),
                file_identifier: (profile > 0).then(|| file.to_ascii_lowercase()),
                sort_key: picked.sort_key,
                machine_id: None,
                version: picked.version,
                profile,
                tries: None,
                title: Some(title),
            };
            entry.counted(counted.as_ref(), UNIFIED_ENDING);
            Some(entry)
        })
        .collect()
}

/// The entry systemd-boot makes of the `.conf` named `file` under
/// [`DESCRIBED`], which says `text` (`boot_entry_add_type1`): none for a
/// name it passes over ([`described`]), an entry that names no program to
/// start, one for another architecture, or one whose program is not there
/// -- `present` says whether a path on the ESP, as the entry writes it, is
/// a file.
#[must_use]
pub fn of_conf(file: &str, text: &[u8], mut present: impl FnMut(&str) -> bool) -> Option<Entry> {
    if !described(file) {
        return None;
    }
    let (mut entry, mut program) = (
        Entry {
            file: file.to_owned(),
            kind: Kind::Described,
            identifier: file.to_ascii_lowercase(),
            file_identifier: None,
            sort_key: None,
            machine_id: None,
            version: None,
            profile: 0,
            tries: None,
            title: None,
        },
        None,
    );
    for (key, value) in assignments(text, b" \t") {
        match key.as_str() {
            "title" => entry.title = Some(value),
            "sort-key" => entry.sort_key = Some(value),
            "version" => entry.version = Some(value),
            "machine-id" => entry.machine_id = Some(value),
            "linux" | "efi" => program = Some(value),
            "architecture" if !value.eq_ignore_ascii_case(ARCHITECTURE) => return None,
            _ => {}
        }
    }
    if !present(&program?) {
        return None;
    }
    entry.counted(
        boot_count::counted(file, DESCRIBED_ENDING).as_ref(),
        DESCRIBED_ENDING,
    );
    Some(entry)
}

/// What a Type #2 entry's name ends in.
const UNIFIED_ENDING: &str = ".efi";

/// What a Type #1 entry's name ends in.
const DESCRIBED_ENDING: &str = ".conf";

/// Whether systemd-boot reads the file named `file` under [`UNIFIED`] as a
/// UKI: not hidden, ending in `.efi` in any case, and not `auto-`, which
/// it keeps for entries of its own (`config_load_type2_entries`).
#[must_use]
pub fn unified(file: &str) -> bool {
    listed(file, UNIFIED_ENDING)
}

/// Whether systemd-boot reads the file named `file` under [`DESCRIBED`] as
/// an entry: as [`unified`], ending in `.conf`
/// (`config_load_type1_entries`).
#[must_use]
pub fn described(file: &str) -> bool {
    listed(file, DESCRIBED_ENDING)
}

/// Whether `file` is not hidden, ends in `ending` in any case, and does not
/// begin `auto-` in any case.
fn listed(file: &str, ending: &str) -> bool {
    let folded = file.to_ascii_lowercase();
    !file.starts_with('.') && folded.ends_with(ending) && !folded.starts_with("auto-")
}

impl Entry {
    /// What systemd-boot makes of a counter in the file's name, `counted`
    /// -- the name before it and its tries -- where there is one: the ID
    /// written anew from the name before the counter, its case kept, and
    /// `ending` after it, as `boot_entry_parse_tries` writes it -- for every
    /// profile of the file, whose `@<profile>` it drops.
    fn counted(&mut self, counted: Option<&(String, boot_count::Count)>, ending: &str) {
        let Some((stem, count)) = counted else {
            return;
        };
        self.identifier = format!("{stem}{ending}");
        self.tries = Some(Tries {
            left: count.left(),
            done: count.done(),
        });
    }

    /// Whether systemd-boot ranks it after every entry with tries left.
    fn spent(&self) -> bool {
        self.tries.is_some_and(|tries| tries.left == 0)
    }

    /// What its ID is compared by: [`Self::file_identifier`]
    /// where it has one, else [`Self::identifier`].
    fn compared_as(&self) -> &str {
        self.file_identifier.as_deref().unwrap_or(&self.identifier)
    }
}

/// How `one` ranks against `other` in systemd-boot's menu
/// (`boot_entry_compare`): [`Ordering::Less`] where `one` comes first.
/// [`Ordering::Equal`] says the order leaves them as the directory lists
/// them.
#[must_use]
pub fn compare(one: &Entry, other: &Entry) -> Ordering {
    // No tries left: to the end.
    one.spent()
        .cmp(&other.spent())
        // A sort key before none.
        .then_with(|| one.sort_key.is_none().cmp(&other.sort_key.is_none()))
        .then_with(|| match (&one.sort_key, &other.sort_key) {
            (Some(one_key), Some(other_key)) => utf16(one_key)
                .cmp(utf16(other_key))
                .then_with(|| absent_first(one.machine_id.as_deref(), other.machine_id.as_deref()))
                .then_with(|| {
                    version::compare(
                        one.version.as_deref().unwrap_or_default(),
                        other.version.as_deref().unwrap_or_default(),
                    )
                    .reverse()
                }),
            _ => Ordering::Equal,
        })
        // The ID, the latest first.
        .then_with(|| version::compare(one.compared_as(), other.compared_as()).reverse())
        .then_with(|| match (&one.file_identifier, &other.file_identifier) {
            (Some(_), Some(_)) => one.profile.cmp(&other.profile),
            _ => Ordering::Equal,
        })
        // The tries, only where both count them.
        .then_with(|| match (one.tries, other.tries) {
            (Some(one_tries), Some(other_tries)) => other_tries
                .left
                .cmp(&one_tries.left)
                .then_with(|| one_tries.done.cmp(&other_tries.done)),
            _ => Ordering::Equal,
        })
}

/// `text` as UTF-16 code units, which systemd-boot's `strcmp16()` compares.
fn utf16(text: &str) -> impl Iterator<Item = u16> + '_ {
    text.encode_utf16()
}

/// Two machine IDs as `strcmp16()` compares them: an absent one before any
/// other, two absent equal.
fn absent_first(one: Option<&str>, other: Option<&str>) -> Ordering {
    match (one, other) {
        (Some(one), Some(other)) => utf16(one).cmp(utf16(other)),
        (one, other) => other.is_none().cmp(&one.is_none()),
    }
}

/// `entries`, in the order the ESP lists them -- every UKI's under
/// [`UNIFIED`] first, each's profiles in their order, then every `.conf`'s
/// under [`DESCRIBED`] (`config_load_all_entries`) -- ranked as systemd-boot
/// ranks its menu (`sort_pointer_array`): each entry in turn moved before
/// every entry ahead of it that [`compare`] ranks after it, stopping at the
/// first that it does not, so that entries [`compare`] finds equal,
/// and those its order leaves unsettled, stay where the directory put
/// them, as they do in the menu.
#[must_use]
pub fn ranked(mut entries: Vec<Entry>) -> Vec<Entry> {
    for at in 1..entries.len() {
        let mut to = at;
        while to > 0 && compare(&entries[to - 1], &entries[at]) == Ordering::Greater {
            to -= 1;
        }
        entries[to..=at].rotate_right(1);
    }
    entries
}

/// The entry systemd-boot starts where no variable names another, `default`
/// being the pattern its settings' last `default` line names
/// (`config_select_default_entry`): the first of `menu`, as [`ranked`]
/// orders it, whose ID the pattern [`matched`]; where none is, or there is
/// no `default`, the first of `menu` -- none of an empty menu. Where
/// another file's entry that the pattern takes as well ranks the same,
/// only the directory's order put the first before it: that is taken where
/// `same` says the two files hold the same bytes, so that either starts
/// the same, and refused otherwise.
///
/// # Errors
///
/// [`Error::Tie`], naming both files, where they hold different bytes.
pub fn started<'m>(
    menu: &'m [Entry],
    default: Option<&str>,
    mut same: impl FnMut(&str, &str) -> bool,
) -> Result<Option<&'m Entry>, Error> {
    let named: Vec<&Entry> = default.map_or_else(Vec::new, |pattern| {
        menu.iter()
            .filter(|entry| matched(pattern, &entry.identifier))
            .collect()
    });
    let taken: Vec<&Entry> = if named.is_empty() {
        menu.iter().collect()
    } else {
        named
    };
    let Some((first, rest)) = taken.split_first() else {
        return Ok(None);
    };
    for other in rest {
        if other.file != first.file
            && compare(first, other) == Ordering::Equal
            && !same(&first.file, &other.file)
        {
            return Err(Error::Tie {
                one: first.file.clone(),
                other: other.file.clone(),
            });
        }
    }
    Ok(Some(*first))
}

/// Whether systemd-boot 257 takes the entry ID `id`, as it lists it, for
/// `pattern`, as a `default` line or a variable names one (`efi_fnmatch`
/// in `src/boot/efi-string.c`, the pattern folded to lower case first by
/// `config_load_defaults`): the pattern read as systemd-boot reads it
/// (`shell_pattern`) and matched by the one matcher of shell patterns,
/// `atomos-fnmatch`, in steps the lengths bound, never exponential in its
/// stars (roadmap M0.560).
#[must_use]
pub fn matched(pattern: &str, id: &str) -> bool {
    shell_pattern(&pattern.to_ascii_lowercase())
        .is_some_and(|read| atomos_fnmatch::matches(&read, id, Flags::NONE))
}

/// The shell pattern of the meaning systemd-boot gives `pattern`, for the
/// one matcher to match by `fnmatch(3)`'s rule; none where it matches no
/// name at all. systemd-boot's `efi_fnmatch` (`src/boot/efi-string.c` of
/// the pinned systemd v263, "fnmatch-compatible (with reduced feature
/// support)") reads `*`, `?` and a `\` escaping the next character as
/// `fnmatch(3)` does, and a set as one of the characters and ranges in its
/// brackets: a `]` first in it one of them, a `\` in it escaping the next,
/// a `-` first or last in it a character, and a range never begun at the
/// end of another (`[a-c-f]` is `a` to `c`, `-` and `f`). It reads no
/// complement -- a `!` or `^` first in a set is one of its characters --
/// and no class. A set no `]` closes, or a `\` at the pattern's end, and
/// it matches nothing. Each character of a set is written here escaped,
/// so that `fnmatch(3)` reads none as more than itself. It compares UTF-16
/// units where this compares characters, which is the same over the names
/// of ASCII it is asked of.
fn shell_pattern(pattern: &str) -> Option<String> {
    let mut written = String::with_capacity(pattern.len() * 2);
    let mut characters = pattern.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' => {
                written.push('\\');
                written.push(characters.next()?);
            }
            '[' => {
                written.push('[');
                set(&mut characters, &mut written)?;
                written.push(']');
            }
            other => written.push(other),
        }
    }
    Some(written)
}

/// The set of systemd-boot's that `characters` hold after its `[`, written
/// to `written` with each character escaped, up to and taking its `]`;
/// none where no `]` closes it.
fn set(characters: &mut std::str::Chars<'_>, written: &mut String) -> Option<()> {
    // The last character taken, where a `-` after it begins a range; none
    // before the first, where a `]` is a character.
    let mut low = None;
    let mut can_range = true;
    loop {
        let member = match (characters.next()?, low) {
            ('\\', _) => characters.next()?,
            (']', Some(_)) => return Some(()),
            ('-', Some(low)) if can_range && !characters.as_str().starts_with(']') => {
                let high = match characters.next()? {
                    '\\' => characters.next()?,
                    high => high,
                };
                written.extend(['\\', low, '-', '\\', high]);
                can_range = false;
                continue;
            }
            (member, _) => member,
        };
        written.extend(['\\', member]);
        low = Some(member);
        can_range = true;
    }
}

/// The title systemd-boot's menu shows each entry of `menu`, in its order
/// (`generate_boot_entry_titles`): its title, else its ID; where two are the
/// same, the version after each that has one; where two are still the same,
/// the machine ID's first eight characters after each that has one; where
/// two are still the same, the ID after each.
#[must_use]
pub fn titles(menu: &[Entry]) -> Vec<String> {
    let mut shown: Vec<String> = menu
        .iter()
        .map(|entry| {
            entry
                .title
                .clone()
                .unwrap_or_else(|| entry.identifier.clone())
        })
        .collect();
    let steps: [fn(&Entry) -> Option<String>; 3] = [
        |entry| entry.version.clone(),
        |entry| {
            entry
                .machine_id
                .as_ref()
                .map(|id| id.chars().take(8).collect())
        },
        |entry| Some(entry.identifier.clone()),
    ];
    for step in steps {
        let alike = alike(&shown);
        if alike.iter().all(|alike| !alike) {
            break;
        }
        for ((title, entry), _) in shown
            .iter_mut()
            .zip(menu)
            .zip(&alike)
            .filter(|(_, alike)| **alike)
        {
            if let Some(added) = step(entry) {
                *title = format!("{title} ({added})");
            }
        }
    }
    shown
}

/// For each of `titles`, whether another is the same (`entries_unique`).
fn alike(titles: &[String]) -> Vec<bool> {
    titles
        .iter()
        .enumerate()
        .map(|(at, title)| {
            titles
                .iter()
                .enumerate()
                .any(|(other, alike)| other != at && alike == title)
        })
        .collect()
}

/// What systemd-boot picks of a UKI's `.osrel` for its entry
/// (`bootspec_pick_name_version_sort_key`).
struct Picked {
    /// The name its title begins with: `PRETTY_NAME`, else `IMAGE_ID`,
    /// `NAME`, `ID`.
    name: String,
    /// `IMAGE_VERSION`, else `VERSION`, `VERSION_ID`, `BUILD_ID`.
    version: Option<String>,
    /// `IMAGE_ID`, else `ID`.
    sort_key: Option<String>,
}

impl Picked {
    /// What `said`, a `.osrel`'s assignments, gives; nothing where it names
    /// the system nowhere, which systemd-boot makes no entry of.
    fn of(said: &[(String, String)]) -> Option<Self> {
        let first = |keys: &[&str]| keys.iter().find_map(|key| last(said, key));
        Some(Self {
            name: first(&["PRETTY_NAME", "IMAGE_ID", "NAME", "ID"])?.to_owned(),
            version: first(&["IMAGE_VERSION", "VERSION", "VERSION_ID", "BUILD_ID"])
                .map(str::to_owned),
            sort_key: first(&SORT_KEYS).map(str::to_owned),
        })
    }
}

/// The value the last line of `text` that assigns `key` gives it, `text`
/// being a file of the Boot Loader Specification's form -- systemd-boot's
/// settings or an entry of its first type -- read as systemd-boot reads
/// one (`line_get_key_value`: read up to its first NUL, a line ending at
/// either line break, blanks and tabs around it taken off, a blank line or
/// one beginning `#` passed over, the key up to the first blank or tab,
/// one pair of the same quotes around the rest taken off): the one reader
/// of those lines -- a `default`, an entry's `efi` and `sort-key` -- for
/// every reader of an ESP in atomos.
#[must_use]
pub fn value(text: &[u8], key: &str) -> Option<String> {
    last(&assignments(text, b" \t"), key).map(str::to_owned)
}

/// The value of the last of `said` that assigns `key`, as systemd-boot
/// keeps the last.
fn last<'a>(said: &'a [(String, String)], key: &str) -> Option<&'a str> {
    said.iter()
        .rev()
        .find(|(assigned, _)| assigned == key)
        .map(|(_, value)| value.as_str())
}

/// The assignments of `text` as systemd-boot reads them
/// (`line_get_key_value`): read up to its first NUL, a line ending at
/// either line break, blanks and tabs around it taken off, a blank line or
/// one beginning `#` passed over; the key up to the first of `separators`,
/// every separator after it skipped, and one pair of the same quotes around
/// the rest taken off. A line with no separator assigns nothing.
fn assignments(text: &[u8], separators: &[u8]) -> Vec<(String, String)> {
    lines(text)
        .filter_map(|line| assigned(line, separators))
        .map(|(key, value)| {
            (
                String::from_utf8_lossy(key).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            )
        })
        .collect()
}

/// The lines of `text` systemd-boot reads (`line_get_key_value`): up to
/// its first NUL, each ending at either line break, the blanks and tabs
/// around it taken off, a blank one passed over.
fn lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|byte| *byte == 0)
        .next()
        .unwrap_or_default()
        .split(|byte| matches!(byte, b'\n' | b'\r'))
        .map(without_blanks)
        .filter(|line| !line.is_empty())
}

/// What `line`, one of [`lines`], assigns, as systemd-boot reads it: the
/// key up to the first of `separators`, every separator after it skipped,
/// and one pair of the same quotes around the rest taken off; nothing for
/// a line beginning `#` or one with no separator.
fn assigned<'a>(line: &'a [u8], separators: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    if line.first() == Some(&b'#') {
        return None;
    }
    let at = line.iter().position(|byte| separators.contains(byte))?;
    let (key, rest) = line.split_at(at);
    let skipped = rest
        .iter()
        .position(|byte| !separators.contains(byte))
        .unwrap_or(rest.len());
    let value = &rest[skipped..];
    let value = match (value.first(), value.last()) {
        (Some(b'"'), Some(b'"')) | (Some(b'\''), Some(b'\'')) => {
            value.get(1..value.len() - 1).unwrap_or_default()
        }
        _ => value,
    };
    Some((key, value))
}

/// `line` without the blanks and tabs around it, as systemd-boot takes
/// them off -- and no other white space.
fn without_blanks(line: &[u8]) -> &[u8] {
    let blank = |byte: &u8| matches!(byte, b' ' | b'\t');
    let start = line
        .iter()
        .position(|byte| !blank(byte))
        .unwrap_or(line.len());
    let end = line
        .iter()
        .rposition(|byte| !blank(byte))
        .map_or(start, |at| at + 1);
    &line[start..end.max(start)]
}

#[cfg(test)]
mod tests;
