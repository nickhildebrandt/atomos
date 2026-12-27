// SPDX-License-Identifier: Apache-2.0

//! What a set of modules asks of linux-firmware, held to what the kernel
//! itself would open: the release laid whole as `copy-firmware.sh` lays
//! it -- every file, every link a symbolic link -- and each name opened
//! there as `request_firmware` opens a path, links followed part by part.
//! An image laid from the selection alone must open every name asked, and
//! every file the release keeps for a module, to the same file, and hold
//! nothing else.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_kernel_firmware::selection::{Admitted, select};
use atomos_kernel_firmware::whence;
use atomos_kernel_modules::Name;
use proptest::prelude::*;

/// A tree as a file system holds it: each path a file or a symbolic link
/// (its target as written).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    File,
    Link(String),
}

/// The file `path` opens in `tree`, as the kernel's path walk opens one:
/// part by part, each symbolic link replaced by its target relative to its
/// directory, at most forty links (`ELOOP`).
fn opened(tree: &BTreeMap<String, Node>, path: &str) -> Option<String> {
    let mut parts: Vec<String> = path.split('/').map(str::to_owned).collect();
    let mut walked: Vec<String> = Vec::new();
    let mut links = 0;
    while !parts.is_empty() {
        let part = parts.remove(0);
        match part.as_str() {
            "" | "." => continue,
            ".." => {
                walked.pop()?;
                continue;
            }
            _ => {}
        }
        walked.push(part);
        let here = walked.join("/");
        match tree.get(&here) {
            Some(Node::Link(target)) => {
                links += 1;
                if links > 40 {
                    return None;
                }
                walked.pop();
                let mut rest: Vec<String> = target.split('/').map(str::to_owned).collect();
                rest.append(&mut parts);
                parts = rest;
            }
            Some(Node::File) if parts.is_empty() => return Some(here),
            Some(Node::File) => return None,
            None => {
                // A directory, where some path of the tree lies below it.
                let below = format!("{here}/");
                if !tree.keys().any(|path| path.starts_with(&below)) {
                    return None;
                }
            }
        }
    }
    None
}

/// Whether `part`, one part of a path, matches `pattern`, one part of a
/// pattern: `*` any characters, `?` any one, by the table of which prefix
/// of the pattern matches which prefix of the part.
fn part_matches(pattern: &str, part: &str) -> bool {
    let (pattern, part): (Vec<char>, Vec<char>) =
        (pattern.chars().collect(), part.chars().collect());
    let mut table = vec![vec![false; part.len() + 1]; pattern.len() + 1];
    table[0][0] = true;
    for i in 1..=pattern.len() {
        for j in 0..=part.len() {
            table[i][j] = match pattern[i - 1] {
                '*' => table[i - 1][j] || (j > 0 && table[i][j - 1]),
                '?' => j > 0 && table[i - 1][j - 1],
                wanted => j > 0 && table[i - 1][j - 1] && part[j - 1] == wanted,
            };
        }
    }
    table[pattern.len()][part.len()]
}

/// Whether `path` matches `pattern` part by part, as `fnmatch` with
/// `FNM_PATHNAME` reads one.
fn glob_matches(pattern: &str, path: &str) -> bool {
    let (pattern, path): (Vec<&str>, Vec<&str>) =
        (pattern.split('/').collect(), path.split('/').collect());
    pattern.len() == path.len()
        && pattern
            .iter()
            .zip(&path)
            .all(|(one, other)| part_matches(one, other))
}

/// A release made up: files in a few directories, each of a driver's
/// stanza or none and under a free or a vendor's licence, and links to
/// files and to directories, each of a driver's stanza or none.
#[derive(Debug, Clone)]
struct Release {
    files: Vec<(String, Option<usize>, bool)>,
    links: Vec<(String, String, Option<usize>)>,
}

/// The drivers a release's stanzas name.
const DRIVERS: [&str; 3] = ["d0", "d-1", "d_2"];

impl Release {
    /// The release as `copy-firmware.sh` lays it whole.
    fn laid(&self) -> BTreeMap<String, Node> {
        let mut tree: BTreeMap<String, Node> = self
            .files
            .iter()
            .map(|(path, _, _)| (path.clone(), Node::File))
            .collect();
        for (link, written, _) in &self.links {
            tree.insert(link.clone(), Node::Link(written.clone()));
        }
        tree
    }

    /// The paths a driver's stanza keeps a link to a directory for: every
    /// path below its target, named through the link, as the driver asks
    /// for one (nouveau's `nvidia/ad103`); the link itself where it names a
    /// file.
    fn kept_through(&self, link: &str, written: &str) -> Vec<String> {
        let target = whence::resolved(link, written).expect("a link within the tree");
        let below = format!("{target}/");
        let mut paths: Vec<String> = self
            .laid()
            .keys()
            .filter_map(|path| path.strip_prefix(&below))
            .map(|rest| format!("{link}/{rest}"))
            .collect();
        if paths.is_empty() {
            paths.push(link.to_owned());
        }
        paths
    }

    /// Its `WHENCE`: a stanza a file, its driver and licence with it; a
    /// stanza a link of a driver; the other links last under a licence of
    /// their own.
    fn whence(&self) -> String {
        let mut text = String::new();
        for (path, driver, free) in &self.files {
            if let Some(driver) = driver {
                let _ = write!(text, "Driver: {} - a driver\n\n", DRIVERS[*driver]);
            }
            let _ = write!(text, "File: {path}\n\n");
            text.push_str(if *free {
                "Licence: GPLv2. See GPL-2.0 for details.\nSPDX-License-Identifier: GPL-2.0-only\n"
            } else {
                "Licence: Redistributable. See LICENCE.v for details.\n\
                 SPDX-License-Identifier: LicenseRef-LICENCE.v\n"
            });
            text.push_str(&"-".repeat(74));
            text.push('\n');
        }
        for (link, written, driver) in &self.links {
            if let Some(driver) = driver {
                let _ = write!(
                    text,
                    "Driver: {} - a driver\n\nLink: {link} -> {written}\n\n\
                     Licence: Redistributable. See LICENCE.v for details.\n{}\n",
                    DRIVERS[*driver],
                    "-".repeat(74)
                );
            }
        }
        for (link, written, driver) in &self.links {
            if driver.is_none() {
                let _ = writeln!(text, "Link: {link} -> {written}");
            }
        }
        text.push_str("\nLicence: Redistributable. See LICENCE.v for details.\n");
        text
    }
}

/// The relative path from the directory of `from` to `to`.
fn relative(from: &str, to: &str) -> String {
    let mut directory: Vec<&str> = from.split('/').collect();
    directory.pop();
    let to: Vec<&str> = to.split('/').collect();
    let common = directory
        .iter()
        .zip(&to)
        .take_while(|(one, other)| one == other)
        .count();
    let mut parts: Vec<&str> = vec![".."; directory.len() - common];
    parts.extend(&to[common..]);
    parts.join("/")
}

/// A release: up to twelve files below three directories, and links in a
/// fourth to some of them and to the directories, some of a driver's
/// stanza. No link names a link, as `check_whence.py` holds.
fn releases() -> impl Strategy<Value = Release> {
    let directories = ["a", "a/b", "c"];
    prop::collection::btree_map(
        (0..directories.len(), 0..6usize),
        (prop::option::of(0..DRIVERS.len()), any::<bool>()),
        1..12,
    )
    .prop_flat_map(move |files| {
        let files: Vec<(String, Option<usize>, bool)> = files
            .into_iter()
            .map(|((directory, name), (driver, free))| {
                (format!("{}/f{name}", directories[directory]), driver, free)
            })
            .collect();
        let count = files.len();
        (
            Just(files),
            prop::collection::btree_map(
                0..6usize,
                (
                    0..count + directories.len(),
                    any::<bool>(),
                    prop::option::of(0..DRIVERS.len()),
                ),
                0..6,
            ),
        )
    })
    .prop_map(move |(files, chosen)| {
        let links = chosen
            .into_iter()
            .filter_map(|(name, (target, nested, driver))| {
                let link = if nested {
                    format!("l/m/k{name}")
                } else {
                    format!("l/k{name}")
                };
                let target = if let Some((path, _, _)) = files.get(target) {
                    path.clone()
                } else {
                    // A directory, where a file lies below it: a link to
                    // one that holds none names nothing.
                    let directory = directories[target - files.len()];
                    let below = format!("{directory}/");
                    files
                        .iter()
                        .any(|(path, _, _)| path.starts_with(&below))
                        .then(|| directory.to_owned())?
                };
                let written = relative(&link, &target);
                Some((link, written, driver))
            })
            .collect();
        Release { files, links }
    })
}

/// Names a module might give: every path of the release, a path below
/// each link, patterns, and names it does not hold.
fn names(release: &Release) -> Vec<String> {
    let mut names: Vec<String> = release
        .files
        .iter()
        .map(|(path, _, _)| path.clone())
        .collect();
    for (link, _, _) in &release.links {
        names.push(link.clone());
        for name in 0..6 {
            names.push(format!("{link}/f{name}"));
            names.push(format!("{link}/b/f{name}"));
        }
    }
    names.extend(
        [
            "absent", "a/absent", "l", "a/*", "a/f?", "*/f1", "l/k*", "a/b/*1", "z/*",
        ]
        .map(str::to_owned),
    );
    names
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: M24.15, a configuration's firmware set is exactly what
    /// its modules ask for -- every name their `firmware` fields give,
    /// exact or a pattern, and every file the release's `Driver:` stanzas
    /// keep for them -- opened in the image as in the whole release, and
    /// nothing else, as far as the consent admits. Technique: property
    /// over generated releases, modules and names. Oracle: the release laid
    /// whole as `copy-firmware.sh` lays it, each name opened as the
    /// kernel's path walk opens it, each pattern matched part by part.
    #[test]
    fn the_selection_is_exactly_what_the_modules_open_in_the_whole_release(
        release in releases(),
        asked in prop::collection::btree_map(
            0..DRIVERS.len() + 1,
            prop::collection::vec(any::<prop::sample::Index>(), 0..6),
            0..4,
        ),
        proprietary in any::<bool>(),
    ) {
        let catalogue = whence::read(&release.whence()).expect("a release's WHENCE");
        let whole = release.laid();
        let candidates = names(&release);
        // Each module of the drivers, and one no stanza names, with names.
        let modules: BTreeMap<Name, Vec<String>> = asked
            .iter()
            .map(|(module, picks)| {
                let name = DRIVERS.get(*module).copied().unwrap_or("nothing");
                (
                    Name::new(name),
                    picks
                        .iter()
                        .map(|pick| candidates[pick.index(candidates.len())].clone())
                        .collect(),
                )
            })
            .collect();
        let admitted = if proprietary { Admitted::Proprietary } else { Admitted::Free };
        let selection = select(&catalogue, &modules, admitted);

        let free: BTreeSet<&str> = release
            .files
            .iter()
            .filter(|(_, _, free)| *free)
            .map(|(path, _, _)| path.as_str())
            .collect();
        let admits = |file: &str| proprietary || free.contains(file);
        let mut image: BTreeMap<String, Node> = selection
            .files
            .iter()
            .map(|path| (path.clone(), Node::File))
            .collect();
        for (link, written) in &selection.links {
            image.insert(link.clone(), Node::Link(written.clone()));
        }

        // Every path asked: each name, each path of the release a pattern
        // matches, each file of a stanza of the module's driver.
        let mut paths: BTreeSet<String> = BTreeSet::new();
        for (module, names) in &modules {
            for name in names {
                if name.contains(['*', '?']) {
                    let matched: Vec<&String> =
                        whole.keys().filter(|path| glob_matches(name, path)).collect();
                    prop_assert_eq!(
                        matched.is_empty(),
                        selection.unlisted.contains(name),
                        "{} is unlisted where it matches nothing",
                        name
                    );
                    paths.extend(matched.into_iter().cloned());
                } else {
                    paths.insert(name.clone());
                }
            }
            let drives = |driver: &Option<usize>| {
                driver.is_some_and(|driver| Name::new(DRIVERS[driver]) == *module)
            };
            for (path, driver, _) in &release.files {
                if drives(driver) {
                    paths.insert(path.clone());
                }
            }
            for (link, written, driver) in &release.links {
                if drives(driver) {
                    paths.extend(release.kept_through(link, written));
                }
            }
        }
        let mut wanted_files = BTreeSet::new();
        for path in &paths {
            match opened(&whole, path) {
                None => {
                    prop_assert!(selection.unlisted.contains(path), "{path} opens nothing");
                    prop_assert_eq!(opened(&image, path), None);
                }
                Some(file) if admits(&file) => {
                    prop_assert_eq!(opened(&image, path), Some(file.clone()), "{}", path);
                    wanted_files.insert(file);
                }
                Some(_) => {
                    prop_assert!(selection.withheld.contains(path), "{path} is withheld");
                }
            }
        }
        // Nothing beyond: every file is one a path opens, every link one a
        // path passes.
        prop_assert_eq!(&selection.files, &wanted_files);
        for link in selection.links.keys() {
            let passed = paths
                .iter()
                .any(|path| path == link || path.starts_with(&format!("{link}/")));
            prop_assert!(passed, "{link} is passed by no path");
        }
        // The texts are the licences' of the files, and nothing else.
        let texts: BTreeSet<String> = selection
            .files
            .iter()
            .map(|file| {
                if free.contains(file.as_str()) {
                    "LICENSES/GPL-2.0"
                } else {
                    "LICENSES/LICENCE.v"
                }
                .to_owned()
            })
            .collect();
        prop_assert_eq!(&selection.texts, &texts);
    }
}

/// Requirement: M24.15, a file of the release `WHENCE` does not list is
/// laid by nobody, whatever asks for it. Technique: error guessing -- a
/// name beside a listed one, in its directory. Oracle: the selection names
/// it unlisted and lays nothing for it.
#[test]
fn a_file_outside_whence_is_never_selected() {
    let catalogue = whence::read(
        "File: intel/ibt-0040-0041.sfi\n\
         Licence: Redistributable. See LICENCE.ibt_firmware for details.\n",
    )
    .expect("a WHENCE");
    let modules = BTreeMap::from([(
        Name::new("btintel"),
        vec![
            "intel/ibt-0040-0041.ddc".to_owned(),
            "intel/ibt-0040-0041.sfi".to_owned(),
        ],
    )]);
    let selection = select(&catalogue, &modules, Admitted::Proprietary);
    assert_eq!(
        selection.files,
        BTreeSet::from(["intel/ibt-0040-0041.sfi".to_owned()])
    );
    assert_eq!(
        selection.unlisted,
        BTreeSet::from(["intel/ibt-0040-0041.ddc".to_owned()])
    );
}

/// Requirement: M24.15, a driver that works out its file's name when it
/// runs gets what the release keeps for it (Intel's Bluetooth, measurement
/// 0365). Technique: a real input, the release's own `btusb` stanza.
/// Oracle: `WHENCE` at 20261124, which lists `intel/ibt-0180-0041.sfi`
/// under `Driver: btusb` and names it in no module's `.modinfo`.
#[test]
fn a_driver_gets_what_the_release_keeps_for_it_by_its_stanza() {
    let catalogue = whence::read(include_str!("fixtures/whence/WHENCE-20261124"))
        .expect("the release's WHENCE");
    let modules = BTreeMap::from([(Name::new("btusb"), Vec::new())]);
    let selection = select(&catalogue, &modules, Admitted::Proprietary);
    assert!(selection.files.contains("intel/ibt-0180-0041.sfi"));
    assert!(selection.unlisted.is_empty() && selection.withheld.is_empty());
    let free = select(&catalogue, &modules, Admitted::Free);
    assert!(free.files.is_empty());
    assert!(free.withheld.contains("intel/ibt-0180-0041.sfi"));
}

/// Requirement: M24.15, a link to a directory that a driver's stanza keeps
/// is laid with what the driver asks for through it (review finding 1:
/// nouveau's sixteen, which the selection named unlisted). Technique: a
/// real input, the release's own `nouveau` stanza. Oracle: `WHENCE` at
/// 20261124: `Link: nvidia/ad103 -> ad102` under `Driver: nouveau`, and
/// below `nvidia/ad102` the file `gsp/booter_load-570.144.bin` and the link
/// `gsp/gsp-570.144.bin -> ../../ga102/gsp/gsp-570.144.bin`.
#[test]
fn a_link_to_a_directory_a_stanza_keeps_is_laid_with_what_it_reaches() {
    let catalogue = whence::read(include_str!("fixtures/whence/WHENCE-20261124"))
        .expect("the release's WHENCE");
    let modules = BTreeMap::from([(Name::new("nouveau"), Vec::new())]);
    let selection = select(&catalogue, &modules, Admitted::Proprietary);
    assert!(selection.unlisted.is_empty(), "{:?}", selection.unlisted);
    assert!(selection.withheld.is_empty(), "{:?}", selection.withheld);
    for (link, target) in [
        ("nvidia/ad103", "ad102"),
        (
            "nvidia/ad102/gsp/gsp-570.144.bin",
            "../../ga102/gsp/gsp-570.144.bin",
        ),
        ("nvidia/tu117/gsp", "../tu116/gsp"),
    ] {
        assert_eq!(
            selection.links.get(link).map(String::as_str),
            Some(target),
            "{link}"
        );
    }
    for file in [
        "nvidia/ad102/gsp/booter_load-570.144.bin",
        "nvidia/ga102/gsp/gsp-570.144.bin",
    ] {
        assert!(selection.files.contains(file), "{file}");
    }
    // The sixteen links to directories, every one laid.
    let to_directories = selection
        .links
        .keys()
        .filter(|link| {
            matches!(
                catalogue.entry(link).map(whence::Entry::kind),
                Some(whence::Kind::Link { target, .. }) if catalogue.is_directory(target)
            )
        })
        .count();
    assert_eq!(to_directories, 16);
}

/// Requirement: decision 0118, under a consent that takes nothing
/// proprietary a file is taken where its licence is free, withheld where it
/// is its vendor's own terms, and set apart with why where it is not known
/// to be free -- `NOASSERTION`, an identifier not known -- for the step to
/// refuse; under the consent every one is taken (the coordinator's ruling
/// (c) on kernelfirmware2's fold). Technique: equivalence partitioning of
/// the verdicts. Oracle: the rule's words.
#[test]
fn a_file_not_known_to_be_free_is_set_apart_with_why_and_never_taken_free() {
    let catalogue = whence::read(
        "Driver: g - a driver\n\n\
         File: free.bin\n\
         Licence: GPLv2. See GPL-2.0 for details.\n\
         SPDX-License-Identifier: GPL-2.0-only\n\
         File: own.bin\n\
         Licence: Redistributable. See LICENCE.v for details.\n\
         SPDX-License-Identifier: LicenseRef-LICENCE.v\n\
         File: unasserted.bin\n\
         Licence: Unknown.\n\
         SPDX-License-Identifier: NOASSERTION\n\
         File: unheard.bin\n\
         Licence: Unheard.\n\
         SPDX-License-Identifier: Unheard-1.0\n",
    )
    .expect("a WHENCE");
    let modules = BTreeMap::from([(Name::new("g"), Vec::new())]);
    let free = select(&catalogue, &modules, Admitted::Free);
    assert_eq!(free.files, BTreeSet::from(["free.bin".to_owned()]));
    assert_eq!(free.withheld, BTreeSet::from(["own.bin".to_owned()]));
    let unknown: Vec<(&str, String)> = free
        .unknown
        .iter()
        .map(|(path, why)| (path.as_str(), why.to_string()))
        .collect();
    assert_eq!(
        unknown,
        [
            (
                "unasserted.bin",
                "NOASSERTION is not known to be free: NOASSERTION is none of the free licences \
                 atomos knows"
                    .to_owned()
            ),
            (
                "unheard.bin",
                "Unheard-1.0 is not known to be free: Unheard-1.0 is none of the free licences \
                 atomos knows"
                    .to_owned()
            ),
        ]
    );
    let all = select(&catalogue, &modules, Admitted::Proprietary);
    assert_eq!(all.files.len(), 4);
    assert!(all.withheld.is_empty() && all.unknown.is_empty());
}

/// Requirement: M24.15, what a kept link to a directory reaches is laid as
/// the driver would ask for it: a file below the target by its name through
/// the link, a link below the target followed to its file, a file the
/// consent does not admit withheld by that name, and a link below the
/// target to another directory followed in turn (review finding: it had
/// been named unlisted). Technique: boundary values, each kind of path
/// below a target. Oracle: the kernel's path walk, by hand.
#[test]
fn what_a_kept_link_to_a_directory_reaches_is_laid_path_by_path() {
    let catalogue = whence::read(
        "Driver: g - a driver\n\n\
         File: v/a/free.bin\n\
         Licence: GPLv2. See GPL-2.0 for details.\n\
         SPDX-License-Identifier: GPL-2.0-only\n\
         File: v/a/own.bin\n\
         File: v/c/far.bin\n\
         Link: v/a/near.bin -> ../c/far.bin\n\
         Link: v/a/up -> ../c\n\
         Link: v/b -> a\n\
         Licence: Redistributable. See LICENCE.v for details.\n",
    )
    .expect("a WHENCE");
    let modules = BTreeMap::from([(Name::new("g"), Vec::new())]);
    let set = |paths: &[&str]| -> BTreeSet<String> {
        paths.iter().map(|path| (*path).to_owned()).collect()
    };
    let links = |links: &[(&str, &str)]| -> BTreeMap<String, String> {
        links
            .iter()
            .map(|(link, target)| ((*link).to_owned(), (*target).to_owned()))
            .collect()
    };
    let free = select(&catalogue, &modules, Admitted::Free);
    assert_eq!(free.files, set(&["v/a/free.bin"]));
    assert_eq!(free.links, links(&[("v/b", "a")]));
    assert_eq!(
        free.withheld,
        set(&[
            "v/a/near.bin",
            "v/a/own.bin",
            "v/a/up/far.bin",
            "v/b/near.bin",
            "v/b/own.bin",
            "v/b/up/far.bin",
            "v/c/far.bin",
        ])
    );
    assert!(free.unlisted.is_empty(), "{:?}", free.unlisted);
    let all = select(&catalogue, &modules, Admitted::Proprietary);
    assert_eq!(
        all.files,
        set(&["v/a/free.bin", "v/a/own.bin", "v/c/far.bin"])
    );
    assert_eq!(
        all.links,
        links(&[
            ("v/a/near.bin", "../c/far.bin"),
            ("v/a/up", "../c"),
            ("v/b", "a"),
        ])
    );
    assert!(all.withheld.is_empty());
    assert!(all.unlisted.is_empty(), "{:?}", all.unlisted);

    // A kept link that names its own ancestor: its directory is followed
    // once, and the selection ends.
    let looping = whence::read(
        "Driver: g - a driver\n\n\
         File: d/f.bin\n\
         Link: d/x/up -> ..\n\
         Licence: Redistributable. See LICENCE.v for details.\n",
    )
    .expect("a WHENCE");
    let selection = select(&looping, &modules, Admitted::Proprietary);
    assert_eq!(selection.files, set(&["d/f.bin"]));
    assert_eq!(selection.links, links(&[("d/x/up", "..")]));
    assert!(selection.unlisted.is_empty() && selection.withheld.is_empty());
}

/// Requirement: M24.15, a module's names are read as the kernel's loader
/// reads them -- a pattern as `fnmatch` with `FNM_PATHNAME`, a path through
/// the links to directories on its way, at most so many -- and what reaches
/// no file is named unlisted. Technique: boundary values -- `*` at a `/`,
/// `?` on a `/`, a file standing where a directory would, a link to a
/// directory matched itself, a path of more links than the loader follows,
/// and a pattern of many `*` against a long name, which a matcher that
/// tries every way of splitting it would not finish (review finding: the
/// recursive matcher's cost grew with the length to the power of the
/// `*`s). Oracle: `fnmatch(3)` and the loader's rule, by hand.
#[test]
fn names_patterns_and_links_are_read_as_the_kernel_s_loader_reads_them() {
    let catalogue = whence::read(
        "File: d/x/f.bin\n\
         File: d/x/g-1.bin\n\
         File: d/x/g-2.bin\n\
         File: d/h.bin\n\
         Link: d/x/up -> ..\n\
         Link: d/cur.bin -> h.bin\n\
         File: p/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\
         File: p/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab\n\
         Licence: Redistributable. See LICENCE.d for details.\n",
    )
    .expect("a WHENCE");
    let too_far = format!("d/x{}/f.bin", "/up/x".repeat(12));
    let many_stars = format!("p/{}b", "a*".repeat(16));
    let names = [
        "d/x/g-?.bin",
        "d/x/*.bin",
        "d/*.bin",
        "d/x/u*",
        "d/x/up/x/f.bin",
        "d/h.bin/x",
        "d?h.bin",
        too_far.as_str(),
        many_stars.as_str(),
    ];
    let modules = BTreeMap::from([(
        Name::new("m"),
        names.iter().map(|name| (*name).to_owned()).collect(),
    )]);
    let selection = select(&catalogue, &modules, Admitted::Proprietary);
    let set = |paths: &[&str]| -> BTreeSet<String> {
        paths.iter().map(|path| (*path).to_owned()).collect()
    };
    assert_eq!(
        selection.files,
        set(&[
            "d/h.bin",
            "d/x/f.bin",
            "d/x/g-1.bin",
            "d/x/g-2.bin",
            "p/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab",
        ])
    );
    assert_eq!(
        selection.links,
        BTreeMap::from([
            ("d/cur.bin".to_owned(), "h.bin".to_owned()),
            ("d/x/up".to_owned(), "..".to_owned()),
        ])
    );
    assert_eq!(
        selection.unlisted,
        set(&["d/h.bin/x", "d/x/up", "d?h.bin", too_far.as_str()])
    );
    assert!(selection.withheld.is_empty());
}
