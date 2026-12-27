// SPDX-License-Identifier: Apache-2.0

//! Which of linux-firmware's files a set of kernel modules asks for, by the
//! two ways the release and the kernel name them, and nothing else:
//!
//! - **the module's own names**, the `firmware` its `.modinfo` gives
//!   (`atomos_kernel_modules::modinfo`): each a path below the firmware
//!   directory, or a pattern of one -- `ath11k/WCN6855/hw2.0/*`,
//!   `brcm/brcmfmac*-pcie.*.bin` -- whose `*` and `?` stand for any
//!   characters but `/`, and any one, as `fnmatch` reads them; and
//! - **what the release keeps for the module**: every file and link of the
//!   stanzas of [`crate::whence`] whose `Driver:` names it. A driver that
//!   works out its file's name when it runs names it in no `.modinfo` --
//!   Intel's Bluetooth asks for `intel/ibt-<hardware>-<firmware>.sfi` by
//!   what the controller says of itself, `iwlwifi` for the newest API its
//!   card and the release have in common, from the one it names down --
//!   and the release lists those files under the driver
//!   (measurement 0365: by its own names alone, Debian's 6.12 kernel would
//!   get the patches of the two oldest of Intel's Bluetooth controllers,
//!   `btintel`'s four names, and none of the other 83 files and 38 links
//!   of `btusb`'s stanza).
//!
//! A name or a file is laid as `copy-firmware.sh` would lay it: the file
//! `WHENCE` lists, the link it lists there and the file the link names,
//! or, where a link on a name's way names a directory (`nvidia/ad103`),
//! that link and the file below its target. A link to a directory that a
//! driver's stanza keeps -- nouveau's sixteen, `nvidia/ad103` to
//! `nvidia/ad102` among them -- is laid with everything `WHENCE` lists
//! below its target, each as the name through the link that the driver
//! asks for (`nvidia/ad103/gsp/booter_load-570.144.bin`), a link below the
//! target to a directory followed in turn, so that every request through it
//! finds what the whole release would give. A name that reaches a
//! directory itself reaches no file. What `WHENCE` does not list
//! is laid by nobody:
//! a name that reaches nothing is [`Selection::unlisted`], named and
//! never looked for elsewhere -- a file of the release `WHENCE` does not
//! list is no file of the selection, whatever asks for it. And what a
//! project's consent does not admit -- a file whose licence is not free,
//! where the project writes `proprietary: false` -- is
//! [`Selection::withheld`].

use std::collections::{BTreeMap, BTreeSet};

use atomos_kernel_modules::Name;

use crate::whence::{Catalogue, Entry, Kind, Licence, NotFree};

/// The most links a name passes through on its way to a file: `WHENCE`
/// chains none (a link's target is no link, `check_whence.py`), so one, or
/// one to a directory and one below it, is all a name meets.
pub const LINKS_ON_THE_WAY: usize = 8;

/// What a project's consent admits of firmware (decision 0118).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admitted {
    /// A file under a free licence alone ([`Licence::free`]): a project
    /// that writes `proprietary: false`.
    Free,
    /// Every file linux-firmware distributes: a project that writes
    /// `proprietary: true`.
    Proprietary,
}

impl Admitted {
    /// Whether a file under `licence` is admitted.
    ///
    /// # Errors
    ///
    /// Where the consent admits free files alone, [`NotFree`]: why
    /// `licence` is not free, or not known to be.
    pub fn admits(self, licence: &Licence) -> Result<(), NotFree> {
        match self {
            Self::Free => licence.free(),
            Self::Proprietary => Ok(()),
        }
    }
}

/// What a set of modules asks to be laid.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Selection {
    /// The files, by their paths below the tree.
    pub files: BTreeSet<String>,
    /// The links, each with its target as `WHENCE` writes it.
    pub links: BTreeMap<String, String>,
    /// The licence texts the files are under, each its path in the
    /// release (`LICENSES/LICENCE.iwlwifi_firmware`).
    pub texts: BTreeSet<String>,
    /// The names, or patterns, a module asks for that `WHENCE` lists
    /// nothing at.
    pub unlisted: BTreeSet<String>,
    /// The paths asked for whose file the consent does not admit: a
    /// vendor's own terms ([`NotFree::known`]).
    pub withheld: BTreeSet<String>,
    /// The paths asked for whose file is not known to be free, each with
    /// why: what a consent that takes nothing proprietary cannot judge,
    /// which refuses the build.
    pub unknown: BTreeMap<String, NotFree>,
}

/// What `modules` -- each carried module with the firmware its `.modinfo`
/// names -- ask of `catalogue`, as far as `admitted` lets them.
#[must_use]
pub fn select(
    catalogue: &Catalogue,
    modules: &BTreeMap<Name, Vec<String>>,
    admitted: Admitted,
) -> Selection {
    let mut selection = Selection::default();
    for (module, names) in modules {
        for name in names {
            let paths = matching(catalogue, name);
            if paths.is_empty() {
                selection.unlisted.insert(name.clone());
            }
            for path in paths {
                lay(catalogue, &path, admitted, &mut selection);
            }
        }
        let kept: Vec<String> = catalogue.driven(module).map(str::to_owned).collect();
        for path in kept {
            keep(
                catalogue,
                &path,
                (admitted, &mut selection),
                &mut BTreeSet::new(),
            );
        }
    }
    selection
}

/// The paths `name` asks for: itself, or every path `WHENCE` lists that the
/// pattern it is matches. None where it is a pattern that matches none;
/// itself where it is a path, listed or not -- [`reach`] says.
fn matching(catalogue: &Catalogue, name: &str) -> Vec<String> {
    if !name.contains(['*', '?']) {
        return if matches!(
            reach(catalogue, name, &mut Vec::new()),
            Some(Reached::File(_))
        ) {
            vec![name.to_owned()]
        } else {
            Vec::new()
        };
    }
    catalogue
        .entries()
        .map(|(path, _)| path)
        .filter(|path| matches(name, path))
        .map(str::to_owned)
        .collect()
}

/// Whether `pattern` matches `path` as `fnmatch` with `FNM_PATHNAME` reads
/// one: `*` any characters but `/`, `?` any one but `/`, anything else
/// itself -- so part by part, the two of as many parts.
fn matches(pattern: &str, path: &str) -> bool {
    pattern.split('/').count() == path.split('/').count()
        && pattern
            .split('/')
            .zip(path.split('/'))
            .all(|(wanted, part)| part_matches(wanted.as_bytes(), part.as_bytes()))
}

/// Whether `part`, one part of a path, matches `pattern`, one part of a
/// pattern: the last `*` met takes one character more wherever what
/// follows it fails, which no earlier `*` could do better -- linear in
/// each, whatever the pattern holds.
fn part_matches(pattern: &[u8], part: &[u8]) -> bool {
    let (mut at, mut on) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while on < part.len() {
        match pattern.get(at) {
            Some(b'*') => {
                star = Some((at, on));
                at += 1;
            }
            Some(&wanted) if wanted == b'?' || wanted == part[on] => {
                at += 1;
                on += 1;
            }
            _ => match star {
                Some((star_at, star_on)) => {
                    at = star_at + 1;
                    on = star_on + 1;
                    star = Some((star_at, on));
                }
                None => return false,
            },
        }
    }
    pattern[at.min(pattern.len())..]
        .iter()
        .all(|byte| *byte == b'*')
}

/// Lay what a driver's stanza keeps at `path`: a file, or a link to one, as
/// a name is laid ([`lay`]); a link to a directory with every path `WHENCE`
/// lists below the directory, each named through the link and kept in turn
/// -- a link below it to another directory followed too, each directory
/// once (`expanded`), so that a link that names its own ancestor ends.
fn keep(
    catalogue: &Catalogue,
    path: &str,
    (admitted, selection): (Admitted, &mut Selection),
    expanded: &mut BTreeSet<String>,
) {
    let Some(Reached::Directory(directory)) = reach(catalogue, path, &mut Vec::new()) else {
        lay(catalogue, path, admitted, selection);
        return;
    };
    if expanded.insert(directory.clone()) {
        for below in catalogue.below(&directory) {
            keep(
                catalogue,
                &format!("{path}/{below}"),
                (admitted, &mut *selection),
                expanded,
            );
        }
    }
}

/// Lay what `path` reaches into `selection`, where `admitted` admits its
/// file: the file, its licence's texts and every link on the way; else
/// name it withheld.
fn lay(catalogue: &Catalogue, path: &str, admitted: Admitted, selection: &mut Selection) {
    let mut links = Vec::new();
    let Some(Reached::File(file)) = reach(catalogue, path, &mut links) else {
        selection.unlisted.insert(path.to_owned());
        return;
    };
    // A file with no licence is withheld like one its licence does not
    // admit: `WHENCE` as read gives every listed file one.
    let licence = catalogue
        .entry(&file)
        .and_then(|entry| catalogue.licence(entry));
    match licence.map(|licence| (licence, admitted.admits(licence))) {
        Some((licence, Ok(()))) => {
            selection.texts.extend(licence.texts.iter().cloned());
            selection.links.extend(links);
            selection.files.insert(file);
        }
        Some((_, Err(why))) if !why.known() => {
            selection.unknown.insert(path.to_owned(), why);
        }
        _ => {
            selection.withheld.insert(path.to_owned());
        }
    }
}

/// What a name reaches in `catalogue`.
enum Reached {
    /// A file, by its path.
    File(String),
    /// A directory of what it lists, by its path.
    Directory(String),
}

/// The file or the directory `name` reaches in `catalogue`, with every link
/// it passes on the way pushed onto `links`, each with its target as
/// `WHENCE` writes it; none where `WHENCE` lists nothing there.
fn reach(catalogue: &Catalogue, name: &str, links: &mut Vec<(String, String)>) -> Option<Reached> {
    let mut path = name.to_owned();
    for _ in 0..=LINKS_ON_THE_WAY {
        match catalogue.entry(&path).map(Entry::kind) {
            Some(Kind::File) => return Some(Reached::File(path)),
            Some(Kind::Link { target, written }) => {
                let link = std::mem::replace(&mut path, target.clone());
                links.push((link, written.clone()));
            }
            None if catalogue.is_directory(&path) => return Some(Reached::Directory(path)),
            None => {
                // A link to a directory on the way: the longest part of the
                // path `WHENCE` lists as a link.
                let (link, (target, written), rest) =
                    path.match_indices('/').rev().find_map(|(at, _)| {
                        match catalogue.entry(&path[..at])?.kind() {
                            Kind::Link { target, written } => Some((
                                path[..at].to_owned(),
                                (target.clone(), written.clone()),
                                path[at + 1..].to_owned(),
                            )),
                            Kind::File => None,
                        }
                    })?;
                links.push((link, written));
                path = format!("{target}/{rest}");
            }
        }
    }
    None
}
