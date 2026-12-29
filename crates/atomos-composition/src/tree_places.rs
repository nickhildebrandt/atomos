// SPDX-License-Identifier: Apache-2.0

//! What the realisers of files, directories and links share (decision 0275
//! points 1 and 2; roadmap M3.139), in a module of its own that reaches no
//! realiser, so that each keeps its own epoch:
//!
//! - an entry's owner as the accounts' owner gave its identifiers, read
//!   through the view (`account:<name>`, `group:<name>`, never the whole
//!   of passwd): `root`'s are 0 by definition and read nothing;
//! - **the places another kind keeps** ([`kept`]): a directory whose every
//!   file its reader takes as one of a kind's -- a unit, a drop-in, a
//!   kernel parameter, a tmpfiles line -- or a file an aggregate's owner
//!   composes from contributions. A file or a link of these kinds there is
//!   refused, naming the kind to declare instead (Q-099; the primitivesplan
//!   study's §2.10, review B1): its content would be one of that kind's
//!   that no resource of the kind states, past the realiser that holds the
//!   kind's standard. The table reads the lists the image's tree and the
//!   configuration read -- systemd's directories and the kernel's
//!   (`atomos-objects`) -- so that the realisers, the tree and a person's
//!   copy are refused by one answer.

use atomos_objects::{
    Aggregate, DropInTarget, GENERATOR_DIRECTORIES, KernelDirectory, NormalPath,
    PRESET_DIRECTORIES, SHUTDOWN_AND_SLEEP_DIRECTORIES, UNIT_DIRECTORIES,
    leads_into_systemd_s_directories,
};

use crate::node::ResourceKind;
use crate::realise::{Refusal, View};
use crate::resource::Owner;

/// The identifiers of `owner`: `root`'s, 0, by definition, and any other
/// account's and group's as the accounts' owner gave them, each read
/// through `view` alone.
///
/// # Errors
///
/// [`Refusal::Unmet`] for an account or a group the composition does not
/// have, naming it and `path`.
pub(crate) fn identifiers(
    owner: &Owner,
    path: &NormalPath,
    view: &mut dyn View,
) -> Result<(u32, u32), Refusal> {
    let uid = if owner.user.text() == "root" {
        0
    } else {
        view.account(&owner.user)
            .ok_or_else(|| {
                Refusal::Unmet(format!(
                    "{path} is owned by the account {}, which the composition does not have",
                    owner.user
                ))
            })?
            .uid
    };
    let gid = if owner.group.text() == "root" {
        0
    } else {
        view.group(&owner.group).ok_or_else(|| {
            Refusal::Unmet(format!(
                "{path} belongs to the group {}, which the composition does not have",
                owner.group
            ))
        })?
    };
    Ok((uid, gid))
}

/// What is declared instead of a file or a link in a place another kind
/// keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Instead {
    /// A resource of one of these kinds, whose realiser writes the place.
    Kinds(&'static [ResourceKind]),
    /// A contribution to the aggregate, whose owner composes the place.
    Contribution(Aggregate),
    /// Nothing atomos offers: said why.
    Nothing(&'static str),
}

/// A place another kind keeps, and what is declared instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Kept {
    /// The place, as a refusal names it.
    pub(crate) place: &'static str,
    /// What is declared instead.
    pub(crate) instead: Instead,
    /// Whether the place lies above what is kept rather than in it: a file
    /// or a link there decides what is read below it, a directory there
    /// does not.
    pub(crate) above: bool,
}

/// The directories systemd-tmpfiles reads lines from (tmpfiles.d(5)),
/// `/run` aside, which no image carries; in merged `/usr`'s one spelling.
const TMPFILES_DIRECTORIES: [&str; 3] = [
    "/etc/tmpfiles.d",
    "/usr/local/lib/tmpfiles.d",
    "/usr/lib/tmpfiles.d",
];

/// The directories Linux-PAM reads a service's stack from (pam.d(5)).
const PAM_DIRECTORIES: [&str; 2] = ["/etc/pam.d", "/usr/lib/pam.d"];

/// The files of the accounts' databases, which their owner composes.
const ACCOUNT_FILES: [&str; 4] = ["/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow"];

/// Whether `path` is `directory` or in it.
fn under(path: &str, directory: &str) -> bool {
    path.strip_prefix(directory)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether `path` is in, or is, one of `directories` -- each as merged
/// `/usr` spells it, the one spelling of a [`NormalPath`].
fn in_any(path: &str, directories: &[&str]) -> bool {
    directories.iter().any(|directory| {
        NormalPath::read(directory).is_ok_and(|directory| under(path, directory.text()))
    })
}

/// The place another kind keeps that a file or a link at `path` would be
/// in, and what is declared instead; none where the path is free to a file
/// of its own.
pub(crate) fn kept(path: &NormalPath) -> Option<Kept> {
    let text = path.text();
    let kept = |place, instead| {
        Some(Kept {
            place,
            instead,
            above: false,
        })
    };
    if in_any(text, UNIT_DIRECTORIES) {
        return kept(
            "a directory systemd reads units from",
            Instead::Kinds(&[
                ResourceKind::Unit,
                ResourceKind::DropIn,
                ResourceKind::Enablement,
            ]),
        );
    }
    if in_any(text, PRESET_DIRECTORIES) {
        return kept(
            "a directory systemd reads presets from",
            Instead::Kinds(&[ResourceKind::Enablement]),
        );
    }
    if in_any(text, GENERATOR_DIRECTORIES) || in_any(text, SHUTDOWN_AND_SLEEP_DIRECTORIES) {
        return kept(
            "a directory systemd runs programs from, as root and outside every unit",
            Instead::Kinds(&[ResourceKind::Unit]),
        );
    }
    if let Some(directory) = KernelDirectory::holding(text) {
        return kept(
            "a directory the kernel is set by at boot, or a file linked into one",
            Instead::Kinds(match directory {
                KernelDirectory::Sysctl => &[ResourceKind::Sysctl],
                KernelDirectory::ModulesLoad | KernelDirectory::Modprobe => {
                    &[ResourceKind::KernelModule]
                }
            }),
        );
    }
    if leads_into_systemd_s_directories(text) || KernelDirectory::decides(text) {
        return Some(Kept {
            place: "a place above a directory systemd or the kernel reads",
            instead: Instead::Nothing(
                "a file or a link there decides what is read below it; put it somewhere of its \
                 own",
            ),
            above: true,
        });
    }
    if in_a_drop_in_directory(text) {
        return kept(
            "a drop-in directory of a systemd daemon's configuration or of a udev link file",
            Instead::Kinds(&[ResourceKind::DropIn]),
        );
    }
    if in_any(text, &TMPFILES_DIRECTORIES) {
        return kept(
            "a directory systemd-tmpfiles reads lines from",
            Instead::Kinds(&[ResourceKind::Tmpfiles]),
        );
    }
    if in_any(text, &PAM_DIRECTORIES) {
        return kept(
            "a directory Linux-PAM reads a service's stack from",
            Instead::Contribution(Aggregate::Pam),
        );
    }
    if text == "/etc/nsswitch.conf" {
        return kept(
            "the name service switch's file",
            Instead::Contribution(Aggregate::Nsswitch),
        );
    }
    if ACCOUNT_FILES.contains(&text) {
        return kept(
            "the accounts' databases",
            Instead::Kinds(&[ResourceKind::Account, ResourceKind::Group]),
        );
    }
    if under(text, "/etc/sudoers") || under(text, "/etc/sudoers.d") {
        return kept(
            "sudo's rules",
            Instead::Nothing(
                "sudo never comes (Q-364): becoming root is run0, for the project's \
                 administrators alone",
            ),
        );
    }
    None
}

/// The directories systemd's own configuration is read from, merged
/// `/usr`'s spelling, `/run` aside (systemd.syntax(7), "Configuration
/// Directories and Precedence"): a drop-in directory written below
/// `/etc/systemd/` is read below each of them as well.
const SYSTEMD_CONFIGURATION: [&str; 3] =
    [ETC_SYSTEMD, "/usr/local/lib/systemd/", "/usr/lib/systemd/"];

/// Where the drop-in realiser writes a daemon's or a link file's drop-ins
/// ([`DropInTarget::directory`]), the first of [`SYSTEMD_CONFIGURATION`].
const ETC_SYSTEMD: &str = "/etc/systemd/";

/// Whether `text` is, or is in, the drop-in directory of a systemd daemon's
/// configuration (`journald.conf.d`) or of a udev link file
/// (`99-default.link.d`), in any directory systemd reads it from: the
/// places the drop-in realiser writes ([`DropInTarget::directory`]), read
/// by the drop-in's own type, so that a directory the realiser writes is
/// kept by the one answer that says where it writes it. A unit's drop-in
/// directory is in a directory of units, kept above.
fn in_a_drop_in_directory(text: &str) -> bool {
    text.match_indices('/')
        .map(|(at, _)| at)
        .chain([text.len()])
        .filter_map(|end| text.get(..end))
        .any(|directory| {
            let target = directory
                .rsplit('/')
                .next()
                .and_then(|name| name.strip_suffix(".d"))
                .and_then(|name| DropInTarget::read(name).ok());
            let Some(target @ (DropInTarget::Daemon(_) | DropInTarget::UdevLink(_))) = target
            else {
                return false;
            };
            // The realiser writes below `/etc/systemd/`; systemd reads the
            // same place below each of its directories.
            let own = target.directory();
            SYSTEMD_CONFIGURATION
                .iter()
                .any(|prefix| own.text().replacen(ETC_SYSTEMD, prefix, 1) == directory)
        })
}

/// The refusal of a `kind`'s entry at `path`, in `kept`: what is declared
/// instead, by its kind's word.
pub(crate) fn refused(kind: ResourceKind, path: &NormalPath, kept: Kept) -> Refusal {
    let instead = match kept.instead {
        Instead::Kinds(kinds) => format!(
            "declare it as a resource of the kind {}, whose realiser writes it",
            kinds
                .iter()
                .map(|kind| kind.word())
                .collect::<Vec<_>>()
                .join(" or ")
        ),
        Instead::Contribution(aggregate) => {
            format!("contribute to the aggregate {aggregate}, whose owner composes it")
        }
        Instead::Nothing(why) => why.to_owned(),
    };
    Refusal::Unmet(format!(
        "a {} at {path} lies in {}, which another kind keeps: {instead}",
        kind.word(),
        kept.place
    ))
}

#[cfg(test)]
mod tests {
    use atomos_objects::NormalPath;

    use super::{
        ACCOUNT_FILES, GENERATOR_DIRECTORIES, PAM_DIRECTORIES, PRESET_DIRECTORIES,
        SHUTDOWN_AND_SLEEP_DIRECTORIES, TMPFILES_DIRECTORIES, UNIT_DIRECTORIES, kept,
    };

    /// Verifies: REQ-RESOURCE-81. Technique: exhaustive -- every directory
    /// and file of the tables the places are judged by. Oracle: each is a
    /// path in its one spelling, so that none is passed over unread (a
    /// table entry that does not read would keep nothing), and each is
    /// kept, in it rather than above it.
    #[test]
    fn every_place_of_the_tables_reads_and_is_kept() {
        for place in UNIT_DIRECTORIES
            .iter()
            .chain(PRESET_DIRECTORIES)
            .chain(GENERATOR_DIRECTORIES)
            .chain(SHUTDOWN_AND_SLEEP_DIRECTORIES)
            .chain(&TMPFILES_DIRECTORIES)
            .chain(&PAM_DIRECTORIES)
            .chain(&ACCOUNT_FILES)
        {
            let path = NormalPath::read(place)
                .unwrap_or_else(|error| panic!("{place}: {}", atomos_error::said(&error)));
            let held = kept(&path).unwrap_or_else(|| panic!("{place} is kept by nothing"));
            assert!(!held.above, "{place}");
        }
    }
}
