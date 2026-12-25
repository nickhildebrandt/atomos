// SPDX-License-Identifier: Apache-2.0

//! The range of subordinate ids the package path's sandbox maps, and
//! whether this machine can map it: dpkg's alone, which leaves with it at the
//! exit's stage B5 (roadmap M24.29); a recipe maps the builder's own id
//! ([`super::own`]).
//!
//! Decision 0055 and §15's fourth exception: the sandbox's user namespace
//! maps the person building to root and the range `/etc/subuid` and
//! `/etc/subgid` give them to every other id an image can have, through the
//! set-user-ID `newuidmap` and `newgidmap`. So dpkg and the maintainer
//! scripts meet real ids, and the kernel answers for them. What that needs is
//! asked here, before anything is written out: the two programs where the
//! distribution installs them, and a process the kernel lets them work for
//! -- one without `no_new_privs`, under which a set-user-ID program runs
//! without its privilege. The range itself is the two programs' to judge
//! (build-host #9, M15.54): they read the files and, from shadow 4.9 on, a
//! directory's ranges through NSS (`subid:`), which these files do not
//! show. So atomos reads the files only to choose a range -- the first of
//! the user's lines with [`MAPPED`] ids or more, else the conventional one
//! from [`CONVENTIONAL`] -- and where the programs refuse it, what the
//! files say is said with their verdict ([`Unlisted`]).

use std::path::Path;

/// The program that writes the user ids of another process's namespace, at
/// the place Debian, Ubuntu and Fedora install it: never looked for along
/// `PATH` (§15's fourth exception).
pub(super) const NEWUIDMAP: &str = "/usr/bin/newuidmap";

/// The same for the group ids.
pub(super) const NEWGIDMAP: &str = "/usr/bin/newgidmap";

/// Where the ranges of user ids are given out.
const SUBUID: &str = "/etc/subuid";

/// Where the ranges of group ids are given out.
const SUBGID: &str = "/etc/subgid";

/// How many ids the namespace maps besides root: 1 to 65,535, every id a
/// Debian package or an account of an image has -- `nobody`'s 65,534
/// included.
pub(super) const MAPPED: u32 = 65_535;

/// Why this machine cannot map the sandbox's ids, each with the way to make
/// it able to.
#[derive(Debug, thiserror::Error)]
pub enum Unready {
    /// `no_new_privs` is set: the set-user-ID helpers run without their
    /// privilege, and the kernel refuses what they write.
    #[error(
        "no_new_privs is set on this process, and under it the set-user-ID {NEWUIDMAP} and \
         {NEWGIDMAP} cannot map the sandbox's subordinate ids (decision 0055). A step that \
         installs packages runs in that sandbox, so a build here finishes only where every \
         such step is in the cache. Build from a process without no_new_privs -- a login \
         shell, a systemd service, a container or CI job run without `no-new-privileges` -- \
         or on a machine whose cache already holds the steps"
    )]
    NoNewPrivileges,

    /// One of the two helpers is not where the distribution installs it.
    #[error(
        "{program} is not installed, and it maps the sandbox's subordinate ids (§15's fourth \
         exception). Debian and Ubuntu have it in the `uidmap` package, Fedora in \
         `shadow-utils`"
    )]
    Missing {
        /// Which, by its path.
        program: &'static str,
    },
}

/// Where the range asked for starts where the files list none for this
/// user: the start Debian's `useradd` gives the first user's range
/// (`SUB_UID_MIN` of login.defs(5)).
pub(super) const CONVENTIONAL: u32 = 100_000;

/// What a file says of this user where it lists no range the sandbox can
/// take: said beside the programs' verdict where they refuse the range
/// asked for instead, the conventional one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum Unlisted {
    /// This user has no line of one kind.
    #[error(
        "{file} gives this user no range of ids, and the sandbox maps {MAPPED} of them besides \
         the user's own. As root: `usermod --add-subuids 100000-165535 --add-subgids \
         100000-165535 <user>`"
    )]
    NoRange {
        /// The file, `/etc/subuid` or `/etc/subgid`.
        file: &'static str,
    },

    /// This user's largest range of one kind is too small for every id an
    /// image can have.
    #[error(
        "{file} gives this user {count} ids from {first} at most, and the sandbox maps {MAPPED}: \
         every id a Debian package or an account can give a file. As root, give the user a \
         range of 65536: `usermod --add-subuids 100000-165535 --add-subgids 100000-165535 \
         <user>`, with a start no other user's range covers"
    )]
    TooFew {
        /// The file, `/etc/subuid` or `/etc/subgid`.
        file: &'static str,
        /// Where the largest range starts.
        first: u32,
        /// How many ids it has.
        count: u32,
    },
}

/// One kind of id's mapping: the person building's own id, which is root
/// inside, and where the range that is everybody else starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Range {
    own: u32,
    first: u32,
    /// What the file says where it lists no range that fits, and the
    /// conventional one is asked for.
    unlisted: Option<Unlisted>,
}

impl Range {
    /// The mapping as `newuidmap` and `newgidmap` take it, after the process:
    /// inside, outside and how many, twice. Root inside is the person
    /// building, so that every file the image gives root is theirs on the
    /// build machine and the build reads the result back; every other id is
    /// one of the range the distribution set aside for them.
    #[must_use]
    pub(super) fn arguments(self) -> [String; 6] {
        [
            "0".to_owned(),
            self.own.to_string(),
            "1".to_owned(),
            "1".to_owned(),
            self.first.to_string(),
            MAPPED.to_string(),
        ]
    }

    /// What the file says where it lists no range that fits.
    #[must_use]
    pub(super) fn unlisted(self) -> Option<Unlisted> {
        self.unlisted
    }
}

/// Both mappings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Ranges {
    uid: Range,
    gid: Range,
}

impl Ranges {
    /// The user ids'.
    #[must_use]
    pub(super) fn uid(self) -> Range {
        self.uid
    }

    /// The group ids'.
    #[must_use]
    pub(super) fn gid(self) -> Range {
        self.gid
    }
}

/// Whether this process can map the sandbox's ids, and the ranges it maps.
///
/// Asked of the calling thread, since `no_new_privs` is a thread's: a build
/// starts its sandbox from the thread that asks.
///
/// # Errors
///
/// [`Unready`], naming what is missing and how to get it.
pub(super) fn ready() -> Result<Ranges, Unready> {
    let read = |path: &str| std::fs::read_to_string(path).ok();
    let uid = atomos_syscall::process::getuid().as_raw();
    let passwd = read("/etc/passwd");
    let name = passwd.as_deref().and_then(|passwd| name_of(passwd, uid));
    judged(
        atomos_syscall::thread::no_new_privs().unwrap_or(false),
        |program| Path::new(program).is_file(),
        [read(SUBUID).as_deref(), read(SUBGID).as_deref()],
        (uid, atomos_syscall::process::getgid().as_raw(), name),
    )
}

/// [`ready`], from what the machine said: whether `no_new_privs` is set,
/// whether a program is installed, the two files' contents where they could
/// be read, and who is building -- their user id, group id and name.
fn judged(
    no_new_privs: bool,
    installed: impl Fn(&str) -> bool,
    [for_users, for_groups]: [Option<&str>; 2],
    (uid, gid, name): (u32, u32, Option<&str>),
) -> Result<Ranges, Unready> {
    if no_new_privs {
        return Err(Unready::NoNewPrivileges);
    }
    if let Some(program) = [NEWUIDMAP, NEWGIDMAP]
        .into_iter()
        .find(|program| !installed(program))
    {
        return Err(Unready::Missing { program });
    }
    let range = |own, file, contents| {
        let (first, unlisted) = match range_in(file, contents, uid, name) {
            Ok(first) => (first, None),
            Err(unlisted) => (CONVENTIONAL, Some(unlisted)),
        };
        Range {
            own,
            first,
            unlisted,
        }
    };
    Ok(Ranges {
        uid: range(uid, SUBUID, for_users),
        gid: range(gid, SUBGID, for_groups),
    })
}

/// Where this user's range starts in one of the two files: the first of
/// their lines with [`MAPPED`] ids or more. A line is `<user>:<first>:<count>`,
/// the user by name or by number; what is not such a line is no range.
///
/// Both files name the user, by their user id where by number: shadow's
/// `newgidmap` reads `/etc/subgid` so too.
fn range_in(
    file: &'static str,
    contents: Option<&str>,
    uid: u32,
    name: Option<&str>,
) -> Result<u32, Unlisted> {
    let number = uid.to_string();
    let mut largest: Option<(u32, u32)> = None;
    for line in contents.unwrap_or_default().lines() {
        let mut fields = line.trim().split(':');
        let (Some(who), Some(first), Some(count), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if who != number && Some(who) != name {
            continue;
        }
        let (Ok(first), Ok(count)) = (first.parse::<u32>(), count.parse::<u32>()) else {
            continue;
        };
        if count >= MAPPED {
            return Ok(first);
        }
        if largest.is_none_or(|(_, most)| count > most) {
            largest = Some((first, count));
        }
    }
    Err(match largest {
        Some((first, count)) => Unlisted::TooFew { file, first, count },
        None => Unlisted::NoRange { file },
    })
}

/// A user's name, by their id, in `/etc/passwd`'s contents: the first
/// entry of passwd(5) with that id.
fn name_of(passwd: &str, uid: u32) -> Option<&str> {
    atomos_accounts::passwd::entries(passwd)
        .find(|entry| entry.uid == uid)
        .map(|entry| entry.name)
}

#[cfg(test)]
mod tests {
    use super::{CONVENTIONAL, MAPPED, NEWGIDMAP, NEWUIDMAP, Unlisted, Unready, judged, name_of};

    /// Judged with both programs there and nobody's `no_new_privs`.
    fn with(for_users: Option<&str>, for_groups: Option<&str>) -> Result<super::Ranges, Unready> {
        judged(
            false,
            |_| true,
            [for_users, for_groups],
            (1000, 1001, Some("builder")),
        )
    }

    /// Verifies: REQ-PERM-41. Technique: partition. Oracle: specification (root the builder,
    /// then 65535 ids of the range).
    #[test]
    fn a_range_by_name_or_by_number_is_mapped_after_the_builder_s_own_id() {
        let ranges = with(
            Some("other:200000:65536\nbuilder:100000:65536\n"),
            Some("1000:300000:70000\n"),
        )
        .expect("ready");
        assert_eq!(
            ranges.uid().arguments(),
            ["0", "1000", "1", "1", "100000", "65535"]
        );
        assert_eq!(
            ranges.gid().arguments(),
            ["0", "1001", "1", "1", "300000", "65535"]
        );
    }

    /// Verifies: REQ-PERM-41. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_first_range_large_enough_is_taken_and_a_line_that_is_none_is_passed_over() {
        let ranges = with(
            Some("builder:5000:10\nbuilder:x:65536\nbuilder:1:2:3\n\nbuilder:400000:65535\n"),
            Some("builder:100000:65536\n"),
        )
        .expect("ready");
        assert_eq!(ranges.uid().arguments()[4], "400000");
    }

    /// Requirement: `newuidmap`'s verdict is the one that counts for the
    /// range, the files only choose one (M15.54, build-host #9).
    /// Technique: partition -- no line, a file not read, too few ids.
    /// Oracle: shadow's newuidmap(1) maps what /etc/subuid or NSS's
    /// `subid:` grants, which the files alone do not show; Debian's
    /// login.defs(5) `SUB_UID_MIN` 100000.
    #[test]
    fn no_range_and_too_small_a_range_ask_for_the_conventional_one_and_keep_what_the_file_said() {
        let none = with(Some("other:100000:65536\n"), None).expect("asked for");
        assert_eq!(none.uid().arguments()[4], CONVENTIONAL.to_string());
        let said = none.uid().unlisted().expect("said");
        assert!(
            matches!(said, Unlisted::NoRange { file } if file == "/etc/subuid"),
            "{said}"
        );
        assert!(said.to_string().contains("usermod --add-subuids"), "{said}");
        // A file that could not be read gives no range either.
        let unread = none.gid().unlisted().expect("said");
        assert!(
            matches!(unread, Unlisted::NoRange { file } if file == "/etc/subgid"),
            "{unread}"
        );
        let few = with(
            Some("builder:100000:1000\nbuilder:200000:4000\nbuilder:300000:10\n"),
            Some("builder:100000:65536\n"),
        )
        .expect("asked for");
        assert_eq!(few.uid().arguments()[4], CONVENTIONAL.to_string());
        let said = few.uid().unlisted().expect("said");
        assert!(
            matches!(
                said,
                Unlisted::TooFew {
                    first: 200_000,
                    count: 4000,
                    ..
                }
            ),
            "{said}"
        );
        assert!(said.to_string().contains(&MAPPED.to_string()), "{said}");
        assert_eq!(few.gid().unlisted(), None);
    }

    #[test]
    fn no_new_privs_and_a_helper_not_installed_are_refused_first() {
        let nnp = judged(
            true,
            |_| true,
            [Some("builder:1:65536"), Some("builder:1:65536")],
            (1000, 1000, Some("builder")),
        )
        .expect_err("refused");
        assert!(
            matches!(nnp, Unready::NoNewPrivileges),
            "{}",
            atomos_error::said(&nnp)
        );
        assert!(
            nnp.to_string().contains("no-new-privileges"),
            "{}",
            atomos_error::said(&nnp)
        );
        for missing in [NEWUIDMAP, NEWGIDMAP] {
            let error = judged(
                false,
                |program| program != missing,
                [Some("builder:1:65536"), Some("builder:1:65536")],
                (1000, 1000, Some("builder")),
            )
            .expect_err("refused");
            assert!(
                matches!(error, Unready::Missing { program } if program == missing),
                "{}",
                atomos_error::said(&error)
            );
            assert!(
                error.to_string().contains("`uidmap` package"),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn a_user_s_name_is_read_by_their_id() {
        let passwd = "root:x:0:0::/root:/bin/sh\nbuilder:x:1000:1000::/home/b:/bin/sh\n";
        assert_eq!(name_of(passwd, 1000), Some("builder"));
        assert_eq!(name_of(passwd, 1001), None);
    }

    #[test]
    fn this_machine_is_judged_as_it_is() {
        // Whatever this machine says, it says one of these, and the caller's
        // ranges when it says it is ready.
        match super::ready() {
            Ok(ranges) => {
                assert_eq!(
                    ranges.uid().arguments()[1],
                    atomos_syscall::process::getuid().as_raw().to_string()
                );
            }
            Err(Unready::NoNewPrivileges | Unready::Missing { .. }) => {}
        }
    }
}
