// SPDX-License-Identifier: Apache-2.0

//! What the machine's ZFS holds, said on its console after each summary
//! (docs/boot/testd.md, "What its pools hold"): every dataset, snapshot and
//! bookmark with its GUID, the transaction group it was made in and how
//! many holds it has, and every hold on a snapshot that has one -- what a
//! run that failed keeps, in the
//! machine's serial line beside its journal, to say what its backups were
//! (Q-454). A machine without ZFS says nothing of it.

use std::time::Duration;

/// The device a machine with ZFS has -- in the daemon's own tests, one no
/// machine has, so that a test never lists the pools of the machine it runs
/// on.
#[cfg(not(test))]
const DEVICE: &str = "/dev/zfs";
#[cfg(test)]
const DEVICE: &str = "/nonexistent/dev/zfs";

/// How long each listing is given: a pool of a test's machine lists in well
/// under a second.
const PATIENCE: Duration = Duration::from_secs(30);

/// What every line said of the pools begins with.
const SAID: &str = "ZFS ";

/// Say what the machine's pools hold, after `after`, by `say`: nothing
/// where it has no ZFS.
pub(crate) fn said(after: &str, say: &dyn Fn(&str)) {
    let present = std::path::Path::new(DEVICE).exists();
    let said = lines(present, after, listed)
        .iter()
        .fold(String::new(), |said, line| said + line + "\n");
    // Said whole, under one lock of the transcript; nothing said at all is
    // no line, not an empty one.
    if !said.is_empty() {
        say(&said);
    }
}

/// What `argv` printed, where it ended well; why not, where it did not:
/// how what the machine holds is asked of its own commands, the pools' and
/// the sockets' ([`crate::sockets`]).
pub(crate) fn listed(argv: &[&str]) -> Result<String, String> {
    let ran = crate::answer::output_within(argv, PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("{}: {}", ran.status(), ran.complained().trim()))
    }
}

/// The lines said of the pools after `after`, where the machine has ZFS
/// (`present`), each listing `run` -- a dataset, snapshot or bookmark a
/// line, by its name, GUID, transaction group and holds (`-` but of a
/// snapshot), and a hold a line, by its snapshot, tag and time, asked of the
/// snapshots held alone, in the same moment's listing -- and a listing that
/// could not be read said with why.
fn lines(
    present: bool,
    after: &str,
    run: impl Fn(&[&str]) -> Result<String, String>,
) -> Vec<String> {
    if !present {
        return Vec::new();
    }
    let mut lines = vec![format!("{SAID}after {after}")];
    let listing = [
        "zfs",
        "list",
        "-H",
        "-p",
        "-t",
        "all",
        "-o",
        "name,guid,createtxg,userrefs",
    ];
    let listed = match run(&listing) {
        Ok(listed) => listed,
        Err(why) => {
            lines.push(format!("{SAID}list could not be read: {why}"));
            return lines;
        }
    };
    lines.extend(listed.lines().map(|line| format!("{SAID}list\t{line}")));
    let snapshots: Vec<&str> = listed
        .lines()
        .filter_map(|line| {
            let mut columns = line.split('\t');
            let name = columns.next()?;
            let holds = columns.nth(2)?;
            (name.contains('@') && !matches!(holds, "0" | "-")).then_some(name)
        })
        .collect();
    if snapshots.is_empty() {
        return lines;
    }
    let holds: Vec<&str> = ["zfs", "holds", "-H", "-p"]
        .into_iter()
        .chain(snapshots)
        .collect();
    match run(&holds) {
        Ok(held) => lines.extend(held.lines().map(|line| format!("{SAID}holds\t{line}"))),
        Err(why) => lines.push(format!("{SAID}holds could not be read: {why}")),
    }
    lines
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::{lines, listed, said};

    /// What a pool of a hub lists: a dataset, a snapshot held, one not, and
    /// a bookmark.
    const LISTED: &str = "backups\t11\t1\t-\n\
                          backups/files@atomos-20261222T183000Z\t22\t40\t1\n\
                          backups/files@atomos-20261222T190000Z\t33\t50\t0\n\
                          backups/files#atomos-20261222T183000Z\t22\t40\t-\n";

    #[test]
    fn a_machine_with_zfs_says_each_dataset_snapshot_bookmark_and_hold_after_a_summary() {
        // Partition: listing and holds read, a hold on one snapshot of two.
        // Oracle: docs/boot/testd.md -- a line each, the snapshots held
        // alone asked their holds.
        let asked = RefCell::new(Vec::new());
        let said = lines(true, "the round", |argv| {
            asked.borrow_mut().push(argv.join(" "));
            Ok(if argv[1] == "list" {
                LISTED.to_owned()
            } else {
                "backups/files@atomos-20261222T183000Z\tatomos-newest\t1797964200\n".to_owned()
            })
        });
        assert_eq!(
            said,
            [
                "ZFS after the round",
                "ZFS list\tbackups\t11\t1\t-",
                "ZFS list\tbackups/files@atomos-20261222T183000Z\t22\t40\t1",
                "ZFS list\tbackups/files@atomos-20261222T190000Z\t33\t50\t0",
                "ZFS list\tbackups/files#atomos-20261222T183000Z\t22\t40\t-",
                "ZFS holds\tbackups/files@atomos-20261222T183000Z\tatomos-newest\t1797964200",
            ]
        );
        assert_eq!(
            *asked.borrow(),
            [
                "zfs list -H -p -t all -o name,guid,createtxg,userrefs",
                "zfs holds -H -p backups/files@atomos-20261222T183000Z",
            ]
        );
    }

    #[test]
    fn a_listing_that_cannot_be_read_is_said_with_why_and_no_snapshot_asks_no_holds() {
        // Partition: no ZFS; the listing refused; the holds refused; a pool
        // with no snapshot held. Oracle: nothing said of a machine without
        // ZFS, why said of a listing that failed, no holds asked of no
        // snapshot held.
        assert_eq!(
            lines(false, "the round", |_| panic!("nothing is asked")),
            Vec::<String>::new()
        );
        assert_eq!(
            lines(true, "the round", |_| Err(
                "exit status: 1: no pools".to_owned()
            )),
            [
                "ZFS after the round",
                "ZFS list could not be read: exit status: 1: no pools"
            ]
        );
        assert_eq!(
            lines(true, "the breaking run", |argv| if argv[1] == "list" {
                Ok(LISTED.to_owned())
            } else {
                Err("exit status: 1: busy".to_owned())
            })
            .last()
            .map(String::as_str),
            Some("ZFS holds could not be read: exit status: 1: busy")
        );
        assert_eq!(
            lines(true, "the round", |argv| {
                assert_eq!(argv[1], "list", "no holds are asked");
                Ok("backups\t11\t1\t-\nbackups@a\t12\t2\t0\nbackups#a\t12\t2\n".to_owned())
            }),
            [
                "ZFS after the round",
                "ZFS list\tbackups\t11\t1\t-",
                "ZFS list\tbackups@a\t12\t2\t0",
                "ZFS list\tbackups#a\t12\t2"
            ]
        );
        // The daemon's tests see no ZFS, whatever the machine they run on
        // has: nothing at all is said.
        assert!(!std::path::Path::new(super::DEVICE).exists());
        let lines = std::cell::RefCell::new(Vec::new());
        said("the round", &|line: &str| {
            lines.borrow_mut().push(line.to_owned());
        });
        assert!(lines.borrow().is_empty(), "{lines:?}");
    }

    #[test]
    fn a_listing_is_what_the_command_printed_or_why_it_failed() {
        // Partition: a command that ends well, one that fails, one that is
        // not there. Oracle: what it printed; its status and complaint.
        assert_eq!(listed(&["printf", "a\tb\n"]), Ok("a\tb\n".to_owned()));
        let why = listed(&["sh", "-c", "echo refused >&2; exit 3"]).expect_err("failed");
        assert!(why.ends_with(": refused"), "{why}");
        assert!(listed(&["/nonexistent/zfs"]).is_err());
    }
}
