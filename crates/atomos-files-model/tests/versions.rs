// SPDX-License-Identifier: GPL-3.0-or-later

//! Earlier versions of a file, on real folders laid out as ZFS shows a
//! dataset's snapshots: a dataset's root with `.zfs/snapshot/atomos-<moment>`
//! beneath it, each snapshot holding the files as they were, a file that did
//! not change since the snapshot before the same object -- a hard link, as
//! ZFS's snapshots share the unchanged file's object -- and the mount table
//! saying the folder is a ZFS dataset. That ZFS shows its snapshots so, and
//! the kernel reads them by the rights a file had then, is the booted
//! desktop's case (crates/atomos-cli, `earlier_versions_of_a_file`); here
//! the decisions of the model are tested by a decision table -- there, deleted,
//! renamed, no right then, no right now, the snapshot thinned while open,
//! not the person's, no dataset, a version itself -- and by a model of the
//! states of list, open, restore and replace.

#[expect(
    dead_code,
    reason = "the helpers of the other test targets, which this one does not need"
)]
mod common {
    pub(crate) mod tree;
}

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use atomos_backup_moment::Moment;
use atomos_backup_moment::keeping::Keeping;
use atomos_files_model::conflict::Appendix;
use atomos_files_model::operation::{self, Bounds, Placed};
use atomos_files_model::versions::{
    self, Error, Kind, Present, Remains, SNAPSHOTS, Unkept, Unreplaced, Version, Versions,
};
use atomos_mounts::Mount;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_trash::Trash;
use jiff::civil::DateTime;
use proptest::prelude::*;

use common::tree::{Scratch, said, scratch, sure};

/// The moments the tests take their snapshots at, oldest first.
const MOMENTS: [&str; 4] = [
    "20261220T020000Z",
    "20261221T020000Z",
    "20261222T020000Z",
    "20261223T020000Z",
];

/// A dataset of the test's own: its root, `home`, in a scratch folder,
/// with the trash beside it, and the mount table that says it is a ZFS
/// dataset of `source`.
struct Dataset {
    /// The scratch folder it is in.
    scratch: Scratch,
    /// The mount table naming it.
    mounts: Vec<Mount>,
}

impl Dataset {
    /// A dataset whose root is a ZFS file system of the source `source`,
    /// shown from its root `root` -- `/` where the dataset is shown whole.
    fn of(source: &str, kind: &str, root: &str) -> Self {
        let scratch = scratch();
        let home = scratch.path().join("home");
        sure(fs::create_dir(&home));
        let id = sure(atomos_syscall::fs::statx(
            atomos_syscall::fs::CWD,
            home.as_path(),
            atomos_syscall::fs::AtFlags::SYMLINK_NOFOLLOW,
            atomos_syscall::fs::StatxFlags::MNT_ID,
        ))
        .stx_mnt_id;
        let table = format!(
            "{id} 1 0:42 {root} {} rw,relatime shared:1 - {kind} {source} rw\n",
            home.display()
        );
        let mounts = sure(atomos_mounts::read(table.as_bytes()));
        Self { scratch, mounts }
    }

    /// A person's home dataset, theirs and shown whole.
    fn home() -> Self {
        Self::of("pool/atomos-homes/ada", "zfs", "/")
    }

    /// The person's trash, its data directory beside the dataset on its
    /// file system: the home trash is the one that takes the dataset's
    /// files, and the mount table is never read.
    fn trash(&self) -> Trash {
        Trash::of_this_process(
            &self.scratch.path().join("data"),
            Path::new(atomos_mounts::MOUNTINFO),
        )
    }

    /// The dataset's root.
    fn root(&self) -> PathBuf {
        self.scratch.path().join("home")
    }

    /// The place `name` beneath the root.
    fn at(&self, name: &str) -> PathBuf {
        self.root().join(name)
    }

    /// Writes `content` to `name` as an editor saves: a new file put in
    /// the old one's place, so that a snapshot taken before keeps the old.
    fn save(&self, name: &str, content: &str) {
        let path = self.at(name);
        if let Some(folder) = path.parent() {
            sure(fs::create_dir_all(folder));
        }
        let fresh = path.with_extension("saving");
        sure(fs::write(&fresh, content));
        sure(moved(
            Name::path(&fresh),
            Name::path(&path),
            Existing::Replaced,
        ));
    }

    /// Takes the snapshot of moment `moment`: every folder made anew
    /// beneath the snapshot's directory, every file the same object as the
    /// dataset's -- as ZFS's snapshot shares an unchanged file's blocks and
    /// object.
    fn snapshot(&self, moment: &str) -> PathBuf {
        let taken = self.root().join(SNAPSHOTS).join(format!("atomos-{moment}"));
        sure(fs::create_dir_all(&taken));
        shared(&self.root(), &taken);
        taken
    }

    /// The versions of `name` for the dataset's owner.
    fn versions(&self, name: &str) -> Result<Versions, Error> {
        versions::of(&self.at(name), owner(&self.root()), &self.mounts)
    }

    /// The contents of each version of `name`, newest first: a file's text,
    /// a folder's names.
    fn contents(&self, name: &str) -> Vec<String> {
        sure(self.versions(name))
            .versions
            .iter()
            .map(content)
            .collect()
    }
}

/// Every file beneath `from` but the snapshots linked at the same place
/// beneath `to`, every folder made.
fn shared(from: &Path, to: &Path) {
    for entry in sure(fs::read_dir(from)) {
        let entry = sure(entry);
        let name = entry.file_name();
        if name == ".zfs" {
            continue;
        }
        let path = entry.path();
        let there = to.join(&name);
        if sure(entry.file_type()).is_dir() {
            sure(fs::create_dir(&there));
            shared(&path, &there);
            let mode = sure(fs::metadata(&path)).permissions();
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the copy of the test's tree gets the mode of what it copies"
            )]
            sure(fs::set_permissions(&there, mode));
        } else {
            sure(atomos_testkit::links::hard(&path, &there));
        }
    }
}

/// Who owns `path`: the test's own user.
fn owner(path: &Path) -> u32 {
    sure(fs::symlink_metadata(path)).uid()
}

/// What a version holds: a file's text, a folder's names in order.
fn content(version: &Version) -> String {
    match version.kind {
        Kind::File { .. } => sure(fs::read_to_string(&version.path)),
        Kind::Folder { .. } => {
            let mut names: Vec<String> = sure(fs::read_dir(&version.path))
                .map(|entry| sure(entry).file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names.join(",")
        }
    }
}

/// The moment `text`.
fn moment(text: &str) -> Moment {
    sure(text.parse::<Moment>())
}

/// The appendix of a copy's duplicate, in English.
fn appendix() -> Appendix<'static> {
    Appendix {
        first: "Copy",
        nth: "Copy %zu",
    }
}

/// The time the tests put a file in the trash.
fn deleted_at() -> DateTime {
    sure(DateTime::new(2026, 12, 24, 9, 0, 0, 0))
}

#[test]
fn a_file_s_versions_are_its_kept_contents_newest_first_each_once_and_none_like_now() {
    // Decision table, row "there": a file saved twice between three
    // snapshots and once since. Each content it had is one version, read
    // from the newest snapshot that kept it, since the oldest; the content
    // it has now is no version; and the oldest snapshot says since when
    // versions are kept.
    let dataset = Dataset::home();
    dataset.save("Documents/report.txt", "first");
    dataset.snapshot(MOMENTS[0]);
    dataset.snapshot(MOMENTS[1]);
    dataset.save("Documents/report.txt", "second");
    dataset.snapshot(MOMENTS[2]);
    dataset.save("Documents/report.txt", "third");
    dataset.snapshot(MOMENTS[3]);
    let found = sure(dataset.versions("Documents/report.txt"));
    assert_eq!(found.kept_from, Some(moment(MOMENTS[0])));
    assert_eq!(found.withheld, 0);
    let shown: Vec<(String, Moment, Moment, Kind)> = found
        .versions
        .iter()
        .map(|version| {
            (
                content(version),
                version.moment.clone(),
                version.since.clone(),
                version.kind,
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            (
                "second".to_owned(),
                moment(MOMENTS[2]),
                moment(MOMENTS[2]),
                Kind::File { bytes: 6 }
            ),
            (
                "first".to_owned(),
                moment(MOMENTS[1]),
                moment(MOMENTS[0]),
                Kind::File { bytes: 5 }
            ),
        ]
    );
    let newest = &found.versions[0];
    assert_eq!(
        newest.path,
        dataset
            .root()
            .join(SNAPSHOTS)
            .join(format!("atomos-{}", MOMENTS[2]))
            .join("Documents/report.txt")
    );
    assert_eq!(
        newest.modified,
        sure(fs::metadata(&newest.path)).mtime(),
        "a version is said with when it was modified"
    );
}

#[test]
fn a_deleted_file_has_its_versions_by_its_path_and_in_its_folder_s_versions() {
    // Decision table, row "deleted": the file is gone now; its versions are
    // found by the path it had, and in every version of its folder, which
    // lists it among the names it held then.
    let dataset = Dataset::home();
    dataset.save("Documents/gone.txt", "kept");
    dataset.save("Documents/stays.txt", "here");
    dataset.snapshot(MOMENTS[0]);
    sure(fs::remove_file(dataset.at("Documents/gone.txt")));
    dataset.snapshot(MOMENTS[1]);
    assert_eq!(dataset.contents("Documents/gone.txt"), ["kept"]);
    assert_eq!(
        dataset.contents("Documents"),
        ["stays.txt", "gone.txt,stays.txt"],
        "a folder's versions are every snapshot that kept it, newest first"
    );
    let folder = sure(dataset.versions("Documents"));
    assert_eq!(
        folder
            .versions
            .iter()
            .map(|version| version.kind)
            .collect::<Vec<_>>(),
        [Kind::Folder { entries: 1 }, Kind::Folder { entries: 2 }]
    );
}

#[test]
fn a_renamed_file_s_versions_are_under_the_name_it_had() {
    // Decision table, row "renamed": versions are kept by path, as the
    // snapshots name them; the new name has none from before it, the old
    // name keeps them, and its folder's versions show them.
    let dataset = Dataset::home();
    dataset.save("draft.txt", "words");
    dataset.snapshot(MOMENTS[0]);
    sure(moved(
        Name::path(&dataset.at("draft.txt")),
        Name::path(&dataset.at("final.txt")),
        Existing::Refused,
    ));
    assert_eq!(dataset.contents("final.txt"), Vec::<String>::new());
    assert_eq!(dataset.contents("draft.txt"), ["words"]);
    assert_eq!(dataset.contents(""), ["draft.txt"]);
}

#[test]
fn a_version_that_was_not_the_person_s_to_read_then_is_counted_and_never_shown() {
    // Decision table, row "no right then": a version whose mode let nobody
    // read it when it was kept stays unreadable -- the kernel says so by
    // the mode it had -- and is counted, never listed; a folder that was not
    // the person's to enter then says nothing of what was in it.
    let dataset = Dataset::home();
    dataset.save("secret.txt", "closed");
    dataset.save("locked/inside.txt", "behind");
    let kept = dataset.snapshot(MOMENTS[0]);
    // As they were when the snapshot was taken: the file the same object
    // as the one there was then, the folder the snapshot's own.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the file the snapshot just kept"
    )]
    sure(fs::set_permissions(
        kept.join("secret.txt"),
        fs::Permissions::from_mode(0o000),
    ));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the folder the snapshot just kept"
    )]
    sure(fs::set_permissions(
        kept.join("locked"),
        fs::Permissions::from_mode(0o000),
    ));
    sure(fs::remove_file(dataset.at("secret.txt")));
    dataset.save("secret.txt", "open");
    let found = sure(dataset.versions("secret.txt"));
    assert_eq!((found.versions.len(), found.withheld), (0, 1));
    let behind = sure(dataset.versions("locked/inside.txt"));
    assert_eq!((behind.versions.len(), behind.withheld), (0, 0));
    let folder = sure(dataset.versions("locked"));
    assert_eq!((folder.versions.len(), folder.withheld), (0, 1));
    // Open again, so that the scratch folder can be taken away.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own folder again for cleanup"
    )]
    sure(fs::set_permissions(
        kept.join("locked"),
        fs::Permissions::from_mode(0o700),
    ));
}

#[test]
fn a_version_that_is_the_person_s_to_read_is_shown_though_the_file_is_not_now() {
    // Decision table, row "no right now": the file was readable when it
    // was kept and is not now; the version is read by the rights it had
    // then.
    let dataset = Dataset::home();
    dataset.save("letter.txt", "readable then");
    dataset.snapshot(MOMENTS[0]);
    dataset.save("letter.txt", "closed now");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the file it just saved"
    )]
    sure(fs::set_permissions(
        dataset.at("letter.txt"),
        fs::Permissions::from_mode(0o000),
    ));
    assert_eq!(dataset.contents("letter.txt"), ["readable then"]);
}

#[test]
fn a_version_thinned_while_it_is_open_fails_its_copy_with_what_the_system_said() {
    // Decision table, row "thinned while open": the snapshot is destroyed
    // after the list was read. A restore copies from where the version was,
    // which is gone, and stops with the system's error before writing
    // anything; the list read again does not offer it.
    let dataset = Dataset::home();
    dataset.save("notes.txt", "old");
    let taken = dataset.snapshot(MOMENTS[0]);
    dataset.save("notes.txt", "new");
    let listed = sure(dataset.versions("notes.txt"));
    let [version] = listed.versions.as_slice() else {
        panic!("one version: {listed:?}");
    };
    sure(fs::remove_dir_all(&taken));
    let stopped = operation::copy(
        std::slice::from_ref(&version.path),
        &dataset.root(),
        &appendix(),
        &Bounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    )
    .expect_err("the version is gone");
    assert_eq!(stopped.outcome.placed, [] as [Placed; 0]);
    assert!(
        said(&stopped).contains("No such file or directory"),
        "{}",
        said(&stopped)
    );
    assert_eq!(sure(fs::read_to_string(dataset.at("notes.txt"))), "new");
    assert_eq!(sure(dataset.versions("notes.txt")), Versions::default());
}

#[test]
fn a_dataset_that_is_not_the_person_s_offers_no_versions() {
    // Decision table, row "not the person's": the dataset's root belongs to
    // another, so its snapshots may hold others' files: none are offered,
    // though the files in it are the person's.
    let dataset = Dataset::home();
    dataset.save("shared.txt", "ours");
    dataset.snapshot(MOMENTS[0]);
    let another = owner(&dataset.root()) + 1;
    let refused = versions::of(&dataset.at("shared.txt"), another, &dataset.mounts);
    assert!(
        matches!(refused, Err(Error::Unkept(Unkept::NotYours))),
        "{refused:?}"
    );
}

#[test]
fn versions_are_offered_where_they_would_be_read_without_reading_a_snapshot() {
    // What a menu asks as a place is shown: the person's dataset offers
    // them though it has no snapshot yet; another's does not, nor a place
    // on no dataset -- each for the reason reading them would give.
    let dataset = Dataset::home();
    dataset.save("a.txt", "a");
    let ours = owner(&dataset.root());
    assert!(versions::offered(&dataset.at("a.txt"), ours, &dataset.mounts).is_ok());
    assert!(versions::offered(&dataset.root(), ours, &dataset.mounts).is_ok());
    let refused = versions::offered(&dataset.at("a.txt"), ours + 1, &dataset.mounts);
    assert!(
        matches!(refused, Err(Error::Unkept(Unkept::NotYours))),
        "{refused:?}"
    );
    let refused = versions::offered(&dataset.at("a.txt"), ours, &[]);
    assert!(
        matches!(refused, Err(Error::Unkept(Unkept::NoDataset))),
        "{refused:?}"
    );
    // Offered without reading a snapshot: where the directory of snapshots
    // cannot be read, reading the versions fails, and offering them not.
    let snapshots = dataset.at(SNAPSHOTS);
    sure(fs::create_dir_all(&snapshots));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes its own directory of snapshots"
    )]
    sure(fs::set_permissions(
        &snapshots,
        fs::Permissions::from_mode(0o000),
    ));
    let unread = versions::of(&dataset.at("a.txt"), ours, &dataset.mounts);
    let offered = versions::offered(&dataset.at("a.txt"), ours, &dataset.mounts);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own directory of snapshots again"
    )]
    sure(fs::set_permissions(
        &snapshots,
        fs::Permissions::from_mode(0o755),
    ));
    assert!(matches!(unread, Err(Error::Unread { .. })), "{unread:?}");
    assert!(offered.is_ok(), "{offered:?}");
}

#[test]
fn a_folder_that_was_a_link_out_of_the_snapshot_holds_no_version() {
    // Decision table, row "renamed" by a link: a folder of the path that
    // was an absolute link when the snapshot was taken leads out of it, to
    // the folder as it is now -- what it reaches there is no version of the
    // place, and is not listed. A relative link within the snapshot stays
    // in it, and what it reaches is the version.
    let dataset = Dataset::home();
    dataset.save("real/a.txt", "then");
    sure(std::os::unix::fs::symlink(
        dataset.at("real"),
        dataset.at("out"),
    ));
    sure(std::os::unix::fs::symlink("real", dataset.at("within")));
    dataset.snapshot(MOMENTS[0]);
    for link in ["out", "within"] {
        sure(fs::remove_file(dataset.at(link)));
        dataset.save(&format!("{link}/a.txt"), "now");
    }
    dataset.save("real/a.txt", "later");
    assert_eq!(dataset.contents("out/a.txt"), Vec::<String>::new());
    assert_eq!(dataset.contents("within/a.txt"), ["then"]);
    assert_eq!(dataset.contents("real/a.txt"), ["then"]);
    // The link itself, a folder now, was no file or folder then.
    assert_eq!(dataset.contents("out"), Vec::<String>::new());
}

#[test]
fn a_file_unchanged_since_two_snapshots_has_no_version() {
    // The run of snapshots that holds the file as it is now is no version,
    // however long: each older snapshot of the run is passed over too.
    let dataset = Dataset::home();
    dataset.save("a.txt", "the same");
    dataset.snapshot(MOMENTS[0]);
    dataset.snapshot(MOMENTS[1]);
    let found = sure(dataset.versions("a.txt"));
    assert_eq!(found.versions.len(), 0);
    assert_eq!(found.withheld, 0);
}

#[test]
fn a_snapshot_that_cannot_be_looked_into_is_said_unread() {
    // A path in a snapshot the kernel refuses for another reason than its
    // absence or a right -- a link that leads to itself -- is said, never
    // taken for a version that is not there.
    let dataset = Dataset::home();
    dataset.save("loop/a.txt", "a");
    let taken = dataset.snapshot(MOMENTS[0]);
    sure(fs::remove_file(taken.join("loop/a.txt")));
    sure(fs::remove_dir(taken.join("loop")));
    sure(std::os::unix::fs::symlink("loop", taken.join("loop")));
    let unread = dataset.versions("loop/a.txt");
    assert!(
        matches!(&unread, Err(Error::Unread { path, .. }) if *path == taken.join("loop/a.txt")),
        "{unread:?}"
    );
}

#[test]
fn a_mount_that_names_another_place_than_the_dataset_s_is_no_dataset() {
    // The mount the kernel finds the place on, said by the table to be
    // mounted elsewhere -- a table read from another namespace: the place
    // is beneath no root the table says, and no versions are offered.
    let dataset = Dataset::home();
    dataset.save("a.txt", "a");
    let id = dataset.mounts[0].id;
    let table =
        format!("{id} 1 0:42 / /nowhere rw,relatime shared:1 - zfs pool/atomos-homes/ada rw\n");
    let elsewhere = sure(atomos_mounts::read(table.as_bytes()));
    let refused = versions::of(&dataset.at("a.txt"), owner(&dataset.root()), &elsewhere);
    assert!(
        matches!(refused, Err(Error::Unkept(Unkept::NoDataset))),
        "{refused:?}"
    );
}

#[test]
fn the_dataset_s_root_is_known_as_its_root_and_its_snapshots_as_read_only() {
    // The root's versions are browsed, never copied back whole; a place
    // beneath the root is no root. The directory of snapshots, and all in
    // it, is read-only and offers no versions; nothing outside it is.
    let dataset = Dataset::home();
    dataset.save("a.txt", "a");
    let taken = dataset.snapshot(MOMENTS[0]);
    let ours = owner(&dataset.root());
    let root = sure(versions::of(&dataset.root(), ours, &dataset.mounts));
    assert!(root.root);
    assert_eq!(root.versions.len(), 1);
    assert!(!sure(dataset.versions("a.txt")).root);
    for kept in [
        dataset.at(".zfs"),
        dataset.at(SNAPSHOTS),
        taken.clone(),
        taken.join("a.txt"),
    ] {
        assert!(versions::in_snapshots(&kept, &dataset.mounts), "{kept:?}");
        let refused = versions::offered(&kept, ours, &dataset.mounts);
        assert!(
            matches!(refused, Err(Error::Unkept(Unkept::AVersion))),
            "{kept:?}: {refused:?}"
        );
    }
    for outside in [dataset.root(), dataset.at("a.txt"), dataset.at(".zfsx")] {
        assert!(
            !versions::in_snapshots(&outside, &dataset.mounts),
            "{outside:?}"
        );
    }
    assert!(!versions::in_snapshots(&dataset.at(".zfs"), &[]));
    assert!(!versions::in_snapshots(
        Path::new("/nowhere-at-all/.."),
        &dataset.mounts
    ));
    assert_eq!(
        versions::present(&dataset.at(SNAPSHOTS), &dataset.mounts),
        None
    );
    // A link to the snapshots, or into one, is where it leads.
    sure(std::os::unix::fs::symlink(
        dataset.at(SNAPSHOTS),
        dataset.at("Snapshots"),
    ));
    sure(std::os::unix::fs::symlink(&taken, dataset.at("Then")));
    assert!(versions::in_snapshots(
        &dataset.at("Snapshots"),
        &dataset.mounts
    ));
    let then = versions::present(&dataset.at("Then"), &dataset.mounts);
    assert_eq!(then.map(|present| present.path), Some(dataset.root()));
    assert!(!versions::in_snapshots(Path::new("/"), &dataset.mounts));
}

#[test]
fn a_place_on_no_dataset_shown_whole_offers_no_versions() {
    // Decision table, row "no dataset": another file system, and a part of
    // a dataset mounted elsewhere -- its snapshots are not beneath it --
    // offer none; nor a place the mount table does not name.
    for dataset in [
        Dataset::of("/dev/sda2", "ext4", "/"),
        Dataset::of("pool/atomos-homes/ada", "zfs", "/Documents"),
    ] {
        dataset.save("a.txt", "a");
        let refused = dataset.versions("a.txt");
        assert!(
            matches!(refused, Err(Error::Unkept(Unkept::NoDataset))),
            "{refused:?}"
        );
    }
    let dataset = Dataset::home();
    dataset.save("a.txt", "a");
    let refused = versions::of(&dataset.at("a.txt"), owner(&dataset.root()), &[]);
    assert!(
        matches!(refused, Err(Error::Unkept(Unkept::NoDataset))),
        "{refused:?}"
    );
}

#[test]
fn a_dataset_without_the_backup_s_snapshots_keeps_no_versions_from_any_moment() {
    // No snapshot yet, and an operator's own snapshot of another name,
    // whose moment is unknown: no version, and nothing kept from.
    let dataset = Dataset::home();
    dataset.save("a.txt", "a");
    assert_eq!(sure(dataset.versions("a.txt")), Versions::default());
    let operator = dataset.root().join(SNAPSHOTS).join("before-upgrade");
    sure(fs::create_dir_all(&operator));
    sure(fs::write(operator.join("a.txt"), "older"));
    assert_eq!(sure(dataset.versions("a.txt")), Versions::default());
}

#[test]
fn a_place_in_a_version_is_known_with_where_it_is_now_and_offers_none_itself() {
    // Decision table, row "a version": a place beneath a snapshot's
    // directory is where its path beneath the dataset is now, at the
    // snapshot's moment; it offers no versions of its own, a snapshot
    // showing none. A snapshot of another name is no version, and a place
    // on no dataset none either.
    let dataset = Dataset::home();
    dataset.save("Documents/report.txt", "kept");
    let taken = dataset.snapshot(MOMENTS[0]);
    let inside = taken.join("Documents/report.txt");
    assert_eq!(
        versions::present(&inside, &dataset.mounts),
        Some(Present {
            path: dataset.at("Documents/report.txt"),
            moment: moment(MOMENTS[0]),
        })
    );
    assert_eq!(
        versions::present(&taken, &dataset.mounts),
        Some(Present {
            path: dataset.root(),
            moment: moment(MOMENTS[0]),
        })
    );
    let refused = versions::of(&inside, owner(&dataset.root()), &dataset.mounts);
    assert!(
        matches!(refused, Err(Error::Unkept(Unkept::AVersion))),
        "{refused:?}"
    );
    let operator = dataset.root().join(SNAPSHOTS).join("before-upgrade");
    sure(fs::create_dir_all(&operator));
    assert_eq!(
        versions::present(&operator.join("x"), &dataset.mounts),
        None
    );
    assert_eq!(
        versions::present(&dataset.at("Documents"), &dataset.mounts),
        None
    );
    assert_eq!(versions::present(&inside, &[]), None);
}

#[test]
fn a_snapshot_mounted_where_a_place_lies_is_a_version() {
    // ZFS mounts a snapshot as it is looked into, its source the dataset's
    // name with the snapshot's: a place on such a mount is a version, and
    // offers none.
    let dataset = Dataset::of("pool/atomos-homes/ada@atomos-20261220T020000Z", "zfs", "/");
    dataset.save("a.txt", "a");
    let refused = dataset.versions("a.txt");
    assert!(
        matches!(refused, Err(Error::Unkept(Unkept::AVersion))),
        "{refused:?}"
    );
}

#[test]
fn a_replace_keeps_the_file_now_in_the_trash_and_puts_the_version_in_its_place() {
    // "Replace": the file now goes to the trash first, then the version is
    // copied to its place under its name; the trash gives the file now back.
    let dataset = Dataset::home();
    dataset.save("plan.txt", "kept");
    dataset.snapshot(MOMENTS[0]);
    dataset.save("plan.txt", "now");
    let trash = dataset.trash();
    let [version] = sure(dataset.versions("plan.txt"))
        .versions
        .try_into()
        .unwrap_or_else(|versions: Vec<Version>| panic!("one version: {versions:?}"));
    let replaced = sure(versions::replace(
        &version.path,
        &dataset.at("plan.txt"),
        &trash,
        &deleted_at(),
        &appendix(),
        &Bounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    ));
    assert_eq!(sure(fs::read_to_string(dataset.at("plan.txt"))), "kept");
    assert_eq!(replaced.copied.placed.len(), 1);
    assert_eq!(replaced.copied.placed[0].to, dataset.at("plan.txt"));
    assert_eq!(replaced.trashed.original, dataset.at("plan.txt"));
    assert_eq!(sure(fs::read_to_string(replaced.trashed.file())), "now");
}

#[test]
fn a_copy_is_saved_under_its_own_name_where_free_and_else_by_its_moment() {
    // "Save a Copy": a deleted file comes back under its own name; one that
    // is there gets its copy beside it, named by the moment the version was
    // kept at, and a conflict's number after that where it is taken too.
    // Nothing that was there is written over (oracle: the bytes of every
    // file before and after).
    let dataset = Dataset::home();
    dataset.save("plan.txt", "kept");
    dataset.save("notes.txt", "noted");
    dataset.save("Folder/inner.txt", "inner");
    let taken = dataset.snapshot(MOMENTS[0]);
    dataset.save("plan.txt", "now");
    sure(fs::remove_file(dataset.at("notes.txt")));
    dataset.save("plan (stamp).txt", "taken already");
    let before = contents_of(&dataset.root());
    let saved = sure(versions::save_copies(
        &[
            taken.join("plan.txt"),
            taken.join("notes.txt"),
            taken.join("Folder"),
        ],
        &dataset.root(),
        "stamp",
        &Bounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    ));
    let placed: Vec<PathBuf> = saved
        .placed
        .iter()
        .map(|placed| placed.to.clone())
        .collect();
    assert_eq!(
        placed,
        [
            dataset.at("plan (stamp) (2).txt"),
            dataset.at("notes.txt"),
            dataset.at("Folder (stamp)"),
        ]
    );
    let after = contents_of(&dataset.root());
    for (path, was) in &before {
        assert_eq!(after.get(path), Some(was), "{}", path.display());
    }
    let kept = |name: &str| after.get(&dataset.at(name)).map(String::as_str);
    assert_eq!(kept("plan (stamp) (2).txt"), Some("kept"));
    assert_eq!(kept("notes.txt"), Some("noted"));
    assert_eq!(after.len(), before.len() + 2);
    assert_eq!(
        sure(fs::read_to_string(dataset.at("Folder (stamp)/inner.txt"))),
        "inner"
    );
    assert_eq!(
        sure(fs::read_to_string(dataset.at("Folder/inner.txt"))),
        "inner"
    );
}

#[test]
fn the_keeping_of_a_place_is_its_dataset_s_in_the_backup_s_files() {
    // The backup's files, laid out as its module writes them: the settings
    // with the interval, and the pool's list naming the dataset.
    let dataset = Dataset::of("pool/ada", "zfs", "/");
    dataset.save("a.txt", "a");
    let backup = dataset.scratch.path().join("backup");
    sure(fs::create_dir_all(backup.join("datasets")));
    let keeping = |path: &Path| sure(versions::keeping(path, &dataset.mounts, &backup));
    assert_eq!(keeping(&dataset.at("a.txt")), Some(Keeping::NoBackup));
    sure(fs::write(
        backup.join("settings"),
        "machine=a\nkeep=90\nevery=7\n",
    ));
    assert_eq!(keeping(&dataset.at("a.txt")), Some(Keeping::Untaken));
    sure(fs::write(
        backup.join("datasets/pool"),
        "ada /home/ada pool\n",
    ));
    assert_eq!(
        keeping(&dataset.at("a.txt")),
        Some(Keeping::Taken { every: 7 })
    );
    assert_eq!(keeping(&dataset.at("gone/deeper.txt")), None);
    assert_eq!(keeping(dataset.scratch.path()), None);
    sure(fs::write(backup.join("settings"), "machine=a\n"));
    assert!(versions::keeping(&dataset.at("a.txt"), &dataset.mounts, &backup).is_err());
}

/// What the snapshots keep of `path` at `places`, for the dataset's owner.
fn remains(dataset: &Dataset, path: &Path, places: &[&Path]) -> Remains {
    let places: Vec<PathBuf> = places.iter().map(|place| place.to_path_buf()).collect();
    versions::remains(path, &places, owner(&dataset.root()), &dataset.mounts)
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_file_deleted_for_good_stays_only_in_the_state_a_snapshot_keeps() {
    // A decision table (review finding 1): "stays" only where a snapshot
    // keeps the file as it is now; an earlier state, a file of its name
    // that is another, and a folder only as they were; nothing where no
    // snapshot the person can read keeps it.
    let dataset = Dataset::home();
    dataset.save("report.txt", "as kept");
    dataset.snapshot(MOMENTS[0]);
    dataset.snapshot(MOMENTS[1]);
    let report = dataset.at("report.txt");
    assert_eq!(
        remains(&dataset, &report, &[&report]),
        Remains::Same(moment(MOMENTS[1]))
    );
    // Changed since: only as it was then.
    dataset.save("report.txt", "changed since");
    assert_eq!(
        remains(&dataset, &report, &[&report]),
        Remains::AsOf(moment(MOMENTS[1]))
    );
    // Another file of the same name: the one kept was not this one.
    dataset.save("other.txt", "the first");
    dataset.snapshot(MOMENTS[2]);
    sure(fs::remove_file(dataset.at("other.txt")));
    dataset.save("other.txt", "another");
    let other = dataset.at("other.txt");
    assert_eq!(
        remains(&dataset, &other, &[&other]),
        Remains::AsOf(moment(MOMENTS[2]))
    );
    // A folder: only as it was, whatever changed in it since.
    dataset.save("folder/inside.txt", "inside");
    let taken = dataset.snapshot(MOMENTS[3]);
    let folder = dataset.at("folder");
    assert_eq!(
        remains(&dataset, &folder, &[&folder]),
        Remains::AsOf(moment(MOMENTS[3]))
    );
    // Never kept, not the person's, or closed to them in the snapshot.
    dataset.save("new.txt", "never kept");
    let new = dataset.at("new.txt");
    assert_eq!(remains(&dataset, &new, &[&new]), Remains::Nothing);
    assert_eq!(
        versions::remains(
            &report,
            std::slice::from_ref(&report),
            owner(&dataset.root()) + 1,
            &dataset.mounts
        ),
        Remains::Nothing
    );
    let closed = dataset.at("folder/inside.txt");
    sure(fs::set_permissions(
        taken.join("folder/inside.txt"),
        fs::Permissions::from_mode(0o000),
    ));
    assert_eq!(remains(&dataset, &closed, &[&closed]), Remains::Nothing);
}

#[test]
fn a_file_in_the_trash_is_kept_where_it_was_and_where_it_lies() {
    // A decision table (review finding 1): a file put in the trash after a
    // snapshot is kept at its old place, its state the same though the
    // move changed its change time; one put there before at the trash's
    // own place in the snapshot; a trash on no dataset keeps nothing.
    let dataset = Dataset::home();
    let trash = Trash::of_this_process(
        &dataset.at(".local/share"),
        Path::new(atomos_mounts::MOUNTINFO),
    );
    dataset.save("after.txt", "kept, then trashed");
    dataset.save("before.txt", "trashed, then kept");
    let before = sure(trash.put(&dataset.at("before.txt"), &deleted_at()));
    dataset.snapshot(MOMENTS[0]);
    let after = sure(trash.put(&dataset.at("after.txt"), &deleted_at()));
    let both = |trashed: &atomos_trash::directory::Trashed| {
        let file = trashed.file();
        remains(&dataset, &file, &[&trashed.original, &file])
    };
    assert_eq!(both(&after), Remains::Same(moment(MOMENTS[0])));
    assert_eq!(both(&before), Remains::Same(moment(MOMENTS[0])));
    assert_eq!(
        remains(&dataset, &before.file(), &[&before.original]),
        Remains::Nothing
    );
    let elsewhere = Trash::of_this_process(
        &dataset.scratch.path().join("data"),
        Path::new(atomos_mounts::MOUNTINFO),
    );
    dataset.save("outside.txt", "on no dataset's trash");
    let outside = sure(elsewhere.put(&dataset.at("outside.txt"), &deleted_at()));
    assert_eq!(
        remains(&dataset, &outside.file(), &[&outside.file()]),
        Remains::Nothing
    );
}

#[test]
fn a_replace_that_cannot_trash_the_file_now_changes_nothing() {
    // The file now cannot be put in the trash -- its folder may not be
    // written -- so nothing is copied and the file now stays.
    let dataset = Dataset::home();
    dataset.save("fixed/plan.txt", "kept");
    dataset.snapshot(MOMENTS[0]);
    dataset.save("fixed/plan.txt", "now");
    let version = sure(dataset.versions("fixed/plan.txt")).versions.remove(0);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the folder it just saved into"
    )]
    sure(fs::set_permissions(
        dataset.at("fixed"),
        fs::Permissions::from_mode(0o500),
    ));
    let trash = dataset.trash();
    let refused = versions::replace(
        &version.path,
        &dataset.at("fixed/plan.txt"),
        &trash,
        &deleted_at(),
        &appendix(),
        &Bounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own folder again for cleanup"
    )]
    sure(fs::set_permissions(
        dataset.at("fixed"),
        fs::Permissions::from_mode(0o700),
    ));
    assert!(matches!(refused, Err(Unreplaced::Trash(_))), "{refused:?}");
    assert_eq!(
        sure(fs::read_to_string(dataset.at("fixed/plan.txt"))),
        "now"
    );
}

#[test]
fn a_replace_whose_copy_stops_keeps_the_file_now_in_the_trash() {
    // The version is gone when it is copied: the file now is in the trash
    // already, said with the stopped copy, so that it can be restored.
    let dataset = Dataset::home();
    dataset.save("plan.txt", "kept");
    let taken = dataset.snapshot(MOMENTS[0]);
    dataset.save("plan.txt", "now");
    let version = sure(dataset.versions("plan.txt")).versions.remove(0);
    sure(fs::remove_dir_all(&taken));
    let trash = dataset.trash();
    let stopped = versions::replace(
        &version.path,
        &dataset.at("plan.txt"),
        &trash,
        &deleted_at(),
        &appendix(),
        &Bounds::DEFAULT,
        &AtomicBool::new(false),
        &mut |_| {},
    );
    let Err(Unreplaced::Copy { trashed, stopped }) = stopped else {
        panic!("the copy stops: {stopped:?}");
    };
    assert_eq!(stopped.outcome.placed, [] as [Placed; 0]);
    assert_eq!(sure(fs::read_to_string(trashed.file())), "now");
    assert!(!dataset.at("plan.txt").exists());
}

/// A step of the state model of a file's versions.
#[derive(Debug, Clone)]
enum Step {
    /// The file saved with a content of its own.
    Save,
    /// The file deleted.
    Delete,
    /// The next snapshot taken.
    Snapshot,
    /// The oldest snapshot thinned.
    Thin,
    /// The version at this place of the list saved as a copy beside the
    /// file.
    SaveCopy(usize),
    /// The version at this place of the list restored: put in the file's
    /// place.
    Restore(usize),
}

/// Any step.
fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        Just(Step::Save),
        Just(Step::Delete),
        Just(Step::Snapshot),
        Just(Step::Thin),
        (0_usize..4).prop_map(Step::SaveCopy),
        (0_usize..4).prop_map(Step::Restore),
    ]
}

/// The moment of the `index`th snapshot of a run, from the first of
/// December 2026, a day apart.
fn nth_moment(index: usize) -> String {
    format!("202612{:02}T020000Z", index + 1)
}

proptest! {
    // Each case lays a dataset and its snapshots on disk, step by step; a
    // few dozen runs of steps show the model.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// The state model of list, open, save a copy and restore: a file
    /// saved, deleted, snapshotted and thinned in any order, its versions
    /// saved as copies and restored. The list is the model's -- each
    /// content the kept snapshots held of it, newest first, the one it has
    /// now left out, its runs of one content one version -- every version
    /// opens and reads as it was kept, a copy is saved beside the file
    /// under its name with the moment it was kept at, or under its own
    /// name where the file is gone, and changes nothing else, and a restore
    /// puts the file in the trash and the version at its place.
    #[test]
    fn the_versions_follow_the_states_of_their_file_and_its_snapshots(
        steps in proptest::collection::vec(step(), 1..24),
    ) {
        let dataset = Dataset::home();
        let trash = dataset.trash();
        let name = "file.txt";
        // The model: the file now -- its object, a number each write of a
        // whole file gives anew, and its content -- and each snapshot kept,
        // oldest first, with what it held of the file.
        let mut now: Option<(usize, String)> = None;
        let mut kept: Vec<(String, Option<(usize, String)>)> = Vec::new();
        let mut objects = 0_usize;
        let mut saved = 0_usize;
        let mut taken = 0_usize;
        for step in steps {
            match step {
                Step::Save => {
                    saved += 1;
                    let content = format!("content {saved}");
                    dataset.save(name, &content);
                    objects += 1;
                    now = Some((objects, content));
                }
                Step::Delete => {
                    if now.take().is_some() {
                        sure(fs::remove_file(dataset.at(name)));
                    }
                }
                Step::Snapshot => {
                    let moment = nth_moment(taken);
                    taken += 1;
                    dataset.snapshot(&moment);
                    kept.push((moment, now.clone()));
                }
                Step::Thin => {
                    if !kept.is_empty() {
                        let (moment, _) = kept.remove(0);
                        sure(fs::remove_dir_all(
                            dataset.root().join(SNAPSHOTS).join(format!("atomos-{moment}")),
                        ));
                    }
                }
                Step::SaveCopy(place) => {
                    let listed = sure(dataset.versions(name)).versions;
                    let Some(version) = listed.get(place) else { continue };
                    let before = contents_of(&dataset.root());
                    let stamp = version.moment.to_string();
                    let placed = sure(versions::save_copies(
                        std::slice::from_ref(&version.path),
                        &dataset.root(),
                        &stamp,
                        &Bounds::DEFAULT,
                        &AtomicBool::new(false),
                        &mut |_| {},
                    ));
                    let [restored] = placed.placed.as_slice() else {
                        panic!("one placed: {placed:?}");
                    };
                    let after = contents_of(&dataset.root());
                    prop_assert_eq!(after.len(), before.len() + 1);
                    prop_assert_eq!(after.get(&restored.to), Some(&content(version)));
                    for (path, was) in &before {
                        prop_assert_eq!(after.get(path), Some(was));
                    }
                    if now.is_none() {
                        prop_assert_eq!(&restored.to, &dataset.at(name));
                        objects += 1;
                        now = Some((objects, content(version)));
                    } else {
                        prop_assert_eq!(&restored.to, &dataset.at(&format!("file ({stamp}).txt")));
                        sure(fs::remove_file(&restored.to));
                    }
                }
                Step::Restore(place) => {
                    let listed = sure(dataset.versions(name)).versions;
                    let Some(version) = listed.get(place) else { continue };
                    if now.is_none() {
                        continue;
                    }
                    let replaced = sure(versions::replace(
                        &version.path,
                        &dataset.at(name),
                        &trash,
                        &deleted_at(),
                        &appendix(),
                        &Bounds::DEFAULT,
                        &AtomicBool::new(false),
                        &mut |_| {},
                    ));
                    prop_assert_eq!(
                        Some(sure(fs::read_to_string(replaced.trashed.file()))),
                        now.as_ref().map(|(_, content)| content.clone())
                    );
                    objects += 1;
                    now = Some((objects, content(version)));
                    prop_assert_eq!(
                        Some(sure(fs::read_to_string(dataset.at(name)))),
                        now.as_ref().map(|(_, content)| content.clone())
                    );
                }
            }
            let listed = sure(dataset.versions(name));
            prop_assert_eq!(
                listed.versions.iter().map(content).collect::<Vec<_>>(),
                modelled(&kept, now.as_ref())
            );
            prop_assert_eq!(
                listed.kept_from.map(|moment| moment.to_string()),
                kept.first().map(|(moment, _)| moment.clone())
            );
        }
    }
}

/// The versions the model says: each run of one object the kept snapshots
/// held of the file, newest first, read as its content; the newest run left
/// out where it is the object the file is now. A restore or a replace
/// writes a new object, so a version of the content the file has now is
/// still a version where it is another object, as ZFS tells them apart.
fn modelled(
    kept: &[(String, Option<(usize, String)>)],
    now: Option<&(usize, String)>,
) -> Vec<String> {
    let mut runs: Vec<&(usize, String)> = Vec::new();
    let mut last: Option<usize> = None;
    for (_, held) in kept.iter().rev() {
        if let Some(held) = held
            && last != Some(held.0)
        {
            runs.push(held);
        }
        last = held.as_ref().map(|(object, _)| *object);
    }
    runs.into_iter()
        .enumerate()
        .filter(|(index, (object, _))| {
            !(*index == 0 && now.map(|(current, _)| current) == Some(object))
        })
        .map(|(_, (_, content))| content.clone())
        .collect()
}

/// Every file beneath `root` but the snapshots, with its content.
fn contents_of(root: &Path) -> BTreeMap<PathBuf, String> {
    let mut found = BTreeMap::new();
    for entry in sure(fs::read_dir(root)) {
        let entry = sure(entry);
        if entry.file_name() == ".zfs" {
            continue;
        }
        if sure(entry.file_type()).is_file() {
            found.insert(entry.path(), sure(fs::read_to_string(entry.path())));
        }
    }
    found
}
