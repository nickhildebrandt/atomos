// SPDX-License-Identifier: Apache-2.0

//! A person's trash on a real file system (`src/directory.rs`,
//! `src/lib.rs`): a put in the specification's order, names taken,
//! restores that never replace, a listing of every trash, a top
//! directory's trash chosen and checked as the specification asks, and no
//! link in a trash ever followed.

use std::fmt::Write as _;
use std::fs;
use std::os::fd::AsFd as _;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use atomos_syscall_process::replacement::{Existing, Name, injected, moved};
use atomos_trash::directory::{Directory, Kind, Making};
use atomos_trash::info::Info;
use atomos_trash::{Error, Step, Trash};
use jiff::civil::DateTime;
use proptest::prelude::*;

/// What a test's step answered, or the test fails saying why.
fn sure<T, E: std::error::Error>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A directory of the test's own (CONTRIBUTING §5d rule 31), on one file
/// system with the trash's.
fn scratch() -> tempfile::TempDir {
    sure(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")))
}

/// The person the tests run as.
fn uid() -> u32 {
    atomos_syscall::process::getuid().as_raw()
}

/// When the tests put files in the trash.
fn when() -> DateTime {
    sure("2026-12-26T21:52:07.25".parse::<DateTime>())
}

/// A mount table of `mounts`, each a place and its type, written into
/// `scratch` as the kernel writes `/proc/self/mountinfo`.
fn table(scratch: &Path, mounts: &[(&Path, &str)]) -> PathBuf {
    let mut text = String::from("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n");
    for (index, (place, kind)) in mounts.iter().enumerate() {
        let _ = writeln!(
            text,
            "{} 1 8:{} / {} rw - {kind} /dev/sdb{} rw",
            index + 2,
            index + 2,
            place.display(),
            index + 1
        );
    }
    let path = scratch.join("mountinfo");
    sure(fs::write(&path, text));
    path
}

/// The person's trash with its data directory in `scratch`.
fn person(scratch: &Path, mounts: &[(&Path, &str)]) -> Trash {
    Trash::new(&scratch.join("data"), uid(), &table(scratch, mounts))
}

/// The mode bits of `path`, a link itself.
fn mode(path: &Path) -> u32 {
    sure(fs::symlink_metadata(path)).permissions().mode() & 0o7777
}

/// Verifies: the Trash Specification 1.0's home trash and its order of a
/// put -- the information file first, then the file under the same name.
/// Technique: equivalence partitioning -- a file and a folder.
/// Oracle: the specification: `files/<name>` and `info/<name>.trashinfo`
/// saying the absolute path and the local time to the second, the
/// directories their owner's alone.
#[test]
fn a_file_put_in_the_home_trash_has_its_information_beside_it() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    let file = scratch.path().join("notes.txt");
    sure(fs::write(&file, b"notes"));
    let trashed = sure(trash.put(&file, &when()));
    assert_eq!(trashed.directory, *trash.home());
    assert_eq!(trashed.directory.kind(), Kind::Home);
    assert_eq!(trashed.name, "notes.txt");
    assert_eq!(trashed.original, file);
    assert!(!file.exists());
    assert_eq!(sure(fs::read(trashed.file())), b"notes");
    let info = sure(fs::read_to_string(trashed.info_file()));
    assert!(info.starts_with("[Trash Info]\nPath=/"), "{info}");
    assert!(
        info.ends_with("\nDeletionDate=2026-12-26T21:52:07\n"),
        "{info}"
    );
    let second = sure("2026-12-26T21:52:07".parse::<DateTime>());
    assert_eq!(
        Info::read(&info),
        Ok(Info {
            path: file.clone(),
            deleted: second
        })
    );
    assert_eq!(trashed.deleted, second);
    for directory in [
        scratch.path().join("data"),
        trash.home().root().to_owned(),
        trash.home().files(),
        trash.home().info(),
    ] {
        assert_eq!(mode(&directory), 0o700, "{}", directory.display());
    }
    assert_eq!(mode(&trashed.info_file()), 0o600);
    let folder = scratch.path().join("folder");
    sure(fs::create_dir_all(folder.join("inside")));
    let folder_trashed = sure(trash.put(&folder, &when()));
    assert!(folder_trashed.file().join("inside").is_dir());
}

/// Verifies: names in a trash are unique, and a file in `files` without
/// its information is never replaced.
/// Technique: state transition -- the same name put in three times, and
/// a name taken by a file without information. Oracle: the specification
/// ("each subsequent trashing must not overwrite a previous copy").
#[test]
fn a_name_taken_in_the_trash_is_numbered_and_never_replaced() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    let file = scratch.path().join("report.pdf");
    let mut names = Vec::new();
    for content in [&b"1"[..], b"2"] {
        sure(fs::write(&file, content));
        names.push(sure(trash.put(&file, &when())).name);
    }
    sure(fs::write(
        trash.home().files().join("report (3).pdf"),
        b"another's",
    ));
    sure(fs::write(&file, b"3"));
    names.push(sure(trash.put(&file, &when())).name);
    assert_eq!(names, ["report.pdf", "report (2).pdf", "report (4).pdf"]);
    assert_eq!(
        sure(fs::read(trash.home().files().join("report (3).pdf"))),
        b"another's"
    );
    assert!(
        !trash
            .home()
            .info()
            .join("report (3).pdf.trashinfo")
            .exists()
    );
}

/// Verifies: what is no file in a folder is refused, and nothing written.
/// Technique: equivalence partitioning of the refusals. Oracle: the
/// specification's original location, an absolute path of a file.
#[test]
fn what_cannot_be_put_in_the_trash_is_refused() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    assert!(matches!(
        trash.put(Path::new("relative.txt"), &when()),
        Err(Error::Relative { .. })
    ));
    assert!(matches!(
        trash.put(Path::new("/"), &when()),
        Err(Error::Unnamed { .. })
    ));
    assert!(matches!(
        trash.put(&scratch.path().join("absent"), &when()),
        Err(Error::Io { .. })
    ));
    assert!(
        !trash
            .home()
            .root()
            .join("info")
            .join("absent.trashinfo")
            .exists()
    );
    // A file placed by its folder's descriptor, its place said relative.
    sure(fs::write(scratch.path().join("a"), b"a"));
    let folder = sure(fs::File::open(scratch.path()));
    assert!(matches!(
        trash
            .home()
            .put_at(folder.as_fd(), "a".as_ref(), Path::new("a"), &when()),
        Err(Error::Relative { .. })
    ));
    assert!(scratch.path().join("a").exists());
}

/// Verifies: what the trash says of a failure names its step and never a
/// path, so that a caller's journal keeps no person's file name (§12d).
/// Technique: equivalence partitioning -- every error, each of a file
/// named by a rare word. Oracle: the word is in no text.
#[test]
fn no_error_says_a_person_s_file_name() {
    let path = PathBuf::from("/home/p/xylophonic-quokka");
    let io = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let errors = [
        Error::Relative { path: path.clone() },
        Error::Unnamed { path: path.clone() },
        Error::NoTrash { path: path.clone() },
        Error::OtherFileSystem { path: path.clone() },
        Error::Unusable {
            step: Step::Restore,
            path: path.clone(),
        },
        Error::Occupied { path: path.clone() },
        Error::NotInTrash { path: path.clone() },
        Error::NoInfo { path: path.clone() },
        Error::Replaced { path: path.clone() },
        Error::NoFreeName { path: path.clone() },
        Error::TooMany {
            step: Step::List,
            path: path.clone(),
        },
        Error::Io {
            step: Step::Delete,
            path: path.clone(),
            source: io(),
        },
    ];
    for error in errors {
        let said = atomos_error::said(&error);
        assert_ne!(said, "");
        assert!(!said.contains("xylophonic"), "{said}");
    }
}

/// Verifies: a file on a file system that is no person's disk -- shared
/// memory, gone at the next boot -- goes into no trash, and stays where it
/// is. Technique: equivalence partitioning -- `tmpfs`. Oracle: the
/// specification ("It MAY also choose to provide trashing in the top
/// directories of some or all mounted resources").
#[test]
fn a_file_on_a_file_system_of_the_system_s_own_goes_into_no_trash() {
    // Under /dev/shm, not CARGO_TARGET_TMPDIR: the case is a file on
    // another file system than the person's trash (as the portal's test).
    let elsewhere = sure(tempfile::tempdir_in("/dev/shm"));
    let file = elsewhere.path().join("notes.txt");
    sure(fs::write(&file, b"notes"));
    let scratch = scratch();
    let trash = person(scratch.path(), &[(Path::new("/dev/shm"), "tmpfs")]);
    assert_ne!(
        sure(fs::metadata(&file)).dev(),
        sure(fs::metadata(scratch.path())).dev(),
        "two file systems"
    );
    assert!(matches!(
        trash.put(&file, &when()),
        Err(Error::NoTrash { path }) if path == file
    ));
    assert!(file.exists());
    assert!(!elsewhere.path().join(format!(".Trash-{}", uid())).exists());
}

/// Verifies: a trash's `files` takes a file by a rename only from its own
/// file system. Technique: error guessing -- a home trash asked for a
/// file elsewhere. Oracle: rename(2) within one file system.
#[test]
fn a_trash_takes_no_file_of_another_file_system() {
    // Under /dev/shm, not CARGO_TARGET_TMPDIR: another file system.
    let elsewhere = sure(tempfile::tempdir_in("/dev/shm"));
    let file = elsewhere.path().join("notes.txt");
    sure(fs::write(&file, b"notes"));
    let scratch = scratch();
    let home = Directory::home(&scratch.path().join("data"), uid());
    assert!(matches!(
        home.put(&file, &when()),
        Err(Error::OtherFileSystem { path }) if path == file
    ));
    assert!(file.exists());
}

/// Verifies: the trash takes what it would put, and makes nothing to tell
/// it. Technique: equivalence partitioning -- a file of the data
/// directory's file system before its trash is made and after, a link
/// asked of itself, a path that is gone or relative, and a file on a file
/// system that keeps no trash and on one that keeps one. Oracle:
/// [`Trash::put`], which takes the first and refuses the file system that
/// keeps none.
#[test]
fn the_trash_takes_what_it_would_put() {
    // Under /dev/shm, not CARGO_TARGET_TMPDIR: another file system, which
    // the mount table says keeps no trash or keeps one.
    let elsewhere = sure(tempfile::tempdir_in("/dev/shm"));
    let other = elsewhere.path().join("notes.txt");
    sure(fs::write(&other, b"notes"));
    let scratch = scratch();
    let shared = Path::new("/dev/shm");
    let trash = person(scratch.path(), &[(shared, "tmpfs")]);
    let file = scratch.path().join("a");
    sure(fs::write(&file, b"a"));
    let link = scratch.path().join("link");
    sure(symlink(&other, &link));
    assert!(trash.takes(&file), "before the trash is made");
    assert!(!scratch.path().join("data").exists(), "nothing made");
    assert!(trash.takes(&link), "a link is asked of itself");
    assert!(!trash.takes(&scratch.path().join("gone")));
    assert!(!trash.takes(Path::new("a")));
    assert!(!trash.takes(&other));
    assert!(matches!(
        trash.put(&other, &when()),
        Err(Error::NoTrash { .. })
    ));
    assert!(trash.put(&file, &when()).is_ok());
    sure(fs::write(&file, b"a again"));
    assert!(trash.takes(&file), "once the trash is made");
    assert!(trash.put(&link, &when()).is_ok());
    let disk = person(scratch.path(), &[(shared, "vfat")]);
    assert!(disk.takes(&other), "a disk's file");
}

/// Verifies: the Trash Specification 1.0's top directories: `.Trash-$uid`
/// made where the administrator made no `.Trash`, its owner's alone, and
/// the path said relative to the top directory.
/// Technique: state transition -- found before it is made, made by a put,
/// found after. Oracle: the specification's method (2).
#[test]
fn a_top_directory_s_own_trash_is_made_for_a_put_and_its_path_is_relative() {
    let scratch = scratch();
    let top = scratch.path().join("stick");
    sure(fs::create_dir_all(top.join("photos")));
    assert_eq!(Directory::top(&top, uid(), Making::Found), None);
    let directory = Directory::top(&top, uid(), Making::Made).unwrap_or_else(|| panic!("made"));
    assert_eq!(directory.kind(), Kind::Own);
    assert_eq!(directory.root(), top.join(format!(".Trash-{}", uid())));
    assert_eq!(mode(directory.root()), 0o700);
    let file = top.join("photos/a.jpg");
    sure(fs::write(&file, b"jpeg"));
    let trashed = sure(directory.put(&file, &when()));
    let info = sure(fs::read_to_string(trashed.info_file()));
    assert!(info.contains("\nPath=photos/a.jpg\n"), "{info}");
    let (entries, truncated) = sure(directory.list(10));
    assert!(!truncated);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].original.as_deref(), Some(file.as_path()));
    assert_eq!(Directory::top(&top, uid(), Making::Found), Some(directory));
}

/// Verifies: a file and a folder put in a removable disk's trash, and
/// restored, keep their content at their new names where the power is cut
/// after, on FAT -- a stick's file system more often than not.
/// Technique: fault injection -- the moves made as on FAT through the
/// replacement's `fault-injection`, the power cut after each put and each
/// restore. Oracle: FAT's rename (Linux 6.12, `vfat_rename`): what was
/// moved and not synced under its new name is empty there after a cut;
/// the specification's put and restore move the file, whole.
#[test]
fn a_removable_disk_s_trash_on_fat_keeps_what_it_takes_and_gives_back_at_a_power_cut() {
    let scratch = scratch();
    let top = scratch.path().join("stick");
    let (file, folder) = (top.join("photos/a.jpg"), top.join("photos/album"));
    sure(fs::create_dir_all(&folder));
    sure(fs::write(&file, b"jpeg"));
    sure(fs::write(folder.join("b.jpg"), b"jpeg"));
    let directory = Directory::top(&top, uid(), Making::Made).unwrap_or_else(|| panic!("made"));
    let fat = injected::on_fat();
    for original in [&file, &folder] {
        let trashed = sure(directory.put(original, &when()));
        assert!(
            sure(injected::kept_at_a_power_cut(&trashed.file())),
            "put: {}",
            original.display()
        );
        assert_eq!(sure(directory.restore(&trashed)), *original);
        assert!(
            sure(injected::kept_at_a_power_cut(original)),
            "restored: {}",
            original.display()
        );
    }
    drop(fat);
    assert_eq!(sure(fs::read(&file)), b"jpeg");
    assert_eq!(sure(fs::read(folder.join("b.jpg"))), b"jpeg");
}

/// Verifies: a put and a restore on a removable disk whose sync of the
/// moved file fails, as a stick pulled out answers, say so, and the file
/// keeps its information: in the trash after the put, and the information
/// there until the restore has ended.
/// Technique: fault injection -- the sync under the new name refused on
/// FAT through the replacement's `fault-injection`. Oracle: the Trash
/// Specification 1.0: a file in the trash has its information file, and
/// one without it is no entry anyone can restore.
#[test]
fn a_move_on_fat_whose_sync_fails_is_said_and_keeps_the_file_s_information() {
    let scratch = scratch();
    let top = scratch.path().join("stick");
    let file = top.join("photos/a.jpg");
    sure(fs::create_dir_all(top.join("photos")));
    sure(fs::write(&file, b"jpeg"));
    let directory = Directory::top(&top, uid(), Making::Made).unwrap_or_else(|| panic!("made"));
    let fat = injected::on_fat();
    let refused = injected::syncs_on_fat_refused();
    assert!(matches!(
        directory.put(&file, &when()),
        Err(Error::Io {
            step: Step::Put,
            ..
        })
    ));
    assert!(!file.exists());
    let (entries, _) = sure(directory.list(10));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].original.as_deref(), Some(file.as_path()));
    assert!(matches!(
        directory.restore_entry(&entries[0]),
        Err(Error::Io {
            step: Step::Restore,
            ..
        })
    ));
    assert_eq!(sure(fs::read(&file)), b"jpeg");
    assert!(entries[0].info_file().exists());
    drop((refused, fat));
}

/// Verifies: the Trash Specification 1.0's method (1), and its checks.
/// Technique: equivalence partitioning -- `.Trash` sticky, not sticky, a
/// link, a file; `$uid` in it a link. Oracle: the specification: only a
/// sticky directory that is no link is used, and a trash that fails a
/// check is passed over for `.Trash-$uid`, as GIO passes it over.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn an_administrator_s_trash_is_used_only_where_it_passes_its_checks() {
    let scratch = scratch();
    let sticky = scratch.path().join("sticky");
    sure(fs::create_dir_all(sticky.join(".Trash")));
    sure(fs::set_permissions(
        sticky.join(".Trash"),
        fs::Permissions::from_mode(0o1777),
    ));
    let shared = Directory::top(&sticky, uid(), Making::Made).unwrap_or_else(|| panic!("shared"));
    assert_eq!(shared.kind(), Kind::Shared);
    assert_eq!(shared.root(), sticky.join(".Trash").join(uid().to_string()));
    assert_eq!(mode(shared.root()), 0o700);

    let plain = scratch.path().join("plain");
    sure(fs::create_dir_all(plain.join(".Trash")));
    sure(fs::set_permissions(
        plain.join(".Trash"),
        fs::Permissions::from_mode(0o777),
    ));
    let own = Directory::top(&plain, uid(), Making::Made).map(|directory| directory.kind());
    assert_eq!(own, Some(Kind::Own));
    assert!(!plain.join(".Trash").join(uid().to_string()).exists());

    let linked = scratch.path().join("linked");
    let target = scratch.path().join("target");
    sure(fs::create_dir_all(&linked));
    sure(fs::create_dir_all(&target));
    sure(fs::set_permissions(
        &target,
        fs::Permissions::from_mode(0o1777),
    ));
    sure(symlink(&target, linked.join(".Trash")));
    let own = Directory::top(&linked, uid(), Making::Made).map(|directory| directory.kind());
    assert_eq!(own, Some(Kind::Own));
    assert!(
        sure(fs::read_dir(&target)).next().is_none(),
        "nothing through the link"
    );

    let inner = scratch.path().join("inner");
    sure(fs::create_dir_all(inner.join(".Trash")));
    sure(fs::set_permissions(
        inner.join(".Trash"),
        fs::Permissions::from_mode(0o1777),
    ));
    sure(symlink(
        &target,
        inner.join(".Trash").join(uid().to_string()),
    ));
    let own = Directory::top(&inner, uid(), Making::Made).map(|directory| directory.kind());
    assert_eq!(own, Some(Kind::Own));
    assert!(
        sure(fs::read_dir(&target)).next().is_none(),
        "nothing through the link"
    );
}

/// Verifies: a top directory's trash of another person's is never used.
/// Technique: error guessing -- the trash named for the person but owned
/// by another, as a planted one or a FAT file system's is. Oracle: the
/// specification: `$topdir/.Trash-$uid` is the person's.
#[test]
fn a_top_directory_trash_owned_by_another_is_no_trash() {
    let scratch = scratch();
    let top = scratch.path().join("stick");
    sure(fs::create_dir_all(&top));
    let another = uid() + 1;
    sure(fs::create_dir_all(top.join(format!(".Trash-{another}"))));
    // The directory is the test's: as `another`'s trash it is someone else's.
    assert_eq!(Directory::top(&top, another, Making::Made), None);
}

/// Verifies: a link planted as the home trash or in it sends nothing
/// elsewhere (CVE-2026-40354's class).
/// Technique: error guessing -- `Trash`, `files` and `info` each a link.
/// Oracle: no file and no information written through a link, and the
/// trash refused as unusable.
#[test]
fn a_trash_planted_as_a_link_is_not_followed() {
    for planted in ["Trash", "Trash/files", "Trash/info"] {
        let scratch = scratch();
        let data = scratch.path().join("data");
        let target = scratch.path().join("target");
        sure(fs::create_dir_all(&target));
        let link = data.join(planted);
        sure(fs::create_dir_all(
            link.parent()
                .unwrap_or_else(|| panic!("{planted} has a parent")),
        ));
        sure(symlink(&target, &link));
        let trash = person(scratch.path(), &[]);
        let file = scratch.path().join("notes.txt");
        sure(fs::write(&file, b"notes"));
        assert!(
            matches!(trash.put(&file, &when()), Err(Error::Unusable { .. })),
            "{planted}"
        );
        assert!(file.exists());
        assert!(sure(fs::read_dir(&target)).next().is_none(), "{planted}");
    }
}

/// Verifies: a file is restored to its place, never over what is there,
/// and an undo restores only what it put there.
/// Technique: state transition -- restored; occupied; the trash's name
/// taken by another file; the same place put in again. Oracle: the
/// specification's restore, and the record's place and date.
#[test]
fn a_file_is_restored_to_its_place_and_never_over_what_is_there() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    let file = scratch.path().join("a.txt");
    sure(fs::write(&file, b"first"));
    let first = sure(trash.put(&file, &when()));
    sure(fs::write(&file, b"in the way"));
    assert!(matches!(
        first.directory.restore(&first),
        Err(Error::Occupied { path }) if path == file
    ));
    sure(fs::remove_file(&file));
    assert_eq!(sure(first.directory.restore(&first)), file);
    assert_eq!(sure(fs::read(&file)), b"first");
    assert!(!first.info_file().exists());
    assert!(matches!(
        first.directory.restore(&first),
        Err(Error::Replaced { .. })
    ));

    let again = sure(trash.put(&file, &when()));
    let later = sure("2026-12-27T08:00:00".parse::<DateTime>());
    sure(fs::create_dir_all(scratch.path().join("other")));
    let other = scratch.path().join("other/a.txt");
    // What `again` put there leaves the trash for good, as Files empties it.
    sure(fs::remove_file(again.file()));
    sure(fs::remove_file(again.info_file()));
    sure(fs::write(&other, b"other"));
    let taken = sure(trash.home().put(&other, &later));
    assert_eq!(taken.name, again.name, "the name taken again");
    assert!(matches!(
        again.directory.restore(&again),
        Err(Error::Replaced { .. })
    ));
    assert!(taken.file().exists());
}

/// Verifies: what a listing found is restored where its information says,
/// the folders on the way made; an entry without information is not.
/// Technique: equivalence partitioning. Oracle: the specification.
#[test]
fn an_entry_is_restored_where_its_information_says_its_folders_made() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    let folder = scratch.path().join("deep/er");
    sure(fs::create_dir_all(&folder));
    let file = folder.join("a.txt");
    sure(fs::write(&file, b"a"));
    let _ = sure(trash.put(&file, &when()));
    sure(fs::remove_dir_all(scratch.path().join("deep")));
    sure(fs::write(
        trash.home().files().join("orphan"),
        b"no information",
    ));
    let contents = sure(trash.list(10));
    let names: Vec<_> = contents
        .entries
        .iter()
        .map(|entry| entry.name.clone())
        .collect();
    assert_eq!(names, ["a.txt", "orphan"]);
    assert_eq!(
        sure(
            contents.entries[0]
                .directory
                .restore_entry(&contents.entries[0])
        ),
        file
    );
    assert!(file.exists());
    assert!(matches!(
        contents.entries[1]
            .directory
            .restore_entry(&contents.entries[1]),
        Err(Error::NoInfo { .. })
    ));
}

/// Verifies: a listing shows every trash it finds, the home trash first,
/// and makes none; a file system of the system's own is not looked at.
/// Technique: combinatorial -- a mount with a trash, one without, one of
/// the system's own with a trash planted; a bound reached. Oracle: the
/// specification: "all trash directories it can find".
#[test]
fn a_listing_shows_every_trash_and_makes_none() {
    let scratch = scratch();
    let stick = scratch.path().join("stick");
    let disk = scratch.path().join("disk");
    let system = scratch.path().join("system");
    for top in [&stick, &disk, &system] {
        sure(fs::create_dir_all(top));
    }
    let on_stick = Directory::top(&stick, uid(), Making::Made).unwrap_or_else(|| panic!("made"));
    let photo = stick.join("photo.jpg");
    sure(fs::write(&photo, b"jpeg"));
    let _ = sure(on_stick.put(&photo, &when()));
    let planted = Directory::top(&system, uid(), Making::Made).unwrap_or_else(|| panic!("made"));
    let hidden = system.join("hidden");
    sure(fs::write(&hidden, b"x"));
    let _ = sure(planted.put(&hidden, &when()));
    let trash = person(
        scratch.path(),
        &[(&stick, "vfat"), (&disk, "ext4"), (&system, "tmpfs")],
    );
    let file = scratch.path().join("notes.txt");
    sure(fs::write(&file, b"notes"));
    let _ = sure(trash.put(&file, &when()));
    let directories = trash.directories();
    assert_eq!(directories, [trash.home().clone(), on_stick.clone()]);
    assert!(
        !disk.join(format!(".Trash-{}", uid())).exists(),
        "none made"
    );
    let contents = sure(trash.list(10));
    let originals: Vec<_> = contents
        .entries
        .iter()
        .map(|entry| entry.original.clone())
        .collect();
    assert_eq!(originals, [Some(file), Some(photo)]);
    assert!(!contents.truncated);
    let bounded = sure(trash.list(1));
    assert_eq!(bounded.entries.len(), 1);
    assert!(bounded.truncated);
}

/// Verifies: a listing reads no link in a trash and no information
/// through one. Technique: error guessing -- an information file that is
/// a link to a valid one. Oracle: an entry without information.
#[test]
fn an_information_file_that_is_a_link_is_not_read() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    let file = scratch.path().join("a.txt");
    sure(fs::write(&file, b"a"));
    let trashed = sure(trash.put(&file, &when()));
    let elsewhere = scratch.path().join("elsewhere.trashinfo");
    sure(moved(
        Name::path(&trashed.info_file()),
        Name::path(&elsewhere),
        Existing::Refused,
    ));
    sure(symlink(&elsewhere, trashed.info_file()));
    let contents = sure(trash.list(10));
    assert_eq!(contents.entries.len(), 1);
    assert_eq!(contents.entries[0].info, None);
}

/// Verifies: emptying is the caller's, ended by forgetting each entry's
/// information, never through a link. Technique: state transition --
/// forgotten twice, and a name that is a path. Oracle: no information
/// left, and no name outside `info` touched.
#[test]
fn an_entry_s_information_is_forgotten_only_in_its_trash() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    let file = scratch.path().join("a.txt");
    sure(fs::write(&file, b"a"));
    let trashed = sure(trash.put(&file, &when()));
    let opened = sure(trash.home().existing(Step::Delete)).unwrap_or_else(|| panic!("there"));
    let names = sure(trash.home().names(&opened, Step::Delete));
    assert_eq!(names, ["a.txt"]);
    sure(fs::remove_file(trashed.file()));
    sure(trash.home().forget(&opened, &trashed.name));
    sure(trash.home().forget(&opened, &trashed.name));
    assert!(!trashed.info_file().exists());
    assert!(matches!(
        trash.home().forget(&opened, std::ffi::OsStr::new("../a")),
        Err(Error::NotInTrash { .. })
    ));
    let absent = Directory::home(&scratch.path().join("none"), uid());
    assert!(sure(absent.existing(Step::List)).is_none());
    assert_eq!(sure(absent.list(5)), (Vec::new(), false));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: what is put in the trash and restored is back, unchanged.
    /// Technique: property over generated names and contents. Oracle: the
    /// round trip, the trash left empty.
    #[test]
    fn a_file_put_in_the_trash_and_restored_is_back_at_its_place(
        name in "[^/\\x00.][^/\\x00]{0,40}",
        content in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let scratch = scratch();
        let trash = person(scratch.path(), &[]);
        let file = scratch.path().join(&name);
        prop_assume!(!file.exists());
        sure(fs::write(&file, &content));
        let trashed = sure(trash.put(&file, &when()));
        prop_assert!(!file.exists());
        prop_assert_eq!(sure(trashed.directory.restore(&trashed)), file.clone());
        prop_assert_eq!(sure(fs::read(&file)), content);
        prop_assert_eq!(sure(trash.list(5)).entries.len(), 0);
    }
}

/// Verifies: a name too long for its information file's is cut, at a
/// character where it is UTF-8 and at a byte where not, and restored whole.
/// Technique: boundary value -- 248 bytes of two-byte characters, 250
/// bytes of no UTF-8. Oracle: `NAME_MAX`, 255 bytes, for the information
/// file's name.
#[test]
fn a_name_too_long_for_its_information_file_is_cut_and_restored_whole() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    let long = "\u{e9}".repeat(124);
    let bytes = std::ffi::OsString::from_vec(vec![0xff; 250]);
    for (name, kept) in [(std::ffi::OsString::from(&long), 244), (bytes, 245)] {
        let file = scratch.path().join(&name);
        sure(fs::write(&file, b"x"));
        let trashed = sure(trash.put(&file, &when()));
        assert_eq!(trashed.name.len(), kept);
        assert!(name.as_bytes().starts_with(trashed.name.as_bytes()));
        let info = trashed.info_file();
        assert!(info.file_name().map_or(0, std::ffi::OsStr::len) <= 255);
        assert_eq!(sure(trashed.directory.restore(&trashed)), file);
    }
}

/// Verifies: a file its folder will not give up is not put in, and its
/// information goes again; a file whose information cannot be written is
/// not moved; past every name tried, nothing is put in.
/// Technique: error guessing -- a folder and an `info` without write
/// permission, and every name taken. Oracle: an empty `info`, the file in its place.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_put_that_cannot_be_ended_leaves_nothing_in_the_trash() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    let closed = scratch.path().join("closed");
    sure(fs::create_dir_all(&closed));
    sure(fs::write(closed.join("a"), b"a"));
    sure(fs::set_permissions(
        &closed,
        fs::Permissions::from_mode(0o555),
    ));
    let refused = trash.put(&closed.join("a"), &when());
    sure(fs::set_permissions(
        &closed,
        fs::Permissions::from_mode(0o755),
    ));
    let Err(Error::Io {
        step: Step::Put,
        source,
        ..
    }) = &refused
    else {
        panic!("refused: {refused:?}");
    };
    assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(sure(fs::read_dir(trash.home().info())).count(), 0);

    // An `info` that takes no information file: nothing is moved.
    let info = trash.home().info();
    let file = scratch.path().join("w");
    sure(fs::write(&file, b"w"));
    sure(fs::set_permissions(
        &info,
        fs::Permissions::from_mode(0o500),
    ));
    let refused = trash.put(&file, &when());
    sure(fs::set_permissions(
        &info,
        fs::Permissions::from_mode(0o700),
    ));
    assert!(
        matches!(&refused, Err(Error::Io { step: Step::Put, path, .. }) if path.starts_with(&info)),
        "{refused:?}"
    );
    assert!(file.exists());
    assert_eq!(sure(fs::read_dir(&info)).count(), 0);

    sure(fs::write(info.join("x.trashinfo"), b""));
    for attempt in 2..=atomos_trash::ATTEMPTS {
        sure(fs::write(
            info.join(format!("x ({attempt}).trashinfo")),
            b"",
        ));
    }
    let file = scratch.path().join("x");
    sure(fs::write(&file, b"x"));
    let refused = trash.put(&file, &when());
    assert!(
        matches!(refused, Err(Error::NoFreeName { .. })),
        "{refused:?}"
    );
    assert!(file.exists());
}

/// Verifies: an undo restores nothing that is not its trash's, nor through
/// a folder that is gone or closed, and says the information it could not
/// take away. Technique: error guessing. Oracle: the file stays in the
/// trash, or is back with the error naming what is left.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_restore_that_cannot_be_done_says_why() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    let folder = scratch.path().join("d");
    sure(fs::create_dir_all(&folder));
    let file = folder.join("a");
    sure(fs::write(&file, b"a"));
    let trashed = sure(trash.put(&file, &when()));
    let other = Directory::home(&scratch.path().join("elsewhere"), uid());
    assert!(matches!(
        other.restore(&trashed),
        Err(Error::NotInTrash { .. })
    ));
    for name in ["../a", ".", ""] {
        let named = atomos_trash::directory::Trashed {
            name: name.into(),
            ..trashed.clone()
        };
        assert!(
            matches!(trash.home().restore(&named), Err(Error::NotInTrash { .. })),
            "{name}"
        );
    }
    sure(fs::set_permissions(
        &folder,
        fs::Permissions::from_mode(0o555),
    ));
    let closed = trash.home().restore(&trashed);
    sure(fs::set_permissions(
        &folder,
        fs::Permissions::from_mode(0o755),
    ));
    assert!(
        matches!(&closed, Err(Error::Io { step: Step::Restore, path, .. }) if *path == file),
        "{closed:?}"
    );
    assert!(trashed.file().exists() && trashed.info_file().exists());
    sure(fs::remove_dir(&folder));
    let gone = trash.home().restore(&trashed);
    assert!(
        matches!(
            gone,
            Err(Error::Io {
                step: Step::Restore,
                ..
            })
        ),
        "{gone:?}"
    );
    sure(fs::create_dir_all(&folder));
    sure(fs::set_permissions(
        trash.home().info(),
        fs::Permissions::from_mode(0o500),
    ));
    let kept = trash.home().restore(&trashed);
    sure(fs::set_permissions(
        trash.home().info(),
        fs::Permissions::from_mode(0o700),
    ));
    assert!(
        matches!(&kept, Err(Error::Io { step: Step::Restore, path, .. }) if *path == trashed.info_file()),
        "{kept:?}"
    );
    assert_eq!(sure(fs::read(&file)), b"a");
}

/// Verifies: a listing reads each entry's information as GLib reads a key
/// file, passes over what does not read, and takes a relative path from
/// the folder the trash is in. Technique: equivalence partitioning.
/// Oracle: the specification.
#[test]
fn a_listing_reads_what_reads_and_takes_a_relative_path_from_the_trash_s_folder() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    let file = scratch.path().join("a");
    sure(fs::write(&file, b"a"));
    let _ = sure(trash.put(&file, &when()));
    let (files, info) = (trash.home().files(), trash.home().info());
    sure(fs::write(files.join("e"), b""));
    sure(fs::write(info.join("e.trashinfo"), b"[Other]\n"));
    sure(fs::write(files.join("f"), b""));
    sure(fs::write(
        info.join("f.trashinfo"),
        b"[Trash Info]\nPath=f\nDeletionDate=2026-01-02T03:04:05\n",
    ));
    let contents = sure(trash.list(10));
    let originals: Vec<_> = contents
        .entries
        .iter()
        .map(|entry| entry.original.clone())
        .collect();
    assert_eq!(
        originals,
        [Some(file), None, Some(scratch.path().join("data/f"))]
    );
}

/// Verifies: a listing's entry is restored only by its own trash, and only
/// where its information says a file in a folder. Technique: error
/// guessing -- another trash's entry, information that is a directory,
/// `Path=/`. Oracle: the error's kind, and the entries still in the trash.
#[test]
fn an_entry_that_cannot_be_restored_says_why() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    for name in ["a", "b"] {
        sure(fs::write(scratch.path().join(name), name));
        let _ = sure(trash.put(&scratch.path().join(name), &when()));
    }
    let (files, info) = (trash.home().files(), trash.home().info());
    sure(fs::remove_file(info.join("a.trashinfo")));
    sure(fs::create_dir(info.join("a.trashinfo")));
    sure(fs::write(
        info.join("b.trashinfo"),
        b"[Trash Info]\nPath=/\nDeletionDate=2026-01-02T03:04:05\n",
    ));
    let contents = sure(trash.list(10));
    let [unsaid, root] = contents.entries.as_slice() else {
        panic!("two entries: {:?}", contents.entries)
    };
    assert!(unsaid.info.is_none() && unsaid.original.is_none());
    assert!(matches!(
        trash.home().restore_entry(unsaid),
        Err(Error::NoInfo { .. })
    ));
    assert_eq!(root.original.as_deref(), Some(Path::new("/")));
    assert!(matches!(
        trash.home().restore_entry(root),
        Err(Error::Unnamed { .. })
    ));
    let other = Directory::home(&scratch.path().join("elsewhere"), uid());
    assert!(matches!(
        other.restore_entry(root),
        Err(Error::NotInTrash { .. })
    ));
    assert!(files.join("a").exists() && files.join("b").exists());
}

/// Verifies: a trash that cannot be read, or is no directory, or cannot be
/// made, says so as the step it was. Technique: error guessing. Oracle:
/// the error's kind and step.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_trash_that_cannot_be_used_says_so() {
    let scratch = scratch();
    let trash = person(scratch.path(), &[]);
    let file = scratch.path().join("a");
    sure(fs::write(&file, b"a"));
    let _ = sure(trash.put(&file, &when()));
    sure(fs::set_permissions(
        trash.home().files(),
        fs::Permissions::from_mode(0o300),
    ));
    let listed = trash.list(10);
    sure(fs::set_permissions(
        trash.home().files(),
        fs::Permissions::from_mode(0o700),
    ));
    assert!(
        matches!(
            &listed,
            Err(Error::Io {
                step: Step::List,
                ..
            })
        ),
        "{listed:?}"
    );
    // Said without the path: a path is a person's file (§12d).
    assert_eq!(
        listed.err().map(|error| error.to_string()),
        Some("could not list the trash".to_owned())
    );

    let broken = scratch.path().join("broken");
    sure(fs::create_dir_all(broken.join("data")));
    sure(fs::write(broken.join("data/Trash"), b""));
    sure(fs::write(broken.join("a"), b"a"));
    let trash = person(&broken, &[]);
    assert!(matches!(trash.list(1), Err(Error::Unusable { .. })));
    assert!(matches!(
        trash.put(&broken.join("a"), &when()),
        Err(Error::Unusable { .. })
    ));

    let closed = scratch.path().join("closed");
    sure(fs::create_dir_all(closed.join("data")));
    sure(fs::write(closed.join("a"), b"a"));
    sure(fs::set_permissions(
        closed.join("data"),
        fs::Permissions::from_mode(0o500),
    ));
    let put = person(&closed, &[]).put(&closed.join("a"), &when());
    sure(fs::set_permissions(
        closed.join("data"),
        fs::Permissions::from_mode(0o700),
    ));
    assert!(
        matches!(
            put,
            Err(Error::Io {
                step: Step::Put,
                ..
            })
        ),
        "{put:?}"
    );

    let blocked = Trash::new(
        &broken.join("a/data"),
        uid(),
        &scratch.path().join("mountinfo"),
    );
    let put = blocked.put(&broken.join("a"), &when());
    assert!(
        matches!(&put, Err(Error::Io { step: Step::Put, path, .. }) if *path == broken.join("a/data")),
        "{put:?}"
    );
    assert_eq!(
        put.err().map(|error| error.to_string()),
        Some("could not put in the trash".to_owned())
    );
    // The home trash asked alone makes its data directory as a put does.
    assert!(matches!(
        blocked.home().put(&broken.join("a"), &when()),
        Err(Error::Io {
            step: Step::Put,
            path,
            ..
        }) if path == broken.join("a/data")
    ));
    assert!(broken.join("a").is_file());
}

/// Verifies: the Trash Specification 1.0's "all trash directories it can
/// find": a top directory's `.Trash-$uid` listed beside its `.Trash/$uid`,
/// and a disk whose trash cannot be listed passed over for the rest.
/// Technique: state transition -- the person's own trash made before the
/// administrator's `.Trash`; a trash whose `files` is a link. Oracle: every
/// entry listed, the broken trash said in `unlisted`.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn every_trash_of_a_disk_is_listed_and_a_broken_one_passed_over() {
    let scratch = scratch();
    let stick = scratch.path().join("stick");
    let broken = scratch.path().join("broken");
    sure(fs::create_dir_all(&stick));
    sure(fs::create_dir_all(broken.join(format!(".Trash-{}", uid()))));
    sure(symlink(
        scratch.path(),
        broken.join(format!(".Trash-{}/files", uid())),
    ));
    let own = Directory::top(&stick, uid(), Making::Made).unwrap_or_else(|| panic!("made"));
    sure(fs::write(stick.join("old"), b"old"));
    let _ = sure(own.put(&stick.join("old"), &when()));
    sure(fs::create_dir_all(stick.join(".Trash")));
    sure(fs::set_permissions(
        stick.join(".Trash"),
        fs::Permissions::from_mode(0o1777),
    ));
    let shared = Directory::top(&stick, uid(), Making::Made).unwrap_or_else(|| panic!("made"));
    assert_eq!(shared.kind(), Kind::Shared);
    sure(fs::write(stick.join("new"), b"new"));
    let _ = sure(shared.put(&stick.join("new"), &when()));
    let trash = person(scratch.path(), &[(&stick, "vfat"), (&broken, "ext4")]);
    let contents = sure(trash.list(10));
    let originals: Vec<_> = contents
        .entries
        .iter()
        .map(|entry| entry.original.clone())
        .collect();
    assert_eq!(
        originals,
        [Some(stick.join("new")), Some(stick.join("old"))]
    );
    assert_eq!(contents.unlisted.len(), 1);
    assert!(matches!(contents.unlisted[0], Error::Unusable { .. }));
}

/// Verifies: a file on another file system than the data directory goes
/// into its top directory's trash, made there where the file system is
/// mounted and keeps one, and into none elsewhere. Technique: equivalence
/// partitioning -- a mounted disk, a folder no mount is at, a folder that
/// is gone. Oracle: the specification's top directory, GIO's walk up while
/// the device stays the same.
#[test]
fn a_file_on_another_disk_goes_into_its_top_directory_s_trash() {
    // The tests' folders are on the data directory's file system: a device
    // of no folder on the way up stands for a disk mounted at the file's
    // folder, which is its own top directory.
    let disk = u64::MAX;
    let kept = scratch();
    let scratch = sure(fs::canonicalize(kept.path()));
    let stick = scratch.join("stick");
    let unmounted = scratch.join("unmounted");
    sure(fs::create_dir_all(&stick));
    sure(fs::create_dir_all(&unmounted));
    let trash = person(&scratch, &[(&stick, "vfat")]);
    let directory = sure(trash.for_file(&stick.join("a.jpg"), disk));
    assert_eq!(directory.kind(), Kind::Own);
    assert_eq!(directory.root(), stick.join(format!(".Trash-{}", uid())));
    assert_eq!(mode(directory.root()), 0o700);
    assert!(matches!(
        trash.for_file(&unmounted.join("a.jpg"), disk),
        Err(Error::NoTrash { .. })
    ));
    assert!(!unmounted.join(format!(".Trash-{}", uid())).exists());
    assert!(matches!(
        trash.for_file(&scratch.join("gone/a.jpg"), disk),
        Err(Error::Io { step: Step::Put, path, .. }) if path == scratch.join("gone")
    ));
}

/// Verifies: a place mounted over is the mount on top's: its trash is
/// listed only where that mount keeps one. Technique: equivalence
/// partitioning -- a disk under a file system of the system's own, and
/// over one. Oracle: the mount table's order, the last mount on top.
#[test]
fn a_place_mounted_over_is_the_mount_on_top_s() {
    let scratch = scratch();
    let stick = scratch.path().join("stick");
    sure(fs::create_dir_all(&stick));
    let own = Directory::top(&stick, uid(), Making::Made).unwrap_or_else(|| panic!("made"));
    let covered = person(scratch.path(), &[(&stick, "ext4"), (&stick, "tmpfs")]);
    assert_eq!(covered.directories(), [covered.home().clone()]);
    let on_top = person(scratch.path(), &[(&stick, "tmpfs"), (&stick, "ext4")]);
    assert_eq!(on_top.directories(), [on_top.home().clone(), own]);
}

/// Verifies: an information file that climbs out of its top directory with
/// `..` says nowhere, so that a crafted disk sends no restore elsewhere.
/// Technique: error guessing -- `Path=../outside`. Oracle: an entry with
/// no place, refused as one without information.
#[test]
fn a_path_that_climbs_out_of_its_disk_says_nowhere() {
    let scratch = scratch();
    let stick = scratch.path().join("stick");
    sure(fs::create_dir_all(&stick));
    let own = Directory::top(&stick, uid(), Making::Made).unwrap_or_else(|| panic!("made"));
    sure(fs::write(stick.join("a"), b"a"));
    let trashed = sure(own.put(&stick.join("a"), &when()));
    sure(fs::write(
        trashed.info_file(),
        b"[Trash Info]\nPath=../outside\nDeletionDate=2026-12-26T21:52:07\n",
    ));
    let (entries, _) = sure(own.list(10));
    assert_eq!(entries[0].original, None);
    assert!(matches!(
        own.restore_entry(&entries[0]),
        Err(Error::NoInfo { .. })
    ));
    assert!(matches!(own.restore(&trashed), Err(Error::Replaced { .. })));
    assert!(!scratch.path().join("outside").exists());
}

/// Verifies: a top directory's information says a place below it alone --
/// "The system SHOULD support absolute pathnames only in the home trash
/// directory, not in the directories under $topdir" -- and a restore from
/// it makes and
/// enters no folder outside it (review of kitone, finding 2: a crafted
/// stick's absolute path, or a link on it, sent a restore into the home).
/// Technique: error guessing -- a crafted stick. Oracle: nothing made or
/// moved outside the stick; a place below it restored, its folders made
/// on the stick.
#[test]
fn a_crafted_disk_restores_nothing_outside_itself() {
    let scratch = scratch();
    let stick = scratch.path().join("stick");
    let home = scratch.path().join("home");
    sure(fs::create_dir_all(&stick));
    sure(fs::create_dir_all(&home));
    let own = Directory::top(&stick, uid(), Making::Made).unwrap_or_else(|| panic!("made"));
    for name in ["a", "b", "c", "d"] {
        sure(fs::write(stick.join(name), name));
        let _ = sure(own.put(&stick.join(name), &when()));
    }
    let said = |name: &str, path: &str| {
        sure(fs::write(
            own.info().join(format!("{name}.trashinfo")),
            format!("[Trash Info]\nPath={path}\nDeletionDate=2026-12-26T21:52:07\n"),
        ));
    };
    said("a", &format!("{}/autostart/a", home.display()));
    sure(symlink(&home, stick.join("dir")));
    said("b", "dir/autostart/b");
    said("c", "new/folder/c");
    said("d", ".");
    let (entries, _) = sure(own.list(10));
    let [elsewhere, linked, below, top] = entries.as_slice() else {
        panic!("four entries: {entries:?}")
    };
    assert_eq!(elsewhere.original, None);
    assert!(matches!(
        own.restore_entry(elsewhere),
        Err(Error::NoInfo { .. })
    ));
    assert_eq!(linked.original, Some(stick.join("dir/autostart/b")));
    let refused = own.restore_entry(linked);
    assert!(
        matches!(
            refused,
            Err(Error::Unusable {
                step: Step::Restore,
                ..
            })
        ),
        "{refused:?}"
    );
    assert!(!home.join("autostart").exists());
    assert!(own.files().join("a").exists() && own.files().join("b").exists());
    assert_eq!(sure(own.restore_entry(below)), stick.join("new/folder/c"));
    assert_eq!(sure(fs::read(stick.join("new/folder/c"))), b"c");
    // The top directory itself names no file in a folder of the disk.
    assert!(matches!(own.restore_entry(top), Err(Error::Unnamed { .. })));
    assert!(own.files().join("d").exists());
}

/// Verifies: a file put in a top directory's trash by a path through a
/// link is said by the place below the top directory its folder resolves
/// to, as the top directory was found; one not below it is refused, and
/// nothing is put in. Technique: equivalence partitioning -- a folder
/// through a link, a folder elsewhere on the same file system. Oracle: the
/// specification's relative `Path`, "relative to the top directory".
#[test]
fn a_top_directory_s_trash_says_its_files_below_it() {
    let scratch = scratch();
    let stick = sure(fs::canonicalize(scratch.path())).join("stick");
    sure(fs::create_dir_all(stick.join("photos")));
    sure(symlink(stick.join("photos"), scratch.path().join("alias")));
    let own = Directory::top(&stick, uid(), Making::Made).unwrap_or_else(|| panic!("made"));
    sure(fs::write(stick.join("photos/a.jpg"), b"a"));
    let trashed = sure(own.put(&scratch.path().join("alias/a.jpg"), &when()));
    assert_eq!(trashed.original, stick.join("photos/a.jpg"));
    let info = sure(fs::read_to_string(trashed.info_file()));
    assert!(info.contains("\nPath=photos/a.jpg\n"), "{info}");
    sure(fs::write(scratch.path().join("elsewhere.jpg"), b"e"));
    assert!(matches!(
        own.put(&scratch.path().join("elsewhere.jpg"), &when()),
        Err(Error::OtherFileSystem { .. })
    ));
    assert!(scratch.path().join("elsewhere.jpg").exists());
    // An undo restores into the folder it left, never one made anew: one
    // gone is said by its place.
    sure(fs::remove_dir(stick.join("photos")));
    let gone = own.restore(&trashed);
    assert!(
        matches!(
            &gone,
            Err(Error::Io { step: Step::Restore, path, .. }) if *path == stick.join("photos")
        ),
        "{gone:?}"
    );
    assert!(trashed.file().exists());
}
