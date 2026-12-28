// SPDX-License-Identifier: Apache-2.0

//! `udf-read-only` (docs/boot/testd.md, Q-636): the kernel mounts UDF,
//! which no image blocks any more, read-only -- and refuses a medium whose
//! partition is read-only, as a pressed disc's and an ISO file's are, read
//! and written.
//!
//! Asked of an image laid out as Windows' installation media are
//! ([`image`]), written to a file of the daemon's own under `/run` and
//! mounted through a loop device, as a person mounts an ISO file: by
//! `mount`, the program every other way of mounting one ends in. First
//! read and written (`--read-write`, which never falls back to read-only):
//! refused. Then read-only: mounted as `udf`, `ro` among its options --
//! not as the ISO 9660 volume beside it, whose one note it does not show --
//! with `autorun.inf` what it was written as, `sources/install.wim`
//! larger than 4 GiB, read as nought in its first block, which nothing was
//! written to -- a hole in the image file -- and as written in its last.
//! Unmounted again, and the file and the directory taken away, whatever
//! happened.

mod image;

use std::os::unix::fs::FileExt as _;
use std::path::Path;
use std::time::Duration;

use atomos_mounts::Mount;

use crate::answer::{Answer, Unran, output_within};

/// The kind it answers.
pub(crate) const KIND: &str = "udf-read-only";

/// How long a mount or an unmount may take: a loop device set up and a
/// few dozen sectors of an image read.
const PATIENCE: Duration = Duration::from_secs(60);

/// What util-linux's `mount` says where the kernel refuses a read-only
/// partition read and written (`EACCES`, Linux's fs/udf): "is
/// write-protected but explicit read-write mode requested".
const WRITE_PROTECTED: &str = "write-protected";

/// `udf-read-only` asked with `fields`: the directory the disc is written
/// to and mounted under, which the claim names -- the machine's runtime
/// directory, a file system in memory every image has.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (KIND, [directory]) => Some(asked(Path::new(directory), &mount, &atomos_mounts::table)),
        _ => None,
    }
}

/// How a mount is made: `mount` and `umount` run, each with its words --
/// or why they said nothing: not started, or not ended within their
/// patience.
type Mounting<'a> = &'a dyn Fn(&[&str]) -> Result<Outcome, Unran>;

/// How the kernel's table of this process's mounts is read.
type Table<'a> = &'a dyn Fn() -> Result<Vec<Mount>, atomos_mounts::Error>;

/// What a mount or an unmount came to: whether it ended well, and what it
/// printed and complained of.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Outcome {
    worked: bool,
    said: String,
}

/// The kernel's table of mounts that could not be read, and why.
fn unread_table(error: &atomos_mounts::Error) -> String {
    format!(
        "the kernel's table of mounts could not be read: {}",
        atomos_error::said(error)
    )
}

/// The machine's own `mount` and `umount`, by their words, in the C
/// locale: the refusal is known by util-linux's own words, which a
/// machine's language would translate.
fn mount(argv: &[&str]) -> Result<Outcome, Unran> {
    let argv: Vec<&str> = ["env", "LC_ALL=C"].iter().chain(argv).copied().collect();
    output_within(&argv, PATIENCE).map(|ran| Outcome {
        worked: ran.worked,
        said: ran.said.trim().to_owned(),
    })
}

/// The claim, asked under `run` with `mounting`, the mounts read from
/// `table`.
fn asked(run: &Path, mounting: Mounting<'_>, table: Table<'_>) -> Answer {
    let place = run.join(format!("atomos-testd-udf-{}", std::process::id()));
    let disc = place.join("disc.iso");
    let at = place.join("mounted");
    let written = std::fs::create_dir_all(&at)
        .and_then(|()| std::fs::File::create(&disc))
        .and_then(|file| image::windows_style().write_to(&file));
    let answer = match written {
        Ok(()) => mounted(&disc, &at, mounting, table),
        Err(error) => Answer::failed_by(
            error.kind(),
            format!(
                "{} could not be written: {}",
                disc.display(),
                atomos_error::said(&error)
            ),
        ),
    };
    // Taken away whatever happened, and said where it could not be: a
    // disc nobody wrote, or a place never made, is no leftover.
    let kept: Vec<String> = [
        (&disc, std::fs::remove_file(&disc)),
        (&at, std::fs::remove_dir(&at)),
        (&place, std::fs::remove_dir(&place)),
    ]
    .into_iter()
    .filter_map(|(path, removed)| match removed {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Some(format!(
            "{} could not be taken away: {}",
            path.display(),
            atomos_error::said(&error)
        )),
        _ => None,
    })
    .collect();
    if kept.is_empty() {
        return answer;
    }
    let kept = kept.join("; ");
    // Said after what came before, which failed as it failed.
    if answer.fails() {
        answer.reworded(|earlier| format!("{earlier}; and {kept}"))
    } else {
        Answer::Failed(kept)
    }
}

/// How many mounts the claim makes at its place, at most: the one read
/// and written, where the kernel wrongly makes it, and the read-only one.
const MOUNTS: usize = 2;

/// The disc at `disc` mounted at `at`: read and written refused, read-only
/// mounted and read back -- and whatever came of that, nothing left
/// mounted there.
fn mounted(disc: &Path, at: &Path, mounting: Mounting<'_>, table: Table<'_>) -> Answer {
    let answer = tried(disc, at, mounting, table);
    let Err(unswept) = swept(at, mounting, table) else {
        return answer;
    };
    // Said after what came before, which failed as it failed.
    if answer.fails() {
        answer.reworded(|earlier| format!("{earlier}; and {}", unswept.detail()))
    } else {
        unswept
    }
}

/// The two mounts asked for and the read-only one read back, mounts left
/// for [`swept`] to undo.
fn tried(disc: &Path, at: &Path, mounting: Mounting<'_>, table: Table<'_>) -> Answer {
    let (disc_path, at_path) = (disc.to_string_lossy(), at.to_string_lossy());
    let words = |how: &'static str| {
        [
            "mount", how, "-t", "udf", "-o", "loop", &disc_path, &at_path,
        ]
    };
    let written = match mounting(&words("--read-write")) {
        Ok(ran) if ran.worked => {
            return Answer::Failed(format!(
                "the kernel mounted a read-only partition read and written at {at_path}"
            ));
        }
        // Refused as the kernel refuses a read-only partition alone: a
        // refusal for any other reason -- no udf, no loop device -- says
        // nothing of how a read-only disc is treated.
        Ok(ran) if ran.said.contains(WRITE_PROTECTED) => ran.said,
        Ok(ran) => {
            return Answer::Failed(format!(
                "the read-and-written mount failed, but not as write-protected: {}",
                ran.said
            ));
        }
        Err(why) => return why.into(),
    };
    match mounting(&words("--read-only")) {
        Ok(ran) if ran.worked => {}
        Ok(ran) => {
            return Answer::Failed(format!(
                "the kernel did not mount it read-only either: {}",
                ran.said
            ));
        }
        Err(why) => return why.into(),
    }
    match table()
        .map_err(|error| unread_table(&error))
        .and_then(|mounts| read_back(at, &mounts))
    {
        Ok(()) => Answer::Measured(format!(
            "mounted read-only as udf; read and written refused: {written}"
        )),
        Err(why) => Answer::Failed(why),
    }
}

/// Every mount at `at` undone, the last first, as the kernel's `table`
/// shows them: what the claim made, and what a mount that ran past its
/// patience made all the same.
fn swept(at: &Path, mounting: Mounting<'_>, table: Table<'_>) -> Result<(), Answer> {
    let shown = at.to_string_lossy();
    for _ in 0..=MOUNTS {
        let mounts = table().map_err(|error| {
            Answer::Failed(format!(
                "whether {shown} is still mounted is unknown: {}",
                unread_table(&error)
            ))
        })?;
        if !mounts.iter().any(|mount| mount.point == at) {
            return Ok(());
        }
        let ran = mounting(&["umount", &shown])?;
        if !ran.worked {
            return Err(Answer::Failed(format!(
                "{shown} could not be unmounted: {}",
                ran.said
            )));
        }
    }
    Err(Answer::Failed(format!("{shown} is still mounted")))
}

/// What the disc mounted at `at` holds, and how `mounts` -- the
/// kernel's table of this process's mounts -- says it is mounted.
fn read_back(at: &Path, mounts: &[Mount]) -> Result<(), String> {
    let shown = at.to_string_lossy();
    // The last mount there: a later one hides an earlier one.
    let mount = mounts
        .iter()
        .rev()
        .find(|mount| mount.point == at)
        .ok_or_else(|| format!("nothing is mounted at {shown}"))?;
    if mount.kind != "udf" {
        return Err(format!("{shown} is mounted as {}, not udf", mount.kind));
    }
    if !mount.options.iter().any(|option| option == "ro") {
        return Err(format!(
            "{shown} is mounted {}, not read-only",
            mount.options.join(",")
        ));
    }
    if at.join("README.TXT").exists() {
        return Err("the ISO 9660 volume's note shows: that volume was read, not UDF".to_owned());
    }
    let autorun = at.join("autorun.inf");
    let said = std::fs::read(&autorun).map_err(|error| unread(&autorun, &error))?;
    if said != image::AUTORUN {
        return Err(format!(
            "autorun.inf reads {:?}",
            String::from_utf8_lossy(&said)
        ));
    }
    let large = at.join("sources").join("install.wim");
    let unreadable = |error: std::io::Error| unread(&large, &error);
    let file = std::fs::File::open(&large).map_err(unreadable)?;
    let length = file.metadata().map_err(unreadable)?.len();
    if length != image::LARGE {
        return Err(format!(
            "sources/install.wim is {length} bytes, not {}",
            image::LARGE
        ));
    }
    let mut start = vec![1; image::SECTOR];
    file.read_exact_at(&mut start, 0).map_err(unreadable)?;
    if start.iter().any(|byte| *byte != 0) {
        return Err("sources/install.wim's first block, never written, is not nought".to_owned());
    }
    let mut end = vec![0; image::SECTOR];
    file.read_exact_at(&mut end, image::LARGE - image::SECTOR as u64)
        .map_err(unreadable)?;
    if end != image::tail() {
        return Err(
            "sources/install.wim's last block, past 4 GiB, is not what was written".to_owned(),
        );
    }
    Ok(())
}

/// A file of the disc that could not be read, and why.
fn unread(path: &Path, error: &std::io::Error) -> String {
    format!(
        "{} could not be read: {}",
        path.display(),
        atomos_error::said(error)
    )
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::os::unix::fs::FileExt as _;
    use std::path::Path;

    use atomos_mounts::Mount;

    use super::{KIND, Outcome, about, asked, image, mount, read_back};
    use crate::answer::{Answer, Unran};

    /// A kernel's mounts, as the claim sees them: each `mount` answered as
    /// its field says and each `umount` as `unmount` does, and the table
    /// kept as the kernel would keep it -- a mount made where it worked, or
    /// where it ran past its patience and did its work all the same; one
    /// undone where an unmount worked. A read-only mount lays the disc's
    /// files where it is made.
    struct Kernel {
        read_write: Result<Outcome, Unran>,
        read_only: Result<Outcome, Unran>,
        unmount: Result<Outcome, Unran>,
        mounts: RefCell<Vec<(String, &'static str)>>,
        asked: RefCell<Vec<String>>,
    }

    impl Kernel {
        /// A kernel that refuses the disc read and written, mounts it
        /// read-only and unmounts it, as Linux does.
        fn linux() -> Self {
            Self {
                read_write: Ok(ended(false, "mount: /x: is write-protected")),
                read_only: Ok(ended(true, "")),
                unmount: Ok(ended(true, "")),
                mounts: RefCell::new(Vec::new()),
                asked: RefCell::new(Vec::new()),
            }
        }

        fn run(&self, argv: &[&str]) -> Result<Outcome, Unran> {
            self.asked.borrow_mut().push(argv.join(" "));
            let made =
                |answer: &Result<Outcome, Unran>| answer.as_ref().map_or(true, |ran| ran.worked);
            match argv {
                ["mount", "--read-write", .., at] => {
                    if made(&self.read_write) {
                        self.mounts.borrow_mut().push(((*at).to_owned(), "rw"));
                    }
                    self.read_write.clone()
                }
                ["mount", "--read-only", .., at] => {
                    if made(&self.read_only) {
                        laid(Path::new(at));
                        self.mounts
                            .borrow_mut()
                            .push(((*at).to_owned(), "ro,relatime"));
                    }
                    self.read_only.clone()
                }
                ["umount", at] => {
                    if matches!(self.unmount, Ok(Outcome { worked: true, .. })) {
                        let mut mounts = self.mounts.borrow_mut();
                        let last = mounts.iter().rposition(|(point, _)| point == at);
                        if let Some(last) = last {
                            mounts.remove(last);
                            std::fs::remove_dir_all(at).expect("laid");
                            std::fs::create_dir(at).expect("made again");
                        }
                    }
                    self.unmount.clone()
                }
                other => Err(Unran::Unstarted(format!("not asked for: {other:?}"))),
            }
        }

        /// What `mountinfo` shows of the kernel's mounts.
        fn table(&self) -> Vec<Mount> {
            let lines: String = self
                .mounts
                .borrow()
                .iter()
                .map(|(at, options)| line(Path::new(at), "udf", options))
                .collect();
            table(&lines)
        }

        /// What it was asked, each command by its first two words.
        fn asked(&self) -> Vec<String> {
            self.asked
                .borrow()
                .iter()
                .map(|said| said.split(' ').take(2).collect::<Vec<_>>().join(" "))
                .collect()
        }
    }

    fn ended(worked: bool, said: &str) -> Outcome {
        Outcome {
            worked,
            said: said.to_owned(),
        }
    }

    /// The disc's files under `at`, as the kernel shows them mounted.
    fn laid(at: &Path) {
        std::fs::create_dir_all(at.join("sources")).expect("a temporary directory");
        std::fs::write(at.join("autorun.inf"), image::AUTORUN).expect("written");
        let large = std::fs::File::create(at.join("sources/install.wim")).expect("made");
        // Sparse: what the temporary directory holds is the last block.
        large.set_len(image::LARGE).expect("its length");
        large
            .write_all_at(&image::tail(), image::LARGE - image::SECTOR as u64)
            .expect("its last block");
    }

    /// A line of `mountinfo` (proc(5)) for `at`, of `filesystem`, with
    /// `options`.
    fn line(at: &Path, filesystem: &str, options: &str) -> String {
        format!(
            "36 35 7:0 / {} {options} shared:1 - {filesystem} /dev/loop0 ro\n",
            at.display()
        )
    }

    /// The mounts `mountinfo` says, as the kernel's reader reads them.
    fn table(mountinfo: &str) -> Vec<Mount> {
        atomos_mounts::read(mountinfo.as_bytes()).expect("a mount table")
    }

    #[test]
    fn a_read_only_disc_whose_files_read_back_holds() {
        let folder = tempfile::tempdir().expect("a temporary directory");
        let at = folder.path().join("mounted");
        laid(&at);
        assert_eq!(
            read_back(&at, &table(&line(&at, "udf", "ro,relatime"))),
            Ok(())
        );
    }

    #[test]
    fn each_way_the_mount_can_differ_is_said() {
        let folder = tempfile::tempdir().expect("a temporary directory");
        let at = folder.path().join("mounted");
        laid(&at);
        let fails = |mountinfo: &str, said: &str| {
            let why = read_back(&at, &table(mountinfo)).expect_err(said);
            assert!(why.contains(said), "{why}");
        };
        fails("", "nothing is mounted at");
        fails(&line(&at, "iso9660", "ro"), "mounted as iso9660, not udf");
        fails(&line(&at, "udf", "rw,relatime"), "not read-only");
        // A later mount at the same place is the one that shows.
        fails(
            &format!("{}{}", line(&at, "udf", "ro"), line(&at, "udf", "rw")),
            "not read-only",
        );

        let udf = line(&at, "udf", "ro");
        std::fs::write(at.join("README.TXT"), image::NOTE).expect("written");
        fails(&udf, "that volume was read, not UDF");
        std::fs::remove_file(at.join("README.TXT")).expect("removed");

        std::fs::write(at.join("autorun.inf"), b"other").expect("written");
        fails(&udf, "autorun.inf reads \"other\"");
        std::fs::remove_file(at.join("autorun.inf")).expect("removed");
        fails(&udf, "autorun.inf could not be read");
        std::fs::write(at.join("autorun.inf"), image::AUTORUN).expect("written");

        let large = std::fs::OpenOptions::new()
            .write(true)
            .open(at.join("sources/install.wim"))
            .expect("open");
        large.write_all_at(b"x", 0).expect("written");
        fails(&udf, "first block, never written, is not nought");
        large.write_all_at(b"\0", 0).expect("written");
        large.write_all_at(b"x", image::LARGE - 1).expect("written");
        fails(&udf, "last block, past 4 GiB, is not what was written");
        large.set_len(image::LARGE - 1).expect("cut");
        fails(&udf, "bytes, not 5368700928");
        large.set_len(1).expect("cut");
        fails(&udf, "bytes, not");
        std::fs::remove_file(at.join("sources/install.wim")).expect("removed");
        fails(&udf, "install.wim could not be read");
    }

    #[test]
    fn a_mount_elsewhere_is_no_mount_of_the_disc() {
        let folder = tempfile::tempdir().expect("a temporary directory");
        let at = folder.path().join("mounted");
        laid(&at);
        let why = read_back(
            &at,
            &table(&format!(
                "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n{}",
                line(&folder.path().join("elsewhere"), "udf", "ro")
            )),
        )
        .expect_err("not mounted there");
        assert!(why.contains("nothing is mounted at"), "{why}");
    }

    /// The claim asked of `kernel` under a temporary directory, the
    /// kernel's own table read.
    fn asked_of(kernel: &Kernel) -> (Answer, tempfile::TempDir) {
        let run = tempfile::tempdir().expect("a temporary directory");
        let answer = asked(run.path(), &|argv| kernel.run(argv), &|| Ok(kernel.table()));
        (answer, run)
    }

    /// Nothing the claim made is left under `run`, and nothing mounted.
    fn nothing_left(kernel: &Kernel, run: &tempfile::TempDir) {
        assert!(kernel.mounts.borrow().is_empty(), "still mounted");
        assert_eq!(
            std::fs::read_dir(run.path()).expect("listed").count(),
            0,
            "left behind"
        );
    }

    #[test]
    fn what_is_mounted_and_read_back_holds_and_says_the_refusal() {
        let kernel = Kernel::linux();
        let (answer, run) = asked_of(&kernel);
        assert_eq!(
            answer,
            Answer::Measured(
                "mounted read-only as udf; read and written refused: mount: /x: is write-protected"
                    .to_owned()
            )
        );
        let said = kernel.asked.borrow();
        assert!(
            said[0].starts_with("mount --read-write -t udf -o loop "),
            "{said:?}"
        );
        assert!(
            said[1].starts_with("mount --read-only -t udf -o loop "),
            "{said:?}"
        );
        assert!(said[2].starts_with("umount "), "{said:?}");
        assert_eq!(said.len(), 3, "{said:?}");
        drop(said);
        nothing_left(&kernel, &run);
    }

    #[test]
    fn a_read_only_mount_the_table_does_not_show_is_no_mount() {
        let kernel = Kernel::linux();
        let run = tempfile::tempdir().expect("a temporary directory");
        let answer = asked(run.path(), &|argv| kernel.run(argv), &|| Ok(Vec::new()));
        let Answer::Failed(why) = answer else {
            panic!("nothing was mounted: {answer:?}");
        };
        assert!(why.contains("nothing is mounted at"), "{why}");
    }

    #[test]
    fn a_kernel_that_mounts_it_read_and_written_fails_and_is_unmounted() {
        let kernel = Kernel {
            read_write: Ok(ended(true, "")),
            ..Kernel::linux()
        };
        let (answer, run) = asked_of(&kernel);
        let Answer::Failed(why) = answer else {
            panic!("read and written: {answer:?}");
        };
        assert!(why.contains("read and written at"), "{why}");
        let said = kernel.asked();
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(said[0], "mount --read-write");
        assert!(said[1].starts_with("umount "), "{said:?}");
        nothing_left(&kernel, &run);
    }

    #[test]
    fn every_way_mounting_fails_is_said_and_undone() {
        let refused = || Ok(ended(false, "is write-protected"));
        let failed = |why: &str| Answer::Failed(why.to_owned());
        for (kernel, said) in [
            (
                Kernel {
                    read_write: Err(Unran::Unstarted("mount could not be run".to_owned())),
                    ..Kernel::linux()
                },
                failed("mount could not be run"),
            ),
            (
                Kernel {
                    read_write: Ok(ended(false, "unknown filesystem type 'udf'")),
                    ..Kernel::linux()
                },
                failed(
                    "the read-and-written mount failed, but not as write-protected: \
                     unknown filesystem type 'udf'",
                ),
            ),
            (
                Kernel {
                    read_write: refused(),
                    read_only: Ok(ended(false, "no udf")),
                    ..Kernel::linux()
                },
                failed("the kernel did not mount it read-only either: no udf"),
            ),
            (
                // Past its patience, and mounted all the same: undone, and
                // no answer (M3.226).
                Kernel {
                    read_write: refused(),
                    read_only: Err(Unran::Unanswered("timed out".to_owned())),
                    ..Kernel::linux()
                },
                Answer::Silent("timed out".to_owned()),
            ),
        ] {
            let (answer, run) = asked_of(&kernel);
            assert_eq!(answer, said);
            nothing_left(&kernel, &run);
        }
        // Where the disc cannot be written, nothing is mounted.
        let kernel = Kernel::linux();
        let answer = asked(
            Path::new("/proc/nowhere"),
            &|argv| kernel.run(argv),
            &|| Ok(kernel.table()),
        );
        let Answer::Failed(why) = answer else {
            panic!("written nowhere: {answer:?}");
        };
        assert!(why.contains("disc.iso could not be written"), "{why}");
        assert_eq!(kernel.asked(), Vec::<String>::new());
    }

    #[test]
    fn a_mount_left_behind_is_said() {
        // Read back whole, and then not unmounted.
        for (unmount, said) in [
            (
                Ok(ended(false, "target is busy")),
                "could not be unmounted: target is busy",
            ),
            (
                Err(Unran::Unstarted("umount could not be run".to_owned())),
                "umount could not be run",
            ),
        ] {
            let kernel = Kernel {
                unmount,
                ..Kernel::linux()
            };
            let (answer, _run) = asked_of(&kernel);
            let Answer::Failed(why) = answer else {
                panic!("not unmounted: {answer:?}");
            };
            // And what is still mounted cannot be taken away: said too.
            assert!(why.contains(said), "{why}");
            assert!(
                why.contains("; and ") && why.contains("mounted could not be taken away: "),
                "{why}"
            );
        }
        // Failed already, and then not unmounted: both said.
        let kernel = Kernel {
            read_write: Ok(ended(true, "")),
            unmount: Ok(ended(false, "target is busy")),
            ..Kernel::linux()
        };
        let (answer, _run) = asked_of(&kernel);
        let Answer::Failed(why) = answer else {
            panic!("read and written: {answer:?}");
        };
        assert!(
            why.contains("read and written at")
                && why.contains("; and ")
                && why.ends_with("could not be unmounted: target is busy"),
            "{why}"
        );
        // An unmount that says it worked where the table still shows the
        // mount: asked as often as mounts were made, and then said.
        let kernel = Kernel::linux();
        let run = tempfile::tempdir().expect("a temporary directory");
        let place = run
            .path()
            .join(format!("atomos-testd-udf-{}", std::process::id()));
        let stuck = || Ok(table(&line(&place.join("mounted"), "udf", "ro")));
        let answer = asked(run.path(), &|argv| kernel.run(argv), &stuck);
        let Answer::Failed(why) = answer else {
            panic!("still mounted: {answer:?}");
        };
        assert!(why.ends_with("mounted is still mounted"), "{why}");
        assert_eq!(
            kernel
                .asked()
                .iter()
                .filter(|said| said.starts_with("umount"))
                .count(),
            super::MOUNTS + 1
        );
    }

    #[test]
    fn a_mount_table_that_cannot_be_read_fails_the_claim_and_the_sweep() {
        // Mounted, and the table unreadable: neither the reading nor the
        // sweep takes that for nothing mounted.
        let kernel = Kernel::linux();
        let run = tempfile::tempdir().expect("a temporary directory");
        let unreadable = || {
            Err(atomos_mounts::Error::Unreadable {
                path: "/nowhere".into(),
                source: std::io::Error::other("no proc"),
            })
        };
        let answer = asked(run.path(), &|argv| kernel.run(argv), &unreadable);
        let Answer::Failed(why) = answer else {
            panic!("an unreadable table: {answer:?}");
        };
        let unread = "the kernel's table of mounts could not be read: /nowhere cannot be read";
        assert!(why.starts_with(unread), "{why}");
        assert!(
            why.contains(&format!("is still mounted is unknown: {unread}")),
            "{why}"
        );
        assert_eq!(
            kernel
                .asked()
                .iter()
                .filter(|said| said.starts_with("umount"))
                .count(),
            0
        );
    }

    #[test]
    fn the_claim_is_this_kind_with_the_directory_it_names() {
        assert!(about("udf-read-write", &["/run"]).is_none());
        assert!(about(KIND, &[]).is_none());
        assert!(about(KIND, &["/run", "x"]).is_none());
        // Asked under a directory nothing can be written to: the disc is
        // not written, and nothing is mounted, whoever runs the test. The
        // machine's own mounts are the acceptance tests'.
        let answer = about(KIND, &["/proc/nowhere"]).expect("its kind");
        let Answer::Failed(why) = answer else {
            panic!("written nowhere: {answer:?}");
        };
        assert!(why.contains("/proc/nowhere/atomos-testd-udf-"), "{why}");
        assert!(why.contains("disc.iso could not be written"), "{why}");
        // And mount itself, asked for what it ran, in the C locale.
        assert_eq!(
            mount(&["sh", "-c", "echo said >&2; exit 3"]).map(|ran| (ran.worked, ran.said)),
            Ok((false, "said".to_owned()))
        );
        assert_eq!(
            mount(&["sh", "-c", "echo \"$LC_ALL\""]).map(|ran| (ran.worked, ran.said)),
            Ok((true, "C".to_owned()))
        );
    }

    #[test]
    fn what_cannot_be_taken_away_fails_a_mount_that_held() {
        // Read back whole and unmounted, and something else left in the
        // claim's place: the claim does not hold, and says what is left.
        let kernel = Kernel::linux();
        let stray = |argv: &[&str]| {
            if let ["mount", "--read-only", .., at] = argv {
                std::fs::write(Path::new(at).with_file_name("stray"), b"").expect("written");
            }
            kernel.run(argv)
        };
        let run = tempfile::tempdir().expect("a temporary directory");
        let answer = asked(run.path(), &stray, &|| Ok(kernel.table()));
        let Answer::Failed(why) = answer else {
            panic!("something left: {answer:?}");
        };
        assert!(
            why.contains(&format!(
                "atomos-testd-udf-{} could not be taken away: ",
                std::process::id()
            )),
            "{why}"
        );
        assert!(!why.contains("; and"), "{why}");
    }
}
