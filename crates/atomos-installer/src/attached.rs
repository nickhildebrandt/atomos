// SPDX-License-Identifier: Apache-2.0

//! The disks attached, each found by the serial its settings name it by
//! -- by the one rule a disk is found by, udev's links by serial in
//! `/dev/disk/by-id` ([`crate::serial::found`]) -- and, where a disk is not
//! there yet, waited for (the setupinstall review, finding 4; the
//! coordinator's ruling of 2026-12-27: one way of finding a disk).
//!
//! A machine started into atomos Setup runs the install program once the
//! system's initialisation is done, while the kernel may still be finding
//! a disk behind a USB hub and udev still linking what it found. Such a
//! disk is waited for as events, never looked for again on a timer and
//! never by a pause: the kernel's device nodes (`/dev`) and udev's links by
//! serial (`/dev/disk/by-id`) are watched by the one watch of the file
//! system, atomos-event-loop's `FileWatch` (inotify(7); roadmap M22.622),
//! and each node the kernel adds and each link udev puts in place has the
//! disks found again by the one rule -- until every serial is found or the
//! one deadline, said before it is waited for, has passed ([`found`]); a
//! signal the process handles meanwhile does not start the wait anew (the
//! loop's wait goes on for what is left of it). udev takes its links'
//! directory away with the last link in it: as it goes the disks are found
//! again, the wait goes on with the kernel's nodes, and the directory is
//! watched again once it is back. Watched as files, never on udev's netlink
//! group: a program of root's opens no socket of any family but a local
//! one its case argues (CONTRIBUTING 12b).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, FileChange, FileWatch};
use atomos_output::Output;
use atomos_syscall_process::Errno;

use crate::error::{Error, Said as _};
use crate::serial::Sources;

/// Where the kernel puts a node for each device it finds.
pub const DEV: &str = "dev";

/// How long an installation waits for the disks its settings name and that
/// are not attached yet: a minute -- a disk behind a USB hub spun up,
/// found and linked, many times over.
pub const RECORDED_WITHIN: Duration = Duration::from_secs(60);

/// What waits for the kernel or udev to report a block device.
pub trait Records {
    /// Until the kernel adds a device's node or udev puts a link in place,
    /// or `longest` has passed.
    ///
    /// # Errors
    ///
    /// What cannot be waited for.
    fn waited(&mut self, longest: Duration) -> Result<(), Error>;
}

/// The kernel's device nodes and udev's links by serial, watched for each
/// one put in place.
#[derive(Debug)]
pub struct Udev {
    /// The two directories' watches, and what they told since a wait
    /// began.
    changes: EventLoop<Told>,
    /// Each directory whose watch ended, and whose it is: udev takes its
    /// links' directory away with the last link in it, and makes it again
    /// with the next. Watched again as a wait begins where it is back.
    gone: Vec<(PathBuf, &'static str)>,
}

/// What the watches of the kernel's nodes and udev's links told since a
/// wait began.
#[derive(Debug, Default)]
struct Told {
    /// A name put in place -- made, or moved in as udev renames a link
    /// into place --, changes lost, or a directory gone: the disks are to
    /// be found again.
    placed: bool,
    /// Each directory whose watch ended -- removed, moved or unmounted --,
    /// and whose it is.
    ended: Vec<(PathBuf, &'static str)>,
}

impl Udev {
    /// The device nodes under `root` ([`DEV`]) and udev's links by serial
    /// there ([`crate::serial::BY_ID`]) watched for each one made -- as the
    /// kernel makes a node, and as udev makes a link, beside it and renamed
    /// into place.
    ///
    /// # Errors
    ///
    /// Where the kernel watches nothing, or either directory is not there.
    pub fn watching(root: &Path) -> Result<Self, Error> {
        let udev = Self {
            changes: EventLoop::new().said("watching for the disks the kernel and udev report")?,
            gone: Vec::new(),
        };
        for (directory, whose) in [
            (root.join(DEV), "the kernel's device nodes"),
            (
                root.join(crate::serial::BY_ID.trim_start_matches('/')),
                "udev's links by serial",
            ),
        ] {
            udev.watched(FileWatch::directory(&directory), directory, whose)?;
        }
        Ok(udev)
    }

    /// `watch`, of `directory`, `whose` it is, waited on.
    ///
    /// # Errors
    ///
    /// Where the kernel did not watch it, or the loop takes no source.
    fn watched(
        &self,
        watch: Result<FileWatch, atomos_event_loop::Error>,
        directory: PathBuf,
        whose: &'static str,
    ) -> Result<(), Error> {
        let watch = watch.said_with(|| {
            format!(
                "watching {}, {whose}, for the disks attached",
                directory.display()
            )
        })?;
        // A name put in place says only that the disks are to be found
        // again; a write or a removal says nothing of a disk attached. A
        // directory gone has them found again too, and the wait goes on
        // with the other's watch until it is back.
        self.changes
            .handle()
            .insert_source(watch, move |change, told: &mut Told| match change {
                FileChange::Created(_) | FileChange::Moved { .. } | FileChange::Lost => {
                    told.placed = true;
                }
                FileChange::Ended => {
                    told.placed = true;
                    told.ended.push((directory.clone(), whose));
                }
                _ => {}
            })
            .said("watching for the disks the kernel and udev report")?;
        Ok(())
    }

    /// Each directory whose watch ended watched again where it is back; one
    /// still away is left for the next wait.
    ///
    /// # Errors
    ///
    /// Where one is back and the kernel does not watch it.
    fn rewatched(&mut self) -> Result<(), Error> {
        for (directory, whose) in std::mem::take(&mut self.gone) {
            match FileWatch::directory(&directory) {
                Err(atomos_event_loop::Error::Kernel {
                    errno: Errno::NOENT,
                    ..
                }) => self.gone.push((directory, whose)),
                watch => self.watched(watch, directory, whose)?,
            }
        }
        Ok(())
    }
}

impl Records for Udev {
    fn waited(&mut self, longest: Duration) -> Result<(), Error> {
        self.rewatched()?;
        let deadline = Instant::now() + longest;
        let mut told = Told::default();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if told.placed || left.is_zero() {
                break;
            }
            self.changes
                .dispatch(Some(left), &mut told)
                .said("waiting for a disk to be attached")?;
        }
        self.gone.append(&mut told.ended);
        Ok(())
    }
}

/// What begins a watch of the kernel's and udev's reports ([`Records`]),
/// each time a wait needs one.
pub type Watch<'w> = dyn FnMut() -> Result<Box<dyn Records>, Error> + 'w;

/// The disk of each of `serials` attached, as `sources` find it
/// ([`crate::serial::found`]): found at once, or once the kernel or udev
/// reports a block device that is it -- `waiting` said once, before the
/// first wait, which `watching` sees, for `within` at most.
///
/// # Errors
///
/// A serial two disks have; a serial no disk has once `within` has
/// passed; what cannot be read or waited for.
pub fn found(
    sources: &Sources<'_>,
    serials: &[&str],
    (within, watching): (Duration, &mut Watch<'_>),
    waiting: &mut dyn FnMut(&[&str]) -> Result<(), Error>,
    output: &Output,
) -> Result<BTreeMap<String, PathBuf>, Error> {
    let deadline = Instant::now() + within;
    let mut records: Option<Box<dyn Records>> = None;
    loop {
        let mut found = BTreeMap::new();
        let mut missing = Vec::new();
        for serial in serials {
            match crate::serial::found(serial, sources)? {
                Some(disk) => {
                    found.insert((*serial).to_owned(), disk);
                }
                None => missing.push(*serial),
            }
        }
        if missing.is_empty() {
            return Ok(found);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let Some(seen) = records.as_mut() else {
            // A disk named by the serial its label shows, which udev and
            // atomos name otherwise, refused with its name before any wait.
            if let Some(refused) = missing
                .iter()
                .find_map(|serial| crate::serial::renamed(serial, sources))
            {
                return Err(refused);
            }
            // Watched from now on, and the disks found once more: none
            // attached between the finding and the watching is missed.
            output.note(&format!(
                "Waiting at most {} s for the disk(s) with the serial(s) {} to be attached",
                within.as_secs(),
                missing.join(", ")
            ));
            waiting(&missing)?;
            records = Some(watching()?);
            continue;
        };
        if left.is_zero() {
            return Err(Error::new(format!(
                "no disk attached has the serial {}, as udev's links name a disk by its serial \
                 ({}), and none was attached within {} s: nothing has been written",
                missing.join(", "),
                sources.by_id.display(),
                within.as_secs()
            )));
        }
        seen.waited(left)?;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{RECORDED_WITHIN, Records, found};
    use crate::error::Error;
    use crate::serial::Sources;

    /// The disk `name` under `root`'s `/dev`, a file, and where `link` is
    /// given, udev's link by serial to it: the disk, as the links lead to
    /// it.
    fn disk(root: &Path, name: &str, link: Option<&str>) -> PathBuf {
        let at = root.join(super::DEV).join(name);
        std::fs::create_dir_all(root.join(super::DEV)).expect("made");
        std::fs::write(&at, b"").expect("written");
        if let Some(link) = link {
            let by_id = root.join(crate::serial::BY_ID.trim_start_matches('/'));
            std::fs::create_dir_all(&by_id).expect("made");
            // Relative, as udev writes its links: up out of by-id and disk.
            let target = Path::new("..").join("..").join(name);
            std::os::unix::fs::symlink(target, by_id.join(link)).expect("linked");
        }
        at.canonicalize().expect("there")
    }

    /// The kernel and udev, as a test stands them in: each wait attaches
    /// the disk it was given, where it was given one.
    struct Attaching {
        root: PathBuf,
        disk: Option<(&'static str, &'static str)>,
    }

    impl Records for Attaching {
        fn waited(&mut self, _: Duration) -> Result<(), Error> {
            if let Some((name, link)) = self.disk.take() {
                disk(&self.root, name, Some(link));
            }
            Ok(())
        }
    }

    #[test]
    fn a_disk_attached_late_is_waited_for_and_one_never_attached_is_said() {
        // Requirement: the install program waits for a disk not attached
        // yet with one deadline, said, no polling and no pause (setupinstall
        // review, finding 4; the ruling of 2026-12-27), and finds it by the
        // one rule (`serial::found`). Technique: example -- found at once,
        // found once attached late, never attached by the deadline; two of a
        // serial. Oracle: what is said, and the watches counted.
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().to_path_buf();
        let by_id = root.join(crate::serial::BY_ID.trim_start_matches('/'));
        let devices = root.join("sys/dev/block");
        let sources = Sources {
            by_id: &by_id,
            devices: &devices,
        };
        let sda = disk(&root, "sda", Some("ata-CT250_S1"));
        let (output, kept) = atomos_output::Output::kept(false);
        let mut watched = 0;
        let mut waited_for: Vec<String> = Vec::new();
        let at_once = found(
            &sources,
            &["S1"],
            (RECORDED_WITHIN, &mut || unreachable_watch()),
            &mut |_| unreachable_waiting(),
            &output,
        )
        .expect("found at once");
        assert_eq!(at_once, BTreeMap::from([("S1".to_owned(), sda)]));
        let late = found(
            &sources,
            &["S1", "S2"],
            (RECORDED_WITHIN, &mut || {
                watched += 1;
                Ok(Box::new(Attaching {
                    root: root.clone(),
                    disk: Some(("sdb", "usb-Vendor_Stick_S2-0:0")),
                }))
            }),
            &mut |missing| {
                waited_for.extend(missing.iter().map(|serial| (*serial).to_owned()));
                Ok(())
            },
            &output,
        )
        .expect("found once attached");
        assert_eq!(
            late.get("S2"),
            Some(&root.join("dev/sdb").canonicalize().expect("there"))
        );
        assert_eq!(
            (watched, waited_for.as_slice()),
            (1, &["S2".to_owned()][..])
        );
        let never = found(
            &sources,
            &["S3"],
            (Duration::ZERO, &mut || {
                Ok(Box::new(Attaching {
                    root: root.clone(),
                    disk: None,
                }))
            }),
            &mut |_| Ok(()),
            &output,
        )
        .expect_err("never attached");
        assert_eq!(
            atomos_error::said(&never),
            format!(
                "no disk attached has the serial S3, as udev's links name a disk by its serial \
                 ({}), and none was attached within 0 s: nothing has been written",
                by_id.display()
            )
        );
        disk(&root, "sdc", Some("virtio-S1"));
        let two = found(
            &sources,
            &["S1"],
            (RECORDED_WITHIN, &mut || unreachable_watch()),
            &mut |_| unreachable_waiting(),
            &output,
        )
        .expect_err("two");
        assert!(
            atomos_error::said(&two).starts_with("2 disks have the serial S1: "),
            "{}",
            atomos_error::said(&two)
        );
        // The deadline said once before each wait, and nothing where every
        // disk was found at once.
        assert_eq!(
            kept.status(),
            "note: Waiting at most 60 s for the disk(s) with the serial(s) S2 to be attached\n\
             note: Waiting at most 0 s for the disk(s) with the serial(s) S3 to be attached\n",
            "{}",
            kept.status()
        );
    }

    /// Verifies: M19.67, REQ-STORAGE-348. Technique: example. Oracle: specification.
    #[test]
    fn a_disk_named_by_its_label_s_serial_is_refused_with_its_name_before_any_wait() {
        // A SAS disk udev and atomos name by its NAA (`scsi_id`'s choice),
        // named by the serial its label shows: refused at once with the
        // name it has (the coordinator's ruling of 2026-12-28; decision
        // 0082), never waited for in vain. Oracle: the ruling's words.
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let by_id = root.join("by-id");
        let devices = root.join("sys/dev/block");
        let device = root.join("sys/devices/host0/target0:0:0/0:0:0:0");
        let block = root.join("sys/devices/host0/target0:0:0/0:0:0:0/block/sdb");
        std::fs::create_dir_all(&by_id).expect("made");
        std::fs::create_dir_all(&devices).expect("made");
        std::fs::create_dir_all(&block).expect("made");
        std::os::unix::fs::symlink(&device, block.join("device")).expect("a link");
        std::os::unix::fs::symlink(&block, devices.join("8:16")).expect("a link");
        for (name, contents) in [
            ("vendor", &b"SEAGATE \n"[..]),
            ("model", b"ST4000NM0035    \n"),
            ("vpd_pg80", b"\x00\x80\x00\x08ZC1A2B3C"),
            (
                "vpd_pg83",
                b"\x00\x83\x00\x0c\x01\x03\x00\x08\x50\x00\xc5\x00\x15\xea\x71\xac",
            ),
        ] {
            std::fs::write(device.join(name), contents).expect("written");
        }
        let sources = Sources {
            by_id: &by_id,
            devices: &devices,
        };
        let refused = found(
            &sources,
            &["ZC1A2B3C"],
            (RECORDED_WITHIN, &mut || unreachable_watch()),
            &mut |_| unreachable_waiting(),
            &atomos_output::Output::kept(false).0,
        )
        .expect_err("its old form");
        assert_eq!(
            atomos_error::said(&refused),
            "the disk named ZC1A2B3C is /dev/sdb, whose label shows that serial, but udev and \
             atomos name it 5000c50015ea71ac -- the identifier `scsi_id` reads of it first, as \
             its link in /dev/disk/by-id shows (roadmap M19.67) -- so nothing has been written: \
             name it 5000c50015ea71ac in the settings"
        );
        assert!(crate::serial::renamed("5000c50015ea71ac", &sources).is_none());
        assert!(crate::serial::renamed("ZC1A2B3D", &sources).is_none());
    }

    /// What a search that finds every disk at once never asks for.
    fn unreachable_watch() -> Result<Box<dyn Records>, Error> {
        Err(crate::error::Error::new("watched".to_owned()))
    }

    /// What a search that finds every disk at once never says.
    fn unreachable_waiting() -> Result<(), Error> {
        Err(crate::error::Error::new("waited".to_owned()))
    }

    #[test]
    fn a_node_or_a_link_put_in_place_ends_the_wait_and_none_ends_it_by_its_deadline() {
        // Requirement: a wait ends as the kernel adds a device's node or
        // udev puts a link by serial in place, and by its deadline where
        // neither comes -- a write or a removal there puts none in place
        // (finding 4; the ruling of 2026-12-27; roadmap M22.622).
        // Technique: example -- nothing reported; a node written and one
        // removed; a link made beside and renamed into place as udev makes
        // one; a node made; the links' directory gone, back and gone
        // again with a file in its place; links not there. Oracle: the
        // clock and the errors.
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let by_id = root.join(crate::serial::BY_ID.trim_start_matches('/'));
        std::fs::create_dir_all(&by_id).expect("made");
        std::fs::write(root.join(super::DEV).join("null"), b"").expect("a node");
        let mut udev = super::Udev::watching(root).expect("watched");
        let deadline = Duration::from_millis(20);
        let began = std::time::Instant::now();
        udev.waited(deadline).expect("waited");
        assert!(began.elapsed() >= deadline);
        // Told, and passed over: neither puts a node or a link in place.
        std::fs::write(root.join(super::DEV).join("null"), b"written").expect("written");
        std::fs::remove_file(root.join(super::DEV).join("null")).expect("removed");
        let began = std::time::Instant::now();
        udev.waited(deadline).expect("waited");
        assert!(
            began.elapsed() >= deadline,
            "not ended by a write or a removal"
        );
        std::os::unix::fs::symlink("../../sdb", by_id.join(".#virtio-S2")).expect("linked");
        // As udev puts a link in place: over whatever was there.
        moved(
            Name::path(&by_id.join(".#virtio-S2")),
            Name::path(&by_id.join("virtio-S2")),
            Existing::Replaced,
        )
        .expect("in place");
        let began = std::time::Instant::now();
        udev.waited(RECORDED_WITHIN).expect("waited");
        assert!(began.elapsed() < RECORDED_WITHIN, "ended by the link");
        // As the kernel adds a device's node.
        std::fs::write(root.join(super::DEV).join("sdc"), b"").expect("a node");
        let began = std::time::Instant::now();
        udev.waited(RECORDED_WITHIN).expect("waited");
        assert!(began.elapsed() < RECORDED_WITHIN, "ended by the node");
        // The links' directory gone, as udev takes it away with the last
        // link in it: the disks are found again at once, and the wait goes
        // on with the kernel's nodes until it is back.
        std::fs::remove_dir_all(&by_id).expect("removed");
        let began = std::time::Instant::now();
        udev.waited(RECORDED_WITHIN).expect("looked again");
        assert!(
            began.elapsed() < RECORDED_WITHIN,
            "ended by the directory going"
        );
        let began = std::time::Instant::now();
        udev.waited(deadline).expect("waited without it");
        assert!(began.elapsed() >= deadline, "nothing told meanwhile");
        std::fs::write(root.join(super::DEV).join("sdd"), b"").expect("a node");
        let began = std::time::Instant::now();
        udev.waited(RECORDED_WITHIN).expect("waited");
        assert!(began.elapsed() < RECORDED_WITHIN, "ended by the node");
        // Back, as udev makes it again with the next link: watched again as
        // the next wait begins, so a link put there ends a wait.
        std::fs::create_dir_all(&by_id).expect("made again");
        let began = std::time::Instant::now();
        udev.waited(deadline).expect("watched again");
        assert!(began.elapsed() >= deadline, "nothing put in place yet");
        std::os::unix::fs::symlink("../../sdd", by_id.join("virtio-S4")).expect("linked");
        let began = std::time::Instant::now();
        udev.waited(RECORDED_WITHIN).expect("waited");
        assert!(began.elapsed() < RECORDED_WITHIN, "ended by the link in it");
        // Gone again, and a file in its place: it cannot be watched, and
        // the wait says so.
        std::fs::remove_dir_all(&by_id).expect("removed");
        udev.waited(RECORDED_WITHIN).expect("looked again");
        std::fs::write(&by_id, b"").expect("a file in its place");
        let said = atomos_error::said(&udev.waited(RECORDED_WITHIN).expect_err("no directory"));
        assert!(
            said.starts_with(&format!(
                "watching {}, udev's links by serial, for the disks attached",
                by_id.display()
            )),
            "{said}"
        );
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(elsewhere.join(super::DEV)).expect("made");
        let missing = super::Udev::watching(&elsewhere).expect_err("no links");
        assert!(
            atomos_error::said(&missing).contains("udev's links by serial"),
            "{}",
            atomos_error::said(&missing)
        );
    }

    #[test]
    fn writes_that_put_nothing_in_place_neither_end_the_wait_nor_start_it_anew() {
        // Requirement: the wait for a disk ends at the one deadline it was
        // given, however often the loop is woken meanwhile and dispatched
        // again by what puts no node or link in place, never one `longest`
        // after the last wake (coretech-r43 (2); roadmap M22.622). A signal
        // the process handles is no wake of this test's: the loop's own
        // wait goes on from it with what is left, which atomos-event-loop's
        // tests/interrupted.rs proves. Technique: state transition
        // under a stream of wakes. Oracle: the clock -- not before the
        // deadline, and within the test's patience after it.
        use std::io::Write as _;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use atomos_testkit::timeout::Timeout;

        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let by_id = root.join(crate::serial::BY_ID.trim_start_matches('/'));
        std::fs::create_dir_all(&by_id).expect("made");
        let mut node = std::fs::File::create(root.join(super::DEV).join("kmsg")).expect("a node");
        let mut udev = super::Udev::watching(root).expect("watched");
        let done = Arc::new(AtomicBool::new(false));
        let writing = Arc::clone(&done);
        // One file held open and written to: the kernel merges a write told
        // like the last one queued, so the stream wakes the wait again and
        // again and never overflows its queue.
        let writer = std::thread::spawn(move || {
            // Ordering: Relaxed -- the flag only stops the writer; it publishes no
            // data, and the writer is joined before anything is read.
            while !writing.load(Ordering::Relaxed) {
                node.write_all(b"x").expect("written");
            }
        });
        let deadline = Duration::from_millis(20);
        let began = std::time::Instant::now();
        udev.waited(deadline).expect("waited");
        let took = began.elapsed();
        // Ordering: Relaxed -- the flag only stops the writer, joined right after;
        // it publishes no data.
        done.store(true, Ordering::Relaxed);
        writer.join().expect("the writer ended");
        assert!(took >= deadline, "not ended by a write: {took:?}");
        assert!(
            took < Timeout::Answer.duration(),
            "ended by its deadline: {took:?}"
        );
    }
}
