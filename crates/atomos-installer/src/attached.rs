// SPDX-License-Identifier: Apache-2.0

//! The disks attached, each by its identity (the setupinstall review,
//! finding 4; the diskinventory review, finding 2): what the settings and
//! a plan name a pool's disks by, held to exactly -- the one definition of
//! which disk a disk is, `atomos_hardware`'s, from the kernel's files
//! ([`atomos_hardware::inventory::identity`]): its serial -- a USB
//! stick's its USB device's -- and an `NVMe` namespace's controller serial
//! with its NGUID, EUI-64 or number, or the kernel's name where its driver
//! says no serial, as the machine's hardware record writes it. A disk is listed once udev
//! has handled it -- its record in udev's database -- so that its device
//! is there to be opened.
//!
//! Never a link's name: `/dev/disk/by-id` names a disk for its bus, its
//! model and its serial, and a USB disk's name ends in its port's `-0:0`.
//!
//! A disk udev has not handled yet is waited for, never looked for again
//! on a timer: udev puts each device's record in place in its database
//! once it has handled it, and each record put there has the disks read
//! again -- until every serial is found or the one deadline, said before
//! it is waited for, has passed ([`found`]). Watched as files are
//! (inotify(7)), never on udev's netlink group: a program of root's opens
//! no socket of any family but a local one its case argues (CONTRIBUTING
//! 12b), and the database is what the disks are read from in any case. A
//! machine started into atomos Setup runs the install program once the
//! system's initialisation is done, while udev may still be handling what
//! the kernel found.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_output::Output;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall_process::Errno;

use crate::error::{Error, Said as _};

/// Where the kernel lists its block devices, a directory each.
pub const BLOCK: &str = "sys/class/block";

/// Where udev keeps what it recorded of each device it handled, a file
/// each, named `b<major>:<minor>` for a block device.
pub const UDEV_DATA: &str = "run/udev/data";

/// How long an installation waits for the disks its settings name and udev
/// has not recorded yet: a minute -- a disk behind a USB hub spun up and
/// handled, many times over.
pub const RECORDED_WITHIN: Duration = Duration::from_secs(60);

/// What is read of the watch's events at once: many of them, each a name
/// in udev's database.
const EVENTS: usize = 4096;

/// Every whole disk under `root` that udev has handled, by its identity:
/// its device's path under `root`'s `/dev`. A disk of an identity another
/// disk has too is listed under each path; one whose serial cannot be read
/// is not listed.
///
/// # Errors
///
/// [`BLOCK`] that cannot be listed.
pub fn attached(root: &Path) -> Result<BTreeMap<String, Vec<PathBuf>>, Error> {
    let block = root.join(BLOCK);
    let mut found: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    let entries = std::fs::read_dir(&block)
        .said_with(|| format!("{} cannot be listed: no disk is found", block.display()))?;
    for entry in entries.filter_map(std::result::Result::ok) {
        let at = entry.path();
        // A partition is no disk.
        if at.join("partition").exists() {
            continue;
        }
        let Some(numbers) = std::fs::read_to_string(at.join("dev"))
            .ok()
            .map(|numbers| numbers.trim().to_owned())
        else {
            continue;
        };
        if !root.join(UDEV_DATA).join(format!("b{numbers}")).is_file() {
            continue;
        }
        if let Ok(identity) = atomos_hardware::inventory::identity(&at, &entry.file_name()) {
            found
                .entry(identity)
                .or_default()
                .push(root.join("dev").join(entry.file_name()));
        }
    }
    Ok(found)
}

/// What waits for udev to record a device.
pub trait Records {
    /// Until udev puts a device's record in place, or `longest` has passed.
    ///
    /// # Errors
    ///
    /// Records that cannot be waited for.
    fn waited(&mut self, longest: Duration) -> Result<(), Error>;
}

/// udev's database, watched for the records it puts in place.
#[derive(Debug)]
pub struct Udev {
    watch: OwnedFd,
}

impl Udev {
    /// udev's database under `root` ([`UDEV_DATA`]) watched for each record
    /// moved into place -- as udev writes one, beside it and renamed -- or
    /// written where it stands.
    ///
    /// # Errors
    ///
    /// Where the kernel watches nothing, or the database is not there.
    pub fn watching(root: &Path) -> Result<Self, Error> {
        let database = root.join(UDEV_DATA);
        let watch = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .said("watching udev's database for the disks it records")?;
        inotify::add_watch(
            &watch,
            &database,
            WatchFlags::MOVED_TO | WatchFlags::CLOSE_WRITE,
        )
        .said_with(|| {
            format!(
                "watching {}, udev's database, for the disks it records",
                database.display()
            )
        })?;
        Ok(Self { watch })
    }
}

impl Records for Udev {
    fn waited(&mut self, longest: Duration) -> Result<(), Error> {
        let timeout = atomos_syscall::time::Timespec {
            tv_sec: i64::try_from(longest.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(longest.subsec_nanos()),
        };
        let mut asked = [PollFd::new(&self.watch, PollFlags::IN)];
        atomos_syscall::io::retry_on_intr(|| {
            atomos_syscall::event::poll(&mut asked, Some(&timeout))
        })
        .said("waiting for udev to record a disk")?;
        // What waits is read and passed over: a record put in place says
        // only that the disks are to be read again.
        let mut events = [0_u8; EVENTS];
        loop {
            match atomos_syscall::io::read(&self.watch, &mut events) {
                Ok(_) => {}
                Err(Errno::AGAIN) => return Ok(()),
                Err(error) => return Err(error).said("reading what udev recorded"),
            }
        }
    }
}

/// What begins a watch of udev's records ([`Records`]), each time a wait
/// needs one.
pub type Watch<'w> = dyn FnMut() -> Result<Box<dyn Records>, Error> + 'w;

/// The disk of each of `serials` attached under `root` ([`attached`]):
/// found at once, or once udev records it -- `waiting` said once, before
/// the first wait, which `watching` sees, for `within` at most.
///
/// # Errors
///
/// A serial two disks have; a serial no disk has once `within` has
/// passed; what cannot be read or waited for.
pub fn found(
    root: &Path,
    serials: &[&str],
    (within, watching): (Duration, &mut Watch<'_>),
    waiting: &mut dyn FnMut(&[&str]) -> Result<(), Error>,
    output: &Output,
) -> Result<BTreeMap<String, PathBuf>, Error> {
    let deadline = Instant::now() + within;
    let mut records: Option<Box<dyn Records>> = None;
    loop {
        let seen = attached(root)?;
        let mut found = BTreeMap::new();
        let mut missing = Vec::new();
        for serial in serials {
            match seen.get(*serial).map(Vec::as_slice) {
                Some([one]) => {
                    found.insert((*serial).to_owned(), one.clone());
                }
                Some(more @ [_, _, ..]) => {
                    return Err(Error::new(format!(
                        "{} disks have the serial {serial}: {}",
                        more.len(),
                        more.iter()
                            .map(|path| path.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )));
                }
                Some([]) | None => missing.push(*serial),
            }
        }
        if missing.is_empty() {
            return Ok(found);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let Some(seen) = records.as_mut() else {
            // Watched from now on, and the disks read once more: none
            // recorded between the reading and the watching is missed.
            output.note(&format!(
                "Waiting at most {} s for udev to record the disk(s) with the serial(s) {}",
                within.as_secs(),
                missing.join(", ")
            ));
            waiting(&missing)?;
            records = Some(watching()?);
            continue;
        };
        if left.is_zero() {
            return Err(Error::new(format!(
                "no disk attached has the serial {}, as the machine's hardware record names \
                 a disk, and udev recorded none within {} s: nothing has been written",
                missing.join(", "),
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

    use super::{RECORDED_WITHIN, Records, attached, found};
    use crate::error::Error;

    /// A disk `name` of the numbers `numbers` under `root`, udev's record
    /// of it `record` where udev has handled it.
    fn disk(root: &Path, name: &str, numbers: &str, record: Option<&str>) {
        let at = root.join(super::BLOCK).join(name);
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("dev"), format!("{numbers}\n")).expect("written");
        if let Some(record) = record {
            let data = root.join(super::UDEV_DATA);
            std::fs::create_dir_all(&data).expect("made");
            std::fs::write(data.join(format!("b{numbers}")), record).expect("written");
        }
    }

    /// The kernel's serial `serial` of the disk `name` under `root`, as
    /// virtio's driver shows it.
    fn serial(root: &Path, name: &str, serial: &str) {
        std::fs::write(
            root.join(super::BLOCK).join(name).join("serial"),
            format!("{serial}\n"),
        )
        .expect("written");
    }

    /// Verifies: REQ-STORAGE-348. Technique: partition. Oracle: specification.
    ///
    /// Never a partition, never a link's name: a disk, its partition, one
    /// udev has not handled, one whose driver says no serial (by the
    /// kernel's name, as the record names it), one whose serial cannot be
    /// read, one with no `dev`, two of one serial -- by sysfs's `partition` file, the disk's own serial and
    /// udev's database.
    #[test]
    fn every_whole_disk_udev_handled_is_listed_by_its_identity() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        disk(root, "sda", "8:0", Some("E:ID_BUS=ata\n"));
        serial(root, "sda", "S1");
        disk(root, "sda1", "8:1", Some("E:ID_BUS=ata\n"));
        serial(root, "sda1", "S1");
        std::fs::write(root.join(super::BLOCK).join("sda1/partition"), "1\n").expect("written");
        disk(root, "sdb", "8:16", None);
        serial(root, "sdb", "S2");
        disk(root, "sdc", "8:32", Some("E:ID_MODEL=Optical\n"));
        // A serial the kernel's file says in no way its driver writes:
        // never listed by a guess.
        disk(root, "sdd", "8:48", Some("E:ID_BUS=scsi\n"));
        let page = root.join(super::BLOCK).join("sdd/device");
        std::fs::create_dir_all(&page).expect("made");
        std::fs::write(page.join("vpd_pg80"), [0, 0x80, 0, 9, b'a']).expect("written");
        std::fs::create_dir_all(root.join(super::BLOCK).join("nodev")).expect("made");
        disk(root, "vda", "254:0", Some("E:ID_BUS=virtio\n"));
        serial(root, "vda", "V1");
        disk(root, "vdb", "254:16", Some("E:ID_BUS=virtio\n"));
        serial(root, "vdb", "V1");
        let mut listed = attached(root).expect("listed");
        for paths in listed.values_mut() {
            paths.sort();
        }
        assert_eq!(
            listed,
            BTreeMap::from([
                ("S1".to_owned(), vec![root.join("dev/sda")]),
                ("sdc".to_owned(), vec![root.join("dev/sdc")]),
                (
                    "V1".to_owned(),
                    vec![root.join("dev/vda"), root.join("dev/vdb")]
                ),
            ])
        );
        assert!(attached(&root.join("nothing")).is_err());
    }

    /// Verifies: REQ-STORAGE-348. Technique: partition. Oracle: specification.
    ///
    /// What the machine's hardware record names a disk by is what the
    /// installer finds it by: an `NVMe` namespace by its controller's serial
    /// and its NGUID, a SCSI disk by its unit serial (page 0x80), a virtio
    /// disk that says no serial by the kernel's name -- each
    /// identity the inventory reads is the key `attached` lists the disk
    /// under, one definition of which disk a disk is.
    #[test]
    fn a_disk_is_found_by_the_identity_the_hardware_record_names_it_by() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let put = |path: &str, contents: &[u8]| {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
            std::fs::write(at, contents).expect("written");
        };
        let linked = |target: &str, link: &str| {
            let at = root.join(link);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
            std::fs::create_dir_all(root.join(target)).expect("made");
            symlink(root.join(target), at).expect("linked");
        };
        let nvme = "sys/devices/pci0000:00/0000:00:04.0/nvme/nvme0";
        linked("sys/class/nvme", &format!("{nvme}/subsystem"));
        put(&format!("{nvme}/transport"), b"pcie\n");
        put(&format!("{nvme}/serial"), b"S6EUNX0R123456\n");
        let namespace = format!("{nvme}/nvme0n1");
        put(
            &format!("{namespace}/nguid"),
            b"e8238fa6-bf53-0001-001b-448b49a7b2c1\n",
        );
        put(&format!("{namespace}/dev"), b"259:0\n");
        linked(nvme, &format!("{namespace}/device"));
        let scsi = "sys/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0";
        put(
            &format!("{scsi}/vpd_pg80"),
            &[&[0, 0x80, 0, 5][..], b"ZL2A3"].concat(),
        );
        let sda = format!("{scsi}/block/sda");
        put(&format!("{sda}/dev"), b"8:0\n");
        linked(scsi, &format!("{sda}/device"));
        let virtio = "sys/devices/pci0000:00/0000:00:05.0/virtio2";
        linked("sys/bus/virtio", &format!("{virtio}/subsystem"));
        let vdb = format!("{virtio}/block/vdb");
        put(&format!("{vdb}/dev"), b"254:16\n");
        linked(virtio, &format!("{vdb}/device"));
        for (block, name, numbers) in [
            (&namespace, "nvme0n1", "259:0"),
            (&sda, "sda", "8:0"),
            (&vdb, "vdb", "254:16"),
        ] {
            put(&format!("{block}/size"), b"1000\n");
            put(&format!("{block}/removable"), b"0\n");
            linked(block, &format!("sys/block/{name}"));
            linked(block, &format!("{}/{name}", super::BLOCK));
            put(&format!("{}/b{numbers}", super::UDEV_DATA), b"E:ID_BUS=x\n");
        }
        let named: Vec<(String, String)> = atomos_hardware::disk::disks(root)
            .expect("read")
            .into_iter()
            .map(|disk| (disk.identity, disk.name))
            .collect();
        assert_eq!(
            named,
            [
                (
                    "S6EUNX0R123456/e8238fa6-bf53-0001-001b-448b49a7b2c1".to_owned(),
                    "nvme0n1".to_owned()
                ),
                ("ZL2A3".to_owned(), "sda".to_owned()),
                ("vdb".to_owned(), "vdb".to_owned()),
            ]
        );
        let listed = attached(root).expect("listed");
        for (identity, name) in named {
            assert_eq!(
                listed.get(&identity),
                Some(&vec![root.join("dev").join(name)])
            );
        }
    }

    /// udev, as a test stands it in: each wait records the disk it was
    /// given, where it was given one.
    struct Recording {
        root: PathBuf,
        disk: Option<(&'static str, &'static str, &'static str)>,
        waits: usize,
    }

    impl Records for Recording {
        fn waited(&mut self, _: Duration) -> Result<(), Error> {
            self.waits += 1;
            if let Some((name, numbers, kernel_serial)) = self.disk.take() {
                disk(&self.root, name, numbers, Some("E:ID_BUS=ata\n"));
                serial(&self.root, name, kernel_serial);
            }
            Ok(())
        }
    }

    #[test]
    fn a_disk_recorded_late_is_waited_for_and_one_never_recorded_is_said() {
        // Requirement: the install program waits on udev's records with
        // one deadline, said, no polling (setupinstall review, finding 4).
        // Technique: example -- found at once, found after one record,
        // never found by the deadline; two of a serial.
        // Oracle: what is said, and the waits counted.
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path().to_path_buf();
        disk(&root, "sda", "8:0", Some("E:ID_BUS=ata\n"));
        serial(&root, "sda", "S1");
        let output = atomos_output::Output::new(false);
        let mut watched = 0;
        let mut waited_for: Vec<String> = Vec::new();
        let at_once = found(
            &root,
            &["S1"],
            (RECORDED_WITHIN, &mut || unreachable_watch()),
            &mut |_| unreachable_waiting(),
            &output,
        )
        .expect("found at once");
        assert_eq!(
            at_once,
            BTreeMap::from([("S1".to_owned(), root.join("dev/sda"))])
        );
        let late = found(
            &root,
            &["S1", "S2"],
            (RECORDED_WITHIN, &mut || {
                watched += 1;
                Ok(Box::new(Recording {
                    root: root.clone(),
                    disk: Some(("sdb", "8:16", "S2")),
                    waits: 0,
                }))
            }),
            &mut |missing| {
                waited_for.extend(missing.iter().map(|serial| (*serial).to_owned()));
                Ok(())
            },
            &output,
        )
        .expect("found once recorded");
        assert_eq!(late.get("S2"), Some(&root.join("dev/sdb")));
        assert_eq!(
            (watched, waited_for.as_slice()),
            (1, &["S2".to_owned()][..])
        );
        let never = found(
            &root,
            &["S3"],
            (Duration::ZERO, &mut || {
                Ok(Box::new(Recording {
                    root: root.clone(),
                    disk: None,
                    waits: 0,
                }))
            }),
            &mut |_| Ok(()),
            &output,
        )
        .expect_err("never recorded");
        assert_eq!(
            atomos_error::said(&never),
            "no disk attached has the serial S3, as the machine's hardware record names a \
             disk, and udev recorded none within 0 s: nothing has been written"
        );
        disk(&root, "sdc", "8:32", Some("E:ID_BUS=ata\n"));
        serial(&root, "sdc", "S1");
        let two = found(
            &root,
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
    fn a_record_udev_puts_in_place_ends_the_wait_and_none_ends_it_by_its_deadline() {
        // Requirement: a wait ends as udev records a disk, and by its
        // deadline where it records none (finding 4). Technique: example --
        // nothing recorded, then a record written beside and renamed into
        // place as udev writes one; a watch that cannot be read; a database
        // not there. Oracle: the clock and the errors.
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let database = root.join(super::UDEV_DATA);
        std::fs::create_dir_all(&database).expect("made");
        let mut udev = super::Udev::watching(root).expect("watched");
        let deadline = Duration::from_millis(20);
        let began = std::time::Instant::now();
        udev.waited(deadline).expect("waited");
        assert!(began.elapsed() >= deadline);
        std::fs::write(database.join(".#b8:16"), "E:ID_SERIAL_SHORT=S2\n").expect("written");
        // As udev puts a record in place: over whatever was there.
        moved(
            Name::path(&database.join(".#b8:16")),
            Name::path(&database.join("b8:16")),
            Existing::Replaced,
        )
        .expect("in place");
        let began = std::time::Instant::now();
        udev.waited(RECORDED_WITHIN).expect("waited");
        assert!(began.elapsed() < RECORDED_WITHIN, "ended by the record");
        // What the watch cannot be read from is said: a descriptor of a
        // directory, ready at once and read by nobody.
        let mut unreadable = super::Udev {
            watch: std::fs::File::open(root).expect("opened").into(),
        };
        let said = atomos_error::said(&unreadable.waited(RECORDED_WITHIN).expect_err("unread"));
        assert!(said.starts_with("reading what udev recorded"), "{said}");
        let missing = super::Udev::watching(&root.join("nothing")).expect_err("no database");
        assert!(
            atomos_error::said(&missing).contains("udev's database"),
            "{}",
            atomos_error::said(&missing)
        );
    }
}
