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
//!
//! A serial no disk has by then is refused in one sentence, the one atomos
//! Setup and `atomos install` both say (`unattached`): with the place in
//! the settings file that names it -- its line and column, as the
//! settings' one reader places it -- and every disk attached that udev
//! names by a serial, each by the one description of a disk, its serial
//! and size among it, and whether it could be meant: free to be written
//! over, as the admission's own exclusive open finds it, named for another
//! serial, or in use -- what a person corrects a mistyped serial by
//! (realuse-r4-3).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, FileChange, FileWatch};
use atomos_output::Output;
use atomos_syscall_process::Errno;

use crate::device::Holding;
use crate::error::{Error, Said as _};
use crate::installation::Settings;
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

/// What asks whether something holds a disk: the admission's exclusive
/// open ([`crate::device::holding`]), or a test's stand-in for the
/// kernel's answer.
pub type Asking<'a> = dyn Fn(&Path) -> Holding + 'a;

/// What an installation looks for among the disks attached: the serials
/// of its settings no disk was named for, the settings that name them,
/// and the disks the front end named for the others (`atomos install
/// --disk <serial>=<path>`).
#[derive(Debug, Clone, Copy)]
pub struct Wanted<'a> {
    /// The settings that name the disks: where they were read, and their
    /// text, which places each serial.
    pub settings: Settings<'a>,
    /// The serials looked for.
    pub serials: &'a [&'a str],
    /// The disks named for the settings' other serials, each by the path
    /// the front end named it at.
    pub named: &'a BTreeMap<String, PathBuf>,
}

/// The disk of each serial `wanted` looks for attached, as `sources` find
/// it ([`crate::serial::found`]): found at once, or once the kernel or udev
/// reports a block device that is it -- `waiting` said once, before the
/// first wait, which `watching` sees, for `within` at most.
///
/// # Errors
///
/// A serial two disks have; a serial no disk has once `within` has
/// passed, said with where the settings name it and every disk attached,
/// each as `holding` finds whether something holds it -- the admission's
/// exclusive open, [`crate::device::holding`] (`unattached`); what cannot
/// be read or waited for.
pub fn found(
    (sources, holding): (&Sources<'_>, &Asking<'_>),
    wanted: &Wanted<'_>,
    (within, watching): (Duration, &mut Watch<'_>),
    waiting: &mut dyn FnMut(&[&str]) -> Result<(), Error>,
    output: &Output,
) -> Result<BTreeMap<String, PathBuf>, Error> {
    let deadline = Instant::now() + within;
    let mut records: Option<Box<dyn Records>> = None;
    loop {
        let mut found = BTreeMap::new();
        let mut missing = Vec::new();
        for serial in wanted.serials {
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
            return Err(unattached(
                (wanted, &missing),
                (&found, sources, holding),
                within,
            ));
        }
        seen.waited(left)?;
    }
}

/// The refusal of the serials `missing` that `wanted` looks for, which no
/// disk attached has once `within` has passed: one sentence, whichever
/// front end installs. It says each serial with the place the settings
/// name it at (`placed`), that nothing has been written, and every disk
/// attached that a link of udev's in `sources` names by a serial
/// ([`crate::serial::linked`]), each as a person is told of a disk
/// (`Offered`) and in one of four kinds: free to be written over, as
/// `holding` finds -- the disks that could be meant, with the step to
/// take; named for another serial, `found` or by the front end; in use,
/// which no installation writes over -- the medium atomos Setup runs
/// from, the system `atomos install` runs on, a disk under LUKS, a RAID or
/// a ZFS pool; or not opened, with why. Where udev's links cannot be read,
/// the serials and their places are said all the same, and why the disks
/// are not.
fn unattached(
    (wanted, missing): (&Wanted<'_>, &[&str]),
    (found, sources, holding): (&BTreeMap<String, PathBuf>, &Sources<'_>, &Asking<'_>),
    within: Duration,
) -> Error {
    let serials: Vec<String> = missing
        .iter()
        .map(|serial| format!("{serial} (at {})", placed(wanted.settings, serial)))
        .collect();
    let said = format!(
        "no disk attached has the serial{} {}, as udev's links name a disk by its serial ({}), \
         and none was attached within {} s: nothing has been written",
        if missing.len() == 1 { "" } else { "s" },
        serials.join(", "),
        sources.by_id.display(),
        within.as_secs()
    );
    let linked = match crate::serial::linked(sources) {
        Ok(linked) => linked,
        Err(error) => {
            return Error::because(
                format!("{said} -- and which disks are attached cannot be said"),
                error,
            );
        }
    };
    // Each disk once, by the serial the front end named or found it for.
    let taken: Vec<(PathBuf, &str)> = wanted
        .named
        .iter()
        .filter_map(|(serial, disk)| Some((disk.canonicalize().ok()?, serial.as_str())))
        .chain(
            found
                .iter()
                .map(|(serial, disk)| (disk.clone(), serial.as_str())),
        )
        .collect();
    let (mut free, mut named, mut held, mut unopened) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (disk, links) in linked {
        let sys = crate::serial::kernel_directory(&disk, sources);
        if let Some((_, serial)) = taken.iter().find(|(taken, _)| *taken == disk) {
            let offered = Offered::read(disk, links, sys.as_deref());
            named.push(format!("{offered}, the disk of {serial}"));
            continue;
        }
        let holds = holding(&disk);
        let offered = Offered::read(disk, links, sys.as_deref());
        match holds {
            Holding::Free => free.push(offered.to_string()),
            Holding::Held => held.push(offered.to_string()),
            Holding::Unopened(why) => {
                unopened.push(format!("{offered}, which could not be opened ({why})"));
            }
        }
    }
    let attached = match free.as_slice() {
        [] => "no disk attached that udev names by a serial is free to be written over".to_owned(),
        [one] => format!(
            "the one disk attached that udev names by a serial and that is free to be written \
             over is {one}: if it is the disk meant, correct the serial in the settings to its \
             own"
        ),
        more => format!(
            "the {} disks attached that udev names by a serial and that are free to be written \
             over are {}: where one is the disk meant, correct the serial in the settings to its \
             own",
            more.len(),
            more.join("; ")
        ),
    };
    let others = [
        ("named for another serial of the settings", named),
        ("in use, and so never written over", held),
        ("not opened, and so not known to be free", unopened),
    ]
    .into_iter()
    .filter(|(_, disks)| !disks.is_empty())
    .map(|(kind, disks)| format!("; {kind}: {}", disks.join("; ")))
    .collect::<Vec<_>>()
    .concat();
    Error::new(format!("{said} -- {attached}{others}"))
}

/// Where `settings` name the disk `serial`: their file, and the line and
/// column of the serial in it ([`atomos_settings::Settings::disk_written_at`])
/// -- `path:line:column`, as a refusal of the settings names a place in
/// them ([`crate::installation::settings_parsed`]) -- or the file alone
/// where the text does not place it.
fn placed(settings: Settings<'_>, serial: &str) -> String {
    atomos_settings::Settings::disk_written_at(settings.text, serial).map_or_else(
        || settings.at.display().to_string(),
        |(line, column)| format!("{}:{line}:{column}", settings.at.display()),
    )
}

/// A disk attached that a refusal offers as one the settings could mean:
/// its path; the kernel's name and the one description of a disk
/// ([`crate::device::told`]) -- what it is, its size and its serial --
/// with whether that names it by a serial of its own; and udev's links by
/// a serial that lead to it, said where the description shows no serial of
/// the disk's own (a disk behind a USB bridge that udev asks itself) or
/// cannot be read (a file standing for a disk).
#[derive(Debug)]
struct Offered {
    /// Where the links lead.
    path: PathBuf,
    /// The kernel's name and the one description, and whether it shows the
    /// disk's own serial: none where its directory cannot be read.
    told: Option<(String, bool)>,
    /// The names of udev's links by a serial that lead to it.
    links: Vec<String>,
}

impl Offered {
    /// The disk at `path`, which udev's links `links` name by a serial,
    /// read in its directory of the kernel's, `sys`.
    fn read(path: PathBuf, links: Vec<String>, sys: Option<&Path>) -> Self {
        let told = sys.and_then(|sys| {
            let read = atomos_hardware::disk::one(Path::new("/"), sys).ok()?;
            let own = matches!(read.identity, atomos_hardware::disk::Identity::Serial(_));
            Some((
                crate::device::told(&read.name, &crate::device::said(&read, sys)),
                own,
            ))
        });
        Self { path, told, links }
    }
}

impl std::fmt::Display for Offered {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let path = self.path.display();
        let links = self.links.join(", ");
        match &self.told {
            Some((told, true)) => write!(formatter, "{path} ({told})"),
            Some((told, false)) => write!(formatter, "{path} ({told}), which udev names {links}"),
            None => write!(formatter, "{path}, which udev names {links}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{Asking, RECORDED_WITHIN, Records, Wanted, found};
    use crate::device::Holding;
    use crate::error::Error;
    use crate::installation::Settings;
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

    /// The device `name` of the test's `root`, as its link resolves.
    fn device(root: &Path, name: &str) -> PathBuf {
        root.join("dev").join(name).canonicalize().expect("there")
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
        // Each disk a file here, which the admission's exclusive open opens.
        let holding = &crate::device::holding;
        let none = BTreeMap::new();
        let wanted = |serials: &'static [&'static str]| Wanted {
            settings: settings(),
            serials,
            named: &none,
        };
        let (output, kept) = atomos_output::Output::kept(false);
        let mut watched = 0;
        let mut waited_for: Vec<String> = Vec::new();
        let at_once = found(
            (&sources, holding),
            &wanted(&["S1"]),
            (RECORDED_WITHIN, &mut || unreachable_watch()),
            &mut |_| unreachable_waiting(),
            &output,
        )
        .expect("found at once");
        assert_eq!(at_once, BTreeMap::from([("S1".to_owned(), sda)]));
        let late = found(
            (&sources, holding),
            &wanted(&["S1", "S2"]),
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
        assert_eq!(late.get("S2"), Some(&device(&root, "sdb")));
        assert_eq!(
            (watched, waited_for.as_slice()),
            (1, &["S2".to_owned()][..])
        );
        let never = found(
            (&sources, holding),
            &wanted(&["S3"]),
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
        // Where the settings name it, and the two disks attached, neither
        // of which the kernel describes here: each by udev's links.
        assert_eq!(
            atomos_error::said(&never),
            format!(
                "no disk attached has the serial S3 (at /settings.yml:4:21), as udev's links name \
                 a disk by its serial ({}), and none was attached within 0 s: nothing has been \
                 written -- the 2 disks attached that udev names by a serial and that are free \
                 to be written over are {}, which udev names ata-CT250_S1; {}, which udev names \
                 usb-Vendor_Stick_S2-0:0: where one is the disk meant, correct the serial in the \
                 settings to its own",
                by_id.display(),
                device(&root, "sda").display(),
                device(&root, "sdb").display()
            )
        );
        disk(&root, "sdc", Some("virtio-S1"));
        let two = found(
            (&sources, holding),
            &wanted(&["S1"]),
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
            (&sources, &crate::device::holding),
            &Wanted {
                settings: settings(),
                serials: &["ZC1A2B3C"],
                named: &BTreeMap::new(),
            },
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

    /// The settings the tests install by: a machine's pool on the disks S1,
    /// S2 and S3, the line that names them the fourth.
    fn settings() -> Settings<'static> {
        Settings {
            at: Path::new("/settings.yml"),
            text: "hostname: box\npools:\n  - pool: data\n    disks: [S1, S2, S3]\n",
        }
    }

    /// A virtio disk `name`, of the kernel's `numbers`, whose serial is
    /// `serial` where it shows one, attached under `root` as Linux 6.12
    /// and udev lay one out: its directory of a gibibyte under
    /// `sys/devices`, the kernel's link to it by its numbers in
    /// `sys/dev/block`, its node in `/dev` and udev's link `link` to it:
    /// the node.
    fn virtio(
        root: &Path,
        (name, numbers): (&str, &str),
        serial: Option<&str>,
        link: &str,
    ) -> PathBuf {
        let device = root
            .join("sys/devices/pci0000:00/0000:00:05.0")
            .join(format!("virtio-{name}"));
        let block = device.join("block").join(name);
        std::fs::create_dir_all(&block).expect("made");
        std::fs::create_dir_all(root.join("sys/bus/virtio")).expect("made");
        std::fs::create_dir_all(root.join("sys/dev/block")).expect("made");
        std::os::unix::fs::symlink(root.join("sys/bus/virtio"), device.join("subsystem"))
            .expect("a link");
        std::fs::write(device.join("vendor"), b"0x1af4\n").expect("written");
        std::fs::write(block.join("size"), b"2097152\n").expect("written");
        std::fs::write(block.join("removable"), b"0\n").expect("written");
        std::fs::write(block.join("dev"), format!("{numbers}\n")).expect("written");
        if let Some(serial) = serial {
            std::fs::write(block.join("serial"), format!("{serial}\n")).expect("written");
        }
        std::os::unix::fs::symlink(&device, block.join("device")).expect("a link");
        std::os::unix::fs::symlink(&block, root.join("sys/dev/block").join(numbers))
            .expect("a link");
        disk(root, name, Some(link))
    }

    /// What `serials` of the settings `written` are refused with, the
    /// disks `named` for others, where the disks attached under `root` are
    /// all there will be, each held as `holding` says.
    fn refused(
        root: &Path,
        written: &str,
        (serials, named): (&[&str], &BTreeMap<String, PathBuf>),
        holding: &Asking<'_>,
    ) -> String {
        let (by_id, devices) = (
            root.join(crate::serial::BY_ID.trim_start_matches('/')),
            root.join("sys/dev/block"),
        );
        let refused = found(
            (
                &Sources {
                    by_id: &by_id,
                    devices: &devices,
                },
                holding,
            ),
            &Wanted {
                settings: Settings {
                    at: Path::new("/media/settings.yml"),
                    text: written,
                },
                serials,
                named,
            },
            (Duration::ZERO, &mut || {
                Ok(Box::new(Attaching {
                    root: root.to_path_buf(),
                    disk: None,
                }))
            }),
            &mut |_| Ok(()),
            &atomos_output::Output::kept(false).0,
        )
        .expect_err("never attached");
        atomos_error::said(&refused)
    }

    /// Verifies: M8.64. Technique: partition. Oracle: specification.
    #[test]
    fn a_serial_no_disk_has_is_refused_with_its_line_and_every_disk_attached_by_its_kind() {
        // Requirement: a mistyped serial is refused naming where the
        // settings name it and every disk attached, its serial and its size
        // by the one description of a disk, each as free to be written
        // over, named for another serial, in use or not opened -- one
        // sentence for atomos Setup and `atomos install` (setupserials;
        // realuse-r4-3; the coordinator's ruling on its review, 1 (a)).
        // Technique: partition over the disks attached -- none; one free,
        // another serial named; one found for another serial; two missing
        // beside a disk held and one not opened, one disk named by a link
        // alone; one named for another serial by the front end. Oracle: the
        // sentence written out, the columns counted by hand; whether a disk
        // is held stands in for the kernel's answer, which the QEMU cases
        // ask of it.
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let settings = |serials: &str| {
            format!("hostname: box\npools:\n  - pool: data\n    disks: [{serials}]\n")
        };
        let none = BTreeMap::new();
        let free = |_: &Path| Holding::Free;
        let wait = "as udev's links name a disk by its serial";
        let by_id = root.join("dev/disk/by-id");
        // None attached: udev has made no link by a serial.
        assert_eq!(
            refused(
                root,
                &settings("FAMILY-NVME-2"),
                (&["FAMILY-NVME-2"], &none),
                &free
            ),
            format!(
                "no disk attached has the serial FAMILY-NVME-2 (at /media/settings.yml:4:13), \
                 {wait} ({}), and none was attached within 0 s: nothing has been written -- no \
                 disk attached that udev names by a serial is free to be written over",
                by_id.display()
            )
        );
        // One attached, another named: both serials, the line, the size.
        let vda = virtio(
            root,
            ("vda", "252:0"),
            Some("FAMILY-NVME-1"),
            "virtio-FAMILY-NVME-1",
        );
        let one = format!("{} (vda: 1.0\u{a0}GB, serial FAMILY-NVME-1)", vda.display());
        assert_eq!(
            refused(
                root,
                &settings("FAMILY-NVME-2"),
                (&["FAMILY-NVME-2"], &none),
                &free
            ),
            format!(
                "no disk attached has the serial FAMILY-NVME-2 (at /media/settings.yml:4:13), \
                 {wait} ({}), and none was attached within 0 s: nothing has been written -- the \
                 one disk attached that udev names by a serial and that is free to be written \
                 over is {one}: if it is the disk meant, correct the serial in the settings to \
                 its own",
                by_id.display()
            )
        );
        // That disk found for another serial: said as that serial's.
        assert_eq!(
            refused(
                root,
                &settings("FAMILY-NVME-1, S9"),
                (&["FAMILY-NVME-1", "S9"], &none),
                &free
            ),
            format!(
                "no disk attached has the serial S9 (at /media/settings.yml:4:28), {wait} ({}), \
                 and none was attached within 0 s: nothing has been written -- no disk attached \
                 that udev names by a serial is free to be written over; named for another \
                 serial of the settings: {one}, the disk of FAMILY-NVME-1",
                by_id.display()
            )
        );
    }

    /// Verifies: M8.64. Technique: partition. Oracle: specification.
    #[test]
    fn serials_no_disk_has_are_refused_beside_disks_held_not_opened_and_named_by_a_link() {
        // Requirement: as above -- a disk held is said in use, one not
        // opened with why, one without a serial of its own by udev's link,
        // and one the front end named for another serial as that serial's
        // (setupserials review, findings 1 (a) and 2 (a)). Technique:
        // partition over the kinds a disk not found is said as. Oracle: the
        // sentence written out, the columns counted by hand; whether a disk
        // is held stands in for the kernel's answer, which the QEMU cases
        // ask of it.
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let settings = |serials: &str| {
            format!("hostname: box\npools:\n  - pool: data\n    disks: [{serials}]\n")
        };
        let none = BTreeMap::new();
        let wait = "as udev's links name a disk by its serial";
        let by_id = root.join("dev/disk/by-id");
        let vda = virtio(
            root,
            ("vda", "252:0"),
            Some("FAMILY-NVME-1"),
            "virtio-FAMILY-NVME-1",
        );
        let one = format!("{} (vda: 1.0\u{a0}GB, serial FAMILY-NVME-1)", vda.display());
        // Two missing; a second disk, whose kernel shows no serial of its
        // own -- a disk behind a USB bridge udev asks itself -- told by the
        // link that names it; a third held -- a partition of it mounted, a
        // LUKS or a pool over it -- and a fourth that could not be opened;
        // a serial the text does not place, by the file alone.
        let vdb = virtio(root, ("vdb", "252:16"), None, "usb-ASMT_2115_S7-0:0");
        let vdc = virtio(root, ("vdc", "252:32"), Some("STICK-1"), "virtio-STICK-1");
        let vdd = virtio(root, ("vdd", "252:48"), Some("LOCKED-1"), "virtio-LOCKED-1");
        let holding = |disk: &Path| {
            if disk == vdc {
                Holding::Held
            } else if disk == vdd {
                Holding::Unopened("Permission denied (os error 13)".to_owned())
            } else {
                Holding::Free
            }
        };
        assert_eq!(
            refused(root, &settings("S8"), (&["S8", "S9"], &none), &holding),
            format!(
                "no disk attached has the serials S8 (at /media/settings.yml:4:13), S9 (at \
                 /media/settings.yml), {wait} ({}), and none was attached within 0 s: nothing has \
                 been written -- the 2 disks attached that udev names by a serial and that are \
                 free to be written over are {one}; {} (vdb: 1.0\u{a0}GB), which udev names \
                 usb-ASMT_2115_S7-0:0: where one is the disk meant, correct the serial in the \
                 settings to its own; in use, and so never written over: {} (vdc: \
                 1.0\u{a0}GB, serial STICK-1); not opened, and so not known to be free: {} (vdd: \
                 1.0\u{a0}GB, serial LOCKED-1), which could not be opened (Permission denied (os \
                 error 13))",
                by_id.display(),
                vdb.display(),
                vdc.display(),
                vdd.display()
            )
        );
        // The second disk named for S8 by the front end, by a link to it:
        // said as S8's, never offered for S9.
        let named = BTreeMap::from([("S8".to_owned(), by_id.join("usb-ASMT_2115_S7-0:0"))]);
        let said = refused(root, &settings("S8, S9"), (&["S9"], &named), &holding);
        assert!(
            said.starts_with(&format!(
                "no disk attached has the serial S9 (at /media/settings.yml:4:17), {wait} ({}), \
                 and none was attached within 0 s: nothing has been written -- the one disk \
                 attached that udev names by a serial and that is free to be written over is \
                 {one}: if it is the disk meant, correct the serial in the settings to its own; \
                 named for another serial of the settings: {} (vdb: 1.0\u{a0}GB), which udev names \
                 usb-ASMT_2115_S7-0:0, the disk of S8; in use",
                by_id.display(),
                vdb.display()
            )),
            "{said}"
        );
    }

    /// Verifies: M8.64. Technique: example. Oracle: specification.
    #[test]
    fn a_refusal_whose_disks_cannot_be_read_still_says_each_serial_and_its_line() {
        // Requirement: the missing serial and its place are what a person
        // corrects the settings by, so they are said even where udev's links
        // cannot be read to say the disks (setupserials review, finding 3).
        // Technique: example, the links' directory a file. Oracle: the
        // sentence, and the system's error beneath it.
        let directory = tempfile::tempdir().expect("a directory");
        let by_id = directory.path().join("by-id");
        std::fs::write(&by_id, b"").expect("a file where the links would be");
        let refused = super::unattached(
            (
                &Wanted {
                    settings: settings(),
                    serials: &["S3"],
                    named: &BTreeMap::new(),
                },
                &["S3"],
            ),
            (
                &BTreeMap::new(),
                &Sources {
                    by_id: &by_id,
                    devices: directory.path(),
                },
                &crate::device::holding,
            ),
            Duration::ZERO,
        );
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!(
                "no disk attached has the serial S3 (at /settings.yml:4:21), as udev's links name \
                 a disk by its serial ({}), and none was attached within 0 s: nothing has been \
                 written -- and which disks are attached cannot be said: {} cannot be read, so \
                 no disk is found by its serial",
                by_id.display(),
                by_id.display()
            )),
            "{said}"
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

    /// The variable the pooled machine hands the disks in by, a space
    /// between: udev's link by a serial to a disk of a ZFS pool imported
    /// there, then one to a disk beside it that holds nothing anybody keeps
    /// (atomos-cli's QEMU case, `installer_s_refusal_held_where_zfs_is`).
    const POOLED: &str = "ATOMOS_INSTALLER_POOLED";

    /// Verifies: M8.64. Technique: example. Oracle: observation.
    #[test]
    fn a_disk_of_an_imported_pool_is_said_in_use_and_one_beside_it_free() {
        // Requirement: the refusal of a serial no disk has offers only a
        // disk the admission would write over, as the admission's exclusive
        // open finds it -- a disk under a ZFS pool, whose device file
        // systems in the mount table never name, said in use (setupserials
        // review, finding 1; the coordinator's ruling, 1 (a): QEMU case "an
        // atomos pool"). Technique: example, on the pooled machine, where
        // `/dev/zfs` is: a pool imported on one disk handed, the other
        // free. Oracle: observation -- the kernel's own answer, said in the
        // sentence. Where no disks are handed, ZFS is not here to be asked:
        // the test returns at once once it held that `/dev/zfs` is not
        // there either -- or it fails, saying how to hand them.
        let Some(handed) = std::env::var_os(POOLED) else {
            assert!(
                !Path::new("/dev/zfs").exists(),
                "this machine has ZFS: hand udev's link to a disk of a pool imported here and \
                 one to a disk beside it that is free, a space between, in {POOLED}"
            );
            return;
        };
        let handed = handed.to_string_lossy().into_owned();
        let (pooled, beside) = handed
            .split_once(' ')
            .expect("two links handed, a space between");
        let at = |link: &str| {
            let disk = Path::new(link)
                .canonicalize()
                .expect("a disk the link leads to");
            let serial = link
                .rsplit_once("virtio-")
                .map(|(_, serial)| serial.to_owned())
                .expect("a link by a virtio disk's serial");
            (disk, serial)
        };
        let ((pooled, its), (beside, free)) = (at(pooled), at(beside));
        let settings = Settings {
            at: Path::new("/root/settings.yml"),
            text: "hostname: box\npools:\n  - pool: data\n    disks: [MISTYPED-1]\n",
        };
        let refused = found(
            (&Sources::this(), &crate::device::holding),
            &Wanted {
                settings,
                serials: &["MISTYPED-1"],
                named: &BTreeMap::new(),
            },
            (Duration::ZERO, &mut || {
                Ok(Box::new(Attaching {
                    root: PathBuf::from("/"),
                    disk: None,
                }))
            }),
            &mut |_| Ok(()),
            &atomos_output::Output::kept(false).0,
        )
        .expect_err("never attached");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(
                "no disk attached has the serial MISTYPED-1 (at /root/settings.yml:4:13), as \
                 udev's links name a disk by its serial (/dev/disk/by-id), and none was \
                 attached within 0 s: nothing has been written -- "
            ),
            "{said}"
        );
        let in_use = "; in use, and so never written over: ";
        assert!(said.contains(in_use), "no disk said in use: {said}");
        let (offered, held) = said.split_once(in_use).unwrap_or_default();
        // The pool's disk the one held; the disk beside it offered as free.
        assert!(
            held.starts_with(&format!("{} (", pooled.display()))
                && held.contains(&format!("serial {its})"))
                && !held.contains(';'),
            "{said}"
        );
        assert!(
            offered.contains("free to be written over")
                && offered.contains(&format!("{} (", beside.display()))
                && offered.contains(&format!("serial {free})"))
                && !offered.contains(&format!("{} (", pooled.display())),
            "{said}"
        );
    }
}
