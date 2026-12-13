// SPDX-License-Identifier: Apache-2.0

//! The prober and what a run boots: the prober built into the cache, under a
//! lock two tests on one cache share; the image fitted for a test; a disk around
//! a UKI; and the run's own directory.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};
use atomos_image::read::{self};
use atomos_output::Output;

use super::{Asked, PROBER};
use crate::build::Afterwards;
use crate::{Wanted, Where};

/// The prober, built from [`PROBER`] into `prober/` under the cache: quick
/// once its steps are kept, like any build. Its disk, and the UKI of the
/// image made from it for a test, which it is started from: the daemon that
/// asks is laid over it as over any image tested.
pub(super) fn prober(
    root: &Path,
    asked: &Asked<'_>,
    testd: &[u8],
    output: &Output,
) -> Result<(PathBuf, Vec<u8>)> {
    let at = root.join("prober");
    std::fs::create_dir_all(&at).with_context(|| format!("creating {}", at.display()))?;
    // Held until the prober's test image is made from its disk.
    let _taken = taken(&at.join("prober.lock"), || {
        output.note("another test is building the prober on this cache; waiting for it");
    })?;
    let config = at.join("prober.atomos.yaml");
    if std::fs::read_to_string(&config).ok().as_deref() != Some(PROBER) {
        std::fs::write(&config, PROBER).with_context(|| {
            format!("writing the prober's configuration to {}", config.display())
        })?;
    }
    let named = at.join("prober");
    let cache = own_cache(root, &at)?;
    let made = crate::build::build(
        &crate::reading::Place::File(config.clone()),
        &Where {
            output: Some(&named),
            init: asked.building.init,
            cache: Some(&cache),
            cache_size: asked.building.cache_size,
            ..Where::default()
        },
        crate::Inputs::NOW,
        Wanted::WhatShips,
        (output, asked.asking),
        Afterwards::Untold,
    )
    .context("building the prober")?;
    let disk = made
        .first
        .ok_or_else(|| anyhow!("the prober's build wrote no disk"))?;
    let shipped = read::image(&disk)?;
    let fitted = fitted_for_a_test(root, &shipped.uki, testd)?;
    Ok((disk, fitted))
}

/// The prober's own cache, in its directory `at` beside the test's cache
/// `root`: its steps are never the machine's -- a machine built from nothing
/// still finds the prober built, and tests that share the prober's directory
/// share its build. The downloads are the test's cache's, linked in by where
/// they really are: blobs checked against their digests and packages against
/// the signed index, whoever fetched them. Taken under the prober's lock.
fn own_cache(root: &Path, at: &Path) -> Result<PathBuf> {
    let cache = at.join("cache");
    std::fs::create_dir_all(&cache).with_context(|| format!("creating {}", cache.display()))?;
    for shared in ["blobs", "packages"] {
        let theirs = root.join(shared);
        std::fs::create_dir_all(&theirs)
            .with_context(|| format!("creating {}", theirs.display()))?;
        let theirs = std::fs::canonicalize(&theirs)
            .with_context(|| format!("finding where {} is", theirs.display()))?;
        let ours = cache.join(shared);
        // Linked again where it leads anywhere else -- a cache that is gone,
        // or another one sharing the prober: under the lock, so one at a
        // time.
        match std::fs::read_link(&ours) {
            Ok(leads) if leads == theirs => {}
            Ok(_) => {
                std::fs::remove_file(&ours)
                    .with_context(|| format!("removing {}", ours.display()))?;
                std::os::unix::fs::symlink(&theirs, &ours).with_context(|| {
                    format!("linking {} to {}", ours.display(), theirs.display())
                })?;
            }
            Err(_) => std::os::unix::fs::symlink(&theirs, &ours)
                .with_context(|| format!("linking {} to {}", ours.display(), theirs.display()))?,
        }
    }
    Ok(cache)
}

/// The lock at `path`, taken: two tests on one cache build the prober into the
/// same files, and each would put the other's half-written disk in place.
/// `waiting` is called once when another test has it, which this one waits
/// for -- as long as its build takes, and not silently.
fn taken(path: &Path, waiting: impl FnOnce()) -> Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            waiting();
            file.lock()
                .with_context(|| format!("waiting for {}", path.display()))?;
        }
        Err(std::fs::TryLockError::Error(error)) => {
            return Err(error).with_context(|| format!("locking {}", path.display()));
        }
    }
    Ok(file)
}

/// `text` written to `file` whole or not at all: a report cut short by a full
/// disk would be read as one whose claims were fewer.
pub(super) fn whole(file: &Path, text: &str) -> std::io::Result<()> {
    let mut partial = file.as_os_str().to_owned();
    partial.push(".partial");
    std::fs::write(&partial, text).and_then(|()| std::fs::rename(&partial, file))
}

/// A directory for this run's files -- the firmware's variables, the serial
/// logs, the wires -- that only this user can open: a wire is a socket, and
/// whoever can open it is on the network.
pub(super) fn workspace(root: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;
    // One a run, and a command that makes several -- a project's, a build
    // for each machine and a test for each -- a number after the first.
    static MADE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let runs = root.join("test");
    std::fs::create_dir_all(&runs).with_context(|| format!("creating {}", runs.display()))?;
    let run = match MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed) {
        0 => runs.join(std::process::id().to_string()),
        later => runs.join(format!("{}-{later}", std::process::id())),
    };
    // A run of this number before, which ended without cleaning up: its files
    // are this user's, and no run is using them.
    if run.exists() {
        std::fs::remove_dir_all(&run)
            .with_context(|| format!("removing {}, left by an earlier run", run.display()))?;
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&run)
        .with_context(|| format!("creating {}", run.display()))?;
    Ok(run)
}

/// What a disk around a UKI starts it by, and where the system it reads is
/// (decision 0061).
#[derive(Clone, Copy)]
pub(super) enum Starting<'a> {
    /// The UKI itself, at the fallback path: the prober's, which reads no
    /// system of its own.
    Itself,
    /// systemd-boot at the fallback path and the UKI under `EFI/Linux/`,
    /// named for its version, the system in slot A of this disk -- as a
    /// machine's own disk is.
    Slotted(atomos_image::disk::System<'a>),
    /// The boot loader the disk image beside it starts its version by, and
    /// the version's UKI under the name it has there, its boot counter with
    /// it, the system in that disk's slot: the ESP the machine boots from,
    /// and keeps its ID on, holds what the image's own does. A version
    /// whose boots are counted there is counted here, by systemd-boot, and
    /// marked good by `systemd-bless-boot` as on the machine; one that is
    /// not is clean -- never a UKI the firmware starts itself.
    Beside(&'a read::Started),
}

/// A disk around a UKI, for a machine to start from: an ESP with it as
/// `starting` says, and beside it `listed` -- the partitions the machine
/// may create its pools on, where it has any (Q-370) -- written by the
/// build's own disk writer, and named after the machine.
pub(super) fn around(
    run: &Path,
    machine: &str,
    uki: &[u8],
    (listed, starting): (&[u8], Starting<'_>),
) -> Result<PathBuf> {
    use atomos_image::disk::{self, Layout};
    use atomos_image::gpt::Guid;
    let path = run.join(format!("{machine}.start.qcow2"));
    let mut file =
        std::fs::File::create(&path).with_context(|| format!("creating {}", path.display()))?;
    let named = match starting {
        Starting::Beside(started) => format!("{}/{}", disk::BOOT_IMAGES, started.name),
        Starting::Itself | Starting::Slotted(_) => String::new(),
    };
    // What the firmware starts, and the system in slot A: the loader where
    // the version's UKI is beside it under its name.
    let (booted, system, mut beside) = match starting {
        Starting::Itself => (uki, None, Vec::new()),
        Starting::Slotted(system) => (uki, Some(system), Vec::new()),
        Starting::Beside(started) => (
            started.loader.as_slice(),
            None,
            vec![atomos_image::fat::File {
                path: &named,
                contents: uki,
            }],
        ),
    };
    if !listed.is_empty() {
        beside.push(atomos_image::fat::File {
            path: disk::MEMBERS_FILE,
            contents: listed,
        });
    }
    disk::write(
        &Layout {
            guid: Guid::from_bytes(*b"atomos test disk"),
            esp: Guid::from_bytes(*b"atomos test esp "),
            uki: booted,
            beside: &beside,
            system,
            data: Vec::new(),
            whole: None,
        },
        &mut file,
    )
    .with_context(|| format!("writing a disk around the UKI to {}", path.display()))?;
    Ok(path)
}

/// The image a test boots, made from the UKI that ships
/// ([`atomos_engine::deliver::tested`]) and kept in the cache under that UKI's
/// SHA-256 -- never beside the image or in the project (Q-184): made again
/// only when it is not there.
pub(super) fn fitted_for_a_test(root: &Path, shipped: &[u8], testd: &[u8]) -> Result<Vec<u8>> {
    let directory = root.join("tests");
    std::fs::create_dir_all(&directory)
        .with_context(|| format!("creating {}", directory.display()))?;
    let digest = hex::encode(atomos_engine::keys::digest(shipped));
    // Named by the daemon too: a newer daemon is a different test image.
    let daemon = hex::encode(&atomos_engine::keys::digest(testd)[..8]);
    let path = directory.join(format!("{digest}-{daemon}.efi"));
    if let Ok(kept) = std::fs::read(&path) {
        return Ok(kept);
    }
    let fitted = atomos_engine::deliver::tested(
        shipped,
        testd,
        atomos_engine::deliver::TestParts::default(),
    )
    .context("making the image a test boots from the one that ships")?;
    // Whole or not at all: a test image cut short by a full disk would be
    // taken for one the next time. Its partial file is this process's own: a
    // test of the same image on the same cache writes the same bytes, and
    // either's rename leaves them whole.
    let partial = directory.join(format!(
        "{digest}-{daemon}.efi.{}.partial",
        std::process::id()
    ));
    std::fs::write(&partial, &fitted)
        .and_then(|()| std::fs::rename(&partial, &path))
        .with_context(|| format!("keeping the test image in {}", path.display()))?;
    Ok(fitted)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{Starting, around, taken, whole, workspace};

    #[test]
    fn a_disk_around_a_uki_is_named_for_its_machine_and_starts_it() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-around-")
            .tempdir()
            .expect("a directory of the test's own");
        let mut uki = vec![0x5A; 3 * 4096 + 17];
        uki[..2].copy_from_slice(b"MZ");
        let path = around(temporary.path(), "gw", &uki, (b"", Starting::Itself)).expect("written");
        assert_eq!(path, temporary.path().join("gw.start.qcow2"));
        let read = atomos_image::read::image(&path).expect("a disk");
        assert_eq!(read.format, atomos_image::read::Format::Qcow2);
        assert!(read.uki == uki, "the UKI it was written around");
        assert!(read.members.is_none(), "no pools, so nothing listed");
        assert_eq!(read.started, None, "the firmware starts it itself");
        let listed = b"data:1 00000000-0000-0000-0000-000000000000\n";
        let path =
            around(temporary.path(), "gw", &uki, (listed, Starting::Itself)).expect("written");
        let read = atomos_image::read::image(&path).expect("a disk");
        assert_eq!(read.members.as_deref(), Some(listed.as_slice()));
        assert!(
            around(
                &temporary.path().join("absent"),
                "gw",
                &uki,
                (b"", Starting::Itself)
            )
            .is_err()
        );
    }

    #[test]
    fn a_disk_around_a_disk_image_s_uki_starts_it_as_that_image_s_own_esp_does() {
        // Decision 0061, stage 3: the machine boots the version by the
        // image's own systemd-boot, from `EFI/Linux/` under the name it has
        // on the image, its tries with it -- what systemd-boot counts,
        // `systemd-bless-boot` marks, and the claim `updates:blessed` finds
        // at `/efi` -- never the UKI at the fallback path, which no machine
        // of a slot starts.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-around-")
            .tempdir()
            .expect("a directory of the test's own");
        let started = atomos_image::read::Started {
            version: "20261213T0900Z".to_owned(),
            name: "atomos_20261213T0900Z+3-0.efi".to_owned(),
            loader: b"MZ, the image's systemd-boot".to_vec(),
        };
        let listed = b"data:1 00000000-0000-0000-0000-000000000000\n";
        let path = around(
            temporary.path(),
            "gw",
            b"MZ, the test image",
            (listed, Starting::Beside(&started)),
        )
        .expect("written");
        let read = atomos_image::read::image(&path).expect("a disk");
        assert_eq!(read.uki, b"MZ, the test image");
        assert_eq!(read.started, Some(started));
        assert_eq!(read.members.as_deref(), Some(listed.as_slice()));
    }

    #[test]
    fn a_run_s_directory_is_this_user_s_alone_and_a_left_one_is_made_anew() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-cli-workspace-")
            .tempdir()
            .expect("a directory of the test's own");
        let run = workspace(temporary.path()).expect("a run's directory");
        let mode = |at: &std::path::Path| {
            std::fs::metadata(at).expect("there").permissions().mode() & 0o777
        };
        // What it is handed -- logins, keys, a backup's terms -- and what a
        // failed run keeps there are read by no one else.
        assert_eq!(mode(&run), 0o700);
        assert!(run.starts_with(temporary.path().join("test")));
        let later = workspace(temporary.path()).expect("another run's directory");
        assert_ne!(later, run);
        assert_eq!(mode(&later), 0o700);
    }

    #[test]
    fn a_report_is_written_whole_or_not_at_all() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-whole-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let report = at.join("report.xml");
        whole(&report, "<testsuites/>").expect("written");
        assert_eq!(
            std::fs::read_to_string(&report).expect("the report"),
            "<testsuites/>"
        );
        assert!(
            !at.join("report.xml.partial").exists(),
            "nothing half-written left"
        );
        assert!(whole(&at.join("absent/report.xml"), "<testsuites/>").is_err());
    }

    #[test]
    fn a_second_test_waits_for_the_prober_the_first_is_building_and_says_so() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-prober-lock-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let lock = at.join("prober.lock");
        let first = taken(&lock, || panic!("nobody had it")).expect("taken");
        let (told, heard) = std::sync::mpsc::channel();
        let second = std::thread::spawn({
            let lock = lock.clone();
            move || {
                let waited = std::cell::Cell::new(false);
                let held = taken(&lock, || waited.set(true)).expect("taken after the first");
                told.send(()).expect("heard");
                drop(held);
                waited.get()
            }
        });
        assert!(
            heard.recv_timeout(Duration::from_millis(300)).is_err(),
            "the second took it while the first held it"
        );
        drop(first);
        heard
            .recv_timeout(Timeout::Answer.duration())
            .expect("the second took it once the first let go");
        assert!(
            second.join().expect("joined"),
            "the second waited without saying so"
        );
    }
}
