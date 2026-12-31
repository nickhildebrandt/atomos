// SPDX-License-Identifier: Apache-2.0

//! A system verified through dm-verity, made a device of the device-mapper's,
//! and taken away again: the requests the pure functions of [`super`] write,
//! made through the device-mapper's control device ([`CONTROL`]) -- the one way
//! atomos makes a verified system, PID 1's root
//! ([`atomos_boot_disk::verity::NAME`]) and the system in the slot an installed
//! machine marks good, which atomos Setup reads the machine by when it brings
//! it a version from its stick (`atomos_update::installed`).

use std::path::{Path, PathBuf};

use atomos_boot_disk::verity::Root;
use atomos_syscall::device_mapper::Command;

/// The device-mapper's control device.
pub const CONTROL: &str = "/dev/mapper/control";

/// Where the kernel lists its block devices, each device-mapper device's
/// name beside it (`dm/name`).
const BLOCK: &str = "/sys/block";

/// A request the device-mapper did not take.
#[derive(Debug, thiserror::Error)]
#[error("{doing} {name:?} through {CONTROL}")]
pub struct Unmade {
    /// What was asked, a verb the device's name follows: `making`,
    /// `loading the table of`, `starting`, `finding` or `taking away`.
    pub doing: &'static str,
    /// The device.
    pub name: String,
    /// What the kernel said.
    #[source]
    pub source: std::io::Error,
}

/// The system `root` names, read from its slot's system partition `data`
/// and verified against its verity partition `hash`, made the
/// device-mapper's read-only device `name`, its table loaded with every
/// number the signed command line gives and made live: the device the
/// kernel made of it, `/dev/dm-<n>` ([`mapped`]), which no udev links yet
/// in PID 1.
///
/// # Errors
///
/// [`Unmade`]: the control device not there -- the device-mapper not
/// loaded -- a request the kernel refused, or a device made that the
/// kernel does not show.
pub fn made(name: &str, root: &Root, partitions: (&str, &str)) -> Result<PathBuf, Unmade> {
    made_by(
        name,
        (root, partitions),
        &mut |command, request| asked(Path::new(CONTROL), command, request),
        mapped,
    )
}

/// One request to the device-mapper, answered as the kernel answers it.
type Asking<'a> = &'a mut dyn FnMut(Command, &mut [u8]) -> Result<(), std::io::Error>;

/// [`made`], each request made by `asked` and the device made found by
/// `found`.
fn made_by(
    name: &str,
    (root, (data, hash)): (&Root, (&str, &str)),
    asked: Asking<'_>,
    found: fn(&str) -> Option<PathBuf>,
) -> Result<PathBuf, Unmade> {
    let table = root.table(data, hash);
    for (command, mut request, doing) in [
        (
            Command::DevCreate,
            super::create(name, &root.identifier()),
            "making",
        ),
        (
            Command::TableLoad,
            super::load(name, root.sectors(), &table),
            "loading the table of",
        ),
        (Command::DevSuspend, super::resume(name), "starting"),
    ] {
        asked(command, &mut request).map_err(|source| Unmade {
            doing,
            name: name.to_owned(),
            source,
        })?;
    }
    found(name).ok_or_else(|| Unmade {
        doing: "finding",
        name: name.to_owned(),
        source: std::io::ErrorKind::NotFound.into(),
    })
}

/// The device-mapper's device `name` taken away.
///
/// # Errors
///
/// [`Unmade`]: the control device not there, or the kernel refused -- the
/// device still open.
pub fn removed(name: &str) -> Result<(), Unmade> {
    asked(
        Path::new(CONTROL),
        Command::DevRemove,
        &mut super::remove(name),
    )
    .map_err(|source| Unmade {
        doing: "taking away",
        name: name.to_owned(),
        source,
    })
}

/// `request` made through the control device at `control`.
fn asked(control: &Path, command: Command, request: &mut [u8]) -> Result<(), std::io::Error> {
    let control = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(control)?;
    Ok(atomos_syscall::device_mapper::request(
        &control, command, request,
    )?)
}

/// The device the device-mapper made under `name`, as `/dev` shows it:
/// the block device whose `dm/name` the kernel says is `name`.
#[must_use]
pub fn mapped(name: &str) -> Option<PathBuf> {
    mapped_in(Path::new(BLOCK), name)
}

/// [`mapped`], the kernel's block devices listed in `block`.
fn mapped_in(block: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(block).ok()?.flatten().find_map(|device| {
        let named = std::fs::read_to_string(device.path().join("dm/name")).ok()?;
        (named.trim() == name).then(|| Path::new("/dev").join(device.file_name()))
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_syscall::device_mapper::Command;

    use super::{asked, made_by, mapped, mapped_in, removed};

    /// A root as a build writes it onto the command line.
    fn root() -> atomos_boot_disk::verity::Root {
        atomos_boot_disk::verity::read(
            "roothash=3f0c7a0b5e6d4c3b2a1908f7e6d5c4b3a29180f7e6d5c4b3a29180f7e6d5c4b3 \
             systemd.verity_root_options=superblock=false,format=1,hash=sha256,\
             data-block-size=4096,hash-block-size=4096,data-blocks=60251,hash-offset=4096,\
             salt=0909090909090909090909090909090909090909090909090909090909090909,\
             fec-offset=1953792,fec-roots=2",
        )
        .expect("read")
        .expect("a verified root")
    }

    #[test]
    fn the_device_mapper_s_header_is_the_one_atomos_init_writes() {
        // atomos-syscall makes no request whose header says a length beyond
        // its buffer, and reads the header as atomos_init::verity writes it.
        assert_eq!(super::super::HEADER, atomos_syscall::device_mapper::HEADER);
    }

    /// Verifies: REQ-BOOT-54, REQ-BOOT-191. Technique: scenario. Oracle:
    /// specification.
    #[test]
    fn a_verified_system_is_made_by_three_requests_in_order_and_found_by_its_name() {
        let mut asked = Vec::new();
        let device = made_by(
            "installed",
            (&root(), ("/dev/vda3", "/dev/vda4")),
            &mut |command, request| {
                asked.push((command, request.to_vec()));
                Ok(())
            },
            |name| Some(PathBuf::from("/dev").join(format!("dm-for-{name}"))),
        )
        .expect("made");
        assert_eq!(device, Path::new("/dev/dm-for-installed"));
        let table = root().table("/dev/vda3", "/dev/vda4");
        assert_eq!(
            asked,
            [
                (
                    Command::DevCreate,
                    super::super::create("installed", &root().identifier())
                ),
                (
                    Command::TableLoad,
                    super::super::load("installed", root().sectors(), &table)
                ),
                (Command::DevSuspend, super::super::resume("installed")),
            ]
        );
    }

    /// Verifies: REQ-BOOT-54. Technique: scenario. Oracle: specification.
    #[test]
    fn a_request_refused_stops_the_making_and_says_which() {
        let mut count = 0;
        let refused = made_by(
            "installed",
            (&root(), ("/dev/vda3", "/dev/vda4")),
            &mut |_, _| {
                count += 1;
                if count == 2 {
                    Err(std::io::ErrorKind::InvalidInput.into())
                } else {
                    Ok(())
                }
            },
            // Nothing is looked for once a request is refused: the refusal
            // said is the request's, not the finding's.
            |_| None,
        )
        .expect_err("refused");
        assert_eq!(count, 2);
        assert_eq!(refused.doing, "loading the table of");
        assert_eq!(
            refused.to_string(),
            "loading the table of \"installed\" through /dev/mapper/control"
        );
        // Made, and no device the kernel shows under its name.
        let unfound = made_by(
            "installed",
            (&root(), ("/dev/vda3", "/dev/vda4")),
            &mut |_, _| Ok(()),
            |_| None,
        )
        .expect_err("not shown");
        assert_eq!(unfound.doing, "finding");
        assert_eq!(unfound.source.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn a_request_reaches_the_control_device_it_is_made_on() {
        // /dev/null is no control device: the kernel refuses the request
        // as one it does not know, which shows it was made.
        let refused = asked(
            Path::new("/dev/null"),
            Command::DevRemove,
            &mut super::super::remove("installed"),
        )
        .expect_err("no control device");
        assert_eq!(
            refused.raw_os_error(),
            Some(atomos_syscall_process::Errno::NOTTY.raw_os_error())
        );
        let missing = asked(
            Path::new("/nonexistent/control"),
            Command::DevRemove,
            &mut super::super::remove("installed"),
        )
        .expect_err("not there");
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn a_device_is_taken_away_only_by_a_process_the_kernel_lets_ask() {
        // No test runs as root: the control device is not opened, and the
        // refusal names what was asked.
        let refused = removed("atomos-test-never-made").expect_err("not root");
        assert_eq!(refused.doing, "taking away");
        assert_eq!(refused.name, "atomos-test-never-made");
        assert!(mapped("atomos-test-never-made").is_none());
    }

    /// Verifies: REQ-BOOT-54. Technique: partition. Oracle: specification.
    #[test]
    fn a_device_made_is_found_by_the_name_the_kernel_says_it_has() {
        let directory = tempfile::tempdir().expect("a directory");
        let block = directory.path();
        for (device, name) in [("dm-0", "other\n"), ("dm-1", "atomos-installed\n")] {
            std::fs::create_dir_all(block.join(device).join("dm")).expect("made");
            std::fs::write(block.join(device).join("dm/name"), name).expect("written");
        }
        // A disk, which the device-mapper did not make.
        std::fs::create_dir_all(block.join("vda")).expect("made");
        assert_eq!(
            mapped_in(block, "atomos-installed"),
            Some(PathBuf::from("/dev/dm-1"))
        );
        assert_eq!(mapped_in(block, "atomos-root"), None);
        // No list of block devices: none found.
        assert_eq!(mapped_in(&block.join("none"), "atomos-installed"), None);
    }
}
