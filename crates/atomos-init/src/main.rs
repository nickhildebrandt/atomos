// SPDX-License-Identifier: Apache-2.0

//! PID 1 inside the built image.
//!
//! The kernel unpacks the initramfs, finds this, and runs it. What it does is
//! short and in one order: load the three drivers it needs, put the root
//! filesystem behind a loop device, mount it read-only, stack a tmpfs over it,
//! move the pseudo-filesystems across, and hand the machine to the real init.
//!
//! **If any of that fails, the machine stops.** There is no shell. A root
//! shell that appears by itself on a physical console is a back door, not a
//! convenience — anyone holding the machine gets root without holding a
//! credential. The rescue shell is reachable only by putting `atomos.rescue` on
//! the kernel command line, which is a decision someone made rather than a door
//! that was already open (master prompt section 17) — and only from an
//! initramfs that carries a shell, which a shipped one does not yet (Q-094).
//!
//! Carries `deny` rather than `forbid` because it holds the one syscall module
//! the project allows `unsafe` in — `forbid` cannot be lifted from inside the
//! crate, which is what [`sys`] needs. See `docs/QUESTIONS.md` Q-004.

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod boot;
mod sys;

use std::fmt::Display;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Where the read-only image is mounted.
const LOWER: &str = "/mnt/lower";

/// Where the writable layer lives.
const UPPER: &str = "/mnt/upper";

/// Where the two are seen as one.
const MERGED: &str = "/mnt/merged";

fn main() {
    // `/proc` first and on its own, because the kernel command line is in it
    // and the failure path has to know what the command line said. Reading it
    // before mounting anything was the first version of this, and it found no
    // command line at all -- so `atomos.rescue` did nothing, silently, which
    // is the shape of defect this whole file is written against.
    let mounted = mount_pseudo_filesystems();
    let rescue = mounted.is_ok() && wants_rescue();

    if let Err(problem) = mounted.and_then(|()| run()) {
        // Everything after this point is about the person standing in front of
        // the machine, who has no journal to read and no shell to get one
        // from.
        report(&problem, rescue);
        if rescue {
            start_rescue_shell();
        }
        sys::halt();
    }
}

/// Whether `atomos.rescue` is on the command line.
///
/// Read separately and early, tolerating a command line that cannot be read at
/// all: the point of the rescue shell is the boots that go wrong, and refusing
/// to look for it because something else failed would be exactly backwards.
fn wants_rescue() -> bool {
    std::fs::read_to_string("/proc/cmdline").is_ok_and(|cmdline| boot::asks_for_rescue(&cmdline))
}

/// Start a shell instead of stopping, when the command line asked for one.
///
/// From the initramfs, not from the image: by the time this runs the image may
/// be the thing that failed to mount. If there is no shell there either, that
/// is said rather than silently becoming a halt — a rescue shell that was
/// asked for and did not appear is worse than one that was never offered.
fn start_rescue_shell() {
    for candidate in ["/bin/sh", "/bin/busybox"] {
        let path = Path::new(candidate);
        if !path.exists() {
            continue;
        }
        announce(&format!(
            "atomos-init: starting the rescue shell at {candidate}.\n"
        ));
        let error = sys::exec(path);
        announce(&format!(
            "atomos-init: {candidate} could not be started: {error}\n"
        ));
    }
    announce(
        "atomos-init: atomos.rescue was on the command line and there is no shell in the \
         initramfs to start. The machine will stop.\n",
    );
}

/// Anything that stops the boot, in words rather than as a number.
struct Failure {
    /// What was being attempted.
    doing: String,
    /// What went wrong.
    because: String,
}

impl Failure {
    fn new(doing: impl Into<String>, because: impl Display) -> Self {
        Self {
            doing: doing.into(),
            because: because.to_string(),
        }
    }
}

/// Say what happened, and what happens next.
fn report(problem: &Failure, rescue: bool) {
    let ending = if rescue {
        "A rescue shell was asked for on the kernel command line and follows."
    } else {
        "The machine will stop. There is no shell here on purpose; boot with\n         atomos.rescue on the kernel command line if you need one."
    };
    announce(&format!(
        "\natomos-init: cannot start this system.\n\
         \n  while: {}\n  because: {}\n\n{ending}\n",
        problem.doing, problem.because
    ));
}

/// Say something where it will be seen: on the console, once.
///
/// The kernel hands PID 1 the console as its standard error when it can open
/// it, so writing to both would say everything twice. `/dev/console` is asked
/// for first, because before `/dev` is mounted there may be no console to have
/// been handed; standard error is what is left when it cannot be opened.
fn announce(message: &str) {
    match std::fs::OpenOptions::new().write(true).open("/dev/console") {
        Ok(mut console) => {
            let _ = console.write_all(message.as_bytes());
        }
        Err(_) => eprint!("{message}"),
    }
}

/// The whole of the boot.
fn run() -> Result<(), Failure> {
    let cmdline = std::fs::read_to_string("/proc/cmdline")
        .map_err(|error| Failure::new("reading the kernel command line", error))?;
    let options = boot::parse(&cmdline)
        .map_err(|problem| Failure::new("reading its own parameters", problem))?;

    load_drivers()?;
    mount_root(options.upper_size)?;
    carry_over_pseudo_filesystems()?;

    sys::enter_root(Path::new(MERGED))
        .map_err(|error| Failure::new(format!("entering the new root at {MERGED}"), error))?;

    hand_over()
}

/// `/proc`, `/sys` and `/dev`, which nothing else works without.
///
/// `/dev` is a devtmpfs rather than a static set of nodes: the loop device
/// does not exist until the kernel is asked for one, and a node that has to be
/// created by hand is a node whose major and minor numbers are written down
/// somewhere they can go stale.
fn mount_pseudo_filesystems() -> Result<(), Failure> {
    // With the flags systemd gives them, because these are the mounts the
    // running system keeps: systemd does not mount what is already mounted.
    for (source, target, filesystem, pseudo) in [
        ("proc", "/proc", "proc", sys::Pseudo::Inert),
        ("sysfs", "/sys", "sysfs", sys::Pseudo::Inert),
        ("devtmpfs", "/dev", "devtmpfs", sys::Pseudo::Devices),
    ] {
        std::fs::create_dir_all(target)
            .map_err(|error| Failure::new(format!("making {target}"), error))?;
        sys::mount_pseudo(source, Path::new(target), filesystem, pseudo)
            .map_err(|error| Failure::new(format!("mounting {filesystem} at {target}"), error))?;
    }
    Ok(())
}

/// The three drivers, in order.
///
/// A module that is not there is not an error. It means the kernel was built
/// with the driver rather than beside it, and the image packer left the file
/// out because there was nothing to leave in.
fn load_drivers() -> Result<(), Failure> {
    for name in boot::MODULES {
        let Some(path) = find_module(name) else {
            continue;
        };
        sys::load_module(&path)
            .map_err(|error| Failure::new(format!("loading the {name} driver"), error))?;
    }
    Ok(())
}

/// The module file for a driver, whatever it is compressed with.
fn find_module(name: &str) -> Option<PathBuf> {
    let directory = Path::new(boot::MODULE_DIRECTORY);
    ["ko", "ko.xz", "ko.zst", "ko.gz"]
        .iter()
        .map(|suffix| directory.join(format!("{name}.{suffix}")))
        .find(|candidate| candidate.exists())
}

/// The read-only image, the writable layer, and the two of them as one.
fn mount_root(upper_size: boot::UpperSize) -> Result<(), Failure> {
    for directory in [LOWER, UPPER, MERGED] {
        std::fs::create_dir_all(directory)
            .map_err(|error| Failure::new(format!("making {directory}"), error))?;
    }

    let device = sys::attach_loop(Path::new(boot::IMAGE)).map_err(|error| {
        Failure::new(
            format!("putting {} behind a loop device", boot::IMAGE),
            error,
        )
    })?;
    sys::mount_readonly(&device.to_string_lossy(), Path::new(LOWER), "squashfs")
        .map_err(|error| Failure::new("mounting the root filesystem", error))?;

    sys::mount(
        "tmpfs",
        Path::new(UPPER),
        "tmpfs",
        &upper_size.mount_option(),
    )
    .map_err(|error| Failure::new("mounting the writable layer", error))?;

    // Inside the tmpfs, because overlayfs wants its two directories on a
    // filesystem it can write to, and refuses if they are not there.
    let (upper, work) = (format!("{UPPER}/upper"), format!("{UPPER}/work"));
    for directory in [&upper, &work] {
        std::fs::create_dir_all(directory)
            .map_err(|error| Failure::new(format!("making {directory}"), error))?;
    }

    sys::mount(
        "overlay",
        Path::new(MERGED),
        "overlay",
        &format!("lowerdir={LOWER},upperdir={upper},workdir={work}"),
    )
    .map_err(|error| Failure::new("stacking the writable layer over the image", error))
}

/// Move `/proc`, `/sys` and `/dev` into the new root rather than mounting them
/// again there.
///
/// Mounting them again would leave the old ones behind with everything that
/// had opened them still pointing at the copies nobody can reach.
fn carry_over_pseudo_filesystems() -> Result<(), Failure> {
    for name in ["proc", "sys", "dev"] {
        let to = PathBuf::from(MERGED).join(name);
        std::fs::create_dir_all(&to)
            .map_err(|error| Failure::new(format!("making {}", to.display()), error))?;
        sys::move_mount(&PathBuf::from("/").join(name), &to)
            .map_err(|error| Failure::new(format!("carrying /{name} into the new root"), error))?;
    }
    Ok(())
}

/// Become the real init.
///
/// This function returns only when every candidate failed, which is a system
/// that has a root filesystem and nothing to run on it.
fn hand_over() -> Result<(), Failure> {
    let mut tried = Vec::new();
    for candidate in boot::INIT_CANDIDATES {
        let path = Path::new(candidate);
        if !path.exists() {
            tried.push(format!("{candidate} is not there"));
            continue;
        }
        let error = sys::exec(path);
        tried.push(format!("{candidate}: {error}"));
    }
    Err(Failure::new(
        "starting the real init",
        format!("none of them could be started -- {}", tried.join("; ")),
    ))
}
