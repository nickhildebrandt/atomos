// SPDX-License-Identifier: Apache-2.0

//! PID 1 inside the built image.
//!
//! The kernel unpacks the initramfs, finds this, and runs it. What it does is
//! short and in one order: load the drivers it needs, find the system's slot
//! and read it through dm-verity as the signed command line names it, mount
//! it read-only, stack a tmpfs over it,
//! put the machine's ID in place from the ESP it booted from -- and the name
//! and the host ID that follow from it -- move the
//! pseudo-filesystems across, and hand the machine to the real init.
//!
//! **If any of that fails, the machine stops.** There is no shell. A root
//! shell that appears by itself on a physical console is a back door, not a
//! convenience — anyone holding the machine gets root without holding a
//! credential. The rescue shell is reachable only by putting `atomos.rescue` on
//! the kernel command line, which is a decision someone made rather than a door
//! that was already open (master prompt section 17). Until the new root is
//! entered it is the initramfs's busybox (Q-094), because the image may be what
//! failed; after, the initramfs lies under the new root out of reach, and it is
//! the image's own.
//!
//! Carries `deny` rather than `forbid` because it holds the one syscall module
//! the project allows `unsafe` in — `forbid` cannot be lifted from inside the
//! crate, which is what [`sys`] needs. See `docs/QUESTIONS.md` Q-004.

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod machine_id;
mod sys;

use std::fmt::Display;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_init::boot;
use atomos_init::slot::Error as Untold;
use atomos_journal::Priority;

/// Where the read-only image is mounted.
const LOWER: &str = "/mnt/lower";

/// Where the writable layer lives.
const UPPER: &str = "/mnt/upper";

/// Where a rescue shell is looked for: in the initramfs until the new root is
/// entered, and in the image after.
const SHELLS: [&str; 2] = ["/bin/sh", "/bin/busybox"];

/// Where the two are seen as one.
const MERGED: &str = "/mnt/merged";

fn main() {
    // `/proc` first and on its own, because the kernel command line is in it
    // and the failure path has to know what the command line said. Reading it
    // before mounting anything was the first version of this, and it found no
    // command line at all -- so `atomos.rescue` did nothing, silently, which
    // is the shape of defect this whole file is written against.
    let proc = mount_pseudo("proc", "/proc", "proc", sys::Pseudo::Inert);
    let rescue = proc.is_ok() && wants_rescue();

    let booted = proc
        .and_then(|()| mount_pseudo("sysfs", "/sys", "sysfs", sys::Pseudo::Inert))
        .and_then(|()| mount_pseudo("devtmpfs", "/dev", "devtmpfs", sys::Pseudo::Devices))
        .and_then(|()| run());
    if let Err(problem) = booted {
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
    command_line().is_ok_and(|cmdline| boot::asks_for_rescue(&cmdline))
}

/// The kernel command line, as [`boot::text`] reads it.
fn command_line() -> std::io::Result<String> {
    std::fs::read("/proc/cmdline").map(|bytes| boot::text(&bytes))
}

/// Start a shell instead of stopping, when the command line asked for one.
///
/// From the root this process is in: the initramfs while the image may still
/// be the thing that failed to mount, and the image once its root has been
/// entered -- the initramfs then lies under it, out of reach, and what failed
/// is only the image's init. If there is no shell, that is said rather than
/// silently becoming a halt — a rescue shell that was asked for and did not
/// appear is worse than one that was never offered.
fn start_rescue_shell() {
    // On the console, which PID 1 may not have been given: a shell with
    // nothing to read ends at once, and PID 1 ending is a kernel panic that
    // scrolls everything above it away.
    if let Err(error) = sys::console_as_standard_streams() {
        last_words(&format!(
            "atomos-init: the console could not be given to the shell: {error}\n"
        ));
    }
    for candidate in SHELLS {
        let path = Path::new(candidate);
        if !path.exists() {
            continue;
        }
        last_words(&format!(
            "atomos-init: starting the rescue shell at {candidate}.\n"
        ));
        // As `sh`: busybox is whatever its first argument names, and under
        // its own name it prints its help and ends -- which, as PID 1, is the
        // same panic.
        let error = sys::exec(path, "sh");
        last_words(&format!(
            "atomos-init: {candidate} could not be started: {error}\n"
        ));
    }
    last_words(
        "atomos-init: atomos.rescue was on the command line and there is no shell to \
         start. The machine will stop.\n",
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
///
/// The rescue shell is offered only where there is one: every initramfs a
/// build makes carries busybox (Q-094), but one made without it -- the archive
/// unreachable -- does not, and telling somebody to ask for a shell there sends
/// them to reboot for nothing.
fn report(problem: &Failure, rescue: bool) {
    let ending = if rescue {
        "A rescue shell was asked for on the kernel command line and follows."
    } else if SHELLS.iter().any(|shell| Path::new(shell).exists()) {
        "The machine will stop. There is no shell here on purpose; boot with\n         atomos.rescue on the kernel command line if you need one."
    } else {
        "The machine will stop. There is no shell here on purpose."
    };
    last_words(&format!(
        "\natomos-init: cannot start this system.\n\
         \n  while: {}\n  because: {}\n\n{ending}\n",
        problem.doing, problem.because
    ));
}

/// Say something on the console, at once, where nothing comes after it but
/// a stopped machine or a shell: the reason a boot ends, and the rescue
/// shell's lines. The kernel puts a line of its log on a console in its own
/// time, which on 6.12's serial console can be after the shell has already
/// spoken; and no journal will ever read these.
fn last_words(message: &str) {
    match std::fs::OpenOptions::new().write(true).open("/dev/console") {
        Ok(mut console) => {
            let _ = console.write_all(message.as_bytes());
        }
        Err(_) => eprint!("{message}"),
    }
}

/// Say something on the way to a boot where it will be seen and where it
/// will be kept: in the kernel's log, which journald reads in when it starts
/// -- so that what the initramfs did is in the journal as everything else is
/// (CONTRIBUTING §12d), and the machine can be asked about it later (the
/// machine ID, Q-149) -- and on the console, once.
///
/// The kernel puts a line of its log on the console itself where the line's
/// priority is above the console's level, the first number of
/// `/proc/sys/kernel/printk`; written there too, it would be said twice. Where
/// the kernel does not, the line goes to `/dev/console` -- and to standard
/// error, which the kernel hands PID 1 as the console, where there is no
/// `/dev` to open it in yet.
pub(crate) fn say(priority: Priority, message: &str) {
    let line = message.trim();
    let logged = !line.is_empty()
        && std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/kmsg")
            // One write is one record; the number before it its priority.
            .and_then(|mut log| log.write_all(format!("{priority}{line}").as_bytes()))
            .is_ok();
    if logged
        && boot::echoed(
            priority.level(),
            &std::fs::read_to_string("/proc/sys/kernel/printk").unwrap_or_default(),
        )
    {
        return;
    }
    last_words(message);
}

/// The first line PID 1 writes to the journal: the one every atomos
/// program says to `--version` (decision 0068).
fn identity() -> String {
    atomos_version::Identity::of(env!("CARGO_BIN_NAME")).to_string()
}

/// The whole of the boot.
fn run() -> Result<(), Failure> {
    // Which atomos made this init, first: what a boot's log is read for
    // when a machine does not come up (decision 0068). PID 1 takes no
    // `--version`: its arguments are the kernel's, and it never exits.
    say(Priority::Info, &identity());
    let cmdline =
        command_line().map_err(|error| Failure::new("reading the kernel command line", error))?;
    let options = boot::read(&cmdline)
        .map_err(|problem| Failure::new("reading its own parameters", problem))?;

    load_drivers()?;
    let slot = mount_root(&cmdline, options.upper_size)?;
    lay_over_a_test()?;
    // `/run` in the new root, in a step of its own: what is handed to
    // systemd there is handed only on it, never into the root beneath it,
    // where the tmpfs systemd mounts would hide it.
    let run = run_mounted();
    if let Err(why) = &run {
        say(
            Priority::Warning,
            &format!(
                "atomos-init: /run is not mounted in the new root, so systemd is told neither \
                 the disk the root was laid over nor the image's signed PCR policy: {why}\n"
            ),
        );
    }
    // Before systemd, which reads both first: what the running machine is
    // told of the slot it booted from (decision 0061).
    told_of_the_slot(&slot, run.is_ok());
    // Before systemd reads it and before the initramfs is freed: the image's
    // signed PCR policy (decision 0065).
    if run.is_ok() {
        handed_the_policy();
    }
    // Before systemd, which reads it first and is the last to whom it
    // matters (`machine-id(5)`); after the root, whose modules find the disk.
    machine_id::keep(Path::new(LOWER), Path::new(MERGED));
    // A class's device named of it, before systemd reads its name.
    machine_id::name(Path::new(MERGED));
    // And its host ID, before a pool is imported (decision 0054).
    machine_id::hostid(Path::new(MERGED));
    // And the most ZFS's cache holds, before anything loads ZFS (decision
    // 0054).
    arc_most(Path::new(MERGED));
    carry_over_pseudo_filesystems()?;
    // Kept whole when the rescue shell was asked for: it lives here, for a
    // failure to enter the new root. Once that is entered, this lies under it
    // and a later failure finds the image's own shell.
    if !options.rescue {
        free_the_initramfs();
    }

    sys::enter_root(Path::new(MERGED))
        .map_err(|error| Failure::new(format!("entering the new root at {MERGED}"), error))?;

    hand_over()
}

/// One of `/proc`, `/sys` and `/dev`, which nothing else works without.
///
/// With the flags systemd gives them, because these are the mounts the running
/// system keeps: systemd does not mount what is already mounted. `/dev` is a
/// devtmpfs rather than a static set of nodes: the device-mapper's verified
/// root does not exist until the kernel is asked for it, and a node that has
/// to be created by hand is a node whose major and minor numbers are written
/// down somewhere they can go stale.
fn mount_pseudo(
    source: &str,
    target: &str,
    filesystem: &str,
    pseudo: sys::Pseudo,
) -> Result<(), Failure> {
    std::fs::create_dir_all(target)
        .map_err(|error| Failure::new(format!("making {target}"), error))?;
    sys::mount_pseudo(source, Path::new(target), filesystem, pseudo)
        .map_err(|error| Failure::new(format!("mounting {filesystem} at {target}"), error))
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
///
/// The image is the system in its slot, read through dm-verity as the
/// signed command line says (decisions 0061 and 0063): the line alone
/// decides it, and one that names no verified root starts nothing.
///
/// The slot's partition the system was read from.
fn mount_root(cmdline: &str, upper_size: boot::UpperSize) -> Result<PathBuf, Failure> {
    for directory in [LOWER, UPPER, MERGED] {
        std::fs::create_dir_all(directory)
            .map_err(|error| Failure::new(format!("making {directory}"), error))?;
    }

    let root = atomos_init::verity::system(cmdline)
        .map_err(|problem| Failure::new("finding the system", problem))?;
    let (device, slot) = verified_root(&root)?;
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
    .map_err(|error| Failure::new("stacking the writable layer over the image", error))?;
    Ok(slot)
}

/// What the running machine is told of the slot it booted from, `slot` the
/// partition the system was read from (decision 0061): its version in
/// `/etc/os-release`, and the partition as `/run/systemd/volatile-root`
/// where `run` says [`run_mounted`] mounted `/run` -- which systemd then
/// keeps ([`atomos_init::slot`]). Never a reason to stop the boot: a machine
/// that cannot say its version, or where its root came from, runs and cannot
/// be updated, and says so.
fn told_of_the_slot(slot: &Path, run: bool) {
    let block = slot.file_name().map_or_else(PathBuf::new, |name| {
        Path::new("/sys/class/block").join(name)
    });
    match told_its_version(&block) {
        Ok(version) => say(
            Priority::Info,
            &format!("atomos-init: the version is {version}, the name of its slot\n"),
        ),
        Err(why) => say(
            Priority::Warning,
            &format!(
                "atomos-init: the version of {} is not known, and an update cannot protect it: \
                 {why}\n",
                slot.display()
            ),
        ),
    }
    if !run {
        return;
    }
    match told_its_disk(&block) {
        Ok(target) => say(
            Priority::Info,
            &format!("atomos-init: the root was laid over {target}, as systemd is told\n"),
        ),
        Err(why) => say(
            Priority::Warning,
            &format!(
                "atomos-init: systemd is not told the root was laid over {}, and an update \
                 cannot find the disk: {why}\n",
                slot.display()
            ),
        ),
    }
}

/// The image's signed PCR policy, which systemd's stub laid into the
/// initramfs, handed to systemd in the new root ([`atomos_init::policy`]).
/// Never a reason to stop the boot: nothing sealed to the policy opens
/// without it, and that is said where it is asked.
fn handed_the_policy() {
    use atomos_init::policy;
    match policy::hand(Path::new(policy::FROM), Path::new(MERGED)) {
        Ok(true) => say(
            Priority::Info,
            "atomos-init: the image's signed PCR policy is handed to systemd\n",
        ),
        Ok(false) => say(
            Priority::Notice,
            "atomos-init: the image carries no signed PCR policy, so nothing sealed to one opens\n",
        ),
        Err(why) => say(
            Priority::Warning,
            &format!(
                "atomos-init: the image's signed PCR policy is not handed to systemd, so nothing \
                 sealed to it opens: {why}\n"
            ),
        ),
    }
}

/// The version of the slot whose partition the kernel shows at `block`,
/// written into the new root's `/etc/os-release` -- in place of the link to
/// the image's, which would otherwise be written through.
fn told_its_version(block: &Path) -> Result<String, Untold> {
    let merged = Path::new(MERGED);
    let read =
        |path: PathBuf| std::fs::read_to_string(&path).map_err(|why| Untold::Unread { path, why });
    let uevent = read(block.join("uevent"))?;
    let version = atomos_init::slot::version(&uevent)
        .ok_or(Untold::Unnamed)?
        .to_owned();
    let image = read(merged.join("usr/lib/os-release"))?;
    let path = merged.join("etc/os-release");
    let _ = std::fs::remove_file(&path);
    std::fs::write(&path, atomos_init::slot::os_release(&image, &version))
        .map_err(|why| Untold::Unwritten { path, why })?;
    Ok(version)
}

/// `/run` in the new root, mounted as systemd mounts it -- which it then
/// mounts nothing over -- for what is handed to systemd there.
fn run_mounted() -> Result<(), Untold> {
    let run = Path::new(MERGED).join("run");
    std::fs::create_dir_all(&run).map_err(|why| Untold::Unwritten {
        path: run.clone(),
        why,
    })?;
    sys::mount_pseudo("tmpfs", &run, "tmpfs", sys::Pseudo::Run)
        .map_err(|why| Untold::Unmounted { why })
}

/// On `/run` in the new root, mounted by [`run_mounted`],
/// `/run/systemd/volatile-root` pointing at the partition the kernel shows
/// at `block`; what it points at.
fn told_its_disk(block: &Path) -> Result<String, Untold> {
    let merged = Path::new(MERGED);
    let path = block.join("dev");
    let numbers = std::fs::read_to_string(&path).map_err(|why| Untold::Unread { path, why })?;
    let target = atomos_init::slot::volatile_root(&numbers).ok_or_else(|| Untold::Unnumbered {
        numbers: numbers.trim().to_owned(),
    })?;
    let link = merged.join(atomos_init::slot::VOLATILE_ROOT);
    let made = link
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::os::unix::fs::symlink(&target, &link));
    made.map_err(|why| Untold::Unwritten { path: link, why })?;
    Ok(target)
}

/// The system in its slot, as a device the kernel verifies every block of
/// against the root hash on the signed command line, its parity repairing
/// what it can (decision 0061): the drivers for the disk and for dm-verity
/// loaded from the initramfs, both partitions found by the GUIDs the root
/// hash names, and the table loaded with every number the line gives. The
/// device, and the slot's partition it reads.
fn verified_root(root: &atomos_init::verity::Root) -> Result<(PathBuf, PathBuf), Failure> {
    let drivers = machine_id::Modules::of(Path::new(boot::DISK_DRIVERS))
        .map_err(|error| Failure::new("reading the drivers for the disks", error))?;
    for module in atomos_init::verity::MODULES {
        drivers
            .load(module)
            .map_err(|error| Failure::new(format!("loading the {module} driver"), error))?;
    }
    let mut found = [root.data, root.hash].into_iter().map(|wanted| {
        machine_id::find(&drivers, wanted)
            .map_err(|error| Failure::new("finding the system's slot", error))
    });
    let (Some(data), Some(hash)) = (found.next(), found.next()) else {
        return Err(Failure::new("finding the system's slot", "no partitions"));
    };
    let (data, hash) = (data?, hash?);
    let table = root.table(&data.to_string_lossy(), &hash.to_string_lossy());
    let name = atomos_init::verity::NAME;
    for (kind, mut request, doing) in [
        (
            sys::DM_DEV_CREATE,
            atomos_init::verity::create(name),
            "making the verified root's device",
        ),
        (
            sys::DM_TABLE_LOAD,
            atomos_init::verity::load(name, root.sectors(), &table),
            "loading its table",
        ),
        (
            sys::DM_DEV_SUSPEND,
            atomos_init::verity::resume(name),
            "starting it",
        ),
    ] {
        sys::device_mapper(kind, &mut request).map_err(|error| Failure::new(doing, error))?;
    }
    say(
        Priority::Info,
        &format!(
            "atomos-init: the system is read from {} through dm-verity, root hash {}\n",
            data.display(),
            root.root_hash
        ),
    );
    let device =
        mapped(name).ok_or_else(|| Failure::new("finding the verified root's device", name))?;
    Ok((device, data))
}

/// The device the device-mapper made under `name`, as `/dev` shows it.
fn mapped(name: &str) -> Option<PathBuf> {
    std::fs::read_dir("/sys/block")
        .ok()?
        .flatten()
        .find_map(|block| {
            let named = std::fs::read_to_string(block.path().join("dm/name")).ok()?;
            (named.trim() == name).then(|| Path::new("/dev").join(block.file_name()))
        })
}

/// A test's parts over the root, where the image is fitted for a test: each
/// written through the stack of the two, so that it lands in the writable
/// layer and the image beneath stays as it ships (Q-184). An image without
/// them -- every image that ships -- has nothing here.
fn lay_over_a_test() -> Result<(), Failure> {
    let layer = Path::new(boot::TEST_LAYER);
    if !layer.is_dir() {
        return Ok(());
    }
    let laid = lay(layer, Path::new(MERGED))
        .map_err(|error| Failure::new("laying a test's parts over the root", error))?;
    say(
        Priority::Info,
        &format!("atomos-init: a test's parts are laid over the root: {laid} of them\n"),
    );
    Ok(())
}

/// Everything below `from` written at the same place below `to`: directories
/// made, files copied with their modes, links made again. How many there
/// were.
fn lay(from: &Path, to: &Path) -> std::io::Result<usize> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut laid = 0;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let (source, target) = (entry.path(), to.join(entry.file_name()));
        let kind = entry.file_type()?;
        if kind.is_dir() {
            std::fs::create_dir_all(&target)?;
            laid += lay(&source, &target)?;
        } else if kind.is_symlink() {
            // What was there -- a package's own link -- gives way to the test's.
            let _ = std::fs::remove_file(&target);
            std::os::unix::fs::symlink(std::fs::read_link(&source)?, &target)?;
            laid += 1;
        } else {
            std::fs::copy(&source, &target)?;
            let mode = entry.metadata()?.permissions().mode() & 0o7777;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode))?;
            laid += 1;
        }
    }
    Ok(laid)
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

/// Take the initramfs's own files away before the machine is handed over.
///
/// It stays mounted underneath the new root for as long as the machine runs,
/// and what is in it -- the microcode the kernel has already applied, this
/// program, the drivers it has loaded -- would hold that memory for nothing:
/// twenty megabytes and more. Everything goes but `/mnt`, where the root is
/// mounted. As util-linux's `switch_root` does, and like it never across into another
/// filesystem.
///
/// Not a reason to stop the boot when something cannot be taken away, and not
/// silence either: what stays is said, with what it costs.
fn free_the_initramfs() {
    use std::os::unix::fs::MetadataExt as _;

    let (Ok(root), Ok(entries)) = (std::fs::metadata("/"), std::fs::read_dir("/")) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if entry.file_name() == "mnt" || metadata.dev() != root.dev() {
            continue;
        }
        let freed = if metadata.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        if let Err(error) = freed {
            say(
                Priority::Warning,
                &format!(
                    "atomos-init: {} could not be freed ({error}); the machine starts with \
                     that much less memory\n",
                    path.display()
                ),
            );
        }
    }
}

/// The most ZFS's cache holds on this machine, written under `root` for
/// kmod where the image carries the ARC's share ([`atomos_init::arc`]): a
/// machine without a pool carries none, and nothing is written. One that
/// cannot be worked out is said, and the module loads with OpenZFS's own
/// most -- the claim `storage:arc` fails there.
fn arc_most(root: &Path) {
    use atomos_init::arc;
    let Ok(written) = std::fs::read_to_string(root.join(arc::SHARE)) else {
        return;
    };
    let worked = std::fs::read_to_string("/proc/meminfo")
        .map_err(|error| format!("/proc/meminfo: {error}"))
        .and_then(|meminfo| arc::arc(&written, &meminfo).map_err(|error| error.to_string()));
    let options = root.join(arc::OPTIONS);
    match worked.and_then(|most| {
        std::fs::write(&options, most.options())
            .map(|()| most)
            .map_err(|error| format!("{}: {error}", options.display()))
    }) {
        Ok(most) => say(
            Priority::Info,
            &format!(
                "atomos-init: the ARC holds {} bytes at most, {} % of the memory\n",
                most.most, most.share
            ),
        ),
        Err(why) => say(
            Priority::Warning,
            &format!("atomos-init: the ARC's most is OpenZFS's own, as {why}\n"),
        ),
    }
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
        let error = sys::exec(path, candidate);
        tried.push(format!("{candidate}: {error}"));
    }
    Err(Failure::new(
        "starting the real init",
        format!("none of them could be started -- {}", tried.join("; ")),
    ))
}

#[cfg(test)]
mod tests {
    use super::{identity, lay};

    #[test]
    fn the_first_line_names_this_init_its_version_and_its_commit() {
        let line = identity();
        let inside = line
            .strip_prefix(concat!("atomos-init ", env!("CARGO_PKG_VERSION"), " ("))
            .and_then(|rest| rest.strip_suffix(')'))
            .expect("the name, the version, and the commit in brackets");
        match atomos_version::COMMIT {
            None => assert_eq!(inside, "unknown"),
            Some(commit) => assert!(
                inside.starts_with(&format!("{commit} ")) && inside.len() == commit.len() + 11,
                "{line}"
            ),
        }
    }

    #[test]
    fn a_test_s_parts_are_laid_over_what_is_there() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-lay-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let (layer, root) = (at.join("layer"), at.join("root"));
        let wants = "etc/systemd/system/multi-user.target.wants";
        std::fs::create_dir_all(layer.join("usr/lib/atomos")).expect("a directory");
        std::fs::create_dir_all(layer.join(wants)).expect("a directory");
        std::fs::create_dir_all(root.join(wants)).expect("a directory");
        std::fs::write(layer.join("usr/lib/atomos/atomos-testd"), "testd").expect("a file");
        std::fs::set_permissions(
            layer.join("usr/lib/atomos/atomos-testd"),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("its mode");
        std::os::unix::fs::symlink(
            "/etc/systemd/system/atomos-testd.service",
            layer.join(wants).join("atomos-testd.service"),
        )
        .expect("a link");
        // What the root has already: a file the layer does not touch, and a
        // link where the layer has one of its own.
        std::fs::write(root.join("etc/hostname"), "gw").expect("a file");
        std::os::unix::fs::symlink("elsewhere", root.join(wants).join("atomos-testd.service"))
            .expect("a link");

        let laid = lay(&layer, &root).expect("laid");
        let mode = std::fs::metadata(root.join("usr/lib/atomos/atomos-testd"))
            .expect("there")
            .permissions()
            .mode();
        let link =
            std::fs::read_link(root.join(wants).join("atomos-testd.service")).expect("a link");
        let hostname = std::fs::read_to_string(root.join("etc/hostname")).expect("still there");
        assert_eq!(laid, 2);
        assert_eq!(mode & 0o7777, 0o755);
        assert_eq!(
            link,
            std::path::Path::new("/etc/systemd/system/atomos-testd.service")
        );
        assert_eq!(hostname, "gw");
    }
}
