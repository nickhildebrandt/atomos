// SPDX-License-Identifier: Apache-2.0

//! PID 1 inside the built image.
//!
//! The kernel unpacks the initramfs, finds this, and runs it. What it does is
//! short and in one order: hold the kernel's command line to the image's own,
//! which the initramfs carries (decision 0102), load the drivers it needs,
//! find the system's slot and read it through dm-verity as that line names
//! it, mount it read-only, stack a tmpfs over it, put the machine's ID in place from the ESP it booted from -- and the name
//! and the host ID that follow from it -- move the
//! pseudo-filesystems across, and hand the machine to the real init.
//!
//! **If any of that fails, the machine stops** -- or, where the version is on
//! trial, starts again after a minute, until systemd-boot starts the version
//! before (decision 0067). There is no shell. A root
//! shell that appears by itself on a physical console is a back door, not a
//! convenience — anyone holding the machine gets root without holding a
//! credential. The rescue shell is reachable only by putting `atomos.rescue` on
//! the kernel command line, which is a decision someone made rather than a door
//! that was already open (master prompt section 17). Until the new root is
//! entered it is the initramfs's busybox (Q-094), because the image may be what
//! failed; after, the initramfs lies under the new root out of reach, and it is
//! the image's own. A version on trial starts again rather than offer it:
//! falling back needs no person, and a shell would wait for one.
//!
//! **As a program of the started system** -- any process but the
//! machine's first ([`atomos_init::boot::as_a_program`]) -- it does one
//! thing, asked by its one word
//! ([`atomos_init::boot::CONSOLES_ONTO_THE_SCREEN`]): put every console
//! back on the screen of a machine whose kernel line keeps them off it
//! (decision 0269), for the unit a failure starts. A machine with a screen
//! carries it in its root for that ([`atomos_init::boot::IN_THE_ROOT`]).
//!
//! Its system calls are made through [`sys`] over atomos-syscall, whose
//! `raw` module is one of the two places §3 lets say `unsafe` -- the other
//! atomos-graphics' calls into Mesa (decisions 0125, 0113).

#![forbid(unsafe_code)]

mod machine_id;
mod setup_try;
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

#[expect(
    clippy::disallowed_methods,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn main() {
    let arguments: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if boot::as_a_program(std::process::id() == 1, &arguments) {
        std::process::exit(answered(arguments.into_iter(), &mut std::io::stderr()));
    }
    // `/proc` first and on its own, because the kernel command line is in it
    // and the failure path has to know what the command line said. Reading it
    // before mounting anything was the first version of this, and it found no
    // command line at all -- so `atomos.rescue` did nothing, silently, which
    // is the shape of defect this whole file is written against.
    let proc = mount_pseudo("proc", "/proc", "proc", sys::Pseudo::Inert);
    if proc.is_ok() {
        restarts_after_a_panic();
    }
    let rescue = proc.is_ok() && wants_rescue();

    let booted = proc
        .and_then(|()| mount_pseudo("sysfs", "/sys", "sysfs", sys::Pseudo::Inert))
        .and_then(|()| mount_pseudo("devtmpfs", "/dev", "devtmpfs", sys::Pseudo::Devices))
        .and_then(|()| run());
    if let Err(problem) = booted {
        // Everything after this point is about the person standing in front of
        // the machine, who has no journal to read and no shell to get one
        // from.
        // On trial first: a version on trial falls back by itself, no
        // person there -- a shell, which waits for one, would hold it where
        // it stopped. `atomos.rescue` is a test image's (its own line asks
        // for it), so a test takes the path a machine does. atomos Setup's
        // start is no try of the version, here as where it runs (roadmap
        // M8.32): a person chose it, and sees why it stopped -- and that
        // the try its start was counted as, not given back, stays counted.
        let setup = wants_setup();
        let trial = !setup && on_trial();
        report(&problem, rescue, trial);
        setup_try::kept(setup);
        if trial {
            #[expect(
                clippy::disallowed_methods,
                reason = "the report stays on the screen for whoever stands in front of the \
                          machine before it starts again: no event says it was read"
            )]
            std::thread::sleep(RESTART_AFTER);
            sys::restart();
        }
        if rescue {
            start_rescue_shell();
        }
        sys::halt();
    }
}

/// [`as_a_program`] asked by `arguments`, of the first framebuffer, what it
/// says written to `said_to` -- the standard error, which the unit that
/// asked keeps in its journal and on the console it put on the screen --
/// and its exit status answered. A line that cannot be written leaves the
/// status as it is: nothing else is left to say it.
fn answered(
    arguments: impl Iterator<Item = std::ffi::OsString>,
    said_to: &mut impl std::io::Write,
) -> i32 {
    let arguments: Vec<std::ffi::OsString> = arguments.collect();
    let (status, said) = as_a_program(&arguments, Path::new(sys::FRAMEBUFFER));
    said_to.write_all(said.as_bytes()).ok();
    status
}

/// What `atomos-init` does as a program of the started system, asked by
/// `arguments`, the consoles put on the framebuffer device at
/// `framebuffer`: its exit status, and what it says. Its one word puts
/// every console on the screen (0), said why where that failed (1); any
/// other line is no line of it (2, the status of a wrong command line).
fn as_a_program(arguments: &[std::ffi::OsString], framebuffer: &Path) -> (i32, String) {
    match arguments {
        [word] if *word == boot::CONSOLES_ONTO_THE_SCREEN => {
            let failed = sys::consoles_onto(framebuffer);
            if failed.is_empty() {
                (
                    0,
                    "atomos-init: every console is on the screen\n".to_owned(),
                )
            } else {
                (1, failed)
            }
        }
        _ => (
            2,
            format!(
                "atomos-init: as a program of the started system, it is asked one thing: \
                 atomos-init {}\n",
                boot::CONSOLES_ONTO_THE_SCREEN
            ),
        ),
    }
}

/// The kernel told to start the machine again ten seconds after it panics,
/// as the image's own `kernel.panic` says (Q-296; `atomos-modules`'
/// hardening), from PID 1's first moment rather than once
/// `systemd-sysctl` reads it: a kernel that panics in the initramfs, or
/// this program ending -- a Rust panic aborts it, and PID 1 ending is the
/// kernel's panic -- starts the machine again rather than stay where it
/// stopped, and a version on trial counts the try off (decision 0067). Not
/// on the command line, which Q-267 keeps to `ia32_emulation=0`. Said where
/// it cannot be.
fn restarts_after_a_panic() {
    if let Err(why) = std::fs::write("/proc/sys/kernel/panic", "10") {
        say(
            Priority::Warning,
            &format!(
                "atomos-init: the kernel is not told to start the machine again after a panic, \
                 and stays where it stops until systemd-sysctl tells it: {why}\n"
            ),
        );
    }
}

/// How long a version on trial that cannot start says why before the
/// machine starts again.
const RESTART_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// Whether the entry systemd-boot started counts its tries: a version an
/// update wrote, on trial (decision 0067). One that cannot start is started
/// again by itself, a try counted off each time, until systemd-boot starts
/// the version before -- no person needed. Not known -- the firmware's
/// variables unreadable -- is not on trial: the machine stops, as for a
/// version that is not. Nor is a boot whose start again would start no
/// version with a try left ([`atomos_init::esp::a_try_left`]): every
/// version's UKI out of tries, systemd-boot starts the newest of them, this
/// one or no better, and the machine stops where it is, said, rather than
/// start again for ever. An ESP that does not read is taken to have one.
fn on_trial() -> bool {
    let Ok(modules) = machine_id::Modules::of(Path::new(boot::MODULE_DIRECTORY)) else {
        return false;
    };
    let counted = machine_id::variable(&modules, atomos_init::slot::LOADER_BOOT_COUNT_PATH)
        .ok()
        .flatten()
        .is_some();
    if !counted {
        return false;
    }
    if machine_id::a_try_left(&modules) == Some(false) {
        say(
            Priority::Critical,
            "atomos-init: the version is counted, and no version on the ESP has a try left: \
             starting the machine again would start this one again, or one no better, so it is \
             not on trial and stops where it stops -- a person decides\n",
        );
        return false;
    }
    true
}

/// Whether `atomos.rescue` is on the kernel's command line or the image's
/// own.
///
/// Read separately and early, tolerating a command line that cannot be read at
/// all: the point of the rescue shell is the boots that go wrong, and refusing
/// to look for it because something else failed would be exactly backwards.
/// The kernel's line asks for it too where it is not the image's own -- a
/// boot that then stops: a shell where the boot failed, as a person at the
/// machine asked, which no secret sealed to the image opens beside, as the
/// stub measured the line into PCR 12 (decision 0102).
fn wants_rescue() -> bool {
    [command_line(), image_command_line()]
        .iter()
        .any(|line| line.as_ref().is_ok_and(|line| boot::asks_for_rescue(line)))
}

/// Whether the kernel's line is atomos Setup's ([`boot::asks_for_setup`]):
/// read on its own, as [`wants_rescue`] reads its parameter, for a boot
/// that failed before the line was held. A line that cannot be read is not.
fn wants_setup() -> bool {
    command_line().is_ok_and(|line| boot::asks_for_setup(&line))
}

/// The kernel command line, as [`boot::text`] reads it.
fn command_line() -> Result<String, std::io::Error> {
    std::fs::read("/proc/cmdline").map(|bytes| boot::text(&bytes))
}

/// The image's own command line, which the initramfs carries at
/// [`boot::COMMAND_LINE`], as [`boot::text`] reads it.
fn image_command_line() -> Result<String, std::io::Error> {
    std::fs::read(boot::COMMAND_LINE).map(|bytes| boot::text(&bytes))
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
            "atomos-init: the console could not be given to the shell: {}\n",
            atomos_error::said(&error)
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
            "atomos-init: {candidate} could not be started: {}\n",
            atomos_error::said(&error)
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
fn report(problem: &Failure, rescue: bool, trial: bool) {
    // On the screen, where a desktop machine's kernel line keeps every
    // console off it (decision 0269): what follows is for the person in
    // front of it. Where that failed, why comes first.
    let mapped = sys::consoles_onto_the_screen();
    let ending = if trial && rescue {
        "This version is on trial: the machine starts again in a minute, a try of it\n         counted off, and once its tries ran out it starts the version before. The\n         rescue shell asked for on the kernel command line is not started on trial."
    } else if trial {
        "This version is on trial: the machine starts again in a minute, a try of it\n         counted off, and once its tries ran out it starts the version before."
    } else if rescue {
        "A rescue shell was asked for on the kernel command line and follows."
    } else if SHELLS.iter().any(|shell| Path::new(shell).exists()) {
        "The machine will stop. There is no shell here on purpose; boot with\n         atomos.rescue on the kernel command line if you need one."
    } else {
        "The machine will stop. There is no shell here on purpose."
    };
    last_words(&format!(
        "{mapped}\natomos-init: cannot start this system.\n\
         \n  while: {}\n  because: {}\n\n{ending}\n",
        problem.doing, problem.because
    ));
}

/// Say something on the console, at once, where nothing comes after it but
/// a stopped machine or a shell: the reason a boot ends, and the rescue
/// shell's lines. The kernel puts a line of its log on a console in its own
/// time, which on 6.12's serial console can be after the shell has already
/// spoken; and no journal will ever read these.
#[expect(
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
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
    let image = image_command_line().map_err(|error| {
        Failure::new(
            format!(
                "reading the image's own command line, {}",
                boot::COMMAND_LINE
            ),
            error,
        )
    })?;
    // The kernel's line held to the image's before anything is started of
    // the system: a kernel without the image's hardening never runs it
    // (decision 0102). The root and the options are the image's line's.
    let options = boot::read(&image, &cmdline).map_err(|problem| match problem {
        boot::Error::Departed(_) => Failure::new(
            "holding the kernel's command line to the image's own",
            problem,
        ),
        boot::Error::Unsized { .. } => Failure::new("reading its own parameters", problem),
    })?;

    load_drivers()?;
    let (slot, entry, root_hash) = mount_root(&image, options.upper_size)?;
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
                 the disk the root was laid over, the image's signed PCR policy nor the layers' \
                 bounds of memory: {why}\n"
            ),
        );
    }
    // Before systemd, which reads both first: what the running machine is
    // told of the slot it booted from (decision 0061).
    told_of_the_slot(&slot, (entry.as_deref(), &root_hash), run.is_ok());
    // Before systemd reads the units: on a boot that is counted, none stops
    // the machine (decision 0067).
    // atomos Setup is no try of the version it starts from: the trial is
    // the system's, and Setup gives back the try its start was counted as
    // (roadmap M8.32).
    if run.is_ok() && !options.setup && on_trial() {
        told_it_is_on_trial();
    }
    // Before systemd reads it and before the initramfs is freed: the image's
    // signed PCR policy (decision 0065).
    if run.is_ok() {
        handed_the_policy(options.setup);
    }
    // Before systemd, which reads it first and is the last to whom it
    // matters (`machine-id(5)`); after the root, whose modules find the disk.
    let booted = machine_id::keep(Path::new(LOWER), Path::new(MERGED));
    // On the ESP just mounted, before systemd: atomos Setup's start gives
    // back the boot-counting try systemd-boot took for it (roadmap M8.32).
    setup_try::give_back(Path::new(MERGED), options.setup);
    // A class's device named of it, before systemd reads its name.
    machine_id::name(Path::new(MERGED));
    // And its host ID, before a pool is imported (decision 0054).
    machine_id::hostid(Path::new(MERGED));
    // And the secrets its TPM keeps -- the SSH host key, the vault's
    // passphrase -- on the ESP just mounted: handed on to be opened only
    // where each is sealed as atomos seals it, to the policy just handed
    // (decisions 0065, 0258).
    if run.is_ok() {
        handed_the_sealed_secrets(booted.as_ref());
    }
    // And the most ZFS's cache holds, before anything loads ZFS (decision
    // 0054).
    arc_most(Path::new(MERGED));
    // And how many connections the kernel tracks, before systemd-sysctl
    // sizes its table (measurement 0097).
    connection_table(Path::new(MERGED));
    // And the base's floor and the workload's bounds, on `/run` before
    // systemd reads the slices (decision 0152).
    if run.is_ok() {
        layers_memory(Path::new(MERGED));
    }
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

/// The drivers the system is mounted with ([`boot::MODULES`]), each in the
/// order `modprobe` would load it, out of the initramfs's tree. One built
/// into the kernel is not in its `modules.dep`, and is there anyway.
fn load_drivers() -> Result<(), Failure> {
    let modules = machine_id::Modules::of(Path::new(boot::MODULE_DIRECTORY))
        .map_err(|error| Failure::new("reading the initramfs's modules", error))?;
    for name in boot::MODULES {
        modules
            .load(name)
            .map_err(|error| Failure::new(format!("loading the {name} driver"), error))?;
    }
    Ok(())
}

/// The read-only image, the writable layer, and the two of them as one.
///
/// The image is the system in its slot, read through dm-verity as the
/// image's own command line says (decisions 0061, 0063 and 0102): the line
/// alone decides it, and one that names no verified root starts nothing.
///
/// The slot's partition the system was read from, the entry systemd-boot
/// says it started, as efivarfs gives it, and the root hash dm-verity was
/// given.
fn mount_root(
    cmdline: &str,
    upper_size: boot::UpperSize,
) -> Result<(PathBuf, Option<Vec<u8>>, String), Failure> {
    for directory in [LOWER, UPPER, MERGED] {
        std::fs::create_dir_all(directory)
            .map_err(|error| Failure::new(format!("making {directory}"), error))?;
    }

    let root = atomos_init::verity::system(cmdline)
        .map_err(|problem| Failure::new("finding the system", problem))?;
    let (device, slot, entry) = verified_root(&root)?;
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
    Ok((slot, entry, root.root_hash().to_owned()))
}

/// What the running machine is told of the slot it booted from, `slot` the
/// partition the system was read from, `entry` the entry systemd-boot says
/// it started and `root_hash` the one dm-verity was given (decisions 0061
/// and 0078): its version in `/etc/os-release` -- the name it was started
/// under, exactly a version's UKI's, which nothing signs, and which
/// `atomos-update` believes only where the manifest an administrator signed
/// for it, beside it on the ESP, names the root hash -- and, where `run`
/// says [`run_mounted`] mounted `/run`, which systemd then keeps, the root
/// hash at [`atomos_init::slot::ROOT_HASH`] and the partition as
/// `/run/systemd/volatile-root` ([`atomos_init::slot`]). Never a reason to
/// stop the boot: a machine that cannot say its version, what it was
/// verified against, or where its root came from, runs, cannot be updated
/// and fails its check of the minimum, and says so.
fn told_of_the_slot(slot: &Path, (entry, root_hash): (Option<&[u8]>, &str), run: bool) {
    let block = slot.file_name().map_or_else(PathBuf::new, |name| {
        Path::new("/sys/class/block").join(name)
    });
    match told_its_version(entry) {
        Ok(version) => say(
            Priority::Info,
            &format!("atomos-init: the version is {version}, the name of the UKI it started\n"),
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
    if let Err(why) = told_its_root_hash(root_hash) {
        say(
            Priority::Warning,
            &format!(
                "atomos-init: the root hash the system was verified against is not recorded, \
                 so no version it runs is proven: {why}\n"
            ),
        );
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

/// On a boot systemd-boot counts, each unit of atomos's that stops the
/// machine when it fails given the image's [`atomos_init::slot::ON_TRIAL`]
/// as a drop-in for this boot, so that it starts the machine again instead
/// -- a try counted off each time, until systemd-boot starts the version
/// before, no person needed (decision 0067) -- and said. Never a reason to
/// stop the boot: a unit not given it stops the machine as it would
/// otherwise, which is said.
fn told_it_is_on_trial() {
    match laid_over(Path::new(MERGED)) {
        Ok(units) if units.is_empty() => {}
        Ok(units) => say(
            Priority::Info,
            &format!(
                "atomos-init: the version is on trial, so {} start the machine again rather than \
                 stop it where they fail\n",
                units.join(", ")
            ),
        ),
        Err(why) => say(
            Priority::Warning,
            &format!(
                "atomos-init: the version is on trial, and a unit that stops the machine where \
                 it fails may still: {why}\n"
            ),
        ),
    }
}

/// [`told_it_is_on_trial`] under `root`: the units given the drop-in.
fn laid_over(root: &Path) -> Result<Vec<String>, std::io::Error> {
    use atomos_init::slot::{
        ON_TRIAL, ON_TRIAL_NAMED, RESCUE_UNITS, RESCUED_ON_TRIAL, RUNTIME_UNITS, UNITS,
        stops_the_machine,
    };
    let drop_in = match std::fs::read(root.join(ON_TRIAL)) {
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        read => read?,
    };
    // Emergency and rescue mode, which every image that carries the one
    // drop-in carries what is laid over them for: read before anything is
    // laid, so that an image without it lays nothing.
    let rescued = std::fs::read(root.join(RESCUED_ON_TRIAL)).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "reading /{RESCUED_ON_TRIAL}: {}",
                atomos_error::said(&error)
            ),
        )
    })?;
    let mut laid = Vec::new();
    for entry in std::fs::read_dir(root.join(UNITS))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".service") || !entry.file_type()?.is_file() {
            continue;
        }
        if !stops_the_machine(&std::fs::read_to_string(entry.path())?) {
            continue;
        }
        let directory = root.join(RUNTIME_UNITS).join(format!("{name}.d"));
        std::fs::create_dir_all(&directory)?;
        std::fs::write(directory.join(ON_TRIAL_NAMED), &drop_in)?;
        laid.push(name);
    }
    for name in RESCUE_UNITS {
        let directory = root.join(RUNTIME_UNITS).join(format!("{name}.d"));
        std::fs::create_dir_all(&directory)?;
        std::fs::write(directory.join(ON_TRIAL_NAMED), &rescued)?;
        laid.push(name.to_owned());
    }
    laid.sort();
    Ok(laid)
}

/// The image's signed PCR policy, which systemd's stub laid into the
/// initramfs, handed to systemd in the new root ([`atomos_init::policy`]):
/// the key alone where the kernel's line is atomos Setup's, `setup`.
/// Never a reason to stop the boot: nothing sealed to the policy opens
/// without it, and that is said where it is asked.
fn handed_the_policy(setup: bool) {
    use atomos_init::policy;
    match policy::hand(Path::new(policy::FROM), Path::new(MERGED), setup) {
        Ok(policy::Handed::Both) => say(
            Priority::Info,
            "atomos-init: the image's signed PCR policy is handed to systemd\n",
        ),
        Ok(policy::Handed::Key) => say(
            Priority::Info,
            "atomos-init: atomos Setup's line started, so the image's PCR policy key is handed to \
             systemd without its signature, and nothing sealed to the policy opens\n",
        ),
        Ok(policy::Handed::Nothing) => say(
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

/// The secrets sealed on the ESP mounted for the machine -- the SSH host
/// key, the vault's passphrase -- each held to the image's signed PCR policy
/// handed before it ([`atomos_init::sealed_key`]): handed on to be opened
/// where it is sealed as atomos seals it, and refused, said, where it is
/// not. Never a reason to stop the boot: a host key refused is made anew
/// and sealed in its place; a vault's passphrase refused leaves the vault
/// shut, said, and is recovered through atomos Setup (M8.24), never asked
/// for on the machine (Q-484). A vault's passphrase sealed in full is put on
/// every other ESP of the boot set, `booted` and the ID it keeps, in place of
/// the one atomos Setup staged there (decision 0258).
fn handed_the_sealed_secrets(booted: Option<&(machine_id::Booted, String)>) {
    use atomos_init::sealed_key::{self, Form, HOST_KEY, Handed, VAULT};
    let root = Path::new(MERGED);
    let esp = root.join(atomos_init::esp::RUNNING_AT.trim_start_matches('/'));
    for (kept, instead) in [
        (
            &HOST_KEY,
            "this boot makes a new one and seals it in its place",
        ),
        (
            &VAULT,
            "the vault stays shut until atomos Setup recovers it (M8.24)",
        ),
    ] {
        match sealed_key::hand(&esp, root, kept) {
            Ok(Handed::Nothing) => {}
            Ok(Handed::Handed(Form::Full)) => {
                say(
                    Priority::Info,
                    &format!(
                        "atomos-init: the {} sealed on the ESP is sealed as atomos seals it, \
                         and handed on to be opened\n",
                        kept.what
                    ),
                );
                if kept.stage_bound.is_some()
                    && let Some((booted, id)) = booted
                {
                    sealed_alike(booted, id, kept);
                }
            }
            Ok(Handed::Handed(Form::Staged)) => say(
                Priority::Notice,
                &format!(
                    "atomos-init: the {} sealed on the ESP is the one staged at installation, \
                     handed on to be opened and sealed again in full\n",
                    kept.what
                ),
            ),
            Ok(Handed::Refused(refusal)) => say(
                Priority::Warning,
                &format!(
                    "atomos-init: the {} sealed on the ESP is refused, as {}: {instead}\n",
                    kept.what,
                    atomos_error::said(&refusal)
                ),
            ),
            Err(why) => say(
                Priority::Warning,
                &format!(
                    "atomos-init: the {} sealed on the ESP is not handed on, so {instead}: {}\n",
                    kept.what,
                    atomos_error::said(&why)
                ),
            ),
        }
    }
}

/// `kept`, handed on sealed in full, put on every other ESP of the machine's
/// boot set -- those keeping its ID, `id` -- in place of the one staged
/// there, which the machine never opens again once its TPM keeps the mark
/// of the full seal (decision 0258); said, and never a reason to stop.
fn sealed_alike(booted: &machine_id::Booted, id: &str, kept: &atomos_init::sealed_key::Kept) {
    use atomos_init::sealed_key::{self, Spread};
    let Ok(full) = std::fs::read(Path::new(MERGED).join(kept.handed)) else {
        return;
    };
    for partition in machine_id::other_esps(booted) {
        let at = partition.display();
        match sealed_key::spread_onto(&partition, kept, (id, &full)) {
            Ok(Spread::Another | Spread::Alike) => {}
            Ok(Spread::Replaced) => say(
                Priority::Info,
                &format!(
                    "atomos-init: the {} sealed in full is put on {at}, an ESP of the machine's \
                     boot set, in place of the one staged there\n",
                    kept.what
                ),
            ),
            Err(why) => say(
                Priority::Warning,
                &format!(
                    "atomos-init: the {} sealed in full could not be put on {at}, an ESP of the \
                     machine's boot set or another system's, whose seal is never opened once \
                     the TPM keeps the mark of the full one: {}\n",
                    kept.what,
                    atomos_error::said(&why)
                ),
            ),
        }
    }
}

/// The version of the entry systemd-boot says it started, `entry`, written
/// into the new root's `/etc/os-release` -- in place of the link to the
/// image's, which would otherwise be written through.
fn told_its_version(entry: Option<&[u8]>) -> Result<String, Untold> {
    let merged = Path::new(MERGED);
    let read =
        |path: PathBuf| std::fs::read_to_string(&path).map_err(|why| Untold::Unread { path, why });
    let version = atomos_init::slot::version(entry.unwrap_or_default())?;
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

/// On `/run` in the new root, mounted by [`run_mounted`], the root hash
/// dm-verity was given, `root_hash`, at [`atomos_init::slot::ROOT_HASH`]:
/// what the updater holds the manifest of the version that runs to.
fn told_its_root_hash(root_hash: &str) -> Result<(), Untold> {
    let path = Path::new(MERGED).join(atomos_init::slot::ROOT_HASH);
    path.parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&path, atomos_init::slot::root_hash(root_hash)))
        .map_err(|why| Untold::Unwritten { path, why })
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
/// loaded from the initramfs, the slot found by its verity partition's top
/// block, which the kernel hashes to the root hash, and the table loaded
/// with every number the line gives. The device, the slot's partition it
/// reads, and the entry systemd-boot says it started.
fn verified_root(
    root: &atomos_init::verity::Root,
) -> Result<(PathBuf, PathBuf, Option<Vec<u8>>), Failure> {
    let drivers = machine_id::Modules::of(Path::new(boot::MODULE_DIRECTORY))
        .map_err(|error| Failure::new("reading the drivers for the disks", error))?;
    // First the processor's own instructions for the hash, where the image
    // carries a driver for them: dm-verity keeps the driver it finds when
    // its table is loaded, and the slot is told by the same hash.
    let (priority, said) = drivers.load_implementations(atomos_init::verity::HASH);
    say(priority, &format!("{said}\n"));
    for module in atomos_init::verity::MODULES {
        drivers
            .load(module)
            .map_err(|error| Failure::new(format!("loading the {module} driver"), error))?;
    }
    let (data, hash) = machine_id::slot_holding(&drivers, root)
        .map_err(|error| Failure::new("finding the system's slot", error))?;
    // Never a reason to stop: a machine that cannot say its version runs,
    // and says so once it is told of its slot.
    let entry = machine_id::variable(&drivers, atomos_init::slot::LOADER_ENTRY_SELECTED)
        .ok()
        .flatten();
    let table = root.table(&data.to_string_lossy(), &hash.to_string_lossy());
    let name = atomos_init::verity::NAME;
    for (kind, mut request, doing) in [
        (
            atomos_syscall::device_mapper::Command::DevCreate,
            atomos_init::verity::create(name),
            "making the verified root's device",
        ),
        (
            atomos_syscall::device_mapper::Command::TableLoad,
            atomos_init::verity::load(name, root.sectors(), &table),
            "loading its table",
        ),
        (
            atomos_syscall::device_mapper::Command::DevSuspend,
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
            root.root_hash()
        ),
    );
    let device =
        mapped(name).ok_or_else(|| Failure::new("finding the verified root's device", name))?;
    Ok((device, data, entry))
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
/// the root lacks made with their modes -- never wider, from the moment they
/// are made: the daemon's directory of the files a test places is root's
/// alone -- and those it has kept as they are, files copied with their
/// modes, links made again. How many files and links there were.
fn lay(from: &Path, to: &Path) -> Result<usize, std::io::Error> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let mut laid = 0;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let (source, target) = (entry.path(), to.join(entry.file_name()));
        let kind = entry.file_type()?;
        if kind.is_dir() {
            let mode = entry.metadata()?.permissions().mode() & 0o7777;
            // Made with its mode, which the umask may narrow and nothing
            // widens, and then given it whole.
            match std::fs::DirBuilder::new().mode(mode).create(&target) {
                Ok(()) => std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode))?,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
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
                    "atomos-init: {} could not be freed ({}); the machine starts with \
                     that much less memory\n",
                    path.display(),
                    atomos_error::said(&error)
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
        .map_err(|error| format!("/proc/meminfo: {}", atomos_error::said(&error)))
        .and_then(|meminfo| {
            arc::arc(&written, &meminfo).map_err(|error| atomos_error::said(&error))
        });
    let options = root.join(arc::OPTIONS);
    match worked.and_then(|most| {
        std::fs::write(&options, most.options())
            .map(|()| most)
            .map_err(|error| format!("{}: {}", options.display(), atomos_error::said(&error)))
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

/// How many connections the kernel's table tracks on this machine, written
/// under `root` for `systemd-sysctl` where the image carries the table's
/// share of the memory ([`atomos_init::connections`]): a machine that
/// carries no other machine's connections carries none, and its image says
/// the size itself. One that cannot be worked out is said, and the table
/// keeps the kernel's own size -- the claim `firewall:connection_table` fails
/// there. And the SYN proxy's thresholds again, of the table it sized: the
/// image carries them for the least.
fn connection_table(root: &Path) {
    use atomos_init::connections;
    let Ok(written) = std::fs::read_to_string(root.join(connections::SHARE)) else {
        return;
    };
    let worked = std::fs::read_to_string("/proc/meminfo")
        .map_err(|error| format!("/proc/meminfo: {}", atomos_error::said(&error)))
        .and_then(|meminfo| {
            connections::table(&written, &meminfo).map_err(|error| atomos_error::said(&error))
        });
    let settings = root.join(connections::SETTINGS);
    let handshakes = root.join(connections::HANDSHAKES);
    match worked.and_then(|table| {
        let written = |path: &Path, text: String| {
            std::fs::write(path, text)
                .map_err(|error| format!("{}: {}", path.display(), atomos_error::said(&error)))
        };
        written(&settings, table.settings())?;
        // The SYN proxy's thresholds, where the image proxies a port: of
        // this table rather than the least the image wrote them for.
        if let Ok(image) = std::fs::read_to_string(&handshakes) {
            written(&handshakes, table.handshakes(&image))?;
        }
        Ok(table)
    }) {
        Ok(table) => say(
            Priority::Info,
            &format!(
                "atomos-init: the connection table holds {} entries, {} % of the memory\n",
                table.entries, table.share
            ),
        ),
        Err(why) => say(
            Priority::Warning,
            &format!("atomos-init: the connection table is the kernel's own size, as {why}\n"),
        ),
    }
}

/// The base's floor of memory and the workload's bounds on this machine,
/// laid over the two slices under `root`'s `/run` where the image carries
/// them ([`atomos_init::layers`]). Bounds that cannot be worked out are
/// said, and the slices start without them -- the claims `layers:floor` and
/// `layers:workload_bounded` fail there.
fn layers_memory(root: &Path) {
    use atomos_init::layers;
    if let Some(laid) = layers::lay(root, std::fs::read_to_string("/proc/meminfo")) {
        let (warned, said) = layers::told(&laid);
        say(
            if warned {
                Priority::Warning
            } else {
                Priority::Info
            },
            &said,
        );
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
        tried.push(format!("{candidate}: {}", atomos_error::said(&error)));
    }
    Err(Failure::new(
        "starting the real init",
        format!("none of them could be started -- {}", tried.join("; ")),
    ))
}

#[cfg(test)]
mod tests {
    use super::{answered, as_a_program, identity, laid_over, lay};

    #[test]
    fn what_it_says_as_a_program_is_written_and_its_status_answered() {
        // A wrong line touches no device: what is said, and 2.
        let mut said = Vec::new();
        assert_eq!(answered(std::iter::empty(), &mut said), 2);
        assert!(
            String::from_utf8_lossy(&said).ends_with("atomos-init consoles-onto-the-screen\n"),
            "{said:?}"
        );
        // Where nothing can be written -- a file open for reading alone --
        // the status stands.
        let mut refusing = std::fs::File::open("/dev/null").expect("opened");
        assert!(std::io::Write::write(&mut refusing, b"x").is_err());
        assert_eq!(answered(std::iter::empty(), &mut refusing), 2);
    }

    #[test]
    fn as_a_program_it_puts_the_consoles_on_the_screen_and_nothing_else() {
        use std::ffi::OsString;
        use std::path::Path;
        let word = || OsString::from(atomos_init::boot::CONSOLES_ONTO_THE_SCREEN);
        // No framebuffer: the consoles are a serial line's, and nothing
        // failed.
        assert_eq!(
            as_a_program(&[word()], Path::new("/nonexistent/fb0")),
            (
                0,
                "atomos-init: every console is on the screen\n".to_owned()
            )
        );
        // A device that is none: said, with the kernel's answer.
        let (status, said) = as_a_program(&[word()], Path::new("/dev/null"));
        assert_eq!(status, 1, "{said}");
        assert!(
            said.starts_with("atomos-init: the consoles could not be put on the screen: ")
                && said.ends_with("(os error 25)\n"),
            "{said}"
        );
        // Any other line, none at all or a word more, is refused, saying
        // the one it takes; nothing is touched.
        for line in [
            Vec::new(),
            vec![OsString::from("consoles")],
            vec![word(), OsString::from("again")],
        ] {
            assert_eq!(
                as_a_program(&line, Path::new("/dev/null")),
                (
                    2,
                    "atomos-init: as a program of the started system, it is asked one thing: \
                     atomos-init consoles-onto-the-screen\n"
                        .to_owned()
                ),
                "{line:?}"
            );
        }
    }

    #[test]
    fn on_trial_each_unit_that_stops_the_machine_is_given_the_drop_in_and_no_other() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-on-trial-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        // An image that carries no drop-in: nothing laid.
        std::fs::create_dir_all(root.join("etc/systemd/system/x.service.d")).expect("made");
        assert_eq!(laid_over(root).expect("laid"), Vec::<String>::new());
        let units = root.join(atomos_init::slot::UNITS);
        for (name, text) in [
            (
                "atomos-keyring.service",
                "Description=x\nFailureAction=halt\n",
            ),
            ("atomos-early-key.service", "FailureAction=poweroff-force\n"),
            ("ssh.service", "Description=x\n"),
            ("halting.timer", "FailureAction=halt\n"),
        ] {
            std::fs::write(units.join(name), text).expect("written");
        }
        std::os::unix::fs::symlink("ssh.service", units.join("linked.service")).expect("linked");
        let on_trial = root.join(atomos_init::slot::ON_TRIAL);
        std::fs::create_dir_all(on_trial.parent().expect("a directory")).expect("made");
        std::fs::write(&on_trial, "FailureAction=reboot\n").expect("written");
        // An image that carries nothing for emergency and rescue mode is
        // none atomos builds: nothing is laid, and the file is named.
        let missing = laid_over(root).expect_err("no drop-in for rescue mode");
        assert!(
            missing.to_string().starts_with(&format!(
                "reading /{}: ",
                atomos_init::slot::RESCUED_ON_TRIAL
            )),
            "{}",
            atomos_error::said(&missing)
        );
        assert!(!root.join(atomos_init::slot::RUNTIME_UNITS).exists());
        std::fs::write(
            root.join(atomos_init::slot::RESCUED_ON_TRIAL),
            "RuntimeMaxSec=15min\n",
        )
        .expect("written");
        assert_eq!(
            laid_over(root).expect("laid"),
            [
                "atomos-early-key.service",
                "atomos-keyring.service",
                "emergency.service",
                "rescue.service"
            ]
        );
        let laid = |unit: &str| {
            std::fs::read_to_string(
                root.join(atomos_init::slot::RUNTIME_UNITS)
                    .join(format!("{unit}.d"))
                    .join(atomos_init::slot::ON_TRIAL_NAMED),
            )
        };
        assert_eq!(
            laid("atomos-keyring.service").expect("laid"),
            "FailureAction=reboot\n"
        );
        assert!(laid("ssh.service").is_err());
        // Emergency and rescue mode start the machine again too.
        for unit in atomos_init::slot::RESCUE_UNITS {
            assert_eq!(laid(unit).expect("laid"), "RuntimeMaxSec=15min\n");
        }
        // No directory of units: said.
        std::fs::remove_dir_all(&units).expect("removed");
        assert!(laid_over(root).is_err());
    }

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
        atomos_testkit::executable::write(
            layer.join("usr/lib/atomos/atomos-testd"),
            "testd",
            0o755,
        );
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

    #[test]
    fn a_directory_the_layer_makes_has_its_mode_from_the_moment_it_is_made() {
        // Roadmap M3.151, QA's security review -- requirement: the files a
        // test places, laid over the root below the daemon's own directory,
        // are root's alone (`0700`) as the test layer says, so that a file
        // declared private, or set-user-ID, is no other account's to read
        // or run before it is placed. Technique: equivalence partitions of
        // a directory of the layer -- one the root lacks, made with the
        // layer's mode however narrow or wide, and one the root has, kept
        // as it is. Oracles: the modes found below the root afterwards, and
        // what each directory's mode was as each file below it was laid.
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

        let temporary = tempfile::Builder::new()
            .prefix("atomos-init-lay-modes-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let (layer, root) = (at.join("layer"), at.join("root"));
        let fixtures = "usr/lib/atomos/fixtures";
        std::fs::create_dir_all(layer.join("usr/lib/atomos")).expect("a directory");
        std::fs::create_dir_all(root.join("usr/lib/atomos")).expect("a directory");
        let a_directory = |path: &std::path::Path, mode: u32| {
            std::fs::DirBuilder::new()
                .mode(mode)
                .create(path)
                .expect("made");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .expect("its mode");
        };
        a_directory(&layer.join(fixtures), 0o700);
        a_directory(&layer.join(fixtures).join("srv"), 0o755);
        std::fs::write(layer.join(fixtures).join("srv/readings.csv"), "4,2\n").expect("a file");
        std::fs::set_permissions(
            layer.join(fixtures).join("srv/readings.csv"),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("its mode");
        atomos_testkit::executable::write(layer.join(fixtures).join("import"), "x", 0o4755);
        // The root's own directory, wider than the layer's entry for it:
        // kept, as the image ships it.
        std::fs::set_permissions(
            root.join("usr/lib/atomos"),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("its mode");
        std::fs::set_permissions(
            layer.join("usr/lib/atomos"),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("its mode");

        assert_eq!(lay(&layer, &root).expect("laid"), 2);
        let mode = |path: &str| {
            std::fs::symlink_metadata(root.join(path))
                .expect("there")
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode(fixtures), 0o700, "root's alone, as the layer says");
        assert_eq!(mode(&format!("{fixtures}/srv")), 0o755);
        assert_eq!(mode(&format!("{fixtures}/srv/readings.csv")), 0o644);
        assert_eq!(mode(&format!("{fixtures}/import")), 0o4755);
        assert_eq!(mode("usr/lib/atomos"), 0o755, "the root's own, kept");
    }
}
