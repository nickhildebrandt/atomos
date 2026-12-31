// SPDX-License-Identifier: Apache-2.0

//! PID 1 inside the built image.
//!
//! The kernel unpacks the initramfs, finds this, and runs it. What it does is
//! short and in one order: hold the kernel's command line to the image's own,
//! which the initramfs carries (decision 0102), load the drivers it needs,
//! find the system's slot and read it through dm-verity as that line names
//! it, mount it read-only, stack a tmpfs over it, put the machine's ID in place from the ESP it booted from -- and a class's
//! device's name that follows from it -- move the
//! pseudo-filesystems across, and hand the machine to the real init.
//!
//! **If any of that fails, it says so in one sentence**: where the version
//! is on trial the machine starts again after a minute, until systemd-boot
//! starts the version before (decision 0067), with nobody typing; where no
//! version starts by itself it stops, the sentence naming the version before
//! or its atomos Setup in the boot menu as the next step (decision 0260).
//! The boot image carries no shell (D-20261224-1352, Q-094 as amended): a
//! root shell on a physical console is a back door, not a convenience --
//! anyone holding the machine gets root without holding a credential -- and
//! a machine that does not start is repaired from Setup, not from a shell in
//! the image that failed.
//!
//! **As a program of the started system** -- any process but the
//! machine's first ([`atomos_init::boot::as_a_program`]) -- it reads its
//! words by its tree ([`atomos_init::command_line`]), answering `--help`
//! and `--version` and refusing any other line, and does what each of its
//! commands asks, alone: put every console back on the
//! screen of a machine whose kernel line keeps them off it (decision 0269,
//! [`atomos_boot_disk::boot::CONSOLES_ONTO_THE_SCREEN`]), for the unit a failure
//! starts; hold a compositor's session's console for the session's life
//! (decision 0293, rule 2, [`atomos_boot_disk::boot::HOLD_THE_CONSOLE`]; the
//! module `held`); for the unit that seals the SSH host key to the TPM
//! (decision 0065), say whether a key may be sealed at this boot
//! ([`atomos_boot_disk::boot::SEALING_ALLOWED`]) and put the key sealed on the
//! ESP ([`atomos_boot_disk::boot::KEEP_THE_SEALED_HOST_KEY`]; the module
//! `atomos_init::sealing`); and say systemd's emergency or rescue mode, a
//! word each -- what failed, the version and the step a person can take --
//! in place of a login no console has (D-20261226-1715,
//! [`atomos_init::emergency`]; the module `entered`). Every image carries
//! it in its root for that
//! ([`atomos_boot_disk::boot::IN_THE_ROOT`]).
//!
//! Its system calls are made through [`sys`] over atomos-syscall, whose
//! `raw` module is one of the two places §3 lets say `unsafe` -- the other
//! atomos-graphics' calls into Mesa (decisions 0125, 0113).

#![forbid(unsafe_code)]

mod entered;
mod held;
mod machine_id;
mod sys;

use std::fmt::Display;
use std::io::Write as _;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use atomos_boot_disk::slot::Error as Untold;
use atomos_image_names::{COMMAND_LINE, TEST_LAYER, WRITABLE_LAYER};
use atomos_init::boot;
use atomos_journal::{Priority, Said};

/// Where the read-only image is mounted.
const LOWER: &str = "/mnt/lower";

/// Where the writable layer lives.
const UPPER: &str = "/mnt/upper";

/// Where the two are seen as one.
const MERGED: &str = "/mnt/merged";

#[expect(
    clippy::disallowed_methods,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn main() {
    let arguments: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if boot::as_a_program(std::process::id() == 1, &arguments) {
        std::process::exit(invoked(&mut std::io::stderr()));
    }
    #[cfg(coverage)]
    measured();
    // `/proc` first and on its own, because the kernel command line is in it
    // and the failure path has to know what the command line said: whether
    // this is atomos Setup's start, whose next step is another.
    let proc = mount_pseudo("proc", "/proc", "proc", sys::Pseudo::Inert);
    if proc.is_ok() {
        restarts_after_a_panic();
    }

    // What the search for the system's slot saw of the partitions carrying
    // the GUID of the ESP the machine started from: what a failed start's
    // trial reads its ESP by (decision 0067, amended 2026-12-31).
    let mut seen = atomos_boot_disk::esp::Seen::default();
    let booted = proc
        .and_then(|()| mount_pseudo("sysfs", "/sys", "sysfs", sys::Pseudo::Inert))
        .and_then(|()| mount_pseudo("devtmpfs", "/dev", "devtmpfs", sys::Pseudo::Devices))
        .and_then(|()| run(&mut seen));
    if let Err(problem) = booted {
        // Everything after this point is about the person standing in front of
        // the machine, who has no journal to read and, by design, no shell.
        // A version on trial falls back by itself, no person there.
        // atomos Setup's start is no try of the version, here as where it
        // runs (roadmap M8.32): a person chose it, and sees why it stopped.
        let setup = wants_setup();
        let trial = !setup && on_trial(&seen);
        let next = boot::NextStep::after(setup, trial.then(boot::Again::of_pid_1), problem.cause);
        // The sentence last, under nothing else said.
        report(&problem, &next);
        if trial {
            #[expect(
                clippy::disallowed_methods,
                reason = "the report stays on the screen for whoever stands in front of the \
                          machine before it starts again: no event says it was read"
            )]
            std::thread::sleep(boot::RESTART_AFTER);
            sys::restart();
        }
        sys::halt();
    }
}

/// What `atomos-init` does as a program of the started system: its words
/// read by its tree ([`atomos_init::command_line::COMMAND_LINE`]) before
/// anything else -- `--help` and `--version` answered on standard output,
/// any line it does not take refused in GNU's words, each line an entry of
/// the catalogue's `command-line-refused` written to `said_to` at the
/// information level, with the usage status, 2 -- and the command it names
/// [`answered`]; its exit status.
fn invoked(said_to: &mut impl std::io::Write) -> i32 {
    let line = &atomos_init::command_line::COMMAND_LINE;
    let version = atomos_version::Identity::of(line.root.name);
    let invocation = match atomos_output::invoked_with_refusals(
        line,
        &version,
        &mut atomos_journal::command_line_refusals(said_to, Priority::Info),
    ) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return i32::from(status),
    };
    // The tree has commands beneath its root alone, and a root with a
    // command beneath it runs nothing itself: every invocation names one
    // of its words.
    let word = std::ffi::OsString::from(invocation.command().name);
    answered(std::iter::once(word), said_to)
}

/// [`as_a_program`] asked by `arguments`, of the first framebuffer, what it
/// says said as the journal's entry at its priority to `said_to` -- the
/// standard error, which the unit that asked keeps in its journal at the
/// priority each line carries, and on the console it put on the screen --
/// and its exit status answered. A line that cannot be written leaves the
/// status as it is: nothing else is left to say it.
fn answered(
    arguments: impl Iterator<Item = std::ffi::OsString>,
    said_to: &mut impl std::io::Write,
) -> i32 {
    let arguments: Vec<std::ffi::OsString> = arguments.collect();
    if matches!(arguments.as_slice(), [word] if *word == atomos_boot_disk::boot::HOLD_THE_CONSOLE) {
        return the_console_held(said_to);
    }
    if let [word] = arguments.as_slice()
        && let Some(mode) = atomos_init::emergency::Mode::named(word)
    {
        // The terminal's keys blocked before any thread is made.
        let blocked = sys::keys_blocked();
        return entered::entered(mode, &entered::THIS_MACHINE, blocked, said_to);
    }
    let (status, said) = as_a_program(
        &arguments,
        Path::new(sys::FRAMEBUFFER),
        &atomos_init::sealing::Places::running(),
    );
    if let Some((priority, message, text)) = said {
        let journal: &mut dyn atomos_journal::Journal = said_to;
        journal.say(priority, message, text);
    }
    status
}

/// What `atomos-init` does as a program of the started system, asked by
/// `arguments`, the consoles put on the framebuffer device at
/// `framebuffer` and the SSH host key's sealing done at `sealing`: its exit
/// status, and what it says, where it says anything -- at which priority,
/// as which message of the journal's catalogue
/// (`atomos_journal::message::init`): a refusal of the sealing's and a key
/// that did not open an error, a key kept a notice, everything else
/// information. Each of its words alone: every console put on the screen
/// (0), said why where that failed (1); whether the SSH host key may be
/// sealed at this boot (0), said why not (1); the key sealed at this start
/// kept on the ESP (0), said why not and what stays (1); whether the key
/// PID 1 handed on is in place, nothing said where it is, and where it is
/// not, why, the kept key's public half and the next step (0). Any
/// other line is no line of it (2, the status of a wrong command line).
fn as_a_program(
    arguments: &[std::ffi::OsString],
    framebuffer: &Path,
    sealing: &atomos_init::sealing::Places,
) -> (i32, Option<Said>) {
    use atomos_init::sealing;
    use atomos_journal::message::init::{
        INIT_ASKED_WRONGLY, INIT_CONSOLES_ON_THE_SCREEN, INIT_SSH_HOST_KEY_MADE_ANEW,
        INIT_SSH_HOST_KEY_NOT_SEALED, INIT_SSH_HOST_KEY_SEALED, INIT_SSH_HOST_KEY_SEALING_ALLOWED,
        INIT_SSH_HOST_KEY_UNOPENED,
    };
    let said = |status, priority, message, text: String| (status, Some((priority, message, text)));
    let not_sealed = |why: &dyn std::error::Error| {
        said(
            1,
            Priority::Error,
            &INIT_SSH_HOST_KEY_NOT_SEALED,
            format!("atomos-init: {}\n", atomos_error::said(why)),
        )
    };
    match arguments {
        [word] if *word == atomos_boot_disk::boot::SEALING_ALLOWED => match sealing::allowed(
            &sealing.pcr_12,
        ) {
            Ok(()) => said(
                0,
                Priority::Info,
                &INIT_SSH_HOST_KEY_SEALING_ALLOWED,
                "atomos-init: PCR 12 holds noughts: the SSH host key made at this start may be \
                 sealed\n"
                    .to_owned(),
            ),
            Err(why) => not_sealed(&why),
        },
        [word] if *word == atomos_boot_disk::boot::KEEP_THE_SEALED_HOST_KEY => {
            match sealing::keep(sealing) {
                // A record left without its key: a first sealing cut short,
                // or a key taken away and the mark put back -- said as a
                // warning with both keys.
                Ok(kept) if kept.lost.is_some() => said(
                    0,
                    Priority::Warning,
                    &INIT_SSH_HOST_KEY_MADE_ANEW,
                    format!("atomos-init: {kept}\n"),
                ),
                Ok(kept) => said(
                    0,
                    Priority::Notice,
                    &INIT_SSH_HOST_KEY_SEALED,
                    format!("atomos-init: {kept}\n"),
                ),
                Err(why) => not_sealed(&why),
            }
        }
        // Never failed: the unit's stop is no step of the boot's. A key in
        // place is said by nothing -- the unit that opened it stays up, and
        // stops only as the machine does.
        [word] if *word == atomos_boot_disk::boot::HOST_KEY_OPENED => {
            match sealing::Opening::at(sealing) {
                sealing::Opening::Opened => (0, None),
                sealing::Opening::NotOpened => {
                    let unopened = atomos_init::host_identity::Unopened::read(&sealing.identity());
                    said(
                        0,
                        Priority::Error,
                        &INIT_SSH_HOST_KEY_UNOPENED,
                        format!("atomos-init: {unopened}\n"),
                    )
                }
            }
        }
        [word] if *word == atomos_boot_disk::boot::CONSOLES_ONTO_THE_SCREEN => {
            let failed = sys::consoles_onto(framebuffer);
            let (status, text) = if failed.is_empty() {
                (
                    0,
                    "atomos-init: every console is on the screen\n".to_owned(),
                )
            } else {
                (1, failed)
            };
            said(status, Priority::Info, &INIT_CONSOLES_ON_THE_SCREEN, text)
        }
        _ => said(
            2,
            Priority::Info,
            &INIT_ASKED_WRONGLY,
            format!(
                "atomos-init: as a program of the started system, it is asked one of its words \
                 alone: atomos-init {}, atomos-init {}, atomos-init {}\n",
                atomos_boot_disk::boot::AS_A_PROGRAM.join(", atomos-init "),
                atomos_init::emergency::Mode::Emergency.word(),
                atomos_init::emergency::Mode::Rescue.word()
            ),
        ),
    }
}

/// [`atomos_boot_disk::boot::HOLD_THE_CONSOLE`]: the console on the standard input held,
/// what is said of it written to `said_to` as it happens, and the exit
/// status answered -- 0 once the session's unit stopped it, 1 where the
/// console is not this process's session's terminal or was hung up under
/// it, which ends the session bound to it.
fn the_console_held(said_to: &mut impl std::io::Write) -> i32 {
    let mut said = |line: &str| {
        said_to.write_all(line.as_bytes()).ok();
        said_to.flush().ok();
    };
    let held = held::Ends::blocked().and_then(|ends| {
        let console = std::io::stdin();
        let held = held::held(std::os::fd::AsFd::as_fd(&console))?;
        said(&format!(
            "atomos-init: the console (terminal {:#x}) is held, the controlling terminal of \
             session {}, until its session ends\n",
            held.terminal, held.session
        ));
        ends.awaited()
    });
    match held {
        Ok(held::Ended::Stopped) => {
            said("atomos-init: the console is let go: its session ended\n");
            0
        }
        Ok(held::Ended::HungUp) => {
            said("atomos-init: the console was hung up: it is held no longer\n");
            1
        }
        Err(why) => {
            said(&format!(
                "atomos-init: the console is not held: {}\n",
                atomos_error::said(&why)
            ));
            1
        }
    }
}

/// A measured image's share ([`atomos_boot_disk::measurement`], roadmap M0.101),
/// mounted by the `atomos-init` a measurement builds before anything it
/// does is counted, and that `atomos-init` started again on it, its counters
/// now mapped from the share; where the share is mounted already, this is
/// that start, which carries the first start's record onto the share and
/// does nothing else. A machine with no share starts unmeasured, said. Only
/// a build for measuring has this (`cargo llvm-cov` builds with
/// `--cfg=coverage`): no `atomos-init` that ships carries it.
#[cfg(coverage)]
fn measured() {
    use std::os::unix::fs::MetadataExt as _;

    use atomos_boot_disk::measurement::{FIRST_START, IN_THE_INITRAMFS, KEPT, UNKEPT};
    use atomos_syscall_process::replacement::{Existing, Name, moved};
    let share = Path::new(IN_THE_INITRAMFS);
    let first = Path::new(FIRST_START);
    let device = |path: &Path| std::fs::metadata(path).map(|found| found.dev());
    if device(share).is_ok_and(|on| device(Path::new("/")).is_ok_and(|root| root != on)) {
        if let Err(why) = carry_the_first_start(first, share) {
            say(
                Priority::Warning,
                &format!(
                    "atomos-measurement: the first start's counters are not kept: {}",
                    atomos_error::said(&why)
                ),
            );
        }
        return;
    }
    // The first start's record, mapped from where the share is mounted next:
    // moved, still mapped, to where the start again finds it.
    if let Err(why) = moved(Name::path(share), Name::path(first), Existing::Replaced) {
        say(
            Priority::Warning,
            &format!(
                "atomos-measurement: the first start's counters are not kept: {}: {}",
                share.display(),
                atomos_error::said(&why)
            ),
        );
    }
    let devices = Path::new("/dev");
    if let Err(problem) = mount_pseudo("devtmpfs", "/dev", "devtmpfs", sys::Pseudo::Devices) {
        say(
            Priority::Warning,
            &format!("{UNKEPT}: {} failed: {}", problem.doing, problem.because),
        );
        return;
    }
    let mounted = mount_the_share(share);
    match &mounted {
        Ok(()) => say(Priority::Info, KEPT),
        Err(why) => say(
            Priority::Warning,
            &format!("{UNKEPT}: {}", atomos_error::said(why)),
        ),
    }
    // As the start again finds the initramfs: `/dev` is its own to mount.
    if let Err(why) = sys::unmount(devices) {
        say(
            Priority::Warning,
            &format!("atomos-init: /dev is still mounted for the measurement: {why}"),
        );
    }
    if mounted.is_ok() {
        let refused = sys::exec(Path::new("/init"), "/init");
        say(
            Priority::Warning,
            &format!(
                "{UNKEPT}: atomos-init could not start again on the share: {}",
                atomos_error::said(&refused)
            ),
        );
    }
}

/// Why a measured image's share could not be mounted, or the first start's
/// record not carried onto it.
#[cfg(coverage)]
#[derive(Debug, thiserror::Error)]
enum Unshared {
    /// The initramfs's tree of modules could not be read.
    #[error("the initramfs's modules")]
    Modules(#[source] machine_id::Error),
    /// A driver of the share did not load.
    #[error("the {name} driver")]
    Driver {
        /// The driver.
        name: &'static str,
        /// What the kernel said.
        #[source]
        why: machine_id::Unloaded,
    },
    /// The share's device was not made in its time.
    #[error(
        "{} was not made within {} s of its drivers' load",
        atomos_boot_disk::measurement::DEVICE,
        atomos_boot_disk::measurement::PATIENCE.as_secs()
    )]
    Unmade,
    /// A file or a directory could not be made, read or opened to every
    /// process, or the device's making not watched.
    #[error("{}", path.display())]
    Place {
        /// The file or directory.
        path: PathBuf,
        /// What the system said.
        #[source]
        why: std::io::Error,
    },
    /// The share's device could not be mounted.
    #[error("mounting {}", atomos_boot_disk::measurement::DEVICE)]
    Mount(#[source] std::io::Error),
}

/// The share's drivers loaded from the initramfs's tree, its device waited
/// for, and mounted at `share` as ext4 written directly, open to every
/// process.
#[cfg(coverage)]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the coverage share this start mounts, a test's measurement disk, opened to every process"
)]
fn mount_the_share(share: &Path) -> Result<(), Unshared> {
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_boot_disk::measurement::{DEVICE, DRIVERS};
    let place = |path: &Path| {
        let path = path.to_path_buf();
        move |why| Unshared::Place { path, why }
    };
    let modules = machine_id::Modules::of(Path::new(atomos_boot_disk::boot::MODULE_DIRECTORY))
        .map_err(Unshared::Modules)?;
    // Watched before the drivers load, so that no making is missed.
    let made = Made::watching(Path::new(DEVICE)).map_err(place(Path::new("/dev")))?;
    for &name in DRIVERS {
        modules
            .load(name)
            .map_err(|why| Unshared::Driver { name, why })?;
    }
    made.waited(atomos_boot_disk::measurement::PATIENCE)?;
    std::fs::create_dir_all(share).map_err(place(share))?;
    // Every account writes it: no set-ID file, no device node and nothing
    // to run honoured on it, as on every mount of `/run` (decision 0325,
    // amended 2026-12-30).
    sys::mount_inert(DEVICE, share, "ext4", "dax=always,sync").map_err(Unshared::Mount)?;
    std::fs::set_permissions(share, std::fs::Permissions::from_mode(0o1777)).map_err(place(share))
}

/// A device node devtmpfs makes, told by inotify on its directory: no
/// poll, the kernel's event.
#[cfg(coverage)]
struct Made<'a> {
    /// The node.
    node: &'a Path,
    /// The inotify instance, watching the node's directory for what is made
    /// in it.
    events: std::os::fd::OwnedFd,
}

#[cfg(coverage)]
impl<'a> Made<'a> {
    /// `node`'s directory watched for what is made in it.
    #[expect(
        clippy::disallowed_types,
        reason = "the coverage build's wait of its own for a device node, its mask named until 03-watchkinds' path not there yet takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
    )]
    fn watching(node: &'a Path) -> Result<Self, std::io::Error> {
        use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
        #[expect(
            clippy::disallowed_methods,
            reason = "the coverage build's wait of its own for a device node, granted until 03-watchkinds' path not there yet takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let events = inotify::init(CreateFlags::empty())?;
        inotify::add_watch(
            &events,
            node.parent().unwrap_or(Path::new("/")),
            WatchFlags::CREATE,
        )?;
        Ok(Self { node, events })
    }

    /// Until the node is there, each making in its directory read, or
    /// `patience` has passed.
    #[expect(
        clippy::disallowed_methods,
        reason = "the coverage build's wait of its own for a device node over poll(2), standing when the row came, granted until 03-watchkinds' path not there yet takes it onto atomos-event-loop's FileWatch, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn waited(self, patience: std::time::Duration) -> Result<(), Unshared> {
        use atomos_syscall::event::{PollFd, PollFlags};
        use atomos_syscall::fs::inotify;
        use atomos_syscall::time::Timespec;
        let deadline = std::time::Instant::now() + patience;
        let mut read = [0; 4096];
        let unwatched = |why: std::io::Error| Unshared::Place {
            path: self.node.to_path_buf(),
            why,
        };
        while !self.node.exists() {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(Unshared::Unmade);
            }
            let mut asked = [PollFd::new(&self.events, PollFlags::IN)];
            let ready = atomos_syscall::event::poll(&mut asked, Some(&Timespec::from(left)))
                .map_err(|errno| unwatched(errno.into()))?;
            if ready > 0 {
                inotify::read_events(&self.events, &mut read)
                    .map_err(std::io::Error::from)
                    .map_err(unwatched)?;
            }
        }
        Ok(())
    }
}

/// The first start's record, moved to `first` before the share was mounted,
/// copied onto `share` beside the start again's, each named
/// [`atomos_boot_disk::measurement::FIRST`] before its own name.
#[cfg(coverage)]
fn carry_the_first_start(first: &Path, share: &Path) -> Result<(), Unshared> {
    use atomos_boot_disk::measurement::FIRST;
    let place = |path: &Path| {
        let path = path.to_path_buf();
        move |why| Unshared::Place { path, why }
    };
    for entry in std::fs::read_dir(first).map_err(place(first))? {
        let entry = entry.map_err(place(first))?;
        let to = share.join(format!("{FIRST}{}", entry.file_name().to_string_lossy()));
        std::fs::copy(entry.path(), &to).map_err(place(&to))?;
    }
    Ok(())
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

/// Whether the entry systemd-boot started counts its tries: a version an
/// update wrote, on trial (decision 0067). One that cannot start is started
/// again by itself, a try counted off each time, until systemd-boot starts
/// the version before -- no person needed. Not known -- the firmware's
/// variables unreadable, or naming no file -- is not on trial: the machine
/// stops, as for a version that is not. Nor is a boot whose start again
/// would start no version with a try left: every version's system entry
/// out of tries, systemd-boot starts none with a try, and the machine stops
/// where it is, said, rather than start again for ever; nor one whose
/// entry is renamed already. The boot's state is read by
/// the one reader the trial's generator and `atomos-update` ask too
/// ([`atomos_boot_disk::esp::trial::Trial::of`]), over the names atomos's own
/// FAT reader lists. An ESP that does not read is taken to have a try left;
/// a file counted in that the reader refuses -- no version's entry under a
/// count -- is counted all the same, said, and on trial where a version's
/// system entry keeps a try ([`atomos_boot_disk::esp::trial::Trial::counted`]).
/// The ESP read is the one the search for the system's slot saw the
/// machine start from, `seen`: the one on the disk of the slot verified at
/// this start, or -- none verified once the search spent its patience --
/// the one partition carrying the GUID the firmware names where a single
/// disk carries it ([`machine_id::entries`]). None where which carrier the
/// machine started from is not known -- the start stopped before the search
/// spent its patience, or two disks carry the GUID -- and the version is
/// taken to have a try left, said, each carrier not read named.
fn on_trial(seen: &atomos_boot_disk::esp::Seen<PathBuf>) -> bool {
    use atomos_boot_disk::esp::trial::Trial;
    let Ok(modules) = machine_id::Modules::of(Path::new(atomos_boot_disk::boot::MODULE_DIRECTORY))
    else {
        return false;
    };
    let Some(counted) = machine_id::variable(
        &modules,
        &atomos_uefi_variables::Variable::LOADER_BOOT_COUNT_PATH,
    )
    .ok()
    .flatten()
    .and_then(|variable| atomos_boot_disk::slot::counted_file(&variable)) else {
        return false;
    };
    let state = machine_id::entries(&modules, seen).map_or(Trial::Restarted, |names| {
        Trial::of(Some(&counted), &names).unwrap_or_else(|error| {
            // On the console at once, before the sentence that follows it
            // (`last_words`).
            last_words(&format!(
                "atomos-init: {}, and it is counted all the same\n",
                atomos_error::said(&error)
            ));
            Trial::counted(&names)
        })
    });
    if state == Trial::Exhausted {
        last_words(
            "atomos-init: the version is counted, and no version on the ESP has a try left: \
             starting the machine again would start this one again, or one no better, so it is \
             not on trial and stops where it stops -- a person decides\n",
        );
    }
    state == Trial::Restarted
}

/// Whether the kernel's line is atomos Setup's ([`atomos_boot_disk::boot::asks_for_setup`]):
/// read on its own, for a boot that failed before the line was held. A line
/// that cannot be read is not.
fn wants_setup() -> bool {
    command_line().is_ok_and(|line| atomos_boot_disk::boot::asks_for_setup(&line))
}

/// The kernel command line, as [`atomos_boot_disk::boot::text`] reads it.
fn command_line() -> Result<String, std::io::Error> {
    std::fs::read("/proc/cmdline").map(|bytes| atomos_boot_disk::boot::text(&bytes))
}

/// The image's own command line, which the initramfs carries at
/// [`COMMAND_LINE`], as [`atomos_boot_disk::boot::text`] reads it.
fn image_command_line() -> Result<String, std::io::Error> {
    std::fs::read(COMMAND_LINE).map(|bytes| atomos_boot_disk::boot::text(&bytes))
}

/// Anything that stops the boot, in words rather than as a number.
struct Failure {
    /// What was being attempted.
    doing: String,
    /// What went wrong.
    because: String,
    /// Whether the cause is how the machine was started rather than the
    /// version, and what of it ([`boot::Error::cause`]).
    cause: boot::Cause,
}

impl Failure {
    fn new(doing: impl Into<String>, because: impl Display) -> Self {
        Self {
            doing: doing.into(),
            because: because.to_string(),
            cause: boot::Cause::Version,
        }
    }
}

/// Say what happened and what happens next, in the one sentence
/// [`boot::cannot_start`] writes, and leave it on the screen: the machine
/// stops under it, or starts again after [`boot::RESTART_AFTER`].
fn report(problem: &Failure, next: &boot::NextStep) {
    // On the screen, where a desktop machine's kernel line keeps every
    // console off it (decision 0269): what follows is for the person in
    // front of it. Where that failed, why comes first.
    let mapped = sys::consoles_onto_the_screen();
    last_words(&format!(
        "{mapped}\n{}\n",
        boot::cannot_start(&problem.doing, &problem.because, next)
    ));
}

/// Say something on the console, at once, where nothing comes after it but
/// a stopped machine or a restart: the reason a boot ends. The kernel puts a
/// line of its log on a console in its own time, which on 6.12's serial
/// console can be after the machine has already stopped; and no journal will
/// ever read these.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn last_words(message: &str) {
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
            .and_then(|mut log| {
                log.write_all(
                    atomos_journal::entry::Entry::kernel_record(priority, line).as_bytes(),
                )
            })
            .is_ok();
    if logged
        && boot::echoed(
            priority,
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

/// The whole of the boot; what the search for the system's slot saw of the
/// carriers of the ESP's GUID put in `seen`, which a failure reads.
fn run(seen: &mut atomos_boot_disk::esp::Seen<PathBuf>) -> Result<(), Failure> {
    // Which atomos made this init, first: what a boot's log is read for
    // when a machine does not come up (decision 0068). PID 1 takes no
    // `--version`: its arguments are the kernel's, and it never exits.
    say(Priority::Info, &identity());
    let cmdline =
        command_line().map_err(|error| Failure::new("reading the kernel command line", error))?;
    let image = image_command_line().map_err(|error| {
        Failure::new(
            format!("reading the image's own command line, {COMMAND_LINE}"),
            error,
        )
    })?;
    // The kernel's line held to the image's before anything is started of
    // the system: a kernel without the image's hardening never runs it
    // (decision 0102). The root and the options are the image's line's.
    let held = |problem: boot::Error| {
        let doing = match problem {
            boot::Error::Departed(_) => "holding the kernel's command line to the image's own",
            boot::Error::Unsized { .. } => "reading its own parameters",
            boot::Error::Planted => "holding the initramfs to the image's own",
        };
        Failure {
            cause: problem.cause(),
            ..Failure::new(doing, &problem)
        }
    };
    let options = boot::read(&image, &cmdline).map_err(held)?;
    // A test's parts, before anything is started of the system: laid only
    // under a test image's own line, and anywhere else an archive the image
    // does not carry, which stops the boot (decision 0062, Q-184).
    let tested = options.laid(found(Path::new(TEST_LAYER))).map_err(held)?;

    load_drivers()?;
    let slot = mount_root(&image, options.upper_size, seen)?;
    // Before anything is written into the writable layer -- the test's
    // layer, the machine's ID, the policy -- so that the witness is surely
    // the image's own file: the device by which `/` says the verified layer
    // (decision 0061, amended 2026-12-27).
    let witness = std::fs::metadata(Path::new(MERGED).join(atomos_boot_disk::slot::LAYER_WITNESS));
    if tested {
        lay_over_a_test()?;
    }
    // A measured image's parts for systemd, wherever it boots: only a build
    // for measuring reads them (`cargo llvm-cov` builds with
    // `--cfg=coverage`), and none that ships carries them.
    #[cfg(coverage)]
    lay_the_measured_parts()?;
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
    // On `/run`, before systemd, and on a machine fitted for a test alone:
    // the writable layer shown, read-only, to the test that judges what a
    // start wrote beside the image (STD-STRUCT-27). An image that ships
    // shows it nowhere, so that no process of a running machine reads what
    // another wrote past its sandbox through it.
    if run.is_ok()
        && tested
        && let Err(why) = writable_layer_shown()
    {
        say(
            Priority::Warning,
            &format!(
                "atomos-init: the writable layer is not shown at {WRITABLE_LAYER}, so what this \
                 start writes beside the image cannot be read: {why}\n"
            ),
        );
    }
    // Before systemd, which reads both first: what the running machine is
    // told of the slot it booted from (decision 0061).
    told_of_the_slot(&slot.system, run.is_ok());
    // Before systemd, so before the first unit starts: the verified layer's
    // device, which a program maps a file of the image by (SC-20).
    if run.is_ok() {
        told_the_layer(witness);
    }
    // Before systemd reads it and before the initramfs is freed: the image's
    // signed PCR policy (decision 0065).
    if run.is_ok() {
        handed_the_policy(options.setup);
    }
    // Before systemd, which reads it first and is the last to whom it
    // matters (`machine-id(5)`); after the root, whose modules find the disk.
    machine_id::keep(Path::new(LOWER), Path::new(MERGED), &slot);
    // The ESP's machine record, on `/run` before systemd: every set of the
    // vault's files its copies hold, for the unit that opens the vault
    // (decision 0304 §3).
    if run.is_ok() {
        machine_id::record(Path::new(MERGED), &slot.carried);
    }
    // A class's machine named of it, before systemd reads its name.
    machine_id::name(Path::new(MERGED));
    // And the SSH host key its TPM keeps on the ESP just mounted: handed on
    // to be opened only where it is sealed as atomos seals it, to the
    // policy just handed (decision 0065).
    if run.is_ok() {
        handed_the_sealed_host_key();
    }
    // And the base's floor and the workload's bounds, on `/run` before
    // systemd reads the slices (decision 0152).
    if run.is_ok() {
        layers_memory(Path::new(MERGED));
    }
    carry_over_pseudo_filesystems()?;
    free_the_initramfs();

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

/// The drivers the system is mounted with ([`atomos_boot_disk::boot::MODULES`]), each in the
/// order `modprobe` would load it, out of the initramfs's tree. One built
/// into the kernel is not in its `modules.dep`, and is there anyway.
fn load_drivers() -> Result<(), Failure> {
    let modules = machine_id::Modules::of(Path::new(atomos_boot_disk::boot::MODULE_DIRECTORY))
        .map_err(|error| Failure::new("reading the initramfs's modules", error))?;
    for name in atomos_boot_disk::boot::MODULES {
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
/// The slot the system was read from: its disk, the one the machine started
/// from, and its partitions. The verified root's device is made with the
/// identifier that names the root hash its table is loaded with
/// ([`atomos_boot_disk::verity::Root::identifier`]): what the updater reads of
/// what the running system was verified against.
fn mount_root(
    cmdline: &str,
    upper_size: boot::UpperSize,
    seen: &mut atomos_boot_disk::esp::Seen<PathBuf>,
) -> Result<machine_id::Slot, Failure> {
    for directory in [LOWER, UPPER, MERGED] {
        std::fs::create_dir_all(directory)
            .map_err(|error| Failure::new(format!("making {directory}"), error))?;
    }

    let root = atomos_boot_disk::verity::system(cmdline)
        .map_err(|problem| Failure::new("finding the system", problem))?;
    let (device, slot) = verified_root(&root, seen)?;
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
    homes_confined()?;
    Ok(slot)
}

/// What a program that maps a file of the image is told of the verified
/// layer, `witness` the metadata of the image's file read through the
/// overlay before anything was written into it: its record, in `/run` of
/// the new root (`atomos_syscall_process::mapping::VERIFIED_LAYER`,
/// [`atomos_boot_disk::slot::told_of_the_layer`]), and what PID 1 says of it --
/// never a reason to stop the boot.
fn told_the_layer(witness: Result<std::fs::Metadata, std::io::Error>) {
    let record = atomos_syscall_process::mapping::VERIFIED_LAYER;
    let path = Path::new(MERGED).join(record.strip_prefix('/').unwrap_or(record));
    match atomos_boot_disk::slot::told_of_the_layer(witness, &path) {
        Ok(told) => say(
            Priority::Info,
            &format!(
                "atomos-init: the verified layer's files say the device {}, as a program that \
                 maps one is told\n",
                told.trim_end()
            ),
        ),
        Err(why) => say(
            Priority::Warning,
            &format!(
                "atomos-init: no program is told the verified layer's device, and every file of \
                 the image is read, not mapped: {}\n",
                atomos_error::said(&why)
            ),
        ),
    }
}

/// `/home` a mount of its own over the overlay, a bind of itself, where no
/// set-ID file and no device node is honoured, in place before any of the
/// machine's programs runs (decision 0325, amended 2026-12-30): a set-ID
/// file a person makes in their home would run as them for whoever starts
/// it, a device node would open what `/dev` keeps from them. Not `noexec`:
/// people build and run programs in their homes. A home on a dataset of
/// its own is mounted beneath it later, with the same flags its own writer
/// gives it.
///
/// The root overlay keeps both, as the coordinator ruled on 2026-12-30:
/// room kept for an `SELinux` policy, under which an exec on a `nosuid`
/// mount changes no domain -- no module of today's kernel needs it, which
/// builds no `SELinux` -- and no file of the image is set-ID anyway
/// (decision 0325).
fn homes_confined() -> Result<(), Failure> {
    let homes = Path::new(MERGED).join("home");
    std::fs::create_dir_all(&homes)
        .map_err(|error| Failure::new(format!("making {}", homes.display()), error))?;
    sys::bind_confined(&homes).map_err(|error| {
        Failure::new(
            "making /home a mount of its own that honours no set-ID file and no device",
            error,
        )
    })
}

/// What the running machine is told of the slot it booted from, `slot` the
/// partition the system was read from (decision 0061): where `run` says
/// [`run_mounted`] mounted `/run`, which systemd then keeps, the partition
/// as `/run/systemd/volatile-root` ([`atomos_boot_disk::slot`]). Its version is
/// the image's own, in `/usr/lib/os-release`, which `/etc/os-release` links
/// to: written by the build and verified with the root (decision 0078,
/// amended 2026-12-23), and said here, never written. Never a reason to
/// stop the boot: a machine that cannot say its version or where its root
/// came from runs, cannot be updated, and says so.
fn told_of_the_slot(slot: &Path, run: bool) {
    let block = slot.file_name().map_or_else(PathBuf::new, |name| {
        Path::new("/sys/class/block").join(name)
    });
    let release = Path::new(MERGED).join("usr/lib/os-release");
    let read = std::fs::read_to_string(&release);
    match atomos_boot_disk::slot::version_said(&release.display().to_string(), read.as_deref()) {
        atomos_boot_disk::slot::VersionSaid::Named(line) => say(Priority::Info, &line),
        atomos_boot_disk::slot::VersionSaid::NotKnown(line) => say(Priority::Warning, &line),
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
/// initramfs, and the `ready` phase's key the build laid there, handed to
/// systemd in the new root ([`atomos_init::policy`]): the first key alone
/// where the kernel's line is atomos Setup's, `setup`.
/// Never a reason to stop the boot: nothing sealed to the policy opens
/// without it, and that is said where it is asked.
fn handed_the_policy(setup: bool) {
    use atomos_init::policy;
    match policy::hand(
        Path::new(atomos_init_interface::policy::FROM),
        Path::new(policy::READY_FROM),
        Path::new(MERGED),
        setup,
    ) {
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

/// The SSH host key sealed on the ESP mounted for the machine, held to the
/// image's signed PCR policy handed before it ([`atomos_init::sealed_key`]):
/// handed on to be opened where it is sealed as atomos seals it -- the
/// installation's mark taken away where it lies beside it -- and refused,
/// said as the finding of a key that does not open
/// ([`atomos_init::host_identity`]), where it is not; the record beside it
/// left for the program that says why a key did not open. Where the ESP
/// keeps no sealed key, a key is made at this start only where the
/// installation's mark says so; where it does not, nothing is made and the
/// finding is said ([`atomos_init::host_identity::Missing`]). Never a
/// reason to stop the boot, and never a key made where one was ever kept:
/// a start that cannot open the machine's key offers no SSH (roadmap
/// M4.276).
fn handed_the_sealed_host_key() {
    use atomos_init::host_identity::{self, Cause, Missing, Unopened};
    use atomos_init::sealed_key::{self, Handed};
    use atomos_init_interface::sealed_key::HOST_KEY;
    let root = Path::new(MERGED);
    let esp = root.join(atomos_boot_disk::esp::RUNNING_AT.trim_start_matches('/'));
    let handed = sealed_key::hand(&esp, root, &HOST_KEY);
    if matches!(handed, Ok(Handed::ToMake)) {
        return;
    }
    let recorded = host_identity::kept(&esp);
    let key = recorded
        .as_ref()
        .ok()
        .and_then(Option::as_ref)
        .map(|record| record.key.clone());
    match handed {
        // Returned above: the installation's first start, nothing to say.
        Ok(Handed::ToMake) => {}
        // Said only by an image that seals a key: one whose vault keeps
        // it, or that serves no SSH, has none on the ESP to miss.
        Ok(Handed::Missing) => {
            if root.join(atomos_init::sealing::SEALING_UNIT).exists() {
                say(
                    Priority::Error,
                    &format!("atomos-init: {}\n", Missing { key }),
                );
            }
            return;
        }
        Ok(Handed::Handed) => {
            say(
                Priority::Info,
                &format!(
                    "atomos-init: the {} sealed on the ESP is sealed as atomos seals it, and \
                     handed on to be opened\n",
                    HOST_KEY.what
                ),
            );
            settled(&esp);
        }
        // A refused file beside the mark is one no start ever served -- a
        // key is served only once its sealing took the mark away -- so the
        // mark stays: the file put back whole, or taken away, the machine
        // is still an installation's first start.
        Ok(Handed::Refused(refusal)) => {
            let unopened = Unopened {
                cause: Cause::Refused(refusal),
                key,
            };
            say(Priority::Error, &format!("atomos-init: {unopened}\n"));
        }
        // Nothing opens and nothing is made, so no unit asks for the
        // record; and whether a key is on the ESP is not known.
        Err(why) => {
            say(
                Priority::Error,
                &format!(
                    "atomos-init: {}\n",
                    host_identity::Unleft(atomos_error::said(&why))
                ),
            );
            return;
        }
    }
    match recorded {
        Ok(Some(record)) => {
            if let Err(why) = host_identity::leave(root, &record) {
                say(
                    Priority::Warning,
                    &format!("atomos-init: {}\n", atomos_error::said(&why)),
                );
            }
        }
        Ok(None) => say(
            Priority::Warning,
            &format!(
                "atomos-init: no record lies beside the sealed {} at {}: where it does not \
                 open, which key is kept is not said\n",
                HOST_KEY.what,
                host_identity::RECORD
            ),
        ),
        Err(why) => say(
            Priority::Warning,
            &format!(
                "atomos-init: the record beside the sealed {} at {} is not read, as {}: where \
                 it does not open, which key is kept is not said\n",
                HOST_KEY.what,
                host_identity::RECORD,
                atomos_error::said(&why)
            ),
        ),
    }
}

/// The installation's mark beside the sealed key PID 1 handed on, on the
/// ESP at `esp`, taken away, where a sealing cut after it put the key left
/// it, or the key was put beside a new installation's mark
/// ([`atomos_init::sealed_key::settled`]), and said; where it cannot be,
/// said as a warning at every start that finds it.
fn settled(esp: &Path) {
    use atomos_init::sealed_key;
    use atomos_init_interface::sealed_key::HOST_KEY;
    match sealed_key::settled(esp, &HOST_KEY) {
        Ok(false) => {}
        Ok(true) => say(
            Priority::Notice,
            &format!(
                "atomos-init: the installation's mark lay beside the sealed {} at {} -- a \
                 sealing cut after it put the key, or the key put beside a new installation's \
                 mark: taken away, as the key is the machine's, so that no start makes a key \
                 here again\n",
                HOST_KEY.what, HOST_KEY.mark
            ),
        ),
        Err(why) => say(
            Priority::Warning,
            &format!(
                "atomos-init: the installation's mark beside the sealed {} at {} could not be \
                 taken away ({}): were the key lost, a start would take it for the installation's \
                 first and make another\n",
                HOST_KEY.what,
                HOST_KEY.mark,
                atomos_error::said(&why)
            ),
        ),
    }
}

/// The writable layer, the file system in memory [`mount_root`] stacked
/// over the image, shown at [`WRITABLE_LAYER`] on `/run` in the new root,
/// where systemd's volatile root keeps its own
/// (`systemd-volatile-root.service(8)`): moved there whole -- its `upper`
/// directory what a start wrote beside the image, `work` the overlay's --
/// root's alone, and read-only. The overlay writes through a mount of its
/// own, which it took as it was stacked, so that nothing here changes what
/// it may write; and nothing may write the layer but through the overlay,
/// which overlayfs leaves undefined -- so a move that cannot be made
/// read-only is taken out of the tree again.
fn writable_layer_shown() -> Result<(), Unshown> {
    use std::os::unix::fs::PermissionsExt as _;
    let at = Path::new(MERGED).join(WRITABLE_LAYER.trim_start_matches('/'));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the writable layer's upper directory, made in memory at this start, root's alone"
    )]
    std::fs::set_permissions(UPPER, std::fs::Permissions::from_mode(0o700))
        .map_err(|why| Unshown::Unguarded { why })?;
    std::fs::create_dir_all(&at).map_err(|why| Unshown::Unplaced { why })?;
    sys::move_mount(Path::new(UPPER), &at).map_err(|why| Unshown::Unmoved { why })?;
    sys::remount_readonly(&at).map_err(|why| match sys::unmount(&at) {
        Ok(()) => Unshown::Writable { why },
        Err(left) => Unshown::LeftWritable { why, left },
    })
}

/// Why the writable layer is not shown ([`writable_layer_shown`]): never a
/// reason to stop the boot, and said as a warning.
#[derive(Debug, thiserror::Error)]
enum Unshown {
    /// Its file system's top, which could not be made root's alone.
    #[error("it could not be made root's alone: {why}")]
    Unguarded {
        /// What the kernel said.
        why: std::io::Error,
    },
    /// Its place on `/run`, which could not be made.
    #[error("its place could not be made: {why}")]
    Unplaced {
        /// What the kernel said.
        why: std::io::Error,
    },
    /// The mount, which could not be moved onto `/run`.
    #[error("it could not be moved onto /run: {why}")]
    Unmoved {
        /// What the kernel said.
        why: std::io::Error,
    },
    /// The mount, which could not be made read-only, and was taken out of
    /// the tree again.
    #[error("it could not be made read-only, and is shown nowhere: {why}")]
    Writable {
        /// What the kernel said.
        why: std::io::Error,
    },
    /// The mount, which could neither be made read-only nor be taken out
    /// of the tree again: writable at its place.
    #[error(
        "it could not be made read-only ({why}), and stays writable, as unmounting it \
         failed: {left}"
    )]
    LeftWritable {
        /// What the kernel said of the remount.
        why: std::io::Error,
        /// What it said of the unmount.
        left: std::io::Error,
    },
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
    let target =
        atomos_boot_disk::slot::volatile_root(&numbers).ok_or_else(|| Untold::Unnumbered {
            numbers: numbers.trim().to_owned(),
        })?;
    let link = merged.join(atomos_boot_disk::slot::VOLATILE_ROOT);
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
/// with every number the line gives. The device, and the slot it reads; what
/// the search saw of the carriers of the ESP's GUID put in `seen`
/// ([`machine_id::slot_holding`]).
fn verified_root(
    root: &atomos_boot_disk::verity::Root,
    seen: &mut atomos_boot_disk::esp::Seen<PathBuf>,
) -> Result<(PathBuf, machine_id::Slot), Failure> {
    let drivers = machine_id::Modules::of(Path::new(atomos_boot_disk::boot::MODULE_DIRECTORY))
        .map_err(|error| Failure::new("reading the drivers for the disks", error))?;
    // First the processor's own instructions for the hash, where the image
    // carries a driver for them: dm-verity keeps the driver it finds when
    // its table is loaded, and the slot is told by the same hash.
    let (priority, said) = drivers.load_implementations(atomos_boot_disk::verity::HASH);
    say(priority, &format!("{said}\n"));
    for module in atomos_boot_disk::verity::MODULES {
        drivers
            .load(module)
            .map_err(|error| Failure::new(format!("loading the {module} driver"), error))?;
    }
    let slot = machine_id::slot_holding(&drivers, root, seen)
        .map_err(|error| Failure::new("finding the system's slot", error))?;
    let table = root.table(
        &slot.system.to_string_lossy(),
        &slot.verity.to_string_lossy(),
    );
    let name = atomos_boot_disk::verity::NAME;
    for (kind, mut request, doing) in [
        (
            atomos_syscall::device_mapper::Command::DevCreate,
            atomos_init::verity::create(name, &root.identifier()),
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
            slot.system.display(),
            root.root_hash()
        ),
    );
    let device = mapped(Path::new(machine_id::MACHINE), name)
        .ok_or_else(|| Failure::new("finding the verified root's device", name))?;
    Ok((device, slot))
}

/// The device the device-mapper made under `name`, as `dev` shows it below
/// `machine`, the root under which the kernel shows `sys` and `dev`:
/// [`machine_id::MACHINE`] but in a test.
fn mapped(machine: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(machine.join("sys/block"))
        .ok()?
        .flatten()
        .find_map(|block| {
            let named = std::fs::read_to_string(block.path().join("dm/name")).ok()?;
            (named.trim() == name).then(|| machine.join("dev").join(block.file_name()))
        })
}

/// Whether anything is at `path`, a link not followed: what the initramfs
/// holds there, whatever it is.
fn found(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// A test's parts over the root, where the image is fitted for a test
/// ([`boot::Options::laid`]): each written through the stack of the two, so
/// that it lands in the writable layer and the image beneath stays as it
/// ships (Q-184). An image that ships has none, and lays none.
fn lay_over_a_test() -> Result<(), Failure> {
    let laid = lay(Path::new(TEST_LAYER), Path::new(MERGED))
        .map_err(|error| Failure::new("laying a test's parts over the root", error))?;
    say(
        Priority::Info,
        &format!("atomos-init: {} {laid} of them\n", boot::TEST_LAID),
    );
    Ok(())
}

/// A measured image's parts over the root, where its initramfs carries them
/// ([`atomos_boot_disk::measurement::LAID_OVER`]): written through the stack as
/// a test's are, on every start of the image, as it ships or fitted for a
/// test.
#[cfg(coverage)]
fn lay_the_measured_parts() -> Result<(), Failure> {
    let layer = Path::new(atomos_boot_disk::measurement::LAID_OVER);
    if !layer.is_dir() {
        return Ok(());
    }
    let laid = lay(layer, Path::new(MERGED))
        .map_err(|error| Failure::new("laying a measured image's parts over the root", error))?;
    say(
        Priority::Info,
        &format!(
            "atomos-measurement: a measured image's parts are laid over the root: {laid} of them\n"
        ),
    );
    Ok(())
}

/// The bits of a file's mode that raise the privilege of whoever runs it --
/// set-user-ID and set-group-ID -- which no file of a machine carries, a
/// test's no more than an image's ([decision 0325]).
///
/// [decision 0325]: ../../../docs/decisions/0325-no-file-of-an-image-raises-a-privilege.md
const SET_ID: u32 = 0o6000;

/// Everything below `from` written at the same place below `to`: directories
/// the root lacks made with their modes -- never wider, from the moment they
/// are made: the daemon's directory of the files a test places is root's
/// alone -- and those it has kept as they are, files copied with their
/// modes less [`SET_ID`], links made again. How many files and links there
/// were.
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
                #[expect(
                    clippy::disallowed_methods,
                    reason = "made here: the directory made just above, given the layer's mode"
                )]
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
            let mode = entry.metadata()?.permissions().mode() & 0o7777 & !SET_ID;
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the file copied just above, its mode less the set-ID bits"
            )]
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
    use atomos_journal::{Priority, Said};

    use super::{answered, found, identity, lay, mapped};

    /// What [`super::as_a_program`] answers, its message by name: the status,
    /// and what it says -- nothing where it says nothing.
    fn as_a_program(
        arguments: &[std::ffi::OsString],
        framebuffer: &std::path::Path,
        sealing: &atomos_init::sealing::Places,
    ) -> (i32, Priority, String) {
        spoken(super::as_a_program(arguments, framebuffer, sealing)).0
    }

    /// `answer` as status, priority and text, and the name of its message,
    /// where it says something.
    fn spoken((status, said): (i32, Option<Said>)) -> ((i32, Priority, String), &'static str) {
        let (priority, message, text) = said.expect("an answer that says something");
        ((status, priority, text), message.id)
    }

    #[test]
    fn what_it_says_as_a_program_is_written_and_its_status_answered() {
        // A wrong line touches no device: what is said, as the journal's
        // entry at its priority -- each line its own -- and 2.
        let mut said = Vec::new();
        assert_eq!(answered(std::iter::empty(), &mut said), 2);
        let said = String::from_utf8_lossy(&said);
        assert!(
            said.starts_with(
                "<6>[init-asked-wrongly] atomos-init: as a program of the started system"
            ) && said.ends_with(
                "atomos-init host-key-opened, atomos-init emergency, atomos-init rescue\n"
            ),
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
        let word = || OsString::from(atomos_boot_disk::boot::CONSOLES_ONTO_THE_SCREEN);
        // No framebuffer: the consoles are a serial line's, and nothing
        // failed.
        assert_eq!(
            as_a_program(&[word()], Path::new("/nonexistent/fb0"), &unused()),
            (
                0,
                Priority::Info,
                "atomos-init: every console is on the screen\n".to_owned()
            )
        );
        // A device that is none: said, with the kernel's answer.
        let (status, priority, said) = as_a_program(&[word()], Path::new("/dev/null"), &unused());
        assert_eq!((status, priority), (1, Priority::Info), "{said}");
        assert!(
            said.starts_with("atomos-init: the consoles could not be put on the screen: ")
                && said.ends_with("(os error 25)\n"),
            "{said}"
        );
        // Any other line, none at all or a word more, is refused, saying
        // the words it takes; nothing is touched.
        for line in [
            Vec::new(),
            vec![OsString::from("consoles")],
            vec![word(), OsString::from("again")],
            vec![
                OsString::from(atomos_boot_disk::boot::KEEP_THE_SEALED_HOST_KEY),
                OsString::from("/efi"),
            ],
        ] {
            assert_eq!(
                as_a_program(&line, Path::new("/dev/null"), &unused()),
                (
                    2,
                    Priority::Info,
                    "atomos-init: as a program of the started system, it is asked one of its \
                     words alone: atomos-init consoles-onto-the-screen, atomos-init \
                     hold-the-console, atomos-init sealing-allowed, atomos-init \
                     keep-the-sealed-host-key, atomos-init host-key-opened, atomos-init \
                     emergency, atomos-init rescue\n"
                        .to_owned()
                ),
                "{line:?}"
            );
        }
    }

    /// Places of a sealing that are nowhere: what a word that is not the
    /// sealing's never reads.
    fn unused() -> atomos_init::sealing::Places {
        let nowhere = std::path::PathBuf::from("/nonexistent");
        atomos_init::sealing::Places {
            pcr_12: nowhere.clone(),
            pcr_7: nowhere.clone(),
            storage_key: nowhere.clone(),
            policy_key: nowhere.clone(),
            handed: nowhere.clone(),
            sealed_now: nowhere.clone(),
            sealed: nowhere.clone(),
            record: nowhere.clone(),
            mark: nowhere.clone(),
            public: nowhere.clone(),
            recorded: nowhere.clone(),
            root: nowhere,
        }
    }

    /// Ed25519 public keys as a record holds them, their point 7, 8 and 9
    /// repeated: their type, then their blob in base64, as Python's
    /// `base64` wrote them when these tests were written.
    const KEYS: [&str; 3] = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJ",
    ];

    /// [`KEYS`]' key `seed`, 7 to 9, as OpenSSH writes its line: with a
    /// comment.
    fn key_line(seed: u8) -> String {
        format!("{} root@made\n", KEYS[usize::from(seed - 7)])
    }

    /// The sealing's places in `directory`, a test's own.
    fn sealing_places(directory: &std::path::Path) -> atomos_init::sealing::Places {
        let at = |name: &str| directory.join(name);
        atomos_init::sealing::Places {
            pcr_12: at("pcr-12"),
            pcr_7: at("pcr-7"),
            storage_key: at("srk"),
            policy_key: at("policy-key.pem"),
            handed: at("handed"),
            sealed_now: at("sealed-now"),
            sealed: at("host.tpm"),
            record: at("host.rec"),
            mark: at("host.new"),
            public: at("key.pub"),
            recorded: at("recorded"),
            // No boot loader's variable under it: a boot not counted.
            root: directory.to_owned(),
        }
    }

    /// The record of [`KEYS`]' key `seed`, sealed to PCR 7 `ab...`.
    fn record_of(seed: u8) -> atomos_init::host_identity::Record {
        atomos_init::host_identity::Record {
            key: KEYS[usize::from(seed - 7)].to_owned(),
            pcr_7: [0xab; 32],
            storage_key: None,
        }
    }

    #[test]
    fn as_a_program_it_says_whether_a_key_may_be_sealed_and_keeps_the_one_sealed() {
        use std::ffi::OsString;
        use std::path::Path;
        let directory = tempfile::Builder::new()
            .prefix("atomos-init-sealing-")
            .tempdir()
            .expect("a directory");
        let places = sealing_places(directory.path());
        let word = |word: &str| [OsString::from(word)];
        let allowed = word(atomos_boot_disk::boot::SEALING_ALLOWED);
        let keep = word(atomos_boot_disk::boot::KEEP_THE_SEALED_HOST_KEY);
        let fb = Path::new("/nonexistent/fb0");
        // No TPM: said at the error's priority, and refused.
        let (status, priority, said) = as_a_program(&allowed, fb, &places);
        assert_eq!((status, priority), (1, Priority::Error), "{said}");
        assert!(
            said.starts_with("atomos-init: this machine has no TPM to seal its SSH host key to"),
            "{said}"
        );
        std::fs::write(&places.pcr_12, "0".repeat(64) + "\n").expect("written");
        assert_eq!(
            as_a_program(&allowed, fb, &places),
            (
                0,
                Priority::Info,
                "atomos-init: PCR 12 holds noughts: the SSH host key made at this start may be \
                 sealed\n"
                    .to_owned()
            )
        );
        // Nothing sealed yet: refused, and nothing kept.
        std::fs::write(&places.mark, b"").expect("the installation's mark");
        let (status, priority, said) = as_a_program(&keep, fb, &places);
        assert_eq!((status, priority), (1, Priority::Error), "{said}");
        assert!(
            said.starts_with("atomos-init: the sealing left no credential at "),
            "{said}"
        );
        assert!(!places.sealed.exists());
        // Sealed: kept, and said.
        std::fs::write(&places.policy_key, atomos_testkit::credentials::POLICY_KEY)
            .expect("written");
        std::fs::write(&places.sealed_now, atomos_testkit::credentials::SEALED).expect("written");
        std::fs::write(&places.public, key_line(7)).expect("written");
        std::fs::write(&places.pcr_7, "AB".repeat(32) + "\n").expect("written");
        assert_eq!(
            as_a_program(&keep, fb, &places),
            (
                0,
                Priority::Notice,
                format!(
                    "atomos-init: the SSH host key made at this start, {}, is sealed at {}, its \
                     record beside it at {}\n",
                    KEYS[0],
                    places.sealed.display(),
                    places.record.display()
                )
            )
        );
        assert_eq!(
            std::fs::read(&places.sealed).expect("kept"),
            atomos_testkit::credentials::SEALED
        );
        assert!(!places.mark.exists(), "the mark taken away");
        // Each said as its message of the catalogue: kept, and -- as it is
        // there now, never replaced -- not sealed again.
        assert_eq!(
            spoken(super::as_a_program(&allowed, fb, &places)).1,
            "ssh-host-key-sealing-allowed"
        );
        let ((status, priority, said), name) = spoken(super::as_a_program(&keep, fb, &places));
        assert_eq!(
            (status, priority, name),
            (1, Priority::Error, "ssh-host-key-not-sealed"),
            "{said}"
        );
        assert!(
            said.starts_with("atomos-init: a sealed key is on the ESP at "),
            "{said}"
        );
    }

    #[test]
    fn as_a_program_it_says_a_key_made_where_a_record_lay_without_its_key_as_a_warning() {
        use std::ffi::OsString;
        use std::path::Path;
        let directory = tempfile::Builder::new()
            .prefix("atomos-init-lost-")
            .tempdir()
            .expect("a directory");
        let places = sealing_places(directory.path());
        let keep = [OsString::from(
            atomos_boot_disk::boot::KEEP_THE_SEALED_HOST_KEY,
        )];
        let fb = Path::new("/nonexistent/fb0");
        std::fs::write(&places.policy_key, atomos_testkit::credentials::POLICY_KEY)
            .expect("written");
        std::fs::write(&places.pcr_12, "0".repeat(64) + "\n").expect("written");
        std::fs::write(&places.pcr_7, "AB".repeat(32) + "\n").expect("written");
        std::fs::write(&places.record, record_of(7).to_text()).expect("written");
        std::fs::write(&places.mark, b"").expect("the installation's mark");
        // The installation's mark, and a record without its key: a first
        // sealing cut before its key was put, or the machine's key taken
        // away and the mark put back -- the key made is sealed, said as the
        // warning that names both.
        std::fs::write(&places.sealed_now, atomos_testkit::credentials::SEALED).expect("written");
        std::fs::write(&places.public, key_line(8)).expect("written");
        let ((status, priority, said), name) = spoken(super::as_a_program(&keep, fb, &places));
        assert_eq!(
            (status, priority, name),
            (0, Priority::Warning, "ssh-host-key-made-anew"),
            "{said}"
        );
        for named in [
            format!(
                "atomos-init: the installation's mark and no sealed SSH host key were on the ESP \
                 at this start, and the record left at {} names {}: the key made at this start, \
                 {}, is sealed at {}, its record beside it.",
                places.record.display(),
                KEYS[0],
                KEYS[1],
                places.sealed.display()
            ),
            "a client that knew this machine is shown another identity".to_owned(),
        ] {
            assert!(said.contains(&named), "{named} in {said}");
        }
    }

    #[test]
    fn as_a_program_it_says_in_the_journal_whether_the_handed_key_opened_and_the_next_step() {
        use std::ffi::OsString;
        use std::path::Path;
        let directory = tempfile::Builder::new()
            .prefix("atomos-init-opened-")
            .tempdir()
            .expect("a directory");
        let at = |name: &str| directory.path().join(name);
        let places = atomos_init::sealing::Places {
            public: at("ssh_host_ed25519_key.pub"),
            pcr_12: at("pcr-12"),
            pcr_7: at("pcr-7"),
            recorded: at("recorded"),
            ..unused()
        };
        std::fs::write(&places.pcr_12, "0".repeat(64) + "\n").expect("written");
        let opened = [OsString::from(atomos_boot_disk::boot::HOST_KEY_OPENED)];
        let fb = Path::new("/nonexistent/fb0");
        // No key in place -- the opening failed, or was cut under
        // `systemd-creds` -- with the TPM and PCR 12 as it was sealed: an
        // error in the journal, why, that this start offers no SSH, and the
        // next step; the unit's stop never fails for it.
        let (status, priority, said) = as_a_program(&opened, fb, &places);
        assert_eq!((status, priority), (0, Priority::Error), "{said}");
        for words in [
            "atomos-init: the SSH host key sealed on the ESP did not open at this start, and is \
             kept: nothing this start can compare with its record -- the TPM's storage root key, \
             PCR 7, PCR 12 -- shows a change",
            "This start offers no SSH, and no key is made in its place.",
            "No record PID 1 read beside it says which key is kept.",
            "Start the machine again once: an opening cut short (roadmap M24.79) opens at the \
             next start. Where this finding comes back",
        ] {
            assert!(said.contains(words), "{words}: {said}");
        }
        // The public half alone is no key in place; what PID 1 left of the
        // record says which key is kept, and where PCR 7 holds
        // another value than it was sealed to, Secure Boot's state is why.
        std::fs::write(&places.public, "public").expect("written");
        std::fs::write(&places.recorded, record_of(9).to_text()).expect("written");
        std::fs::write(&places.pcr_7, "cd".repeat(32) + "\n").expect("written");
        let (_, priority, said) = as_a_program(&opened, fb, &places);
        assert_eq!(priority, Priority::Error);
        let kept = format!("The kept key is {}.", KEYS[2]);
        for words in [
            kept.as_str(),
            "PCR 7 holds cdcd",
            "Where Secure Boot was switched off or its keys were changed by hand, bring that \
             state back",
            "never roll dbx back",
        ] {
            assert!(said.contains(words), "{words}: {said}");
        }
        // Said as its message of the catalogue.
        assert_eq!(
            spoken(super::as_a_program(&opened, fb, &places)).1,
            "ssh-host-key-unopened"
        );
        // The key in place: nothing said -- the unit stops only as the
        // machine does.
        std::fs::write(at("ssh_host_ed25519_key"), "key").expect("written");
        let (status, said) = super::as_a_program(&opened, fb, &places);
        assert_eq!((status, said.is_none()), (0, true), "nothing said");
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
        // declared private is no other account's to read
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
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the directory this test made, given its mode"
            )]
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .expect("its mode");
        };
        a_directory(&layer.join(fixtures), 0o700);
        a_directory(&layer.join(fixtures).join("srv"), 0o755);
        std::fs::write(layer.join(fixtures).join("srv/readings.csv"), "4,2\n").expect("a file");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the file this test wrote, given its mode"
        )]
        std::fs::set_permissions(
            layer.join(fixtures).join("srv/readings.csv"),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("its mode");
        // A set-ID file of the layer is laid without the bits, as an image's
        // is (decision 0325).
        atomos_testkit::executable::write(layer.join(fixtures).join("import"), "x", 0o4755);
        atomos_testkit::executable::write(layer.join(fixtures).join("export"), "x", 0o2750);
        // The root's own directory, wider than the layer's entry for it:
        // kept, as the image ships it.
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the root's directory this test made, wider than the layer's"
        )]
        std::fs::set_permissions(
            root.join("usr/lib/atomos"),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("its mode");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the layer's directory this test made, narrower than the root's"
        )]
        std::fs::set_permissions(
            layer.join("usr/lib/atomos"),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("its mode");

        assert_eq!(lay(&layer, &root).expect("laid"), 3);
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
        assert_eq!(
            mode(&format!("{fixtures}/import")),
            0o755,
            "laid without its set-user-ID bit"
        );
        assert_eq!(
            mode(&format!("{fixtures}/export")),
            0o750,
            "laid without its set-group-ID bit"
        );
        assert_eq!(mode("usr/lib/atomos"), 0o755, "the root's own, kept");
    }

    /// Verifies: REQ-BOOT-54, REQ-BOOT-191. Technique: equivalence
    /// partitioning over the kernel's block devices -- a disk that is no
    /// device-mapper's, a mapped device of another name, the one named --
    /// and a name none bears. Oracle: the kernel's sysfs ABI
    /// (Documentation/ABI/testing/sysfs-block-dm): a mapped device's name is
    /// `dm/name` below its directory in `/sys/block`, and its node in `/dev`
    /// bears the directory's name.
    #[test]
    fn the_verified_root_s_device_is_the_one_the_device_mapper_names() {
        let machine = atomos_testkit::shallow::directory("init-mapped").expect("a directory");
        let root = machine.path();
        for (block, name) in [
            ("vda", None),
            ("dm-0", Some("ATOMOS-VERITY-0f0f\n")),
            ("dm-1", Some("ATOMOS-VERITY-abcd\n")),
        ] {
            let at = root.join("sys/block").join(block);
            std::fs::create_dir_all(at.join("dm")).expect("made");
            if let Some(name) = name {
                std::fs::write(at.join("dm/name"), name).expect("written");
            }
        }
        assert_eq!(
            mapped(root, "ATOMOS-VERITY-abcd"),
            Some(root.join("dev/dm-1"))
        );
        assert_eq!(
            mapped(root, "ATOMOS-VERITY-0f0f"),
            Some(root.join("dev/dm-0"))
        );
        assert_eq!(mapped(root, "ATOMOS-VERITY-beef"), None);
        assert_eq!(mapped(&root.join("none"), "ATOMOS-VERITY-abcd"), None);
    }

    /// Verifies: REQ-BOOT-254. Technique: equivalence partitioning over
    /// what may stand at the test's parts' place: nothing, a directory, a
    /// link to nothing. Oracle: the requirement's "where the initramfs holds
    /// them" -- anything there, a link not followed, is found.
    #[test]
    fn anything_at_a_place_is_found_and_a_link_to_nothing_too() {
        let at = atomos_testkit::shallow::directory("init-found").expect("a directory");
        let (there, link) = (at.path().join("test"), at.path().join("link"));
        assert!(!found(&there));
        std::fs::create_dir(&there).expect("made");
        assert!(found(&there));
        std::os::unix::fs::symlink(at.path().join("nothing"), &link).expect("linked");
        assert!(found(&link));
    }
}
