// SPDX-License-Identifier: Apache-2.0

//! The system calls PID 1 makes, through atomos-syscall (decision 0125).
//!
//! Each is a thin wrapper: it names the flags a call is made with here, makes
//! one call, and turns the kernel's answer into an [`io::Error`]. There is no
//! logic beyond that, because logic in here would be logic nobody can test
//! without booting a machine -- the decisions live in [`crate::boot`], which
//! is pure. The `unsafe` that makes the calls is atomos-syscall's, under its
//! `raw` module, one of the two places §3 lets say it (the other
//! atomos-graphics' calls into Mesa, §15.1); this module has none.

use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use atomos_syscall::device_mapper::Command;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::mount::{MountFlags, UnmountFlags};
use atomos_syscall::net::Waiting;
use atomos_syscall::net::netlink::uevent::{self, Heard};
use atomos_syscall::signal::{Masking, SignalSet, pthread_sigmask};
use atomos_syscall::system::{ModuleFlags, RebootCommand};
use atomos_syscall_process::process::Signal;

/// Mount a filesystem.
///
/// # Errors
///
/// Whatever the kernel said, with the target named.
pub(crate) fn mount(
    source: &str,
    target: &Path,
    filesystem: &str,
    options: &str,
) -> Result<(), io::Error> {
    Ok(atomos_syscall::mount::mount(
        source,
        target,
        filesystem,
        MountFlags::empty(),
        options,
    )?)
}

/// The flags a pseudo-filesystem is mounted with: no setuid, no device nodes
/// where none belong, and nothing to execute — the ones systemd would have
/// given them, which it does not when it finds them already mounted.
#[derive(Clone, Copy)]
pub(crate) enum Pseudo {
    /// `/proc` and `/sys`: none of the three.
    Inert,
    /// `/dev`: device nodes are what it is for, so only no setuid; and access
    /// times kept exactly, as systemd keeps them.
    Devices,
    /// `/run`: no setuid and no device nodes, access times kept exactly, and
    /// the size and the count of files systemd gives it.
    Run,
}

/// Mount a pseudo-filesystem with the flags it is given.
///
/// # Errors
///
/// Whatever the kernel said.
pub(crate) fn mount_pseudo(
    source: &str,
    target: &Path,
    filesystem: &str,
    pseudo: Pseudo,
) -> Result<(), io::Error> {
    let (flags, data) = match pseudo {
        Pseudo::Inert => (
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            "",
        ),
        Pseudo::Devices => (MountFlags::NOSUID | MountFlags::STRICTATIME, "mode=0755"),
        Pseudo::Run => (
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::STRICTATIME,
            "mode=0755,size=20%,nr_inodes=800k",
        ),
    };
    Ok(atomos_syscall::mount::mount(
        source, target, filesystem, flags, data,
    )?)
}

/// Mount a filesystem of the machine's own that it keeps mounted, with
/// `options`: no setuid, no device nodes and nothing to execute, as
/// [`Pseudo::Inert`].
///
/// # Errors
///
/// Whatever the kernel said.
pub(crate) fn mount_inert(
    source: &str,
    target: &Path,
    filesystem: &str,
    options: &str,
) -> Result<(), io::Error> {
    Ok(atomos_syscall::mount::mount(
        source,
        target,
        filesystem,
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        options,
    )?)
}

/// Mount something read-only.
///
/// # Errors
///
/// Whatever the kernel said.
pub(crate) fn mount_readonly(
    source: &str,
    target: &Path,
    filesystem: &str,
) -> Result<(), io::Error> {
    Ok(atomos_syscall::mount::mount(
        source,
        target,
        filesystem,
        MountFlags::RDONLY,
        "",
    )?)
}

/// Unmount a filesystem, writing out what it holds.
///
/// # Errors
///
/// Whatever the kernel said: busy, or not mounted.
pub(crate) fn unmount(target: &Path) -> Result<(), io::Error> {
    Ok(atomos_syscall::mount::unmount(
        target,
        UnmountFlags::empty(),
    )?)
}

/// Move a mount somewhere else, taking whatever is under it along.
///
/// This is how the pseudo-filesystems get from the initramfs into the new root
/// without being unmounted and mounted again — which would lose anything that
/// had opened them.
///
/// # Errors
///
/// Whatever the kernel said.
pub(crate) fn move_mount(from: &Path, to: &Path) -> Result<(), io::Error> {
    Ok(atomos_syscall::mount::mount_move(from, to)?)
}

/// Make the mount at `target` read-only, with nothing set-ID, no devices
/// and nothing to execute, its file system unchanged: a view of what is
/// mounted there, never a way to write it.
///
/// # Errors
///
/// Whatever the kernel said.
pub(crate) fn remount_readonly(target: &Path) -> Result<(), io::Error> {
    Ok(atomos_syscall::mount::mount_remount_bind(
        target,
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
    )?)
}

/// Make `target` a mount of its own, a bind of itself, where no set-ID
/// file and no device node is honoured; written to and run from as it was.
///
/// # Errors
///
/// Whatever the kernel said: of the bind, or of the remount that gives it
/// its flags.
pub(crate) fn bind_confined(target: &Path) -> Result<(), io::Error> {
    atomos_syscall::mount::mount_bind(target, target)?;
    Ok(atomos_syscall::mount::mount_remount_bind(
        target,
        MountFlags::NOSUID | MountFlags::NODEV,
    )?)
}

/// Load a kernel module.
///
/// The compressed flag is set from the file's name, because that is the only
/// thing that says so — a module is a module whatever it is wrapped in. The
/// file descriptor form, `finit_module(2)`, so that the kernel reads the
/// module itself -- which is what lets it decompress one; a kernel without
/// `CONFIG_MODULE_DECOMPRESS` refuses the flag, a clearer failure than a
/// compressed file read as a corrupt module.
///
/// # Errors
///
/// Whatever the kernel said, its number kept, for the caller to name the
/// module with: `ENODEV` from a module written for hardware the machine
/// does not have reads apart from a refusal.
pub(crate) fn load_module(path: &Path) -> Result<(), io::Error> {
    let file = std::fs::File::open(path)?;
    let compressed = matches!(
        path.extension().and_then(OsStr::to_str),
        Some("xz" | "gz" | "zst")
    );
    let flags = if compressed {
        ModuleFlags::COMPRESSED_FILE
    } else {
        ModuleFlags::empty()
    };
    Ok(atomos_syscall::system::finit_module(&file, c"", flags)?)
}

/// A socket that hears, from now on, every announcement the kernel makes
/// of its devices that a wait for the disk may hear
/// ([`atomos_init::arrival::HEARD`]), in its own group of
/// `NETLINK_KOBJECT_UEVENT`; a read of it does not wait.
///
/// # Errors
///
/// Whatever the kernel said: a kernel without netlink.
pub(crate) fn announcements() -> Result<OwnedFd, io::Error> {
    Ok(uevent::listen(
        Waiting::Returns,
        &atomos_init::arrival::HEARD,
    )?)
}

/// Whether `socket` has something to read within `longest`: poll(2), for
/// reading. PID 1 installs no signal handler, so that no wait is
/// interrupted (`EINTR`).
///
/// # Errors
///
/// Whatever the kernel said.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn readable(socket: impl AsFd, longest: Duration) -> Result<bool, io::Error> {
    let mut asked = [PollFd::new(&socket, PollFlags::IN)];
    Ok(atomos_syscall::event::poll(&mut asked, Some(&longest.into()))? > 0)
}

/// Every one of the kernel's announcements waiting on `socket`, read into
/// `buffer` and handed to `each`, until none waits or the socket ended.
///
/// # Errors
///
/// Whatever the kernel said.
pub(crate) fn queued(
    socket: impl AsFd,
    buffer: &mut [u8],
    each: impl FnMut(&Heard<'_>),
) -> Result<(), io::Error> {
    Ok(uevent::for_each_queued(socket, buffer, each)?)
}

/// One request to the device-mapper, through its control device: `request`
/// as `atomos_init::verity` writes it.
///
/// # Errors
///
/// Whatever the kernel said, or that the control device is not there -- the
/// device-mapper not loaded.
pub(crate) fn device_mapper(command: Command, request: &mut [u8]) -> Result<(), io::Error> {
    let control = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/mapper/control")?;
    Ok(atomos_syscall::device_mapper::request(
        &control, command, request,
    )?)
}

/// Make a directory the root, and put the working directory inside it:
/// `switch_root`'s order -- into the new root, the new root moved onto `/`,
/// and only then `chroot(".")` and `chdir("/")`.
///
/// A `chroot` alone leaves the initramfs as the root of the mount namespace
/// and every process on the machine chrooted below it -- and the kernel
/// refuses a user namespace to a chrooted process, which is every rootless
/// sandbox, a browser's among them, and systemd's `PrivateUsers=`.
/// `pivot_root` is not the way either: the initramfs cannot be pivoted away
/// from, so the new root is moved over it instead. A `chroot` without the
/// last `chdir` would leave the working directory outside the root, which is
/// the classic way to make one escapable.
///
/// # Errors
///
/// Whatever the kernel said.
pub(crate) fn enter_root(path: &Path) -> Result<(), io::Error> {
    atomos_syscall::process::chdir(path)?;
    atomos_syscall::mount::mount_move(".", "/")?;
    atomos_syscall::process::chroot(".")?;
    Ok(atomos_syscall::process::chdir("/")?)
}

/// Become another program, under `name` -- its `argv[0]`: `execv(3)`, by
/// an absolute path and so no search of `PATH`. Returns only if it could not be
/// started.
#[expect(
    clippy::disallowed_methods,
    reason = "the handover, atomos-init's last act: it becomes the real init by its absolute path (CONTRIBUTING.md \u{a7}3, decision 0009; ci/owners.tsv)"
)]
pub(crate) fn exec(path: &Path, name: &str) -> io::Error {
    let Ok(path) = CString::new(path.as_os_str().as_encoded_bytes()) else {
        return io::Error::other("the path contains a NUL byte");
    };
    let Ok(name) = CString::new(name) else {
        return io::Error::other("the name contains a NUL byte");
    };
    atomos_syscall::process::execv(&path, &[&name]).into()
}

/// Put the virtual consoles on the screen: the framebuffer console takes
/// every one onto the first framebuffer, `/dev/fb0`, and draws what each
/// holds -- what was written to them while none was drawn, a desktop
/// machine's whose kernel line maps them to no framebuffer
/// (`fbcon=map:9`, decision 0269), as well. Where they are drawn already,
/// the call changes nothing. What is to be said where it failed: nothing
/// where there is no framebuffer, whose consoles are a serial line's
/// alone; a line why, otherwise.
pub(crate) fn consoles_onto_the_screen() -> String {
    consoles_onto(Path::new(FRAMEBUFFER))
}

/// The first framebuffer's device, which the consoles are put on.
pub(crate) const FRAMEBUFFER: &str = "/dev/fb0";

/// A console at `path`, opened to be read and written and never made this
/// process's controlling terminal: emergency and rescue mode's unit has
/// the kernel's console for its own, and speaks on every other besides.
/// Opened blocking, as systemd opens a unit's terminal: a console that
/// holds a write holds only what is said on it, each read by a thread of
/// its own.
///
/// # Errors
///
/// Whatever the kernel said.
pub(crate) fn console(path: &Path) -> Result<std::fs::File, io::Error> {
    use atomos_syscall::fs::{Mode, OFlags};
    let console = atomos_syscall::fs::open(path, OFlags::RDWR | OFlags::NOCTTY, Mode::empty())?;
    Ok(std::fs::File::from(console))
}

/// Whether the terminal `console` is hung up -- its line gone, or a
/// pseudo-terminal's other side closed: poll(2), asked for nothing and
/// answering at once, says it unasked (`POLLHUP`), as it says a descriptor
/// in error. A read of nothing on a terminal that is not hung up is the
/// person's end of input, `Ctrl-D`, and no end of the console.
///
/// # Errors
///
/// Whatever the kernel said.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn hung_up(console: impl AsFd) -> Result<bool, io::Error> {
    let mut asked = [PollFd::new(&console, PollFlags::empty())];
    atomos_syscall::event::poll(&mut asked, Some(&Duration::ZERO.into()))?;
    let ended = PollFlags::HUP | PollFlags::ERROR | PollFlags::NVAL;
    Ok(asked
        .iter()
        .any(|polled| polled.revents().intersects(ended)))
}

/// The signals a terminal's keys send its foreground processes -- `Ctrl-C`
/// (`SIGINT`), `Ctrl-\` (`SIGQUIT`) and `Ctrl-Z` (`SIGTSTP`) -- blocked
/// for the calling thread and every thread it makes after: emergency and
/// rescue mode's unit has the kernel's console for its controlling
/// terminal (`StandardInput=tty-force`), and no key on it ends or stops
/// what the mode says. systemd's stop, `SIGTERM`, is left to end it.
///
/// # Errors
///
/// Whatever the kernel said.
pub(crate) fn keys_blocked() -> Result<(), io::Error> {
    let keys = SignalSet::empty()
        .with(Signal::INT)
        .and_then(|keys| keys.with(Signal::QUIT))
        .and_then(|keys| keys.with(Signal::TSTP))?;
    pthread_sigmask(Masking::Block, keys)?;
    Ok(())
}

/// [`consoles_onto_the_screen`], asked of the framebuffer device at
/// `path`.
pub(crate) fn consoles_onto(path: &Path) -> String {
    match map_consoles(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => format!(
            "atomos-init: the consoles could not be put on the screen: {}\n",
            atomos_error::said(&error)
        ),
        _ => String::new(),
    }
}

/// Map virtual console 1, and with it every one the framebuffer console
/// takes, to the first framebuffer, asked of the framebuffer device at
/// `path`.
fn map_consoles(path: &Path) -> Result<(), io::Error> {
    let device = std::fs::OpenOptions::new().write(true).open(path)?;
    Ok(atomos_syscall::fs::ioctl_fbioput_con2fbmap(&device, 1, 0)?)
}

/// Hand the kernel's Ctrl-Alt-Del to this process as `SIGINT`, which the
/// machine's first process ignores, rather than have the kernel restart the
/// machine at once ([`atomos_syscall::system::disable_ctrl_alt_del`]).
///
/// # Errors
///
/// Whatever the kernel said.
pub(crate) fn ctrl_alt_del_off() -> Result<(), io::Error> {
    Ok(atomos_syscall::system::disable_ctrl_alt_del()?)
}

/// Stop the machine: the processor stops and the screen keeps what was last
/// written to it.
///
/// Not a power-off. What stops a boot is a message for the person in front of
/// the machine, and a machine that switches itself off takes the message with
/// it a moment after it appeared.
pub(crate) fn halt() -> ! {
    let _refused = atomos_syscall::system::reboot(RebootCommand::Halt);
    wait_forever()
}

/// Start the machine again, what was written synced first: the firmware
/// starts systemd-boot, which counts a try of the entry on trial off and
/// starts the next.
pub(crate) fn restart() -> ! {
    atomos_syscall::system::sync();
    let _refused = atomos_syscall::system::reboot(RebootCommand::Restart);
    wait_forever()
}

/// Only reached if the kernel refused, and PID 1 may not end: an init that
/// exits is a kernel panic, which scrolls the message away. So it waits,
/// without spending the processor on it.
fn wait_forever() -> ! {
    loop {
        #[expect(
            clippy::disallowed_methods,
            reason = "PID 1, refused its restart, may not end and has nothing left to wait for: \
                      it waits an hour at a time, the processor spent on nothing"
        )]
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod tests {
    //! What PID 1 asks of the kernel, where a test may ask it too: the
    //! refusals that come back as errors rather than as anything worse.
    //! The calls that change the machine -- mounting, loading a driver,
    //! changing root, halting -- are atomos-syscall's to hold to the
    //! kernel, in namespaces of its tests' own and under QEMU.

    use std::path::Path;

    /// Verifies: REQ-BOOT-182. Technique: state transition of the socket
    /// waited on, nothing to read then something. Oracle: poll(2)'s
    /// `POLLIN` -- readable once a byte waits, not before, and asked for no
    /// longer than nothing.
    #[test]
    fn a_socket_is_readable_once_something_waits_on_it() {
        use std::io::Write as _;
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        assert!(!super::readable(&reader, std::time::Duration::ZERO).expect("polled"));
        writer.write_all(b"x").expect("written");
        assert!(super::readable(&reader, std::time::Duration::ZERO).expect("polled"));
    }

    /// Verifies: REQ-BOOT-229. Technique: state transition of the
    /// console's other end, open then closed. Oracle: poll(2)'s `POLLHUP`,
    /// which it answers unasked once the other end is gone -- Enter is
    /// waited for on the console while it is there, and no longer.
    #[test]
    fn a_console_whose_other_end_is_gone_is_hung_up() {
        let (reader, writer) = std::io::pipe().expect("a pipe");
        assert!(!super::hung_up(&reader).expect("polled"));
        drop(writer);
        assert!(super::hung_up(&reader).expect("polled"));
        // A descriptor in error (`POLLERR`) is ended too: a pipe's writing
        // end whose reader is gone.
        let (reader, writer) = std::io::pipe().expect("a pipe");
        assert!(!super::hung_up(&writer).expect("polled"));
        drop(reader);
        assert!(super::hung_up(&writer).expect("polled"));
    }

    #[test]
    fn the_consoles_are_mapped_only_through_a_framebuffer_device() {
        // No framebuffer: nothing to map, and nothing to say.
        assert_eq!(super::consoles_onto(Path::new("/nonexistent/fb0")), "");
        // A device that is none: said, with the kernel's answer.
        let said = super::consoles_onto(Path::new("/dev/null"));
        assert!(
            said.starts_with("atomos-init: the consoles could not be put on the screen: ")
                && said.ends_with("(os error 25)\n"),
            "{said}"
        );
    }

    #[test]
    fn a_string_with_a_nul_in_it_never_reaches_a_syscall() {
        // One with a NUL inside it would be cut short where the caller did
        // not mean it to end. Refused as input, before the call: not the
        // kernel's refusal of an unprivileged mount, which any error at all
        // would have passed for.
        for refused in [
            super::mount("proc\0x", Path::new("/proc"), "proc", ""),
            super::mount("proc", Path::new("/pr\0oc"), "proc", ""),
            super::mount("proc", Path::new("/proc"), "pr\0oc", ""),
            super::mount("proc", Path::new("/proc"), "proc", "a\0b"),
        ] {
            let error = refused.expect_err("a NUL in it");
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::InvalidInput,
                "{}",
                atomos_error::said(&error)
            );
        }
        let error = super::exec(Path::new("/sbin/in\0it"), "init");
        assert!(
            error.to_string().contains("NUL"),
            "{}",
            atomos_error::said(&error)
        );
        let error = super::exec(Path::new("/bin/sh"), "s\0h");
        assert!(
            error.to_string().contains("NUL"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(super::enter_root(Path::new("/mnt/mer\0ged")).is_err());
    }

    #[test]
    fn a_program_that_is_not_there_is_not_become() {
        let error = super::exec(Path::new("/nonexistent/atomos-init"), "init");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn a_root_that_is_not_there_is_entered_no_further_than_the_first_step() {
        // The first call is a chdir: if it fails, nothing is moved and nothing
        // is chrooted, and the process is where it was.
        let here = std::env::current_dir().expect("a working directory");
        assert!(super::enter_root(Path::new("/nonexistent/atomos-merged")).is_err());
        assert_eq!(std::env::current_dir().expect("still one"), here);
    }

    #[test]
    fn a_module_the_kernel_will_not_take_comes_back_as_the_kernel_s_error_number() {
        // /dev/null is open but no module, and the call is the kernel's to
        // refuse -- without CAP_SYS_MODULE, which no test has: its own
        // number, which tells hardware the machine lacks from a refusal.
        let error = super::load_module(Path::new("/dev/null")).expect_err("no module");
        assert_eq!(
            error.raw_os_error(),
            Some(atomos_syscall_process::Errno::PERM.raw_os_error()),
            "{}",
            atomos_error::said(&error)
        );
        let compressed =
            super::load_module(Path::new("/nonexistent/module.ko.xz")).expect_err("not there");
        assert_eq!(compressed.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn the_device_mapper_s_header_is_the_one_atomos_init_writes() {
        // atomos-syscall makes no request whose header says a length beyond
        // its buffer, and reads the header as atomos_init::verity writes it.
        assert_eq!(
            atomos_init::verity::HEADER,
            atomos_syscall::device_mapper::HEADER
        );
    }
}
