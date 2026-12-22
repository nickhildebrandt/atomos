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
use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_syscall::device_mapper::Command;
use atomos_syscall::mount::{MountFlags, UnmountFlags};
use atomos_syscall::net::{AddressFamily, SocketAddrAlg, SocketType};
use atomos_syscall::system::{ModuleFlags, RebootCommand};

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
) -> io::Result<()> {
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
) -> io::Result<()> {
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
) -> io::Result<()> {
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
pub(crate) fn mount_readonly(source: &str, target: &Path, filesystem: &str) -> io::Result<()> {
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
pub(crate) fn unmount(target: &Path) -> io::Result<()> {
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
pub(crate) fn move_mount(from: &Path, to: &Path) -> io::Result<()> {
    Ok(atomos_syscall::mount::mount_move(from, to)?)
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
/// Whatever the kernel said, with the file named.
pub(crate) fn load_module(path: &Path) -> io::Result<()> {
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
    atomos_syscall::system::finit_module(&file, c"", flags).map_err(|error| {
        let error = io::Error::from(error);
        io::Error::new(
            error.kind(),
            format!("{}: {}", path.display(), atomos_error::said(&error)),
        )
    })
}

/// The SHA-256 of `bytes`, as the kernel takes it: its crypto API's hash
/// socket (`algif_hash`), the one SHA-256 PID 1 has -- it links the C
/// library alone (decision 0039), and the kernel's is the digest dm-verity
/// holds the system to besides.
///
/// # Errors
///
/// Whatever the kernel said: no such hash, or a socket it would not make.
pub(crate) fn sha256(bytes: &[u8]) -> io::Result<[u8; 32]> {
    use std::io::{Read as _, Write as _};
    let mut socket = std::fs::File::from(hasher("sha256")?);
    // One write, told nothing more follows, is hashed whole and finished.
    // Were the kernel to take part of it, the rest would start a hash of
    // its own: a digest that names no slot, never one that names the wrong
    // one.
    socket.write_all(bytes)?;
    let mut digest = [0u8; 32];
    socket.read_exact(&mut digest)?;
    Ok(digest)
}

/// A socket of the kernel's crypto API, `AF_ALG`, bound to the hash `name`,
/// and the one it accepts to take data on.
fn hasher(name: &str) -> io::Result<std::os::fd::OwnedFd> {
    let socket = atomos_syscall::net::socket(AddressFamily::ALG, SocketType::SEQPACKET, None)?;
    atomos_syscall::net::bind(&socket, &SocketAddrAlg::new("hash", name)?)?;
    Ok(atomos_syscall::net::accept(&socket)?)
}

/// One request to the device-mapper, through its control device: `request`
/// as `atomos_init::verity` writes it.
///
/// # Errors
///
/// Whatever the kernel said, or that the control device is not there -- the
/// device-mapper not loaded.
pub(crate) fn device_mapper(command: Command, request: &mut [u8]) -> io::Result<()> {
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
pub(crate) fn enter_root(path: &Path) -> io::Result<()> {
    atomos_syscall::process::chdir(path)?;
    atomos_syscall::mount::mount_move(".", "/")?;
    atomos_syscall::process::chroot(".")?;
    Ok(atomos_syscall::process::chdir("/")?)
}

/// Become another program, under `name` -- its `argv[0]`, which a program
/// such as busybox reads to know what it is to be: `execv(3)`, by an
/// absolute path and so no search of `PATH`. Returns only if it could not be
/// started.
pub(crate) fn exec(path: &Path, name: &str) -> io::Error {
    let Ok(path) = CString::new(path.as_os_str().as_encoded_bytes()) else {
        return io::Error::other("the path contains a NUL byte");
    };
    let Ok(name) = CString::new(name) else {
        return io::Error::other("the name contains a NUL byte");
    };
    atomos_syscall::process::execv(&path, &[&name]).into()
}

/// Make the console this process's standard input, output and error.
///
/// The kernel hands PID 1 the console only when the initramfs carries a
/// `/dev/console` to open; without it, the three are not open at all, and a
/// program started from here reads nothing and writes nowhere.
///
/// # Errors
///
/// Whatever opening the console or the kernel said.
pub(crate) fn console_as_standard_streams() -> io::Result<()> {
    as_standard_streams(Path::new("/dev/console"))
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
fn map_consoles(path: &Path) -> io::Result<()> {
    let device = std::fs::OpenOptions::new().write(true).open(path)?;
    Ok(atomos_syscall::fs::ioctl_fbioput_con2fbmap(&device, 1, 0)?)
}

/// Make the file at `path` this process's standard input, output and
/// error: opened, copied onto all three, and kept open where it opened as
/// one of them -- a process started with none of them open gets 0, 1 or 2
/// for the first file it opens -- so that closing it never closes a stream.
fn as_standard_streams(path: &Path) -> io::Result<()> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    Ok(atomos_syscall::io::as_standard_streams(OwnedFd::from(
        file,
    ))?)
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
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod tests {
    //! What PID 1 asks of the kernel, where a test may ask it too: the hash
    //! it reads the machine's ID with, and the refusals that come back as
    //! errors rather than as anything worse. The calls that change the
    //! machine -- mounting, loading a driver, changing root, halting -- are
    //! atomos-syscall's to hold to the kernel, in namespaces of its tests'
    //! own and under QEMU.

    use std::path::Path;

    #[test]
    fn the_kernel_s_sha256_is_sha256_of_all_it_is_written() {
        // FIPS 180-2's examples: one block, and a million bytes -- more than
        // the kernel hashes in one step -- in one write.
        let abc = hex::decode("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            .expect("hexadecimal");
        assert_eq!(super::sha256(b"abc").expect("hashed").to_vec(), abc);
        let million =
            hex::decode("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")
                .expect("hexadecimal");
        assert_eq!(
            super::sha256(&vec![b'a'; 1_000_000])
                .expect("hashed")
                .to_vec(),
            million
        );
        // A hash the kernel has not, refused before anything is sent.
        let refused = super::hasher("no such hash").expect_err("unknown");
        assert!(
            refused.raw_os_error().is_some(),
            "{}",
            atomos_error::said(&refused)
        );
        let long = super::hasher(&"x".repeat(64)).expect_err("too long a name");
        assert_eq!(
            long.raw_os_error(),
            Some(atomos_syscall_process::Errno::NAMETOOLONG.raw_os_error())
        );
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
    fn a_module_the_kernel_will_not_take_comes_back_as_an_error_naming_it() {
        // /dev/null is open but no module, and the call is the kernel's to
        // refuse -- without CAP_SYS_MODULE first of all.
        let error = super::load_module(Path::new("/dev/null")).expect_err("no module");
        assert!(
            error.to_string().starts_with("/dev/null: "),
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

    /// The variable that makes the test below the started process: it names
    /// the file it makes its streams.
    const STARTED_WITH_NO_STREAMS: &str = "ATOMOS_INIT_TEST_STARTED_WITH_NO_STREAMS";

    #[test]
    fn a_process_started_with_no_standard_streams_gets_all_three_as_the_console() {
        use std::io::Write as _;
        // As the started process: none of 0 to 2 open when it began -- the
        // standard library put /dev/null there before main, as it does --
        // and every one of them the console now.
        if let Some(console) = std::env::var_os(STARTED_WITH_NO_STREAMS) {
            super::as_standard_streams(Path::new(&console)).expect("the streams made");
            let console = atomos_syscall::fs::stat(&console).expect("the console");
            for stream in 0..=2 {
                let is = std::fs::metadata(format!("/proc/self/fd/{stream}")).expect("open");
                assert_eq!(std::os::unix::fs::MetadataExt::ino(&is), console.st_ino);
            }
            writeln!(std::io::stdout(), "out").expect("written");
            writeln!(std::io::stderr(), "error").expect("written");
            return;
        }
        // PID 1 is started so where the initramfs has no console: the shell
        // closes all three before it becomes this test binary, this test
        // alone.
        let directory = tempfile::tempdir().expect("a directory");
        let console = directory.path().join("console");
        std::fs::write(&console, b"").expect("made");
        let test = std::env::current_exe().expect("this test binary");
        let status = atomos_testkit::run::command("/bin/sh")
            .arg("-c")
            .arg(r#"exec 0<&- 1>&- 2>&-; exec "$0" --exact "$1" --test-threads=1 --quiet"#)
            .arg(&test)
            .arg("sys::tests::a_process_started_with_no_standard_streams_gets_all_three_as_the_console")
            .env(STARTED_WITH_NO_STREAMS, &console)
            .status()
            .expect("started");
        let said = std::fs::read_to_string(&console).expect("read");
        assert!(status.success(), "{status}: {said}");
        assert!(said.contains("out\nerror\n"), "{said}");
    }
}
