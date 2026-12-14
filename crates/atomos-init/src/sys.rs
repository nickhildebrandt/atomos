// SPDX-License-Identifier: Apache-2.0

//! The syscalls, and the only place in the project that may say `unsafe`.
//!
//! §15's first granted exception, and the whole of it. Everything here is a
//! thin wrapper: it converts arguments, makes one call, and turns a negative
//! return into an [`io::Error`]. There is no logic, because logic in here
//! would be logic nobody can test without booting a machine — the decisions
//! live in [`crate::boot`], which is pure.
//!
//! Each `unsafe` states what makes it sound. The pattern is the same
//! throughout and is stated once here so that each site can say only what is
//! particular to it: **every pointer handed to a syscall points at a
//! `CString` that outlives the call**, which is what `as_ptr` requires and
//! what a `CString` built in the same function guarantees.

// The one place the project lifts the lint, and the reason §3 names this file.
#[expect(
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    reason = "the one `allow(unsafe_code)` of CONTRIBUTING section 3, worded as it words it and as its CI stage counts it"
)]
#[allow(unsafe_code)] // §15.1: the syscall module, and nothing beyond it.
mod raw {
    use std::ffi::CString;
    use std::io;
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::path::Path;

    /// Turn a syscall's return value into a result.
    fn checked(returned: libc::c_int) -> io::Result<()> {
        if returned < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// A path as the C library wants it.
    fn c_path(path: &Path) -> io::Result<CString> {
        CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} contains a NUL byte", path.display()),
            )
        })
    }

    /// `mount(2)`.
    ///
    /// `data` is the filesystem-specific option string — what `mount -o`
    /// passes through.
    pub(super) fn mount(
        source: &str,
        target: &Path,
        filesystem: &str,
        flags: libc::c_ulong,
        data: &str,
    ) -> io::Result<()> {
        let (source, filesystem) = (CString::new(source)?, CString::new(filesystem)?);
        let (target, data) = (c_path(target)?, CString::new(data)?);
        // SAFETY: four NUL-terminated strings that outlive the call, and a
        // flags word the kernel validates. mount(2) reads the strings and
        // writes nothing back.
        checked(unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                filesystem.as_ptr(),
                flags,
                data.as_ptr().cast(),
            )
        })
    }

    /// `umount2(2)`, with no flags: the filesystem is written out and let go,
    /// or the call fails while something still uses it.
    pub(super) fn unmount(target: &Path) -> io::Result<()> {
        let target = c_path(target)?;
        // SAFETY: one NUL-terminated string that outlives the call, which
        // umount2(2) only reads.
        checked(unsafe { libc::umount2(target.as_ptr(), 0) })
    }

    /// `finit_module(2)`: load a kernel module from an open file.
    ///
    /// The file descriptor form rather than `init_module(2)` so the kernel
    /// reads the module itself — which is also what lets it decompress one,
    /// with the flag below.
    pub(super) fn load_module(file: &OwnedFd, flags: libc::c_int) -> io::Result<()> {
        let parameters = CString::new("")?;
        // SAFETY: a descriptor this function borrows for the duration of the
        // call, and an empty NUL-terminated parameter string that outlives it.
        let returned = unsafe {
            libc::syscall(
                libc::SYS_finit_module,
                file.as_raw_fd(),
                parameters.as_ptr(),
                flags,
            )
        };
        checked(libc::c_int::try_from(returned).unwrap_or(-1))
    }

    /// A socket of the kernel's crypto API, `AF_ALG`, bound to the hash
    /// `name`, and the one it accepts to take data on: `socket(2)`,
    /// `bind(2)` and `accept(2)`.
    pub(super) fn hasher(name: &str) -> io::Result<OwnedFd> {
        use std::os::fd::FromRawFd as _;
        // SAFETY: socket(2) takes no pointer; a descriptor it returns is
        // owned here from the moment it is checked.
        let socket = unsafe { libc::socket(libc::AF_ALG, libc::SOCK_SEQPACKET, 0) };
        checked(socket)?;
        // SAFETY: just returned by socket(2), checked, and owned by nothing else.
        let socket = unsafe { OwnedFd::from_raw_fd(socket) };
        // SAFETY: an all-zero sockaddr_alg is a valid value of the type.
        let mut address: libc::sockaddr_alg = unsafe { std::mem::zeroed() };
        address.salg_family = libc::sa_family_t::try_from(libc::AF_ALG).unwrap_or(0);
        for (to, from) in address.salg_type.iter_mut().zip(b"hash") {
            *to = *from;
        }
        let name = name.as_bytes();
        if name.len() >= address.salg_name.len() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        for (to, from) in address.salg_name.iter_mut().zip(name) {
            *to = *from;
        }
        let length = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_alg>())
            .unwrap_or(libc::socklen_t::MAX);
        // SAFETY: a pointer to a sockaddr_alg that lives on this frame for the
        // call, and its size; bind(2) only reads it.
        checked(unsafe {
            libc::bind(
                socket.as_raw_fd(),
                std::ptr::from_ref(&address).cast(),
                length,
            )
        })?;
        // SAFETY: a descriptor borrowed for the call; no address is asked
        // back, so both pointers are null, as accept(2) allows.
        let accepted = unsafe {
            libc::accept(
                socket.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        checked(accepted)?;
        // SAFETY: just returned by accept(2), checked, and owned by nothing else.
        Ok(unsafe { OwnedFd::from_raw_fd(accepted) })
    }

    /// `ioctl(2)` with a request the kernel reads and answers in place: the
    /// device-mapper's.
    pub(super) fn ioctl_request(
        file: &OwnedFd,
        request: super::IoctlRequest,
        buffer: &mut [u8],
    ) -> io::Result<()> {
        // SAFETY: a descriptor borrowed for the call and a buffer borrowed
        // mutably for it. A device-mapper request says its own length in its
        // header, which `atomos_init::verity` sets to the buffer's: the
        // kernel reads and writes no further than that.
        let returned = unsafe { libc::ioctl(file.as_raw_fd(), request, buffer.as_mut_ptr()) };
        if returned < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `switch_root`'s order: into the new root, the new root moved onto `/`,
    /// and only then `chroot(".")` and `chdir("/")`.
    ///
    /// A `chroot` alone leaves the initramfs as the root of the mount
    /// namespace and every process on the machine chrooted below it — and the
    /// kernel refuses a user namespace to a chrooted process, which is every
    /// rootless sandbox, a browser's among them, and systemd's
    /// `PrivateUsers=`. `pivot_root` is not the way either: the initramfs
    /// cannot be pivoted away from, so the new root is moved over it instead.
    /// A `chroot` without the last `chdir` would leave the working directory
    /// outside the root, which is the classic way to make one escapable.
    pub(super) fn enter_root(path: &Path) -> io::Result<()> {
        let path = c_path(path)?;
        let (here, root) = (CString::new(".")?, CString::new("/")?);
        // SAFETY: a NUL-terminated path that outlives the call.
        checked(unsafe { libc::chdir(path.as_ptr()) })?;
        // SAFETY: two NUL-terminated literals that outlive the call; a move
        // takes no filesystem type and no data, and the kernel reads neither.
        checked(unsafe {
            libc::mount(
                here.as_ptr(),
                root.as_ptr(),
                std::ptr::null(),
                libc::MS_MOVE,
                std::ptr::null(),
            )
        })?;
        // SAFETY: the same literal, now naming the root that was moved here.
        checked(unsafe { libc::chroot(here.as_ptr()) })?;
        // SAFETY: a literal that cannot fail to be a directory once the
        // chroot above has succeeded.
        checked(unsafe { libc::chdir(root.as_ptr()) })
    }

    /// `execv(3)`. Returns only on failure; on success this process becomes
    /// the program.
    pub(super) fn exec(path: &Path, name: &str) -> io::Error {
        let Ok(path) = c_path(path) else {
            return io::Error::other("the path contains a NUL byte");
        };
        let Ok(name) = CString::new(name) else {
            return io::Error::other("the name contains a NUL byte");
        };
        let argv = [name.as_ptr(), std::ptr::null()];
        // SAFETY: an argument vector of one NUL-terminated string and a null
        // terminator, all outliving the call. execv either replaces this
        // process or returns, and the pointers are untouched afterwards.
        unsafe { libc::execv(path.as_ptr(), argv.as_ptr()) };
        io::Error::last_os_error()
    }

    /// `dup2(2)` of one open descriptor onto standard input, output and error.
    pub(super) fn as_standard_streams(fd: &OwnedFd) -> io::Result<()> {
        for stream in 0..=2 {
            // SAFETY: two descriptor numbers, the first open and owned for the
            // whole call; dup2(2) touches no memory of ours.
            checked(unsafe { libc::dup2(fd.as_raw_fd(), stream) })?;
        }
        Ok(())
    }

    /// `reboot(2)`, to start the machine again, what was written synced
    /// first: the firmware starts systemd-boot, which counts a try of the
    /// entry on trial off and starts the next.
    pub(super) fn restart() -> ! {
        // SAFETY: no arguments; sync(2) only flushes the kernel's buffers.
        unsafe { libc::sync() };
        // SAFETY: a constant the kernel recognises, with no arguments to get
        // wrong.
        unsafe { libc::reboot(libc::RB_AUTOBOOT) };
        // As for a halt the kernel refused: PID 1 may not end.
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }

    /// `reboot(2)`, to halt: the processor stops and the screen keeps what
    /// was last written to it.
    ///
    /// Not a power-off. What stops a boot is a message for the person in front
    /// of the machine, and a machine that switches itself off takes the message
    /// with it a moment after it appeared.
    pub(super) fn halt() -> ! {
        // SAFETY: a constant the kernel recognises, with no arguments to get
        // wrong.
        unsafe { libc::reboot(libc::RB_HALT_SYSTEM) };
        // Only reached if the kernel refused, and PID 1 may not end: an init
        // that exits is a kernel panic, which scrolls the message away. So it
        // waits, without spending the processor on it.
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
}

use std::ffi::OsStr;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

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
    raw::mount(source, target, filesystem, 0, options)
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
        Pseudo::Inert => (libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, ""),
        Pseudo::Devices => (libc::MS_NOSUID | libc::MS_STRICTATIME, "mode=0755"),
        Pseudo::Run => (
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_STRICTATIME,
            "mode=0755,size=20%,nr_inodes=800k",
        ),
    };
    raw::mount(source, target, filesystem, flags, data)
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
    raw::mount(
        source,
        target,
        filesystem,
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        options,
    )
}

/// Mount something read-only.
///
/// # Errors
///
/// Whatever the kernel said.
pub(crate) fn mount_readonly(source: &str, target: &Path, filesystem: &str) -> io::Result<()> {
    raw::mount(source, target, filesystem, libc::MS_RDONLY, "")
}

/// Unmount a filesystem, writing out what it holds.
///
/// # Errors
///
/// Whatever the kernel said: busy, or not mounted.
pub(crate) fn unmount(target: &Path) -> io::Result<()> {
    raw::unmount(target)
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
    let from = from.to_string_lossy().into_owned();
    raw::mount(&from, to, "", libc::MS_MOVE, "")
}

/// How `ioctl`'s request argument is declared by the C library the init is
/// linked against: glibc's `unsigned long` for the build that ships (decision
/// 0039), musl's `int` for one built against musl -- as `libc` declares it for
/// each, so that the init compiles against either.
type IoctlRequest = libc::Ioctl;

/// The flag that tells `finit_module` the file is compressed.
///
/// Whether the kernel can act on it depends on `CONFIG_MODULE_DECOMPRESS`. A
/// kernel without it refuses the flag, which is a clearer failure than handing
/// it a compressed file it will read as corrupt.
const MODULE_COMPRESSED: libc::c_int = 4;

/// Load a kernel module.
///
/// The compressed flag is set from the file's name, because that is the only
/// thing that says so — a module is a module whatever it is wrapped in.
///
/// # Errors
///
/// Whatever the kernel said, with the file named.
pub(crate) fn load_module(path: &Path) -> io::Result<()> {
    let file = OwnedFd::from(std::fs::File::open(path)?);
    let compressed = matches!(
        path.extension().and_then(OsStr::to_str),
        Some("xz" | "gz" | "zst")
    );
    let flags = if compressed { MODULE_COMPRESSED } else { 0 };
    raw::load_module(&file, flags).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("{}: {}", path.display(), atomos_journal::said(&error)),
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
    let mut socket = std::fs::File::from(raw::hasher("sha256")?);
    // One write, told nothing more follows, is hashed whole and finished.
    // Were the kernel to take part of it, the rest would start a hash of
    // its own: a digest that names no slot, never one that names the wrong
    // one.
    socket.write_all(bytes)?;
    let mut digest = [0u8; 32];
    socket.read_exact(&mut digest)?;
    Ok(digest)
}

/// `DM_DEV_CREATE`: a device of the device-mapper, by its name.
pub(crate) const DM_DEV_CREATE: IoctlRequest = 0xC138_FD03;

/// `DM_DEV_SUSPEND`: suspend a device, or -- without the flag -- make its
/// loaded table live.
pub(crate) const DM_DEV_SUSPEND: IoctlRequest = 0xC138_FD06;

/// `DM_TABLE_LOAD`: load a device's table.
pub(crate) const DM_TABLE_LOAD: IoctlRequest = 0xC138_FD09;

/// One request to the device-mapper, through its control device: `request`
/// as `atomos_init::verity` writes it.
///
/// # Errors
///
/// Whatever the kernel said, or that the control device is not there -- the
/// device-mapper not loaded.
pub(crate) fn device_mapper(kind: IoctlRequest, request: &mut [u8]) -> io::Result<()> {
    let control = OwnedFd::from(
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/mapper/control")?,
    );
    raw::ioctl_request(&control, kind, request)
}

/// Make a directory the root, and put the working directory inside it.
///
/// # Errors
///
/// Whatever the kernel said.
pub(crate) fn enter_root(path: &Path) -> io::Result<()> {
    raw::enter_root(path)
}

/// Become another program, under `name` -- its `argv[0]`, which a program
/// such as busybox reads to know what it is to be. Returns only if it could
/// not be started.
pub(crate) fn exec(path: &Path, name: &str) -> io::Error {
    raw::exec(path, name)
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
    let console = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/console")?;
    raw::as_standard_streams(&OwnedFd::from(console))
}

/// Stop the machine.
pub(crate) fn halt() -> ! {
    raw::halt()
}

/// Start the machine again.
pub(crate) fn restart() -> ! {
    raw::restart()
}

#[cfg(test)]
mod tests {
    //! The preconditions every `unsafe` above rests on, each pinned by a test
    //! that fails if it stops holding (§3). The calls that change the machine
    //! -- mounting, loading a driver, changing root, halting -- are not made
    //! here; what is shown is that each one refuses what would break its
    //! precondition before the call, or comes back as an error rather than
    //! anything worse when the kernel refuses.

    use std::os::fd::OwnedFd;
    use std::path::Path;

    use super::raw;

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
        let refused = raw::hasher("no such hash").expect_err("unknown");
        assert!(
            refused.raw_os_error().is_some(),
            "{}",
            atomos_journal::said(&refused)
        );
        let long = raw::hasher(&"x".repeat(64)).expect_err("too long a name");
        assert_eq!(long.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_string_with_a_nul_in_it_never_reaches_a_syscall() {
        // Every pointer handed over is a C string's: one with a NUL inside it
        // would be cut short where the caller did not mean it to end.
        // Refused as input, before the call: not the kernel's refusal of an
        // unprivileged mount, which any error at all would have passed for.
        for refused in [
            raw::mount("proc\0x", Path::new("/proc"), "proc", 0, ""),
            raw::mount("proc", Path::new("/pr\0oc"), "proc", 0, ""),
            raw::mount("proc", Path::new("/proc"), "pr\0oc", 0, ""),
            raw::mount("proc", Path::new("/proc"), "proc", 0, "a\0b"),
        ] {
            let error = refused.expect_err("a NUL in it");
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::InvalidInput,
                "{}",
                atomos_journal::said(&error)
            );
        }
        let error = raw::exec(Path::new("/sbin/in\0it"), "init");
        assert!(
            error.to_string().contains("NUL"),
            "{}",
            atomos_journal::said(&error)
        );
        let error = raw::exec(Path::new("/bin/sh"), "s\0h");
        assert!(
            error.to_string().contains("NUL"),
            "{}",
            atomos_journal::said(&error)
        );
        assert!(raw::enter_root(Path::new("/mnt/mer\0ged")).is_err());
    }

    #[test]
    fn a_root_that_is_not_there_is_entered_no_further_than_the_first_step() {
        // The first call is a chdir: if it fails, nothing is moved and nothing
        // is chrooted, and the process is where it was.
        let here = std::env::current_dir().expect("a working directory");
        assert!(raw::enter_root(Path::new("/nonexistent/atomos-merged")).is_err());
        assert_eq!(std::env::current_dir().expect("still one"), here);
    }

    #[test]
    fn a_descriptor_the_kernel_will_not_take_comes_back_as_an_error() {
        // The calls borrow an open descriptor for their length; one that is
        // open but not what the call wants is the kernel's to refuse, and the
        // refusal arrives as an error.
        let null = OwnedFd::from(std::fs::File::open("/dev/null").expect("/dev/null"));
        assert!(raw::load_module(&null, 0).is_err());
    }
}
