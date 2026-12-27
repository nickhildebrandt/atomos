// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/io/errno.rs`, `src/io/errno.rs`; only
//! the numbers atomos tells apart.
//!
//! The error number a call failed with, errno(3).

use std::io;

/// The error number a system call failed with, as errno(3) names it: one
/// of 1 to [`Errno::MAX`], never nought, which errno(3) says no call sets.
///
/// Its constants are errno(3)'s names without the leading `E`; one is here
/// when a caller or this crate tells it apart from the others. It becomes a
/// [`std::io::Error`] by `From`, which keeps the number. Debugged, it says
/// its name, its number and the C library's message: `EACCES (13):
/// Permission denied`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{}", io::Error::from_raw_os_error(self.0))]
pub struct Errno(i32);

impl Errno {
    /// `EACCES`: permission denied.
    pub const ACCESS: Self = Self(libc::EACCES);
    /// `EADDRINUSE`: the address is in use: a socket is bound there already.
    pub const ADDRINUSE: Self = Self(libc::EADDRINUSE);
    /// `EADDRNOTAVAIL`: the address is none of this machine's.
    pub const ADDRNOTAVAIL: Self = Self(libc::EADDRNOTAVAIL);
    /// `EAFNOSUPPORT`: an address family the kernel has no protocol for.
    pub const AFNOSUPPORT: Self = Self(libc::EAFNOSUPPORT);
    /// `EAGAIN`: nothing now; try again.
    pub const AGAIN: Self = Self(libc::EAGAIN);
    /// `EBADF`: not an open descriptor, or not open for this.
    pub const BADF: Self = Self(libc::EBADF);
    /// `EBADFD`: the descriptor is in a state that does not allow this.
    pub const BADFD: Self = Self(libc::EBADFD);
    /// `EBUSY`: the resource is in use.
    pub const BUSY: Self = Self(libc::EBUSY);
    /// `ECANCELED`: what was waited for was called off -- a timer's wall
    /// clock set.
    pub const CANCELED: Self = Self(libc::ECANCELED);
    /// `ECHILD`: no child of this process to wait for -- not one, or one
    /// already waited for.
    pub const CHILD: Self = Self(libc::ECHILD);
    /// `ECONNABORTED`: a connection ended before it was accepted.
    pub const CONNABORTED: Self = Self(libc::ECONNABORTED);
    /// `ECONNREFUSED`: nobody receives at the address -- a datagram
    /// socket's peer closed, said to the first send after -- or, for the
    /// kernel's audit, a request from outside the first user namespace.
    pub const CONNREFUSED: Self = Self(libc::ECONNREFUSED);
    /// `ECONNRESET`: the other end closed the connection with what was
    /// sent to it unread.
    pub const CONNRESET: Self = Self(libc::ECONNRESET);
    /// `EDQUOT`: the user's quota of the file system is spent -- also
    /// what a write-back answers that found no room.
    pub const DQUOT: Self = Self(libc::EDQUOT);
    /// `EEXIST`: the name is taken.
    pub const EXIST: Self = Self(libc::EEXIST);
    /// `EFAULT`: an address was not the process's to use -- or, where the
    /// kernel writes a page of secret memory first, a page it refused to
    /// make.
    pub const FAULT: Self = Self(libc::EFAULT);
    /// `EHOSTDOWN`: the host is down -- a connection's network failed
    /// before it was accepted.
    pub const HOSTDOWN: Self = Self(libc::EHOSTDOWN);
    /// `EHOSTUNREACH`: no route to the host -- a connection's network
    /// failed before it was accepted.
    pub const HOSTUNREACH: Self = Self(libc::EHOSTUNREACH);
    /// `EILSEQ`: a character the locale cannot write -- a C library's log
    /// line formatted with a wide character outside it (`vsnprintf(3)`).
    pub const ILSEQ: Self = Self(libc::EILSEQ);
    /// `EINPROGRESS`: a connection begun on a socket that does not wait,
    /// whose end its error says once it is writable.
    pub const INPROGRESS: Self = Self(libc::EINPROGRESS);
    /// `EINTR`: a signal interrupted the call.
    pub const INTR: Self = Self(libc::EINTR);
    /// `EINVAL`: an argument the call does not take.
    pub const INVAL: Self = Self(libc::EINVAL);
    /// `EIO`: the device failed.
    pub const IO: Self = Self(libc::EIO);
    /// `EISDIR`: a directory where a file was to be opened for writing or
    /// made -- a name that ends in a slash, given to `O_CREAT` -- or a flag
    /// an old kernel does not know.
    pub const ISDIR: Self = Self(libc::EISDIR);
    /// `ELOOP`: a symbolic link where none was to be followed, or too many.
    pub const LOOP: Self = Self(libc::ELOOP);
    /// `EMFILE`: the process has as many descriptors open as it may.
    pub const MFILE: Self = Self(libc::EMFILE);
    /// `ENAMETOOLONG`: a name longer than the call takes.
    pub const NAMETOOLONG: Self = Self(libc::ENAMETOOLONG);
    /// `ENETDOWN`: the card is down.
    pub const NETDOWN: Self = Self(libc::ENETDOWN);
    /// `ENETUNREACH`: no route to the network asked for.
    pub const NETUNREACH: Self = Self(libc::ENETUNREACH);
    /// `ENFILE`: the system has as many files open as it may.
    pub const NFILE: Self = Self(libc::ENFILE);
    /// `ENOBUFS`: the kernel's buffer for the socket ran over.
    pub const NOBUFS: Self = Self(libc::ENOBUFS);
    /// `ENODATA`: no such extended attribute.
    pub const NODATA: Self = Self(libc::ENODATA);
    /// `ENODEV`: no such device.
    pub const NODEV: Self = Self(libc::ENODEV);
    /// `ENOENT`: no such file or directory.
    pub const NOENT: Self = Self(libc::ENOENT);
    /// `ENOMEM`: the kernel has no memory for it.
    pub const NOMEM: Self = Self(libc::ENOMEM);
    /// `ENOMSG`: no message of the kind asked for.
    pub const NOMSG: Self = Self(libc::ENOMSG);
    /// `ENONET`: the machine is not on the network -- a connection's
    /// network failed before it was accepted.
    pub const NONET: Self = Self(libc::ENONET);
    /// `ENOPROTOOPT`: the protocol has no such option.
    pub const NOPROTOOPT: Self = Self(libc::ENOPROTOOPT);
    /// `ENOSPC`: no space left; for a mode set or a page flip, a
    /// framebuffer smaller than the mode.
    pub const NOSPC: Self = Self(libc::ENOSPC);
    /// `ENOSYS`: the kernel has no such call.
    pub const NOSYS: Self = Self(libc::ENOSYS);
    /// `ENOTCONN`: the socket is not connected -- a datagram socket whose
    /// peer closed, to every send after the first.
    pub const NOTCONN: Self = Self(libc::ENOTCONN);
    /// `ENOTDIR`: not a directory.
    pub const NOTDIR: Self = Self(libc::ENOTDIR);
    /// `ENOTEMPTY`: the directory is not empty.
    pub const NOTEMPTY: Self = Self(libc::ENOTEMPTY);
    /// `ENOTSOCK`: the descriptor is no socket.
    pub const NOTSOCK: Self = Self(libc::ENOTSOCK);
    /// `ENOTTY`: a request the file is not a device for.
    pub const NOTTY: Self = Self(libc::ENOTTY);
    /// `ENXIO`: no such device or address; past the last data, for a seek.
    pub const NXIO: Self = Self(libc::ENXIO);
    /// `EOPNOTSUPP`: not supported here.
    pub const OPNOTSUPP: Self = Self(libc::EOPNOTSUPP);
    /// `EOVERFLOW`: a value too large for its place -- a USB device's
    /// packet longer than the buffer of its transfer.
    pub const OVERFLOW: Self = Self(libc::EOVERFLOW);
    /// `EPERM`: the operation is not permitted.
    pub const PERM: Self = Self(libc::EPERM);
    /// `EPIPE`: the other end of a pipe or a socket is gone.
    pub const PIPE: Self = Self(libc::EPIPE);
    /// `EPROTO`: the protocol failed -- a connection broken before it was
    /// accepted.
    pub const PROTO: Self = Self(libc::EPROTO);
    /// `EPROTONOSUPPORT`: the protocol is not supported.
    pub const PROTONOSUPPORT: Self = Self(libc::EPROTONOSUPPORT);
    /// `EPROTOTYPE`: a socket of another type than the one asked for --
    /// found, and allowed to the caller, before the type was compared.
    pub const PROTOTYPE: Self = Self(libc::EPROTOTYPE);
    /// `ERANGE`: a buffer too small for the answer.
    pub const RANGE: Self = Self(libc::ERANGE);
    /// `EROFS`: a write to a file system mounted read-only.
    pub const ROFS: Self = Self(libc::EROFS);
    /// `ESHUTDOWN`: the endpoint is shut down -- a USB host controller
    /// that died under a transfer.
    pub const SHUTDOWN: Self = Self(libc::ESHUTDOWN);
    /// `ESPIPE`: a seek on a pipe or a socket, which have no offset.
    pub const SPIPE: Self = Self(libc::ESPIPE);
    /// `ESRCH`: no such process.
    pub const SRCH: Self = Self(libc::ESRCH);
    /// `ETIMEDOUT`: what was waited for did not come in time.
    pub const TIMEDOUT: Self = Self(libc::ETIMEDOUT);
    /// `ETOOMANYREFS`: a descriptor's send refused while its sender's user
    /// has more descriptors in flight than the sender may open.
    pub const TOOMANYREFS: Self = Self(libc::ETOOMANYREFS);
    /// `EXDEV`: across file systems.
    pub const XDEV: Self = Self(libc::EXDEV);

    /// The highest error number, `MAX_ERRNO` of the kernel's
    /// `include/linux/err.h`: a call's result from `-MAX` to -1 is an error,
    /// and nothing above.
    pub const MAX: i32 = 4095;

    /// The number itself.
    #[must_use]
    pub const fn raw_os_error(self) -> i32 {
        self.0
    }

    /// The error of `number`, where it is one: 1 to [`Errno::MAX`].
    #[must_use]
    pub const fn new(number: i32) -> Option<Self> {
        if number >= 1 && number <= Self::MAX {
            Some(Self(number))
        } else {
            None
        }
    }

    /// The error number an I/O error carries, if it carries one.
    #[must_use]
    pub fn from_io_error(error: &io::Error) -> Option<Self> {
        error.raw_os_error().and_then(Self::new)
    }

    /// The word errno(3) writes the number with, as the kernel's
    /// `include/uapi/asm-generic/errno-base.h` and `errno.h` define it --
    /// the first, where two name it -- or none for a number they define
    /// none for.
    #[must_use]
    pub fn word(self) -> Option<&'static str> {
        NAMES
            .binary_search_by_key(&self.0, |&(number, _)| number)
            .ok()
            .map(|at| NAMES[at].1)
    }

    /// The kind of I/O error the number is.
    #[must_use]
    pub fn kind(self) -> io::ErrorKind {
        io::Error::from(self).kind()
    }

    /// Whether the number says a directory that is not empty, as a call
    /// that replaces or removes one answers -- `rename(2)` onto it,
    /// `rmdir(2)`, `unlinkat(2)` with `AT_REMOVEDIR`: `EEXIST` or
    /// `ENOTEMPTY`, POSIX.1-2024 allowing either for `rename(2)` and
    /// `rmdir(2)` alike (XFS answers a rename the first, ext4 and tmpfs the
    /// second). The one rule every caller reads it by, so that none takes
    /// one number for the refusal and the other for a failure.
    #[must_use]
    pub fn is_directory_not_empty(self) -> bool {
        NOT_EMPTY.contains(&self)
    }

    /// Whether `error` says a directory that is not empty: its number read
    /// as [`Errno::is_directory_not_empty`] reads it, and never where it
    /// carries none. [`io::ErrorKind::DirectoryNotEmpty`] is not asked: the
    /// standard library gives it to `ENOTEMPTY` alone.
    #[must_use]
    pub fn says_directory_not_empty(error: &io::Error) -> bool {
        Self::from_io_error(error).is_some_and(Self::is_directory_not_empty)
    }

    /// The number the last call of this thread set, read right after the
    /// call returned its failure: by this crate's raw module and by
    /// atomos-syscall's, the one way either reads it. A failure that left
    /// no number an error has -- which no call of the C library does -- is
    /// [`Errno::IO`].
    #[must_use]
    pub fn last() -> Self {
        Self::from_io_error(&io::Error::last_os_error()).unwrap_or(Self::IO)
    }
}

impl std::fmt::Debug for Errno {
    /// `EACCES (13): Permission denied`: errno(3)'s name, the number, and
    /// the C library's message (strerror(3)); `error 200: Unknown error
    /// 200` for a number no name is defined for.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let said = io::Error::from_raw_os_error(self.0).to_string();
        let message = said
            .strip_suffix(&format!(" (os error {})", self.0))
            .unwrap_or(&said);
        match self.word() {
            Some(name) => write!(formatter, "{name} ({}): {message}", self.0),
            None => write!(formatter, "error {}: {message}", self.0),
        }
    }
}

/// The numbers a call that replaces or removes a directory that is not
/// empty fails with: `rename(2)` and `rmdir(2)` in POSIX.1-2024 name both,
/// and a file system answers either.
const NOT_EMPTY: [Errno; 2] = [Errno::EXIST, Errno::NOTEMPTY];

/// errno(3)'s names, by their numbers, as the kernel's
/// `include/uapi/asm-generic/errno-base.h` and `errno.h` define them for
/// x86-64 -- 41 and 58 are none, `EWOULDBLOCK` and `EDEADLOCK` the second
/// names of 11 and 35.
const NAMES: [(i32, &str); 131] = [
    (1, "EPERM"),
    (2, "ENOENT"),
    (3, "ESRCH"),
    (4, "EINTR"),
    (5, "EIO"),
    (6, "ENXIO"),
    (7, "E2BIG"),
    (8, "ENOEXEC"),
    (9, "EBADF"),
    (10, "ECHILD"),
    (11, "EAGAIN"),
    (12, "ENOMEM"),
    (13, "EACCES"),
    (14, "EFAULT"),
    (15, "ENOTBLK"),
    (16, "EBUSY"),
    (17, "EEXIST"),
    (18, "EXDEV"),
    (19, "ENODEV"),
    (20, "ENOTDIR"),
    (21, "EISDIR"),
    (22, "EINVAL"),
    (23, "ENFILE"),
    (24, "EMFILE"),
    (25, "ENOTTY"),
    (26, "ETXTBSY"),
    (27, "EFBIG"),
    (28, "ENOSPC"),
    (29, "ESPIPE"),
    (30, "EROFS"),
    (31, "EMLINK"),
    (32, "EPIPE"),
    (33, "EDOM"),
    (34, "ERANGE"),
    (35, "EDEADLK"),
    (36, "ENAMETOOLONG"),
    (37, "ENOLCK"),
    (38, "ENOSYS"),
    (39, "ENOTEMPTY"),
    (40, "ELOOP"),
    (42, "ENOMSG"),
    (43, "EIDRM"),
    (44, "ECHRNG"),
    (45, "EL2NSYNC"),
    (46, "EL3HLT"),
    (47, "EL3RST"),
    (48, "ELNRNG"),
    (49, "EUNATCH"),
    (50, "ENOCSI"),
    (51, "EL2HLT"),
    (52, "EBADE"),
    (53, "EBADR"),
    (54, "EXFULL"),
    (55, "ENOANO"),
    (56, "EBADRQC"),
    (57, "EBADSLT"),
    (59, "EBFONT"),
    (60, "ENOSTR"),
    (61, "ENODATA"),
    (62, "ETIME"),
    (63, "ENOSR"),
    (64, "ENONET"),
    (65, "ENOPKG"),
    (66, "EREMOTE"),
    (67, "ENOLINK"),
    (68, "EADV"),
    (69, "ESRMNT"),
    (70, "ECOMM"),
    (71, "EPROTO"),
    (72, "EMULTIHOP"),
    (73, "EDOTDOT"),
    (74, "EBADMSG"),
    (75, "EOVERFLOW"),
    (76, "ENOTUNIQ"),
    (77, "EBADFD"),
    (78, "EREMCHG"),
    (79, "ELIBACC"),
    (80, "ELIBBAD"),
    (81, "ELIBSCN"),
    (82, "ELIBMAX"),
    (83, "ELIBEXEC"),
    (84, "EILSEQ"),
    (85, "ERESTART"),
    (86, "ESTRPIPE"),
    (87, "EUSERS"),
    (88, "ENOTSOCK"),
    (89, "EDESTADDRREQ"),
    (90, "EMSGSIZE"),
    (91, "EPROTOTYPE"),
    (92, "ENOPROTOOPT"),
    (93, "EPROTONOSUPPORT"),
    (94, "ESOCKTNOSUPPORT"),
    (95, "EOPNOTSUPP"),
    (96, "EPFNOSUPPORT"),
    (97, "EAFNOSUPPORT"),
    (98, "EADDRINUSE"),
    (99, "EADDRNOTAVAIL"),
    (100, "ENETDOWN"),
    (101, "ENETUNREACH"),
    (102, "ENETRESET"),
    (103, "ECONNABORTED"),
    (104, "ECONNRESET"),
    (105, "ENOBUFS"),
    (106, "EISCONN"),
    (107, "ENOTCONN"),
    (108, "ESHUTDOWN"),
    (109, "ETOOMANYREFS"),
    (110, "ETIMEDOUT"),
    (111, "ECONNREFUSED"),
    (112, "EHOSTDOWN"),
    (113, "EHOSTUNREACH"),
    (114, "EALREADY"),
    (115, "EINPROGRESS"),
    (116, "ESTALE"),
    (117, "EUCLEAN"),
    (118, "ENOTNAM"),
    (119, "ENAVAIL"),
    (120, "EISNAM"),
    (121, "EREMOTEIO"),
    (122, "EDQUOT"),
    (123, "ENOMEDIUM"),
    (124, "EMEDIUMTYPE"),
    (125, "ECANCELED"),
    (126, "ENOKEY"),
    (127, "EKEYEXPIRED"),
    (128, "EKEYREVOKED"),
    (129, "EKEYREJECTED"),
    (130, "EOWNERDEAD"),
    (131, "ENOTRECOVERABLE"),
    (132, "ERFKILL"),
    (133, "EHWPOISON"),
];

impl From<Errno> for io::Error {
    fn from(errno: Errno) -> Self {
        io::Error::from_raw_os_error(errno.0)
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use proptest::prelude::{any, prop_assert_eq, prop_oneof, proptest};

    use super::Errno;

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property-based, over every `i32` and densely about
        /// the bounds; oracle: the kernel's error numbers, 1 to 4095
        /// (`MAX_ERRNO`, `include/linux/err.h`) -- a number is an `Errno`
        /// exactly where it is one of them, and keeps it.
        #[test]
        fn an_errno_is_made_of_the_numbers_1_to_4095_and_no_other(
            number in prop_oneof![any::<i32>(), -2..4100_i32]
        ) {
            prop_assert_eq!(Errno::new(number).is_some(), (1..=4095).contains(&number));
            prop_assert_eq!(Errno::new(number).map_or(number, Errno::raw_os_error), number);
        }
    }

    #[test]
    fn an_errno_is_said_as_the_c_library_says_it_and_keeps_its_number() {
        assert_eq!(
            Errno::NOENT.to_string(),
            io::Error::from_raw_os_error(libc::ENOENT).to_string()
        );
        let error = io::Error::from(Errno::ACCESS);
        assert_eq!(error.raw_os_error(), Some(libc::EACCES));
        assert_eq!(Errno::from_io_error(&error), Some(Errno::ACCESS));
        assert_eq!(Errno::from_io_error(&io::Error::other("no number")), None);
        assert_eq!(Errno::ACCESS.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(Errno::new(libc::EBUSY), Some(Errno::BUSY));
        assert_eq!(Errno::BUSY.raw_os_error(), libc::EBUSY);
    }

    #[test]
    fn a_directory_not_empty_is_read_from_either_number_and_from_no_other() {
        // rename(2) and rmdir(2) of a directory that is not empty fail with
        // EEXIST or ENOTEMPTY, POSIX allowing either: both say it, and so
        // does an I/O error that carries either.
        for said in [Errno::EXIST, Errno::NOTEMPTY] {
            assert!(said.is_directory_not_empty(), "{said}");
            assert!(
                Errno::says_directory_not_empty(&io::Error::from(said)),
                "{said}"
            );
        }
        // Every other number, to the kernel's largest (`MAX_ERRNO`, 4095),
        // says something else.
        for number in (1..4096).filter(|&n| n != libc::EEXIST && n != libc::ENOTEMPTY) {
            let other = Errno::new(number).expect("a number of the kernel's range");
            assert!(!other.is_directory_not_empty(), "{other}");
            assert!(
                !Errno::says_directory_not_empty(&io::Error::from(other)),
                "{other}"
            );
        }
        // An error that carries no number says nothing of a directory, the
        // standard library's kind for ENOTEMPTY alone included.
        for unnumbered in [
            io::Error::from(io::ErrorKind::DirectoryNotEmpty),
            io::Error::from(io::ErrorKind::AlreadyExists),
            io::Error::other("no number"),
        ] {
            assert!(
                !Errno::says_directory_not_empty(&unnumbered),
                "{unnumbered}"
            );
        }
    }

    #[test]
    fn every_constant_is_the_kernel_s_number_for_it() {
        use linux_raw_sys::errno as kernel;
        for (ours, theirs) in [
            (Errno::ACCESS, kernel::EACCES),
            (Errno::SPIPE, kernel::ESPIPE),
            (Errno::PROTONOSUPPORT, kernel::EPROTONOSUPPORT),
            (Errno::NOPROTOOPT, kernel::ENOPROTOOPT),
            (Errno::NOMSG, kernel::ENOMSG),
            (Errno::ISDIR, kernel::EISDIR),
            (Errno::INPROGRESS, kernel::EINPROGRESS),
            (Errno::CONNREFUSED, kernel::ECONNREFUSED),
            (Errno::BADFD, kernel::EBADFD),
            (Errno::ADDRNOTAVAIL, kernel::EADDRNOTAVAIL),
            (Errno::ADDRINUSE, kernel::EADDRINUSE),
            (Errno::AFNOSUPPORT, kernel::EAFNOSUPPORT),
            (Errno::AGAIN, kernel::EAGAIN),
            (Errno::BADF, kernel::EBADF),
            (Errno::BUSY, kernel::EBUSY),
            (Errno::CANCELED, kernel::ECANCELED),
            (Errno::CHILD, kernel::ECHILD),
            (Errno::CONNABORTED, kernel::ECONNABORTED),
            (Errno::CONNREFUSED, kernel::ECONNREFUSED),
            (Errno::CONNRESET, kernel::ECONNRESET),
            (Errno::IO, kernel::EIO),
            (Errno::EXIST, kernel::EEXIST),
            (Errno::FAULT, kernel::EFAULT),
            (Errno::INTR, kernel::EINTR),
            (Errno::INVAL, kernel::EINVAL),
            (Errno::ISDIR, kernel::EISDIR),
            (Errno::LOOP, kernel::ELOOP),
            (Errno::MFILE, kernel::EMFILE),
            (Errno::NAMETOOLONG, kernel::ENAMETOOLONG),
            (Errno::NFILE, kernel::ENFILE),
            (Errno::ISDIR, kernel::EISDIR),
            (Errno::NOBUFS, kernel::ENOBUFS),
            (Errno::NODATA, kernel::ENODATA),
            (Errno::NETDOWN, kernel::ENETDOWN),
            (Errno::NETUNREACH, kernel::ENETUNREACH),
            (Errno::NODEV, kernel::ENODEV),
            (Errno::NOENT, kernel::ENOENT),
            (Errno::NOMEM, kernel::ENOMEM),
            (Errno::NOSPC, kernel::ENOSPC),
            (Errno::NOSYS, kernel::ENOSYS),
            (Errno::NOTCONN, kernel::ENOTCONN),
            (Errno::NOTDIR, kernel::ENOTDIR),
            (Errno::NOTEMPTY, kernel::ENOTEMPTY),
            (Errno::NOTSOCK, kernel::ENOTSOCK),
            (Errno::NOTTY, kernel::ENOTTY),
            (Errno::NXIO, kernel::ENXIO),
            (Errno::OPNOTSUPP, kernel::EOPNOTSUPP),
            (Errno::OVERFLOW, kernel::EOVERFLOW),
            (Errno::PERM, kernel::EPERM),
            (Errno::PROTO, kernel::EPROTO),
            (Errno::PROTOTYPE, kernel::EPROTOTYPE),
            (Errno::PIPE, kernel::EPIPE),
            (Errno::RANGE, kernel::ERANGE),
            (Errno::SHUTDOWN, kernel::ESHUTDOWN),
            (Errno::SRCH, kernel::ESRCH),
            (Errno::TIMEDOUT, kernel::ETIMEDOUT),
            (Errno::TOOMANYREFS, kernel::ETOOMANYREFS),
            (Errno::XDEV, kernel::EXDEV),
        ] {
            assert_eq!(
                u32::try_from(ours.raw_os_error()).expect("positive"),
                theirs,
                "{ours}"
            );
        }
    }

    /// Technique: boundary (nought, the negatives, `MAX_ERRNO` and one past
    /// it) and an exhaustive sweep of 1 to 4095; oracle: errno(3) -- "the
    /// value in errno is ... never set to zero by any system call" -- and
    /// the kernel's `include/linux/err.h`, whose `MAX_ERRNO` is 4095.
    #[test]
    fn a_number_is_an_error_exactly_from_one_to_the_kernel_s_highest() {
        for number in [0, -1, -4095, i32::MIN, 4096, i32::MAX] {
            assert_eq!(Errno::new(number), None, "{number}");
        }
        for number in 1..=4095 {
            assert_eq!(
                Errno::new(number).map(Errno::raw_os_error),
                Some(number),
                "{number}"
            );
        }
        assert_eq!(Errno::MAX, 4095);
        // An I/O error of nought carries no error.
        assert_eq!(Errno::from_io_error(&io::Error::from_raw_os_error(0)), None);
    }

    /// Each error number's names, as the kernel's headers define them: the
    /// first of each number, the second names (`EWOULDBLOCK`) passed over.
    fn defined() -> std::collections::BTreeMap<i32, String> {
        let mut names = std::collections::BTreeMap::new();
        for header in [
            "/usr/include/asm-generic/errno-base.h",
            "/usr/include/asm-generic/errno.h",
        ] {
            let text = std::fs::read_to_string(header).expect("linux-libc-dev's headers");
            for line in text.lines() {
                let mut words = line.split_whitespace();
                if let (Some("#define"), Some(name), Some(value)) =
                    (words.next(), words.next(), words.next())
                    && let Ok(number) = value.parse::<i32>()
                {
                    names.entry(number).or_insert_with(|| name.to_owned());
                }
            }
        }
        names
    }

    /// Technique: exhaustive sweep of 1 to 4095; oracle: the kernel's
    /// `include/uapi/asm-generic/errno-base.h` and `errno.h`, which Debian's
    /// `linux-libc-dev` installs -- a test-time dependency of the host --,
    /// for the names, and the C library's strerror(3), as the standard
    /// library reads it, for the message.
    #[test]
    fn every_error_is_debugged_by_its_name_its_number_and_the_c_library_s_message() {
        let names = defined();
        assert_eq!(names.len(), 131);
        for number in 1..=Errno::MAX {
            let errno = Errno::new(number).expect("an error");
            assert_eq!(
                errno.word(),
                names.get(&number).map(String::as_str),
                "{number}"
            );
            let message = io::Error::from_raw_os_error(number).to_string();
            let message = message
                .strip_suffix(&format!(" (os error {number})"))
                .expect("the standard library's form");
            let expected = match names.get(&number) {
                Some(name) => format!("{name} ({number}): {message}"),
                None => format!("error {number}: {message}"),
            };
            assert_eq!(format!("{errno:?}"), expected);
        }
        assert_eq!(
            format!("{:?}", Errno::ACCESS),
            "EACCES (13): Permission denied"
        );
    }

    #[test]
    fn the_last_errno_is_the_one_the_failed_call_set() {
        // A call that fails sets the thread's number, and `last` reads it
        // -- the C library's own call, which nothing runs after: the
        // standard library's `metadata` was used here once, and after the
        // first of its failures in a process it asks the kernel whether
        // `statx` is there, with null pointers, which leaves EFAULT behind
        // in the thread that met it -- this test's, whenever it was the
        // first, as it is in every run of one thread (the flake hunt,
        // 2026-12-21).
        // Here the signal 0 asked of a process ID beyond the kernel's
        // largest, which no process holds.
        let failed = crate::raw::process::kill(i32::MAX, 0);
        assert_eq!(failed, Err(Errno::SRCH));
        assert_eq!(Errno::last(), Errno::SRCH);
    }
}
