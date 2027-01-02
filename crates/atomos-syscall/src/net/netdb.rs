// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A host's addresses, as the C library's resolver gives them
//! (`getaddrinfo(3)`, netdb.h): the one lookup of a name atomos makes
//! beyond its own resolvers, with the resolver's failure kept by its code
//! -- the standard library's lookup keeps its words alone, and a failure
//! the resolver says is temporary (`EAI_AGAIN`) cannot be told from any
//! other but by them.

use std::ffi::CStr;
use std::net::SocketAddr;

use atomos_syscall_process::Errno;

use crate::net::SocketAddrAny;
use crate::raw;

/// Why the C library's resolver gave a host no address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It could not ask now (`EAI_AGAIN`): a name server that did not
    /// answer, or answered that it could not; asked again, it may. Said in
    /// the C library's words for it.
    #[error("Temporary failure in name resolution")]
    Again,
    /// A system call beneath it failed (`EAI_SYSTEM`).
    #[error("the resolver's system call failed")]
    System(#[source] Errno),
    /// Any other failure: the name unknown (`EAI_NONAME`), a failure for
    /// good (`EAI_FAIL`) -- its code, in the C library's words for it
    /// (`gai_strerror(3)`).
    #[error("{said}")]
    Resolver {
        /// The `EAI_*` code.
        code: i32,
        /// The C library's words for it.
        said: String,
    },
}

impl Error {
    /// Whether it says the host has no address: its name is not known
    /// (`EAI_NONAME`), or it is known with no address (`EAI_NODATA`) --
    /// an answer about the name, never a failure to ask (getaddrinfo(3)).
    #[must_use]
    pub fn unknown(&self) -> bool {
        matches!(self, Self::Resolver { code, .. } if [libc::EAI_NONAME, libc::EAI_NODATA].contains(code))
    }

    /// The failure `getaddrinfo` returned `code` for, `errno` beside it.
    fn of(code: i32, errno: Errno) -> Self {
        match code {
            libc::EAI_AGAIN => Self::Again,
            libc::EAI_SYSTEM => Self::System(errno),
            code => Self::Resolver {
                code,
                said: raw::net::gai_strerror(code),
            },
        }
    }
}

impl From<Error> for std::io::Error {
    /// The failure as an I/O error: a system call's as that call's error,
    /// any other kept whole beneath, so that its code is read back by
    /// downcasting.
    fn from(error: Error) -> Self {
        match error {
            Error::System(errno) => Self::from_raw_os_error(errno.raw_os_error()),
            error => Self::other(error),
        }
    }
}

/// The addresses the C library's resolver gives `host` on `port`, for a
/// stream socket, of any family, in the order it gives them -- as the
/// standard library asks it, an address written as one its own answer.
/// The call takes no bound: a caller that needs one asks on a thread of its
/// own.
///
/// # Errors
///
/// [`Error`]: the resolver's failure, by its code.
pub fn getaddrinfo(host: &CStr, port: u16) -> Result<Vec<SocketAddr>, Error> {
    let found = raw::net::getaddrinfo(host).map_err(|(code, errno)| Error::of(code, errno))?;
    Ok(found
        .iter()
        .filter_map(|bytes| SocketAddrAny::read(bytes).ok())
        .filter_map(|address| SocketAddr::try_from(address).ok())
        .map(|mut address| {
            address.set_port(port);
            address
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::{Error, getaddrinfo};

    /// Requirement: item 6 of the brief httpsclient (coretech-r17) -- the C
    /// library's resolver is asked itself, an address written as one its
    /// own answer on the port asked, and a failure kept by its code; and
    /// SC-14, the list the library hands over read to its end and freed,
    /// each address copied out.
    ///
    /// Verifies: SC-14
    /// Technique: equivalence partition -- IPv4 and IPv6 written, a name
    /// the C library's `files` source answers from /etc/hosts, a name
    /// RFC 6761 reserves as never there, and each code mapped alone.
    /// Oracle: getaddrinfo(3), `gai_strerror(3)` and RFC 6761 section 6.4.
    #[test]
    fn the_resolver_answers_an_address_and_a_name_and_keeps_its_failure_by_code() {
        assert_eq!(
            getaddrinfo(c"127.0.0.1", 443).expect("answered"),
            [SocketAddr::from((Ipv4Addr::LOCALHOST, 443))]
        );
        assert_eq!(
            getaddrinfo(c"::1", 8080).expect("answered"),
            [SocketAddr::from((Ipv6Addr::LOCALHOST, 8080))]
        );
        let local = getaddrinfo(c"localhost", 80).expect("answered");
        assert!(
            local
                .iter()
                .all(|address| address.ip().is_loopback() && address.port() == 80),
            "{local:?}"
        );
        // A name never there fails, whatever the machine's resolver can
        // reach: unknown where a name server answers, temporary where none
        // does (the review of httpsclient, F13) -- each kept by its code.
        let unknown = getaddrinfo(c"nowhere.invalid", 80).expect_err("never there");
        assert!(
            matches!(&unknown, Error::Resolver { code, .. } if *code == libc::EAI_NONAME)
                || unknown == Error::Again,
            "{unknown:?}"
        );
        // The codes, each as getaddrinfo(3) and gai_strerror(3) say it.
        let unnamed = Error::of(libc::EAI_NONAME, atomos_syscall_process::Errno::INVAL);
        assert_eq!(
            unnamed,
            Error::Resolver {
                code: libc::EAI_NONAME,
                said: "Name or service not known".to_owned(),
            }
        );
        assert_eq!(unnamed.to_string(), "Name or service not known");
        assert!(unnamed.unknown());
        let addressless = Error::of(libc::EAI_NODATA, atomos_syscall_process::Errno::INVAL);
        assert!(addressless.unknown(), "{addressless:?}");
        // A failure to ask, or one for good, says nothing of the name.
        for code in [libc::EAI_AGAIN, libc::EAI_FAIL, libc::EAI_SYSTEM] {
            let failed = Error::of(code, atomos_syscall_process::Errno::INVAL);
            assert!(!failed.unknown(), "{failed:?}");
        }
        assert_eq!(
            Error::of(libc::EAI_AGAIN, atomos_syscall_process::Errno::INVAL),
            Error::Again
        );
        assert_eq!(
            Error::of(libc::EAI_SYSTEM, atomos_syscall_process::Errno::INVAL),
            Error::System(atomos_syscall_process::Errno::INVAL)
        );
        // As an I/O error: a system call's as its own, any other beneath.
        let system = std::io::Error::from(Error::System(atomos_syscall_process::Errno::INVAL));
        assert_eq!(system.raw_os_error(), Some(libc::EINVAL));
        let again = std::io::Error::from(Error::Again);
        assert_eq!(
            again
                .get_ref()
                .and_then(|error| error.downcast_ref::<Error>()),
            Some(&Error::Again)
        );
    }
}
