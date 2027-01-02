// SPDX-License-Identifier: Apache-2.0

//! What a call of the binding refuses or fails with.

use atomos_foreign::{Failure, InteriorNul};

atomos_error::error! {
    /// Why the binding refused a call, or libpq failed it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The libpq linked is older than the release the binding is generated
        /// from (`PQlibVersion()`).
        #[error(
            "the libpq linked is {}.{}, older than {}.{}, the release the binding is generated from",
            found / 10_000,
            found % 10_000,
            crate::RELEASE / 10_000,
            crate::RELEASE % 10_000
        )]
        Release {
            /// The release found, as `PQlibVersion()` answers it.
            found: i32,
        },
        /// A text handed to libpq holds a NUL, which C would end it at.
        #[error("a text for libpq holds a NUL")]
        Text(#[from] InteriorNul),
        /// A call libpq failed: it answered no object, its message then the
        /// connection's.
        #[error(transparent)]
        Foreign(#[from] Failure),
        /// More parameters than a command takes.
        #[error(
            "{count} parameters, more than the {} a command takes",
            crate::raw::MOST_PARAMETERS
        )]
        Parameters {
            /// How many were given.
            count: usize,
        },
        /// A parameter of more bytes than libpq counts.
        #[error("a parameter of {length} bytes, more than libpq counts in an int")]
        Length {
            /// Its length.
            length: usize,
        },
        /// Not as many types as values.
        #[error("{types} types for {values} values: a command's parameters have one each")]
        Types {
            /// The types given.
            types: usize,
            /// The values given.
            values: usize,
        },
        /// A connection's start failed, in libpq's words.
        #[error("libpq could not connect: {0}")]
        Refused(String),
        /// A connection's deadline passed before it was made; libpq's words of
        /// how far it came.
        #[error("the connection was not made by its deadline: {0}")]
        Deadline(String),
        /// The wait on a connection's socket failed.
        #[error("waiting on the connection's socket failed")]
        Wait(#[from] atomos_syscall_process::Errno),
        /// A command had no whole answer within the connection's bound: the
        /// connection is closed, as a server that stopped answering mid-command
        /// leaves it in no state to take another.
        #[error("{call} had no answer within {within:?}: the connection is closed")]
        Overdue {
            /// The call that sent the command.
            call: &'static str,
            /// The bound each command of the connection is given.
            within: std::time::Duration,
        },
        /// The connection was closed before the call: why.
        #[error("the connection is closed: {0}")]
        Closed(String),
        /// A command's bound of none, which no command could meet, or past
        /// what the clock counts from now.
        #[error("a command's bound of {0:?} is none or past what the clock counts")]
        Within(std::time::Duration),
        /// libpq refused a connection string.
        #[error("libpq refuses the connection string: {0}")]
        Conninfo(String),
        /// A result could not be made as asked: a value out of its columns.
        #[error("{0} refused to make the result as asked")]
        Made(&'static str),
    }
}

/// libpq's words in `bytes` as a text: as they are where they are UTF-8,
/// else saying where they stop being so.
pub(crate) fn said(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|refused| {
        format!(
            "libpq's message, not UTF-8 from byte {}",
            refused.utf8_error().valid_up_to()
        )
    })
}

/// What libpq's `call` made, `made`; none is libpq's word for memory it
/// could not allocate, said as `call`'s failure.
pub(crate) fn allocated<T>(made: Option<T>, call: &'static str) -> Result<T, Failure> {
    made.ok_or_else(|| Failure::new(call, 0, "out of memory"))
}

#[cfg(test)]
mod tests {
    use super::{Error, allocated, said};

    /// Verifies: REQ-DATABASE-200. Technique: boundary values -- the
    /// release below the headers' and a minor release. Oracle: libpq's
    /// numbering of `PQlibVersion()` (PostgreSQL 17's documentation,
    /// section 32.11): the major release times 10,000 and the minor.
    #[test]
    fn a_release_is_said_as_its_major_and_minor_numbers() {
        assert_eq!(
            Error::Release { found: 160_004 }.to_string(),
            "the libpq linked is 16.4, older than 17.0, the release the binding is generated from"
        );
    }

    /// Verifies: REQ-DATABASE-210. Technique: a worked example, the one
    /// error a wait on one open descriptor can answer, memory the kernel
    /// lacks. Oracle: poll(2)'s ERRORS -- the error is said with the
    /// kernel's as its cause, once.
    #[test]
    fn a_failed_wait_says_the_kernel_s_error() {
        let failed = Error::from(atomos_syscall_process::Errno::NOMEM);
        assert_eq!(
            failed.to_string(),
            "waiting on the connection's socket failed"
        );
        assert_eq!(
            atomos_error::said(&failed),
            format!(
                "waiting on the connection's socket failed: {}",
                atomos_syscall_process::Errno::NOMEM
            )
        );
    }

    /// Verifies: REQ-DATABASE-200. Technique: equivalence partitioning -- an
    /// object libpq made and none. Oracle: libpq's documentation of
    /// `PQconnectStartParams()` and `PQmakeEmptyPGresult()` (sections 32.1
    /// and 32.12) -- a null pointer is answered where memory could not be
    /// allocated, which is the call's failure, naming it; an object made is
    /// handed on as it is.
    #[test]
    fn no_object_made_is_the_call_s_failure_for_want_of_memory() {
        assert_eq!(allocated(Some(7), "PQmakeEmptyPGresult"), Ok(7));
        let failed = Error::from(allocated::<()>(None, "PQconnectStartParams").expect_err("none"));
        assert_eq!(
            failed,
            Error::Foreign(atomos_foreign::Failure::new(
                "PQconnectStartParams",
                0,
                "out of memory"
            ))
        );
    }

    /// Verifies: REQ-DATABASE-205. Technique: equivalence partitioning --
    /// UTF-8 and bytes that stop being it. Oracle: the specification --
    /// libpq's words as they are, or where they stop being UTF-8.
    #[test]
    fn libpq_s_words_are_said_as_they_are_or_where_they_stop_being_utf_8() {
        assert_eq!(said(b"server closed".to_vec()), "server closed");
        assert_eq!(
            said(vec![b'a', b'b', 0xc3]),
            "libpq's message, not UTF-8 from byte 2"
        );
    }
}
