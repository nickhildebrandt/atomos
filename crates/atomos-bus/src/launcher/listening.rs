// SPDX-License-Identifier: Apache-2.0

//! The sockets systemd hands a service it starts for a socket unit, read
//! by atomos's own code, as `sd_listen_fds(3)` reads them -- no
//! `libsystemd` (roadmap M22.37).
//!
//! **The protocol** (`sd_listen_fds(3)`, systemd.socket(5)): the service is
//! handed its sockets from descriptor 3 on, and told of them by three
//! variables:
//!
//! - `LISTEN_PID`, the process they are for: a process that is not it --
//!   a program the service started, which inherited the variables -- was
//!   handed none;
//! - `LISTEN_FDS`, how many, a decimal number;
//! - `LISTEN_FDNAMES`, their names (`FileDescriptorName=`), separated by
//!   `:`, as many as there are sockets where it is set.
//!
//! [`read`] holds the three to that, and a bus's launcher to one socket:
//! the bus's listening socket, `dbus.socket`'s. The sockets themselves are
//! taken by `atomos_syscall::io::take_inherited`, once a process.

atomos_error::error! {
    /// Why the variables hand the process no socket.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No `LISTEN_PID` or `LISTEN_FDS`: the process was not started for a
        /// socket.
        #[error("systemd handed no socket: LISTEN_PID or LISTEN_FDS is not set")]
        Unhanded,
        /// `LISTEN_PID` names another process: the variables were inherited.
        #[error("LISTEN_PID names the process {named:?}, not this one, {ours}")]
        Foreign {
            /// What it names.
            named: String,
            /// This process.
            ours: u32,
        },
        /// `LISTEN_FDS` is no count.
        #[error("LISTEN_FDS is {0:?}, no count of descriptors")]
        Count(String),
        /// `LISTEN_FDNAMES` names more or fewer than `LISTEN_FDS` counts.
        #[error("LISTEN_FDNAMES names {names} descriptors, LISTEN_FDS counts {count}")]
        Names {
            /// How many it names.
            names: usize,
            /// How many there are.
            count: usize,
        },
        /// Not exactly one socket: a bus listens on one.
        #[error("systemd handed {0} sockets; a bus listens on exactly one")]
        NotOne(usize),
    }
}

/// The values of `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES`, read for
/// the process `ours`: whether they hand it one socket, at descriptor 3.
/// Its name is not asked: the launcher's unit has one socket.
///
/// # Errors
///
/// [`Error`] for variables that hand it no socket, or more than one.
pub fn read(
    pid: Option<&str>,
    fds: Option<&str>,
    names: Option<&str>,
    ours: u32,
) -> Result<(), Error> {
    let (Some(pid), Some(fds)) = (pid, fds) else {
        return Err(Error::Unhanded);
    };
    if pid != ours.to_string() {
        return Err(Error::Foreign {
            named: pid.to_owned(),
            ours,
        });
    }
    let count = fds
        .parse::<usize>()
        .ok()
        .filter(|_| digits(fds))
        .filter(|count| i32::try_from(*count).is_ok())
        .ok_or_else(|| Error::Count(fds.to_owned()))?;
    if let Some(names) = names.map(|names| names.split(':').count())
        && names != count
    {
        return Err(Error::Names { names, count });
    }
    if count != 1 {
        return Err(Error::NotOne(count));
    }
    Ok(())
}

/// Whether `text` is decimal digits alone, as systemd writes a number:
/// no sign, no space.
fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, read};

    /// Requirement: one socket handed to this process, named or not, is
    /// read (`sd_listen_fds(3)`). Technique: partition, the valid class.
    /// Oracle: the protocol.
    #[test]
    fn one_socket_for_this_process_is_read_named_or_not() {
        assert_eq!(read(Some("42"), Some("1"), Some("dbus.socket"), 42), Ok(()));
        assert_eq!(read(Some("42"), Some("1"), None, 42), Ok(()));
    }

    /// Requirement: variables not set, or set for another process, hand
    /// none. Technique: partition, the invalid classes of `LISTEN_PID`.
    /// Oracle: `sd_listen_fds(3)`.
    #[test]
    fn variables_that_hand_no_socket_to_this_process_are_refused() {
        assert_eq!(read(None, Some("1"), None, 42), Err(Error::Unhanded));
        assert_eq!(read(Some("42"), None, None, 42), Err(Error::Unhanded));
        for named in ["43", "+42", " 42", "042", ""] {
            assert_eq!(
                read(Some(named), Some("1"), None, 42),
                Err(Error::Foreign {
                    named: named.to_owned(),
                    ours: 42
                }),
                "{named:?}"
            );
        }
    }

    /// Requirement: a count is decimal digits alone, within a descriptor's
    /// range. Technique: partition, boundary (2^32). Oracle: systemd's own
    /// writer, which writes digits.
    #[test]
    fn a_count_systemd_does_not_write_is_refused() {
        for count in ["", "-1", "+1", "one", "1 ", "4294967296"] {
            assert_eq!(
                read(Some("7"), Some(count), None, 7),
                Err(Error::Count(count.to_owned())),
                "{count:?}"
            );
        }
    }

    /// Requirement: as many names as sockets, and a bus has one socket.
    /// Technique: boundary (0, 1, 2 sockets). Oracle: systemd.socket(5).
    #[test]
    fn names_are_as_many_as_the_sockets_and_a_bus_has_one() {
        assert_eq!(
            read(Some("7"), Some("1"), Some("a:b"), 7),
            Err(Error::Names { names: 2, count: 1 })
        );
        assert_eq!(read(Some("7"), Some("0"), None, 7), Err(Error::NotOne(0)));
        assert_eq!(
            read(Some("7"), Some("2"), Some("a:b"), 7),
            Err(Error::NotOne(2))
        );
    }

    /// Requirement: every refusal says its cause (§5d rule 22).
    /// Technique: partition, one of each variant. Oracle: the text.
    #[test]
    fn every_refusal_says_why() {
        for (error, said) in [
            (
                Error::Unhanded,
                "systemd handed no socket: LISTEN_PID or LISTEN_FDS is not set",
            ),
            (
                Error::Foreign {
                    named: "9".to_owned(),
                    ours: 7,
                },
                "LISTEN_PID names the process \"9\", not this one, 7",
            ),
            (
                Error::Count("x".to_owned()),
                "LISTEN_FDS is \"x\", no count of descriptors",
            ),
            (
                Error::Names { names: 2, count: 1 },
                "LISTEN_FDNAMES names 2 descriptors, LISTEN_FDS counts 1",
            ),
            (
                Error::NotOne(3),
                "systemd handed 3 sockets; a bus listens on exactly one",
            ),
        ] {
            assert_eq!(error.to_string(), said);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Whatever the variables say, the reader answers one socket for
        /// this process only where systemd's protocol says so: the pid is
        /// this process's in digits alone, the count is 1, and the names,
        /// where set, are one.
        #[test]
        fn the_reader_hands_one_socket_exactly_where_the_protocol_does(
            pid in proptest::option::of("[0-9+ -]{0,6}"),
            fds in proptest::option::of("[0-9+ -]{0,3}"),
            names in proptest::option::of("[a-z:]{0,6}"),
            ours in 1_u32..200,
        ) {
            let read = read(pid.as_deref(), fds.as_deref(), names.as_deref(), ours);
            let ours_alone = pid.as_deref() == Some(ours.to_string().as_str());
            let one = fds.as_deref().is_some_and(|fds| {
                !fds.is_empty()
                    && fds.bytes().all(|byte| byte.is_ascii_digit())
                    && fds.parse::<u64>() == Ok(1)
            });
            let names_fit = names.as_deref().is_none_or(|names| !names.contains(':'));
            prop_assert_eq!(read.is_ok(), ours_alone && one && names_fit, "{:?}", read);
        }
    }
}
