// SPDX-License-Identifier: Apache-2.0

//! Where a bus is: D-Bus's server addresses ("Server Addresses" of the
//! D-Bus Specification 0.43), as `DBUS_SYSTEM_BUS_ADDRESS` and
//! `DBUS_SESSION_BUS_ADDRESS` write them.
//!
//! An address is a transport, `:`, and keys with their values apart by
//! `,`, each `key=value`; several addresses are apart by `;`, tried in
//! order. A value's bytes outside `[-0-9A-Za-z_/.\*]` are written `%` and
//! two hexadecimal digits, and any byte may be -- percent-encoding, read
//! and written by atomos's one codec (decision 0366), over D-Bus's own set
//! of bytes written as themselves. A key is written plainly, once an
//! address.
//!
//! Departure from libdbus: an escape is written in upper case, `%3D`, as
//! RFC 3986 section 2.1 asks a producer and the one encoder writes every
//! escape; libdbus writes lower case (`_dbus_address_append_escaped`).
//! libdbus, GDBus and this reader read either case, so an address
//! written here names the same bus to each.
//!
//! atomos connects over the `unix` transport alone -- a socket at a `path`,
//! or in the abstract namespace -- since every bus it reaches is on the
//! same machine; `tcp`, `launchd`, `systemd:` and the rest are read and
//! refused for a connection.

use std::ffi::OsString;
use std::fmt;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

use atomos_uri::percent::{self, Bare};

/// Where the system bus is, unless `DBUS_SYSTEM_BUS_ADDRESS` says
/// otherwise.
pub const SYSTEM_BUS: &str = "unix:path=/run/dbus/system_bus_socket";

/// Why an address could not be read or connected to.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It names no address.
    #[error("an empty address names no bus")]
    Empty,
    /// It breaks the grammar.
    #[error("{text:?} is no D-Bus address: {why}")]
    Malformed {
        /// The address.
        text: String,
        /// What of the grammar it breaks.
        why: &'static str,
    },
    /// A transport atomos does not connect over.
    #[error("the transport {transport:?} is not one atomos connects over: only unix is")]
    Transport {
        /// The transport.
        transport: String,
    },
    /// A `unix` address without exactly one place to connect to.
    #[error("a unix address to connect to names one path or one abstract socket: {why}")]
    Place {
        /// What it names instead.
        why: &'static str,
    },
}

/// One address: a transport and its keys' values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    transport: String,
    parameters: Vec<(String, Vec<u8>)>,
}

/// Where a `unix` address's socket is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// A socket at a path (`path=`).
    Path(PathBuf),
    /// A socket in the abstract namespace (`abstract=`), its name without
    /// the leading NUL.
    Abstract(Vec<u8>),
}

/// The bytes a value writes as themselves, every other escaped: the
/// specification's optionally-escaped bytes, `[-0-9A-Za-z_/.\\*]`.
const PLAIN: Bare = percent::ALPHANUMERIC.with(b"-_/.\\*");

/// The addresses `text` names, in order: an empty one between two `;`,
/// or after the last, passed over, as libdbus passes it over.
///
/// # Errors
///
/// [`Error::Empty`] where it names none, and [`Error::Malformed`] where it
/// breaks the grammar.
pub fn read(text: &str) -> Result<Vec<Address>, Error> {
    let addresses = text
        .split(';')
        .filter(|one| !one.is_empty())
        .map(|one| Address::read(one, text))
        .collect::<Result<Vec<_>, _>>()?;
    if addresses.is_empty() {
        return Err(Error::Empty);
    }
    Ok(addresses)
}

impl Address {
    /// The one address `one` is, of the list `text`.
    fn read(one: &str, text: &str) -> Result<Self, Error> {
        let malformed = |why| Error::Malformed {
            text: text.to_owned(),
            why,
        };
        let (transport, rest) = one
            .split_once(':')
            .ok_or_else(|| malformed("an address has no `:` after its transport"))?;
        if transport.is_empty() {
            return Err(malformed("an address has no transport"));
        }
        let mut parameters: Vec<(String, Vec<u8>)> = Vec::new();
        for pair in rest.split(',').filter(|_| !rest.is_empty()) {
            let (key, value) = pair
                .split_once('=')
                .ok_or_else(|| malformed("a key has no `=` and value"))?;
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            {
                return Err(malformed("a key is empty or holds a character no key may"));
            }
            if parameters.iter().any(|(known, _)| known == key) {
                return Err(malformed("a key is there twice"));
            }
            parameters.push((
                key.to_owned(),
                percent::read(value.as_bytes()).map_err(|_| {
                    malformed("a value holds a `%` without two hexadecimal digits after it")
                })?,
            ));
        }
        Ok(Self {
            transport: transport.to_owned(),
            parameters,
        })
    }

    /// Its transport: `unix`, `tcp`, ...
    #[must_use]
    pub fn transport(&self) -> &str {
        &self.transport
    }

    /// The value of `key`, unescaped.
    #[must_use]
    pub fn value(&self, key: &str) -> Option<&[u8]> {
        self.parameters
            .iter()
            .find(|(known, _)| known == key)
            .map(|(_, value)| value.as_slice())
    }

    /// Where its socket is, to connect to.
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] for a transport but `unix`, [`Error::Place`]
    /// for none or both of `path` and `abstract`, or a key that only a
    /// server listening takes.
    pub fn place(&self) -> Result<Place, Error> {
        if self.transport != "unix" {
            return Err(Error::Transport {
                transport: self.transport.clone(),
            });
        }
        if ["dir", "tmpdir", "runtime"]
            .iter()
            .any(|key| self.value(key).is_some())
        {
            return Err(Error::Place {
                why: "a directory, which only a server listening takes",
            });
        }
        match (self.value("path"), self.value("abstract")) {
            (Some(path), None) => Ok(Place::Path(PathBuf::from(OsString::from_vec(
                path.to_vec(),
            )))),
            (None, Some(name)) => Ok(Place::Abstract(name.to_vec())),
            (Some(_), Some(_)) => Err(Error::Place { why: "both" }),
            (None, None) => Err(Error::Place { why: "neither" }),
        }
    }
}

impl Address {
    /// The `unix` address of the socket at `path`: its one key `path`,
    /// whatever bytes the path holds, escaped as it is written.
    #[must_use]
    pub fn of_socket(path: &Path) -> Self {
        Self {
            transport: "unix".to_owned(),
            parameters: vec![("path".to_owned(), path.as_os_str().as_bytes().to_vec())],
        }
    }
}

impl fmt::Display for Address {
    /// The address as written: each value's bytes outside the plain set
    /// escaped.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:", self.transport)?;
        for (index, (key, value)) in self.parameters.iter().enumerate() {
            if index > 0 {
                formatter.write_str(",")?;
            }
            write!(formatter, "{key}={}", percent::write(value, PLAIN))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::PathBuf;

    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{Address, Error, Place, SYSTEM_BUS, read};

    #[test]
    fn the_system_bus_s_address_is_a_path() {
        let addresses = read(SYSTEM_BUS).expect("good");
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].transport(), "unix");
        assert_eq!(
            addresses[0].place(),
            Ok(Place::Path(PathBuf::from("/run/dbus/system_bus_socket")))
        );
        assert_eq!(addresses[0].to_string(), SYSTEM_BUS);
    }

    #[test]
    fn several_addresses_and_escaped_values_are_read_in_order() {
        let addresses = read("unix:abstract=/tmp/dbus%2dx%20y,guid=ab;tcp:host=localhost,port=1")
            .expect("good");
        assert_eq!(
            addresses[0].place(),
            Ok(Place::Abstract(b"/tmp/dbus-x y".to_vec()))
        );
        assert_eq!(addresses[0].value("guid"), Some(&b"ab"[..]));
        assert_eq!(addresses[0].value("path"), None);
        assert_eq!(
            addresses[0].to_string(),
            "unix:abstract=/tmp/dbus-x%20y,guid=ab"
        );
        assert_eq!(
            addresses[1].place(),
            Err(Error::Transport {
                transport: "tcp".to_owned()
            })
        );
        assert_eq!(read("unix:").expect("bare")[0].to_string(), "unix:");
        // A value holding the address's own separators: escaped in upper
        // case, and read back from either case as the same bytes.
        let separators = read("unix:path=/run/a%3db%2cc").expect("escaped");
        assert_eq!(separators[0].value("path"), Some(&b"/run/a=b,c"[..]));
        assert_eq!(separators[0].to_string(), "unix:path=/run/a%3Db%2Cc");
        assert_eq!(
            read(&separators[0].to_string()).expect("written"),
            separators
        );
    }

    #[test]
    fn a_unix_address_names_one_place_to_connect_to() {
        for (text, why) in [
            ("unix:path=/a,abstract=b", "both"),
            ("unix:guid=ab", "neither"),
            (
                "unix:runtime=yes",
                "a directory, which only a server listening takes",
            ),
            (
                "unix:tmpdir=/tmp",
                "a directory, which only a server listening takes",
            ),
        ] {
            assert_eq!(
                read(text).expect("read")[0].place(),
                Err(Error::Place { why }),
                "{text}"
            );
        }
    }

    #[test]
    fn what_the_grammar_refuses_is_said_with_its_reason() {
        assert_eq!(read(""), Err(Error::Empty));
        assert_eq!(read(";;"), Err(Error::Empty));
        // An empty one passed over, as libdbus passes it over.
        assert_eq!(
            read("unix:path=/a;;unix:path=/b;").map(|addresses| addresses.len()),
            Ok(2)
        );
        for (text, why) in [
            ("unix", "an address has no `:` after its transport"),
            (":path=/a", "an address has no transport"),
            ("unix:path", "a key has no `=` and value"),
            ("unix:=a", "a key is empty or holds a character no key may"),
            (
                "unix:p ath=a",
                "a key is empty or holds a character no key may",
            ),
            ("unix:path=a,path=b", "a key is there twice"),
            (
                "unix:path=%2",
                "a value holds a `%` without two hexadecimal digits after it",
            ),
            (
                "unix:path=%zz",
                "a value holds a `%` without two hexadecimal digits after it",
            ),
            ("unix:path=a;b", "an address has no `:` after its transport"),
        ] {
            assert_eq!(
                read(text),
                Err(Error::Malformed {
                    text: text.to_owned(),
                    why
                }),
                "{text}"
            );
        }
    }

    #[test]
    fn each_error_says_what_is_wrong() {
        let said: Vec<String> = [
            Error::Empty,
            Error::Malformed {
                text: "x".to_owned(),
                why: "why",
            },
            Error::Transport {
                transport: "tcp".to_owned(),
            },
            Error::Place { why: "both" },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "an empty address names no bus",
                "\"x\" is no D-Bus address: why",
                "the transport \"tcp\" is not one atomos connects over: only unix is",
                "a unix address to connect to names one path or one abstract socket: both",
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn an_address_written_reads_back_as_itself(path in proptest::collection::vec(1_u8..=255, 1..40)) {
            let mut written = String::from("unix:path=");
            for byte in &path {
                written.push('%');
                written.push_str(&atomos_hexadecimal::encode([*byte]));
            }
            let read_back = read(&written).expect("good");
            prop_assert_eq!(read_back[0].value("path"), Some(&path[..]));
            let again = read(&read_back[0].to_string()).expect("written");
            prop_assert_eq!(again, read_back);
        }

        #[test]
        fn a_socket_s_address_names_its_path_whatever_bytes_it_holds(path in proptest::collection::vec(1_u8..=255, 1..40)) {
            // Requirement: the address of a socket at any path names that
            // path, written so that no byte of it ends the value or the
            // address. Technique: property over every path without NUL.
            // Oracle: the grammar's reading of what is written.
            let path = PathBuf::from(std::ffi::OsStr::from_bytes(&path));
            let written = Address::of_socket(&path).to_string();
            prop_assert!(!written[5..].contains([',', ';', ':']), "{}", written);
            let read_back = read(&written).expect("written");
            prop_assert_eq!(read_back.len(), 1);
            prop_assert_eq!(read_back[0].place(), Ok(Place::Path(path)));
        }
    }
}
