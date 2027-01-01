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
//! of bytes written as themselves. A value holding a byte outside that set
//! unescaped is refused, naming where it stands, as libdbus refuses it
//! ("should have been escaped", `dbus_parse_address`); the specification
//! escapes values alone, so a key is written plainly, once an address, and
//! a transport is whatever stands before the first `:`.
//!
//! The bus a program is in -- the system's or the person's session's --
//! is named once for every program here ([`of`]): by its variable,
//! `DBUS_SYSTEM_BUS_ADDRESS` or `DBUS_SESSION_BUS_ADDRESS`, else where the
//! specification puts the system bus, and the session bus where systemd's
//! user manager and sd-bus put it, as the specification names no place
//! for it.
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
use std::string::FromUtf8Error;

use atomos_uri::percent::{self, Bare};

/// Where the system bus is, unless `DBUS_SYSTEM_BUS_ADDRESS` says
/// otherwise.
pub const SYSTEM_BUS: &str = "unix:path=/run/dbus/system_bus_socket";

/// The variable that names the person's runtime directory, where the
/// session bus is when its own variable names none (the XDG Base
/// Directory Specification).
const RUNTIME_DIRECTORY: &str = "XDG_RUNTIME_DIR";

/// A bus a program finds by its environment, as the D-Bus Specification's
/// "Well-known Message Bus Instances" names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bus {
    /// The machine's: where `DBUS_SYSTEM_BUS_ADDRESS` says, else
    /// [`SYSTEM_BUS`].
    System,
    /// The person's session's: where `DBUS_SESSION_BUS_ADDRESS` says, else
    /// the socket `bus` in the person's runtime directory.
    Session,
}

impl Bus {
    /// The variable that names its address.
    #[must_use]
    pub const fn variable(self) -> &'static str {
        match self {
            Self::System => "DBUS_SYSTEM_BUS_ADDRESS",
            Self::Session => "DBUS_SESSION_BUS_ADDRESS",
        }
    }
}

atomos_error::error! {
    /// Why the environment names no address of a bus.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unnamed {
        /// The session bus's variable is not set, and no runtime directory --
        /// an absolute path -- is named either.
        #[error("neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR names the session bus")]
        Session,
        /// The bus's variable holds what is no UTF-8 text, as an address is.
        #[error("{variable} holds no UTF-8 text")]
        Text {
            /// The variable.
            variable: &'static str,
            /// Where its value stops being UTF-8.
            #[source]
            source: FromUtf8Error,
        },
    }
}

atomos_error::error! {
    /// Why an address could not be read or connected to.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// A value holds a byte unescaped that the specification has written
        /// `%` and two hexadecimal digits: one outside
        /// `[-0-9A-Za-z_/.\*]` and no `%` of an escape.
        #[error(
            "{text:?} is no D-Bus address: a value holds the byte {byte:#04x} unescaped at offset \
             {at}, where it is written `%{byte:02X}`"
        )]
        Unescaped {
            /// The address, the whole list read.
            text: String,
            /// The byte.
            byte: u8,
            /// Where it stands: its offset in `text`, counted in bytes from 0.
            at: usize,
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

/// The address of `bus`, as `environment` -- a variable's value by its
/// name, none where it is not set -- names it: its variable's value
/// ([`Bus::variable`]) as it stands, which the connection reads as an
/// address; else, for the system bus, [`SYSTEM_BUS`], where the
/// specification puts it; else, for the session bus, for which the
/// specification names no place, the socket `bus` in the person's runtime
/// directory, `XDG_RUNTIME_DIR`, where systemd's user manager and sd-bus
/// put it, written as [`Address::of_socket`] writes it. A runtime
/// directory that is no absolute path is none, as the XDG Base Directory
/// Specification has it ignored.
///
/// # Errors
///
/// [`Unnamed::Session`] where nothing names the session bus, and
/// [`Unnamed::Text`] where the bus's variable holds what is no UTF-8 text.
pub fn of(bus: Bus, environment: impl Fn(&str) -> Option<OsString>) -> Result<String, Unnamed> {
    if let Some(value) = environment(bus.variable()) {
        return String::from_utf8(value.into_vec()).map_err(|source| Unnamed::Text {
            variable: bus.variable(),
            source,
        });
    }
    match bus {
        Bus::System => Ok(SYSTEM_BUS.to_owned()),
        Bus::Session => environment(RUNTIME_DIRECTORY)
            .map(PathBuf::from)
            .filter(|directory| directory.is_absolute())
            .map(|directory| Address::of_socket(&directory.join("bus")).to_string())
            .ok_or(Unnamed::Session),
    }
}

/// The address of `bus` as the process's own environment names it:
/// [`of`] that environment.
///
/// # Errors
///
/// As [`of`].
pub fn of_the_process(bus: Bus) -> Result<String, Unnamed> {
    of(bus, |name| std::env::var_os(name))
}

/// The addresses `text` names, in order: an empty one between two `;`,
/// or after the last, passed over, as libdbus passes it over.
///
/// # Errors
///
/// [`Error::Empty`] where it names none, [`Error::Malformed`] where it
/// breaks the grammar, and [`Error::Unescaped`] where a value holds a
/// byte unescaped that it may hold only escaped.
pub fn read(text: &str) -> Result<Vec<Address>, Error> {
    let addresses = pieces(text, ';')
        .filter(|(_, one)| !one.is_empty())
        .map(|(at, one)| Address::read(one, at, text))
        .collect::<Result<Vec<_>, _>>()?;
    if addresses.is_empty() {
        return Err(Error::Empty);
    }
    Ok(addresses)
}

/// The pieces of `text` apart by `separator`, each with its offset in
/// `text`.
fn pieces(text: &str, separator: char) -> impl Iterator<Item = (usize, &str)> {
    text.split(separator).scan(0, move |start, piece| {
        let at = *start;
        *start = at + piece.len() + separator.len_utf8();
        Some((at, piece))
    })
}

impl Address {
    /// The one address `one` is, at the offset `at` of the list `text`.
    fn read(one: &str, at: usize, text: &str) -> Result<Self, Error> {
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
        let rest_at = at + transport.len() + 1;
        let mut parameters: Vec<(String, Vec<u8>)> = Vec::new();
        for (pair_at, pair) in pieces(rest, ',').filter(|_| !rest.is_empty()) {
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
            // A byte outside the plain set stands only escaped, `%` first;
            // whether two hexadecimal digits follow, the codec judges.
            if let Some((offset, byte)) = value
                .bytes()
                .enumerate()
                .find(|&(_, byte)| byte != b'%' && !PLAIN.contains(byte))
            {
                return Err(Error::Unescaped {
                    text: text.to_owned(),
                    byte,
                    at: rest_at + pair_at + key.len() + 1 + offset,
                });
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
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    use std::path::PathBuf;

    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{Address, Bus, Error, Place, SYSTEM_BUS, Unnamed, of, of_the_process, read};

    /// An environment of `pairs` alone.
    fn environment(
        pairs: &'static [(&'static str, &'static str)],
    ) -> impl Fn(&str) -> Option<OsString> {
        move |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(*value))
        }
    }

    /// Verifies: REQ-BUS-166. Technique: partition -- a byte of each kind
    /// a value holds only escaped: a space, `=` and `:`, which the grammar
    /// separates by elsewhere, a byte outside ASCII, one after an escape,
    /// one in a list's second address; and the plain set and escapes,
    /// read. Oracle: specification -- "Server Addresses", every byte
    /// outside `[-0-9A-Za-z_/.\*]` escaped; libdbus's refusal of each is
    /// `peers.rs`'s oracle test.
    #[test]
    fn a_byte_a_value_holds_only_escaped_is_refused_where_it_stands() {
        for (text, byte, at) in [
            ("unix:path=/nonexistent/a b", b' ', 24),
            ("unix:path=/nonexistent/a=b", b'=', 24),
            ("unix:path=/run/a:b", b':', 16),
            ("unix:path=/run/caf\u{e9}", 0xc3, 18),
            ("unix:path=/run/a%20b c", b' ', 20),
            ("unix:path=/a;unix:guid=x,path=/b~", b'~', 32),
        ] {
            assert_eq!(
                read(text),
                Err(Error::Unescaped {
                    text: text.to_owned(),
                    byte,
                    at
                }),
                "{text}"
            );
        }
        let plain = read("unix:path=/a-b_c.d\\e*f/0Z%25").expect("plain and escaped");
        assert_eq!(plain[0].value("path"), Some(&b"/a-b_c.d\\e*f/0Z%"[..]));
    }

    /// Technique: partition -- each bus named by its variable or not, the
    /// runtime directory a path to escape. Oracle: specification -- the
    /// D-Bus Specification's system bus, and the session bus at `bus` in
    /// the runtime directory as sd-bus finds it, its value escaped as the
    /// D-Bus Specification has a value escaped.
    #[test]
    fn each_bus_is_named_by_its_variable_else_where_it_is_put() {
        let named = environment(&[
            ("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/test/system"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/test/session"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ]);
        assert_eq!(
            of(Bus::System, &named),
            Ok("unix:path=/test/system".to_owned())
        );
        assert_eq!(
            of(Bus::Session, &named),
            Ok("unix:path=/test/session".to_owned())
        );
        // Named as it stands: the connection reads it as an address.
        assert_eq!(
            of(
                Bus::Session,
                environment(&[("DBUS_SESSION_BUS_ADDRESS", "")])
            ),
            Ok(String::new())
        );
        let runtime = environment(&[("XDG_RUNTIME_DIR", "/run/a user,1")]);
        assert_eq!(of(Bus::System, &runtime), Ok(SYSTEM_BUS.to_owned()));
        assert_eq!(
            of(Bus::Session, &runtime),
            Ok("unix:path=/run/a%20user%2C1/bus".to_owned())
        );
    }

    /// Technique: partition -- no variable and no runtime directory, one
    /// that is no absolute path, and a value that is no UTF-8 text, of
    /// each bus. Oracle: specification -- the XDG Base Directory
    /// Specification ignores a relative directory, and an address is
    /// text.
    #[test]
    fn nothing_naming_the_session_bus_and_a_value_of_no_text_are_refused() {
        for unnamed in [
            environment(&[]),
            environment(&[("XDG_RUNTIME_DIR", "run/user/1000")]),
            environment(&[("XDG_RUNTIME_DIR", "")]),
        ] {
            assert_eq!(of(Bus::Session, unnamed), Err(Unnamed::Session));
        }
        assert_eq!(
            Unnamed::Session.to_string(),
            "neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR names the session bus"
        );
        for bus in [Bus::System, Bus::Session] {
            let value = b"unix:path=/a\xff".to_vec();
            let refused =
                of(bus, |_: &str| Some(OsString::from_vec(value.clone()))).expect_err("no text");
            assert_eq!(
                refused,
                Unnamed::Text {
                    variable: bus.variable(),
                    source: String::from_utf8(value).expect_err("no UTF-8"),
                }
            );
            assert_eq!(
                atomos_error::said(&refused),
                format!(
                    "{} holds no UTF-8 text: invalid utf-8 sequence of 1 bytes from index 12",
                    bus.variable()
                )
            );
        }
    }

    /// Technique: equivalence -- the process's environment, whatever it
    /// holds. Oracle: the reader of any environment, handed the
    /// process's.
    #[test]
    fn the_process_s_environment_names_each_bus_as_any_environment_would() {
        for bus in [Bus::System, Bus::Session] {
            assert_eq!(of_the_process(bus), of(bus, |name| std::env::var_os(name)));
        }
    }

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
            Error::Unescaped {
                text: "unix:path=a b".to_owned(),
                byte: b' ',
                at: 11,
            },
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
                "\"unix:path=a b\" is no D-Bus address: a value holds the byte 0x20 unescaped at \
                 offset 11, where it is written `%20`",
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

        #[test]
        fn every_address_the_writer_writes_is_read_back(
            transport in "[a-z]{1,8}",
            values in proptest::collection::vec(
                proptest::collection::vec(proptest::prelude::any::<u8>(), 0..16),
                0..4,
            ),
        ) {
            // Verifies: REQ-BUS-166. Technique: property over every
            // transport's name, any number of keys and any bytes of their
            // values, none among them. Oracle: the grammar's reading of
            // what is written, which refuses a byte left unescaped.
            let address = Address {
                transport,
                parameters: values
                    .into_iter()
                    .enumerate()
                    .map(|(index, value)| (format!("key{index}"), value))
                    .collect(),
            };
            let read_back = read(&address.to_string());
            prop_assert_eq!(read_back, Ok(vec![address]));
        }

        #[test]
        fn a_value_holding_a_byte_outside_the_plain_set_unescaped_is_refused(
            before in r"[-0-9A-Za-z_/.\\*]{0,12}",
            outside in r"[^-0-9A-Za-z_/.\\*%,;]",
            after in "[^,;]{0,8}",
        ) {
            // Verifies: REQ-BUS-166. Technique: property over every
            // character outside the plain set that ends no value -- ASCII
            // or not, `=` and `:` among them -- after any plain bytes and
            // before anything. Oracle: specification -- "Server
            // Addresses": the first such byte refused where it stands.
            let text = format!("unix:guid=ab,path={before}{outside}{after}");
            let refused = read(&text);
            prop_assert_eq!(
                refused,
                Err(Error::Unescaped {
                    byte: outside.bytes().next().expect("a byte"),
                    at: "unix:guid=ab,path=".len() + before.len(),
                    text,
                })
            );
        }
    }
}
