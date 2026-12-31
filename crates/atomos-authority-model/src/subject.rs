// SPDX-License-Identifier: Apache-2.0

//! A subject and its details as a caller of the authority hands them over
//! the bus (polkit's `org.freedesktop.PolicyKit1.Authority` interface):
//! `(sa{sv})`, a kind and its fields, and `a{ss}`, read bounded into what
//! the authority then resolves through the kernel -- never into a user.
//!
//! | Kind | Fields read | Resolved by the authority |
//! | --- | --- | --- |
//! | `unix-process` | `pidfd` (`h`) and `uid` (`i`) | that pidfd, its user from the kernel, held against a `uid` given |
//! | `unix-process` | `pid` (`u`), `start-time` (`t`) and `uid` (`i`) | `pidfd_open(2)` of the pid, the process's start time checked against the one given while the pidfd is held, and its user against a `uid` given |
//! | `system-bus-name` | `name` (`s`), a unique name | the bus's `GetConnectionCredentials`, its `ProcessFD` |
//!
//! A `uid` the caller gives is never taken for the user (the
//! CVE-2018-1116 class: a caller that names a user names whom it likes);
//! the user is always the kernel's. Beside a pidfd, or a pid and a start
//! time, it is held against the kernel's, as polkit holds it since that
//! CVE: a mechanism names the user its client asked as, and a process that
//! runs as another by the time it is resolved -- one that executed another
//! user's program since it asked, an exec race -- is refused. polkit's
//! `-1`, a user not known, holds nothing; any other value below 0, or a
//! `uid` of another type, is refused. A start time of `0`, which polkit's
//! clients send for "look it up", and a process named by its pid alone,
//! are refused: a pid alone names whichever process holds the number by
//! the time it is looked up.
//! A field of another name is passed over, as polkit passes it over; a
//! field of a known name and another type is refused, and any field given
//! twice. Every other kind --
//! `unix-session` among them -- is refused: no caller of an atomos image
//! sends one.
//!
//! Details are bounded ([`DETAILS`], [`KEY`], [`VALUE`]): a caller cannot
//! make the authority, or the dialog that shows them, hold more.

use std::collections::BTreeMap;

use atomos_dbus::value::Value;

/// The most details a check may carry.
pub const DETAILS: usize = 64;

/// The longest a detail's key may be, in bytes.
pub const KEY: usize = 256;

/// The longest a detail's value may be, in bytes.
pub const VALUE: usize = 4096;

/// The most bytes all details together may be, keys and values: 32 KiB.
pub const TOTAL: usize = 32 * 1024;

/// A check's details: keys and values a mechanism passes, as
/// `polkit.message`, `unit` or `verb`.
pub type Details = BTreeMap<String, String>;

/// Who a caller says the subject is, before the kernel is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim<'a> {
    /// A process by a pidfd the message carries, and the user the
    /// mechanism says it asked as, where it says one.
    Pidfd {
        /// The index of the descriptor among the message's.
        index: u32,
        /// The user it must run as: `None` where none was given, or
        /// polkit's `-1`.
        uid: Option<u32>,
    },
    /// A process by its pid and its start time, in clock ticks since boot,
    /// as `/proc/<pid>/stat`'s 22nd field says it, and the user the
    /// mechanism says it asked as, where it says one.
    Started {
        /// Its pid.
        pid: u32,
        /// Its start time.
        start: u64,
        /// The user it must run as: `None` where none was given, or
        /// polkit's `-1`.
        uid: Option<u32>,
    },
    /// A connection to the bus by its unique name.
    BusName(&'a str),
}

/// Why a subject or its details do not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not `(sa{sv})`.
    #[error("the subject is no (sa{{sv}})")]
    Shape,
    /// A kind the authority does not resolve.
    #[error(
        "the subject's kind {0:?} is none the authority resolves: unix-process and system-bus-name are"
    )]
    Kind(String),
    /// A field of a known name and another type.
    #[error("the subject's field {0} is not of its type")]
    Field(&'static str),
    /// A process named neither by a pidfd nor by its pid and its start
    /// time.
    #[error("the subject names its process neither by a pidfd nor by its pid and start time")]
    Unnamed,
    /// A bus name that is no unique name.
    #[error("the subject's bus name {0:?} is no unique name")]
    BusName(String),
    /// Details that are no `a{ss}`.
    #[error("the details are no a{{ss}}")]
    Details,
    /// More details than [`DETAILS`], a key longer than [`KEY`], a value
    /// longer than [`VALUE`], or more than [`TOTAL`] bytes.
    #[error("the details are larger than an authority takes")]
    Large,
    /// A key given twice.
    #[error("the details give {0:?} twice")]
    Repeated(String),
    /// A subject's field given twice, which the two readings of it could
    /// take apart.
    #[error("the subject gives its field {0:?} twice")]
    Twice(String),
}

/// The most characters of a caller's text an error repeats.
const ABRIDGED: usize = 64;

/// `text`'s first [`ABRIDGED`] characters.
fn abridged(text: &str) -> String {
    text.chars().take(ABRIDGED).collect()
}

/// The subject `value`, a `(sa{sv})`, claims.
///
/// # Errors
///
/// [`Error`]: no `(sa{sv})`, a kind not resolved, a known field of
/// another type, a field given twice, a process not named so that the
/// kernel can be asked, a bus name that is no unique one.
pub fn read(value: &Value) -> Result<Claim<'_>, Error> {
    let Value::Struct(fields) = value else {
        return Err(Error::Shape);
    };
    let [Value::String(kind), Value::Array(details)] = fields.as_slice() else {
        return Err(Error::Shape);
    };
    let mut fields = BTreeMap::new();
    for item in details.items() {
        let Value::DictEntry(entry) = item else {
            return Err(Error::Shape);
        };
        let (Value::String(key), Value::Variant(inner)) = &**entry else {
            return Err(Error::Shape);
        };
        if fields.insert(key.as_str(), &**inner).is_some() {
            return Err(Error::Twice(abridged(key)));
        }
    }
    match kind.as_str() {
        "unix-process" => {
            let uid = match fields.get("uid") {
                Some(Value::Int32(-1)) | None => None,
                Some(Value::Int32(uid)) => {
                    Some(u32::try_from(*uid).map_err(|_| Error::Field("uid"))?)
                }
                Some(_) => return Err(Error::Field("uid")),
            };
            if let Some(pidfd) = fields.get("pidfd") {
                let Value::UnixFd(index) = pidfd else {
                    return Err(Error::Field("pidfd"));
                };
                return Ok(Claim::Pidfd { index: *index, uid });
            }
            let pid = match fields.get("pid") {
                Some(Value::Uint32(pid)) if *pid > 0 => Some(*pid),
                Some(Value::Uint32(_)) | None => None,
                Some(_) => return Err(Error::Field("pid")),
            };
            let start = match fields.get("start-time") {
                Some(Value::Uint64(start)) if *start > 0 => Some(*start),
                Some(Value::Uint64(_)) | None => None,
                Some(_) => return Err(Error::Field("start-time")),
            };
            match (pid, start) {
                (Some(pid), Some(start)) => Ok(Claim::Started { pid, start, uid }),
                _ => Err(Error::Unnamed),
            }
        }
        "system-bus-name" => match fields.get("name") {
            Some(Value::String(name)) if unique(name) => Ok(Claim::BusName(name)),
            Some(Value::String(name)) => Err(Error::BusName(abridged(name))),
            Some(_) => Err(Error::Field("name")),
            None => Err(Error::Unnamed),
        },
        other => Err(Error::Kind(abridged(other))),
    }
}

/// Whether `name` is a unique connection name as the D-Bus specification
/// writes one: `:`, then two or more elements of letters, digits, `-` and
/// `_` apart by dots, at most 255 bytes.
fn unique(name: &str) -> bool {
    name.len() <= 255
        && name.strip_prefix(':').is_some_and(|rest| {
            rest.split('.').count() >= 2
                && rest.split('.').all(|element| {
                    !element.is_empty()
                        && element
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                })
        })
}

/// The details `value`, an `a{ss}`, holds, within their bounds.
///
/// # Errors
///
/// [`Error::Details`] for no `a{ss}`, [`Error::Large`] beyond a bound,
/// [`Error::Repeated`] for a key given twice.
pub fn details(value: &Value) -> Result<Details, Error> {
    let Value::Array(array) = value else {
        return Err(Error::Details);
    };
    if array.items().len() > DETAILS {
        return Err(Error::Large);
    }
    let mut details = Details::new();
    let mut total = 0;
    for item in array.items() {
        let Value::DictEntry(entry) = item else {
            return Err(Error::Details);
        };
        let (Value::String(key), Value::String(value)) = &**entry else {
            return Err(Error::Details);
        };
        total += key.len() + value.len();
        if key.len() > KEY || value.len() > VALUE || total > TOTAL {
            return Err(Error::Large);
        }
        if details.insert(key.clone(), value.clone()).is_some() {
            return Err(Error::Repeated(abridged(key)));
        }
    }
    Ok(details)
}
