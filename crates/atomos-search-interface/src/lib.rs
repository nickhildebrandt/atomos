// SPDX-License-Identifier: Apache-2.0

//! What the person's search service and those who ask it speak on the
//! session bus (decisions 0205 and 0262, roadmap M22.48 and M22.54): the
//! service's name and object, its description, the calls of its
//! interfaces read strictly and their answers made, and the client a
//! program asks the index with. The service is `atomos-search serve`; the
//! shell asks it as a search provider, Files asks it for the names beneath
//! a folder, and it asks Files to open what was found -- each by this
//! crate, never by the service's own (CONTRIBUTING §5d rule 4).
//!
//! - [`provider`]: the desktop shell's search interface, [`INTERFACE`] --
//!   GNOME Shell's `SearchProvider2` in its methods and their meaning
//!   (decision 0262), under atomos's own name since its signature is not
//!   GNOME's -- at [`PATH`] under [`NAME`]; and Files asked to open a
//!   result or to search ([`OPEN_FILE`], [`SEARCH`]), with the activation
//!   token of the person's act.
//! - [`find`]: the service's own interface's [`FIND`]: the names beneath a
//!   folder the index holds that match what a person typed, as Files'
//!   search asks for them, or the word that the index does not hold the
//!   folder -- where Files walks it itself.
//!
//! ```
//! use atomos_search_interface::find::{self, Find};
//!
//! let asked = Find {
//!     folder: "file:///home/ada/Documents".to_owned(),
//!     text: "report".to_owned(),
//!     hidden: false,
//! };
//! let call = find::call(&asked)?;
//! assert_eq!(call.member().map(|member| member.to_string()).as_deref(), Some("Find"));
//! // The service reads the call back as it was asked.
//! assert_eq!(find::read(call.body().unwrap_or(&[]))?, asked);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod find;
pub mod provider;

use atomos_dbus::message;
use atomos_dbus::specified::{INVALID_ARGS, LIMITS_EXCEEDED, UNKNOWN_METHOD};
use atomos_dbus::value::{self, Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

/// The service's name on the session bus, in atomos's namespace (decision
/// 0319).
pub const NAME: ReverseDomainName = atomos_namespace::name!("Search");

/// Its object.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("Search");

/// The interface the shell asks: its search's, atomos's own under the
/// desktop shell's name (the coordinator's ruling of 2026-12-31 on
/// searchfocus; decision 0262's amendment below point 3, proposed, awaits
/// the owner, Q-736) -- `atomos_shell_model::provided::SEARCH`, which this
/// crate, linking no GLib, cannot name, and which a test of the shell's
/// model holds equal.
pub const INTERFACE: &str = atomos_namespace::reverse_domain!("DesktopShell", "SearchProvider1");

/// The service's own interface: its index.
pub const INDEX: &str = atomos_namespace::reverse_domain!("Search", "Index1");

/// Its method that answers once the index has taken in every change of the
/// home made before the call.
pub const CATCH_UP: &str = "CatchUp";

/// Its method that answers with the names beneath a folder that match a
/// text ([`find`]).
pub const FIND: &str = "Find";

/// What the object says of itself (`Introspect`).
pub const INTROSPECTION: &str = include_str!(concat!(
    "../data/",
    atomos_namespace::reverse_domain!("Search"),
    ".xml"
));

/// The standard interface of an object's description.
pub const INTROSPECTABLE: &str = atomos_dbus::specified::INTROSPECTABLE.word();

/// The standard interface of a connection's liveness.
pub const PEER: &str = atomos_dbus::specified::PEER.word();

/// Files, which opens what is found: its name on the session bus.
pub const FILES: ReverseDomainName = atomos_namespace::name!("Files");

/// Files' object, where its application interface is.
pub const FILES_PATH: &str = atomos_namespace::reverse_domain_path!("Files");

/// The interface an app is asked to act by (the Desktop Entry
/// Specification's D-Bus activation).
pub const APPLICATION: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.Application");

/// Files' action that opens a `file:` URI as Files opens an item.
pub const OPEN_FILE: &str = "open-file";

/// Files' action that opens a window of the home searching for its text.
pub const SEARCH: &str = "search";

/// The most terms a call passes: a bound on what a caller makes the
/// service hold, far above the eight words a query is read with (decision
/// 0205, point 3), whose pattern leaves the rest out -- so that a longer
/// query the shell splits at every space is answered, not refused.
pub const TERMS: usize = 64;

/// The most bytes of a term, or of the text [`FIND`] is asked for: a
/// bound on what a caller makes the service hold, far above the 128
/// characters a word is read by, the rest left out as the pattern leaves
/// it.
pub const TERM_BYTES: usize = 4096;

/// The most results a result set of the shell's holds: more than the shell
/// shows of any provider (decision 0205, point 8).
pub const RESULTS: usize = 64;

/// The most identifiers a call names: a result set's.
pub const IDENTIFIERS: usize = RESULTS;

/// The most bytes of an identifier, or of the folder [`FIND`] is asked
/// for: a path of 4096 bytes, each written in three, and the URI's start.
pub const IDENTIFIER_BYTES: usize = 3 * 4096 + 64;

/// Why an answer or a message could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Unmade {
    /// The message broke the protocol: the call was none an answer can
    /// be made to.
    #[error(transparent)]
    Message(#[from] message::Error),
    /// A value broke its type.
    #[error(transparent)]
    Value(#[from] value::Error),
}

/// Why a call is not one the service answers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// The interface has no such method.
    #[error("{INTERFACE} has no method {0}")]
    UnknownMethod(String),
    /// The method takes other arguments.
    #[error("{method} takes ({expected}), not ({given})")]
    Arguments {
        /// The method.
        method: &'static str,
        /// The signature it takes.
        expected: &'static str,
        /// The signature it was given.
        given: String,
    },
    /// More terms or identifiers, or longer ones, than a call holds.
    #[error("{method} was given {what} past its bound of {bound}")]
    Bound {
        /// The method.
        method: &'static str,
        /// What was too many or too long.
        what: &'static str,
        /// The bound.
        bound: usize,
    },
}

impl Refused {
    /// The standard error a refusal is answered with.
    #[must_use]
    pub const fn error_name(&self) -> ReverseDomainName {
        match self {
            Self::UnknownMethod(_) => UNKNOWN_METHOD,
            Self::Arguments { .. } => INVALID_ARGS,
            Self::Bound { .. } => LIMITS_EXCEEDED,
        }
    }
}

/// The `N` arguments of `method`, where `body` is of the signature
/// `expected`.
fn arguments<'a, const N: usize>(
    method: &'static str,
    expected: &'static str,
    body: &'a [Value],
) -> Result<&'a [Value; N], Refused> {
    let given: String = body
        .iter()
        .map(|value| value.type_of().to_string())
        .collect();
    // The signature says how many there are.
    match body.try_into() {
        Ok(arguments) if given == expected => Ok(arguments),
        _ => Err(Refused::Arguments {
            method,
            expected,
            given,
        }),
    }
}

/// The texts of `array`, an `as`, where they are at most `count` of at
/// most `bytes` each.
fn texts(
    method: &'static str,
    what: &'static str,
    array: &Value,
    count: usize,
    bytes: usize,
) -> Result<Vec<String>, Refused> {
    let items = array.array().map_or_default(Array::items);
    if items.len() > count {
        return Err(Refused::Bound {
            method,
            what,
            bound: count,
        });
    }
    items
        .iter()
        .map(|item| text(method, what, item, bytes))
        .collect()
}

/// The text of `value`, an `s`, where it is at most `bytes` long.
fn text(
    method: &'static str,
    what: &'static str,
    value: &Value,
    bytes: usize,
) -> Result<String, Refused> {
    let text = value.string().unwrap_or_default();
    if text.len() > bytes {
        return Err(Refused::Bound {
            method,
            what,
            bound: bytes,
        });
    }
    Ok(text.to_owned())
}
