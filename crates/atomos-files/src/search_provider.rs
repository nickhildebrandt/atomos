// SPDX-License-Identifier: GPL-3.0-or-later

//! The search provider: `org.gnome.Shell.SearchProvider2` (version 2),
//! which the shell's search asks for the person's files by name (GNOME
//! Files 52.alpha's `src/nautilus-shell-search-provider.c`; decision
//! 0262). It is served at the application's own path, where its
//! `org.freedesktop.Application` is, as the Desktop Entry Specification
//! asks of an interface the desktop entry declares by `Implements=`.
//!
//! Upstream searched with its search engine -- Tracker's index, its simple
//! walk, the recent files -- from the home folder down; here it is Files's
//! own search, the port of the simple engine
//! ([`atomos_files_model::search`]), from the home folder down, hidden
//! files passed over, bounded by [`BUDGET`] -- under the shell's deadline
//! of a second -- and [`RESULTS`] hits, the best first by upstream's
//! relevance. A narrower query is searched again, exact, not filtered from
//! the last, as decision 0205 has a provider do. Once the central search's
//! names index is Files's engine (roadmap M22.54), the provider answers
//! from it, the same provider.
//!
//! A result's identifier is its file's URI (RFC 8089), percent-encoded as
//! GIO writes it, as upstream names its results; one the shell hands back
//! is read strictly ([`path_of`]): a `file:` URI as GIO spells it, of a
//! file beneath the home folder, and nothing else. Activated, a folder
//! opens in Files, a file in its type's app by D-Bus activation, as Files
//! opens it elsewhere ([`crate::launcher`]); `LaunchSearch` opens a window
//! of the home folder searching for the terms.
//!
//! The application holds itself while it answers a call, so that a
//! service-only instance does not end in the middle of one. The walk and
//! every look at a file run on a thread of GIO's pool (R12.1, R12.4).

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_activation::{self as activation, Request};
use atomos_desktop_kit::journal;
use atomos_files_model::listing::{self, Kind};
use atomos_files_model::search::{self, Hit, Query, SearchBounds};
use atomos_journal::Priority;
use gio::prelude::{DBusMethodCall, IconExt};

use crate::browser;

/// The interface.
pub const INTERFACE: &str = "org.gnome.Shell.SearchProvider2";

/// The provider's object: the application's own path.
pub const OBJECT: &str = "/de/ts13/atomos/Files";

/// How long a search walks before it answers with what it found: well
/// under the shell's deadline of a second (decision 0262), so that the
/// answer and the descriptions asked after it arrive within it.
pub const BUDGET: Duration = Duration::from_millis(400);

/// The most results a search answers: decision 0205's bound on a result
/// set.
pub const RESULTS: usize = 64;

/// The application's action `LaunchSearch` runs: a window of the home
/// folder searching for its string.
pub const SEARCH: &str = "search";

/// The interface's introspection, GNOME Shell's
/// `data/dbus-interfaces/org.gnome.Shell.SearchProvider2.xml`.
pub const INTROSPECTION: &str = r#"<node>
  <interface name="org.gnome.Shell.SearchProvider2">
    <method name="GetInitialResultSet">
      <arg type="as" name="terms" direction="in"/>
      <arg type="as" name="results" direction="out"/>
    </method>
    <method name="GetSubsearchResultSet">
      <arg type="as" name="previous_results" direction="in"/>
      <arg type="as" name="terms" direction="in"/>
      <arg type="as" name="results" direction="out"/>
    </method>
    <method name="GetResultMetas">
      <arg type="as" name="identifiers" direction="in"/>
      <arg type="aa{sv}" name="metas" direction="out"/>
    </method>
    <method name="ActivateResult">
      <arg type="s" name="identifier" direction="in"/>
      <arg type="as" name="terms" direction="in"/>
      <arg type="u" name="timestamp" direction="in"/>
    </method>
    <method name="LaunchSearch">
      <arg type="as" name="terms" direction="in"/>
      <arg type="u" name="timestamp" direction="in"/>
    </method>
  </interface>
</node>"#;

/// `GetInitialResultSet`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq, glib::Variant)]
pub struct Initial {
    /// The query's terms.
    pub terms: Vec<String>,
}

/// `GetSubsearchResultSet`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq, glib::Variant)]
pub struct Subsearch {
    /// The results of the wider query.
    pub previous: Vec<String>,
    /// The narrower query's terms.
    pub terms: Vec<String>,
}

/// `GetResultMetas`' arguments.
#[derive(Debug, Clone, PartialEq, Eq, glib::Variant)]
pub struct Metas {
    /// The results to describe.
    pub identifiers: Vec<String>,
}

/// `ActivateResult`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq, glib::Variant)]
pub struct Activate {
    /// The result.
    pub identifier: String,
    /// The query's terms.
    pub terms: Vec<String>,
    /// The time of the person's action.
    pub timestamp: u32,
}

/// `LaunchSearch`'s arguments.
#[derive(Debug, Clone, PartialEq, Eq, glib::Variant)]
pub struct Launch {
    /// The query's terms.
    pub terms: Vec<String>,
    /// The time of the person's action.
    pub timestamp: u32,
}

/// A call of the interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// `GetInitialResultSet`.
    Initial(Initial),
    /// `GetSubsearchResultSet`.
    Subsearch(Subsearch),
    /// `GetResultMetas`.
    Metas(Metas),
    /// `ActivateResult`.
    Activate(Activate),
    /// `LaunchSearch`.
    Launch(Launch),
}

/// The arguments of `method`, read from `parameters`.
fn arguments<T: FromVariant>(method: &str, parameters: &glib::Variant) -> Result<T, glib::Error> {
    parameters.get::<T>().ok_or_else(|| {
        glib::Error::new(
            gio::DBusError::InvalidArgs,
            &format!(
                "{method} takes {}, not {}",
                T::static_variant_type(),
                parameters.type_()
            ),
        )
    })
}

impl DBusMethodCall for Call {
    fn parse_call(
        _object: &str,
        _interface: Option<&str>,
        method: &str,
        parameters: glib::Variant,
    ) -> Result<Self, glib::Error> {
        match method {
            "GetInitialResultSet" => arguments(method, &parameters).map(Self::Initial),
            "GetSubsearchResultSet" => arguments(method, &parameters).map(Self::Subsearch),
            "GetResultMetas" => arguments(method, &parameters).map(Self::Metas),
            "ActivateResult" => arguments(method, &parameters).map(Self::Activate),
            "LaunchSearch" => arguments(method, &parameters).map(Self::Launch),
            _ => Err(glib::Error::new(
                gio::DBusError::UnknownMethod,
                &format!("{INTERFACE} has no method {method}"),
            )),
        }
    }
}

/// Serves the search provider on `connection`, `application`'s, searching
/// beneath `home`, and its registration; none where the application is on
/// no bus, as a test's may be, and none where it could not be served,
/// which the journal says.
#[must_use]
pub fn registered(
    connection: Option<&gio::DBusConnection>,
    application: &adw::Application,
    home: &Path,
) -> Option<gio::RegistrationId> {
    register(connection?, application, home)
        .inspect_err(|error| {
            journal::failed(
                Priority::Error,
                "the search provider could not be served",
                error,
            );
        })
        .ok()
}

/// The interface's description in the introspection `xml`.
///
/// # Errors
///
/// GIO's, where `xml` does not read, and
/// `org.freedesktop.DBus.Error.UnknownInterface` where it does not
/// describe [`INTERFACE`].
pub fn interface(xml: &str) -> Result<gio::DBusInterfaceInfo, glib::Error> {
    gio::DBusNodeInfo::for_xml(xml)?
        .lookup_interface(INTERFACE)
        .ok_or_else(|| glib::Error::new(gio::DBusError::UnknownInterface, INTERFACE))
}

/// Serves the search provider at [`OBJECT`] on `connection`, searching
/// beneath `home`.
///
/// # Errors
///
/// GIO's, where the introspection does not read or the object serves the
/// interface already.
pub fn register(
    connection: &gio::DBusConnection,
    application: &adw::Application,
    home: &Path,
) -> Result<gio::RegistrationId, glib::Error> {
    let interface = interface(INTROSPECTION)?;
    // The registration holds the application: both last as long as the
    // process.
    let application = application.clone();
    let home = home.to_path_buf();
    connection
        .register_object(OBJECT, &interface)
        .typed_method_call::<Call>()
        .invoke_and_return_future_local(move |_, _, call| {
            let (application, home) = (application.clone(), home.clone());
            async move {
                let _held = application.hold();
                answered(&application, home, call).await
            }
        })
        .build()
}

/// The answer to `call`.
async fn answered(
    application: &adw::Application,
    home: PathBuf,
    call: Call,
) -> Result<Option<glib::Variant>, glib::Error> {
    match call {
        Call::Initial(Initial { terms }) | Call::Subsearch(Subsearch { terms, .. }) => {
            Ok(Some((found(home, &terms).await?,).to_variant()))
        }
        Call::Metas(Metas { identifiers }) => {
            Ok(Some((metas(home, identifiers).await?,).to_variant()))
        }
        Call::Activate(Activate { identifier, .. }) => {
            activated(application, home, &identifier).await;
            Ok(None)
        }
        Call::Launch(Launch { terms, .. }) => {
            application.activate_action(SEARCH, Some(&terms.join(" ").to_variant()));
            Ok(None)
        }
    }
}

/// What a walk on GIO's pool came back as: its value, or D-Bus's `Failed`
/// for its error and for a panic (R12.2).
fn walked<T, E: std::error::Error>(
    result: Result<Result<T, E>, Box<dyn std::any::Any + Send>>,
) -> Result<T, glib::Error> {
    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(glib::Error::new(
            gio::DBusError::Failed,
            &atomos_error::said(&error),
        )),
        Err(_) => Err(glib::Error::new(
            gio::DBusError::Failed,
            "the search ended in a panic",
        )),
    }
}

/// The identifiers of the files beneath `home` whose names hold every
/// term, the most relevant first, at most [`RESULTS`]; none for terms
/// that make no query.
///
/// # Errors
///
/// D-Bus's `Failed`, saying why, where `home` could not be read.
pub async fn found(home: PathBuf, terms: &[String]) -> Result<Vec<String>, glib::Error> {
    let Some(query) = Query::new(&terms.join(" ")) else {
        return Ok(Vec::new());
    };
    walked(
        gio::spawn_blocking(move || {
            let bounds = SearchBounds {
                results: RESULTS,
                deadline: Some(Instant::now() + BUDGET),
                ..SearchBounds::DEFAULT
            };
            let mut hits = Vec::new();
            search::search(
                &home,
                &query,
                &bounds,
                &AtomicBool::new(false),
                &mut |hit| hits.push(hit),
            )
            .map(|_| ranked(hits, glib::real_time() / 1_000_000))
        })
        .await,
    )
}

/// The identifiers of `hits`, the most relevant at `now` first, ties by
/// path.
fn ranked(mut hits: Vec<Hit>, now: i64) -> Vec<String> {
    hits.sort_by(|left, right| {
        right
            .relevance(now)
            .total_cmp(&left.relevance(now))
            .then_with(|| left.path.cmp(&right.path))
    });
    hits.iter()
        .map(|hit| gio::File::for_path(&hit.path).uri().to_string())
        .collect()
}

/// The path of the result `identifier` names: a `file:` URI spelt as GIO
/// spells it -- percent-encoded, nothing to resolve -- of a file beneath
/// `home`; none for any other identifier.
#[must_use]
pub fn path_of(home: &Path, identifier: &str) -> Option<PathBuf> {
    let file = gio::File::for_uri(identifier);
    if !file.has_uri_scheme("file") || file.uri() != identifier {
        return None;
    }
    file.path()
        .filter(|path| path != home && path.starts_with(home))
}

/// What a description says of a file, looked at on GIO's pool: its name,
/// the folder it is in with the home folder written `~`, and its content
/// type.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Described {
    name: String,
    folder: String,
    content_type: String,
}

/// The description of the file at `path`, beneath `home`.
fn described(home: &Path, path: &Path) -> Described {
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    // The path is beneath the home folder ([`path_of`]), so its folder is
    // the home folder or below it.
    let below = path
        .parent()
        .and_then(|parent| parent.strip_prefix(home).ok());
    let folder = match below {
        Some(below) if !below.as_os_str().is_empty() => {
            format!("~/{}", below.to_string_lossy())
        }
        _ => "~".to_owned(),
    };
    let content_type = listing::entry(path).map_or_else(
        |_| gio::content_type_guess(Some(path), None).0.to_string(),
        |entry| browser::content_type(path, &entry),
    );
    Described {
        name,
        folder,
        content_type,
    }
}

/// The metas of `identifiers`, one for each in its order -- GNOME Shell
/// takes a meta for every identifier it asks for or none at all --: a
/// file's name, its folder as its description and its type's icon; an
/// identifier that names no file of the home is named by itself.
///
/// # Errors
///
/// D-Bus's `Failed` where the look at the files ended in a panic.
async fn metas(
    home: PathBuf,
    identifiers: Vec<String>,
) -> Result<Vec<std::collections::HashMap<String, glib::Variant>>, glib::Error> {
    let looking = gio::spawn_blocking(move || {
        Ok(identifiers
            .into_iter()
            .map(|identifier| {
                let described = path_of(&home, &identifier).map(|path| described(&home, &path));
                (identifier, described)
            })
            .collect::<Vec<_>>())
    });
    let looked = walked::<_, std::convert::Infallible>(looking.await)?;
    Ok(looked
        .into_iter()
        .map(|(identifier, described)| {
            let mut meta = std::collections::HashMap::new();
            meta.insert("id".to_owned(), identifier.to_variant());
            match described {
                Some(Described {
                    name,
                    folder,
                    content_type,
                }) => {
                    meta.insert("name".to_owned(), name.to_variant());
                    meta.insert("description".to_owned(), folder.to_variant());
                    meta.extend(
                        IconExt::to_string(&gio::content_type_get_icon(&content_type))
                            .map(|icon| ("gicon".to_owned(), icon.to_variant())),
                    );
                }
                None => {
                    meta.insert("name".to_owned(), identifier.to_variant());
                }
            }
            meta
        })
        .collect())
}

/// Opens the result `identifier`: a folder in a window of Files, a file
/// in its type's app by D-Bus activation; what could not be opened, the
/// journal says -- never which result, whose name is a document's
/// (D-20261225-0413, roadmap M22.439).
async fn activated(application: &adw::Application, home: PathBuf, identifier: &str) {
    let Some(path) = path_of(&home, identifier) else {
        journal::say(
            Priority::Warning,
            "a result the shell handed back names no file of the home folder",
        );
        return;
    };
    let looked = path.clone();
    let folder = walked::<_, std::convert::Infallible>(
        gio::spawn_blocking(move || {
            Ok(listing::entry(&looked).ok().map(|entry| {
                let folder = matches!(entry.kind, Kind::Folder | Kind::Link { to_folder: true });
                (folder, browser::content_type(&looked, &entry))
            }))
        })
        .await,
    );
    match folder {
        Ok(Some((true, _))) => application.open(&[gio::File::for_path(&path)], ""),
        Ok(Some((false, content_type))) => match activation::for_content_type(&content_type) {
            Some((_, bus_name)) => {
                let uris = [identifier.to_owned()];
                if let Err(error) = activation::ask(&bus_name, Request::Open(&uris), None).await {
                    journal::failed(
                        Priority::Warning,
                        "the search's result could not be opened",
                        &error,
                    );
                }
            }
            None => journal::say(Priority::Warning, &unopened(&content_type)),
        },
        Ok(None) | Err(_) => journal::say(Priority::Warning, "a result of the search is gone"),
    }
}

/// What the journal says of a result of the search of the type
/// `content_type` that no app opens: its type, never which result -- a
/// result's identifier is its file's URI, a person's document's name
/// (D-20261225-0413, roadmap M22.439).
fn unopened(content_type: &str) -> String {
    format!("no app opens a result of the search, of the type {content_type}")
}

#[cfg(test)]
mod tests {
    use super::{unopened, walked};

    /// Verifies: REQ-SEC-238. Technique: example, a type no app opens.
    /// Oracle: specification (D-20261225-0413: the type, never which
    /// result).
    #[test]
    fn a_result_no_app_opens_is_said_by_its_type_alone() {
        assert_eq!(
            unopened("application/x-tex"),
            "no app opens a result of the search, of the type application/x-tex"
        );
    }

    /// A walk's value is the answer; its error and its panic are D-Bus's
    /// `Failed`, the error said whole (R12.2).
    #[test]
    fn a_walk_s_value_error_and_panic_are_answered() {
        assert_eq!(walked::<u8, std::fmt::Error>(Ok(Ok(7))).ok(), Some(7));
        let error = walked::<u8, std::fmt::Error>(Ok(Err(std::fmt::Error)))
            .err()
            .unwrap_or_else(|| panic!("an error answered as a value"));
        assert!(error.matches(gio::DBusError::Failed));
        assert!(
            error.message().contains("formatting"),
            "{}",
            error.message()
        );
        let panicked = walked::<u8, std::fmt::Error>(Err(Box::new("lost")))
            .err()
            .unwrap_or_else(|| panic!("a panic answered as a value"));
        assert!(panicked.matches(gio::DBusError::Failed));
        assert_eq!(panicked.message(), "the search ended in a panic");
    }
}
