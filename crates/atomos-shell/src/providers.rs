// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's providers (decision 0262): the apps whose desktop entries
//! declare, by `Implements=`, what they contribute -- search results, live
//! items, date-menu entries -- and the calls the shell makes of them on
//! the session bus, each with a deadline.
//!
//! A provider is trusted only where the image declared it: its entry lies
//! beneath the image's read-only `/usr` ([`declaration::INSTALLED`]),
//! never in the person's own data directory nor in one a process added to
//! `XDG_DATA_DIRS`, and it is served by the name its desktop file ID
//! makes, at the path of that name, where its `org.freedesktop.Application`
//! is. What it answers is untrusted and read by the engine
//! ([`atomos_shell_model::provided`]); each call and answer is made and
//! read by atomos-dbus from the interface's one description, GDBus only
//! carrying their bytes ([`carried`]).

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use atomos_dbus::message::Message;
use atomos_dbus::value::Value;
use atomos_desktop_entry::installed::{App, Installed};
use atomos_desktop_entry::keyfile::Locale;
use atomos_desktop_kit::carried;
use atomos_shell_interface::interface::{GET_ITEMS, Interface};
use atomos_shell_interface::search::{Activate, Answer, Call, Initial, Launch, Metas, Subsearch};
use atomos_shell_interface::{application, declaration, items};
use atomos_shell_model::provided::{self, Action, Item, Kind, Malformed, Meta, Provider};
use atomos_shell_model::search::Question;

use crate::app_item::icon_of;

/// How long a provider is waited for: the providers' deadline
/// ([`provided::DEADLINE_MILLISECONDS`]).
fn deadline() -> Duration {
    Duration::from_millis(u64::from(provided::DEADLINE_MILLISECONDS))
}

/// An app that declares itself a provider.
#[derive(Debug, Clone)]
pub struct Declared {
    /// Its desktop file ID.
    pub desktop_id: String,
    /// Its name on the bus.
    pub bus_name: String,
    /// Its object path.
    pub path: String,
    /// Its name, as a person reads it.
    pub name: String,
    /// Its icon.
    pub icon: gio::Icon,
    /// What it provides.
    pub kinds: BTreeSet<Kind>,
}

impl Declared {
    /// The provider of an installed app: where its entry declares a kind
    /// and its file lies beneath `installed` ([`declaration::of`]); its
    /// name in `locale`.
    #[must_use]
    pub fn of(app: &App, installed: &Path, locale: Option<&Locale>) -> Option<Self> {
        let declaration = declaration::of(app, installed)?;
        Some(Self {
            desktop_id: declaration.desktop_id,
            bus_name: declaration.bus_name,
            path: declaration.path,
            name: app.name(locale),
            icon: icon_of(Some(app)),
            kinds: declaration.kinds,
        })
    }

    /// Whether it provides `kind`.
    #[must_use]
    pub fn provides(&self, kind: Kind) -> bool {
        self.kinds.contains(&kind)
    }

    /// Its provider of `kind`: its name, at the kind's path.
    #[must_use]
    pub fn provider(&self, kind: Kind) -> Provider {
        Provider::of(kind, &self.bus_name, &self.path)
    }

    /// The object of its `org.freedesktop.Application`, whose actions its
    /// items run. It is reached as a provider is, by a name and a path, so
    /// it is kept as a [`Provider`]: the same value as its search's, since
    /// every kind but the commands is served at that path too (decision
    /// 0262, point 1).
    #[must_use]
    pub fn application(&self) -> Provider {
        Provider {
            bus_name: self.bus_name.clone(),
            path: self.path.clone(),
        }
    }
}

/// Every provider the entries of `table` beneath `installed` declare --
/// [`declaration::INSTALLED`], or a test's directory -- each named in
/// `locale`, in the desktop's one order of their names
/// ([`atomos_matching::compare_names`], decision 0205), and then of their
/// IDs. The table of the applications installed is the one the shell's
/// list and search read: no file is read here.
#[must_use]
pub fn declared(table: &Installed, installed: &Path, locale: Option<&Locale>) -> Vec<Declared> {
    let mut providers: Vec<Declared> = table
        .apps()
        .iter()
        .filter_map(|app| Declared::of(app, installed, locale))
        .collect();
    in_order(&mut providers);
    providers
}

/// Puts `providers` in the order [`declared`] lists them in: by their
/// names, and of one name by their IDs, so that the list does not follow
/// the order the entries were read in.
fn in_order(providers: &mut [Declared]) {
    providers.sort_by(|one, other| {
        atomos_matching::compare_names(&one.name, &other.name)
            .then_with(|| one.desktop_id.cmp(&other.desktop_id))
    });
}

/// Why a provider's answer was not taken.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The call failed: refused, past its deadline, or the provider could
    /// not be started.
    #[error("{provider} did not answer {method}")]
    Call {
        /// The provider.
        provider: Provider,
        /// The method.
        method: &'static str,
        /// The bus's reason, boxed: GDBus's error is large beside the
        /// answer.
        #[source]
        source: Box<carried::Error>,
    },
    /// The answer did not read.
    #[error("{provider} answered {method} with what does not read")]
    Answer {
        /// The provider.
        provider: Provider,
        /// The method.
        method: &'static str,
        /// What was wrong with it.
        #[source]
        source: Malformed,
    },
}

/// `call` of `method` asked of `provider` on `bus`, made by atomos-dbus and
/// waited for the providers' deadline at most; its answer.
///
/// A query typed on does not cancel the call -- `SearchProvider2` has no
/// way to stop a provider's work -- the caller passes over an answer of a
/// query no longer shown.
async fn called(
    bus: &gio::DBusConnection,
    provider: &Provider,
    method: &'static str,
    call: Result<Message, atomos_dbus::message::Error>,
) -> Result<Message, Error> {
    let failed = |source| Error::Call {
        provider: provider.clone(),
        method,
        source: Box::new(source),
    };
    let call = call.map_err(|error| failed(carried::Error::Message(error)))?;
    carried::call(bus, &call, deadline()).await.map_err(failed)
}

/// What the answer `answer` to `method` of `provider` carries first;
/// [`Malformed::Shape`] where it carries nothing.
fn first<'a>(
    provider: &Provider,
    method: &'static str,
    answer: &'a Message,
) -> Result<&'a Value, Error> {
    answer
        .body()
        .ok()
        .and_then(<[Value]>::first)
        .ok_or_else(|| Error::Answer {
            provider: provider.clone(),
            method,
            source: Malformed::Shape,
        })
}

/// The items `provider` serves under `interface`, read whole, and the
/// unique name of the connection that answered them.
///
/// # Errors
///
/// [`Error::Call`] where it did not answer in time, [`Error::Answer`]
/// where the answer does not read.
pub async fn items_of(
    bus: &gio::DBusConnection,
    provider: &Provider,
    interface: Interface,
) -> Result<(Vec<Item>, String), Error> {
    let answer = called(
        bus,
        provider,
        GET_ITEMS,
        interface.get_items(&provider.bus_name, &provider.path),
    )
    .await?;
    let sender = answer
        .sender()
        .map_or_else(String::new, ToString::to_string);
    let list =
        items::read(first(provider, GET_ITEMS, &answer)?).map_err(|source| Error::Answer {
            provider: provider.clone(),
            method: GET_ITEMS,
            source,
        })?;
    Ok((list, sender))
}

/// Runs `action` of the application whose
/// `org.freedesktop.Application` is `application`
/// ([`Declared::application`]): `ActivateAction`, its string target where
/// it has one, handed the activation `token` where there is one, so that a
/// window the action shows takes the focus (the rulebook's R22.88).
///
/// # Errors
///
/// [`Error::Call`] where the application refused or did not answer.
pub async fn activate_action(
    bus: &gio::DBusConnection,
    application: &Provider,
    action: &Action,
    token: Option<&str>,
) -> Result<(), Error> {
    let target = action.target.as_deref().map(Value::from);
    let call = application::activate_action_at(
        &application.bus_name,
        &application.path,
        &action.name,
        target,
        token,
    );
    // `ActivateAction` answers nothing.
    called(bus, application, application::ACTIVATE_ACTION, call)
        .await
        .map(drop)
}

/// The identifiers `provider` answers `question` with, as it sent them:
/// `GetInitialResultSet`, or `GetSubsearchResultSet` within its last
/// results.
///
/// # Errors
///
/// [`Error::Call`] where it did not answer in time,
/// [`Error::Answer`] where the answer is no list of strings.
pub async fn results(
    bus: &gio::DBusConnection,
    provider: &Provider,
    question: Question,
) -> Result<Vec<String>, Error> {
    let call = match question {
        Question::Within { results, terms } => Call::Subsearch(Subsearch {
            previous: results,
            terms,
        }),
        Question::Initial { terms } => Call::Initial(Initial { terms }),
    };
    let method = call.method();
    let answer = called(
        bus,
        provider,
        method,
        call.message(&provider.bus_name, &provider.path),
    )
    .await?;
    Answer::results(answer.body().unwrap_or_default()).ok_or_else(|| Error::Answer {
        provider: provider.clone(),
        method,
        source: Malformed::Shape,
    })
}

/// What `provider` says of `identifiers`: `GetResultMetas`.
///
/// # Errors
///
/// [`Error::Call`] where it did not answer in time, [`Error::Answer`]
/// where a description does not read.
pub async fn metas(
    bus: &gio::DBusConnection,
    provider: &Provider,
    identifiers: &[String],
) -> Result<Vec<Meta>, Error> {
    let call = Call::Metas(Metas {
        identifiers: identifiers.to_vec(),
    });
    let method = call.method();
    let answer = called(
        bus,
        provider,
        method,
        call.message(&provider.bus_name, &provider.path),
    )
    .await?;
    items::metas(first(provider, method, &answer)?).map_err(|source| Error::Answer {
        provider: provider.clone(),
        method,
        source,
    })
}

/// Asks `provider` to show the result `identifier` of `terms`:
/// `ActivateResult`, or with no result, `LaunchSearch`, its own window
/// searching `terms`.
///
/// # Errors
///
/// [`Error::Call`] where it refused or did not answer in time.
pub async fn activate_result(
    bus: &gio::DBusConnection,
    provider: &Provider,
    identifier: Option<&str>,
    terms: &[String],
    timestamp: u32,
) -> Result<(), Error> {
    let call = match identifier {
        Some(identifier) => Call::Activate(Activate {
            identifier: identifier.to_owned(),
            terms: terms.to_vec(),
            timestamp,
        }),
        None => Call::Launch(Launch {
            terms: terms.to_vec(),
            timestamp,
        }),
    };
    let method = call.method();
    called(
        bus,
        provider,
        method,
        call.message(&provider.bus_name, &provider.path),
    )
    .await
    .map(drop)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use gio::prelude::*;

    use super::{Declared, in_order};

    /// A provider of `name` from the entry `desktop_id`.
    fn provider(desktop_id: &str, name: &str) -> Declared {
        Declared {
            desktop_id: desktop_id.to_owned(),
            bus_name: String::new(),
            path: String::new(),
            name: name.to_owned(),
            icon: gio::ThemedIcon::new("application-x-executable").upcast(),
            kinds: BTreeSet::new(),
        }
    }

    /// Verifies: R23.4. Technique: partition, names apart and one name
    /// twice. Oracle: specification (the one order of names, decision
    /// 0205, numbers by value; of one name, by the entry's ID).
    #[test]
    fn providers_are_in_the_one_order_of_names_and_of_one_name_by_id() {
        let mut providers = [
            provider("z.desktop", "Notes"),
            provider("c.desktop", "Track 10"),
            provider("b.desktop", "Track 9"),
            provider("a.desktop", "Notes"),
        ];
        in_order(&mut providers);
        let listed: Vec<(&str, &str)> = providers
            .iter()
            .map(|provider| (provider.name.as_str(), provider.desktop_id.as_str()))
            .collect();
        assert_eq!(
            listed,
            [
                ("Notes", "a.desktop"),
                ("Notes", "z.desktop"),
                ("Track 9", "b.desktop"),
                ("Track 10", "c.desktop"),
            ]
        );
    }
}
