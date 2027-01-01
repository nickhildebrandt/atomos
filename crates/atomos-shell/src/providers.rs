// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/remoteSearch.js`; ported to Rust, the providers declared by
//! `Implements=` in the image alone, each call with a deadline.
//!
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
//! is ([`atomos_activation`]). What it answers is untrusted and
//! read by the engine ([`atomos_shell_model::provided`]).

use std::collections::BTreeSet;
use std::path::Path;

use atomos_activation as activation;
use atomos_shell_interface::declaration;
use atomos_shell_interface::interface::GET_ITEMS;
use atomos_shell_interface::items;
use atomos_shell_model::provided::{self, Action, Item, Kind, Malformed, Meta, Provider};
use atomos_shell_model::search::Question;
use gio::prelude::*;

use crate::app_item::icon_of;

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
    /// The provider of a desktop entry: where it declares a kind and its
    /// file lies beneath `installed` ([`declaration::of`]).
    #[must_use]
    pub fn of(info: &gio::AppInfo, installed: &Path) -> Option<Self> {
        let declaration = declaration::of(info, installed)?;
        Some(Self {
            desktop_id: declaration.desktop_id,
            bus_name: declaration.bus_name,
            path: declaration.path,
            name: info.name().into(),
            icon: icon_of(Some(info)),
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

/// Every provider the entries beneath `installed` declare --
/// [`declaration::INSTALLED`], or a test's directory -- in the desktop's
/// one order of their names ([`atomos_matching::compare_names`], decision
/// 0205), and then of their IDs.
#[must_use]
pub fn declared(installed: &Path) -> Vec<Declared> {
    let mut providers: Vec<Declared> = gio::AppInfo::all()
        .iter()
        .filter_map(|info| Declared::of(info, installed))
        .collect();
    in_order(&mut providers);
    providers
}

/// Puts `providers` in the order [`declared`] lists them in: by their
/// names, and of one name by their IDs, so that the list does not follow
/// the order GIO happened to read the entries in.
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
        /// The bus's reason.
        #[source]
        source: glib::Error,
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

/// Calls `method` of `interface` on `provider` with `parameters`, waited
/// for the providers' deadline at most
/// ([`provided::DEADLINE_MILLISECONDS`]); its answer's first value, where
/// it has one.
///
/// A query typed on does not cancel the call -- `SearchProvider2` has no
/// way to stop a provider's work, and GIO's cancelling of a call only
/// drops its answer -- the caller passes over an answer of a query no
/// longer shown.
async fn called(
    bus: &gio::DBusConnection,
    provider: &Provider,
    interface: &str,
    method: &'static str,
    parameters: Option<&glib::Variant>,
) -> Result<Option<glib::Variant>, Error> {
    let answer = bus
        .call_future(
            Some(&provider.bus_name),
            &provider.path,
            interface,
            method,
            parameters,
            None,
            gio::DBusCallFlags::NONE,
            i32::from(provided::DEADLINE_MILLISECONDS),
        )
        .await
        .map_err(|source| Error::Call {
            provider: provider.clone(),
            method,
            source,
        })?;
    Ok((answer.n_children() > 0).then(|| answer.child_value(0)))
}

/// `answer`, where there is one; [`Malformed::Shape`] said of `method`
/// where there is none.
fn answered(
    provider: &Provider,
    method: &'static str,
    answer: Option<glib::Variant>,
) -> Result<glib::Variant, Error> {
    answer.ok_or_else(|| Error::Answer {
        provider: provider.clone(),
        method,
        source: Malformed::Shape,
    })
}

/// The items `provider` serves under `interface`, read whole.
///
/// # Errors
///
/// [`Error::Call`] where it did not answer in time, [`Error::Answer`]
/// where the answer does not read.
pub async fn items_of(
    bus: &gio::DBusConnection,
    provider: &Provider,
    interface: &str,
) -> Result<Vec<Item>, Error> {
    let list = called(bus, provider, interface, GET_ITEMS, None).await?;
    items::read(&answered(provider, GET_ITEMS, list)?).map_err(|source| Error::Answer {
        provider: provider.clone(),
        method: GET_ITEMS,
        source,
    })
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
    let target = action.target.as_deref().map(ToVariant::to_variant);
    let (method, parameters) = activation::Request::Action {
        name: &action.name,
        parameter: target.as_ref(),
    }
    .call(activation::platform_data(token));
    // `ActivateAction` answers nothing.
    called(
        bus,
        application,
        activation::INTERFACE,
        method,
        Some(&parameters),
    )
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
    let (method, parameters) = match question {
        Question::Within { results, terms } => {
            ("GetSubsearchResultSet", (results, terms).to_variant())
        }
        Question::Initial { terms } => ("GetInitialResultSet", (terms,).to_variant()),
    };
    let answer = called(bus, provider, provided::SEARCH, method, Some(&parameters)).await?;
    answered(provider, method, answer)?
        .get::<Vec<String>>()
        .ok_or_else(|| Error::Answer {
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
    let method = "GetResultMetas";
    let answer = called(
        bus,
        provider,
        provided::SEARCH,
        method,
        Some(&(identifiers.to_vec(),).to_variant()),
    )
    .await?;
    items::metas(&answered(provider, method, answer)?).map_err(|source| Error::Answer {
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
    let (method, parameters) = match identifier {
        Some(identifier) => (
            "ActivateResult",
            (identifier, terms.to_vec(), timestamp).to_variant(),
        ),
        None => ("LaunchSearch", (terms.to_vec(), timestamp).to_variant()),
    };
    called(bus, provider, provided::SEARCH, method, Some(&parameters))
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
