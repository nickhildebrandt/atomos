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
//! is ([`atomos_activation`]). What it answers is untrusted and
//! read by the engine ([`atomos_shell_model::provided`]).

use std::collections::BTreeSet;
use std::path::Path;

use atomos_activation as activation;
use atomos_shell_interface::declaration;
use atomos_shell_interface::interface::GET_ITEMS;
use atomos_shell_interface::items;
use atomos_shell_model::provided::{self, Action, Item, Kind, Malformed, Meta};
use gio::prelude::*;

use crate::app_item::icon_of;

/// The longest a provider is waited for: a call past it is given up and
/// the provider shows nothing for it (decision 0262, point 6).
pub const DEADLINE_MILLISECONDS: i32 = 1000;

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
        /// The provider's name on the bus.
        provider: String,
        /// The method.
        method: &'static str,
        /// The bus's reason.
        #[source]
        source: glib::Error,
    },
    /// The answer did not read.
    #[error("{provider} answered {method} with what does not read")]
    Answer {
        /// The provider's name on the bus.
        provider: String,
        /// The method.
        method: &'static str,
        /// What was wrong with it.
        #[source]
        source: Malformed,
    },
}

/// Calls `method` of `interface` on `provider` with `parameters`, waited
/// for [`DEADLINE_MILLISECONDS`] at most; its answer's first value, where
/// it has one.
///
/// A query typed on does not cancel the call -- `SearchProvider2` has no
/// way to stop a provider's work, and GIO's cancelling of a call only
/// drops its answer -- the caller passes over an answer of a query no
/// longer shown.
async fn called(
    bus: &gio::DBusConnection,
    provider: &Declared,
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
            DEADLINE_MILLISECONDS,
        )
        .await
        .map_err(|source| Error::Call {
            provider: provider.bus_name.clone(),
            method,
            source,
        })?;
    Ok((answer.n_children() > 0).then(|| answer.child_value(0)))
}

/// `answer`, where there is one; [`Malformed::Shape`] said of `method`
/// where there is none.
fn answered(
    provider: &Declared,
    method: &'static str,
    answer: Option<glib::Variant>,
) -> Result<glib::Variant, Error> {
    answer.ok_or_else(|| Error::Answer {
        provider: provider.bus_name.clone(),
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
    provider: &Declared,
    interface: &str,
) -> Result<Vec<Item>, Error> {
    let list = called(bus, provider, interface, GET_ITEMS, None).await?;
    items::read(&answered(provider, GET_ITEMS, list)?).map_err(|source| Error::Answer {
        provider: provider.bus_name.clone(),
        method: GET_ITEMS,
        source,
    })
}

/// Runs `action` of `provider`'s application:
/// `org.freedesktop.Application.ActivateAction`, its string target where
/// it has one.
///
/// # Errors
///
/// [`Error::Call`] where the provider refused or did not answer.
pub async fn activate_action(
    bus: &gio::DBusConnection,
    provider: &Declared,
    action: &Action,
) -> Result<(), Error> {
    let target = action.target.as_deref().map(ToVariant::to_variant);
    let (method, parameters) = activation::Request::Action {
        name: &action.name,
        parameter: target.as_ref(),
    }
    .call(activation::platform_data(None));
    // `ActivateAction` answers nothing.
    called(
        bus,
        provider,
        activation::INTERFACE,
        method,
        Some(&parameters),
    )
    .await
    .map(drop)
}

/// The identifiers of the results for `terms`, asked of `provider`:
/// `GetSubsearchResultSet` within `previous` where it narrows the last
/// query, else `GetInitialResultSet`.
///
/// # Errors
///
/// [`Error::Call`] where it did not answer in time,
/// [`Error::Answer`] where the answer is no list of strings.
pub async fn results(
    bus: &gio::DBusConnection,
    provider: &Declared,
    previous: Option<(&[String], &[String])>,
    terms: &[String],
) -> Result<Vec<String>, Error> {
    let (method, parameters) = match previous {
        Some((previous_terms, previous_results)) if provided::narrows(previous_terms, terms) => (
            "GetSubsearchResultSet",
            (previous_results.to_vec(), terms.to_vec()).to_variant(),
        ),
        _ => ("GetInitialResultSet", (terms.to_vec(),).to_variant()),
    };
    let answer = called(bus, provider, provided::SEARCH, method, Some(&parameters)).await?;
    let identifiers = answered(provider, method, answer)?
        .get::<Vec<String>>()
        .ok_or(Error::Answer {
            provider: provider.bus_name.clone(),
            method,
            source: Malformed::Shape,
        })?;
    Ok(provided::results(identifiers))
}

/// What `provider` says of `identifiers`: `GetResultMetas`.
///
/// # Errors
///
/// [`Error::Call`] where it did not answer in time, [`Error::Answer`]
/// where a description does not read.
pub async fn metas(
    bus: &gio::DBusConnection,
    provider: &Declared,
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
        provider: provider.bus_name.clone(),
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
    provider: &Declared,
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
