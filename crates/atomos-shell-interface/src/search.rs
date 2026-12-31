// SPDX-License-Identifier: GPL-3.0-or-later

//! The search's interface as a provider serves it: [`SEARCH`], atomos's
//! own under the desktop shell's name, GNOME's `SearchProvider2` in its
//! methods and their meaning (decision 0262's amendment below point 3,
//! proposed, awaits the owner, Q-736), written once for
//! every app that provides
//! results -- its introspection, its five calls read to their arguments,
//! and its answers written in the one shape the shell reads
//! ([`crate::items::metas`]), so that no provider writes a description's
//! dictionary of its own.
//!
//! `ActivateResult` and `LaunchSearch` end in the activation token of the
//! person's act -- the empty string where the shell has none -- where
//! GNOME's end in an X11 time stamp: the same word, that a person asked and
//! when, in the form a Wayland compositor judges it by, so that the window
//! a provider shows for it takes the focus (the rulebook's R22.88; the
//! brief searchfocus). Another signature is another name (the
//! coordinator's ruling of 2026-12-31): a provider written to GNOME's
//! text is never called with what it does not take, and the shell says an
//! entry that names GNOME's interface and asks it nothing.
//!
//! A provider answers each call with an [`Answer`] of the call's kind:
//! [`register`] serves it at the application's object path, holding
//! nothing itself, so that what the provider holds while it answers (its
//! application, a helper) is its own.

use std::future::Future;

use atomos_activation::Activation;
use atomos_shell_model::provided::{Meta, SEARCH};
use gio::prelude::*;

/// The interface's introspection, GNOME Shell's
/// `data/dbus-interfaces/org.gnome.Shell.SearchProvider2.xml` under
/// atomos's name, with the activation token in the place of its time
/// stamp.
pub const XML: &str = r#"<node>
  <interface name="de.ts13.atomos.DesktopShell.SearchProvider1">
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
      <arg type="s" name="activation_token" direction="in"/>
    </method>
    <method name="LaunchSearch">
      <arg type="as" name="terms" direction="in"/>
      <arg type="s" name="activation_token" direction="in"/>
    </method>
  </interface>
</node>"#;

/// The interface's description, read from [`XML`].
///
/// # Errors
///
/// GIO's, where the introspection does not read, and
/// `org.freedesktop.DBus.Error.UnknownInterface` where it does not
/// describe [`SEARCH`].
pub fn info() -> Result<gio::DBusInterfaceInfo, glib::Error> {
    info_of(XML)
}

/// The description of [`SEARCH`] in the introspection `xml`.
fn info_of(xml: &str) -> Result<gio::DBusInterfaceInfo, glib::Error> {
    gio::DBusNodeInfo::for_xml(xml)?
        .lookup_interface(SEARCH)
        .ok_or_else(|| glib::Error::new(gio::DBusError::UnknownInterface, SEARCH))
}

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
#[derive(Debug, PartialEq, Eq)]
pub struct Activate {
    /// The result.
    pub identifier: String,
    /// The query's terms.
    pub terms: Vec<String>,
    /// The person's act, with the token the shell handed where it handed
    /// one.
    pub activation: Activation,
}

/// `LaunchSearch`'s arguments.
#[derive(Debug, PartialEq, Eq)]
pub struct Launch {
    /// The query's terms.
    pub terms: Vec<String>,
    /// The person's act, with the token the shell handed where it handed
    /// one.
    pub activation: Activation,
}

/// A call of the interface, read to its arguments.
#[derive(Debug, PartialEq, Eq)]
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

impl gio::prelude::DBusMethodCall for Call {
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
            "ActivateResult" => arguments(method, &parameters).map(
                |(identifier, terms, token): (String, Vec<String>, String)| {
                    Self::Activate(Activate {
                        identifier,
                        terms,
                        activation: Activation::of_act(Some(&token)),
                    })
                },
            ),
            "LaunchSearch" => {
                arguments(method, &parameters).map(|(terms, token): (Vec<String>, String)| {
                    Self::Launch(Launch {
                        terms,
                        activation: Activation::of_act(Some(&token)),
                    })
                })
            }
            _ => Err(glib::Error::new(
                gio::DBusError::UnknownMethod,
                &format!("{SEARCH} has no method {method}"),
            )),
        }
    }
}

/// A provider's answer to a call, of the call's kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// `GetInitialResultSet` and `GetSubsearchResultSet`: the results'
    /// identifiers, the best first.
    Results(Vec<String>),
    /// `GetResultMetas`: a description for each identifier asked, in its
    /// order.
    Metas(Vec<Meta>),
    /// `ActivateResult` and `LaunchSearch`, which answer nothing.
    Done,
}

impl Answer {
    /// The answer's out arguments, as the interface types them: `(as)`,
    /// `(aa{sv})`, or none.
    #[must_use]
    pub fn variant(&self) -> Option<glib::Variant> {
        match self {
            Self::Results(results) => Some((results.clone(),).to_variant()),
            Self::Metas(metas) => Some(glib::Variant::tuple_from_iter([described(metas)])),
            Self::Done => None,
        }
    }
}

/// The `aa{sv}` of `metas`, each with the keys the shell reads
/// ([`Meta::read`]): `id`, `name`, and `description` and `gicon` where
/// there are some.
#[must_use]
pub fn described(metas: &[Meta]) -> glib::Variant {
    glib::Variant::array_from_iter_with_type(
        glib::VariantTy::VARDICT,
        metas.iter().map(|meta| {
            let dictionary = glib::VariantDict::new(None);
            dictionary.insert("id", meta.id.as_str());
            dictionary.insert("name", meta.name.as_str());
            if let Some(description) = &meta.description {
                dictionary.insert("description", description.as_str());
            }
            if let Some(icon) = &meta.icon {
                dictionary.insert("gicon", icon.as_str());
            }
            dictionary.end()
        }),
    )
}

/// Serves the interface at `path` on `connection`, each call answered by
/// `answered`; GIO answers a call that does not read with
/// `org.freedesktop.DBus.Error.InvalidArgs` or `UnknownMethod`.
///
/// # Errors
///
/// GIO's, where the object is served already.
pub fn register<F, Answered>(
    connection: &gio::DBusConnection,
    path: &str,
    answered: F,
) -> Result<gio::RegistrationId, glib::Error>
where
    F: Fn(Call) -> Answered + 'static,
    Answered: Future<Output = Result<Answer, glib::Error>> + 'static,
{
    let info = info()?;
    connection
        .register_object(path, &info)
        .typed_method_call::<Call>()
        .invoke_and_return_future_local(move |_, _, call| {
            let answer = answered(call);
            async move { answer.await.map(|answer| answer.variant()) }
        })
        .build()
}

#[cfg(test)]
mod tests {
    use atomos_activation::Activation;
    use atomos_shell_model::provided::{Meta, SEARCH};
    use gio::prelude::DBusMethodCall;
    use glib::prelude::*;

    use super::{Activate, Answer, Call, Initial, Launch, Metas, Subsearch, info, info_of};

    /// Verifies: R21.6. Technique: partition (each method, a wrong
    /// signature, an unknown method). Oracle: specification (GNOME
    /// Shell's `org.gnome.Shell.SearchProvider2.xml`).
    #[test]
    fn every_method_is_read_to_its_arguments_and_nothing_else_reads() {
        let read = |method: &str, parameters: glib::Variant| {
            Call::parse_call("/", Some(SEARCH), method, parameters)
        };
        let terms = vec!["two".to_owned(), "terms".to_owned()];
        assert_eq!(
            read("GetInitialResultSet", (terms.clone(),).to_variant()).ok(),
            Some(Call::Initial(Initial {
                terms: terms.clone()
            }))
        );
        assert_eq!(
            read(
                "GetSubsearchResultSet",
                (vec!["a".to_owned()], terms.clone()).to_variant()
            )
            .ok(),
            Some(Call::Subsearch(Subsearch {
                previous: vec!["a".to_owned()],
                terms: terms.clone()
            }))
        );
        assert_eq!(
            read("GetResultMetas", (vec!["a".to_owned()],).to_variant()).ok(),
            Some(Call::Metas(Metas {
                identifiers: vec!["a".to_owned()]
            }))
        );
        assert_eq!(
            read("ActivateResult", ("a", terms.clone(), "t7").to_variant()).ok(),
            Some(Call::Activate(Activate {
                identifier: "a".to_owned(),
                terms: terms.clone(),
                activation: Activation::of_act(Some("t7"))
            }))
        );
        assert_eq!(
            read("LaunchSearch", (terms.clone(), "t9").to_variant()).ok(),
            Some(Call::Launch(Launch {
                terms: terms.clone(),
                activation: Activation::of_act(Some("t9"))
            }))
        );
        // The empty token is the shell's word that it has none.
        assert_eq!(
            read("LaunchSearch", (terms.clone(), "").to_variant()).ok(),
            Some(Call::Launch(Launch {
                terms: terms.clone(),
                activation: Activation::Tokenless
            }))
        );
        // GNOME's time stamp is no token: such a call reads as no call of
        // this interface.
        let stamped = read("ActivateResult", ("a", terms, 7_u32).to_variant())
            .err()
            .unwrap_or_else(|| panic!("(sasu) read as (sass)"));
        assert!(stamped.matches(gio::DBusError::InvalidArgs));
        assert_eq!(stamped.message(), "ActivateResult takes (sass), not (sasu)");
        let wrong = read("GetInitialResultSet", ("a",).to_variant())
            .err()
            .unwrap_or_else(|| panic!("(s) read as (as)"));
        assert!(wrong.matches(gio::DBusError::InvalidArgs));
        assert_eq!(wrong.message(), "GetInitialResultSet takes (as), not (s)");
        let unknown = read("GetItems", ().to_variant())
            .err()
            .unwrap_or_else(|| panic!("an unknown method read"));
        assert!(unknown.matches(gio::DBusError::UnknownMethod));
        assert_eq!(
            unknown.message(),
            "de.ts13.atomos.DesktopShell.SearchProvider1 has no method GetItems"
        );
    }

    /// Verifies: R21.6. Technique: partition (each answer's kind).
    /// Oracle: specification (the methods' out arguments) and relation
    /// (the shell's reader reads back what was written).
    #[test]
    fn each_answer_has_its_method_s_type_and_the_shell_reads_the_metas_back() {
        assert_eq!(
            Answer::Results(vec!["a".to_owned()])
                .variant()
                .map(|variant| variant.type_().as_str().to_owned()),
            Some("(as)".to_owned())
        );
        assert_eq!(Answer::Done.variant(), None);
        let metas = vec![
            Meta {
                id: "full".to_owned(),
                name: "Full".to_owned(),
                description: Some("a line more".to_owned()),
                icon: Some("weather-clear".to_owned()),
            },
            Meta {
                id: "bare".to_owned(),
                name: "Bare".to_owned(),
                description: None,
                icon: None,
            },
        ];
        let answer = Answer::Metas(metas.clone())
            .variant()
            .unwrap_or_else(|| panic!("metas answered nothing"));
        assert_eq!(answer.type_().as_str(), "(aa{sv})");
        assert_eq!(
            crate::items::metas(&answer.child_value(0)).ok(),
            Some(metas)
        );
    }

    /// Verifies: R21.6. Technique: partition (the interface's description,
    /// a node without it, a text that is no node). Oracle: specification
    /// (GNOME Shell's `org.gnome.Shell.SearchProvider2.xml`: its five
    /// methods; their arguments' types are held by the calls' tests above).
    #[test]
    fn the_introspection_describes_the_five_methods_and_nothing_else_is_taken() {
        let info = info().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for method in [
            "GetInitialResultSet",
            "GetSubsearchResultSet",
            "GetResultMetas",
            "ActivateResult",
            "LaunchSearch",
        ] {
            assert!(
                info.lookup_method(method).is_some(),
                "{SEARCH} describes no {method}"
            );
        }
        assert!(info.lookup_method("GetResultSet").is_none());
        let refused = info_of("<node/>")
            .err()
            .unwrap_or_else(|| panic!("an empty node describes {SEARCH}"));
        assert!(refused.matches(gio::DBusError::UnknownInterface));
        assert_eq!(refused.message(), SEARCH);
        assert!(info_of("<node").is_err());
    }
}
