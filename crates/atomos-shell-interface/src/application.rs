// SPDX-License-Identifier: GPL-3.0-or-later

//! The one call the shell and the apps that offer file actions ask of
//! another app: `org.freedesktop.Application.ActivateAction` (the Desktop
//! Entry Specification, "D-Bus Activation"; decision 0239), on the app's
//! own name and object, started by the bus where it does not run, with
//! the person's activation token in its platform data where the act came
//! with one -- the window it raises is focused as the person's (decision
//! 0238).

use atomos_app_id::AppId;
use atomos_dbus::message::{Error, Message};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

/// The interface every activatable app serves.
pub const APPLICATION: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.Application");

/// The call that runs an action of the app's.
pub const ACTIVATE_ACTION: &str = "ActivateAction";

/// The platform data's key of the activation token (the Wayland protocol's
/// token).
pub const ACTIVATION_TOKEN: &str = "activation-token";

/// The platform data's key under which the same token is carried for the
/// toolkits that read the startup notification's identifier (GTK 3), as
/// GIO writes both (decision 0238).
pub const STARTUP_ID: &str = "desktop-startup-id";

/// The platform data of a call made with the activation `token`, where
/// the person's act came with one: the token under both keys.
#[must_use]
pub fn platform_data(token: Option<&str>) -> Array {
    Array::variant_dictionary(token.into_iter().flat_map(|token| {
        [ACTIVATION_TOKEN, STARTUP_ID].map(|key| (key.to_owned(), Value::from(token)))
    }))
}

/// The call that asks `app` to run its action `action` with `parameter`,
/// where it takes one, and the activation `token` where the person's act
/// came with one: `ActivateAction(s, av, a{sv})` on the app's own name and
/// object, its answer asked for.
///
/// # Errors
///
/// atomos-dbus's, where the message cannot be made of the app's name and
/// path. A NUL inside a text, which no D-Bus string carries, is refused
/// as the call is sent.
pub fn activate_action(
    app: &AppId,
    action: &str,
    parameter: Option<Value>,
    token: Option<&str>,
) -> Result<Message, Error> {
    activate_action_at(app.as_str(), &app.object_path(), action, parameter, token)
}

/// [`activate_action`] of the app named `destination` on the bus, whose
/// `org.freedesktop.Application` is at `path`: a provider's, as the shell
/// keeps it.
///
/// # Errors
///
/// atomos-dbus's, where the message cannot be made of `destination` and
/// `path`.
pub fn activate_action_at(
    destination: &str,
    path: &str,
    action: &str,
    parameter: Option<Value>,
    token: Option<&str>,
) -> Result<Message, Error> {
    let parameters = Array::of_variants(parameter);
    Message::method_call(path, ACTIVATE_ACTION)?
        .with_interface(APPLICATION)?
        .with_destination(destination)?
        .with_body(vec![
            action.into(),
            Value::Array(parameters),
            Value::Array(platform_data(token)),
        ])
}

#[cfg(test)]
mod tests {
    use atomos_app_id::AppId;
    use atomos_dbus::value::{Array, Value};

    use super::{ACTIVATION_TOKEN, STARTUP_ID, activate_action, activate_action_at, platform_data};

    /// The app the tests ask.
    fn app() -> AppId {
        "org.example.Viewer"
            .parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: R18.9, R22.88. Technique: decision table (a parameter or
    /// none, a token or none). Oracle: specification (the Desktop Entry
    /// Specification's `ActivateAction(s av a{sv})`, GIO's platform keys).
    #[test]
    fn an_action_is_asked_on_the_app_s_own_name_with_the_person_s_token() {
        let uris = Value::Array(Array::of_strings(vec!["file:///a".to_owned()]));
        let asked = activate_action(&app(), "convert", Some(uris.clone()), Some("t-1"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            asked.destination().map(ToString::to_string).as_deref(),
            Some("org.example.Viewer")
        );
        assert_eq!(
            asked.path().map(ToString::to_string).as_deref(),
            Some("/org/example/Viewer")
        );
        assert_eq!(
            asked.interface().map(ToString::to_string).as_deref(),
            Some("org.freedesktop.Application")
        );
        assert_eq!(
            asked.member().map(ToString::to_string).as_deref(),
            Some("ActivateAction")
        );
        assert_eq!(asked.signature().to_string(), "sava{sv}");
        let body = asked.body().unwrap_or_default();
        assert_eq!(body.first(), Some(&Value::from("convert")));
        let Some(Value::Array(parameters)) = body.get(1) else {
            panic!("no parameters: {body:?}");
        };
        assert_eq!(parameters.items(), [Value::Variant(Box::new(uris))]);
        assert_eq!(body.get(2), Some(&Value::Array(platform_data(Some("t-1")))));
        let bare = activate_action(&app(), "show", None, None)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let Some(Value::Array(none)) = bare.body().unwrap_or_default().get(1) else {
            panic!("no parameters");
        };
        assert_eq!(none.items(), []);
        assert_eq!(
            bare.body().unwrap_or_default().get(2),
            Some(&Value::Array(platform_data(None)))
        );
        assert!(activate_action_at("org.example.Viewer", "no path", "show", None, None).is_err());
        assert!(activate_action_at(":bad name", "/a", "show", None, None).is_err());
    }

    /// Verifies: R22.88. Technique: partition (a token, none). Oracle:
    /// specification (decision 0238: the token under both keys).
    #[test]
    fn the_token_is_carried_under_both_keys_or_none() {
        assert_eq!(platform_data(None).items(), []);
        // Each key's value a variant holding the token's string, once: as
        // GIO writes it and GTK reads it (`g_variant_get_string` of the
        // boxed value).
        let entry = |key: &str| {
            Value::DictEntry(Box::new((
                Value::from(key),
                Value::Variant(Box::new(Value::from("t"))),
            )))
        };
        assert_eq!(
            platform_data(Some("t")).items(),
            [entry(ACTIVATION_TOKEN), entry(STARTUP_ID)]
        );
    }
}
