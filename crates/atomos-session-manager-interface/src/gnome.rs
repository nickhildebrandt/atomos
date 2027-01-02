// SPDX-License-Identifier: Apache-2.0

//! Of GNOME's `org.gnome.SessionManager` at `/org/gnome/SessionManager`,
//! under the name of the same words, the three methods Chromium's engine
//! asks first outside a sandbox
//! (`services/device/wake_lock/power_save_blocker/power_save_blocker_linux.cc`)
//! and GTK asks an application's inhibitions by
//! (`gtk_application_inhibit`) -- [`DESCRIBED`], D-20261229-0227:
//!
//! - **`Inhibit(s app_id, u toplevel_xid, s reason, u flags) -> u
//!   inhibit_cookie`** ([`Inhibit`]);
//! - **`Uninhibit(u inhibit_cookie)`**, which only the connection that
//!   asked may call;
//! - **`IsInhibited(u flags) -> b is_inhibited`**.
//!
//! The rest of gnome-session's interface is not described here: what the
//! session manager still serves of it is its own until its callers ask
//! [`crate::session`] instead (D-20261229-0227).

use atomos_dbus::description::{Argument, Interface, Method};
use atomos_dbus::message::{self, Message};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};

use crate::{Flags, Malformed};

/// GNOME's name, which is its interface's as well.
pub const NAME: ReverseDomainName =
    ReverseDomainName::standard(Standard::Gnome, "org.gnome.SessionManager");

/// Its object.
pub const PATH: &str = "/org/gnome/SessionManager";

/// The error gnome-session refuses with: flags that name nothing an
/// inhibition holds off, a cookie no inhibition of the caller's has, or a
/// call the session cannot carry out.
pub const GENERAL_ERROR: ReverseDomainName =
    ReverseDomainName::standard(Standard::Gnome, "org.gnome.SessionManager.GeneralError");

/// `Inhibit`.
pub const INHIBIT: Method = Method::new(
    "Inhibit",
    &[
        Argument::new("app_id", "s"),
        Argument::new("toplevel_xid", "u"),
        Argument::new("reason", "s"),
        Argument::new("flags", "u"),
    ],
    &[Argument::new("inhibit_cookie", "u")],
);

/// `Uninhibit`.
pub const UNINHIBIT: Method =
    Method::new("Uninhibit", &[Argument::new("inhibit_cookie", "u")], &[]);

/// `IsInhibited`.
pub const IS_INHIBITED: Method = Method::new(
    "IsInhibited",
    &[Argument::new("flags", "u")],
    &[Argument::new("is_inhibited", "b")],
);

/// The three methods, as the session manager serves them and every
/// caller asks them.
pub const DESCRIBED: Interface =
    Interface::new(NAME, &[INHIBIT, UNINHIBIT, IS_INHIBITED], &[], &[]);

/// An inhibition asked for, as `Inhibit` carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inhibit {
    /// The app's identifier, as it gives it.
    pub application: String,
    /// Its X11 window, 0 on Wayland.
    pub toplevel: u32,
    /// Why, in the app's words.
    pub reason: String,
    /// What it holds off.
    pub flags: Flags,
}

impl Inhibit {
    /// The call that asks for it.
    ///
    /// # Errors
    ///
    /// None in practice: every name in it is fixed.
    pub fn call(&self) -> Result<Message, message::Error> {
        called(
            &INHIBIT,
            vec![
                self.application.as_str().into(),
                self.toplevel.into(),
                self.reason.as_str().into(),
                self.flags.bits().into(),
            ],
        )
    }

    /// The inhibition a call's `arguments` ask for, where they are
    /// `Inhibit`'s.
    ///
    /// # Errors
    ///
    /// [`Malformed::Value`] for arguments of another signature, and
    /// [`Malformed::Flags`] for bits that are no flags or none.
    pub fn read(arguments: &[Value]) -> Result<Self, Malformed> {
        let [
            Value::String(application),
            Value::Uint32(toplevel),
            Value::String(reason),
            Value::Uint32(bits),
        ] = arguments
        else {
            return Err(Malformed::Value("susu"));
        };
        Ok(Self {
            application: application.clone(),
            toplevel: *toplevel,
            reason: reason.clone(),
            flags: Flags::of(*bits).ok_or(Malformed::Flags(*bits))?,
        })
    }
}

/// The cookie the session manager answered `Inhibit` with.
///
/// # Errors
///
/// [`Malformed`] for a refusal or an answer of another signature than
/// `u`.
pub fn cookie(answer: &Message) -> Result<u32, Malformed> {
    // The signature holds one uint32.
    Ok(answer
        .returned("u")?
        .iter()
        .find_map(Value::uint32)
        .unwrap_or_default())
}

/// The call that gives the inhibition of `cookie` back.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn uninhibit(cookie: u32) -> Result<Message, message::Error> {
    called(&UNINHIBIT, vec![cookie.into()])
}

/// The call that asks whether anything holds off what `flags` name.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn is_inhibited(flags: Flags) -> Result<Message, message::Error> {
    called(&IS_INHIBITED, vec![flags.bits().into()])
}

/// Whether anything holds them off, as the session manager answered
/// `IsInhibited`.
///
/// # Errors
///
/// [`Malformed`] for a refusal or an answer of another signature than
/// `b`.
pub fn inhibited(answer: &Message) -> Result<bool, Malformed> {
    // The signature holds one boolean.
    Ok(answer
        .returned("b")?
        .iter()
        .find_map(Value::boolean)
        .unwrap_or_default())
}

/// The call of `method` with `arguments`, to the session manager.
fn called(method: &Method, arguments: Vec<Value>) -> Result<Message, message::Error> {
    Message::method_call(PATH, method.name())?
        .with_interface(NAME)?
        .with_destination(NAME.word())?
        .with_body(arguments)
}

#[cfg(test)]
mod tests {
    //! The three methods' calls and answers, written and read back.

    use std::num::NonZeroU32;

    use atomos_dbus::description::Object;
    use atomos_dbus::message::Message;
    use atomos_dbus::value::Value;
    use proptest::prelude::*;

    use super::{DESCRIBED, Inhibit, cookie, inhibited, is_inhibited, uninhibit};
    use crate::{Flags, Malformed};

    /// The answer of `body` to `call`, sent as the bus hands it on.
    fn answered(call: &Message, body: Vec<Value>) -> Message {
        call.encode(NonZeroU32::MIN)
            .and_then(|bytes| Message::read(&bytes))
            .and_then(|sent| Message::method_return(&sent))
            .and_then(|answer| answer.with_body(body))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn the_description_is_gnome_s_three_methods() {
        // Technique: example. Oracle: gnome-session's
        // org.gnome.SessionManager.xml, of which these three.
        let object = Object::new(&[&DESCRIBED])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let document = object.document();
        for written in [
            "<interface name=\"org.gnome.SessionManager\">",
            "<arg name=\"toplevel_xid\" type=\"u\" direction=\"in\"/>",
            "<method name=\"IsInhibited\">",
        ] {
            assert!(document.contains(written), "{document}");
        }
        assert_eq!(DESCRIBED.methods().len(), 3);
    }

    #[test]
    fn an_inhibition_of_no_flags_or_another_signature_is_none() {
        // Technique: breaker. Oracle: GtkApplicationInhibitFlags.
        let none = ["app".into(), 0_u32.into(), "why".into(), 0_u32.into()];
        assert_eq!(Inhibit::read(&none), Err(Malformed::Flags(0)));
        assert_eq!(
            Inhibit::read(&["app".into()]),
            Err(Malformed::Value("susu"))
        );
        let asked = is_inhibited(Flags::IDLE)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(asked.body().ok(), Some(&[Value::Uint32(8)][..]));
        assert_eq!(inhibited(&answered(&asked, vec![true.into()])), Ok(true));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: decision 0209. Technique: property. Oracle: invariant.
        ///
        /// Any inhibition is read by the session manager as it was asked,
        /// and its cookie by the caller as it was answered.
        #[test]
        fn any_inhibition_and_its_cookie_are_read_as_they_were_made(
            application in "[a-zA-Z.]{0,24}",
            toplevel in any::<u32>(),
            reason in "\\PC{0,24}",
            bits in 1_u32..32,
            given in any::<u32>(),
        ) {
            let asked = Inhibit {
                application,
                toplevel,
                reason,
                flags: Flags::of(bits).unwrap_or(Flags::IDLE),
            };
            let call = asked.call().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            prop_assert_eq!(Inhibit::read(call.body().unwrap_or_default()), Ok(asked));
            prop_assert_eq!(cookie(&answered(&call, vec![given.into()])), Ok(given));
            let back = uninhibit(given).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            prop_assert_eq!(back.body().ok(), Some(&[Value::Uint32(given)][..]));
        }
    }
}
