// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/currentLocationController.ts`; the current location asked of
//! the desktop portal instead of `GeoClue`.
//!
//! The current location, from the desktop portal's
//! `org.freedesktop.portal.Location` (decision 0206 point 5): a session at a
//! city's accuracy, which the location service coarsens further for an
//! approximate grant (decision 0201), started once and told of every new
//! position by the portal's `LocationUpdated` signal -- never asked again
//! on a timer (R22.4). It replaces upstream's `GeoClue` client
//! (`src/app/currentLocationController.ts`), which asked `GeoClue` directly
//! at a distance of 100 m and no time threshold: an app reaches the system
//! through a portal a confinement can mediate (R1.4).
//!
//! The session is asked for only while the setting `automatic-location` is
//! on, and closed when it goes off or the window closes ([`Watch`]'s drop).
//! A machine without the portal -- the tests' private bus, which starts
//! no service -- refuses the first call at once, and the window says the
//! current location is not available, never a spinner without end (F11,
//! gw#113, gw#165).

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use atomos_places::Coordinates;
use gio::prelude::*;

/// The portal's name on the session bus.
pub const BUS_NAME: &str = "org.freedesktop.portal.Desktop";

/// The portal's object.
pub const OBJECT: &str = "/org/freedesktop/portal/desktop";

/// The location interface.
pub const INTERFACE: &str = "org.freedesktop.portal.Location";

/// A request's interface, whose `Response` answers `Start`.
pub const REQUEST: &str = "org.freedesktop.portal.Request";

/// A session's interface, whose `Close` ends it.
pub const SESSION: &str = "org.freedesktop.portal.Session";

/// The accuracy asked: a city's (`2`, the portal's `City`), the accuracy
/// upstream asked `GeoClue` for.
pub const ACCURACY_CITY: u32 = 2;

/// The distance in metres a position moves before the portal says it again:
/// a kilometre, half the forecast service's cell (decision 0206 point 3).
pub const DISTANCE_THRESHOLD: u32 = 1000;

/// The seconds between two positions at least: ten minutes, no sooner than
/// a forecast changes.
pub const TIME_THRESHOLD: u32 = 600;

/// How long a call of the portal is waited for, in milliseconds: a second,
/// since an absent portal is refused at once.
pub const CALL_TIMEOUT: i32 = 1000;

/// Why no position comes.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The portal could not be asked: none runs, or it refused the call.
    #[error("the desktop portal's location could not be asked")]
    Absent(#[source] glib::Error),
    /// The portal answered with something else than its interface says.
    #[error("the desktop portal's location answered {0}, which its interface does not")]
    Malformed(String),
    /// The person, or the portal, refused the location.
    #[error("the desktop portal refused the location, answering {0}")]
    Refused(u32),
}

/// What the portal says, as it says it: a position, or why none comes.
pub type Update = Result<Coordinates, Error>;

/// A session of the portal, watched: its signals unsubscribed and the
/// session closed when it is dropped.
#[derive(Debug)]
pub struct Watch {
    /// The connection the session is on.
    connection: gio::DBusConnection,
    /// The session's handle, once the portal has made it.
    session: Rc<RefCell<Option<glib::GString>>>,
    /// The signals watched: the session's positions and the start's
    /// response.
    subscriptions: Vec<gio::SignalSubscription>,
    /// The token the session and its request are named by, the watch's
    /// own: the portal's `handle_token`, a name that grants nothing.
    handle_token: String,
    /// Whether the watch was dropped: a session the portal makes after it
    /// is closed at once, and nothing more is said.
    ended: Rc<Cell<bool>>,
}

impl Watch {
    /// The token the session and its request are named by.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.handle_token
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.ended.set(true);
        self.subscriptions.clear();
        if let Some(session) = self.session.take() {
            close(&self.connection, &session);
        }
    }
}

/// Closes the session `handle` names. The answer is nobody's: a session
/// closed or gone is the same.
fn close(connection: &gio::DBusConnection, handle: &str) {
    connection.call(
        Some(BUS_NAME),
        handle,
        SESSION,
        "Close",
        None,
        None,
        gio::DBusCallFlags::NONE,
        CALL_TIMEOUT,
        gio::Cancellable::NONE,
        |_| {},
    );
}

/// The token of the next watch: `prefix` and a number no watch of the
/// process had before, so that a session and a request made while an
/// earlier one is still closing are never confused with it.
fn token(prefix: &str) -> String {
    static WATCHES: AtomicU64 = AtomicU64::new(0);
    // Ordering: Relaxed -- a sequence that only makes the tokens unique; nothing else is
    // published through it.
    format!("{prefix}_{}", WATCHES.fetch_add(1, Ordering::Relaxed))
}

/// The part of a name a portal's object path holds for it: the unique
/// name without its colon, its dots as underscores (`:1.42` is `1_42`).
#[must_use]
pub fn escaped(unique_name: &str) -> String {
    unique_name.trim_start_matches(':').replace('.', "_")
}

/// The path of the request `token` names, of the connection whose unique
/// name is `unique_name`.
#[must_use]
pub fn request_path(unique_name: &str, token: &str) -> String {
    format!("{OBJECT}/request/{}/{token}", escaped(unique_name))
}

/// The options of `CreateSession`: the session's token, and the city's
/// accuracy and thresholds.
#[must_use]
pub fn session_options(token: &str) -> glib::Variant {
    let options = glib::VariantDict::new(None);
    options.insert("session_handle_token", token);
    options.insert("distance-threshold", DISTANCE_THRESHOLD);
    options.insert("time-threshold", TIME_THRESHOLD);
    options.insert("accuracy", ACCURACY_CITY);
    glib::Variant::tuple_from_iter([options.end()])
}

/// The position a `LocationUpdated` signal's parameters hold for the session
/// `session`; none for another session's.
///
/// # Errors
///
/// [`Error::Malformed`], for parameters of another type or a position
/// without its latitude or longitude.
#[must_use]
pub fn updated(session: &str, parameters: &glib::Variant) -> Option<Update> {
    let Some((handle, location)) =
        parameters.get::<(glib::variant::ObjectPath, glib::VariantDict)>()
    else {
        return Some(Err(Error::Malformed(parameters.type_().to_string())));
    };
    if handle.as_str() != session {
        return None;
    }
    let coordinate = |key: &str| location.lookup::<f64>(key).ok().flatten();
    Some(match (coordinate("Latitude"), coordinate("Longitude")) {
        (Some(latitude), Some(longitude))
            if (-90.0..=90.0).contains(&latitude) && (-180.0..=180.0).contains(&longitude) =>
        {
            Ok(Coordinates {
                latitude,
                longitude,
            })
        }
        _ => Err(Error::Malformed(
            "a position without its coordinates".to_owned(),
        )),
    })
}

/// The refusal a `Response` signal's parameters say: none where the portal
/// started the session (`0`).
#[must_use]
pub fn responded(parameters: &glib::Variant) -> Option<Error> {
    match parameters.get::<(u32, glib::VariantDict)>() {
        Some((0, _)) => None,
        Some((response, _)) => Some(Error::Refused(response)),
        None => Some(Error::Malformed(parameters.type_().to_string())),
    }
}

/// Watches the current location on `connection`: makes a session, starts
/// it, and hands `update` every position the portal says for it and the
/// error that ends it, on the main thread, until the watch is dropped. The
/// session and its request are named by `prefix` and a number of the
/// watch's own ([`Watch::token`]).
pub fn watch(
    connection: &gio::DBusConnection,
    prefix: &str,
    update: impl Fn(Update) + 'static,
) -> Watch {
    let token = self::token(prefix);
    let ended = Rc::new(Cell::new(false));
    let update = Rc::new(update);
    let session = Rc::new(RefCell::new(None::<glib::GString>));
    let mut subscriptions = Vec::new();
    let unique = connection
        .unique_name()
        .map_or_default(|name| name.to_string());
    let request = request_path(&unique, &token);
    let responding = update.clone();
    subscriptions.push(connection.subscribe_to_signal(
        Some(BUS_NAME),
        Some(REQUEST),
        Some("Response"),
        Some(&request),
        None,
        gio::DBusSignalFlags::NONE,
        move |signal| {
            if let Some(error) = responded(signal.parameters) {
                responding(Err(error));
            }
        },
    ));
    let watched = session.clone();
    let positions = update.clone();
    subscriptions.push(connection.subscribe_to_signal(
        Some(BUS_NAME),
        Some(INTERFACE),
        Some("LocationUpdated"),
        Some(OBJECT),
        None,
        gio::DBusSignalFlags::NONE,
        move |signal| {
            let said = watched
                .borrow()
                .as_deref()
                .and_then(|handle| updated(handle, signal.parameters));
            if let Some(said) = said {
                positions(said);
            }
        },
    ));
    glib::spawn_future_local({
        let (connection, token, session, ended) = (
            connection.clone(),
            token.clone(),
            session.clone(),
            ended.clone(),
        );
        async move {
            let result = started(&connection, &token, &session, &ended).await;
            if let (Err(error), false) = (result, ended.get()) {
                update(Err(error));
            }
        }
    });
    Watch {
        connection: connection.clone(),
        session,
        subscriptions,
        handle_token: token,
        ended,
    }
}

/// Makes the session and starts it, its handle kept in `session`; a
/// session made after the watch `ended` is closed at once.
async fn started(
    connection: &gio::DBusConnection,
    token: &str,
    session: &RefCell<Option<glib::GString>>,
    ended: &Cell<bool>,
) -> Result<(), Error> {
    let made = connection
        .call_future(
            Some(BUS_NAME),
            OBJECT,
            INTERFACE,
            "CreateSession",
            Some(&session_options(token)),
            None,
            gio::DBusCallFlags::NONE,
            CALL_TIMEOUT,
        )
        .await
        .map_err(Error::Absent)?;
    let Some((handle,)) = made.get::<(glib::variant::ObjectPath,)>() else {
        return Err(Error::Malformed(made.type_().to_string()));
    };
    if ended.get() {
        close(connection, handle.as_str());
        return Ok(());
    }
    session.replace(Some(glib::GString::from(handle.as_str())));
    let options = glib::VariantDict::new(None);
    options.insert("handle_token", token);
    let parameters =
        glib::Variant::tuple_from_iter([handle.to_variant(), "".to_variant(), options.end()]);
    connection
        .call_future(
            Some(BUS_NAME),
            OBJECT,
            INTERFACE,
            "Start",
            Some(&parameters),
            None,
            gio::DBusCallFlags::NONE,
            CALL_TIMEOUT,
        )
        .await
        .map_err(Error::Absent)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use glib::prelude::*;

    use super::{Error, responded, updated};

    /// A `LocationUpdated` signal's parameters: `session` and the position
    /// `set` holds.
    fn signal(session: &str, set: &[(&str, f64)]) -> glib::Variant {
        let location = glib::VariantDict::new(None);
        for (key, value) in set {
            location.insert(key, *value);
        }
        let path = glib::variant::ObjectPath::try_from(session.to_owned()).expect("a path");
        glib::Variant::tuple_from_iter([path.to_variant(), location.end()])
    }

    #[test]
    fn a_position_is_read_for_its_own_session_alone() {
        let oslo = signal("/session/a", &[("Latitude", 59.9), ("Longitude", 10.7)]);
        let read = updated("/session/a", &oslo)
            .expect("an update")
            .expect("a position");
        assert!((read.latitude - 59.9).abs() < 1e-9);
        assert!(updated("/session/b", &oslo).is_none(), "another session's");
        for malformed in [
            signal("/session/a", &[("Latitude", 59.9)]),
            signal("/session/a", &[("Latitude", 91.0), ("Longitude", 10.7)]),
            ("/session/a",).to_variant(),
        ] {
            assert!(
                matches!(
                    updated("/session/a", &malformed),
                    Some(Err(Error::Malformed(_)))
                ),
                "{malformed}"
            );
        }
    }

    #[test]
    fn a_response_says_whether_the_session_started() {
        let options = || glib::VariantDict::new(None).end();
        let response = |code: u32| glib::Variant::tuple_from_iter([code.to_variant(), options()]);
        assert!(responded(&response(0)).is_none());
        assert!(matches!(responded(&response(1)), Some(Error::Refused(1))));
        assert!(matches!(
            responded(&("refused",).to_variant()),
            Some(Error::Malformed(_))
        ));
    }
}
