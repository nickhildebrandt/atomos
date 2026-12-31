// SPDX-License-Identifier: Apache-2.0

//! A window shown for a person's act that reached the app by no
//! launcher's call: a result of the overview's search that the app's own
//! search provider opens by its own action, in its own process.
//!
//! GTK gives a window the activation token of an act that came through
//! `org.freedesktop.Application` (decision 0238): `GtkApplication` takes it
//! from the call's platform data, and the window shown next takes it. A
//! provider runs its own action where no platform data reaches;
//! [`handing`] holds the token the shell's call carried while the action
//! runs, and the action shows its window by [`present`], which sets the
//! token as the window's startup ID before the window is presented -- GTK
//! hands it to the compositor (`xdg_activation_v1`) as the window maps, or
//! at once for one shown already --, so that the window takes the keyboard
//! (the rulebook's R22.88; the review of the block searchfocus, decision 2).
//!
//! A token is taken once, by the first window presented while it is held,
//! and held only while the action runs: one no window took is dropped as
//! [`handing`] returns, never left for a window shown later, which it would
//! give the focus no act of the person's asked for. It is never printed.
//!
//! A window test holds an app to it by [`taken_by`]: the tokens a window
//! took. GTK writes a window's startup ID and reads it back to no one --
//! its property notifies nothing, and the surface's reads back none under
//! Wayland --, so the kit keeps that record itself, for a window a test
//! watches only.

use std::cell::RefCell;
use std::rc::Rc;

use gtk::prelude::*;

thread_local! {
    /// The token held for the action that runs, where one is
    /// ([`handing`]).
    static HANDED: RefCell<Option<String>> = const { RefCell::new(None) };

    /// The windows a test watches, each with the tokens it took
    /// ([`taken_by`]); none outside the tests.
    static WATCHED: RefCell<Vec<(glib::WeakRef<gtk::Window>, Taken)>> =
        const { RefCell::new(Vec::new()) };
}

/// The tokens a watched window took, in order.
pub type Taken = Rc<RefCell<Vec<String>>>;

/// What was held before [`handing`] began, put back as it ends -- also
/// where the action panicked.
struct Held(Option<String>);

impl Drop for Held {
    fn drop(&mut self) {
        let before = self.0.take();
        HANDED.with(|handed| handed.replace(before));
    }
}

/// Runs `act` -- the app's own action, which shows a window by
/// [`present`] -- for the person's act whose activation token is `token`,
/// the empty string for none, as a search provider's call carries it
/// (`atomos_activation::Activation::handed`); returns what `act` returns.
/// The first window `act` presents takes the token; none takes it after.
pub fn handing<T>(token: String, act: impl FnOnce() -> T) -> T {
    let held = (!token.is_empty()).then_some(token);
    let _before = Held(HANDED.with(|handed| handed.replace(held)));
    act()
}

/// Presents `window`: with the token [`handing`] holds, where it holds
/// one, as its startup ID, set before it is presented and taken so that no
/// other window takes it; as GTK presents it otherwise -- for an action a
/// launcher asked, with the token GTK took from the call itself.
pub fn present(window: &impl IsA<gtk::Window>) {
    if let Some(token) = HANDED.with(RefCell::take) {
        window.set_startup_id(&token);
        WATCHED.with(|watched| {
            for (watched, taken) in watched.borrow().iter() {
                if watched.upgrade().as_ref() == Some(window.upcast_ref()) {
                    taken.borrow_mut().push(token.clone());
                }
            }
        });
    }
    window.present();
}

/// The tokens `window` takes from now on as its startup ID by [`present`],
/// in order, on this thread: for a window test that holds an app's action
/// to show its window for the person's act. A window dropped is watched no
/// more.
#[must_use]
pub fn taken_by(window: &impl IsA<gtk::Window>) -> Taken {
    let taken = Taken::default();
    WATCHED.with(|watched| {
        let mut watched = watched.borrow_mut();
        watched.retain(|(window, _)| window.upgrade().is_some());
        watched.push((
            window.upcast_ref::<gtk::Window>().downgrade(),
            taken.clone(),
        ));
    });
    taken
}
