// SPDX-License-Identifier: Apache-2.0

//! A signal a test emits by name whose handler, connected by gtk-rs's
//! typed `connect_*`, returns an object: a tab view's `create-window`, by
//! which libadwaita asks for the window of a tab dragged out of its own.
//!
//! Such a handler returns its object without a reference of its own --
//! libadwaita annotates the signal's return `transfer none`, and gtk-rs's
//! typed handler returns a borrowed pointer -- and GLib's marshaller takes
//! the returned object into the emission's return value as if it held
//! one. libadwaita emits by `g_signal_emit`, which copies that value out
//! to its caller, a reference added, before it lets the value go: one
//! taken and one given, the count kept. A test emits by name, which is
//! `g_signal_emitv`: the return value itself is handed to it, and letting
//! it go gives back a reference nobody took. The object is then one
//! reference short, and finalized while its owner still holds it -- Files'
//! window test of a tab moved into a window of its own let go of the new
//! window's tab view finalized, `g_object_unref: assertion 'G_IS_OBJECT
//! (object)' failed`, in every run of the target (2026-12-30), a use of
//! freed memory that any later test of the process could meet.
//!
//! A handler built as a closure of glib-rs's own -- a template's callback,
//! `connect_closure` -- returns a value it owns, a reference of its own in
//! it (glib-rs's closure marshaller), and an emission by name of its
//! signal is balanced as it stands: Files' and the Console's tab
//! overviews' `create-tab` are such.

use std::mem::ManuallyDrop;

use gtk::glib;
use gtk::prelude::*;

/// What the handler of `signal`, connected by gtk-rs's typed `connect_*`
/// and emitted on `emitter` with no arguments as libadwaita emits it,
/// returns: a `T` with a reference of the caller's own, or none where the
/// handler returned none or the signal returns nothing.
///
/// # Panics
///
/// Where `emitter` has no such signal, or the signal returns a value that
/// is no object, or an object of another type than `T`.
#[must_use]
pub fn object<T: IsA<glib::Object>>(emitter: &impl IsA<glib::Object>, signal: &str) -> Option<T> {
    let returned = emitter.emit_by_name_with_values(signal, &[])?;
    // The value holds a reference no one took (above): it is read, the
    // read adding the caller's own reference, and never unset.
    let returned = ManuallyDrop::new(returned);
    let returned = returned
        .get::<Option<glib::Object>>()
        .unwrap_or_else(|error| {
            panic!(
                "{signal} returned no object: {}",
                atomos_error::said(&error)
            )
        })?;
    let type_ = returned.type_();
    Some(
        returned
            .downcast::<T>()
            .unwrap_or_else(|_| panic!("{signal} returned a {type_}, not a {}", T::static_type())),
    )
}
