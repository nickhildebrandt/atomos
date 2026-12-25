// SPDX-License-Identifier: Apache-2.0

//! The application every app of the atomos Desktop runs as: libadwaita's,
//! carrying the [`Program`] it was made of, its settings and the
//! [`Operations`] its windows show, so that a widget of the kit finds both from the window it
//! is in -- the domain its texts are translated in, the work it shows --
//! without an app handing them over, and without state of the process's
//! own beside GTK's.

mod imp;

use std::cell::RefCell;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::operations::Operations;
use crate::program::Program;

/// The serving of an app's objects on the bus: called with the
/// application, the connection and its object path.
pub(crate) type Serve = dyn Fn(&adw::Application, &gio::DBusConnection, &str);

/// What an app serves on the bus as its application registers there.
pub(crate) struct Registration(pub(crate) Box<Serve>);

impl std::fmt::Debug for Registration {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Registration")
    }
}

glib::wrapper! {
    /// The application of a [`Program`].
    pub struct Application(ObjectSubclass<imp::Application>)
        @extends adw::Application, gtk::Application, gio::Application,
        @implements gio::ActionGroup, gio::ActionMap;
}

impl Application {
    /// The application of `program`, with `flags`.
    pub(crate) fn new(program: &'static Program, flags: gio::ApplicationFlags) -> Self {
        let application: Self = glib::Object::builder()
            .property("application-id", program.identifier.word())
            .property("flags", flags)
            .build();
        let imp = application.imp();
        let _ = imp.program.set(program);
        let _ = imp.operations.set(Operations::new(&application, program));
        application
    }

    /// The program it was made of.
    pub(crate) fn program(&self) -> Option<&'static Program> {
        self.imp().program.get().copied()
    }

    /// The work its windows show.
    pub(crate) fn operations(&self) -> Option<Operations> {
        self.imp().operations.get().cloned()
    }

    /// Its settings, once its launch opened them or a caller gave them.
    pub(crate) fn settings(&self) -> Option<gio::Settings> {
        self.imp().settings.borrow().clone()
    }

    /// Keeps `settings` as its settings, in place of any it had.
    pub(crate) fn set_settings(&self, settings: &gio::Settings) {
        self.imp().settings.replace(Some(settings.clone()));
    }

    /// The session bus connection and the object path it is exported at,
    /// once it has registered there; none while it is on no bus. GIO
    /// exports an application as it registers and takes it off only as the
    /// process ends, after its last window and its last work.
    pub(crate) fn exported(&self) -> Option<(gio::DBusConnection, String)> {
        self.imp().exported.borrow().clone()
    }

    /// Keeps `serve` to be run as the application registers on the bus.
    pub(crate) fn on_registration(&self, serve: Registration) {
        self.imp().registrations.borrow_mut().push(serve);
    }
}

/// The kit's application `widget` is shown by: its window's, where the
/// window belongs to an application the kit made.
pub(crate) fn of(widget: &impl IsA<gtk::Widget>) -> Option<Application> {
    widget
        .as_ref()
        .root()
        .and_downcast::<gtk::Window>()
        .and_then(|window| window.application())
        .and_downcast::<Application>()
}

/// A kit widget's watch of the application of the window it is in. A
/// window made of a template roots its widgets as the template is built,
/// before its `application` is set, so a widget that looks for its app as
/// it is rooted finds none: the watch tells it when the window gets one.
/// It holds the window weakly: a widget inside a window that held it would
/// keep the window from ever being finalized.
#[derive(Debug, Default)]
pub(crate) struct Watch(RefCell<Option<(glib::WeakRef<gtk::Window>, glib::SignalHandlerId)>>);

impl Watch {
    /// Calls `again` with `widget` whenever the window it is rooted in gets
    /// another application, the window watched before let go.
    pub(crate) fn watch<W>(&self, widget: &W, again: fn(&W))
    where
        W: IsA<gtk::Widget> + glib::clone::Downgrade<Weak = glib::WeakRef<W>>,
    {
        self.stop();
        // A widget is rooted in a window: a drag's icon is no place for
        // one of the kit's.
        let widget = widget.clone();
        let watched = widget
            .as_ref()
            .root()
            .and_downcast::<gtk::Window>()
            .map(|window| {
                let handler = window.connect_application_notify(glib::clone!(
                    #[weak]
                    widget,
                    move |_| again(&widget)
                ));
                (window.downgrade(), handler)
            });
        self.0.replace(watched);
    }

    /// Lets go of the window watched, if any: one already finalized took
    /// its handlers with it.
    pub(crate) fn stop(&self) {
        if let Some((window, handler)) = self.0.take()
            && let Some(window) = window.upgrade()
        {
            window.disconnect(handler);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Registration;

    #[test]
    fn a_registration_is_said_by_its_kind_alone() {
        let registration = Registration(Box::new(|_, _, _| {}));
        assert_eq!(format!("{registration:?}"), "Registration");
    }
}
