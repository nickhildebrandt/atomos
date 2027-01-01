// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What GLib says went wrong, as `std::io` says it.
//!
//! The agent carries the person's typed answer, so its errors hold no cause
//! of a foreign crate's (CONTRIBUTING §6, §5d rule 39): a GLib error becomes
//! the `std::io` error GIO itself makes of it (`gio::to_std_io_result`) --
//! GIO's kind where it names one -- said as the desktop kit says an error
//! of GLib's in the journal, by its code's or its D-Bus error's name, its
//! text withheld (`atomos_desktop_kit::journal::said`, CONTRIBUTING §12d):
//! these errors are said in the journal alone.

use std::io;

/// A GLib error as `std::io`'s: the kind GIO names for it, `Other` where it
/// names none (a D-Bus error among them), said by the kit's `said`.
pub(crate) fn from_glib(error: &glib::Error) -> io::Error {
    let kind = error
        .kind::<gio::IOErrorEnum>()
        .map_or(io::ErrorKind::Other, io::ErrorKind::from);
    io::Error::new(kind, atomos_desktop_kit::journal::said(error))
}

/// A value GLib could not build, as `std::io`'s invalid input.
pub(crate) fn unbuilt(error: glib::BoolError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.message.into_owned())
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{from_glib, unbuilt};

    /// Verifies: REQ-SEC-250.
    #[test]
    fn a_gio_error_keeps_its_kind_and_is_said_by_its_code_s_name() {
        // Technique: equivalence classes of GLib's error domains; oracle:
        // GIO's own mapping and the names of its codes (`gioenums.h`).
        let refused = glib::Error::new(gio::IOErrorEnum::ConnectionRefused, "no helper here");
        let made = from_glib(&refused);
        assert_eq!(made.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(
            made.to_string(),
            "G_IO_ERROR_CONNECTION_REFUSED (its text withheld)"
        );
    }

    /// Verifies: REQ-SEC-250.
    #[test]
    fn a_bus_error_is_other_and_says_the_name_alone() {
        let refused = gio::DBusError::new_for_dbus_error(
            "org.freedesktop.PolicyKit1.Error.Failed",
            "an agent is already registered",
        );
        let made = from_glib(&refused);
        assert_eq!(made.kind(), io::ErrorKind::Other);
        assert_eq!(
            made.to_string(),
            "org.freedesktop.PolicyKit1.Error.Failed (its text withheld)"
        );
    }

    #[test]
    fn a_value_glib_could_not_build_is_invalid_input() {
        let made = unbuilt(glib::BoolError::new(
            "no such type",
            file!(),
            "the test",
            line!(),
        ));
        assert_eq!(made.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(made.to_string(), "no such type");
    }
}
