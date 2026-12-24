// SPDX-License-Identifier: Apache-2.0

//! What the operations service and the notification server share, held
//! once (decision 0335; CONTRIBUTING §5d rule 4): the call by which the
//! service asks the person about work that waits for them, as its bytes.
//! The service's own tests hold the call it writes to them byte for byte,
//! and the server's tests take them as the call they show -- so that
//! neither side's tests link the other's program, and a change of either
//! that the other does not follow fails on the side that changed.
//!
//! [`NOTIFICATION`] is `org.gtk.Notifications`' `AddNotification`, as
//! GLib's `GNotification` makes it, for work `00000000000000ab` of the
//! app `de.ts13.atomos.Files` that waits for the person: a copy of
//! `/home/ada/src/album` into `/home/ada/Pictures`, refusing a conflict,
//! its words the app's. It is titled "Copying to Pictures was
//! interrupted"; its buttons "Resume" and "Discard" activate the app's
//! `app.resume-operation` and `app.discard-operation` with the work's id
//! as their target, and the app's `app.show-operations` where the
//! notification is clicked. It asks no reply, is numbered 1 and has no
//! sender, which the bus adds.
//!
//! ```
//! use atomos_operations_interface::NOTIFICATION;
//!
//! // A D-Bus message written little-endian, which names the app and the
//! // actions its buttons activate.
//! let names = |text: &[u8]| NOTIFICATION.windows(text.len()).any(|bytes| bytes == text);
//! assert_eq!(NOTIFICATION.first(), Some(&b'l'));
//! assert!(names(b"de.ts13.atomos.Files"));
//! assert!(names(b"app.resume-operation") && names(b"app.discard-operation"));
//! ```

#![forbid(unsafe_code)]

/// The service's call that asks the person about the work the crate's
/// documentation describes, as the service writes it.
pub const NOTIFICATION: &[u8] =
    b"l\x01\x01\x01\xb5\x01\x00\x00\x01\x00\x00\x00\x85\x00\x00\x00\x01\x01o\x00\x16\x00\x00\
    \x00/org/gtk/Notifications\x00\x00\x02\x01s\x00\x15\x00\x00\x00org.gtk.Notifications\x00\
    \x00\x00\x03\x01s\x00\x0f\x00\x00\x00AddNotification\x00\x06\x01s\x00\x15\x00\x00\x00\
    org.gtk.Notifications\x00\x00\x00\x08\x01g\x00\x07ssa{sv}\x00\x00\x00\x00\x14\x00\x00\
    \x00de.ts13.atomos.Files\x00\x00\x00\x00\x10\x00\x00\x0000000000000000ab\x00\x00\x00\x00\
    }\x01\x00\x00\x05\x00\x00\x00title\x00\x01s\x00\x00\x00\x00#\x00\x00\x00\
    Copying to Pictures was interrupted\x00\x0e\x00\x00\x00default-action\x00\x01s\x00\x00\
    \x00\x13\x00\x00\x00app.show-operations\x00\x07\x00\x00\x00buttons\x00\x06aa{sv}\x00\xfd\
    \x00\x00\x00u\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00label\x00\x01s\x00\x00\x00\x00\
    \x06\x00\x00\x00Resume\x00\x00\x00\x00\x00\x00\x06\x00\x00\x00action\x00\x01s\x00\x00\
    \x00\x14\x00\x00\x00app.resume-operation\x00\x00\x00\x00\x00\x00\x00\x00\x06\x00\x00\x00\
    target\x00\x01s\x00\x00\x00\x10\x00\x00\x0000000000000000ab\x00\x00\x00\x00u\x00\x00\x00\
    \x00\x00\x00\x00\x05\x00\x00\x00label\x00\x01s\x00\x00\x00\x00\x07\x00\x00\x00Discard\
    \x00\x00\x00\x00\x00\x06\x00\x00\x00action\x00\x01s\x00\x00\x00\x15\x00\x00\x00\
    app.discard-operation\x00\x00\x00\x00\x00\x00\x00\x06\x00\x00\x00target\x00\x01s\x00\x00\
    \x00\x10\x00\x00\x0000000000000000ab\x00";
