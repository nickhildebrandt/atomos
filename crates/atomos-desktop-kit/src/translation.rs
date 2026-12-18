// SPDX-License-Identifier: Apache-2.0

//! An app's messages, translated by the C library in the app's own domain
//! -- the way GtkBuilder translates every `translatable="yes"` string of an
//! interface definition whose `<interface domain="...">` names it -- so that
//! the code and the interface definitions are translated one way, from one
//! MO file.
//!
//! Nothing here sets the locale: GTK does, in `gtk_init`, from the
//! environment, and a call of `setlocale(3)` while other threads run is
//! undefined (gettext-rs has made it `unsafe` for that reason). Every lookup
//! names its domain, so no process-wide `textdomain(3)` is needed either,
//! and two crates in one process cannot take each other's.
//!
//! A message's placeholders are `printf`'s, as upstream's are, so that a
//! message taken over keeps every translation; they are filled after the
//! lookup by `atomos_gettext::filled`, the one filler of the desktop.

use std::path::Path;

/// The title of the shortcuts dialog the kit shows for every app.
pub const SHORTCUTS: &str = "Keyboard Shortcuts";

/// The message whose translation names the language's translators, as in
/// every GNOME program: the message itself where nobody is named.
pub const TRANSLATOR_CREDITS: &str = "translator-credits";

/// Every message the kit shows, each looked up in the app's own domain: an
/// app's template lists them beside its own, so that every catalogue
/// translates them (the desktop's rulebook, R9.4).
pub const MESSAGES: [&str; 2] = [SHORTCUTS, TRANSLATOR_CREDITS];

/// Why an app's translations could not be bound.
#[derive(Debug, thiserror::Error)]
#[error("the translations of {domain} could not be bound to {directory}")]
pub struct Error {
    /// The domain.
    pub domain: String,
    /// The directory it was to be bound to.
    pub directory: String,
    /// What the C library said.
    #[source]
    pub source: std::io::Error,
}

/// Binds `domain` to `directory` -- the directory the C library finds
/// `<language>/LC_MESSAGES/<domain>.mo` under -- and its messages to UTF-8,
/// whatever the locale's charset. An app calls it once, before its window is
/// made; a test, with the directory it compiled the app's catalogues into.
///
/// # Errors
///
/// [`Error`] where the domain is empty, either holds a zero byte, or the C
/// library refuses the binding for want of memory.
pub fn bind(domain: &str, directory: &Path) -> Result<(), Error> {
    let refused = |source| Error {
        domain: domain.to_owned(),
        directory: directory.display().to_string(),
        source,
    };
    // The C library takes both as strings that end at their first zero
    // byte, and gettext-rs panics where one holds another.
    // An empty domain the C library refuses without saying why: errno is
    // left as it was.
    if domain.is_empty()
        || domain.contains('\0')
        || directory.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err(refused(std::io::ErrorKind::InvalidInput.into()));
    }
    gettextrs::bindtextdomain(domain, directory).map_err(refused)?;
    gettextrs::bind_textdomain_codeset(domain, "UTF-8").map_err(refused)?;
    Ok(())
}

/// `message` in the language of the locale, from `domain`; the message
/// itself where it is not translated.
#[must_use]
pub fn text(domain: &str, message: &str) -> String {
    glib::dgettext(Some(domain), message).into()
}

/// The form of `singular`/`plural` the language uses for `count`.
#[must_use]
pub fn plural(domain: &str, singular: &str, plural: &str, count: u64) -> String {
    let count = std::ffi::c_ulong::try_from(count).unwrap_or(std::ffi::c_ulong::MAX);
    glib::dngettext(Some(domain), singular, plural, count).into()
}

/// `message` in `context`, which tells two uses of one text apart (`msgctxt`).
#[must_use]
pub fn in_context(domain: &str, context: &str, message: &str) -> String {
    glib::dpgettext2(Some(domain), context, message).into()
}
