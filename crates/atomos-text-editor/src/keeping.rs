// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The timers that keep a document's text on the main loop: its draft's,
//! armed at the first edit no draft holds (R22.13), and its save by
//! itself's, armed again at every edit (roadmap M12.22). When each is due
//! is the model's [`atomos_text_editor_model::keeping`]; the delay is the
//! preferences' ([`crate::settings::auto_save_delay`]).

/// Arms a timer that keeps a document's text -- its draft's or its save by
/// itself's -- for `wait`: GLib's precise timer on the default main
/// context, which runs `run` once at the moment it was armed for, to the
/// millisecond, and never the whole-second one, whose moment GLib moves to
/// a whole second of its own (`g_timeout_set_expiration`). Both timers are
/// armed here alone.
pub(crate) fn timer(wait: std::time::Duration, run: impl FnOnce() + 'static) -> glib::SourceId {
    glib::timeout_add_local_once(wait, run)
}
