// SPDX-License-Identifier: Apache-2.0

//! What an app copies as a secret, marked as one: the one place every app
//! of the atomos Desktop copies a secret through (the desktop's rulebook,
//! R22.37; decision 0303, item 7, and its amendment of 2026-12-26).
//!
//! A selection on Wayland is a source of the program that copied, offered
//! under the mime types it names; the compositor never reads what it
//! offers (R22.37). A source that offers the type [`SECRET_MARK`] says that
//! what it offers is a secret -- KDE's Klipper convention, which `KeePassXC`
//! follows -- and the desktop's clipboard history is
//! never offered such a selection, while the window a person pastes into
//! is, as any other: a copied password pastes, and is never kept. The
//! program that copies is the one that knows what is a secret, and says it
//! as it copies (the owner's clip-1, D-20261226-2101, answered again in
//! D-20261227-1526-43: our programs, our browser among them, mark what
//! they copy). Taking a marked copy off the clipboard after a time is the
//! system's, once for every program (D-20261227-2253-3): the compositor
//! unsets it two minutes after it was copied
//! (`atomos_wayland::selection::SECRET_KEPT_US`), and no app keeps a timer
//! of its own; [`copy_secret`] only marks.
//!
//! - [`secret`]: the content of a copied secret -- its text, in every
//!   form GTK offers a string in, and the mark --, which [`copy_secret`]
//!   puts on a widget's clipboard;
//! - [`guard`]: a password entry's copy and cut, by its keys and its
//!   context menu alike, taken over: while its text is hidden nothing is
//!   copied and the entry rings its bell, as GTK does; while its peek icon
//!   shows the text, what is selected is copied as a [`secret`];
//! - [`is_secret`]: whether content offered in `formats` carries the mark,
//!   the reading the history's side makes of the same type.
//!
//! The marking is the clipboard's own interface -- a content provider of
//! two kinds -- and no widget of its own: the desktop's own UI library
//! carries it over as its clipboard's sensitive copy (`uiediting2`,
//! `uipasswordfield`).

use atomos_wayland_protocols::selection::SECRET_MARK;
use gtk::gdk;
use gtk::prelude::*;

/// The value the mark is offered with within the app: `secret`, the value
/// of KDE's convention.
///
/// The type's presence is the mark (decision 0303, item 7, and the
/// rulebook's R22.37): GDK offers the type but serves another program none
/// of its bytes -- it sends only a type it can intern, and it interns none
/// without a `/` (`gdk_wayland_clipboard_data_source_send` and
/// `gdk_intern_mime_type`, GTK 4.18.6) --, so a reader in another program
/// that asks for the value reads nothing, and none may need it.
pub const SECRET: &[u8] = b"secret";

/// The content of `text` copied as a secret: the text, as GTK offers a
/// string -- `text/plain;charset=utf-8` and the forms it converts to --,
/// and [`SECRET_MARK`] offered with the value [`SECRET`].
#[must_use]
pub fn secret(text: &str) -> gdk::ContentProvider {
    gdk::ContentProvider::new_union(&[
        gdk::ContentProvider::for_value(&text.to_value()),
        gdk::ContentProvider::for_bytes(SECRET_MARK, &glib::Bytes::from_static(SECRET)),
    ])
}

/// `text` put on `widget`'s clipboard as a [`secret`]; GTK's refusal where
/// the clipboard would not take it.
///
/// # Errors
///
/// GTK's, where the clipboard does not take the content.
pub fn copy_secret(widget: &impl IsA<gtk::Widget>, text: &str) -> Result<(), glib::BoolError> {
    widget.as_ref().clipboard().set_content(Some(&secret(text)))
}

/// Whether content offered in `formats` is marked as a secret: it offers
/// [`SECRET_MARK`].
#[must_use]
pub fn is_secret(formats: &gdk::ContentFormats) -> bool {
    formats.contain_mime_type(SECRET_MARK)
}

/// `entry`'s copy and cut taken over, so that nothing of its text reaches
/// the clipboard unmarked by them: its `copy-clipboard` and
/// `cut-clipboard` -- which its keys (Ctrl+C, Ctrl+X, Ctrl+Insert,
/// Shift+Delete and the keyboard's own Copy and Cut) and its context
/// menu's Copy and Cut all emit (`gtktext.c`, GTK 4.18.6: 1589-1653,
/// 6187-6205) -- end in the guard's handler, before GTK's own. While the
/// text is hidden, nothing is copied or cut and the entry rings its bell,
/// as GTK does; while the peek icon or the context menu's Show Text shows
/// it, the text selected is copied as a [`secret`], and a cut takes it out
/// after, as one step of the entry's undo history, as GTK's cut does.
///
/// What the guard does not reach, GTK's and with no way in: the primary
/// selection, which the entry's text claims for its selection, shown or
/// hidden, with a provider of its own (`gtk_text_update_primary_selection`,
/// 5563-5586; hidden, it serves the mask, shown, the password unmarked) --
/// the compositor's second ground of decision 0303, item 7, the field with
/// the keyboard a password when a selection is set, is what keeps it from
/// a clipboard history, as a shown entry still says it is a password --;
/// and a drag of the shown text, which goes to the window it is dropped on
/// alone and never to a clipboard history.
pub fn guard(entry: &gtk::PasswordEntry) {
    // A password entry types into a text, always (`gtkpasswordentry.c`,
    // 539-545).
    let text = entry
        .delegate()
        .and_downcast::<gtk::Text>()
        .unwrap_or_default();
    for (signal, cut) in [("copy-clipboard", false), ("cut-clipboard", true)] {
        text.connect_closure(
            signal,
            false,
            glib::closure_local!(move |text: gtk::Text| {
                text.stop_signal_emission_by_name(signal);
                copied(&text, cut);
            }),
        );
    }
}

/// What a guarded entry's `text` does for a copy -- a cut where `cut` --,
/// as GTK's `gtk_text_copy_clipboard` and `gtk_text_cut_clipboard` do
/// (4346-4396), but marked: a cut of a hidden text rings the bell alone, a
/// copy of a hidden selection too; nothing selected, nothing is done; a
/// selection shown is copied as a [`secret`], and a cut then takes it out
/// by the text's own `delete-from-cursor`, which deletes a selection as one
/// step of the undo history and rings the bell where the text is not
/// editable (`gtk_text_delete_from_cursor`, 4169-4192), as GTK's cut does.
fn copied(text: &gtk::Text, cut: bool) {
    let selected = text.selection_bounds();
    if !text.is_visible() && (cut || selected.is_some()) {
        text.error_bell();
        return;
    }
    let Some((start, end)) = selected else {
        return;
    };
    atomos_journal::failed_if(
        &copy_secret(text, &text.chars(start, end)),
        atomos_journal::Priority::Warning,
        &atomos_journal::message::desktop::APP_SECRET_NOT_COPIED,
        "a secret could not be copied",
    );
    if cut {
        text.emit_by_name::<()>("delete-from-cursor", &[&gtk::DeleteType::Chars, &1_i32]);
    }
}
