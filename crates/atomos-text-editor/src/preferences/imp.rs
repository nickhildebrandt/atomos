// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-preferences-dialog.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The preferences dialog's subclass.

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

/// The preferences dialog's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/preferences.ui")]
pub struct Preferences {
    /// The settings the dialog writes.
    pub(super) settings: OnceCell<gio::Settings>,
    /// The sample's font and line height, on the display while the dialog
    /// is open.
    pub(super) provider: gtk::CssProvider,
    /// The handlers on the settings, which outlive the dialog; undone on
    /// dispose.
    pub(super) settings_handlers: RefCell<Vec<glib::SignalHandlerId>>,
    /// The handlers on libadwaita's style manager.
    pub(super) style_handlers: RefCell<Vec<glib::SignalHandlerId>>,
    /// Set while the indent width is written or shown, so that the one
    /// does not start the other again.
    pub(super) changing_indent_width: Cell<bool>,
    /// The sample of the font, in the pages' scheme.
    #[template_child]
    pub(super) source_view: TemplateChild<sourceview5::View>,
    /// The sample's text.
    #[template_child]
    pub(super) buffer: TemplateChild<sourceview5::Buffer>,
    /// The row of the custom font.
    #[template_child]
    pub(super) custom_font_row: TemplateChild<adw::ExpanderRow>,
    /// Whether a font of the person's own is used.
    #[template_child]
    pub(super) use_custom_font: TemplateChild<gtk::Switch>,
    /// The font chosen, which opens the font dialog.
    #[template_child]
    pub(super) custom_font: TemplateChild<adw::ActionRow>,
    /// Line numbers.
    #[template_child]
    pub(super) show_line_numbers: TemplateChild<adw::SwitchRow>,
    /// The cursor's line highlighted.
    #[template_child]
    pub(super) highlight_current_line: TemplateChild<adw::SwitchRow>,
    /// The overview map.
    #[template_child]
    pub(super) show_map: TemplateChild<adw::SwitchRow>,
    /// The right margin.
    #[template_child]
    pub(super) show_right_margin: TemplateChild<adw::SwitchRow>,
    /// The right margin's column.
    #[template_child]
    pub(super) right_margin: TemplateChild<adw::SpinRow>,
    /// Long lines wrapped.
    #[template_child]
    pub(super) wrap_text: TemplateChild<adw::SwitchRow>,
    /// New lines indented as the line before.
    #[template_child]
    pub(super) auto_indent: TemplateChild<adw::SwitchRow>,
    /// Spaces or tabs.
    #[template_child]
    pub(super) character_row: TemplateChild<adw::ComboRow>,
    /// The columns of a tab.
    #[template_child]
    pub(super) tab_width: TemplateChild<adw::SpinRow>,
    /// The columns of one indentation.
    #[template_child]
    pub(super) indent_width: TemplateChild<adw::SpinRow>,
    /// Settings discovered from the document.
    #[template_child]
    pub(super) discover_settings: TemplateChild<adw::SwitchRow>,
    /// Trailing blanks trimmed on saving.
    #[template_child]
    pub(super) trim_trailing_whitespace: TemplateChild<adw::SwitchRow>,
    /// Documents with a file saved by themselves.
    #[template_child]
    pub(super) autosave: TemplateChild<adw::SwitchRow>,
    /// The session restored at start.
    #[template_child]
    pub(super) restore_session: TemplateChild<adw::SwitchRow>,
}

#[glib::object_subclass]
impl ObjectSubclass for Preferences {
    const NAME: &'static str = "AtomosTextEditorPreferences";
    type Type = super::Preferences;
    type ParentType = adw::PreferencesDialog;

    fn class_init(class: &mut Self::Class) {
        // GtkSourceView's types, which the template names.
        sourceview5::View::ensure_type();
        sourceview5::Buffer::ensure_type();
        class.bind_template();
        class.bind_template_instance_callbacks();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for Preferences {
    fn dispose(&self) {
        if let Some(settings) = self.settings.get() {
            for handler in self.settings_handlers.take() {
                settings.disconnect(handler);
            }
        }
        for handler in self.style_handlers.take() {
            adw::StyleManager::default().disconnect(handler);
        }
        // A provider never added, as a dialog's made without settings is,
        // is removed as nothing.
        gtk::style_context_remove_provider_for_display(&self.obj().display(), &self.provider);
    }
}

impl WidgetImpl for Preferences {}

impl AdwDialogImpl for Preferences {}

impl PreferencesDialogImpl for Preferences {}
