// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The folder pane's subclass: its template, its properties, its actions
//! and its signal.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::OnceLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use glib::subclass::Signal;

use super::directory::{Directory, Folder};

/// The folder pane's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/folder_pane.ui")]
#[properties(wrapper_type = super::FolderPane)]
pub struct FolderPane {
    /// The folder's name.
    #[template_child]
    pub(super) name: TemplateChild<gtk::Label>,
    /// The button of the pane's menu.
    #[template_child]
    pub(super) menu_button: TemplateChild<gtk::MenuButton>,
    /// The tree, or what kept it from being read.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The host of the rows' context menu around the tree
    /// ([`atomos_desktop_kit::menu::Host`]).
    #[template_child]
    pub(super) menu_host: TemplateChild<adw::Bin>,
    /// The tree's rows.
    #[template_child]
    pub(super) list_view: TemplateChild<gtk::ListView>,
    /// The context menu of a row.
    #[template_child]
    pub(super) row_menu: TemplateChild<gio::MenuModel>,
    /// Why the folder could not be read.
    #[template_child]
    pub(super) failure: TemplateChild<adw::StatusPage>,
    /// The folder shown.
    #[property(get, set = Self::set_folder, nullable, explicit_notify)]
    pub(super) folder: RefCell<Option<gio::File>>,
    /// Whether hidden entries are shown.
    #[property(get, set = Self::set_show_hidden, name = "show-hidden", explicit_notify)]
    pub(super) show_hidden: Cell<bool>,
    /// Whether entries the folder's `.gitignore` files ignore are shown.
    #[property(get, set = Self::set_show_ignored, name = "show-ignored", explicit_notify)]
    pub(super) show_ignored: Cell<bool>,
    /// What the shown folder's directories share.
    pub(super) shared: RefCell<Option<Rc<Folder>>>,
    /// The shown folder itself, whose listing says where it failed.
    pub(super) root: RefCell<Option<Rc<Directory>>>,
    /// The row the context menu was last opened for, which its items act
    /// on.
    pub(super) menu_row: RefCell<Option<gtk::TreeListRow>>,
}

#[glib::object_subclass]
impl ObjectSubclass for FolderPane {
    const NAME: &'static str = "AtomosTextEditorFolderPane";
    type Type = super::FolderPane;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.set_css_name("folder-pane");
        class.set_accessible_role(gtk::AccessibleRole::Group);
        class.install_property_action("folder.show-hidden", "show-hidden");
        class.install_property_action("folder.show-ignored", "show-ignored");
        class.install_action("folder.open-in-files", None, |pane, _, _| {
            pane.open_in_files();
        });
        class.install_action("folder.close", None, |pane, _, _| {
            pane.set_folder(None::<&gio::File>);
        });
        class.install_action("folder.open-entry", None, |pane, _, _| {
            let _ = pane.open_entry();
        });
        class.install_action("folder.open-entry-in-files", None, |pane, _, _| {
            let _ = pane.open_entry_in_files();
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for FolderPane {
    fn signals() -> &'static [Signal] {
        static SIGNALS: OnceLock<Vec<Signal>> = OnceLock::new();
        SIGNALS.get_or_init(|| {
            vec![
                Signal::builder("file-activated")
                    .param_types([gio::File::static_type()])
                    .build(),
            ]
        })
    }

    fn constructed(&self) {
        self.parent_constructed();
        atomos_desktop_kit::motion::content(&self.stack);
        self.obj().set_up();
    }

    fn dispose(&self) {
        self.dispose_template();
        while let Some(child) = self.obj().first_child() {
            child.unparent();
        }
    }
}

impl WidgetImpl for FolderPane {}

impl FolderPane {
    /// Shows `folder`, or none.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "a property's setter is handed its value"
    )]
    fn set_folder(&self, folder: Option<gio::File>) {
        let same = match (&*self.folder.borrow(), &folder) {
            (Some(shown), Some(asked)) => shown.equal(asked),
            (None, None) => true,
            _ => false,
        };
        if same {
            return;
        }
        self.folder.replace(folder.clone());
        self.obj().show(folder.as_ref());
        self.obj().notify_folder();
    }

    /// Shows or hides the hidden entries.
    fn set_show_hidden(&self, shown: bool) {
        if self.show_hidden.replace(shown) != shown {
            if let Some(folder) = &*self.shared.borrow() {
                folder.set_hidden(shown);
            }
            self.obj().notify_show_hidden();
        }
    }

    /// Shows or hides the ignored entries.
    fn set_show_ignored(&self, shown: bool) {
        if self.show_ignored.replace(shown) != shown {
            if let Some(folder) = &*self.shared.borrow() {
                folder.set_ignored(shown);
            }
            self.obj().notify_show_ignored();
        }
    }
}
