// SPDX-License-Identifier: Apache-2.0

//! The sidebar's subclass.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::sync::LazyLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use glib::subclass::Signal;
use gtk::gdk;

use crate::sidebar::listing::Listing;
use crate::sidebar::{SidebarItem, SidebarMode, SidebarSection};

/// The sidebar's subclass: its template's parts, its sections and items,
/// and what it shows them with.
#[derive(Debug, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/sidebar.ui")]
#[properties(wrapper_type = super::Sidebar)]
pub struct Sidebar {
    /// The navigation list's scrolled window: sidebar mode.
    #[template_child]
    pub(super) scrolled: TemplateChild<gtk::ScrolledWindow>,
    /// The navigation list.
    #[template_child]
    pub(super) list: TemplateChild<gtk::ListBox>,
    /// The page of boxed lists: page mode.
    #[template_child]
    pub(super) page: TemplateChild<adw::PreferencesPage>,
    /// An item's context menu.
    #[template_child]
    pub(super) menu: TemplateChild<gtk::PopoverMenu>,
    /// The sections, in order.
    #[property(name = "sections", get = Self::sections_model, type = gio::ListModel)]
    pub(super) sections: gio::ListStore,
    /// Every item, in order, and the one selected.
    #[property(name = "items", get = Self::items_model, type = gtk::SelectionModel)]
    pub(super) items: Listing,
    /// The selected item's index, [`gtk::INVALID_LIST_POSITION`] where
    /// none is selected; one past the last selects none.
    #[property(
        get = Self::selected,
        set = Self::set_selected,
        explicit_notify,
        default = gtk::INVALID_LIST_POSITION
    )]
    selected: PhantomData<u32>,
    /// The selected item.
    #[property(get = Self::selected_item)]
    selected_item: PhantomData<Option<SidebarItem>>,
    /// The items the filter keeps, in order: what the navigation list
    /// shows.
    #[property(
        name = "filter",
        get = Self::filter,
        set = Self::set_filter,
        type = Option<gtk::Filter>,
        explicit_notify,
        nullable
    )]
    pub(super) shown: gtk::FilterListModel,
    /// How the sidebar looks and behaves.
    #[property(get, set = Self::set_mode, explicit_notify, builder(SidebarMode::Sidebar))]
    pub(super) mode: Cell<SidebarMode>,
    /// What is shown in the list's place where no item is.
    #[property(get, set = Self::set_placeholder, explicit_notify, nullable)]
    pub(super) placeholder: RefCell<Option<gtk::Widget>>,
    /// The context menu of the items whose section has none.
    #[property(get, set = Self::set_menu_model, explicit_notify, nullable)]
    pub(super) menu_model: RefCell<Option<gio::MenuModel>>,
    /// The item whose menu is open, until the menu has closed.
    pub(super) menu_item: RefCell<Option<SidebarItem>>,
    /// The page's groups, one per section, each with its boxed list.
    pub(super) groups: RefCell<Vec<(adw::PreferencesGroup, gtk::ListBox)>>,
}

impl Default for Sidebar {
    fn default() -> Self {
        let items = Listing::default();
        Self {
            scrolled: TemplateChild::default(),
            list: TemplateChild::default(),
            page: TemplateChild::default(),
            menu: TemplateChild::default(),
            sections: gio::ListStore::new::<SidebarSection>(),
            shown: gtk::FilterListModel::new(Some(items.clone()), None::<gtk::Filter>),
            items,
            selected: PhantomData,
            selected_item: PhantomData,
            mode: Cell::default(),
            placeholder: RefCell::default(),
            menu_model: RefCell::default(),
            menu_item: RefCell::default(),
            groups: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Sidebar {
    const NAME: &'static str = "AtomosKitSidebar";
    type Type = super::Sidebar;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.set_layout_manager_type::<gtk::BinLayout>();
        class.set_css_name("sidebar");
        class.install_action("menu.popup", None, |sidebar, _, _| sidebar.menu_by_key());
        class.add_binding_action(gdk::Key::F10, gdk::ModifierType::SHIFT_MASK, "menu.popup");
        class.add_binding_action(gdk::Key::Menu, gdk::ModifierType::empty(), "menu.popup");
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Sidebar {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // An item was activated: clicked, or Enter or Space on it.
                Signal::builder("activated")
                    .param_types([u32::static_type()])
                    .build(),
                // An item's context menu opens, or the one open has closed
                // (no item).
                Signal::builder("setup-menu")
                    .param_types([SidebarItem::static_type()])
                    .build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        self.obj().wired();
    }

    fn dispose(&self) {
        self.dispose_template();
        if let Some(placeholder) = self.placeholder.take() {
            placeholder.unparent();
        }
    }
}

impl WidgetImpl for Sidebar {
    fn grab_focus(&self) -> bool {
        self.obj().focused()
    }
}

impl Sidebar {
    /// The sections as a list model.
    fn sections_model(&self) -> gio::ListModel {
        self.sections.clone().upcast()
    }

    /// The items as a selection model.
    fn items_model(&self) -> gtk::SelectionModel {
        self.items.clone().upcast()
    }

    /// The selected item's index, or [`gtk::INVALID_LIST_POSITION`].
    fn selected(&self) -> u32 {
        self.items.selection().selected()
    }

    /// Selects the item at `selected`; none where it is past the last.
    fn set_selected(&self, selected: u32) {
        self.items.selection().set_selected(selected);
    }

    /// The selected item.
    fn selected_item(&self) -> Option<SidebarItem> {
        self.items.selection().selected_item().and_downcast()
    }

    /// The filter the items are shown through.
    fn filter(&self) -> Option<gtk::Filter> {
        self.shown.filter()
    }

    /// Shows the items through `filter`, said where it changed.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "a property's setter is handed its value"
    )]
    fn set_filter(&self, filter: Option<gtk::Filter>) {
        if self.shown.filter() != filter {
            self.shown.set_filter(filter.as_ref());
            self.obj().notify_filter();
        }
    }

    /// Looks and behaves as `mode` says, said where it changed.
    fn set_mode(&self, mode: SidebarMode) {
        if self.mode.replace(mode) != mode {
            let sidebar = self.obj();
            sidebar.rebuilt();
            sidebar.notify_mode();
        }
    }

    /// Shows `placeholder` where no item is, said where it changed.
    fn set_placeholder(&self, placeholder: Option<gtk::Widget>) {
        if *self.placeholder.borrow() == placeholder {
            return;
        }
        if let Some(previous) = self.placeholder.replace(placeholder.clone()) {
            previous.set_child_visible(true);
            previous.unparent();
        }
        let sidebar = self.obj();
        if let Some(placeholder) = placeholder {
            placeholder.set_parent(&*sidebar);
        }
        sidebar.placeholder_updated();
        sidebar.notify_placeholder();
    }

    /// Offers `menu_model` as the items' context menu, said where it
    /// changed.
    fn set_menu_model(&self, menu_model: Option<gio::MenuModel>) {
        if *self.menu_model.borrow() == menu_model {
            return;
        }
        self.menu_model.replace(menu_model);
        let sidebar = self.obj();
        sidebar.menus_changed();
        sidebar.notify_menu_model();
    }
}
