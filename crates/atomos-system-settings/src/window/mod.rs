// SPDX-License-Identifier: GPL-3.0-or-later

//! The Settings' window (upstream's `CcWindow` and `CcPanelList`): the
//! panels in the kit's sidebar, one section per category, the search above
//! them, and the page of the panel chosen beside them.
//!
//! The panels move by the desktop's one motion
//! ([`atomos_desktop_kit::motion`]). Each panel of the sidebar has a
//! navigation view of its own, made the first time the panel is shown and
//! held in a view stack; choosing another panel crossfades from its view to
//! the other's, as peer views change. A subpage of System is hierarchy:
//! opened from System's page, it slides in over that page by libadwaita's
//! push, as upstream pushes it, and going back to System -- by the sidebar
//! or by the back button -- slides it out again by libadwaita's pop. A
//! subpage reached from another subpage of System -- by the search, say --
//! is pushed over System's page in one motion. A subpage reached from
//! another panel, or as the window opens, is put over System's page
//! without a motion of its own: the crossfade to System's view alone is
//! seen.
//!
//! A page is made the first time its panel is shown, and fed from then on
//! by its service ([`crate::feeds`]). The search filters the sidebar by
//! upstream's rules ([`atomos_system_settings_model::panel::matches`]),
//! System's subpages listed in it only while a search finds them, as
//! upstream lists them; unlike upstream, the matches keep the sidebar's
//! order rather than moving the closest first, since the kit's sidebar
//! keeps its sections (roadmap M22.18).
//!
//! The power profile is a property of the window, `win.power-profile` its
//! action: set from the power service's word, it is not asked of the
//! service again; set by a person, it is (the rulebook, R4.5: a write that
//! depends on where the change came from).

mod imp;

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::journal;
use atomos_desktop_kit::search::Search;
use atomos_desktop_kit::sidebar::{SidebarItem, SidebarSection};
use atomos_journal::Priority;
use atomos_system_settings_model::panel::{self, ALL, Category, Panel, Searched};

use crate::feeds;
use crate::messages;
use crate::page::Page;
use crate::settings::keys;
use crate::sources::Sources;

glib::wrapper! {
    /// The Settings' window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl Window {
    /// The window of `application`, its size kept in `settings`, the
    /// desktop's clock format in `interface`, its pages fed from `sources`.
    #[must_use]
    pub fn new(
        application: &adw::Application,
        settings: &gio::Settings,
        interface: &gio::Settings,
        sources: Sources,
    ) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .property("interface", interface)
            .build();
        let imp = window.imp();
        imp.sources.get_or_init(|| sources);
        window.add_action(&interface.create_action(keys::CLOCK_FORMAT));
        imp.search_button
            .bind_property("active", &*imp.search_bar, "search-mode-enabled")
            .bidirectional()
            .sync_create()
            .build();
        imp.search_bar.connect_entry(&*imp.search_entry);
        named_toggle(&imp.menu_button);
        window.sidebar();
        window.connect_power_profile_notify(Window::profile_chosen);
        window
    }

    /// Where the services are.
    #[must_use]
    pub fn sources(&self) -> Sources {
        self.imp()
            .sources
            .get()
            .cloned()
            .unwrap_or_else(Sources::machine)
    }

    /// The panel shown, where one is.
    #[must_use]
    pub fn shown(&self) -> Option<Panel> {
        self.imp().shown.get()
    }

    /// The page of `panel`, where it has been shown.
    #[must_use]
    pub fn page(&self, panel: Panel) -> Option<Page> {
        self.imp().pages.borrow().get(&panel).cloned()
    }

    /// Shows `panel`'s page -- over System's for a subpage of System --
    /// selects its item, or its parent's, in the sidebar, and remembers it
    /// for the next start; in a narrow window, the page in the sidebar's
    /// place.
    pub fn show_panel(&self, panel: Panel) {
        self.imp().defaulting.set(false);
        self.opened_at(panel);
        self.imp().split_view.set_show_content(true);
    }

    /// Opens the window at `panel`, as [`Self::show_panel`] shows it, but
    /// with the sidebar in front in a narrow window, as upstream starts.
    pub fn opened_at(&self, panel: Panel) {
        self.navigated(panel);
        crate::settings::written(self.settings().set_string(keys::LAST_PANEL, panel.word()));
    }

    /// Opens the window at the first panel that shows the machine, where no
    /// panel was shown before: Network; or, where its page says its service
    /// refuses this account or does not answer, the next panel whose
    /// service is there to read, and so on -- not remembered as the panel
    /// last shown, so that the next start tries Network again (decision
    /// 0217). A person showing a panel ends it.
    pub fn opened_at_first(&self) {
        self.imp().defaulting.set(true);
        self.tried(Panel::Network);
    }

    /// Shows `panel` while the window looks for the first panel that shows
    /// the machine, and goes on from it where its page says it cannot.
    fn tried(&self, panel: Panel) {
        self.navigated(panel);
        self.page_of(panel).connect_closure(
            "view-shown",
            false,
            glib::closure_local!(
                #[weak(rename_to = window)]
                self,
                move |page: Page| window.answered(panel, &page)
            ),
        );
    }

    /// `panel`'s page shown, while the window may still go on: where the
    /// page shows the machine, the window stays; where it shows a status,
    /// the window goes on to the next panel served, or stays at the last.
    fn answered(&self, panel: Panel, page: &Page) {
        let imp = self.imp();
        if !imp.defaulting.get() {
            return;
        }
        match panel.next_served() {
            Some(next) if page.view().status.is_some() => self.tried(next),
            _ => imp.defaulting.set(false),
        }
    }

    /// Shows `panel`'s page and selects its item, or its parent's.
    ///
    /// A panel of the sidebar is shown in its own navigation view, its page
    /// the view's root, and the panels' stack crossfades to that view; where
    /// the view is in view already with a subpage over the page, the
    /// subpage is popped. A subpage is pushed over its parent's page where
    /// that page or a sibling subpage is in view; reached from another
    /// panel, its parent's view is given both pages at once, without a
    /// motion of its own, and the stack crossfades to that view.
    fn navigated(&self, panel: Panel) {
        let imp = self.imp();
        let listed = panel.parent().unwrap_or(panel);
        let parent: Option<adw::NavigationPage> =
            panel.parent().map(|parent| self.page_of(parent).upcast());
        let page: adw::NavigationPage = self.page_of(panel).upcast();
        let view = self.view_of(listed);
        let visible = imp
            .panels
            .visible_child()
            .filter(|child| child == view.upcast_ref::<gtk::Widget>())
            .and_then(|_| view.visible_page());
        match (parent, visible) {
            (None, None) => view.replace(&[page]),
            (None, Some(shown)) if shown != page => {
                view.pop_to_page(&page);
            }
            (Some(parent), Some(shown)) if shown == parent => view.push(&page),
            (Some(parent), Some(shown)) if shown != page => {
                // From a sibling subpage: up and down at once, one push
                // over the parent's page.
                view.pop_to_page(&parent);
                view.push(&page);
            }
            (Some(parent), None) => view.replace(&[parent, page]),
            // The page asked for is the one shown.
            (_, Some(_)) => {}
        }
        imp.panels.set_visible_child(&view);
        imp.shown.set(Some(panel));
        imp.sidebar
            .set_selected(u32::try_from(listed.index()).unwrap_or(gtk::INVALID_LIST_POSITION));
    }

    /// The navigation view of `panel`, a panel of the sidebar, named by its
    /// word in the panels' stack: made and added the first time it is asked
    /// for, empty.
    fn view_of(&self, panel: Panel) -> adw::NavigationView {
        let panels = &self.imp().panels;
        if let Some(view) = panels
            .child_by_name(panel.word())
            .and_downcast::<adw::NavigationView>()
        {
            return view;
        }
        let view = adw::NavigationView::new();
        panels.add_named(&view, Some(panel.word()));
        view
    }

    /// The page of `panel`, made and fed the first time it is asked for.
    fn page_of(&self, panel: Panel) -> Page {
        if let Some(page) = self.page(panel) {
            return page;
        }
        let page = Page::new(panel);
        feeds::fed(self, &page, panel);
        self.imp().pages.borrow_mut().insert(panel, page.clone());
        page
    }

    /// Opens the search, or closes it where it is open.
    fn search_toggled(&self) {
        let button = &self.imp().search_button;
        button.set_active(!button.is_active());
    }

    /// Searches for `query`: the search opened with it.
    pub fn search(&self, query: &str) {
        let imp = self.imp();
        imp.search_button.set_active(true);
        imp.search_entry.set_text(query);
    }

    /// Says that a change was refused, `error` the reason, to the journal
    /// and to the person (the rulebook, R13.2).
    pub fn refused(&self, error: &dyn std::error::Error) {
        journal::failed(Priority::Warning, "a setting could not be changed", error);
        self.imp()
            .toasts
            .add_toast(adw::Toast::new(&messages::translated(messages::REFUSED)));
    }

    /// Takes the power service's word on the profile in force: the
    /// property set without asking the service again.
    pub fn follow_profile(&self, profile: &str) {
        let imp = self.imp();
        imp.in_force.replace(profile.to_owned());
        imp.following.set(true);
        self.set_power_profile(profile);
        imp.following.set(false);
    }

    /// Asks the power service for the profile a person chose.
    fn profile_chosen(&self) {
        if self.imp().following.get() {
            return;
        }
        let profile = self.power_profile();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                if let Err(error) = feeds::set_profile(&window.sources(), &profile).await {
                    window.refused(&error);
                    let in_force = window.imp().in_force.borrow().clone();
                    window.follow_profile(&in_force);
                }
            }
        ));
    }

    /// The sidebar: a section per category, an item per panel, filtered by
    /// the search.
    fn sidebar(&self) {
        let imp = self.imp();
        let mut sections: Vec<(Category, SidebarSection)> = Vec::new();
        for panel in ALL {
            let item = SidebarItem::new(&messages::translated(panel.title()));
            item.set_icon_name(Some(panel.icon()));
            match sections.last() {
                Some((category, section)) if *category == panel.category() => section.append(&item),
                _ => {
                    let section = SidebarSection::new();
                    section.append(&item);
                    sections.push((panel.category(), section));
                }
            }
        }
        for (_, section) in &sections {
            imp.sidebar.append(section);
        }
        let query: Rc<RefCell<String>> = Rc::default();
        let searched: Vec<Searched> = ALL
            .into_iter()
            .map(|panel| Searched {
                panel,
                title: messages::translated(panel.title()),
                description: messages::translated(panel.description()),
                keywords: messages::translated(panel.keywords()),
            })
            .collect();
        let filter = gtk::CustomFilter::new(glib::clone!(
            #[strong]
            query,
            move |object| {
                let index = object
                    .downcast_ref::<SidebarItem>()
                    .and_then(|item| usize::try_from(item.index()).ok());
                listed(index.and_then(|index| searched.get(index)), &query.borrow())
            }
        ));
        imp.sidebar.set_filter(Some(filter.clone()));
        Search::new(&imp.search_entry, move |text| {
            query.replace(text.to_owned());
            filter.changed(gtk::FilterChange::Different);
        });
        imp.sidebar.connect_activated(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, index| {
                if let Some(panel) = usize::try_from(index).ok().and_then(|index| ALL.get(index)) {
                    window.show_panel(*panel);
                }
            }
        ));
    }
}

/// Whether the sidebar lists the panel `searched` while the search holds
/// `query`: a subpage of System only while a search finds it, as upstream
/// lists it; every other panel while the search is empty or finds it.
fn listed(searched: Option<&Searched>, query: &str) -> bool {
    searched.is_some_and(|searched| {
        if query.trim().is_empty() {
            searched.panel.category() != Category::System
        } else {
            panel::matches(searched, query)
        }
    })
}

/// Names the toggle button inside `button` by `button` itself, which its
/// template labels: GTK 4.18 names only the menu button around the toggle
/// the focus is on, and a screen reader that reaches it hears "toggle
/// button" and nothing else -- as the Sound Recorder and the Archive
/// Manager name theirs (a helper the kit is to hold once, roadmap M22.125).
fn named_toggle(button: &gtk::MenuButton) {
    let mut child = button.first_child();
    while let Some(part) = child {
        if part.is::<gtk::ToggleButton>() {
            part.update_relation(&[gtk::accessible::Relation::LabelledBy(
                &[button.upcast_ref()],
            )]);
        }
        child = part.next_sibling();
    }
}
