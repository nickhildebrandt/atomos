// SPDX-License-Identifier: GPL-3.0-or-later

//! The dependencies' tree (upstream's Show Dependencies): each process
//! under the process that started it, a flat list again without it, the
//! selection kept across both, the kernel's threads' keeper collapsed when
//! first shown, and Ctrl+D, which turns it on and off.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_system_monitor::settings::keys;
use atomos_system_monitor::window::Window;
use atomos_system_monitor_model::processes::Column;

use super::source::{FIREFOX, KTHREADD};
use super::{activated, drained, read, scripted};

/// The tests of this module.
pub(crate) fn tree_tests() -> Vec<Test> {
    vec![
        Test::new("the_tree_hangs_each_process_under_its_parent", || {
            super::silent(parents);
        }),
        Test::new("a_process_whose_parent_is_hidden_is_a_root", || {
            super::silent(hidden_parent);
        }),
        Test::new("the_tree_turned_off_lists_every_process_flat", || {
            super::silent(flat);
        }),
        Test::new("the_selection_stays_on_its_process_in_either_view", || {
            super::silent(kept);
        }),
        Test::new("the_kernel_s_threads_are_collapsed_once", || {
            super::silent(kernel_threads);
        }),
        Test::new("control_d_turns_the_tree_on_and_off", || super::silent(key)),
        Test::new("the_view_options_offer_the_tree", || {
            super::silent(view_options);
        }),
        Test::new("the_tree_is_drawn_and_named", || super::silent(drawn_tree)),
    ]
}

/// Each row's name, indented two spaces a level, in the order shown.
fn laid(window: &Window) -> Vec<String> {
    let page = window.processes_page();
    page.rows()
        .iter()
        .zip(page.depths())
        .map(|(row, depth)| {
            let indent = "  ".repeat(usize::try_from(depth).unwrap_or(0));
            format!("{indent}{}", row.text(Column::Name))
        })
        .collect()
}

/// Every process shown, as a tree.
fn all_as_tree(window: &Window) {
    activated(
        window,
        "win.show-whose-processes",
        Some(&"all".to_variant()),
    );
    activated(window, "win.show-dependencies", None);
}

/// All processes as a tree: the kernel's keeper and `systemd` at the top,
/// the session and the remote shell under `systemd`, each with its own
/// under it; within a level the busiest first, as the list is sorted.
fn parents() {
    let window = scripted();
    all_as_tree(&window);
    assert!(window.settings().boolean(keys::SHOW_DEPENDENCIES));
    assert!(window.processes_page().dependencies());
    assert_eq!(
        laid(&window),
        [
            "kthreadd",
            "systemd",
            "  gnome-shell",
            "    firefox",
            "    cargo",
            "  sshd",
            "    bash",
        ]
    );
    // The next table changes the rows in place: the tree stays as it is.
    read(&window);
    assert_eq!(laid(&window)[2], "  gnome-shell");
    window.destroy();
}

/// The person's own processes as a tree: their session's parent is not
/// shown, so the session is a root, its programs under it.
fn hidden_parent() {
    let window = scripted();
    activated(&window, "win.show-dependencies", None);
    assert_eq!(laid(&window), ["gnome-shell", "  firefox", "  cargo"]);
    window.destroy();
}

/// The tree turned off again lists every process at the top, the busiest
/// first.
fn flat() {
    let window = scripted();
    all_as_tree(&window);
    activated(&window, "win.show-dependencies", None);
    assert!(!window.processes_page().dependencies());
    assert_eq!(window.processes_page().depths(), [0; 8]);
    assert_eq!(laid(&window)[0], "firefox");
    window.destroy();
}

/// The browser selected in the flat list stays selected in the tree, where
/// it is a row of another level, and back in the flat list; a process the
/// tree no longer shows is not selected again.
fn kept() {
    let window = scripted();
    let page = window.processes_page();
    page.select(0, true);
    let selected = || -> Vec<u32> { page.selected().iter().map(|target| target.pid).collect() };
    assert_eq!(selected(), [FIREFOX]);
    activated(&window, "win.show-dependencies", None);
    assert_eq!(selected(), [FIREFOX]);
    activated(&window, "win.show-dependencies", None);
    assert_eq!(selected(), [FIREFOX]);
    assert!(page.single_own());
    // A search that hides the browser leaves nothing selected.
    page.search_entry().set_text("bash");
    super::until("the search is applied", || page.rows().len() <= 1);
    assert_eq!(selected(), Vec::<u32>::new());
    window.destroy();
}

/// The kernel's keeper is collapsed the first time the tree shows it, and
/// stays as the person leaves it after: expanded, it shows its worker
/// through the next tables. Turned off and on, the tree collapses it again.
fn kernel_threads() {
    let window = scripted();
    all_as_tree(&window);
    assert_eq!(laid(&window)[..2], ["kthreadd", "systemd"]);
    let page = window.processes_page();
    let row = page
        .rows()
        .into_iter()
        .position(|row| row.pid() == KTHREADD)
        .and_then(|position| u32::try_from(position).ok())
        .unwrap_or_else(|| panic!("no kthreadd"));
    expand(&window, row);
    assert_eq!(laid(&window)[..2], ["kthreadd", "  kworker/0:1"]);
    read(&window);
    assert_eq!(laid(&window)[..2], ["kthreadd", "  kworker/0:1"]);
    activated(&window, "win.show-dependencies", None);
    activated(&window, "win.show-dependencies", None);
    assert_eq!(laid(&window)[..2], ["kthreadd", "systemd"]);
    window.destroy();
}

/// Expands the tree's row at `position` of the list shown, as its
/// expander does.
fn expand(window: &Window, position: u32) {
    let column_view = super::descendants(window.processes_page().upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::ColumnView>().ok())
        .unwrap_or_else(|| panic!("no column view"));
    let row = column_view
        .model()
        .and_then(|model| model.item(position))
        .and_downcast::<gtk::TreeListRow>()
        .unwrap_or_else(|| panic!("no row at {position}"));
    row.set_expanded(true);
    drained();
}

/// Ctrl+D is the tree's key, as upstream's, and turns it on and off.
fn key() {
    let window = scripted();
    assert_eq!(
        super::accelerated(&window, "<Control>d"),
        "win.show-dependencies"
    );
    assert!(window.processes_page().dependencies());
    super::accelerated(&window, "<Control>d");
    assert!(!window.processes_page().dependencies());
    window.destroy();
}

/// The Processes page's view options hold the tree's toggle beside whose
/// processes are shown, and the columns' chooser.
fn view_options() {
    let window = scripted();
    activated(&window, "win.show-page", Some(&"processes".to_variant()));
    let labels = menu_labels(&window);
    for wanted in ["Show _Dependencies", "Information Fields"] {
        assert!(
            labels.iter().any(|label| label == wanted),
            "{wanted} in {labels:?}"
        );
    }
    window.destroy();
}

/// The labels of every menu model under the window's view options, their
/// submenus' too.
pub(crate) fn menu_labels(window: &Window) -> Vec<String> {
    let mut labels = Vec::new();
    for widget in super::descendants(window.upcast_ref()) {
        if let Ok(button) = widget.downcast::<gtk::MenuButton>()
            && let Some(model) = button.menu_model()
        {
            collect(&model, &mut labels);
        }
    }
    labels
}

/// Every label of `model` and its sections and submenus, into `labels`.
pub(crate) fn collect(model: &gio::MenuModel, labels: &mut Vec<String>) {
    for item in 0..model.n_items() {
        if let Some(label) = model
            .item_attribute_value(item, "label", Some(glib::VariantTy::STRING))
            .and_then(|label| label.get::<String>())
        {
            labels.push(label);
        }
        for link in ["section", "submenu"] {
            if let Some(linked) = model.item_link(item, link) {
                collect(&linked, labels);
            }
        }
    }
}

/// All processes as a tree, drawn and named: each level indented under its
/// parent, an expander on each row with children.
fn drawn_tree() {
    let window = scripted();
    all_as_tree(&window);
    super::pages::compared(&window, "processes", "tree");
    window.destroy();
}
