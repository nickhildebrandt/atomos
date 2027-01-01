// SPDX-License-Identifier: Apache-2.0

//! The command search's popover (the desktop's rulebook, R7.5): an entry
//! and the list of the window's commands under it, the best match first.
//!
//! The popover is opened on the widget that had the focus, at the top of
//! the window and across its middle, so that a command is found and run
//! from where its key would be: its row names the command's action, and
//! GTK resolves it from the row up through that widget, as it resolves the
//! key's -- an action of the document a person works in as well as the
//! window's and the application's. The row is drawn as GTK finds the
//! action at the time: insensitive where it is disabled or not there, and
//! sensitive again as it is enabled, while the search is open.
//!
//! The focus stays in the entry, joined to the list by the kit's one way
//! ([`crate::search::Search`], R23.4): Up and Down choose among the
//! commands that can run, Enter runs the one chosen -- each on what is
//! typed, however soon after the last key -- a click runs the one clicked,
//! and Escape, or the search's key again, closes. The command chosen, or
//! that nothing is found, is announced (R11.3). A command runs after the
//! popover has closed and the focus is back where it was, as from the
//! widget itself.
//!
//! The popover owns what the search holds, and what is in the popover
//! holds that: a handler of the list or of a row, which the search holds,
//! holds it weakly, so that all of it goes once the popover is let go. The
//! popover hangs from the widget that had the focus, which closes it as it
//! is unmapped -- the window closed -- and lets it go as it is destroyed.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::rc::Rc;

use adw::prelude::*;
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_COMMAND_NOT_RUN;

use crate::commands::{self, Command};
use crate::program::Program;
use crate::{search, shortcuts, translation, widgets};

/// The widest the popover is drawn, in pixels: the shortcuts dialog's
/// width, so that a long title and its keys fit on one line.
pub const WIDEST: i32 = shortcuts::WIDTH;

/// The narrowest: the smallest window's width (R23.7) less its margins.
pub const NARROWEST: i32 = 312;

/// The tallest the list of commands is drawn before it scrolls.
pub const TALLEST_LIST: i32 = 360;

/// The style class the popover carries, by which an open search is found.
pub const STYLE: &str = "command-search";

/// What the open search holds.
struct Opened {
    /// The handlers of the widget the popover hangs from that close it as
    /// it is unmapped and let it go as it is destroyed: taken away as the
    /// popover is let go.
    held: RefCell<Vec<glib::SignalHandlerId>>,
    /// The window's commands.
    commands: Vec<Command>,
    /// The row of each command, by its index.
    rows: Vec<adw::ActionRow>,
    /// Each row's command's index: what the list's filter and sort ask of
    /// every row at every key, at once. A row is ordered by its address
    /// alone, which differs from run to run, so the table is looked up and
    /// never walked.
    indices: BTreeMap<gtk::ListBoxRow, usize>,
    /// Each command's place among those found, by its index; none where
    /// it is not found.
    places: RefCell<Vec<Option<usize>>>,
    /// The list of every command's row, which shows those found in their
    /// order: each row stays in it while the search is open, so that GTK
    /// resolves its action once and keeps it current.
    list: gtk::ListBox,
    /// What scrolls the list.
    scrolled: gtk::ScrolledWindow,
    /// What is said where nothing is found.
    nothing: gtk::Label,
    /// The popover's content, as wide as the window lets it be.
    content: gtk::Box,
}

/// Opens the command search over `window`, an app's window made of
/// `program`, on the widget with the focus -- the window's content where
/// none has it -- and returns its popover, which goes when it closes.
/// Closes it instead where it is open over `window`. None where it closed
/// one, the window is not shown -- no popover can be drawn over it, nor
/// follow its size -- or it has neither a focus nor content.
pub fn open(window: &impl IsA<gtk::Window>, program: &'static Program) -> Option<gtk::Popover> {
    let window = window.upcast_ref::<gtk::Window>();
    if let Some(open) = widgets::find(window, |popover: &gtk::Popover| {
        popover.has_css_class(STYLE) && popover.is_visible()
    }) {
        open.popdown();
        return None;
    }
    let surface = window.surface()?;
    let origin = gtk::prelude::RootExt::focus(window).or_else(|| content(window))?;
    let commands = commands::of(window, program);
    let rows: Vec<adw::ActionRow> = commands
        .iter()
        .map(|command| row(command, window))
        .collect();
    let entry = gtk::SearchEntry::builder()
        .placeholder_text(translation::message(
            program.domain,
            &translation::COMMANDS.message(),
        ))
        .hexpand(true)
        .build();
    entry.update_property(&[gtk::accessible::Property::Label(&translation::message(
        program.domain,
        &translation::COMMANDS.message(),
    ))]);
    let opened = Rc::new(Opened {
        held: RefCell::default(),
        places: RefCell::new(vec![None; commands.len()]),
        commands,
        indices: rows
            .iter()
            .enumerate()
            .map(|(index, row)| (row.clone().upcast(), index))
            .collect(),
        rows,
        list: gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::Single)
            .css_classes(["navigation-sidebar"])
            .build(),
        scrolled: gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .max_content_height(TALLEST_LIST)
            .build(),
        nothing: gtk::Label::builder()
            .label(translation::message(
                program.domain,
                &translation::NO_RESULTS,
            ))
            .css_classes(["dim-label"])
            .margin_top(12)
            .margin_bottom(12)
            .visible(false)
            .build(),
        content: gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .build(),
    });
    let popover = popover(&entry, &opened);
    popover.set_parent(&origin);
    placed(&popover, window, &origin, &opened);
    followed(&surface, window, &popover, &origin, &opened);
    opened.held.replace(held_by(&origin, &popover));
    listed(&opened);
    shown(&opened, "", false);
    connect(&popover, &entry, &opened);
    popover.connect_closed(glib::clone!(
        #[weak]
        origin,
        move |popover| closed(popover, &origin, &opened)
    ));
    popover.popup();
    entry.grab_focus();
    Some(popover)
}

/// The search closed: the focus goes back to `origin`, where it was -- GTK
/// 4's popover takes the click outside that closes it -- and `popover`,
/// with what the search holds, is let go once GTK has finished closing it,
/// where it has not been shown again since.
fn closed(popover: &gtk::Popover, origin: &gtk::Widget, opened: &Rc<Opened>) {
    origin.grab_focus();
    glib::idle_add_local_once(glib::clone!(
        #[weak]
        popover,
        #[strong]
        opened,
        move || {
            if !popover.is_visible() {
                let_go(&popover, &opened);
            }
        }
    ));
}

/// The popover of the search: `entry`, and under it the list of `opened`,
/// scrolling, or what is said where nothing is found.
fn popover(entry: &gtk::SearchEntry, opened: &Opened) -> gtk::Popover {
    opened.scrolled.set_child(Some(&opened.list));
    opened.content.append(entry);
    opened.content.append(&opened.scrolled);
    opened.content.append(&opened.nothing);
    gtk::Popover::builder()
        .has_arrow(false)
        .position(gtk::PositionType::Bottom)
        .child(&opened.content)
        .css_classes([STYLE])
        .build()
}

/// Places `popover`, hanging from `origin`, over `window`: across its
/// middle, below its header bar, as wide as the window lets it be.
fn placed(popover: &gtk::Popover, window: &gtk::Window, origin: &gtk::Widget, opened: &Opened) {
    popover.set_pointing_to(Some(&top_middle(window, origin)));
    opened.content.set_width_request(width(window));
}

/// The properties of a window's surface that change as the window takes a
/// new size: resized, maximised, tiled or made full-screen. The surface's,
/// not the window's own `default-width`, which changes as a size is asked
/// for, before the compositor grants it.
const RESIZED: [&str; 2] = ["notify::width", "notify::height"];

/// Places `popover` again as `window` takes a new size, once GTK has laid
/// the window out at it: handlers GTK lets go with the popover.
fn followed(
    surface: &gtk::gdk::Surface,
    window: &gtk::Window,
    popover: &gtk::Popover,
    origin: &gtk::Widget,
    opened: &Rc<Opened>,
) {
    for signal in RESIZED {
        surface.connect_closure(
            signal,
            false,
            glib::closure_local!(
                #[watch]
                popover,
                #[weak]
                window,
                #[weak]
                origin,
                #[weak]
                opened,
                move |_: gtk::gdk::Surface, _: glib::ParamSpec| {
                    // The window's layout comes first: GTK lays it out at a
                    // higher priority than an idle callback's.
                    glib::idle_add_local_once(glib::clone!(
                        #[weak]
                        popover,
                        #[weak]
                        window,
                        #[weak]
                        origin,
                        #[weak]
                        opened,
                        move || placed(&popover, &window, &origin, &opened)
                    ));
                }
            ),
        );
    }
}

/// The handlers of `origin`, the widget `popover` hangs from, by which the
/// window closed, or the widget taken away, with the search open, closes
/// it, and lets it go with the widget.
fn held_by(origin: &gtk::Widget, popover: &gtk::Popover) -> Vec<glib::SignalHandlerId> {
    vec![
        origin.connect_unmap(glib::clone!(
            #[weak]
            popover,
            move |_| popover.popdown()
        )),
        origin.connect_destroy(glib::clone!(
            #[weak]
            popover,
            move |_| popover.unparent()
        )),
    ]
}

/// Lets `popover` go from the widget it hangs from, and that widget's
/// handlers of it; nothing where the widget let it go as it was destroyed.
fn let_go(popover: &gtk::Popover, opened: &Opened) {
    if let Some(origin) = popover.parent() {
        for handler in opened.held.take() {
            origin.disconnect(handler);
        }
        popover.unparent();
    }
}

/// The row of `command`, a command of `window`: its title, where the
/// window shows it, its keys, and the state of its action where it has
/// one; drawn as its action is found from where the row is.
fn row(command: &Command, window: &gtk::Window) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .title(glib::markup_escape_text(&command.title))
        .subtitle(glib::markup_escape_text(&command.place))
        .focusable(false)
        .build();
    row.set_action_name(Some(&command.action));
    row.set_action_target_value(command.target.as_ref());
    if command.hidden_while_disabled {
        row.bind_property("sensitive", &row, "visible")
            .sync_create()
            .build();
    }
    // The row is run by the search, after the popover has closed, never
    // by GTK as the list activates it.
    row.set_activatable(false);
    let labels = window
        .application()
        .map_or_default(|application| shortcuts::labels_of(&command.detailed(), &application));
    if !labels.is_empty() {
        row.add_suffix(&shortcuts::caps(&labels));
    }
    if stated(command, window) {
        row.add_prefix(&state_of(command));
    }
    row
}

/// Whether the action of `command`, a command of `window`, has a state its
/// menu marks -- a setting on or off, a choice among targets -- where it is
/// the window's or the application's.
fn stated(command: &Command, window: &gtk::Window) -> bool {
    // A widget's own group's action has no state the search can ask for:
    // it is looked for among the window's, where it is not.
    let (group, name) = command.action.split_once('.').unwrap_or_default();
    let actions: Option<gio::ActionGroup> = if group == "app" {
        window.application().map(Cast::upcast)
    } else {
        window.dynamic_cast_ref::<gio::ActionGroup>().cloned()
    };
    let state = actions.and_then(|actions| actions.action_state(name));
    // As GTK's menus draw it: a check for a setting without a target, a
    // radio for a target of the state's own type; nothing for any other.
    state.is_some_and(|state| match &command.target {
        None => state.is::<bool>(),
        Some(target) => target.type_() == state.type_(),
    })
}

/// The state of the action of `command`, as the menu it comes from draws
/// it: a check that shows a setting on, or a radio that shows the choice
/// of its target. GTK keeps it as the action's state is while the search
/// is open, as it keeps a menu's; it is shown, never clicked -- the row
/// runs the command.
fn state_of(command: &Command) -> gtk::CheckButton {
    let check = gtk::CheckButton::builder()
        .can_target(false)
        .focusable(false)
        .valign(gtk::Align::Center)
        .build();
    check.set_action_name(Some(&command.action));
    check.set_action_target_value(command.target.as_ref());
    check.update_property(&[gtk::accessible::Property::Label(&command.title)]);
    check
}

/// The content of `window`: a libadwaita window's, which it holds beneath
/// its own widgets, or a GTK window's child.
fn content(window: &gtk::Window) -> Option<gtk::Widget> {
    if let Some(window) = window.downcast_ref::<adw::ApplicationWindow>() {
        return window.content();
    }
    if let Some(window) = window.downcast_ref::<adw::Window>() {
        return window.content();
    }
    window.child()
}

/// How wide the popover is over `window`: as wide as the shortcuts dialog,
/// and narrower over a narrow window.
fn width(window: &gtk::Window) -> i32 {
    (window.width() - 48).clamp(NARROWEST, WIDEST)
}

/// The point the popover hangs from, in `origin`'s coordinates: the middle
/// of `window`'s width, at the bottom of its first header bar shown -- the
/// top of the window where it shows none.
#[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    reason = "a widget's coordinates in pixels, far below f32's exact range"
)]
fn top_middle(window: &gtk::Window, origin: &gtk::Widget) -> gtk::gdk::Rectangle {
    let header = widgets::find(window, |bar: &adw::HeaderBar| bar.is_mapped())
        .and_then(|bar| {
            bar.compute_point(window, &gtk::graphene::Point::new(0.0, bar.height() as f32))
        })
        .map_or(0.0, |point| point.y());
    let from = origin
        .compute_point(window, &gtk::graphene::Point::zero())
        .unwrap_or_else(gtk::graphene::Point::zero);
    let x = window.width() as f32 / 2.0 - from.x();
    let y = header - from.y();
    gtk::gdk::Rectangle::new(x.round() as i32, y.round() as i32, 1, 1)
}

/// Puts every command's row into the list, which shows those found, in
/// their order, and chooses the first that can run again as a row's
/// action is enabled or disabled -- GTK resolves a row's action once it is
/// in the list, and keeps it current. The list's functions and the rows'
/// handlers hold the search weakly: it holds them.
fn listed(opened: &Rc<Opened>) {
    opened.list.set_filter_func(glib::clone!(
        #[weak]
        opened,
        #[upgrade_or]
        false,
        move |row| place(&opened, row).is_some()
    ));
    opened.list.set_sort_func(glib::clone!(
        #[weak]
        opened,
        #[upgrade_or]
        gtk::Ordering::Equal,
        move |first, second| {
            // Found before not found, then by the place found.
            match (place(&opened, first), place(&opened, second)) {
                (Some(first), Some(second)) => first.cmp(&second),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            }
            .into()
        }
    ));
    for row in &opened.rows {
        opened.list.append(row);
        row.connect_sensitive_notify(glib::clone!(
            #[weak]
            opened,
            move |_| chosen_again(&opened)
        ));
    }
}

/// The place among those found of the command `row` shows.
fn place(opened: &Opened, row: &gtk::ListBoxRow) -> Option<usize> {
    let index = index_of(opened, row)?;
    opened.places.borrow().get(index).copied().flatten()
}

/// Chooses the first command that can run where the one chosen cannot, or
/// none is: as a row's action is enabled or disabled while the search is
/// open; and says so where that leaves no row shown.
fn chosen_again(opened: &Opened) {
    opened.nothing.set_visible(none_shown(&opened.list));
    let chosen = opened.list.selected_row();
    if !chosen.as_ref().is_some_and(can_run) {
        opened
            .list
            .select_row(runnable(&opened.list, 0, 1).as_ref());
    }
}

/// Shows the rows of the commands `typed` finds, the best first, their
/// matched parts in bold, from the top of the list, and chooses the first
/// that can run; says so where none is shown. Where `told`, the command
/// chosen, or that none is shown, is announced.
fn shown(opened: &Opened, typed: &str, told: bool) {
    let found = commands::found(typed, &opened.commands);
    let by_index: BTreeMap<usize, (usize, &commands::Found)> = found
        .iter()
        .enumerate()
        .map(|(at, found)| (found.index, (at, found)))
        .collect();
    let rows = opened.commands.iter().zip(&opened.rows);
    for (index, ((command, row), place)) in
        rows.zip(opened.places.borrow_mut().iter_mut()).enumerate()
    {
        let this = by_index.get(&index);
        *place = this.map(|(at, _)| *at);
        if let Some((_, found)) = this {
            row.set_title(&commands::highlighted(&command.title, &found.matched));
        }
    }
    opened.list.invalidate_filter();
    opened.list.invalidate_sort();
    let none = none_shown(&opened.list);
    opened.nothing.set_visible(none);
    opened.scrolled.vadjustment().set_value(0.0);
    let chosen = runnable(&opened.list, 0, 1);
    opened.list.select_row(chosen.as_ref());
    if told && !announced(opened, chosen.as_ref()) && none {
        opened.nothing.announce(
            &opened.nothing.label(),
            gtk::AccessibleAnnouncementPriority::Medium,
        );
    }
}

/// Announces the command of `row`, the one chosen, by its title; whether
/// one was chosen.
fn announced(opened: &Opened, row: Option<&gtk::ListBoxRow>) -> bool {
    let command = command_of(opened, row);
    if let Some(command) = command {
        opened
            .list
            .announce(&command.title, gtk::AccessibleAnnouncementPriority::Medium);
    }
    command.is_some()
}

/// The index of the command `row` shows.
fn index_of(opened: &Opened, row: &gtk::ListBoxRow) -> Option<usize> {
    opened.indices.get(row).copied()
}

/// The command `row` shows; none where there is no row.
fn command_of<'a>(opened: &'a Opened, row: Option<&gtk::ListBoxRow>) -> Option<&'a Command> {
    row.and_then(|row| index_of(opened, row))
        .and_then(|index| opened.commands.get(index))
}

/// Whether `list` shows no row: nothing found, or only what menus hide
/// while it cannot run.
fn none_shown(list: &gtk::ListBox) -> bool {
    !(0..)
        .map_while(|index| list.row_at_index(index))
        .any(|row| in_sight(&row))
}

/// Whether `row` is shown: found, and not hidden by its menu. Its own
/// visibility, not its ancestors': the popover is shown only after its
/// first command is chosen.
fn in_sight(row: &gtk::ListBoxRow) -> bool {
    row.is_child_visible() && row.get_visible()
}

/// Whether `row` is shown -- found, and not hidden by its menu -- and its
/// command can run.
fn can_run(row: &gtk::ListBoxRow) -> bool {
    in_sight(row) && row.is_sensitive()
}

/// The first row of `list` that can run, from `index` on in `step`s, in
/// the list's order.
fn runnable(list: &gtk::ListBox, index: i32, step: i32) -> Option<gtk::ListBoxRow> {
    let mut at = index;
    while let Some(row) = list.row_at_index(at) {
        if can_run(&row) {
            return Some(row);
        }
        at += step;
    }
    None
}

/// Connects what a person does in the search to what it does. The
/// entry's and the popover's handlers hold the search: nothing it holds
/// holds them. The list's click holds it weakly: it holds the list.
fn connect(popover: &gtk::Popover, entry: &gtk::SearchEntry, opened: &Rc<Opened>) {
    let joined = search::Search::new(entry, {
        let opened = Rc::clone(opened);
        move |typed| shown(&opened, typed, true)
    });
    joined.on_enter({
        let opened = Rc::clone(opened);
        move || run(&opened, opened.list.selected_row().as_ref())
    });
    entry.connect_stop_search(glib::clone!(
        #[weak]
        popover,
        move |_| popover.popdown()
    ));
    // On the popover, before the entry's text, which moves its cursor by
    // the same keys: the entry's own would hold the entry it is on.
    let keys = gtk::EventControllerKey::builder()
        .propagation_phase(gtk::PropagationPhase::Capture)
        .build();
    keys.connect_key_pressed({
        let opened = Rc::clone(opened);
        move |_, key, _, _| {
            let step = match key {
                gtk::gdk::Key::Down | gtk::gdk::Key::KP_Down => 1,
                gtk::gdk::Key::Up | gtk::gdk::Key::KP_Up => -1,
                _ => return glib::Propagation::Proceed,
            };
            joined.search_typed();
            let from = opened
                .list
                .selected_row()
                .map_or(0, |row| row.index() + step);
            if let Some(row) = runnable(&opened.list, from, step) {
                opened.list.select_row(Some(&row));
                revealed(&opened, &row);
                announced(&opened, Some(&row));
            }
            glib::Propagation::Stop
        }
    });
    popover.add_controller(keys);
    let click = gtk::GestureClick::new();
    click.connect_released(glib::clone!(
        #[weak]
        opened,
        move |_, _, _, y| run(&opened, opened.list.row_at_y(whole(y)).as_ref())
    ));
    opened.list.add_controller(click);
}

/// Runs the command of `row`, where it is one that can run: the popover
/// closes, the focus goes back to the widget it hangs from, and the action
/// is activated from there, as its key would. Nothing runs where no row was
/// chosen or clicked, or the row's action cannot run.
fn run(opened: &Opened, row: Option<&gtk::ListBoxRow>) {
    let command = command_of(opened, row.filter(|row| can_run(row)));
    let popover = opened
        .list
        .ancestor(gtk::Popover::static_type())
        .and_downcast::<gtk::Popover>();
    let origin = popover.as_ref().and_then(WidgetExt::parent);
    if let (Some(command), Some(popover), Some(origin)) = (command, popover, origin) {
        popover.popdown();
        // Before the action runs, which may open a dialog on the window.
        origin.grab_focus();
        // Found from the row as the search showed it, the action is there
        // to activate from the widget the row hangs from.
        crate::journal::failed_if(
            &origin.activate_action(&command.action, command.target.as_ref()),
            Priority::Warning,
            &APP_COMMAND_NOT_RUN,
            format_args!("the command {} could not be run", command.action),
        );
    }
}

/// Scrolls the list so that `row`, a row of it, is shown whole.
fn revealed(opened: &Opened, row: &gtk::ListBoxRow) {
    let adjustment = opened.scrolled.vadjustment();
    let shown = adjustment.value();
    let page = adjustment.page_size();
    match row.compute_bounds(&opened.list) {
        Some(bounds) if f64::from(bounds.y()) < shown => {
            adjustment.set_value(f64::from(bounds.y()));
        }
        Some(bounds) if f64::from(bounds.y() + bounds.height()) > shown + page => {
            adjustment.set_value(f64::from(bounds.y() + bounds.height()) - page);
        }
        // Shown whole already.
        _ => {}
    }
}

/// The whole pixel `coordinate` is in.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a widget's coordinates fit a pixel's"
)]
fn whole(coordinate: f64) -> i32 {
    coordinate.floor() as i32
}
