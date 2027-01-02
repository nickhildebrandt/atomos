// SPDX-License-Identifier: GPL-3.0-or-later

//! What the providers give the shell, as its `ViewModel` holds it (decision
//! 0262; the rulebook, R4.2): the top bar's live items, the date menu's
//! entries and the search's sections, each a list the views bind to, and
//! the commands the person gives them -- an item's action, a result opened.
//!
//! Nothing is polled, and no provider is started for nothing:
//!
//! - a live-items provider is asked for its items when its name gains an
//!   owner, followed by `ItemsChanged` from that owner alone, and its items
//!   go when it leaves the bus; an answer is taken of the name's owner as
//!   it comes alone, so that an answer late past its provider's leaving
//!   brings no item back;
//! - a date-menu provider is asked when the date menu opens
//!   ([`Provided::refresh_date_menu`]) -- the call starts it -- and
//!   followed while it runs; what it said last is shown meanwhile;
//! - a search provider is asked as the person types, each with the
//!   providers' deadline, and an answer of a query no longer shown is
//!   passed over.
//!
//! The shell draws a count's time itself, from the one moment the provider
//! gave ([`Item::counted`]), and wakes at the next second a count shows
//! only while one runs; a clock's time follows the top bar's clock, which
//! wakes on the minute (R21.1, R22.5).

mod imp;

use std::collections::BTreeMap;
use std::rc::Rc;

use atomos_dbus::value::Value;
use atomos_desktop_kit::carried;
use atomos_desktop_kit::translation;
use atomos_journal::Priority;
use atomos_shell_interface::interface::{ITEMS_CHANGED, Interface};
use atomos_shell_interface::items;
use atomos_shell_model::clock::{self, Format};
use atomos_shell_model::provided::{self, Action, Item, Kind, Provider, Time};
use atomos_shell_model::search::{DefaultResult, Query};
use atomos_syscall::time::ClockId;
use gio::prelude::*;
use glib::subclass::prelude::*;

use crate::messages::DOMAIN;
use crate::provided_item::ProvidedItem;
use crate::providers::{self, Declared};
use crate::search_section::SearchSection;
use crate::wall_clock::{WallClock, local};

/// What `CLOCK_BOOTTIME` says now, in nanoseconds: the system's
/// ([`boot_time`]), or a test's.
pub type BootClock = fn() -> i64;

/// `CLOCK_BOOTTIME` now, in nanoseconds; nought where the kernel refused
/// it, which it does for no kernel atomos runs on.
#[must_use]
pub fn boot_time() -> i64 {
    atomos_syscall::time::clock_gettime(ClockId::Boottime).map_or(0, |time| {
        time.tv_sec
            .saturating_mul(1_000_000_000)
            .saturating_add(time.tv_nsec)
    })
}

/// A provider followed: the watch of its name and its signals, both ended
/// when it is dropped.
#[derive(Debug)]
pub struct Following {
    /// The watch of its name.
    watch: Option<gio::WatcherId>,
    /// Its `ItemsChanged`, of each interface it serves, from its name's
    /// owner alone.
    _signals: Vec<gio::SignalSubscription>,
}

impl Drop for Following {
    fn drop(&mut self) {
        self.watch
            .take()
            .into_iter()
            .for_each(gio::bus_unwatch_name);
    }
}

glib::wrapper! {
    /// What the providers give the shell.
    pub struct Provided(ObjectSubclass<imp::Provided>);
}

impl Default for Provided {
    fn default() -> Self {
        glib::Object::new()
    }
}

/// The interfaces the shell follows, with the kind each is.
const FOLLOWED: [(Kind, &str); 2] = [
    (Kind::LiveItems, provided::LIVE_ITEMS.word()),
    (Kind::DateMenu, provided::DATE_MENU.word()),
];

impl Provided {
    /// Nothing provided yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads `CLOCK_BOOTTIME` by `clock` from now on: a test's fixed time.
    pub fn set_boot_clock(&self, clock: BootClock) {
        self.imp().boot_clock.set(clock);
        self.shown_again();
    }

    /// Shows the date menu's clocks by `clock`'s time and format, written
    /// again whenever its own text changes.
    pub fn set_clock(&self, clock: &WallClock) {
        clock.connect_text_notify(glib::clone!(
            #[weak(rename_to = model)]
            self,
            move |_| model.shown_again()
        ));
        self.imp().clock.replace(Some(clock.clone()));
        self.shown_again();
    }

    /// The providers declared.
    #[must_use]
    pub fn providers(&self) -> Vec<Declared> {
        self.imp().providers.borrow().clone()
    }

    /// Reaches `providers` on `bus` from now on, following none: the
    /// overview's, which only searches.
    pub fn reach_on(&self, bus: &gio::DBusConnection, providers: Vec<Declared>) {
        let imp = self.imp();
        imp.bus.replace(Some(bus.clone()));
        imp.providers.replace(providers);
    }

    /// Reaches `providers` on `bus`, and follows them: each live-items and
    /// date-menu provider's name watched, and its `ItemsChanged` heard from
    /// the name's owner alone -- the top bar's.
    pub fn follow(&self, bus: &gio::DBusConnection, providers: Vec<Declared>) {
        let following = providers
            .iter()
            .filter(|provider| FOLLOWED.iter().any(|(kind, _)| provider.provides(*kind)))
            .map(|provider| self.followed(bus, provider))
            .collect();
        self.reach_on(bus, providers);
        self.imp().following.replace(following);
    }

    /// The watch and the signals of `provider`.
    fn followed(&self, bus: &gio::DBusConnection, provider: &Declared) -> Following {
        let signals = FOLLOWED
            .iter()
            .filter(|(kind, _)| provider.provides(*kind))
            .map(|(kind, interface)| {
                let (kind, name) = (*kind, provider.bus_name.clone());
                // Of the name's owner alone, as GDBus follows it: a
                // stranger's signal of the interface is never heard.
                carried::subscribe(
                    bus,
                    Some(&provider.bus_name),
                    Some(&provider.path),
                    interface,
                    ITEMS_CHANGED,
                    glib::clone!(
                        #[weak(rename_to = model)]
                        self,
                        move |signal| {
                            let body = signal.map_or_else(
                                |_| Vec::new(),
                                |signal| signal.body().unwrap_or_default().to_vec(),
                            );
                            model.told(kind, &name, &body);
                        }
                    ),
                )
            })
            .collect();
        let (appeared, asked_on) = (provider.clone(), bus.clone());
        let (owned, vanished) = (provider.bus_name.clone(), provider.bus_name.clone());
        let watch = gio::bus_watch_name_on_connection(
            bus,
            &provider.bus_name,
            gio::BusNameWatcherFlags::NONE,
            glib::clone!(
                #[weak(rename_to = model)]
                self,
                move |_, _, owner| {
                    model.owned(&owned, Some(owner));
                    model.ask(&asked_on, &appeared, Interface::LiveItems);
                }
            ),
            glib::clone!(
                #[weak(rename_to = model)]
                self,
                move |_, _| {
                    model.owned(&vanished, None);
                    model.set_items(Kind::LiveItems, &vanished, Vec::new());
                }
            ),
        );
        Following {
            watch: Some(watch),
            _signals: signals,
        }
    }

    /// The name `bus_name` of a followed provider is owned by `owner` from
    /// now on, or by none -- its owner left -- : the owner an answer is
    /// taken of.
    pub fn owned(&self, bus_name: &str, owner: Option<&str>) {
        let mut owners = self.imp().owners.borrow_mut();
        let (held, left) = owners.entry(bus_name.to_owned()).or_default();
        if owner.is_none() && held.is_some() {
            *left += 1;
        }
        *held = owner.map(str::to_owned);
    }

    /// Whether an answer of `sender`, to an ask made when the name
    /// `bus_name`'s owners had left it `left` times, is taken: no owner
    /// left it since, and, where its owner is known, `sender` is that
    /// owner -- a provider the ask started is known once the bus says it
    /// owns the name. A provider only asked, not followed, is answered as
    /// the bus routes its call.
    fn answered_by(&self, bus_name: &str, sender: &str, left: u64) -> bool {
        self.imp()
            .owners
            .borrow()
            .get(bus_name)
            .is_none_or(|(owner, now)| {
                *now == left && owner.as_deref().is_none_or(|owner| owner == sender)
            })
    }

    /// How many times an owner of the name `bus_name` has left it.
    fn changes(&self, bus_name: &str) -> u64 {
        self.imp()
            .owners
            .borrow()
            .get(bus_name)
            .map_or(0, |(_, changes)| *changes)
    }

    /// Asks `provider` on `bus` for its items of `interface`, where it
    /// provides them; what its name's owner answers replaces what it said before --
    /// an answer of another sender, or one that comes after the name
    /// changed owner, is passed over -- and a failure is said to the
    /// journal.
    fn ask(&self, bus: &gio::DBusConnection, provider: &Declared, interface: Interface) {
        let kind = match interface {
            Interface::LiveItems => Kind::LiveItems,
            Interface::DateMenu => Kind::DateMenu,
        };
        if !provider.provides(kind) {
            return;
        }
        let (bus, provider) = (bus.clone(), provider.clone());
        let changes = self.changes(&provider.bus_name);
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = model)]
            self,
            async move {
                let asked = provider.provider(kind);
                match providers::items_of(&bus, &asked, interface).await {
                    Ok((items, sender)) => {
                        if model.answered_by(&provider.bus_name, &sender, changes) {
                            model.set_items(kind, &provider.bus_name, items);
                        }
                    }
                    Err(error) => crate::journal::provider_not_answered(
                        &mut atomos_journal::Process,
                        Priority::Notice,
                        format_args!(
                            "a provider's items were not taken: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
                    ),
                }
            }
        ));
    }

    /// Asks every date-menu provider for its entries, starting those that
    /// do not run: the date menu opens.
    pub fn refresh_date_menu(&self) {
        let bus = self.imp().bus.borrow().clone();
        if let Some(bus) = bus {
            for provider in self.providers() {
                self.ask(&bus, &provider, Interface::DateMenu);
            }
        }
    }

    /// `ItemsChanged`'s `body`, of `kind`, from the provider named
    /// `bus_name` on the bus: its items from now on, or said to the journal
    /// and passed over where they do not read.
    pub fn told(&self, kind: Kind, bus_name: &str, body: &[Value]) {
        let read = match body {
            [list] => items::read(list),
            _ => Err(provided::Malformed::Shape),
        };
        match read {
            Ok(items) => self.set_items(kind, bus_name, items),
            Err(error) => crate::journal::provider_not_answered(
                &mut atomos_journal::Process,
                Priority::Notice,
                format_args!(
                    "the items {bus_name} announced were not taken: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            ),
        }
    }

    /// `items` of `kind` the provider named `bus_name` holds from now on,
    /// and the list shown again; the items it holds already leave the list
    /// as it is. The answer to the first ask can cross the provider's
    /// first `ItemsChanged` and say the same: its rows were made again for
    /// nothing, the ones shown taken from the bar.
    pub fn set_items(&self, kind: Kind, bus_name: &str, items: Vec<Item>) {
        let imp = self.imp();
        let held = match kind {
            Kind::DateMenu => &imp.dated,
            _ => &imp.live,
        };
        let mut held = held.borrow_mut();
        if held.get(bus_name).map_or(&[][..], Vec::as_slice) == items.as_slice() {
            return;
        }
        if items.is_empty() {
            held.remove(bus_name);
        } else {
            held.insert(bus_name.to_owned(), items);
        }
        drop(held);
        self.listed(kind);
    }

    /// The list of `kind` made again from what each provider holds, in the
    /// providers' order.
    fn listed(&self, kind: Kind) {
        let imp = self.imp();
        let (held, store) = match kind {
            Kind::DateMenu => (&imp.dated, &imp.date_entries),
            _ => (&imp.live, &imp.live_items),
        };
        let order = self.providers();
        let held = held.borrow();
        let made: Vec<ProvidedItem> = ordered(&order, &held)
            .flat_map(|(provider, items)| {
                items
                    .iter()
                    .map(move |item| ProvidedItem::of(provider, item))
            })
            .collect();
        drop(held);
        store.remove_all();
        store.extend_from_slice(&made);
        let any = !made.is_empty();
        match kind {
            Kind::DateMenu if imp.has_date_entries.replace(any) != any => {
                self.notify_has_date_entries();
            }
            Kind::LiveItems if imp.has_live_items.replace(any) != any => {
                self.notify_has_live_items();
            }
            _ => {}
        }
        self.shown_again();
    }

    /// Every item's text written again, and the next wake set where a
    /// count runs.
    pub fn shown_again(&self) {
        let imp = self.imp();
        let now = (imp.boot_clock.get())();
        let clock = imp.clock.borrow().clone();
        let mut next: Option<i64> = None;
        for store in [&imp.live_items, &imp.date_entries] {
            for item in store.iter::<ProvidedItem>().flatten() {
                let held = item.item();
                let text = text_of(&held, now, clock.as_ref());
                if item.text() != text {
                    item.set_text(text);
                }
                if let Some(change) = held.next_change(now) {
                    next = Some(next.map_or(change, |next| next.min(change)));
                }
            }
        }
        if let Some(wake) = imp.wake.take() {
            wake.remove();
        }
        if let Some(next) = next {
            // Rounded up to GLib's millisecond: a wake a fraction early
            // would find the second unchanged and wake again at once.
            let after = std::time::Duration::from_millis(next.unsigned_abs().div_ceil(1_000_000));
            let wake = glib::timeout_add_local_once(
                after,
                glib::clone!(
                    #[weak(rename_to = model)]
                    self,
                    move || {
                        model.imp().wake.take();
                        model.shown_again();
                    }
                ),
            );
            imp.wake.replace(Some(wake));
        }
    }

    /// Runs `action` of the provider of `item`, or its own action where
    /// `action` is none, as the person's click asked: handed the activation
    /// token of the shell's display, so that a window the action shows
    /// takes the focus (the rulebook's R22.88); a failure is said to the
    /// journal.
    pub fn activate(&self, item: &ProvidedItem, action: Option<&Action>) {
        let held = item.item();
        let action = action.or(held.action.as_ref()).cloned();
        if let (Some(action), Some((bus, provider))) = (action, self.reach(&item.provider())) {
            let token = gtk::gdk::Display::default()
                .and_then(|display| {
                    gtk::gdk::prelude::DisplayExt::app_launch_context(&display)
                        .startup_notify_id(None::<&gio::AppInfo>, &[])
                })
                .map(String::from);
            glib::spawn_future_local(async move {
                let application = provider.application();
                if let Err(error) =
                    providers::activate_action(&bus, &application, &action, token.as_deref()).await
                {
                    crate::journal::provider_action_failed(
                        &mut atomos_journal::Process,
                        Priority::Warning,
                        format_args!(
                            "a provider's action failed: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
                    );
                }
            });
        }
    }

    /// The bus and the provider named `name`, where both are known.
    fn reach(&self, name: &str) -> Option<(gio::DBusConnection, Declared)> {
        let bus = self.imp().bus.borrow().clone()?;
        let provider = self
            .providers()
            .into_iter()
            .find(|provider| provider.bus_name == name)?;
        Some((bus, provider))
    }

    /// Searches the search providers for `text`: each asked
    /// ([`Search::question`](atomos_shell_model::search::Search::question)),
    /// its section shown as it answers, in the providers' order; the
    /// sections of the last text go at once, and an answer of it that comes
    /// late is passed over. An empty text asks nobody. Whether a provider
    /// still owes its answer is [`Provided::answering`].
    pub fn search(&self, text: &str) {
        let imp = self.imp();
        let query = Rc::new(imp.search.borrow_mut().begin(text));
        imp.sections.remove_all();
        let bus = imp.bus.borrow().clone();
        let searched: Vec<Declared> = self
            .providers()
            .into_iter()
            .filter(|provider| provider.provides(Kind::Search))
            .collect();
        let Some(bus) = bus.filter(|_| !query.terms().is_empty() && !searched.is_empty()) else {
            imp.owed.set(0);
            self.set_answering(false);
            return;
        };
        let order: Rc<[Provider]> = searched
            .iter()
            .map(|provider| provider.provider(Kind::Search))
            .collect();
        imp.owed.set(searched.len());
        self.set_answering(true);
        for declared in searched {
            let (bus, query, order) = (bus.clone(), Rc::clone(&query), Rc::clone(&order));
            glib::spawn_future_local(glib::clone!(
                #[weak(rename_to = model)]
                self,
                async move {
                    model.answer(&bus, &declared, &query, &order).await;
                    model.answer_ended(&query);
                }
            ));
        }
    }

    /// `declared`'s answer to `query`, asked on `bus`: its results, then
    /// their descriptions, its section placed among the others by `order`;
    /// a failure said to the journal, and an answer of a query no longer
    /// shown passed over.
    async fn answer(
        &self,
        bus: &gio::DBusConnection,
        declared: &Declared,
        query: &Query,
        order: &[Provider],
    ) {
        let provider = declared.provider(Kind::Search);
        let question = self.imp().search.borrow().question(&provider, query);
        let found = match providers::results(bus, &provider, question).await {
            Ok(found) => found,
            Err(error) => {
                crate::journal::provider_not_answered(
                    &mut atomos_journal::Process,
                    Priority::Notice,
                    format_args!(
                        "a search provider's results could not be asked for: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                return;
            }
        };
        let answered = self
            .imp()
            .search
            .borrow_mut()
            .answered(query, &provider, found);
        let Some(shown) = answered.filter(|shown| !shown.is_empty()) else {
            return;
        };
        match providers::metas(bus, &provider, &shown).await {
            Ok(metas) => {
                let section = SearchSection::of(declared, query.terms(), &metas);
                let placed = self
                    .imp()
                    .search
                    .borrow_mut()
                    .place(query, &provider, order);
                if let Some(at) = placed {
                    self.add_section(at, &section);
                }
            }
            Err(error) => {
                crate::journal::provider_not_answered(
                    &mut atomos_journal::Process,
                    Priority::Notice,
                    format_args!(
                        "a search provider did not describe its results: {}",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
            }
        }
    }

    /// A provider's answer to `query` came, or failed: where `query` is
    /// the one shown and it was the last owed, no provider is answering
    /// any more.
    fn answer_ended(&self, query: &Query) {
        let imp = self.imp();
        if !imp.search.borrow().is_current(query) {
            return;
        }
        let owed = imp.owed.get().saturating_sub(1);
        imp.owed.set(owed);
        if owed == 0 {
            self.set_answering(false);
        }
    }

    /// Whether a provider owes its answer to the text searched last, said
    /// where it changed.
    fn set_answering(&self, answering: bool) {
        if self.imp().answering.replace(answering) != answering {
            self.notify_answering();
        }
    }

    /// `section` shown at `at` among the sections, the place the search's
    /// state gave it ([`Search::place`](atomos_shell_model::search::Search::place)),
    /// which holds the providers of the sections shown in the list's order:
    /// both are changed together, with nothing awaited between. It alone
    /// is inserted: the sections shown keep their rows, so that a press on
    /// a result while another answer comes -- its row moved, never made
    /// again -- opens the result pressed, as a row's actions name its
    /// section by its provider, never by its place (the brief
    /// firstoverviewclick: a click on a search result while the answer
    /// comes is never lost, never a neighbour's).
    fn add_section(&self, at: usize, section: &SearchSection) {
        let sections = &self.imp().sections;
        let at = u32::try_from(at).map_or(sections.n_items(), |at| at.min(sections.n_items()));
        sections.insert(at, section);
    }

    /// The result Return opens, `apps_found` whether the overview's search
    /// found an app: the search's state answers
    /// ([`Search::default_result`](atomos_shell_model::search::Search::default_result)).
    #[must_use]
    pub fn default_result(&self, apps_found: bool) -> Option<DefaultResult> {
        self.imp().search.borrow().default_result(apps_found)
    }

    /// Opens a result of `section` in its provider, or with no result the
    /// provider's own search of the section's terms; a failure is said to
    /// the journal.
    pub fn open_result(&self, section: &SearchSection, result: Option<&ProvidedItem>) {
        let imp = self.imp();
        let bus = imp.bus.borrow().clone();
        let provider = imp
            .sections
            .find(section)
            .and_then(|at| usize::try_from(at).ok())
            .and_then(|at| imp.search.borrow().shown(at).cloned());
        if let (Some(bus), Some(provider)) = (bus, provider) {
            let identifier = result.map(|result| result.item().id);
            let terms = section.terms();
            glib::spawn_future_local(async move {
                let opened = providers::activate_result(
                    &bus,
                    &provider,
                    identifier.as_deref(),
                    &terms,
                    gtk::gdk::CURRENT_TIME,
                )
                .await;
                if let Err(error) = opened {
                    crate::journal::provider_action_failed(
                        &mut atomos_journal::Process,
                        Priority::Warning,
                        format_args!(
                            "a search result could not be opened: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
                    );
                }
            });
        }
    }
}

/// The providers' lists in `order`, each with its bus name.
fn ordered<'a>(
    order: &'a [Declared],
    held: &'a BTreeMap<String, Vec<Item>>,
) -> impl Iterator<Item = (&'a str, &'a Vec<Item>)> {
    order.iter().filter_map(|provider| {
        held.get(&provider.bus_name)
            .map(|items| (provider.bus_name.as_str(), items))
    })
}

/// The text shown beside `item` at `now`: a count's time, a clock's time
/// or a moment's time of day by `clock`'s format -- the hours and minutes
/// alone -- or nothing: a zone or a moment the system cannot place.
fn text_of(item: &Item, now: i64, clock: Option<&WallClock>) -> String {
    if let Some(counted) = item.counted(now) {
        return provided::clock_text(counted);
    }
    match (&item.time, clock) {
        (Some(Time::Zone(zone)), Some(clock)) => jiff::tz::TimeZone::get(zone)
            .map_or_default(|zone| time_of_day(clock.timestamp(), &zone, clock)),
        (Some(Time::At(at)), Some(clock)) => jiff::Timestamp::from_second(*at)
            .map_or_default(|at| time_of_day(at, &clock.zone(), clock)),
        _ => String::new(),
    }
}

/// The time of day `instant` falls at in `zone`, in `clock`'s 12- or
/// 24-hour format: the hours and minutes alone.
fn time_of_day(instant: jiff::Timestamp, zone: &jiff::tz::TimeZone, clock: &WallClock) -> String {
    let format = Format {
        twelve_hours: clock.format().twelve_hours,
        ..Format::default()
    };
    let translated = translation::message(DOMAIN, &format.message());
    local(instant, zone)
        .and_then(|time| time.format(&clock::prepared(&translated)).ok())
        .map_or_default(|formatted| clock::finished(formatted.trim()))
}
