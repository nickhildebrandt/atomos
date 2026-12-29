// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/load-graph.cpp`, `data/interface.ui`; ported to Rust,
//! the graphs handed every reading whether shown or not, the colour buttons GTK's.
//!
//! The Resources page (upstream's `src/load-graph.cpp` and the Resources
//! page of `data/interface.ui`): the last points of the processors, the
//! memory and swap, the network and the disks, each a graph with its
//! legend.
//!
//! The page draws what the window's sampler recorded in the model's
//! [`Resources`]; it is handed them by [`ResourcesPage::show`] at each of
//! the graphs' readings, whether it is shown or not, so that a graph has no
//! gap after another page was looked at (upstream's issue #372). A rate's
//! graph is scaled to the model's ceiling of its points' largest value,
//! which moves only by steps of one, two and five (upstream's issue #380).
//! Each graph's accessible description is its legend's text (upstream's
//! issue #12).
//!
//! What the preferences choose reaches the page through the settings it is
//! bound to ([`ResourcesPage::bind_settings`]): the points a graph holds,
//! smooth curves and the processors' stacked chart are the graphs' own
//! properties, bound; the units of memory and of the network and the
//! memory graph's logarithmic scale are read as the page draws, and a
//! change draws the last resources again at once. Each series' colour is
//! its legend's colour button, as upstream's colour pickers in its legends:
//! the memory's, the swap's, the network's and the disks' bound to their
//! settings, the processors' -- one a processor, made in code -- written
//! into the list of their colours, `cpu-colours`, and the lines are drawn
//! in the buttons' colours.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_system_monitor_model::resources::{self, Resources, Series};

use crate::graph::{self, Graph, Line};
use crate::messages::{self, Units};
use crate::settings::{self, keys};

glib::wrapper! {
    /// The Resources page.
    pub struct ResourcesPage(ObjectSubclass<imp::ResourcesPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// Upstream's default colours of the processors, taken in turn by a
/// machine of more and by a processor the list `cpu-colours` names none
/// for.
const CPU_COLOURS: [&str; 16] = [
    "#e01b24", "#ff7800", "#f6d32d", "#33d17a", "#26a269", "#62a0ea", "#1c71d8", "#613583",
    "#9141ac", "#c061cb", "#ffbe6f", "#f9f06b", "#8ff0a4", "#2ec27e", "#1a5fb4", "#c061cb",
];

/// The settings whose change draws the last resources again: the units
/// and the scale the page reads as it draws.
const REDRAWN: [&str; 4] = [
    keys::RESOURCES_MEMORY_IN_IEC,
    keys::LOGARITHMIC_SCALE,
    keys::NETWORK_IN_BITS,
    keys::NETWORK_TOTAL_IN_BITS,
];

impl ResourcesPage {
    /// Names the graphs and titles the colour buttons' dialogs.
    fn build(&self) {
        let imp = self.imp();
        for (graph, name) in [
            (&imp.cpu_graph, messages::CPU_HISTORY),
            (&imp.memory_graph, messages::MEMORY_HISTORY),
            (&imp.network_graph, messages::NETWORK_HISTORY),
            (&imp.disk_graph, messages::DISK_HISTORY),
        ] {
            graph.update_property(&[gtk::accessible::Property::Label(&messages::translated(
                name,
            ))]);
        }
        for (_, button, title) in self.swatches() {
            titled(&button, &title.label());
            button.connect_rgba_notify(glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_| page.redrawn()
            ));
        }
    }

    /// Each series' colour button with its setting and its legend's title.
    fn swatches(&self) -> [(&'static str, gtk::ColorDialogButton, gtk::Label); 6] {
        let imp = self.imp();
        [
            (
                keys::MEMORY_COLOUR,
                imp.memory_swatch.get(),
                imp.memory_title.get(),
            ),
            (
                keys::SWAP_COLOUR,
                imp.swap_swatch.get(),
                imp.swap_title.get(),
            ),
            (
                keys::RECEIVED_COLOUR,
                imp.received_swatch.get(),
                imp.received_title.get(),
            ),
            (
                keys::SENT_COLOUR,
                imp.sent_swatch.get(),
                imp.sent_title.get(),
            ),
            (
                keys::READ_COLOUR,
                imp.read_swatch.get(),
                imp.read_title.get(),
            ),
            (
                keys::WRITTEN_COLOUR,
                imp.written_swatch.get(),
                imp.written_title.get(),
            ),
        ]
    }

    /// Follows `settings` from now on: the graphs' points and drawing, the
    /// series' colours, the units and the memory graph's scale. Nothing is
    /// drawn before.
    pub fn bind_settings(&self, settings: &gio::Settings) {
        let imp = self.imp();
        if imp.settings.set(settings.clone()).is_err() {
            return;
        }
        for graph in [
            &imp.cpu_graph,
            &imp.memory_graph,
            &imp.network_graph,
            &imp.disk_graph,
        ] {
            settings
                .bind(keys::GRAPH_DATA_POINTS, &graph.get(), "points")
                .get()
                .build();
            settings
                .bind(keys::CPU_SMOOTH_GRAPH, &graph.get(), "smooth")
                .get()
                .build();
        }
        settings
            .bind(
                keys::CPU_STACKED_AREA_CHART,
                &imp.cpu_graph.get(),
                "stacked",
            )
            .get()
            .build();
        for (key, button, _) in self.swatches() {
            settings
                .bind(key, &button, "rgba")
                .mapping(|variant, _| {
                    variant
                        .str()
                        .map(|written| graph::colour(written).to_value())
                })
                .set_mapping(|value, _| {
                    value
                        .get::<gtk::gdk::RGBA>()
                        .ok()
                        .map(|colour| graph::written(&colour).to_variant())
                })
                .build();
        }
        for key in REDRAWN {
            settings.connect_changed(
                Some(key),
                glib::clone!(
                    #[weak(rename_to = page)]
                    self,
                    move |_, _| page.redrawn()
                ),
            );
        }
        settings.connect_changed(
            Some(keys::CPU_COLOURS),
            glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |settings, _| {
                    page.processors_coloured(settings);
                    page.redrawn();
                }
            ),
        );
    }

    /// Draws `resources` and writes its legends, as the settings say.
    pub fn show(&self, resources: &Resources) {
        let imp = self.imp();
        let Some(settings) = imp.settings.get() else {
            return;
        };
        imp.last.replace(Some(resources.clone()));
        self.show_processors(resources.cpus(), settings);
        self.show_memory(resources, settings);
        self.show_rates(resources, settings);
    }

    /// Draws the last resources again, where there are any: a unit, a
    /// scale or a colour changed.
    fn redrawn(&self) {
        let last = self.imp().last.borrow().clone();
        if let Some(resources) = last {
            self.show(&resources);
        }
    }

    /// The processors' graph and legend, the legend's entries made anew
    /// where the count of processors changed.
    fn show_processors(&self, cpus: &[Series], settings: &gio::Settings) {
        let imp = self.imp();
        if imp.cpu_values.borrow().len() != cpus.len() {
            while let Some(child) = imp.cpu_legend.first_child() {
                imp.cpu_legend.remove(&child);
            }
            let entries: Vec<(gtk::ColorDialogButton, gtk::Label)> = (0..cpus.len())
                .map(|index| {
                    let title = if cpus.len() == 1 {
                        messages::translated(messages::CPU)
                    } else {
                        messages::filled(messages::CPU_NUMBERED, &[&(index + 1).to_string()])
                    };
                    let (entry, button, value) = legend_entry(&title);
                    imp.cpu_legend.append(&entry);
                    (button, value)
                })
                .collect();
            imp.cpu_buttons
                .replace(entries.iter().map(|(button, _)| button.clone()).collect());
            imp.cpu_values
                .replace(entries.into_iter().map(|(_, value)| value).collect());
            self.processors_coloured(settings);
            for (index, button) in imp.cpu_buttons.borrow().iter().enumerate() {
                button.connect_rgba_notify(glib::clone!(
                    #[weak(rename_to = page)]
                    self,
                    #[weak]
                    settings,
                    move |button| page.processor_recoloured(&settings, index, &button.rgba())
                ));
            }
        }
        let mut said = Vec::with_capacity(cpus.len());
        for (series, value) in cpus.iter().zip(imp.cpu_values.borrow().iter()) {
            let text = messages::percentage(series.latest().unwrap_or(0.0) * 100.0);
            value.set_label(&text);
            said.push(text);
        }
        let lines = cpus
            .iter()
            .zip(imp.cpu_buttons.borrow().iter())
            .map(|(series, button)| Line {
                values: series.values(),
                colour: button.rgba(),
            })
            .collect();
        describe(&imp.cpu_graph, lines, &said.join(", "));
    }

    /// Gives each processor's button its colour of `cpu-colours`, or the
    /// palette's where the list names none.
    fn processors_coloured(&self, settings: &gio::Settings) {
        let imp = self.imp();
        imp.colouring.set(true);
        for (index, button) in imp.cpu_buttons.borrow().iter().enumerate() {
            button.set_rgba(&processor_colour(settings, index));
        }
        imp.colouring.set(false);
    }

    /// Writes `colour`, which a person chose for processor `index`, into
    /// `cpu-colours` -- the processors before it given the palette's where
    /// the list names none -- and draws the graph in it. An element of a
    /// list setting is no property a binding reaches: R4.5's mirror. The
    /// colours the settings give the buttons are not written back.
    fn processor_recoloured(
        &self,
        settings: &gio::Settings,
        index: usize,
        colour: &gtk::gdk::RGBA,
    ) {
        if self.imp().colouring.get() {
            return;
        }
        let written = graph::written(colour);
        if written != graph::written(&processor_colour(settings, index)) {
            let mut chosen: Vec<String> = settings
                .strv(keys::CPU_COLOURS)
                .iter()
                .map(ToString::to_string)
                .collect();
            for missing in chosen.len()..=index {
                chosen.push(cpu_colour(missing).to_owned());
            }
            chosen[index] = written;
            let list: Vec<&str> = chosen.iter().map(String::as_str).collect();
            settings::kept(
                settings.set_strv(keys::CPU_COLOURS, list.as_slice()),
                &mut atomos_journal::Process,
            );
        }
        self.redrawn();
    }

    /// The memory's and the swap's graph and legend, in the memory's units
    /// and on the scale chosen.
    fn show_memory(&self, resources: &Resources, settings: &gio::Settings) {
        let imp = self.imp();
        let units = Units {
            iec: settings.boolean(keys::RESOURCES_MEMORY_IN_IEC),
            bits: false,
        };
        let memory = used(resources.memory_now(), units);
        let cache = resources
            .cache_now()
            .map(|cache| messages::filled(messages::CACHE, &[&messages::amount(cache, units)]));
        let memory_text = match cache {
            Some(cache) => format!("{memory}\n{cache}"),
            None => memory,
        };
        imp.memory_value.set_label(&memory_text);
        let swap = used(resources.swap_now(), units);
        imp.swap_value.set_label(&swap);
        let logarithmic = settings.boolean(keys::LOGARITHMIC_SCALE);
        let scaled = |series: &Series| -> Vec<f64> {
            let values = series.values();
            if logarithmic {
                values.into_iter().map(resources::logarithmic).collect()
            } else {
                values
            }
        };
        let lines = vec![
            Line {
                values: scaled(resources.memory()),
                colour: imp.memory_swatch.rgba(),
            },
            Line {
                values: scaled(resources.swap()),
                colour: imp.swap_swatch.rgba(),
            },
        ];
        describe(&imp.memory_graph, lines, &format!("{memory_text}, {swap}"));
    }

    /// The network's and the disks' graphs and legends, each scaled to its
    /// points' ceiling, the network's in the units chosen.
    fn show_rates(&self, resources: &Resources, settings: &gio::Settings) {
        let imp = self.imp();
        let totals = resources.totals();
        let speed = Units {
            iec: false,
            bits: settings.boolean(keys::NETWORK_IN_BITS),
        };
        let total = Units {
            iec: false,
            bits: settings.boolean(keys::NETWORK_TOTAL_IN_BITS),
        };
        let disk = Units::default();
        let pairs = [
            (
                &imp.network_graph,
                [
                    (
                        resources.received(),
                        &imp.received_value,
                        &imp.received_swatch,
                    ),
                    (resources.sent(), &imp.sent_value, &imp.sent_swatch),
                ],
                [
                    (totals.map(|totals| totals.received), &imp.received_total),
                    (totals.map(|totals| totals.sent), &imp.sent_total),
                ],
                (speed, total),
            ),
            (
                &imp.disk_graph,
                [
                    (resources.reading(), &imp.read_value, &imp.read_swatch),
                    (resources.writing(), &imp.written_value, &imp.written_swatch),
                ],
                [
                    (totals.map(|totals| totals.read), &imp.read_total),
                    (totals.map(|totals| totals.written), &imp.written_total),
                ],
                (disk, disk),
            ),
        ];
        for (graph, rates, sums, (rate_units, sum_units)) in pairs {
            let ceiling = resources::ceiling(
                rates
                    .iter()
                    .flat_map(|(series, _, _)| series.values())
                    .fold(0.0, f64::max),
            );
            let mut said = Vec::new();
            for (series, label, _) in &rates {
                let text = messages::rate(series.latest(), rate_units);
                label.set_label(&text);
                said.push(text);
            }
            for (sum, label) in &sums {
                label.set_label(&sum.map_or_else(
                    || messages::NONE.to_owned(),
                    |sum| messages::size(sum, sum_units),
                ));
            }
            let lines = rates
                .iter()
                .map(|(series, _, swatch)| Line {
                    values: series
                        .values()
                        .iter()
                        .map(|value| value / ceiling)
                        .collect(),
                    colour: swatch.rgba(),
                })
                .collect();
            describe(graph, lines, &said.join(", "));
        }
    }

    /// The colour button of every series, the processors' first: for the
    /// tests.
    #[must_use]
    pub fn colour_buttons(&self) -> Vec<gtk::ColorDialogButton> {
        let mut buttons = self.imp().cpu_buttons.borrow().clone();
        buttons.extend(self.swatches().into_iter().map(|(_, button, _)| button));
        buttons
    }
}

/// A memory's use as upstream's legend says it, `%s (%.1f%%) of %s`, in
/// `units`; [`messages::NOT_AVAILABLE`] for none, as a machine without
/// swap has.
fn used(usage: Option<resources::Usage>, units: Units) -> String {
    match usage {
        Some(usage) if usage.total > 0 => {
            #[expect(
                clippy::cast_precision_loss,
                reason = "a percentage needs no more than f64's 52 bits of a byte count"
            )]
            let percent = usage.used as f64 * 100.0 / usage.total as f64;
            messages::filled(
                messages::USED_OF,
                &[
                    &messages::amount(usage.used, units),
                    &atomos_desktop_kit::numbers::one_decimal(percent),
                    &messages::amount(usage.total, units),
                ],
            )
        }
        _ => messages::translated(messages::NOT_AVAILABLE),
    }
}

/// Hands `graph` its `lines`, and says `legend` as its description.
fn describe(graph: &Graph, lines: Vec<Line>, legend: &str) {
    graph.set_lines(lines);
    // An accessible description is no property: R4.5's mirror.
    graph.update_property(&[gtk::accessible::Property::Description(legend)]);
}

/// The colour of processor `index` as `settings` choose it: its entry of
/// `cpu-colours`, or the palette's where the list names none.
fn processor_colour(settings: &gio::Settings, index: usize) -> gtk::gdk::RGBA {
    let chosen = settings.strv(keys::CPU_COLOURS);
    graph::colour(
        chosen
            .get(index)
            .map_or_else(|| cpu_colour(index), |colour| colour.as_str()),
    )
}

/// The palette's colour of processor `index`.
fn cpu_colour(index: usize) -> &'static str {
    CPU_COLOURS[index % CPU_COLOURS.len()]
}

/// Gives `button` its dialog, an opaque colour's, titled with the series
/// `series` names, as upstream's "Pick a Color for “%s”", and names the
/// button so: a swatch shows no text (R11.1).
fn titled(button: &gtk::ColorDialogButton, series: &str) {
    let title = messages::filled(messages::PICK_A_COLOUR, &[series]);
    button.set_dialog(
        &gtk::ColorDialog::builder()
            .title(title.as_str())
            .with_alpha(false)
            .build(),
    );
    // An accessible name is no property: R4.5's mirror.
    button.update_property(&[gtk::accessible::Property::Label(&title)]);
    atomos_desktop_kit::accessible::name_colour_button(button);
}

/// An entry of a legend made in code, as the template's are: a colour
/// button, `title` and the value's label; the button and the label are
/// returned.
fn legend_entry(title: &str) -> (gtk::Box, gtk::ColorDialogButton, gtk::Label) {
    let entry = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let button = gtk::ColorDialogButton::new(None::<gtk::ColorDialog>);
    button.set_valign(gtk::Align::Start);
    titled(&button, title);
    let words = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let heading = gtk::Label::builder().label(title).xalign(0.0).build();
    heading.add_css_class("heading");
    let value = gtk::Label::builder().xalign(0.0).build();
    value.add_css_class("numeric");
    words.append(&heading);
    words.append(&value);
    entry.append(&button);
    entry.append(&words);
    (entry, button, value)
}
