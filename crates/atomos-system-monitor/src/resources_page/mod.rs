// SPDX-License-Identifier: GPL-3.0-or-later

//! The Resources page (upstream's `src/load-graph.cpp` and the Resources
//! page of `data/interface.ui`): the last minute of the processors, the
//! memory and swap, the network and the disks, each a graph with its
//! legend, in upstream's default colours.
//!
//! The page draws what the window's sampler recorded in the model's
//! [`Resources`]; it is handed them by [`ResourcesPage::show`] each
//! second, whether it is shown or not, so that a graph has no gap after
//! another page was looked at (upstream's issue #372). A rate's graph is
//! scaled to the model's ceiling of the minute's largest value, which moves
//! only by steps of one, two and five (upstream's issue #380). Each graph's
//! accessible description is its legend's text (upstream's issue #12).

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_system_monitor_model::resources::{self, Resources, Series};

use crate::graph::{self, Graph, Line};
use crate::messages;

glib::wrapper! {
    /// The Resources page.
    pub struct ResourcesPage(ObjectSubclass<imp::ResourcesPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// Upstream's default colours of the processors (`cpu-colors`), taken in
/// turn by a machine of more.
const CPU_COLOURS: [&str; 16] = [
    "#e01b24", "#ff7800", "#f6d32d", "#33d17a", "#26a269", "#62a0ea", "#1c71d8", "#613583",
    "#9141ac", "#c061cb", "#ffbe6f", "#f9f06b", "#8ff0a4", "#2ec27e", "#1a5fb4", "#c061cb",
];
/// The memory's, `mem-color`.
const MEMORY: &str = "#e01b24";
/// The swap's, `swap-color`.
const SWAP: &str = "#33d17a";
/// What is received's, `net-in-color`, and what is read's, `disk-read-color`.
const INCOMING: &str = "#3584e4";
/// What is sent's, `net-out-color`, and what is written's, `disk-write-color`.
const OUTGOING: &str = "#e66100";

impl ResourcesPage {
    /// Colours the swatches of the fixed legends.
    fn build(&self) {
        let imp = self.imp();
        for (swatch, colour) in [
            (&imp.memory_swatch, MEMORY),
            (&imp.swap_swatch, SWAP),
            (&imp.received_swatch, INCOMING),
            (&imp.sent_swatch, OUTGOING),
            (&imp.read_swatch, INCOMING),
            (&imp.written_swatch, OUTGOING),
        ] {
            swatch.set_markup(&swatch_markup(colour));
        }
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
    }

    /// Draws `resources` and writes its legends.
    pub fn show(&self, resources: &Resources) {
        self.show_processors(resources.cpus());
        self.show_memory(resources);
        self.show_rates(resources);
    }

    /// The processors' graph and legend, the legend's entries made anew
    /// where the count of processors changed.
    fn show_processors(&self, cpus: &[Series]) {
        let imp = self.imp();
        if imp.cpu_values.borrow().len() != cpus.len() {
            while let Some(child) = imp.cpu_legend.first_child() {
                imp.cpu_legend.remove(&child);
            }
            let values: Vec<gtk::Label> = (0..cpus.len())
                .map(|index| {
                    let title = if cpus.len() == 1 {
                        messages::translated(messages::CPU)
                    } else {
                        messages::filled(messages::CPU_NUMBERED, &[&(index + 1).to_string()])
                    };
                    let (entry, value) = legend_entry(cpu_colour(index), &title);
                    imp.cpu_legend.append(&entry);
                    value
                })
                .collect();
            imp.cpu_values.replace(values);
        }
        let mut said = Vec::with_capacity(cpus.len());
        for (series, value) in cpus.iter().zip(imp.cpu_values.borrow().iter()) {
            let text = messages::percentage(series.latest().unwrap_or(0.0) * 100.0);
            value.set_label(&text);
            said.push(text);
        }
        let lines = cpus
            .iter()
            .enumerate()
            .map(|(index, series)| Line {
                values: series.values(),
                colour: graph::colour(cpu_colour(index)),
            })
            .collect();
        describe(&imp.cpu_graph, lines, &said.join(", "));
    }

    /// The memory's and the swap's graph and legend.
    fn show_memory(&self, resources: &Resources) {
        let imp = self.imp();
        let memory = used(resources.memory_now());
        let cache = resources
            .cache_now()
            .map(|cache| messages::filled(messages::CACHE, &[&glib::format_size(cache)]));
        let memory_text = match cache {
            Some(cache) => format!("{memory}\n{cache}"),
            None => memory,
        };
        imp.memory_value.set_label(&memory_text);
        let swap = used(resources.swap_now());
        imp.swap_value.set_label(&swap);
        let lines = vec![
            Line {
                values: resources.memory().values(),
                colour: graph::colour(MEMORY),
            },
            Line {
                values: resources.swap().values(),
                colour: graph::colour(SWAP),
            },
        ];
        describe(&imp.memory_graph, lines, &format!("{memory_text}, {swap}"));
    }

    /// The network's and the disks' graphs and legends, each scaled to its
    /// minute's ceiling.
    fn show_rates(&self, resources: &Resources) {
        let imp = self.imp();
        let totals = resources.totals();
        let pairs = [
            (
                &imp.network_graph,
                [
                    (resources.received(), &imp.received_value),
                    (resources.sent(), &imp.sent_value),
                ],
                [
                    (totals.map(|totals| totals.received), &imp.received_total),
                    (totals.map(|totals| totals.sent), &imp.sent_total),
                ],
            ),
            (
                &imp.disk_graph,
                [
                    (resources.reading(), &imp.read_value),
                    (resources.writing(), &imp.written_value),
                ],
                [
                    (totals.map(|totals| totals.read), &imp.read_total),
                    (totals.map(|totals| totals.written), &imp.written_total),
                ],
            ),
        ];
        for (graph, rates, sums) in pairs {
            let ceiling = resources::ceiling(
                rates
                    .iter()
                    .flat_map(|(series, _)| series.values())
                    .fold(0.0, f64::max),
            );
            let mut said = Vec::new();
            for (series, label) in &rates {
                let text = messages::rate(series.latest());
                label.set_label(&text);
                said.push(text);
            }
            for (sum, label) in &sums {
                label.set_label(&sum.map_or_else(|| messages::NONE.to_owned(), messages::size));
            }
            let lines = rates
                .iter()
                .zip([INCOMING, OUTGOING])
                .map(|((series, _), colour)| Line {
                    values: series
                        .values()
                        .iter()
                        .map(|value| value / ceiling)
                        .collect(),
                    colour: graph::colour(colour),
                })
                .collect();
            describe(graph, lines, &said.join(", "));
        }
    }
}

/// A memory's use as upstream's legend says it, `%s (%.1f%%) of %s`; [`messages::NOT_AVAILABLE`]
/// for none, as a machine without swap has.
fn used(usage: Option<resources::Usage>) -> String {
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
                    &glib::format_size(usage.used),
                    &atomos_desktop_kit::numbers::one_decimal(percent),
                    &glib::format_size(usage.total),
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

/// The colour of processor `index`.
fn cpu_colour(index: usize) -> &'static str {
    CPU_COLOURS[index % CPU_COLOURS.len()]
}

/// A swatch of `colour`: a disc in that colour.
fn swatch_markup(colour: &str) -> String {
    format!("<span foreground=\"{colour}\">\u{25cf}</span>")
}

/// An entry of a legend made in code, as the template's are: a swatch of
/// `colour`, `title` and the value's label, which is returned.
fn legend_entry(colour: &str, title: &str) -> (gtk::Box, gtk::Label) {
    let entry = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let swatch = gtk::Label::builder()
        .use_markup(true)
        .label(swatch_markup(colour))
        .valign(gtk::Align::Start)
        .accessible_role(gtk::AccessibleRole::Presentation)
        .build();
    let words = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let heading = gtk::Label::builder().label(title).xalign(0.0).build();
    heading.add_css_class("heading");
    let value = gtk::Label::builder().xalign(0.0).build();
    value.add_css_class("numeric");
    words.append(&heading);
    words.append(&value);
    entry.append(&swatch);
    entry.append(&words);
    (entry, value)
}
