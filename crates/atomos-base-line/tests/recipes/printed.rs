// SPDX-License-Identifier: Apache-2.0

//! What the golden of the line's plans prints of a recipe beside its
//! switches and its plan: its tuning row, and each file of its release it
//! lays beside its build's install, with why.

use std::fmt::Write as _;

use atomos_recipe::Recipe;
use atomos_recipe::outputs::Kind;
use atomos_recipe::profile::{Measurement, Setting};
use atomos_recipe::reason::Reason;

/// A recipe's tuning row (M24.55), and the flags of its project's release
/// where its build system has no option for them, as the golden of the
/// line's plans prints them.
pub(super) fn tuning(recipe: &Recipe) -> String {
    let mut text = String::new();
    if let Some(kept) = &recipe.profile.kept {
        let _ = writeln!(text, "tuning: kept -- {kept}");
    } else {
        let departures: Vec<String> = recipe
            .profile
            .departures
            .iter()
            .map(|departure| {
                let removed = departure
                    .remove
                    .as_ref()
                    .map_or(String::new(), |setting| format!("remove {setting} "));
                let added = departure
                    .add
                    .as_ref()
                    .map_or(String::new(), |setting| format!("add {setting} "));
                format!("{removed}{added}by measurement {}", departure.measurement)
            })
            .chain(measured_switches(recipe).map(|(switch, measurement)| {
                format!("switch {switch} by measurement {measurement}")
            }))
            .collect();
        let _ = writeln!(text, "tuning: departs -- {}", departures.join("; "));
    }
    if let Some(release) = &recipe.profile.release {
        let flags: Vec<&str> = release.flags.iter().map(Setting::as_str).collect();
        let cited: Vec<String> = release
            .verified_in
            .iter()
            .map(|citation| citation.at(recipe.tag.as_str()))
            .collect();
        let _ = writeln!(
            text,
            "release flags {} -- {}",
            flags.join(" "),
            cited.join(" ")
        );
    }
    text
}

/// Each switch of `recipe` a measurement chose, spelled, with its
/// measurement.
pub(super) fn measured_switches(recipe: &Recipe) -> impl Iterator<Item = (&str, Measurement)> {
    recipe
        .build
        .switches()
        .iter()
        .filter_map(|switch| match switch.reason() {
            Reason::Measurement(measurement) => Some((switch.spelled(), *measurement)),
            _ => None,
        })
}

/// Each file of `recipe`'s release that its install does not lay, with why
/// the recipe lays it (REQ-BUILD-793), as the golden of the line's plans
/// prints it.
pub(super) fn laid(recipe: &Recipe) -> String {
    let mut text = String::new();
    for output in recipe.outputs.all() {
        if let (
            Kind::File {
                from: Some(from), ..
            },
            Some(reason),
        ) = (&output.kind, &output.reason)
        {
            let _ = writeln!(
                text,
                "laid from the release: {from} as {} -- {}",
                output.path,
                reason.at(recipe.tag.as_str()),
            );
        }
    }
    text
}
