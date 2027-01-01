// SPDX-License-Identifier: Apache-2.0

//! The machine graph of every example project (Q-619, roadmap M3.125):
//! each edge with its relation and why, and whom each machine interrupts
//! with every other present, the way of each -- held to its golden file.

use std::fmt::Write as _;
use std::path::Path;

use atomos_config::project::model;
use atomos_config::schema::Config;

/// The model as its golden holds it: every edge, then whom each machine
/// interrupts.
fn golden_text(model: &model::Model) -> String {
    let graph = model.graph();
    let mut text = String::from("edges:\n");
    for node in graph.nodes() {
        for step in graph.dependencies(node) {
            writeln!(
                text,
                "  {} {} {}: {}",
                step.from, step.relation, step.to, step.reason
            )
            .expect("a string takes every line");
        }
    }
    let present = model.machines().map(str::to_owned).collect();
    text.push_str("interrupted, every machine present:\n");
    for machine in model.machines() {
        writeln!(text, "  {machine}:").expect("a string takes every line");
        for interruption in model.interrupted_by(machine, &present) {
            writeln!(text, "    {interruption}").expect("a string takes every line");
        }
    }
    text
}

/// Verifies: REQ-CONFIG-735. Technique: scenario. Oracle: reference.
///
/// Every example project's model, drawn from the derivations atomos-config
/// makes (roadmap M3.125), and its explanation in words (updateorder §4),
/// held to its golden text, read when blessed.
#[test]
fn every_example_s_machine_graph_and_its_interruptions_are_its_golden() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let examples = crate::common::examples();
    assert!(examples.len() >= 5, "the examples are found");
    for example in examples {
        let machines: Vec<&Config> = example.machines.iter().map(|(_, config)| config).collect();
        let model = model::of(&example.project, &machines)
            .unwrap_or_else(|error| panic!("{}: {}", example.name, atomos_error::said(&error)));
        atomos_testkit::golden::held(
            here.join(format!("tests/golden/model/{}.txt", example.name)),
            golden_text(&model),
        );
    }
}
