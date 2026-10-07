// SPDX-License-Identifier: Apache-2.0

//! What a step says it installs is what it installs (Q-090).
//!
//! Every name a step declares is looked up in the archive's index before any
//! step runs, so that a typo is refused with every other one before half a
//! system is installed. A name a step installs without declaring it skips
//! that, and is apt's to refuse once the steps before it have run. So every
//! example, and configurations that reach what the examples do not, are built
//! against a sandbox that writes down what apt is asked to install: the names
//! of each `apt-get install`, in order, are the names each step that declares
//! any said it would install.

mod base;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Generated, Rootfs, Sources};

/// A sandbox that runs nothing and writes down what each install asked for.
#[derive(Default)]
struct Recording(Mutex<Vec<Vec<String>>>);

impl Sandbox for Recording {
    fn run(
        &self,
        image: &Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<Rootfs, Refusal> {
        for command in commands {
            if command.get(1).map(String::as_str) == Some("install") {
                self.0.lock().expect("nothing else holds it").push(
                    command[2..]
                        .iter()
                        .filter(|argument| !argument.starts_with('-'))
                        .cloned()
                        .collect(),
                );
            }
        }
        Ok(Rootfs::seeded(image.entries().clone()).expect("a tree the image can hold"))
    }
}

/// What the steps of this configuration declare, step by step, and what they
/// asked apt for.
fn declared_and_asked(name: &str, source: &str, sources: &Sources) -> [Vec<Vec<String>>; 2] {
    let config = atomos_config::parse(name, source).unwrap_or_else(|error| panic!("{error}"));
    let registry = atomos_modules::registry().expect("it registers");
    let auxiliary = atomos_engine::plan::gather(&config, &registry, sources, &Generated::default())
        .expect("what the steps read");
    let plan = atomos_engine::plan::derive(&config, &registry, &auxiliary).expect("a plan");
    let sandbox = Recording::default();
    atomos_engine::run::run(
        &plan,
        &registry,
        &mut base::image(),
        sources,
        &sandbox,
        &atomos_engine::store::Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{name}: {}", atomos_modulekit::said(&error)));

    // As apt is asked for them: sorted, each once.
    let declared = plan
        .steps
        .iter()
        .filter(|planned| !planned.step.installs.is_empty())
        .map(|planned| {
            let mut names = planned.step.installs.clone();
            names.sort_unstable();
            names.dedup();
            names
        })
        .collect();
    [
        declared,
        sandbox.0.into_inner().expect("nothing else holds it"),
    ]
}

#[test]
fn every_example_installs_exactly_what_its_steps_declare() {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    for example in [
        "office-gateway.atomos.yaml",
        "runner.atomos.yaml",
        "kiosk.atomos.yaml",
    ] {
        let source = std::fs::read_to_string(examples.join(example)).expect("the example");
        let [declared, asked] = declared_and_asked(example, &source, &Sources::new(&examples));
        assert!(!asked.is_empty(), "{example} installs something");
        assert_eq!(declared, asked, "{example}");
    }
}

#[test]
fn so_does_every_branch_the_examples_do_not_reach() {
    for source in [
        // A virtual machine's kernel, without the firmware of real hardware,
        // and the locale the C library carries, which installs nothing.
        "schema: 2\nname: vm\ntarget: vm\n",
        // Every driver category, and a machine that only joins a network.
        "schema: 2\nname: desk\nsystem:\n  locale: fr_FR.UTF-8\n\
         drivers: [amd_graphics, intel_graphics, nvidia_graphics, audio, wifi]\n\
         networks:\n  - name: office\n    role: consumer\n    address: dhcp\n",
    ] {
        let [declared, asked] =
            declared_and_asked("fixture.yaml", source, &Sources::new("/nonexistent"));
        assert_eq!(declared, asked, "{source}");
    }
}
