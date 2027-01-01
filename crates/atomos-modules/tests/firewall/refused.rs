// SPDX-License-Identifier: Apache-2.0

//! What the firewall's module refuses: an image whose firewall could not
//! be installed, a tree in the way of its rules, and a step missing a slot
//! the ruleset needs or what brings the networks up.

use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_error::said;
use atomos_modulekit::sources::Sources;

use crate::common;
use crate::common::sandboxes::Recording;

/// A sandbox that installs nothing and refuses only the firewall's package:
/// every other step before it goes by, and the firewall's is asked alone.
struct RefusingTheFirewall;

impl atomos_modulekit::sandbox::Sandbox for RefusingTheFirewall {
    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Some(&common::sandboxes::Chooses)
    }

    fn run(
        &self,
        _: &mut atomos_modulekit::rootfs::Rootfs,
        grant: &atomos_modulekit::sandbox::Grant,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        let commands = grant.commands();
        if commands
            .iter()
            .flatten()
            .any(|word| word.ends_with("/nftables_1_amd64.deb"))
        {
            return Err(atomos_modulekit::sandbox::Refusal(
                "nftables could not be installed".to_owned(),
            ));
        }
        Ok(())
    }
}

#[test]
fn a_build_that_cannot_install_the_firewall_fails_rather_than_shipping_without_one() {
    let config = common::alone("");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = common::image();
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &RefusingTheFirewall,
        &Cache::none(),
    ) else {
        panic!("an image whose firewall could not be installed is not an image");
    };
    assert!(said(&error).contains("nftables"), "{}", said(&error));
    assert!(
        !image.exists("/etc/nftables.conf"),
        "and it did not write rules nothing will read"
    );
}

#[test]
fn a_tree_that_refuses_the_rules_says_which_file() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;

    // A directory where the rules go: a module that turned one into a file
    // would have misunderstood what is there, so it is refused -- and the
    // firewall says which file rather than that something went wrong.
    let mut image = common::image();
    image
        .write("/etc/nftables.conf/something", b"in the way", 0o644)
        .expect("a directory in the way");
    let sandbox = Recording::default();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };

    let Err(error) = atomos_modules::firewall::Firewall.run(&closing(), &mut build) else {
        panic!("nothing can be written through a link");
    };
    assert!(
        error.to_string().contains("nftables.conf"),
        "{}",
        said(&error)
    );
}

/// The step a machine that opens nothing gets: every slot, each one empty.
///
/// Each one *present* and empty, which is the distinction the module now insists
/// on — an absent slot is a planner that changed, and an empty one is a machine
/// with nothing open.
fn closing() -> atomos_modulekit::step::Step {
    // As the planner carries it: what a check of the boot's that fails for
    // good does.
    atomos_modules::systemd::Failed::Said
        .carry(atomos_modulekit::step::Step::new(
            atomos_modules::firewall::ID,
            "close everything",
            atomos_modulekit::limit::Limit::minutes(1),
        ))
        .with("carried", "")
        .with("carried_sent", "")
        .with("egress_objects", "")
        .with("unforwarded", "")
        .with("withheld", "")
        .with("unrouted", "")
        .with("redirection", "")
        .with("openings", "")
        .with("named_limits", "")
        .with("guards", "")
        .with("sets", "")
        .with("ceiling_sets", "")
        .with("limits", "")
        .with("ceilings", "")
        .with("forwarding", "")
        .with("translation", "")
        .with("arrival", "")
        .with("neighbours", "")
        .with("early", "")
        .with("early_output", "")
        .with("ways_out", "")
        .with("fragments", "")
        .with("boundary", "")
        .with("screened", "")
        .with("objects", "")
        .with("reputation", "")
        .with("floor", "")
        .with("pods", "")
        .with("blocked", "")
        .with("connections", "fixed")
        .with("tracking", "")
        .with("handshakes", "")
        .with("browse_sets", "")
        .with("browse_asked", "")
        .with("browse_answers", "")
        .with("walled", "")
        .with("walled_counted", "")
        .with("reserved", "")
        .with("answered", "")
}

#[test]
fn a_step_missing_a_slot_the_ruleset_needs_is_refused_by_name() {
    // The reason the baseline is a template rather than a `replace` chain
    // (decision 0014): a slot nothing fills used to leave the word `{sets}` in
    // the ruleset, and nftables would have read it as a rule. Now it stops the
    // build, and says which slot.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let sandbox = Recording::default();
    let Err(error) = atomos_modules::firewall::Firewall.run(
        &Step::new(
            atomos_modules::firewall::ID,
            "close everything",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("openings", ""),
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a step that fills one slot of eight");
    };
    assert!(
        error.to_string().contains("named_limits"),
        "{}",
        said(&error)
    );
}

#[test]
fn a_step_that_does_not_say_what_brings_the_networks_up_is_refused() {
    // Every slot filled, and nothing said about the network: not even that
    // there is none, which is what the planner says for a machine without one.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;

    let mut image = common::image();
    let sandbox = Recording::default();
    let Err(error) = atomos_modules::firewall::Firewall.run(
        &closing(),
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a step that does not say what brings the networks up");
    };
    assert!(
        error.to_string().contains("brings the networks up"),
        "{}",
        said(&error)
    );
}
