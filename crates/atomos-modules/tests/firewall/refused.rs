// SPDX-License-Identifier: Apache-2.0

//! What the firewall's module refuses: an image whose firewall's owner
//! could not be laid or whose tools could not be installed, a tree in the
//! way of its declaration, and a step of no part of the module's, without
//! its declaration, or that does not say what brings the networks up.

use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_error::said;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;

use crate::common;
use crate::common::sandboxes::Recording;

/// A sandbox that installs nothing and, where `tools`, refuses only nft's
/// package: every other step before it goes by, and the firewall's is
/// asked alone.
struct RefusingTheFirewall {
    tools: bool,
}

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
        if self.tools
            && commands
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

/// The build of a machine of nothing on `image`, with `sandbox`: its
/// refusal said.
fn refused_build(image: &mut Rootfs, sandbox: &RefusingTheFirewall) -> String {
    let config = common::alone("");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let Err(error) = run::run(
        &plan,
        &registry,
        image,
        &Sources::new("/nonexistent"),
        sandbox,
        &Cache::none(),
    ) else {
        panic!("an image whose firewall could not be laid is not an image");
    };
    said(&error)
}

/// Verifies: the firewall's owner laid on every image, or no image
/// (roadmap M21.57). Technique: error guessing -- the owner's unit's
/// place taken by a directory. Oracle: specification (a machine without
/// a firewall is not a machine this project builds).
/// The step that lays the owner fails, naming its unit, and the
/// declaration -- which nothing would load -- is not written: the step
/// asked alone, as the build asks it, since a build of nothing here stops
/// at the kernel's firmware before it, with no build facility to fetch it.
#[test]
fn a_build_that_cannot_lay_the_firewall_s_owner_fails_rather_than_shipping_without_one() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;

    let mut image = common::image();
    image
        .directory(
            &format!(
                "/etc/systemd/system/{}",
                atomos_config::schema::firewall::RULESET_UNIT
            ),
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory in the way");
    let sandbox = Recording::default();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };
    let Err(error) = atomos_modules::firewall::Firewall.run(&part("holder"), &mut build) else {
        panic!("an image whose firewall's owner could not be laid is not an image");
    };
    let refusal = said(&error);
    assert!(
        refusal.contains(atomos_config::schema::firewall::RULESET_UNIT),
        "{refusal}"
    );
    assert!(
        !image.exists(atomos_firewall_interface::file::PLACE),
        "and it did not write a declaration nothing will load"
    );
}

/// Verifies: REQ-FIREWALL-21. nft's tools on every image, in a step of
/// their own (roadmap M21.57: the tools that read the kernel's ruleset
/// stay). Technique: fault injection -- the package refused. Oracle:
/// specification (the build fails before the declaration).
#[test]
fn a_build_that_cannot_install_nft_s_tools_fails_before_the_declaration() {
    let mut image = common::image();
    let refusal = refused_build(&mut image, &RefusingTheFirewall { tools: true });
    assert!(refusal.contains("nftables"), "{refusal}");
    assert!(
        !image.exists(atomos_firewall_interface::file::PLACE),
        "and it did not write a declaration nothing will load"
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
        .write(
            &format!("{}/something", atomos_firewall_interface::file::PLACE),
            b"in the way",
            0o644,
        )
        .expect("a directory in the way");
    let sandbox = Recording::default();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };

    let Err(error) = atomos_modules::firewall::Firewall.run(&part("ruleset"), &mut build) else {
        panic!("nothing can be written through a link");
    };
    assert!(
        error.to_string().contains("declaration.json"),
        "{}",
        said(&error)
    );
}

/// The step of the firewall's `part` -- `tools`, `holder` or `ruleset` --
/// a machine that opens nothing gets, as the planner carries it.
fn part(part: &str) -> atomos_modulekit::step::Step {
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy as _;
    let config =
        atomos_config::recommended::on("domain: home.arpa\n", "").expect("the configuration reads");
    atomos_modules::firewall::Firewall
        .steps(&config, &Generated::default())
        .expect("its steps")
        .into_iter()
        .find(|step| step.inputs.get("part").map(String::as_str) == Some(part))
        .unwrap_or_else(|| panic!("the firewall makes a step of its {part}"))
}

#[test]
fn a_step_of_no_part_of_the_module_s_or_without_its_declaration_is_refused_said() {
    // What the planner carries is one of the module's three parts, and its
    // ruleset step its declaration: a step that is neither is a planner
    // that changed under the module, and is refused, said.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let refused = |step: &Step| {
        let mut image = common::image();
        let sandbox = Recording::default();
        let Err(error) = atomos_modules::firewall::Firewall.run(
            step,
            &mut Build {
                image: &mut image,
                sources: &Sources::new("/nonexistent"),
                sandbox: &sandbox,
                written: &atomos_modulekit::written::Written::default(),
            },
        ) else {
            panic!("a step the module does not make");
        };
        said(&error)
    };
    let step = || {
        Step::new(
            atomos_modules::firewall::ID,
            "close everything",
            atomos_modulekit::limit::Limit::minutes(1),
        )
    };
    let said = refused(&step().with("part", "sets"));
    assert!(said.contains("none of its parts: sets"), "{said}");
    let said = refused(&step());
    assert!(said.contains("none said"), "{said}");
    let said = refused(&step().with("part", "ruleset"));
    assert!(said.contains("without its declaration"), "{said}");
}

#[test]
fn a_step_that_does_not_say_what_brings_the_networks_up_is_refused() {
    // Every input the step carries, and nothing said about the network: not
    // even that there is none, which is what the planner says for a machine without one.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;

    let mut image = common::image();
    let sandbox = Recording::default();
    let mut holder = part("holder");
    holder.inputs.remove("network");
    let Err(error) = atomos_modules::firewall::Firewall.run(
        &holder,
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
