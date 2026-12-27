// SPDX-License-Identifier: Apache-2.0

//! A network bound to one machine: the build given the machine's wiring
//! (Q-052) lays each profile where it goes, with its mode, and an image for
//! no machine in particular binds nothing.

use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;

use super::common;
use super::common::files::text;
use super::common::sandboxes::Nothing;
use super::{GATEWAY, PROJECT};

#[test]
fn a_machine_with_no_network_is_bound_to_nothing_and_built() {
    // `--settings` for a configuration that declares no network: there is
    // nothing to bind, and no step that binds it.
    use atomos_config::machine::Machine;
    let mut config = atomos_config::recommended::alone("kiosk.atomos.yaml", "kiosk", "")
        .expect("the fixture parses");
    config
        .bind(Machine {
            hostname: "kiosk".to_owned(),
            profiles: Vec::new(),
            bound: Vec::new(),
            tagged: Vec::new(),
            bonds: Vec::new(),
            sockets: Vec::new(),
        })
        .expect("bound");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    assert!(
        !plan
            .steps
            .iter()
            .any(|planned| planned.step.summary.starts_with("Bind networks")),
        "nothing to bind"
    );
    let mut image = common::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &common::sandboxes::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// The gateway, bound to a machine whose wiring the build is given (Q-052):
/// what the profiles say is `atomos-settings`' to test, and what this module
/// owes them is that each lands where it goes, with its mode.
fn bound() -> Rootfs {
    use atomos_config::machine::{Machine, Profile};
    let profile = |path: &str, mode: u32, contents: &str| Profile {
        path: path.to_owned(),
        mode,
        contents: contents.to_owned(),
    };
    let mut config = common::on(PROJECT, GATEWAY);
    config
        .bind(Machine {
            hostname: "gw".to_owned(),
            profiles: vec![
                profile(
                    "etc/NetworkManager/system-connections/private.nmconnection",
                    0o600,
                    "[ipv4]\nmethod=manual\naddress1=192.168.10.1/24\n",
                ),
                profile(
                    "etc/systemd/network/10-atomos-private.link",
                    0o644,
                    "[Match]\nPermanentMACAddress=52:54:00:00:00:01\n\n[Link]\nName=private\n",
                ),
            ],
            bound: vec!["private".to_owned()],
            tagged: Vec::new(),
            bonds: Vec::new(),
            sockets: Vec::new(),
        })
        .expect("bound");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    assert!(
        plan.steps
            .iter()
            .any(|planned| planned.step.summary == "Bind networks to the interfaces of gw"),
        "a step of its own"
    );
    let mut image = common::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &common::sandboxes::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    image
}

#[test]
fn a_machine_s_networks_are_bound_to_its_sockets_by_their_profiles() {
    let image = bound();
    let link = text(&image, "/etc/systemd/network/10-atomos-private.link");
    assert!(
        link.contains("PermanentMACAddress=52:54:00:00:00:01"),
        "{link}"
    );
    assert!(link.contains("Name=private"), "{link}");
    let keyfile = "/etc/NetworkManager/system-connections/private.nmconnection";
    let profile = text(&image, keyfile);
    assert!(profile.contains("address1=192.168.10.1/24"), "{profile}");
    assert_eq!(
        image.entry(keyfile).expect("there").mode & 0o777,
        0o600,
        "NetworkManager reads no keyfile anybody else can"
    );
    assert_eq!(
        image
            .entry("/etc/systemd/network/10-atomos-private.link")
            .expect("there")
            .mode
            & 0o777,
        0o644
    );
}

#[test]
fn an_image_for_no_machine_in_particular_binds_nothing() {
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    assert!(
        image
            .read("/etc/NetworkManager/system-connections/private.nmconnection")
            .is_none()
    );
    assert!(
        image
            .read("/etc/systemd/network/10-atomos-private.link")
            .is_none()
    );
}

#[test]
fn a_binding_step_the_planner_did_not_make_is_refused_naming_the_file() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;
    let run = |key: &str, value: &str| {
        let mut image = common::image();
        let step = Step::new(
            atomos_modules::networks::ID,
            "bind the networks",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with(key, value);
        atomos_modules::networks::Networks
            .run(
                &step,
                &mut Build {
                    image: &mut image,
                    sources: &Sources::new("/nonexistent"),
                    sandbox: &common::sandboxes::Nothing,
                    written: &atomos_modulekit::written::Written::default(),
                },
            )
            .map_err(|error| atomos_error::said(&error))
    };
    let why = run("profile:etc/x.link", "no mode here").expect_err("no mode");
    assert!(why.contains("etc/x.link"), "{why}");
    // Beneath a file is nowhere a file can go.
    let why = run("profile:etc/passwd/x.link", "644\nbody").expect_err("not a directory");
    assert!(why.contains("/etc/passwd/x.link"), "{why}");
}
