// SPDX-License-Identifier: Apache-2.0

//! A service the configuration declares never takes the place of a unit the
//! image already runs.
//!
//! A unit in /etc/systemd/system takes precedence over the one a package
//! installed under the same name: a service called `nftables` is a machine
//! whose firewall never loads, and nothing says so.

mod base;

use atomos_modulekit::rootfs::Entry;

#[test]
fn every_unit_the_modules_enable_is_refused_as_a_service_name() {
    // The check step holds a list of them; this holds the list to what the
    // modules actually enable, so that a module enabling a new one cannot
    // leave it open to be replaced.
    let (config, image) = base::example("office-gateway.atomos.yaml");
    let enabled: Vec<String> = image
        .entries()
        .keys()
        .filter(|path| path.starts_with("etc/systemd/system/") && path.contains(".wants/"))
        .filter_map(|path| path.rsplit('/').next()?.strip_suffix(".service"))
        // The configuration's own services are units the modules enable too.
        .filter(|unit| {
            !config
                .services
                .iter()
                .any(|service| service.name.value == *unit)
        })
        .map(str::to_owned)
        .collect();
    assert!(!enabled.is_empty(), "the example enables something");

    let mut open = Vec::new();
    for unit in enabled {
        // A name a service could not take anyway -- NetworkManager -- is
        // not one it could take the place of.
        let usable = unit
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !usable {
            continue;
        }
        let source = format!(
            "schema: 2\nname: gw\nservices:\n  - name: {unit}\n    description: x\n    command: /bin/true\n    isolated: true\n"
        );
        match atomos_config::parse("gw.yaml", &source) {
            Err(atomos_config::ConfigError::Invalid(invalid))
                if invalid.field == "services.name" => {}
            other => open.push(format!("{unit}: {other:?}")),
        }
    }
    assert!(open.is_empty(), "{}", open.join("\n"));
}

#[test]
fn a_service_named_like_a_unit_a_package_installed_is_refused() {
    let mut image = base::image();
    image
        .put(
            "/usr/lib/systemd/system/cron.service",
            Entry::file("[Service]\nExecStart=/usr/sbin/cron\n", 0o644),
        )
        .expect("a packaged unit");
    let config = atomos_config::parse(
        "gw.yaml",
        "schema: 2\nname: gw\nservices:\n  - name: cron\n    description: x\n    command: /bin/true\n    isolated: true\n",
    )
    .expect("a name the check step cannot know a package brings");
    let registry = atomos_modules::registry().expect("it registers");
    let plan =
        atomos_engine::plan::derive(&config, &registry, &atomos_engine::plan::Auxiliary::new())
            .expect("a plan");
    let Err(error) = atomos_engine::run::run(
        &plan,
        &registry,
        &mut image,
        &base::nothing_to_read(),
        &base::Nothing,
        &atomos_engine::store::Cache::none(),
    ) else {
        panic!("a service would replace the packaged unit");
    };
    let said = atomos_modulekit::said(&error);
    assert!(
        said.contains("/usr/lib/systemd/system/cron.service"),
        "{said}"
    );
}
