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
    let (config, image) = base::example("office/gateway.atomos.yaml");
    let enabled: Vec<String> = image
        .entries()
        .keys()
        .filter(|path| path.starts_with("etc/systemd/system/") && path.contains(".wants/"))
        .filter_map(|path| path.rsplit('/').next()?.strip_suffix(".service"))
        // The configuration's own services are units the modules enable too.
        .filter(|unit| {
            !config
                .apps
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
            "name: gw\napps:\n  - name: {unit}\n    description: x\n    command: [/bin/true]\n    isolated: true\n"
        );
        match atomos_config::parse("gw.yaml", &source) {
            Err(atomos_config::ConfigError::Invalid(invalid)) if invalid.field == "apps.name" => {}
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
        "name: gw\napps:\n  - name: cron\n    description: x\n    command: [/bin/true]\n    isolated: true\n",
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

#[test]
fn a_service_that_names_its_runtime_has_one_directive_lifted_and_says_why() {
    // A JVM writes the code it then runs; under MemoryDenyWriteExecute it
    // fails at its first compiled method. The runtime is named, and the unit
    // lifts that one directive and says so (Q-092, §15.6).
    let unit = |runtime: &str| {
        let config = atomos_config::parse(
            "gw.yaml",
            &format!(
                "name: gw\napps:\n  - name: app\n    description: x\n    \
                 command: [/usr/bin/java, -jar, /srv/app.jar]\n    isolated: true\n{runtime}"
            ),
        )
        .expect("it parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan =
            atomos_engine::plan::derive(&config, &registry, &atomos_engine::plan::Auxiliary::new())
                .expect("a plan");
        let mut image = base::image();
        atomos_engine::run::run(
            &plan,
            &registry,
            &mut image,
            &base::nothing_to_read(),
            &base::Nothing,
            &atomos_engine::store::Cache::none(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_modulekit::said(&error)));
        String::from_utf8(
            image
                .read("/etc/systemd/system/app.service")
                .expect("the unit")
                .to_vec(),
        )
        .expect("text")
    };
    let native = unit("");
    assert!(native.contains("MemoryDenyWriteExecute=yes"), "{native}");
    // Nothing else moved: every other line of the baseline is the same.
    let baseline = |unit: &str| -> Vec<String> {
        unit.lines()
            .filter(|line| line.contains('=') && !line.starts_with('#'))
            .filter(|line| !line.starts_with("MemoryDenyWriteExecute"))
            .map(str::to_owned)
            .collect()
    };
    for (runtime, said) in [
        ("java", "a Java virtual machine"),
        ("node", "a JavaScript engine"),
        ("dotnet", "the .NET runtime"),
    ] {
        let excepted = unit(&format!("    runtime: {runtime}\n"));
        assert!(
            !excepted
                .lines()
                .any(|line| line.starts_with("MemoryDenyWriteExecute=")),
            "{excepted}"
        );
        assert!(excepted.contains(said), "and says why:\n{excepted}");
        assert_eq!(baseline(&excepted), baseline(&native), "{runtime}");
    }

    // A runtime the schema could not have written is refused, not guessed.
    let step = atomos_modulekit::Step::new("apps", "run app")
        .with("name", "app")
        .with("description", "x")
        .with("command", "/usr/bin/app")
        .with("isolated", "true")
        .with("runtime", "python");
    let mut image = base::image();
    let refused = atomos_modulekit::Module::run(
        &atomos_modules::apps::Apps,
        &step,
        &mut atomos_modulekit::Build {
            image: &mut image,
            sources: &base::nothing_to_read(),
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
        },
    )
    .expect_err("no such runtime");
    assert!(refused.to_string().contains("\"python\""), "{refused}");
}

#[test]
fn a_service_below_port_1024_is_given_the_right_to_it_and_restarted_when_it_fails() {
    // Below 1024 only a program granted the right may listen; at 1024 and
    // above, any -- and a service that fails is started again, whatever it
    // listens on (§12).
    let unit = |port: u16| {
        let config = atomos_config::parse(
            "gw.yaml",
            &format!(
                "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
                 address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
                 apps:\n  - name: app\n    description: x\n    command: [/usr/bin/app]\n    \
                 isolated: false\n    port: {port}\n    proxied: false\n    reachable_from: \
                 [lan]\n"
            ),
        )
        .expect("it parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan =
            atomos_engine::plan::derive(&config, &registry, &atomos_engine::plan::Auxiliary::new())
                .expect("a plan");
        let mut image = base::image();
        atomos_engine::run::run(
            &plan,
            &registry,
            &mut image,
            &base::nothing_to_read(),
            &base::Nothing,
            &atomos_engine::store::Cache::none(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_modulekit::said(&error)));
        String::from_utf8(
            image
                .read("/etc/systemd/system/app.service")
                .expect("the unit")
                .to_vec(),
        )
        .expect("text")
    };
    let below = unit(1023);
    assert!(below.contains("CAP_NET_BIND_SERVICE"), "{below}");
    assert!(below.contains("\nRestart=on-failure\n"), "{below}");
    let at = unit(1024);
    assert!(!at.contains("CAP_NET_BIND_SERVICE"), "{at}");
}
