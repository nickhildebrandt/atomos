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
    let step = atomos_modulekit::Step::new("apps", "run app", atomos_modulekit::Limit::minutes(1))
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
            builds: &atomos_modulekit::builds::NoBuilds,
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

/// A web app of the shop's: built from `shop` beside the configuration, on
/// Bun (Q-253).
const SHOP: &str = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: lan\n    role: \
     provider\n    vlan: 10\n    address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    \
     address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\napps:\n  - \
     name: shop\n    description: The shop\n    source: { path: shop }\n    preset: web\n    \
     runtime: bun\n    build: bun build index.ts --outdir dist\n    artifact: dist\n    start: \
     index.js\n    isolated: false\n    port: 3000\n    reachable_from: [lan]\nvault:\n  unlock: \
     passphrase\n";

/// What the test hands the module for a build: Bun's release, its program
/// under `bin/`, and an artifact of a page and a tool -- once it has seen it
/// was asked for the shop's source, without the project's secrets, on the
/// pinned release.
struct Built;

impl atomos_modulekit::builds::Builds for Built {
    fn runtime(
        &self,
        runtime: &str,
        pin: &atomos_modulekit::material::Pinned,
    ) -> Result<Vec<(String, atomos_modulekit::rootfs::Entry)>, String> {
        assert_eq!((runtime, pin.version.as_str()), ("bun", "1.4.4"));
        Ok(bun())
    }

    fn built(
        &self,
        request: &atomos_modulekit::builds::Request<'_>,
    ) -> Result<Vec<(String, atomos_modulekit::rootfs::Entry)>, String> {
        use atomos_modulekit::rootfs::Entry;
        let paths: Vec<&str> = request
            .source
            .iter()
            .map(|(path, _)| path.as_str())
            .collect();
        assert_eq!(
            paths,
            ["index.ts", "lib", "lib/a.ts"],
            "no dot file, no vault, no keys, no lock file"
        );
        assert_eq!(request.command, "bun build index.ts --outdir dist");
        assert_eq!(request.artifact, "dist");
        assert_eq!(request.runtime.1.digest, "b".repeat(64));
        Ok(vec![
            ("index.js".to_owned(), Entry::file("serve()", 0o664)),
            ("bin".to_owned(), Entry::directory(0o700)),
            ("bin/tool".to_owned(), Entry::file("tool", 0o700)),
        ])
    }
}

#[test]
fn a_web_app_is_built_on_its_pinned_runtime_and_run_by_it_from_its_artifact() {
    use atomos_modulekit::material::{Generated, Pinned};
    use atomos_modulekit::rootfs::Owner;

    let at = shop_beside("built");
    let sources = atomos_modulekit::Sources::new(&at);
    let config = atomos_config::parse("gw.yaml", SHOP).expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");
    let generated = Generated::of([]).pinning([(
        "bun".to_owned(),
        Pinned {
            version: "1.4.4".to_owned(),
            digest: "b".repeat(64),
        },
    )]);
    let aux =
        atomos_engine::plan::gather(&config, &registry, &sources, &generated).expect("gathered");
    let plan = atomos_engine::plan::derive(&config, &registry, &aux).expect("a plan");
    let steps: Vec<&atomos_modulekit::Step> = plan
        .steps
        .iter()
        .map(|planned| &planned.step)
        .filter(|step| step.module == "apps")
        .collect();
    assert_eq!(
        steps
            .iter()
            .map(|step| step.summary.as_str())
            .collect::<Vec<_>>(),
        ["Build app: shop on bun", "Install service unit: shop"]
    );
    assert_eq!(
        steps[0].inputs.get("version").map(String::as_str),
        Some("1.4.4")
    );
    // The build is the project's own work, kept with it (Q-213); its unit
    // the build machine's.
    assert!(steps[0].kept_with_project && !steps[1].kept_with_project);
    let mut image = base::image();
    for step in &steps {
        atomos_modulekit::Module::run(
            &atomos_modules::apps::Apps,
            step,
            &mut atomos_modulekit::Build {
                image: &mut image,
                sources: &sources,
                sandbox: &base::Nothing,
                written: &atomos_modulekit::Written::default(),
                images: &atomos_modulekit::images::NoImages,
                builds: &Built,
            },
        )
        .expect("it runs");
    }
    // The artifact, root's, as atomos sets its modes; the runtime beside it.
    for (path, mode) in [
        ("/usr/lib/atomos/apps/shop", 0o755),
        ("/usr/lib/atomos/apps/shop/index.js", 0o644),
        ("/usr/lib/atomos/apps/shop/bin", 0o755),
        ("/usr/lib/atomos/apps/shop/bin/tool", 0o755),
        ("/usr/lib/atomos/runtimes/bun", 0o755),
        ("/usr/lib/atomos/runtimes/bun/bin", 0o755),
        ("/usr/lib/atomos/runtimes/bun/bin/bun", 0o755),
    ] {
        let entry = image.entry(path).unwrap_or_else(|| panic!("{path}"));
        assert_eq!(
            (entry.mode & 0o7777, entry.owner),
            (mode, Owner::ROOT),
            "{path}"
        );
    }
    // Run by its runtime from the file it starts, which may compile as it
    // runs.
    let unit = String::from_utf8(
        image
            .read("/etc/systemd/system/shop.service")
            .expect("its unit")
            .to_vec(),
    )
    .expect("text");
    assert!(
        unit.contains(
            "ExecStart=/usr/lib/atomos/runtimes/bun/bin/bun /usr/lib/atomos/apps/shop/index.js\n"
        ),
        "{unit}"
    );
    assert!(unit.contains("Bun's JavaScript engine"), "{unit}");
    assert!(
        !unit
            .lines()
            .any(|line| line.starts_with("MemoryDenyWriteExecute="))
    );
    let _ = std::fs::remove_dir_all(&at);
}

/// Bun's release as the build hands it: its program under `bin/`.
fn bun() -> Vec<(String, atomos_modulekit::rootfs::Entry)> {
    use atomos_modulekit::rootfs::Entry;
    vec![
        ("bin".to_owned(), Entry::directory(0o700)),
        ("bin/bun".to_owned(), Entry::file("\x7fELF bun", 0o700)),
    ]
}

/// The shop's folder beside a configuration, in a directory of `case`'s own:
/// its source, a dot file, and the project's secrets and lock file -- at its
/// top and deeper down -- which no build is handed.
fn shop_beside(case: &str) -> std::path::PathBuf {
    let at = std::env::temp_dir().join(format!("atomos-apps-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    for (path, contents) in [
        ("shop/index.ts", "Bun.serve({})\n"),
        ("shop/lib/a.ts", "export {}\n"),
        ("shop/.env", "SECRET=1\n"),
        ("shop/atomos.project.vault", "sealed\n"),
        ("shop/lib/inner.atomos.vault", "sealed\n"),
        ("shop/old.atomos.keys/key", "secret\n"),
        ("shop/lib/Upper.Atomos.Vault", "sealed\n"),
        ("shop/lib/atomos.project.lock", "runtime\n"),
    ] {
        let file = at.join(path);
        std::fs::create_dir_all(file.parent().expect("a folder")).expect("made");
        std::fs::write(file, contents).expect("written");
    }
    at
}

#[test]
fn a_web_app_is_planned_on_its_pin_and_without_one_only_where_nothing_was_made() {
    use atomos_modulekit::material::Generated;

    let at = shop_beside("pinned");
    let sources = atomos_modulekit::Sources::new(&at);
    let config = atomos_config::parse("gw.yaml", SHOP).expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");
    // A build that produced material and pinned nothing is a defect; one
    // that produced nothing -- `atomos validate` -- plans without the pin.
    let unpinned = atomos_engine::plan::gather(&config, &registry, &sources, &Generated::of([]))
        .and_then(|aux| atomos_engine::plan::derive(&config, &registry, &aux));
    let said = unpinned
        .map(|_| ())
        .map_err(|error| atomos_modulekit::said(&error));
    assert!(
        said.as_ref()
            .is_err_and(|why| why.contains("pinned to no release")),
        "{said:?}"
    );
    let validated =
        atomos_engine::plan::gather(&config, &registry, &sources, &Generated::unknown())
            .and_then(|aux| atomos_engine::plan::derive(&config, &registry, &aux));
    assert!(validated.is_ok());
    let _ = std::fs::remove_dir_all(&at);
}

/// What a test hands the module for a build, whatever it was asked: the
/// artifact it was given, or why there is none.
struct Handing(Result<Vec<(String, atomos_modulekit::rootfs::Entry)>, String>);

impl atomos_modulekit::builds::Builds for Handing {
    fn runtime(
        &self,
        _: &str,
        _: &atomos_modulekit::material::Pinned,
    ) -> Result<Vec<(String, atomos_modulekit::rootfs::Entry)>, String> {
        Ok(bun())
    }

    fn built(
        &self,
        _: &atomos_modulekit::builds::Request<'_>,
    ) -> Result<Vec<(String, atomos_modulekit::rootfs::Entry)>, String> {
        self.0.clone()
    }
}

#[test]
fn what_a_build_hands_back_is_placed_as_it_is_or_refused_saying_why() {
    use atomos_modulekit::rootfs::{Content, Entry};

    let at = shop_beside("handed");
    let sources = atomos_modulekit::Sources::new(&at);
    let step = atomos_modulekit::Step::new(
        "apps",
        "Build app: shop on bun",
        atomos_modulekit::Limit::minutes(1),
    )
    .with("name", "shop")
    .with("build", "bun build index.ts --outdir dist")
    .with("artifact", "dist")
    .with("runtime", "bun")
    .with("source", "shop")
    .with("version", "1.4.4")
    .with("digest", "b".repeat(64));
    let built = |step: &atomos_modulekit::Step, handing: &Handing| {
        let mut image = base::image();
        atomos_modulekit::Module::run(
            &atomos_modules::apps::Apps,
            step,
            &mut atomos_modulekit::Build {
                image: &mut image,
                sources: &sources,
                sandbox: &base::Nothing,
                written: &atomos_modulekit::Written::default(),
                images: &atomos_modulekit::images::NoImages,
                builds: handing,
            },
        )
        .map(|()| image)
    };
    let link = Entry {
        content: Content::Symlink("index.js".to_owned()),
        ..Entry::file("", 0o777)
    };
    // A link the build left is placed as a link.
    let image = built(
        &step,
        &Handing(Ok(vec![
            ("index.js".to_owned(), Entry::file("serve()", 0o644)),
            ("main.js".to_owned(), link),
        ])),
    )
    .expect("placed");
    assert_eq!(
        image
            .entry("/usr/lib/atomos/apps/shop/main.js")
            .map(|entry| entry.content.clone()),
        Some(Content::Symlink("index.js".to_owned()))
    );
    // A hard link an artifact does not carry.
    let hard = Entry {
        content: Content::HardLink("usr/lib/atomos/apps/shop/index.js".to_owned()),
        ..Entry::file("", 0o644)
    };
    let refused =
        built(&step, &Handing(Ok(vec![("again.js".to_owned(), hard)]))).expect_err("refused");
    assert!(refused.to_string().contains("hard link"), "{refused}");
    // A build that failed, said as the module's failure.
    let failed = built(&step, &Handing(Err("the build: exit 3".to_owned()))).expect_err("failed");
    assert!(
        failed
            .to_string()
            .contains("building shop: the build: exit 3"),
        "{failed}"
    );
    // A build that hands back a file below a file: refused where it would
    // be placed, and said.
    let refused = built(
        &step,
        &Handing(Ok(vec![
            ("index.js".to_owned(), Entry::file("serve()", 0o644)),
            ("index.js/below".to_owned(), Entry::file("x", 0o644)),
        ])),
    )
    .expect_err("refused");
    assert!(refused.to_string().contains("index.js"), "{refused}");
    // A source folder that is not there is the step's failure, named.
    let mut sourceless = step.clone();
    sourceless
        .inputs
        .insert("source".to_owned(), "nowhere".to_owned());
    let failed = built(&sourceless, &Handing(Ok(Vec::new()))).expect_err("no source");
    assert!(failed.to_string().contains("building shop: "), "{failed}");
    // A step without its pin is none the planner makes.
    let mut unpinned = step.clone();
    unpinned.inputs.remove("version");
    let missing = built(&unpinned, &Handing(Ok(Vec::new()))).expect_err("no pin");
    assert!(missing.to_string().contains("no version"), "{missing}");
    let _ = std::fs::remove_dir_all(&at);
}

#[test]
fn a_web_app_is_built_through_the_run_as_its_plan_says() {
    // The whole plan run as a build runs it, the builds handed in with the
    // run's supplies: the artifact is where the unit starts it from.
    use atomos_modulekit::material::{Generated, Pinned};

    let at = shop_beside("run");
    let sources = atomos_modulekit::Sources::new(&at);
    let config = atomos_config::parse("gw.yaml", SHOP).expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");
    let generated = Generated::of([]).pinning([(
        "bun".to_owned(),
        Pinned {
            version: "1.4.4".to_owned(),
            digest: "b".repeat(64),
        },
    )]);
    let aux =
        atomos_engine::plan::gather(&config, &registry, &sources, &generated).expect("gathered");
    let plan = atomos_engine::plan::derive(&config, &registry, &aux).expect("a plan");
    let catalogue = atomos_engine::index::Catalogue::default();
    let fetch = |_: &str, _: u64| -> Result<Vec<u8>, String> { Err("no archive".to_owned()) };
    let supplies = atomos_engine::run::Supplies {
        catalogue: &catalogue,
        fetch: &fetch,
        images: None,
        builds: Some(&Built),
    };
    let mut image = base::image();
    atomos_engine::run::watched(
        &plan,
        &registry,
        &mut image,
        &sources,
        (&base::Nothing, Some(&supplies)),
        &atomos_engine::store::Cache::none(),
        &atomos_engine::progress::Silent,
    )
    .expect("it runs");
    assert!(image.exists("/usr/lib/atomos/apps/shop/index.js"));
    assert!(image.exists("/usr/lib/atomos/runtimes/bun/bin/bun"));
    let _ = std::fs::remove_dir_all(&at);
}

/// A sandbox standing for apt installing `libatomic1`: the library, its
/// link, a document of the package's, and dpkg's list of them.
struct InstallingLibatomic;

impl atomos_modulekit::Sandbox for InstallingLibatomic {
    fn run(
        &self,
        tree: &mut atomos_modulekit::Rootfs,
        commands: &[Vec<String>],
        _: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        if !commands.iter().flatten().any(|word| word == "libatomic1") {
            return Ok(());
        }
        let lib = "/usr/lib/x86_64-linux-gnu";
        tree.write(&format!("{lib}/libatomic.so.1.2.0"), b"library", 0o644)
            .and_then(|()| tree.link(&format!("{lib}/libatomic.so.1"), "libatomic.so.1.2.0"))
            .and_then(|()| tree.write("/usr/share/doc/libatomic1/copyright", b"GPL", 0o644))
            .and_then(|()| {
                tree.write(
                    "/var/lib/dpkg/info/libatomic1:amd64.list",
                    format!(
                        "/.\n/usr\n{lib}\n{lib}/libatomic.so.1\n{lib}/libatomic.so.1.2.0\n\
                         /usr/share/doc/libatomic1\n/usr/share/doc/libatomic1/copyright\n"
                    )
                    .as_bytes(),
                    0o644,
                )
            })
            .map_err(|error| atomos_modulekit::sandbox::Refusal(error.to_string()))
    }
}

/// A sandbox whose apt refuses, as one does when the mirror has no such
/// package.
struct Refusing;

impl atomos_modulekit::Sandbox for Refusing {
    fn run(
        &self,
        _: &mut atomos_modulekit::Rootfs,
        _: &[Vec<String>],
        _: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        Err(atomos_modulekit::sandbox::Refusal(
            "E: Unable to locate package libatomic1".to_owned(),
        ))
    }
}

/// What a test hands the module for a build on Node, keeping what of the
/// image it was given.
#[derive(Default)]
struct Given(std::sync::Mutex<Vec<String>>);

impl atomos_modulekit::builds::Builds for Given {
    fn runtime(
        &self,
        runtime: &str,
        _: &atomos_modulekit::material::Pinned,
    ) -> Result<Vec<(String, Entry)>, String> {
        assert_eq!(runtime, "node");
        Ok(vec![
            ("bin".to_owned(), Entry::directory(0o755)),
            ("bin/node".to_owned(), Entry::file("\x7fELF node", 0o755)),
        ])
    }

    fn built(
        &self,
        request: &atomos_modulekit::builds::Request<'_>,
    ) -> Result<Vec<(String, Entry)>, String> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(request.given.iter().map(|(path, _)| path.clone()));
        Ok(vec![("index.js".to_owned(), Entry::file("x", 0o644))])
    }
}

#[test]
fn a_web_app_on_node_has_what_its_program_needs_installed_and_handed_to_its_build() {
    use atomos_modulekit::material::{Generated, Pinned};

    let at = shop_beside("node");
    let sources = atomos_modulekit::Sources::new(&at);
    let config = atomos_config::parse(
        "gw.yaml",
        &SHOP
            .replace("runtime: bun", "runtime: node")
            .replace("bun build index.ts --outdir dist", "npm run build"),
    )
    .expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");
    let generated = Generated::of([]).pinning([(
        "node".to_owned(),
        Pinned {
            version: "24.11.0".to_owned(),
            digest: "c".repeat(64),
        },
    )]);
    let aux =
        atomos_engine::plan::gather(&config, &registry, &sources, &generated).expect("gathered");
    let plan = atomos_engine::plan::derive(&config, &registry, &aux).expect("a plan");
    let step = plan
        .steps
        .iter()
        .map(|planned| &planned.step)
        .find(|step| step.summary == "Build app: shop on node")
        .expect("its build");
    // What it installs is said, as every step that installs says it.
    assert_eq!(step.installs, ["libatomic1"]);
    let mut image = base::image();
    let given = Given::default();
    atomos_modulekit::Module::run(
        &atomos_modules::apps::Apps,
        step,
        &mut atomos_modulekit::Build {
            image: &mut image,
            sources: &sources,
            sandbox: &InstallingLibatomic,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &given,
        },
    )
    .expect("it runs");
    // The library and its link, as dpkg lists them -- not its folders, not
    // what is not there.
    assert_eq!(
        *given.0.lock().expect("kept"),
        [
            "/usr/lib/x86_64-linux-gnu/libatomic.so.1",
            "/usr/lib/x86_64-linux-gnu/libatomic.so.1.2.0",
            "/usr/share/doc/libatomic1/copyright",
        ]
    );
    assert!(image.exists("/usr/lib/atomos/runtimes/node/bin/node"));
    // A package apt does not install is the step's failure, before any build.
    let mut refused = base::image();
    let failed = atomos_modulekit::Module::run(
        &atomos_modules::apps::Apps,
        step,
        &mut atomos_modulekit::Build {
            image: &mut refused,
            sources: &sources,
            sandbox: &Refusing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &Given::default(),
        },
    )
    .expect_err("apt refused");
    assert!(
        atomos_modulekit::said(&failed).contains("Unable to locate package libatomic1"),
        "{failed}"
    );
    // A package apt left no list of is said, not guessed at.
    let mut bare = base::image();
    let unlisted = atomos_modulekit::Module::run(
        &atomos_modules::apps::Apps,
        step,
        &mut atomos_modulekit::Build {
            image: &mut bare,
            sources: &sources,
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &Given::default(),
        },
    )
    .expect_err("no list");
    assert!(
        unlisted
            .to_string()
            .contains("libatomic1 is installed with no list of its files"),
        "{unlisted}"
    );
    let _ = std::fs::remove_dir_all(&at);
}

/// What a test hands the module for a build, keeping the test it was
/// handed with each.
#[derive(Default)]
struct Seen(std::sync::Mutex<Vec<Option<String>>>);
impl atomos_modulekit::builds::Builds for Seen {
    fn runtime(
        &self,
        _: &str,
        _: &atomos_modulekit::material::Pinned,
    ) -> Result<Vec<(String, Entry)>, String> {
        Ok(bun())
    }

    fn built(
        &self,
        request: &atomos_modulekit::builds::Request<'_>,
    ) -> Result<Vec<(String, Entry)>, String> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(request.test.map(str::to_owned));
        Ok(vec![("index.js".to_owned(), Entry::file("x", 0o644))])
    }
}

#[test]
fn a_web_app_s_own_test_is_run_only_where_the_build_is_tested() {
    use atomos_modulekit::material::{Generated, Pinned};

    let at = shop_beside("tested");
    let sources = atomos_modulekit::Sources::new(&at);
    let config = atomos_config::parse(
        "gw.yaml",
        &SHOP.replace(
            "    isolated: false\n",
            "    test: bun test\n    isolated: false\n",
        ),
    )
    .expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");
    let built = |generated: Generated| {
        let generated = generated.pinning([(
            "bun".to_owned(),
            Pinned {
                version: "1.4.4".to_owned(),
                digest: "b".repeat(64),
            },
        )]);
        let aux = atomos_engine::plan::gather(&config, &registry, &sources, &generated)
            .expect("gathered");
        let plan = atomos_engine::plan::derive(&config, &registry, &aux).expect("a plan");
        plan.steps
            .iter()
            .map(|planned| planned.step.clone())
            .find(|step| step.inputs.contains_key("build"))
            .expect("its build")
    };
    // Tested: the test is in the step, and said; another step than the
    // build's that is not.
    let tested = built(Generated::of([]).testing());
    assert_eq!(tested.summary, "Build and test app: shop on bun");
    assert_eq!(
        tested.inputs.get("test").map(String::as_str),
        Some("bun test")
    );
    let shipped = built(Generated::of([]));
    assert_eq!(shipped.summary, "Build app: shop on bun");
    assert!(!shipped.inputs.contains_key("test"));
    // And the module hands the build the test it was given.
    let seen = Seen::default();
    for step in [&tested, &shipped] {
        let mut image = base::image();
        atomos_modulekit::Module::run(
            &atomos_modules::apps::Apps,
            step,
            &mut atomos_modulekit::Build {
                image: &mut image,
                sources: &sources,
                sandbox: &base::Nothing,
                written: &atomos_modulekit::Written::default(),
                images: &atomos_modulekit::images::NoImages,
                builds: &seen,
            },
        )
        .expect("it runs");
    }
    assert_eq!(
        *seen.0.lock().expect("kept"),
        [Some("bun test".to_owned()), None]
    );
    let _ = std::fs::remove_dir_all(&at);
}

/// A sandbox that runs nothing and keeps the words it was asked to run.
#[derive(Default)]
struct Asked(std::sync::Mutex<Vec<String>>);

impl atomos_modulekit::Sandbox for Asked {
    fn run(
        &self,
        _: &mut atomos_modulekit::Rootfs,
        commands: &[Vec<String>],
        _: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(commands.iter().flatten().cloned());
        Ok(())
    }
}

/// What a test hands the module for a Rust app's build: the environment
/// prepared as the module asks, by the sandbox it was given, and a program.
struct Compiled;

impl atomos_modulekit::builds::Builds for Compiled {
    fn runtime(
        &self,
        _: &str,
        _: &atomos_modulekit::material::Pinned,
    ) -> Result<Vec<(String, Entry)>, String> {
        Err("no toolchain is placed in an image".to_owned())
    }

    fn built(
        &self,
        request: &atomos_modulekit::builds::Request<'_>,
    ) -> Result<Vec<(String, Entry)>, String> {
        let prepare = request.prepare.ok_or("an environment prepared")?;
        prepare(&mut base::image())?;
        Ok(vec![("shop".to_owned(), Entry::file("\x7fELF", 0o755))])
    }
}

#[test]
fn a_rust_app_is_built_in_an_environment_of_its_own_and_runs_as_its_program() {
    use atomos_modulekit::material::{Generated, Pinned};

    let at = shop_beside("rust");
    let sources = atomos_modulekit::Sources::new(&at);
    let config = atomos_config::parse(
        "gw.yaml",
        &SHOP
            .replace("    runtime: bun\n", "")
            .replace("preset: web", "preset: rust")
            .replace(
                "bun build index.ts --outdir dist",
                "cargo build --release --offline",
            )
            .replace(
                "    artifact: dist\n    start: index.js\n",
                "    artifact: target/release/shop\n",
            ),
    )
    .expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");
    // The newest, and the release its toolchain file names, which is its
    // own (Q-212).
    let pinned = |version: &str| Pinned {
        version: version.to_owned(),
        digest: "d".repeat(64),
    };
    let generated = Generated::of([]).pinning([
        ("rust".to_owned(), pinned("1.99.1")),
        ("rust:shop".to_owned(), pinned("1.80.0")),
    ]);
    let aux =
        atomos_engine::plan::gather(&config, &registry, &sources, &generated).expect("gathered");
    let plan = atomos_engine::plan::derive(&config, &registry, &aux).expect("a plan");
    let steps: Vec<&atomos_modulekit::Step> = plan
        .steps
        .iter()
        .map(|planned| &planned.step)
        .filter(|step| step.module == "apps")
        .collect();
    let build = steps[0];
    assert_eq!(build.summary, "Build app: shop on rust");
    assert_eq!(
        build.inputs.get("version").map(String::as_str),
        Some("1.80.0")
    );
    // What it is built with is named, for the archive to say it has -- and
    // installed in its environment, so the step writes nothing of it.
    assert_eq!(build.installs, ["build-essential", "pkg-config"]);
    let writes = format!("{:?}", build.writes);
    assert!(
        writes.contains("usr/lib/atomos/apps/shop") && !writes.contains("runtimes"),
        "its artifact alone: {writes}"
    );
    let recording = Asked::default();
    let mut image = base::image();
    for step in &steps {
        atomos_modulekit::Module::run(
            &atomos_modules::apps::Apps,
            step,
            &mut atomos_modulekit::Build {
                image: &mut image,
                sources: &sources,
                sandbox: &recording,
                written: &atomos_modulekit::Written::default(),
                images: &atomos_modulekit::images::NoImages,
                builds: &Compiled,
            },
        )
        .expect("it runs");
    }
    let asked = format!("{:?}", recording.0.lock().expect("kept"));
    assert!(
        asked.contains("build-essential") && asked.contains("pkg-config"),
        "apt asked for what it is built with: {asked}"
    );
    assert!(image.exists("/usr/lib/atomos/apps/shop/shop"));
    assert!(
        !image.exists("/usr/lib/atomos/runtimes/rust"),
        "no toolchain"
    );
    let unit = String::from_utf8(
        image
            .read("/etc/systemd/system/shop.service")
            .expect("its unit")
            .to_vec(),
    )
    .expect("text");
    assert!(
        unit.contains("ExecStart=/usr/lib/atomos/apps/shop/shop\n"),
        "{unit}"
    );
    assert!(
        unit.lines()
            .any(|line| line == "MemoryDenyWriteExecute=yes"),
        "nothing compiles while it runs: {unit}"
    );
    let _ = std::fs::remove_dir_all(&at);
}

#[test]
fn an_environment_apt_cannot_prepare_is_the_build_s_failure_as_apt_said_it() {
    let at = shop_beside("unprepared");
    let sources = atomos_modulekit::Sources::new(&at);
    let step = atomos_modulekit::Step::new(
        "apps",
        "Build app: shop on rust",
        atomos_modulekit::Limit::minutes(1),
    )
    .with("name", "shop")
    .with("build", "cargo build --release --offline")
    .with("artifact", "target/release/shop")
    .with("runtime", "rust")
    .with("source", "shop")
    .with("version", "1.80.0")
    .with("digest", "d".repeat(64));
    let failed = atomos_modulekit::Module::run(
        &atomos_modules::apps::Apps,
        &step,
        &mut atomos_modulekit::Build {
            image: &mut base::image(),
            sources: &sources,
            sandbox: &Refusing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &Compiled,
        },
    )
    .expect_err("apt refused");
    let _ = std::fs::remove_dir_all(&at);
    assert!(
        atomos_modulekit::said(&failed).contains("Unable to locate package"),
        "{failed}"
    );
}
