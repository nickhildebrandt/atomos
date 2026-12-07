// SPDX-License-Identifier: Apache-2.0

//! A configuration, planned and run against a tree.
//!
//! The first end-to-end test of the build side: a YAML file becomes a plan,
//! the plan runs, and the tree afterwards is what the configuration asked for.
//! Level 2 — the file is there and says the right thing — with level 3 waiting
//! on a machine to run the live `hostname` against.

mod base;

use atomos_config::{Config, parse};
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::Build;
use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::Content;

/// An image of its own per test.
///
/// Nothing is written to disk: the tree a module writes into is data, so a
/// test reads what the build produced out of the same structure the packer
/// would be handed.
struct Workspace(Rootfs);

impl Workspace {
    fn new() -> Self {
        Self(base::image())
    }

    fn rootfs(&mut self) -> &mut Rootfs {
        &mut self.0
    }

    fn read(&self, path: &str) -> String {
        let path = format!("/{}", path.trim_start_matches('/'));
        let bytes = self
            .0
            .read(&path)
            .unwrap_or_else(|| panic!("{path} is not a file in the image"));
        String::from_utf8(bytes.to_vec()).expect("a text file")
    }

    fn mode(&self, path: &str) -> u32 {
        let path = format!("/{}", path.trim_start_matches('/'));
        self.0
            .entry(&path)
            .unwrap_or_else(|| panic!("{path} is not in the image"))
            .mode
    }

    fn links_to(&self, path: &str) -> String {
        let path = format!("/{}", path.trim_start_matches('/'));
        match &self
            .0
            .entry(&path)
            .unwrap_or_else(|| panic!("{path} is not in the image"))
            .content
        {
            Content::Symlink(target) => target.clone(),
            other => panic!("{path} is {other:?}, not a symbolic link"),
        }
    }
}

fn config(source: &str) -> Config {
    parse("gw.yaml", source).expect("the fixture must parse")
}

fn build(workspace: &mut Workspace, source: &str) -> atomos_engine::Report {
    let registry = atomos_modules::registry().expect("the standard library registers");
    let plan = plan::derive(&config(source), &registry, &Auxiliary::new()).expect("a plan");
    run::run(
        &plan,
        &registry,
        workspace.rootfs(),
        &base::nothing_to_read(),
        &base::Nothing,
        &Cache::none(),
    )
    .expect("the build runs")
}

#[test]
fn a_configuration_becomes_a_tree() {
    let mut workspace = Workspace::new();
    let report = build(&mut workspace, "name: gw\nsystem:\n  hostname: gw01\n");

    assert!(
        report.ran.contains(&"Set hostname: gw01".to_owned()),
        "{report:?}"
    );
    assert!(
        workspace.read("etc/hostname").ends_with("gw01\n"),
        "the name has to be the last line, because that is what reads it"
    );
}

#[test]
fn the_hostname_defaults_to_the_build_name() {
    // And has to default to the same thing the derived expectation claims, or
    // the image is checked against something it was never asked to be.
    let mut workspace = Workspace::new();
    build(&mut workspace, "name: gateway\n");
    assert!(workspace.read("etc/hostname").ends_with("gateway\n"));
}

#[test]
fn a_system_file_says_where_it_came_from() {
    // Somebody finding this file on a running machine has to be able to tell
    // that editing it is pointless, and what to edit instead.
    let mut workspace = Workspace::new();
    build(&mut workspace, "name: gw\n");

    let written = workspace.read("etc/hosts");
    assert!(written.starts_with("# Written by atomos:"), "{written}");
    assert!(written.contains("system.hostname"), "{written}");
    assert!(
        written.contains("change the configuration instead"),
        "{written}"
    );
}

#[test]
fn a_file_that_is_a_value_is_the_value_and_nothing_else() {
    // /etc/hostname is the machine's name. systemd happens to skip a comment
    // in it; `hostname`, a shell script and anything else that simply reads
    // the file do not -- and a machine whose name began with a hash mark was
    // found by a daemon asking the machine what it is called.
    let mut workspace = Workspace::new();
    build(&mut workspace, "name: gw\n");
    assert_eq!(workspace.read("etc/hostname"), "gw\n");
}

#[test]
fn a_system_file_has_the_one_mode_a_system_file_has() {
    // Not a default. Group-writable would mean somebody else can change it.
    let mut workspace = Workspace::new();
    build(&mut workspace, "name: gw\n");
    assert_eq!(workspace.mode("etc/hostname"), 0o644);
    assert_eq!(workspace.mode("etc/hosts"), 0o644, "however it was written");
}

#[test]
fn building_twice_gives_the_same_tree() {
    // Nothing accumulates: a second run over the same tree writes the same
    // bytes rather than appending to what is there.
    let mut workspace = Workspace::new();
    build(&mut workspace, "name: gw\n");
    let once = workspace.read("etc/hostname");
    build(&mut workspace, "name: gw\n");
    assert_eq!(workspace.read("etc/hostname"), once);
}

#[test]
fn the_standard_library_has_an_order_that_can_be_satisfied() {
    // Every module comes after what it named, and a declaration naming
    // something absent would make every build fail at the plan. Checked as the
    // property rather than as a list, because a list has to be edited every
    // time a module is added and says nothing more.
    let registry = atomos_modules::registry().expect("registers");
    let modules = registry.ordered().unwrap_or_else(|error| panic!("{error}"));
    let order: Vec<&str> = modules.iter().map(|module| module.id()).collect();

    for module in &modules {
        for predecessor in module.after() {
            let (Some(theirs), Some(ours)) = (
                order.iter().position(|id| id == predecessor),
                order.iter().position(|id| *id == module.id()),
            ) else {
                panic!(
                    "{} comes after {predecessor}, which is not in the order",
                    module.id()
                );
            };
            assert!(
                theirs < ours,
                "{} comes after {predecessor} and was placed before it",
                module.id()
            );
        }
    }
    assert!(order.contains(&"system-file"), "{order:?}");
}

#[test]
fn every_program_runs_before_any_step_that_only_writes_files() {
    // Q-106: the order is worked out from what each step reads and writes. A
    // step that runs a program could write any file, so every one comes
    // before every step that writes files -- the configuration's word is the
    // last -- and the cheap steps an operator edits most end up at the end,
    // where editing one runs nothing expensive again.
    let (config, sources) = base::assembled("office/gateway.atomos.yaml");
    let registry = atomos_modules::registry().expect("registers");
    let auxiliary = plan::gather(
        &config,
        &registry,
        &sources,
        &atomos_modulekit::Generated::default(),
    )
    .expect("what the steps read");
    let derived =
        || plan::derive(&config, &registry, &auxiliary).unwrap_or_else(|error| panic!("{error}"));
    let plan = derived();
    let steps: Vec<(&str, &str, bool)> = plan
        .steps
        .iter()
        .map(|planned| {
            (
                planned.module,
                planned.step.summary.as_str(),
                planned.step.write_set() == &atomos_modulekit::Places::Everything,
            )
        })
        .collect();

    let last_program = steps.iter().rposition(|(.., program)| *program);
    let first_file = steps.iter().position(|(.., program)| !*program);
    assert!(
        last_program < first_file,
        "a step that writes files before a program that could replace them: {steps:#?}"
    );
    for cheap in [
        "Set hostname: gw01",
        "Set timezone: Europe/Berlin",
        "Allow SSH login: nick",
        "Authorize SSH keys for nick: 2 keys",
        "Copy file: ./motd to /etc/motd",
    ] {
        assert!(
            steps
                .iter()
                .any(|(_, summary, program)| *summary == cheap && !*program),
            "{cheap:?} is a step that writes files: {steps:#?}"
        );
    }
    assert!(
        steps
            .iter()
            .any(|(_, summary, program)| *summary == "Install OpenSSH server" && *program),
        "and the server is installed by a step of its own: {steps:#?}"
    );

    // The same configuration, the same order: static properties only.
    assert_eq!(derived(), plan);
}

#[test]
fn the_base_module_contributes_nothing_on_its_own() {
    // Nothing in the configuration says "write this system file", and the
    // schema has no field for it (§11b). What it is registered for is the
    // interface other modules call.
    let registry = atomos_modules::registry().expect("registers");
    let plan = plan::derive(&config("name: gw\n"), &registry, &Auxiliary::new()).expect("a plan");
    assert_eq!(
        plan::steps_of(&plan, "system-file"),
        Vec::<&atomos_engine::Planned>::new()
    );
    assert_eq!(
        plan::steps_of(&plan, "account"),
        Vec::<&atomos_engine::Planned>::new()
    );
    // What a configuration with nothing in it still asks for: the four
    // settings every machine has, each defaulted and each from its own module,
    // plus the hardening no configuration asks for and every image gets.
    assert_eq!(
        plan.len(),
        15,
        "hostname, identity, the kernel, keyboard, locale, timezone, hardening, the firewall, \
         the clock, the journal, the manual pages, the system bus, compressed memory, the \
         made-up accounts' names, and the disks' health"
    );
}

// --- what is refused ---------------------------------------------------

#[test]
fn the_base_module_says_so_if_a_step_ever_reaches_it() {
    // Nothing produces one. A step arriving here would mean the plan and the
    // module disagree about what the module does, and doing nothing quietly
    // would leave that undiscovered (§6a).
    use atomos_modulekit::{Module as _, Step};

    let mut workspace = Workspace::new();
    let module = atomos_modules::systemfile::SystemFileModule;
    let Err(error) = module.run(
        &Step::new(
            "system-file",
            "write something",
            atomos_modulekit::Limit::minutes(1),
        ),
        &mut Build {
            image: workspace.rootfs(),
            sources: &base::nothing_to_read(),
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &atomos_modulekit::builds::NoBuilds,
        },
    ) else {
        panic!("a step for a module with no steps should be refused");
    };
    assert!(error.to_string().contains("contributes none"), "{error}");
    assert!(error.to_string().contains("systemfile::install"), "{error}");
}

#[test]
fn a_link_the_tree_refuses_says_which_link() {
    // `/etc` as a file, where the link would go below it: refused, named.
    let mut rootfs = atomos_modulekit::Rootfs::new();
    rootfs
        .write("/etc", b"not a directory", 0o644)
        .expect("a file");
    let error = atomos_modules::systemfile::link(
        &mut rootfs,
        &atomos_modules::systemfile::SystemLink {
            path: "/etc/resolv.conf".to_owned(),
            target: "../run/resolv.conf".to_owned(),
            because: "a test".to_owned(),
        },
    )
    .expect_err("nothing can be linked");
    assert!(
        error.to_string().contains("linking /etc/resolv.conf"),
        "{error}"
    );
    // And put in the place of what is there, by the same name.
    let error = atomos_modules::systemfile::replace(
        &mut rootfs,
        &atomos_modules::systemfile::SystemLink {
            path: "/etc/resolv.conf".to_owned(),
            target: "../run/resolv.conf".to_owned(),
            because: "a test".to_owned(),
        },
    )
    .expect_err("nothing can be replaced");
    assert!(
        error.to_string().contains("linking /etc/resolv.conf"),
        "{error}"
    );
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::{Module as _, Step};

    let mut workspace = Workspace::new();
    let module = atomos_modules::hostname::Hostname;
    let Err(error) = module.run(
        &Step::new(
            "hostname",
            "call the machine something",
            atomos_modulekit::Limit::minutes(1),
        ),
        &mut Build {
            image: workspace.rootfs(),
            sources: &base::nothing_to_read(),
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &atomos_modulekit::builds::NoBuilds,
        },
    ) else {
        panic!("a step with no hostname in it should be refused");
    };
    assert!(
        error.to_string().contains("the planner does not produce"),
        "{error}"
    );
}

/// What `module` makes of `step` alone, in `image`.
fn run_alone(
    module: &dyn atomos_modulekit::Module,
    step: &atomos_modulekit::Step,
    image: &mut Rootfs,
) -> Result<(), atomos_modulekit::Error> {
    module.run(
        step,
        &mut Build {
            image,
            sources: &base::nothing_to_read(),
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &atomos_modulekit::builds::NoBuilds,
        },
    )
}

#[test]
fn a_step_any_module_is_given_without_what_it_needs_is_refused() {
    use atomos_modulekit::Step;

    let modules: Vec<(&str, Box<dyn atomos_modulekit::Module>)> = vec![
        ("caddy", Box::new(atomos_modules::caddy::Caddy)),
        ("files", Box::new(atomos_modules::files::Files)),
        ("backup", Box::new(atomos_modules::backup::Backup)),
        ("identity", Box::new(atomos_modules::identity::Identity)),
        ("dyndns", Box::new(atomos_modules::dyndns::Dyndns)),
        (
            "containers",
            Box::new(atomos_modules::containers::Containers),
        ),
        ("postgres", Box::new(atomos_modules::postgres::Postgres)),
        ("trust", Box::new(atomos_modules::trust::TrustModule)),
        ("keyring", Box::new(atomos_modules::keyring::Keyring)),
        ("journal", Box::new(atomos_modules::journal::Journal)),
        ("wireguard", Box::new(atomos_modules::wireguard::WireGuard)),
    ];
    let mut workspace = Workspace::new();
    for (id, module) in &modules {
        let step = Step::new(id, "do the thing", atomos_modulekit::Limit::minutes(1));
        let Err(error) = run_alone(module.as_ref(), &step, workspace.rootfs()) else {
            panic!("{id} took a step with nothing in it");
        };
        assert!(error.to_string().contains(id), "{error}");
        // Each says the planner never writes such a step: two in words of
        // their own.
        let said = match *id {
            "journal" => "which the planner always gives it",
            "wireguard" => "which is what the planner produces where there are none",
            _ => "which the planner does not",
        };
        assert!(error.to_string().contains(said), "{error}");
    }
    // What a step needs past its first input: identity's target after its
    // name, and wireguard's wires and packages after its tunnels.
    let partly =
        |id: &'static str| Step::new(id, "do the thing", atomos_modulekit::Limit::minutes(1));
    for (module, step, missing) in [
        (
            &atomos_modules::identity::Identity as &dyn atomos_modulekit::Module,
            partly("identity").with("name", "gw"),
            "no target",
        ),
        (
            &atomos_modules::wireguard::WireGuard,
            partly("wireguard").with("tunnels", ""),
            "no wires to answer on",
        ),
        (
            &atomos_modules::wireguard::WireGuard,
            partly("wireguard").with("tunnels", "").with("proxied", ""),
            "no packages",
        ),
    ] {
        let Err(error) = run_alone(module, &step, workspace.rootfs()) else {
            panic!("a step with {missing} taken");
        };
        assert!(
            error
                .to_string()
                .contains(&format!("a step with {missing} in it")),
            "{error}"
        );
    }
    // A backup's target that is no SFTP address, which the check refuses
    // before a step is made.
    let step = Step::new(
        "backup",
        "check the target",
        atomos_modulekit::Limit::minutes(1),
    )
    .with("machine", "gw")
    .with("to", "rest:https://backup.example.com/gw")
    .with("host_key", "ssh-ed25519 AAAA");
    let Err(error) = run_alone(&atomos_modules::backup::Backup, &step, workspace.rootfs()) else {
        panic!("a REST target taken for SFTP");
    };
    assert!(
        error.to_string().contains("is not an SFTP address"),
        "{error}"
    );
}

#[test]
fn postgresql_s_settings_spoilt_are_refused_by_their_name() {
    use atomos_modulekit::Step;

    let mut workspace = Workspace::new();
    // PostgreSQL's settings as the planner writes them, each spoilt in turn:
    // refused by the setting's name, before anything is installed.
    let database = || {
        Step::new("postgres", "serve", atomos_modulekit::Limit::minutes(1))
            .with("databases", "notes")
    };
    for (step, spoilt) in [
        (database(), "memory"),
        (database().with("memory", "share half"), "memory"),
        (database().with("memory", "size much"), "memory"),
        (database().with("memory", "all of it"), "memory"),
        (
            database()
                .with("memory", "size 1024")
                .with("connections", "many"),
            "connections",
        ),
        (
            database()
                .with("memory", "size 1024")
                .with("connections", "10")
                .with("timeout", "soon"),
            "timeout",
        ),
    ] {
        let Err(error) = run_alone(
            &atomos_modules::postgres::Postgres,
            &step,
            workspace.rootfs(),
        ) else {
            panic!("{spoilt}: a spoilt step taken");
        };
        assert!(
            error.to_string().contains(&format!(
                "a step whose {spoilt} is none the planner produces"
            )),
            "{error}"
        );
    }
    // An image of a Debian whose PostgreSQL the module does not know.
    workspace
        .rootfs()
        .write("/usr/lib/os-release", b"VERSION_CODENAME=forky\n", 0o644)
        .expect("written");
    let Err(error) = run_alone(
        &atomos_modules::postgres::Postgres,
        &database().with("memory", "size 1024"),
        workspace.rootfs(),
    ) else {
        panic!("a Debian the module does not know");
    };
    assert!(
        error.to_string().contains("the image is Debian forky")
            && error.to_string().contains("trixie's, 17"),
        "{error}"
    );
}

#[test]
fn a_module_that_fails_says_which_step_of_how_many() {
    // A build that says only "failed" leaves a person counting steps by hand.
    let registry = atomos_modules::registry().expect("registers");
    let plan = plan::derive(&config("name: gw\n"), &registry, &Auxiliary::new()).expect("a plan");

    // A tree the step cannot write into, so it fails for a reason the module
    // reports rather than one the test invents: `/etc` as a symbolic link,
    // which is what a base image would have to ship for a module to be
    // redirected -- and is refused rather than followed.
    let mut blocked = Rootfs::new();
    blocked.link("/etc", "usr/etc").expect("a link");
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut blocked,
        &base::nothing_to_read(),
        &base::Nothing,
        &Cache::none(),
    ) else {
        panic!("writing through a symbolic link cannot work");
    };
    // Whichever step comes first is the one that meets the link, so the
    // message is checked against the plan rather than against a step this
    // test would otherwise have to know the position of.
    let first = &plan.steps.first().expect("a step").step.summary;
    let rendered = error.to_string();
    assert!(
        rendered.contains(&format!("step 1 of {}", plan.len())),
        "of how many, too: {rendered}"
    );
    assert!(
        plan.len() > 1,
        "a plan of one step could not tell the two apart"
    );
    assert!(rendered.contains(first.as_str()), "{rendered}");
}

#[test]
fn a_plan_and_a_registry_that_do_not_match_say_so() {
    // Only possible if they came from different places, which is worth saying
    // rather than treating as impossible.
    use atomos_modulekit::Registry;

    let mut workspace = Workspace::new();
    let plan = plan::derive(
        &config("name: gw\n"),
        &atomos_modules::registry().expect("registers"),
        &Auxiliary::new(),
    )
    .expect("a plan");

    let Err(error) = run::run(
        &plan,
        &Registry::new(),
        workspace.rootfs(),
        &base::nothing_to_read(),
        &base::Nothing,
        &Cache::none(),
    ) else {
        panic!("an empty registry cannot run a plan");
    };
    let first = plan.steps.first().expect("a step").module;
    let rendered = error.to_string();
    assert!(rendered.contains(first), "{rendered}");
    assert!(rendered.contains("do not match"), "{rendered}");
}

#[test]
fn every_module_carries_an_epoch_and_a_name_the_configuration_could_use() {
    // Not a specific number: it is computed from the module's source at compile
    // time (§13), so writing one down here would be writing down a hash. What
    // is checked is that there is one, that no two modules share it -- a shared
    // number is two modules whose results cannot be told apart -- and that the
    // name is the kebab-case a YAML key would be.
    let registry = atomos_modules::registry().expect("registers");
    let modules = registry.ordered().unwrap_or_else(|error| panic!("{error}"));
    assert!(!modules.is_empty());

    let mut epochs: Vec<(u64, &str)> = Vec::new();
    for module in modules {
        let id = module.id();
        assert!(
            module.cache_epoch() > 0,
            "{id} has no cache epoch; zero reads as one that was never set"
        );
        assert!(
            id.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "{id} is not a name a YAML key could be"
        );
        epochs.push((module.cache_epoch(), id));
    }

    let mut seen = epochs.clone();
    seen.sort_unstable();
    seen.dedup_by_key(|(epoch, _)| *epoch);
    assert_eq!(
        seen.len(),
        epochs.len(),
        "two modules share an epoch, so a change to one would be served from the other's \
         cache: {epochs:?}"
    );
}

#[test]
fn what_installs_packages_is_what_reaches_the_package_module() {
    // Q-082: worked out from the source, so this checks the working-out rather
    // than a table. The package module and the one that installs a list of
    // packages install; a module that only writes a file in /etc does not --
    // and every module answers, because the engine asks every one.
    let registry = atomos_modules::registry().expect("registers");
    let modules = registry.ordered().unwrap_or_else(|error| panic!("{error}"));
    let installing: Vec<&str> = modules
        .iter()
        .filter(|module| module.installs_packages())
        .map(|module| module.id())
        .collect();
    // And the one that builds apps, which installs what a runtime's program
    // needs beside the base image: Node's libatomic1.
    for installs in ["apt", "packages", "kernel", "apps"] {
        assert!(installing.contains(&installs), "{installs}: {installing:?}");
    }
    // Nor a module that names the package modules only to be ordered after
    // them -- `apt::ID` in its `after` list runs none of their code.
    for writes_a_file in ["hostname", "timezone", "system-file", "files"] {
        assert!(
            !installing.contains(&writes_a_file),
            "{writes_a_file} only writes a file: {installing:?}"
        );
    }
}

// --- services ----------------------------------------------------------

#[test]
fn a_declared_service_becomes_a_unit_with_the_baseline_in_it() {
    // The whole of §5b in one assertion: the configuration says five things,
    // and the unit says everything a unit has to say.
    let mut workspace = Workspace::new();
    let report = build(
        &mut workspace,
        "name: gw\napps:\n  - name: metrics\n    description: A thing\n    \
         command: [/usr/bin/thing, --flag]\n    isolated: false\n    subvolume: metrics\n\
         storage:\n  pools:\n    - name: data\n      disks: 1\n      enforce_integrity: false\n      \
         subvolumes:\n        - name: metrics\n",
    );
    assert!(
        report
            .ran
            .contains(&"Install service unit: metrics".to_owned()),
        "{report:?}"
    );

    let unit = workspace.read("etc/systemd/system/metrics.service");
    assert!(unit.contains("ExecStart=/usr/bin/thing --flag"), "{unit}");
    assert!(unit.contains("Description=A thing"), "{unit}");
    assert!(unit.contains("StateDirectory=metrics"), "{unit}");
    // Kept on its subvolume, and started once that is where it should be.
    assert!(
        unit.contains("RequiresMountsFor=/var/lib/private/metrics"),
        "{unit}"
    );
    assert!(unit.contains("NoNewPrivileges=yes"), "{unit}");
    assert!(unit.contains("DynamicUser=yes"), "{unit}");
    assert!(
        unit.contains("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"),
        "a service that is not isolated may reach the network: {unit}"
    );

    assert_eq!(
        workspace.links_to("etc/systemd/system/multi-user.target.wants/metrics.service"),
        "../metrics.service",
        "the service is enabled, by the link that enables it"
    );
}

#[test]
fn a_service_on_a_port_below_1024_may_bind_it_and_no_other_may() {
    // Without the capability a service declared on port 389 fails to listen
    // at boot; with it on every service, every service could. So it is
    // granted where the port asks for it, and only there (§12).
    let mut workspace = Workspace::new();
    build(
        &mut workspace,
        "name: gw\nnetworks:\n  - name: office\n    role: consumer\n    \
         address: dhcp\napps:\n  - name: directory\n    description: LDAP\n    \
         command: [/usr/bin/directory]\n    isolated: false\n    port: 389\n    \
         proxied: false\n    reachable_from: [office]\n  - name: metrics\n    \
         description: Numbers\n    command: [/usr/bin/numbers]\n    isolated: false\n    \
         port: 9100\n    proxied: false\n    reachable_from: [office]\n",
    );

    let directory = workspace.read("etc/systemd/system/directory.service");
    assert!(
        directory.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE"),
        "{directory}"
    );
    assert!(
        directory.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE"),
        "{directory}"
    );
    let metrics = workspace.read("etc/systemd/system/metrics.service");
    assert!(!metrics.contains("AmbientCapabilities"), "{metrics}");
    assert!(metrics.contains("CapabilityBoundingSet=\n"), "{metrics}");
}

#[test]
fn one_switch_in_the_configuration_decides_three_things_in_the_unit() {
    // `isolated: true` is a network namespace of its own, no state directory,
    // and nothing to be reached on -- and none of those three appears in the
    // configuration.
    let mut workspace = Workspace::new();
    build(
        &mut workspace,
        "name: gw\napps:\n  - name: once\n    description: A thing\n    \
         command: [/usr/bin/thing]\n    isolated: true\n",
    );

    let unit = workspace.read("etc/systemd/system/once.service");
    assert!(unit.contains("PrivateNetwork=yes"), "{unit}");
    assert!(unit.contains("RestrictAddressFamilies=none"), "{unit}");
    assert!(!unit.contains("StateDirectory"), "{unit}");
}

#[test]
fn two_services_are_two_units_and_two_steps() {
    let mut workspace = Workspace::new();
    let report = build(
        &mut workspace,
        "name: gw\napps:\n  - name: one\n    description: One\n    \
         command: [/usr/bin/one]\n    isolated: true\n  - name: two\n    description: Two\n    \
         command: [/usr/bin/two]\n    isolated: true\n",
    );
    let services: Vec<&String> = report
        .ran
        .iter()
        .filter(|summary| summary.starts_with("Install service unit: "))
        .collect();
    assert_eq!(
        services,
        [
            &"Install service unit: one".to_owned(),
            &"Install service unit: two".to_owned()
        ],
        "in the order the file lists them: {report:?}"
    );
    assert!(
        workspace
            .read("etc/systemd/system/one.service")
            .contains("/usr/bin/one")
    );
    assert!(
        workspace
            .read("etc/systemd/system/two.service")
            .contains("/usr/bin/two")
    );
}

#[test]
fn a_service_step_without_what_it_needs_is_refused() {
    use atomos_modulekit::{Module as _, Step};

    let mut workspace = Workspace::new();
    for missing in ["name", "command", "description"] {
        let mut step = Step::new("apps", "run something", atomos_modulekit::Limit::minutes(1))
            .with("name", "thing")
            .with("command", "/usr/bin/thing")
            .with("description", "A thing");
        step.inputs.remove(missing);

        let Err(error) = atomos_modules::apps::Apps.run(
            &step,
            &mut Build {
                image: workspace.rootfs(),
                sources: &base::nothing_to_read(),
                sandbox: &base::Nothing,
                written: &atomos_modulekit::Written::default(),
                images: &atomos_modulekit::images::NoImages,
                builds: &atomos_modulekit::builds::NoBuilds,
            },
        ) else {
            panic!("a step with no {missing} should be refused");
        };
        assert!(error.to_string().contains(missing), "{error}");
    }
}

// --- users -------------------------------------------------------------

#[test]
fn a_declared_user_becomes_an_account_with_its_keys_in_place() {
    // The small face of the account module: four things in the block, and an
    // account, a group, a home nobody else can read and a key file at the mode
    // OpenSSH insists on.
    //
    // The keys need an `ssh` block to be served by, because the check step
    // refuses a file that looks like it grants access and does not -- which is
    // the check doing its job, in a fixture.
    // Flush left, because it is a file rather than a line: the check step
    // reads columns and a fixture that is indented is a fixture about
    // indentation.
    let source = "\
name: gw
users:
  - name: ada
networks:
  - name: private
    role: provider
    vlan: 10
    address: 192.168.10.1/24
  - name: wan
    role: consumer
    address: dhcp
    public: true
dns:
  upstream: [9.9.9.9, 149.112.112.112]
ssh:
  reachable_from: [private]
  users:
    - name: ada
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop
";

    let mut workspace = Workspace::new();
    let report = build(&mut workspace, source);
    assert!(
        report.ran.contains(&"Create user account: ada".to_owned()),
        "{report:?}"
    );

    let passwd = workspace.read("etc/passwd");
    let account = passwd
        .lines()
        .find(|line| line.starts_with("ada:"))
        .unwrap_or_else(|| panic!("no account in:\n{passwd}"));
    let fields: Vec<&str> = account.split(':').collect();
    assert_eq!(fields[5], "/home/ada");
    assert_eq!(fields[6], "/bin/bash", "the shell the schema defaults to");

    assert!(
        workspace
            .read("etc/shadow")
            .lines()
            .any(|line| line == "ada:!:::::::"),
        "there is no password and nothing to age"
    );
    assert_eq!(workspace.mode("home/ada"), 0o700);
    assert_eq!(workspace.mode("home/ada/.ssh/authorized_keys"), 0o600);
    assert!(
        workspace
            .read("home/ada/.ssh/authorized_keys")
            .contains("ada@laptop")
    );
}

#[test]
fn a_declared_shell_is_the_shell_the_account_gets() {
    let mut workspace = Workspace::new();
    build(
        &mut workspace,
        "name: gw\nusers:\n  - name: ada\n    shell: /usr/sbin/nologin\n",
    );
    assert!(
        workspace
            .read("etc/passwd")
            .lines()
            .any(|line| line.starts_with("ada:") && line.ends_with(":/usr/sbin/nologin")),
        "the declared shell, not the default"
    );
}

#[test]
fn two_users_are_two_accounts_with_two_ids() {
    let mut workspace = Workspace::new();
    build(
        &mut workspace,
        "name: gw\nusers:\n  - name: ada\n  - name: grace\n",
    );

    let passwd = workspace.read("etc/passwd");
    let ids: Vec<&str> = passwd
        .lines()
        .filter(|line| line.starts_with("ada:") || line.starts_with("grace:"))
        .filter_map(|line| line.split(':').nth(2))
        .collect();
    // Each the one its name leads to (Q-125), whatever order they are in.
    assert_eq!(ids, ["36398", "47091"]);
}

#[test]
fn a_user_step_without_what_it_needs_is_refused() {
    use atomos_modulekit::{Module as _, Step};

    let mut workspace = Workspace::new();
    // An account's step without its name, its shell or its id, and a keys
    // step -- one that says no kind -- without its keys.
    for (missing, kind) in [
        ("name", Some("person")),
        ("shell", Some("person")),
        ("id", Some("person")),
        ("keys", None),
    ] {
        let mut step = Step::new(
            "users",
            "create the account ada",
            atomos_modulekit::Limit::minutes(1),
        )
        .with("name", "ada")
        .with("shell", "/bin/bash")
        .with("id", "36398");
        if let Some(kind) = kind {
            step = step.with("kind", kind);
        }
        step.inputs.remove(missing);

        let Err(error) = atomos_modules::users::Users.run(
            &step,
            &mut Build {
                image: workspace.rootfs(),
                sources: &base::nothing_to_read(),
                sandbox: &base::Nothing,
                written: &atomos_modulekit::Written::default(),
                images: &atomos_modulekit::images::NoImages,
                builds: &atomos_modulekit::builds::NoBuilds,
            },
        ) else {
            panic!("a step with no {missing} should be refused");
        };
        assert!(error.to_string().contains(missing), "{error}");
    }
}

#[test]
fn a_step_says_where_it_was_asked_for_and_its_key_does_not() {
    // §6: a step that fails names the line that asked for it. And moving a
    // block in the file is no reason to do its work again: the line goes with
    // the step and stays out of its key.
    let registry = atomos_modules::registry().expect("the standard library registers");
    let at_line = |blank_lines: usize| {
        let source = format!(
            "name: gw\n{}apps:\n  - name: metrics\n    description: A thing\n    \
             command: [/usr/bin/thing]\n    isolated: true\n",
            "\n".repeat(blank_lines)
        );
        plan::derive(&config(&source), &registry, &Auxiliary::new()).expect("a plan")
    };
    let (near, far) = (at_line(0), at_line(4));
    let service = |plan: &plan::Plan| {
        plan.steps
            .iter()
            .find(|planned| planned.module == "apps")
            .expect("the service is a step")
            .clone()
    };
    let (near, far) = (service(&near), service(&far));

    let declared = near.step.declared.as_ref().expect("a declared step");
    assert_eq!(
        (
            declared.field.as_str(),
            declared.at.line,
            declared.at.column
        ),
        ("apps", 3, 11)
    );
    assert_eq!(far.step.declared.as_ref().map(|d| d.at.line), Some(7));
    assert_eq!(near.key, far.key, "the same work, wherever it is written");

    // And what every image gets was asked for by nobody.
    let firewall = at_line(0)
        .steps
        .into_iter()
        .find(|planned| planned.module == "firewall")
        .expect("every image has a firewall");
    assert_eq!(firewall.step.declared, None);
}
