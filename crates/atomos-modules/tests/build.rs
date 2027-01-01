// SPDX-License-Identifier: Apache-2.0

//! A configuration, planned and run against a tree.
//!
//! The first end-to-end test of the build side: a YAML file becomes a plan,
//! the plan runs, and the tree afterwards is what the configuration asked for.
//! Level 2 — the file is there and says the right thing — with level 3 waiting
//! on a machine to run the live `hostname` against.

mod common;

use atomos_config::schema::Config;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::build::Build;
use atomos_modulekit::rootfs::Rootfs;

/// An image of its own per test.
///
/// Nothing is written to disk: the tree a module writes into is data, so a
/// test reads what the build produced out of the same structure the packer
/// would be handed.
struct Tree(Rootfs);

impl Tree {
    fn new() -> Self {
        Self(common::image())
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
}

/// The one machine `name` of a project that declares nothing else, its file
/// `source`.
fn machine_called(name: &str, source: &str) -> Config {
    atomos_config::recommended::alone(&format!("{name}.atomos.yaml"), name, source)
        .unwrap_or_else(|error| panic!("the fixture reads: {}", atomos_error::said(&error)))
}

/// `config` planned and run onto `workspace`.
fn build_onto(workspace: &mut Tree, config: &Config) -> atomos_engine::run::Report {
    let registry = atomos_modules::registry().expect("the standard library registers");
    let plan = plan::derive(config, &registry, &Auxiliary::new()).expect("a plan");
    run::run(
        &plan,
        &registry,
        workspace.rootfs(),
        &common::nothing_to_read(),
        &common::sandboxes::Nothing,
        &Cache::none(),
    )
    .expect("the build runs")
}

#[test]
fn a_configuration_becomes_a_tree() {
    let mut workspace = Tree::new();
    let report = build_onto(&mut workspace, &machine_called("gw01", ""));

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
    let mut workspace = Tree::new();
    build_onto(&mut workspace, &machine_called("gateway", ""));
    assert!(workspace.read("etc/hostname").ends_with("gateway\n"));
}

#[test]
fn a_system_file_says_where_it_came_from() {
    // Somebody finding this file on a running machine has to be able to tell
    // that editing it is pointless, and what to edit instead.
    let mut workspace = Tree::new();
    build_onto(&mut workspace, &common::alone(""));

    let written = workspace.read("etc/hosts");
    assert!(written.starts_with("# Written by atomos:"), "{written}");
    assert!(written.contains("hostname"), "{written}");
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
    let mut workspace = Tree::new();
    build_onto(&mut workspace, &common::alone(""));
    assert_eq!(workspace.read("etc/hostname"), "gw\n");
}

#[test]
fn a_system_file_has_the_one_mode_a_system_file_has() {
    // Not a default. Group-writable would mean somebody else can change it.
    let mut workspace = Tree::new();
    build_onto(&mut workspace, &common::alone(""));
    assert_eq!(workspace.mode("etc/hostname"), 0o644);
    assert_eq!(workspace.mode("etc/hosts"), 0o644, "however it was written");
}

#[test]
fn building_twice_gives_the_same_tree_or_is_refused() {
    // Nothing accumulates: a second run over the same tree writes the same
    // bytes rather than appending to what is there -- or, where a step makes
    // an account, is refused by the account module, which takes an account
    // already there for another's rather than merging the two (§12b): the
    // time service's, which every machine that serves no time is given
    // (decision 0207). Every build starts from the base image's layers.
    let mut workspace = Tree::new();
    build_onto(&mut workspace, &common::alone(""));
    let (hostname, passwd) = (workspace.read("etc/hostname"), workspace.read("etc/passwd"));
    let config = common::alone("");
    let registry = atomos_modules::registry().expect("the standard library registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let refused = run::run(
        &plan,
        &registry,
        workspace.rootfs(),
        &common::nothing_to_read(),
        &common::sandboxes::Nothing,
        &Cache::none(),
    )
    .expect_err("an account is never made twice");
    let said = format!("{refused:?}");
    assert!(
        said.contains("the image already has an account called") && said.contains("atomos-time"),
        "{said}"
    );
    assert_eq!(workspace.read("etc/hostname"), hostname);
    assert_eq!(workspace.read("etc/passwd"), passwd, "nothing appended");
}

#[test]
fn the_standard_library_has_an_order_that_can_be_satisfied() {
    // Every module comes after what it named, and a declaration naming
    // something absent would make every build fail at the plan. Checked as the
    // property rather than as a list, because a list has to be edited every
    // time a module is added and says nothing more.
    let registry = atomos_modules::registry().expect("registers");
    let modules: Vec<&dyn atomos_modulekit::module::Module> = registry.ordered().collect();
    let order: Vec<atomos_modulekit::module::ModuleId> =
        modules.iter().map(|module| module.id()).collect();

    // What it needs on its machine comes before it, as what it names in its
    // `after` list does.
    for module in &modules {
        for predecessor in module.after().iter().chain(module.same_machine()) {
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
    assert!(order.contains(&atomos_modules::systemfile::ID), "{order:?}");
}

#[test]
fn every_program_runs_before_any_step_that_only_writes_files() {
    // Q-106: the order is worked out from what each step reads and writes. A
    // step that runs a program could write any file, so every one comes
    // before every step that writes files -- the configuration's word is the
    // last -- and the cheap steps an operator edits most end up at the end,
    // where editing one runs nothing expensive again.
    let (config, sources) = common::assembled("office/gw01.atomos.yaml");
    let registry = atomos_modules::registry().expect("registers");
    let asked = common::answers(
        &config,
        &registry,
        &atomos_modulekit::material::Generated::default(),
    )
    .expect("its steps");
    let auxiliary = asked
        .gather(&registry, &sources, None)
        .expect("what the steps read");
    let derived = || {
        asked
            .derive(&registry, &auxiliary)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let plan = derived();
    let steps: Vec<(&str, &str, bool)> = plan
        .steps
        .iter()
        .map(|planned| {
            (
                planned.module.word(),
                planned.step.summary.as_str(),
                planned.step.write_set() == &atomos_modulekit::effects::Places::Everything,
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
    let plan = plan::derive(&common::alone(""), &registry, &Auxiliary::new()).expect("a plan");
    assert_eq!(
        plan::steps_of(&plan, atomos_modules::systemfile::ID),
        Vec::<&atomos_engine::plan::Planned>::new()
    );
    assert_eq!(
        plan::steps_of(&plan, atomos_modules::account::ID),
        Vec::<&atomos_engine::plan::Planned>::new()
    );
    // What a configuration with nothing in it still asks for: the four
    // settings every machine has, each defaulted and each from its own module,
    // plus the hardening no configuration asks for and every image gets --
    // the one loader of the enforced profiles among it, as every machine
    // runs the waiter of the clock synchronised (D-20261230-0038-3) and the
    // status agent (decision 0302) enforced.
    assert_eq!(
        plan.len(),
        27,
        "the root laid, hostname, identity, the kernel, keyboard, locale, \
         timezone, hardening, the loader of the enforced profiles, the firewall, the clock, the journal, the manual pages, the \
         system bus, the machine's OpenSSL configuration, compressed memory, the layers' \
         slices, the made-up accounts' names, the disks' health, the power service, a new \
         version's boots counted, atomos Setup: its install program's libraries and its \
         target, the way to sleep and back held in memory, as a machine that provides \
         nothing may sleep, the machine's status: atomos-node's libraries and its agent, \
         and the roots trusted with atomos's own store"
    );
}

// --- what is refused ---------------------------------------------------

#[test]
fn the_base_module_has_no_legacy_part() {
    // Nothing produces a step of its own: modules write their files through
    // `systemfile::install`. It has no legacy part, so a step naming it
    // reaches no module: the build refuses it rather than do nothing quietly,
    // which would leave a plan and a module that disagree undiscovered (§6a).
    use atomos_modulekit::module::Module as _;

    assert!(
        atomos_modules::systemfile::SystemFileModule
            .legacy()
            .is_none()
    );
}

/// Requirement: a unit in an image is the unit builder's typed record
/// rendered, so the system-file writer refuses every directory systemd reads
/// units from (archreview-r3). Technique: equivalence partitioning over the
/// directories of the system's manager and of a person's, a directory itself
/// and a path below it, written with its leading slash and without, with a
/// path beside one -- `/etc/systemd/system.conf.d`
/// -- that is no unit directory and is written, through each of the
/// writer's ways: a file, a value, a link and a link in another's place --
/// a link there enables a file kept elsewhere as a unit. Oracle:
/// systemd.unit(5)'s unit search path, as
/// `atomos_objects::UNIT_DIRECTORIES` lists it, and its "Unit File
/// Load Path": a link in it is loaded as the unit it points at.
#[test]
fn the_system_file_writer_refuses_the_directories_systemd_reads_units_from() {
    use atomos_modules::systemfile::{
        SystemFile, SystemLink, install, install_value, link, replace,
    };
    let file = |path: &str| SystemFile {
        path: path.to_owned(),
        contents: "[Service]\nExecStart=/bin/true\n".to_owned(),
        because: "a test".to_owned(),
    };
    let linked = |path: &str| SystemLink {
        path: path.to_owned(),
        target: "/usr/lib/atomos/thing.service".to_owned(),
        because: "a test".to_owned(),
    };
    for directory in atomos_objects::UNIT_DIRECTORIES
        .iter()
        .chain(atomos_objects::GENERATOR_DIRECTORIES)
        .chain(atomos_objects::PRESET_DIRECTORIES)
        .chain(atomos_objects::SHUTDOWN_AND_SLEEP_DIRECTORIES)
    {
        for path in [
            (*directory).to_owned(),
            format!("{directory}/thing.service"),
            format!("{directory}/thing.service.d/10-thing.conf"),
            format!("{}/thing.service", directory.trim_start_matches('/')),
        ] {
            for way in [install, install_value] {
                let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
                let said =
                    atomos_error::said(&way(&mut rootfs, &file(&path)).expect_err("refused"));
                assert!(
                    said.contains(&path) && said.contains("written by the unit builder alone"),
                    "{said}"
                );
                assert!(rootfs.changes().is_empty(), "{path}");
            }
            for way in [link, replace] {
                let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
                let said =
                    atomos_error::said(&way(&mut rootfs, &linked(&path)).expect_err("refused"));
                assert!(
                    said.contains(&path) && said.contains("written by the unit builder alone"),
                    "{said}"
                );
                assert!(rootfs.changes().is_empty(), "{path}");
            }
        }
    }
    for path in [
        "/etc/systemd/system.conf.d/90-thing.conf",
        "/etc/systemd/systemx/thing.service",
    ] {
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        install(&mut rootfs, &file(path)).expect("written");
        assert!(rootfs.exists(path), "{path}");
        for way in [link, replace] {
            let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
            way(&mut rootfs, &linked(path)).expect("linked");
            assert!(rootfs.exists(path), "{path}");
        }
    }
}

/// Verifies: REQ-RESOURCE-81. Technique: partition and fault-injection --
/// a whole file into a place another kind keeps, a line no line of the
/// vocabulary is, and a file where the tree already holds a directory.
/// Oracle: Q-099 (a place's content has its own kind), the vocabulary's
/// one reader of a line, and the tree's one rule of what a path holds:
/// each refused in the name of the module that declared it.
#[test]
fn a_whole_system_file_is_refused_where_its_kind_does_not_go() {
    use atomos_modules::systemfile::{ID, lay, whole};
    let declared = |path: &str, contents: &str| whole(ID, path, contents, "a test", false);
    let mut rootfs = Rootfs::new();
    let kept = declared("/etc/sysctl.d/90-mine.conf", "vm.swappiness = 10\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = atomos_error::said(&lay(&mut rootfs, ID, &kept).expect_err("a place sysctl keeps"));
    assert!(
        said.contains("which another kind keeps: declare it as a resource of the kind sysctl"),
        "{said}"
    );
    let unsaid = declared("/etc/motd", "a bell \u{7}\n").expect_err("no line");
    assert!(
        atomos_error::said(&unsaid).contains("control character"),
        "{}",
        atomos_error::said(&unsaid)
    );
    let below = declared("/srv/site/index.html", "<p>hello</p>\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    lay(&mut rootfs, ID, &below).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let over = declared("/srv/site", "a file where a directory is\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = atomos_error::said(&lay(&mut rootfs, ID, &over).expect_err("a directory there"));
    assert!(said.contains("writing /srv/site"), "{said}");
}

/// Verifies: REQ-RESOURCE-52. Technique: partition -- each directory the
/// kernel is set by at boot, its path and a path below it, with and
/// without the leading slash, and the files a package links into them
/// (`/etc/sysctl.conf`, `/etc/modules`), through each of the writer's ways;
/// and beside them (`/etc/sysctl.dx`, `/etc/modulesx`) written. Oracle:
/// sysctl.d(5), modules-load.d(5) and modprobe.d(5)'s search paths, as
/// `KernelDirectory::searched` lists them: a file or a link there is read
/// as kernel settings, which the tree holds to the kernel's realisers
/// alone (the primitivesplan study §2.10, review B1).
#[test]
fn the_system_file_writer_refuses_the_directories_the_kernel_is_set_by() {
    use atomos_modules::systemfile::{
        SystemFile, SystemLink, install, install_value, link, replace,
    };
    use atomos_objects::KernelDirectory;
    let file = |path: &str| SystemFile {
        path: path.to_owned(),
        contents: "kernel.sysrq = 1\n".to_owned(),
        because: "a test".to_owned(),
    };
    let linked = |path: &str| SystemLink {
        path: path.to_owned(),
        target: "/dev/null".to_owned(),
        because: "a test".to_owned(),
    };
    let refuses = |said: &str, path: &str| {
        assert!(
            said.contains(&format!(
                "{path:?} lies in or above a directory the kernel is set by"
            )) && said.contains("written by the kernel's realisers alone"),
            "{said}"
        );
    };
    for directory in KernelDirectory::EVERY {
        let below = directory.searched().iter().flat_map(|searched| {
            [
                format!("{searched}/99-mine.conf"),
                format!("{}/99-mine.conf", searched.trim_start_matches('/')),
            ]
        });
        let whole = directory
            .searched()
            .iter()
            .chain(directory.linked_in())
            .map(|searched| (*searched).to_owned());
        for path in whole.chain(below) {
            for way in [install, install_value] {
                let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
                let said =
                    atomos_error::said(&way(&mut rootfs, &file(&path)).expect_err("refused"));
                refuses(&said, &path);
                assert!(rootfs.changes().is_empty(), "{path}");
            }
            for way in [link, replace] {
                let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
                let said =
                    atomos_error::said(&way(&mut rootfs, &linked(&path)).expect_err("refused"));
                refuses(&said, &path);
                assert!(rootfs.changes().is_empty(), "{path}");
            }
        }
    }
    for path in [
        "/etc/sysctl.conf.d/thing.conf",
        "/etc/sysctl.dx/thing.conf",
        "/etc/modulesx",
    ] {
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        install(&mut rootfs, &file(path)).expect("written");
        assert!(rootfs.exists(path), "{path}");
    }
}

/// Verifies: REQ-RESOURCE-51. Technique: partition -- a file written, a
/// value the vocabulary refuses (a key, a value, a module's name, its
/// options, a file's name, its reason), the realisers' refusal, and a
/// path the tree refuses -- each naming the module that asked. Oracle:
/// specification (the one writer of `sysctl.d`, `modules-load.d` and
/// `modprobe.d`, its errors the asking module's).
#[test]
fn the_kernel_s_settings_are_written_by_their_realiser_and_refused_in_the_asker_s_name() {
    use atomos_composition::ResourceKind;
    use atomos_modulekit::{module::ModuleId, rootfs::Owner};
    use atomos_modules::systemfile::{install_kernel, loaded, options, parameter};
    const ASKER: ModuleId = ModuleId::new("asker");

    let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
    install_kernel(
        &mut rootfs,
        ASKER,
        (ResourceKind::Sysctl, "50-mine"),
        "a test",
        &[
            parameter(ASKER, "vm/swappiness", "10").expect("a parameter"),
            parameter(ASKER, "kernel.sysrq", "0").expect("a parameter"),
        ],
    )
    .expect("written");
    let entry = rootfs.entry("/etc/sysctl.d/50-mine.conf").expect("written");
    assert_eq!((entry.mode, entry.owner), (0o644, Owner::ROOT));
    assert_eq!(
        String::from_utf8_lossy(rootfs.read("/etc/sysctl.d/50-mine.conf").expect("a file")),
        format!(
            "{}kernel.sysrq = 0\nvm.swappiness = 10\n",
            atomos_composition::header("a test")
        )
    );
    let refused = |result: Result<
        atomos_composition::Resource,
        atomos_modulekit::module::Error,
    >| { result.expect_err("refused").to_string() };
    for (said, what) in [
        (
            refused(parameter(ASKER, "-kernel.sysrq", "0")),
            "a kernel parameter's key \"-kernel.sysrq\"",
        ),
        (
            refused(parameter(ASKER, "kernel.sysrq", "0\n1")),
            "a kernel parameter's value",
        ),
        (
            refused(loaded(ASKER, "zfs.ko")),
            "a kernel module's name \"zfs.ko\"",
        ),
        (
            refused(options(ASKER, "zfs", "a=1\\")),
            "a kernel module's options",
        ),
    ] {
        assert!(
            said.contains("asker") && said.contains(&format!("{what} is refused")),
            "{said}"
        );
    }
    let zfs = loaded(ASKER, "zfs").expect("a module");
    for ((name, because), what) in [
        (("../mine", "a test"), "the file's name"),
        (("mine", "a\ntest"), "the file's reason"),
    ] {
        let said = install_kernel(
            &mut rootfs,
            ASKER,
            (ResourceKind::KernelModule, name),
            because,
            std::slice::from_ref(&zfs),
        )
        .expect_err("refused")
        .to_string();
        assert!(said.contains(&format!("{what} is refused")), "{said}");
    }
    let said = install_kernel(
        &mut rootfs,
        ASKER,
        (ResourceKind::Sysctl, "mine"),
        "a test",
        std::slice::from_ref(&zfs),
    )
    .expect_err("refused")
    .to_string();
    assert!(
        said.contains("asker") && said.contains("is no resource of the kind sysctl, the set's"),
        "{said}"
    );
    rootfs
        .directory("/etc/modules-load.d/mine.conf", 0o755, Owner::ROOT)
        .expect("a directory where the file goes");
    let said = install_kernel(
        &mut rootfs,
        ASKER,
        (ResourceKind::KernelModule, "mine"),
        "a test",
        &[zfs],
    )
    .expect_err("refused");
    assert!(
        said.to_string()
            .contains("writing /etc/modules-load.d/mine.conf"),
        "{}",
        atomos_error::said(&said)
    );
}

/// Verifies: REQ-RESOURCE-51. Technique: partition -- one instance's
/// load and options of a module, one set. Oracle: specification
/// (modules-load.d(5), modprobe.d(5): what loads a module and what it is
/// given are two readers' files; decision 0275 as amended 2026-12-28: an
/// instance's set realised together).
#[test]
fn a_module_s_load_and_options_are_its_instance_s_two_files() {
    use atomos_composition::ResourceKind;
    use atomos_modulekit::module::ModuleId;
    use atomos_modules::systemfile::{install_kernel, loaded, options};
    const ASKER: ModuleId = ModuleId::new("asker");

    let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
    install_kernel(
        &mut rootfs,
        ASKER,
        (ResourceKind::KernelModule, "both"),
        "a test",
        &[
            options(ASKER, "zfs", "zfs_bclone_enabled=0").expect("options"),
            loaded(ASKER, "zfs").expect("a module"),
        ],
    )
    .expect("written");
    for (path, line) in [
        ("/etc/modules-load.d/both.conf", "zfs"),
        (
            "/etc/modprobe.d/both.conf",
            "options zfs zfs_bclone_enabled=0",
        ),
    ] {
        assert_eq!(
            String::from_utf8_lossy(rootfs.read(path).expect("a file")),
            format!("{}{line}\n", atomos_composition::header("a test")),
            "{path}"
        );
    }
}

/// Requirement: archreview-r16 R16-5 (review finding 6) -- a link put in
/// the place of what is there is refused in or above systemd's directories
/// before anything is taken away: `/usr/local/lib/systemd` as a link would
/// decide where systemd reads units from. Technique: error guessing, the
/// one writer that takes away before it writes. Oracle: the tree as it was.
#[test]
fn a_link_in_the_place_of_a_directory_above_systemd_s_is_refused_before_it_is_taken() {
    let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
    rootfs
        .directory(
            "/usr/local/lib/systemd",
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory, which is no unit");
    let before = rootfs.entries().clone();
    let error = atomos_modules::systemfile::replace(
        &mut rootfs,
        &atomos_modules::systemfile::SystemLink {
            path: "/usr/local/lib/systemd".to_owned(),
            target: "/srv/units".to_owned(),
            because: "a test".to_owned(),
        },
    )
    .expect_err("refused");
    let said = atomos_error::said(&error);
    assert!(
        said.contains("linking /usr/local/lib/systemd")
            && said.contains("written by the unit builder alone"),
        "{said}"
    );
    assert_eq!(rootfs.entries(), &before, "nothing was taken away");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_link_the_tree_refuses_says_which_link() {
    // `/etc` as a file, where the link would go below it: refused, named.
    let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
    rootfs
        .undergo(
            &[],
            vec![(
                "etc".to_owned(),
                atomos_modulekit::rootfs::Entry::file("not a directory", 0o644),
            )],
        )
        .expect("laid as a package lays it");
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
        "{}",
        atomos_error::said(&error)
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
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut workspace = Tree::new();
    let module = atomos_modules::hostname::Hostname;
    let Err(error) = module.run(
        &Step::new(
            atomos_modules::hostname::ID,
            "call the machine something",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        &mut Build {
            image: workspace.rootfs(),
            sources: &common::nothing_to_read(),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a step with no hostname in it should be refused");
    };
    assert!(
        error.to_string().contains("the planner does not produce"),
        "{}",
        atomos_error::said(&error)
    );
}

/// What `module` makes of `step` alone, in `image`.
fn run_alone(
    module: &dyn atomos_modulekit::module::Legacy,
    step: &atomos_modulekit::step::Step,
    image: &mut Rootfs,
) -> Result<(), atomos_modulekit::module::Error> {
    module.run(
        step,
        &mut Build {
            image,
            sources: &common::nothing_to_read(),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    )
}

#[test]
fn a_step_any_module_is_given_without_what_it_needs_is_refused() {
    use atomos_modulekit::step::Step;

    let modules: Vec<(&str, Box<dyn atomos_modulekit::module::Legacy>)> = vec![
        ("files", Box::new(atomos_modules::files::Files)),
        ("backup", Box::new(atomos_modules::backup::Backup)),
        ("identity", Box::new(atomos_modules::identity::Identity)),
        ("dyndns", Box::new(atomos_modules::dyndns::Dyndns)),
        ("telemetry", Box::new(atomos_modules::telemetry::Telemetry)),
        ("journal", Box::new(atomos_modules::journal::Journal)),
        ("wireguard", Box::new(atomos_modules::wireguard::WireGuard)),
        ("desktop", Box::new(atomos_modules::desktop::Desktop)),
        ("media", Box::new(atomos_modules::media::Media)),
    ];
    let mut workspace = Tree::new();
    for (id, module) in &modules {
        let step = Step::new(
            atomos_modulekit::module::ModuleId::new(id),
            "do the thing",
            atomos_modulekit::limit::Limit::minutes(1),
        );
        let Err(error) = run_alone(module.as_ref(), &step, workspace.rootfs()) else {
            panic!("{id} took a step with nothing in it");
        };
        assert!(
            error.to_string().contains(id),
            "{}",
            atomos_error::said(&error)
        );
        // Each says the planner never writes such a step: two in words of
        // their own.
        let said = match *id {
            "journal" => "which the planner always gives it",
            "wireguard" => "which is what the planner produces where there are none",
            _ => "which the planner does not",
        };
        assert!(
            error.to_string().contains(said),
            "{}",
            atomos_error::said(&error)
        );
    }
    // What a step needs past its first input: identity's target after its
    // name and release, wireguard's wires after its tunnels, the journal's
    // days as a number, and the desktop's programs after its person.
    let partly = |id: &'static str| {
        Step::new(
            atomos_modulekit::module::ModuleId::new(id),
            "do the thing",
            atomos_modulekit::limit::Limit::minutes(1),
        )
    };
    for (module, step, missing) in [
        (
            &atomos_modules::identity::Identity as &dyn atomos_modulekit::module::Legacy,
            partly("identity")
                .with("name", "gw")
                .with("version", "0.1.0"),
            "no target",
        ),
        (
            &atomos_modules::wireguard::WireGuard,
            partly("wireguard").with("tunnels", ""),
            "no wires to answer on",
        ),
        (
            &atomos_modules::journal::Journal,
            partly("journal")
                .with("keep", "a fortnight")
                .with("pool", "")
                .with("keeper", "steered"),
            "no number of days kept",
        ),
        (
            &atomos_modules::desktop::Desktop,
            partly("desktop").with("person", "ada"),
            "no programs",
        ),
    ] {
        let Err(error) = run_alone(module, &step, workspace.rootfs()) else {
            panic!("a step with {missing} taken");
        };
        assert!(
            error
                .to_string()
                .contains(&format!("a step with {missing} in it")),
            "{}",
            atomos_error::said(&error)
        );
    }
    // A backup whose hub's key no build read from beside the project:
    // refused before anything is written (Q-454).
    let step = backup_step("ssh-ed25519 AAAA")
        .with("pools", "data")
        .with("datasets:data", "srv /srv pool")
        .with("key:data", "atomos-pool-key-data.service");
    let Err(error) = run_alone(&atomos_modules::backup::Backup, &step, workspace.rootfs()) else {
        panic!("a key no build read taken");
    };
    assert!(
        error
            .to_string()
            .contains("is not one the build read from beside the project"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_desktop_step_naming_a_program_atomos_does_not_have_is_refused() {
    // Requirement: a desktop step naming a program the table does not have
    // is refused before anything is laid (roadmap M22.298). Technique: error
    // guessing. Oracle: the table of programs.
    let mut workspace = Tree::new();
    let step = atomos_modulekit::step::Step::new(
        atomos_modulekit::module::ModuleId::new("desktop"),
        "do the thing",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("person", "ada")
    .with("programs", "atomos-system-settings atomos-solitaire");
    let Err(error) = run_alone(&atomos_modules::desktop::Desktop, &step, workspace.rootfs()) else {
        panic!("a program the table does not have taken");
    };
    assert!(
        error
            .to_string()
            .contains("a step naming atomos-solitaire, no program of atomos's"),
        "{}",
        atomos_error::said(&error)
    );
}

/// A backup step of a machine its hub pulls, the hub's keys `key`, as the
/// planner writes one but for its pools.
fn backup_step(key: &str) -> atomos_modulekit::step::Step {
    let step = atomos_modulekit::step::Step::new(
        atomos_modules::backup::ID,
        "snapshot the pools",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("machine", "gw")
    .with("every", "1")
    .with("keep", "90")
    .with("hub", "10.9.0.2")
    .with("hub_key", key)
    .with("hub_host_key", key)
    .with("signer", key)
    .with("deposit", key);
    atomos_modules::systemd::Keyed::default().carry(step)
}

/// An OpenSSH public key, as the build reads one from beside the project.
const PUBLIC: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

#[test]
fn a_step_installs_what_it_declared_and_nothing_where_it_declared_nothing() {
    // `apt::Request::declared`, and no input that says it again: the
    // keyring's step, which reads nothing else, hands dpkg what it
    // declared, and nothing where it declared nothing.
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let keyring = || {
        Step::new(
            atomos_modules::keyring::ID,
            "do the thing",
            atomos_modulekit::limit::Limit::minutes(1),
        )
    };
    for (step, installed) in [
        (keyring(), Vec::new()),
        (
            atomos_modules::apt::installing(keyring(), ["libssl3t64"]),
            vec!["libssl3t64".to_owned()],
        ),
    ] {
        let sandbox = common::sandboxes::Recording::default();
        atomos_modules::keyring::Keyring
            .run(
                &step,
                &mut Build {
                    image: Tree::new().rootfs(),
                    sources: &common::nothing_to_read(),
                    sandbox: &sandbox,
                    written: &atomos_modulekit::written::Written::default(),
                },
            )
            .expect("what it declared installed");
        assert_eq!(sandbox.installed(), installed);
    }
}

#[test]
fn a_backup_step_whose_pool_s_datasets_are_not_the_planner_s_is_refused() {
    let mut workspace = Tree::new();
    // A pool's datasets said without where each is mounted, without the key
    // that opens it, and as none: refused before anything is installed.
    for listed in ["srv /srv pool\nnowhere", "srv /srv", "srv /srv other", ""] {
        let step = backup_step(PUBLIC)
            .with("pools", "data")
            .with("datasets:data", listed);
        let Err(error) = run_alone(&atomos_modules::backup::Backup, &step, workspace.rootfs())
        else {
            panic!("a pool's datasets taken as {listed:?}");
        };
        assert!(
            error
                .to_string()
                .contains("the pool data's datasets said as"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_pool_s_backup_unit_that_cannot_be_written_stops_the_step_and_says_which() {
    // Where the pool's unit would go is taken by a directory: the step stops
    // there, naming it, rather than leaving a backup with no unit.
    let mut workspace = Tree::new();
    let taken = "/etc/systemd/system/atomos-backup-snapshot-data.service";
    workspace
        .rootfs()
        .directory(taken, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
        .expect("a directory in the way");
    let step = backup_step(PUBLIC)
        .with("pools", "data")
        .with("datasets:data", "srv /srv pool")
        .with("key:data", "atomos-pool-key-data.service");
    let Err(error) = run_alone(&atomos_modules::backup::Backup, &step, workspace.rootfs()) else {
        panic!("a unit written over a directory");
    };
    assert!(
        error
            .to_string()
            .contains("atomos-backup-snapshot-data.service"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_module_that_fails_says_which_step_of_how_many() {
    // A build that says only "failed" leaves a person counting steps by hand.
    let registry = atomos_modules::registry().expect("registers");
    let plan = plan::derive(&common::alone(""), &registry, &Auxiliary::new()).expect("a plan");

    // A tree the step cannot write into, so it fails for a reason the module
    // reports rather than one the test invents: `/etc` as a symbolic link,
    // which is what a package would have to ship for a module to be
    // redirected -- and is refused rather than followed.
    let mut blocked = Rootfs::new();
    blocked
        .undergo(
            &[],
            vec![(
                "etc".to_owned(),
                atomos_modulekit::rootfs::Entry::symlink("usr/etc"),
            )],
        )
        .expect("laid as a package lays it");
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut blocked,
        &common::nothing_to_read(),
        &common::sandboxes::Nothing,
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
    use atomos_modulekit::registry::Registry;

    let mut workspace = Tree::new();
    let plan = plan::derive(
        &common::alone(""),
        &atomos_modules::registry().expect("registers"),
        &Auxiliary::new(),
    )
    .expect("a plan");

    let Err(error) = run::run(
        &plan,
        &Registry::new(Vec::new(), |_| {
            atomos_modulekit::registry::Derived::new([1; 32], false)
        })
        .expect("no modules is a registry"),
        workspace.rootfs(),
        &common::nothing_to_read(),
        &common::sandboxes::Nothing,
        &Cache::none(),
    ) else {
        panic!("an empty registry cannot run a plan");
    };
    let first = plan.steps.first().expect("a step").module;
    let rendered = error.to_string();
    assert!(rendered.contains(first.word()), "{rendered}");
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
    assert!(!registry.is_empty());

    let mut epochs: Vec<([u8; 32], &str)> = Vec::new();
    for (module, derived) in registry.derived() {
        let id = module.id();
        assert!(
            derived.epoch != [0; 32],
            "{id} has no cache epoch; zero reads as one that was never set"
        );
        // A name a YAML key could be: kebab-case, by the type itself
        // (`ModuleId::new`).
        epochs.push((derived.epoch, id.word()));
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
    // and the registry answers for every module, because the engine asks for
    // every one.
    let registry = atomos_modules::registry().expect("registers");
    let installing: Vec<&str> = registry
        .derived()
        .filter(|(_, derived)| derived.installs)
        .map(|(module, _)| module.id().word())
        .collect();
    for installs in ["apt", "packages", "kernel"] {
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

#[test]
fn a_declared_user_becomes_an_account_with_its_keys_in_place() {
    // The small face of the account module: four things in the block, and an
    // account, a group, a home nobody else can read and a key file of root's
    // that OpenSSH reads as the account.
    //
    // The keys need an `ssh` block to be served by, because the check step
    // refuses a file that looks like it grants access and does not -- which is
    // the check doing its job, in a fixture.
    // Flush left, because it is a file rather than a line: the check step
    // reads columns and a fixture that is indented is a fixture about
    // indentation.
    let project = "\
domain: home.arpa
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 10
  - name: wan
    internet: exposed
";
    let source = "\
vault:
  unlock: passphrase
users:
  - name: ada
    service: false
networks:
  - network: private
    role: provider
  - network: wan
dns:
  upstream: [9.9.9.9, 149.112.112.112]
ssh:
  reachable_from: [private]
  users:
    - user: ada
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop
";

    let mut workspace = Tree::new();
    let report = build_onto(&mut workspace, &common::on(project, source));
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
    // The keys in root's file for the account, which sshd reads as it.
    assert_eq!(workspace.mode("etc/atomos/ssh/ada"), 0o640);
    assert!(workspace.read("etc/atomos/ssh/ada").contains("ada@laptop"));
    assert!(
        workspace.0.entry("/home/ada/.ssh").is_none(),
        "nothing of the keys in the home"
    );
}

#[test]
fn a_declared_shell_is_the_shell_the_account_gets() {
    let mut workspace = Tree::new();
    build_onto(
        &mut workspace,
        &common::alone("users:\n  - name: ada\n    service: false\n    shell: /usr/sbin/nologin\n"),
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
    let mut workspace = Tree::new();
    build_onto(
        &mut workspace,
        &common::alone(
            "users:\n  - name: ada\n    service: false\n  - name: grace\n    service: false\n",
        ),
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
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut workspace = Tree::new();
    // An account's step without its name, its shell or its id, and a keys
    // step -- one that says no kind -- without its keys.
    for (missing, kind) in [
        ("name", Some("person")),
        ("shell", Some("person")),
        ("id", Some("person")),
        ("keys", None),
    ] {
        let mut step = Step::new(
            atomos_modules::users::ID,
            "create the account ada",
            atomos_modulekit::limit::Limit::minutes(1),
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
                sources: &common::nothing_to_read(),
                sandbox: &common::sandboxes::Nothing,
                written: &atomos_modulekit::written::Written::default(),
            },
        ) else {
            panic!("a step with no {missing} should be refused");
        };
        assert!(
            error.to_string().contains(missing),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_step_says_where_it_was_asked_for_and_its_key_does_not() {
    // §6: a step that fails names the line that asked for it. And moving a
    // block in the file is no reason to do its work again: the line goes with
    // the step and stays out of its key.
    let registry = atomos_modules::registry().expect("the standard library registers");
    let at_line = |blank_lines: usize| {
        let source = format!("{}sleep: never\n", "\n".repeat(blank_lines));
        plan::derive(&common::alone(&source), &registry, &Auxiliary::new()).expect("a plan")
    };
    let (near, far) = (at_line(0), at_line(4));
    let asked = |plan: &plan::Plan| {
        plan.steps
            .iter()
            .find(|planned| {
                planned.module == atomos_modules::sleep::ID && planned.step.declared.is_some()
            })
            .expect("never sleeping is a step")
            .clone()
    };
    let (near, far) = (asked(&near), asked(&far));

    let declared = near.step.declared.as_ref().expect("a declared step");
    assert_eq!(
        (
            declared.field.as_str(),
            declared.at.line,
            declared.at.column
        ),
        ("sleep", 1, 8)
    );
    assert_eq!(far.step.declared.as_ref().map(|d| d.at.line), Some(5));
    assert_eq!(near.key, far.key, "the same work, wherever it is written");

    // And what every image gets was asked for by nobody.
    let firewall = at_line(0)
        .steps
        .into_iter()
        .find(|planned| planned.module == atomos_modules::firewall::ID)
        .expect("every image has a firewall");
    assert_eq!(firewall.step.declared, None);
}

#[test]
fn a_receiver_s_key_table_that_cannot_be_written_stops_the_step_and_says_which() {
    // A machine pushed to (decision 0098), its vault opened at boot: where
    // the keyring's table that gives the receiver its key would go is
    // taken by a directory, and the step stops there rather than leave a
    // receiver with no key.
    use atomos_modulekit::module::Legacy as _;

    // On the network it provides, which the receiver answers on, its vault
    // opened at boot: the receiver's key is what it opens for once the
    // project admits an administrator.
    let mut config = common::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
        "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
    );
    config.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        at: atomos_config::error::Location { line: 9, column: 9 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
        standing: None,
    });
    // The network versions are pushed from, as the machine's file writes it.
    config.updates =
        atomos_config::project::image("gw.atomos.yaml", "updates: { reachable_from: [lan] }\n")
            .expect("it reads")
            .updates;
    let steps = atomos_modules::updates::Updates
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect("its step");
    // The table's place taken: the step stops there, naming it.
    let mut workspace = Tree::new();
    workspace
        .rootfs()
        .directory(
            &atomos_config::schema::update::receiver_table(),
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory in the way");
    let Err(error) = run_alone(
        &atomos_modules::updates::Updates,
        &steps[0],
        workspace.rootfs(),
    ) else {
        panic!("a table written over a directory");
    };
    assert!(
        atomos_error::said(&error).contains("the table of the receiver's key"),
        "{}",
        atomos_error::said(&error)
    );
    // And an account of the receiver's name the image has already: never
    // taken for the receiver's own.
    let mut workspace = Tree::new();
    let mut passwd = workspace
        .rootfs()
        .read("/etc/passwd")
        .expect("the image's accounts")
        .to_vec();
    passwd.extend_from_slice(b"atomos-receive:x:999:999::/nonexistent:/usr/sbin/nologin\n");
    workspace
        .rootfs()
        .write("/etc/passwd", &passwd, 0o644)
        .expect("an account of that name");
    let Err(error) = run_alone(
        &atomos_modules::updates::Updates,
        &steps[0],
        workspace.rootfs(),
    ) else {
        panic!("a second account of the receiver's name");
    };
    assert!(
        atomos_error::said(&error).contains("already has an account called \"atomos-receive\""),
        "{}",
        atomos_error::said(&error)
    );
    // A machine pushed to without a vault: no receiver, so neither its
    // account nor its table (decision 0098).
    config.vault = None;
    let steps = atomos_modules::updates::Updates
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect("its step");
    let mut workspace = Tree::new();
    run_alone(
        &atomos_modules::updates::Updates,
        &steps[0],
        workspace.rootfs(),
    )
    .expect("the updater without its receiver");
    assert!(
        !workspace
            .rootfs()
            .exists(&atomos_config::schema::update::receiver_table())
    );
}

/// Verifies: REQ-UPDATE-103. Technique: error guessing, the step's input
/// taken away. Oracle: the error the step stops with, and nothing installed.
///
/// The step that writes the updater's units says how many days the
/// velocity brake's ledger is kept (decision 0160): one that says none
/// stops, rather than install a keeper with no period.
#[test]
fn a_units_step_that_says_no_days_to_keep_the_brake_s_ledger_for_stops() {
    use atomos_modulekit::module::Legacy as _;

    let mut config = common::on("domain: home.arpa\n", "");
    config.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        at: atomos_config::error::Location { line: 9, column: 9 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
        standing: None,
    });
    let steps = atomos_modules::updates::Updates
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect("its steps");
    let mut units = steps
        .into_iter()
        .find(|step| step.inputs.contains_key("versions"))
        .expect("the step that writes the units");
    assert_eq!(
        units.inputs.get("evidence"),
        Some(&config.retention.security_evidence.days.to_string()),
        "the security evidence's period"
    );
    units.inputs.remove("evidence");
    let mut workspace = Tree::new();
    let Err(error) = run_alone(
        &atomos_modules::updates::Updates,
        &units,
        workspace.rootfs(),
    ) else {
        panic!("units written with no days to keep the brake's ledger for");
    };
    assert!(
        atomos_error::said(&error).contains("says no days to keep the brake's ledger for"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!workspace.rootfs().exists(&format!(
        "/etc/systemd/system/{}",
        atomos_config::schema::update::BRAKE_KEEP
    )));
}

/// Verifies: REQ-REVOCATION-35. Technique: error guessing. Oracle:
/// specification (0379 item 15 as amended on 2026-12-31: the image carries
/// the table of standing its command line compiled; the coordinator's
/// ruling of 2026-12-29 23:52: the image lays the table's directory) and
/// the error the step stops with.
///
/// The step lays the table it carries at its place and the directory the
/// machine installs it in; a table that is no base64, a file where the
/// directory goes and a directory where the table goes each stop it,
/// naming what could not be laid. A step that went on would ship an image
/// whose every start keeps no table.
#[test]
fn a_table_of_standing_the_step_cannot_lay_stops_it() {
    use atomos_modulekit::module::Legacy as _;
    use atomos_update::standing::CARRIED;

    /// What is in the step's way in the image.
    enum Way {
        /// Nothing.
        Clear,
        /// A file at the path.
        File(&'static str),
        /// A directory at the path.
        Directory(&'static str),
    }

    let mut config = common::on("domain: home.arpa\n", "");
    let table = b"atomos-revocation-project\nwhat the command line compiled".to_vec();
    config.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        at: atomos_config::error::Location { line: 9, column: 9 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
        standing: Some(table.clone()),
    });
    let steps = atomos_modules::updates::Updates
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect("its steps");
    let place = atomos_config::state::STANDING.path;
    let mut workspace = Tree::new();
    run_alone(
        &atomos_modules::updates::Updates,
        &steps[0],
        workspace.rootfs(),
    )
    .expect("laid");
    assert_eq!(workspace.rootfs().read(CARRIED), Some(&table[..]));
    assert!(workspace.rootfs().exists(place));
    let mut unread = steps[0].clone();
    unread
        .inputs
        .insert("standing-table".to_owned(), "no base64!".to_owned());
    for (step, way, said) in [
        (
            &unread,
            Way::Clear,
            "the table of standing the step carries is no base64",
        ),
        (&steps[0], Way::File(place), "the table's place"),
        (
            &steps[0],
            Way::Directory(CARRIED),
            "the table of standing /",
        ),
    ] {
        let mut workspace = Tree::new();
        let image = workspace.rootfs();
        match way {
            Way::Clear => Ok(()),
            Way::File(path) => image.write(path, b"in the way", 0o644),
            Way::Directory(path) => {
                image.directory(path, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            }
        }
        .expect("in the way");
        let Err(error) = run_alone(&atomos_modules::updates::Updates, step, image) else {
            panic!("laid past {said}");
        };
        assert!(
            atomos_error::said(&error).contains(said),
            "{}",
            atomos_error::said(&error)
        );
    }
}

/// A module that installs one service of its own that asks a person through
/// the password agents, as the keyring's passphrase way does: the service
/// named as the module, after the modules named.
struct AsksAtTheConsole {
    id: &'static str,
    after: &'static [&'static str],
}

impl AsksAtTheConsole {
    fn service(&self) -> atomos_modules::systemd::Service {
        let mut program = atomos_program_manifest::ProgramManifest::new(self.id, "Ask")
            .running(&[&format!("/usr/bin/{}", self.id)]);
        program.writable = vec![atomos_program_manifest::PASSWORD_QUESTIONS.to_owned()];
        program.leaves_nothing = Some("a question is taken away by its agent".to_owned());
        atomos_modules::systemd::Service::declared(program)
    }
}

impl atomos_modulekit::module::Module for AsksAtTheConsole {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new(self.id)
    }

    fn after(&self) -> &'static [atomos_modulekit::module::ModuleId] {
        Box::leak(
            self.after
                .iter()
                .map(|&name| atomos_modulekit::module::ModuleId::new(name))
                .collect(),
        )
    }

    fn legacy(&self) -> Option<&dyn atomos_modulekit::module::Legacy> {
        Some(self)
    }
}

impl atomos_modulekit::module::Legacy for AsksAtTheConsole {
    fn steps(
        &self,
        _: &Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
        // Where systemd's units are: the unit, its links and the drop-in,
        // whichever module's they are; and the service's AppArmor profile,
        // which the unit builder lays beside its unit.
        Ok(vec![
            atomos_modulekit::step::Step::new(
                atomos_modulekit::module::Module::id(self),
                format!("the {} service", self.id),
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .reads_nothing()
            .writes(atomos_modulekit::effects::Place::under("/etc/systemd"))
            .writes(atomos_modulekit::effects::Place::under("/etc/apparmor.d")),
        ])
    }

    fn run(
        &self,
        _: &atomos_modulekit::step::Step,
        build: &mut Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        atomos_modules::systemd::install(
            build.image,
            atomos_modulekit::module::Module::id(self),
            &self.service(),
        )
    }
}

/// Verifies: REQ-VAULT-352. Technique: combinatorial, two asking modules in one image.
/// Oracle: §11c (a file has one writer, refused by the engine even with the
/// same bytes) and systemd.unit(5) (every drop-in of a unit is read).
/// The unit builder lays systemd's console agent's order after the keymap
/// with every service that asks the password agents; two modules that each
/// install one -- the keyring's passphrase and the next asker, Setup's
/// console program -- build one image, each its own drop-in.
#[test]
fn two_modules_that_each_ask_at_the_console_build_one_image() {
    let registry = atomos_modulekit::registry::Registry::new(
        vec![
            Box::new(AsksAtTheConsole {
                id: "asks-first",
                after: &[],
            }),
            Box::new(AsksAtTheConsole {
                id: "asks-second",
                after: &["asks-first"],
            }),
        ],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .unwrap_or_else(|error| panic!("registers: {}", atomos_error::said(&error)));
    let config = machine_called("gw", "");
    let plan = plan::derive(&config, &registry, &Auxiliary::new())
        .unwrap_or_else(|error| panic!("a plan: {}", atomos_error::said(&error)));
    let mut workspace = Tree::new();
    run::run(
        &plan,
        &registry,
        workspace.rootfs(),
        &common::nothing_to_read(),
        &common::sandboxes::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("one image: {}", atomos_error::said(&error)));
    for asker in ["asks-first", "asks-second"] {
        let drop_in = workspace.read(&format!(
            "etc/systemd/system/{}.d/{}-{asker}.conf",
            atomos_modules::systemd::CONSOLE_AGENT,
            atomos_modules::systemd::AGENT_AFTER_THE_KEYMAP
        ));
        assert!(
            drop_in.ends_with(&format!(
                "[Unit]\nWants={0}\nAfter={0}\n",
                atomos_modules::systemd::KEYMAP_LOADED
            )),
            "{asker}: {drop_in}"
        );
    }
}
