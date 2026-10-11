// SPDX-License-Identifier: Apache-2.0

//! Installing packages, without installing packages.
//!
//! What the module decides is what it asks the sandbox for: which binary, with
//! which arguments, in which environment, and what the image says about where
//! packages come from. All of that is checkable without a network and without
//! a namespace, by handing the module a sandbox that writes down what it was
//! asked and hands back a tree.
//!
//! What only a real one can answer — that apt is content with the tree it is
//! given — is the network test next door.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Entry;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that runs nothing and remembers everything.
#[derive(Default)]
struct Recording {
    asked: Mutex<Vec<Vec<String>>>,
    environment: Mutex<BTreeMap<String, String>>,
    /// What it hands back, on top of the image it was given.
    installs: Vec<(String, String)>,
}

impl Sandbox for Recording {
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        // Appended rather than replaced: a build asks more than once, because
        // the firewall installs what it needs whatever the configuration
        // says.
        self.asked
            .lock()
            .expect("nothing else holds it")
            .extend(commands.iter().cloned());
        self.environment
            .lock()
            .expect("nothing else holds it")
            .clone_from(environment);

        // What a real one leaves: the tree as the program left it.
        let mut produced =
            Rootfs::seeded(image.entries().clone()).expect("a tree the image can hold");
        for (path, contents) in &self.installs {
            produced
                .restore(path, Entry::file(contents.clone(), 0o755))
                .expect("written");
        }
        // And the things apt leaves behind, which the module has to take out.
        for leftover in [
            "/var/lib/apt/lists/deb.debian.org_dists_trixie_Release",
            "/var/cache/apt/archives/vim_2%3a9.1.deb",
            "/var/cache/apt/archives/partial/vim_2%3a9.1.deb",
            "/var/log/apt/history.log",
            "/var/log/dpkg.log",
        ] {
            produced
                .restore(leftover, Entry::file("noise", 0o644))
                .expect("written");
        }
        image
            .undergo(&[], produced.into_entries().into_iter().collect())
            .expect("a tree the image can hold");
        Ok(())
    }
}

/// The command that installed something, which is not the only one a build
/// asks for: the firewall installs `nftables` whatever the configuration says.
fn the_install_of(sandbox: &Recording, package: &str) -> Vec<String> {
    sandbox
        .asked
        .lock()
        .expect("nothing else holds it")
        .iter()
        .find(|command| command.contains(&package.to_owned()))
        .unwrap_or_else(|| panic!("nothing installed {package}"))
        .clone()
}

/// Build a configuration against a sandbox that records.
fn build(source: &str, sandbox: &Recording) -> Rootfs {
    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

const TWO: &str = "name: gw\npackages:\n  - vim\n  - tcpdump\n";

// --- what it asks for --------------------------------------------------

#[test]
fn the_index_is_updated_and_then_the_packages_are_installed() {
    let sandbox = Recording::default();
    build(TWO, &sandbox);

    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    // Two per call, and the firewall makes one of its own -- what matters is
    // that each call is an update followed by an install rather than a shell
    // line doing both.
    assert_eq!(asked[0][0], "/usr/bin/apt-get", "from the image, by path");
    assert_eq!(asked[0][1], "update");
    assert_eq!(asked[1][1], "install");
    assert!(asked.len() >= 2, "{asked:?}");
}

#[test]
fn an_index_that_could_not_be_fetched_stops_the_step() {
    // §13: the package cache is checked for freshness every time. apt-get update
    // that cannot reach the mirror warns, exits 0 and leaves the cache's old
    // lists in place -- so it has to be told that a failed fetch is a failure.
    let sandbox = Recording::default();
    build(TWO, &sandbox);

    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(
        asked[0].contains(&"--option=APT::Update::Error-Mode=any".to_owned()),
        "{:?}",
        asked[0]
    );
}

#[test]
fn what_no_caller_can_ask_for_is_on_every_command_line() {
    // §5a: the standards live in the module, so there is no argument for them
    // and no way to leave one out.
    let sandbox = Recording::default();
    build(TWO, &sandbox);

    let install = the_install_of(&sandbox, "vim");
    for standard in [
        "--no-install-recommends",
        "--no-install-suggests",
        "--assume-yes",
    ] {
        assert!(install.contains(&standard.to_owned()), "{install:?}");
    }
}

#[test]
fn the_packages_are_sorted_so_that_two_ways_of_writing_a_set_are_one_step() {
    let sandbox = Recording::default();
    build(TWO, &sandbox);
    let install = the_install_of(&sandbox, "vim");
    let names: Vec<&String> = install.iter().rev().take(2).collect();
    assert_eq!(names, [&"vim".to_owned(), &"tcpdump".to_owned()]);

    // The same set written the other way round is the same step, and therefore
    // the same cache key (§13).
    let config = |source| parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let key = |source| {
        plan::derive(&config(source), &registry, &Auxiliary::new())
            .expect("a plan")
            .steps
            .iter()
            .find(|planned| planned.module == "packages")
            .expect("the step")
            .key
    };
    assert_eq!(
        key("name: gw\npackages:\n  - vim\n  - tcpdump\n"),
        key("name: gw\npackages:\n  - tcpdump\n  - vim\n")
    );
}

#[test]
fn nothing_may_ask_a_question() {
    // A build that stops on one hangs in somebody's pipeline at three in the
    // morning.
    let sandbox = Recording::default();
    build(TWO, &sandbox);

    let environment = sandbox
        .environment
        .lock()
        .expect("nothing else holds it")
        .clone();
    assert_eq!(environment["DEBIAN_FRONTEND"], "noninteractive");
    assert_eq!(environment["APT_LISTCHANGES_FRONTEND"], "none");
    assert_eq!(
        environment["LC_ALL"], "C.UTF-8",
        "one locale, not the machine's"
    );
    assert!(environment.contains_key("PATH"), "{environment:?}");
}

// --- what it writes ----------------------------------------------------

#[test]
fn the_image_says_where_its_packages_came_from() {
    // "No network beyond the configured mirror" is a fact about the image
    // rather than a hope about the machine (§15.5).
    let sandbox = Recording::default();
    let image = build(TWO, &sandbox);

    let sources = String::from_utf8(
        image
            .read("/etc/apt/sources.list.d/debian.sources")
            .expect("the sources file")
            .to_vec(),
    )
    .expect("text");
    assert!(
        sources.contains("URIs: http://deb.debian.org/debian"),
        "{sources}"
    );
    assert!(
        sources.contains("Suites: trixie trixie-updates"),
        "the release the image says it is, not one the configuration asked for:\n{sources}"
    );
    // Every component Debian has (§12c): hardware support matters more than a
    // purity argument nobody at a console cares about.
    assert!(
        sources.contains("Components: main contrib non-free non-free-firmware"),
        "{sources}"
    );
    assert!(sources.contains("trixie-security"), "{sources}");
    assert!(
        sources.contains("Signed-By:"),
        "unsigned sources: {sources}"
    );
}

#[test]
fn how_a_package_is_installed_is_this_projects_decision() {
    // The base image ships six files that decide it -- no fsync, no
    // translations, and a `path-exclude` list that strips the manual pages out
    // of everything installed after it. The effects are mostly right and the
    // decisions are not ours (Q-055).
    let sandbox = Recording::default();
    let image = build(TWO, &sandbox);

    for gone in [
        "/etc/dpkg/dpkg.cfg.d/docker",
        "/etc/dpkg/dpkg.cfg.d/docker-apt-speedup",
        "/etc/apt/apt.conf.d/docker-clean",
        "/etc/apt/apt.conf.d/docker-no-languages",
    ] {
        assert!(!image.exists(gone), "{gone} decides this for us");
    }

    let dpkg = String::from_utf8(
        image
            .read("/etc/dpkg/dpkg.cfg.d/99-atomos")
            .expect("our own answer")
            .to_vec(),
    )
    .expect("text");
    assert!(dpkg.contains("force-unsafe-io"), "{dpkg}");
    assert!(dpkg.contains("path-exclude /usr/share/locale/*"), "{dpkg}");
    assert!(
        !dpkg.contains("path-exclude /usr/share/man"),
        "the manual pages stay: an atomos machine is one where `man nft` works\n{dpkg}"
    );
    assert!(
        !dpkg.contains("path-exclude /usr/share/doc/*"),
        "and so does the documentation\n{dpkg}"
    );

    let apt = String::from_utf8(
        image
            .read("/etc/apt/apt.conf.d/99-atomos.conf")
            .expect("our own answer")
            .to_vec(),
    )
    .expect("text");
    assert!(apt.contains("Acquire::Languages \"none\""), "{apt}");
    assert!(apt.contains("Dir::Cache::pkgcache \"\""), "{apt}");
}

#[test]
fn a_tree_that_will_not_take_that_decision_says_so() {
    // The error path of the same function, and it is worth a test rather than a
    // threshold: a build that could not write down how packages are installed
    // and installed them anyway would have used somebody else's answer.
    use atomos_modulekit::rootfs::Owner;

    let mut image = base::image();
    image
        .directory("/etc/dpkg/dpkg.cfg.d/99-atomos", 0o755, Owner::ROOT)
        .expect("something else is there");

    let sandbox = Recording::default();
    let Err(error) = atomos_modules::apt::install(
        &mut atomos_modulekit::Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::Written::default(),
        },
        &atomos_modules::apt::Request {
            packages: vec!["tcpdump".to_owned()],
        },
    ) else {
        panic!("a directory where the file goes is not a file");
    };
    assert!(error.to_string().contains("99-atomos"), "{error}");
    assert!(
        sandbox.asked.lock().expect("nothing holds it").is_empty(),
        "and nothing was installed before it was settled"
    );
}

#[test]
fn what_a_system_with_no_package_manager_will_never_read_does_not_ship() {
    let sandbox = Recording::default();
    let image = build(TWO, &sandbox);

    for gone in [
        "/var/lib/apt/lists/deb.debian.org_dists_trixie_Release",
        "/var/cache/apt/archives/vim_2%3a9.1.deb",
        "/var/cache/apt/archives/partial/vim_2%3a9.1.deb",
        "/var/log/apt/history.log",
        "/var/log/dpkg.log",
    ] {
        assert!(!image.exists(gone), "{gone} is still in the image");
    }
    // The directories are the packages' own, so they stay, the ones beneath
    // them too (§12a).
    for kept in [
        "/var/lib/apt/lists",
        "/var/cache/apt/archives/partial",
        "/var/log/apt",
    ] {
        assert!(image.exists(kept), "{kept} went with what was in it");
    }
}

#[test]
fn what_the_sandbox_produced_is_what_the_image_became() {
    let sandbox = Recording {
        installs: vec![("/usr/bin/vim".to_owned(), "ELF".to_owned())],
        ..Recording::default()
    };
    let image = build(TWO, &sandbox);
    assert_eq!(image.read("/usr/bin/vim").expect("installed"), b"ELF");
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_build_with_no_sandbox_says_so_rather_than_installing_nothing() {
    use atomos_modulekit::sandbox::Refusing;

    let config = parse("gw.yaml", TWO).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = base::image();
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &Refusing,
        &Cache::none(),
    ) else {
        panic!("a build with no sandbox cannot install packages");
    };
    // The first step that installs anything says it, whichever that is.
    let rendered = atomos_modulekit::said(&error);
    assert!(rendered.contains("no sandbox"), "{rendered}");
    assert!(
        rendered.contains("/usr/bin/apt-get cannot be run"),
        "{rendered}"
    );
}

#[test]
fn a_configuration_with_no_packages_asks_for_none_of_its_own() {
    // The firewall installs what it needs whatever the configuration says, so
    // "nothing" is about the block rather than about the build.
    let sandbox = Recording::default();
    build("name: gw\n", &sandbox);

    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(
        asked
            .iter()
            .all(|command| !command.contains(&"vim".to_owned())),
        "{asked:?}"
    );

    let config = parse("gw.yaml", "name: gw\n").expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    assert_eq!(
        plan::steps_of(&plan, "packages"),
        Vec::<&atomos_engine::Planned>::new()
    );
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = base::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &Refusing,
        written: &atomos_modulekit::Written::default(),
    };

    let Err(error) = atomos_modules::packages::Packages
        .run(&Step::new("packages", "install things"), &mut build)
    else {
        panic!("a step with no packages should be refused");
    };
    assert!(error.to_string().contains("no packages"), "{error}");
}

#[test]
fn the_base_module_says_so_if_a_step_ever_reaches_it() {
    // Nothing produces one: the packages block asks for software, and that
    // module calls this one (§5a).
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = base::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &Refusing,
        written: &atomos_modulekit::Written::default(),
    };

    let Err(error) =
        atomos_modules::apt::Apt.run(&Step::new("apt", "install something"), &mut build)
    else {
        panic!("a step for a module with no steps should be refused");
    };
    assert!(error.to_string().contains("contributes none"), "{error}");
    assert!(error.to_string().contains("apt::install"), "{error}");
}

#[test]
fn asking_for_nothing_installs_nothing_and_writes_nothing() {
    // The interface's own answer to an empty request, which the block cannot
    // produce but a module calling it can.
    use atomos_modulekit::Build;

    let sandbox = Recording::default();
    let mut image = base::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::Written::default(),
    };

    atomos_modules::apt::install(&mut build, &atomos_modules::apt::Request::default())
        .expect("nothing to do is not a failure");
    assert!(
        sandbox
            .asked
            .lock()
            .expect("nothing else holds it")
            .is_empty()
    );
    assert!(!image.exists("/etc/apt/sources.list.d/debian.sources"));
}

#[test]
fn a_tree_that_refuses_the_sources_file_says_which_file() {
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::{Build, Rootfs as Tree};

    let mut image = Tree::new();
    image
        .write("/usr/lib/os-release", b"VERSION_CODENAME=trixie\n", 0o644)
        .expect("the image says which release it is, so the sources file is next");
    image.link("/etc", "usr/etc").expect("a link");
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &Refusing,
        written: &atomos_modulekit::Written::default(),
    };

    let Err(error) = atomos_modules::apt::install(
        &mut build,
        &atomos_modules::apt::Request {
            packages: vec!["vim".to_owned()],
        },
    ) else {
        panic!("nothing can be written through a link");
    };
    assert!(error.to_string().contains("sources"), "{error}");
}

#[test]
fn the_sources_name_the_release_the_image_actually_is() {
    // Every build starts from `debian:stable-slim` (§12c), and `stable` is a
    // moving alias: the day Debian releases the next one, the same tag is
    // another release. So the codename is read out of the image rather than
    // assumed -- here, the next stable -- and an image that says nothing about
    // itself is one no package may be installed into.
    use atomos_modulekit::rootfs::Entry;

    let mut image = base::image();
    image
        .put(
            "/usr/lib/os-release",
            Entry::file("ID=debian\nVERSION_CODENAME=forky\n", 0o644),
        )
        .expect("the image says what it is");

    let sandbox = Recording::default();
    atomos_modules::apt::install(
        &mut atomos_modulekit::Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::Written::default(),
        },
        &atomos_modules::apt::Request {
            packages: vec!["tcpdump".to_owned()],
        },
    )
    .expect("it installs");

    let sources = String::from_utf8(
        image
            .read("/etc/apt/sources.list.d/debian.sources")
            .expect("the sources file")
            .to_vec(),
    )
    .expect("text");
    assert!(sources.contains("Suites: forky forky-updates"), "{sources}");
    assert!(
        sources.contains("Components: main contrib non-free non-free-firmware"),
        "all four components, always:\n{sources}"
    );
}

#[test]
fn an_image_that_does_not_say_what_it_is_gets_no_packages() {
    use atomos_modulekit::rootfs::Entry;

    let mut image = base::image();
    image
        .put("/usr/lib/os-release", Entry::file("ID=debian\n", 0o644))
        .expect("an image with no codename in it");

    let Err(error) = atomos_modules::apt::install(
        &mut atomos_modulekit::Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::Written::default(),
        },
        &atomos_modules::apt::Request {
            packages: vec!["tcpdump".to_owned()],
        },
    ) else {
        panic!("a sources file naming a release the tree is not installs from another one");
    };
    assert!(error.to_string().contains("VERSION_CODENAME"), "{error}");
}

/// A sandbox that says whether the package indexes are already this build's
/// state, and remembers being told they were refreshed.
struct Indexed {
    current: bool,
    recording: Recording,
    refreshed: std::sync::atomic::AtomicBool,
}

impl Sandbox for Indexed {
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        self.recording.run(image, commands, environment)
    }
    fn indexes_current(&self) -> bool {
        self.current
    }
    fn indexes_refreshed(&self) {
        self.refreshed
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[test]
fn the_index_is_refreshed_once_per_build_and_not_at_every_step() {
    // Q-117: a step after one that refreshed the indexes, while they still
    // say the state this build established, installs without refreshing them;
    // a step that refreshes says so, for the steps after it.
    for current in [false, true] {
        let sandbox = Indexed {
            current,
            recording: Recording::default(),
            refreshed: std::sync::atomic::AtomicBool::new(false),
        };
        let mut image = base::image();
        let written = atomos_modulekit::Written::default();
        let sources = Sources::new("/nonexistent");
        let mut build = atomos_modulekit::Build {
            image: &mut image,
            sources: &sources,
            sandbox: &sandbox,
            written: &written,
        };
        atomos_modules::apt::install(
            &mut build,
            &atomos_modules::apt::Request {
                packages: vec!["vim".to_owned()],
            },
        )
        .unwrap_or_else(|error| panic!("{error}"));
        let asked = sandbox
            .recording
            .asked
            .lock()
            .expect("nothing else holds it")
            .clone();
        let verbs: Vec<&str> = asked.iter().map(|command| command[1].as_str()).collect();
        if current {
            assert_eq!(verbs, ["install", "autoclean"], "{asked:?}");
        } else {
            assert_eq!(verbs, ["update", "install", "autoclean"], "{asked:?}");
        }
        assert_eq!(
            sandbox.refreshed.load(std::sync::atomic::Ordering::Relaxed),
            !current,
            "told only when it refreshed"
        );
    }
}
