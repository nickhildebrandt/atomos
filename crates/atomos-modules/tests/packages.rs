// SPDX-License-Identifier: Apache-2.0

//! Installing packages, without installing packages.
//!
//! What the module decides is what it asks the extractor and the sandbox for:
//! which packages, handed over where, dpkg with which arguments, in which
//! environment, under which policy for services, and what it takes away
//! again. All of that is checkable without a network and without a
//! namespace, by handing the module a sandbox that writes down what it was
//! asked and hands back a tree.
//!
//! What only a real one can answer -- that dpkg is content with the tree it
//! is given -- is the network test next door, and the offline build of the
//! engine's own test archive.

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::packages::{Chosen, Packages, Root, Variant};
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox, Wanted};
use atomos_modulekit::sources::Sources;

use common::build;
use common::sandboxes::{Chooses, handed};

/// Where atomos's policy for services is, while dpkg runs.
const POLICY: &str = "/usr/sbin/policy-rc.d";

/// What the policy for services held, and its mode.
type Policy = (Vec<u8>, u32);

/// A sandbox that runs nothing and remembers everything, and produces the
/// tree a real one leaves: what it is told to install, and dpkg's leftovers.
#[derive(Default)]
struct Producing {
    asked: Mutex<Vec<Vec<String>>>,
    environment: Mutex<BTreeMap<String, String>>,
    /// What the policy for services said each time a run began, if it was
    /// there.
    policies: Mutex<Vec<Option<Policy>>>,
    /// What it hands back, on top of the image it was given.
    installs: Vec<(String, String)>,
}

impl Sandbox for Producing {
    fn facility(&self) -> Option<&dyn atomos_modulekit::facility::Facility> {
        Some(&common::sandboxes::StandIn)
    }

    fn packages(&self) -> Option<&dyn Packages> {
        Some(&Chooses)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        let commands = grant.commands();
        let environment = grant.variables();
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
        self.policies
            .lock()
            .expect("nothing else holds it")
            .push(image.entry(POLICY).and_then(|entry| match &entry.content {
                Content::File(bytes) => Some((bytes.clone(), entry.mode)),
                _ => None,
            }));

        // What a real one leaves: the tree as the program left it.
        let mut produced =
            Rootfs::seeded(image.entries().clone()).expect("a tree the image can hold");
        for (path, contents) in &self.installs {
            produced
                .restore(path, Entry::file(contents.clone(), 0o755))
                .expect("written");
        }
        // And the things dpkg and the scripts leave behind, which the module
        // has to take out.
        for leftover in [
            "/var/cache/debconf/config.dat",
            "/var/cache/debconf/templates.dat",
            "/etc/passwd-",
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
fn the_install_of(sandbox: &Producing, package: &str) -> Vec<String> {
    sandbox
        .asked
        .lock()
        .expect("nothing else holds it")
        .iter()
        .find(|command| handed(std::slice::from_ref(command)).contains(&package.to_owned()))
        .unwrap_or_else(|| panic!("nothing installed {package}"))
        .clone()
}

const TWO: &str = "packages:\n  - vim\n  - tcpdump\n";

// --- what it asks for --------------------------------------------------

#[test]
fn the_packages_are_installed_by_dpkg_from_what_the_build_handed_it() {
    let sandbox = Producing::default();
    build(TWO, &sandbox);

    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    // One per batch, the first the root's essential packages (Q-375), and
    // the firewall makes one of its own -- what matters is that each is dpkg
    // alone, from the image, by path, on files the build handed over: no
    // apt, no shell line, nothing that reaches a network (§15.5).
    for command in &asked {
        assert_eq!(command[..2], ["/usr/bin/dpkg", "--install"], "{command:?}");
        assert!(
            command[2..]
                .iter()
                .all(|argument| argument.starts_with("--")
                    || argument.starts_with("/var/cache/atomos/packages/")),
            "{command:?}"
        );
    }
    assert_eq!(handed(&asked[..1]), ["base-files"], "the root first");
}

#[test]
fn what_no_caller_can_ask_for_is_on_every_command_line() {
    // §5a: the standards live in the module, so there is no argument for them
    // and no way to leave one out -- and only the root's essential packages,
    // whose files are all there, are installed taking no dependency for
    // granted.
    let sandbox = Producing::default();
    build(TWO, &sandbox);

    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    for command in &asked {
        assert!(
            command.contains(&"--force-confold".to_owned()),
            "{command:?}"
        );
    }
    let forced: Vec<Vec<String>> = asked
        .iter()
        .filter(|command| command.contains(&"--force-depends".to_owned()))
        .map(|command| handed(std::slice::from_ref(command)))
        .collect();
    assert_eq!(forced, [["base-files"]]);
}

#[test]
fn the_packages_are_sorted_so_that_two_ways_of_writing_a_set_are_one_step() {
    let sandbox = Producing::default();
    build(TWO, &sandbox);
    let install = the_install_of(&sandbox, "vim");
    assert_eq!(handed(&[install]), ["tcpdump", "vim"]);

    // The same set written the other way round is the same step, and therefore
    // the same cache key (§13).
    let config = |source| common::projects::alone(source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let key = |source| {
        plan::derive(&config(source), &registry, &Auxiliary::new())
            .expect("a plan")
            .steps
            .iter()
            .find(|planned| planned.module == atomos_modules::packages::ID)
            .expect("the step")
            .key
    };
    assert_eq!(
        key("packages:\n  - vim\n  - tcpdump\n"),
        key("packages:\n  - tcpdump\n  - vim\n")
    );
}

#[test]
fn no_service_starts_while_dpkg_runs_and_no_image_forbids_one_to() {
    // M15.30: a maintainer script that starts its service asks
    // `invoke-rc.d`, which asks this policy first -- atomos's own, there for
    // every run of dpkg, and taken away after it.
    let sandbox = Producing::default();
    let image = build(TWO, &sandbox);

    let policies = sandbox
        .policies
        .lock()
        .expect("nothing else holds it")
        .clone();
    assert!(policies.len() >= 2, "the root and an install at least");
    for policy in &policies {
        let (said, mode) = policy.as_ref().expect("there while dpkg ran");
        let said = String::from_utf8_lossy(said);
        assert!(said.starts_with("#!/bin/sh\n"), "{said}");
        assert!(
            said.ends_with("exit 101\n"),
            "forbidden, every action: {said}"
        );
        assert_eq!(*mode, 0o755, "a program invoke-rc.d can run");
    }
    assert!(!image.exists(POLICY), "and gone from the image");
}

#[test]
fn nothing_may_ask_a_question() {
    // A build that stops on one hangs in somebody's pipeline at three in the
    // morning.
    let sandbox = Producing::default();
    build(TWO, &sandbox);

    let environment = sandbox
        .environment
        .lock()
        .expect("nothing else holds it")
        .clone();
    assert_eq!(environment["DEBIAN_FRONTEND"], "noninteractive");
    assert_eq!(
        environment["LC_ALL"], "C.UTF-8",
        "one locale, not the machine's"
    );
    assert!(environment.contains_key("PATH"), "{environment:?}");
}

// --- what it writes ----------------------------------------------------

#[test]
fn how_a_package_is_installed_is_this_projects_decision() {
    // Written before the root's first package is unpacked, so that what
    // dpkg leaves out of a package is this project's answer from the first
    // file on (Q-055).
    let sandbox = Producing::default();
    let image = build(TWO, &sandbox);

    let dpkg = String::from_utf8(
        image
            .read("/etc/dpkg/dpkg.cfg.d/99-atomos")
            .expect("our own answer")
            .to_vec(),
    )
    .expect("text");
    // The whole file, line by line, each filter under its package and its
    // reason: a filter added or dropped is a reviewed diff of the copy.
    common::golden_text("apt/dpkg-settings", &dpkg);
    assert!(dpkg.contains("force-unsafe-io"), "{dpkg}");
    assert!(
        !dpkg.contains("/usr/share/locale"),
        "every package's translations stay (the owner, 2026-12-20; decision 0105)\n{dpkg}"
    );
    // And the kernel modules every image blocks are not unpacked at all:
    // every name of the blocklist, wherever the module tree has it.
    for name in atomos_config::expectations::blocklist::names() {
        assert!(
            dpkg.contains(&format!("path-exclude /usr/lib/modules/*/{name}.ko*\n")),
            "{name} would be unpacked\n{dpkg}"
        );
    }
    // And Debian's bus policy for the supplicant's name is not unpacked
    // either: atomos's is the one the bus reads for it (decision 0243,
    // point 9).
    assert!(
        dpkg.contains("\npath-exclude /usr/share/dbus-1/system.d/wpa_supplicant.conf\n"),
        "{dpkg}"
    );
    // No manual: every manual page and info manual by its directory -- the
    // info manuals' directory itself with them, which base-files' script
    // writes an index into where it is -- and every package's documentation
    // but its copyright file, included after the documentation's exclusion
    // so that it is the last filter matching it (D-20261227-2253-5).
    let filters: Vec<&str> = dpkg
        .lines()
        .filter(|line| line.starts_with("path-"))
        .collect();
    let at = |line: &str| filters.iter().position(|filter| *filter == line);
    for line in [
        "path-exclude /usr/share/man/*",
        "path-exclude /usr/share/info",
        "path-exclude /usr/share/info/*",
        "path-exclude /usr/share/doc/*",
        "path-include /usr/share/doc/*/copyright",
    ] {
        assert!(at(line).is_some(), "{line}\n{dpkg}");
    }
    assert!(
        at("path-exclude /usr/share/doc/*") < at("path-include /usr/share/doc/*/copyright"),
        "{dpkg}"
    );

    let apt = String::from_utf8(
        image
            .read("/etc/apt/apt.conf.d/99-atomos.conf")
            .expect("our own answer")
            .to_vec(),
    )
    .expect("text");
    assert!(apt.contains("APT::Periodic::Enable \"0\""), "{apt}");
    assert!(apt.contains("Dir::Log::History \"\""), "{apt}");
}

/// Install tcpdump into `image` with a sandbox that installs nothing, and
/// answer the error it ends in, and whether dpkg was asked anything.
fn refused_on(mut image: Rootfs) -> (String, bool) {
    let sandbox = Producing::default();
    let Err(error) = atomos_modules::apt::install(
        &mut atomos_modulekit::build::Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
        &atomos_modules::apt::Request::of(["tcpdump"]).expect("packages by name"),
    ) else {
        panic!("the install went ahead");
    };
    let asked = !sandbox.asked.lock().expect("nothing holds it").is_empty();
    (error.to_string(), asked)
}

#[test]
fn a_tree_that_cannot_hold_dpkg_s_database_or_the_policy_says_which_before_dpkg_runs() {
    use atomos_modulekit::rootfs::Owner;

    // dpkg's database where a link is: the empty one is not written through
    // it, to wherever it leads.
    let mut image = common::image();
    image.remove("/var/lib/dpkg").expect("taken away");
    image.link("/var/lib/dpkg", "/elsewhere").expect("linked");
    let (why, asked) = refused_on(image);
    assert!(why.contains("writing /var/lib/dpkg/status"), "{why}");
    assert!(!asked, "dpkg ran without its database");

    // The policy for services where a directory is: dpkg would start what it
    // installs.
    let mut image = common::image();
    image
        .directory(POLICY, 0o755, Owner::ROOT)
        .expect("something else is there");
    let (why, asked) = refused_on(image);
    assert!(why.contains(&format!("writing {POLICY}")), "{why}");
    assert!(!asked, "dpkg ran with no policy for services");
}

#[test]
fn a_tree_that_will_not_take_that_decision_says_so() {
    // The error path of the same function, and it is worth a test rather than a
    // threshold: a build that could not write down how packages are installed
    // and installed them anyway would have used somebody else's answer.
    use atomos_modulekit::rootfs::Owner;

    let mut image = common::image();
    image
        .directory("/etc/dpkg/dpkg.cfg.d/99-atomos", 0o755, Owner::ROOT)
        .expect("something else is there");

    let sandbox = Producing::default();
    let Err(error) = atomos_modules::apt::install(
        &mut atomos_modulekit::build::Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
        &atomos_modules::apt::Request::of(["tcpdump"]).expect("packages by name"),
    ) else {
        panic!("a directory where the file goes is not a file");
    };
    assert!(
        error.to_string().contains("99-atomos"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        sandbox.asked.lock().expect("nothing holds it").is_empty(),
        "and nothing was installed before it was settled"
    );
}

#[test]
fn what_a_system_with_no_package_manager_will_never_read_does_not_ship() {
    let sandbox = Producing::default();
    let image = build(TWO, &sandbox);

    for gone in [
        "/var/cache/debconf/config.dat",
        "/var/cache/debconf/templates.dat",
        "/etc/passwd-",
        "/var/cache/atomos",
    ] {
        assert!(!image.exists(gone), "{gone} is still in the image");
    }
    // dpkg's own log, which Debian's dpkg.cfg names last, is a log of nothing
    // -- even where a package step left a file in its place -- and so are
    // update-alternatives' and fontconfig's: everything logs to the journal.
    for nowhere in [
        "/var/log/dpkg.log",
        "/var/log/alternatives.log",
        "/var/log/fontconfig.log",
    ] {
        assert_eq!(
            image.entry(nowhere).map(|entry| &entry.content),
            Some(&Content::Symlink("/dev/null".to_owned())),
            "{nowhere} is not a link to /dev/null"
        );
    }
    // The directories are the packages' own, so they stay, the ones beneath
    // them too (§12a).
    assert!(
        image.exists("/var/cache/debconf"),
        "/var/cache/debconf went with what was in it"
    );
}

#[test]
fn what_the_sandbox_produced_is_what_the_image_became() {
    let sandbox = Producing {
        installs: vec![("/usr/bin/vim".to_owned(), "ELF".to_owned())],
        ..Producing::default()
    };
    let image = build(TWO, &sandbox);
    assert_eq!(image.read("/usr/bin/vim").expect("installed"), b"ELF");
}

/// What fontconfig's own `postinst configure` does with `/var/log/fontconfig.log`
/// a link to `/dev/null`, as every package step leaves it, with `fc-cache`
/// standing in as `fc_cache` says: run by `sh` in a user and mount namespace
/// of its own, its `/var/log` and `/var/cache` a `tmpfs` each. What the
/// script printed, its status, and what `/var/log` held after it.
fn fontconfig_configured(fc_cache: &str) -> (String, i32, String) {
    let directory = common::directory("fontconfig");
    let stand_in = directory.path().join("bin");
    std::fs::create_dir(&stand_in).expect("a directory for the stand-in");
    atomos_testkit::executable::write(stand_in.join("fc-cache"), fc_cache, 0o755);
    let script = format!(
        "mount -t tmpfs tmpfs /var/log && mount -t tmpfs tmpfs /var/cache && \
         ln -s /dev/null /var/log/fontconfig.log && \
         before=$(du -sb /var/log | cut -f1) && \
         {{ PATH={}:$PATH sh /var/lib/dpkg/info/fontconfig.postinst configure; \
         echo \"status=$?\"; }}; \
         echo \"held: $(find /var/log -mindepth 1 -printf '%y %p -> %l\\n')\"; \
         echo \"used: $before before, $(du -sb /var/log | cut -f1) after\"",
        stand_in.display()
    );
    let out = atomos_testkit::run::command("unshare")
        .args(["--user", "--map-root-user", "--mount", "sh", "-c", &script])
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status = said
        .lines()
        .find_map(|line| line.strip_prefix("status="))
        .and_then(|status| status.parse().ok())
        .unwrap_or_else(|| panic!("no status in {said}"));
    let held = said
        .split_once("held: ")
        .map_or_default(|(_, held)| held.to_owned());
    (said, status, held)
}

#[test]
#[ignore = "an oracle: needs unshare and fontconfig's postinst, and the mechanism stage runs it"]
fn fontconfig_s_log_to_nowhere_costs_nothing_and_its_failure_is_still_said() {
    // The price apt.rs names for the link (the owner's journal rule of
    // 2026-10-17), and no more: fc-cache's own words go nowhere, four
    // mebibytes of them stored nowhere either, and a failing fc-cache still
    // fails `configure` -- dpkg's install, the build step -- with fontconfig's
    // own message. The owner asked, 2026-12-20.
    let (said, status, held) = fontconfig_configured(
        "#!/bin/sh\nhead -c 4194304 /dev/zero | tr '\\0' 'x'\necho cached every font\n",
    );
    assert_eq!(status, 0, "{said}");
    assert!(said.contains("Regenerating fonts cache... done."), "{said}");
    assert!(!said.contains("cached every font"), "{said}");
    assert!(
        held.starts_with("l /var/log/fontconfig.log -> /dev/null"),
        "the link is what /var/log holds: {said}"
    );
    let used = said
        .lines()
        .find_map(|line| line.strip_prefix("used: "))
        .and_then(|used| used.split_once(" before, "))
        .unwrap_or_else(|| panic!("no use in {said}"));
    assert_eq!(
        used.0,
        used.1.trim_end_matches(" after"),
        "nothing stored: {said}"
    );

    let (said, status, held) = fontconfig_configured(
        "#!/bin/sh\necho 'fc-cache: /var/cache/fontconfig: the cache cannot be written' >&2\nexit 1\n",
    );
    assert_ne!(status, 0, "a failing fc-cache fails the script: {said}");
    assert!(
        said.contains(
            "Regenerating fonts cache... failed.\nSee /var/log/fontconfig.log for more information."
        ),
        "fontconfig's own message: {said}"
    );
    assert!(!said.contains("cannot be written"), "{said}");
    assert!(
        held.starts_with("l /var/log/fontconfig.log -> /dev/null"),
        "{said}"
    );
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_build_with_nothing_to_choose_packages_from_says_so_rather_than_installing_nothing() {
    use atomos_modulekit::sandbox::Refusing;

    let config = common::projects::alone(TWO).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = common::image();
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
    // The root, the first step that installs anything, says it.
    let rendered = atomos_error::said(&error);
    assert!(
        rendered.contains("verified no index of the archive to choose packages from"),
        "{rendered}"
    );
    assert!(rendered.contains("laying the root"), "{rendered}");
}

#[test]
fn a_configuration_with_no_packages_asks_for_none_of_its_own() {
    // The firewall installs what it needs whatever the configuration says, so
    // "nothing" is about the block rather than about the build.
    let sandbox = Producing::default();
    build("", &sandbox);

    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(!handed(&asked).contains(&"vim".to_owned()), "{asked:?}");

    let config = common::projects::alone("").expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    assert_eq!(
        plan::steps_of(&plan, atomos_modules::packages::ID),
        Vec::<&atomos_engine::plan::Planned>::new()
    );
}

#[test]
fn a_step_installs_what_it_declared_and_its_input_alone_installs_nothing() {
    // `apt::Request::declared`: the names the plan looked up in the index,
    // which are in its key, are what is asked for, and no input is read
    // into a second list -- against a sandbox that refuses everything, only
    // a declaration reaches it.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &Refusing,
        written: &atomos_modulekit::written::Written::default(),
    };
    let step = || {
        Step::new(
            atomos_modules::packages::ID,
            "install things",
            atomos_modulekit::limit::Limit::minutes(1),
        )
    };
    atomos_modules::packages::Packages
        .run(&step(), &mut build)
        .expect("nothing declared, nothing asked for");
    atomos_modules::packages::Packages
        .run(&step().with("packages", "vim"), &mut build)
        .expect("an input alone is no package to install");
    let declared = atomos_modules::apt::installing(step(), ["vim"]);
    assert!(
        atomos_modules::packages::Packages
            .run(&declared, &mut build)
            .is_err(),
        "what it declared is asked of the sandbox, which refuses it"
    );
}

#[test]
fn the_base_module_refuses_a_step_that_is_not_its_root() {
    // Nothing produces one: the packages block asks for software, and that
    // module calls this one (§5a).
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &Refusing,
        written: &atomos_modulekit::written::Written::default(),
    };

    let Err(error) = atomos_modules::apt::Apt.run(
        &Step::new(
            atomos_modules::apt::ID,
            "install something",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        &mut build,
    ) else {
        panic!("a step other than the root, its one, should be refused");
    };
    assert!(
        error.to_string().contains("not the root"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("apt::install"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn asking_for_nothing_installs_nothing_and_writes_nothing() {
    // The interface's own answer to an empty request, which the block cannot
    // produce but a module calling it can.
    use atomos_modulekit::build::Build;

    let sandbox = Producing::default();
    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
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
    assert!(!image.exists("/etc/dpkg/dpkg.cfg.d/99-atomos"));
}

/// A sandbox whose extractor and whose programs say, in order, what each
/// was asked: what a step's install comes to, step by step.
#[derive(Default)]
struct Ordered(Mutex<Vec<String>>);

impl Ordered {
    fn said(&self, what: String) {
        self.0.lock().expect("nothing else holds it").push(what);
    }
}

impl Packages for Ordered {
    fn root(&self, variant: Variant) -> Result<Root, Refusal> {
        Chooses.root(variant)
    }

    fn resolve(&self, held: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
        self.said(format!("resolve {}", names.join(" ")));
        Chooses.resolve(held, names)
    }

    fn extract(&self, image: &mut Rootfs, packages: &[Chosen]) -> Result<Vec<String>, Refusal> {
        let names: Vec<&str> = packages.iter().map(|one| one.name.as_str()).collect();
        self.said(format!("extract {}", names.join(" ")));
        Chooses.extract(image, packages)
    }
}

impl Sandbox for Ordered {
    fn facility(&self) -> Option<&dyn atomos_modulekit::facility::Facility> {
        Some(&common::sandboxes::StandIn)
    }

    fn packages(&self) -> Option<&dyn Packages> {
        Some(self)
    }

    fn fetch(&self, wanted: &[Wanted]) -> Result<(), Refusal> {
        let files: Vec<&str> = wanted.iter().map(|one| one.file.as_str()).collect();
        self.said(format!("fetch {}", files.join(" ")));
        Ok(())
    }

    fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        let commands = grant.commands();
        self.said(format!("dpkg {}", handed(commands).join(" ")));
        Ok(())
    }
}

#[test]
fn the_extractor_chooses_the_build_fetches_and_dpkg_installs_in_that_order() {
    // §15.5: dpkg reaches no network. The extractor says what to install,
    // the build fetches every file of it before dpkg runs, and dpkg is handed
    // what was fetched -- for the root, the essential packages' files laid
    // first, so that dpkg can run at all.
    use atomos_modulekit::build::Build;

    let sandbox = Ordered::default();
    let mut image = Rootfs::new();
    let written = atomos_modulekit::written::Written::default();
    let sources = Sources::new("/nonexistent");
    let mut build = Build {
        image: &mut image,
        sources: &sources,
        sandbox: &sandbox,
        written: &written,
    };
    atomos_modules::apt::lay(&mut build, Variant::Required).expect("laid");
    atomos_modules::apt::install(
        &mut build,
        &atomos_modules::apt::Request::of(["vim", "tcpdump", "vim"]).expect("packages by name"),
    )
    .expect("installed");
    assert_eq!(
        sandbox.0.into_inner().expect("nothing else holds it"),
        [
            "fetch base-files_1_amd64.deb",
            "extract base-files",
            "dpkg base-files",
            "resolve tcpdump vim",
            "fetch tcpdump_1_amd64.deb vim_1_amd64.deb",
            "dpkg tcpdump vim",
        ]
    );
}

#[test]
fn a_root_of_no_essential_package_is_no_debian_and_is_refused() {
    use atomos_modulekit::build::Build;

    struct Empty;
    impl Packages for Empty {
        fn root(&self, _variant: Variant) -> Result<Root, Refusal> {
            Ok(Root::default())
        }
        fn resolve(&self, _: &Rootfs, _: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
            Ok(Vec::new())
        }
        fn extract(&self, _: &mut Rootfs, _: &[Chosen]) -> Result<Vec<String>, Refusal> {
            Ok(Vec::new())
        }
    }
    impl Sandbox for Empty {
        fn facility(&self) -> Option<&dyn atomos_modulekit::facility::Facility> {
            Some(&common::sandboxes::StandIn)
        }

        fn packages(&self) -> Option<&dyn Packages> {
            Some(self)
        }
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            Err(Refusal("nothing should have run".to_owned()))
        }
    }
    // Each variant says what it was laying, and is refused alike.
    for (variant, laying) in [
        (
            Variant::Essential,
            "laying the root: Debian's essential packages:",
        ),
        (
            Variant::Required,
            "laying the root: Debian's essential and required packages:",
        ),
    ] {
        let mut image = Rootfs::new();
        let refused = atomos_modules::apt::lay(
            &mut Build {
                image: &mut image,
                sources: &Sources::new("/nonexistent"),
                sandbox: &Empty,
                written: &atomos_modulekit::written::Written::default(),
            },
            variant,
        )
        .expect_err("no essential package");
        let said = atomos_error::said(&refused);
        assert!(said.contains("name no essential package"), "{said}");
        assert!(said.contains(laying), "{said}");
    }
}

/// A sandbox whose extractor lays one essential package's files -- what
/// dpkg's filters keep out of a package among them -- and whose dpkg lists
/// them all as the package's, as Debian's does whatever it left out.
struct Laying;

/// What the essential package ships, and whether a root keeps it.
const SHIPPED: [(&str, bool); 9] = [
    ("usr/share/locale/de/LC_MESSAGES/coreutils.mo", true),
    ("usr/share/omf/coreutils/coreutils-C.emf", false),
    ("usr/share/lintian/overrides/coreutils", false),
    ("usr/share/man/man1/ls.1.gz", false),
    ("usr/share/man/de/man1/ls.1.gz", false),
    ("usr/share/info/coreutils.info.gz", false),
    ("usr/share/doc/coreutils/changelog.Debian.gz", false),
    ("usr/share/doc/coreutils/copyright", true),
    ("usr/bin/ls", true),
];

impl Packages for Laying {
    fn root(&self, variant: Variant) -> Result<Root, Refusal> {
        Chooses.root(variant)
    }

    fn resolve(&self, held: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
        Chooses.resolve(held, names)
    }

    fn extract(&self, image: &mut Rootfs, _: &[Chosen]) -> Result<Vec<String>, Refusal> {
        let mut laid = Vec::new();
        for (path, _) in SHIPPED {
            image
                .write(&format!("/{path}"), b"shipped", 0o644)
                .map_err(|error| Refusal(atomos_error::said(&error)))?;
            laid.push(path.to_owned());
        }
        for directory in [
            "usr/share/locale/de/LC_MESSAGES",
            "usr/share/locale/de",
            "usr/share/locale",
            "usr/share/omf/coreutils",
            "usr/share/omf",
            "usr/share/lintian/overrides",
            "usr/share/man/man1",
            "usr/share/man/de/man1",
            "usr/share/man/de",
            "usr/share/man",
            "usr/share/doc/coreutils",
            "usr/share/doc",
        ] {
            laid.push(directory.to_owned());
        }
        Ok(laid)
    }
}

impl Sandbox for Laying {
    fn facility(&self) -> Option<&dyn atomos_modulekit::facility::Facility> {
        Some(&common::sandboxes::StandIn)
    }

    fn packages(&self) -> Option<&dyn Packages> {
        Some(self)
    }

    fn run(&self, image: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
        let list = SHIPPED.iter().fold(String::new(), |mut list, (path, _)| {
            list.push('/');
            list.push_str(path);
            list.push('\n');
            list
        });
        image
            .write("/var/lib/dpkg/info/base-files.list", list.as_bytes(), 0o644)
            .map_err(|error| Refusal(atomos_error::said(&error)))
    }
}

#[test]
fn what_dpkg_leaves_out_of_a_package_the_root_does_not_hold_either() {
    // Q-055: dpkg's filters keep lintian's overrides, the help of desktops
    // no image has, and every manual page, info manual and documentation but
    // the copyright file (D-20261227-2253-5) out of every package it
    // unpacks, and translations in. The
    // extractor lays the essential packages before dpkg runs, and dpkg leaves
    // a file that is there as it is -- so what its filters exclude is left
    // out as it is laid.
    use atomos_modulekit::build::Build;

    let mut image = Rootfs::new();
    atomos_modules::apt::lay(
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Laying,
            written: &atomos_modulekit::written::Written::default(),
        },
        Variant::Required,
    )
    .expect("laid");
    for (path, kept) in SHIPPED {
        assert_eq!(image.exists(&format!("/{path}")), kept, "/{path}");
    }
    assert!(
        !image.exists("/usr/share/omf/coreutils"),
        "an emptied directory goes"
    );
    assert!(
        image.exists("/usr/share/locale/de/LC_MESSAGES"),
        "one a kept file is in stays"
    );
    // A package's directory of the documentation stays, as dpkg keeps it
    // for the inclusion of its licence; the manual pages' go once emptied.
    assert!(
        image.exists("/usr/share/doc/coreutils"),
        "the licence's directory stays"
    );
    assert!(
        !image.exists("/usr/share/man/man1") && !image.exists("/usr/share/man/de"),
        "the manual pages' directories go"
    );
}

/// A sandbox whose extractor finds every package asked for installed
/// already, and whose programs say what they were asked to run.
#[derive(Default)]
struct AllHeld(Mutex<Vec<Vec<String>>>);

impl Packages for AllHeld {
    fn root(&self, variant: Variant) -> Result<Root, Refusal> {
        Chooses.root(variant)
    }

    fn resolve(&self, _: &Rootfs, _: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
        Ok(Vec::new())
    }

    fn extract(&self, _: &mut Rootfs, _: &[Chosen]) -> Result<Vec<String>, Refusal> {
        Ok(Vec::new())
    }
}

impl Sandbox for AllHeld {
    fn facility(&self) -> Option<&dyn atomos_modulekit::facility::Facility> {
        Some(&common::sandboxes::StandIn)
    }

    fn packages(&self) -> Option<&dyn Packages> {
        Some(self)
    }

    fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        let commands = grant.commands();
        self.0
            .lock()
            .expect("nothing else holds it")
            .extend(commands.iter().cloned());
        Ok(())
    }
}

#[test]
fn a_step_whose_packages_are_all_installed_asks_dpkg_that_none_is_half_installed() {
    // A package step runs a program, which is how the engine knows it may
    // write anywhere (Q-106); with nothing left to install, the program is
    // dpkg asked whether every package is wholly installed -- what the step
    // stands on -- and nothing is installed.
    use atomos_modulekit::build::Build;

    let sandbox = AllHeld::default();
    let mut image = Rootfs::new();
    atomos_modules::apt::install(
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
        &atomos_modules::apt::Request::of(["libdbus-1-3"]).expect("packages by name"),
    )
    .expect("nothing to install is no failure");
    assert_eq!(
        sandbox.0.into_inner().expect("nothing else holds it"),
        [vec!["/usr/bin/dpkg".to_owned(), "--audit".to_owned()]]
    );
}

#[test]
fn a_unit_an_essential_package_enables_is_decided_by_the_preset_as_any_other() {
    // The root's essential packages are laid as files first, and dpkg then
    // installs them over the same bytes: their units are among what the
    // run ships all the same, and the preset applied to them. dpkg's own
    // timer, which its script enables, does not start; the root's line
    // keeps its own.
    use atomos_modulekit::build::Build;

    const UNITS: [(&str, &str); 2] = [
        ("dpkg-db-backup.timer", "timers.target"),
        ("fstrim.timer", "timers.target"),
    ];

    struct Essential;
    impl Packages for Essential {
        fn root(&self, variant: Variant) -> Result<Root, Refusal> {
            Chooses.root(variant)
        }
        fn resolve(&self, image: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
            Chooses.resolve(image, names)
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
        )]
        fn extract(&self, image: &mut Rootfs, _: &[Chosen]) -> Result<Vec<String>, Refusal> {
            let mut laid = Vec::new();
            for (unit, target) in UNITS {
                let path = format!("usr/lib/systemd/system/{unit}");
                image
                    .undergo(
                        &[],
                        vec![(
                            path.clone(),
                            atomos_modulekit::rootfs::Entry::file(
                                format!(
                                    "[Timer]\nOnCalendar=daily\n\n[Install]\nWantedBy={target}\n"
                                ),
                                0o644,
                            ),
                        )],
                    )
                    .expect("laid");
                laid.push(path);
            }
            Ok(laid)
        }
    }
    impl Sandbox for Essential {
        fn packages(&self) -> Option<&dyn Packages> {
            Some(self)
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
        )]
        fn run(&self, image: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            // dpkg lists the files as the package's, and the scripts enable
            // both timers.
            let listed = UNITS.iter().fold(String::new(), |mut listed, (unit, _)| {
                listed.push_str("/usr/lib/systemd/system/");
                listed.push_str(unit);
                listed.push('\n');
                listed
            });
            image
                .write(
                    "/var/lib/dpkg/info/base-files.list",
                    listed.as_bytes(),
                    0o644,
                )
                .expect("listed");
            for (unit, target) in UNITS {
                image
                    .undergo(
                        &[],
                        vec![(
                            format!("etc/systemd/system/{target}.wants/{unit}"),
                            atomos_modulekit::rootfs::Entry::symlink(format!(
                                "/usr/lib/systemd/system/{unit}"
                            )),
                        )],
                    )
                    .expect("enabled");
            }
            Ok(())
        }
    }

    let mut image = Rootfs::new();
    atomos_modules::apt::lay(
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Essential,
            written: &atomos_modulekit::written::Written::default(),
        },
        Variant::Required,
    )
    .expect("laid");
    assert!(!image.exists("/etc/systemd/system/timers.target.wants/dpkg-db-backup.timer"));
    assert!(image.exists("/etc/systemd/system/timers.target.wants/fstrim.timer"));
}
