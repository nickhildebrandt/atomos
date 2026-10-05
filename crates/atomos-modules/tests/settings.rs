// SPDX-License-Identifier: Apache-2.0

//! The three settings every machine has: its time, its keys and its language.
//!
//! Each is checked the way the thing that reads it would: the timezone by
//! following `/etc/localtime`, the keyboard by the two files the console and
//! the graphical stack read, the locale by what systemd reads and what PAM
//! reads. Reading back the file the module just wrote would only prove the
//! module can write files (§7); what is asserted here is the *format* each
//! consumer needs.

mod base;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::Build;
use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::Content;

/// Build a configuration into a tree, with the standard library.
fn build(source: &str) -> Rootfs {
    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let mut rootfs = base::image();
    run::run(
        &plan,
        &registry,
        &mut rootfs,
        &base::nothing_to_read(),
        &base::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    rootfs
}

fn text(rootfs: &Rootfs, path: &str) -> String {
    String::from_utf8(
        rootfs
            .read(path)
            .unwrap_or_else(|| panic!("{path} is not a file in the image"))
            .to_vec(),
    )
    .expect("a text file")
}

fn target(rootfs: &Rootfs, path: &str) -> String {
    match &rootfs
        .entry(path)
        .unwrap_or_else(|| panic!("{path} is not in the image"))
        .content
    {
        Content::Symlink(target) => target.clone(),
        other => panic!("{path} is {other:?}, not a link"),
    }
}

// --- the timezone ------------------------------------------------------

#[test]
fn the_timezone_is_the_link_the_c_library_follows() {
    let rootfs = build("schema: 2\nname: gw\nsystem:\n  timezone: Europe/Berlin\n");
    assert_eq!(
        target(&rootfs, "/etc/localtime"),
        "/usr/share/zoneinfo/Europe/Berlin"
    );
}

#[test]
fn the_timezone_defaults_to_utc_and_replaces_what_the_image_had() {
    // The base image ships /etc/localtime pointing at Etc/UTC. A module that
    // could not replace a link would leave the image's answer in place and
    // report success.
    let rootfs = build("schema: 2\nname: gw\n");
    assert_eq!(target(&rootfs, "/etc/localtime"), "/usr/share/zoneinfo/UTC");
}

#[test]
fn there_is_no_second_place_holding_the_timezone() {
    // /etc/timezone is Debian's, holds the same fact in another notation, and
    // is deliberately not written (§11c): two places are one to change and one
    // to forget.
    let rootfs = build("schema: 2\nname: gw\nsystem:\n  timezone: Europe/Berlin\n");
    assert!(!rootfs.exists("/etc/timezone"));
}

#[test]
fn a_zone_the_image_does_not_have_is_refused_rather_than_linked_to() {
    // A dangling /etc/localtime is a machine that quietly runs on UTC, and
    // nothing about it looks wrong afterwards.
    let config = parse(
        "gw.yaml",
        "schema: 2\nname: gw\nsystem:\n  timezone: Europe/Atlantis\n",
    )
    .expect("the schema accepts the shape; the image is what has no such zone");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut rootfs = base::image();
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut rootfs,
        &base::nothing_to_read(),
        &base::Nothing,
        &Cache::none(),
    ) else {
        panic!("a zone that is not in the image should be refused");
    };
    let rendered = atomos_modulekit::said(&error);
    assert!(rendered.contains("Europe/Atlantis"), "{rendered}");
    assert!(rendered.contains("quietly run on UTC"), "{rendered}");
}

#[test]
fn a_region_is_not_a_zone() {
    // `Europe` is a directory under /usr/share/zoneinfo, so it is there --
    // and a link to it is a machine on UTC.
    let config = parse(
        "gw.yaml",
        "schema: 2\nname: gw\nsystem:\n  timezone: Europe\n",
    )
    .expect("the schema accepts the shape; the image is what has no such zone");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut rootfs = base::image();
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut rootfs,
        &base::nothing_to_read(),
        &base::Nothing,
        &Cache::none(),
    ) else {
        panic!("a region should be refused");
    };
    let rendered = atomos_modulekit::said(&error);
    assert!(rendered.contains("a directory of zones"), "{rendered}");
}

// --- the keyboard ------------------------------------------------------

#[test]
fn the_keyboard_is_written_for_the_console_and_for_everything_else() {
    // One fact, two spellings, one file -- and the second name for it is the
    // link Debian's own tmpfiles rule writes, so nothing has to win.
    let rootfs = build("schema: 2\nname: gw\nsystem:\n  keyboard: de\n");

    let keyboard = text(&rootfs, "/etc/default/keyboard");
    assert!(
        keyboard.contains("XKBLAYOUT=\"de\""),
        "the quotes are part of the format -- the file is sourced as a shell fragment: {keyboard}"
    );
    assert!(keyboard.contains("BACKSPACE=\"guess\""), "{keyboard}");
    assert!(
        keyboard.contains("KEYMAP=de"),
        "systemd's spelling of the same fact, in the file systemd is pointed at: {keyboard}"
    );
}

#[test]
fn a_list_of_layouts_gives_the_console_the_first() {
    // XKBLAYOUT names several; KEYMAP names one keymap, and `de,us` is not
    // one -- the console's loader would look for a file of that name.
    let source = "schema: 2\nname: gw\nsystem:\n  keyboard: de,us\n";
    let rootfs = build(source);
    let keyboard = text(&rootfs, "/etc/default/keyboard");
    assert!(keyboard.contains("XKBLAYOUT=\"de,us\"\n"), "{keyboard}");
    assert!(keyboard.contains("KEYMAP=de\n"), "{keyboard}");

    // And what is claimed about it is what was written.
    let config = atomos_config::parse("gw.yaml", source).expect("it parses");
    for claim in atomos_config::expectations::derive(&config) {
        if let atomos_config::expectations::Check::FileContains { path, needle } = &claim.check
            && path == "/etc/default/keyboard"
        {
            assert!(keyboard.contains(needle), "{} claims {needle:?}", claim.id);
        }
    }
}

#[test]
fn the_name_systemd_reads_it_under_is_the_link_debian_writes() {
    // A *file* there survives until the next package install and then quietly
    // becomes this link, taking the keymap with it: an `L+` tmpfiles rule
    // removes what is in the way, and a dpkg trigger runs those on every
    // install. Found by looking at a built image.
    use atomos_modulekit::rootfs::Content;

    let rootfs = build("schema: 2\nname: gw\nsystem:\n  keyboard: de\n");
    assert_eq!(
        rootfs
            .entry("/etc/vconsole.conf")
            .expect("it is there")
            .content,
        Content::Symlink("default/keyboard".to_owned()),
        "byte for byte what /usr/lib/tmpfiles.d/debian.conf writes"
    );
}

#[test]
fn the_keyboard_defaults_to_us_and_says_where_it_came_from() {
    let rootfs = build("schema: 2\nname: gw\n");
    let keyboard = text(&rootfs, "/etc/default/keyboard");
    assert!(keyboard.contains("KEYMAP=us"), "{keyboard}");
    assert!(keyboard.starts_with("# Written by atomos:"), "{keyboard}");
    assert!(keyboard.contains("system.keyboard"), "{keyboard}");
}

// --- the locale --------------------------------------------------------

#[test]
fn the_locale_is_one_file_under_two_names() {
    // systemd reads /etc/locale.conf and PAM reads /etc/default/locale. A
    // machine with both as files has a locale for its services and another for
    // its people; a link is one place with two names.
    let rootfs = build("schema: 2\nname: gw\nsystem:\n  locale: de_DE.UTF-8\n");

    assert!(text(&rootfs, "/etc/locale.conf").contains("LANG=de_DE.UTF-8"));
    assert_eq!(target(&rootfs, "/etc/default/locale"), "../locale.conf");
}

#[test]
fn a_locale_that_has_to_be_compiled_is_declared_as_one() {
    // locale.gen is not where the setting is -- it is the declaration that
    // this locale should be built, and what the `locales` package compiles.
    let rootfs = build("schema: 2\nname: gw\nsystem:\n  locale: de_DE.UTF-8\n");
    assert!(
        text(&rootfs, "/etc/locale.gen").contains("de_DE.UTF-8 UTF-8"),
        "the file wants the locale and its charset separately"
    );
}

#[test]
fn a_locale_that_has_to_be_compiled_brings_the_package_that_compiles_it() {
    // Written down and not compiled, a locale is one the C library quietly
    // falls back from to C. The `locales` package compiles what locale.gen
    // lists, from its own maintainer script -- the one way a program runs in
    // the sandbox here (Q-031).
    struct Recording(std::sync::Mutex<Vec<String>>);
    impl atomos_modulekit::Sandbox for Recording {
        fn run(
            &self,
            image: &Rootfs,
            commands: &[Vec<String>],
            _: &std::collections::BTreeMap<String, String>,
        ) -> Result<Rootfs, atomos_modulekit::sandbox::Refusal> {
            let mut asked = self.0.lock().expect("nothing else holds it");
            asked.extend(commands.iter().flatten().cloned());
            Ok(Rootfs::seeded(image.entries().clone()).expect("a tree the image can hold"))
        }
    }
    let installed = |source: &str| {
        let config = parse("gw.yaml", source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        let recording = Recording(std::sync::Mutex::default());
        let mut rootfs = base::image();
        run::run(
            &plan,
            &registry,
            &mut rootfs,
            &base::nothing_to_read(),
            &recording,
            &Cache::none(),
        )
        .unwrap_or_else(|error| panic!("{error}"));
        let asked = recording.0.lock().expect("nothing else holds it").clone();
        asked.contains(&"locales".to_owned())
    };
    assert!(installed(
        "schema: 2\nname: gw\nsystem:\n  locale: de_DE.UTF-8\n"
    ));
    assert!(
        !installed("schema: 2\nname: gw\n"),
        "C.UTF-8 is built into the C library and needs nothing"
    );
}

#[test]
fn the_locale_that_is_built_into_the_c_library_is_not_asked_for() {
    // C.UTF-8 has nothing to generate, and asking for it in locale.gen is
    // asking for a locale that is not in the list of ones that can be built.
    let rootfs = build("schema: 2\nname: gw\n");
    assert!(text(&rootfs, "/etc/locale.conf").contains("LANG=C.UTF-8"));
    assert!(!rootfs.exists("/etc/locale.gen"));
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::Step;

    let mut rootfs = base::image();
    let modules: Vec<(&str, Box<dyn atomos_modulekit::Module>)> = vec![
        ("timezone", Box::new(atomos_modules::timezone::Timezone)),
        ("keyboard", Box::new(atomos_modules::keyboard::Keyboard)),
        ("locale", Box::new(atomos_modules::locale::Locale)),
    ];

    for (id, module) in modules {
        let Err(error) = module.run(
            &Step::new(id, "do the thing"),
            &mut Build {
                image: &mut rootfs,
                sources: &base::nothing_to_read(),
                sandbox: &base::Nothing,
                written: &atomos_modulekit::Written::default(),
            },
        ) else {
            panic!("{id} took a step with nothing in it");
        };
        assert!(error.to_string().contains(id), "{error}");
        assert!(
            error.to_string().contains("the planner does not produce"),
            "{error}"
        );
    }
}

// --- what the machine answers to ---------------------------------------

#[test]
fn a_machine_can_resolve_its_own_name() {
    // `hostname` reads a file and `hostname -f` resolves, so a machine with
    // only /etc/hostname is one whose own fully qualified name does not exist
    // as far as anything on it can tell. Found by asking a booted machine.
    let image =
        build("schema: 2\nname: gw\ndomain: office.example.com\nsystem:\n  hostname: gw01\n");
    let hosts = text(&image, "/etc/hosts");

    assert!(hosts.contains("127.0.0.1\tlocalhost\n"), "{hosts}");
    assert!(
        hosts.contains("127.0.1.1\tgw01.office.example.com gw01\n"),
        "the fully qualified name first, which is what `hostname -f` answers with:\n{hosts}"
    );
}

#[test]
fn a_machine_with_no_domain_answers_to_its_name_alone() {
    let hosts = text(&build("schema: 2\nname: gw\n"), "/etc/hosts");
    assert!(
        hosts.contains("127.0.1.1\tgw\n"),
        "the name alone, and no domain invented for it:\n{hosts}"
    );
}

#[test]
fn nothing_here_says_where_this_machine_is_on_a_network() {
    // A machine's own address on a network it is on belongs to that network's
    // configuration; one written here would be a second place that says it.
    let hosts = text(
        &build(
            "schema: 2\nname: gw\nnetworks:\n  - name: private\n    role: provider\n    vlan: 10\n    \
             address: 192.168.10.1/24\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        ),
        "/etc/hosts",
    );
    assert!(!hosts.contains("192.168"), "{hosts}");
    // And IPv6 has no line at all, because IPv6 is off.
    assert!(!hosts.contains("::1"), "{hosts}");
}

#[test]
fn a_tree_that_refuses_the_hostname_says_which_file() {
    // `/etc` as a link is how a base image would make a write land somewhere
    // else, and it is refused rather than followed -- with the file named, so
    // the failure says which of the machine's names could not be written.
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = Rootfs::new();
    image.link("/etc", "usr/etc").expect("a link");
    let Err(error) = atomos_modules::hostname::Hostname.run(
        &Step::new("hostname", "call the machine gw").with("hostname", "gw"),
        &mut Build {
            image: &mut image,
            sources: &base::nothing_to_read(),
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
        },
    ) else {
        panic!("nothing can be written through a link");
    };
    assert!(error.to_string().contains("/etc/hostname"), "{error}");
}
