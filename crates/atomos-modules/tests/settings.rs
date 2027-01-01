// SPDX-License-Identifier: Apache-2.0

//! The three settings every machine has: its time, its keys and its language.
//!
//! Each is checked the way the thing that reads it would: the timezone by
//! following `/etc/localtime`, the keyboard by the two files the console and
//! the graphical stack read, the locale by what systemd reads and what PAM
//! reads -- the machine's, and a command-line session's. Reading back the
//! file the module just wrote would only prove the module can write files
//! (§7); what is asserted here is the *format* each consumer needs.

mod common;

use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::build::Build;
use atomos_modulekit::rootfs::{Content, Rootfs};

use common::build;
use common::files::text;
use common::sandboxes::Nothing;

/// The machine `gw`, its file empty, at the one site of its project, whose
/// timezone is `zone`.
fn zoned(zone: &str) -> atomos_config::schema::Config {
    common::on(
        &format!("sites:\n  - name: home\n    timezone: {zone}\n"),
        "",
    )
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
    let rootfs = common::build_config(&zoned("Europe/Berlin"), &Nothing);
    assert_eq!(
        target(&rootfs, "/etc/localtime"),
        "/usr/share/zoneinfo/Europe/Berlin"
    );
}

#[test]
fn the_recommended_timezone_utc_replaces_what_the_image_had() {
    // The case's project writes no site, and the tests' reader writes the
    // choice as atomos recommends it, a site on UTC (decision 0100). tzdata
    // makes /etc/localtime point at Etc/UTC. A module that could not replace
    // a link would leave the image's answer in place and report success.
    let rootfs = build("", &Nothing);
    assert_eq!(target(&rootfs, "/etc/localtime"), "/usr/share/zoneinfo/UTC");
}

#[test]
fn there_is_no_second_place_holding_the_timezone() {
    // /etc/timezone is Debian's, holds the same fact in another notation, and
    // is deliberately not written (§11c): two places are one to change and one
    // to forget.
    let rootfs = common::build_config(&zoned("Europe/Berlin"), &Nothing);
    assert!(!rootfs.exists("/etc/timezone"));
}

#[test]
fn a_zone_the_image_does_not_have_is_refused_rather_than_linked_to() {
    // A dangling /etc/localtime is a machine that quietly runs on UTC, and
    // nothing about it looks wrong afterwards.
    // The schema accepts the shape; the image is what has no such zone.
    let config = zoned("Europe/Atlantis");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut rootfs = common::image();
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut rootfs,
        &common::nothing_to_read(),
        &common::sandboxes::Nothing,
        &Cache::none(),
    ) else {
        panic!("a zone that is not in the image should be refused");
    };
    let rendered = atomos_error::said(&error);
    assert!(rendered.contains("Europe/Atlantis"), "{rendered}");
    assert!(rendered.contains("quietly run on UTC"), "{rendered}");
}

#[test]
fn a_region_is_not_a_zone() {
    // `Europe` is a directory under /usr/share/zoneinfo, so it is there --
    // and a link to it is a machine on UTC.
    // The schema accepts the shape; the image is what has no such zone.
    let config = zoned("Europe");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut rootfs = common::image();
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut rootfs,
        &common::nothing_to_read(),
        &common::sandboxes::Nothing,
        &Cache::none(),
    ) else {
        panic!("a region should be refused");
    };
    let rendered = atomos_error::said(&error);
    assert!(rendered.contains("a directory of zones"), "{rendered}");
}

// --- the keyboard ------------------------------------------------------

#[test]
fn the_keyboard_is_written_for_the_console_and_for_everything_else() {
    // One fact, two spellings, one file -- and the second name for it is the
    // link Debian's own tmpfiles rule writes, so nothing has to win.
    let rootfs = build("keyboard: de\n", &Nothing);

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
fn the_name_systemd_reads_it_under_is_the_link_debian_writes() {
    // A *file* there survives until the next package install and then quietly
    // becomes this link, taking the keymap with it: an `L+` tmpfiles rule
    // removes what is in the way, and a dpkg trigger runs those on every
    // install. Found by looking at a built image.
    use atomos_modulekit::rootfs::Content;

    let rootfs = build("keyboard: de\n", &Nothing);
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
fn the_recommended_keyboard_us_says_where_it_came_from() {
    // The case writes no layout, and the tests' reader writes the choice as
    // atomos recommends it, `us` (decision 0100).
    let rootfs = build("", &Nothing);
    let keyboard = text(&rootfs, "/etc/default/keyboard");
    assert!(keyboard.contains("KEYMAP=us"), "{keyboard}");
    assert!(keyboard.starts_with("# Written by atomos:"), "{keyboard}");
    assert!(keyboard.contains("keyboard"), "{keyboard}");
}

// --- the locale --------------------------------------------------------

#[test]
fn the_locale_is_one_file_under_two_names() {
    // systemd reads /etc/locale.conf and PAM reads /etc/default/locale. A
    // machine with both as files has a locale for its services and another for
    // its people; a link is one place with two names.
    let rootfs = build("locale: de_DE.UTF-8\n", &Nothing);

    assert!(text(&rootfs, "/etc/locale.conf").contains("LANG=de_DE.UTF-8"));
    assert_eq!(target(&rootfs, "/etc/default/locale"), "../locale.conf");
}

#[test]
fn a_locale_that_has_to_be_compiled_is_declared_as_one() {
    // locale.gen is not where the setting is -- it is the declaration that
    // this locale should be built, and what the `locales` package compiles.
    let rootfs = build("locale: de_DE.UTF-8\n", &Nothing);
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
    impl atomos_modulekit::sandbox::Sandbox for Recording {
        fn facility(&self) -> Option<&dyn atomos_modulekit::facility::Facility> {
            Some(&common::sandboxes::StandIn)
        }

        fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
            Some(&common::sandboxes::Chooses)
        }

        fn run(
            &self,
            _: &mut Rootfs,
            grant: &atomos_modulekit::sandbox::Grant,
        ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
            let commands = grant.commands();
            let mut asked = self.0.lock().expect("nothing else holds it");
            asked.extend(common::sandboxes::handed(commands));
            Ok(())
        }
    }
    let installed = |source: &str| {
        let config = common::alone(source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        let recording = Recording(std::sync::Mutex::default());
        let mut rootfs = common::image();
        run::run(
            &plan,
            &registry,
            &mut rootfs,
            &common::nothing_to_read(),
            &recording,
            &Cache::none(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let asked = recording.0.lock().expect("nothing else holds it").clone();
        asked.contains(&"locales".to_owned())
    };
    assert!(installed("locale: de_DE.UTF-8\n"));
    assert!(
        !installed(""),
        "C.UTF-8 comes compiled with the C library and needs nothing"
    );
}

#[test]
fn the_locale_that_is_built_into_the_c_library_is_not_asked_for() {
    // C.UTF-8 has nothing to generate, and asking for it in locale.gen is
    // asking for a locale that is not in the list of ones that can be built.
    let rootfs = build("", &Nothing);
    assert!(text(&rootfs, "/etc/locale.conf").contains("LANG=C.UTF-8"));
    assert!(!rootfs.exists("/etc/locale.gen"));
}

/// Verifies: REQ-CLI-297. Technique: partition. Oracle: specification (decision
/// 0413 point 6; `pam_env.conf(5)`, and Linux-PAM 1.7.0's refusal to take away
/// a variable a session does not hold, measured on Debian 13).
#[test]
fn every_machine_s_command_line_speaks_english_whatever_its_locale() {
    // The command line's locale is the same on a German machine as on one
    // of the C library's own: pam_env's file sets LANG and, each in turn,
    // sets and takes away every other variable that chooses a locale; and
    // run0's stack takes Debian's sessions and then that file, last.
    for source in ["locale: de_DE.UTF-8\n", ""] {
        let rootfs = build(source, &Nothing);
        let rules = text(&rootfs, atomos_config::schema::COMMAND_LINE_LOCALE);
        let lines: Vec<&str> = rules
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        let mut expected = vec!["LANG OVERRIDE=C.UTF-8".to_owned()];
        for variable in [
            "LANGUAGE",
            "LC_ALL",
            "LC_CTYPE",
            "LC_NUMERIC",
            "LC_TIME",
            "LC_COLLATE",
            "LC_MONETARY",
            "LC_MESSAGES",
            "LC_PAPER",
            "LC_NAME",
            "LC_ADDRESS",
            "LC_TELEPHONE",
            "LC_MEASUREMENT",
            "LC_IDENTIFICATION",
        ] {
            expected.push(format!("{variable} OVERRIDE=C.UTF-8"));
            expected.push(variable.to_owned());
        }
        assert_eq!(lines, expected, "{source:?}");
        let stack = text(&rootfs, "/etc/pam.d/systemd-run0");
        let stack: Vec<&str> = stack
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(
            stack,
            [
                "@include common-auth",
                "@include common-account",
                "@include common-session",
                "session\trequired\tpam_env.so readenv=0 user_readenv=0 \
                 conffile=/etc/security/command-line-locale.conf",
            ],
            "{source:?}"
        );
    }
}

/// Verifies: REQ-CLI-297. Technique: partition -- a stack of a package's in
/// `/etc` and in `/usr/lib`, and atomos's own already there. Oracle:
/// specification (the review of commandlinelocale, finding 3: atomos's
/// stack, written because Debian ships none, would replace or hide one a
/// package brought).
#[test]
fn run0_s_stack_is_written_only_where_no_package_ships_one() {
    let german = common::alone("locale: de_DE.UTF-8\n");
    for packaged in ["/etc/pam.d/systemd-run0", "/usr/lib/pam.d/systemd-run0"] {
        let mut image = common::image();
        image
            .write(
                packaged,
                b"@include common-session\nsession optional pam_umask.so\n",
                0o644,
            )
            .expect("a file");
        let Err(why) = common::try_build_into(&mut image, &german, &Nothing) else {
            panic!("run0's stack was written over the one a package ships at {packaged}");
        };
        assert!(
            why.contains(&format!(
                "a package ships run0's own PAM stack, {packaged}, which atomos's \
                 /etc/pam.d/systemd-run0 would replace or hide"
            )),
            "{why}"
        );
    }
    // A stack that is atomos's own, as a build before left it, is no
    // package's.
    let ours = text(
        &common::build("locale: de_DE.UTF-8\n", &Nothing),
        "/etc/pam.d/systemd-run0",
    );
    let mut image = common::image();
    image
        .write("/etc/pam.d/systemd-run0", ours.as_bytes(), 0o644)
        .expect("a file");
    common::try_build_into(&mut image, &german, &Nothing)
        .unwrap_or_else(|why| panic!("atomos's own stack refused: {why}"));
    assert_eq!(text(&image, "/etc/pam.d/systemd-run0"), ours);
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::step::Step;

    let mut rootfs = common::image();
    let modules: Vec<(&str, Box<dyn atomos_modulekit::module::Legacy>)> = vec![
        ("timezone", Box::new(atomos_modules::timezone::Timezone)),
        ("keyboard", Box::new(atomos_modules::keyboard::Keyboard)),
        ("locale", Box::new(atomos_modules::locale::Locale)),
    ];

    for (id, module) in modules {
        let Err(error) = module.run(
            &Step::new(
                atomos_modulekit::module::ModuleId::new(id),
                "do the thing",
                atomos_modulekit::limit::Limit::minutes(1),
            ),
            &mut Build {
                image: &mut rootfs,
                sources: &common::nothing_to_read(),
                sandbox: &common::sandboxes::Nothing,
                written: &atomos_modulekit::written::Written::default(),
            },
        ) else {
            panic!("{id} took a step with nothing in it");
        };
        assert!(
            error.to_string().contains(id),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            error.to_string().contains("the planner does not produce"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

// --- what the machine answers to ---------------------------------------

#[test]
fn a_machine_can_resolve_its_own_name() {
    // `hostname` reads a file and `hostname -f` resolves, so a machine with
    // only /etc/hostname is one whose own fully qualified name does not exist
    // as far as anything on it can tell. Found by asking a booted machine.
    let image = common::build_config(
        &common::projects::machine(
            "name: office\ndomain: office.example.com\nmachines:\n  - name: gw01\n    \
             instances: one\n",
            "gw01",
            "",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        &Nothing,
    );
    let hosts = text(&image, "/etc/hosts");

    assert!(hosts.contains("127.0.0.1\tlocalhost\n"), "{hosts}");
    assert!(
        hosts.contains("127.0.1.1\tgw01.office.example.com gw01\n"),
        "the fully qualified name first, which is what `hostname -f` answers with:\n{hosts}"
    );
}

#[test]
fn a_machine_with_no_domain_answers_to_its_name_alone() {
    let hosts = text(&build("", &Nothing), "/etc/hosts");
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
        &common::build_on(
            "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
             vlan: 10\n  - name: wan\n    internet: exposed\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: \
             provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
            &Nothing,
        ),
        "/etc/hosts",
    );
    assert!(!hosts.contains("192.168"), "{hosts}");
    // And IPv6 has no line at all, because IPv6 is off.
    assert!(!hosts.contains("::1"), "{hosts}");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_tree_that_refuses_the_hostname_says_which_file() {
    // `/etc` as a link is how a package would make a write land somewhere
    // else, and it is refused rather than followed -- with the file named, so
    // the failure says which of the machine's names could not be written.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = Rootfs::new();
    image
        .undergo(
            &[],
            vec![(
                "etc".to_owned(),
                atomos_modulekit::rootfs::Entry::symlink("usr/etc"),
            )],
        )
        .expect("laid as a package lays it");
    let Err(error) = atomos_modules::hostname::Hostname.run(
        &Step::new(
            atomos_modules::hostname::ID,
            "call the machine gw",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("hostname", "gw"),
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("nothing can be written through a link");
    };
    assert!(
        error.to_string().contains("/etc/hostname"),
        "{}",
        atomos_error::said(&error)
    );
}

// --- what reads them (§7) -----------------------------------------------

/// What `program` prints with `arguments` and `environment`, and whether it
/// ran to the end: the image's program, Debian's pinned with the data it
/// reads -- the zones, the keyboards, the locales -- and laid over the
/// machine's (decision 0077).
fn asked(program: &str, arguments: &[&str], environment: &[(&str, &str)]) -> (bool, String) {
    let out = atomos_testkit::run::pinned(program)
        .args(arguments)
        .envs(environment.iter().copied())
        .env("LANG", "C")
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "{program} runs; the mechanism stage lays it out: {}",
                atomos_error::said(&error)
            )
        });
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// The C library, reading the zone the link names: the image's zone data at
/// the same path, for a moment in summer and one in winter -- Berlin keeps
/// summer time, Sao Paulo has not since 2019.
#[test]
#[ignore = "an oracle: needs the pinned date and zone data, and the mechanism stage runs it"]
fn the_c_library_reads_the_zone_the_link_names() {
    let (summer, winter) = ("@1782043200", "@1768478400");
    for (zone, expected) in [
        ("Europe/Berlin", ["CEST+0200", "CET+0100"]),
        ("America/Sao_Paulo", ["-03-0300", "-03-0300"]),
    ] {
        let rootfs = common::build_config(&zoned(zone), &Nothing);
        let zone_file = target(&rootfs, "/etc/localtime");
        let read: Vec<String> = [summer, winter]
            .into_iter()
            .map(|moment| {
                let (worked, said) = asked(
                    "date",
                    &["-d", moment, "+%Z%z"],
                    &[("TZ", &format!(":{zone_file}"))],
                );
                assert!(worked, "{zone}: {said}");
                said.trim().to_owned()
            })
            .collect();
        assert_eq!(read, expected, "{zone} through {zone_file}");
    }
}

/// The console's keymap as Debian compiles it from what the file says:
/// `ckbcomp` reads the file's own variables -- it is a shell fragment, and
/// sourced as one -- and `loadkeys` turns its keymap into the kernel's
/// table without loading it. A German keyboard has Z where an American one
/// has Y, keycode 21: U+007A and U+0079, as ckbcomp writes them.
#[test]
#[ignore = "an oracle: needs the pinned ckbcomp, loadkeys and X keyboard data, and the mechanism stage runs it"]
fn the_console_compiles_the_keymap_the_file_names() {
    for (keyboard, letter) in [("de", "U+007a"), ("us", "U+0079")] {
        let rootfs = build(&format!("keyboard: {keyboard}\n"), &Nothing);
        let temporary = tempfile::Builder::new()
            .prefix(&format!("atomos-keyboard-{keyboard}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let file = temporary.path().join("keyboard");
        std::fs::write(&file, text(&rootfs, "/etc/default/keyboard")).expect("written");
        let (worked, said) = asked(
            "sh",
            &[
                "-c",
                // ckbcomp says what it could not map and exits 2 for it on
                // every layout; what it made is what loadkeys is asked.
                // An empty variant or option is not one, and not passed.
                ". \"$1\" && { ckbcomp -model \"$XKBMODEL\" -layout \"$XKBLAYOUT\" \
                 ${XKBVARIANT:+-variant \"$XKBVARIANT\"} ${XKBOPTIONS:+-option \"$XKBOPTIONS\"} \
                 2>/dev/null > \"$1.map\"; loadkeys -u -m \"$1.map\" > /dev/null; } && grep \
                 '^keycode 21 = ' \"$1.map\"",
                "sh",
                &file.to_string_lossy(),
            ],
            &[],
        );
        assert!(worked, "{keyboard}: {said}");
        assert!(
            said.starts_with(&format!("keycode 21 = +{letter}")),
            "{keyboard}: {said}"
        );
    }
}

/// The C library's own compiler, given what `locale.gen` lists, and the C
/// library reading what it compiled for the name `locale.conf` sets: the
/// currency of the country the locale is for.
#[test]
#[ignore = "an oracle: needs the pinned localedef, locale and locale sources, and the mechanism stage runs it"]
fn the_c_library_compiles_and_reads_the_locale_the_files_name() {
    for (locale, currency) in [("de_DE.UTF-8", "€"), ("pt_BR.UTF-8", "R$")] {
        let rootfs = build(&format!("locale: {locale}\n"), &Nothing);
        let listed = text(&rootfs, "/etc/locale.gen");
        let line = listed
            .lines()
            .find(|line| !line.starts_with('#') && !line.is_empty())
            .expect("a locale to compile");
        let (name, charmap) = line.split_once(' ').expect("a locale and its charset");
        let (source, _) = name.split_once('.').expect("a locale with its charset");
        let set = text(&rootfs, "/etc/locale.conf");
        let lang = set
            .lines()
            .find_map(|line| line.strip_prefix("LANG="))
            .expect("LANG set");
        let temporary = tempfile::Builder::new()
            .prefix(&format!("atomos-locale-{source}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let directory = temporary.path();
        let (compiled, said) = asked(
            "localedef",
            &[
                "-i",
                source,
                "-f",
                charmap,
                &directory.join(name).to_string_lossy(),
            ],
            &[],
        );
        assert!(compiled, "{line}: {said}");
        let (read, said) = asked(
            "locale",
            &["-k", "LC_MONETARY"],
            &[("LOCPATH", &directory.to_string_lossy()), ("LC_ALL", lang)],
        );
        assert!(read, "{lang}: {said}");
        assert!(
            said.contains(&format!("currency_symbol=\"{currency}\"")),
            "{lang}: {said}"
        );
    }
}
