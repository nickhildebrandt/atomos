// SPDX-License-Identifier: Apache-2.0

//! The tests of the build systems' forms: each kind's spelling, its
//! fields and what it refuses at its line.

use super::{Build, Switch, Toggle, Written};
use crate::effective::Format;

fn build(text: &str) -> Result<Build, atomos_yaml::Error> {
    atomos_yaml::read(text)
}

/// A Go build of one program, built without cgo.
const GO: &str = "go:\n  programs:\n    - package: ./cmd/a\n      name: a\n      verified_in: \
                  [Makefile:1]\n  switches:\n    - disable: cgo\n      verified_in: [Makefile:1]\n      \
                  reason: {upstream: [Makefile:1]}\n";

/// A Go build's one program, as a test of its parts writes it.
const GO_PROGRAM: &str =
    "  programs:\n    - package: ./cmd/a\n      name: a\n      verified_in: [Makefile:1]\n";

/// A Go build's one C definition, as a test of its parts writes it.
const GO_DEFINITIONS: &str =
    "  definitions:\n    definitions: [-DA=1]\n    verified_in: [Makefile:3]\n";

/// A Go build of `programs`, `more` and the switches `switches`.
fn go_with(programs: &str, more: &str, switches: &[&str]) -> Result<Build, atomos_yaml::Error> {
    let mut listed = String::new();
    for toggle in switches {
        listed.push_str("    - ");
        listed.push_str(toggle);
        listed.push_str("\n      verified_in: [Makefile:2]\n      reason: {row: M24.74}\n");
    }
    build(&format!("go:\n{programs}{more}  switches:\n{listed}"))
}

fn word(text: &str) -> super::Word {
    super::Word::try_from(text.to_owned()).expect("a word")
}

/// Requirement: each kind spells a switch as its build system takes it
/// (the module's table). Technique: decision table over kind and
/// toggle. Oracle: autoconf's, meson's, `CMake`'s, OpenSSL's `Configure`,
/// cargo's and Kconfig's documented spellings.
#[test]
fn each_kind_spells_each_switch_as_its_build_system_takes_it() {
    let kinds = [
        (
            "autotools: {}\n",
            [
                "--enable-a",
                "--disable-a",
                "--with-a",
                "--without-a",
                "--a=v",
                "",
            ],
        ),
        (
            "meson: {}\n",
            ["-Da=enabled", "-Da=disabled", "", "", "-Da=v", "-Da="],
        ),
        (
            "cmake: {}\n",
            ["-Da=ON", "-Da=OFF", "", "", "-Da=v", "-Da="],
        ),
        (
            KERNEL,
            [
                "CONFIG_a=y",
                "# CONFIG_a is not set",
                "",
                "",
                "CONFIG_a=\"v\"",
                "CONFIG_a=\"\"",
            ],
        ),
        ("cargo:\n  directory: x\n", ["a", "", "", "", "", ""]),
        (GO, ["a", "", "", "", "-X a=v", ""]),
    ];
    let toggles = [
        Toggle::Enable(word("a"), None),
        Toggle::Disable(word("a")),
        Toggle::With(word("a"), None),
        Toggle::Without(word("a")),
        Toggle::Set(word("a"), word("v")),
        Toggle::Clear(word("a")),
    ];
    for (text, spellings) in kinds {
        let build = build(text).expect("a build");
        for (toggle, spelled) in toggles.iter().zip(spellings) {
            let said = build.spelled(toggle);
            if spelled.is_empty() {
                assert!(said.is_err(), "{text} {toggle:?}");
            } else {
                assert_eq!(said.as_deref(), Ok(spelled), "{text} {toggle:?}");
            }
        }
    }
    let autotools = build("autotools: {}\n").expect("autotools");
    assert_eq!(
        autotools.spelled(&Toggle::With(word("a"), Some(word("v")))),
        Ok("--with-a=v".to_owned())
    );
    // configure's feature and package options are switches of their
    // own kinds, never `set`: one spelling each.
    for kind in ["enable", "disable", "with", "without"] {
        let said = autotools.spelled(&Toggle::Set(word(&format!("{kind}-a")), word("v")));
        assert_eq!(
            said.map_err(|refused| refused.to_string()),
            Err(format!(
                "set: {kind}-a is no switch a autotools build spells: configure's --enable-, \
                 --disable-, --with- and --without- options are switches of those kinds, \
                 each with its value"
            ))
        );
    }
    let make = "make:\n  configure: Configure\n  platform:\n    name: linux-x86_64\n    \
                verified_in: [a:1]\n  install:\n    targets: [install_sw]\n    \
                verified_in: [a:2]\n";
    let make = build(make).expect("make");
    assert_eq!(make.spelled(&toggles[0]), Ok("enable-a".to_owned()));
    assert_eq!(make.spelled(&toggles[1]), Ok("no-a".to_owned()));
    assert_eq!(make.spelled(&toggles[4]), Ok("--a=v".to_owned()));
    assert!(make.spelled(&toggles[2]).is_err());
    assert!(make.spelled(&toggles[5]).is_err());
}

/// Requirement: cargo's and Go's builds spell their own switches as their
/// tools take them -- cargo's default features turned off, Go's cgo
/// turned on and off -- and a Go build turns off cgo alone (the module's
/// table). Technique: one case per spelling and the refusal. Oracle:
/// cargo's `--no-default-features` and Go's `CGO_ENABLED`.
#[test]
fn cargo_and_go_spell_their_own_switches_as_their_tools_take_them() {
    let cargo = build("cargo:\n  directory: x\n").expect("cargo");
    // Every kind but the headers and an unread autotools build is read.
    assert!(cargo.read());
    assert_eq!(
        cargo.spelled(&Toggle::Disable(word("default"))),
        Ok("--no-default-features".to_owned())
    );
    let go = build(GO).expect("go");
    assert_eq!(
        go.spelled(&Toggle::Enable(word("cgo"), None)),
        Ok("CGO_ENABLED=1".to_owned())
    );
    assert_eq!(
        go.spelled(&Toggle::Disable(word("cgo"))),
        Ok("CGO_ENABLED=0".to_owned())
    );
    let refused = go
        .spelled(&Toggle::Disable(word("netgo")))
        .expect_err("a tag taken away");
    assert!(
        refused.to_string().contains("turns off only cgo"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Requirement: a string option is set to nothing by a switch of its
/// own, `clear`, which takes no value -- a [`Word`] is never empty -- and
/// is held to the empty value in its build's record (systemd's
/// `dns-servers` and `sbat-distro`: no fallback DNS server, no SBAT
/// entry read from the build host's `/etc/os-release`). Technique:
/// equivalence partitioning -- cleared, cleared with a value, cleared
/// beside another kind. Oracle: meson's `-DN=` (an empty string option)
/// and the switch grammar's rule of exactly one kind.
#[test]
fn a_cleared_option_is_set_to_nothing_and_held_to_the_empty_value() {
    let reason = "      verified_in: [meson_options.txt:1]\n      reason: {row: M24.2}\n";
    let cleared =
        build(&format!("meson:\n  switches:\n    - clear: a\n{reason}")).expect("a cleared option");
    let [switch] = cleared.switches() else {
        panic!("one switch")
    };
    assert_eq!(switch.toggle(), &Toggle::Clear(word("a")));
    assert_eq!(switch.toggle().kind(), "clear");
    assert!(!switch.turns_on());
    assert_eq!(switch.spelled(), "-Da=");
    let held = switch.held().expect("held");
    assert_eq!((held.key.as_str(), held.value.as_deref()), ("a", Some("")));
    assert_eq!(held.said(Format::Meson), "a ''");
    for (text, says) in [
        (
            format!("meson:\n  switches:\n    - clear: a\n      value: v\n{reason}"),
            "clear: a takes no value",
        ),
        (
            format!("meson:\n  switches:\n    - clear: a\n      set: a\n      value: v\n{reason}"),
            "exactly one",
        ),
        (
            format!("autotools:\n  switches:\n    - clear: a\n      conditional: A\n{reason}"),
            "clear: a is no switch a autotools build spells",
        ),
    ] {
        let refused = build(&text).expect_err(&text);
        assert!(
            refused.to_string().contains(says),
            "{text}: {}",
            atomos_error::said(&refused)
        );
    }
}

/// Requirement: a build is exactly one kind, and its switches are each
/// one toggle its kind spells, cited (decision 0282, S3; decision
/// 0300). Technique: equivalence partitioning of malformed input.
/// Oracle: the shapes' rules.
#[test]
fn a_build_is_one_kind_whose_switches_are_each_one_cited_toggle_it_spells() {
    for (text, says) in [
        ("{}\n", "exactly one"),
        ("autotools: {}\nmeson: {}\n", "exactly one"),
        (
            "cargo:\n  directory: x\n  switches:\n    - disable: gz\n      verified_in: [a:1]\n      \
             reason: {row: M24.2}\n",
            "disables only",
        ),
        (
            "meson:\n  switches:\n    - with: a\n      verified_in: [a:1]\n      reason: {row: \
             M24.2}\n",
            "no switch a meson build",
        ),
    ] {
        let refused = build(text).expect_err(text);
        assert!(
            refused.to_string().contains(says),
            "{text}: {}",
            atomos_error::said(&refused)
        );
    }
    let switch = |text: &str| atomos_yaml::read::<Written>(text);
    for (text, says) in [
        ("enable: a\ndisable: b\nverified_in: [a:1]\n", "exactly one"),
        ("verified_in: [a:1]\n", "exactly one"),
        ("enable: a\nverified_in: []\n", "says nowhere"),
        (
            "disable: a\nvalue: b\nverified_in: [a:1]\n",
            "takes no value",
        ),
        ("set: a\nverified_in: [a:1]\n", "names no value"),
        (
            "enable: a\nvalue: \"no\"\nverified_in: [a:1]\n",
            "enable: a with value no is enable: a alone or its opposite",
        ),
        (
            "with: a\nvalue: \"yes\"\nverified_in: [a:1]\n",
            "with: a with value yes is with: a alone or its opposite",
        ),
    ] {
        let text = format!("{text}reason: {{row: M24.2}}\n");
        let refused = switch(&text).expect_err(&text);
        assert!(
            refused.to_string().contains(says),
            "{text}: {}",
            atomos_error::said(&refused)
        );
    }
    let read =
        switch("with: a\nvalue: b\nverified_in: [configure.ac:1]\nreason: {decision: \"0261\"}\n")
            .expect("with");
    assert_eq!(read.toggle, Toggle::With(word("a"), Some(word("b"))));
}

/// Requirement: every switch states its reason, so that a builder's
/// choice is told from a decision; a switch without one does not parse
/// (brief recipeeffective, item 1). Technique: construction -- the
/// switch's one constructor -- shown by the missing field and by each
/// kind of reason. Oracle: item 1's rule.
#[test]
fn a_switch_without_its_reason_is_refused() {
    let switch = |text: &str| atomos_yaml::read::<Written>(text);
    let refused = switch("enable: a\nverified_in: [a:1]\n").expect_err("no reason");
    assert!(
        atomos_error::said(&refused).contains("line 1, column 1: missing field `reason`"),
        "{}",
        atomos_error::said(&refused)
    );
    let read =
        switch("enable: a\nverified_in: [a:1]\nreason: {upstream: [b:2]}\n").expect("a reason");
    assert_eq!(read.reason.at("v1"), "upstream b:2@v1");
    assert!(read.toggle.turns_on() && read.symbol.is_none());
    let off = switch("without: a\nverified_in: [a:1]\nreason: {row: M24.2}\n").expect("off");
    assert!(!off.toggle.turns_on());
    // Read with its build, a switch is what it was written as, spelled
    // by its kind.
    let built = build(
        "cmake:\n  switches:\n    - disable: a\n      verified_in: [a:1]\n      reason: {row: \
         M24.2}\n",
    )
    .expect("a build");
    let switch = &built.switches()[0];
    assert_eq!(switch.toggle(), &Toggle::Disable(word("a")));
    assert_eq!(switch.spelled(), "-Da=OFF");
    assert_eq!(switch.reason().at("v1"), "row M24.2");
    assert_eq!(switch.verified_in().iter().count(), 1);
    assert!(!switch.turns_on());
}

/// Requirement: an autotools switch names what of `config.log` it
/// decides -- an automake conditional or a `config.h` definition -- or
/// why its package records none, and no other kind's switch names one
/// (brief recipeeffective, item 2: "the define each switch decides
/// named and read back"). Technique: decision table over the build's
/// kind and the symbol's presence and form. Oracle: item 2's rule.
#[test]
fn an_autotools_switch_names_what_of_config_log_it_decides() {
    let reason = "      reason: {row: M24.2}\n";
    let autotools = |symbol: &str| {
        build(&format!(
            "autotools:\n  switches:\n    - enable: a\n      verified_in: [a:1]\n{reason}{symbol}"
        ))
    };
    let held = |symbol: &str| {
        autotools(symbol).expect("a build").switches()[0]
            .held()
            .map(|requested| requested.said(Format::Autoconf))
            .map_err(Clone::clone)
    };
    assert_eq!(
        held("      conditional: BUILD_A\n"),
        Ok("conditional BUILD_A true".to_owned())
    );
    assert_eq!(
        held("      define: HAVE_A\n"),
        Ok("define HAVE_A 1".to_owned())
    );
    assert_eq!(
        held("      summary: Systemd support\n"),
        Ok("summary Systemd support yes".to_owned())
    );
    for (symbol, says) in [
        ("", "an autotools switch names what of config.log"),
        ("      summary: \" a\"\n", "no label"),
        ("      summary: \"a: b\"\n", "no label"),
        ("      summary: \"\"\n", "no label"),
        ("      summary: a\n      define: HAVE_A\n", "at most one"),
        (
            "      conditional: BUILD_A\n      define: HAVE_A\n",
            "at most one",
        ),
    ] {
        let refused = autotools(symbol).expect_err(symbol);
        assert!(
            atomos_error::said(&refused).contains(says),
            "{symbol}: {}",
            atomos_error::said(&refused)
        );
    }
    let refused = build(&format!(
        "meson:\n  switches:\n    - enable: a\n      verified_in: [a:1]\n{reason}      \
         conditional: BUILD_A\n"
    ))
    .expect_err("a meson switch with a symbol");
    assert!(
        atomos_error::said(&refused).contains("only an autotools switch"),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = build(&format!(
        "autotools:\n  switches:\n    - set: a\n      value: b\n      verified_in: [a:1]\n\
         {reason}      conditional: HAVE_A\n"
    ))
    .expect_err("a valued switch with a conditional");
    assert!(
        atomos_error::said(&refused).contains("not a value"),
        "{}",
        atomos_error::said(&refused)
    );
    // A summary line says on or off, never the value a switch gives.
    let refused = build(&format!(
        "autotools:\n  switches:\n    - with: a\n      value: /b\n      verified_in: [a:1]\n\
         {reason}      summary: A\n"
    ))
    .expect_err("a valued switch held to a summary line");
    assert!(
        atomos_error::said(&refused).contains("a switch that sets one names an output variable"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Requirement: a switch is held by the output variable it sets or by
/// the definition it decides, with the text config.log records of it
/// where that is not the switch's own -- and a recorded text only where
/// a symbol holds one (the review of gnupart, finding 5: glibc's one
/// configure). Technique: decision table over the toggle's kind, the
/// symbol and `records`. Oracle: autoconf's manual ("Setting Output
/// Variables", "Defining C Preprocessor Symbols") and glibc's
/// `configure.ac` at 21db70be, as its recipe cites it.
#[test]
fn a_switch_is_held_by_its_output_or_the_definition_it_records() {
    let held = |toggle: &str, symbol: &str| {
        let text = format!(
            "autotools:\n  switches:\n    - {toggle}\n      verified_in: [a:1]\n      \
             reason: {{row: M24.5}}\n{symbol}"
        );
        build(&text).expect(&text).switches()[0]
            .held()
            .map(|requested| requested.said(Format::Autoconf))
            .map_err(Clone::clone)
    };
    for (toggle, symbol, said) in [
        (
            "set: a\n      value: b",
            "      output: a_b\n",
            "output a_b b",
        ),
        (
            "with: a\n      value: -march=x86-64",
            "      output: a\n",
            "output a -march=x86-64",
        ),
        (
            "variable: a\n      value: /usr/lib",
            "      output: a\n",
            "output a /usr/lib",
        ),
        ("enable: a", "      output: use_a\n", "output use_a yes"),
        ("disable: a", "      output: use_a\n", "output use_a no"),
        ("without: a", "      output: have_a\n", "output have_a no"),
        (
            "enable: a",
            "      output: a\n      records: \"=2\"\n",
            "output a =2",
        ),
        (
            "set: a\n      value: strong",
            "      define: LEVEL\n      records: \"3\"\n",
            "define LEVEL 3",
        ),
        (
            "enable: a",
            "      define: CONTROL\n      records: cet_elf_property\n",
            "define CONTROL cet_elf_property",
        ),
        // A value as the record keeps it, a definition made empty or a
        // space among them (jemalloc's).
        (
            "enable: a",
            "      define: A\n      records: \"\"\n",
            "define A defined as nothing",
        ),
        (
            "enable: a",
            "      define: A\n      records: \" 1\"\n",
            "define A  1",
        ),
        (
            "enable: hashes\n      value: yescrypt",
            "      output: hashes_enabled\n",
            "output hashes_enabled yescrypt",
        ),
    ] {
        assert_eq!(
            held(toggle, symbol),
            Ok(said.to_owned()),
            "{toggle} {symbol}"
        );
    }
    assert_eq!(
        Toggle::With(word("a"), None).value(),
        None,
        "a with without a value sets none"
    );
    // A clear sets its option to the empty string, the value meson's
    // and CMake's `-D<name>=` give it.
    assert_eq!(
        Toggle::Clear(word("a")).value(),
        Some(""),
        "a clear sets the empty value"
    );
}

/// Requirement: a recorded text is said only where a definition or an
/// output variable holds one, printable ASCII and spaces, at most 256
/// characters, empty among them, and
/// a switch that sets a value names a symbol that holds it (the review
/// of gnupart, finding 5). Technique: one breaker per refusal. Oracle:
/// the refusal each names.
#[test]
fn a_recorded_text_is_one_a_symbol_holds() {
    let refused = |toggle: &str, symbol: &str| {
        let text = format!(
            "autotools:\n  switches:\n    - {toggle}\n      verified_in: [a:1]\n      \
             reason: {{row: M24.5}}\n{symbol}"
        );
        atomos_error::said(&build(&text).expect_err(&text))
    };
    for (toggle, symbol, says) in [
        (
            "enable: a",
            "      conditional: A\n      records: \"1\"\n",
            "a: records names the value a define, an inverse_define, an output variable",
        ),
        (
            "enable: a",
            "      summary: A\n      records: \"1\"\n",
            "records names the value",
        ),
        (
            "enable: a",
            "      define: A\n      records: \"\\t\"\n",
            "printable ASCII",
        ),
        (
            "enable: a",
            "      records: \"1\"\n",
            "records names the value",
        ),
        (
            "set: a\n      value: b",
            "      conditional: A\n",
            "a switch that sets one names an output variable",
        ),
        (
            "enable: a",
            "      define: A\n      output: a\n",
            "one of conditional, define, inverse_define, summary, output or checked",
        ),
    ] {
        let said = refused(toggle, symbol);
        assert!(said.contains(says), "{toggle} {symbol}: {said}");
    }
}

/// Requirement: a meson recipe sets no `auto_features` of its own:
/// every meson plan sets `-Dauto_features=disabled` itself and holds
/// it, so that no feature is the build host's and one a recipe wants
/// is a switch of its own (brief recipeeffective, item 2; review of
/// fix round 1, finding 7). Technique: construction -- a meson switch
/// on it refused where it is read, whichever value it asks. Oracle:
/// meson's built-in option, "override value of all 'auto' features".
#[test]
fn a_meson_recipe_sets_no_auto_features_of_its_own() {
    let reason = "      verified_in: [meson_options.txt:1]\n      reason: {row: M24.2}\n";
    for toggle in [
        "enable: auto_features",
        "disable: auto_features",
        "set: auto_features\n      value: enabled",
    ] {
        let refused =
            build(&format!("meson:\n  switches:\n    - {toggle}\n{reason}")).expect_err(toggle);
        assert!(
            atomos_error::said(&refused).contains(
                "auto_features: every meson build is configured with -Dauto_features=disabled"
            ),
            "{toggle}: {}",
            atomos_error::said(&refused)
        );
    }
    // Another kind's option of that name is its own.
    build(&format!(
        "cmake:\n  switches:\n    - enable: auto_features\n{reason}"
    ))
    .expect("a cmake option of that name");
}

/// Requirement: no switch sets the build type the plan passes and
/// holds, nor a setting of the build system's own -- the compiler, the
/// flags, which are the profile's, instrumentation, what the build
/// system includes; a switch of the release's level, LTO, PGO or
/// assertions stands only with a measurement for its reason -- else
/// pcre2 with `set: CMAKE_BUILD_TYPE, value: MinSizeRel`, systemd with
/// `set: b_lto` or an autotools recipe with `variable: CFLAGS` departed
/// with no measurement (M24.55; review of fix round 1, finding 2).
/// Technique: decision table over the options of each kind and each
/// kind of reason. Oracle: meson's built-in options (`b_`, `_args`,
/// `build.`), `CMake`'s variables (`CMAKE_`) and Autoconf's precious
/// variables of the compiler.
#[test]
fn the_build_type_and_the_flags_are_no_switch_s_and_the_release_s_options_are_measured() {
    let reason = |reason: &str| format!("      verified_in: [a:1]\n      reason: {reason}\n");
    let said = |kind: &str, toggle: &str, reason: &str| {
        build(&format!("{kind}:\n  switches:\n    - {toggle}\n{reason}"))
            .map(|_| ())
            .map_err(|refused| atomos_error::said(&refused))
    };
    let row = reason("{row: M24.18}");
    let measured = reason("{measurement: 449}");
    for (kind, toggle, says) in [
        (
            "meson",
            "set: buildtype\n      value: minsize",
            "buildtype: every meson build is configured with --buildtype=release",
        ),
        (
            "cmake",
            "set: CMAKE_BUILD_TYPE\n      value: MinSizeRel",
            "CMAKE_BUILD_TYPE: every cmake build is configured with \
             -DCMAKE_BUILD_TYPE=Release",
        ),
    ] {
        for reason in [&row, &measured] {
            let why = said(kind, toggle, reason).expect_err(toggle);
            assert!(why.contains(says), "{toggle}: {why}");
        }
    }
    // The build system's own settings, by the mark of its names: none
    // stands, with any reason (the review of fix round 1's own review,
    // items 1 and 3).
    for (kind, toggle) in [
        ("meson", "set: c_args\n      value: -O0"),
        ("meson", "set: objc_args\n      value: -O0"),
        ("meson", "set: build.c_args\n      value: -O0"),
        ("meson", "set: b_sanitize\n      value: address"),
        ("meson", "enable: b_coverage"),
        ("cmake", "set: CMAKE_C_FLAGS\n      value: -O0"),
        ("cmake", "set: CMAKE_ASM_FLAGS\n      value: -O0"),
        (
            "cmake",
            "set: CMAKE_C_COMPILER_LAUNCHER\n      value: ccache",
        ),
        (
            "cmake",
            "set: CMAKE_PROJECT_INCLUDE\n      value: /tmp/x.cmake",
        ),
        ("autotools", "variable: CFLAGS\n      value: -O0"),
        ("autotools", "variable: LDFLAGS\n      value: -Wl,-z,lazy"),
        ("autotools", "variable: CC\n      value: tcc"),
    ] {
        for reason in [&row, &measured] {
            let why = said(kind, toggle, reason).expect_err(toggle);
            assert!(
                why.contains(": a setting of the build system's own, not its project's"),
                "{toggle}: {why}"
            );
        }
    }
    for (kind, toggle) in [
        ("meson", "set: optimization\n      value: s"),
        ("meson", "enable: debug"),
        ("meson", "set: b_lto\n      value: \"true\""),
        ("meson", "set: b_pgo\n      value: use"),
        ("meson", "set: b_ndebug\n      value: \"true\""),
        ("cmake", "enable: CMAKE_INTERPROCEDURAL_OPTIMIZATION"),
        ("cmake", "set: CMAKE_C_FLAGS_RELEASE\n      value: -Os"),
        (
            "cmake",
            "set: CMAKE_EXE_LINKER_FLAGS_RELEASE\n      value: -s",
        ),
    ] {
        let why = said(kind, toggle, &reason("{decision: D-20261210-0000-2}")).expect_err(toggle);
        assert!(
            why.contains("departs from its project's release only by a measurement"),
            "{toggle}: {why}"
        );
        said(kind, toggle, &measured).unwrap_or_else(|why| panic!("{toggle}, measured: {why}"));
    }
    // An option of the project's own stands with any reason: meson's,
    // `CMake`'s, and a cache variable of configure's (glibc's).
    for (kind, toggle) in [
        ("meson", "set: mode\n      value: release"),
        ("cmake", "enable: BUILD_SHARED_LIBS"),
        (
            "autotools",
            "variable: libc_cv_slibdir\n      value: /usr/lib\n      output: libc_cv_slibdir",
        ),
    ] {
        said(kind, toggle, &row).unwrap_or_else(|why| panic!("{toggle}: {why}"));
    }
}

/// Requirement: an autotools build of the toolchain says how its
/// project builds it -- a cache variable on configure's command line,
/// a directory apart, the option of the line's level, releases beside
/// it, the autoconf of an older configure, and why its record is unread
/// -- and the kernel's headers take no switch (brief gnupart, item 1).
/// Technique: equivalence partitioning of each field, valid and not.
/// Oracle: autoconf's manual ("Setting Output Variables"), GCC's
/// installation manual, glibc's `INSTALL`.
#[test]
fn a_toolchain_build_says_how_its_project_builds_it() {
    let reason = "      verified_in: [a:1]\n      reason: {row: M24.5}\n";
    let built = build(&format!(
        "autotools:\n  unread: \"one record per directory\"\n  apart:\n    verified_in: \
         [INSTALL:1]\n  baseline:\n    with: arch\n    verified_in: [install.texi:2]\n  \
         autoconf:\n    version: \"2.69\"\n    verified_in: [configure:3]\n  switches:\n    \
         - variable: libc_cv_slibdir\n      value: /usr/lib\n{reason}"
    ))
    .expect("a toolchain build");
    let Build::Autotools(autotools) = &built else {
        panic!("an autotools build: {built:?}");
    };
    assert_eq!(autotools.unread(), Some("one record per directory"));
    assert_eq!(autotools.apart().map(|cited| cited.iter().count()), Some(1));
    assert_eq!(
        autotools.baseline().map(|option| option.with.as_str()),
        Some("arch")
    );
    assert!(!autotools.takes_runstatedir());
    assert!(!built.read() && built.beside().is_empty() && !built.kernel_s_own());
    let switch = &built.switches()[0];
    assert_eq!(switch.spelled(), "libc_cv_slibdir=/usr/lib");
    assert_eq!(switch.toggle().name().as_str(), "libc_cv_slibdir");
    assert_eq!(switch.toggle().kind(), "variable");
    assert_eq!(
        switch.held().map_err(|unheld| atomos_error::said(unheld)),
        Err("the build's record is unread, as its recipe says why".to_owned())
    );
    // A read autotools build takes runstatedir and is read.
    let read = build("autotools: {}\n").expect("a read build");
    assert!(read.read());
    let Build::Autotools(plain) = &read else {
        panic!("an autotools build: {read:?}");
    };
    assert!(plain.takes_runstatedir() && plain.apart().is_none());
    assert!(plain.baseline().is_none() && plain.unread().is_none());
    // The kernel's headers: its own make, no switch, no record.
    let headers = build("headers: {}\n").expect("headers");
    assert_eq!(headers.kind(), "headers");
    assert!(headers.kernel_s_own() && !headers.read() && headers.switches().is_empty());
    assert!(headers.spelled(&Toggle::Enable(word("a"), None)).is_err());
    for (text, says) in [
        (
            format!("autotools:\n  switches:\n    - variable: a\n{reason}"),
            "variable: a names no value",
        ),
        (
            format!("autotools:\n  switches:\n    - variable: 1a\n      value: b\n{reason}"),
            "1a: a configure variable's name is a letter or _",
        ),
        (
            format!(
                "autotools:\n  unread: x\n  switches:\n    - enable: a\n{reason}      \
                 define: HAVE_A\n"
            ),
            "the build's record is unread",
        ),
        (
            "autotools:\n  autoconf:\n    version: \"2.72\"\n    verified_in: [a:1]\n".to_owned(),
            "autoconf 2.72 is named",
        ),
        (
            format!("meson:\n  switches:\n    - variable: a\n      value: b\n{reason}"),
            "no switch a meson build",
        ),
        ("headers:\n  switches: []\n".to_owned(), "unknown field"),
        (
            "autotools:\n  unread: \" \"\n".to_owned(),
            "whose record is unread says why",
        ),
    ] {
        let refused = build(&text).expect_err(&text);
        assert!(
            atomos_error::said(&refused).contains(says),
            "{text}: {}",
            atomos_error::said(&refused)
        );
    }
}

/// Requirement: a Go build says once whether it builds with cgo -- Go's
/// own default is whether the build host has a C compiler -- builds a
/// program at least, gives each tag and each variable once, names each
/// variable as `importpath.name`, and adds to its cgo's C compile only
/// definitions, and only where it compiles C (the profile's flags are
/// the plan's, docs/build/recipes.md, "The build profile"). Technique:
/// equivalence partitioning of malformed builds, by the one
/// constructor. Oracle: the `go/build` package's documentation
/// ("Build Constraints": `cgo` is satisfied where `CGO_ENABLED=1`) and
/// the module's rules.
#[test]
fn a_go_build_says_its_cgo_once_and_each_of_its_parts_once() {
    for (programs, more, switches, says) in [
        (
            GO_PROGRAM,
            "",
            &["enable: netgo"][..],
            "says once whether it builds with cgo",
        ),
        (
            GO_PROGRAM,
            "",
            &["enable: cgo", "disable: cgo"][..],
            "says once whether it builds with cgo",
        ),
        (
            GO_PROGRAM,
            "",
            &["enable: cgo", "enable: a", "enable: a"][..],
            "a: a go build gives",
        ),
        (
            GO_PROGRAM,
            "",
            &[
                "disable: cgo",
                "set: a.b\n      value: c",
                "set: a.b\n      value: d",
            ][..],
            "a.b: a go build gives",
        ),
        (
            GO_PROGRAM,
            "",
            &["set: cgo\n      value: \"1\""][..],
            "says once whether it builds with cgo",
        ),
        (
            GO_PROGRAM,
            "",
            &["disable: cgo", "set: a\n      value: c"][..],
            "a: a string a go build's link sets",
        ),
        (
            GO_PROGRAM,
            "",
            &["disable: cgo", "set: .b\n      value: c"][..],
            // Refused as any switch's name before the link's string is read.
            ".b: a switch's name is",
        ),
        (
            GO_PROGRAM,
            "",
            &["disable: cgo", "set: a=b.c\n      value: c"][..],
            // Refused as any switch's name before the link's string is read.
            "a=b.c: a switch's name is",
        ),
        (
            GO_PROGRAM,
            "",
            &["disable: cgo", "set: a.1b\n      value: c"][..],
            "a.1b: a string",
        ),
        (
            "  programs: []\n",
            "",
            &["enable: cgo"][..],
            "builds one program at least",
        ),
        (
            GO_PROGRAM,
            GO_DEFINITIONS,
            &["disable: cgo"][..],
            "without cgo compiles no C",
        ),
        (
            GO_PROGRAM,
            "  definitions:\n    definitions: [-O3]\n    verified_in: [Makefile:3]\n",
            &["enable: cgo"][..],
            "-O3: what a go build adds",
        ),
        (
            GO_PROGRAM,
            "  definitions:\n    definitions: [-D1A]\n    verified_in: [Makefile:3]\n",
            &["enable: cgo"][..],
            "-D1A: what a go build adds",
        ),
        (
            GO_PROGRAM,
            "  definitions:\n    definitions: []\n    verified_in: [Makefile:3]\n",
            &["enable: cgo"][..],
            "what a go build adds",
        ),
    ] {
        let refused = go_with(programs, more, switches).expect_err(says);
        assert!(
            atomos_error::said(&refused).contains(says),
            "{says}: {}",
            atomos_error::said(&refused)
        );
    }
}

/// Requirement: a Go build names each program once, as the file its
/// build makes in `bin` -- no slash, not `.` or `..` -- since the plan
/// builds, captures and installs each by that name (second
/// self-review, finding 6). Technique: equivalence partitioning of
/// names. Oracle: the plan's `bin/<name>` and `go-symbols-<name>`.
#[test]
fn a_go_build_names_each_program_once_as_a_file_of_bin() {
    for (programs, says) in [
        (
            "  programs:\n    - package: ./a\n      name: bin/a\n      verified_in: [Makefile:1]\n",
            "bin/a: a go build's program",
        ),
        (
            "  programs:\n    - package: ./a\n      name: ..\n      verified_in: [Makefile:1]\n",
            "..: a go build's program",
        ),
        (
            "  programs:\n    - package: ./a\n      name: a\n      verified_in: [Makefile:1]\n    \
             - package: ./b\n      name: a\n      verified_in: [Makefile:1]\n",
            "a: a go build's program",
        ),
    ] {
        let refused = go_with(programs, "", &["enable: cgo"]).expect_err(says);
        assert!(
            atomos_error::said(&refused).contains(says),
            "{says}: {}",
            atomos_error::said(&refused)
        );
    }
}

/// Requirement: what a build is given as a path inside the release --
/// a Go program's package, an embedded directory's `from` and `into`,
/// a Go or cargo build's directory -- neither leaves the release nor is
/// read as an option of the build: `go build` reads a package
/// `-toolexec=/x` after `-o` as its flag, past the profile's `GO_FLAGS`,
/// and `cp -R` writes an `into` of `../../destination` outside the module
/// (k3srecipe review, finding 4). Technique: a breaker row for each
/// field. Oracle: [`ReleasePath`]'s grammar.
#[test]
fn every_path_a_build_is_given_stays_inside_the_release() {
    let program = |package: &str| {
        format!(
            "  programs:\n    - package: {package}\n      name: a\n      verified_in: [Makefile:1]\n"
        )
    };
    let embedded = |from: &str, into: &str| {
        format!(
            "  embedded:\n    - from: {from}\n      into: {into}\n      verified_in: [Makefile:1]\n"
        )
    };
    for (programs, more, says) in [
        (
            program("-toolexec=/x"),
            String::new(),
            "-toolexec=/x: a go build's program is a main package of its own",
        ),
        (
            program("../a"),
            String::new(),
            "../a: a go build's program is a main package of its own",
        ),
        (
            program("/a"),
            String::new(),
            "/a: a go build's program is a main package of its own",
        ),
        // A package of another module, or named as one, is no
        // directory of the main module.
        (
            program("k8s.io/kubernetes/cmd/kubelet"),
            String::new(),
            "k8s.io/kubernetes/cmd/kubelet: a go build's program is a main package of its own",
        ),
        (
            program("cmd/a"),
            String::new(),
            "cmd/a: a go build's program",
        ),
        // A pattern of packages is no one directory.
        (
            program("./cmd/..."),
            String::new(),
            "./cmd/...: a go build's program",
        ),
        (
            program("./a"),
            embedded("manifests", "../../destination"),
            "../../destination: a build's directory or file is one within the release",
        ),
        (
            program("./a"),
            embedded("manifests", "-o"),
            "-o: a build's directory or file is one within the release",
        ),
        (
            program("./a"),
            embedded("/etc", "pkg/embed"),
            "/etc: a build's directory or file is one within the release",
        ),
        (
            program("./a"),
            "  directory: ../src\n".to_owned(),
            "../src: a build's directory or file is one within the release",
        ),
    ] {
        let refused = go_with(&programs, &more, &["enable: cgo"]).expect_err(says);
        assert!(
            atomos_error::said(&refused).contains(says),
            "{says}: {}",
            atomos_error::said(&refused)
        );
    }
    let built = go_with(
        &program("./a"),
        &embedded("manifests", "pkg/embed"),
        &["enable: cgo"],
    )
    .expect("a go build");
    let Build::Go(go) = &built else {
        panic!("a go build");
    };
    assert_eq!(
        (
            go.embedded()[0].from.as_str(),
            go.embedded()[0].into.as_str()
        ),
        ("manifests", "pkg/embed")
    );
    let cargo = build("cargo:\n  directory: ../x\n").expect_err("a cargo directory outside");
    assert!(
        atomos_error::said(&cargo).contains("../x: a build's directory or file is one within"),
        "{}",
        atomos_error::said(&cargo)
    );
}

/// Requirement: a `set` writes its value, or takes it from the release
/// -- its tag, its commit or the first digits of it, its date -- one
/// way, and a Go `set` that is a module's version or replacement says
/// which, held to that module in Go's record of the build as well
/// (k3srecipe review, finding 2). Technique: equivalence partitioning
/// of the ways a value is given, with boundary values of `digits`.
/// Oracle: the module's rules.
#[test]
fn a_set_writes_its_value_or_takes_it_from_the_release_one_way() {
    for (switches, says) in [
        (
            &[
                "disable: cgo",
                "set: a.b\n      value: c\n      release: tag",
            ][..],
            "a.b: a set takes its value one way",
        ),
        (
            &[
                "disable: cgo",
                "set: a.b\n      release: tag\n      digits: 8",
            ][..],
            "a.b: a set takes its value one way",
        ),
        (
            &[
                "disable: cgo",
                "set: a.b\n      release: commit\n      digits: 0",
            ][..],
            "a.b: a set takes its value one way",
        ),
        (
            &[
                "disable: cgo",
                "set: a.b\n      release: commit\n      digits: 41",
            ][..],
            "a.b: a set takes its value one way",
        ),
        (
            &["disable: cgo", "set: a.b\n      value: c\n      digits: 8"][..],
            "a.b: a set takes its value one way",
        ),
        (
            &["disable: cgo", "enable: a\n      release: tag"][..],
            "a: a set takes its value one way",
        ),
        (
            &["disable: cgo", "set: a.b\n      release: version"][..],
            "a.b: a set takes its value one way",
        ),
        (
            &[
                "disable: cgo",
                "set: a.b\n      release: tag\n      module: {version: m}",
            ][..],
            "a.b: a module's version or replacement",
        ),
        (
            &["disable: cgo", "enable: a\n      module: {version: m}"][..],
            "a: a module's version or replacement",
        ),
    ] {
        let refused = go_with(GO_PROGRAM, "", switches).expect_err(says);
        assert!(
            atomos_error::said(&refused).contains(says),
            "{says}: {}",
            atomos_error::said(&refused)
        );
    }
}

/// Requirement: a value taken from the release is the recipe's tag, or
/// its source's commit -- whole, or its first digits -- or date, and a
/// part the recipe does not say is refused; a Go string that is a
/// module's version or replacement is held to that module as well
/// (k3srecipe review, finding 2). Technique: example of each part,
/// derived from a release given. Oracle: k3s's `scripts/build:23-35`
/// (`${COMMIT:0:8}`) and the module's rules.
#[test]
fn a_value_from_the_release_is_its_tag_commit_or_date() {
    // Only a Go build's record holds the modules it took.
    let meson = build(
        "meson:\n  switches:\n    - set: a\n      value: b\n      module: {version: m}\n      \
         verified_in: [meson.build:1]\n      reason: {row: M24.74}\n",
    )
    .expect_err("a module of a meson build");
    assert!(
        atomos_error::said(&meson).contains("a: a module's version or replacement"),
        "{}",
        atomos_error::said(&meson)
    );
    let mut built = go_with(
        GO_PROGRAM,
        "",
        &[
            "disable: cgo",
            "set: a.Version\n      release: tag",
            "set: a.Commit\n      release: commit\n      digits: 8",
            "set: a.Full\n      release: commit",
            "set: a.Date\n      release: date",
            "set: a.Module\n      value: v1.2.0-a1\n      module: {version: ex.com/m}",
            "set: a.Package\n      value: ex.com/n\n      module: {replacement: ex.com/m}",
        ],
    )
    .expect("a go build");
    let derived: Vec<Option<String>> = built
        .switches()
        .iter()
        .map(|switch| switch.derived().map(|derived| derived.to_string()))
        .collect();
    assert_eq!(
        derived,
        [
            None,
            Some("the release's tag".to_owned()),
            Some("the first 8 digits of the release's commit".to_owned()),
            Some("the release's commit".to_owned()),
            Some("the release's date".to_owned()),
            None,
            None,
        ]
    );
    let tag = word("v1.37.4+k3s1");
    let commit =
        crate::value::GitObject::try_from("7543011913203918f19d4049d8cc58ab42d67605".to_owned())
            .expect("a commit");
    let date = crate::value::Moment::try_from("2026-12-10T20:42:59Z".to_owned()).expect("a date");
    // A part the recipe does not say is refused, naming it.
    let mut without = built.clone();
    let underived = without
        .derive(&super::ReleaseIdentity {
            tag: &tag,
            commit: None,
            date: Some(&date),
        })
        .expect_err("no commit");
    assert_eq!(
        underived.to_string(),
        "set: a.Commit takes the release's commit, which its recipe's source does not name"
    );
    built
        .derive(&super::ReleaseIdentity {
            tag: &tag,
            commit: Some(&commit),
            date: Some(&date),
        })
        .expect("every part said");
    let spelled: Vec<&str> = built.switches().iter().map(Switch::spelled).collect();
    assert_eq!(
        spelled,
        [
            "CGO_ENABLED=0",
            "-X a.Version=v1.37.4+k3s1",
            "-X a.Commit=75430119",
            "-X a.Full=7543011913203918f19d4049d8cc58ab42d67605",
            "-X a.Date=2026-12-10T20:42:59Z",
            "-X a.Module=v1.2.0-a1",
            "-X a.Package=ex.com/n",
        ]
    );
    let modules: Vec<String> = built
        .switches()
        .iter()
        .filter_map(|switch| switch.module().map(|requested| requested.said(Format::Go)))
        .collect();
    assert_eq!(
        modules,
        ["module ex.com/m v1.2.0-a1", "replacement ex.com/m ex.com/n"]
    );
}

/// Requirement: a Go build said well holds its parts as said -- its
/// directory, programs, definitions and whether it builds with cgo --
/// and its switches are held by Go's record under the names Go writes
/// there (brief k3srecipe, item 2). Technique: example, with cgo and
/// without. Oracle: the go command's record (`go version -m`).
#[test]
fn a_go_build_said_well_holds_its_parts() {
    let built = go_with(
        GO_PROGRAM,
        &format!("  directory: src\n{GO_DEFINITIONS}"),
        &["enable: cgo", "enable: a", "set: a.b\n      value: c"],
    )
    .expect("a go build");
    let super::Build::Go(go) = &built else {
        panic!("a go build");
    };
    assert!(go.cgo());
    assert_eq!(go.directory().map(super::ReleasePath::as_str), Some("src"));
    assert_eq!(go.programs()[0].name.as_str(), "a");
    assert_eq!(go.embedded(), []);
    assert_eq!(
        go.definitions()
            .map(|definitions| definitions.definitions.len()),
        Some(1)
    );
    assert_eq!(built.kind(), "go");
    assert_eq!(built.language(), crate::profile::Language::Go);
    let held: Vec<String> = built
        .switches()
        .iter()
        .map(|switch| {
            switch
                .held()
                .map(|requested| requested.said(Format::Go))
                .expect("held")
        })
        .collect();
    assert_eq!(held, ["CGO_ENABLED 1", "tag a enabled", "-X a.b c"]);
    let without = build(GO).expect("a go build");
    let super::Build::Go(go) = &without else {
        panic!("a go build");
    };
    assert!(!go.cgo() && go.directory().is_none());
    assert_eq!(
        without.switches()[0]
            .held()
            .map(|requested| requested.said(Format::Go)),
        Ok("CGO_ENABLED 0".to_owned())
    );
}

/// A feature is enabled with a value only where its build system takes one
/// -- configure's `--enable-N=V`, libxcrypt's `--enable-hashes=yescrypt`
/// (D-20261213-0000-9) -- and is refused where it is written for every
/// other kind (decision 0300; brief recipekinds, item 1: "valued
/// switches"). Its inputs: decision table over the kind; what decides:
/// autoconf's `AC_ARG_ENABLE` (`--enable-feature[=arg]`); meson, `CMake`,
/// OpenSSL's `Configure`, cargo and Kconfig enable without a value.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn a_feature_is_enabled_with_a_value_by_configure_alone() {
    let switch = "    - enable: hashes\n      value: yescrypt\n      verified_in: \
                  [configure.ac:413-439]\n      reason: {decision: D-20261213-0000-9}\n";
    let autotools = build(&format!(
        "autotools:\n  switches:\n{switch}      output: hashes_enabled\n      records: \
         \",yescrypt,\"\n"
    ))
    .expect("autotools");
    assert_eq!(
        autotools.switches()[0].spelled(),
        "--enable-hashes=yescrypt"
    );
    assert!(autotools.switches()[0].turns_on());
    for kind in [
        "meson:\n",
        "cmake:\n",
        KERNEL,
        "cargo:\n  directory: x\n",
        "make:\n  configure: Configure\n  platform:\n    name: linux-x86_64\n    verified_in: \
         [a:1]\n  install:\n    targets: [install_sw]\n    verified_in: [a:2]\n",
    ] {
        let refused = build(&format!("{kind}  switches:\n{switch}")).expect_err(kind);
        assert!(
            atomos_error::said(&refused).contains("is no switch a"),
            "{kind}: {}",
            atomos_error::said(&refused)
        );
        // As the build is read, at its first line.
        assert_eq!(refused.location().line(), 1, "{kind}");
    }
    let refused = build(&format!("meson:\n  switches:\n{switch}")).expect_err("meson");
    assert!(
        atomos_error::said(&refused).contains("only configure enables a feature with a value"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// An autotools switch is held to the value its record keeps -- a
/// definition by the value the recipe says (glibc's kernel version, an
/// expression; jemalloc's space) or `1`; a definition the package makes
/// where the switch turns something off (curl's `CURL_DISABLE_X`); an
/// output variable by its value (NSPR's, jemalloc's, libxcrypt's) -- and a
/// switch that sets a value is held to a definition or a variable, never
/// to what says only on or off
/// (brief recipekinds, item 1: "a setting recorded only as an output
/// variable", "a define that records a disabled feature", "valued
/// switches"). Its inputs: equivalence partitioning over the symbol, its
/// recorded value and the switch's value; what decides: autoconf's
/// `AC_DEFINE` (`1` where no value is given) and `AC_SUBST`, as
/// `config.log` keeps them.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn an_autotools_switch_is_held_to_the_value_its_record_keeps() {
    let held = |toggle: &str, symbol: &str| {
        let text = format!(
            "autotools:\n  switches:\n    - {toggle}\n      verified_in: [a:1]\n      \
             reason: {{row: M24.2}}\n{symbol}"
        );
        build(&text).map(|built| {
            built.switches()[0]
                .held()
                .map(|requested| requested.said(Format::Autoconf))
                .map_err(Clone::clone)
        })
    };
    for (toggle, symbol, said) in [
        (
            "without: ca-path",
            "      define: CURL_CA_PATH\n",
            "define CURL_CA_PATH not defined",
        ),
        (
            "enable: kernel\n      value: \"6.12\"",
            "      define: __LINUX_KERNEL_VERSION\n      records: (6 * 65536 + 12 * 256 + 0)\n",
            "define __LINUX_KERNEL_VERSION (6 * 65536 + 12 * 256 + 0)",
        ),
        (
            "enable: stats",
            "      define: JEMALLOC_STATS\n      records: \" \"\n",
            "define JEMALLOC_STATS  ",
        ),
        (
            "set: build\n      value: haswell-pc-linux-gnu",
            "      define: HAVE_HOST_CPU_haswell\n      records: \"1\"\n",
            "define HAVE_HOST_CPU_haswell 1",
        ),
        (
            "disable: ftp",
            "      inverse_define: CURL_DISABLE_FTP\n",
            "define CURL_DISABLE_FTP 1",
        ),
        (
            "enable: ftp",
            "      inverse_define: CURL_DISABLE_FTP\n",
            "define CURL_DISABLE_FTP not defined",
        ),
        (
            "without: thing",
            "      inverse_define: NO_THING\n      records: \"yes\"\n",
            "define NO_THING yes",
        ),
        (
            "enable: 64bit",
            "      output: USE_64\n      records: \"1\"\n",
            "output USE_64 1",
        ),
        (
            "disable: static",
            "      output: enable_static\n      records: \"no\"\n",
            "output enable_static no",
        ),
        (
            "disable: static",
            "      checked: whether to build static libraries\n      records: \"no\"\n",
            "checked whether to build static libraries no",
        ),
        (
            "with: lg-page\n      value: \"12\"",
            "      output: LG_PAGE\n",
            "output LG_PAGE 12",
        ),
    ] {
        assert_eq!(
            held(toggle, symbol).expect(toggle),
            Ok(said.to_owned()),
            "{toggle} {symbol}"
        );
    }
}

/// An autotools switch's value it records is refused where its symbol keeps
/// none, required where it is the symbol's whole meaning, and a switch that
/// sets a value is refused where its symbol says only on or off (brief
/// recipekinds, item 1). Its inputs: equivalence partitioning of malformed
/// switches; what decides: the symbols' rules, as above.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn an_autotools_switch_s_recorded_value_is_refused_where_its_symbol_keeps_none() {
    let held = |toggle: &str, symbol: &str| {
        build(&format!(
            "autotools:\n  switches:\n    - {toggle}\n      verified_in: [a:1]\n      \
             reason: {{row: M24.2}}\n{symbol}"
        ))
    };
    for (toggle, symbol, says) in [
        (
            "enable: a",
            "      checked: whether a works\n",
            "a check's result is held to the value the recipe says it records",
        ),
        (
            "enable: a",
            "      conditional: A\n      records: \"1\"\n",
            "records names the value a define",
        ),
        (
            "enable: a",
            "      summary: A\n      records: \"1\"\n",
            "records names the value a define",
        ),
        (
            "enable: a\n      value: b",
            "      inverse_define: A\n",
            "a switch that sets one names an output variable",
        ),
        (
            "enable: a\n      value: b",
            "      conditional: A\n",
            "a switch that sets one names an output variable",
        ),
        (
            "enable: a",
            "      output: A\n      define: B\n      records: \"1\"\n",
            "at most one",
        ),
        (
            "enable: a",
            "      define: A\n      records: \"tab\\there\"\n",
            "no value a record keeps",
        ),
    ] {
        let refused = held(toggle, symbol).expect_err(symbol);
        assert!(
            atomos_error::said(&refused).contains(says),
            "{toggle} {symbol}: {}",
            atomos_error::said(&refused)
        );
        // At the switch's line; a value that is none, at its own.
        let line = if says == "no value a record keeps" {
            7
        } else {
            3
        };
        assert_eq!(refused.location().line(), line, "{toggle} {symbol}");
    }
    // A value recorded where no symbol keeps one: another kind's switch.
    let refused = build(
        "cmake:\n  switches:\n    - enable: a\n      verified_in: [a:1]\n      reason: {row: \
         M24.2}\n      records: \"1\"\n",
    )
    .expect_err("a value recorded without its symbol");
    assert!(
        atomos_error::said(&refused).contains("records names the value a define"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// A Makefile of lz4's shape -- built in `lib`, its prefix and libraries
/// read from `PREFIX` and `LIBDIR`, a target that builds and one that
/// installs -- with `switch` as its one switch, written at line 17.
fn makefile(switch: &str) -> Result<Build, atomos_yaml::Error> {
    build(&format!(
        "makefile:\n  directory: lib\n  directories:\n    - variable: PREFIX\n      \
         directory: prefix\n      verified_in: [lib/Makefile:264]\n    - variable: LIBDIR\n      \
         directory: libdir\n      verified_in: [lib/Makefile:274]\n  targets:\n    targets: \
         [lib-release]\n    verified_in: [lib/Makefile:149-151]\n  install:\n    targets: \
         [install]\n    verified_in: [lib/Makefile:296-330]\n  switches:\n    - {switch}\n      \
         verified_in: [lib/Makefile:47]\n      reason: {{row: M24.18}}\n"
    ))
}

/// A Makefile's directory variables, `PREFIX` and `LIBDIR`: seven lines.
const DIRECTORIES: &str = "  directories:\n    - variable: PREFIX\n      directory: prefix\n      \
                           verified_in: [a:1]\n    - variable: LIBDIR\n      directory: \
                           libdir\n      verified_in: [a:2]\n";

/// A cargo build, without its switches.
const CARGO: &str = "cargo:\n  directory: x\n";

/// The kernel's kind of build, without its switches: the configuration it
/// starts from.
const KERNEL: &str = "kernel:\n  configuration:\n    file: a.config\n    sha256: 0000000000000000000000000000000000000000000000000000000000000000\n    from: a\n";

/// OpenSSL's kind of build, without its switches.
const MAKE: &str = "make:\n  configure: Configure\n  platform:\n    name: linux-x86_64\n    \
                    verified_in: [a:1]\n  install:\n    targets: [install_sw]\n    \
                    verified_in: [a:2]\n";

/// The line `refused` is reported at, after it says `says`.
fn at(refused: &atomos_yaml::Error, says: &str) -> u64 {
    assert!(
        atomos_error::said(refused).contains(says),
        "{says}: {}",
        atomos_error::said(refused)
    );
    refused.location().line()
}

/// A Makefile configured by its variables is a kind of its own whose
/// switches are each one variable set to its value, `N=V`, held to that
/// variable of make's data base, and whose other toggles are refused where
/// they are written (brief recipekinds, item 1: "a Makefile driven by
/// variables ... with named variables, never a variable list passed as one
/// string"). Its inputs: decision table over the toggle; what decides: gNU
/// make's manual, 9.5 "Overriding Variables" (`make CFLAGS='-g -O'`): a
/// variable on the command line is `N=V`.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn a_makefile_s_switch_is_one_variable_and_its_value() {
    let built = makefile("variable: BUILD_STATIC\n      value: \"no\"").expect("a variable");
    let Build::Makefile(ref inner) = built else {
        panic!("a makefile build");
    };
    assert_eq!(
        inner.directory().map(ToString::to_string).as_deref(),
        Some("lib")
    );
    assert_eq!(
        inner.targets().map(|targets| targets.targets.len()),
        Some(1)
    );
    assert_eq!(
        inner.install().map(|install| install.targets.len()),
        Some(1)
    );
    assert!(!built.installs_nothing());
    assert_eq!(built.kind(), "makefile");
    let switch = &built.switches()[0];
    assert_eq!(switch.spelled(), "BUILD_STATIC=no");
    assert_eq!(
        switch
            .held()
            .map(|requested| requested.said(Format::MakeDatabase)),
        Ok("BUILD_STATIC no".to_owned())
    );
    // What the kind does not spell, refused as the build is read: at
    // its first line.
    for toggle in [
        "enable: a",
        "disable: a",
        "with: a",
        "without: a",
        "set: a\n      value: b",
        "clear: a",
    ] {
        let refused = makefile(toggle).expect_err(toggle);
        assert_eq!(
            at(
                &refused,
                "a Makefile takes variables, each a variable with its value"
            ),
            1,
            "{toggle}"
        );
    }
    // The compiler and its flags are the plan's, never a switch's.
    for owned in ["CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS"] {
        let refused = makefile(&format!("variable: {owned}\n      value: x")).expect_err(owned);
        assert_eq!(at(&refused, "so no switch sets them"), 1, "{owned}");
    }
    // An empty list of targets, which would make the default goal: at
    // its line.
    let refused = build(&format!(
        "makefile:\n{DIRECTORIES}  install:\n    targets: []\n    verified_in: [Makefile:1]\n"
    ))
    .expect_err("no install target");
    assert_eq!(at(&refused, "names at least one"), 10);
    // A directory leaving the release, at its line.
    for outside in ["../lib", "/lib", "lib/", "./lib", "a//b"] {
        let refused = build(&format!(
            "makefile:\n  directory: {outside}\n{DIRECTORIES}  install:\n    targets: \
             [install]\n    verified_in: [Makefile:1]\n"
        ))
        .expect_err(outside);
        assert_eq!(at(&refused, "one within the release"), 2, "{outside}");
    }
    let refused =
        build("makefile:\n  install:\n    targets: [install]\n    verified_in: [Makefile:1]\n")
            .expect_err("no directories");
    assert!(
        atomos_error::said(&refused).contains("the line's prefix and libdir from, at least"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Requirement: the layout gives each directory a Makefile reads
/// relative to the prefix as a path from it in any layout -- below it,
/// beside it, the prefix itself -- and each in its place.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition, boundary.
/// Oracle: specification.
#[test]
fn the_layout_gives_each_directory_relative_to_the_prefix() {
    use super::Directory;
    use crate::LAYOUT;
    use crate::Layout;
    assert_eq!(LAYOUT.relative(Directory::Libdir), "lib");
    assert_eq!(LAYOUT.relative(Directory::Sysconfdir), "../etc");
    assert_eq!(LAYOUT.relative(Directory::Prefix), ".");
    let elsewhere = Layout {
        prefix: "/opt/atomos",
        libraries: "/usr/lib",
        ..LAYOUT
    };
    assert_eq!(elsewhere.relative(Directory::Libdir), "../../usr/lib");
    let root = Layout {
        prefix: "/",
        ..LAYOUT
    };
    assert_eq!(root.relative(Directory::Libdir), "usr/lib");
    assert_eq!(
        [
            Directory::Prefix,
            Directory::Libdir,
            Directory::Sysconfdir,
            Directory::Localstatedir,
            Directory::Runstatedir
        ]
        .map(|directory| LAYOUT.place(directory)),
        ["/usr", "/usr/lib", "/etc", "/var", "/run"]
    );
}

/// A Makefile reads the line's directories from variables the recipe
/// names -- absolute, or relative to the prefix as libcap's `lib` -- whose
/// values the plan gives from the line's layout, the one source of where
/// every build installs; a switch that sets one is refused as one of the
/// compiler is, and so is a list without the prefix's or the libraries'
/// variable, a variable named twice, and the prefix relative to itself,
/// each at its line (the review of recipekinds, finding 2: "one source, as
/// for configure"). Its inputs: equivalence partitioning of the list and
/// of the layouts a relative directory is given in, its boundary the
/// prefix itself; what decides: the layout, and a Makefile that joins the
/// prefix and the relative directory (`$(lib_prefix)/$(lib)`, libcap's
/// `Make.Rules:50`).
///
/// Verifies: 0300, D-20261224-0025. Technique: partition, boundary.
/// Oracle: specification.
#[test]
fn a_makefile_reads_the_line_s_directories_from_the_variables_it_names() {
    use crate::LAYOUT;
    let built = makefile("variable: BUILD_STATIC\n      value: \"no\"").expect("a makefile");
    let Build::Makefile(ref inner) = built else {
        panic!("a makefile build");
    };
    let spelled: Vec<String> = inner
        .directories()
        .iter()
        .map(|directory| directory.spelled(&LAYOUT))
        .collect();
    assert_eq!(spelled, ["PREFIX=/usr", "LIBDIR=/usr/lib"]);
    let libcap = build(
        "makefile:\n  directories:\n    - variable: prefix\n      directory: prefix\n      \
         verified_in: [Make.Rules:32]\n    - variable: lib\n      directory: libdir\n      \
         relative: true\n      verified_in: [Make.Rules:50]\n  install:\n    targets: \
         [install-shared-cap]\n    verified_in: [libcap/Makefile:196]\n",
    )
    .expect("libcap's");
    let Build::Makefile(libcap) = libcap else {
        panic!("a makefile build");
    };
    let given: Vec<String> = libcap
        .directories()
        .iter()
        .map(|directory| directory.spelled(&LAYOUT))
        .collect();
    assert_eq!(given, ["prefix=/usr", "lib=lib"]);
    // A switch on a directory variable, as the build is read.
    let refused = makefile("variable: LIBDIR\n      value: /usr/lib64").expect_err("layout's");
    assert_eq!(at(&refused, "so no switch sets it"), 1);
    // Each variable at its own line; the list at its first.
    let directories = |list: &str| {
        build(&format!(
            "makefile:\n  directories:\n{list}  install:\n    targets: [install]\n    \
             verified_in: [Makefile:1]\n"
        ))
    };
    let entry = |variable: &str, directory: &str, relative: bool| {
        format!(
            "    - variable: {variable}\n      directory: {directory}\n      relative: \
             {relative}\n      verified_in: [Makefile:2]\n"
        )
    };
    let prefix = entry("PREFIX", "prefix", false);
    let libdir = entry("LIBDIR", "libdir", false);
    for (list, says, line) in [
        (
            format!("{prefix}{}", entry("CC", "libdir", false)),
            "so no switch sets them",
            7,
        ),
        (
            format!("{prefix}{}", entry("LIB-DIR", "libdir", false)),
            "a Makefile's directory variable is a letter or _",
            7,
        ),
        (
            format!("{}{libdir}", entry("PREFIX", "prefix", true)),
            "none relative to the prefix that is the prefix",
            3,
        ),
        // What the list lacks or names twice is the build's: at its first
        // line, where it says whether it installs.
        (
            prefix.clone(),
            "the line's prefix and libdir from, at least",
            1,
        ),
        (
            format!("{prefix}{libdir}{}", entry("PREFIX", "sysconfdir", false)),
            "each variable once",
            1,
        ),
    ] {
        let refused = directories(&list).expect_err(&list);
        assert_eq!(at(&refused, says), line, "{list}");
    }
    directories(&format!("{prefix}{libdir}")).expect("the two");
}

/// A switch's name reaches its command line as the one name it is: held
/// at its line to what any build system takes -- no option's `-`, no
/// value's `=`, no `CMake` type's `:`, no linker option's `,` -- and then
/// to its own kind's grammar, refused at its line, and what each tool
/// takes passes
/// (the review of recipekinds, finding 5: "a recipe's word must never
/// become an option of make", and the same shape in every kind). Its
/// inputs: equivalence partitioning by kind and by the character that
/// would turn the name into another argument; what decides: GNU make's
/// command line (an argument beginning with `-` an option),
/// autoconf's option parser (`[^-+._$as_cr_alnum]`), meson's option
/// names, `CMake`'s `-D<var>:<type>=<value>`, cargo's `--features` list
/// and Kconfig's symbols.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn a_switch_s_name_reaches_its_command_line_as_the_one_name_it_is() {
    // At the switch's own line: what no kind takes.
    let variables = format!(
        "makefile:\n{DIRECTORIES}  install:\n    targets: [install]\n    verified_in: [a:1]\n"
    );
    for (kind, written, line) in [
        ("autotools:\n", "enable: x=y", 3),
        ("autotools:\n", "enable: -x", 3),
        ("meson:\n", "enable: sub:opt", 3),
        ("cmake:\n", "set: X:BOOL\n      value: ON", 3),
        (CARGO, "enable: a,b", 4),
        (
            variables.as_str(),
            "variable: --file\n      value: x.mk",
            13,
        ),
    ] {
        let refused = switch(kind, written).expect_err(written);
        assert_eq!(
            at(&refused, "a switch's name is a letter, digit or _"),
            line,
            "{written}"
        );
    }
    // As the build is read: what its own kind does not take.
    for (kind, written, says) in [
        (
            "autotools:\n",
            "enable: _x",
            "an autotools switch's name is a letter or digit",
        ),
        (
            "meson:\n",
            "enable: a.b",
            "a meson switch's option is a letter, digit or _",
        ),
        (
            "cmake:\n",
            "set: A+B\n      value: ON",
            "a cmake switch's variable is a letter, digit or _",
        ),
        (
            MAKE,
            "enable: a.b",
            "a make switch's feature is a letter, digit or _",
        ),
        (
            KERNEL,
            "enable: A-B",
            "a kernel switch's symbol is letters, digits and _",
        ),
        // A Go import path's slash, which every other kind refuses as
        // its build is read.
        (
            KERNEL,
            "enable: A/B",
            "a kernel switch's symbol is letters, digits and _",
        ),
        (
            CARGO,
            "enable: a/b",
            "a cargo switch's feature is a letter, digit or _",
        ),
    ] {
        let refused = switch(kind, written).expect_err(written);
        assert_eq!(at(&refused, says), 1, "{written}");
    }
}

/// A build of `kind` with the one switch `written`, cited and reasoned.
fn switch(kind: &str, written: &str) -> Result<Build, atomos_yaml::Error> {
    build(&format!(
        "{kind}  switches:\n    - {written}\n      verified_in: [a:1]\n      reason: {{row: \
         M24.18}}\n"
    ))
}

/// What each build system takes of a switch's name passes, as
/// [`a_switch_s_name_reaches_its_command_line_as_the_one_name_it_is`]
/// refuses what none or its own does not take (the review of recipekinds,
/// finding 5).
///
/// Verifies: 0300, D-20261224-0025. Technique: partition, the valid
/// classes. Oracle: specification.
#[test]
fn a_switch_s_name_each_build_system_takes_passes() {
    for (kind, written) in [
        ("autotools:\n", "enable: c++\n      conditional: CXX"),
        (
            "autotools:\n",
            "with: lg-page\n      value: \"12\"\n      output: LG_PAGE",
        ),
        // A project's own option: `b_lto` is the release's, `b_` the
        // build system's (the owner's refusals, tested apart).
        ("meson:\n", "enable: man"),
        ("cmake:\n", "set: BUILD_SHARED_LIBS\n      value: ON"),
        (MAKE, "enable: ssl3-method"),
        (CARGO, "enable: c-allocator"),
        (KERNEL, "enable: DEBUG_INFO_BTF"),
    ] {
        switch(kind, written).expect(written);
    }
    makefile("variable: _ZSTD1\n      value: x").expect("a make variable");
    switch(
        "autotools:\n",
        "variable: _cv\n      value: x\n      output: _cv",
    )
    .expect("a cache variable");
}

/// A variable's name, of a Makefile, of configure's cache or of a `CMake`
/// project, is held to its own tool's grammar as the build is read: make's
/// and the shell's take no `-`, `CMake`'s does (SPIRV-Tools'
/// `SPIRV-Headers_SOURCE_DIR`), and what each takes passes. Its inputs:
/// equivalence partitioning by kind and by the character one tool takes
/// and another does not; what decides: GNU make's and the shell's
/// variable names and `CMake`'s `-D<var>=<value>`.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn a_variable_s_name_is_held_to_its_own_tool_s_grammar() {
    let variables = format!(
        "makefile:\n{DIRECTORIES}  install:\n    targets: [install]\n    verified_in: [a:1]\n"
    );
    for (kind, written, says) in [
        (
            variables.as_str(),
            "variable: A-B\n      value: x",
            "a makefile switch's variable is a letter or _",
        ),
        (
            "autotools:\n",
            "variable: 1a\n      value: x",
            "a configure variable's name is a letter or _",
        ),
        (
            "cmake:\n",
            "variable: A+B\n      value: x",
            "a cmake variable's name is a letter, digit or _",
        ),
    ] {
        let refused = switch(kind, written).expect_err(written);
        assert_eq!(at(&refused, says), 1, "{written}");
    }
    switch(
        "cmake:\n",
        "variable: SPIRV-Headers_SOURCE_DIR\n      value: /inputs/spirv-headers/usr",
    )
    .expect("a cmake variable");
}

/// A Go build's switch names a tag or variable of Go's grammar alone: a
/// plus, which no other kind refuses for this reason, is refused as the
/// build is read, before it reaches `go build`.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn a_go_switch_s_tag_is_held_to_go_s_grammar() {
    let refused = build(&format!(
        "go:\n{GO_PROGRAM}  switches:\n    - enable: a+b\n      verified_in: [a:1]\n      \
         reason: {{row: M24.18}}\n"
    ))
    .expect_err("a plus in a tag");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("a go switch's tag or variable is a letter, digit or _"),
        "{said}"
    );
}

/// The names of a build that reach a command line besides its switches'
/// -- OpenSSL's script and platform, a library's archive, soname and
/// version script, each a file's name; a Makefile's targets, in every
/// list, beginning with no `-` and holding no `=` -- are refused at their
/// line where they are not, and what each tool takes passes (the review
/// of recipekinds, finding 5). Its inputs: equivalence partitioning by
/// field and by the character that would turn the name into another
/// argument; what decides: GNU make's command line (an argument beginning
/// with `-` an option, one holding `=` a variable) and the compiler's
/// `-Wl,`.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn a_build_s_other_names_reach_their_command_line_as_the_one_name_each_is() {
    // OpenSSL's script and platform, as the build is read.
    for (from, to, says) in [
        (
            "configure: Configure",
            "configure: ../Configure",
            "OpenSSL's configuring script is a letter or digit",
        ),
        (
            "name: linux-x86_64",
            "name: -linux",
            "OpenSSL's platform is a letter or digit",
        ),
    ] {
        let refused = build(&MAKE.replace(from, to)).expect_err(to);
        assert_eq!(at(&refused, says), 1, "{to}");
    }
    // A library's names, at the library's line.
    let library = |archive: &str, soname: &str, script: &str| {
        build(&format!(
            "{CARGO}  library:\n    archive: {archive}\n    soname: {soname}\n    \
             version_script: {script}\n    verified_in: [a:1]\n"
        ))
    };
    library("libz_rs.a", "libz.so.1", "include/zlib.map").expect("zlib-rs's");
    for (archive, soname, script, says) in [
        ("libz_rs.a", "libz.so.1,--x", "z.map", "a library's soname"),
        (
            "libz_rs.a",
            "libz.so.1",
            "a,b/z.map",
            "a library's version script",
        ),
        (
            "libz_rs.a",
            "libz.so.1",
            "../z.map",
            "a library's version script",
        ),
        ("-libz_rs.a", "libz.so.1", "z.map", "a library's archive"),
    ] {
        let refused = library(archive, soname, script).expect_err(soname);
        assert_eq!(at(&refused, says), 4, "{archive} {soname} {script}");
    }
    // A Makefile's targets, at their line, of every list: to build, to
    // install, configure's install.
    for target in ["-fx.mk", "--file=x.mk", "CC=gcc", "a=b"] {
        let refused = build(&format!(
            "makefile:\n{DIRECTORIES}  targets:\n    targets: [all, {target}]\n    \
             verified_in: [a:1]\n  install:\n    targets: [install]\n    verified_in: [a:2]\n"
        ))
        .expect_err(target);
        assert_eq!(at(&refused, "a Makefile's target begins with no -"), 10);
        let refused = build(&format!(
            "autotools:\n  install:\n    targets: [{target}]\n    verified_in: [a:1]\n"
        ))
        .expect_err(target);
        assert_eq!(at(&refused, "a Makefile's target begins with no -"), 3);
    }
}

/// A value recorded for a definition is the value the definition keeps
/// where its switch makes it: refused, at the switch's line, for a define
/// whose switch turns something off and for an inverse define whose
/// switch turns something on, where no definition is made (the review of
/// recipekinds, finding 6: `disable: stats`, `define: JEMALLOC_STATS`,
/// `records: " "`). Its inputs: decision table over the symbol and the
/// way the switch turns; what decides: autoconf's `AC_DEFINE` (made
/// where the switch's branch runs) and curl's `CURL_DISABLE_X`.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn a_recorded_value_of_a_definition_its_switch_does_not_make_is_refused() {
    let held = |toggle: &str, symbol: &str| {
        build(&format!(
            "autotools:\n  switches:\n    - {toggle}\n      verified_in: [a:1]\n      \
             reason: {{row: M24.2}}\n{symbol}      records: \" \"\n"
        ))
    };
    for (toggle, symbol, says) in [
        (
            "disable: stats",
            "      define: JEMALLOC_STATS\n",
            "a define is not made where its switch turns something off",
        ),
        (
            "without: stats",
            "      define: JEMALLOC_STATS\n",
            "a define is not made where its switch turns something off",
        ),
        (
            "enable: ftp",
            "      inverse_define: CURL_DISABLE_FTP\n",
            "an inverse_define is not made where its switch turns something on",
        ),
        (
            "with: ftp",
            "      inverse_define: CURL_DISABLE_FTP\n",
            "an inverse_define is not made where its switch turns something on",
        ),
    ] {
        let refused = held(toggle, symbol).expect_err(toggle);
        assert_eq!(at(&refused, says), 3, "{toggle} {symbol}");
    }
    for (toggle, symbol) in [
        ("enable: stats", "      define: JEMALLOC_STATS\n"),
        ("set: page\n      value: \"12\"", "      define: LG_PAGE\n"),
        ("disable: ftp", "      inverse_define: CURL_DISABLE_FTP\n"),
        ("without: ftp", "      inverse_define: CURL_DISABLE_FTP\n"),
    ] {
        held(toggle, symbol).expect(toggle);
    }
}

/// Requirement: a kernel names the directories of its module tree whose
/// modules only the tests load, each a path within the tree -- since the
/// plan moves them from there -- and none by default (the review of
/// kernelline, finding 2; roadmap M24.16). Technique: equivalence
/// partitioning (absent, plain paths, a path leaving the tree, an
/// absolute one). Oracle: the paths `modules_install` lays below
/// `kernel/` (`scripts/Makefile.modinst@v7.3.10`), which never leave it.
#[test]
fn a_kernel_s_test_modules_are_paths_within_its_module_tree() {
    let Build::Kernel(none) = build(KERNEL).expect("a kernel build") else {
        panic!("a kernel build");
    };
    assert_eq!(none.test_modules(), &[] as &[super::ReleasePath]);
    let named = build(&format!(
        "{KERNEL}  test_modules:\n    - drivers/gpu/drm/vkms\n    - drivers/usb/gadget\n"
    ))
    .expect("a kernel with its tests' modules");
    let Build::Kernel(named) = named else {
        panic!("a kernel build");
    };
    let paths: Vec<String> = named
        .test_modules()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(paths, ["drivers/gpu/drm/vkms", "drivers/usb/gadget"]);
    for path in ["../vmlinuz", "/lib/modules", "drivers//usb"] {
        let refused =
            build(&format!("{KERNEL}  test_modules:\n    - \"{path}\"\n")).expect_err(path);
        assert!(
            atomos_error::said(&refused).contains("a build's directory or file is one within"),
            "{path}: {}",
            atomos_error::said(&refused)
        );
    }
}

/// Requirement: a kernel switch's value reaches `.config` as Kconfig reads
/// it -- a module and a number as they stand, every other value a string
/// in double quotes, a double quote and a backslash in it escaped -- since
/// Kconfig takes no string out of quotes (brief kernelline: the LSM order;
/// the module signing key's empty string). Technique: equivalence
/// partitioning by Kconfig's types, and the boundaries between them (a
/// sign, a hexadecimal prefix without digits, a digit not of its radix);
/// `y` and `n` refused, an enable's and a disable's.
/// Oracle: `scripts/kconfig/confdata.c:336-352@v7.3.10`, the reader of a
/// `.config` line.
#[test]
fn a_kernel_value_is_written_as_kconfig_reads_its_type() {
    for (value, written) in [
        ("m", "m"),
        ("437", "437"),
        ("-1", "-1"),
        ("0x1000", "0x1000"),
        ("0XfF", "0XfF"),
        ("landlock,lockdown", "\"landlock,lockdown\""),
        ("0x", "\"0x\""),
        ("0xg", "\"0xg\""),
        ("-", "\"-\""),
        ("12a", "\"12a\""),
        ("a\"b\\c", "\"a\\\"b\\\\c\""),
    ] {
        assert_eq!(super::kconfig_value(value), written, "{value}");
    }
    // On and off are an enable and a disable, never a set: Kconfig reads
    // neither as a string, and a bool takes no other value.
    let kernel = build(KERNEL).expect("a kernel build");
    for value in ["y", "n"] {
        let refused = kernel
            .spelled(&Toggle::Set(word("a"), word(value)))
            .expect_err(value);
        assert!(
            atomos_error::said(&refused)
                .contains("a kernel symbol is turned on by an enable and off by a disable"),
            "{value}: {}",
            atomos_error::said(&refused)
        );
    }
}

/// A GN build of Chromium's form, with `more` after its targets and the
/// switches `switches`.
fn gn_with(more: &str, switches: &[&str]) -> Result<Build, atomos_yaml::Error> {
    let mut listed = String::new();
    for toggle in switches {
        listed.push_str("    - ");
        listed.push_str(toggle);
        listed.push_str("\n      verified_in: [BUILD.gn:2]\n      reason: {row: M24.24}\n");
    }
    build(&format!(
        "gn:\n  gn: {{path: buildtools/linux64/gn, verified_in: [a:1]}}\n  ninja: {{path: \
         third_party/ninja/ninja, verified_in: [a:1]}}\n  targets: {{targets: [chrome], \
         verified_in: [a:1]}}\n{more}  switches:\n{listed}"
    ))
}

/// Requirement: a GN build spells an enable `N=true`, a disable `N=false`
/// and a set `N="V"`, a string in GN's quotes; a set of a boolean's value
/// is refused for the enable or disable that says it; it is read, its
/// release its own, its compiler its project's, and it lays nothing
/// beside its release (brief chromiumbuild). Technique: decision table
/// over toggle and value. Oracle: GN's `gn help buildargs` (an argument
/// is a GN expression: `true`, `false`, an integer, a string in double
/// quotes) and the module's table.
#[test]
fn a_gn_build_spells_each_argument_as_gn_reads_it() {
    let gn = gn_with("", &["disable: use_cups"]).expect("gn");
    assert_eq!(gn.kind(), "gn");
    assert!(gn.read());
    assert!(gn.own_compiler());
    assert!(!gn.kernel_s_own());
    assert_eq!(gn.release(), super::Release::Own);
    assert_eq!(gn.beside(), []);
    assert_eq!(Format::of(&gn), Some(Format::Gn));
    assert_eq!(
        gn.spelled(&Toggle::Enable(word("use_vaapi"), None)),
        Ok("use_vaapi=true".to_owned())
    );
    assert_eq!(
        gn.spelled(&Toggle::Disable(word("use_cups"))),
        Ok("use_cups=false".to_owned())
    );
    assert_eq!(
        gn.spelled(&Toggle::Set(word("ozone_platform"), word("wayland"))),
        Ok("ozone_platform=\"wayland\"".to_owned())
    );
    // An integer bare, as GN reads it: a quoted one would be a string the
    // build files compare as no number.
    for (value, spelled) in [
        ("1", "symbol_level=1"),
        ("-1", "symbol_level=-1"),
        ("0", "symbol_level=0"),
        ("007", "symbol_level=\"007\""),
        ("1a", "symbol_level=\"1a\""),
    ] {
        assert_eq!(
            gn.spelled(&Toggle::Set(word("symbol_level"), word(value))),
            Ok(spelled.to_owned()),
            "{value}"
        );
    }
    for value in ["true", "false"] {
        let refused = gn
            .spelled(&Toggle::Set(word("use_cups"), word(value)))
            .expect_err(value);
        assert!(
            refused.to_string().contains("set to true by an enable"),
            "{}",
            atomos_error::said(&refused)
        );
    }
    let Build::Gn(parts) = &gn else {
        panic!("a gn build");
    };
    assert_eq!(parts.gn().path.as_str(), "buildtools/linux64/gn");
    assert_eq!(parts.ninja().path.as_str(), "third_party/ninja/ninja");
    assert_eq!(parts.targets().targets, [word("chrome")]);
    assert_eq!(parts.implied(), []);
}

/// What a GN build of `more` and `switches` is refused with, said whole.
fn gn_refused(more: &str, switches: &[&str]) -> String {
    gn_with(more, switches)
        .map(|_| ())
        .map_err(|refused| atomos_error::said(&refused))
        .expect_err("refused")
}

/// Requirement: a GN build says what its release configuration implies
/// as GN's record writes it, each argument once -- by a switch or as
/// implied, never both -- and leaves the plan, the release and the build
/// system theirs: the official build and the executor the plan passes
/// and holds, and thin LTO's cache it keeps off (D-20261224-0010); the
/// optimisation, LTO and PGO only by a measurement; the compiler's place
/// and remote execution never (brief chromiumbuild; its review,
/// finding 3).
/// Technique: equivalence partitioning -- a value of each form GN
/// writes and not; an argument said twice each way; an implied argument
/// no identifier; an argument of each owner. Oracle: GN's
/// `gn help buildargs`, Chromium's `build/config/BUILDCONFIG.gn` and
/// `build/toolchain/siso.gni` at 159.0.8154.112.
#[test]
fn a_gn_build_says_each_argument_once_and_leaves_the_owners_theirs() {
    let implied = |argument: &str, value: &str| {
        format!(
            "  implied:\n    - argument: {argument}\n      value: '{value}'\n      verified_in: [BUILD.gn:3]\n"
        )
    };
    for value in ["true", "false", "2", "-1", "\"thin\""] {
        let gn = gn_with(&implied("symbol_level", value), &[]).expect(value);
        let Build::Gn(parts) = &gn else {
            panic!("a gn build");
        };
        assert_eq!(parts.implied()[0].value.as_str(), value);
        assert_eq!(parts.implied()[0].value.to_string(), value);
    }
    for value in [
        "TRUE",
        "",
        "-",
        "--1",
        "2a",
        "007",
        "-0",
        "thin",
        "\"two words\"",
        "\"a",
    ] {
        let why = gn_refused(&implied("symbol_level", value), &[]);
        assert!(why.contains("as GN's record writes it"), "{value}: {why}");
    }
    for argument in ["1st", "a-b", "a.b"] {
        let why = gn_refused(&implied(argument, "true"), &[]);
        assert!(
            why.contains("a gn argument is an identifier"),
            "{argument}: {why}"
        );
    }
    let why = gn_refused(&implied("use_vaapi", "true"), &["enable: use_vaapi"]);
    assert!(why.contains("use_vaapi: a go build gives each"), "{why}");
    // The plan's own arguments are said by the plan.
    for argument in ["is_official_build", "use_siso", "thin_lto_enable_cache"] {
        let why = gn_refused(&implied(argument, "true"), &[]);
        assert!(
            why.contains(&format!("{argument}: a go build gives each")),
            "{why}"
        );
    }
    let why = gn_refused(
        &format!(
            "{}    - argument: is_cfi\n      value: 'true'\n      verified_in: [a:1]\n",
            implied("is_cfi", "true")
        ),
        &[],
    );
    assert!(why.contains("is_cfi: a go build gives each"), "{why}");
    for (toggle, says) in [
        (
            "disable: is_official_build",
            "is_official_build: every gn build is configured with is_official_build=true",
        ),
        (
            "enable: use_siso",
            "use_siso: every gn build is configured with use_siso=false",
        ),
        (
            "enable: thin_lto_enable_cache",
            "thin_lto_enable_cache: every gn build is configured with thin_lto_enable_cache=false",
        ),
        (
            "enable: is_debug",
            "departs from its project's release only by a measurement",
        ),
        (
            "disable: use_thin_lto",
            "departs from its project's release only by a measurement",
        ),
        (
            "set: chrome_pgo_phase\n      value: \"0\"",
            "departs from its project's release only by a measurement",
        ),
        (
            "set: clang_base_path\n      value: /usr",
            "a setting of the build system's own",
        ),
        (
            "enable: use_remoteexec",
            "a setting of the build system's own",
        ),
    ] {
        let why = gn_refused("", &[toggle]);
        assert!(why.contains(says), "{toggle}: {why}");
    }
    gn_with(
        "",
        &[
            "enable: use_vaapi",
            "set: ozone_platform\n      value: wayland",
        ],
    )
    .expect("an argument of the project's own");
}

/// Requirement: a GN build never switches a protection of the release's
/// configuration -- CFI, `MiraclePtr` and its allocator, the hardened
/// libc++, initialised stack variables -- on or off, whatever the reason,
/// a measurement's too (decision 0300: the release unpatched, its
/// protections kept; the review of chromiumbuild, finding 3). Technique:
/// each protection, each way, with a row's reason and a measurement's.
/// Oracle: decision 0300 and the chromium recipe's `implied` rows, each
/// cited at its declaration in 159.0.8154.112 -- `MiraclePtr`'s raw pointer
/// following `enable_backup_ref_ptr_support`
/// (`base/allocator/partition_allocator/partition_alloc.gni:293`).
#[test]
fn a_gn_build_never_switches_a_protection_of_the_release() {
    for argument in [
        "is_cfi",
        "use_cfi_icall",
        "enable_backup_ref_ptr_support",
        "use_raw_ptr_backup_ref_impl",
        "use_partition_alloc_as_malloc",
        "use_custom_libcxx",
        "init_stack_vars",
    ] {
        for toggle in [
            format!("disable: {argument}"),
            format!("enable: {argument}"),
        ] {
            let why = gn_refused("", &[toggle.as_str()]);
            assert!(
                why.contains(&format!(
                    "{argument}: a security measure of the release configuration"
                )),
                "{toggle}: {why}"
            );
        }
        let why = build(&format!(
            "gn:\n  gn: {{path: buildtools/linux64/gn, verified_in: [a:1]}}\n  ninja: {{path: \
             third_party/ninja/ninja, verified_in: [a:1]}}\n  targets: {{targets: [chrome], \
             verified_in: [a:1]}}\n  switches:\n    - disable: {argument}\n      verified_in: \
             [BUILD.gn:2]\n      reason: {{measurement: 468}}\n"
        ))
        .map(|_| ())
        .map_err(|refused| atomos_error::said(&refused))
        .expect_err(argument);
        assert!(why.contains("a security measure"), "{why}");
    }
}

/// Requirement: a GN build may hold a target's link to flags, the target
/// named by its GN label and each flag one word beginning with `-`, and at
/// least one; the plan captures what GN gives that link and holds it
/// (the review of chromiumbuild, finding 4: `--lto-O2` read from the
/// build). Technique: equivalence partitioning -- a label of each part
/// wrong, a flag of each form wrong, no flag, and one sound. Oracle: GN's
/// `gn help labels` (`//` a source-absolute directory, `:` and a name).
#[test]
fn a_gn_build_holds_a_target_s_link_to_flags_named_as_gn_gives_them() {
    let linked = |label: &str, flags: &str| {
        format!(
            "  linked:\n    label: '{label}'\n    flags: {flags}\n    verified_in: [BUILD.gn:4]\n"
        )
    };
    let gn = gn_with(&linked("//chrome:chrome_initial", "['-Wl,--lto-O2']"), &[]).expect("gn");
    let Build::Gn(parts) = &gn else {
        panic!("a gn build");
    };
    let held = parts.linked().expect("its link held");
    assert_eq!(held.label.as_str(), "//chrome:chrome_initial");
    assert_eq!(
        held.flags
            .iter()
            .map(super::LinkFlag::as_str)
            .collect::<Vec<_>>(),
        ["-Wl,--lto-O2"]
    );
    gn_with(&linked("//a/b.c_d-e:f-g.h_i", "['-a', '-Wl,-z,now']"), &[]).expect("labelled");
    let said = |label: &str, flags: &str| -> String {
        gn_with(&linked(label, flags), &[])
            .map(|_| ())
            .map_err(|refused| atomos_error::said(&refused))
            .expect_err(label)
    };
    for label in [
        "chrome:chrome",
        "/chrome:chrome",
        "//chrome",
        "//:chrome",
        "//chrome:",
        "///chrome:chrome",
        "//chrome/:chrome",
        "//chrome:a/b",
        "//chr ome:chrome",
        "//chrome:chrome:x",
    ] {
        let why = said(label, "['-a']");
        assert!(
            why.contains("a gn target is named by its label"),
            "{label}: {why}"
        );
    }
    for flag in ["''", "'-'", "x", "'-a b'", "'-\u{e9}'"] {
        let why = said("//chrome:chrome", &format!("[{flag}]"));
        assert!(
            why.contains("a flag of a link is one word"),
            "{flag}: {why}"
        );
    }
    let why = said("//chrome:chrome", "[]");
    assert!(why.contains("held to one flag at least"), "{why}");
}

/// An autotools build given the C definitions `definitions`, held to the
/// `CPPFLAGS` `records`.
fn defined_autotools(definitions: &str, records: &str) -> Result<Build, atomos_yaml::Error> {
    build(&format!(
        "autotools:\n  definitions:\n    definitions: {definitions}\n    records: '{records}'\n    \
         verified_in: [src/kvazaar.h:90-91]\n"
    ))
}

/// Requirement: an autotools build whose release takes a setting by a C
/// definition alone is given the definitions in `CPPFLAGS` and held to the
/// value configure's log keeps of `CPPFLAGS`, each definition a word of it
/// -- Kvazaar's `KVZ_BIT_DEPTH`, which no option of its `configure` sets
/// (the coordinator's ruling of 2026-12-29 on the block ffmpegrecipe's
/// review, point 1: a 10-bit Kvazaar for the corpus); what is no
/// definition, none, or one the value does not hold, is refused.
/// Technique: one reading, one breaker per refusal. Oracle: Kvazaar
/// 2.3.2's `configure.ac:104`, which puts `-DKVZ_DLL_EXPORTS` first.
#[test]
fn an_autotools_build_is_given_its_definitions_and_held_to_the_cppflags_its_log_keeps() {
    let built = defined_autotools(
        "[-DKVZ_BIT_DEPTH=10]",
        "-DKVZ_DLL_EXPORTS -DKVZ_BIT_DEPTH=10 ",
    )
    .expect("an autotools build");
    let Build::Autotools(autotools) = &built else {
        panic!("autotools");
    };
    let definitions = autotools.definitions().expect("its definitions");
    assert_eq!(definitions.flags(), "-DKVZ_BIT_DEPTH=10");
    let requested = definitions.requested();
    assert_eq!(requested.switch, "CPPFLAGS=-DKVZ_BIT_DEPTH=10");
    assert_eq!(requested.key, "output CPPFLAGS");
    assert_eq!(
        requested.value.as_deref(),
        Some("-DKVZ_DLL_EXPORTS -DKVZ_BIT_DEPTH=10 ")
    );
    assert_eq!(
        crate::effective::Requested::all(&built, &crate::LAYOUT),
        [requested]
    );
    let two = defined_autotools("[-DA, -DB=1]", "-DA -DB=1").expect("two");
    let Build::Autotools(two) = &two else {
        panic!("autotools");
    };
    assert_eq!(
        two.definitions().map(super::Preprocessor::flags).as_deref(),
        Some("-DA -DB=1")
    );
    let none = build("autotools: {}\n").expect("none");
    let Build::Autotools(none) = &none else {
        panic!("autotools");
    };
    assert!(none.definitions().is_none());
    for (definitions, records, says) in [
        ("[-O3]", "-O3", "is a definition, -DNAME or -DNAME=VALUE"),
        ("[]", "", "is a definition, -DNAME or -DNAME=VALUE"),
        (
            "[-DKVZ_BIT_DEPTH=10]",
            "-DKVZ_BIT_DEPTH=8",
            "-DKVZ_BIT_DEPTH=10: each definition given in CPPFLAGS is a word of the value",
        ),
        (
            "[-DA]",
            "-DAB",
            "-DA: each definition given in CPPFLAGS is a word of the value",
        ),
    ] {
        let refused =
            atomos_error::said(&defined_autotools(definitions, records).expect_err("refused"));
        assert!(refused.contains(says), "{definitions}: {refused}");
    }
}

/// NSS's coreconf as a recipe writes it: built in `nss`, no install
/// targets, its flags taken by `XCFLAGS` and `DSO_LDOPTS`, its libraries
/// searching `$ORIGIN/nss` first, its C++ compiler by `CCC`, and `more`
/// after its targets.
fn coreconf(more: &str) -> Result<Build, atomos_yaml::Error> {
    build(&format!(
        "makefile:\n  directory: nss\n  flags:\n    compile: XCFLAGS\n    link: DSO_LDOPTS\n    \
         kept: \"-shared $(ARCHFLAG) -Wl,--gc-sections\"\n    runpath: nss\n    cxx: CCC\n    verified_in: \
         [nss/coreconf/command.mk:15-16]\n  targets:\n    targets: [all]\n    verified_in: \
         [nss/manifest.mn:20-24]\n{more}"
    ))
}

/// Requirement: a Makefile that installs nothing itself -- NSS's
/// coreconf, whose `install` is `libs` (`coreconf/rules.mk:57`) -- is
/// written without install targets and without the line's directories,
/// which it would not read, and its outputs are laid from where it leaves
/// them; directories without install targets are refused, and a Makefile
/// that installs still names its prefix's and its libraries' variables
/// (the brief of nssrecipe: "a make without an install target").
///
/// Verifies: M24.18, 0300. Technique: decision-table. Oracle: specification.
#[test]
fn a_makefile_without_install_targets_names_no_directories() {
    let built = coreconf("").expect("coreconf's");
    let Build::Makefile(ref inner) = built else {
        panic!("a makefile build");
    };
    assert!(inner.install().is_none());
    assert_eq!(inner.directories().len(), 0);
    assert!(built.installs_nothing());
    for (text, installs) in [
        ("cargo:\n  directory: x\n", true),
        (MAKE, false),
        (KERNEL, false),
    ] {
        assert_eq!(
            build(text).expect(text).installs_nothing(),
            installs,
            "{text}"
        );
    }
    let refused = coreconf(DIRECTORIES).expect_err("directories without install");
    assert!(
        atomos_error::said(&refused)
            .contains("a Makefile without install targets installs nothing"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Requirement: a Makefile that sets its own `CFLAGS` and links its
/// libraries without `LDFLAGS` takes the line's flags by the variables the
/// recipe names, each a make variable of its own -- never the compiler's
/// or the flags' own, which the plan gives, never one named twice -- and
/// keeps its link variable's own value whole, as make's data base prints
/// it, one line that chooses no processor; its run path, where it has one,
/// is a directory below its libraries' own, given after the value kept and
/// before the line's flags; no switch sets one of its flags variables; and
/// its optimisation level is its own compile line's (the brief of
/// nssrecipe: "the hardening profile through NSS's own variables"; the
/// review of nssrecipe, findings 2 and 3).
///
/// Verifies: M24.18, 0300. Technique: partition. Oracle: specification.
#[test]
fn a_makefile_s_own_flags_variables_take_the_line_s_flags() {
    let built = coreconf("").expect("coreconf's");
    let Build::Makefile(ref inner) = built else {
        panic!("a makefile build");
    };
    let flags = inner.flags().expect("its flags");
    assert_eq!(flags.compile.as_str(), "XCFLAGS");
    assert_eq!(flags.cxx.as_ref().map(super::Word::as_str), Some("CCC"));
    assert_eq!(
        flags.linked("-Wl,-z,now"),
        "-shared $(ARCHFLAG) -Wl,--gc-sections -Wl,-rpath,'$$ORIGIN/nss' -Wl,-z,now"
    );
    assert_eq!(
        flags.linked(""),
        "-shared $(ARCHFLAG) -Wl,--gc-sections -Wl,-rpath,'$$ORIGIN/nss'"
    );
    assert!(matches!(built.release(), super::Release::Option { .. }));
    assert_eq!(
        makefile("variable: A\n      value: b")
            .expect("lz4's")
            .release(),
        super::Release::Flags
    );
    let written = |compile: &str, link: &str, kept: &str, cxx: &str| {
        build(&format!(
            "makefile:\n  flags:\n    compile: {compile}\n    link: {link}\n    \
             kept: \"{kept}\"\n{cxx}    verified_in: [a:1]\n"
        ))
    };
    written("XCFLAGS", "DSO_LDOPTS", "", "").expect("without cxx");
    for (compile, link, cxx, says) in [
        (
            "CFLAGS",
            "DSO_LDOPTS",
            "",
            "CFLAGS: the variables a Makefile takes",
        ),
        (
            "XCFLAGS",
            "LDFLAGS",
            "",
            "LDFLAGS: the variables a Makefile takes",
        ),
        (
            "XCFLAGS",
            "DSO_LDOPTS",
            "    cxx: CXX\n",
            "CXX: the variables",
        ),
        ("XCFLAGS", "XCFLAGS", "", "XCFLAGS: the variables"),
        (
            "XCFLAGS",
            "DSO_LDOPTS",
            "    cxx: XCFLAGS\n",
            "XCFLAGS: the variables",
        ),
        ("X-CFLAGS", "DSO_LDOPTS", "", "a Makefile's flags variable"),
    ] {
        let refused = written(compile, link, "", cxx).expect_err(says);
        assert!(
            atomos_error::said(&refused).contains(says),
            "{}",
            atomos_error::said(&refused)
        );
    }
    for owned in ["XCFLAGS", "DSO_LDOPTS", "CCC"] {
        let refused = coreconf(&format!(
            "  switches:\n    - variable: {owned}\n      value: x\n      verified_in: [a:1]\n      \
             reason: {{row: M24.18}}\n"
        ))
        .expect_err(owned);
        assert!(
            atomos_error::said(&refused)
                .contains("takes the line's flags or its C++ compiler by it"),
            "{owned}: {}",
            atomos_error::said(&refused)
        );
    }
    coreconf(
        "  switches:\n    - variable: BUILD_OPT\n      value: \"1\"\n      \
         verified_in: [a:1]\n      reason: {row: M24.18}\n",
    )
    .expect("a switch of its own");
}

/// Requirement: a Makefile's own value of its link variable is kept whole,
/// as make's data base prints it -- coreconf's with its `$(if ...)` -- and
/// given first on its link line, nothing where it is empty; a value of
/// more than one line, or one that chooses a processor (`-m...`), is
/// refused (decision 0301; the review of nssrecipe, finding 3).
///
/// Verifies: M24.18, 0301. Technique: partition. Oracle: specification.
#[test]
fn a_makefile_keeps_its_link_variable_s_own_value_whole() {
    let written = |kept: &str| {
        build(&format!(
            "makefile:\n  flags:\n    compile: XCFLAGS\n    link: DSO_LDOPTS\n    \
             kept: \"{kept}\"\n    verified_in: [a:1]\n"
        ))
    };
    let plain = written("").expect("nothing kept");
    let Build::Makefile(ref plain) = plain else {
        panic!("a makefile build");
    };
    assert_eq!(
        plain.flags().expect("its flags").linked("-Wl,-z,now"),
        "-Wl,-z,now"
    );
    // coreconf's own value as make's data base prints it, whole.
    let own = "-shared $(ARCHFLAG) -Wl,--gc-sections $(if $(findstring 2.11.90.0.8,$(shell \
               $(LD) -v)),,$(ZDEFS_FLAG))";
    let coreconf = written(own).expect("coreconf's own value");
    let Build::Makefile(ref coreconf) = coreconf else {
        panic!("a makefile build");
    };
    assert_eq!(
        coreconf.flags().expect("its flags").linked("-Wl,-z,now"),
        format!("{own} -Wl,-z,now")
    );
    for kept in ["-m32", "-shared -mno-red-zone", "a\\tb", "a\\nb"] {
        let refused = written(kept).expect_err(kept);
        assert!(
            atomos_error::said(&refused).contains("is kept as make's data base prints it"),
            "{kept}: {}",
            atomos_error::said(&refused)
        );
    }
}

/// Requirement: a Makefile's run path is a directory below its libraries'
/// own -- NSS's `nss`, where it lays its private SQLite -- and never one
/// that leaves it or names nothing (the review of nssrecipe, finding 2;
/// the coordinator's ruling of 2026-12-31 00:39).
///
/// Verifies: M24.18. Technique: partition. Oracle: specification.
#[test]
fn a_makefile_s_run_path_is_a_directory_below_its_libraries() {
    let written = |runpath: &str| {
        build(&format!(
            "makefile:\n  flags:\n    compile: XCFLAGS\n    link: DSO_LDOPTS\n    kept: \"\"\n    \
             runpath: \"{runpath}\"\n    verified_in: [a:1]\n"
        ))
    };
    for runpath in ["nss", "nss/private", "a.b-c_d"] {
        written(runpath).expect(runpath);
    }
    for runpath in ["..", "../lib", "nss/.", "a//b", "nss/"] {
        let refused = written(runpath).expect_err(runpath);
        assert!(
            atomos_error::said(&refused).contains("a Makefile's run path is a directory below"),
            "{runpath}: {}",
            atomos_error::said(&refused)
        );
    }
}

/// Requirement: an autotools build in a directory of its release (NSPR's
/// `nspr`, beside NSS) says it, and the variables its Makefiles stamp the
/// clock's moment into are given the release's moment in their forms, so
/// that two builds are the same bit for bit (D-20261224-0010; NSPR's
/// `pr/src/Makefile.in:215-233`): the expected values are `date "+%Y-%m-%d
/// %T"` of the moment in UTC and its seconds times a million.
///
/// Verifies: M24.18, D-20261224-0010. Technique: partition. Oracle: specification.
#[test]
fn an_autotools_build_gives_its_stamps_the_release_s_moment() {
    let built = build(
        "autotools:\n  directory: nspr\n  moment:\n    variables:\n      \
         - variable: SH_DATE\n        form: date\n      - variable: SH_NOW\n        \
         form: microseconds\n    verified_in: [nspr/pr/src/Makefile.in:215-233]\n",
    )
    .expect("NSPR's");
    let Build::Autotools(ref autotools) = built else {
        panic!("an autotools build");
    };
    assert_eq!(
        autotools.directory().map(super::ReleasePath::as_str),
        Some("nspr")
    );
    let moment = crate::value::Moment::try_from("2026-12-04T18:42:30Z".to_owned()).expect("a date");
    let given: Vec<String> = autotools
        .moment()
        .expect("its stamps")
        .variables
        .iter()
        .map(|stamp| stamp.given(&moment))
        .collect();
    assert_eq!(
        given,
        ["SH_DATE=2026-12-04 18:42:30", "SH_NOW=1796409750000000"]
    );
    let plain = build("autotools: {}\n").expect("without");
    let Build::Autotools(plain) = plain else {
        panic!("an autotools build");
    };
    assert!(plain.directory().is_none() && plain.moment().is_none());
}

/// Requirement: the variables an autotools build's Makefiles stamp the
/// moment into are held as a Makefile's other variables are (the review of
/// nssrecipe, finding 1): each a make variable's name, so that none reaches
/// make's command line as an option (`-B`, `--eval=x`); none the compiler's
/// or the flags' own, whose command-line value would take the place of the
/// profile's (`CFLAGS`); none twice; and at least one.
///
/// Verifies: M24.18, M24.73. Technique: partition. Oracle: specification.
#[test]
fn a_stamped_variable_is_a_makefile_s_own_name_given_once() {
    let stamped = |variables: &[&str]| {
        let listed = (variables.iter())
            .map(|variable| format!("      - variable: \"{variable}\"\n        form: date\n"))
            .collect::<Vec<_>>()
            .concat();
        build(&format!(
            "autotools:\n  moment:\n    variables:{}\n{listed}    verified_in: [a:1]\n",
            if variables.is_empty() { " []" } else { "" }
        ))
    };
    for (variables, says) in [
        (
            &["CFLAGS"][..],
            "CFLAGS: the variables a build's Makefiles stamp",
        ),
        (
            &["LDFLAGS"][..],
            "LDFLAGS: the variables a build's Makefiles stamp",
        ),
        (
            &["SH_DATE", "SH_DATE"][..],
            "SH_DATE: the variables a build's Makefiles stamp",
        ),
        (&["-B"][..], "-B: a stamped variable is"),
        (&["--eval=x"][..], "--eval=x: a stamped variable is"),
        (&[][..], "moment: names the variables"),
    ] {
        let refused = stamped(variables).expect_err(says);
        assert!(
            atomos_error::said(&refused).contains(says),
            "{variables:?}: {}",
            atomos_error::said(&refused)
        );
    }
    stamped(&["SH_DATE", "SH_NOW"]).expect("NSPR's own");
}
