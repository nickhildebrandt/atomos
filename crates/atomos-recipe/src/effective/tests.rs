// SPDX-License-Identifier: Apache-2.0

//! The tests of the effective switches: each record's reader, what a
//! switch asks of it and what the holding refuses.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use proptest::prelude::{prop, prop_assert_eq, proptest};

use super::{Difference, Effective, Format, Refused, Requested, Unheld, differences, held};
use crate::LAYOUT;
use crate::system::Build;

fn build(text: &str) -> Build {
    atomos_yaml::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A build of `kind` with `switches`, each `toggle: name`, its
/// citation and reason, and `extra` lines (an autotools symbol).
fn switched(kind: &str, switches: &[(&str, &str)], extra: &str) -> Build {
    let mut text = format!("{}  switches:\n", header(kind));
    for (toggle, name) in switches {
        let _ = write!(
            text,
            "    - {toggle}: {name}\n      verified_in: [a:1]\n      reason: {{row: M24.2}}\n{extra}"
        );
    }
    build(&text)
}

/// The first lines of a build of `kind`, without its switches: a
/// kernel's names the configuration it starts from.
fn header(kind: &str) -> String {
    if kind == "kernel" {
        format!(
            "kernel:\n  configuration:\n    file: a.config\n    sha256: {}\n    from: a\n",
            "0".repeat(64)
        )
    } else {
        format!("{kind}:\n")
    }
}

fn entries(pairs: &[(&str, &str)]) -> Effective {
    Effective {
        entries: pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect(),
    }
}

/// Requirement: a symbol the kernel's configuration asks that
/// `olddefconfig` set otherwise -- `=y` asked, its dependencies unmet,
/// not set after -- fails the build naming the symbol, its requested and
/// its effective value, and one taken as asked passes (brief
/// recipeeffective, item 2; test 1). Technique: boundary -- each side of
/// each value a symbol can be asked: set and absent, `y` and `m`, not set
/// and set. Oracle: `scripts/kconfig/merge_config.sh`'s strict rule
/// ("Value requested for `CONFIG_X` not in final .config", the requested
/// and the actual value); an absent symbol is not set, as Kconfig reads
/// it.
#[test]
fn a_kernel_symbol_olddefconfig_set_otherwise_is_refused_by_its_two_values() {
    let kernel = switched(
        "kernel",
        &[
            ("enable", "DEBUG_INFO_BTF"),
            ("enable", "TLS"),
            ("disable", "MODULES"),
            ("disable", "KEXEC"),
        ],
        "",
    );
    let effective = "#\n# Automatically generated file; DO NOT EDIT.\n#\nCONFIG_TLS=y\n\
                         # CONFIG_MODULES is not set\n# CONFIG_DEBUG_INFO is not set\n";
    let Err(Refused::Differs(differ)) = held(&kernel, &Requested::all(&kernel, &LAYOUT), effective)
    else {
        panic!("the BTF symbol olddefconfig left unset is refused");
    };
    assert_eq!(
        differ,
        [Difference {
            switch: "CONFIG_DEBUG_INFO_BTF=y".to_owned(),
            requested: "CONFIG_DEBUG_INFO_BTF=y".to_owned(),
            effective: "# CONFIG_DEBUG_INFO_BTF is not set".to_owned(),
        }]
    );
    assert_eq!(
        Refused::Differs(differ).to_string(),
        "requested and effective switches differ -- CONFIG_DEBUG_INFO_BTF=y: requested \
             CONFIG_DEBUG_INFO_BTF=y, effective # CONFIG_DEBUG_INFO_BTF is not set"
    );
    // A module where built in was asked, and a symbol set where it was
    // to be off.
    let other = "CONFIG_DEBUG_INFO_BTF=y\nCONFIG_TLS=m\nCONFIG_MODULES=y\n";
    let Err(Refused::Differs(differ)) = held(&kernel, &Requested::all(&kernel, &LAYOUT), other)
    else {
        panic!("refused");
    };
    let said: Vec<String> = differ.iter().map(ToString::to_string).collect();
    assert_eq!(
        said,
        [
            "CONFIG_TLS=y: requested CONFIG_TLS=y, effective CONFIG_TLS=m",
            "# CONFIG_MODULES is not set: requested # CONFIG_MODULES is not set, effective \
                 CONFIG_MODULES=y",
        ]
    );
    let taken = "CONFIG_DEBUG_INFO_BTF=y\nCONFIG_TLS=y\n# CONFIG_MODULES is not set\n";
    let kept = held(&kernel, &Requested::all(&kernel, &LAYOUT), taken).expect("taken as asked");
    assert_eq!(kept.entries.len(), 2);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Requirement: the check refuses exactly the switches whose entry
    /// differs from what is asked and passes a record that holds every one
    /// (brief recipeeffective, test 2). Technique: property over random
    /// requested and effective sets. Oracle: set equality on the requested
    /// keys -- a key differs where the record's value, or its absence, is
    /// not the one asked.
    #[test]
    fn the_check_refuses_exactly_the_keys_that_differ(
        asked in prop::collection::btree_map("[a-e]", prop::option::of("[xy]"), 0..5),
        took in prop::collection::btree_map("[a-g]", "[xy]", 0..7),
    ) {
        let requested: Vec<Requested> = asked
            .iter()
            .map(|(key, value)| Requested {
                switch: format!("-D{key}"),
                key: key.clone(),
                value: value.clone(),
            })
            .collect();
        let effective = Effective { entries: took.clone() };
        let refused: Vec<String> = differences(Format::Meson, &requested, &effective)
            .into_iter()
            .map(|difference| difference.switch)
            .collect();
        let expected: Vec<String> = asked
            .iter()
            .filter(|(key, value)| took.get(*key) != value.as_ref())
            .map(|(key, _)| format!("-D{key}"))
            .collect();
        prop_assert_eq!(refused, expected);
        let equal: Vec<Requested> = took
            .iter()
            .map(|(key, value)| Requested {
                switch: key.clone(),
                key: key.clone(),
                value: Some(value.clone()),
            })
            .collect();
        prop_assert_eq!(differences(Format::Meson, &equal, &effective), Vec::new());
    }
}

/// Requirement: each kind's switch is held to the entry its record
/// gives it, with the value that switch asks, and a switch its record
/// holds no form of says why (brief recipeeffective, item 2). Technique:
/// decision table over kind and toggle. Oracle: each record's form --
/// meson's feature values, `CMake`'s `ON`/`OFF`, configdata.pm's
/// enabled and disabled features, automake's conditionals, a
/// definition of `config.h`, cargo's features, Kconfig's lines.
#[test]
fn each_kind_holds_a_switch_to_its_record_s_entry() {
    let said = |build: &Build| -> Vec<String> {
        Requested::all(build, &LAYOUT)
            .iter()
            .map(|requested| requested.said(Format::of(build).expect("a read record")))
            .collect()
    };
    let toggles = [("enable", "a"), ("disable", "b")];
    assert_eq!(
        said(&switched("meson", &toggles, "")),
        [
            "buildtype release",
            "auto_features disabled",
            "a enabled",
            "b disabled"
        ]
    );
    assert_eq!(
        said(&switched("cmake", &toggles, "")),
        ["CMAKE_BUILD_TYPE Release", "a ON", "b OFF"]
    );
    assert_eq!(
        said(&switched("kernel", &toggles, "")),
        ["CONFIG_a=y", "# CONFIG_b is not set"]
    );
    let valued = |kind: &str| {
        build(&format!(
            "{}  switches:\n    - set: c\n      value: v\n      verified_in: [a:1]\n      \
                 reason: {{row: M24.2}}\n",
            header(kind)
        ))
    };
    assert_eq!(
        said(&valued("meson")),
        ["buildtype release", "auto_features disabled", "c v"]
    );
    assert_eq!(said(&valued("cmake")), ["CMAKE_BUILD_TYPE Release", "c v"]);
    assert_eq!(said(&valued("kernel")), ["CONFIG_c=\"v\""]);
    let cargo = build(
        "cargo:\n  directory: x\n  switches:\n    - enable: gz\n      verified_in: [a:1]\n      \
             reason: {row: M24.2}\n    - disable: default\n      verified_in: [a:1]\n      reason: \
             {row: M24.2}\n",
    );
    assert_eq!(said(&cargo), ["gz enabled", "default not enabled"]);
    let make = "make:\n  configure: Configure\n  platform:\n    name: linux-x86_64\n    \
                    verified_in: [a:1]\n  install:\n    targets: [install_sw]\n    verified_in: \
                    [a:2]\n  switches:\n";
    let reason = "      verified_in: [a:1]\n      reason: {row: M24.2}\n";
    let make = build(&format!(
        "{make}    - enable: a\n{reason}    - disable: b\n{reason}    - set: openssldir\n      \
             value: /etc/ssl\n{reason}"
    ));
    assert_eq!(said(&make), ["a enabled", "b disabled"]);
    assert_eq!(make.switches()[2].held(), Err(&Unheld::Valued));
    assert!(atomos_error::said(&Unheld::Valued).contains("records features, not a value"));
    let autotools = build(&format!(
        "autotools:\n  switches:\n    - enable: a\n{reason}      conditional: BUILD_A\n    - \
             without: b\n{reason}      conditional: HAVE_B\n    - with: c\n{reason}      define: \
             HAVE_C\n    - disable: d\n{reason}      define: ENABLE_D\n    - without: e\n{reason}      \
             summary: E support\n"
    ));
    assert_eq!(
        said(&autotools),
        [
            "conditional BUILD_A true",
            "conditional HAVE_B false",
            "define HAVE_C 1",
            "define ENABLE_D not defined",
            "summary E support no",
        ]
    );
}

/// Requirement: each record is read whole, as its build system writes
/// it (brief recipeeffective, item 2: "each record format atomos reads
/// is a parser"). Technique: equivalence partitioning -- one
/// well-formed record of each format, with each form of entry it holds.
/// Oracle: each format's own definition: Kconfig's `.config` lines,
/// meson's introspection array, autoconf's exit trap in `configure`,
/// `configdata.pm`'s printer, `CMake`'s cache syntax, cargo tree's
/// `{p}\t{f}`.
#[test]
fn each_record_of_its_format_is_read_whole() {
    let read = |format: Format, text: &str| -> BTreeMap<String, String> {
        format.read(text).expect("a record").entries
    };
    let pairs = |list: &[(&str, &str)]| -> BTreeMap<String, String> {
        list.iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    };
    assert_eq!(
        read(
            Format::Kconfig,
            "# c\n\nCONFIG_A=y\nCONFIG_B=\"x y\"\n# CONFIG_C is not set\n"
        ),
        pairs(&[("A", "CONFIG_A=y"), ("B", "CONFIG_B=\"x y\"")])
    );
    assert_eq!(
        read(
            Format::Meson,
            r#"[{"name":"a","type":"feature","value":"enabled","section":"user"},
                    {"name":"b","type":"boolean","value":true},
                    {"name":"c","type":"integer","value":3},
                    {"name":"d","type":"array","value":["x","y"]},
                    {"name":"e","type":"combo","value":"auto"},
                    {"name":"f","type":"feature","value":"auto"},
                    {"name":"auto_features","type":"feature","value":"disabled"}]"#
        ),
        pairs(&[
            ("a", "enabled"),
            ("auto_features", "disabled"),
            ("b", "true"),
            ("c", "3"),
            ("d", "x,y"),
            ("e", "auto"),
            ("f", "auto"),
        ])
    );
    let options = "\nEnabled features:\n\n    asm\n    ktls\n\nDisabled features:\n\n    \
                       aria                [option]   OPENSSL_NO_ARIA\n    md2                 \
                       [default]  OPENSSL_NO_MD2 (skip crypto/md2)\n";
    assert_eq!(
        read(Format::Openssl, options),
        pairs(&[
            ("aria", "disabled"),
            ("asm", "enabled"),
            ("ktls", "enabled"),
            ("md2", "disabled")
        ])
    );
    let cache = "# This is the CMakeCache file.\n\n//A switch\nA:BOOL=ON\n\
                     \"B:C\":STRING=x=y\nU:UNINITIALIZED=ON\nCMAKE_X:INTERNAL=1\nS:STATIC=2\n";
    assert_eq!(
        read(Format::Cmake, cache),
        pairs(&[
            ("A", "ON"),
            ("B:C", "x=y"),
            (
                "CMAKE_X",
                "1, an entry of type INTERNAL, hidden from the user"
            ),
            ("S", "2, an entry of type STATIC, hidden from the user"),
            ("U", "ON, given and never declared"),
        ])
    );
    assert_eq!(
        read(
            Format::Cargo,
            "libz-rs-sys-cdylib v0.6.10 (/source/x)\tc-allocator,gz\nlibc v0.2.172\tdefault\n"
        ),
        pairs(&[("c-allocator", "enabled"), ("gz", "enabled")])
    );
    assert_eq!(read(Format::Cargo, "a v1.0.0\t\n"), BTreeMap::new());
}

/// GNU make's data base is read for the variables the command line gave, an
/// `override` directive's said so that no switch is held to it, and nothing
/// else of it -- the Makefile's own, the environment's, make's defaults,
/// what lies outside its section of variables -- and a data base that is
/// not one is refused at its line (brief recipekinds, item 1: a Makefile
/// driven by variables). Its inputs: equivalence partitioning over each
/// origin and each operator, and one malformed line of each kind; what
/// decides: gNU make 4.4.1's `print_variable_data_base` and its manual (6.7
/// "The override Directive", 9.5 "Overriding Variables").
///
/// Verifies: 0300, D-20261224-0025. Technique: syntax. Oracle:
/// specification.
#[test]
fn make_s_data_base_is_read_for_the_command_line_s_variables() {
    let read = |text: &str| -> BTreeMap<String, String> {
        Format::MakeDatabase.read(text).expect("a record").entries
    };
    let pairs = |list: &[(&str, &str)]| -> BTreeMap<String, String> {
        list.iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    };
    // GNU make's data base, as make 4.4.1 prints it: the command line's
    // variables, an override's said so, everything else not an entry.
    let database = "# GNU Make 4.4.1\nmake: Entering directory '/source/lib'\n\n# Variables\n\n\
                        # environment\nPATH = /usr/bin\n# default\nMAKE_VERSION := 4.4.1\n\
                        # 'override' directive (from 'Makefile', line 4)\nLIB := lib64\n\
                        # makefile (from 'Makefile', line 6)\ndefine MULTI\nline1\n# command \
                        line\nendef\n# command line\nPREFIX = /usr\n# command line\nEMPTY = \n\
                        # command line\nBARE =\n# command line\nSIMPLE := a = b\n# automatic\n\
                        @D = $(patsubst %/,%,$(dir $@))\n# variable set hash-table stats:\n# Load=1\n\
                        \n# Pattern-specific Variable Values\n# command line\nAFTER = x\n";
    assert_eq!(
        read(database),
        pairs(&[
            ("BARE", ""),
            ("EMPTY", ""),
            ("LIB", "lib64, set by an override directive of the Makefile"),
            ("PREFIX", "/usr"),
            ("SIMPLE", "a = b"),
        ])
    );
    for (text, line, says) in [
        ("make: *** No targets.  Stop.\n", 1, "printed no data base"),
        ("# Variables\n\n# command line\nA = 1\n", 4, "does not end"),
        (
            "# Variables\nA = 1\n# variable set hash-table stats:\n",
            2,
            "without the comment",
        ),
        (
            "# Variables\n# command line\nA\n# variable set hash-table stats:\n",
            3,
            "an operator",
        ),
        (
            "# Variables\n# command line\nA ?= 1\n# variable set hash-table stats:\n",
            3,
            "an operator",
        ),
        (
            "# Variables\n# command line\nA =1\n# variable set hash-table stats:\n",
            3,
            "an operator",
        ),
        (
            "# Variables\n# makefile\ndefine A\nx\n# variable set hash-table stats:\n",
            3,
            "without its endef",
        ),
        (
            "# Variables\n# command line\nA = 1\n# command line\nA = 2\n# variable set \
                 hash-table stats:\n",
            5,
            "twice",
        ),
    ] {
        let refused = Format::MakeDatabase.read(text).expect_err(text);
        assert_eq!(
            refused.line,
            line,
            "{text:?}: {}",
            atomos_error::said(&refused)
        );
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{text:?}: {said}");
    }
}

/// Requirement: GNU make's data base is read for the Makefile's own values
/// too, as a record of its own ([`Format::MakeOwn`]): each variable the
/// Makefile sets, of origin `makefile`, with its value as written, and
/// nothing else -- the command line's, an override's, the environment's,
/// make's defaults -- so that what a recipe keeps of a link variable's own
/// value is held to it (the review of nssrecipe, finding 3).
///
/// Verifies: M24.18, M24.73. Technique: partition. Oracle: specification.
#[test]
fn make_s_data_base_is_read_for_the_makefile_s_own_values() {
    let database = "# Variables\n\n# environment\nPATH = /usr/bin\n# command line\nPREFIX = /usr\n\
                    # 'override' directive (from 'Makefile', line 4)\nLIB := lib64\n\
                    # makefile (from 'coreconf/Linux.mk', line 161)\nDSO_LDOPTS = -shared \
                    $(ARCHFLAG) -Wl,--gc-sections $(if $(findstring 2.11.90.0.8,$(shell $(LD) \
                    -v)),,$(ZDEFS_FLAG))\n# makefile (from 'Makefile', line 6)\ndefine MULTI\n\
                    line1\nendef\n# makefile\nBARE := x\n# variable set hash-table stats:\n";
    let entries = Format::MakeOwn.read(database).expect("a record").entries;
    let own: Vec<(&str, &str)> = (entries.iter())
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    assert_eq!(
        own,
        [(
            "DSO_LDOPTS",
            "-shared $(ARCHFLAG) -Wl,--gc-sections $(if $(findstring 2.11.90.0.8,$(shell $(LD) \
             -v)),,$(ZDEFS_FLAG))"
        )]
    );
    let given = Format::MakeDatabase
        .read(database)
        .expect("a record")
        .entries;
    assert!(!given.contains_key("DSO_LDOPTS") && given.contains_key("PREFIX"));
    assert_eq!(
        Format::MakeOwn.to_string(),
        "the Makefile's own values of GNU make's data base"
    );
}

/// Requirement: Go's record is read whole, as `go version -m` prints it
/// (brief k3srecipe, item 2). Technique: equivalence partitioning --
/// two programs built alike, with each form of line and setting Go
/// writes. Oracle: Go's `runtime/debug.BuildInfo.String` and
/// `strconv.Quote`, whose output the record is.
#[test]
fn go_s_record_is_read_whole() {
    let read = |format: Format, text: &str| -> BTreeMap<String, String> {
        format.read(text).expect("a record").entries
    };
    let pairs = |list: &[(&str, &str)]| -> BTreeMap<String, String> {
        list.iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    };
    // Go's record of two programs built alike: its Go, every setting by
    // its key, each tag and each string the link sets apart -- the last
    // of a name set twice, as Go's linker takes it -- a key and a value
    // quoted as Go quotes a string; each module as the build took it,
    // the replacement's version where one replaces it, none where a
    // directory does, and the empty line Go ends a replaced module with
    // no entry. The second program links a module the first does not.
    let program = |file: &str, path: &str| {
        format!(
            "{file}: go1.26.12\n\tpath\t{path}\n\tmod\tex.com/m\t(devel)\t\n\
                 \tdep\tex.com/d\tv1.0.0\th1:AA=\n\tdep\tex.com/r\tv1.0.0\n\
                 \t=>\tex.com/s\tv1.1.0\th1:BB=\n\t\n\tbuild\t-buildmode=pie\n\
                 \tbuild\t-ldflags=\"-X a.B=1 -X=a.C=2 --X a.B=3 '-X' a.D=4 -s\"\n\
                 \tbuild\t-tags=x,y\n\tbuild\tCGO_ENABLED=1\n\
                 \tbuild\tCGO_CFLAGS=\"-O2 -DA=\\\"b\\\" \\x41\\u00e9\\n\"\n\
                 \tbuild\t\"a=b\"=c\n\tbuild\tGOAMD64=v3\n\
                 \tbuild\tE=\"\\a\\b\\f\\r\\t\\v\\\\\\U0001F600\"\n"
        )
    };
    let two = program("bin/a", "ex.com/m/a")
        + &program("bin/b", "ex.com/m/b")
            .replace("\tpath\tex.com/m/b\n", "\tpath\tex.com/m/b\n\tdep\tex.com/l\tv0.1.0\n\t=>\t../l\t\t\n\t\n\tdep\tex.com/e\tv2.0.0\th1:CC=\n");
    assert_eq!(
        read(Format::Go, &two),
        pairs(&[
            ("-X a.B", "3"),
            ("-X a.C", "2"),
            ("-X a.D", "4"),
            ("-buildmode", "pie"),
            ("-ldflags", "-X a.B=1 -X=a.C=2 --X a.B=3 '-X' a.D=4 -s"),
            ("CGO_CFLAGS", "-O2 -DA=\"b\" A\u{e9}\n"),
            ("CGO_ENABLED", "1"),
            ("E", "\u{7}\u{8}\u{c}\r\t\u{b}\\\u{1f600}"),
            ("GOAMD64", "v3"),
            ("a=b", "c"),
            ("go", "go1.26.12"),
            ("module ex.com/d", "v1.0.0"),
            ("module ex.com/e", "v2.0.0"),
            ("module ex.com/r", "v1.1.0"),
            ("replacement ex.com/l", "../l"),
            ("replacement ex.com/r", "ex.com/s"),
            ("tag x", "enabled"),
            ("tag y", "enabled"),
        ])
    );
}

/// Requirement: a record that is not one of its format is refused at
/// the line where it stops being one (brief recipeeffective, item 2).
/// Technique: equivalence partitioning -- one malformed line of each
/// kind a format can hold. Oracle: each format's own definition, as
/// above.
#[test]
fn a_record_is_refused_at_the_line_that_is_not_its_format_s() {
    for (format, text, line, says) in [
        (Format::Kconfig, "CONFIG_A=y\nA=y\n", 2, "neither"),
        (Format::Kconfig, "CONFIG_A=\n", 1, "neither"),
        (
            Format::Kconfig,
            "# CONFIG_A-B is not set\n",
            1,
            "names no symbol",
        ),
        (Format::Kconfig, "CONFIG_A=y\nCONFIG_A=m\n", 2, "twice"),
        (
            Format::Kconfig,
            "CONFIG_A=y\n# CONFIG_A is not set\n",
            2,
            "twice",
        ),
        (
            Format::Kconfig,
            "# CONFIG_A is not set\nCONFIG_A=y\n",
            2,
            "twice",
        ),
        (Format::Meson, "{\"name\":\"a\"}", 1, "not an array"),
        (
            Format::Meson,
            "[{\"name\":\"\",\"type\":\"boolean\",\"value\":true}]",
            1,
            "name is empty",
        ),
        (
            Format::Meson,
            "[{\"name\":\"a\",\"type\":\"x\",\"value\":null}]",
            1,
            "none of",
        ),
        (
            Format::Meson,
            "[{\"name\":\"a\",\"type\":\"x\",\"value\":{}}]",
            1,
            "none of",
        ),
        (
            Format::Meson,
            "[{\"name\":\"a\",\"type\":\"x\",\"value\":[1]}]",
            1,
            "no string",
        ),
        (
            Format::Meson,
            "[{\"name\":\"a\",\"type\":\"x\",\"value\":1},{\"name\":\"a\",\"type\":\"x\",\"value\":2}]",
            1,
            "twice",
        ),
    ] {
        let refused = format.read(text).expect_err(text);
        assert_eq!(
            (refused.line, refused.format),
            (line, format),
            "{text:?}: {}",
            atomos_error::said(&refused)
        );
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{text:?}: {said}");
    }
}

/// GNU autoconf's `config.log` is read for its output variables -- an
/// automake conditional among them -- the answers it logged for its
/// checks, the last of a check made twice, and its definitions, a
/// function-like macro among them (brief recipekinds, item 1: "a setting
/// recorded only as an output variable or by libtool").
///
/// Verifies: 0300, D-20261224-0025. Technique: syntax. Oracle:
/// specification.
#[test]
fn an_autoconf_log_is_read_for_its_variables_answers_and_definitions() {
    let read = |format: Format, text: &str| -> BTreeMap<String, String> {
        format.read(text).expect("a record").entries
    };
    let pairs = |list: &[(&str, &str)]| -> BTreeMap<String, String> {
        list.iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    };
    let log = "configure:10: checking whether to build static libraries\nconfigure:11: result: \
                   yes\nconfigure:12: checking for a\ngcc -c conftest.c\nconfigure:13: $? = 0\n\
                   configure:14: result: none needed\nconfigure:20: checking whether to build static \
                   libraries\nconfigure:21: result: no\nconfigure:22: result: an answer of nothing \
                   asked\nconfigurex: checking z\nconfigure:: checking y\n\
                   configure: a test said ## Output variables. ## in passing\n\
                   ## ----------------- ##\n## Output variables. ##\n## ----------------- ##\n\n\
                   \n\n# the parts of a value of several lines, sorted apart\n'\n\
                   A_TRUE=''\nA_FALSE='#'\nB_TRUE='#'\nCFLAGS='-O2'\nBARE=x\nQUOTED='it'\\''s'\n\
                   LINES='one\nODD='x'y\ntwo'\n\n## ------------------- ##\n## File substitutions. ##\n\
                   ## ------------------- ##\n\nF=''\n\n## ----------- ##\n## confdefs.h. ##\n\
                   ## ----------- ##\n\n/* confdefs.h */\n#define PACKAGE \"x\"\n#define HAVE_X 1\n\
                   #define EMPTY\n#define alignas(n) _Alignas(n)\n#define F(a,...) x\n\
                   #define G() y\n\nconfigure: exit 0\n";
    assert_eq!(
        read(Format::Autoconf, log),
        pairs(&[
            ("checked for a", "none needed"),
            ("checked whether to build static libraries", "no"),
            ("conditional A", "true"),
            ("conditional B", "false"),
            ("define EMPTY", ""),
            ("define F(a,...)", "x"),
            ("define G()", "y"),
            ("define HAVE_X", "1"),
            ("define alignas(n)", "_Alignas(n)"),
            ("define PACKAGE", "\"x\""),
            ("output A_FALSE", "#"),
            ("output A_TRUE", ""),
            ("output B_TRUE", "#"),
            ("output CFLAGS", "-O2"),
            ("output QUOTED", "it's"),
        ])
    );
}

/// Thomas Dickey's autoconf's `config.log` is read for its definitions -- a
/// function-like macro, a value that is no number, one made twice -- and
/// the answers it logged, under its own titles; and an autoconf log of two
/// runs of configure (`AX_ENABLE_BUILDDIR`'s), or a Dickey log without its
/// `confdefs.h`, is refused at its line (brief recipekinds, item 1:
/// "ncurses Dickey autoconf", "libffi's builddir reconfigure").
///
/// Verifies: 0300, D-20261224-0025. Technique: syntax. Oracle:
/// specification.
#[test]
fn a_dickey_log_is_read_and_a_log_of_two_runs_refused() {
    let log = "configure:229: checking if you want to build with Ada\nconfigure:230: \
                   result: no\n## ---------------- ##\n## Cache variables.  ##\n\
                   ## ---------------- ##\n\nac_cv_c_compiler_gnu=yes\n\n## ------------ ##\n\
                   ## confdefs.h.  ##\n## ------------ ##\n\n#define NEED_WCHAR_H 1\n\
                   #define NEED_WCHAR_H 1\n#define GCC_PRINTFLIKE(fmt,var) x\n\
                   #define USE_OPENPTY_HEADER <pty.h>\n\nconfigure: exit 0\n";
    let read: BTreeMap<String, String> = Format::Dickey.read(log).expect("a record").entries;
    let expected: BTreeMap<String, String> = [
        ("checked if you want to build with Ada", "no"),
        ("define GCC_PRINTFLIKE(fmt,var)", "x"),
        ("define NEED_WCHAR_H", "1"),
        ("define USE_OPENPTY_HEADER", "<pty.h>"),
    ]
    .iter()
    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
    .collect();
    assert_eq!(read, expected);
    for (format, text, line, says) in [
        // Dickey's log without its confdefs.h, or GNU's title for it.
        (Format::Dickey, "configure: exit 1\n", 1, "did not end"),
        (
            Format::Dickey,
            "## - ##\n## confdefs.h. ##\n## - ##\n#define A 1\n",
            4,
            "did not end",
        ),
        (
            Format::Dickey,
            "## - ##\n## confdefs.h.  ##\n## - ##\n#if A\n",
            4,
            "#define NAME",
        ),
        (
            Format::Autoconf,
            "## - ##\n## Output variables. ##\n## - ##\n\n## - ##\n## confdefs.h. ##\n\
                 ## - ##\n#define F(a b) x\n",
            8,
            "function-like macro",
        ),
        (
            Format::Autoconf,
            "## - ##\n## Output variables. ##\n## - ##\n\n## - ##\n## confdefs.h. ##\n\
                 ## - ##\n#define F(1) x\n",
            8,
            "function-like macro",
        ),
        // Two runs of configure in one log: the second's section, at its
        // title, refused.
        (
            Format::Autoconf,
            "## - ##\n## Output variables. ##\n## - ##\nA_TRUE='#'\n## - ##\n\
                 ## Output variables. ##\n## - ##\nA_TRUE=''\n",
            6,
            "configured in place (builddir)",
        ),
    ] {
        let refused = format.read(text).expect_err(text);
        assert_eq!((refused.line, refused.format), (line, format), "{text:?}");
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{text:?}: {said}");
    }
}

/// Requirement: as above, for the records of autotools, OpenSSL,
/// `CMake` and cargo. Technique: equivalence partitioning. Oracle: each
/// format's own definition.
#[test]
fn a_build_tool_s_record_is_refused_at_the_line_that_is_not_its_format_s() {
    for (format, text, line, says) in [
        (Format::Autoconf, "configure: exit 1\n", 1, "did not end"),
        (
            Format::Autoconf,
            "## Output variables. ##\n--\nA_TRUE=''\n",
            3,
            "did not end",
        ),
        (
            Format::Autoconf,
            "## - ##\n## Output variables. ##\n## - ##\nA_TRUE='y'\n",
            4,
            "empty or #",
        ),
        (
            Format::Autoconf,
            "## - ##\n## Output variables. ##\n## - ##\nA_TRUE=''\nA_TRUE='#'\n",
            5,
            "twice",
        ),
        (
            Format::Autoconf,
            "## - ##\n## Output variables. ##\n## - ##\n\n## - ##\n## confdefs.h. ##\n\
                 ## - ##\n#if X\n",
            8,
            "#define NAME",
        ),
        (Format::Openssl, "    asm\n", 1, "before Enabled"),
        (
            Format::Openssl,
            "Enabled features:\n    asm\n",
            2,
            "not whole",
        ),
        (
            Format::Openssl,
            "Enabled features:\n    asm [x]\nDisabled features:\n",
            2,
            "four spaces",
        ),
        (
            Format::Openssl,
            "Enabled features:\nDisabled features:\n    aria\n",
            3,
            "four spaces",
        ),
        (
            Format::Openssl,
            "Enabled features:\nDisabled features:\nEnabled features:\n",
            3,
            "four spaces",
        ),
        (
            Format::Openssl,
            "Enabled features:\n    a\n    a\nDisabled features:\n",
            3,
            "twice",
        ),
        (Format::Cmake, "A=ON\n", 1, "KEY:TYPE=VALUE"),
        (Format::Cmake, "A:bool=ON\n", 1, "KEY:TYPE=VALUE"),
        (Format::Cmake, ":BOOL=ON\n", 1, "KEY:TYPE=VALUE"),
        (Format::Cmake, "\"A:BOOL=ON\n", 1, "quoted key"),
        (Format::Cmake, "A:BOOL=ON\nA:BOOL=OFF\n", 2, "twice"),
        (Format::Cargo, "", 1, "no root"),
        (Format::Cargo, "a 1.0\tgz\n", 1, "no crate"),
        (Format::Cargo, "a v1.0.0\tgz,gz\n", 1, "twice"),
    ] {
        let refused = format.read(text).expect_err(text);
        assert_eq!(
            (refused.line, refused.format),
            (line, format),
            "{text:?}: {}",
            atomos_error::said(&refused)
        );
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{text:?}: {said}");
    }
    assert_eq!(
        Format::Kconfig
            .read("A=y\n")
            .map_err(|unread| unread.to_string()),
        Err(
            "the kernel's .config, line 1: neither CONFIG_X=value, # CONFIG_X is not set, a \
                 comment nor empty"
                .to_owned()
        )
    );
}

/// Requirement: as above, for the modules of Go's record: a module is
/// linked at a version and replaced right after it alone, and the
/// programs of one build link one version of it, replaced by one
/// module (k3srecipe review, finding 2). Technique: equivalence
/// partitioning and error guessing. Oracle: Go's
/// `runtime/debug.BuildInfo.String`, and minimal version selection's
/// one version of each module in a build list.
#[test]
fn go_s_record_links_one_version_of_each_module() {
    for (text, line, says) in [
        ("a: go1.26\n\tdep\tm\n", 2, "path, mod, dep"),
        (
            "a: go1.26\n\tpath\tp\n\t=>\ta\tv1\n",
            3,
            "after no module it replaces",
        ),
        (
            "a: go1.26\n\tdep\tm\tv0\n\t=>\ta\tv1\n\t\n\t=>\tb\tv2\n",
            5,
            "after no module it replaces",
        ),
        (
            "a: go1.26\n\tdep\tm\tv1\nb: go1.26\n\tdep\tm\tv2\n",
            4,
            "two programs link otherwise",
        ),
        (
            "a: go1.26\n\tdep\tm\tv1\n\t=>\tn\tv1\n\t\nb: go1.26\n\tdep\tm\tv1\n\t=>\to\tv1\n",
            7,
            "two programs link otherwise",
        ),
    ] {
        let refused = Format::Go.read(text).expect_err(text);
        let said = atomos_error::said(&refused);
        assert_eq!(refused.line, line, "{text:?}: {said}");
        assert!(said.contains(says), "{text:?}: {said}");
    }
}

/// Requirement: as above, for Go's record: a line that is none of Go's,
/// a setting or a tag said twice, a quote not closed and a program
/// built otherwise than the first are refused at their line (brief
/// k3srecipe, item 2). Technique: equivalence partitioning and error
/// guessing. Oracle: Go's `runtime/debug.BuildInfo.String` and
/// `strconv.Quote`.
#[test]
fn go_s_record_is_refused_at_the_line_that_is_not_its_format_s() {
    for (format, text, line, says) in [
        (Format::Go, "", 1, "no program"),
        (Format::Go, "bin/a go1.26\n", 1, "<file>: <its Go>"),
        (Format::Go, "bin/a: 1.26\n", 1, "<file>: <its Go>"),
        (Format::Go, ": go1.26\n", 1, "<file>: <its Go>"),
        (Format::Go, "\tpath\ta\n", 1, "before its program"),
        (Format::Go, "a: go1.26\n\tpath\n", 2, "path, mod, dep"),
        (Format::Go, "a: go1.26\n\tbuilt\ta=b\n", 2, "path, mod, dep"),
        (
            Format::Go,
            "a: go1.26\n\tpath\ta\n\t\n",
            3,
            "path, mod, dep",
        ),
        (
            Format::Go,
            "a: go1.26\n\tdep\tm\tv0\n\t=>\ta\tv1\n\t\tb\n",
            4,
            "path, mod, dep",
        ),
        (
            Format::Go,
            "a: go1.26\n\tdep\tm\tv0\n\t=>\ta\tv1\nb: go1.26\n\t\n",
            5,
            "path, mod, dep",
        ),
        (Format::Go, "a: go1.26\n\tbuild\tab\n", 2, "KEY=VALUE"),
        (Format::Go, "a: go1.26\n\tbuild\t=b\n", 2, "KEY=VALUE"),
        (Format::Go, "a: go1.26\n\tbuild\t\"a=b\n", 2, "KEY=VALUE"),
        (Format::Go, "a: go1.26\n\tbuild\t\"a\"b=c\n", 2, "KEY=VALUE"),
        (Format::Go, "a: go1.26\n\tbuild\ta=\"b\"c\n", 2, "KEY=VALUE"),
        (
            Format::Go,
            "a: go1.26\n\tbuild\ta=\"\\q\"\n",
            2,
            "KEY=VALUE",
        ),
        (
            Format::Go,
            "a: go1.26\n\tbuild\ta=\"\\x4\"\n",
            2,
            "KEY=VALUE",
        ),
        (
            Format::Go,
            "a: go1.26\n\tbuild\ta=\"\\x80\"\n",
            2,
            "KEY=VALUE",
        ),
        (
            Format::Go,
            "a: go1.26\n\tbuild\ta=\"\\ud800\"\n",
            2,
            "KEY=VALUE",
        ),
        (
            Format::Go,
            "a: go1.26\n\tbuild\ta=1\n\tbuild\ta=2\n",
            3,
            "twice",
        ),
        (Format::Go, "a: go1.26\n\tbuild\t-tags=x,x\n", 2, "twice"),
        (
            Format::Go,
            "a: go1.26\n\tbuild\t-ldflags=\"-X 'a=b\"\n",
            2,
            "not closed",
        ),
        (
            Format::Go,
            "a: go1.26\n\tbuild\ta=1\nb: go1.26\n\tbuild\ta=2\n",
            3,
            "built otherwise",
        ),
        (Format::Go, "a: go1.26\nb: go1.27\n", 2, "built otherwise"),
    ] {
        let refused = format.read(text).expect_err(text);
        assert_eq!(
            (refused.line, refused.format),
            (line, format),
            "{text:?}: {}",
            atomos_error::said(&refused)
        );
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{text:?}: {said}");
    }
}

/// Requirement: GN's record is read whole -- each argument its value
/// as GN writes it, the current one where the build is given it, else
/// its default -- and what is not one is refused, naming the argument
/// (brief chromiumbuild). Technique: equivalence partitioning -- a
/// value given and not, a boolean, a number, a string with its quotes, a
/// list; GN's other fields beside; a record not an array, an argument
/// without a name that is an identifier, with neither value, said twice.
/// Oracle: GN's `gn help args` ("--json": each argument's `current`
/// and `default`, each with its `value`), as Chromium's release
/// 159.0.8154.112 carries GN.
#[test]
fn gn_s_record_is_read_whole_and_refused_by_the_argument() {
    let text = r#"[
 {"current": {"file": "//out/Release/args.gn", "line": 1, "value": "true"},
  "default": {"file": "//build/config/BUILDCONFIG.gn", "line": 2, "value": "false"},
  "comment": " a comment", "name": "is_official_build"},
 {"default": {"value": "\"wayland\""}, "name": "ozone_platform"},
 {"default": {"value": "2"}, "name": "symbol_level"},
 {"default": {"value": "[ \"a\" ]"}, "name": "list"}
]"#;
    let pairs: BTreeMap<String, String> = [
        ("is_official_build", "true"),
        ("list", "[ \"a\" ]"),
        ("ozone_platform", "\"wayland\""),
        ("symbol_level", "2"),
    ]
    .iter()
    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
    .collect();
    assert_eq!(Format::Gn.read(text).expect("a record").entries, pairs);
    for (text, line, says) in [
        ("{}", 1, "not an array"),
        ("[\n{\"name\": 1}]", 2, "not an array"),
        (
            r#"[{"name": "a-b", "default": {"value": "1"}}]"#,
            1,
            "no identifier",
        ),
        (
            r#"[{"name": "", "default": {"value": "1"}}]"#,
            1,
            "no identifier",
        ),
        (
            r#"[{"name": "a"}]"#,
            1,
            "neither a current value nor a default",
        ),
        (
            r#"[{"name": "a", "default": {"value": "1"}}, {"name": "a", "current": {"value": "2"}}]"#,
            1,
            "said twice",
        ),
    ] {
        let refused = Format::Gn.read(text).expect_err(text);
        assert_eq!(
            (refused.line, refused.format),
            (line, Format::Gn),
            "{text:?}: {}",
            atomos_error::said(&refused)
        );
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{text:?}: {said}");
    }
}

/// Requirement: a GN build is held to the arguments its plan passes --
/// the official build, ninja as the executor -- to each switch its
/// recipe asks, and to what the official build implies by its recipe;
/// a value taken otherwise, or an argument the build declares not, is
/// refused by the switch that asked it; and the record kept is only
/// what was asked, as GN works much of the rest out from the host
/// (brief chromiumbuild); thin LTO's cache the plan passes off is held
/// off (D-20261224-0010; its review, finding 3). Technique: equivalence
/// partitioning -- each of the three kinds of request taken, taken
/// otherwise and absent; an argument asked by none. Oracle: GN's own
/// record, as above.
#[test]
fn a_gn_build_is_held_to_what_it_asks_and_keeps_only_that() {
    let gn = build(
        "gn:\n  gn: {path: buildtools/linux64/gn, verified_in: [a:1]}\n  \
             ninja: {path: third_party/ninja/ninja, verified_in: [a:1]}\n  \
             targets: {targets: [chrome], verified_in: [a:1]}\n  implied:\n    \
             - {argument: is_cfi, value: 'true', verified_in: [a:1]}\n  switches:\n    \
             - disable: use_cups\n      verified_in: [a:1]\n      reason: {row: M24.2}\n    \
             - set: ozone_platform\n      value: wayland\n      verified_in: [a:1]\n      \
             reason: {row: M24.2}\n",
    );
    let record = |official: &str, cups: &str| {
        format!(
            r#"[{{"name": "is_official_build", "current": {{"value": "{official}"}}}},
 {{"name": "use_siso", "current": {{"value": "false"}}}},
 {{"name": "thin_lto_enable_cache", "current": {{"value": "false"}}}},
 {{"name": "is_cfi", "default": {{"value": "true"}}}},
 {{"name": "ozone_platform", "current": {{"value": "\"wayland\""}}}},
 {cups}
 {{"name": "concurrent_links", "default": {{"value": "64"}}}}]"#
        )
    };
    let cups = r#"{"name": "use_cups", "current": {"value": "false"}},"#;
    let asked = Requested::all(&gn, &LAYOUT);
    let kept = held(&gn, &asked, &record("true", cups)).expect("taken as asked");
    assert_eq!(
        kept.entries.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "is_cfi",
            "is_official_build",
            "ozone_platform",
            "thin_lto_enable_cache",
            "use_cups",
            "use_siso"
        ]
    );
    let refused = |text: &str| -> String {
        held(&gn, &asked, text)
            .expect_err("refused for a switch")
            .to_string()
    };
    let differ = "requested and effective switches differ -- ";
    assert_eq!(
        refused(&record("false", cups)),
        format!("{differ}is_official_build=true: requested true, effective false")
    );
    assert_eq!(
        refused(&record("true", cups).replace(
            r#""thin_lto_enable_cache", "current": {"value": "false"}"#,
            r#""thin_lto_enable_cache", "default": {"value": "true"}"#
        )),
        format!("{differ}thin_lto_enable_cache=false: requested false, effective true")
    );
    assert_eq!(
        refused(&record("true", "")),
        format!(
            "{differ}use_cups=false: requested false, effective absent from gn args --list \
                 --json"
        )
    );
    assert_eq!(
        refused(&record("true", cups).replace(
            r#""is_cfi", "default": {"value": "true"}"#,
            r#""is_cfi", "default": {"value": "false"}"#
        )),
        format!("{differ}is_official_build=true implies is_cfi: requested true, effective false")
    );
}

/// Requirement: a switch the build took otherwise is refused where its
/// record shows it only to a careful reader -- a definition made `0`
/// where the switch enables, a `CMake` option `cmake_dependent_option`
/// hid because its dependency is unmet -- and a section's title inside
/// a value of several lines ends no section (review of
/// recipeeffective, B2, S2, N3). Technique: error guessing. Oracle:
/// autoconf's `AC_DEFINE` (`1` where no value is given) and
/// `CMakeDependentOption.cmake` (an `INTERNAL` entry, the forced value
/// a normal variable).
#[test]
fn a_switch_taken_otherwise_is_refused_where_the_record_hides_it() {
    let reason = "      verified_in: [a:1]\n      reason: {row: M24.2}\n";
    let autotools = build(&format!(
        "autotools:\n  switches:\n    - enable: x\n{reason}      define: HAVE_X\n"
    ));
    let log = |definition: &str| {
        format!(
            "## ----------------- ##\n## Output variables. ##\n## ----------------- ##\n\n\
                 ## a part of a value, sorted first ##\nA_TRUE=''\n\n## ----------- ##\n\
                 ## confdefs.h. ##\n## ----------- ##\n\n{definition}\nconfigure: exit 0\n"
        )
    };
    assert_eq!(
        Format::Autoconf
            .read(&log("#define HAVE_X 1"))
            .expect("a record")
            .entries
            .get("conditional A")
            .map(String::as_str),
        Some("true")
    );
    held(
        &autotools,
        &Requested::all(&autotools, &LAYOUT),
        &log("#define HAVE_X 1"),
    )
    .expect("taken as asked");
    let Err(Refused::Differs(differ)) = held(
        &autotools,
        &Requested::all(&autotools, &LAYOUT),
        &log("#define HAVE_X 0"),
    ) else {
        panic!("a definition made 0 is refused");
    };
    assert_eq!(
        differ[0].to_string(),
        "--enable-x: requested 1, effective 0"
    );
    let Err(Refused::Differs(differ)) = held(
        &autotools,
        &Requested::all(&autotools, &LAYOUT),
        &log("#define HAVE_X"),
    ) else {
        panic!("a definition made empty is refused");
    };
    assert_eq!(
        differ[0].to_string(),
        "--enable-x: requested 1, effective defined as nothing"
    );
    let cmake = switched("cmake", &[("enable", "DEPENDENT")], "");
    // The build type the plan passes and holds, as a language declares
    // it.
    let release = "CMAKE_BUILD_TYPE:STRING=Release\n";
    held(
        &cmake,
        &Requested::all(&cmake, &LAYOUT),
        &format!("{release}DEPENDENT:BOOL=ON\n"),
    )
    .expect("taken as asked");
    let Err(Refused::Differs(differ)) = held(
        &cmake,
        &Requested::all(&cmake, &LAYOUT),
        &format!("{release}DEPENDENT:INTERNAL=ON\n"),
    ) else {
        panic!("a hidden option is refused");
    };
    assert_eq!(
        differ[0].to_string(),
        "-DDEPENDENT=ON: requested ON, effective ON, an entry of type INTERNAL, hidden from \
             the user"
    );
}

/// Requirement: the summary `configure` logs last is read, each line
/// `<label>: <value>` an entry `yes` or `no`, so that a switch its
/// package records in no conditional or definition is held too (the
/// coordinator, 2026-12-24: a switch the build ignored fails).
/// Technique: equivalence partitioning -- a value empty, `no`, `yes`, a
/// path; a line without a colon; an empty result of an earlier check;
/// a label said twice; no summary. Oracle: util-linux's summary in its
/// `config.log` (`configure:<n>: result:`, then its indented lines).
#[test]
fn configure_s_summary_is_read_as_yes_or_no() {
    let trap = "## ----------------- ##\n## Output variables. ##\n## ----------------- ##\n\n\
                    A_TRUE=''\n";
    let log = |summary: &str| {
        format!(
            "configure:1: checking for suffix of executables\nconfigure:2: result: \n\
                 configure:3: result:\n        x  1.0\n\n        Python:       \n        \
                 Systemd support:   no\n        compiler:   clang / clang++\n        Coverage \
                 enabled   no\n{summary}config.status:1: creating Makefile\n{trap}"
        )
    };
    let read = Format::Autoconf.read(&log("")).expect("a record").entries;
    let summary: Vec<(&str, &str)> = read
        .iter()
        .filter(|(key, _)| key.starts_with("summary "))
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    assert_eq!(
        summary,
        [
            ("summary Python", "no"),
            ("summary Systemd support", "no"),
            ("summary compiler", "yes"),
        ]
    );
    let refused = Format::Autoconf
        .read(&log("        Python:   /usr/bin/python3\n"))
        .expect_err("a label twice");
    assert_eq!(refused.line, 10, "{}", atomos_error::said(&refused));
    assert!(atomos_error::said(&refused).contains("said twice"));
    let none = Format::Autoconf
        .read(trap)
        .expect("a record without a summary");
    assert!(none.entries.keys().all(|key| !key.starts_with("summary ")));
    let python = build(
        "autotools:\n  switches:\n    - without: python\n      verified_in: [a:1]\n      \
             reason: {row: M24.2}\n      summary: Python\n",
    );
    held(&python, &Requested::all(&python, &LAYOUT), &log("")).expect("taken as asked");
    let Err(Refused::Differs(differ)) = held(&python, &Requested::all(&python, &LAYOUT), trap)
    else {
        panic!("a summary line absent is refused");
    };
    assert_eq!(
        differ[0].to_string(),
        "--without-python: requested no, effective absent from autoconf's config.log"
    );
}

/// Requirement: the effective switches are kept as what the record
/// holds of the values the build took, the same for the same values
/// whatever else the record held -- a `config.log`'s host and date, the
/// output variables and answers no switch is held to -- so that one
/// build's output is another's (review of recipeeffective, S4). Technique: two records differing only in what is not read.
/// Oracle: the entries, a line each, in the keys' order.
#[test]
fn the_effective_switches_are_kept_without_the_record_s_host() {
    let log = |host: &str| {
        format!(
            "## --------- ##\n## Platform. ##\n## --------- ##\n\nhostname = {host}\n\
                 date = {host}\n\n## ----------------- ##\n## Output variables. ##\n\
                 ## ----------------- ##\n\nB_TRUE='#'\nA_TRUE=''\n\n## ----------- ##\n\
                 ## confdefs.h. ##\n## ----------- ##\n\n#define HAVE_X 1\nconfigure: exit 0\n"
        )
    };
    let kept = |host: &str| {
        Format::Autoconf
            .read(&log(host))
            .expect("a record")
            .to_string()
    };
    assert_eq!(kept("one"), kept("other"));
    // The output variables are read too, an output variable being what
    // a switch of glibc's is held to.
    assert_eq!(
        kept("one"),
        "conditional A\ttrue\nconditional B\tfalse\ndefine HAVE_X\t1\noutput A_TRUE\t\noutput \
             B_TRUE\t#\n"
    );
    // Held, a build keeps of the output variables and the answers only
    // those a switch is held to: a limit measured is the host's.
    let static_off = switched(
        "autotools",
        &[("disable", "static")],
        "      checked: whether to build static libraries\n      records: \"no\"\n",
    );
    let answered = log("one").replace(
        "## --------- ##\n## Platform.",
        "configure:1: checking whether to build static libraries\nconfigure:2: result: no\n\
             configure:3: checking the maximum length of command line arguments\n\
             configure:4: result: 1572864\n## --------- ##\n## Platform.",
    );
    assert_eq!(
        held(
            &static_off,
            &Requested::all(&static_off, &LAYOUT),
            &answered
        )
        .expect("taken")
        .to_string(),
        "checked whether to build static libraries\tno\nconditional A\ttrue\n\
             conditional B\tfalse\ndefine HAVE_X\t1\n"
    );
}

/// Requirement: a record that is not one refuses the build as such,
/// before any switch is held to it; the format of each kind is its
/// build system's (brief recipeeffective, item 2). Technique: example.
/// Oracle: the table of the module.
#[test]
fn a_record_that_is_not_one_is_refused_and_each_kind_has_its_format() {
    let meson = switched("meson", &[("enable", "a")], "");
    assert!(matches!(
        held(&meson, &Requested::all(&meson, &LAYOUT), "{}"),
        Err(Refused::Unread(_))
    ));
    assert_eq!(
        Refused::Unread(Format::Meson.read("{}").expect_err("no array")).to_string(),
        "the build's record of its switches cannot be read"
    );
    let shown: Vec<String> = [
        Format::Kconfig,
        Format::Meson,
        Format::Autoconf,
        Format::Openssl,
        Format::Cmake,
        Format::Cargo,
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        shown,
        [
            "the kernel's .config",
            "meson's intro-buildoptions.json",
            "autoconf's config.log",
            "OpenSSL's configdata.pm --options",
            "CMake's CMakeCache.txt",
            "cargo tree's features",
        ]
    );
    assert_eq!(Format::of(&switched("cmake", &[], "")), Some(Format::Cmake));
    // A switch absent from a record whose absence is not a value of its
    // own is said absent from it.
    let differ = differences(
        Format::Cmake,
        &[Requested {
            switch: "-DA=ON".to_owned(),
            key: "A".to_owned(),
            value: Some("ON".to_owned()),
        }],
        &entries(&[]),
    );
    assert_eq!(differ[0].effective, "absent from CMake's CMakeCache.txt");
    assert_eq!(
        differences(
            Format::Autoconf,
            &[Requested {
                switch: "--with-a".to_owned(),
                key: "define HAVE_A".to_owned(),
                value: Some("defined".to_owned()),
            }],
            &entries(&[]),
        )[0]
        .effective,
        "not defined"
    );
}
