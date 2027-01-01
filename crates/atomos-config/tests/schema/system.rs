// SPDX-License-Identifier: Apache-2.0

//! The machine's name, the domain and the system's fields: description,
//! timezone, sleep, keyboard, locale and release.

use atomos_config::error::Error;
use atomos_config::project;

use super::expect_unreadable;
use crate::common::projects::{alone, machine, on};
use crate::common::refusals::{expect_invalid, expect_invalid_on};

/// A project of one machine, called `name`.
fn project_naming(name: &str) -> String {
    format!("name: office\nmachines:\n  - name: {name}\n    instances: one\n")
}

#[test]
fn machine_names_that_cannot_work_are_rejected() {
    // One rule broken per name, so that each rule is what refuses it: the
    // machine's entry in the project file names it.
    for (name, why) in [
        ("", "empty"),
        ("Office", "uppercase"),
        ("office gateway", "a space"),
        ("office_gateway", "underscore"),
        ("gateway-", "a hyphen last"),
        ("1gateway", "a digit first"),
        ("\u{c4}", "non-ascii"), // written escaped: the source stays ASCII (§1)
        ("a.b", "dot"),
    ] {
        let Err(Error::Invalid(invalid)) =
            project::read(project::FILE, &project_naming(&format!("{name:?}")))
        else {
            panic!("{name:?} should be rejected ({why})");
        };
        assert_eq!(invalid.field, "machines.name", "for {name:?} ({why})");
        assert_eq!(invalid.path, project::FILE);
    }
}

#[test]
fn a_machine_name_at_the_length_limit_is_accepted_and_one_over_is_not() {
    // One DNS label: the machine's host name.
    let at_limit = "a".repeat(63);
    machine(&project_naming(&at_limit), &at_limit, "").expect("63 is allowed");
    let Err(Error::Invalid(invalid)) =
        project::read(project::FILE, &project_naming(&"a".repeat(64)))
    else {
        panic!("64 is not");
    };
    assert_eq!(invalid.field, "machines.name");
}

#[test]
fn a_description_is_one_line() {
    // It becomes a line of machine-info: a newline in it would end that line
    // and start another the file's readers take for a key of its own, and
    // the refusal says so.
    // As YAML spells them in double quotes.
    for bad in [r#""two\nlines""#, r#""a\ttab""#, r#""a\x7fdelete""#] {
        let invalid = expect_invalid(&format!("description: {bad}\n"));
        assert_eq!(invalid.field, "description", "for {bad:?}");
        assert!(
            invalid
                .remedy
                .contains("in machine-info; write it on one line"),
            "for {bad:?}: {invalid:?}"
        );
    }
    alone("description: 'Ben''s \"lab\" box, $5 a `month` \\o/'\n")
        .expect("anything printable is fine: it is escaped, not refused");
}

#[test]
fn a_description_quoted_for_machine_info_reads_back_as_it_was_written() {
    // The description is `PRETTY_HOSTNAME` in /etc/machine-info (M24.56),
    // a file of shell assignments as os-release is, quoted by the one
    // function both take: its readers -- a shell that sources it among
    // them -- take back what was written, the four characters a shell
    // would act on included.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-machine-info-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path().join("machine-info");
    for written in [
        "Ben's \"lab\" box, $5 a `month` \\o/",
        "$(printf injected) and ${HOME}",
        "",
    ] {
        let line = format!(
            "PRETTY_HOSTNAME={}\n",
            atomos_composition::key_value_quoted(written)
        );
        std::fs::write(&at, &line).expect("written");
        let read = atomos_testkit::run::command("sh")
            .args(["-c", ". \"$1\" && printf %s \"$PRETTY_HOSTNAME\"", "sh"])
            .arg(&at)
            .output()
            .expect("sh runs");
        assert!(read.status.success(), "{line}");
        assert_eq!(String::from_utf8_lossy(&read.stdout), written, "{line}");
    }
}

#[test]
fn a_name_is_a_host_name_by_its_grammar() {
    // The machine's name is its host name: the one grammar every name
    // follows is a host name's, so none needs changing to be one.
    let config = machine(&project_naming("office-gateway"), "office-gateway", "")
        .expect("a name is a host name");
    assert_eq!(config.host_name(), "office-gateway");
}

#[test]
fn timezone_paths_and_traversal_are_rejected() {
    for bad in ["/etc/localtime", "../../etc/passwd", "Europe/Berlin/..", ""] {
        let invalid = expect_invalid_on(
            &format!("sites:\n  - name: office\n    timezone: {bad:?}\n"),
            "",
        );
        assert_eq!(invalid.field, "sites.timezone", "for {bad:?}");
        assert_eq!(invalid.path, project::FILE);
    }
}

#[test]
fn sleep_is_as_the_file_says_it() {
    let sleep = |body: &str| alone(body).expect("accepted").may_sleep();
    assert!(sleep("sleep: allowed\n"));
    assert!(!sleep("sleep: never\n"));
    // A word that is neither is refused where it is written, naming both.
    let said = expect_unreadable("sleep: sometimes\n");
    assert!(said.contains("allowed") && said.contains("never"), "{said}");
}

#[test]
fn the_way_to_sleep_is_held_on_hardware_that_may_sleep_and_nowhere_else() {
    let held = |body: &str| alone(body).expect("accepted").holds_the_way_to_sleep();
    assert!(held("sleep: allowed\n"));
    assert!(!held("sleep: never\n"));
    // A virtual machine has no lid, and its disk is its hypervisor's.
    assert!(!held("sleep: allowed\ntarget: vm\n"));
    assert!(
        alone("sleep: allowed\ntarget: vm\n")
            .expect("accepted")
            .may_sleep()
    );
}

#[test]
fn keyboard_layouts_must_be_layout_codes() {
    for bad in ["DE", "de_ch", "", "de nodeadkeys"] {
        let invalid = expect_invalid(&format!("keyboard: {bad:?}\n"));
        assert_eq!(invalid.field, "keyboard", "for {bad:?}");
        // The remedy may not send anybody to a field that is not there.
        assert!(
            invalid.remedy.contains("no field for a variant"),
            "{}",
            invalid.remedy
        );
    }
}

#[test]
fn a_list_of_layouts_is_refused_with_one_to_write() {
    // Nothing switches between them, so the second could never be reached
    // (Q-088).
    let invalid = expect_invalid("keyboard: de,us\n");
    assert_eq!(invalid.field, "keyboard");
    assert!(
        invalid.problem.contains("a list of keyboard layouts"),
        "{invalid}"
    );
    assert!(invalid.expected.contains("one layout code"), "{invalid}");
}

#[test]
fn a_locale_without_a_codeset_is_rejected() {
    let invalid = expect_invalid("locale: de_DE\n");
    assert_eq!(invalid.field, "locale");
    assert!(invalid.problem.contains("codeset"), "{}", invalid.problem);
}

#[test]
fn a_non_utf8_locale_is_rejected() {
    let invalid = expect_invalid("locale: de_DE.ISO-8859-1\n");
    assert!(invalid.problem.contains("UTF-8"), "{}", invalid.problem);
    // A codeset that is none at all, empty or with a blank, is no UTF-8
    // either.
    for bad in ["de_DE.", "de_DE.UTF 8"] {
        let invalid = expect_invalid(&format!("locale: {bad:?}\n"));
        assert_eq!(invalid.problem, "codeset is not UTF-8", "for {bad:?}");
    }
}

#[test]
fn utf8_has_one_spelling() {
    for good in ["de_DE.UTF-8", "C.UTF-8"] {
        alone(&format!("locale: {good}\n"))
            .unwrap_or_else(|error| panic!("{good} should parse: {}", atomos_error::said(&error)));
    }
    // The same codeset to the C library, and said so: `C.utf8` is not the
    // C.UTF-8 every image carries compiled, and would install a package to
    // compile it again.
    for other in ["de_DE.utf8", "de_DE.utf-8", "C.utf8", "de_DE.UTF8"] {
        let invalid = expect_invalid(&format!("locale: {other}\n"));
        assert_eq!(invalid.field, "locale");
        assert!(
            invalid.problem.contains("spelt another way"),
            "for {other}: {}",
            invalid.problem
        );
        assert!(
            invalid.remedy.contains("write it UTF-8"),
            "{}",
            invalid.remedy
        );
    }
}

#[test]
fn a_modifier_comes_last_as_glibc_writes_it() {
    // In the other order the name is a locale nobody has, and glibc falls back
    // to C without a word -- which is what the build machine's own glibc did
    // when this was tried.
    alone("locale: sr_RS.UTF-8@latin\n").expect("glibc's own spelling");

    let invalid = expect_invalid("locale: sr_RS@latin.UTF-8\n");
    assert_eq!(invalid.field, "locale");
    assert!(
        invalid.problem.contains("before the codeset"),
        "{}",
        invalid.problem
    );
    assert!(
        invalid.remedy.contains("sr_RS.UTF-8@latin"),
        "the remedy spells it the right way round: {}",
        invalid.remedy
    );
    for bad in [
        "sr_RS.UTF-8@",
        "sr_RS.UTF-8@lat-in",
        "sr_RS.UTF-8@lat\u{ed}n",
    ] {
        let invalid = expect_invalid(&format!("locale: {bad:?}\n"));
        assert!(
            invalid.problem.contains("not a modifier"),
            "{bad}: {}",
            invalid.problem
        );
    }
}

#[test]
fn a_locale_whose_language_part_is_not_a_language_is_rejected() {
    // The codeset is right but the left half is not a language and territory:
    // an empty one, one written with a hyphen as in a BCP 47 tag, and one
    // with a letter beyond ASCII, which a desktop entry's key may hold.
    for bad in [
        ".UTF-8",
        "de-DE.UTF-8",
        "de DE.UTF-8",
        "d\u{e9}_DE.UTF-8",
        "de_D\u{c9}.UTF-8",
    ] {
        let invalid = expect_invalid(&format!("locale: {bad:?}\n"));
        assert_eq!(invalid.field, "locale", "for {bad:?}");
        assert!(
            invalid.remedy.contains("language_TERRITORY"),
            "for {bad:?}: {}",
            invalid.remedy
        );
    }
}

#[test]
fn a_single_label_is_not_a_domain() {
    // It would resolve differently depending on the resolver's search list,
    // which is the one thing a machine's own name must not do.
    for bad in ["gw", "", "-gw.local", "gw..local", "GW.local"] {
        let invalid = expect_invalid_on(&format!("domain: {bad:?}\n"), "");
        assert_eq!(invalid.field, "domain", "for {bad:?}");
        assert_eq!(invalid.path, project::FILE);
    }
}

#[test]
fn a_local_or_public_fqdn_is_accepted() {
    for good in ["gw.local", "office.example.com", "a.b.c.d.example"] {
        on(&format!("domain: {good}\n"), "")
            .unwrap_or_else(|error| panic!("{good} should parse: {}", atomos_error::said(&error)));
    }
}

#[test]
fn there_is_no_release_to_choose() {
    // Debian stable, and only stable (§12c). A field that used to exist is
    // refused by name rather than read and ignored: a configuration that still
    // says `release: bookworm` would otherwise build trixie while its author
    // believes otherwise.
    let error = alone("release: bookworm\n").expect_err("the field does not exist");
    assert!(
        error.to_string().contains("release"),
        "{}",
        atomos_error::said(&error)
    );
}
