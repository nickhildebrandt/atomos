// SPDX-License-Identifier: Apache-2.0

//! The build name, the domain and the system block: description, hostname,
//! timezone, sleep, keyboard, locale and release.

use atomos_config::error::Error;
use atomos_config::read;

use super::{expect_invalid_body, expect_unreadable, with_preamble};

#[test]
fn build_names_that_cannot_work_are_rejected() {
    // One rule broken per name, so that each rule is what refuses it. With a
    // hostname of its own, so that it is the name's rule and not the
    // hostname's -- whose default the name otherwise is.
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
        let source = format!("name: {name:?}\nsystem:\n  hostname: gw\n");
        let Err(Error::Invalid(invalid)) = read("test.yaml", &source) else {
            panic!("{name:?} should be rejected ({why})");
        };
        assert_eq!(invalid.field, "name", "for {name:?} ({why})");
    }
}

#[test]
fn a_build_name_at_the_length_limit_is_accepted_and_one_over_is_not() {
    // With a hostname of its own: a name that long would not be one, and the
    // limit tested here is the build name's.
    let at_limit = "a".repeat(63);
    read(
        "t.yaml",
        &format!("name: {at_limit}\nsystem:\n  hostname: gw\n"),
    )
    .expect("63 is allowed");
    let over = "a".repeat(64);
    let Err(Error::Invalid(invalid)) = read(
        "t.yaml",
        &format!("name: {over}\nsystem:\n  hostname: gw\n"),
    ) else {
        panic!("64 is not");
    };
    assert_eq!(invalid.field, "name");
}

#[test]
fn a_description_is_one_line() {
    // It becomes a line of os-release: a newline in it would end that line and
    // start another the file's readers take for a key of its own.
    // As YAML spells them in double quotes.
    for bad in [r#""two\nlines""#, r#""a\ttab""#, r#""a\x7fdelete""#] {
        let invalid = expect_invalid_body(&format!("description: {bad}\n"));
        assert_eq!(invalid.field, "description", "for {bad:?}");
    }
    let source = with_preamble("description: 'Ben''s \"lab\" box, $5 a `month` \\o/'\n");
    read("test.yaml", &source).expect("anything printable is fine: it is escaped, not refused");
}

#[test]
fn a_description_escaped_for_os_release_reads_back_as_it_was_written() {
    // os-release is a file of shell assignments, and its readers -- a shell
    // that sources it among them -- take back what was written, the four
    // characters a shell would act on included.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-os-release-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path().join("os-release");
    for written in [
        "Ben's \"lab\" box, $5 a `month` \\o/",
        "$(printf injected) and ${HOME}",
        "",
    ] {
        let line = format!(
            "PRETTY_NAME={}\n",
            atomos_config::schema::os_release_quoted(written)
        );
        std::fs::write(&at, &line).expect("written");
        let read = std::process::Command::new("sh")
            .args(["-c", ". \"$1\" && printf %s \"$PRETTY_NAME\"", "sh"])
            .arg(&at)
            .output()
            .expect("sh runs");
        assert!(read.status.success(), "{line}");
        assert_eq!(String::from_utf8_lossy(&read.stdout), written, "{line}");
    }
}

#[test]
fn a_name_is_a_host_name_by_its_grammar() {
    // With no system.hostname the build name is the hostname: the one grammar
    // every name follows is a host name's, so none needs changing to be one.
    let config = read("t.yaml", "name: office-gateway\n").expect("a name is a host name");
    assert_eq!(config.hostname_or_default(), "office-gateway");
}

#[test]
fn hostnames_that_violate_rfc_1123_are_rejected() {
    for bad in ["-gw", "gw-", "gw_01", "gw..01", "", &"a".repeat(64)] {
        let invalid = expect_invalid_body(&format!("system:\n  hostname: {bad:?}\n"));
        assert_eq!(invalid.field, "system.hostname", "for {bad:?}");
    }
}

#[test]
fn a_hostname_longer_than_the_kernel_holds_is_rejected() {
    // Every label short enough, the whole past 64: the kernel would cut it or
    // ignore it, and the machine would answer to something else.
    let long = format!("{}.{}", "a".repeat(40), "b".repeat(30));
    let invalid = expect_invalid_body(&format!("system:\n  hostname: {long}\n"));
    assert_eq!(invalid.field, "system.hostname");
    let exactly = format!("{}.{}", "a".repeat(40), "b".repeat(23));
    read(
        "test.yaml",
        &with_preamble(&format!("system:\n  hostname: {exactly}\n")),
    )
    .expect("64 characters is a name the kernel holds");
}

#[test]
fn a_dotted_hostname_is_accepted() {
    let source = with_preamble("system:\n  hostname: gw01.office.example.com\n");
    read("test.yaml", &source).expect("a fully qualified name is a hostname too");
}

#[test]
fn timezone_paths_and_traversal_are_rejected() {
    for bad in ["/etc/localtime", "../../etc/passwd", "Europe/Berlin/..", ""] {
        let invalid = expect_invalid_body(&format!("system:\n  timezone: {bad:?}\n"));
        assert_eq!(invalid.field, "system.timezone", "for {bad:?}");
    }
}

#[test]
fn sleep_is_allowed_unless_the_file_says_never() {
    use atomos_config::schema::Sleep;
    let sleep = |body: &str| {
        read("test.yaml", &with_preamble(body))
            .expect("accepted")
            .system
            .unwrap_or_default()
            .sleep_or_default()
    };
    assert_eq!(sleep(""), Sleep::Allowed);
    assert_eq!(sleep("system:\n  sleep: allowed\n"), Sleep::Allowed);
    assert_eq!(sleep("system:\n  sleep: never\n"), Sleep::Never);
    // A word that is neither is refused where it is written, naming both.
    let said = expect_unreadable("system:\n  sleep: sometimes\n");
    assert!(said.contains("allowed") && said.contains("never"), "{said}");
}

#[test]
fn keyboard_layouts_must_be_layout_codes() {
    for bad in ["DE", "de_ch", "", "de nodeadkeys"] {
        let invalid = expect_invalid_body(&format!("system:\n  keyboard: {bad:?}\n"));
        assert_eq!(invalid.field, "system.keyboard", "for {bad:?}");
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
    let invalid = expect_invalid_body("system:\n  keyboard: de,us\n");
    assert_eq!(invalid.field, "system.keyboard");
    assert!(
        invalid.problem.contains("a list of keyboard layouts"),
        "{invalid}"
    );
    assert!(invalid.expected.contains("one layout code"), "{invalid}");
}

#[test]
fn a_locale_without_a_codeset_is_rejected() {
    let invalid = expect_invalid_body("system:\n  locale: de_DE\n");
    assert_eq!(invalid.field, "system.locale");
    assert!(invalid.problem.contains("codeset"), "{}", invalid.problem);
}

#[test]
fn a_non_utf8_locale_is_rejected() {
    let invalid = expect_invalid_body("system:\n  locale: de_DE.ISO-8859-1\n");
    assert!(invalid.problem.contains("UTF-8"), "{}", invalid.problem);
}

#[test]
fn utf8_has_one_spelling() {
    for good in ["de_DE.UTF-8", "C.UTF-8"] {
        let source = with_preamble(&format!("system:\n  locale: {good}\n"));
        read("test.yaml", &source).unwrap_or_else(|error| {
            panic!("{good} should parse: {}", atomos_journal::said(&error))
        });
    }
    // The same codeset to the C library, and said so: `C.utf8` is not the
    // C.UTF-8 built into it, and would install a package to compile it again.
    for other in ["de_DE.utf8", "de_DE.utf-8", "C.utf8", "de_DE.UTF8"] {
        let invalid = expect_invalid_body(&format!("system:\n  locale: {other}\n"));
        assert_eq!(invalid.field, "system.locale");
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
    let source = with_preamble("system:\n  locale: sr_RS.UTF-8@latin\n");
    read("test.yaml", &source).expect("glibc's own spelling");

    let invalid = expect_invalid_body("system:\n  locale: sr_RS@latin.UTF-8\n");
    assert_eq!(invalid.field, "system.locale");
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
    for bad in ["sr_RS.UTF-8@", "sr_RS.UTF-8@lat-in"] {
        let invalid = expect_invalid_body(&format!("system:\n  locale: {bad:?}\n"));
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
    // an empty one, and one written with a hyphen as in a BCP 47 tag.
    for bad in [".UTF-8", "de-DE.UTF-8", "de DE.UTF-8"] {
        let invalid = expect_invalid_body(&format!("system:\n  locale: {bad:?}\n"));
        assert_eq!(invalid.field, "system.locale", "for {bad:?}");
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
        let invalid = expect_invalid_body(&format!("domain: {bad:?}\n"));
        assert_eq!(invalid.field, "domain", "for {bad:?}");
    }
}

#[test]
fn a_local_or_public_fqdn_is_accepted() {
    for good in ["gw.local", "office.example.com", "a.b.c.d.example"] {
        read("t.yaml", &format!("name: gw\ndomain: {good}\n")).unwrap_or_else(|error| {
            panic!("{good} should parse: {}", atomos_journal::said(&error))
        });
    }
}

#[test]
fn there_is_no_release_to_choose() {
    // Debian stable, and only stable (§12c). A field that used to exist is
    // refused by name rather than read and ignored: a configuration that still
    // says `release: bookworm` would otherwise build trixie while its author
    // believes otherwise.
    let error =
        read("gw.yaml", "name: gw\nrelease: bookworm\n").expect_err("the field does not exist");
    assert!(
        error.to_string().contains("release"),
        "{}",
        atomos_journal::said(&error)
    );
}
