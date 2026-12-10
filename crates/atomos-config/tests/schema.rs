// SPDX-License-Identifier: Apache-2.0

//! Parsing and validation, including every way a file can be wrong.
//!
//! §7 makes bad input mandatory rather than optional: missing fields, wrong
//! types, contradictory settings and boundary values. A validator is only as
//! good as the cases it rejects.

use atomos_config::schema::Target;
use atomos_config::{Error, parse};
use indoc::indoc;

mod common;
use common::refusals::expect_invalid;

/// A machine of an example project, as `atomos validate` assembles it.
fn example(at: &str) -> atomos_config::Config {
    common::configurations()
        .into_iter()
        .find_map(|(found, config)| (found == at).then_some(config))
        .unwrap_or_else(|| panic!("no example {at}"))
}

/// Every test file needs a name, and repeating it obscures the case under
/// test.
fn with_preamble(body: &str) -> String {
    format!("name: testbuild\n{body}")
}

/// `body`, under the preamble, refused for one field it has.
fn expect_invalid_body(body: &str) -> atomos_config::error::Invalid {
    expect_invalid(&with_preamble(body))
}

/// What the reader says of a value that is not of its field's kind: a size,
/// a duration, a rate -- refused where it is read, by its line and column.
fn expect_unreadable(body: &str) -> String {
    let source = with_preamble(body);
    match parse("test.yaml", &source) {
        Err(Error::Parse {
            message,
            location: Some(_),
            ..
        }) => message,
        Err(other) => panic!("expected the value to be unreadable, got: {other}"),
        Ok(_) => panic!("expected {body:?} to be rejected, but it parsed"),
    }
}

#[test]
fn minimal_file_is_valid() {
    let config = parse("test.yaml", "name: minimal\n").expect("should parse");
    assert_eq!(config.name.value, "minimal");
    assert!(config.system.is_none());
}

#[test]
fn the_worked_example_parses() {
    // The example in the repository is documentation; if it stops parsing, the
    // documentation is wrong and CI should say so.
    let config = example("office/gateway.atomos.yaml");
    // Its name is its entry's, its clock its site's: both the project's.
    assert_eq!(config.name.value, "gw01");
    let system = config.system.expect("the example declares a system block");
    assert_eq!(system.timezone_or_default(), "Europe/Berlin");
    assert_eq!(system.keyboard_or_default(), "de");
    assert_eq!(system.locale_or_default(), "de_DE.UTF-8");
}

#[test]
fn the_network_booted_example_parses_and_is_the_other_end_of_the_range() {
    // Two examples rather than one, because the interesting rules are the ones
    // that apply to only some machines. This one has no disks and runs no
    // network, so the storage and provider rules never fire for it -- and the
    // rules that *only* apply to a network-booted system do.
    let config = example("lobby/kiosk.atomos.yaml");
    assert_eq!(config.name.value, "kiosk01");
    assert_eq!(
        config.target.expect("the example declares a target").value,
        Target::NetworkBoot
    );
    assert!(
        config.storage.is_none(),
        "a network-booted system has nowhere to record that first-boot work happened, \
         so declaring pools is a contradiction the check step refuses"
    );
    assert!(config.ssh.is_none(), "nothing logs into a kiosk");
    let kiosk = config.kiosk.expect("and it is one").value;
    assert_eq!(kiosk.account(), Some("kiosk"));
    assert!(
        kiosk
            .origin()
            .is_some_and(|origin| origin.starts_with("https://")),
        "{:?}",
        kiosk.origin()
    );
}

#[test]
fn a_kiosk_shows_an_absolute_web_address_written_as_one() {
    let kiosk = |url: &str| {
        format!("users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: {url}\n")
    };
    for url in [
        "https://intranet.example.com/lobby",
        "http://10.0.2.2:8080/page.html?screen=1#top",
        "'https://example.com/a%20b'",
    ] {
        parse("test.yaml", &with_preamble(&kiosk(url)))
            .unwrap_or_else(|error| panic!("{url}: {error}"));
    }
    for (url, why) in [
        ("file:///srv/page.html", "not an http or https address"),
        ("intranet.example.com", "not an http or https address"),
        ("https:///lobby", "no host"),
        ("'https://intranet.example.com:/lobby'", "not a port"),
        ("'https://intranet.example.com:abc/'", "not a port"),
        ("'https://intranet.example.com:443:80/'", "not a port"),
        ("'https://intranet.example.com:65536/'", "not a port"),
        ("'https://intranet.example.com:0/'", "not a port"),
        ("'https://example.com/a b'", "' ' is not a character"),
        ("'https://example.com/caf\u{e9}'", "is not a character"),
        ("'https://example.com/\"x\"'", "is not a character"),
    ] {
        let invalid = expect_invalid_body(&kiosk(url));
        assert_eq!(invalid.field, "kiosk.url");
        assert!(invalid.problem.contains(why), "{url}: {}", invalid.problem);
    }
}

#[test]
fn the_entry_that_says_most_about_an_address_decides_it_and_a_tie_denies() {
    use atomos_config::schema::kiosk::Rules;
    let rules = |rest: &str| {
        let config = parse(
            "test.yaml",
            &with_preamble(&format!(
                "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
                 https://intranet.example.com/lobby\n{rest}"
            )),
        )
        .unwrap_or_else(|error| panic!("{rest}: {error}"));
        Rules::of(&config.kiosk.expect("a kiosk").value).expect("a page")
    };
    let listed = rules(
        "  allow: ['https://*.example.com', https://cdn.other.org/assets/]\n  deny: \
         [https://intranet.example.com/admin/, 'https://*.ads.example.com', \
         https://example.com]\n",
    );
    for (address, allowed) in [
        // Its own origin, every path of it but what is denied.
        ("https://intranet.example.com/lobby", true),
        ("https://intranet.example.com/admin/users", false),
        // A path is the start of the address's, character for character.
        ("https://intranet.example.com/administrator", true),
        // The domain and every name under it.
        ("https://www.example.com/", true),
        ("https://a.b.example.com/x", true),
        // The host alone says more than the same host with what is under it.
        ("https://example.com/", false),
        // A longer host says more, its own name included.
        ("https://ads.example.com/", false),
        ("https://x.ads.example.com/", false),
        ("https://cdn.other.org/assets/app.js", true),
        ("https://cdn.other.org/other", false),
        // Another scheme or port is another address.
        ("http://www.example.com/", false),
        ("https://www.example.com:8443/", false),
        ("https://unlisted.org/", false),
        // The query is no part of what an entry says.
        ("https://intranet.example.com/admin/?page=2", false),
        // What is no address at all goes nowhere.
        ("intranet.example.com/lobby", false),
        ("https://kiosk@intranet.example.com/lobby", false),
    ] {
        assert_eq!(listed.allows(address), allowed, "{address}");
    }
    // Two entries that say as much: denied.
    let tied = rules("  allow: [https://tie.example.com]\n  deny: [https://tie.example.com/]\n");
    assert!(!tied.allows("https://tie.example.com/page"));
}

#[test]
fn a_kiosk_allows_and_denies_addresses_and_runs_a_command_as_written() {
    let kiosk = |rest: &str| {
        format!("users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n{rest}")
    };
    for rest in [
        "  url: https://intranet.example.com/lobby\n  allow: [https://cdn.example.com, \
         'http://10.0.2.2:8080/']\n",
        // A domain and everything under it, a path's start, and what is
        // denied beside it (Q-153, Q-194).
        "  url: https://intranet.example.com/lobby\n  allow: ['https://*.example.com', \
         https://cdn.example.com/assets/]\n  deny: [https://intranet.example.com/admin/]\n",
        "  command: [/usr/bin/foot, --fullscreen]\n",
        "  command: [/usr/bin/htop]\n  display: console\n",
    ] {
        parse("test.yaml", &with_preamble(&kiosk(rest)))
            .unwrap_or_else(|error| panic!("{rest}: {error}"));
    }
    for (rest, field, why) in [
        (
            "  url: https://a.example.com\n  allow: ['https://cdn.*.example.com']\n",
            "kiosk.allow",
            "a wildcard anywhere but before the host",
        ),
        (
            "  url: https://a.example.com\n  allow: ['https://a.example.com/*']\n",
            "kiosk.allow",
            "a wildcard anywhere but before the host",
        ),
        (
            "  url: https://a.example.com\n  allow: ['https://*.com']\n",
            "kiosk.allow",
            "a wildcard before a single name or an address",
        ),
        (
            "  url: https://a.example.com\n  allow: ['https://*.10.0.2.2']\n",
            "kiosk.allow",
            "a wildcard before a single name or an address",
        ),
        (
            "  url: https://a.example.com\n  deny: ['https://a.example.com/admin?x=1']\n",
            "kiosk.deny",
            "a query or a fragment",
        ),
        (
            "  url: https://a.example.com\n  deny: ['https://ada@a.example.com']\n",
            "kiosk.deny",
            "who logs in",
        ),
        (
            "  url: https://a.example.com\n  allow: [cdn.example.com]\n",
            "kiosk.allow",
            "not an http or https address",
        ),
        // The unit's description names the program, and a backslash at the
        // end of that line would join the next one to it.
        (
            "  command: ['/opt/kiosk\\']\n",
            "kiosk.command",
            "ends in a backslash",
        ),
    ] {
        let invalid = expect_invalid_body(&kiosk(rest));
        assert_eq!(invalid.field, field, "{rest}");
        assert!(invalid.problem.contains(why), "{rest}: {}", invalid.problem);
    }
}

// --- missing and unknown fields ---------------------------------------

#[test]
fn a_missing_required_field_is_a_parse_error() {
    let error = parse("test.yaml", "packages: [vim]\n").expect_err("name is required");
    assert!(matches!(error, Error::Parse { .. }), "{error}");
}

#[test]
fn an_unknown_top_level_field_is_rejected() {
    let source = with_preamble("colour: blue\n");
    let error = parse("test.yaml", &source).expect_err("unknown fields are rejected");
    assert!(matches!(error, Error::Parse { .. }), "{error}");
}

#[test]
fn an_unknown_field_inside_a_block_is_rejected() {
    let source = with_preamble(indoc! {"
        system:
          hostname: gw01
          timezon: Europe/Berlin
    "});
    let error = parse("test.yaml", &source).expect_err("a typo must not be ignored");
    assert!(matches!(error, Error::Parse { .. }), "{error}");
    // The file, the line and the column, once; and none of the lines around
    // it, which is where a secret would be.
    let said = error.to_string();
    assert!(said.starts_with("test.yaml:4:3: "), "{said}");
    assert!(said.contains("unknown field `timezon`"), "{said}");
    assert!(!said.contains(" | "), "no quoted lines: {said}");
}

#[test]
fn a_wrong_type_is_a_parse_error() {
    let error = parse(
        "test.yaml",
        "name: x\nstorage:\n  pools:\n    - name: data\n      disks: two\n",
    )
    .expect_err("disks must be a number");
    assert!(matches!(error, Error::Parse { .. }), "{error}");
}

// --- the build name ----------------------------------------------------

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
        let Err(Error::Invalid(invalid)) = parse("test.yaml", &source) else {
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
    parse(
        "t.yaml",
        &format!("name: {at_limit}\nsystem:\n  hostname: gw\n"),
    )
    .expect("63 is allowed");
    let over = "a".repeat(64);
    let Err(Error::Invalid(invalid)) = parse(
        "t.yaml",
        &format!("name: {over}\nsystem:\n  hostname: gw\n"),
    ) else {
        panic!("64 is not");
    };
    assert_eq!(invalid.field, "name");
}

// --- firewall rates, as nftables lists them -------------------------------

#[test]
fn a_rate_is_spelled_the_way_nftables_lists_it() {
    // Confirmed against nftables by the module's oracle; written down here so
    // that every spelling is held on every machine.
    use atomos_config::schema::nft_named_limit;
    use atomos_config::schema::units::Rate;
    for (written, listed) in [
        ("100/min", "rate over 100/minute"),
        ("7/h", "rate over 7/hour"),
        ("1500B/s", "rate over 1500 bytes/second"),
        ("4096B/s", "rate over 4 kbytes/second"),
        ("2048KiB/min", "rate over 2 mbytes/minute"),
        ("500KiB/min", "rate over 500 kbytes/minute"),
        ("10MiB/s", "rate over 10 mbytes/second"),
        ("1GiB/s", "rate over 1024 mbytes/second"),
    ] {
        let rate = Rate::from_text(written).expect("a rate");
        assert_eq!(nft_named_limit(&rate), listed, "{written}");
    }
}

// --- description -------------------------------------------------------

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
    parse("test.yaml", &source).expect("anything printable is fine: it is escaped, not refused");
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

// --- hostname ----------------------------------------------------------

#[test]
fn a_name_is_a_host_name_by_its_grammar() {
    // With no system.hostname the build name is the hostname: the one grammar
    // every name follows is a host name's, so none needs changing to be one.
    let config = parse("t.yaml", "name: office-gateway\n").expect("a name is a host name");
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
    parse(
        "test.yaml",
        &with_preamble(&format!("system:\n  hostname: {exactly}\n")),
    )
    .expect("64 characters is a name the kernel holds");
}

#[test]
fn a_dotted_hostname_is_accepted() {
    let source = with_preamble("system:\n  hostname: gw01.office.example.com\n");
    parse("test.yaml", &source).expect("a fully qualified name is a hostname too");
}

// --- timezone ----------------------------------------------------------

#[test]
fn timezone_paths_and_traversal_are_rejected() {
    for bad in ["/etc/localtime", "../../etc/passwd", "Europe/Berlin/..", ""] {
        let invalid = expect_invalid_body(&format!("system:\n  timezone: {bad:?}\n"));
        assert_eq!(invalid.field, "system.timezone", "for {bad:?}");
    }
}

// --- sleep -------------------------------------------------------------

#[test]
fn sleep_is_allowed_unless_the_file_says_never() {
    use atomos_config::schema::Sleep;
    let sleep = |body: &str| {
        parse("test.yaml", &with_preamble(body))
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

// --- keyboard ----------------------------------------------------------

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

// --- locale ------------------------------------------------------------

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
        parse("test.yaml", &source).unwrap_or_else(|error| panic!("{good} should parse: {error}"));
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
    parse("test.yaml", &source).expect("glibc's own spelling");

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

// --- error quality -----------------------------------------------------

#[test]
fn a_validation_error_names_the_line_it_came_from() {
    // §6: the location is carried, not reconstructed. The bad value sits on
    // line 4, and that is what the reader must be pointed at.
    let source = indoc! {"
        name: test-build
        system:
          hostname: -nope
    "};
    let Error::Invalid(invalid) = parse("gw.yaml", source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert_eq!(invalid.location.line, 3, "wrong line in: {invalid}");
    assert_eq!(invalid.path, "gw.yaml");
}

#[test]
fn a_validation_error_says_what_to_do() {
    let invalid = expect_invalid_body("system:\n  locale: de_DE\n");
    let rendered = invalid.to_string();
    for part in ["expected:", "found:", "language_TERRITORY"] {
        assert!(rendered.contains(part), "{part} missing from:\n{rendered}");
    }
}

#[test]
fn a_parse_error_names_the_file() {
    let error = parse("somewhere/gw.yaml", "").expect_err("rejected");
    assert!(error.to_string().contains("somewhere/gw.yaml"), "{error}");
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

// --- packages ----------------------------------------------------------

#[test]
fn package_names_that_debian_would_reject_are_rejected() {
    // One rule broken per name: "v" is only too short, "Vim" only uppercase.
    for bad in ["v", "Vim", "vim_extra", "vim/1.2", "-vim", "", "vim>=2"] {
        let invalid = expect_invalid_body(&format!("packages:\n  - {bad:?}\n"));
        assert_eq!(invalid.field, "packages", "for {bad:?}");
    }
}

#[test]
fn real_package_names_are_accepted() {
    for good in [
        "vim",
        "g++",
        "lib32z1",
        "python3.13",
        "ca-certificates",
        "7zip",
    ] {
        let source = with_preamble(&format!("packages:\n  - {good:?}\n"));
        parse("test.yaml", &source).unwrap_or_else(|error| panic!("{good} should parse: {error}"));
    }
}

#[test]
fn a_bad_package_name_names_the_line_it_is_on() {
    let source = indoc! {"
        name: testbuild
        packages:
          - vim
          - Nope
    "};
    let Error::Invalid(invalid) = parse("t.yaml", source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert_eq!(
        invalid.location.line, 4,
        "the second entry is the bad one: {invalid}"
    );
}

// --- users -------------------------------------------------------------

const EXAMPLE_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUseAnywhereReal nick@workstation";

#[test]
fn a_user_with_a_key_and_a_group_is_accepted() {
    // A key needs something to serve it, or the file is incoherent -- see the
    // coherence tests. This one is a level-one fixture, so it is made whole.
    let source = with_preamble(&format!(
        "users:\n  - name: nick\n    groups: [sudo]\n\
         networks:\n  - name: private\n    role: provider\n    vlan: 10\n    address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         ssh:\n  reachable_from: [private]\n  users:\n    - user: nick\n      keys:\n        - {EXAMPLE_KEY}\n"
    ));
    let config = parse("test.yaml", &source).expect("should parse");
    let user = &config.users[0];
    assert_eq!(user.name.value, "nick");
    assert_eq!(user.shell_or_default(), "/bin/bash");
}

#[test]
fn login_names_that_tools_disagree_about_are_rejected() {
    for bad in ["Nick", "1nick", "nick.h", "nick@host", "", &"n".repeat(33)] {
        let invalid = expect_invalid_body(&format!("users:\n  - name: {bad:?}\n"));
        assert_eq!(invalid.field, "users.name", "for {bad:?}");
    }
}

#[test]
fn the_same_account_declared_twice_is_rejected() {
    let invalid = expect_invalid_body("users:\n  - name: nick\n  - name: nick\n");
    assert_eq!(invalid.field, "users.name");
    assert!(invalid.problem.contains("twice"), "{}", invalid.problem);
}

#[test]
fn a_private_key_is_called_out_as_such() {
    // Pasting a private key here is a mistake with consequences, and the
    // message has to say so rather than report a malformed public key.
    let source = with_preamble(indoc! {"
        users:
          - name: nick
        ssh:
          reachable_from: [lan]
          users:
            - user: nick
              keys:
                - |
                  -----BEGIN OPENSSH PRIVATE KEY-----
                  b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB
                  -----END OPENSSH PRIVATE KEY-----
    "});
    let Error::Invalid(invalid) = parse("t.yaml", &source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert!(
        invalid.problem.contains("private key"),
        "{}",
        invalid.problem
    );
    assert!(
        invalid.remedy.contains("compromised"),
        "the remedy must say the key is burned: {}",
        invalid.remedy
    );
}

#[test]
fn keys_that_are_not_keys_are_rejected() {
    // A type sshd takes with a body that is not a key is a line pasted
    // badly, and is told so -- not told to make another kind of key.
    for bad in [
        "ssh-ed25519",
        "not-a-type AAAAB3Nza",
        "ssh-ed25519 short",
        "ssh-ed25519 !!!!!!!!!!!!!!!!!!",
    ] {
        let invalid = expect_invalid_body(&format!(
            "users:\n  - name: nick\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {bad:?}\n"
        ));
        assert_eq!(invalid.field, "ssh.users.keys", "for {bad:?}");
        assert!(
            invalid.remedy.starts_with("paste the whole single line"),
            "for {bad:?}: {}",
            invalid.remedy
        );
    }
}

#[test]
fn a_pool_has_one_disk_at_least_and_not_more_than_a_machine_has() {
    let pool = |disks: u32| {
        expect_invalid_body(&format!(
            "storage:\n  pools:\n    - name: data\n      disks: {disks}\n      \
             enforce_integrity: false\n"
        ))
    };
    assert_eq!(pool(0).problem, "a pool with no disks");
    assert_eq!(pool(65).problem, "more disks than a machine plausibly has");
}

#[test]
fn a_key_sshd_is_told_to_refuse_is_refused_here_and_says_what_to_use() {
    // The server accepts Ed25519 and RSA with SHA-2. A key the check passed
    // and sshd then refused would be a login that fails on the machine, with
    // nothing at build time saying why.
    for refused in [
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=",
        "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTY=",
    ] {
        let invalid = expect_invalid_body(&format!(
            "users:\n  - name: nick\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {refused:?}\n"
        ));
        assert!(
            invalid
                .problem
                .contains("a key type sshd on this machine is told not to accept"),
            "for {refused}: {}",
            invalid.problem
        );
        assert!(
            invalid.remedy.contains("ssh-keygen -t ed25519"),
            "{}",
            invalid.remedy
        );
    }
}

/// An RSA key of 2048 bits and one of 3072, as `ssh-keygen` made them.
const RSA_2048: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDbSoGj0TYRfRlZ128MBppPBHFMKdrPC2wuPeUmDAMn1xFmGb1bwD0ZCjDIrkyZh5YnkBSiCXnfrYILyi1pkwNz1nZk04zAV+pNlaYw58/Yn8zs+M+UT2XW8rv7+0M0gVz2n26h0Ipw7qkNfb+FXePESUc6+WssQLBx2vEVu+ImVpSUFTv8QreG/8g3y0AdR5TnvYCAMn+60UPrvEIpfZ/CQxzZj9G9WxXWdVGrq3xDTikUTXlcU6fVEbVFBZj0ZkMr9NPZKYPttRZzDojrTKTkTcvWihpdfNhrnIMTVliqk1pUsY6OcBVEFluAwYM8uG262krtYrFmRO1dII16sotd short@example";
const RSA_3072: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDFHunt468J1JRLcWk/Ue1ZBhMNkOUCyPwYNaWTrAhIKDAtAyXMPLajrdRWiPoFMqNKyo9LIwufCEQU8DKdpButRZCqtrityj9/amW7rzzqfUHN/xl1z05WnVYkWZDZtPiQaHU9swhw76gDhjKuRnbsSpjcm0daOqsSKPcw852gALzDGeCgY2qhuuRO9J6CrwWg69r/hxWgWUwpRjBdrKvxlJTsIYUw3Chkzi9tSi6HxEyUm4r77q4NHYbjt8D6i6QX2wm3RATOs6LQ1yE5iElSZ1GAqiCfb85hpYmZrxOJ0PkYG+Tdnmy3CfBPn6p9+vEThWDy0hnr6yezqmz4Uy3sKFmuUAOZfR4ACJi0pnfQCqoLOBgJ678OM1XPk51lXtQjo10kk6enpS8phhGhydUrZENse3Hd2f10jKjGLNHlPgGOzkE6fohjTQuo6fmA5OMWB32SQElGTe7roV2TcWUCJnJWolIT4wXj2h23iBG4Xv2P4tVLJIWVULW7Kuwgbd8= long@example";

#[test]
fn an_rsa_key_shorter_than_the_bsi_s_three_thousand_bits_is_refused_by_its_length() {
    // sshd on the machine refuses it (`RequiredRSASize 3072`): refused here
    // first, with its length and what to make instead.
    let granted = |key: &str| {
        format!(
            "users:\n  - name: nick\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {key:?}\n"
        )
    };
    let invalid = expect_invalid_body(&granted(RSA_2048));
    assert_eq!(invalid.field, "ssh.users.keys");
    assert!(
        invalid.problem.contains("an RSA key of 2048 bits"),
        "{}",
        invalid.problem
    );
    assert!(
        invalid.remedy.contains("ssh-keygen -t rsa -b 4096"),
        "{}",
        invalid.remedy
    );
    // Bodies that are not an RSA key, under RSA's name: an Ed25519 key's,
    // which is base64 of another type; one that is not whole base64; one
    // with more padding than base64 has.
    for body in [
        "AAAAC3NzaC1lZDI1NTE5AAAAIOwGdMk1zxzW4kpdvTSxQkrHpz5bb4iRl8gz8ZNkoub1",
        "AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse",
        "AAAAAAAAAAAA====",
    ] {
        let invalid = expect_invalid_body(&granted(&format!("ssh-rsa {body}")));
        assert!(
            invalid.problem.contains("not an RSA public key"),
            "{body}: {}",
            invalid.problem
        );
    }
}

#[test]
fn an_rsa_key_of_three_thousand_and_seventy_two_bits_is_accepted() {
    // Granted, as a key on an account has to be: the ssh block names it --
    // and one of 4096, whose body ends in two characters of padding.
    for key in [RSA_3072, RSA_4096] {
        let source = format!(
            "name: gw\nusers:\n  - name: nick\n\
             networks:\n  - name: lan\n    role: consumer\n    address: dhcp\n\
             ssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {key:?}\n"
        );
        if let Err(error) = atomos_config::parse("gw.yaml", &source) {
            panic!("{key} was refused: {error}");
        }
    }
}

/// RSA keys of 3070 bits, whose modulus has no zero byte in front of it as a
/// key of a multiple of eight has, and of 4096, as `ssh-keygen` made them.
const RSA_3070: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgDYrm9kLBFglvhFYLda7iISOmagbWfBL9VYS5320uzhuUP9nWPYqAG8ZCqlF+vsTe3A7IeHjTYU8MB1a7iG2Vd0+9GMecYiJGVT6ZpD3UqBBsJ0qcN7Y4Fo+0u+A9PeergT17QUhsKZzmHhft2yax08Hg8yCHwSGOyKJxK9sASI8K5ZZ4GNliCA+fnwkGi2vPkqOgbIyfqvxOnWlZZEsZJ+ZHo2VEYOcBLy+VmzMp1FUP6qiBGJc0g7+2ntVZJK5wyBh8km9SJycUn36dd76UBbJ4KPOxW4kpucDpOacaOugvxEG1iSNvPSux2Yhp/HCMyVnqHPhG9BFtth/ohKJd/Qj09FJk6L6i+hb8p90yGAsucNAnEBTtIiso5oXFwMQaE8r3wCvPRlmgT+2FCloh3Gjsz5W63PPiRuLQvfhveEefID/w1AfFzLS9pV8CUw7bpP0srQkD+2EZPmLfa9x7hndGbgnP+Anr1ySYnuCKwuXjaULigroRlQe+hPxrWg+yw== odd@example";
const RSA_4096: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQCt/B8brK+p82JFJulW/dSnLBFS2JZVBY6GBKz8Nt/Q6cv9zxGqju0yN9iMasjkAjHbLk9oEWML+HbxoWrqni6UDyrK7XiEmSmvaZOuNGwAeCuRspeuxFZ+plCLyxY2WI3vH7A68DluHvX5IWejv1EeKLPnVsPUY+1CuO8gKL4I/B1fmtSoyh9FrXc5tlcuhTlstxl3G5i5mKo+Lc+gwHV95rheCDStmHtUoMnyy3M51uByVeE79aizsLfwCyLYIKro194cwLtunrfMVxwM1m0OSRVWXTsfj42ZFbCbwaxt4p2flfIBe+++48AUG5JveM1YmRVzhSyFGDHBIe0hRbyPS8HcwUacJ+EwOE2Kd0z05LR0MNLX95husvagc4txYdfG2XAQ81zlvyws6w77sSs8PlsKIG6IgfcAFeUp4h7YS2h8g2KPzQTBwUZ7r8JAPm5e/zf9XifZ9Y7seP6tml6F064VxppIqHaOKSWu5qc37lMpRt5xjL24FEXnxQuJcvDCoHw6/7aufIcpr8S1a7CkRlm8/EkokLegfSoOKfsuw9nksgWpQ6l+EHw7YgLX4VbLfqNu8kmxahVWJ0kc9OFgtzrc35bnRC7Fr/hFlunCce7uqI9dwn7qPAMvlN24+z2Vqt7VyH1ilUOUAuIb+M5dA5XzsHvnOWIA9t5N02kPuw== four@example";

#[test]
fn an_rsa_key_s_length_is_counted_to_the_bit() {
    let invalid = expect_invalid_body(&format!(
        "users:\n  - name: nick\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {RSA_3070:?}\n"
    ));
    assert!(
        invalid.problem.contains("an RSA key of 3070 bits"),
        "{}",
        invalid.problem
    );
}

#[test]
fn a_security_key_is_accepted() {
    // Ed25519 on a FIDO token: the private key never leaves it (Q-087).
    let source = indoc! {"
        name: gw
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            vlan: 30
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        ssh:
          reachable_from: [private]
          users:
            - user: nick
              keys:
                - sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIA== nick@token
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "};
    parse("gw.yaml", source).unwrap_or_else(|error| panic!("{error}"));
}

#[test]
fn an_ssh_block_that_lets_nobody_in_is_refused() {
    // The names become AllowUsers; with none, sshd would restrict nobody.
    let invalid = expect_invalid_body(
        "networks:\n  - name: private\n    role: provider\n    vlan: 140\n    address: \
         192.168.10.1/24\n\
         ssh:\n  reachable_from: [private]\n  users: []\n",
    );
    assert_eq!(invalid.field, "ssh.users");
    // An empty list has no entry to point at, so the error points at the list
    // (two lines below where the body starts: the preamble comes first).
    assert_eq!((invalid.location.line, invalid.location.column), (9, 10));
    assert!(
        invalid.remedy.contains("restrict no account"),
        "{}",
        invalid.remedy
    );
}

#[test]
fn an_ssh_block_reachable_from_nowhere_points_at_the_empty_list() {
    let invalid = expect_invalid_body(
        "users:\n  - name: nick\n\
         ssh:\n  reachable_from: []\n  users:\n    - user: nick\n      keys: [generate]\n",
    );
    assert_eq!(invalid.field, "ssh.reachable_from");
    assert_eq!((invalid.location.line, invalid.location.column), (5, 19));
}

#[test]
fn a_relative_shell_is_rejected() {
    let invalid = expect_invalid_body("users:\n  - name: nick\n    shell: bash\n");
    assert_eq!(invalid.field, "users.shell");
}

#[test]
fn a_shell_that_would_end_its_field_or_its_account_is_rejected() {
    // A newline in the shell is a second line in /etc/passwd: an account of
    // its own, with whatever id it says and an empty password field.
    for bad in [
        "/bin/bash\nevil::0:0::/:/bin/sh",
        "/bin/bash:extra",
        "/bin/ba\tsh",
    ] {
        let invalid = expect_invalid_body(&format!("users:\n  - name: nick\n    shell: {bad:?}\n"));
        assert_eq!(invalid.field, "users.shell", "for {bad:?}");
        assert!(invalid.problem.contains("colon"), "{}", invalid.problem);
    }
}

#[test]
fn an_address_with_a_sign_in_front_is_not_an_address() {
    // Read as numbers, `+9` is 9 -- but what goes into dnsmasq and nftables
    // is the text, and both refuse it there.
    for address in ["+192.168.10.1/24", "192.168.10.1/+24", "192.+168.10.1/24"] {
        let invalid = expect_invalid_body(&format!(
            "networks:\n  - name: lan\n    role: provider\n    vlan: 20\n    address: \"{address}\"\n"
        ));
        assert_eq!(invalid.field, "networks.address", "for {address}");
    }
    let invalid = expect_invalid_body("dns:\n  upstream: [\"+9.9.9.9\", 149.112.112.112]\n");
    assert_eq!(invalid.field, "dns.upstream");
}

#[test]
fn root_is_not_an_account_to_declare() {
    let invalid = expect_invalid_body("users:\n  - name: root\n");
    assert_eq!(invalid.field, "users.name");
    assert!(
        invalid.problem.contains("every image"),
        "{}",
        invalid.problem
    );
}

#[test]
fn a_key_on_more_than_one_line_is_rejected() {
    // authorized_keys is read a line at a time: the second line would be one
    // nothing here checked, options and a refused key type included.
    // `\n` inside double quotes, which YAML reads as a newline.
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyBodyForTestingOnly c\\n\
               from=* ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY";
    let invalid = expect_invalid_body(&format!(
        "users:\n  - name: nick\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - \"{key}\"\n"
    ));
    assert_eq!(invalid.field, "ssh.users.keys");
    assert!(
        invalid.problem.contains("more than one line"),
        "{}",
        invalid.problem
    );
}

#[test]
fn nologin_is_a_perfectly_good_shell() {
    let source = with_preamble("users:\n  - name: svc\n    shell: /usr/sbin/nologin\n");
    parse("test.yaml", &source).expect("a service account is still an account");
}

#[test]
fn a_bad_group_name_is_rejected_and_names_the_group_field() {
    for bad in ["Sudo", "2wheel", "sudo group", "sudo:x"] {
        let invalid =
            expect_invalid_body(&format!("users:\n  - name: nick\n    groups: [{bad:?}]\n"));
        assert_eq!(invalid.field, "users.groups", "for {bad:?}");
        assert!(invalid.remedy.contains("numeric id"), "{}", invalid.remedy);
    }
}

#[test]
fn a_long_bad_key_is_truncated_in_the_error() {
    // The `found` field goes into a message a person reads; a 400-character
    // key body would bury everything around it.
    let long = format!("ssh-bogus {}", "A".repeat(400));
    let invalid = expect_invalid_body(&format!(
        "users:\n  - name: nick\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {long:?}\n"
    ));
    assert!(
        invalid.found.contains("..."),
        "not truncated: {}",
        invalid.found
    );
    assert!(
        invalid.found.len() < 80,
        "still too long: {}",
        invalid.found.len()
    );
}

#[test]
fn a_parse_error_states_the_position_once() {
    // The library states the position in its own message and so do we, with the
    // file name it does not have. Printing both reads badly enough to be a bug.
    let source = "name: gw\nsystem:\n  keybord: de\n";
    let error = parse("gw.yaml", source).expect_err("rejected");
    let rendered = error.to_string();
    let first = rendered.lines().next().unwrap_or_default();
    assert!(first.starts_with("gw.yaml:3:3:"), "{first}");
    assert!(
        !first.contains("line 3 column 3"),
        "the position is restated: {first}"
    );

    // And the same for the variables block, which is read on its own first.
    let source = "name: gw\nvariables:\n  a:\n    value: [one, two\n";
    let error = atomos_config::schema::variables::block_of("gw.yaml", source)
        .expect_err("an unclosed list");
    let rendered = error.to_string();
    let first = rendered.lines().next().unwrap_or_default();
    assert!(first.starts_with("gw.yaml:4:12:"), "{first}");
    assert!(
        !first.contains("line 4"),
        "the position is restated: {first}"
    );
}

#[test]
fn a_key_written_twice_is_said_without_the_library_s_advice_to_itself() {
    // The parser suggests an option to the program that called it. The person
    // reading the error has no options to set: a key is written once.
    use atomos_config::schema::variables::block_of;

    let twice = parse("gw.yaml", "name: gw\nname: gx\n")
        .expect_err("a key twice")
        .to_string();
    let in_the_block = block_of(
        "gw.yaml",
        "name: gw\nvariables:\n  a:\n    value: one\n  a:\n    value: two\n",
    )
    .expect_err("a variable twice")
    .to_string();
    for said in [twice, in_the_block] {
        assert!(said.contains("duplicate mapping key"), "{said}");
        assert!(!said.contains("Options"), "{said}");
    }
}

#[test]
fn every_program_to_run_is_a_list_its_program_first_by_its_absolute_path() {
    // One type for a kiosk's and a test's: refused where it is read.
    for (body, shown) in [
        ("kiosk:\n  command: []\n", "[]"),
        ("kiosk:\n  command: [foot]\n", "foot"),
        ("kiosk:\n  command: [/usr/bin/foot, \"a\\nb\"]\n", "a\\nb"),
        ("tests:\n  - name: x\n    command: [true]\n", "true"),
    ] {
        let said = expect_unreadable(body);
        assert!(said.contains("a program to run"), "{body}: {said}");
        assert!(said.contains(shown), "{body}: {said}");
    }
}

#[test]
fn a_command_is_a_list_its_program_handed_each_word_as_written() {
    let kiosk = |command: &str| {
        format!(
            "name: lobby\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
             command: {command}\n  display: console\n"
        )
    };
    // A shell's characters are words like any other: no shell reads them.
    let config = parse(
        "lobby.yaml",
        &kiosk(r#"[/usr/bin/echo, "two words", "|", it\s]"#),
    )
    .expect("a list of words");
    let command = config
        .kiosk
        .as_ref()
        .and_then(|kiosk| kiosk.value.command.as_ref())
        .expect("its command");
    assert_eq!(
        command.value.words(),
        ["/usr/bin/echo", "two words", "|", "it\\s"]
    );
    // Text is no list, a program is found by its absolute path, and a line
    // break ends a directive in a unit.
    for (command, said) in [
        ("/usr/bin/report > /var/log/report.txt", "the text"),
        ("[report, --daily]", "absolute path"),
        (r#"["/usr/bin/thing\nsecond"]"#, "absolute path"),
    ] {
        let error = parse("lobby.yaml", &kiosk(command)).expect_err("refused");
        let Error::Parse { message, .. } = &error else {
            panic!("{command}: {error}");
        };
        assert!(message.contains(said), "{command}: {message}");
    }
}

#[test]
fn yaml_s_grammar_is_said_in_the_terms_the_file_is_written_in() {
    // "expected mapping start" is accurate, and names nothing anybody typed;
    // "use Option<String>" and "use from_multiple" are advice to the program
    // that called the parser, which the person reading has no way to take.
    for (source, said) in [
        ("- - name: gw\n", "expected `key: value` lines here"),
        (
            "name: gw\nsystem: [de]\n",
            "expected `key: value` lines here",
        ),
        ("name: gw\npackages: vim\n", "expected a list here"),
        ("name: [gw\n", "expected a single value here"),
        (
            "name: gw\nstorage:\n  pools:\n    - name: data\n      disks: two\n",
            "a whole number from 0 to 4294967295",
        ),
        (
            "name: gw\nnetworks:\n  - name: lan\n    vlan: 70000\n",
            "a whole number from 0 to 65535",
        ),
        (
            "name: gw\nstorage:\n  pools:\n    - name: data\n      enforce_integrity: maybe\n",
            "expected true or false here",
        ),
        ("name:\n", "expected a value here, and found none"),
        ("name: gw\n---\n", "multiple found"),
    ] {
        let message = parse("gw.yaml", source).expect_err("refused").to_string();
        assert!(message.contains(said), "for {source:?}: {message}");
        for theirs in ["start", "scalar", "Option<", "from_multiple", "u16", "u32"] {
            assert!(!message.contains(theirs), "for {source:?}: {message}");
        }
    }
}

#[test]
fn a_copy_where_the_hardening_lives_is_refused_naming_what_to_use_instead() {
    // Q-099: these are read in name order, so a file there undoes the
    // baseline -- sshd takes the first value, sysctl the last -- and the
    // hardening has no switch (§12). Refused for every copy, with the field
    // that says what is wanted there when one exists.
    for (to, instead) in [
        ("/etc/ssh/sshd_config.d/00-mine.conf", Some("`ssh`")),
        ("/etc/ssh/sshd_config.d/10-atomos.conf", Some("`ssh`")),
        ("/etc/ssh/sshd_config", Some("`ssh`")),
        ("/etc/sysctl.d/99-mine.conf", None),
        ("/usr/lib/sysctl.d/50-mine.conf", None),
        ("/etc/sysctl.conf", None),
        ("/etc/sysctl.d", None),
        ("/etc/modprobe.d/allow.conf", Some("`drivers`")),
        ("/lib/modprobe.d/allow.conf", Some("`drivers`")),
        ("/etc/systemd/system/door.service", None),
        ("/etc/systemd/system/ssh.service.d/lift.conf", None),
        ("/usr/lib/systemd/user/door.service", None),
        // Outranking /etc/systemd/system, beside it, or running before it.
        (
            "/etc/systemd/system.control/web.service.d/override.conf",
            None,
        ),
        ("/usr/local/lib/systemd/system/door.service", None),
        ("/etc/systemd/system-generators/door", None),
        ("/usr/local/lib/modprobe.d/allow.conf", Some("`drivers`")),
        ("/etc/shadow", Some("`users`")),
        ("/etc/passwd", Some("`users`")),
        ("/etc/systemd/journald.conf.d/keep.conf", None),
        ("/usr/lib/systemd/logind.conf.d/x.conf", None),
    ] {
        let invalid = expect_invalid_body(&format!("files:\n  - from: ./x\n    to: {to}\n"));
        assert_eq!(invalid.field, "files.to", "{to}");
        assert!(
            invalid.problem.contains("where the hardening lives"),
            "{to}: {}",
            invalid.problem
        );
        match instead {
            Some(field) => assert!(invalid.remedy.contains(field), "{to}: {}", invalid.remedy),
            None => assert!(
                invalid.remedy.contains("no field"),
                "{to}: {}",
                invalid.remedy
            ),
        }
    }

    // Beside them, and not in them.
    for to in [
        "/etc/ssh/ssh_config.d/mine.conf",
        "/etc/sysctl.d.old/x",
        "/etc/systemd/network/10-lan.network",
        "/etc/systemd/system-preset.txt",
        "/etc/motd",
    ] {
        parse(
            "test.yaml",
            &with_preamble(&format!("files:\n  - from: ./x\n    to: {to}\n")),
        )
        .unwrap_or_else(|error| panic!("{to} is not where the hardening lives: {error}"));
    }
}

#[test]
fn a_tree_never_replaces_what_atomos_writes() {
    // Q-099: replacing one of atomos's files is said where the file is named;
    // a tree would replace however many it held, out of sight.
    let invalid = expect_invalid_body(
        "files:\n  - from: ./apt\n    to: /etc/apt\n    recursive: true\n    \
         dot_files: false\n    replaces_atomos: true\n",
    );
    assert_eq!(invalid.field, "files.replaces_atomos");
    assert_eq!(invalid.location.line, 7);
}

// --- networks ----------------------------------------------------------

#[test]
fn network_names_that_cannot_be_interface_aliases_are_rejected() {
    // The name becomes an interface alias and a firewall chain name, and both
    // have opinions about length and character set.
    for bad in [
        "Private",
        "2lan",
        "lan_guest",
        "lan-",
        "",
        &"n".repeat(16),
        "lan.1",
        // The name another network's WireGuard interface takes.
        "lan-wg",
    ] {
        let invalid = expect_invalid_body(&format!(
            "networks:\n  - name: {bad:?}\n    role: consumer\n    address: dhcp\n"
        ));
        assert_eq!(invalid.field, "networks.name", "for {bad:?}");
    }
}

#[test]
fn addresses_that_are_not_addresses_are_rejected() {
    for bad in [
        "192.168.10.1",      // no prefix length
        "192.168.10.1/33",   // prefix out of range
        "192.168.10.1.5/24", // five octets
        "192.168.10/24",     // three octets
        "192.168.010.1/24",  // leading zero: octal to some parsers, not to others
        "192.168.10.1/024",  // and in the length, which is /24 written back
        "192.168.10.256/24", // octet out of range
        "static",
        "",
    ] {
        let invalid = expect_invalid_body(&format!(
            "networks:\n  - name: lan\n    role: consumer\n    address: {bad:?}\n"
        ));
        assert_eq!(invalid.field, "networks.address", "for {bad:?}");
    }
}

#[test]
fn the_three_ways_of_having_an_address_are_accepted() {
    for (good, credentials) in [
        ("dhcp", ""),
        // PPPoE is a session that logs in, so it comes with the account name
        // and a reference to the password -- one without the other is refused.
        (
            "pppoe",
            "    pppoe:\n      username: ISP-user\n      password: vault:pppoe-isp\n\
             vault:\n  unlock: passphrase\n",
        ),
        ("10.0.0.2/8", ""),
    ] {
        let source = with_preamble(&format!(
            "networks:\n  - name: lan\n    role: consumer\n    address: {good}\n{credentials}"
        ));
        parse("test.yaml", &source).unwrap_or_else(|error| panic!("{good} should parse: {error}"));
    }
}

#[test]
fn a_fixed_address_on_the_public_network_names_its_gateway() {
    // Q-275: the provider's router, which nothing else says.
    let public = |address: &str, gateway: &str| {
        format!(
            "networks:\n  - name: uplink\n    role: consumer\n    address: {address}\n    \
             internet: exposed\n{gateway}"
        )
    };
    parse(
        "test.yaml",
        &with_preamble(&public(
            "198.51.100.20/24",
            "    gateway: 198.51.100.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )),
    )
    .expect("a fixed address and its router");
    for (source, said) in [
        (public("198.51.100.20/24", ""), "and no way out"),
        (
            public("dhcp", "    gateway: 198.51.100.1\n"),
            "a gateway where no fixed address",
        ),
        (
            "networks:\n  - name: lan\n    role: consumer\n    address: 192.168.10.5/24\n    \
             gateway: 192.168.10.1\n"
                .to_owned(),
            "a gateway where no fixed address",
        ),
    ] {
        let invalid = expect_invalid_body(&source);
        assert_eq!(invalid.field, "networks.gateway", "{source}");
        assert!(
            invalid.problem.contains(said),
            "{source}: {}",
            invalid.problem
        );
    }
    for wrong in [
        "198.51.100.20",  // the machine's own
        "203.0.113.1",    // another network's
        "198.51.100.255", // the network's broadcast
        "198.51.100.0",   // the network's own
        "router",
    ] {
        let invalid = expect_invalid_body(&public(
            "198.51.100.20/24",
            &format!("    gateway: {wrong:?}\n"),
        ));
        assert_eq!(
            (invalid.field.as_str(), invalid.problem.as_str()),
            (
                "networks.gateway",
                "not a router of the network the address is on"
            ),
            "{wrong}"
        );
    }
}

#[test]
fn a_fixed_address_behind_somebody_else_s_router_names_it_too() {
    // Q-275 and Q-330: a network the internet is behind and does not reach
    // into is a way out as well, and a fixed address on it has no other way
    // to say where the internet is.
    let behind = |gateway: &str| {
        format!(
            "networks:\n  - name: home\n    role: consumer\n    address: 192.168.1.20/24\n    \
             internet: outbound\n{gateway}"
        )
    };
    parse(
        "test.yaml",
        &with_preamble(&behind(
            "    gateway: 192.168.1.1\ndns:\n  upstream: [192.168.1.1, 9.9.9.9]\n",
        )),
    )
    .expect("a fixed address and its router");
    let invalid = expect_invalid_body(&behind(""));
    assert_eq!(invalid.field, "networks.gateway");
    assert_eq!(
        invalid.problem,
        "a fixed address on \"home\", which the internet is behind, and no way out"
    );
}

#[test]
fn what_the_internet_is_to_a_network_is_one_of_three_and_absent_none() {
    use atomos_config::schema::Internet;
    let read = |internet: &str| {
        parse(
            "test.yaml",
            &with_preamble(&format!(
                "networks:\n  - name: home\n    role: consumer\n    address: dhcp\n{internet}"
            )),
        )
        .expect("parses")
    };
    for (written, internet, word) in [
        ("    internet: none\n", Internet::None, "none"),
        ("    internet: outbound\n", Internet::Outbound, "outbound"),
        ("    internet: exposed\n", Internet::Exposed, "exposed"),
        ("", Internet::None, "none"),
    ] {
        let config = read(written);
        let network = &config.networks[0];
        assert_eq!(network.internet(), internet, "{written}");
        assert_eq!(network.internet().word(), word);
        assert_eq!(
            network.reaches_internet().is_some(),
            internet != Internet::None
        );
        assert_eq!(
            network.marked_exposed().is_some(),
            internet == Internet::Exposed
        );
    }
    let error = parse(
        "test.yaml",
        &with_preamble(
            "networks:\n  - name: home\n    role: consumer\n    address: dhcp\n    internet: \
             public\n",
        ),
    )
    .expect_err("no such value");
    assert!(matches!(error, Error::Parse { .. }), "{error}");
}

#[test]
fn public_is_read_as_the_old_spelling_of_internet() {
    use atomos_config::schema::Internet;
    // Q-330: `public: true` is `internet: exposed`, and `false` `none` --
    // said of `internet` from then on, at the line `public` is written on.
    for (written, internet) in [("true", Internet::Exposed), ("false", Internet::None)] {
        let config = parse(
            "test.yaml",
            &with_preamble(&format!(
                "networks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
                 public: {written}\n"
            )),
        )
        .expect("the old spelling");
        let network = &config.networks[0];
        assert_eq!(network.internet(), internet, "{written}");
        assert!(network.public.is_none(), "read, and taken out");
        assert_eq!(
            network.internet.as_ref().map(|said| said.defined.line()),
            Some(6),
            "at the line it was written on"
        );
        // And said, at every validate and build, until it is written anew.
        let said: Vec<String> = atomos_config::caveats::derive(&config)
            .iter()
            .filter(|warning| warning.id() == "former-spelling")
            .map(|warning| warning.text.clone())
            .collect();
        assert_eq!(
            said,
            [format!(
                "networks.public, line 6: `public: {written}` is a former spelling, read as \
                 `internet: {}`; write that instead",
                internet.word()
            )]
        );
    }
    // Written in the spelling it is read as, nothing is said.
    let config = parse(
        "test.yaml",
        &with_preamble(
            "networks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
             internet: exposed\n",
        ),
    )
    .expect("the spelling it is read as");
    assert_eq!(config.translated, []);
}

#[test]
fn public_and_internet_on_one_network_name_both_lines_and_keep_internet() {
    let source = with_preamble(
        "networks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    public: true\n    \
         internet: exposed\n",
    );
    let Err(Error::Contradiction(both)) = parse("test.yaml", &source) else {
        panic!("both spellings refused");
    };
    assert_eq!(
        (both.primary.field.as_str(), both.primary.location.line),
        ("networks.public", 6)
    );
    assert_eq!(
        (
            both.related[0].field.as_str(),
            both.related[0].location.line
        ),
        ("networks.internet", 7)
    );
    assert_eq!(both.related[0].note, "internet: exposed");
    assert!(
        both.remedy.starts_with("keep `internet`"),
        "{}",
        both.remedy
    );
}

#[test]
fn a_network_s_own_range_is_one_beside_an_address_somebody_else_hands_out() {
    // Q-330: what an inward service is accepted from where the internet is
    // behind the network; a fixed address says it with its prefix length.
    let config = parse(
        "test.yaml",
        &with_preamble(
            "networks:\n  - name: home\n    role: consumer\n    address: dhcp\n    range: \
             192.168.1.0/24\n",
        ),
    )
    .expect("a range beside DHCP");
    assert_eq!(
        config.networks[0].inward_subnet().as_deref(),
        Some("192.168.1.0/24")
    );
    for (network, said) in [
        (
            "  - name: home\n    role: consumer\n    address: 192.168.1.20/24\n    range: \
             192.168.1.0/24\n",
            "a range beside an address that says its network, or has none",
        ),
        (
            "  - name: lan\n    role: provider\n    vlan: 10\n    address: 192.168.10.1/24\n    \
             range: 192.168.10.0/24\n",
            "a range beside an address that says its network, or has none",
        ),
        (
            "  - name: home\n    role: consumer\n    address: dhcp\n    range: 192.168.1.1/24\n",
            "not a network's range",
        ),
        (
            "  - name: home\n    role: consumer\n    address: dhcp\n    range: 192.168.1.0/31\n",
            "not a network's range",
        ),
    ] {
        let invalid = expect_invalid_body(&format!("networks:\n{network}"));
        assert_eq!(
            (invalid.field.as_str(), invalid.problem.as_str()),
            ("networks.range", said),
            "{network}"
        );
    }
}

#[test]
fn an_unknown_role_lists_the_roles_that_exist() {
    let source = with_preamble("networks:\n  - name: lan\n    role: gateway\n    address: dhcp\n");
    let error = parse("test.yaml", &source).expect_err("rejected");
    let rendered = error.to_string();
    assert!(rendered.contains("consumer"), "{rendered}");
    assert!(rendered.contains("provider"), "{rendered}");
}

// --- ssh ---------------------------------------------------------------

#[test]
fn granting_the_same_account_access_twice_is_rejected() {
    let invalid = expect_invalid_body(indoc! {"
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            vlan: 10
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        ssh:
          reachable_from: [private]
          users:
            - user: nick
              keys: [generate]
            - user: nick
              keys: [generate]
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    assert_eq!(invalid.field, "ssh.users.user");
    assert!(
        invalid.remedy.contains("silently ignored"),
        "{}",
        invalid.remedy
    );
}

// --- storage -----------------------------------------------------------

#[test]
fn a_pool_needs_at_least_one_disk_and_not_absurdly_many() {
    for (disks, why) in [(0, "none"), (65, "more than a machine has")] {
        let invalid = expect_invalid_body(&format!(
            "storage:\n  pools:\n    - name: data\n      disks: {disks}\n      subvolumes:\n        - name: srv\n          path: /srv\n"
        ));
        assert_eq!(invalid.field, "storage.pools.disks", "for {disks} ({why})");
    }
}

#[test]
fn mount_points_that_need_normalising_are_rejected() {
    // A path the reader and the system can disagree about is worse than one
    // that is simply wrong.
    for bad in [
        "srv",
        "/srv/",
        "/srv//data",
        "/srv/../etc",
        "/srv/./data",
        "",
    ] {
        let invalid = expect_invalid_body(&format!(
            "storage:\n  pools:\n    - name: data\n      disks: 2\n      subvolumes:\n        - name: srv\n          path: {bad:?}\n"
        ));
        assert_eq!(
            invalid.field, "storage.pools.subvolumes.path",
            "for {bad:?}"
        );
    }
}

#[test]
fn pool_and_subvolume_names_must_be_identifiers() {
    let invalid = expect_invalid_body(
        "storage:\n  pools:\n    - name: Data\n      disks: 2\n      subvolumes:\n        - name: srv\n          path: /srv\n",
    );
    assert_eq!(invalid.field, "storage.pools.name");

    let invalid = expect_invalid_body(
        "storage:\n  pools:\n    - name: data\n      disks: 2\n      subvolumes:\n        - name: Srv\n          path: /srv\n",
    );
    assert_eq!(invalid.field, "storage.pools.subvolumes.name");
}

// --- files -------------------------------------------------------------

#[test]
fn an_unquoted_mode_keeps_its_leading_zero() {
    // Worth pinning down, because the usual YAML hazard does not apply here:
    // serde-saphyr hands the scalar over as written, so `mode: 0644` arrives
    // as "0644" rather than as the number 644 or the octal 420. If that ever
    // changes, every mode in every configuration changes meaning silently.
    let source = with_preamble("files:\n  - from: ./motd\n    to: /etc/motd\n    mode: 0644\n");
    let config = parse("test.yaml", &source).expect("should parse");
    assert_eq!(config.files[0].declared_mode(), Some(0o644));
}

#[test]
fn a_source_that_climbs_out_of_the_configuration_directory_is_rejected() {
    let invalid = expect_invalid_body("files:\n  - from: ../../etc/shadow\n    to: /etc/motd\n");
    assert_eq!(invalid.field, "files.from");
    assert!(
        invalid.remedy.contains("travel together"),
        "{}",
        invalid.remedy
    );
}

#[test]
fn a_relative_destination_is_rejected() {
    let invalid = expect_invalid_body("files:\n  - from: ./motd\n    to: etc/motd\n");
    assert_eq!(invalid.field, "files.to");
}

#[test]
fn a_destination_with_a_name_no_filesystem_holds_is_rejected() {
    // 255 bytes is a name; one more is a name the image's filesystem could
    // not have read back.
    parse(
        "test.yaml",
        &with_preamble(&format!(
            "files:\n  - from: ./m\n    to: /srv/{}\n",
            "n".repeat(255)
        )),
    )
    .expect("the longest name there is");
    let invalid = expect_invalid_body(&format!(
        "files:\n  - from: ./m\n    to: /srv/{}\n",
        "n".repeat(256)
    ));
    assert_eq!(invalid.field, "files.to");
    assert!(invalid.remedy.contains("255 bytes"), "{}", invalid.remedy);
}

#[test]
fn a_numeric_owner_is_passed_through() {
    // There is nothing in the configuration to check an id against, and
    // inventing a check would mean inventing an answer.
    let source = with_preamble("files:\n  - from: ./m\n    to: /etc/motd\n    owner: \"0\"\n");
    let config = parse("test.yaml", &source).expect("should parse");
    assert_eq!(config.files[0].owner_or_default(), "0");
}

#[test]
fn an_owner_that_is_neither_a_name_nor_an_id_is_rejected() {
    let invalid =
        expect_invalid_body("files:\n  - from: ./m\n    to: /etc/motd\n    owner: \"Root User\"\n");
    assert_eq!(invalid.field, "files.owner");
    // A name as Debian's adduser takes one: a lower-case letter or an
    // underscore first, then letters, digits, `_` and `-`, 32 at most.
    for refused in [
        "1abc",
        "-abc",
        "abc def",
        "abcDef",
        "abc.def",
        &"a".repeat(33),
    ] {
        let invalid = expect_invalid_body(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd\n    group: \"{refused}\"\n"
        ));
        assert_eq!(invalid.field, "files.group", "{refused}");
    }
    // Whether a group of that name is there is the next level's to say.
    for shaped in ["_apt", "systemd-network", "www-data", "u2", &"a".repeat(32)] {
        let source = with_preamble(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd\n    group: \"{shaped}\"\n"
        ));
        if let Err(Error::Invalid(invalid)) = parse("test.yaml", &source) {
            assert_ne!(
                invalid.field, "files.group",
                "{shaped}: {}",
                invalid.problem
            );
        }
    }
}

#[test]
fn a_file_with_no_owner_or_group_said_is_root_s() {
    let source = with_preamble("files:\n  - from: ./m\n    to: /etc/motd\n");
    let config = parse("test.yaml", &source).expect("should parse");
    assert_eq!(
        (
            config.files[0].owner_or_default(),
            config.files[0].group_or_default()
        ),
        ("root", "root")
    );
}

#[test]
fn an_empty_source_path_is_rejected_as_such() {
    // Distinguished from a `..` escape, because they are different mistakes
    // and the message says which one was made.
    let invalid = expect_invalid_body("files:\n  - from: \"\"\n    to: /etc/motd\n");
    assert_eq!(invalid.field, "files.from");
    assert_eq!(invalid.problem, "no source path");
}

#[test]
fn modes_that_are_neither_octal_nor_symbolic_are_rejected() {
    // One bad character in each of the three positions of a triple, because
    // read, write and execute are parsed separately and a typo in any of them
    // has to be caught rather than read as something else.
    for bad in [
        "0888",
        "64",
        "06440",
        "",
        "rw-r--r",
        "qw-r--r--",
        "rq-r--r--",
        "rwqr--r--",
    ] {
        let invalid = expect_invalid_body(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd\n    mode: {bad:?}\n"
        ));
        assert_eq!(invalid.field, "files.mode", "for {bad:?}");
        assert_eq!(invalid.problem, "not a mode", "for {bad:?}");
    }
}

#[test]
fn a_relative_mode_is_rejected_as_relative() {
    // It needs a starting value, and here that would be whatever the source
    // happens to have -- so the message says that rather than "not a mode".
    for bad in ["u+x", "go-w", "a=r"] {
        let invalid = expect_invalid_body(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd\n    mode: {bad:?}\n"
        ));
        assert_eq!(invalid.problem, "a relative mode", "for {bad:?}");
        assert!(
            invalid.remedy.contains("starting value"),
            "{}",
            invalid.remedy
        );
    }
}

#[test]
fn symbolic_modes_are_read_the_way_ls_writes_them() {
    for (symbolic, bits) in [
        ("rw-r--r--", 0o644),
        ("rwxr-xr-x", 0o755),
        ("rwsr-xr-x", 0o4755),
        ("rwxr-sr-x", 0o2755),
        ("rwxrwxrwt", 0o1777),
        ("rwSr--r--", 0o4644),
        ("---------", 0o000),
    ] {
        let source = with_preamble(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd\n    mode: {symbolic:?}\n"
        ));
        let config = parse("test.yaml", &source)
            .unwrap_or_else(|error| panic!("{symbolic} should parse: {error}"));
        assert_eq!(
            config.files[0].declared_mode(),
            Some(bits),
            "for {symbolic}"
        );
    }
}

#[test]
fn an_absent_mode_stays_absent_rather_than_defaulting() {
    let source = with_preamble("files:\n  - from: ./m\n    to: /etc/motd\n");
    let config = parse("test.yaml", &source).expect("should parse");
    assert_eq!(
        config.files[0].declared_mode(),
        None,
        "there is no default mode; the source's is kept"
    );
}

// --- domain ------------------------------------------------------------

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
        parse("t.yaml", &format!("name: gw\ndomain: {good}\n"))
            .unwrap_or_else(|error| panic!("{good} should parse: {error}"));
    }
}

// --- networks, the new fields ------------------------------------------

fn one_network(extra: &str) -> String {
    with_preamble(&format!(
        "networks:\n  - name: lan\n    role: provider\n    vlan: 20\n    address: 192.168.10.1/24\n{extra}"
    ))
}

#[test]
fn vlan_ids_outside_the_standard_are_rejected() {
    for bad in [0, 4095, 9999] {
        // Written over the id the helper already carries: a network may say
        // it once, and saying it twice is a different error.
        let source = one_network("").replace("vlan: 20", &format!("vlan: {bad}"));
        let error = parse("t.yaml", &source).expect_err("rejected");
        assert!(error.to_string().contains("VLAN"), "for {bad}: {error}");
    }
}

#[test]
fn a_network_this_machine_runs_says_which_vlan_it_is() {
    // The id belongs to the network rather than to this machine's wiring: two
    // machines on it have to agree, and the switch between them is configured
    // with it (§11c).
    let source = one_network("").replace("    vlan: 20\n", "");
    let error = parse("t.yaml", &source).expect_err("rejected");
    assert!(
        error.to_string().contains("does not say which VLAN"),
        "{error}"
    );
    assert!(error.to_string().contains("1 to 4094"), "{error}");
}

#[test]
fn a_network_this_machine_only_joins_may_leave_it_out() {
    // That id is somebody else's to decide, and sometimes there is nothing to
    // write down. It may still be set -- with PPPoE a provider often insists.
    for network in [
        "networks:\n  - name: wan\n    role: consumer\n    address: dhcp\n",
        "networks:\n  - name: wan\n    role: consumer\n    vlan: 7\n    address: dhcp\n",
    ] {
        let source = with_preamble(network);
        parse("t.yaml", &source).unwrap_or_else(|error| panic!("{network}: {error}"));
    }
}

#[test]
fn a_subdomain_is_one_label() {
    for bad in ["lan.office", "-lan", "LAN", ""] {
        let source = one_network(&format!("    subdomain: {bad:?}\n"));
        let error = parse("t.yaml", &source).expect_err("rejected");
        assert!(
            error.to_string().contains("DNS label"),
            "for {bad:?}: {error}"
        );
    }
}

#[test]
fn dhcp_ranges_that_are_not_ranges_are_rejected() {
    for bad in [
        "192.168.10.200-192.168.10.100", // backwards
        "192.168.10.100",                // one end
        "192.168.10.100-",
        "192.168.010.1-192.168.10.9", // leading zero
    ] {
        let source = one_network(&format!("    dhcp:\n      range: {bad:?}\n"));
        let error = parse("t.yaml", &source).expect_err("rejected");
        assert!(error.to_string().contains("range"), "for {bad:?}: {error}");
    }
}

#[test]
fn an_ssid_has_to_be_something_an_access_point_could_broadcast() {
    for bad in ["", &"a".repeat(33)] {
        let source = with_preamble(&format!(
            "networks:\n  - name: office\n    role: consumer\n    address: dhcp\n    wlan:\n      ssid: {bad:?}\n      passphrase: vault:wifi\n"
        ));
        let error = parse("t.yaml", &source).expect_err("rejected");
        assert!(error.to_string().contains("SSID"), "for {bad:?}: {error}");
    }
}

// --- vault references --------------------------------------------------

#[test]
fn a_passphrase_written_out_is_said_before_any_other_mistake() {
    // Behind another error it would stay in the file -- and in whatever the
    // file is committed to -- while the other one is fixed.
    let source = indoc! {"
        name: Kiosk
        networks:
          - name: office
            role: consumer
            address: dhcp
            wlan:
              ssid: x
              passphrase: hunter2
    "};
    let invalid = match parse("t.yaml", source) {
        Err(Error::Invalid(invalid)) => invalid,
        other => panic!("refused as invalid: {other:?}"),
    };
    assert_eq!(
        invalid.field, "networks.wlan.passphrase",
        "not the name, first"
    );
}

#[test]
fn a_passphrase_written_out_is_refused_and_never_repeated() {
    // Refused at the field, which names the line -- and the error does not
    // quote it, because what is on that line is the secret. Nor does a
    // configuration printed for debugging.
    let source = with_preamble(indoc! {"
        networks:
          - name: office
            role: consumer
            address: dhcp
            wlan:
              ssid: OfficeNet
              passphrase: hunter2
        drivers: [wifi]
    "});
    let Error::Invalid(invalid) = parse("t.yaml", &source).expect_err("rejected") else {
        panic!("expected a validation error, which quotes no source line");
    };
    assert_eq!(invalid.field, "networks.wlan.passphrase");
    assert_eq!(invalid.location.line, 8);
    let rendered = invalid.to_string();
    assert!(
        !rendered.contains("hunter2"),
        "the secret was repeated: {rendered}"
    );
    assert!(rendered.contains("atomos vault set"), "{rendered}");

    let lenient = format!(
        "{}vault:\n  unlock: passphrase\n",
        source.replace("hunter2", "vault:office-wifi")
    );
    let config = parse("t.yaml", &lenient).expect("a reference is fine");
    let passphrase = &config.networks[0]
        .wlan
        .as_ref()
        .expect("wlan")
        .passphrase
        .value;
    assert_eq!(format!("{passphrase:?}"), "VaultRef(\"vault:office-wifi\")");
}

#[test]
fn a_mistake_beside_a_passphrase_does_not_show_the_passphrase() {
    // A parse error used to quote the lines around it, and a secret written
    // where a reference belongs could be one of them in any of the shapes
    // YAML allows: under a misspelled key, in a flow mapping, as a block
    // scalar, with its key in quotes.
    for wlan in [
        "    wlan:\n      ssid: OfficeNet\n      passphrse: hunter2secret\n",
        "    wlan: {ssid: OfficeNet, passphrase: hunter2secret, bogus: 1}\n",
        "    wlan:\n      ssid: OfficeNet\n      passphrase: |\n        hunter2secret\n      sid: x\n",
        "    wlan:\n      ssid: OfficeNet\n      \"passphrase\": hunter2secret\n      sid: x\n",
    ] {
        let source = with_preamble(&format!(
            "networks:\n  - name: office\n    role: consumer\n    address: dhcp\n{wlan}"
        ));
        let error = parse("t.yaml", &source).expect_err("a mistake beside the secret");
        let rendered = error.to_string();
        assert!(matches!(error, Error::Parse { .. }), "{rendered}");
        assert!(
            !rendered.contains("hunter2secret"),
            "the secret was shown: {rendered}"
        );
        assert!(
            rendered.starts_with("t.yaml:"),
            "and where to look: {rendered}"
        );
    }
}

#[test]
fn a_vault_reference_names_what_the_vault_can_keep() {
    // The vault's own rule for a name, hyphen included, so that what
    // `atomos vault set` keeps can be named here.
    for bad in [
        "vault:",
        "vault:Wifi",
        "vault:wifi psk",
        &format!("vault:{}", "a".repeat(65)),
    ] {
        let source = with_preamble(&format!(
            "networks:\n  - name: office\n    role: consumer\n    address: dhcp\n    wlan:\n      ssid: Net\n      passphrase: {bad:?}\n"
        ));
        let Error::Invalid(invalid) =
            parse("t.yaml", &source).expect_err(&format!("{bad:?} should be rejected"))
        else {
            panic!("a validation error for {bad:?}");
        };
        assert!(
            invalid.problem.contains("entry name"),
            "{bad}: {}",
            invalid.problem
        );
    }
    for good in ["vault:wifi-psk", "vault:wifi-psk2"] {
        let source = with_preamble(&format!(
            "networks:\n  - name: office\n    role: consumer\n    address: dhcp\n    wlan:\n      ssid: Net\n      passphrase: {good:?}\ndrivers: [wifi]\nvault:\n  unlock: passphrase\n"
        ));
        parse("t.yaml", &source).unwrap_or_else(|error| panic!("{good}: {error}"));
    }
}

#[test]
fn a_vault_reference_keeps_its_entry_name() {
    let source = with_preamble(indoc! {"
        networks:
          - name: office
            role: consumer
            address: dhcp
            wlan:
              ssid: OfficeNet
              passphrase: vault:office-wifi
        drivers: [wifi]
        vault:
          unlock: passphrase
    "});
    let config = parse("t.yaml", &source).expect("should parse");
    let wlan = config.networks[0].wlan.as_ref().expect("wlan");
    assert_eq!(wlan.passphrase.value.entry(), "office-wifi");
    assert_eq!(wlan.passphrase.value.to_string(), "vault:office-wifi");
}

// --- firewall, the new fields ------------------------------------------

fn one_group(clients: &str) -> String {
    // The `dns` block is here because a machine that serves a network has to
    // say where it asks about the rest, which is coherence rather than what
    // these fixtures are about.
    with_preamble(&format!(
        "networks:\n  - name: lan\n    role: provider\n    vlan: 30\n    address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  groups:\n    \
         - name: printers\n      network: lan\n      clients:\n{clients}"
    ))
}

#[test]
fn group_names_must_be_identifiers() {
    let source = with_preamble(
        "firewall:\n  groups:\n    - name: Printers\n      network: lan\n      clients: []\n",
    );
    let invalid = match parse("t.yaml", &source) {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("expected a validation error, got {other:?}"),
    };
    assert_eq!(invalid.field, "firewall.groups.name");
}

#[test]
fn a_client_address_must_be_an_address() {
    for bad in ["192.168.10", "192.168.10.1/32", "printer.local", ""] {
        let source = one_group(&format!("        - address: {bad:?}\n"));
        let error = parse("t.yaml", &source).expect_err("rejected");
        assert!(error.to_string().contains("IPv4"), "for {bad:?}: {error}");
    }
}

#[test]
fn a_group_s_connection_ceilings_are_ones_the_table_can_hold() {
    // A ceiling of none would refuse every client its first connection, and
    // one above the table's size is a ceiling the table reaches first
    // (measurement 0051).
    let with = |connections: &str| {
        one_group(&format!(
            "        - address: 192.168.10.50\n      connections: {connections}\n"
        ))
    };
    for (bad, field) in [
        ("{}", "firewall.groups.connections"),
        ("{concurrent: 0}", "firewall.groups.connections.concurrent"),
        (
            "{concurrent: 131073}",
            "firewall.groups.connections.concurrent",
        ),
        ("{new: 65536/s}", "firewall.groups.connections.new"),
        ("{new: 100/min}", "firewall.groups.connections.new"),
        ("{new: 1MiB/s}", "firewall.groups.connections.new"),
        (
            "{concurrent: 20000, new: 65536/s}",
            "firewall.groups.connections.new",
        ),
    ] {
        let invalid = match parse("t.yaml", &with(bad)) {
            Err(Error::Invalid(invalid)) => *invalid,
            other => panic!("expected {bad} to be refused, got {other:?}"),
        };
        assert_eq!(invalid.field, field, "for {bad}");
        assert!(
            invalid.remedy.contains("8192 at once"),
            "{}",
            invalid.remedy
        );
    }
    // What the table can hold is accepted where a route carries it, which
    // is coherence's to say.
}

#[test]
fn hardware_addresses_have_one_spelling() {
    // So that two entries for one device cannot look different.
    for bad in [
        "AA:BB:CC:DD:EE:FF",
        "aa-bb-cc-dd-ee-ff",
        "aa:bb:cc:dd:ee",
        "a:b:c:d:e:f",
        // Two characters, and one of them a sign that reads as a zero.
        "+a:bb:cc:dd:ee:ff",
        "aa:bb:cc:dd:ee:-0",
    ] {
        let source = one_group(&format!(
            "        - address: 192.168.10.50\n          mac: {bad:?}\n"
        ));
        let error = parse("t.yaml", &source).expect_err("rejected");
        assert!(
            error.to_string().contains("hardware address"),
            "for {bad:?}: {error}"
        );
    }
}

#[test]
fn a_lowercase_mac_is_accepted() {
    let source =
        one_group("        - address: 192.168.10.50\n          mac: \"aa:bb:cc:dd:ee:ff\"\n");
    parse("t.yaml", &source).expect("should parse");
}

#[test]
fn only_tcp_and_udp_ports_exist() {
    for bad in [
        "443", "icmp/0", "tcp/0", "tcp/abc", "sctp/443", "tcp/+443", "udp/ 53",
    ] {
        let source = with_preamble(&format!(
            "networks:\n  - name: lan\n    role: provider\n    vlan: 40\n    address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\nfirewall:\n  routes:\n    - from: lan\n      to: wan\n      ports: [{bad:?}]\n"
        ));
        let error = parse("t.yaml", &source).expect_err("rejected");
        assert!(error.to_string().contains("port"), "for {bad:?}: {error}");
    }
}

#[test]
fn rates_have_a_count_and_a_unit_of_time() {
    for bad in [
        "100",
        "100/",
        "0/s",
        "100/fortnight",
        "abc/s",
        // The spelling before the rules: a word for the window, and a byte
        // unit nobody else writes.
        "100/minute",
        "10mbyte/second",
        // And a unit nobody writes.
        "10bits/s",
    ] {
        let source = with_preamble(&rated_body(&format!("{bad:?}")));
        let error = parse("t.yaml", &source).expect_err("rejected");
        assert!(error.to_string().contains("rate"), "for {bad:?}: {error}");
    }
    // What the firewall cannot count, refused where the reason is readable
    // rather than rewritten into something else.
    let invalid = expect_invalid_body(&rated_body("10MiB/h"));
    assert_eq!(invalid.field, "firewall.routes.rate");
    assert!(invalid.problem.contains("an hour"), "{}", invalid.problem);
}

/// A route from lan to wan carrying `rate` as written, YAML and all.
fn rated_body(rate: &str) -> String {
    limited_body(&format!("rate: {rate}"))
}

/// A route from lan to wan with what limits it, as written.
fn limited_body(limits: &str) -> String {
    format!(
        "networks:\n  - name: lan\n    role: provider\n    vlan: 50\n    \
         address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    \
         internet: exposed\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         firewall:\n  routes:\n    - from: lan\n      to: wan\n      {limits}\n"
    )
}

/// The same, as a whole file.
fn rated(rate: &str) -> String {
    with_preamble(&rated_body(rate))
}

#[test]
fn a_rate_is_one_for_both_ways_or_the_two_apart() {
    use atomos_config::schema::Way;
    let read = |limits: &str| {
        let config = parse("t.yaml", &with_preamble(&limited_body(limits))).expect("accepted");
        let rated = config.firewall.routes[0].rated().expect("a rate");
        let way = |way| rated.way(way).map(|rate| rate.value.to_string());
        (way(Way::Ingress), way(Way::Egress))
    };
    let both = Some("1MiB/s".to_owned());
    assert_eq!(read("rate: 1MiB/s"), (both.clone(), both));
    assert_eq!(
        read("download: 10MiB/s\n      upload: 1MiB/s"),
        (Some("10MiB/s".to_owned()), Some("1MiB/s".to_owned()))
    );
    // A way left out is not held.
    assert_eq!(read("upload: 100/min"), (None, Some("100/min".to_owned())));
    assert_eq!(read("download: 5/s"), (Some("5/s".to_owned()), None));
}

#[test]
fn a_rate_both_ways_and_one_way_apart_is_two_answers() {
    for limits in [
        "rate: 1MiB/s\n      upload: 100KiB/s",
        "rate: 1MiB/s\n      download: 100KiB/s",
    ] {
        let Err(Error::Contradiction(contradiction)) =
            parse("t.yaml", &with_preamble(&limited_body(limits)))
        else {
            panic!("refused: {limits}");
        };
        assert_eq!(contradiction.primary.field, "firewall.routes.rate");
        assert!(
            contradiction.problem.contains("alike and one way apart"),
            "{}",
            contradiction.problem
        );
    }
    // The map of before is no shape a rate has.
    let error = parse("t.yaml", &rated("{ ingress: 10MiB/s }")).expect_err("refused");
    assert!(matches!(error, Error::Parse { .. }), "{error}");
}

#[test]
fn a_rate_the_firewall_cannot_count_is_refused_at_the_field_that_holds_it() {
    for (limits, field, problem) in [
        ("upload: 10MiB/h", "firewall.routes.upload", "an hour"),
        ("download: 10MiB/h", "firewall.routes.download", "an hour"),
        ("rate: 5000000TiB/s", "firewall.routes.rate", "more bytes"),
        ("rate: 5000000000/s", "firewall.routes.rate", "more packets"),
    ] {
        let invalid = expect_invalid_body(&limited_body(limits));
        assert_eq!(invalid.field, field, "{limits}");
        assert!(
            invalid.problem.contains(problem),
            "{limits}: {}",
            invalid.problem
        );
    }
}

#[test]
fn the_three_units_of_time_are_accepted() {
    for good in [
        "1/s",
        "100/min",
        "5000/h",
        // And the byte spelling, which is what somebody means by "slow this
        // guest network down".
        "10MiB/s",
        "500KiB/min",
        "4096B/s",
    ] {
        parse("t.yaml", &rated(&format!("{good:?}")))
            .unwrap_or_else(|error| panic!("{good} should parse: {error}"));
    }
}

// --- recursive copies --------------------------------------------------

#[test]
fn a_recursive_copy_must_answer_the_dot_file_question() {
    // No default, because both answers are wrong often enough: leaving them
    // out drops an .htaccess silently, taking them along ships a .git.
    let source = indoc! {"
        name: gw
        files:
          - from: ./site
            to: /srv/site
            recursive: true
    "};
    let Error::Invalid(invalid) = parse("gw.yaml", source).expect_err("no answer given") else {
        panic!("expected a validation error");
    };
    assert_eq!(invalid.field, "files.dot_files");
    assert!(invalid.remedy.contains(".htaccess"), "{}", invalid.remedy);
    assert!(invalid.remedy.contains(".git"), "{}", invalid.remedy);
}

#[test]
fn answering_the_dot_file_question_without_recursing_is_refused() {
    // One file is one file; there is nothing for the answer to decide, and a
    // field that does nothing reads as though it does.
    let source = indoc! {"
        name: gw
        files:
          - from: ./motd
            to: /etc/motd
            dot_files: true
    "};
    let Error::Invalid(invalid) = parse("gw.yaml", source).expect_err("nothing to decide") else {
        panic!("expected a validation error");
    };
    assert_eq!(invalid.field, "files.dot_files");
    assert_eq!(
        invalid.location.line, 5,
        "it points at the field, not the block"
    );
}

#[test]
fn both_answers_are_accepted_and_carried() {
    for answer in [true, false] {
        let source = format!(
            "name: gw\nfiles:\n  - from: ./site\n    to: /srv/site\n    \
             recursive: true\n    dot_files: {answer}\n"
        );
        let config = parse("gw.yaml", &source).expect("a complete answer");
        let file = &config.files[0];
        assert!(file.is_recursive());
        assert_eq!(
            file.dot_files.as_ref().expect("the answer is kept").value,
            answer
        );
    }
}

// --- services ----------------------------------------------------------

// --- where this machine asks -------------------------------------------

/// A configuration with a served network, so that a `dns` block is in place.
fn with_dns(upstream: &str) -> String {
    with_preamble(&format!(
        "networks:\n  - name: lan\n    role: provider\n    vlan: 70\n    address: 192.168.10.1/24\n  \
         - name: wan\n    role: consumer\n    address: dhcp\n    internet: exposed\ndns:\n  \
         upstream: {upstream}\n"
    ))
}

#[test]
fn no_resolvers_point_at_the_block_they_are_missing_from() {
    // An empty list has no line of its own; the block it is in does.
    let invalid = match parse("t.yaml", &with_dns("[]")) {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("expected no resolver to be refused, got {other:?}"),
    };
    assert_eq!(invalid.field, "dns.upstream");
    let dns = with_dns("[]")
        .lines()
        .position(|line| line == "dns:")
        .expect("the block");
    assert_eq!(
        usize::try_from(invalid.location.line).expect("a line"),
        dns + 2,
        "the line after `dns:`: {invalid}"
    );
}

#[test]
fn one_resolver_is_not_resilience() {
    let invalid = match parse("t.yaml", &with_dns("[9.9.9.9]")) {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("expected one resolver to be refused, got {other:?}"),
    };
    assert_eq!(invalid.field, "dns.upstream");
    assert!(invalid.problem.contains("not resilience"), "{invalid:?}");
    assert!(
        invalid.remedy.contains("single point of failure"),
        "{invalid:?}"
    );
}

#[test]
fn an_empty_list_is_refused_like_a_short_one() {
    // And says so without a line to point at, which is the case that would
    // otherwise panic looking for one.
    let invalid = match parse("t.yaml", &with_dns("[]")) {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("expected an empty list to be refused, got {other:?}"),
    };
    assert_eq!(invalid.field, "dns.upstream");
}

#[test]
fn a_resolver_is_an_address_a_query_can_be_sent_to() {
    for (bad, expected) in [
        ("[dns.example.com, 9.9.9.9]", "not an IPv4 address"),
        ("[127.0.0.1, 9.9.9.9]", "loopback"),
        ("[0.0.0.0, 9.9.9.9]", "not an address"),
        ("[224.0.0.1, 9.9.9.9]", "multicast"),
        ("[255.255.255.255, 9.9.9.9]", "multicast"),
    ] {
        let invalid = match parse("t.yaml", &with_dns(bad)) {
            Err(Error::Invalid(invalid)) => *invalid,
            other => panic!("expected {bad} to be refused, got {other:?}"),
        };
        assert!(
            invalid.problem.contains(expected),
            "for {bad}: {}",
            invalid.problem
        );
    }
}

#[test]
fn two_ordinary_resolvers_are_accepted() {
    let config = parse("t.yaml", &with_dns("[9.9.9.9, 149.112.112.112]")).expect("should parse");
    let dns = config.dns.expect("the block is there").value;
    assert_eq!(dns.upstream.len(), 2);
    assert_eq!(dns.upstream[0].value, "9.9.9.9");
}

#[test]
fn a_pppoe_account_name_is_one_that_survives_a_line_of_a_file() {
    // Whatever the provider issued -- often shaped like an address -- as long
    // as it can be put on a line without arriving as two.
    for good in ["ISP-user-12345", "name@provider.example", "0123456789"] {
        let source = with_preamble(&format!(
            "networks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
             pppoe:\n      username: {good:?}\n      password: vault:isp\n\
             vault:\n  unlock: passphrase\n"
        ));
        parse("t.yaml", &source).unwrap_or_else(|error| panic!("{good} should parse: {error}"));
    }

    for bad in ["", "with space", "with\"quote", "back\\slash"] {
        let source = with_preamble(&format!(
            "networks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
             pppoe:\n      username: {bad:?}\n      password: vault:isp\n"
        ));
        let error = parse("t.yaml", &source).expect_err("rejected");
        assert!(
            error.to_string().contains("PPPoE account name"),
            "for {bad:?}: {error}"
        );
    }
}

#[test]
fn the_pppoe_password_is_a_vault_reference_and_not_a_password() {
    let source = with_preamble(
        "networks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
         pppoe:\n      username: ISP-user\n      password: hunter2\n",
    );
    let error = parse("t.yaml", &source).expect_err("rejected");
    assert!(error.to_string().contains("vault:"), "{error}");
}

#[test]
fn every_secret_a_configuration_names_is_collected_in_one_place() {
    // A field added without being collected is a secret nothing checks, which
    // is the same failure as a field added without an expectation.
    let source = with_preamble(
        "networks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
         pppoe:\n      username: ISP-user\n      password: vault:pppoe-isp\n  \
         - name: office\n    role: consumer\n    address: dhcp\n    \
         wlan:\n      ssid: Office 5GHz\n      passphrase: vault:office-wifi\n\
         drivers: [wifi]\nvault:\n  unlock: passphrase\n",
    );
    let config = parse("t.yaml", &source).expect("it parses");

    let references = config.references();
    let named: Vec<(&str, &str)> = references
        .iter()
        .map(|reference| (reference.field, &*reference.entry))
        .collect();
    assert_eq!(
        named,
        [
            ("networks.pppoe.password", "pppoe-isp"),
            ("networks.wlan.passphrase", "office-wifi"),
        ]
    );
    assert!(
        config
            .references()
            .iter()
            .all(|reference| reference.at.line > 0 && reference.at.column > 0),
        "and each one can be pointed at"
    );
}

#[test]
fn a_configuration_that_names_no_secret_names_none() {
    let config = parse("t.yaml", &with_preamble("")).expect("it parses");
    assert_eq!(
        config.references(),
        Vec::<atomos_config::schema::Reference<'_>>::new()
    );
}

#[test]
fn a_clock_served_over_nts_names_the_internal_ca_s_root_at_the_network_it_serves() {
    // Q-263: the keyring issues the certificate the clock's keys are agreed
    // under from an intermediate of the CA's root, which the vault keeps:
    // asked for at the first network the machine provides.
    let config = parse(
        "t.yaml",
        &with_preamble(indoc! {"
            domain: office.example.com
            vault:
              unlock: passphrase
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            networks:
              - name: office
                role: provider
                address: 192.168.10.1/24
                vlan: 10
              - name: wan
                role: consumer
                address: dhcp
                internet: exposed
        "}),
    )
    .expect("it parses");
    let references = config.references();
    let named: Vec<(&str, &str)> = references
        .iter()
        .map(|reference| (reference.field, &*reference.entry))
        .collect();
    assert_eq!(named, [("networks.role", "ca_root")]);
}

#[test]
fn a_postgresql_client_names_the_internal_ca_s_root_where_nothing_else_does() {
    // Q-264: the keyring issues the server's certificate and its clients'
    // authority from the root -- read for the first client, on a machine
    // that runs no network whose clock it would serve.
    let config = parse(
        "t.yaml",
        &with_preamble(indoc! {"
            domain: office.example.com
            vault:
              unlock: passphrase
            networks:
              - name: office
                role: consumer
                address: 192.168.40.5/24
            postgres:
              databases:
                - name: notes
              clients:
                - name: reporting
                  reachable_from: [office]
                  databases:
                    - database: notes
        "}),
    )
    .expect("it parses");
    let references = config.references();
    let named: Vec<(&str, &str)> = references
        .iter()
        .map(|reference| (reference.field, &*reference.entry))
        .collect();
    assert_eq!(named, [("postgres.clients.name", "ca_root")]);
}

// --- which Debian release -------------------------------------------

#[test]
fn there_is_no_release_to_choose() {
    // Debian stable, and only stable (§12c). A field that used to exist is
    // refused by name rather than read and ignored: a configuration that still
    // says `release: bookworm` would otherwise build trixie while its author
    // believes otherwise.
    let error =
        parse("gw.yaml", "name: gw\nrelease: bookworm\n").expect_err("the field does not exist");
    assert!(error.to_string().contains("release"), "{error}");
}

// --- which hardware ----------------------------------------------------

#[test]
fn every_hardware_category_is_accepted_and_settled_into_one_order() {
    use atomos_config::schema::Driver;
    use atomos_config::schema::drivers::chosen;

    let config = parse(
        "gw.yaml",
        "name: gw\ndrivers: [wifi, audio, nvidia_graphics, intel_graphics, amd_graphics]\n",
    )
    .expect("all five are categories");

    // Sorted, not as written: two files that name the same hardware in a
    // different order are the same build (§13).
    assert_eq!(
        chosen(&config.drivers),
        vec![
            Driver::AmdGraphics,
            Driver::IntelGraphics,
            Driver::NvidiaGraphics,
            Driver::Audio,
            Driver::Wifi,
        ]
    );
    assert!(chosen(&[]).is_empty(), "and a file that names none says so");
}

#[test]
fn a_hardware_category_named_twice_is_refused() {
    let error = expect_invalid_body("drivers: [audio, audio]\n");
    assert_eq!(error.field, "drivers");
    assert!(error.found.contains("audio"), "{}", error.found);
    assert!(
        error.remedy.contains("merged"),
        "and why it is worth saying rather than ignoring: {}",
        error.remedy
    );
}

#[test]
fn something_that_is_not_a_hardware_category_is_not_silently_ignored() {
    // The categories are deliberately coarse, so a chipset name is the mistake
    // somebody will make. It has to be a refusal: a list with an unknown word in
    // it that installed the rest would be a machine missing exactly the driver
    // its operator was thinking about.
    let error =
        parse("gw.yaml", "name: gw\ndrivers: [radeon]\n").expect_err("a chipset is not a category");
    let said = error.to_string();
    assert!(
        said.contains("drivers") || said.contains("radeon"),
        "{said}"
    );
}

// --- variables ---------------------------------------------------------

#[test]
fn the_variables_block_is_read_out_of_a_file_that_is_not_yet_renderable() {
    use atomos_config::schema::variables::{Datum, From, block_of};

    // The point of reading the block on its own: the rest of the file is still
    // full of tags and is not YAML anybody can parse.
    let source = indoc! {"
        name: gw

        variables:
          release:
            value: 2.4.1
          # a comment does not end a block, and neither does a blank line

          revision:
            command: [/usr/bin/git, rev-parse, --short, HEAD]
            working_directory: ../source
          slow:
            command: [/usr/bin/make, version]
            timeout: 10min
          patient:
            command: [/usr/bin/make, version]
            timeout: unlimited
          notes:
            file: NOTES

        description: {{ release }}
        packages: [{{ release }}]
    "};
    let variables = block_of("gw.yaml", source).expect("the block parses on its own");
    assert_eq!(variables.len(), 5);
    assert_eq!(
        variables["notes"].value.from(),
        Some(From::File("NOTES".to_owned()))
    );
    assert_eq!(
        variables["release"].value.from(),
        Some(From::Literal(Datum::Text("2.4.1".to_owned())))
    );
    assert_eq!(
        variables["revision"].value.from(),
        Some(From::Command {
            argv: vec![
                "/usr/bin/git".to_owned(),
                "rev-parse".to_owned(),
                "--short".to_owned(),
                "HEAD".to_owned(),
            ],
            working_directory: Some("../source".to_owned()),
            seconds: Some(60),
        }),
        "a minute when the variable says nothing"
    );
    let seconds = |name: &str| match variables[name].value.from() {
        Some(From::Command { seconds, .. }) => seconds,
        other => panic!("{other:?}"),
    };
    assert_eq!(seconds("slow"), Some(600));
    assert_eq!(
        seconds("patient"),
        None,
        "`unlimited` is no limit, said on purpose"
    );

    // And a file with no block at all is not an error; it has no variables.
    assert!(
        block_of("gw.yaml", "name: gw\n")
            .expect("no block is fine")
            .is_empty()
    );
}

#[test]
fn a_mistake_in_the_block_is_reported_against_the_line_in_the_file() {
    use atomos_config::schema::variables::block_of;

    // The block is parsed out of the middle of a file, so its own line numbers
    // are useless unless they are the file's. They are.
    let source = indoc! {"
        name: gw
        description: something

        variables:
          revision:
            command: [git, rev-parse]
    "};
    let error = block_of("gw.yaml", source).expect_err("git is not an absolute path");
    let said = error.to_string();
    assert!(said.contains("gw.yaml:6"), "{said}");
    assert!(said.contains("PATH"), "and why: {said}");
}

#[test]
fn a_variable_is_named_as_a_template_tag_can_hold_it() {
    use atomos_config::schema::variables::block_of;
    let named = |name: &str| block_of("gw.yaml", &format!("variables:\n  {name}:\n    value: x\n"));
    for refused in ["Release", "1st", "_x", "a-b", "a.b", &"a".repeat(65)] {
        let error = named(refused).expect_err(refused).to_string();
        assert!(
            error.contains("not a name a template tag can hold"),
            "{refused}: {error}"
        );
    }
    for name in ["release", "r2", "a_b", &"a".repeat(64)] {
        named(name).unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}

#[test]
fn a_variable_needs_exactly_one_source() {
    for (body, expected) in [
        (
            "variables:\n  a:\n    value: one\n    file: two\n",
            "more than one",
        ),
        ("variables:\n  a: {}\n", "nothing to fill it"),
    ] {
        let error = expect_invalid_body(body);
        assert!(error.field.starts_with("variables"), "{}", error.field);
        assert!(error.problem.contains(expected), "{}", error.problem);
    }
}

#[test]
fn a_working_directory_without_a_command_is_refused() {
    // Two fields that describe one thing, and one of them alone is a
    // misunderstanding worth naming: a file path is relative to the
    // configuration, so a directory to run in means nothing beside it.
    let error =
        expect_invalid_body("variables:\n  a:\n    file: VERSION\n    working_directory: src\n");
    assert_eq!(error.field, "variables.a.working_directory");
    assert!(
        error.remedy.contains("relative to the configuration"),
        "{}",
        error.remedy
    );
}

#[test]
fn a_time_limit_without_a_command_is_refused() {
    // Only a command can take long; a file is read and a value is written.
    let error = expect_invalid_body("variables:\n  a:\n    file: VERSION\n    timeout: 30s\n");
    assert_eq!(error.field, "variables.a.timeout");
    assert!(error.expected.contains("beside `command`"), "{error}");
}

#[test]
fn a_variable_that_refers_to_another_variable_is_refused_with_the_reason() {
    use atomos_config::schema::variables::block_of;

    let error = block_of(
        "gw.yaml",
        "variables:\n  a:\n    value: one\n  b:\n    value: \"{{ a }}\"\n",
    )
    .expect_err("one pass, no recursion");
    let said = error.to_string();
    assert!(said.contains("refers to another variable"), "{said}");
    assert!(said.contains("resolved once"), "{said}");
    assert!(
        said.contains("gw.yaml:5:1:"),
        "at the line with the tag: {said}"
    );
}

#[test]
fn a_comment_that_mentions_a_tag_is_not_a_variable() {
    // The block runs on through the comments after it, and a comment saying
    // where a variable is used is the most natural one to write there.
    use atomos_config::schema::variables::block_of;

    let variables = block_of(
        "gw.yaml",
        "variables:\n  # {{ a }} is the release\n  a:\n    value: one\n\
         # use {{ a }} below\nname: gw\n",
    )
    .expect("comments are not variables");
    assert_eq!(variables.len(), 1);
}

#[test]
fn a_value_no_variable_can_hold_is_said_in_the_files_terms() {
    // The parser's own words named a type of this crate and an option of its
    // own, which nobody writing the file can look up.
    use atomos_config::schema::variables::{Datum, From, block_of};

    for (value, said) in [
        ("[1, ~]", "a null"),
        ("{a: }", "a null"),
        (".nan", "is not a finite number"),
        // One past the largest whole number, written as one and as a decimal:
        // either would be rounded, and print as another number.
        ("9223372036854775808", "in quotes it is text"),
        ("-1e19", "in quotes it is text"),
    ] {
        let source = format!("name: gw\nvariables:\n  v:\n    value: {value}\n");
        let error = block_of("gw.yaml", &source).expect_err("no value a variable can hold");
        let message = error.to_string();
        assert!(message.contains(said), "for {value}: {message}");
        assert!(
            !message.contains("Datum") && !message.contains("reject_"),
            "for {value}: {message}"
        );
    }

    // Something YAML does not make, offered by another reader: refused, with
    // what a value may be instead.
    let bytes = serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(b"\x00");
    let error = <Datum as serde::Deserialize>::deserialize(bytes).expect_err("bytes are no value");
    assert!(
        error.to_string().contains("text, a number, true or false"),
        "{error}"
    );

    // And the largest there is, either way, is held as it was written.
    for (value, held) in [
        ("9223372036854775807", Datum::Number(i64::MAX)),
        ("-9223372036854775808", Datum::Number(i64::MIN)),
    ] {
        let source = format!("name: gw\nvariables:\n  v:\n    value: {value}\n");
        let variables = block_of("gw.yaml", &source).expect("a number a variable holds");
        assert_eq!(variables["v"].value.from(), Some(From::Literal(held)));
    }
}

#[test]
fn a_name_a_template_tag_could_not_hold_is_refused() {
    let error = expect_invalid_body("variables:\n  Release Tag:\n    value: one\n");
    assert_eq!(error.field, "variables");
    assert!(error.found.contains("Release Tag"), "{}", error.found);
}

#[test]
fn an_empty_command_is_refused() {
    let error = expect_invalid_body("variables:\n  a:\n    command: []\n");
    assert_eq!(error.field, "variables.a.command");
    assert!(error.remedy.contains("absolute path"), "{}", error.remedy);
}

#[test]
fn a_message_about_a_variable_points_into_it_even_when_it_has_nothing() {
    // A map key has no span of its own: with no field to point at -- an empty
    // variable, one with only `parse`, an empty command -- the message points
    // at the variable's own block, never at the top of the file.
    use atomos_config::schema::variables::block_of;

    for (block, line) in [
        ("variables:\n  a: {}\n", 3),
        ("variables:\n  a:\n    parse: yaml\n", 4),
        ("variables:\n  a:\n    command: []\n", 4),
    ] {
        let source = format!("name: gw\n{block}");
        let Error::Invalid(through_the_block) = block_of("gw.yaml", &source).expect_err("refused")
        else {
            panic!("a variable on its own terms");
        };
        let Error::Invalid(through_the_file) = parse("gw.yaml", &source).expect_err("refused")
        else {
            panic!("a variable on its own terms");
        };
        for error in [through_the_block, through_the_file] {
            assert_eq!(error.location.line, line, "{block}: {error}");
        }
    }

    // And a working directory for something that does not run is its own line.
    let error =
        expect_invalid_body("variables:\n  a:\n    value: one\n    working_directory: src\n");
    assert_eq!(error.field, "variables.a.working_directory");
    assert_eq!(error.location.line, 5, "{error}");
}

#[test]
fn yaml_the_block_itself_cannot_hold_is_reported_as_the_block() {
    use atomos_config::schema::variables::block_of;

    let error = block_of(
        "gw.yaml",
        "name: gw\nvariables:\n  a:\n    value: [one, two\n",
    )
    .expect_err("an unclosed list");
    let said = error.to_string();
    assert!(said.contains("the variables block"), "{said}");
    assert!(said.contains("gw.yaml:"), "and where it is: {said}");
}

#[test]
fn a_value_may_be_anything_yaml_can_hold() {
    // Q-069: simple values, lists to loop over, tables, and tables inside lists.
    // The order a scalar is read in is YAML's own: a truth, then a number, then a
    // decimal, then text -- so `2.4.1` is text because it is none of the others.
    use atomos_config::schema::variables::{Datum, From, block_of};
    use std::collections::BTreeMap;

    let variables = block_of(
        "gw.yaml",
        indoc! {"
            variables:
              on:
                value: true
              workers:
                value: 8
              ratio:
                value: 1.5
              release:
                value: 2.4.1
              admins:
                value:
                  - { name: ada, shell: /bin/bash }
                  - { name: grace }
        "},
    )
    .expect("every kind of value parses");

    let literal = |name: &str| match variables[name].value.from() {
        Some(From::Literal(datum)) => datum,
        other => panic!("{name} is {other:?}"),
    };
    assert_eq!(literal("on"), Datum::Truth(true));
    assert_eq!(literal("workers"), Datum::Number(8));
    assert_eq!(literal("ratio"), Datum::Decimal(1.5));
    assert_eq!(literal("release"), Datum::Text("2.4.1".to_owned()));
    assert_eq!(
        literal("admins"),
        Datum::List(vec![
            Datum::Table(BTreeMap::from([
                ("name".to_owned(), Datum::Text("ada".to_owned())),
                ("shell".to_owned(), Datum::Text("/bin/bash".to_owned())),
            ])),
            Datum::Table(BTreeMap::from([(
                "name".to_owned(),
                Datum::Text("grace".to_owned())
            )])),
        ])
    );
}

#[test]
fn a_statement_inside_the_variables_block_is_refused_like_a_reference() {
    // Everything is resolved in one pass, so the block itself holds values and
    // not the language that uses them.
    use atomos_config::schema::variables::block_of;

    let error = block_of(
        "gw.yaml",
        "variables:\n  a:\n    value: \"{% if true %}x{% endif %}\"\n",
    )
    .expect_err("a statement in the block");
    assert!(error.to_string().contains("resolved once"), "{error}");
}

#[test]
fn only_output_is_parsed_and_only_as_yaml() {
    // A written value is already YAML; parsing it again is a misunderstanding
    // worth naming. And the format list is closed: a format nothing reads is a
    // refusal here rather than a surprise at a build.
    let error = expect_invalid_body("variables:\n  a:\n    value: { x: 1 }\n    parse: yaml\n");
    assert_eq!(error.field, "variables.a.parse");

    assert!(
        parse(
            "gw.yaml",
            "name: gw\nvariables:\n  a:\n    file: x.json\n    parse: json\n"
        )
        .is_err(),
        "json is read as yaml, and has no key of its own"
    );
}

#[test]
fn the_network_around_an_address_clears_the_host_part() {
    use atomos_config::schema::networks::subnet;
    assert_eq!(
        subnet("192.168.10.1/24").as_deref(),
        Some("192.168.10.0/24")
    );
    assert_eq!(subnet("10.1.2.3/8").as_deref(), Some("10.0.0.0/8"));
    assert_eq!(subnet("10.1.2.3/32").as_deref(), Some("10.1.2.3/32"));
    assert_eq!(
        subnet("10.1.2.3/0").as_deref(),
        Some("0.0.0.0/0"),
        "a shift past the width"
    );
    assert_eq!(subnet("dhcp"), None);
}

#[test]
fn a_list_that_says_one_thing_twice_is_refused_at_the_second() {
    // Harmless as a rule -- the second adds nothing -- and almost always the
    // visible half of two lists merged where the other said something else.
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse a";
    let network = "networks:\n  - name: private\n    role: provider\n    vlan: 10\n    \
                   address: 192.168.10.1/24\n";
    for (body, field, line) in [
        ("packages: [vim, curl, vim]\n".to_owned(), "packages", 2),
        (
            "users:\n  - name: nick\n    groups: [sudo, adm, sudo]\n".to_owned(),
            "users.groups",
            4,
        ),
        (
            format!(
                "users:\n  - name: nick\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {key}\n        - {key}\n"
            ),
            "ssh.users.keys",
            10,
        ),
        (
            format!(
                "{network}ssh:\n  reachable_from: [private, private]\n  users:\n    \
                 - user: nick\n      keys: [generate]\n"
            ),
            "ssh.reachable_from",
            8,
        ),
    ] {
        let invalid = expect_invalid_body(&body);
        assert_eq!(invalid.field, field, "for {body:?}");
        assert_eq!(invalid.location.line, line, "the second, for {field}");
        assert!(invalid.problem.contains("twice"), "{}", invalid.problem);
    }
}

// --- mounts (Q-114) ------------------------------------------------------

#[test]
fn a_filesystem_is_mounted_by_its_uuid_or_its_label() {
    let config = parse(
        "test.yaml",
        &with_preamble(
            "mounts:\n  - path: /srv/cache\n    uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b\n  \
             - path: /mnt/scratch\n    label: scratch\n    subvolume: data/builds\n",
        ),
    )
    .expect("two mounts");
    assert_eq!(
        config.mounts[0].device().as_deref(),
        Some("/dev/disk/by-uuid/0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b")
    );
    assert_eq!(
        config.mounts[1].device().as_deref(),
        Some("/dev/disk/by-label/scratch")
    );
}

#[test]
fn a_mount_names_its_filesystem_once_and_by_a_name_udev_links_as_it_is() {
    for (body, field) in [
        (
            "mounts:\n  - path: /srv\n    uuid: 0e5c1d2b\n    label: scratch\n",
            "mounts.label",
        ),
        ("mounts:\n  - path: /srv\n", "mounts.path"),
        (
            "mounts:\n  - path: /srv\n    uuid: not-a-uuid\n",
            "mounts.uuid",
        ),
        (
            "mounts:\n  - path: /srv\n    label: \"my disk\"\n",
            "mounts.label",
        ),
        (
            "mounts:\n  - path: /srv\n    label: scratch\n    subvolume: /builds\n",
            "mounts.subvolume",
        ),
        (
            "mounts:\n  - path: srv\n    label: scratch\n",
            "mounts.path",
        ),
    ] {
        let refused = expect_invalid_body(body);
        assert_eq!(refused.field, field, "{body}");
    }
}

#[test]
fn a_mount_point_is_one_a_unit_can_say() {
    for body in [
        "mounts:\n  - path: \"/srv/50%\"\n    label: scratch\n",
        "mounts:\n  - path: \"/srv/a\\\\\"\n    label: scratch\n",
        "storage:\n  pools:\n    - name: data\n      disks: 1\n      enforce_integrity: false\n      \
         subvolumes:\n        - name: srv\n          path: \"/srv/50%\"\n",
    ] {
        let refused = expect_invalid_body(body);
        assert!(
            refused.problem.contains("cannot say"),
            "{body}: {}",
            refused.problem
        );
    }
}

#[test]
fn a_mount_point_and_a_label_are_short_enough_to_name_their_units_after() {
    // A unit is named after its path, every hyphen four characters of the 255
    // a file's name may have: 124 characters of path are a 279-character name,
    // which the build could not write. A label is named in its device's unit.
    let deep = format!("/srv{}", "/a-b-c-d-e-f".repeat(10));
    let hyphens = "a-".repeat(60);
    for (body, field) in [
        (
            format!("mounts:\n  - path: {deep}\n    label: scratch\n"),
            "mounts.path",
        ),
        (
            format!(
                "storage:\n  pools:\n    - name: data\n      disks: 1\n      \
                 enforce_integrity: false\n      subvolumes:\n        - name: srv\n          \
                 path: {deep}\n"
            ),
            "storage.pools.subvolumes.path",
        ),
        (
            format!("mounts:\n  - path: /srv/cache\n    label: {hyphens}x\n"),
            "mounts.label",
        ),
    ] {
        assert_eq!(expect_invalid_body(&body).field, field, "{body}");
    }
    // And one that fits is a mount like any other.
    let fits = format!("/srv{}", "/a-b-c".repeat(5));
    parse(
        "test.yaml",
        &with_preamble(&format!("mounts:\n  - path: {fits}\n    label: scratch\n")),
    )
    .expect("a mount whose unit can be named");
}

// --- sockets named in the configuration (Q-119) -------------------------

/// A network this machine joins, with whatever binding lines are given.
fn joined(binding: &str) -> String {
    format!("networks:\n  - name: lan\n    role: consumer\n    address: dhcp\n{binding}")
}

#[test]
fn a_network_names_its_socket_by_address_slot_or_bond() {
    for binding in [
        "    port: a4:bb:6d:00:1f:01\n    tagged: false\n",
        "    port: pci-0000:03:00.0\n    tagged: false\n",
    ] {
        parse("test.yaml", &with_preamble(&joined(binding)))
            .unwrap_or_else(|error| panic!("{binding}: {error}"));
    }
    let bonded = format!(
        "{}bonds:\n  - name: trunk\n    mode: active-backup\n    ports: [pci-0000:03:00.0, \
         pci-0000:03:00.1]\n",
        joined("    port: trunk\n    tagged: false\n")
    );
    let config = parse("test.yaml", &with_preamble(&bonded)).expect("a bond by its slots");
    assert_eq!(
        config.bonds[0].mode_or_default(),
        atomos_config::schema::bonds::Mode::ActiveBackup
    );
}

#[test]
fn a_port_and_whether_it_is_tagged_come_together() {
    for (binding, field, why) in [
        (
            "    tagged: false\n",
            "networks.tagged",
            "tagged on no port",
        ),
        (
            "    port: a4:bb:6d:00:1f:01\n",
            "networks.port",
            "without saying whether",
        ),
        (
            "    port: enp3s0\n    tagged: false\n",
            "networks.port",
            "not a socket, and no bond",
        ),
        (
            "    port: \"A4:BB:6D:00:1F:01\"\n    tagged: false\n",
            "networks.port",
            "not a socket",
        ),
        (
            "    port: pci-0000:03:20.0\n    tagged: false\n",
            "networks.port",
            "not a socket",
        ),
        (
            "    port: pci-0000:03:00.0\n    tagged: true\n",
            "networks.tagged",
            "no VLAN id",
        ),
    ] {
        let invalid = expect_invalid_body(&joined(binding));
        assert_eq!(invalid.field, field, "{binding}");
        assert!(
            invalid.problem.contains(why),
            "{binding}: {}",
            invalid.problem
        );
    }
}

#[test]
fn a_wlan_is_on_its_radio_and_carries_no_tag() {
    let wlan = |binding: &str| {
        format!(
            "networks:\n  - name: shop\n    role: consumer\n    address: dhcp\n{binding}    \
             wlan:\n      ssid: shop\n      passphrase: vault:wifi\ndrivers: [wifi]\nvault:\n  \
             unlock: passphrase\n"
        )
    };
    // A radio carries the one network, so its port says nothing of a tag --
    // and may say it is untagged, which is true.
    for binding in [
        "",
        "    port: a4:bb:6d:00:1f:01\n",
        "    port: pci-0000:03:00.0\n",
        "    port: a4:bb:6d:00:1f:01\n    tagged: false\n",
    ] {
        parse("test.yaml", &with_preamble(&wlan(binding)))
            .unwrap_or_else(|error| panic!("{binding:?}: {error}"));
    }
    for (binding, field, why) in [
        (
            "    port: a4:bb:6d:00:1f:01\n    tagged: true\n",
            "networks.tagged",
            "a WLAN tagged",
        ),
        ("    tagged: true\n", "networks.tagged", "a WLAN tagged"),
        ("    port: trunk\n", "networks.port", "not a radio's socket"),
        (
            "    port: wlp2s0\n",
            "networks.port",
            "not a radio's socket",
        ),
    ] {
        let invalid = expect_invalid_body(&wlan(binding));
        assert_eq!(invalid.field, field, "{binding}");
        assert!(
            invalid.problem.contains(why),
            "{binding}: {}",
            invalid.problem
        );
    }
}

#[test]
fn a_bond_is_named_once_and_bundles_sockets() {
    for (bonds, field, why) in [
        (
            "bonds:\n  - name: Trunk\n    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n",
            "bonds.name",
            "not a name",
        ),
        (
            "bonds:\n  - name: trunk\n    ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n  - \
             name: trunk\n    ports: [a4:bb:6d:00:1f:03, a4:bb:6d:00:1f:04]\n",
            "bonds.name",
            "declared twice",
        ),
        (
            "bonds:\n  - name: trunk\n    ports: [eth0, eth1]\n",
            "bonds.ports",
            "not a socket",
        ),
    ] {
        let invalid = expect_invalid_body(bonds);
        assert_eq!(invalid.field, field, "{bonds}");
        assert!(
            invalid.problem.contains(why),
            "{bonds}: {}",
            invalid.problem
        );
    }
    // A mode the settings file does not know is no mode.
    let error = parse(
        "test.yaml",
        &with_preamble("bonds:\n  - name: trunk\n    mode: roundrobin\n    ports: []\n"),
    )
    .expect_err("an unknown mode");
    assert!(matches!(error, Error::Parse { .. }), "{error}");
}

#[test]
fn a_vault_opens_one_of_three_ways_and_says_nothing_else() {
    for bad in [
        "vault:\n  unlock: hope\n",
        "vault:\n  unlock: tpm\n  pcrs: [7]\n",
    ] {
        let error = parse("t.yaml", &with_preamble(bad)).expect_err("refused");
        assert!(matches!(error, Error::Parse { .. }), "{bad}: {error}");
    }
}

// --- wireguard --------------------------------------------------------

/// An access to a network of the VPN's own, with `peers` in place of the
/// marker; everything else about it holds.
fn wireguard_peers(peers: &str) -> String {
    format!(
        "networks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    internet: exposed\n  \
         - name: vpn\n    role: provider\n    address: 10.99.0.1/24\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         users:\n  - name: nick\n\
         wireguard:\n  - network: vpn\n{peers}"
    )
}

/// One peer, with `field` set to `value`.
fn peer_with(field: &str, value: &str) -> String {
    let mut peer = vec![
        ("name", "sensor-hall"),
        ("address", "10.99.0.2"),
        ("key", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
    ];
    for entry in &mut peer {
        if entry.0 == field {
            entry.1 = value;
        }
    }
    let lines: Vec<String> = peer
        .iter()
        .map(|(field, value)| format!("{field}: {value:?}"))
        .collect();
    format!("    peers:\n      - {}\n", lines.join("\n        "))
}

#[test]
fn a_wireguard_peer_is_a_name_an_address_and_a_public_key_or_generate() {
    for (field, value, said) in [
        ("name", "Sensor Hall", "not a name"),
        ("name", "9phone", "not a name"),
        ("address", "10.99.0", "not an IPv4 address"),
        (
            "key",
            "c2VjcmV0",
            "neither a WireGuard public key nor `generate`",
        ),
        (
            "key",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "neither a WireGuard public key nor `generate`",
        ),
        (
            "key",
            "!!ECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "neither a WireGuard public key nor `generate`",
        ),
    ] {
        let refused = expect_invalid_body(&wireguard_peers(&peer_with(field, value)));
        assert_eq!(refused.field, format!("wireguard.peers.{field}"), "{value}");
        assert!(refused.problem.contains(said), "{value}: {refused:?}");
    }
    // And the two forms of a key it takes reach the rest of the checks: a
    // key the build makes gets as far as where the device's file says the
    // machine is reached (Q-158), and a written one as far as the vault its
    // server key is in.
    let generated = with_preamble(&wireguard_peers(&peer_with("key", "generate")))
        + "vault:\n  unlock: passphrase\n";
    match parse("test.yaml", &generated) {
        Err(Error::Contradiction(nowhere)) => {
            assert!(
                nowhere.problem.contains("nothing says where"),
                "{nowhere:?}"
            );
        }
        other => panic!("expected the file's endpoint to be asked for: {other:?}"),
    }
    let written = with_preamble(&wireguard_peers(&peer_with(
        "key",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    )));
    match parse("test.yaml", &written) {
        Err(Error::Contradiction(unsaid)) => {
            assert!(unsaid.problem.contains("vault"), "{unsaid:?}");
        }
        other => panic!("expected the vault to be asked for: {other:?}"),
    }
}

#[test]
fn a_wireguard_access_has_peers_a_port_and_each_peer_once() {
    let empty = expect_invalid_body(&wireguard_peers("    peers: []\n"));
    assert_eq!(empty.field, "wireguard.peers");
    let port = expect_invalid_body(&wireguard_peers(&format!(
        "    port: 0\n{}",
        peer_with("", "")
    )));
    assert_eq!(port.field, "wireguard.port");
    let twice = expect_invalid_body(&wireguard_peers(&format!(
        "{}      - name: sensor-hall\n        address: 10.99.0.3\n        \
         key: generate\n",
        peer_with("", "")
    )));
    assert!(twice.problem.contains("the same peer twice"), "{twice:?}");
    let doubled = with_preamble(&format!(
        "{}  - network: vpn\n{}",
        wireguard_peers(&peer_with("", "")),
        peer_with("address", "10.99.0.3")
    ));
    let doubled = match atomos_config::parse("test.yaml", &doubled) {
        Err(atomos_config::Error::Invalid(invalid)) => *invalid,
        other => panic!("expected the network twice to be refused: {other:?}"),
    };
    assert_eq!(doubled.field, "wireguard.network");
}

// --- dyndns (Q-135) -------------------------------------------------------

/// A gateway that keeps its domain with a dyndns2 provider: the public
/// network, the domain, the vault, and `block` as the dyndns block.
fn dyndns(block: &str) -> String {
    format!(
        "domain: office.example.com\nnetworks:\n  - name: uplink\n    role: consumer\n    \
         address: dhcp\n    internet: exposed\nvault:\n  unlock: passphrase\ndyndns:\n{block}"
    )
}

const DYNDNS2: &str = "  protocol: dyndns2\n  server: https://dyndns.example.net/nic/update\n  \
                       username: office\n  password: vault:dyndns\n";

const RFC2136: &str = "  protocol: rfc2136\n  server: ns1.example.net\n  \
                       key_name: office-update.example.net\n  key: vault:tsig\n";

#[test]
fn each_protocol_takes_its_own_credentials_and_not_the_other_s() {
    let missing = expect_invalid_body(&dyndns(&DYNDNS2.replace("  username: office\n", "")));
    assert_eq!(missing.field, "dyndns.username");
    assert!(missing.problem.contains("dyndns2 takes it"), "{missing:?}");
    let missing = expect_invalid_body(&dyndns(&RFC2136.replace("  key: vault:tsig\n", "")));
    assert_eq!(missing.field, "dyndns.key");
    let foreign = expect_invalid_body(&dyndns(&format!("{DYNDNS2}  key_name: x.example.net\n")));
    assert_eq!(foreign.field, "dyndns.key_name");
    assert!(foreign.problem.contains("no such field"), "{foreign:?}");
    let foreign = expect_invalid_body(&dyndns(&format!("{RFC2136}  username: office\n")));
    assert_eq!(foreign.field, "dyndns.username");
}

#[test]
fn a_dyndns_account_or_key_is_named_as_its_request_can_carry_it() {
    // A colon would end the name in HTTP's basic credentials, and a space
    // or nothing at all is no account; a key's name is a DNS name.
    let long = "o".repeat(256);
    for username in ["''", "'office:1'", "'the office'", long.as_str()] {
        let refused = expect_invalid_body(&dyndns(
            &DYNDNS2.replace("username: office", &format!("username: {username}")),
        ));
        assert_eq!(refused.field, "dyndns.username", "{username}");
        assert!(
            refused
                .problem
                .contains("not an account name HTTP can send"),
            "{username}: {}",
            refused.problem
        );
    }
    for key_name in ["'office update'", "office_update.example.net"] {
        let refused = expect_invalid_body(&dyndns(&RFC2136.replace(
            "key_name: office-update.example.net",
            &format!("key_name: {key_name}"),
        )));
        assert_eq!(refused.field, "dyndns.key_name", "{key_name}");
    }
    // The name as the server writes it, with its root's dot, is the name.
    parse(
        "test.yaml",
        &with_preamble(&dyndns(&RFC2136.replace(
            "key_name: office-update.example.net",
            "key_name: office-update.example.net.",
        ))),
    )
    .expect("a key name with its root's dot");
}

#[test]
fn a_dyndns2_server_is_an_https_url_with_nothing_the_service_writes() {
    for server in [
        "http://dyndns.example.net/nic/update",
        "https://office:secret@dyndns.example.net/nic/update",
        "https://dyndns.example.net/nic/update?hostname=x",
        "https:///nic/update",
        "https://dyndns.example.net:0/nic/update",
        "dyndns.example.net",
    ] {
        let refused = expect_invalid_body(&dyndns(
            &DYNDNS2.replace("https://dyndns.example.net/nic/update", server),
        ));
        assert_eq!(refused.field, "dyndns.server", "{server}");
    }
    // A port of its own after the host is the server's.
    parse(
        "test.yaml",
        &with_preamble(&dyndns(&DYNDNS2.replace(
            "https://dyndns.example.net/nic/update",
            "https://dyndns.example.net:8443/nic/update",
        ))),
    )
    .expect("a server on a port of its own");
}

#[test]
fn an_rfc2136_server_is_a_name_or_an_address_and_a_port_where_not_53() {
    for (server, fine) in [
        ("ns1.example.net", true),
        ("192.0.2.53", true),
        ("192.0.2.53:5353", true),
        ("ns1.example.net:0", false),
        ("ns1.example.net:dns", false),
        ("https://ns1.example.net", false),
    ] {
        let body = dyndns(&RFC2136.replace("ns1.example.net\n", &format!("{server}\n")));
        if fine {
            parse("test.yaml", &with_preamble(&body))
                .unwrap_or_else(|error| panic!("{server}: {error}"));
        } else {
            assert_eq!(
                expect_invalid_body(&body).field,
                "dyndns.server",
                "{server}"
            );
        }
    }
}

#[test]
fn a_dyndns_server_is_reached_at_its_host_its_port_and_its_path() {
    use atomos_config::schema::dyndns::{primary_at, url_at};
    let at = |host: &str, port, path: &str| Some((host.to_owned(), port, path.to_owned()));
    assert_eq!(
        url_at("https://DynDNS.example.net/nic/update"),
        at("dyndns.example.net", 443, "/nic/update")
    );
    assert_eq!(
        url_at("https://checkip.example.net:8443"),
        at("checkip.example.net", 8443, "/")
    );
    assert_eq!(
        url_at("https://checkip.example.net?format=text"),
        at("checkip.example.net", 443, "/?format=text")
    );
    for refused in [
        "http://dyndns.example.net/nic/update",
        "https://:443/nic/update",
        "https://dyndns.example.net:0/nic/update",
        "https://dyndns.example.net:https/",
    ] {
        assert_eq!(url_at(refused), None, "{refused}");
    }
    assert_eq!(
        primary_at("NS1.example.net"),
        Some(("ns1.example.net".to_owned(), 53))
    );
    assert_eq!(
        primary_at("192.0.2.53:5353"),
        Some(("192.0.2.53".to_owned(), 5353))
    );
    assert_eq!(primary_at("ns1.example.net:0"), None);
}

#[test]
fn every_asks_address_from_at_a_period_between_a_minute_and_a_day() {
    let alone = expect_invalid_body(&dyndns(&format!("{DYNDNS2}  every: 5min\n")));
    assert_eq!(alone.field, "dyndns.every");
    assert!(alone.problem.contains("nothing to ask"), "{alone:?}");
    let asked = format!("{DYNDNS2}  address_from: https://checkip.example.net\n");
    for unreadable in ["5", "5m"] {
        let said = expect_unreadable(&dyndns(&format!("{asked}  every: {unreadable}\n")));
        assert!(said.contains("a duration"), "{unreadable}: {said}");
    }
    for (every, fine) in [
        ("5min", true),
        ("1min", true),
        ("24h", true),
        ("1d", true),
        ("30s", false),
        ("25h", false),
    ] {
        let body = dyndns(&format!("{asked}  every: {every}\n"));
        if fine {
            parse("test.yaml", &with_preamble(&body))
                .unwrap_or_else(|error| panic!("{every}: {error}"));
        } else {
            assert_eq!(expect_invalid_body(&body).field, "dyndns.every", "{every}");
        }
    }
    let plain = expect_invalid_body(&dyndns(&format!(
        "{DYNDNS2}  address_from: http://checkip.example.net\n"
    )));
    assert_eq!(plain.field, "dyndns.address_from");
}

#[test]
fn a_dyndns_secret_is_a_vault_reference() {
    let written = expect_invalid_body(&dyndns(&DYNDNS2.replace("vault:dyndns", "hunter2")));
    assert_eq!(written.field, "dyndns.password");
    assert!(
        !format!("{written:?}").contains("hunter2"),
        "never repeated"
    );
}

#[test]
fn a_machine_is_reached_at_its_domain_else_at_its_fixed_public_address() {
    // Q-158: where a device's file says the machine is -- and nowhere, where
    // neither says, or there is no public network to be reached on.
    let reached = |source: &str| {
        parse("test.yaml", source)
            .expect("the fixture parses")
            .reached_at()
    };
    let uplink = "name: gw\nnetworks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
                  internet: exposed\n";
    assert_eq!(
        reached(&uplink.replace("name: gw\n", "name: gw\ndomain: office.example.com\n")),
        Some("office.example.com".to_owned())
    );
    assert_eq!(reached(uplink), None);
    assert_eq!(
        reached(
            &(uplink.replace(
                "address: dhcp",
                "address: 203.0.113.7/24\n    gateway: 203.0.113.1"
            ) + "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n")
        ),
        Some("203.0.113.7".to_owned())
    );
    assert_eq!(
        reached(&uplink.replace("    internet: exposed\n", "")),
        None
    );
}

// --- the operator's tests (Q-186, Q-254) ---------------------------------------

#[test]
fn every_kind_of_test_is_written_as_the_page_writes_it() {
    let tests = |block: &str| format!("tests:\n{block}");
    parse(
        "test.yaml",
        &with_preamble(&tests(
            "  - name: backup-made\n    file: /srv/backup/last\n    contains: ok\n\
             \x20 - name: telnet-gone\n    file: /usr/sbin/telnetd\n    not: true\n\
             \x20 - name: data\n    directory: /srv\n\
             \x20 - name: kept\n    mount: /srv\n\
             \x20 - name: wiki\n    unit: wiki.service\n\
             \x20 - name: sshd\n    process: sshd\n\
             \x20 - name: forwarding\n    sysctl: net.ipv4.ip_forward\n    value: \"1\"\n\
             \x20 - name: wireguard\n    kernel: wireguard\n\
             \x20 - name: ada\n    user: ada\n\
             \x20 - name: check\n    command: [/usr/lib/office/check, --quick]\n    timeout: 2min\n",
        )),
    )
    .expect("every kind, as the page writes it");
}

#[test]
fn a_time_limit_without_its_unit_is_no_time_limit() {
    for unreadable in ["5", "2m", "1h30min"] {
        let said = expect_unreadable(&format!(
            "tests:\n  - name: x\n    command: [/bin/true]\n    timeout: {unreadable}\n"
        ));
        assert!(said.contains("a duration"), "{unreadable}: {said}");
    }
}

#[test]
fn a_test_is_one_kind_and_what_that_kind_takes() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        ("  - name: nothing\n", "tests", "says no kind"),
        (
            "  - name: two\n    file: /a\n    directory: /b\n",
            "tests",
            "more than one kind",
        ),
        (
            "  - name: Bad_Name\n    file: /a\n",
            "tests.name",
            "not a name",
        ),
        (
            "  - name: same\n    file: /a\n  - name: same\n    file: /b\n",
            "tests.name",
            "twice",
        ),
        (
            "  - name: x\n    unit: a.service\n    contains: y\n",
            "tests.contains",
            "another kind",
        ),
        (
            "  - name: x\n    file: /a\n    value: \"1\"\n",
            "tests.value",
            "another kind",
        ),
        (
            "  - name: x\n    sysctl: net.ipv4.ip_forward\n",
            "tests.value",
            "no value",
        ),
        (
            "  - name: x\n    file: /a\n    timeout: 5s\n",
            "tests.timeout",
            "another kind",
        ),
        (
            "  - name: x\n    command: [/bin/true]\n    timeout: 11min\n",
            "tests.timeout",
            "time limit",
        ),
        ("  - name: x\n    file: srv/a\n", "tests.file", "not a path"),
        (
            "  - name: x\n    directory: /srv/../etc\n",
            "tests.directory",
            "not a path",
        ),
        ("  - name: x\n    unit: wiki\n", "tests.unit", "not a name"),
        (
            "  - name: x\n    process: a-name-of-sixteen\n",
            "tests.process",
            "not a name",
        ),
        (
            "  - name: x\n    sysctl: forwarding\n    value: \"1\"\n",
            "tests.sysctl",
            "not a name",
        ),
        (
            "  - name: x\n    kernel: wireguard.ko\n",
            "tests.kernel",
            "not a name",
        ),
        (
            "  - name: x\n    user: \"a b\"\n",
            "tests.user",
            "not a name",
        ),
    ] {
        let refused = expect_invalid_body(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

#[test]
fn a_test_from_outside_is_asked_from_somewhere_and_of_somewhere_else() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        (
            "  - name: x\n    port: tcp/22\n",
            "tests.from",
            "from nowhere",
        ),
        ("  - name: x\n    ping: wan\n", "tests.from", "from nowhere"),
        (
            "  - name: x\n    port: \"22\"\n    from: lan\n",
            "tests.port",
            "not a port",
        ),
        (
            "  - name: x\n    route: wan\n    port: https\n    from: lan\n",
            "tests.port",
            "not a port",
        ),
        (
            "  - name: x\n    route: lan\n    from: lan\n",
            "tests.route",
            "asked from itself",
        ),
        (
            "  - name: x\n    ping: lan\n    from: lan\n",
            "tests.ping",
            "asked from itself",
        ),
        (
            "  - name: x\n    port: tcp/22\n    ping: wan\n    from: lan\n",
            "tests",
            "more than one kind",
        ),
        (
            "  - name: x\n    file: /a\n    from: lan\n",
            "tests.from",
            "another kind",
        ),
        (
            "  - name: x\n    route: wan\n    network: lan\n    from: dmz\n",
            "tests.network",
            "another kind",
        ),
        (
            "  - name: x\n    port: tcp/22\n    from: lan\n    timeout: 5s\n",
            "tests.timeout",
            "another kind",
        ),
        (
            "  - name: x\n    resolves: wiki.example.org\n",
            "tests.from",
            "from nowhere",
        ),
        (
            "  - name: x\n    resolves: \"https://wiki.example.org/\"\n    from: lan\n",
            "tests.resolves",
            "not a name",
        ),
        (
            "  - name: x\n    resolves: -wiki.example.org\n    from: lan\n",
            "tests.resolves",
            "not a name",
        ),
        (
            "  - name: x\n    resolves: wiki.example.org\n    address: wiki\n    from: lan\n",
            "tests.address",
            "not an address",
        ),
        (
            "  - name: x\n    port: tcp/53\n    address: 192.0.2.1\n    from: lan\n",
            "tests.address",
            "another kind",
        ),
        (
            "  - name: x\n    file: /a\n    dnssec: true\n",
            "tests.dnssec",
            "another kind",
        ),
        (
            "  - name: x\n    resolves: bogus.example\n    dnssec: true\n    not: true\n    \
             from: lan\n",
            "tests.dnssec",
            "not to resolve",
        ),
    ] {
        let refused = expect_invalid_body(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

#[test]
fn a_page_is_asked_for_by_its_url_with_a_status_a_text_and_a_time() {
    let tests = |block: &str| format!("tests:\n{block}");
    // Every field of it holds on its own: what is refused is the file as a
    // whole, which declares neither network.
    let whole = parse(
        "test.yaml",
        &with_preamble(&tests(
            "  - name: up\n    http: https://wiki.example.org:8443/health?full\n    status: 204\n    \
             contains: ok\n    timeout: 30s\n    network: lan\n    from: dmz\n",
        )),
    );
    assert!(matches!(whole, Err(Error::Contradiction(_))), "{whole:?}");
    for (block, field, said) in [
        (
            "  - name: x\n    http: https://wiki.example.org/\n",
            "tests.from",
            "from nowhere",
        ),
        (
            "  - name: x\n    http: wiki.example.org/health\n    from: lan\n",
            "tests.http",
            "not a page",
        ),
        (
            "  - name: x\n    http: \"https://wiki.example.org/a page\"\n    from: lan\n",
            "tests.http",
            "not a page",
        ),
        (
            "  - name: x\n    http: http://wiki.example.org:0/\n    from: lan\n",
            "tests.http",
            "not a page",
        ),
        (
            "  - name: x\n    http: http://wiki.example.org/\n    status: 99\n    from: lan\n",
            "tests.status",
            "not a status",
        ),
        (
            "  - name: x\n    port: tcp/80\n    status: 200\n    from: lan\n",
            "tests.status",
            "another kind",
        ),
        (
            "  - name: x\n    port: tcp/80\n    contains: ok\n    from: lan\n",
            "tests.contains",
            "another kind",
        ),
    ] {
        let refused = expect_invalid_body(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

#[test]
fn a_certificate_the_time_and_an_address_are_asked_for_as_a_client_asks() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        (
            "  - name: x\n    tls: \"https://wiki.example.org\"\n    from: lan\n",
            "tests.tls",
            "not a site",
        ),
        (
            "  - name: x\n    tls: wiki.example.org:https\n    from: lan\n",
            "tests.tls",
            "not a site",
        ),
        ("  - name: x\n    ntp: lan\n", "tests.from", "from nowhere"),
        (
            "  - name: x\n    ntp: lan\n    network: lan\n    from: lan\n",
            "tests.network",
            "another kind",
        ),
        (
            "  - name: x\n    dhcp: some\n    from: lan\n",
            "tests.dhcp",
            "not where",
        ),
        (
            "  - name: x\n    dhcp: 192.168.10.200-192.168.10.100\n    from: lan\n",
            "tests.dhcp",
            "not where",
        ),
        (
            "  - name: x\n    dhcp: 192.168.10.0/33\n    from: lan\n",
            "tests.dhcp",
            "not where",
        ),
    ] {
        let refused = expect_invalid_body(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

#[test]
fn what_answers_what_speaks_tls_and_what_an_auditor_finds_are_asked_as_written() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        (
            "  - name: x\n    exposed: [tcp/443, 80]\n    from: lan\n",
            "tests.port",
            "not a port",
        ),
        (
            "  - name: x\n    exposed: []\n    from: lan\n    not: true\n",
            "tests.exposed",
            "no port, turned round",
        ),
        (
            "  - name: x\n    encrypted: udp/443\n    from: lan\n",
            "tests.encrypted",
            "TLS does not speak",
        ),
        (
            "  - name: x\n    audit: \"ssh://gw\"\n    from: lan\n",
            "tests.audit",
            "nothing an auditor",
        ),
        (
            "  - name: x\n    audit: gw.example.org:0\n    from: lan\n",
            "tests.audit",
            "nothing an auditor",
        ),
        (
            "  - name: x\n    audit: gw.example.org:ntske\n    from: lan\n",
            "tests.audit",
            "nothing an auditor",
        ),
        (
            "  - name: x\n    audit: ssh\n",
            "tests.from",
            "from nowhere",
        ),
    ] {
        let refused = expect_invalid_body(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
    // A TLS server on a port of its own, as `tls` names one.
    parse(
        "test.yaml",
        &with_preamble(&format!(
            "networks:\n  - name: lan\n    role: consumer\n    address: dhcp\n{}",
            tests("  - name: x\n    audit: gw.example.org:4460\n    from: lan\n")
        )),
    )
    .expect("an audit of the clock's key exchange");
}

// --- PostgreSQL (Q-141, Q-257) ---------------------------------------------

#[test]
fn a_database_is_named_as_postgresql_takes_a_name_and_once() {
    let block = |databases: &str| format!("postgres:\n  databases:\n{databases}");
    parse(
        "test.yaml",
        &with_preamble(&block("    - name: wiki\n    - name: shop-2\n")),
    )
    .expect("two databases, as the page writes them");
    // Fifty-eight letters: and `_owner` makes sixty-four, past the
    // sixty-three bytes PostgreSQL takes.
    let long = format!("    - name: {}\n", "w".repeat(58));
    for (databases, field, said) in [
        ("    []\n", "postgres.databases", "no database"),
        (
            "    - name: Wiki\n",
            "postgres.databases.name",
            "not a name",
        ),
        (
            "    - name: 2shop\n",
            "postgres.databases.name",
            "not a name",
        ),
        (long.as_str(), "postgres.databases.name", "not a name"),
        (
            "    - name: template1\n",
            "postgres.databases.name",
            "makes itself",
        ),
        (
            "    - name: wiki\n    - name: wiki\n",
            "postgres.databases.name",
            "twice",
        ),
    ] {
        let refused = expect_invalid_body(&block(databases));
        assert_eq!(refused.field, field, "{databases}");
        assert!(refused.problem.contains(said), "{databases}: {refused:?}");
    }
}

#[test]
fn postgresql_s_settings_are_what_a_database_can_work_with() {
    // Q-258: a size or a share of the machine's memory, a count of
    // connections at once, as a firewall group says it (Q-331), a duration
    // or no limit.
    let block = |settings: &str| format!("postgres:\n  databases:\n    - name: wiki\n{settings}");
    for settings in [
        "  memory: 512MiB\n  connections:\n    concurrent: 40\n  timeout: 30s\n  slow: 500ms\n",
        "  memory: 25%\n  timeout: unlimited\n  slow: unlimited\n",
        "  memory: 16MiB\n  connections: {concurrent: 10000}\n",
        "  memory: 80%\n  connections:\n    concurrent: 1\n",
    ] {
        parse("test.yaml", &with_preamble(&block(settings)))
            .unwrap_or_else(|error| panic!("{settings}: {error}"));
    }
    for (settings, field, said) in [
        ("  memory: 15MiB\n", "postgres.memory", "too little"),
        (
            "  memory: 81%\n",
            "postgres.memory",
            "room for anything else",
        ),
        (
            "  connections:\n    concurrent: 0\n",
            "postgres.connections.concurrent",
            "no connection",
        ),
        (
            "  connections:\n    concurrent: 10001\n",
            "postgres.connections.concurrent",
            "more than",
        ),
        // The former bare count is held to the same bounds, read as it is.
        (
            "  connections: 0\n",
            "postgres.connections.concurrent",
            "no connection",
        ),
    ] {
        let refused = expect_invalid_body(&block(settings));
        assert_eq!(refused.field, field, "{settings}");
        assert!(refused.problem.contains(said), "{settings}: {refused:?}");
    }
    // Not a size, not a share, not a count of connections, not a duration:
    // as each is written, said.
    for settings in [
        "  memory: 512MB\n",
        "  memory: half\n",
        "  connections: {}\n",
        "  connections:\n    concurrent: 40\n    new: 10/s\n",
        "  connections:\n    concurrent: many\n",
        "  connections: many\n",
        "  connections: -1\n",
        "  connections: 4294967296\n",
        "  timeout: 30\n",
        "  slow: 1h30min\n",
    ] {
        assert!(
            parse("test.yaml", &with_preamble(&block(settings))).is_err(),
            "{settings}"
        );
    }
}

#[test]
fn a_query_of_the_machine_s_postgresql_says_its_database() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        (
            "  - name: x\n    postgres: select true\n",
            "tests.database",
            "no database",
        ),
        (
            "  - name: x\n    file: /a\n    database: notes\n",
            "tests.database",
            "another kind",
        ),
        (
            "  - name: x\n    postgres: \"select\\u0000true\"\n    database: notes\n",
            "tests.postgres",
            "not a query",
        ),
    ] {
        let refused = expect_invalid_body(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

/// A network this machine runs, which a resolver is for.
const SERVING: &str = "networks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
                       address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    \
                       address: dhcp\n    internet: exposed\n";

#[test]
fn a_resolver_on_a_network_of_somebody_s_own_is_not_the_internet() {
    // RFC 1918's three, the carriers' shared space (RFC 6598) and link-local,
    // each to its edges, and the addresses just outside them.
    let only_the_internet = |resolver: &str| {
        let source = with_preamble(&format!(
            "{SERVING}dns:\n  upstream: [{resolver}, 9.9.9.9]\n"
        ));
        parse("test.yaml", &source)
            .expect("accepted")
            .dns
            .expect("a block")
            .value
            .asks_only_the_internet()
    };
    for private in [
        "10.0.0.1",
        "192.168.0.1",
        "169.254.1.1",
        "172.16.0.1",
        "172.31.255.254",
        "100.64.0.1",
        "100.127.255.254",
    ] {
        assert!(!only_the_internet(private), "{private}");
    }
    for public in [
        "149.112.112.112",
        "172.15.255.254",
        "172.32.0.1",
        "100.63.255.254",
        "100.128.0.1",
        "171.16.0.1",
        "101.64.0.1",
    ] {
        assert!(only_the_internet(public), "{public}");
    }
}

#[test]
fn answers_are_checked_unless_the_file_says_otherwise() {
    let validates = |block: &str| {
        let source = with_preamble(&format!(
            "{SERVING}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n{block}"
        ));
        parse("test.yaml", &source)
            .expect("accepted")
            .dns
            .expect("a block")
            .value
            .validates()
    };
    assert!(validates(""));
    assert!(validates("  dnssec: true\n"));
    assert!(!validates("  dnssec: false\n"));
}

#[test]
fn the_three_graphics_vendors_and_nothing_else_need_a_graphics_stack() {
    use atomos_config::schema::Driver;
    for (driver, graphics) in [
        (Driver::AmdGraphics, true),
        (Driver::IntelGraphics, true),
        (Driver::NvidiaGraphics, true),
        (Driver::Audio, false),
        (Driver::Wifi, false),
    ] {
        assert_eq!(driver.is_graphics(), graphics, "{driver:?}");
    }
}

#[test]
fn a_rate_that_is_no_text_says_what_a_rate_is() {
    let source = with_preamble(
        "networks:\n  - name: lan\n    role: provider\n    vlan: 10\n    address: \
         192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\nfirewall:\n  \
         routes:\n    - from: lan\n      to: wan\n      rate: [1, 2]\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
    );
    let said = parse("test.yaml", &source)
        .expect_err("refused")
        .to_string();
    assert!(said.contains("expected a rate"), "{said}");
}

/// The field a configuration is refused for, if it is refused at level one.
fn invalid_field(source: &str) -> Option<String> {
    match parse("test.yaml", source) {
        Err(Error::Invalid(invalid)) => Some(invalid.field),
        _ => None,
    }
}

#[test]
fn a_group_is_named_as_a_route_can_refer_to_it() {
    let group = |name: &str| {
        with_preamble(&format!(
            "{SERVING}firewall:\n  groups:\n    - name: \"{name}\"\n      network: lan\n      \
             clients:\n        - address: 192.168.10.50\n"
        ))
    };
    let field = Some("firewall.groups.name".to_owned());
    for refused in [
        "",
        "1abc",
        "Abc",
        "a_b",
        "a-",
        "a.b",
        "a b",
        &"a".repeat(64),
    ] {
        assert_eq!(invalid_field(&group(refused)), field, "{refused:?}");
    }
    for named in ["a", "a-1", "printers", &"a".repeat(63)] {
        assert_ne!(invalid_field(&group(named)), field, "{named:?}");
    }
}

#[test]
fn a_subdomain_is_one_dns_label() {
    let labelled = |label: &str| {
        with_preamble(&format!(
            "domain: example.com\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
             address: 192.168.10.1/24\n    subdomain: \"{label}\"\n"
        ))
    };
    let field = Some("networks.subdomain".to_owned());
    for refused in ["", "-lan", "lan-", "my_lan", "Lan", "a.b", &"a".repeat(64)] {
        assert_eq!(invalid_field(&labelled(refused)), field, "{refused:?}");
    }
    for label in ["lan", "my-lan", "l2", &"a".repeat(63)] {
        assert_ne!(invalid_field(&labelled(label)), field, "{label:?}");
    }
}

#[test]
fn a_network_s_own_and_broadcast_address_are_no_host_s_down_to_a_slash_30() {
    let addressed = |address: &str| {
        with_preamble(&format!(
            "networks:\n  - name: lan\n    role: provider\n    vlan: 10\n    address: {address}\n"
        ))
    };
    let field = Some("networks.address".to_owned());
    for refused in [
        "192.168.10.0/30",
        "192.168.10.3/30",
        "192.168.10.0/24",
        "192.168.10.255/24",
    ] {
        assert_eq!(invalid_field(&addressed(refused)), field, "{refused}");
    }
    // A /31 is two hosts and no broadcast (RFC 3021), a /32 one host.
    for host in [
        "192.168.10.1/30",
        "192.168.10.0/31",
        "192.168.10.1/31",
        "192.168.10.7/32",
    ] {
        assert_ne!(invalid_field(&addressed(host)), field, "{host}");
    }
}

// --- present, absent, empty ----------------------------------------------

#[test]
fn a_field_written_with_nothing_in_it_is_refused_by_its_path() {
    // The absent field with more letters: a reader cannot tell whether
    // something was meant to be there.
    for (body, field, line) in [
        ("packages: []\n", "packages", 2),
        ("dns:\n", "dns", 2),
        ("dns: ~\n", "dns", 2),
        ("system: {}\n", "system", 2),
        ("firewall:\n  routes: null\n", "firewall.routes", 3),
        (
            "users:\n  - name: nick\n    groups: []\n",
            "users.groups",
            4,
        ),
    ] {
        let invalid = expect_invalid_body(body);
        assert_eq!(invalid.field, field, "{body}");
        assert_eq!(invalid.location.line, line, "{body}");
        assert!(invalid.problem.contains("nothing in it"), "{body}");
    }
    // A list at its own depth is what a key holds, as YAML lets it be.
    parse("t.yaml", "name: t\npackages:\n- vim\n").expect("a list at the key's own depth");
}

#[test]
fn an_empty_list_that_says_something_of_its_own_is_kept() {
    // `exposed: []`: no port answers -- not the same as no test.
    parse(
        "t.yaml",
        "name: t\nnetworks:\n  - name: lan\n    role: consumer\n    address: dhcp\ntests:\n  - \
         name: nothing-open\n    exposed: []\n    from: lan\n",
    )
    .expect("an empty list that means something");
}
