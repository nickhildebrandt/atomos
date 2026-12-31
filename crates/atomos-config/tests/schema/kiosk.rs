// SPDX-License-Identifier: Apache-2.0

//! A kiosk: the address it shows, what it allows and denies, and the
//! program it runs.

use atomos_config::error::Error;
use atomos_config::schema::registry::File;

use super::expect_unreadable;
use crate::common::addresses::url_paths_of;
use crate::common::projects::alone;
use crate::common::refusals::expect_invalid;

/// A kiosk that shows the page at `url`, written as YAML writes it, run as
/// a service account.
fn showing(url: &str) -> String {
    format!("users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: {url}\n")
}

#[test]
fn a_kiosk_shows_an_absolute_web_address_written_as_one() {
    // The page's field, as the registry finds it: the kiosk's one URL.
    let [page] = url_paths_of(File::Image, "Kiosk", false)
        .try_into()
        .expect("the kiosk's one URL field");
    for url in [
        "https://intranet.example.com/lobby",
        "http://10.0.2.2:8080/page.html?screen=1#top",
        "'https://example.com/a%20b'",
        // An empty port is none: the scheme's own (RFC 3986 section 3.2.3).
        "'https://intranet.example.com:/lobby'",
        "'http://[fd00::2]:8080/lobby'",
    ] {
        alone(&showing(url))
            .unwrap_or_else(|error| panic!("{url}: {}", atomos_error::said(&error)));
    }
    for (url, why) in [
        ("file:///srv/page.html", "not an http or https address"),
        ("intranet.example.com", "not an http or https address"),
        ("https:///lobby", "no host"),
        ("'https://intranet.example.com:abc/'", "not a port"),
        ("'https://intranet.example.com:443:80/'", "not a port"),
        ("'https://intranet.example.com:65536/'", "not a port"),
        ("'https://intranet.example.com:0/'", "not a port"),
    ] {
        let invalid = expect_invalid(&showing(url));
        assert_eq!(invalid.field, page);
        assert!(invalid.problem.contains(why), "{url}: {}", invalid.problem);
    }
    // What the one reader refuses: the problem in the field's words, and
    // `found:` the fault at its byte, quoting no text of the address.
    for (url, why, found) in [
        (
            "'https://example.com/a b'",
            "a character an address does not hold as it is",
            "the path holds the byte 0x20, a byte it does not take, at byte 21",
        ),
        (
            "'https://example.com/caf\u{e9}'",
            "a character an address does not hold as it is",
            "the path holds the byte 0xC3, a byte it does not take, at byte 23",
        ),
        (
            "'https://example.com/\"x\"'",
            "a character an address does not hold as it is",
            "the path holds `\"`, a byte it does not take, at byte 20",
        ),
        (
            "'https://[fd00::2/lobby'",
            "not an address as RFC 3986 writes one",
            "the IPv6 literal has no closing `]`, at byte 16",
        ),
        (
            "'https://kiosk:s3cret#pw@intranet.example.com/lobby'",
            "not a port",
            "the port is no number from 0 to 65535, at byte 14 (the address holds an `@` after \
             it)",
        ),
    ] {
        let invalid = expect_invalid(&showing(url));
        assert_eq!(invalid.field, page);
        assert_eq!(
            (invalid.problem.as_str(), invalid.found.as_str()),
            (why, found),
            "{url}"
        );
    }
}

/// Technique: partition over the user information an address can hold --
/// a user name, a user name and a password, a password alone, an `@` with
/// nothing before it, one the reader refuses -- against addresses with
/// none, a port, a query and a fragment among them. Oracle: specification,
/// RFC 3986 section 3.2.1 and D-20261224-1424-2: every one is an error at
/// the address's line, its user name and password said by what they are,
/// never by a character of them.
#[test]
fn a_kiosk_s_address_holds_no_user_name_or_password() {
    for url in ["https://h/", "'https://h:8443/x?y#z'"] {
        alone(&showing(url))
            .unwrap_or_else(|error| panic!("{url}: {}", atomos_error::said(&error)));
    }
    let written = "a user name or a password in the address";
    let nothing = "an `@` before the host, where a user name or a password would stand";
    for (url, problem, found) in [
        (
            "https://olaf@h/",
            written,
            Some("a user name before its host (not shown)"),
        ),
        // An empty password is none.
        (
            "'https://olaf:@h/'",
            written,
            Some("a user name before its host (not shown)"),
        ),
        (
            "'https://olaf:Wq7xZ@h/'",
            written,
            Some("a user name and a password before its host (not shown)"),
        ),
        (
            "'https://:Wq7xZ@h/'",
            written,
            Some("a user name left empty and a password before its host (not shown)"),
        ),
        (
            "https://@h/",
            nothing,
            Some("an `@` and no user name or password before it"),
        ),
        (
            "'https://:@h/'",
            nothing,
            Some("an `@` and no user name or password before it"),
        ),
        // What the reader refuses in it -- a byte, an escape -- is said as
        // a user name or a password all the same.
        ("'https://olaf:Wq7 xZ@h/'", written, None),
        // A password holding an `@`: the user information ends at the
        // last one, as a browser ends it.
        ("'https://olaf:Wq7@xZ@h/'", written, None),
        ("'https://olaf:Wq7xZ%zz@h/'", written, None),
        // A port 0 the reader takes and the check refuses after it: the
        // user information is said first.
        (
            "'https://olaf:Wq7xZ@h:0/'",
            written,
            Some("a user name and a password before its host (not shown)"),
        ),
    ] {
        let source = showing(url);
        let invalid = expect_invalid(&source);
        let line = source
            .lines()
            .position(|line| line.starts_with("  url:"))
            .expect("the address's line");
        assert_eq!(
            (
                invalid.field.as_str(),
                usize::try_from(invalid.location.line).expect("a line")
            ),
            ("kiosk.url", line + 1),
            "{url}"
        );
        assert_eq!(invalid.problem, problem, "{url}");
        // What the reader refuses in the user information is said as
        // atomos-uri says a refusal, by its part and byte alone.
        let found = found.map_or_else(
            || atomos_uri::Written::read(url.trim_matches('\'')).to_string(),
            |found| format!("an address with {found}"),
        );
        assert_eq!(invalid.found, found, "{url}");
        assert!(
            invalid
                .remedy
                .contains("until the vault can name a page's credentials"),
            "{url}: {}",
            invalid.remedy
        );
        let said = atomos_error::said(&Error::Invalid(Box::new(invalid)));
        for secret in ["olaf", "Wq7"] {
            assert!(!said.contains(secret), "{url}: {said}");
        }
    }
}

#[test]
fn the_entry_that_says_most_about_an_address_decides_it_and_a_tie_denies() {
    use atomos_config::schema::kiosk::Rules;
    let rules = |rest: &str| {
        let config = alone(&format!(
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
             https://intranet.example.com/lobby\n{rest}"
        ))
        .unwrap_or_else(|error| panic!("{rest}: {}", atomos_error::said(&error)));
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
        assert_eq!(
            listed.allows(&atomos_uri::Written::read(address)),
            allowed,
            "{address}"
        );
    }
    // Two entries that say as much: denied.
    let tied = rules("  allow: [https://tie.example.com]\n  deny: [https://tie.example.com/]\n");
    assert!(!tied.allows(&atomos_uri::Written::read("https://tie.example.com/page")));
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
        "  command: [/usr/bin/foot, --fullscreen]\n  display: graphical\n",
        "  command: [/usr/bin/htop]\n  display: text\n",
    ] {
        alone(&kiosk(rest))
            .unwrap_or_else(|error| panic!("{rest}: {}", atomos_error::said(&error)));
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
        // Judged as the page's own address is.
        (
            "  url: https://a.example.com\n  deny: ['https://ada@a.example.com']\n",
            "kiosk.deny",
            "a user name or a password in the address",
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
        let invalid = expect_invalid(&kiosk(rest));
        assert_eq!(invalid.field, field, "{rest}");
        assert!(invalid.problem.contains(why), "{rest}: {}", invalid.problem);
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
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
             command: {command}\n  display: text\n"
        )
    };
    // A shell's characters are words like any other: no shell reads them.
    let config =
        alone(&kiosk(r#"[/usr/bin/echo, "two words", "|", it\s]"#)).expect("a list of words");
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
        let error = alone(&kiosk(command)).expect_err("refused");
        let Error::Parse { message, .. } = &error else {
            panic!("{command}: {}", atomos_error::said(&error));
        };
        assert!(message.contains(said), "{command}: {message}");
    }
}

#[test]
fn an_administrator_s_key_is_two_modifiers_or_more_and_a_function_key_written_one_way() {
    use atomos_config::schema::kiosk::AdministratorKey;
    let kiosk = |key: &str| {
        format!(
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  command: \
             [/usr/bin/foot]\n  display: graphical\n  administrator_key: {key}\n"
        )
    };
    for (written, modifiers, function) in [
        ("Ctrl+Alt+F12", &["Ctrl", "Alt"][..], 12),
        (
            "Ctrl+Alt+Shift+Super+F1",
            &["Ctrl", "Alt", "Shift", "Super"][..],
            1,
        ),
        ("Alt+Super+F7", &["Alt", "Super"][..], 7),
    ] {
        let config = alone(&kiosk(written))
            .unwrap_or_else(|error| panic!("{written}: {}", atomos_error::said(&error)));
        let AdministratorKey(chord) = config
            .kiosk
            .expect("a kiosk")
            .value
            .administrator_key
            .expect("a key")
            .value;
        assert_eq!(chord.to_string(), written);
        assert_eq!(chord.modifiers().collect::<Vec<_>>(), modifiers);
        assert!(
            chord.to_string().ends_with(&format!("+F{function}")),
            "{written}"
        );
    }
    // One modifier, none, a letter, a key past F12, another order, a
    // modifier twice, a name of another spelling, a leading zero.
    for written in [
        "Ctrl+F12",
        "F12",
        "Ctrl+Alt+K",
        "Ctrl+Alt+F13",
        "Ctrl+Alt+F0",
        "Ctrl+Alt+F012",
        "Alt+Ctrl+F12",
        "Ctrl+Ctrl+F12",
        "Control+Alt+F12",
        "ctrl+alt+f12",
        "Ctrl+Alt+",
        "Ctrl++F12",
    ] {
        let said = expect_unreadable(&kiosk(&format!("'{written}'")));
        assert!(
            said.contains("expected a key chord: two or more of Ctrl, Alt, Shift and Super"),
            "{written}: {said}"
        );
    }
}

#[test]
fn a_screen_is_lit_for_a_second_to_a_day_before_it_blanks() {
    let kiosk = |lit: &str| {
        format!(
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  command: \
             [/usr/bin/foot]\n  display: graphical\n  blank_after: {lit}\n"
        )
    };
    for (lit, seconds) in [("1s", 1), ("10min", 600), ("24h", 86_400), ("1500ms", 2)] {
        let config = alone(&kiosk(lit))
            .unwrap_or_else(|error| panic!("{lit}: {}", atomos_error::said(&error)));
        let blank = config
            .kiosk
            .expect("a kiosk")
            .value
            .blank_after
            .expect("lit");
        assert_eq!(blank.value.seconds(), seconds, "{lit}");
    }
    // No time at all is no duration: the reader refuses it before the bounds.
    let said = expect_unreadable(&kiosk("0s"));
    assert!(said.contains("expected a duration"), "{said}");
    for lit in ["999ms", "25h", "2d"] {
        let invalid = expect_invalid(&kiosk(lit));
        assert_eq!(invalid.field, "kiosk.blank_after");
        assert!(
            invalid
                .problem
                .contains("less than a second or for more than a day"),
            "{lit}: {}",
            invalid.problem
        );
    }
}
