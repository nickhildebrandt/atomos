// SPDX-License-Identifier: Apache-2.0

//! A kiosk: the address it shows, what it allows and denies, and the
//! program it runs.

use atomos_config::error::Error;
use atomos_config::read;

use super::{expect_invalid_body, expect_unreadable, with_preamble};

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
        read("test.yaml", &with_preamble(&kiosk(url)))
            .unwrap_or_else(|error| panic!("{url}: {}", atomos_journal::said(&error)));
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
        let config = read(
            "test.yaml",
            &with_preamble(&format!(
                "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
                 https://intranet.example.com/lobby\n{rest}"
            )),
        )
        .unwrap_or_else(|error| panic!("{rest}: {}", atomos_journal::said(&error)));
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
        read("test.yaml", &with_preamble(&kiosk(rest)))
            .unwrap_or_else(|error| panic!("{rest}: {}", atomos_journal::said(&error)));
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
    let config = read(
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
        let error = read("lobby.yaml", &kiosk(command)).expect_err("refused");
        let Error::Parse { message, .. } = &error else {
            panic!("{command}: {}", atomos_journal::said(&error));
        };
        assert!(message.contains(said), "{command}: {message}");
    }
}
