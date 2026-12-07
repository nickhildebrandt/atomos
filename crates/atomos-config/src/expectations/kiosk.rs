// SPDX-License-Identifier: Apache-2.0

//! The kiosk, claimed on the running machine (Q-109, Q-113).
//!
//! That it **runs**: the unit is up, which with Weston telling systemd itself
//! means the compositor has the screen. That it **shows the page, as the
//! account**: a Chromium runs as that account with the page's address -- the
//! process, not the unit file, because a unit that names a user and a page is
//! a unit and not a screen. And that it is **confined as described**: the
//! baseline as systemd reads it, with the three differences a browser is and
//! nothing else moved.
//!
//! What is on the screen, in which language and on which keyboard, is the
//! acceptance test's to see: it reads the guest's display, and a machine
//! cannot look at its own screen from inside.

use super::apps::BASELINE_AS_SYSTEMD_SHOWS;
use super::{Breaker, Check, Expectation, Level, Origin, Section, dropped_in, quoted};
use crate::schema::Config;
use crate::schema::kiosk::{Display, Kiosk, UNIT};

/// What a browser is, against the baseline, as systemd shows it: its scripts
/// compiled while it runs, `/proc` read beyond the processes, and the three
/// namespaces its sandbox is made of.
const A_BROWSER: &[(&str, &str)] = &[
    ("MemoryDenyWriteExecute", "no"),
    ("ProcSubset", "all"),
    ("RestrictNamespaces", "net pid user"),
];

/// That the kiosk runs, shows what it shows as its account, on what it is
/// shown on, after what it waits for, and is confined.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(kiosk) = &config.kiosk else {
        return Vec::new();
    };
    let kiosk = &kiosk.value;
    // A kiosk with no account is refused before anything is derived.
    let Some(user) = &kiosk.user else {
        return Vec::new();
    };
    let account = user.value.as_str();
    let as_whom = Origin::declared("kiosk.user", user.defined.line());
    let mut out = vec![Expectation {
        breaker: stopped(),
        id: "kiosk:running".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("kiosk"),
        check: Check::CommandOutputContains {
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=ActiveState".to_owned(),
                format!("{UNIT}.service"),
            ],
            needle: "ActiveState=active".to_owned(),
        },
    }];
    // A process of the account's, started as the program with what it shows:
    // looked for in /proc, the account by name and the program and the address
    // as words of its command line. Not by the process's name, which Chromium
    // changes to that of its main thread; and the words split at spaces as
    // well, because Chromium writes its command line back as one string. An
    // address holds no space (`kiosk.url` is checked for that).
    let (program, word, origin) = match (&kiosk.url, &kiosk.command) {
        (Some(url), _) => (
            "*/chromium".to_owned(),
            Some(url.value.clone()),
            Origin::declared("kiosk.url", url.defined.line()),
        ),
        (None, Some(command)) => (
            command.value.first().cloned().unwrap_or_default(),
            None,
            Origin::declared("kiosk.command", command.defined.line()),
        ),
        (None, None) => return out,
    };
    out.push(Expectation {
        breaker: stopped(),
        id: "kiosk:shows".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                showing(account, &program, word.as_deref()),
            ],
        },
    });
    out.push(Expectation {
        // Root, by its number, which no account's name is a part of.
        breaker: dropped_in(&format!("{UNIT}.service"), Section::Service, "User=0\n"),
        id: "kiosk:as".to_owned(),
        level: Level::Three,
        origin: as_whom.clone(),
        check: Check::CommandOutputContains {
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=User".to_owned(),
                format!("{UNIT}.service"),
            ],
            needle: format!("User={account}\n"),
        },
    });
    out.push(shown_on(kiosk, account, &program));
    if let Some(service) = &kiosk.app {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "kiosk:waits".to_owned(),
            level: Level::Two,
            origin: Origin::declared("kiosk.app", service.defined.line()),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "systemctl show --property=After --value {UNIT}.service | tr ' ' '\\n' \
                         | grep -qx {}",
                        quoted(&format!("{}.service", service.value))
                    ),
                ],
            },
        });
    }
    out.push(hardened(as_whom, kiosk.url.is_some()));
    out.push(kept_in_memory_of_its_own());
    out.push(what_it_may_open(
        kiosk.display_or_default() == crate::schema::kiosk::Display::Console,
    ));
    out
}

/// What the kiosk's processes can open, as they see it from their own mount
/// namespace, which they keep where they leave the unit's cgroup for
/// logind's scope (Q-154): no block device -- not the machine's disks --
/// and no memory of the machine's, and the console they show on. Broken by
/// giving it the machine's `/dev` back, for a moment; each restart forgets
/// the ones before it, which systemd would otherwise count against the
/// unit's starts and refuse the next.
fn what_it_may_open(text: bool) -> Expectation {
    let unit = format!("{UNIT}.service");
    let directory = format!("/run/systemd/system/{unit}.d");
    let seen = if text {
        "[ -c /dev/tty1 ]"
    } else {
        "[ -c /dev/tty1 ] && [ -d /dev/input ]"
    };
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {directory} && printf '[Service]\\nPrivateDevices=no\\n' > \
                 {directory}/atomos-broken.conf && systemctl daemon-reload && systemctl \
                 reset-failed {unit} && systemctl restart {unit}"
            ),
            mends: format!(
                "rm {directory}/atomos-broken.conf && systemctl daemon-reload && systemctl \
                 reset-failed {unit} && systemctl restart {unit}"
            ),
        },
        id: "kiosk:devices".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("kiosk"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "pid=$(systemctl show --property=MainPID --value {unit}) && [ \"$pid\" -gt 0 ] \
                     && nsenter --target \"$pid\" --mount sh -c '[ -z \"$(find /dev -type b)\" ] && \
                     [ ! -e /dev/mem ] && [ ! -e /dev/kmsg ] && {seen}'"
                ),
            ],
        },
    }
}

/// What the kiosk keeps -- the browser's profile and cache -- as the kernel
/// holds it: a file system in memory of its own, a tenth of the memory,
/// where on the writable layer it would be bounded by nothing but the layer
/// (Q-229). Broken by making it as large as the layer, for a moment.
fn kept_in_memory_of_its_own() -> Expectation {
    let state = "/var/lib/atomos-kiosk";
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mount -o remount,size=80% {state}"),
            mends: format!("mount -o remount,size=10% {state}"),
        },
        id: "kiosk:kept".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("kiosk"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "[ \"$(stat -f -c %T {state})\" = tmpfs ] && share=$(( $(stat -f -c '%b * %S' \
                     {state}) * 100 / $(awk '/^MemTotal:/ {{ print $2 * 1024 }}' /proc/meminfo) )) && \
                     [ \"$share\" -ge 9 ] && [ \"$share\" -le 10 ]"
                ),
            ],
        },
    }
}

/// The script that finds a process of `account`'s started as `program` -- a
/// `case` pattern, matched against the first word of its command line or the
/// second, for a program an interpreter runs -- and, when there is one, with
/// `word` among its words. Chromium writes its command line back as one
/// string, so for it the words are split at spaces as well as at NULs; an
/// application's are not, because a path may hold a space.
fn showing(account: &str, program: &str, word: Option<&str>) -> String {
    let browser = program.starts_with('*');
    let with = word.map_or_else(
        || "exit 0".to_owned(),
        |word| {
            format!(
                "printf '%s\\n' \"$words\" | grep -qxF -- {} && exit 0",
                quoted(word)
            )
        },
    );
    let pattern = if browser {
        program.to_owned()
    } else {
        quoted(program)
    };
    let split = if browser {
        "'\\0 ' '\\n\\n'"
    } else {
        "'\\0' '\\n'"
    };
    format!(
        "for process in /proc/[0-9]*; do \
         [ \"$(stat -c %U \"$process\" 2>/dev/null)\" = {} ] || continue; \
         words=$(tr {split} < \"$process/cmdline\" 2>/dev/null) || continue; \
         first=$(printf '%s\\n' \"$words\" | head -n 1); \
         second=$(printf '%s\\n' \"$words\" | sed -n 2p); \
         case \"$first\" in {pattern}) ;; *) case \"$second\" in {pattern}) ;; *) continue ;; \
         esac ;; esac; \
         {with}; \
         done; exit 1",
        quoted(account)
    )
}

/// What it is shown on: Weston, running as the account -- or the first
/// console, which the program has as its terminal.
fn shown_on(kiosk: &Kiosk, account: &str, program: &str) -> Expectation {
    let origin = kiosk.display.as_ref().map_or_else(
        || Origin::defaulted("kiosk.display"),
        |display| Origin::declared("kiosk.display", display.defined.line()),
    );
    let script = match kiosk.display_or_default() {
        Display::Weston => showing(account, "*/weston", None),
        Display::Console => {
            let pattern = quoted(program);
            format!(
                "for process in /proc/[0-9]*; do \
                 [ \"$(stat -c %U \"$process\" 2>/dev/null)\" = {} ] || continue; \
                 words=$(tr '\\0' '\\n' < \"$process/cmdline\" 2>/dev/null) || continue; \
                 first=$(printf '%s\\n' \"$words\" | head -n 1); \
                 second=$(printf '%s\\n' \"$words\" | sed -n 2p); \
                 case \"$first\" in {pattern}) ;; *) case \"$second\" in {pattern}) ;; \
                 *) continue ;; esac ;; esac; \
                 [ \"$(readlink \"$process/fd/0\")\" = /dev/tty1 ] && exit 0; \
                 done; exit 1",
                quoted(account)
            )
        }
    };
    Expectation {
        breaker: stopped(),
        id: "kiosk:display".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    }
}

/// The baseline as systemd reads the kiosk's unit -- with a browser's three
/// differences when it shows a page -- and every other property where it was.
fn hardened(origin: Origin, browser: bool) -> Expectation {
    let differences = if browser { A_BROWSER } else { &[] };
    let expected: Vec<String> = BASELINE_AS_SYSTEMD_SHOWS
        .iter()
        .map(|&(property, value)| {
            let value = differences
                .iter()
                .find(|(lifted, _)| *lifted == property)
                .map_or(value, |&(_, instead)| instead);
            format!("'{property}={value}'")
        })
        .collect();
    let properties: Vec<&str> = BASELINE_AS_SYSTEMD_SHOWS
        .iter()
        .map(|&(property, _)| property)
        .collect();
    // Sorted on both sides: systemd prints them in an order of its own.
    let script = format!(
        "[ \"$(systemctl show --property={} {UNIT}.service | sort)\" = \"$(printf '%s\\n' {} | \
         sort)\" ]",
        properties.join(","),
        expected.join(" ")
    );
    Expectation {
        breaker: dropped_in(
            &format!("{UNIT}.service"),
            Section::Service,
            "ProtectKernelTunables=no\n",
        ),
        id: "kiosk:hardened".to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    }
}

/// The kiosk stopped, and started again: nothing shown, by nobody.
fn stopped() -> Breaker {
    Breaker::Commands {
        breaks: format!("systemctl stop {UNIT}.service"),
        mends: format!("systemctl start {UNIT}.service"),
    }
}

#[cfg(test)]
mod tests {
    use super::derive;
    use crate::schema::Config;

    #[test]
    fn a_kiosk_with_no_account_or_nothing_to_show_claims_no_more_than_it_has() {
        // Read as written, before the file's checks refuse either.
        let read = |kiosk: &str| -> Vec<String> {
            let config: Config = serde_saphyr::from_str(&format!("name: lobby\nkiosk:\n{kiosk}"))
                .expect("a configuration");
            derive(&config).into_iter().map(|claim| claim.id).collect()
        };
        assert_eq!(
            read("  url: https://intranet.example.com/\n"),
            Vec::<String>::new()
        );
        assert_eq!(read("  user: kiosk\n"), ["kiosk:running"]);
    }
}
