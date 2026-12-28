// SPDX-License-Identifier: Apache-2.0

//! The kiosk, claimed on the running machine (Q-109, Q-113).
//!
//! That it **runs**: the unit is up, which with the compositor telling
//! systemd itself means it has the screen. That it **shows the page, as the
//! account**: a Chromium runs as that account with the page's address -- the
//! process, not the unit file, because a unit that names a user and a page is
//! a unit and not a screen -- and on a graphical display in the program's own
//! unit, never the compositor's. And that it is **confined as described**:
//! the baseline as systemd reads each unit, with the three differences a
//! browser is in the program's and nothing else moved.
//!
//! What is on the screen, in which language and on which keyboard, is the
//! acceptance test's to see: it reads the guest's display, and a machine
//! cannot look at its own screen from inside.

use super::hardening::BASELINE_AS_SYSTEMD_SHOWS;
use super::{
    Breaker, Check, Expectation, Level, Origin, Section, dropped_in, dropped_in_sections, quoted,
};
use crate::schema::Config;
use crate::schema::kiosk::{Display, Kiosk, PROGRAM_UNIT, SCREEN_ACCOUNT, STATE, UNIT, WATCHDOG};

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
    let user = &kiosk.user;
    let account = user.value.as_str();
    let as_whom = Origin::declared("kiosk.user", user.defined.line());
    let graphical = kiosk.shown_on() == Display::Graphical;
    // The units the kiosk runs in, each with its account: the program's
    // alone on the console; on a graphical display the compositor's, as an
    // account of its own, and the program's beside it as the block's.
    let units: Vec<(String, &str)> = if graphical {
        vec![
            (format!("{UNIT}.service"), SCREEN_ACCOUNT),
            (format!("{PROGRAM_UNIT}.service"), account),
        ]
    } else {
        vec![(format!("{UNIT}.service"), account)]
    };
    // Where the compositor runs: as its own account on a graphical display.
    let screen = if graphical { SCREEN_ACCOUNT } else { account };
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
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                units
                    .iter()
                    .map(|(unit, user)| {
                        format!(
                            "[ \"$(systemctl show --property=User --value {unit})\" = {} ]",
                            quoted(user)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" && "),
            ],
        },
    });
    out.push(shown_on(kiosk, screen, &program));
    if graphical {
        out.push(apart(kiosk, account));
        out.push(watched());
        // On a graphical display its unit starts the compositor.
        out.push(super::desktop::compositor_as_shipped(
            &format!("{UNIT}.service"),
            "kiosk",
            Origin::defaulted("kiosk"),
        ));
    }
    out.extend(handed_to_the_compositor(kiosk));
    out.push(hardened(as_whom, kiosk.url.is_some(), graphical));
    out.push(kept_in_memory_of_its_own());
    // The render node of a card the machine's hardware names, the one device
    // the program's unit is granted.
    let card = crate::schema::hardware::chosen(&config.hardware)
        .into_iter()
        .any(crate::schema::hardware::Hardware::is_graphics);
    out.push(what_it_may_open(graphical, card));
    out.extend(graphical.then(cards_refused));
    out
}

/// What the compositor is handed of its screen, where the block says it:
/// the chord that leads an administrator out, and how long the screen is
/// lit -- each claimed on the compositor's own command line, as it reads
/// them.
fn handed_to_the_compositor(kiosk: &Kiosk) -> Vec<Expectation> {
    let handed = [
        kiosk.administrator_key.as_ref().map(|key| {
            (
                "kiosk:administrator-key",
                "--administrator-key",
                key.value.to_string(),
                Origin::declared("kiosk.administrator_key", key.defined.line()),
            )
        }),
        kiosk.blank_after.as_ref().map(|lit| {
            (
                "kiosk:blank-after",
                "--blank-after",
                lit.value.seconds().to_string(),
                Origin::declared("kiosk.blank_after", lit.defined.line()),
            )
        }),
    ];
    handed
        .into_iter()
        .flatten()
        .map(|(id, option, value, origin)| Expectation {
            breaker: stopped(),
            id: id.to_owned(),
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    compositor_handed(SCREEN_ACCOUNT, option, &value),
                ],
            },
        })
        .collect()
}

/// What, run with the compositor's credentials in its mount namespace,
/// holds where every graphics card's primary node there -- one at least --
/// is refused to it for want of permission.
const CARDS_REFUSED: &str = "set -- /dev/dri/card*; [ -c \"$1\" ] && for card; do \
     case \"$( (: 3<>\"$card\") 2>&1 )\" in *\"Permission denied\"*) ;; *) exit 1 ;; esac; \
     done";

/// The running compositor's credentials, as the kernel holds them for the
/// kiosk unit's main process `$pid` (`/proc/$pid/status`): its user, its
/// group and every supplementary group it was started with, set as
/// `setpriv`'s arguments (`$@`) -- what a drop-in's `SupplementaryGroups=`
/// adds among them, which the account's own groups in `/etc/group` do not
/// say.
const ITS_CREDENTIALS: &str = "uid=$(awk '/^Uid:/ { print $2 }' /proc/$pid/status) && \
     gid=$(awk '/^Gid:/ { print $2 }' /proc/$pid/status) && \
     groups=$(awk '/^Groups:/ { $1 = \"\"; print }' /proc/$pid/status | xargs | tr ' ' ',') && \
     if [ -n \"$groups\" ]; then set -- --groups=\"$groups\"; else set -- --clear-groups; fi";

/// That a drawing kiosk's compositor, as it runs -- its user, group and
/// supplementary groups read from the kernel -- is refused every graphics
/// card's primary node in its own mount namespace, where they are bound so
/// that Mesa names the handed card's driver by them: it holds only the card
/// logind hands it (decision 0293, rule 1). Broken by a drop-in that adds
/// the `video` group, which owns the cards, to the compositor's unit, and a
/// restart; each restart forgets the ones before it.
fn cards_refused() -> Expectation {
    let unit = format!("{UNIT}.service");
    let restarted = format!("systemctl restart {unit}");
    Expectation {
        breaker: dropped_in_sections(
            &unit,
            &[(Section::Service, "SupplementaryGroups=video\n")],
            Some((&restarted, &restarted)),
        ),
        id: "kiosk:cards".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("kiosk"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "pid=$(systemctl show --property=MainPID --value {unit}) && \
                     [ \"$pid\" -gt 0 ] && {ITS_CREDENTIALS} && nsenter --target \"$pid\" \
                     --mount setpriv --reuid=\"$uid\" --regid=\"$gid\" \"$@\" sh -c {}",
                    quoted(CARDS_REFUSED)
                ),
            ],
        },
    }
}

/// What the kiosk's processes can open, as they see it from their own mount
/// namespace, which they keep where they leave the unit's cgroup for
/// logind's scope (Q-154): no block device -- not the machine's disks --
/// and no memory of the machine's. A text session has the console it is on;
/// on a graphical display there is no console either, which its holder holds
/// (decision 0293, rule 2), and no keyboard or mouse, which logind hands the
/// compositor and takes back (its cards: [`cards_refused`]). The program's
/// unit beside it keeps its control group, whose closed policy grants it
/// the render node of a card the hardware names and nothing else. Broken, for a moment, by
/// binding the console into a graphical session's `/dev`, and by giving a
/// text session's unit the machine's `/dev` back; each restart forgets the
/// ones before it, which systemd would otherwise count against the unit's
/// starts and refuse the next.
fn what_it_may_open(graphical: bool, card: bool) -> Expectation {
    let unit = format!("{UNIT}.service");
    let seen = |also: &str| {
        format!(
            "pid=$(systemctl show --property=MainPID --value {unit}) && [ \"$pid\" -gt 0 ] \
             && nsenter --target \"$pid\" --mount sh -c '[ -z \"$(find /dev -type b)\" ] && \
             [ ! -e /dev/mem ] && [ ! -e /dev/kmsg ] && {also}'"
        )
    };
    // A compositor's seat is logind's to hand over: no input device in its
    // `/dev`.
    // The program's grants as systemd reads them, each a path and its
    // rights, sorted: exactly what the baseline implies -- the clock's,
    // read-only, for `ProtectClock=` -- and the render node where a card is
    // named; nothing else.
    let script = if graphical {
        let program = format!("{PROGRAM_UNIT}.service");
        let granted = if card {
            "/dev/dri/renderD128 rw;char-rtc r"
        } else {
            "char-rtc r"
        };
        // Sorted by bytes, whatever the locale.
        let pairs = "awk '{ for (i = 1; i < NF; i += 2) print $i \" \" $(i + 1) }' \
                     | LC_ALL=C sort | paste -sd ';'";
        format!(
            "{} && [ \"$(systemctl show --property=DevicePolicy --value {program})\" = \
             closed ] && [ \"$(systemctl show --property=DeviceAllow --value {program} | \
             {pairs})\" = '{granted}' ]",
            seen("[ ! -e /dev/tty1 ] && [ ! -e /dev/input ]"),
        )
    } else {
        seen("[ -c /dev/tty1 ]")
    };
    let restarted = format!("systemctl restart {unit}");
    let broken = if graphical {
        "BindPaths=/dev/tty1\n"
    } else {
        "PrivateDevices=no\n"
    };
    Expectation {
        breaker: dropped_in_sections(
            &unit,
            &[(Section::Service, broken)],
            Some((&restarted, &restarted)),
        ),
        id: "kiosk:devices".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("kiosk"),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    }
}

/// What the kiosk keeps -- the browser's profile and cache -- as the kernel
/// holds it: a file system in memory of its own, a tenth of the memory,
/// where on the writable layer it would be bounded by nothing but the layer
/// (Q-229). Broken by making it as large as the layer, for a moment.
fn kept_in_memory_of_its_own() -> Expectation {
    let state = format!("/var/lib/{STATE}");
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

/// The script that finds the account's compositor, in its kiosk profile,
/// handed `value` right after `option` on its command line.
fn compositor_handed(account: &str, option: &str, value: &str) -> String {
    format!(
        "for process in /proc/[0-9]*; do \
         [ \"$(stat -c %U \"$process\" 2>/dev/null)\" = {} ] || continue; \
         words=$(tr '\\0' '\\n' < \"$process/cmdline\" 2>/dev/null) || continue; \
         case \"$(printf '%s\\n' \"$words\" | head -n 1)\" in */atomos-compositor) ;; \
         *) continue ;; esac; \
         [ \"$(printf '%s\\n' \"$words\" | grep -A1 -xF -- {} | sed -n 2p)\" = {} ] && exit 0; \
         done; exit 1",
        quoted(account),
        quoted(option),
        quoted(value)
    )
}

/// What it is shown on: the atomos Desktop's compositor, running as
/// `account` -- its own -- in its kiosk profile, or the first console, which
/// the program, as `account`, has as its terminal.
fn shown_on(kiosk: &Kiosk, account: &str, program: &str) -> Expectation {
    let origin = kiosk.display.as_ref().map_or_else(
        || Origin::defaulted("kiosk.display"),
        |display| Origin::declared("kiosk.display", display.defined.line()),
    );
    let script = match kiosk.shown_on() {
        Display::Graphical => showing(account, "*/atomos-compositor", Some("--kiosk")),
        Display::Text => {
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

/// That a graphical kiosk's program runs apart from its compositor: the main
/// process of a unit of its own, as the account, started by the service
/// manager and not by the compositor, which starts nothing (CONTRIBUTING
/// §3); the first of a PID namespace of its own, where no process of the
/// compositor's has a number; and in the compositor's account's group, its
/// way to the socket. Broken by stopping the program's unit.
fn apart(kiosk: &Kiosk, account: &str) -> Expectation {
    let origin = kiosk.display.as_ref().map_or_else(
        || Origin::defaulted("kiosk.display"),
        |display| Origin::declared("kiosk.display", display.defined.line()),
    );
    let unit = format!("{PROGRAM_UNIT}.service");
    Expectation {
        breaker: super::stopped(unit.clone()),
        id: "kiosk:apart".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "pid=$(systemctl show --property=MainPID --value {unit}) && \
                     [ \"$pid\" -gt 0 ] && [ \"$(stat -c %U /proc/$pid)\" = {} ] && \
                     [ \"$(awk '/^PPid:/ {{ print $2 }}' /proc/$pid/status)\" = 1 ] && \
                     [ \"$(readlink /proc/$pid/ns/pid)\" != \"$(readlink /proc/1/ns/pid)\" ] && \
                     [ \"$(awk '/^NSpid:/ {{ print $NF }}' /proc/$pid/status)\" = 1 ] && \
                     gid=$(awk -F: -v name={} '$1 == name {{ print $3 }}' /etc/group) && \
                     [ -n \"$gid\" ] && awk -v gid=\"$gid\" '/^Groups:/ {{ for (i = 2; i <= NF; \
                     i++) if ($i == gid) found = 1 }} END {{ exit !found }}' /proc/$pid/status",
                    quoted(account),
                    quoted(SCREEN_ACCOUNT)
                ),
            ],
        },
    }
}

/// That a graphical kiosk's compositor is watched: systemd kills it and
/// starts it again once its loop has said nothing for [`WATCHDOG`] --
/// stopped by a signal, or caught in a loop -- rather than leaving the screen
/// frozen. Broken by a drop-in that turns the watchdog off.
fn watched() -> Expectation {
    Expectation {
        breaker: dropped_in(
            &format!("{UNIT}.service"),
            Section::Service,
            "WatchdogSec=0\n",
        ),
        id: "kiosk:watched".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("kiosk"),
        check: Check::CommandOutputContains {
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=WatchdogUSec".to_owned(),
                format!("{UNIT}.service"),
            ],
            needle: format!("WatchdogUSec={WATCHDOG}"),
        },
    }
}

/// The baseline as systemd reads the kiosk's units -- the program's with a
/// browser's three differences when it shows a page -- and every other
/// property where it was.
fn hardened(origin: Origin, browser: bool, graphical: bool) -> Expectation {
    let properties: Vec<&str> = BASELINE_AS_SYSTEMD_SHOWS
        .iter()
        .map(|&(property, _)| property)
        .collect();
    // Sorted on both sides: systemd prints them in an order of its own.
    let as_shown = |unit: &str, differences: &[(&str, &str)]| {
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
        format!(
            "[ \"$(systemctl show --property={} {unit}.service | sort)\" = \"$(printf '%s\\n' {} \
             | sort)\" ]",
            properties.join(","),
            expected.join(" ")
        )
    };
    let differences = if browser { A_BROWSER } else { &[] };
    let script = if graphical {
        format!(
            "{} && {}",
            as_shown(UNIT, &[]),
            as_shown(PROGRAM_UNIT, differences)
        )
    } else {
        as_shown(UNIT, differences)
    };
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
    super::stopped(format!("{UNIT}.service"))
}

#[cfg(test)]
mod tests {
    use super::derive;

    #[test]
    fn a_kiosk_with_nothing_to_show_claims_no_more_than_that_it_runs() {
        // The file's checks refuse a kiosk that shows nothing: the machine
        // read is given one after them, to show what is left to claim.
        let mut config = crate::recommended::alone(
            "lobby.atomos.yaml",
            "lobby",
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  command: \
             [/usr/bin/app]\n  display: graphical\n",
        )
        .expect("a machine");
        let kiosk = &mut config.kiosk.as_mut().expect("a kiosk").value;
        kiosk.url = None;
        kiosk.command = None;
        let ids: Vec<String> = derive(&config).into_iter().map(|claim| claim.id).collect();
        assert_eq!(ids, ["kiosk:running"]);
    }
}
