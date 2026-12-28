// SPDX-License-Identifier: Apache-2.0

//! A kiosk and an application: what each shows, on what, and as whom.

use atomos_config::expectations::{Breaker, Check, Level};

use super::common::claims::claims;

/// A kiosk run by this account, showing this address.
fn a_kiosk_of(user: &str, url: &str) -> String {
    format!(
        "users:\n  - name: {user}\n    service: true\nkiosk:\n  user: \
         {user}\n  url: \"{url}\"\n"
    )
}

#[test]
fn a_kiosk_is_claimed_running_showing_its_page_and_confined_as_a_browser() {
    let none = claims("");
    assert!(
        !none
            .iter()
            .any(|expectation| expectation.id.starts_with("kiosk:")),
        "no kiosk, no claim"
    );

    let shown: Vec<_> = claims(&a_kiosk_of("kiosk", "https://example.com/lobby"))
        .into_iter()
        .filter(|expectation| expectation.id.starts_with("kiosk:"))
        .collect();
    let ids: Vec<&str> = shown
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "kiosk:running",
            "kiosk:shows",
            "kiosk:as",
            "kiosk:display",
            "kiosk:apart",
            "kiosk:watched",
            "kiosk:compositor/as-shipped",
            "kiosk:hardened",
            "kiosk:kept",
            "kiosk:devices",
            "kiosk:cards"
        ]
    );
    // What it is shown on: the atomos Desktop's compositor, in its kiosk
    // profile, as an account of its own.
    let Check::CommandSucceeds { argv } = &shown[3].check else {
        panic!("a script: {:?}", shown[3].check);
    };
    assert!(
        argv[2].contains("*/atomos-compositor")
            && argv[2].contains("--kiosk")
            && argv[2].contains("= 'atomos-kiosk-screen' ]"),
        "{}",
        argv[2]
    );
    // Each unit as its own account: the compositor's, and the program's
    // the block's.
    let Check::CommandSucceeds { argv } = &shown[2].check else {
        panic!("a script: {:?}", shown[2].check);
    };
    assert_eq!(
        argv[2],
        "[ \"$(systemctl show --property=User --value atomos-kiosk.service)\" = \
         'atomos-kiosk-screen' ] && [ \"$(systemctl show --property=User --value \
         atomos-kiosk-program.service)\" = 'kiosk' ]"
    );
    assert!(!argv[2].contains("weston"), "{}", argv[2]);
    // The compositor as it ships: no `--check-every-frame` in its unit's
    // command, which only a test image's drop-in gives.
    let Check::CommandOutputExcludes { argv, needle } = &shown[6].check else {
        panic!("a command's output without a needle: {:?}", shown[6].check);
    };
    assert_eq!(
        argv,
        &[
            "systemctl",
            "show",
            "--property=ExecStart",
            "atomos-kiosk.service"
        ]
    );
    assert_eq!(needle, "--check-every-frame");
    // What it keeps, in a file system of its own, a tenth of the memory.
    let Check::CommandSucceeds { argv } = &shown[8].check else {
        panic!("a script: {:?}", shown[8].check);
    };
    assert!(
        argv[2].contains("stat -f -c %T /var/lib/atomos-kiosk"),
        "{}",
        argv[2]
    );
    let hardened = &shown[7];
    let Check::CommandSucceeds { argv } = &hardened.check else {
        panic!("a script: {:?}", hardened.check);
    };
    // The compositor's unit as the baseline is, the browser's as a browser
    // is.
    let (compositor, program) = argv[2]
        .split_once(" && ")
        .unwrap_or_else(|| panic!("two units: {}", argv[2]));
    assert!(
        compositor.contains(" atomos-kiosk.service | sort)")
            && compositor.contains("'MemoryDenyWriteExecute=yes'"),
        "{compositor}"
    );
    assert!(
        program.contains(" atomos-kiosk-program.service | sort)"),
        "{program}"
    );
    for property in [
        "'MemoryDenyWriteExecute=no'",
        "'ProcSubset=all'",
        "'RestrictNamespaces=net pid user'",
        "'NoNewPrivileges=yes'",
        "'ProtectSystem=strict'",
    ] {
        assert!(program.contains(property), "{property} in {program}");
    }
    assert_eq!(hardened.level, Level::Two);
}

#[test]
fn a_graphical_kiosk_s_program_is_claimed_apart_from_the_compositor_and_its_devices() {
    let shown = claims(&a_kiosk_of("kiosk", "https://example.com/lobby"));
    let said = |id: &str| {
        shown
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("no {id}"))
    };
    // What it can open, asked inside the session's own mount namespace: no
    // block device, and -- drawing -- no console, which its holder's unit
    // holds (decision 0293), no input, which logind hands the compositor;
    // and the program's unit granted no device under its closed policy, as
    // the machine names no card.
    let devices = said("kiosk:devices");
    let Check::CommandSucceeds { argv } = &devices.check else {
        panic!("a script: {:?}", devices.check);
    };
    assert!(
        argv[2].contains("nsenter") && argv[2].contains("find /dev -type b"),
        "{}",
        argv[2]
    );
    assert!(
        argv[2].contains(
            "--value atomos-kiosk.service) && [ \"$pid\" -gt 0 ] && nsenter --target \"$pid\" \
             --mount sh -c '[ -z \"$(find /dev -type b)\" ] && [ ! -e /dev/mem ] && [ ! -e \
             /dev/kmsg ] && [ ! -e /dev/tty1 ] && [ ! -e /dev/input ]' && [ \"$(systemctl show \
             --property=DevicePolicy"
        ),
        "{}",
        argv[2]
    );
    // No console in a graphical session's `/dev`, which its holder holds
    // (decision 0293, rule 2): broken by binding one in.
    let Breaker::Commands { breaks, .. } = &devices.breaker else {
        panic!("commands: {:?}", devices.breaker);
    };
    assert!(breaks.contains("BindPaths=/dev/tty1"), "{breaks}");
    // Exactly the clock's grant the baseline implies, each grant a line,
    // sorted by bytes: nothing else.
    assert!(
        argv[2].ends_with(
            "[ \"$(systemctl show --property=DevicePolicy --value \
             atomos-kiosk-program.service)\" = closed ] && [ \"$(systemctl show \
             --property=DeviceAllow --value atomos-kiosk-program.service | awk '{ for (i = 1; \
             i < NF; i += 2) print $i \" \" $(i + 1) }' | LC_ALL=C sort | paste -sd ';')\" = \
             'char-rtc r' ]"
        ),
        "{}",
        argv[2]
    );
    // With a card the hardware names, its render node alone.
    let drawn = claims(&format!(
        "hardware: [intel_graphics]\n{}",
        a_kiosk_of("kiosk", "https://example.com/lobby")
    ))
    .into_iter()
    .find(|expectation| expectation.id == "kiosk:devices")
    .expect("claimed");
    let Check::CommandSucceeds { argv } = &drawn.check else {
        panic!("a script: {:?}", drawn.check);
    };
    assert!(
        argv[2].ends_with("paste -sd ';')\" = '/dev/dri/renderD128 rw;char-rtc r' ]"),
        "{}",
        argv[2]
    );
    // The program apart from the compositor: its own unit's main process,
    // the account's, the service manager's child, the first of a PID
    // namespace of its own, in the compositor's account's group.
    let apart = said("kiosk:apart");
    let Check::CommandSucceeds { argv } = &apart.check else {
        panic!("a script: {:?}", apart.check);
    };
    for part in [
        "--value atomos-kiosk-program.service)",
        "= 'kiosk' ]",
        "/proc/$pid/status)\" = 1 ]",
        "[ \"$(readlink /proc/$pid/ns/pid)\" != \"$(readlink /proc/1/ns/pid)\" ]",
        "awk '/^NSpid:/ { print $NF }' /proc/$pid/status)\" = 1 ]",
        "-v name='atomos-kiosk-screen' '$1 == name { print $3 }' /etc/group",
        "if ($i == gid) found = 1",
    ] {
        assert!(argv[2].contains(part), "{part} in {}", argv[2]);
    }
    assert_eq!(apart.level, Level::Three);
    // The compositor watched: killed and started again when its loop falls
    // silent.
    let watched = said("kiosk:watched");
    let Check::CommandOutputContains { argv, needle } = &watched.check else {
        panic!("systemd asked: {:?}", watched.check);
    };
    assert_eq!(
        argv,
        &[
            "systemctl",
            "show",
            "--property=WatchdogUSec",
            "atomos-kiosk.service"
        ]
    );
    assert_eq!(needle, "WatchdogUSec=10s");
    assert_eq!(watched.level, Level::Three);
}

#[test]
fn a_drawing_kiosk_s_compositor_is_claimed_refused_every_card_as_it_runs() {
    let shown = claims(&a_kiosk_of("kiosk", "https://example.com/lobby"));
    let said = |id: &str| {
        shown
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("no {id}"))
    };
    // Every card's primary node in the compositor's namespace refused to it
    // as it runs: its user, group and supplementary groups read from the
    // kernel, never the account's groups in `/etc/group`, which a drop-in's
    // `SupplementaryGroups=` does not change -- broken by that drop-in
    // giving it `video`, which owns the cards.
    let cards = said("kiosk:cards");
    let Check::CommandSucceeds { argv } = &cards.check else {
        panic!("a script: {:?}", cards.check);
    };
    assert_eq!(
        argv[2],
        "pid=$(systemctl show --property=MainPID --value atomos-kiosk.service) && [ \"$pid\" -gt \
         0 ] && uid=$(awk '/^Uid:/ { print $2 }' /proc/$pid/status) && gid=$(awk '/^Gid:/ { \
         print $2 }' /proc/$pid/status) && groups=$(awk '/^Groups:/ { $1 = \"\"; print }' \
         /proc/$pid/status | xargs | tr ' ' ',') && if [ -n \"$groups\" ]; then set -- \
         --groups=\"$groups\"; else set -- --clear-groups; fi && nsenter --target \"$pid\" \
         --mount setpriv --reuid=\"$uid\" --regid=\"$gid\" \"$@\" sh -c 'set -- \
         /dev/dri/card*; [ -c \"$1\" ] && for card; do case \"$( (: 3<>\"$card\") 2>&1 )\" in \
         *\"Permission denied\"*) ;; *) exit 1 ;; esac; done'"
    );
    assert!(!argv[2].contains("--init-groups"), "{}", argv[2]);
    assert_eq!(cards.level, Level::Three);
    let Breaker::Commands { breaks, mends } = &cards.breaker else {
        panic!("commands: {:?}", cards.breaker);
    };
    assert!(
        breaks.contains("SupplementaryGroups=video")
            && breaks.ends_with("&& systemctl restart atomos-kiosk.service")
            && mends.ends_with("&& systemctl restart atomos-kiosk.service"),
        "{breaks} / {mends}"
    );
}

#[test]
fn an_application_is_claimed_shown_on_what_it_is_shown_on_and_confined_as_any_service() {
    let shown = |kiosk: &str| -> Vec<(String, String)> {
        claims(&format!(
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n{kiosk}"
        ))
        .into_iter()
        .filter(|expectation| expectation.id.starts_with("kiosk:"))
        .map(|expectation| {
            (
                expectation.id.clone(),
                format!("{:?} {}", expectation.check, expectation.origin.field),
            )
        })
        .collect()
    };
    let console = shown("  user: kiosk\n  command: [/usr/bin/htop, -d, '10']\n  display: text\n");
    let said = |id: &str| {
        console.iter().find(|(claim, _)| claim == id).map_or_else(
            || panic!("no {id} in {console:?}"),
            |(_, said)| said.clone(),
        )
    };
    assert!(
        said("kiosk:shows").contains("'/usr/bin/htop'"),
        "{}",
        said("kiosk:shows")
    );
    assert!(said("kiosk:shows").ends_with(" kiosk.command"));
    assert!(
        said("kiosk:as").contains(
            "[ \\\"$(systemctl show --property=User --value atomos-kiosk.service)\\\" = \
             'kiosk' ]"
        ) && !said("kiosk:as").contains("atomos-kiosk-screen"),
        "{}",
        said("kiosk:as")
    );
    for graphical in ["kiosk:apart", "kiosk:watched", "kiosk:cards"] {
        assert!(
            !console.iter().any(|(claim, _)| claim == graphical),
            "one unit on the console: {console:?}"
        );
    }
    assert!(said("kiosk:as").ends_with(" kiosk.user"));
    assert!(
        said("kiosk:display").contains("/dev/tty1"),
        "{}",
        said("kiosk:display")
    );
    assert!(
        said("kiosk:hardened").contains("'MemoryDenyWriteExecute=yes'"),
        "no browser's exceptions: {}",
        said("kiosk:hardened")
    );
}

#[test]
fn the_page_is_claimed_shown_by_a_browser_of_the_account_s_with_its_address() {
    // A process called chromium, of this test's own account, started with the
    // address -- one with a quote in it, which the script has to say as it is.
    let account = atomos_testkit::run::command("id")
        .arg("-un")
        .output()
        .expect("id runs");
    let account = String::from_utf8(account.stdout)
        .expect("text")
        .trim()
        .to_owned();
    let url = "https://example.com/it's";
    let temporary = tempfile::Builder::new()
        .prefix("atomos-kiosk-claim-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    // A link rather than a copy: a program written here can be held open by
    // another test's fork at the moment it is run, which the kernel refuses
    // with "text file busy"; a link writes nothing, and the process still
    // has the name it was started by.
    let chromium = at.join("chromium");
    std::os::unix::fs::symlink("/bin/sh", &chromium).expect("a program called chromium");
    // It runs until the test ends it, reading its standard input, which
    // the test holds: a browser that slept 30 s had ended before a claim
    // looking through every process of a loaded machine came to it (the
    // flake hunt, 2026-12-21). `spawn` returns once it executed.
    let mut browser = atomos_testkit::run::command(&chromium)
        .args(["-c", "read -r _; :", url])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("it runs");

    let asked = |user: &str, url: &str| {
        let claim = claims(&a_kiosk_of(user, url))
            .into_iter()
            .find(|expectation| expectation.id == "kiosk:shows")
            .expect("claimed");
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("a script: {:?}", claim.check);
        };
        atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .status()
            .expect("sh runs")
            .success()
    };
    let shown = asked(&account, url);
    let elsewhere = asked(&account, "https://example.com/other");
    let somebody_else = asked("nobodyatall", url);
    let _ = browser.kill();
    let _ = browser.wait();
    assert!(shown, "the page, shown by {account}'s chromium");
    assert!(!elsewhere, "another page is not this one");
    assert!(!somebody_else, "nor is another account's browser");
}

#[test]
fn an_application_is_found_by_its_program_behind_an_interpreter_and_with_a_space() {
    // A script is run by its interpreter, so its path is the command line's
    // second word; and a path may hold a space, which is not split at.
    let account = atomos_testkit::run::command("id")
        .arg("-un")
        .output()
        .expect("id runs");
    let account = String::from_utf8(account.stdout)
        .expect("text")
        .trim()
        .to_owned();
    let temporary = tempfile::Builder::new()
        .prefix("atomos kiosk app ")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let script = at.join("run.sh");
    // Running until the test ends it, as the browser above.
    std::fs::write(&script, "read -r _\n").expect("a script");
    let script = script.to_str().expect("text").to_owned();
    let mut running = atomos_testkit::run::command("/bin/sh")
        .arg(&script)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("it runs");

    let asked = |program: &str| {
        let claim = claims(&format!(
            "users:\n  - name: {account}\n    service: true\nkiosk:\n  user: {account}\n  \
             command: [\"{program}\"]\n  display: graphical\n"
        ))
        .into_iter()
        .find(|expectation| expectation.id == "kiosk:shows")
        .expect("claimed");
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("a script: {:?}", claim.check);
        };
        atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .status()
            .expect("sh runs")
            .success()
    };
    let found = asked(&script);
    let elsewhere = asked("/opt/nothing/run.sh");
    let _ = running.kill();
    let _ = running.wait();
    assert!(
        found,
        "the script, behind its interpreter, with a space in its path"
    );
    assert!(!elsewhere, "and not another program");
}

#[test]
fn what_the_compositor_is_handed_of_its_screen_is_claimed_where_it_is_written() {
    let handed = |rest: &str| -> Vec<(String, String, String)> {
        claims(&format!(
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  command: \
             [/usr/bin/foot]\n  display: graphical\n{rest}"
        ))
        .into_iter()
        .filter(|expectation| {
            ["kiosk:administrator-key", "kiosk:blank-after"].contains(&expectation.id.as_str())
        })
        .map(|expectation| {
            let Check::CommandSucceeds { argv } = &expectation.check else {
                panic!("a script: {:?}", expectation.check);
            };
            assert_eq!(expectation.level, Level::Three);
            (
                expectation.id.clone(),
                argv[2].clone(),
                expectation.origin.field.clone(),
            )
        })
        .collect()
    };
    assert!(handed("").is_empty(), "nothing written, nothing claimed");
    let both = handed("  administrator_key: Ctrl+Alt+F12\n  blank_after: 10min\n");
    let [(key, keyed, key_field), (blank, blanked, blank_field)] = &both[..] else {
        panic!("{both:?}");
    };
    assert_eq!(
        (key.as_str(), key_field.as_str()),
        ("kiosk:administrator-key", "kiosk.administrator_key")
    );
    assert_eq!(
        (blank.as_str(), blank_field.as_str()),
        ("kiosk:blank-after", "kiosk.blank_after")
    );
    for (script, option, value) in [
        (keyed, "'--administrator-key'", "'Ctrl+Alt+F12'"),
        (blanked, "'--blank-after'", "'600'"),
    ] {
        assert!(
            script.contains("*/atomos-compositor)")
                && script.contains(&format!(
                    "grep -A1 -xF -- {option} | sed -n 2p)\" = {value}"
                ))
                && script.contains("= 'atomos-kiosk-screen' ]"),
            "{script}"
        );
    }
}
