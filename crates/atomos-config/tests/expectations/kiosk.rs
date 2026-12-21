// SPDX-License-Identifier: Apache-2.0

//! A kiosk and an application: what each shows, on what, and as whom.

use atomos_config::expectations::{Check, Level};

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
            "kiosk:hardened",
            "kiosk:kept",
            "kiosk:devices"
        ]
    );
    // What it can open, asked inside its own mount namespace: no block
    // device, and -- drawing -- the input it is handed.
    let Check::CommandSucceeds { argv } = &shown[6].check else {
        panic!("a script: {:?}", shown[6].check);
    };
    assert!(
        argv[2].contains("nsenter") && argv[2].contains("find /dev -type b"),
        "{}",
        argv[2]
    );
    assert!(argv[2].contains("[ -d /dev/input ]"), "{}", argv[2]);
    // What it keeps, in a file system of its own, a tenth of the memory.
    let Check::CommandSucceeds { argv } = &shown[5].check else {
        panic!("a script: {:?}", shown[5].check);
    };
    assert!(
        argv[2].contains("stat -f -c %T /var/lib/atomos-kiosk"),
        "{}",
        argv[2]
    );
    let hardened = &shown[4];
    let Check::CommandSucceeds { argv } = &hardened.check else {
        panic!("a script: {:?}", hardened.check);
    };
    for property in [
        "'MemoryDenyWriteExecute=no'",
        "'ProcSubset=all'",
        "'RestrictNamespaces=net pid user'",
        "'NoNewPrivileges=yes'",
        "'ProtectSystem=strict'",
    ] {
        assert!(argv[2].contains(property), "{property} in {}", argv[2]);
    }
    assert_eq!(hardened.level, Level::Two);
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
        said("kiosk:as").contains("User=kiosk\\n"),
        "{}",
        said("kiosk:as")
    );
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
    let account = std::process::Command::new("id")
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
    // It waits on its standard input, which the test holds, with no
    // process of its own: alive until the test is done however long the
    // claim's scans of /proc take -- a shell's process per process of the
    // machine's, past 30 s on a gate's machine running a whole tier --
    // and gone, all of it, once killed.
    let mut browser = std::process::Command::new(&chromium)
        .args(["-c", "read -r line; :", url])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("it runs");
    // Until the copy has its own name in /proc, which it has once it runs.
    std::thread::sleep(std::time::Duration::from_millis(200));

    let asked = |user: &str, url: &str| {
        let claim = claims(&a_kiosk_of(user, url))
            .into_iter()
            .find(|expectation| expectation.id == "kiosk:shows")
            .expect("claimed");
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("a script: {:?}", claim.check);
        };
        std::process::Command::new(&argv[0])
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
    let account = std::process::Command::new("id")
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
    // Waiting on its standard input, as the browser above.
    std::fs::write(&script, "read -r line\n").expect("a script");
    let script = script.to_str().expect("text").to_owned();
    let mut running = std::process::Command::new("/bin/sh")
        .arg(&script)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("it runs");
    std::thread::sleep(std::time::Duration::from_millis(200));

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
        std::process::Command::new(&argv[0])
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
