// SPDX-License-Identifier: Apache-2.0

//! The accounts a program of atomos's finds on a running machine (decision
//! 0317): asked of systemd's user database, over its multiplexer, and named
//! as systemd's own `userdbctl` names them.

use std::path::Path;

use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::login::{a_machine_to_log_in_to, logged_in_as, output_as};
use crate::acceptance::rights::refused_by_key;

#[test]
fn a_service_s_made_up_account_is_named_by_systemd_s_user_database_as_userdbctl_names_it() {
    // Decision 0317 on a booted machine: a service started with an account
    // systemd makes up for it while it runs (`DynamicUser=`), which no file
    // of accounts holds, is named by the lookup every atomos program makes --
    // the test daemon's `account`, over the multiplexer's socket, by its
    // number and in the list of every user -- exactly as systemd's own
    // `userdbctl` names it (the oracle); and root, from `/etc/passwd`, by the
    // same lookup. And the daemon that answers, as it runs: what it takes
    // of the machine -- its memory, its capabilities, the socket it answers
    // on -- printed for decision 0317's record of it; its confinement is
    // its claims', which the boot held.
    let at = workspace();
    let (machine, port, ada) = a_machine_to_log_in_to(&at);
    let root = at.join("keys/ssh-root");
    // `Type=exec`: systemd-run returns once the program runs as the
    // account, not while the forked child is root still.
    let (ran, said) = logged_in_as(
        "root",
        port,
        &root,
        "set -e; \
         systemd-run --quiet --unit=atomos-lookup-probe --property=Type=exec \
         --property=DynamicUser=yes sleep 600; \
         pid=$(systemctl show --property=MainPID --value atomos-lookup-probe.service); \
         uid=$(stat -c %u /proc/$pid); \
         echo \"uid $uid\"; \
         echo \"atomos $(/usr/lib/atomos/atomos-testd account $uid)\"; \
         echo \"root $(/usr/lib/atomos/atomos-testd account 0)\"; \
         echo \"passwd $(grep -c \":$uid:\" /etc/passwd || true)\"; \
         echo oracle; \
         userdbctl --output=json user $uid; \
         systemctl stop atomos-lookup-probe.service; \
         echo footprint; \
         systemctl show --property=ActiveState,MainPID,MemoryCurrent,MemoryPeak,TasksCurrent,\
         CapabilityBoundingSet,AmbientCapabilities,NoNewPrivileges,ProtectSystem,ProtectHome,\
         PrivateDevices,IPAddressDeny,RestrictAddressFamilies systemd-userdbd.service; \
         systemctl show --property=Listen,Accept systemd-userdbd.socket; \
         grep -E '^(VmRSS|CapEff|CapBnd|NoNewPrivs)' /proc/$(systemctl show --property=MainPID \
         --value systemd-userdbd.service)/status; \
         systemd-analyze security --no-pager systemd-userdbd.service | tail -n 1",
    );
    println!("{said}");
    assert!(ran, "{said}");
    let (lines, rest) = said.split_once("oracle\n").expect("the oracle's mark");
    let (oracle, _footprint) = rest
        .split_once("footprint\n")
        .expect("the footprint's mark");
    let field = |name: &str| {
        lines
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name} ")))
            .unwrap_or_else(|| panic!("no {name} line:\n{said}"))
    };
    let uid: u32 = field("uid").parse().expect("a user ID");
    assert!(
        (61_184..=65_519).contains(&uid),
        "{uid} is not in systemd's range of made-up accounts:\n{said}"
    );
    let record: atomos_json::Value =
        atomos_json::from_str(oracle).expect("userdbctl's JSON record");
    let name = record["userName"].as_str().expect("userdbctl names it");
    assert_eq!(record["uid"], uid, "{said}");
    assert_eq!(
        field("atomos"),
        format!("{name} dynamic listed"),
        "atomos's lookup and userdbctl differ:\n{said}"
    );
    assert_eq!(field("root"), "root intrinsic listed", "{said}");
    // And no file of accounts holds it: only asking systemd finds it.
    assert_eq!(field("passwd"), "0", "{said}");
    a_refused_key_leaves_sshd_no_error(port, &root, &ada);
    a_stopped_database_keeps_nobody_out_by_key(port, &root, &ada);
    drop(machine);
}

/// Decision 0317 point 6 on a booted machine: `sshd` asks no program for
/// keys -- `systemd-userdbd`'s fragment is not in the image -- and says no
/// error as it looks for one. A key it refuses (root's, offered as `ada`)
/// is looked for in the one file of keys, and beyond it only where a
/// command is set: a written `AuthorizedKeysCommand none` made it say `No
/// user for AuthorizedKeysCommand specified` at every such key (2026-12-30).
/// So the refusal adds no error of `sshd`'s to the journal: its lines at
/// `err` and above are read from a cursor taken just before it, as the boot
/// may have some of its own -- a login tried while `/run/nologin` stood
/// ends in a `fatal` of PAM's refusal. Read once journald has written what
/// it was sent (`journalctl --sync`).
fn a_refused_key_leaves_sshd_no_error(port: u16, root: &Path, ada: &Path) {
    // Standard output alone, here and below: what `ssh` itself says goes to
    // its error.
    let last = output_as(
        "root",
        port,
        root,
        "journalctl --sync && journalctl --no-pager -n 1 -o cat --show-cursor",
        Timeout::Scenario,
    );
    let last = String::from_utf8_lossy(&last);
    let cursor = last
        .lines()
        .find_map(|line| line.strip_prefix("-- cursor: "))
        .unwrap_or_else(|| panic!("journalctl named no cursor:\n{last}"));
    assert!(refused_by_key("ada", port, root), "root's key let ada in");
    let read = output_as(
        "root",
        port,
        root,
        &format!(
            "journalctl --sync && journalctl -q --no-pager -o cat --priority=err \
             --after-cursor='{cursor}' SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session \
             && sshd -T | grep '^authorizedkeyscommand '"
        ),
        Timeout::Scenario,
    );
    assert_eq!(
        String::from_utf8_lossy(&read),
        "authorizedkeyscommand none\n",
        "sshd said errors as it refused the key, or asks a program for keys"
    );
    let (ran, person) = logged_in_as("ada", port, ada, "id -un");
    assert!(ran, "ada did not get in by her own key: {person}");
}

/// Decision 0317 point 4 on a booted machine: with `systemd-userdbd`
/// stopped and masked, so that its socket does not start it again, the
/// lookup every atomos program makes says the database does not answer --
/// and nobody who comes by a key is kept out. `sshd` and logind find an
/// account through the C library's name service switch, whose `files`
/// source needs no database: root, an administrator, logs in by its key to
/// mend the machine (Q-645, option (a)), and so does `ada`, a person.
/// Mended, the lookup answers again.
fn a_stopped_database_keeps_nobody_out_by_key(port: u16, root: &Path, ada: &Path) {
    let (ran, stopped) = logged_in_as(
        "root",
        port,
        root,
        "systemctl mask --runtime --now systemd-userdbd.socket systemd-userdbd.service \
         && echo \"masked $(systemctl is-active systemd-userdbd.socket)\"",
    );
    assert!(ran, "{stopped}");
    assert!(stopped.contains("masked inactive"), "{stopped}");
    // A login of its own, begun with the database stopped.
    let (ran, down) = logged_in_as(
        "root",
        port,
        root,
        "echo \"in as $(id -un)\"; \
         if /usr/lib/atomos/atomos-testd account 0; then echo answered; else echo refused; fi",
    );
    assert!(
        ran,
        "root did not get in with the database stopped:\n{down}"
    );
    assert!(down.starts_with("in as root\n"), "{down}");
    assert!(down.contains("\nrefused\n"), "{down}");
    assert!(
        down.contains("account: the user database at /run/systemd/userdb/io.systemd.Multiplexer"),
        "the lookup did not say the database:\n{down}"
    );
    let (ran, person) = logged_in_as("ada", port, ada, "id -un");
    assert!(
        ran,
        "ada did not get in with the database stopped:\n{person}"
    );
    assert_eq!(person.lines().next(), Some("ada"), "{person}");
    let (ran, mended) = logged_in_as(
        "root",
        port,
        root,
        "systemctl unmask --runtime systemd-userdbd.socket systemd-userdbd.service \
         && systemctl start systemd-userdbd.socket \
         && /usr/lib/atomos/atomos-testd account 0",
    );
    assert!(ran, "{mended}");
    // What `systemctl` says of the links it removed follows on its
    // standard error, after the lookup's line.
    assert!(mended.starts_with("root intrinsic listed\n"), "{mended}");
}
