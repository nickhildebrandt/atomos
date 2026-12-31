// SPDX-License-Identifier: Apache-2.0

//! The map service of a person's user namespaces on a machine without a
//! desktop (decision 0325 point 7, decision 0298 section 6; roadmap
//! M3.306): util-linux's `unshare --map-auto` maps a person's namespace
//! through atomos's `newuidmap` and `newgidmap`, which hold no bit and no
//! capability, the service serves a caller under `no_new_privs`, runs no
//! instance between requests and holds `CAP_SETUID` and `CAP_SETGID` alone,
//! confined before it reads a call; and what only root or a second person
//! can set up is refused -- root as the caller, a namespace of another
//! user's, one person holding the service's connections, or connecting in
//! a loop, while another is served. The person's own breakers are the
//! workflow suite's (`acceptance::workflows::maps_refused`).

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, Workspace, asked, booted_from, card, described, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{every_claim_it_makes_about_itself, it_handed_over};
use crate::acceptance::building::{build_from, enrolled_firmware, its_raw_disk, started_from};
use crate::acceptance::kept::with_ssh_forwarded;
use crate::acceptance::login::{BOUNDED_CONFIGURATION, logged_in_as};
use crate::acceptance::vm::{changed_in_its_project, root_logs_in};

/// The second person, written before `ada` in the machine's `users`.
const BOB: &str = "users:\n  - name: bob\n    shell: /bin/bash\n    service: false\n";

/// The service's socket.
const SOCKET: &str = "/run/atomos-idmap/de.ts13.atomos.IdMap";

/// The control socket of the flood case: the service's form, systemd's
/// default trigger limit.
const CONTROL: &str = "/run/atomos-flood-control";

/// The capabilities `CAP_SETGID` (6) and `CAP_SETUID` (7) as the kernel
/// writes a set in a process's status: hexadecimal, sixteen digits.
const SETID: &str = "00000000000000c0";

/// What `script`, run by root, said, and whether it ended well.
fn ran_by_root(port: u16, key: &std::path::Path, script: &str) -> (bool, String) {
    logged_in_as("root", port, key, script)
}

/// Verifies: REQ-ENV-9, REQ-ENV-10, REQ-ENV-30, REQ-ENV-40. Technique:
/// scenario, and fault injection for each map that must be refused.
/// Oracle: reference implementation -- util-linux's `unshare --map-auto`,
/// which reads the range from /etc/subuid and /etc/subgid and executes
/// `newuidmap` and `newgidmap` -- and the kernel's own word: the maps in
/// `/proc/<pid>/uid_map`, an instance's capability sets, `no_new_privs`,
/// seccomp mode and `AppArmor` label in its status, and the mount options
/// `findmnt` reads.
///
/// The bounded machine with a second person, `bob`, and socat: ada maps a
/// namespace of hers through the clients, also under `no_new_privs`; no
/// instance runs between her requests; bob holds four connections -- each
/// instance waiting for its call, every capability set `CAP_SETUID` and
/// `CAP_SETGID` alone, `no_new_privs` set, its filter laid and its profile
/// enforced -- while ada is served; root as the caller is refused, a
/// process of ada's ids in a namespace root made is refused as one ada
/// may not see, and a process of ada's in the machine's first namespace as
/// one in a namespace another user owns; bob connecting in a loop while
/// ada is served leaves the socket active; the clients are links to
/// atomos's programs, nothing under `/usr` is set-ID, and `/tmp` is
/// mounted `nosuid` -- a person's home is the homenosuid block's to read
/// back.
#[test]
fn a_person_s_namespace_is_mapped_by_the_service_and_root_s_and_another_s_are_refused() {
    let (at, mut machine, port) = booted_with_bob();
    let key = at.join("keys/ssh-root");

    the_clients_are_links_and_nothing_is_set_id(port, &key);

    // Ada's namespace mapped by unshare --map-auto through the clients, her
    // range from 0 inside; and again under no_new_privs.
    let (mapped, maps) = ran_by_root(
        port,
        &key,
        "first=$(sed -n 's/^ada:\\([0-9]*\\):65536$/\\1/p' /etc/subuid)\n\
         test -n \"$first\"\n\
         runuser -u ada -- unshare --user --map-auto --setuid 0 --setgid 0 \
         cat /proc/self/uid_map /proc/self/gid_map | awk -v first=\"$first\" \
         '$1 == 0 && $2 == first && $3 == 65536 { n++ } END { print \"mapped \" n }'\n\
         runuser -u ada -- setpriv --no-new-privs unshare --user --map-auto --setuid 0 true \
         && echo served-under-no-new-privs\n",
    );
    assert!(
        mapped && maps.contains("mapped 2") && maps.contains("served-under-no-new-privs"),
        "{maps}"
    );

    // No instance between requests (REQ-ENV-9), the socket listening.
    let (_, between) = ran_by_root(
        port,
        &key,
        "systemctl is-active atomos-idmap.socket; echo \"instances: $(systemctl list-units \
         --no-legend --plain --state=active 'atomos-idmap@*.service' | wc -l)\"",
    );
    assert!(
        between.contains("active") && between.contains("instances: 0"),
        "{between}"
    );

    served_beside_another_s_full_share(port, &key);

    served_beside_another_s_flood(port, &key);

    refused_for_root_and_for_another_s_namespace(port, &key);

    // /tmp, where every account writes: nothing there raises a privilege
    // either. A person's home lies on the machine's root overlay, which
    // atomos-init mounts without nosuid: its nosuid and the read-back of
    // it here are the homenosuid block's, which carries them.
    let (_, mounts) = ran_by_root(port, &key, "findmnt -n -o OPTIONS -T /tmp");
    assert!(
        mounts.contains("nosuid"),
        "/tmp is not mounted nosuid:\n{mounts}"
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// The bounded machine with bob beside ada, and socat, which holds the
/// service's connections: built, booted, its claims passed and root logged
/// in; its workspace, the machine and the port its SSH is forwarded to.
fn booted_with_bob() -> (Workspace, Machine, u16) {
    let at = workspace();
    let configuration = changed_in_its_project(&at, BOUNDED_CONFIGURATION, |fixture| {
        format!(
            "{}\npackages: [socat]\n",
            fixture.replacen("users:\n", BOB, 1)
        )
    });
    build_from(&at, &configuration.display().to_string());
    its_raw_disk(&at);
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &machine::Machine {
                memory: machine::mebibytes(1024),
                disks: vec![booted_from(&started_from(&at))],
                cards: vec![card("52:54:00:00:04:05", Some(0x10), network)],
                ports: vec![asked(&at)],
                ..described(&at)
            },
        )
    });
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    it_handed_over(&said);
    every_claim_it_makes_about_itself(&said, &[], 20);
    root_logs_in(&machine, port, &at.join("keys/ssh-root"));
    (at, machine, port)
}

/// What a process sees of three: one of ada's in a user namespace of her
/// own (`inner`), one of hers in the machine's first (`mine`), and PID 1
/// (`root`) -- its status readable, and its user namespace -- with its
/// effective user said. `$0` and `$1` are `inner`'s and `mine`'s numbers.
const LOOK: &str = "look='for p in \"inner $0\" \"mine $1\" \"root 1\"; do set -- $p; \
     if [ -r /proc/$2/status ]; then echo \"$1: seen, ns $(readlink /proc/$2/ns/user)\"; \
     else echo \"$1: unseen\"; fi; done; echo \"effective user: $(id -u)\"'\n";

/// What `ProtectProc=invisible` shows: a unit of the instance's account
/// and capabilities whose process takes ada's effective ids
/// (`setpriv --euid --egid`, as the instance's `setresuid(-1, <id>, -1)`)
/// before it looks with `cat` and `readlink`, which keep them -- a shell
/// would take its real ids back -- and without `NoNewPrivileges=`, under
/// which the program `setpriv` starts takes its real ids back
/// (execve(2)), where the instance, which starts none, keeps them; and
/// root's unit, which may trace anything,
/// once as it is and once in a Landlock domain (`setpriv --landlock-access
/// fs:make-reg`: a domain that refuses making a regular file alone).
const VIEWS: &str = "walls='-p ProtectProc=invisible -p ProcSubset=pid'\n\
     as_the_person() { systemd-run --quiet --wait --pipe $walls -p User=atomos-idmap \
     -p AmbientCapabilities='CAP_SETUID CAP_SETGID' \
     -p CapabilityBoundingSet='CAP_SETUID CAP_SETGID' \
     setpriv --egid=\"$g\" --euid=\"$u\" --keep-groups \"$@\" 2>&1; }\n\
     for p in \"inner $inner\" \"mine $mine\" \"root 1\"; do set -- $p; \
     if as_the_person cat /proc/$2/status > /dev/null; then s=seen; else s=unseen; fi; \
     echo \"MEASURED idmap view, as the person: $1: $s, ns $(as_the_person readlink /proc/$2/ns/user)\"; \
     done\n\
     echo \"MEASURED idmap view, as the person: effective user: $(as_the_person id -u)\"\n\
     systemd-run --quiet --wait --pipe $walls sh -c \"$look\" \"$inner\" \"$mine\" 2>&1 \
     | sed 's/^/MEASURED idmap view, as root: /'\n\
     systemd-run --quiet --wait --pipe $walls setpriv --landlock-access fs:make-reg \
     sh -c \"$look\" \"$inner\" \"$mine\" 2>&1 \
     | sed 's/^/MEASURED idmap view, as root in a Landlock domain: /'\n";

/// Why the measured machine is judged by its journal: the kernel's
/// records of the refusals its cases provoke, one after another, come
/// faster than its console keeps each on a line of its own (measurement
/// 0575's third run: four records lost to the console).
const PROVOKED_BY_THE_JOURNAL: &str = "a service refused by its own profile one rule at a time, \
                                       whose kernel records come faster than the console keeps them";

/// Each wall's rule taken out in turn, and the person's map asked: the
/// profile with one line less, loaded over the enforced one and the
/// enforced one loaded back after, or the instance's unit with one call
/// more refused by its manager. Said as `MEASURED idmap <case>:` lines,
/// the client's words and what the kernel's audit and the manager said.
const WEAKENED: &str = "measure() {\n\
     case=$1; shift\n\
     cursor=$(journalctl -q -n 1 --show-cursor | sed -n 's/^-- cursor: //p')\n\
     \"$@\"\n\
     said=$(runuser -u ada -- unshare --user --map-auto --setuid 0 true 2>&1); ended=$?\n\
     echo \"MEASURED idmap $case: ended $ended, said: $said\"\n\
     journalctl --sync\n\
     journalctl -q -o cat --after-cursor=\"$cursor\" \
     | grep -E 'apparmor=\"DENIED\"|code=killed|status=31' | sort -u \
     | sed \"s/^/MEASURED idmap $case: /\"\n\
     apparmor_parser --replace --skip-cache /etc/apparmor.d/atomos-idmap\n\
     rm -f /run/systemd/system/atomos-idmap@.service.d/measured.conf\n\
     systemctl daemon-reload\n\
     }\n\
     without() {\n\
     grep -vxF -- \"  $1\" /etc/apparmor.d/atomos-idmap > /run/atomos-idmap-measured\n\
     apparmor_parser --replace --skip-cache /run/atomos-idmap-measured\n\
     }\n\
     refusing() {\n\
     mkdir -p /run/systemd/system/atomos-idmap@.service.d\n\
     printf '[Service]\\nSystemCallFilter=~%s\\nSystemCallErrorNumber=kill\\n' \"$1\" \
     > /run/systemd/system/atomos-idmap@.service.d/measured.conf\n\
     systemctl daemon-reload\n\
     }\n\
     measure as-built true\n\
     measure no-sys_ptrace without 'capability sys_ptrace,'\n\
     measure no-sys_admin without 'capability sys_admin,'\n\
     measure no-ptrace-read without 'ptrace (read),'\n\
     measure no-disconnected-read without '/atomos-disconnected/ r,'\n\
     measure no-process-directory without 'owner /proc/[0-9]*/ r,'\n\
     measure no-lseek refusing lseek\n\
     measure no-clock_gettime refusing clock_gettime\n\
     measure as-built-again true\n";

/// Measures: what each of the map service's walls asks of the kernel --
/// the review of roadmap M3.306, finding 2: every probe case the block met
/// on the QEMU machine measured again and recorded (measurement 0575).
/// Technique: one rule taken out at a time, the person's map asked, the
/// client's words and the kernel's audit read; and what `ProtectProc=`
/// `invisible` shows a process of the instance's walls once its effective
/// ids are the person's ([`VIEWS`]), and root's in and out of a Landlock
/// domain. Printed as `MEASURED idmap` lines.
#[test]
#[ignore = "a measurement: run it with --ignored when what the map service's walls ask of the kernel is asked again (measurement 0575)"]
fn what_the_map_service_s_walls_ask_of_the_kernel_is_measured() {
    let (at, mut machine, port) = booted_with_bob();
    // Each case refuses the profile's own service a rule.
    machine.provoking("atomos-idmap");
    machine.judged_by_its_journal(PROVOKED_BY_THE_JOURNAL);
    let key = at.join("keys/ssh-root");
    let (_, weakened) = ran_by_root(port, &key, WEAKENED);
    let (_, view) = ran_by_root(
        port,
        &key,
        &format!(
            "{LOOK}cd \"$(mktemp -d)\" && chmod 0755 . && mkfifo -m 0666 ready\n\
             u=$(id -u ada); g=$(id -g ada)\n\
             runuser -u ada -- unshare --user sh -c 'echo $$ > ready; exec sleep 60' &\n\
             read -r inner < ready\n\
             runuser -u ada -- sh -c 'echo $$ > ready; exec sleep 60' &\n\
             read -r mine < ready\n\
             {VIEWS}kill \"$inner\" \"$mine\"\n"
        ),
    );
    for line in weakened.lines().chain(view.lines()) {
        if line.starts_with("MEASURED idmap") {
            eprintln!("{line}");
        }
    }
    assert!(
        weakened.contains("MEASURED idmap as-built: ended 0")
            && weakened.contains("MEASURED idmap as-built-again: ended 0"),
        "{weakened}"
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// The clients: links to atomos's programs, no bit and no capability
/// anywhere under `/usr` (decision 0325).
fn the_clients_are_links_and_nothing_is_set_id(port: u16, key: &std::path::Path) {
    // The clients: links to atomos's programs, no bit and no capability
    // anywhere under /usr (decision 0325).
    let (_, linked) = ran_by_root(
        port,
        key,
        "readlink -f /usr/bin/newuidmap /usr/bin/newgidmap; \
         echo \"set-id: $(find /usr -xdev -type f -perm /6000 | wc -l)\"",
    );
    assert!(
        linked.contains(atomos_programs::NEWUIDMAP.path)
            && linked.contains(atomos_programs::NEWGIDMAP.path)
            && linked.contains("set-id: 0"),
        "{linked}"
    );
}

/// Bob holds four connections, each instance waiting for its call --
/// confined already (REQ-ENV-40) -- while ada is served.
fn served_beside_another_s_full_share(port: u16, key: &std::path::Path) {
    // Bob holds four connections, each instance waiting for its call --
    // confined already (REQ-ENV-40) -- while ada is served.
    let (held, holding) = ran_by_root(
        port,
        key,
        &format!(
            "cd \"$(mktemp -d)\" && mkfifo started\n\
             cursor=$(journalctl -q -n 1 --show-cursor | sed -n 's/^-- cursor: //p')\n\
             for i in 1 2 3 4; do runuser -u bob -- socat UNIX-CONNECT:{SOCKET} \
             EXEC:'sleep 8' & done\n\
             (timeout 5 journalctl -q -o cat -f --after-cursor=\"$cursor\" \
             -u 'atomos-idmap@*.service' > started 2> /dev/null &)\n\
             grep -m 4 -q '^Started ' < started\n\
             unit=$(systemctl list-units --no-legend --plain --state=active \
             'atomos-idmap@*.service' | head -n 1 | cut -d' ' -f1)\n\
             pid=$(systemctl show -P MainPID \"$unit\")\n\
             grep -E '^(CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):' /proc/$pid/status\n\
             echo \"label: $(cat /proc/$pid/attr/apparmor/current)\"\n\
             runuser -u ada -- unshare --user --map-auto --setuid 0 true \
             && echo served-beside-bob\nwait\n"
        ),
    );
    for line in [
        format!("CapPrm:\t{SETID}"),
        format!("CapEff:\t{SETID}"),
        format!("CapBnd:\t{SETID}"),
        format!("CapAmb:\t{SETID}"),
        "NoNewPrivs:\t1".to_owned(),
        "Seccomp:\t2".to_owned(),
        "label: atomos-idmap (enforce)".to_owned(),
        "served-beside-bob".to_owned(),
    ] {
        assert!(held && holding.contains(&line), "{line}:\n{holding}");
    }
}

/// One person's loop of connections, as many as their own bound refuses:
/// ten rounds of two hundred at once, each closed unasked.
fn flood(socket: &str) -> String {
    format!(
        "runuser -u bob -- sh -c 'for round in $(seq 10); do for i in $(seq 200); do \
         socat -u OPEN:/dev/null UNIX-CONNECT:{socket} 2> /dev/null & done; wait; done'"
    )
}

/// Bob connects in a loop -- two thousand connections, far past systemd's
/// default trigger limit of an accepting socket, 200 in 2 s, which would
/// fail the socket for good -- while ada is served; the socket stays
/// active, no instance a closed connection failed is left behind
/// (`CollectMode=inactive-or-failed`), and ada is served after it too
/// (the review's flood case; decision 0325 point 7, §12) -- asked up to
/// four times, each within the client's patience of 10 s: the connections
/// bob left queued wait for systemd's poll limit, which drains them at
/// about 75 a second (150 wakeups in 2 s), and 2,000 of them at most
/// 27 s; measurement 0575 found ada waiting longer than one ask
/// (roadmap M3.395 bounds that delay). A socket of the
/// same form without `TriggerLimitIntervalSec=0`, flooded alike, is the
/// control, its state printed for the measurement record.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn served_beside_another_s_flood(port: u16, key: &std::path::Path) {
    let (flooded, after) = ran_by_root(
        port,
        key,
        &format!(
            "cursor=$(journalctl -q -n 1 --show-cursor | sed -n 's/^-- cursor: //p')\n\
             started=$(date +%s%N)\n\
             {} & flood=$!\n\
             runuser -u ada -- unshare --user --map-auto --setuid 0 true \
             && echo served-beside-the-flood\n\
             wait \"$flood\"\n\
             echo \"flood: $(( ($(date +%s%N) - started) / 1000000 )) ms, \
             $(journalctl -q -o cat --after-cursor=\"$cursor\" -u 'atomos-idmap@*.service' \
             | grep -c '^Started ') instances\"\n\
             echo \"socket: $(systemctl is-active atomos-idmap.socket)\"\n\
             echo \"trigger limit hit: $(journalctl -q -o cat --after-cursor=\"$cursor\" \
             -u atomos-idmap.socket | grep -c 'Trigger limit hit')\"\n\
             echo \"failed left: $(systemctl list-units --all --no-legend --plain \
             --state=failed 'atomos-idmap@*.service' | wc -l)\"\n\
             for try in 1 2 3 4; do \
             runuser -u ada -- unshare --user --map-auto --setuid 0 true \
             && echo \"served-after-the-flood, ask $try\" && break; done\n",
            flood(SOCKET)
        ),
    );
    for line in [
        "served-beside-the-flood",
        "socket: active",
        "trigger limit hit: 0",
        "failed left: 0",
        "served-after-the-flood",
    ] {
        assert!(flooded && after.contains(line), "{line}:\n{after}");
    }

    // The control: the same form with systemd's default trigger limit.
    let (_, control) = ran_by_root(
        port,
        key,
        &format!(
            "printf '[Socket]\\nListenStream={CONTROL}\\nAccept=yes\\nSocketMode=0666\\n\
             MaxConnections=16\\nMaxConnectionsPerSource=4\\n' \
             > /run/systemd/system/atomos-flood-control.socket\n\
             printf '[Service]\\nExecStart=/bin/true\\nStandardInput=socket\\n' \
             > /run/systemd/system/atomos-flood-control@.service\n\
             systemctl daemon-reload && systemctl start atomos-flood-control.socket\n\
             {}\n\
             echo \"control: $(systemctl is-active atomos-flood-control.socket)\"\n",
            flood(CONTROL)
        ),
    );
    eprintln!("the flood: {after}\nthe control: {control}");
}

/// Root as the caller is refused; a process ada may not see, and one in a
/// namespace another user owns, are refused.
fn refused_for_root_and_for_another_s_namespace(port: u16, key: &std::path::Path) {
    // Root as the caller is refused: its namespaces need no service.
    let (_, root_s) = ran_by_root(
        port,
        key,
        "cd \"$(mktemp -d)\" && mkfifo ready\n\
         unshare --user sh -c 'echo > ready; exec sleep 60' & target=$!\nread -r _ < ready\n\
         newuidmap \"$target\" 0 \"$(id -u ada)\" 1 2>&1; echo \"ended $?\"\n\
         echo \"map: $(cat /proc/$target/uid_map)\"; kill \"$target\"\n",
    );
    assert!(
        root_s.contains(
            "newuidmap: the map was refused: the caller is the machine's root, whose maps need \
             no service"
        ) && root_s.contains("ended 1")
            && root_s.contains("map: \n"),
        "{root_s}"
    );

    // A process of ada's ids in a namespace root made: hidden from ada's
    // ids (`ProtectProc=invisible` shows a process to a trace's read, which
    // needs CAP_SYS_PTRACE in a namespace ada does not own).
    let (_, hidden) = ran_by_root(
        port,
        key,
        "cd \"$(mktemp -d)\" && chmod 0755 . && mkfifo -m 0666 ready entered\n\
         u=$(id -u ada); g=$(id -g ada)\n\
         unshare --user sh -c 'echo > ready; exec sleep 60' & holder=$!\nread -r _ < ready\n\
         echo \"$u $u 1\" > /proc/$holder/uid_map\necho \"$g $g 1\" > /proc/$holder/gid_map\n\
         nsenter --user --target \"$holder\" --setuid \"$u\" --setgid \"$g\" \
         sh -c 'echo > entered; exec sleep 60' & target=$!\nread -r _ < entered\n\
         runuser -u ada -- newuidmap \"$target\" 0 \"$u\" 1 2>&1; echo \"ended $?\"\n\
         kill \"$target\" \"$holder\"\n",
    );
    assert!(
        hidden.contains(
            "newuidmap: the map was refused: the process is no process the caller may see: \
             another's, or one hidden from them"
        ) && hidden.contains("ended 1"),
        "{hidden}"
    );

    // A process of ada's in the machine's first namespace: that namespace
    // is root's, not ada's.
    let (_, foreign) = ran_by_root(
        port,
        key,
        "cd \"$(mktemp -d)\" && chmod 0755 . && mkfifo -m 0666 ready\n\
         runuser -u ada -- sh -c 'echo $$ > ready; exec sleep 60' &\nread -r target < ready\n\
         runuser -u ada -- newuidmap \"$target\" 0 \"$(id -u ada)\" 1 2>&1; echo \"ended $?\"\n\
         kill \"$target\"\n",
    );
    assert!(
        foreign.contains(
            "newuidmap: the map was refused: the process's user namespace is owned by user 0, \
             not by the caller"
        ) && foreign.contains("ended 1"),
        "{foreign}"
    );
}
