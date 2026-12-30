// SPDX-License-Identifier: Apache-2.0

//! A gate host's accounts (CONTRIBUTING §2, `ci/host-setup.sh --slots
//! --runs`) made on a new Debian 13 machine twice -- the second run has to
//! leave the first's state as it was -- and then held to what the script
//! promises: the group `lanes`, a system group; 100 slots, `lane01` to
//! `lane100` -- the names of two digits, then of three, each number
//! spelled once -- and the run accounts `qa`, `research` and the candidate
//! stage's `candidate` in it, each with one range of subordinate IDs of its
//! own, none overlapping another's, lingering, and none able to use sudo;
//! the candidate stage's place beside the toolchain snapshot its own, which
//! no other run and no keeper writes, and the snapshot none of its; the
//! keeper accounts `toolchain`, `toolbuild`, `advisories`, `releases` and
//! `crates`, system accounts with no login, in no group of the runs';
//! `/etc/atomos/accounts` naming each, root's; `rustup` Debian's, root's;
//! root's places, empty, and `/etc/atomos/build.env` naming them in each
//! run account's login, read once; a slot's `~/.cargo/env` of the layout
//! before gone with its line, and so is every ACL entry the layout before
//! gave a slot on the person's home and its way to the toolchain: no run
//! account enters the person's home; a run account's write into each of
//! root's places and into the snapshot keepers' programs and snapshots
//! refused with `EACCES`; the advisory snapshot's entries linked entry by
//! entry, the locks not, and AFL++'s place linked, each read by the account
//! without its groups (as the build sandbox runs; held for `lane01`,
//! `lane02`, `lane99`, `lane100`, `qa` and `candidate`); `kill(2)` and
//! `ptrace(2)` of one account's process by another refused with `EPERM`,
//! and a write into another's home with `EACCES`, between `lane01` and
//! `lane02`, `lane99` and `lane100`, and `qa` and `lane01`. Then a slot
//! that makes its cargo home a link to the other's: a third run follows no
//! link of its making, and the other slot's entries stay. Last, accounts
//! there before that are no plain run account -- one of the system's, one
//! in the sudo group, one in the person's group -- named by `--runs`: the
//! run refused before anything is made, and none of them taken over; a
//! plain one is taken.
//!
//! Nothing of the toolchain, the cargo programs or the snapshots is fetched
//! or built: on a gate host those are the coordination's root helper's to
//! put in root's places, and the setup makes the places alone. The advisory
//! snapshot's entries are written as its keeper would, after the first run.
//! The script is this checkout's `ci/` as it stands, uncommitted changes
//! included. The machine fetches Debian's package `rustup`, which the setup
//! installs, and `acl` where it lacks it.

use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;

use atomos_testkit::cloud::{ACCOUNT, DEBIAN_13, Machine, Size};
use atomos_testkit::timeout::Timeout;

use super::{both_streams, introduction, pinned_images, repository_root, shell_word};

/// Three runs of the setup for 100 slots and one package installed, with
/// the boot and every check, took 88 seconds on build7 (2026-12-27); the
/// run accounts' checks of root's places add some 30 writes refused each:
/// two processors, 4 GiB, 20 GiB of disk.
const SIZE: Size = Size {
    processors: NonZeroU32::new(2).expect("not zero"),
    memory: NonZeroU64::new(4 * 1024).expect("not zero"),
    disk: 20,
};

/// The slots the setup is asked for: past 99, so that the names pass from
/// two digits to three.
const SLOTS: u32 = 100;

/// The run accounts of roles the setup is asked for beside the slots.
const RUNS: &str = "qa,research";

/// The run accounts each held to what a run account is promised: slots
/// named with two digits and with three, a role's, and the candidate
/// stage's.
const HELD: [&str; 6] = ["lane01", "lane02", "lane99", "lane100", "qa", "candidate"];

/// The keeper accounts, each by what it alone does.
const KEEPERS: [&str; 5] = ["toolchain", "toolbuild", "advisories", "releases", "crates"];

/// Root's places, and the places of the snapshot keepers' programs and
/// units: each root's, written by none else.
const ROOT_PLACES: [&str; 11] = [
    "/opt/atomos",
    "/opt/atomos/rustup",
    "/opt/atomos/rustup/toolchains",
    "/opt/atomos/cargo/bin",
    "/opt/atomos/pins",
    "/opt/atomos/afl.rs",
    "/etc/atomos",
    "/var/lib/atomos/advisories/.local/libexec/atomos",
    "/var/lib/atomos/advisories/.config/systemd/user",
    "/var/lib/atomos/releases/.local/libexec/atomos",
    "/var/lib/atomos/releases/.config/systemd/user",
];

/// What no run account writes into: root's places, the snapshot keepers'
/// programs, and the snapshots.
const UNWRITTEN: [&str; 8] = [
    "/opt/atomos/rustup/toolchains",
    "/opt/atomos/cargo/bin",
    "/opt/atomos/pins",
    "/opt/atomos/afl.rs",
    "/var/lib/atomos/advisories/.local/libexec/atomos",
    "/var/lib/atomos/releases/.local/libexec/atomos",
    "/var/lib/atomos/advisories/.cargo/advisory-dbs",
    "/opt/atomos/rustup/atomos-toolchain-snapshot",
];

/// The advisory snapshot, where its keeper `advisories` keeps it.
const SNAPSHOT: &str = "/var/lib/atomos/advisories/.cargo/advisory-dbs";

/// The directory of the snapshot's index entries that holds `calloop`'s,
/// beneath the snapshot.
const INDEX_ENTRIES: &str =
    "atomos-index/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ca/ll";

/// The person's home and its way to the toolchain, as the person's shell
/// reads them: where the layout before gave a slot an ACL entry to pass.
const WAYS: &str = "~ ~/.rustup ~/.cargo ~/.cargo/bin ~/.cargo/advisory-dbs \
                    ~/.local ~/.local/share ~/.local/share/afl.rs";

/// Python's file made at `sys.argv[1]` by whoever runs it: `0`, or `1` and
/// why not.
const WRITE: &str = "import os, sys\n\
    try:\n    \
    os.close(os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT, 0o600)); print(0)\n\
    except OSError as e:\n    \
    print(1, os.strerror(e.errno))\n";

/// What the setup is run as, from the checkout copied into the machine:
/// the slots, and the run accounts of `roles`.
fn setup_command(roles: &str) -> String {
    format!(
        "cd atomos && sudo bash ci/host-setup.sh --slots {SLOTS} --runs {roles} subordinate-ids"
    )
}

/// The checks held, a line each -- `ok` or `FAIL` and what was held -- in
/// their order, as the rehearsal says them.
#[derive(Debug, Default)]
struct Tally {
    said: Vec<String>,
    failed: usize,
}

impl Tally {
    /// `what`: `got` is `wanted`.
    fn expect(&mut self, what: &str, wanted: &str, got: &str) {
        if wanted == got {
            self.said.push(format!("ok    {what}"));
        } else {
            self.failed += 1;
            self.said
                .push(format!("FAIL  {what}: wanted [{wanted}], got [{got}]"));
        }
    }

    /// `what` holds, or does not, with `why`.
    fn holds(&mut self, what: &str, held: bool, why: &str) {
        if held {
            self.said.push(format!("ok    {what}"));
        } else {
            self.failed += 1;
            self.said.push(format!("FAIL  {what}: {why}"));
        }
    }
}

/// The ranges of `/etc/subuid` or `/etc/subgid`, as `text`, that overlap
/// the one before them in the order of their starts: each by its user.
fn overlapping(text: &str) -> Vec<&str> {
    let mut ranges: Vec<(u64, u64, &str)> = text
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let user = fields.next()?;
            let start = fields.next()?.parse().ok()?;
            let count: u64 = fields.next()?.parse().ok()?;
            Some((start, start + count, user))
        })
        .collect();
    ranges.sort_unstable();
    ranges
        .windows(2)
        .filter(|pair| pair[1].0 < pair[0].1)
        .map(|pair| pair[1].2)
        .collect()
}

/// A listing's lines, sorted and joined by a space, as the checks compare
/// them.
fn sorted_words(listing: &str) -> String {
    let mut lines: Vec<&str> = listing.lines().filter(|line| !line.is_empty()).collect();
    lines.sort_unstable();
    lines.join(" ")
}

/// The machine the setup runs on, and where the setup's runs keep what
/// they said.
struct Host<'a> {
    /// The machine, reached as the person `t`, who may use sudo.
    machine: &'a Machine,
    /// The directory each run of the setup keeps its output in.
    at: &'a Path,
}

impl Host<'_> {
    /// `command` in the machine's part, as the person `t`, who may use
    /// sudo: what it said on its standard output, the last line's end
    /// taken off.
    fn run(&self, command: &str) -> String {
        let ran = self.machine.reach().run(command, Timeout::Build);
        String::from_utf8_lossy(&ran.stdout).trim_end().to_owned()
    }

    /// The setup with the run accounts of `roles`, its output kept as the
    /// `number`th run's: its status, and what it said.
    fn set_up(&self, number: u32, roles: &str) -> (i32, String) {
        let ran = self
            .machine
            .reach()
            .run(&setup_command(roles), Timeout::Build);
        let said = both_streams(&ran);
        std::fs::write(self.at.join(format!("setup-{number}.out")), &said).expect("kept");
        (ran.status.code().unwrap_or(-1), said)
    }

    /// `command` as `account` without its groups, as the build sandbox
    /// runs: what it said on both streams.
    fn as_run(&self, account: &str, command: &str) -> String {
        self.run(&format!(
            "sudo setpriv --reuid={account} --regid={account} --clear-groups -- {command} 2>&1"
        ))
    }

    /// A file made by `account` in `directory`, named for it: `0`, or `1`
    /// and why not.
    fn written_as(&self, account: &str, directory: &str) -> String {
        self.run(&format!(
            "sudo -u {account} python3 -c {} {directory}/from-{account} 2>&1",
            shell_word(WRITE)
        ))
    }

    /// Whose `path` is: its owner, its group and its mode.
    fn owned(&self, path: &str) -> String {
        self.run(&format!("stat -c %U:%G:%a {path}"))
    }
}

/// The checkout's `ci/` copied from `root`, the person's home closed, and
/// the setup run twice with the run accounts of `RUNS`, what the layout
/// before left planted after the first run: the person's home.
fn made_twice(host: &Host<'_>, root: &Path, held: &mut Tally) -> String {
    // The checkout's ci/; the person's home closed to everyone else.
    assert!(
        host.machine
            .reach()
            .run("mkdir atomos", Timeout::Answer)
            .status
            .success()
    );
    host.machine.reach().copy(&root.join("ci"), "atomos/ci");
    let closed = host.machine.reach().run("chmod 0700 ~", Timeout::Answer);
    assert!(closed.status.success(), "{}", both_streams(&closed));
    let home = host.run("printf %s \"$HOME\"");

    for number in 1..=2 {
        let (status, _) = host.set_up(number, RUNS);
        held.expect(
            &format!("host-setup --slots {SLOTS} --runs {RUNS}, run {number}"),
            "0",
            &status.to_string(),
        );
        if number == 1 {
            planted_before(host, held, &home);
        }
    }
    home
}

/// What the keepers keep and what the layout before left, with the
/// person's `home`, planted after the first run for the second to link or
/// take away.
fn planted_before(host: &Host<'_>, held: &mut Tally, home: &str) {
    // What the keeper advisories keeps, as it would write it, and AFL++'s
    // runtime as root moves it in: the second run links them. lane01's
    // cargo environment as the layout before wrote it: the second run
    // takes it away.
    let _ = host.run(&format!(
        "sudo -u advisories bash -c {}",
        shell_word(&format!(
            "cd {SNAPSHOT} && mkdir -p advisory-db-0123456789abcdef {INDEX_ENTRIES} && \
             echo calloop > {INDEX_ENTRIES}/calloop && touch atomos-refreshed db.lock"
        ))
    ));
    let _ = host.run("echo afl | sudo tee /opt/atomos/afl.rs/marker >/dev/null");
    let _ = host.run(&format!(
        "sudo -u lane01 bash -c {}",
        shell_word(&format!(
            "echo \"export RUSTUP_HOME={home}/.rustup\" > ~/.cargo/env && \
             echo \". \\\"\\$HOME/.cargo/env\\\"\" >> ~/.profile"
        ))
    ));
    // The way through the person's home to the toolchain, as the layout
    // before opened it for a slot: the second run takes it away.
    let _ = host.run(&format!(
        "command -v setfacl >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install \
         -y -q acl >/dev/null; mkdir -p ~/.rustup ~/.cargo/bin ~/.cargo/advisory-dbs \
         ~/.local/share/afl.rs; for way in {WAYS}; do setfacl -m u:lane01:x,u:lane100:x,u:qa:x \
         \"$way\"; done"
    ));
    held.expect(
        "the layout before's entries planted",
        "3",
        &host.run("getfacl -cp ~ | grep -c '^user:[a-z]'"),
    );
}

/// The person's `home` and its way to the toolchain with no ACL entry of a
/// run account's, and no run account entering it.
fn closed_to_runs(host: &Host<'_>, held: &mut Tally, home: &str) {
    held.expect(
        "no run account has an ACL entry on the person's home or its way to the toolchain",
        "",
        &host.run(&format!("getfacl -cp {WAYS} 2>&1 | grep '^user:[a-z]'")),
    );
    for account in ["lane01", "lane100", "qa", "candidate"] {
        held.expect(
            &format!("{account} does not enter the person's home"),
            "refused",
            &host.run(&format!(
                "sudo -u {account} test -e {home}/.profile && echo entered || echo refused"
            )),
        );
    }
}

/// The group `lanes` a system group, the slots' names, and
/// `/etc/atomos/accounts` naming each account, root's: the groups a run
/// account is in, `lanes` and `kvm` where the machine has it.
fn groups_and_accounts(host: &Host<'_>, held: &mut Tally) -> Vec<&'static str> {
    let gid = host.run("getent group lanes | cut -d: -f3");
    held.holds(
        &format!("lanes is a system group ({gid})"),
        gid.parse::<u32>().is_ok_and(|gid| gid < 1000),
        &format!("[{gid}]"),
    );
    let mut groups = vec!["lanes"];
    if host.run("getent group kvm >/dev/null && echo kvm") == "kvm" {
        groups.push("kvm");
    }
    let lanes: Vec<String> = (1..=SLOTS)
        .map(|number| format!("lane{number:02}"))
        .collect();
    held.expect(
        &format!("the slots are lane01 to lane{SLOTS}, each number spelled once"),
        &lanes.join(" "),
        &host.run("getent passwd | cut -d: -f1 | grep -E '^lane[0-9]+$' | sort -V | paste -sd' '"),
    );
    let runs: Vec<String> = lanes.iter().map(|lane| format!("run {lane}")).collect();
    held.expect(
        "/etc/atomos/accounts names the person, every run account and every keeper, and is \
         root's",
        &format!(
            "root:root:644|admin {ACCOUNT} {} run qa run research run candidate {}",
            runs.join(" "),
            KEEPERS.map(|keeper| format!("keeper {keeper}")).join(" ")
        ),
        &format!(
            "{}|{} {} {}",
            host.owned("/etc/atomos/accounts"),
            host.run("sort -V /etc/atomos/accounts | awk '$1 == \"admin\"' | paste -sd' '"),
            host.run("awk '$1 == \"run\"' /etc/atomos/accounts | paste -sd' '"),
            host.run("awk '$1 == \"keeper\"' /etc/atomos/accounts | paste -sd' '")
        ),
    );
    groups
}

/// Root's places and `/etc/atomos/build.env` root's, written by none else;
/// rustup Debian's, and its settings root's; the toolchain snapshot's
/// directory its keeper's alone.
fn root_places(host: &Host<'_>, held: &mut Tally) {
    for place in ROOT_PLACES {
        held.expect(
            &format!("{place} is root's, written by none else"),
            "root:root:755",
            &host.owned(place),
        );
    }
    held.expect(
        "/etc/atomos/build.env is root's, written by none else",
        "root:root:644",
        &host.owned("/etc/atomos/build.env"),
    );
    held.expect(
        "rustup is Debian's package, root's",
        "install ok installed|root:root:755",
        &format!(
            "{}|{}",
            host.run("dpkg-query -W -f '${Status}' rustup 2>&1"),
            host.owned("/usr/bin/rustup")
        ),
    );
    held.expect(
        "rustup's settings in root's home are root's",
        "root:root:644",
        &host.owned("/opt/atomos/rustup/settings.toml"),
    );
    held.expect(
        "the toolchain snapshot's directory is its keeper's alone",
        "releases:755",
        &host.run("stat -c %U:%a /opt/atomos/rustup/atomos-toolchain-snapshot"),
    );
}

/// The candidate stage's place its account's alone, where it writes its
/// word for releases to read; written by no slot and no keeper, and the
/// toolchain snapshot not by the candidate stage.
fn candidate_place(host: &Host<'_>, held: &mut Tally) {
    held.expect(
        "the candidate stage's place is its account's alone",
        "candidate:candidate:755",
        &host.owned("/opt/atomos/rustup/atomos-candidate"),
    );
    // The candidate stage writes its word in its place, which releases
    // reads, and writes nothing of the toolchain snapshot; no slot writes
    // its place.
    held.expect(
        "candidate writes its word in its place",
        "0",
        &host.run(&format!(
            "sudo -u candidate bash -c {} 2>&1; echo $?",
            shell_word("echo digest > /opt/atomos/rustup/atomos-candidate/gated")
        )),
    );
    held.expect(
        "releases reads the candidate stage's word",
        "digest",
        &host.run("sudo -u releases cat /opt/atomos/rustup/atomos-candidate/gated 2>&1"),
    );
    for (account, place) in [
        ("candidate", "/opt/atomos/rustup/atomos-toolchain-snapshot"),
        ("lane01", "/opt/atomos/rustup/atomos-candidate"),
        ("releases", "/opt/atomos/rustup/atomos-candidate"),
    ] {
        held.expect(
            &format!("{account}'s write into {place}: EACCES"),
            "1 Permission denied",
            &host.written_as(account, place),
        );
    }
}

/// Each keeper a system account with no login, in no group but its own.
fn keepers(host: &Host<'_>, held: &mut Tally) {
    for keeper in KEEPERS {
        held.expect(
            &format!("{keeper} is a keeper: a system account, no login, in no group but its own"),
            &format!("/var/lib/atomos/{keeper} /usr/sbin/nologin system {keeper}"),
            &host.run(&format!(
                "echo \"$(getent passwd {keeper} | cut -d: -f6,7 | tr : ' ') $([ \"$(id -u \
                 {keeper})\" -lt 1000 ] && echo system) $(id -nG {keeper})\""
            )),
        );
    }
}

/// Each run account of `HELD` held to what a run account is promised, in
/// `groups` and its own.
fn run_accounts(host: &Host<'_>, held: &mut Tally, groups: &[&str]) {
    for account in HELD {
        let account_home = host.run(&format!("getent passwd {account} | cut -d: -f6"));
        logs_in(host, held, account, &account_home, groups);
        uses_root_s_places(host, held, account, &account_home);
    }
}

/// `account`, whose home is `account_home`, logs in as itself, in `groups`
/// and its own, with one range of subordinate IDs each, lingering, unable
/// to use sudo, and its profile reading the build environment alone.
fn logs_in(host: &Host<'_>, held: &mut Tally, account: &str, account_home: &str, groups: &[&str]) {
    held.expect(
        &format!("{account} logs in as itself"),
        account,
        &host.run(&format!("sudo runuser -l {account} -c 'id -un' 2>&1")),
    );
    let mut wanted = groups.to_vec();
    wanted.push(account);
    held.expect(
        &format!("{account} is in {}", groups.join(" ")),
        &sorted_words(&wanted.join("\n")),
        &sorted_words(&host.run(&format!("id -nG {account} | tr ' ' '\\n'"))),
    );
    for kind in ["uid", "gid"] {
        held.expect(
            &format!("{account} has one range of sub{kind}s"),
            "1",
            &host.run(&format!("grep -c '^{account}:' /etc/sub{kind}")),
        );
    }
    held.expect(
        &format!("{account} lingers"),
        "yes",
        &host.run(&format!(
            "test -e /var/lib/systemd/linger/{account} && echo yes"
        )),
    );
    held.expect(
        &format!("{account} may not use sudo"),
        "refused",
        &host.run(&format!(
            "sudo -u {account} sudo -n true >/dev/null 2>&1 && echo granted || echo refused"
        )),
    );
    held.expect(
        &format!(
            "{account}'s profile reads the build environment once, and no cargo environment of \
             its own"
        ),
        "1|0|gone",
        &format!(
            "{}|{}|{}",
            host.run(&format!(
                "sudo grep -cxF '. /etc/atomos/build.env' {account_home}/.profile"
            )),
            host.run(&format!("sudo grep -c 'cargo/env' {account_home}/.profile")),
            host.run(&format!(
                "sudo test -e {account_home}/.cargo/env && echo there || echo gone"
            ))
        ),
    );
}

/// `account`, whose home is `account_home`, runs the toolchain and its
/// programs from root's places, links the snapshot's entries and AFL++'s
/// place and reads them without its groups, and writes into none of
/// `UNWRITTEN`.
fn uses_root_s_places(host: &Host<'_>, held: &mut Tally, account: &str, account_home: &str) {
    held.expect(
        &format!("{account}'s toolchain and programs are root's places"),
        "RUSTUP_HOME=/opt/atomos/rustup PATH=/opt/atomos/cargo/bin:",
        &host.run(&format!(
            "sudo -u {account} bash -lc {}",
            shell_word("echo \"RUSTUP_HOME=$RUSTUP_HOME PATH=${PATH%%:*}:\"")
        )),
    );
    held.expect(
        &format!("{account} links the snapshot's entries, not its locks"),
        &format!(
            "advisory-db-0123456789abcdef>{SNAPSHOT}/advisory-db-0123456789abcdef \
             atomos-index>{SNAPSHOT}/atomos-index \
             atomos-refreshed>{SNAPSHOT}/atomos-refreshed"
        ),
        &sorted_words(&host.run(&format!(
            "sudo find {account_home}/.cargo/advisory-dbs -mindepth 1 -maxdepth 1 -printf \
             '%f>%l\\n'"
        ))),
    );
    held.expect(
        &format!("{account} runs rustup over root's home, which it may not write"),
        "no installed toolchains|0",
        &host.run(&format!(
            "said=$(sudo -u {account} bash -lc 'rustup toolchain list' 2>&1); echo \"$said|$?\""
        )),
    );
    held.expect(
        &format!("{account} links AFL++'s place"),
        "/opt/atomos/afl.rs",
        &host.run(&format!("sudo readlink {account_home}/.local/share/afl.rs")),
    );
    held.expect(
        &format!("{account} without its groups reads AFL++'s place"),
        "afl",
        &host.as_run(
            account,
            &format!("cat {account_home}/.local/share/afl.rs/marker"),
        ),
    );
    held.expect(
        &format!("{account} without its groups reads the index entries"),
        "calloop",
        &host.as_run(
            account,
            &format!("cat {account_home}/.cargo/advisory-dbs/{INDEX_ENTRIES}/calloop"),
        ),
    );
    for place in UNWRITTEN {
        held.expect(
            &format!("{account}'s write into {place}: EACCES"),
            "1 Permission denied",
            &host.written_as(account, place),
        );
    }
}

/// No two ranges of subordinate IDs, of users or of groups, overlapping.
fn subordinate_ranges_apart(host: &Host<'_>, held: &mut Tally) {
    for kind in ["uid", "gid"] {
        held.expect(
            &format!("no two ranges of subordinate {kind}s overlap"),
            "",
            &overlapping(&host.run(&format!("cat /etc/sub{kind}"))).join(" "),
        );
    }
}

/// Between two slots, and a slot and a role's run account, each way: the
/// one's `kill(2)` and `ptrace(2)` of the other's process refused with
/// `EPERM`, and its write into the other's home with `EACCES`.
fn accounts_apart(host: &Host<'_>, held: &mut Tally) {
    // One account's process, from another: kill(2) and ptrace(2) refused,
    // and a write into its home. A session of its own: sudo's terminal
    // hangs up what is left in its own.
    for (from, to) in [
        ("lane01", "lane02"),
        ("lane99", "lane100"),
        ("lane100", "lane99"),
        ("qa", "lane01"),
        ("lane01", "qa"),
    ] {
        let pid = host.run(&format!(
            "sudo -u {to} bash -c {}",
            shell_word("setsid sleep 600 </dev/null >/dev/null 2>&1 & echo $!")
        ));
        let killed = host.run(&format!("sudo -u {from} kill -TERM {pid} 2>&1; echo rc=$?"));
        held.holds(
            &format!("{from}'s kill of {to}'s process: EPERM"),
            killed.contains("Operation not permitted") && killed.ends_with("rc=1"),
            &killed,
        );
        held.expect(
            &format!("{from}'s ptrace attach to {to}'s process: EPERM"),
            "-1 Operation not permitted",
            &host.run(&format!(
                "sudo -u {from} python3 -c {} {pid} 2>&1",
                shell_word(
                    "import ctypes, os, sys; c = ctypes.CDLL(None, use_errno=True); r = \
                     c.ptrace(16, int(sys.argv[1]), 0, 0); print(r, \
                     os.strerror(ctypes.get_errno()))"
                )
            )),
        );
        held.expect(
            &format!("{to}'s process lives on"),
            "alive",
            &host.run(&format!("sudo kill -0 {pid} && echo alive")),
        );
        let _ = host.run(&format!("sudo kill {pid}"));
        let to_home = host.run(&format!("getent passwd {to} | cut -d: -f6"));
        held.expect(
            &format!("{from}'s write into {to}'s home: EACCES"),
            "1 Permission denied",
            &host.written_as(from, &to_home),
        );
    }
}

/// A third run of the setup over lane01's cargo home made a link to
/// lane02's: lane01 refused and named, lane02's entries untouched and its
/// own set up again.
fn third_run_over_a_link(host: &Host<'_>, held: &mut Tally) {
    // A slot's cargo home made a link to the other's: the next run follows
    // it nowhere -- lane02's entries stay as they were -- refuses lane01
    // and says so, and sets lane02 up all the same: the link lane02
    // removed is there again.
    let listed = "sudo find /home/lane02/.cargo/advisory-dbs -mindepth 1 -printf '%f>%l\\n'";
    let before = sorted_words(&host.run(listed));
    let _ = host.run(&format!(
        "sudo -u lane01 bash -c {}",
        shell_word("cd && mv .cargo .cargo.own && ln -s /home/lane02/.cargo .cargo")
    ));
    let _ = host.run("sudo -u lane02 rm /home/lane02/.cargo/advisory-dbs/atomos-refreshed");
    let (third, third_said) = host.set_up(3, RUNS);
    held.expect(
        "a third run, over lane01's link, fails and names lane01",
        "1|host-setup: the account(s) lane01 could not be set up in their homes (above)",
        &format!("{third}|{}", third_said.lines().last().unwrap_or_default()),
    );
    held.expect(
        "lane02's entries untouched by it, and its own set up again",
        &before,
        &sorted_words(&host.run(listed)),
    );
}

/// Accounts there before that are no plain run account, named by
/// `--runs`, refused and none taken over; lane01's cargo home its own
/// again, and a plain account there before taken as a run account, in
/// `groups` and its own.
fn accounts_there_before(host: &Host<'_>, held: &mut Tally, groups: &[&str]) {
    // Accounts there before that are no plain run account, named by
    // --runs: a system account below UID_MIN and one above UID_MAX
    // (nobody), one in the sudo group, one in the person's group, and a
    // group's name with no account. The run is refused before anything is
    // made, and names each; none is taken over. The breaker: a plain
    // account there before is taken.
    let _ = host.run(&format!(
        "sudo useradd --create-home --groups sudo granted1; sudo useradd --create-home --groups \
         {ACCOUNT} peer1; sudo useradd --create-home plain1"
    ));
    let accounts_before = host.run("sudo cat /etc/atomos/accounts");
    let (fourth, fourth_said) = host.set_up(4, "qa,daemon,granted1,peer1,nobody,users");
    held.expect(
        "accounts that are no plain run account are refused, each named",
        &format!(
            "1|host-setup: daemon (a system account) granted1 (an account that may use sudo) \
             peer1 (in the person's group {ACCOUNT}) nobody (a system account) users (a group's \
             name): no plain run account, and none is taken over; nothing was set up"
        ),
        &format!(
            "{fourth}|{}",
            fourth_said.lines().last().unwrap_or_default()
        ),
    );
    held.expect(
        "none of them is taken over",
        &format!("{accounts_before}|daemon|granted1 sudo|peer1 {ACCOUNT}|nogroup|none"),
        &format!(
            "{}|{}|{}|{}|{}|{}",
            host.run("sudo cat /etc/atomos/accounts"),
            host.run("id -nG daemon"),
            host.run("id -nG granted1"),
            host.run("id -nG peer1"),
            host.run("id -nG nobody"),
            host.run("id -u users 2>/dev/null || echo none")
        ),
    );
    let _ = host.run(&format!(
        "sudo -u lane01 bash -c {}",
        shell_word("cd && rm .cargo && mv .cargo.own .cargo")
    ));
    let (fifth, _) = host.set_up(5, "qa,research,plain1");
    let mut wanted = groups.to_vec();
    wanted.push("plain1");
    held.expect(
        "a plain account there before is taken as a run account",
        &format!("0|{}|run plain1", sorted_words(&wanted.join("\n"))),
        &format!(
            "{fifth}|{}|{}",
            sorted_words(&host.run("id -nG plain1 | tr ' ' '\\n'")),
            host.run("grep -x 'run plain1' /etc/atomos/accounts")
        ),
    );
}

#[test]
#[ignore = "a rehearsal: the release tier's readme stage runs it"]
fn a_gate_host_s_slots_made_twice_on_a_new_debian_13_hold() {
    let root = repository_root();
    let workspace = atomos_testkit::qemu::workspace();
    let at = workspace.directory("slots");
    let machine = Machine::booted("slots", &DEBIAN_13, &pinned_images(), SIZE, &at);
    println!("{}", introduction(&machine));
    let host = Host {
        machine: &machine,
        at: &at,
    };

    let mut held = Tally::default();
    let home = made_twice(&host, &root, &mut held);
    closed_to_runs(&host, &mut held, &home);
    let groups = groups_and_accounts(&host, &mut held);
    root_places(&host, &mut held);
    candidate_place(&host, &mut held);
    keepers(&host, &mut held);
    run_accounts(&host, &mut held, &groups);
    subordinate_ranges_apart(&host, &mut held);
    accounts_apart(&host, &mut held);
    third_run_over_a_link(&host, &mut held);
    accounts_there_before(&host, &mut held, &groups);

    let second = std::fs::read_to_string(at.join("setup-2.out")).unwrap_or_default();
    let last: Vec<&str> = second.lines().rev().take(5).collect();
    for line in last.iter().rev() {
        println!("      {line}");
    }
    for line in &held.said {
        println!("{line}");
    }
    assert_eq!(
        held.failed,
        0,
        "a gate host's accounts, made twice on a new Debian 13, failed {} check(s) (the setup's \
         own output in {})",
        held.failed,
        at.display()
    );
    println!("  a gate host's accounts, made twice on a new Debian 13, hold");
}

#[test]
fn ranges_overlap_where_one_starts_before_the_one_beneath_it_ends() {
    assert_eq!(
        overlapping("lane01:100000:65536\nlane02:165536:65536\nt:231072:65536\n"),
        Vec::<&str>::new()
    );
    assert_eq!(
        overlapping("lane02:165535:65536\nlane01:100000:65536\n"),
        ["lane02"]
    );
}

#[test]
fn a_check_says_what_it_wanted_and_what_it_got() {
    let mut held = Tally::default();
    held.expect("one", "a", "a");
    held.expect("two", "a", "b");
    held.holds("three", false, "why");
    assert_eq!(
        held.said,
        [
            "ok    one",
            "FAIL  two: wanted [a], got [b]",
            "FAIL  three: why"
        ]
    );
    assert_eq!(held.failed, 2);
}
