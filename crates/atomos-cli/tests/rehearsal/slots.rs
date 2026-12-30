// SPDX-License-Identifier: Apache-2.0

//! A gate host's slots (CONTRIBUTING §2, `ci/host-setup.sh --slots`) made
//! on a new Debian 13 machine twice -- the second run has to leave the
//! first's state as it was -- and then held to what the script promises:
//! the group `lanes`, a system group; the users `lane01` and `lane02` in
//! it, each with one range of subordinate IDs of its own, none overlapping
//! another's, and lingering; each slot's environment, written once; the
//! person's advisory snapshot linked entry by entry, the locks not, and
//! AFL++'s place linked, each reached by the slot without its groups (as
//! the build sandbox runs) through a home and a data directory closed to
//! everyone else; `kill(2)` and `ptrace(2)` of one slot's process by the
//! other refused with `EPERM`. Last, a slot that makes its cargo home a
//! link to the other's: a third run follows no link of its making, and the
//! other slot's entries stay.
//!
//! The person's toolchain, cargo programs, snapshot and AFL++ are
//! stand-ins -- what the script links and opens a way to, not what it runs
//! -- and the snapshots' refreshes, which run in the setup, are the task
//! program's own (`cargo xtask schedule`), copied into the machine, which
//! has no Rust: the driver's own program, which the driver hands every job
//! ([`DRIVER`]). `cargo` there runs it, and `cargo-deny`, `cargo-audit` and
//! `curl` are stand-ins that write what the real ones would, without the
//! network (the refresh itself: `crates/atomos-xtask/tests/advisory_snapshot.rs`).
//! The scripts are this checkout's `ci/` and `rust-toolchain.toml` as they
//! stand, uncommitted changes included. The machine fetches Debian's
//! package `acl`, as a person's does.

use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;

use atomos_testkit::cloud::{DEBIAN_13, Machine, Size};
use atomos_testkit::timeout::Timeout;

use super::{both_streams, images, introduction, repository_root, shell_word};

/// The variable naming the driver's own program, the task program the
/// setup's snapshot jobs run.
const DRIVER: &str = "ATOMOS_CI_DRIVER";

/// Three runs of the setup and one package installed, in seconds: two
/// processors, 4 GiB, 20 GiB of disk.
const SIZE: Size = Size {
    processors: NonZeroU32::new(2).expect("not zero"),
    memory: NonZeroU64::new(4 * 1024).expect("not zero"),
    disk: 20,
};

/// The slots the setup is asked for, and what each is called.
const SLOTS: [&str; 2] = ["lane01", "lane02"];

/// What the setup is run as, from the checkout copied into the machine.
const SETUP: &str = "cd atomos && sudo bash ci/host-setup.sh --slots 2 acl subordinate-ids";

/// `cargo-deny fetch db`'s stand-in: one copy of the database, where the
/// configuration's `db-path` names.
const CARGO_DENY: &str = "#!/bin/sh\n\
    while [ $# -gt 0 ]; do [ \"$1\" = --config ] && config=$2; shift; done\n\
    db=$(sed -n 's/^db-path = \"\\(.*\\)\"$/\\1/p' \"$config\")\n\
    mkdir -p \"$db/advisory-db-0123456789abcdef/crates\"\n";

/// `cargo audit`'s stand-in: the index entry of every crate of the lock
/// `--file` names.
const CARGO_AUDIT: &str = "#!/bin/sh\n\
    while [ $# -gt 0 ]; do [ \"$1\" = --file ] && lock=$2; shift; done\n\
    cache=\"$CARGO_HOME/registry/index/index.crates.io-1949cf8c6b5b557f/.cache\"\n\
    sed -n 's/^name = \"\\(.*\\)\"$/\\1/p' \"$lock\" | while read -r name; do\n    \
    mkdir -p \"$cache/st/an\" && echo \"$name\" >\"$cache/st/an/$name\"\n\
    done\n";

/// `cargo xtask <task>`'s stand-in: the task program copied in.
const CARGO: &str = "#!/bin/sh\n\
    [ \"$1\" = xtask ] || { echo \"cargo: only xtask runs here\" >&2; exit 1; }\n\
    shift\n\
    exec \"$HOME/atomos-xtask\" \"$@\"\n";

/// `curl`'s stand-in: Rust's stable channel's manifest, as
/// static.rust-lang.org answers it, naming `release` the stable one.
fn curl(release: &str) -> String {
    format!("#!/bin/sh\nprintf '[pkg.rust]\\nversion = \"{release} (0000000 2026-12-24)\"\\n'\n")
}

/// The release `rust-toolchain.toml` pins: what the stand-in of the
/// channel's manifest says is the stable one.
fn pinned() -> String {
    let file = std::fs::read_to_string(repository_root().join("rust-toolchain.toml"))
        .expect("rust-toolchain.toml");
    file.lines()
        .find_map(|line| line.strip_prefix("channel = "))
        .map(|channel| channel.trim_matches('"').to_owned())
        .expect("a channel pinned")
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
fn sorted(listing: &str) -> String {
    let mut lines: Vec<&str> = listing.lines().filter(|line| !line.is_empty()).collect();
    lines.sort_unstable();
    lines.join(" ")
}

#[test]
#[ignore = "a rehearsal: the release tier's readme stage runs it"]
fn a_gate_host_s_slots_made_twice_on_a_new_debian_13_hold() {
    let program = std::env::var_os(DRIVER).unwrap_or_else(|| {
        panic!(
            "{DRIVER} names no task program to copy into the machine: the driver hands every job \
             its own; by hand, `cargo build --profile tooling -p atomos-xtask` and name \
             target/tooling/atomos-xtask"
        )
    });
    let root = repository_root();
    let workspace = atomos_testkit::qemu::workspace();
    let at = workspace.directory("slots");
    let machine = Machine::booted("slots", &DEBIAN_13, &images(), SIZE, &at);
    println!("{}", introduction(&machine));
    // The machine's part, as the person `t`, who may use sudo.
    let run = |command: &str| {
        let ran = machine.reach().run(command, Timeout::Build);
        String::from_utf8_lossy(&ran.stdout).trim_end().to_owned()
    };
    let write = |file: &str, contents: &str| {
        let written = machine
            .reach()
            .ssh(&format!("cat > {file}"))
            .stdin(contents)
            .output()
            .expect("ssh ran");
        assert!(
            written.status.success(),
            "{file}: {}",
            both_streams(&written)
        );
    };

    // The checkout's ci/ and its pin, and the task program.
    assert!(
        machine
            .reach()
            .run("mkdir atomos", Timeout::Answer)
            .status
            .success()
    );
    machine.reach().copy(&root.join("ci"), "atomos/ci");
    machine
        .reach()
        .copy(&root.join("rust-toolchain.toml"), "atomos/");
    machine.reach().copy(Path::new(&program), "atomos-xtask");
    let home = run("printf %s \"$HOME\"");

    // The person's places, stand-ins; the home and the data directory
    // closed to everyone else, as a hardened person's are.
    let made = machine.reach().run(
        "mkdir -p ~/.rustup/toolchains ~/.cargo/bin ~/.local/share/afl.rs && echo afl \
         >~/.local/share/afl.rs/marker && chmod 0700 ~ ~/.local ~/.local/share",
        Timeout::Answer,
    );
    assert!(made.status.success(), "{}", both_streams(&made));
    for (name, contents) in [
        ("cargo-deny", CARGO_DENY.to_owned()),
        ("cargo-audit", CARGO_AUDIT.to_owned()),
        ("cargo", CARGO.to_owned()),
        ("curl", curl(&pinned())),
    ] {
        write(&format!(".cargo/bin/{name}"), &contents);
    }
    write(".cargo/env", "export PATH=\"$HOME/.cargo/bin:$PATH\"\n");
    let profiled = machine.reach().run(
        "chmod +x ~/.cargo/bin/* atomos-xtask && echo '. \"$HOME/.cargo/env\"' >>~/.profile && \
         sudo apt-get update -q >/dev/null",
        Timeout::Build,
    );
    assert!(profiled.status.success(), "{}", both_streams(&profiled));

    let mut held = Tally::default();
    for number in 1..=2 {
        let setup = machine.reach().run(SETUP, Timeout::Build);
        std::fs::write(at.join(format!("setup-{number}.out")), both_streams(&setup)).expect("kept");
        held.expect(
            &format!("host-setup --slots 2, run {number}"),
            "0",
            &setup.status.code().unwrap_or(-1).to_string(),
        );
    }

    let gid = run("getent group lanes | cut -d: -f3");
    held.holds(
        &format!("lanes is a system group ({gid})"),
        gid.parse::<u32>().is_ok_and(|gid| gid < 1000),
        &format!("[{gid}]"),
    );
    let mut groups = vec!["lanes"];
    if run("getent group kvm >/dev/null && echo kvm") == "kvm" {
        groups.push("kvm");
    }
    // Without its groups, as the build sandbox runs.
    let as_slot = |slot: &str, command: &str| {
        run(&format!(
            "sudo setpriv --reuid={slot} --regid={slot} --clear-groups -- {command} 2>&1"
        ))
    };
    for slot in SLOTS {
        let slot_home = run(&format!("getent passwd {slot} | cut -d: -f6"));
        let mut wanted = groups.clone();
        wanted.push(slot);
        held.expect(
            &format!("{slot} is in {}", groups.join(" ")),
            &sorted(&wanted.join("\n")),
            &sorted(&run(&format!("id -nG {slot} | tr ' ' '\\n'"))),
        );
        for kind in ["uid", "gid"] {
            held.expect(
                &format!("{slot} has one range of sub{kind}s"),
                "1",
                &run(&format!("grep -c '^{slot}:' /etc/sub{kind}")),
            );
        }
        held.expect(
            &format!("{slot} lingers"),
            "yes",
            &run(&format!(
                "test -e /var/lib/systemd/linger/{slot} && echo yes"
            )),
        );
        held.expect(
            &format!("{slot}'s profile reads its environment once"),
            "1",
            &run(&format!(
                "sudo grep -cxF {} {slot_home}/.profile",
                shell_word(". \"$HOME/.cargo/env\"")
            )),
        );
        held.expect(
            &format!("{slot}'s RUSTUP_HOME is the person's"),
            &format!("RUSTUP_HOME={home}/.rustup"),
            &run(&format!(
                "sudo -u {slot} bash -lc {}",
                shell_word("echo \"RUSTUP_HOME=$RUSTUP_HOME\"")
            )),
        );
        held.expect(
            &format!("{slot} links the snapshot's entries, not its locks"),
            &format!(
                "advisory-db-0123456789abcdef>{home}/.cargo/advisory-dbs/advisory-db-0123456789abcdef \
                 atomos-index>{home}/.cargo/advisory-dbs/atomos-index \
                 atomos-refreshed>{home}/.cargo/advisory-dbs/atomos-refreshed"
            ),
            &sorted(&run(&format!(
                "sudo find {slot_home}/.cargo/advisory-dbs -mindepth 1 -maxdepth 1 -printf \
                 '%f>%l\\n'"
            ))),
        );
        held.expect(
            &format!("{slot} links AFL++'s place"),
            &format!("{home}/.local/share/afl.rs"),
            &run(&format!("sudo readlink {slot_home}/.local/share/afl.rs")),
        );
        held.expect(
            &format!("{slot} without its groups reads AFL++'s place"),
            "afl",
            &as_slot(slot, &format!("cat {slot_home}/.local/share/afl.rs/marker")),
        );
        held.expect(
            &format!("{slot} without its groups reads the index entries"),
            "calloop",
            &as_slot(
                slot,
                &format!(
                    "cat {slot_home}/.cargo/advisory-dbs/atomos-index/registry/index/\
                     index.crates.io-1949cf8c6b5b557f/.cache/st/an/calloop"
                ),
            ),
        );
        held.expect(
            &format!("{slot} without its groups passes the toolchain's place"),
            "yes",
            &as_slot(
                slot,
                &format!(
                    "sh -c {}",
                    shell_word(&format!("test -x {home}/.rustup && echo yes"))
                ),
            ),
        );
    }
    for kind in ["uid", "gid"] {
        held.expect(
            &format!("no two ranges of subordinate {kind}s overlap"),
            "",
            &overlapping(&run(&format!("cat /etc/sub{kind}"))).join(" "),
        );
    }
    held.expect(
        "nobody else may enter the person's home",
        "",
        &run("sudo -u nobody test -x \"$HOME\" && echo entered"),
    );

    // One slot's process, from the other: kill(2) and ptrace(2) refused. A
    // session of its own: sudo's terminal hangs up what is left in its own.
    let pid = run(&format!(
        "sudo -u lane02 bash -c {}",
        shell_word("setsid sleep 600 </dev/null >/dev/null 2>&1 & echo $!")
    ));
    let killed = run(&format!("sudo -u lane01 kill -TERM {pid} 2>&1; echo rc=$?"));
    held.holds(
        "lane01's kill of lane02's process: EPERM",
        killed.contains("Operation not permitted") && killed.ends_with("rc=1"),
        &killed,
    );
    held.expect(
        "lane01's ptrace attach to lane02's process: EPERM",
        "-1 Operation not permitted",
        &run(&format!(
            "sudo -u lane01 python3 -c {} {pid} 2>&1",
            shell_word(
                "import ctypes, os, sys; c = ctypes.CDLL(None, use_errno=True); r = \
                 c.ptrace(16, int(sys.argv[1]), 0, 0); print(r, os.strerror(ctypes.get_errno()))"
            )
        )),
    );
    held.expect(
        "lane02's process lives on",
        "alive",
        &run(&format!("sudo kill -0 {pid} && echo alive")),
    );
    let _ = run(&format!("sudo kill {pid}"));

    // A slot's cargo home made a link to the other's: the next run follows
    // it nowhere -- lane02's entries stay as they were -- refuses lane01
    // and says so, and sets lane02 up all the same: the stamp's link
    // lane02 removed is there again.
    let listed = "sudo find /home/lane02/.cargo/advisory-dbs -mindepth 1 -printf '%f>%l\\n'";
    let before = sorted(&run(listed));
    let _ = run(&format!(
        "sudo -u lane01 bash -c {}",
        shell_word("cd && mv .cargo .cargo.own && ln -s /home/lane02/.cargo .cargo")
    ));
    let _ = run("sudo -u lane02 rm /home/lane02/.cargo/advisory-dbs/atomos-refreshed");
    let third = machine.reach().run(SETUP, Timeout::Build);
    let third_said = both_streams(&third);
    std::fs::write(at.join("setup-3.out"), &third_said).expect("kept");
    held.expect(
        "a third run, over lane01's link, fails and names lane01",
        "1|host-setup: the slot(s) lane01 could not be set up in their homes (above)",
        &format!(
            "{}|{}",
            third.status.code().unwrap_or(-1),
            third_said.lines().last().unwrap_or_default()
        ),
    );
    held.expect(
        "lane02's entries untouched by it, and its own set up again",
        &before,
        &sorted(&run(listed)),
    );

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
        "a gate host's slots, made twice on a new Debian 13, failed {} check(s) (the setup's own \
         output in {})",
        held.failed,
        at.display()
    );
    println!("  a gate host's slots, made twice on a new Debian 13, hold");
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
