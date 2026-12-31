// SPDX-License-Identifier: Apache-2.0

//! The workflow suite (roadmap M4.79; CONTRIBUTING §12, "Isolation never
//! stands in the way of use"): the real programs a person runs -- a
//! browser and its developer tools, a compiler, a debugger, a user
//! namespace of the person's own, git over SSH, a server on a port -- run
//! as the person, from a terminal of a desktop session, on one boot of an
//! image built with every restriction it ships.
//!
//! **One boot, many checks.** The machine is built once, with a developer's
//! packages (Q-575: the terminal stays fully usable), and every case runs on
//! it in turn.
//!
//! **As the Console's shell runs.** The Console's host service starts the
//! person's shell as a transient unit of the person's service manager in
//! `app.slice`, on a pseudo-terminal, with nothing confined
//! (`atomos-console-host`'s `shell`; the desktop's rulebook R18.4). That
//! service answers the Console's own window alone (its caller check,
//! R22.35), so each case is started the same way by `systemd-run --user`
//! from the person's SSH login: the same service manager, slice and
//! credentials, which are what every restriction is decided by -- its
//! output piped where the Console's has a terminal ([`script_of`]).
//!
//! **Walls hit.** Every refusal a case meets is a wall: a program that says
//! `Operation not permitted` or `Permission denied`, a record of the
//! kernel's for a system call seccomp refused or a path `AppArmor` denied,
//! and a packet the firewall dropped while the case ran. The expected count
//! is zero; a case that hits one, or that does not end with the output its
//! program documents, fails naming the case and the layer.
//!
//! **Breakers beside them.** What must stay refused is tried as well, and
//! must be refused: a program of the session attaching to a process it did
//! not start (Yama's scope 1, Q-577), and to the person's Secret Service, a
//! secret holder of class T that makes itself undumpable.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_config::expectations::reading::TESTD;
use atomos_qemu::machine;
use atomos_testkit::qemu::{card, described, plain};
use atomos_testkit::timeout::Timeout;

use super::alarms::{Desktop, a_desktop_with};
use super::booted::tail;
use super::desktop::PASSAGE;

/// The developer's packages the image carries for the suite, each a
/// program a case runs (Q-575): the C compiler and its library's headers
/// and static archive, which a Debian `gcc` only recommends; the debugger
/// and the tracer; Rust's toolchain; Node.js and npm; git and OpenSSH's
/// client. Not Debian's `uidmap`, whose `newuidmap` and `newgidmap` are
/// set-user-ID: every image with a person carries atomos's own at those
/// names, which ask the map service (decision 0325 point 7), and a
/// configuration that declares `uidmap` is refused.
pub(crate) const DEVELOPER_PACKAGES: &[&str] = &[
    "gcc",
    "libc6-dev",
    "gdb",
    "strace",
    "cargo",
    "nodejs",
    "npm",
    "git",
    "openssh-client",
];

/// What starts every line of the suite's evidence, which the run's log
/// keeps (know, not guess).
pub(crate) const EVIDENCE: &str = "WORKFLOW";

/// The longest one case may take, the bound of its unit: a toolchain's
/// first build on a guest under a build VM's load is a scenario's length.
fn patience() -> Duration {
    Timeout::Scenario.duration()
}

/// The machine: the person's desktop session with [`DEVELOPER_PACKAGES`],
/// memory and processors for a compiler beside the session, a screen for
/// its compositor to serve on, and `ada` logged in -- at the seat, where
/// the session opens at boot, and over SSH, where the test speaks to her.
pub(crate) fn a_developer_s_desktop(at: &Path) -> Desktop {
    let desktop = a_desktop_with(
        at,
        &format!("packages: [{}]\n", DEVELOPER_PACKAGES.join(", ")),
        |network| machine::Machine {
            memory: machine::mebibytes(4096),
            processors: std::num::NonZeroU32::new(2).expect("two"),
            cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
            display: machine::Display::Vga,
            ..described(at)
        },
        &[],
    )
    .0;
    seated(&desktop);
    desktop
}

/// Waits, within [`Timeout::Start`], until `ada`'s desktop session is
/// logind's active session on `seat0`: what hands her the seat's devices
/// (udev's `uaccess`, `/dev/kvm` among them), as at a real machine -- a
/// case run before it would meet a wall the person at the seat never does.
/// The event is the compositor's word on the console that it revealed the
/// session's content ([`PASSAGE`]): it draws on the seat's screen only as
/// the seat's active session, which logind's record then says once.
fn seated(desktop: &Desktop) {
    let said = plain(&desktop.machine.waiting_for(
        "the session's content revealed on the seat",
        Timeout::Start.duration(),
        |said| plain(said).contains(PASSAGE),
    ));
    assert!(
        said.contains(PASSAGE),
        "the desktop session revealed nothing on the seat:\n{}",
        tail(&said)
    );
    let sessions = desktop.as_ada(
        "loginctl --no-pager --no-legend list-sessions | while read -r session _; do \
         loginctl --no-pager show-session \"$session\" -p Name -p Seat -p Active \
         --value | paste -sd ' '; done",
    );
    assert!(
        sessions.lines().any(|line| line.trim() == "ada seat0 yes"),
        "ada has no active session at seat0 though the session was revealed:\n{sessions}"
    );
}

/// A workflow: what the person does, and what shows it was done.
pub(crate) struct Case {
    /// Its name, which its unit and its evidence carry.
    pub(crate) name: &'static str,
    /// What the person does, in a sentence.
    pub(crate) does: &'static str,
    /// The script the person's shell runs, in the case's own directory.
    pub(crate) script: String,
    /// What its programs say when they did what they document: every one
    /// is in its output.
    pub(crate) says: Vec<&'static str>,
}

/// A refusal a case met, and the layer that refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Wall {
    /// The layer: `program`, `seccomp`, `apparmor` or `firewall`.
    pub(crate) layer: &'static str,
    /// What says so: the line, or the count.
    pub(crate) record: String,
}

/// What a case came to.
pub(crate) struct Outcome {
    /// Its name.
    pub(crate) name: &'static str,
    /// What the person did.
    pub(crate) does: &'static str,
    /// How its shell ended: 0 where every command did.
    pub(crate) status: Option<i32>,
    /// What its programs said.
    pub(crate) said: String,
    /// What it should have said and did not.
    pub(crate) missing: Vec<&'static str>,
    /// The walls it hit.
    pub(crate) walls: Vec<Wall>,
    /// How long it took.
    pub(crate) took: Duration,
}

impl Outcome {
    /// Whether the workflow did what it documents, hitting no wall.
    pub(crate) fn held(&self) -> bool {
        self.status == Some(0) && self.missing.is_empty() && self.walls.is_empty()
    }
}

/// The program's own words for a refusal by a permission, in lower case:
/// `EPERM` and `EACCES` as `strerror` says them -- C's programs capitalise
/// them, Go's and Node's do not -- and by their names.
const REFUSALS: &[&str] = &[
    "operation not permitted",
    "permission denied",
    "eperm",
    "eacces",
];

/// The walls a program said, by its own words for a refusal, in any case.
pub(crate) fn said_walls(said: &str) -> Vec<Wall> {
    said.lines()
        .filter(|line| {
            let line = line.to_lowercase();
            REFUSALS.iter().any(|refusal| line.contains(refusal))
        })
        .map(|line| Wall {
            layer: "program",
            record: line.trim().to_owned(),
        })
        .collect()
}

/// The walls the kernel recorded: among `records`, the journal's entries
/// as `journalctl -o export` writes them -- a field a line, an empty line
/// between two entries -- the audit records, whichever way they reached the
/// journal: printed by the kernel where no audit daemon takes them
/// (`_TRANSPORT=kernel`, the type in the message, `type=1400`), or taken by
/// journald's audit socket (`_TRANSPORT=audit`, the type in `_AUDIT_TYPE`).
/// Type 1326 (`AUDIT_SECCOMP`) is a system call a filter ended a process
/// for -- a filter that answers with an error records nothing, and the
/// program's own words say that wall -- and type 1400 (`AUDIT_AVC`) a wall
/// where `AppArmor` denied. The type says the layer; each record's message
/// is kept whole. A record both ways carried counts twice: any count above
/// 0 fails the case. Until the one reader of `AppArmor`'s records lands
/// (M4.97), this is the suite's: it counts, and names nothing but the
/// layer.
pub(crate) fn recorded_walls(records: &str) -> Vec<Wall> {
    records
        .split("\n\n")
        .filter_map(|entry| {
            let field = |name: &str| {
                entry
                    .lines()
                    .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            };
            let message = field("MESSAGE")?;
            let kind = field("_AUDIT_TYPE").or_else(|| {
                let (_, after) = message.split_once("type=")?;
                after.split(|c: char| !c.is_ascii_digit()).next()
            })?;
            let layer = match kind {
                "1326" => "seccomp",
                "1400" if message.contains("apparmor=\"DENIED\"") => "apparmor",
                _ => return None,
            };
            Some(Wall {
                layer,
                record: message.trim().to_owned(),
            })
        })
        .collect()
}

/// The packets the firewall refused, by each rule that drops or rejects
/// and counts, in `ruleset` as `nft list ruleset` writes it: a rule's own
/// counter (`counter packets 3 bytes 180 drop`, `... reject with icmpx
/// admin-prohibited`), or the named counter it counts into (`counter name
/// "dropped.x" drop`), whose packets its object's block says (`counter
/// dropped.x { packets 3 bytes 180 }`), the rule named by its text without
/// the numbers. A chain's policy counts nothing, so a packet dropped by a
/// chain's end is not among them: the count is of the firewall's named
/// refusals -- floods, spoofed sources, the threat sets, a service's
/// narrowed reach.
pub(crate) fn drops(ruleset: &str) -> BTreeMap<String, u64> {
    let lines: Vec<&str> = ruleset.lines().map(str::trim).collect();
    let packets = |text: &str| {
        let (_, after) = text.split_once("packets ")?;
        after.split_whitespace().next()?.parse::<u64>().ok()
    };
    let mut drops = BTreeMap::new();
    let refusing = |line: &&&str| {
        line.ends_with(" drop") || line.ends_with(" reject") || line.contains(" reject with ")
    };
    for line in lines.iter().filter(refusing) {
        if let Some((rule, counted)) = line.split_once(" counter packets ") {
            let count = packets(&format!("packets {counted}")).unwrap_or_default();
            let verdict = counted
                .split_whitespace()
                .skip(3)
                .collect::<Vec<_>>()
                .join(" ");
            *drops
                .entry(format!("{rule} counter {verdict}"))
                .or_insert(0) += count;
        } else if let Some((_, named)) = line.split_once("counter name \"") {
            let name = named.split('"').next().unwrap_or_default();
            let count = lines
                .iter()
                .position(|object| *object == format!("counter {name} {{"))
                .and_then(|at| lines.get(at + 1))
                .and_then(|inside| packets(inside))
                .unwrap_or_default();
            drops.insert(format!("counter {name}"), count);
        }
    }
    drops
}

/// The script that runs `case` as the Console's shell runs: a unit of
/// `ada`'s service manager in `app.slice`, its output and its shell's
/// status said at its end, on a line of its own, as a program's last line
/// may lack its end (a page served does). Its output is piped rather than given a
/// terminal of its own: `systemd-run --pty` forwards a terminal only to a
/// caller that has one, which an SSH command has not, and no restriction is
/// decided by whether a program writes to a terminal. The unit ends with its
/// shell, and whatever the shell left running ends with it, so that a case
/// that fails halfway leaves no server behind; and it is bounded by
/// [`patience`], past which systemd ends it and the case fails.
fn script_of(case: &Case) -> String {
    format!(
        "set -u\nmkdir -p ~/workflows/{name}\ncd ~/workflows/{name}\n\
         cat > case.sh <<'WORKFLOW_CASE'\n{script}\nWORKFLOW_CASE\n\
         systemd-run --user --quiet --pipe --wait --collect --unit=workflow-{name} \
         --slice=app.slice --property=RuntimeMaxSec={bound} \
         --working-directory=\"$PWD\" /bin/bash -e case.sh 2>&1\n\
         printf '\\nworkflow-status=%s\\n' \"$?\"\n",
        name = case.name,
        script = case.script,
        bound = patience().as_secs(),
    )
}

/// The status a started case's shell ended with, as [`script_of`] says it.
fn status_of(said: &str) -> Option<i32> {
    said.lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("workflow-status="))
        .and_then(|status| status.parse().ok())
}

/// The journal's cursor now, from which a case's records are read.
fn journal_cursor(desktop: &Desktop) -> String {
    let said = desktop.as_root("journalctl -q -n 0 --show-cursor --no-pager");
    said.lines()
        .find_map(|line| line.strip_prefix("-- cursor: "))
        .unwrap_or_else(|| panic!("no cursor in:\n{said}"))
        .trim()
        .to_owned()
}

/// What the kernel said, and what journald's audit socket took, after
/// `cursor`: the journal's entries as [`recorded_walls`] reads them.
fn kernel_records_after(desktop: &Desktop, cursor: &str) -> String {
    desktop.as_root(&format!(
        "journalctl -q --no-pager -o export --after-cursor='{cursor}' _TRANSPORT=kernel \
         _TRANSPORT=audit || true"
    ))
}

/// The packets the firewall has dropped since boot, by rule ([`drops`]).
fn firewall_dropped(desktop: &Desktop) -> BTreeMap<String, u64> {
    drops(&desktop.as_root("nft list ruleset"))
}

/// `case` run on `desktop`, every wall it hit counted.
pub(crate) fn outcome_of(desktop: &Desktop, case: &Case) -> Outcome {
    let from = journal_cursor(desktop);
    let before = firewall_dropped(desktop);
    let began = Instant::now();
    let (_, said) = desktop.tried_as_ada(&script_of(case));
    let took = began.elapsed();
    let said = said.replace('\r', "");
    let mut walls = said_walls(&said);
    walls.extend(recorded_walls(&kernel_records_after(desktop, &from)));
    for (rule, after) in firewall_dropped(desktop) {
        let more = after.saturating_sub(before.get(&rule).copied().unwrap_or_default());
        if more > 0 {
            walls.push(Wall {
                layer: "firewall",
                record: format!("{more} packets dropped while it ran by: {rule}"),
            });
        }
    }
    let missing = case
        .says
        .iter()
        .copied()
        .filter(|wanted| !said.contains(wanted))
        .collect();
    Outcome {
        name: case.name,
        does: case.does,
        status: status_of(&said),
        said,
        missing,
        walls,
        took,
    }
}

/// The evidence of the workflows' `outcomes`, one line per case and per
/// wall, and the total, as the run's log keeps it.
pub(crate) fn evidence(outcomes: &[Outcome]) -> String {
    let mut out = String::new();
    for outcome in outcomes {
        let _ = writeln!(
            out,
            "{EVIDENCE} {} {} status={:?} walls={} took={:.1}s: {}",
            outcome.name,
            if outcome.held() { "held" } else { "FAILED" },
            outcome.status,
            outcome.walls.len(),
            outcome.took.as_secs_f64(),
            outcome.does
        );
        for wall in &outcome.walls {
            let _ = writeln!(
                out,
                "{EVIDENCE} {} wall layer={} {}",
                outcome.name, wall.layer, wall.record
            );
        }
        for missing in &outcome.missing {
            let _ = writeln!(out, "{EVIDENCE} {} missing {missing:?}", outcome.name);
        }
        for marked in marked(&outcome.said) {
            let _ = writeln!(out, "{EVIDENCE} {} said {marked}", outcome.name);
        }
    }
    let _ = writeln!(
        out,
        "{EVIDENCE} total walls={} workflows={}",
        outcomes
            .iter()
            .map(|outcome| outcome.walls.len())
            .sum::<usize>(),
        outcomes.len()
    );
    out
}

/// What a case's script marked for the evidence, held or not: its lines
/// beginning `workflow-` -- that a push was made, say -- but the status
/// its runner said.
fn marked(said: &str) -> Vec<&str> {
    said.lines()
        .map(str::trim)
        .filter(|line| line.starts_with("workflow-") && !line.starts_with("workflow-status="))
        .collect()
}

/// The evidence of the breakers' `outcomes`: each refused, or open with
/// what it said. A breaker's refusals are what it is for, never a wall.
pub(crate) fn refusals(outcomes: &[Outcome]) -> String {
    let mut out = String::new();
    for outcome in outcomes {
        let _ = writeln!(
            out,
            "{EVIDENCE} breaker {} {} status={:?} took={:.1}s: {}",
            outcome.name,
            if broken(outcome) { "refused" } else { "OPEN" },
            outcome.status,
            outcome.took.as_secs_f64(),
            outcome.does
        );
    }
    out
}

/// A C program the cases build: it says hello through `greet`, which the
/// debugger stops in, or waits to be attached to.
const PROGRAM: &str = r#"#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void greet(const char *who) {
    printf("workflow: hello from %s\n", who);
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "wait") == 0) {
        for (;;) {
            greet("a waiting program");
            sleep(1);
        }
    }
    greet("C");
    return 0;
}"#;

/// The page the local server serves, and the browser shows.
const PAGE: &str = "workflow-page-5d0b";

/// A server of the person's, in C: it serves [`PAGE`] on 127.0.0.1:8081 to
/// every connection until it is ended.
const SERVER: &str = r#"#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    const char *page = "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n"
                       "<html><body><p id=\"page\">workflow-page-5d0b</p></body></html>";
    int listening = socket(AF_INET, SOCK_STREAM, 0);
    int on = 1;
    setsockopt(listening, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons(8081)};
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listening, (struct sockaddr *)&at, sizeof at) != 0 || listen(listening, 8) != 0) {
        perror("workflow-server");
        return 1;
    }
    printf("workflow-server: listening\n");
    fflush(stdout);
    for (;;) {
        int client = accept(listening, NULL, NULL);
        if (client < 0) {
            continue;
        }
        char request[4096];
        (void)read(client, request, sizeof request);
        (void)send(client, page, strlen(page), MSG_NOSIGNAL);
        close(client);
    }
}"#;

/// Starts [`SERVER`] in the background of the person's shell and waits,
/// within a minute, until it says it listens -- by its own line, so no
/// probing connection reaches it first; where it ends instead, what it
/// said is shown and the case ends.
const SERVER_STARTED: &str = "../c/server > server.log 2>&1 & server=$!\n\
                              for _ in $(seq 600); do grep -q '^workflow-server: listening' \
                              server.log && break; kill -0 $server 2> /dev/null || \
                              { cat server.log; exit 1; }; sleep 0.1; done\n";

/// Waits in the person's shell until `127.0.0.1:<port>` answers, within a
/// minute: what follows a program started in the background.
fn until_listening(port: u16) -> String {
    format!(
        "for _ in $(seq 600); do (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null && break; \
         sleep 0.1; done\n"
    )
}

/// The cases of the suite: what a developer does at a desktop (Q-575),
/// each with what its program documents as done.
pub(crate) fn cases() -> Vec<Case> {
    let mut cases = building();
    cases.extend(reaching());
    cases
}

/// The cases that build and debug: a compiler, a debugger, a tracer and
/// the toolchains of two languages besides.
fn building() -> Vec<Case> {
    vec![
        Case {
            name: "c",
            does: "compiles C programs with gcc, dynamically and statically, and runs one",
            script: format!(
                "cat > hello.c <<'EOF'\n{PROGRAM}\nEOF\n\
                 gcc -g -O0 -o hello hello.c\n./hello\n\
                 gcc -static -o hello-static hello.c\n./hello-static\n\
                 cat > server.c <<'EOF'\n{SERVER}\nEOF\n\
                 gcc -O2 -Wall -o server server.c\n"
            ),
            says: vec!["workflow: hello from C"],
        },
        Case {
            name: "gdb",
            does: "debugs a program gdb starts: a breakpoint hit, its frame printed",
            script: "gdb -q -batch -ex 'break greet' -ex run -ex bt -ex continue \
                     ../c/hello\n"
                .to_owned(),
            says: vec!["Breakpoint 1, greet (", "#0  greet (", "#1  ", "main ("],
        },
        Case {
            name: "gdb-attach",
            does: "attaches gdb to a program it is the parent of, and ends it",
            // Attached once the program has said its first line, so that
            // gdb finds it rather than the shell it is started from: its
            // frame is main's with its own arguments.
            script: "(../c/hello wait > waited & for _ in $(seq 100); do test -s waited && \
                     break; sleep 0.1; done; exec gdb -q -batch -p $! -ex bt -ex kill)\n"
                .to_owned(),
            says: vec![" in main (argc=2, ", "killed]"],
        },
        Case {
            name: "strace",
            does: "traces a program's system calls with strace",
            script: "strace -f -o strace.log -e trace=write ../c/hello\ncat strace.log\n"
                .to_owned(),
            says: vec!["write(1, \"workflow: hello from C\\n\", 23) = 23"],
        },
        Case {
            name: "cargo",
            does: "builds and tests a Rust crate with no dependencies, offline",
            script: "rm -rf walls && cargo new --quiet --vcs none walls && cd walls\n\
                     printf '#[test]\\nfn it_holds() { assert_eq!(2 + 2, 4); }\\n' >> \
                     src/main.rs\n\
                     cargo build --offline\ncargo run --offline --quiet\n\
                     cargo test --offline\n"
                .to_owned(),
            says: vec!["Hello, world!", "test result: ok. 1 passed"],
        },
        Case {
            name: "npm",
            does: "runs a package's script with npm, offline",
            script: "cat > package.json <<'EOF'\n\
                     {\"name\": \"walls\", \"version\": \"1.0.0\", \"scripts\": \
                     {\"walls\": \"node -e \\\"console.log('workflow: npm ' + 6 * 7)\\\"\"}}\n\
                     EOF\nnpm run --offline walls\n"
                .to_owned(),
            says: vec!["workflow: npm 42"],
        },
    ]
}

/// The cases that reach beyond the shell: a container, another machine's
/// way in by SSH, a port, and a browser.
fn reaching() -> Vec<Case> {
    vec![
        Case {
            name: "user-namespace",
            does: "proves user namespaces: maps one of her own over her range of \
                   subordinate ids and gives a file to an id inside it",
            // `unshare --map-auto` maps the first range /etc/subuid and
            // /etc/subgid give her, through newuidmap and newgidmap -- atomos's
            // clients, which ask the map service, no set-ID bit anywhere
            // (decision 0325 point 7) --, to the
            // ids from 0, and the shell inside takes id 0 of it, as a
            // container's first process does -- her own id is no id inside;
            // the file given to 1:1 inside is the range's second id outside.
            // Made in a directory every id may write, below the case's own,
            // which every id may pass: an id of the range is no owner of
            // hers.
            script: "chmod 0711 . && rm -rf shared && mkdir -m 0777 shared\n\
                     first=$(sed -n \"s/^$(id -un):\\([0-9]*\\):65536$/\\1/p\" /etc/subuid)\n\
                     test -n \"$first\"\n\
                     unshare --map-auto --setuid 0 --setgid 0 sh -c 'touch shared/owned \
                     && chown 1:1 shared/owned && echo \"workflow-user-namespace-inside=$(id -u) \
                     $(stat -c %u:%g shared/owned)\"'\n\
                     echo \"workflow-user-namespace-outside=$(( $(stat -c %u shared/owned) - \
                     first )):$(( $(stat -c %g shared/owned) - first ))\"\n"
                .to_owned(),
            says: vec![
                "workflow-user-namespace-inside=0 1:1",
                "workflow-user-namespace-outside=1:1",
            ],
        },
        Case {
            name: "git-ssh",
            does: "clones a repository over SSH, from the person's own key, and pushes to it",
            script: "rm -rf origin.git work clone\n\
                     git init --quiet --bare --initial-branch=main origin.git\n\
                     git config --global user.name ada && git config --global user.email ada\n\
                     git init --quiet work && cd work\n\
                     echo workflow-git > file && git add file && git commit --quiet -m one\n\
                     git push --quiet ../origin.git HEAD:main\ncd ..\n\
                     export GIT_SSH_COMMAND=\"ssh -i $HOME/.ssh/workflow -o \
                     StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$HOME/.ssh/\
                     workflow_known_hosts -o BatchMode=yes\"\n\
                     address=$(ip -4 -o addr show scope global | sed -n \
                     's|.* inet \\([0-9.]*\\)/.*|\\1|p' | head -n 1)\n\
                     git clone --quiet ssh://ada@$address$PWD/origin.git clone\n\
                     cat clone/file\n\
                     cd clone && echo two >> file && git commit --quiet -am two && \
                     git push --quiet origin HEAD:main && echo workflow-pushed\n"
                .to_owned(),
            says: vec!["workflow-git", "workflow-pushed"],
        },
        Case {
            name: "server",
            does: "serves a page on a port and reaches it from the session",
            script: format!(
                "{SERVER_STARTED}exec 3<>/dev/tcp/127.0.0.1/8081\n\
                 printf 'GET / HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n' >&3 || \
                 {{ cat server.log; ss -tan 2>&1 || true; exit 1; }}\ncat <&3\n\
                 kill $server\ncat server.log\n"
            ),
            says: vec!["HTTP/1.0 200 OK", PAGE],
        },
        browser(),
    ]
}

/// The browser's case: Chromium opens a page the person's own server
/// serves, and its developer tools answer and take a client attaching --
/// a WebSocket handshake, whose accepting key RFC 6455 section 1.3 gives
/// for the sample key sent. What Chromium and the server logged is said at
/// its end, so that a refusal they log and go on past counts as a wall.
fn browser() -> Case {
    Case {
        name: "browser",
        does: "opens a page a local server serves in Chromium, and attaches to its \
               developer tools",
        script: format!(
            "{SERVER_STARTED}if ! chromium --headless --disable-gpu --no-first-run \
             --user-data-dir=$PWD/profile-a --dump-dom http://127.0.0.1:8081/ \
             2> chromium-page.log; then cat chromium-page.log; exit 1; fi\n\
             chromium --headless --disable-gpu --no-first-run \
             --user-data-dir=$PWD/profile-b --remote-debugging-port=9222 about:blank \
             2> chromium-tools.log & browser=$!\n{}\
             version=$( (exec 3<>/dev/tcp/127.0.0.1/9222; printf 'GET /json/version \
             HTTP/1.1\\r\\nHost: 127.0.0.1:9222\\r\\nConnection: close\\r\\n\\r\\n' >&3; \
             timeout 5 cat <&3) || true)\n\
             echo \"$version\"\n\
             path=$(sed -n 's|^DevTools listening on ws://[^/]*\\(/.*\\)$|\\1|p' \
             chromium-tools.log | head -n 1)\n\
             test -n \"$path\" || {{ cat chromium-tools.log; exit 1; }}\n\
             exec 4<>/dev/tcp/127.0.0.1/9222\n\
             printf 'GET %s HTTP/1.1\\r\\nHost: 127.0.0.1:9222\\r\\nUpgrade: \
             websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Key: \
             dGhlIHNhbXBsZSBub25jZQ==\\r\\nSec-WebSocket-Version: 13\\r\\n\\r\\n' \
             \"$path\" >&4\n\
             timeout 10 head -n 4 <&4 || true\nexec 4>&-\n\
             kill $browser $server\nwait $browser $server 2> /dev/null || true\n\
             cat chromium-page.log chromium-tools.log server.log\n",
            until_listening(9222)
        ),
        says: vec![
            PAGE,
            "\"webSocketDebuggerUrl\"",
            "HTTP/1.1 101 ",
            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        ],
    }
}

/// What must stay refused, beside the workflows (Q-577): each a script the
/// person's shell runs that ends with 0 only where the refusal came.
pub(crate) fn breakers() -> Vec<Case> {
    vec![
        Case {
            name: "stranger",
            does: "attaches gdb to a program of the person's it did not start: refused \
                   (Yama's scope 1)",
            script: "test \"$(cat /proc/sys/kernel/yama/ptrace_scope)\" = 1\n\
                     systemd-run --user --quiet --unit=workflow-stranger-target sleep 600\n\
                     target=$(systemctl --user show -P MainPID workflow-stranger-target)\n\
                     set +e\ngdb -q -batch -p \"$target\" -ex bt > attach.log 2>&1\nset -e\n\
                     systemctl --user stop workflow-stranger-target\n\
                     grep -q 'ptrace: Operation not permitted' attach.log\n\
                     echo workflow-refused-stranger\n"
                .to_owned(),
            says: vec!["workflow-refused-stranger"],
        },
        Case {
            name: "secret-holder",
            does: "attaches to the person's Secret Service, a secret holder of class T: \
                   refused, its memory and environment root's to read (undumpable)",
            script: "secret-tool lookup workflow nothing > /dev/null 2>&1 || true\n\
                     holder=$(systemctl --user show -P MainPID atomos-secret-service.service)\n\
                     test \"$holder\" -gt 0\n\
                     test \"$(stat -c %U /proc/$holder/environ)\" = root\n\
                     test \"$(stat -c %U /proc/$holder/mem)\" = root\n\
                     set +e\ngdb -q -batch -p \"$holder\" -ex bt > attach.log 2>&1\n\
                     cat /proc/$holder/environ > /dev/null 2> environ.log\nset -e\n\
                     grep -q 'ptrace: Operation not permitted' attach.log\n\
                     grep -q 'Permission denied' environ.log\n\
                     echo workflow-refused-secret-holder\n"
                .to_owned(),
            says: vec!["workflow-refused-secret-holder"],
        },
    ]
    .into_iter()
    .chain(maps_refused())
    .collect()
}

/// How a breaker of the map service readies its target: a process of the
/// person's in a user namespace of its own, unmapped, its number in
/// `$target` once the namespace is there -- told through the fifo `ready`,
/// written from inside it.
const UNMAPPED: &str = "unshare --user sh -c 'echo > ready; exec sleep 600' &\n\
                        target=$!\nread -r _ < ready\n";

/// The map service's socket (decision 0325 point 7), which the test's
/// daemon asks at.
const IDMAP_SOCKET: &str = "/run/atomos-idmap/de.ts13.atomos.IdMap";

/// What the client says before the service's reason, where the service
/// refused the map.
const REFUSED: &str = "newuidmap: the map was refused: ";

/// A breaker of the map service (decision 0325 point 7, class S): `target`
/// readies a process and puts its number in `$target`, `ask` asks the
/// service for a map of it, which must be refused -- a status other than 0,
/// and `refusal` in what the client or Varlink's tool said -- and the
/// process's users map be what it was before; `says` is the word the case
/// says once all of that held.
fn refused_map(
    (name, says): (&'static str, &'static str),
    does: &'static str,
    target: &str,
    ask: &str,
    refusal: &str,
) -> Case {
    Case {
        name,
        does,
        script: format!(
            "rm -f ready && mkfifo ready\n{target}\
             before=$(cat /proc/$target/uid_map 2> /dev/null || true)\n\
             set +e\n{ask} > map.log 2>&1\nstatus=$?\nset -e\ncat map.log\n\
             after=$(cat /proc/$target/uid_map 2> /dev/null || true)\n\
             test \"$status\" -ne 0\ngrep -qF -- \"{refusal}\" map.log\n\
             test \"$after\" = \"$before\"\necho {says}\n"
        ),
        says: vec![says],
    }
}

/// The maps the service must refuse the person, each asked from her shell
/// as a tool would (class S; REQ-ENV-30): of a process of another
/// account's -- the login daemon's, which her ids cannot show the
/// service, `hidepid=` --, of a namespace nested in one of hers, of one
/// mapped already, of a process ended and not yet reaped, an extent
/// outside her range, one that maps the machine's root, and a call whose
/// descriptor is no process's -- which no client of the image can make,
/// the clients opening the pidfd themselves and systemd 257's varlinkctl
/// handing no descriptor: the test's daemon makes it (`ask-map`). Those that
/// need root or another person -- root as the caller, a namespace of
/// another user's, one person holding the service's connections while
/// another is served -- are the map service's own test on a machine
/// without a desktop (`tests/qemu/idmap.rs`).
fn maps_refused() -> Vec<Case> {
    let mine = "newuidmap \"$target\" 0 \"$(id -u)\" 1";
    vec![
        refused_map(
            ("map-stranger", "workflow-refused-map-stranger"),
            "asks a map of the login daemon's process: refused, not hers",
            "target=$(systemctl show -P MainPID systemd-logind.service)\n",
            mine,
            REFUSED,
        ),
        refused_map(
            ("map-nested", "workflow-refused-map-nested"),
            "asks a map of a namespace inside one of hers: refused, no direct child of the \
             machine's first",
            "unshare --user --map-current-user sh -c 'unshare --user sh -c \
             \"echo \\$\\$ > ready; exec sleep 600\"' &\nread -r target < ready\n",
            mine,
            "is no direct child of the machine's first",
        ),
        refused_map(
            ("map-mapped", "workflow-refused-map-mapped"),
            "asks a map of a namespace of hers that has its map: refused, mapped already",
            "unshare --user --map-current-user sh -c 'echo > ready; exec sleep 600' &\n\
             target=$!\nread -r _ < ready\n",
            mine,
            "has its map already",
        ),
        refused_map(
            ("map-ended", "workflow-refused-map-ended"),
            "asks a map of a process of hers that ended and is not reaped: refused, gone",
            // The child outlives its shell's turn into `sleep`, which never
            // reaps it: a child that ended at once the shell itself reaped
            // before it turned (seen on the QEMU machine). It holds a pipe's
            // one writing end, so the end of what is read says it ended.
            "rm -f gone && mkfifo gone\n\
             sh -c 'sleep 1 > gone & echo $! > ready; exec sleep 600' &\n\
             read -r target < ready\ncat gone\n",
            mine,
            "the process ended before its map was written",
        ),
        refused_map(
            ("map-outside", "workflow-refused-map-outside"),
            "asks a map of ids outside her range: refused, not hers",
            UNMAPPED,
            "newuidmap \"$target\" 0 100 1",
            "extent 0 is refused: its outside ids are neither the caller's own nor in their \
             range",
        ),
        refused_map(
            ("map-root", "workflow-refused-map-root"),
            "asks a map of the machine's root: refused",
            UNMAPPED,
            "newuidmap \"$target\" 0 0 1",
            "extent 0 is refused: it maps the machine's root",
        ),
        refused_map(
            ("map-no-process", "workflow-refused-map-no-process"),
            "asks a map with a descriptor that is no process's pidfd: refused, not a process",
            UNMAPPED,
            &format!("{TESTD} ask-map {IDMAP_SOCKET} /dev/null"),
            "refused: de.ts13.atomos.IdMap.NotAProcess",
        ),
    ]
}

/// A breaker's outcome judged: it holds where the refusal came, and the
/// refusals it provoked are its own, never a wall.
pub(crate) fn broken(outcome: &Outcome) -> bool {
    outcome.status == Some(0) && outcome.missing.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies: R18.10. Technique: partition. Oracle: specification.
    #[test]
    fn a_program_s_refusal_is_a_wall_of_the_program_in_any_case_and_nothing_else_is() {
        // Partition over how programs say a refusal (strerror's words, as C
        // capitalises them and Go and Node do not, and the errno's name)
        // and over a line that says none.
        let said = "workflow: hello\nptrace: Operation not permitted.\n\
                    Error: open /x: permission denied\nnpm ERR! code EACCES\n\
                    fine\n";
        assert_eq!(
            said_walls(said),
            [
                "ptrace: Operation not permitted.",
                "Error: open /x: permission denied",
                "npm ERR! code EACCES",
            ]
            .map(|record| Wall {
                layer: "program",
                record: record.to_owned()
            })
        );
    }

    /// Verifies: R18.10. Technique: partition. Oracle: specification.
    #[test]
    fn the_kernel_s_records_are_walls_by_their_audit_type() {
        // The audit types of linux/audit.h: 1326 seccomp, 1400 an AVC, which
        // is a wall where AppArmor denied; an AVC it only allowed, and any
        // other kernel line, is none -- partitioned over the two ways a
        // record reaches the journal: printed by the kernel, the type in its
        // message, and taken by journald's audit socket, the type a field of
        // its own (journalctl's export format, entries apart by a line).
        let records = "_TRANSPORT=kernel\n\
                       MESSAGE=audit: type=1326 audit(1.2:3): auid=1000 syscall=101\n\n\
                       _TRANSPORT=kernel\n\
                       MESSAGE=audit: type=1400 audit(1.2:4): apparmor=\"DENIED\" op=\"open\"\n\n\
                       _TRANSPORT=kernel\n\
                       MESSAGE=audit: type=1400 audit(1.2:5): apparmor=\"ALLOWED\" op=\"open\"\n\n\
                       _TRANSPORT=kernel\nMESSAGE=usb 1-1: new device\n\n\
                       _TRANSPORT=audit\n_AUDIT_TYPE=1326\n\
                       MESSAGE=SECCOMP auid=1000 uid=1000 syscall=101\n\n\
                       _TRANSPORT=audit\n_AUDIT_TYPE=1400\n\
                       MESSAGE=AVC apparmor=\"DENIED\" operation=\"ptrace\"\n\n\
                       _TRANSPORT=audit\n_AUDIT_TYPE=1400\n\
                       MESSAGE=AVC apparmor=\"AUDIT\" operation=\"open\"\n\n\
                       _TRANSPORT=audit\n_AUDIT_TYPE=1300\nMESSAGE=SYSCALL arch=c000003e\n";
        let walls = recorded_walls(records);
        assert_eq!(
            walls.iter().map(|wall| wall.layer).collect::<Vec<_>>(),
            ["seccomp", "apparmor", "seccomp", "apparmor"]
        );
        assert_eq!(
            walls[3].record,
            "AVC apparmor=\"DENIED\" operation=\"ptrace\""
        );
    }

    /// Verifies: R18.10. Technique: partition. Oracle: specification.
    #[test]
    fn the_firewall_s_drops_are_the_counters_of_its_dropping_rules() {
        // nft(8)'s listing, partitioned over how a rule counts and what it
        // does: its own counter before its verdict, a named counter whose
        // packets the counter's own block says, a rule that rejects, and a
        // rule that accepts, which is not counted.
        let ruleset = "table inet atomos {\n\
                       \tcounter dropped.feed {\n\t\tpackets 4 bytes 240\n\t}\n\
                       \tchain input {\n\
                       \t\tip saddr @bogons counter packets 3 bytes 180 drop\n\
                       \t\ttcp dport 22 counter packets 9 bytes 540 accept\n\
                       \t\tip daddr @feed counter name \"dropped.feed\" drop\n\
                       \t\tct state invalid counter packets 2 bytes 80 drop\n\
                       \t\ttcp dport 25 counter packets 5 bytes 300 reject with tcp reset\n\
                       \t}\n}\n";
        assert_eq!(
            drops(ruleset),
            BTreeMap::from([
                ("counter dropped.feed".to_owned(), 4),
                ("ct state invalid counter drop".to_owned(), 2),
                ("ip saddr @bogons counter drop".to_owned(), 3),
                ("tcp dport 25 counter reject with tcp reset".to_owned(), 5),
            ])
        );
    }

    /// Verifies: R18.10. Technique: partition. Oracle: specification.
    #[test]
    fn a_case_s_marked_lines_are_its_evidence_and_its_status_and_its_programs_lines_none() {
        // Partition over a case's lines: what its script marks, the status
        // its runner says, and what its programs say.
        let said = "workflow-git\nclone\n  workflow-pushed\n\
                    workflow: hello from C\nworkflow-status=0\n";
        assert_eq!(marked(said), ["workflow-git", "workflow-pushed"]);
    }

    /// Verifies: R18.10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_case_s_status_is_the_last_one_its_runner_said() {
        assert_eq!(status_of("x\nworkflow-status=0\n"), Some(0));
        assert_eq!(
            status_of("workflow-status=1\r\nworkflow-status=2\n"),
            Some(2)
        );
        assert_eq!(status_of("nothing\n"), None);
    }
}
