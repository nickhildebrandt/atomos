// SPDX-License-Identifier: Apache-2.0

//! The workflow suite (roadmap M4.79; CONTRIBUTING §12, "Isolation never
//! stands in the way of use"; the desktop's rulebook R18.10): the real
//! programs a developer runs -- a compiler, a debugger, a tracer, two
//! languages' toolchains, git over SSH, a server on a port, the browser
//! on the person's own page, a virtual machine of the kernel's -- run as
//! the person, from a terminal of a desktop session, on one boot of an
//! image built with every restriction it ships.
//!
//! **One boot, many checks.** The machine is built once with a developer's
//! packages (Q-575: the terminal stays fully usable), and every case runs
//! on it in turn, as the person at the seat: the suite waits until her
//! session is logind's active one on `seat0`, which hands her the seat's
//! devices (udev's `uaccess`, `/dev/kvm` among them).
//!
//! **As the Console's shell runs.** The Console's host starts the person's
//! shell as a transient unit of her service manager in `app.slice`, with
//! nothing confined (R18.4); that host answers the Console's own window
//! alone, so each case is started the same way by `systemd-run --user`
//! from her SSH login -- the same manager, slice and credentials, which
//! every restriction is decided by -- its output piped back.
//!
//! **Walls hit.** Every refusal a case meets is a wall: a line of its
//! programs that says `Operation not permitted` or `Permission denied`; a
//! record of the kernel's from the case's start on -- a system call a
//! seccomp filter logged (`AUDIT_SECCOMP`), a refusal of the mandatory
//! access control, or a record of a refusal's type no reader here can read,
//! which is counted rather than passed over; and a packet the firewall
//! dropped or rejected by a counting rule while the case ran. The expected
//! count is zero; a case that hits one, or that does not end with what its
//! programs document, fails naming the case, the layer and the record.
//!
//! **Breakers, each red without its wall.** What must stay refused is tried
//! as well: her debugger attaching to a program of hers it did not start
//! (Yama's scope 1, Q-577), and her debugger and her read of the
//! environment of her Secret Service, a secret holder of class T that makes
//! itself undumpable (decision 0139). Each is then tried with its own wall
//! alone taken away and must open: the scope set to 0 for the first; for
//! the second, the scope at 0 -- under which the undumpability alone still
//! refuses both -- and the holder made dumpable by root's debugger. Both
//! walls are put back and the refusals hold again. A holder of her own
//! that makes itself undumpable (`atomos-testd hold-undumpable`) shows its
//! condition (finding attack-r48-1): refused where its program was
//! executed in the machine's user namespace, where it is root's copy she
//! cannot read executed in a namespace of hers, and where it makes its own
//! namespace after its exec; attached where she executed it in a user
//! namespace of her own. And `/dev/kvm` is hers by the seat's `uaccess`
//! tag alone, systemd's own: refused her with its rule masked.
//!
//! **What waits** (roadmap M4.79): a user namespace mapped over the
//! person's subordinate ids, with the subordinate ids themselves (idmap);
//! `qemu-system` as the person runs it, for atomos-qemu's small test
//! machine; a USB serial adapter, handed to a program by a service
//! (13-devicehandover), never by an access list (D-20261231-0550-2);
//! the browser's developer tools; mail; Go; each restriction named by the
//! case that proves it (M4.173).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use atomos_config::schema::Target;
use atomos_qemu::machine::Display;
use atomos_test_world::refusal::{AUDIT_SECCOMP, Record};
use atomos_testkit::qemu::{self, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::traced::{GDB, attach_refused, environment_read, environment_refused, her_attach};
use crate::acceptance::alarms::{Desktop, a_desktop_with};
use crate::acceptance::booted::claim_held;
use crate::acceptance::desktop::{PASSAGE, its_hardware};

/// The developer's packages the image carries for the suite, each a
/// program a case runs (Q-575): the C compiler and its library's headers
/// and static archive, which a Debian `gcc` only recommends; the debugger
/// and the tracer; Rust's toolchain; Node.js and npm; git and OpenSSH's
/// client.
const DEVELOPER_PACKAGES: &[&str] = &[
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
/// keeps.
const EVIDENCE: &str = "WORKFLOW";

/// What a case's script marks for the evidence starts with this.
const MARKED: &str = "workflow-";

/// How long one case may run, the bound of its unit: a boot's length
/// ([`Timeout::Boot`]), well within the login's own bound
/// ([`Timeout::Scenario`]), so that a case that hangs is ended by systemd
/// and said as failed, rather than the login giving up on it. The cases
/// took seconds each on a build machine's guest.
fn case_bound() -> Duration {
    Timeout::Boot.duration()
}

/// A developer's workflow: what the person does, and what shows it done.
struct Workflow {
    /// Its name, which its unit and its evidence carry.
    name: &'static str,
    /// What the person does, in a sentence.
    does: &'static str,
    /// The script the person's shell runs, in the case's own directory.
    script: String,
    /// What its programs say when they did what they document: every one
    /// is in its output.
    says: Vec<&'static str>,
}

/// The layer a wall stood in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layer {
    /// The program's own words for a refusal of a permission.
    Program,
    /// A record of the kernel's that a seccomp filter logged a call.
    Seccomp,
    /// A refusal of the mandatory access control, as its record says it.
    AccessControl,
    /// A record of a refusal's type that does not read as one.
    Unread,
    /// A rule of the firewall that drops or rejects, and counted.
    Firewall,
}

impl Layer {
    /// The layer's word in the evidence.
    fn word(self) -> &'static str {
        match self {
            Self::Program => "program",
            Self::Seccomp => "seccomp",
            Self::AccessControl => "access-control",
            Self::Unread => "unread-record",
            Self::Firewall => "firewall",
        }
    }
}

/// A refusal a case met.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Wall {
    /// Where it stood.
    layer: Layer,
    /// What says so: the line, the record, or the rule and its count.
    record: String,
}

/// What a workflow came to.
struct Met {
    /// Its name.
    name: &'static str,
    /// What the person did.
    does: &'static str,
    /// How its shell ended: 0 where every command did.
    status: Option<i32>,
    /// What its programs said.
    said: String,
    /// What it should have said and did not.
    missing: Vec<&'static str>,
    /// The walls it hit.
    walls: Vec<Wall>,
    /// How long it took.
    took: Duration,
}

impl Met {
    /// Whether the workflow did what it documents, hitting no wall.
    fn done(&self) -> bool {
        self.status == Some(0) && self.missing.is_empty() && self.walls.is_empty()
    }
}

/// A program's own words for a refusal by a permission, in lower case:
/// `EPERM` and `EACCES` as `strerror(3)` says them -- C's programs
/// capitalise them, Node's do not -- and by the errors' names.
const REFUSALS: &[&str] = &[
    "operation not permitted",
    "permission denied",
    "eperm",
    "eacces",
];

/// The walls a case's programs said, by their own words for a refusal.
fn program_walls(said: &str) -> Vec<Wall> {
    said.lines()
        .filter(|line| {
            let line = line.to_lowercase();
            REFUSALS.iter().any(|refusal| line.contains(refusal))
        })
        .map(|line| Wall {
            layer: Layer::Program,
            record: line.trim().to_owned(),
        })
        .collect()
}

/// The walls the kernel recorded in `export`, the journal's entries of the
/// kernel's and the audit transport as `journalctl -o export` writes them:
/// each audit record read by the one reader of them
/// ([`atomos_test_world::refusal`]), once however many transports carried
/// it. A seccomp record is a wall; so is a record that is a refusal of the
/// mandatory access control, and a record of a refusal's type that does
/// not read as one -- another module's, or one the reader does not know --
/// which is counted, never passed over.
fn kernel_walls(export: &str) -> Vec<Wall> {
    let mut records = BTreeSet::new();
    let mut walls = Vec::new();
    for entry in atomos_journal_export::entries(export.as_bytes()) {
        let field = |name: &str| entry.text(name);
        let Some(message) = field("MESSAGE") else {
            continue;
        };
        let read = match field("_TRANSPORT") {
            Some("audit") => Some(Record::journalled(
                field("_AUDIT_TYPE").unwrap_or_default(),
                field("_AUDIT_ID").unwrap_or_default(),
                field("_SOURCE_REALTIME_TIMESTAMP").unwrap_or_default(),
                message,
            )),
            Some("kernel") => Record::printed(message),
            _ => None,
        };
        match read {
            Some(Ok(record)) => {
                records.insert(record);
            }
            Some(Err(unreadable)) => walls.push(Wall {
                layer: Layer::Unread,
                record: format!("{message}: {}", atomos_error::said(&unreadable)),
            }),
            None => {}
        }
    }
    for record in records {
        if record.kind == AUDIT_SECCOMP {
            walls.push(Wall {
                layer: Layer::Seccomp,
                record: format!("{} {}", record.stamp, record.body),
            });
            continue;
        }
        match record.refusal() {
            Ok(Some(refusal)) => walls.push(Wall {
                layer: Layer::AccessControl,
                record: format!("{} under {}", refusal.said(None), refusal.wall),
            }),
            Ok(None) => {}
            Err(unreadable) => walls.push(Wall {
                layer: Layer::Unread,
                record: format!(
                    "{} {}: {}",
                    record.stamp,
                    record.body,
                    atomos_error::said(&unreadable)
                ),
            }),
        }
    }
    walls
}

/// The packets each rule of the firewall that drops or rejects has
/// counted, in `listing` as `nft -j list ruleset` writes it (libnftables'
/// JSON, `libnftables-json(5)`): a rule's own counter (`{"counter":
/// {"packets": 3, ...}}`), or the named counter it counts into
/// (`{"counter": "<name>"}`), whose packets the counter's own object in the
/// listing says. A rule is named by its family, table, chain and handle,
/// and its comment where it has one. A counter the listing does not say
/// -- a named counter with no object of its table, or one without its
/// packets -- fails the suite naming the rule: a refusal is counted, never
/// passed over. What counts nothing is no wall here: a chain's policy and
/// a rule without a counter (the firewall's `ct state invalid drop`); a
/// case refused there fails by its missing output alone, with no layer
/// named, until each restriction names its case (roadmap M4.173).
fn refusing_counts(listing: &str) -> BTreeMap<String, u64> {
    let listed: atomos_json::Value = atomos_json::from_str(listing).unwrap_or_else(|error| {
        panic!(
            "nft's listing is no JSON: {}\n{listing}",
            atomos_error::said(&error)
        )
    });
    let entries = listed
        .get("nftables")
        .and_then(atomos_json::Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let text = |object: &atomos_json::Value, key: &str| {
        object
            .get(key)
            .and_then(atomos_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let named: BTreeMap<(String, String, String), u64> = entries
        .iter()
        .filter_map(|entry| entry.get("counter"))
        .filter_map(|counter| {
            let packets = counter.get("packets")?.as_u64()?;
            Some((
                (
                    text(counter, "family"),
                    text(counter, "table"),
                    text(counter, "name"),
                ),
                packets,
            ))
        })
        .collect();
    let mut counts = BTreeMap::new();
    for rule in entries.iter().filter_map(|entry| entry.get("rule")) {
        let Some(expressions) = rule.get("expr").and_then(atomos_json::Value::as_array) else {
            continue;
        };
        let refuses = expressions.iter().any(|expression| {
            expression.get("drop").is_some() || expression.get("reject").is_some()
        });
        if !refuses {
            continue;
        }
        let handle = rule
            .get("handle")
            .and_then(atomos_json::Value::as_u64)
            .unwrap_or_default();
        let comment = text(rule, "comment");
        let mut named_as = format!(
            "{} {} {} handle {handle}",
            text(rule, "family"),
            text(rule, "table"),
            text(rule, "chain")
        );
        if !comment.is_empty() {
            let _ = write!(named_as, " ({comment})");
        }
        for counter in expressions
            .iter()
            .filter_map(|expression| expression.get("counter"))
        {
            let packets = match counter.as_str() {
                Some(name) => named
                    .get(&(text(rule, "family"), text(rule, "table"), name.to_owned()))
                    .copied()
                    .unwrap_or_else(|| {
                        panic!(
                            "{named_as} counts into the counter {name}, which the listing \
                             does not hold:\n{listing}"
                        )
                    }),
                None => counter
                    .get("packets")
                    .and_then(atomos_json::Value::as_u64)
                    .unwrap_or_else(|| panic!("{named_as}'s counter says no packets:\n{listing}")),
            };
            *counts.entry(named_as.clone()).or_insert(0) += packets;
        }
    }
    counts
}

/// The walls of the firewall's refusals counted between `before` and
/// `after` ([`refusing_counts`]): each rule that counted more.
fn firewall_walls(before: &BTreeMap<String, u64>, after: &BTreeMap<String, u64>) -> Vec<Wall> {
    after
        .iter()
        .filter_map(|(rule, counted)| {
            let more = counted.saturating_sub(before.get(rule).copied().unwrap_or_default());
            (more > 0).then(|| Wall {
                layer: Layer::Firewall,
                record: format!("{more} packets refused while it ran by {rule}"),
            })
        })
        .collect()
}

/// The status a case's shell ended with, as [`as_her_terminal_runs`]
/// says it on its last line: none where it said none.
fn ended_with(said: &str) -> Option<i32> {
    said.lines()
        .rev()
        .find(|line| !line.trim().is_empty())?
        .trim()
        .strip_prefix("workflow-status=")?
        .parse()
        .ok()
}

/// The script that runs `workflow` as the Console runs the person's shell:
/// its script written to its own directory below `~/workflows`, and run by
/// `bash -e` as a unit of `ada`'s service manager in `app.slice` with its
/// output piped back -- `systemd-run --pty` forwards a terminal only to a
/// caller that has one, which an SSH command has not, and no restriction
/// is decided by whether a program writes to a terminal. The unit ends
/// with its shell and takes whatever the shell left running with it, and
/// is bounded by [`case_bound`]. The shell's status is said after it, on a
/// line of its own, as a program's last line may lack its end.
fn as_her_terminal_runs(workflow: &Workflow) -> String {
    format!(
        "set -u\nmkdir -p ~/workflows/{name}\ncd ~/workflows/{name}\n\
         cat > case.sh <<'ATOMOS_WORKFLOW_CASE'\n{script}\nATOMOS_WORKFLOW_CASE\n\
         systemd-run --user --quiet --pipe --wait --collect --expand-environment=no \
         --unit=atomos-workflow-{name} --slice=app.slice --property=Type=exec \
         --property=RuntimeMaxSec={bound} --working-directory=\"$PWD\" -- \
         /bin/bash -e case.sh 2>&1\n\
         printf '\\nworkflow-status=%s\\n' \"$?\"\n",
        name = workflow.name,
        script = workflow.script,
        bound = case_bound().as_secs(),
    )
}

/// The firewall's refusals counted so far, by rule ([`refusing_counts`]).
fn firewall_refusals(desktop: &Desktop) -> BTreeMap<String, u64> {
    refusing_counts(&desktop.as_root("nft -j list ruleset"))
}

/// `workflow` run on `desktop` as the person's shell runs it, every wall
/// it hit counted.
fn met_by(desktop: &Desktop, workflow: &Workflow) -> Met {
    let from = desktop.synced_cursor();
    let before = firewall_refusals(desktop);
    let began = Instant::now();
    let said = desktop
        .as_ada(&as_her_terminal_runs(workflow))
        .replace('\r', "");
    let took = began.elapsed();
    let mut walls = program_walls(&said);
    walls.extend(kernel_walls(&desktop.as_root(&format!(
        "journalctl --sync && journalctl -q --no-pager -o export --after-cursor='{from}' \
         _TRANSPORT=kernel _TRANSPORT=audit"
    ))));
    walls.extend(firewall_walls(&before, &firewall_refusals(desktop)));
    let missing = workflow
        .says
        .iter()
        .copied()
        .filter(|wanted| !said.contains(wanted))
        .collect();
    Met {
        name: workflow.name,
        does: workflow.does,
        status: ended_with(&said),
        said,
        missing,
        walls,
        took,
    }
}

/// The evidence of the workflows `met`: a line per case, per wall, per
/// line missing and per line its script marked, and the total, as the
/// run's log keeps it.
fn evidence(met: &[Met]) -> String {
    let mut out = String::new();
    for case in met {
        let _ = writeln!(
            out,
            "{EVIDENCE} {} {} status={:?} walls={} took={:.1}s: {}",
            case.name,
            if case.done() { "done" } else { "FAILED" },
            case.status,
            case.walls.len(),
            case.took.as_secs_f64(),
            case.does
        );
        for wall in &case.walls {
            let _ = writeln!(
                out,
                "{EVIDENCE} {} wall {} {}",
                case.name,
                wall.layer.word(),
                wall.record
            );
        }
        for missing in &case.missing {
            let _ = writeln!(out, "{EVIDENCE} {} missing {missing:?}", case.name);
        }
        for line in case
            .said
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with(MARKED) && !line.starts_with("workflow-status="))
        {
            let _ = writeln!(out, "{EVIDENCE} {} said {line}", case.name);
        }
    }
    let _ = writeln!(
        out,
        "{EVIDENCE} total walls={} workflows={}",
        met.iter().map(|case| case.walls.len()).sum::<usize>(),
        met.len()
    );
    out
}

/// Waits until `ada`'s desktop session is logind's active session on
/// `seat0`: what hands her the seat's devices (udev's `uaccess`), as at a
/// real machine -- a case run before it would meet a wall the person at
/// the seat never does. The event is the compositor's word on the console
/// that it revealed the session ([`PASSAGE`]), which it draws on the
/// seat's screen as its active session alone; logind's record then says
/// so once.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn seated(desktop: &Desktop) {
    let said = plain(&desktop.machine.until(&[PASSAGE], Timeout::Start.duration()));
    assert!(said.contains(PASSAGE), "no session revealed on the seat");
    let session = desktop.as_root(
        "id=$(loginctl show-seat seat0 -p ActiveSession --value); \
         loginctl show-session \"$id\" -p Name -p Active -p Seat",
    );
    println!("{EVIDENCE} seat0's active session:\n{session}");
    for line in ["Name=ada", "Active=yes", "Seat=seat0"] {
        assert!(
            session.lines().any(|said| said == line),
            "seat0's active session is not ada's:\n{session}"
        );
    }
}

/// A C program the cases build: it says hello through `greet`, which the
/// debugger stops in, or says it again every second until it is ended, for
/// a debugger to attach to.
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

/// The page the person's server serves, and the browser shows.
const PAGE: &str = "workflow-page-5d0b";

/// A server of the person's, in C: it serves a page holding its first
/// argument -- [`PAGE`] -- on 127.0.0.1:8081 to every connection until it
/// is ended, and says on its standard output, once, that it listens. It
/// answers once the request's head has come whole, its blank line read
/// (RFC 9112, section 2.1): a client may write the head in more than one
/// piece, and an answer to the first piece, the connection closed after
/// it, refuses its next write (`EPIPE`; QEMU run 9 of 2026-12-31).
const SERVER: &str = r#"#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "workflow-server: a page's text is its one argument\n");
        return 2;
    }
    char page[512];
    int length = snprintf(page, sizeof page,
                          "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n"
                          "<html><body><p id=\"page\">%s</p></body></html>\n",
                          argv[1]);
    if (length < 0 || (size_t)length >= sizeof page) {
        fprintf(stderr, "workflow-server: the page's text is too long\n");
        return 2;
    }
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
        size_t got = 0;
        for (;;) {
            ssize_t more = read(client, request + got, sizeof request - 1 - got);
            if (more <= 0) {
                break;
            }
            got += (size_t)more;
            request[got] = '\0';
            if (strstr(request, "\r\n\r\n") != NULL || got == sizeof request - 1) {
                break;
            }
        }
        (void)send(client, page, (size_t)length, MSG_NOSIGNAL);
        close(client);
    }
}"#;

/// A virtual machine of the person's, through the kernel's own interface
/// (`Documentation/virt/kvm/api.rst`): `/dev/kvm` opened, a machine made
/// with one page of memory at 0x1000 holding sixteen-bit code that adds
/// two registers, writes the sum's digit and a line's end to the serial
/// port 0x3f8 and halts, and one processor run until it halts -- each port
/// write an exit the program answers by keeping the byte. It says what the
/// guest wrote, or what refused it.
const VIRTUAL_MACHINE: &str = r#"#include <err.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>

int main(void) {
    const uint8_t code[] = {
        0xba, 0xf8, 0x03, /* mov $0x3f8, %dx */
        0x00, 0xd8,       /* add %bl, %al */
        0x04, '0',        /* add $'0', %al */
        0xee,             /* out %al, (%dx) */
        0xb0, '\n',       /* mov $'\n', %al */
        0xee,             /* out %al, (%dx) */
        0xf4,             /* hlt */
    };
    int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm < 0) err(1, "/dev/kvm");
    if (ioctl(kvm, KVM_GET_API_VERSION, NULL) != KVM_API_VERSION) errx(1, "another KVM API");
    int vm = ioctl(kvm, KVM_CREATE_VM, 0UL);
    if (vm < 0) err(1, "KVM_CREATE_VM");
    uint8_t *memory = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) err(1, "the guest's memory");
    memcpy(memory, code, sizeof code);
    struct kvm_userspace_memory_region region = {
        .slot = 0,
        .guest_phys_addr = 0x1000,
        .memory_size = 0x1000,
        .userspace_addr = (uint64_t)memory,
    };
    if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &region) < 0) err(1, "KVM_SET_USER_MEMORY_REGION");
    int vcpu = ioctl(vm, KVM_CREATE_VCPU, 0UL);
    if (vcpu < 0) err(1, "KVM_CREATE_VCPU");
    int size = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, NULL);
    if (size < (int)sizeof(struct kvm_run)) errx(1, "KVM_GET_VCPU_MMAP_SIZE");
    struct kvm_run *run = mmap(NULL, (size_t)size, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu, 0);
    if (run == MAP_FAILED) err(1, "the processor's run structure");
    struct kvm_sregs sregs;
    if (ioctl(vcpu, KVM_GET_SREGS, &sregs) < 0) err(1, "KVM_GET_SREGS");
    sregs.cs.base = 0;
    sregs.cs.selector = 0;
    if (ioctl(vcpu, KVM_SET_SREGS, &sregs) < 0) err(1, "KVM_SET_SREGS");
    struct kvm_regs regs = {.rip = 0x1000, .rax = 2, .rbx = 2, .rflags = 0x2};
    if (ioctl(vcpu, KVM_SET_REGS, &regs) < 0) err(1, "KVM_SET_REGS");
    char said[16];
    size_t length = 0;
    for (;;) {
        if (ioctl(vcpu, KVM_RUN, NULL) < 0) err(1, "KVM_RUN");
        switch (run->exit_reason) {
        case KVM_EXIT_HLT:
            printf("workflow-kvm: the guest said %.*s and halted\n", (int)length, said);
            return 0;
        case KVM_EXIT_IO: {
            if (run->io.direction != KVM_EXIT_IO_OUT || run->io.size != 1 || run->io.port != 0x3f8)
                errx(1, "a port the guest does not write");
            char byte = *((char *)run + run->io.data_offset);
            if (byte != '\n' && length < sizeof said) said[length++] = byte;
            break;
        }
        default:
            errx(1, "the guest exited by 0x%x", run->exit_reason);
        }
    }
}"#;

/// Starts the person's server, built by the C case, in the background of
/// the case's shell, serving [`PAGE`], and reads its first line -- that it
/// listens -- from its standard output, which the shell holds: the server's
/// own word that it is ready, never a probing connection. `$server` is its
/// process.
fn server_started() -> String {
    format!("exec 3< <(exec ../c/server {PAGE})\nserver=$!\nread -r ready <&3\necho \"$ready\"\n")
}

/// The cases of the suite: what a developer does at a desktop (Q-575),
/// each with what its programs document as done.
fn workflows() -> Vec<Workflow> {
    let mut workflows = building();
    workflows.extend(reaching());
    workflows
}

/// The cases that build and debug: a compiler, a debugger, a tracer, and
/// two languages' toolchains besides.
fn building() -> Vec<Workflow> {
    vec![
        Workflow {
            name: "c",
            does: "compiles C programs with gcc, dynamically and statically, and runs them",
            script: format!(
                "cat > hello.c <<'EOF'\n{PROGRAM}\nEOF\n\
                 gcc -g -O0 -o hello hello.c\n./hello\n\
                 gcc -static -o hello-static hello.c\n./hello-static\n\
                 cat > server.c <<'EOF'\n{SERVER}\nEOF\n\
                 gcc -O2 -Wall -o server server.c\n"
            ),
            says: vec!["workflow: hello from C\nworkflow: hello from C"],
        },
        Workflow {
            name: "gdb",
            does: "debugs her own program, which gdb starts: a breakpoint written into its \
                   code and hit, its frames printed",
            script: format!("{GDB} -ex 'break greet' -ex run -ex bt -ex continue ../c/hello\n"),
            says: vec![
                "Breakpoint 1, greet (",
                "#0  greet (",
                "main (",
                "exited normally]",
            ],
        },
        Workflow {
            name: "gdb-attach",
            does: "attaches gdb to a running program of hers that it is the parent of, and \
                   ends it",
            // gdb is made the program's parent: the subshell starts the
            // program, reads its first line -- it runs -- and becomes gdb.
            script: format!(
                "(exec 3< <(exec ../c/hello wait); read -r first <&3; echo \"$first\"; \
                 exec {GDB} -p $! -ex bt -ex kill)\n"
            ),
            says: vec![" in main (argc=2, ", "killed]"],
        },
        Workflow {
            name: "strace",
            does: "traces her program's system calls with strace",
            script: "strace -o calls -e trace=write ../c/hello\ncat calls\n".to_owned(),
            says: vec!["write(1, \"workflow: hello from C\\n\", 23) = 23"],
        },
        Workflow {
            name: "cargo",
            does: "builds, runs and tests a Rust crate with no dependencies, offline",
            script: "rm -rf walls && cargo new --quiet --vcs none walls && cd walls\n\
                     printf '#[test]\\nfn it_holds() { assert_eq!(2 + 2, 4); }\\n' >> \
                     src/main.rs\n\
                     cargo build --offline\ncargo run --offline --quiet\n\
                     cargo test --offline\n"
                .to_owned(),
            says: vec!["Hello, world!", "test result: ok. 1 passed"],
        },
        Workflow {
            name: "npm",
            does: "runs a package's script with npm, offline",
            script: "cat > package.json <<'EOF'\n\
                     {\"name\": \"walls\", \"version\": \"1.0.0\", \"scripts\": \
                     {\"walls\": \"node -e \\\"console.log('workflow-npm: ' + 6 * 7)\\\"\"}}\n\
                     EOF\nnpm_config_update_notifier=false npm run --offline walls\n"
                .to_owned(),
            says: vec!["workflow-npm: 42"],
        },
    ]
}

/// The cases that reach beyond the shell: another machine's way in by SSH,
/// a port, the browser and a virtual machine.
fn reaching() -> Vec<Workflow> {
    vec![
        Workflow {
            name: "git-ssh",
            does: "clones a repository over SSH with her own key, and pushes to it",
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
        Workflow {
            name: "server",
            does: "serves a page on a port and reaches it from the session",
            script: format!(
                "{}exec 4<>/dev/tcp/127.0.0.1/8081\n\
                 printf 'GET / HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n' >&4\ncat <&4\n\
                 kill $server\n",
                server_started()
            ),
            says: vec!["workflow-server: listening", "HTTP/1.0 200 OK", PAGE],
        },
        Workflow {
            name: "browser",
            does: "opens the page her own server serves in Chromium",
            script: format!(
                "{}chromium --headless=new --no-first-run \
                 --user-data-dir=\"$PWD/profile\" --dump-dom http://127.0.0.1:8081/ \
                 2> chromium.log || {{ cat chromium.log; exit 1; }}\n\
                 kill $server\ncat chromium.log\n",
                server_started()
            ),
            says: vec![PAGE],
        },
        Workflow {
            name: "kvm",
            does: "runs a virtual machine of her own through /dev/kvm, which is hers at the seat",
            // Hers by the seat's grant: the node is no other's to write
            // (its mode), and an access list says more (`+`, ls(1)), which
            // udev's `uaccess` tag -- among the device's current tags --
            // has logind write for the seat's active session.
            script: format!(
                "cat > kvm.c <<'EOF'\n{VIRTUAL_MACHINE}\nEOF\n\
                 gcc -O2 -Wall -o kvm kvm.c\n\
                 echo \"workflow-kvm-node $(ls -l /dev/kvm)\"\n\
                 echo \"workflow-kvm-tags $(udevadm info --query=property --name=/dev/kvm | \
                 sed -n 's/^CURRENT_TAGS=//p')\"\n./kvm\n"
            ),
            says: vec![
                "workflow-kvm-node crw-rw----+ ",
                ":uaccess:",
                "workflow-kvm: the guest said 4 and halted",
            ],
        },
    ]
}

/// Verifies: R18.4, R18.10, REQ-SEC-126, REQ-SEC-131. Technique: scenario,
/// fault-injection. Oracle: specification (Q-575, Q-577; decision 0139's
/// class T), each program's documented output, and the kernel's
/// `Documentation/admin-guide/LSM/Yama.rst` and `proc(5)`.
#[test]
fn a_developer_s_workflows_hit_no_wall_and_each_breaker_is_refused_by_its_own_wall() {
    // The workflow suite (M4.79): on one boot of a desktop session with a
    // developer's packages, every restriction the image ships in force,
    // each workflow runs as ada's Console runs her shell, once she is at
    // the seat, and ends with what its programs document, hitting no wall:
    // no refusal by the program, the kernel's seccomp or access control,
    // or the firewall. Beside them, the breakers: her debugger attaching
    // to a program of hers it did not start, and to her Secret Service --
    // each refused, then open with its own wall taken away, then refused
    // again with the wall back; to holders of hers in and out of a user
    // namespace of her own; and /dev/kvm without the seat's tag.
    let memory = atomos_qemu::machine::mebibytes(4096);
    let _machines = qemu::declared(Machines::of(1, memory, Display::OF_A_MACHINE));
    let at = workspace();
    let began = Instant::now();
    let (desktop, said) = a_desktop_with(
        &at,
        "",
        &format!("packages: [{}]\n", DEVELOPER_PACKAGES.join(", ")),
        |network| atomos_qemu::machine::Machine {
            memory,
            ..its_hardware(&at, network)
        },
        &[],
        Target::Vm,
    );
    // Who may write through /proc/<pid>/mem is the image's: its tracer
    // alone, under the scope its desktop session decides, each claimed.
    for claim in [
        "hardening:ptrace",
        "hardening:kernel/command_line",
        "hardening:kernel/proc_mem",
    ] {
        assert!(claim_held(&said, claim), "{claim}");
    }
    let cmdline = desktop.as_ada("cat /proc/cmdline");
    assert!(
        cmdline
            .split_whitespace()
            .any(|word| word == "proc_mem.force_override=ptrace"),
        "{cmdline}"
    );
    seated(&desktop);
    println!("{EVIDENCE} booted and seated after {:?}", began.elapsed());
    // Her key for git over SSH: the one the test logs in with, which her
    // machine's sshd takes as hers.
    desktop.as_ada("mkdir -p ~/.ssh && chmod 700 ~/.ssh");
    desktop.write_as_ada(
        ".ssh/workflow",
        &std::fs::read(at.join("key")).expect("the test's key"),
    );
    desktop.as_ada("chmod 600 ~/.ssh/workflow");

    let met: Vec<Met> = workflows()
        .iter()
        .map(|workflow| met_by(&desktop, workflow))
        .collect();
    println!("{}", evidence(&met));
    let failed: Vec<String> = met
        .iter()
        .filter(|case| !case.done())
        .map(|case| format!("{}:\n{}", case.name, case.said))
        .collect();
    assert_eq!(
        failed,
        Vec::<String>::new(),
        "workflows that hit a wall or did not do what they document:\n{}",
        evidence(&met)
    );

    a_program_she_did_not_start_is_refused_by_the_scope(&desktop);
    her_secret_service_is_refused_by_its_undumpability(&desktop);
    a_holder_she_executes_in_a_namespace_of_her_own_is_hers_to_trace(&desktop);
    her_virtual_machines_are_hers_by_the_seat_s_tag_alone(&desktop);
    println!(
        "{EVIDENCE} the suite took {:?} from power-on",
        began.elapsed()
    );
}

/// The breaker of Yama's scope 1 (Q-577): her `gdb -p` of a program of
/// hers started in another terminal -- no descendant of the debugger's --
/// is refused; with the scope set to 0 by root it attaches and prints the
/// program's frame; with the scope back at 1 it is refused again.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn a_program_she_did_not_start_is_refused_by_the_scope(desktop: &Desktop) {
    desktop.as_ada(
        "systemd-run --user --quiet --unit=atomos-workflow-stranger --slice=app.slice \
         --property=Type=exec -- /usr/bin/sleep infinity",
    );
    let stranger = desktop.as_ada("systemctl --user show -P MainPID atomos-workflow-stranger");
    let stranger = stranger.trim();
    let scope = || desktop.as_root("cat /proc/sys/kernel/yama/ptrace_scope");
    assert_eq!(scope().trim(), "1");
    let refused = her_attach(desktop, stranger);
    println!("{EVIDENCE} breaker stranger, scope 1:\n{refused}");
    assert!(attach_refused(&refused), "{refused}");

    desktop.as_root("echo 0 > /proc/sys/kernel/yama/ptrace_scope");
    let open = her_attach(desktop, stranger);
    println!("{EVIDENCE} breaker stranger, its wall taken away (scope 0):\n{open}");
    desktop.as_root("echo 1 > /proc/sys/kernel/yama/ptrace_scope");
    assert_eq!(scope().trim(), "1");
    assert!(!attach_refused(&open), "{open}");
    assert!(open.contains("#0 "), "{open}");

    let again = her_attach(desktop, stranger);
    println!("{EVIDENCE} breaker stranger, its wall back:\n{again}");
    assert!(attach_refused(&again), "{again}");
    desktop.as_ada("systemctl --user stop atomos-workflow-stranger");
}

/// `prctl(2)`'s `PR_SET_DUMPABLE` (`include/uapi/linux/prctl.h`): what root's
/// debugger calls in the Secret Service, with 1, to take its wall away.
const PR_SET_DUMPABLE: u8 = 4;

/// The breaker of the Secret Service's undumpability (decision 0139, class
/// T): her debugger and her read of its environment are refused; with
/// Yama's scope set to 0 by root, which lets her trace every process of
/// hers, both stay refused -- by the undumpability alone; made dumpable as
/// well, by root's debugger -- a call of `prctl(PR_SET_DUMPABLE, 1)` in
/// the service, which nothing of hers could make -- both open; with the
/// scope back at 1 and the service started again, both are refused again.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn her_secret_service_is_refused_by_its_undumpability(desktop: &Desktop) {
    let holder = || {
        desktop
            .as_ada(
                "systemctl --user start atomos-secret-service.service && \
                 systemctl --user show -P MainPID atomos-secret-service.service",
            )
            .trim()
            .to_owned()
    };
    let pid = holder();
    let refused = her_attach(desktop, &pid);
    println!("{EVIDENCE} breaker secret-holder:\n{refused}");
    assert!(attach_refused(&refused), "{refused}");
    assert!(environment_refused(&refused), "{refused}");

    desktop.as_root("echo 0 > /proc/sys/kernel/yama/ptrace_scope");
    let undumpable = her_attach(desktop, &pid);
    println!("{EVIDENCE} breaker secret-holder, scope 0, undumpable:\n{undumpable}");
    let dumpable = desktop.as_root(&format!(
        "{GDB} -p {pid} -ex 'call (int) prctl({PR_SET_DUMPABLE}, 1, 0, 0, 0)' 2>&1"
    ));
    println!("{EVIDENCE} root made the Secret Service dumpable:\n{dumpable}");
    let open = her_attach(desktop, &pid);
    println!("{EVIDENCE} breaker secret-holder, its wall taken away (scope 0, dumpable):\n{open}");
    desktop.as_root("echo 1 > /proc/sys/kernel/yama/ptrace_scope");
    assert_eq!(
        desktop
            .as_root("cat /proc/sys/kernel/yama/ptrace_scope")
            .trim(),
        "1"
    );
    desktop.as_ada("systemctl --user restart atomos-secret-service.service");
    assert!(attach_refused(&undumpable), "{undumpable}");
    assert!(environment_refused(&undumpable), "{undumpable}");
    assert!(dumpable.contains("$1 = 0"), "{dumpable}");
    assert!(!attach_refused(&open) && open.contains("#0 "), "{open}");
    assert!(environment_read(&open), "{open}");

    let again = holder();
    assert_ne!(again, pid, "the Secret Service was not started again");
    let refused = her_attach(desktop, &again);
    println!("{EVIDENCE} breaker secret-holder, started again:\n{refused}");
    assert!(attach_refused(&refused), "{refused}");
    assert!(environment_refused(&refused), "{refused}");
}

/// systemd's rule that tags `/dev/kvm` for the seat
/// (`SUBSYSTEM=="misc", KERNEL=="kvm", TAG+="uaccess"`), and its mask: a
/// file of the same name in `/run`, which udev reads before `/usr/lib`, that
/// is `/dev/null`.
const UACCESS_MASK: &str = "/run/udev/rules.d/70-uaccess.rules";

/// Root's script that has udev read its rules again and `/dev/kvm`'s event
/// once more, `first` before it, and says the node, its current tags and
/// its tags as the `kvm` case says them. Where `anew`, the device is first
/// removed in udev's view and the node made anew -- with the owner, group
/// and mode udev gives it and no access list -- before its event is
/// added: a node keeps its access list, and udev a device's tags
/// (`TAGS=`, which `TAG==` and with it the seat's grant of 73-seat-late
/// match), from before for as long as the device is not removed, whatever
/// its rules say now.
fn kvm_read_again(first: &str, anew: bool) -> String {
    let (made, action) = if anew {
        (
            "udevadm trigger --settle --action=remove --name-match=/dev/kvm\nrm /dev/kvm\n\
             mknod -m 0660 /dev/kvm c $(tr : ' ' < /sys/class/misc/kvm/dev)\n\
             chgrp kvm /dev/kvm\necho \"workflow-kvm-anew $(ls -l /dev/kvm)\"\n",
            "add",
        )
    } else {
        ("", "change")
    };
    format!(
        "set -e\n{first}\nudevadm control --reload\n{made}\
         udevadm trigger --settle --action={action} --name-match=/dev/kvm\n\
         echo \"workflow-kvm-node $(ls -l /dev/kvm)\"\n\
         echo \"workflow-kvm-tags $(udevadm info --query=property --name=/dev/kvm | \
         sed -n 's/^CURRENT_TAGS=//p')\"\n\
         echo \"workflow-kvm-sticky $(udevadm info --query=property --name=/dev/kvm | \
         sed -n 's/^TAGS=//p')\"\n"
    )
}

/// The current tags of `/dev/kvm` in what [`kvm_read_again`] said.
fn kvm_tags(said: &str) -> &str {
    said.lines()
        .find_map(|line| line.strip_prefix("workflow-kvm-tags "))
        .unwrap_or_else(|| panic!("no current tags said:\n{said}"))
}

/// Her open of `/dev/kvm` for reading and writing, as a virtual machine's
/// program opens it: `kvm opened`, or what the shell said where the kernel
/// refused it.
const HER_OPEN_OF_KVM: &str =
    "if said=$( (: <> /dev/kvm) 2>&1); then echo 'kvm opened'; else echo \"$said\"; fi";

/// The breaker of the seat's tag on `/dev/kvm` (Q-575; review finding 1):
/// she is in no group of the device, so its `uaccess` tag -- which systemd's
/// own rule gives it, atomos none -- is what hands it to her. With that rule
/// masked, the device removed and added again in udev's view and the node
/// made anew, the node carries no `uaccess` tag and her open is refused;
/// with the rule back, the tag and her access list are back and her open
/// succeeds.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn her_virtual_machines_are_hers_by_the_seat_s_tag_alone(desktop: &Desktop) {
    let named = desktop.as_root(
        "grep -H 'KERNEL==\"kvm\"' /usr/lib/udev/rules.d/*.rules /etc/udev/rules.d/*.rules",
    );
    println!("{EVIDENCE} breaker kvm, udev's rules of kvm:\n{named}");
    let groups = desktop.as_ada("id -nG");
    let away = desktop.as_root(&kvm_read_again(
        &format!("mkdir -p /run/udev/rules.d\nln -s /dev/null {UACCESS_MASK}"),
        true,
    ));
    let refused = desktop.as_ada(HER_OPEN_OF_KVM);
    println!("{EVIDENCE} breaker kvm, its tag taken away, her groups {groups}:\n{away}{refused}");
    let back = desktop.as_root(&kvm_read_again(&format!("rm {UACCESS_MASK}"), false));
    let opened = desktop.as_ada(HER_OPEN_OF_KVM);
    println!("{EVIDENCE} breaker kvm, its tag back:\n{back}{opened}");
    assert!(
        named.contains("70-uaccess.rules:SUBSYSTEM==\"misc\", KERNEL==\"kvm\", TAG+=\"uaccess\""),
        "{named}"
    );
    assert!(
        !groups.split_whitespace().any(|group| group == "kvm"),
        "{groups}"
    );
    assert!(!kvm_tags(&away).contains(":uaccess:"), "{away}");
    assert!(away.contains("workflow-kvm-node crw-rw---- "), "{away}");
    assert!(refused.contains("Permission denied"), "{refused}");
    assert!(kvm_tags(&back).contains(":uaccess:"), "{back}");
    assert!(back.contains("workflow-kvm-node crw-rw----+ "), "{back}");
    assert_eq!(opened.trim(), "kvm opened");
}

/// The copy of `atomos-testd`, the secret holder
/// (`atomos-testd hold-undumpable`), that is hers: in her home, hers to
/// read.
const HER_HOLDER: &str = "$HOME/holder";

/// The copy of the holder she may execute and cannot read, root's, as the
/// compositor's program is (`0711`).
const ROOT_S_HOLDER: &str = "/run/atomos-workflow-holder/holder";

/// util-linux's `unshare`, making her a user namespace where she is herself
/// and executing a program in it.
const IN_HER_NAMESPACE: &str = "unshare --user --map-current-user";

/// What her debugger and her read of the environment said of the holder
/// `started` -- a command of her shell, started beside the debugger and
/// so no descendant of it, as from another terminal -- once it said it
/// holds, undumpable; what [`her_attach`] says, after the holder's line.
fn her_attach_to_a_holder(desktop: &Desktop, name: &'static str, started: &str) -> String {
    let workflow = Workflow {
        name,
        does: "a holder of hers tried by her debugger",
        script: format!(
            "exec 3< <(exec {started})\nholder=$!\nread -r held <&3\necho \"$held\"\n\
             {GDB} -p $holder -ex bt 2>&1 || echo \"gdb $?\"\n\
             echo \"environment $( (cat /proc/$holder/environ > /dev/null) 2>&1)\"\n\
             kill $holder\nread -r ended <&3\necho \"$ended\"\n"
        ),
        says: Vec::new(),
    };
    desktop
        .as_ada(&as_her_terminal_runs(&workflow))
        .replace('\r', "")
}

/// The breaker of the holders' condition (finding attack-r48-1;
/// `docs/modules/hardening.md`, "Who may trace a process"): a holder that
/// makes itself undumpable is safe from her only where its program was
/// executed in the machine's user namespace, or in one root owns. Her
/// debugger attaches to her holder executed in a user namespace of her
/// own -- she holds `CAP_SYS_PTRACE` there, which Yama's scope 1 and the
/// undumpability ask of her -- while its environment's file stays root's
/// (no root of her namespace owns it). Refused: the same holder executed
/// in the machine's namespace (its control); root's copy she cannot read,
/// executed in her namespace, which the kernel judges in the machine's;
/// and her holder that makes a namespace of its own after its exec, whose
/// memory stays the machine's.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn a_holder_she_executes_in_a_namespace_of_her_own_is_hers_to_trace(desktop: &Desktop) {
    let unshare = desktop.as_ada("command -v unshare || echo 'no unshare on the image'");
    println!("{EVIDENCE} util-linux's unshare: {}", unshare.trim());
    desktop.as_root(&format!(
        "set -e\ninstall -o ada -g \"$(id -g ada)\" -m 0755 /usr/lib/atomos/atomos-testd ~ada/holder\n\
         install -d -m 0755 /run/atomos-workflow-holder\n\
         install -o root -g root -m 0711 /usr/lib/atomos/atomos-testd {ROOT_S_HOLDER}\n"
    ));
    let opened = [(
        "holder-her-namespace",
        format!("{IN_HER_NAMESPACE} {HER_HOLDER} hold-undumpable"),
    )];
    let refused = [
        (
            "holder-machine-namespace",
            format!("{HER_HOLDER} hold-undumpable"),
        ),
        (
            "holder-unreadable-her-namespace",
            format!("{IN_HER_NAMESPACE} {ROOT_S_HOLDER} hold-undumpable"),
        ),
        (
            "holder-unreadable-machine-namespace",
            format!("{ROOT_S_HOLDER} hold-undumpable"),
        ),
        (
            "holder-own-namespace-after-exec",
            format!("{HER_HOLDER} hold-undumpable --own-namespace"),
        ),
    ];
    let machine = desktop.as_ada("readlink /proc/self/ns/user");
    let machine = machine.trim();
    for (name, started) in opened {
        let said = her_attach_to_a_holder(desktop, name, &started);
        println!("{EVIDENCE} breaker {name}, in {machine}:\n{said}");
        assert!(
            said.contains("atomos-testd holds, undumpable, pid "),
            "{said}"
        );
        assert!(!said.contains(machine), "{said}");
        assert!(!attach_refused(&said) && said.contains("#0 "), "{said}");
        assert!(environment_refused(&said), "{said}");
        assert!(
            said.contains("atomos-testd held until it was stopped"),
            "{said}"
        );
    }
    for (name, started) in refused {
        let said = her_attach_to_a_holder(desktop, name, &started);
        println!("{EVIDENCE} breaker {name}, in {machine}:\n{said}");
        assert!(
            said.contains("atomos-testd holds, undumpable, pid "),
            "{said}"
        );
        assert!(attach_refused(&said), "{said}");
        assert!(environment_refused(&said), "{said}");
        assert!(
            said.contains("atomos-testd held until it was stopped"),
            "{said}"
        );
    }
    desktop.as_root(&format!(
        "rm {ROOT_S_HOLDER} ~ada/holder\nrmdir /run/atomos-workflow-holder"
    ));
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        Layer, Wall, ended_with, firewall_walls, kernel_walls, program_walls, refusing_counts,
    };

    /// Verifies: R18.10. Technique: partition. Oracle: specification
    /// (`strerror(3)`'s words for `EPERM` and `EACCES`).
    #[test]
    fn a_program_s_refusal_is_a_wall_in_any_case_and_its_other_lines_are_none() {
        // Partition over how programs say a refusal (strerror's words, as C
        // capitalises them and Node does not, and the errors' names) and a
        // line that says none.
        let said = "workflow: hello\nptrace: Operation not permitted.\n\
                    Error: open /x: permission denied\nnpm ERR! code EACCES\n\
                    fine\n";
        assert_eq!(
            program_walls(said),
            [
                "ptrace: Operation not permitted.",
                "Error: open /x: permission denied",
                "npm ERR! code EACCES",
            ]
            .map(|record| Wall {
                layer: Layer::Program,
                record: record.to_owned()
            })
        );
    }

    /// Verifies: R18.10. Technique: partition. Oracle: specification
    /// (`include/uapi/linux/audit.h`'s types, journald's two transports of
    /// a record, `journalctl -o export`).
    #[test]
    fn the_kernel_s_records_are_walls_by_their_type_once_however_they_came() {
        // Partition over the records: seccomp's, a refusal, a decision that
        // refused nothing, a record of a refusal's type that reads as no
        // refusal, a kernel line that is no record -- and over the two
        // transports, the same record by both counted once.
        let export = "_TRANSPORT=kernel\n\
             MESSAGE=audit: type=1326 audit(1700000000.123:45): auid=1000 uid=1000 \
             comm=\"x\" syscall=101 code=0x0\n\n\
             _TRANSPORT=kernel\n\
             MESSAGE=audit: type=1400 audit(1700000000.124:46): apparmor=\"DENIED\" \
             operation=\"open\" class=\"file\" profile=\"p\" name=\"/etc/y\" pid=12 comm=\"z\" \
             requested_mask=\"r\" denied_mask=\"r\" fsuid=1000 ouid=0\n\n\
             _TRANSPORT=audit\n_AUDIT_TYPE=1400\n_AUDIT_ID=46\n\
             _SOURCE_REALTIME_TIMESTAMP=1700000000124000\n\
             MESSAGE=AVC apparmor=\"DENIED\" operation=\"open\" class=\"file\" profile=\"p\" \
             name=\"/etc/y\" pid=12 comm=\"z\" requested_mask=\"r\" denied_mask=\"r\" \
             fsuid=1000 ouid=0\n\n\
             _TRANSPORT=kernel\n\
             MESSAGE=audit: type=1400 audit(1700000000.125:47): apparmor=\"ALLOWED\" \
             operation=\"open\" class=\"file\" profile=\"p\" name=\"/etc/z\" pid=12 comm=\"z\" \
             requested_mask=\"r\" denied_mask=\"r\" fsuid=1000 ouid=0\n\n\
             _TRANSPORT=kernel\n\
             MESSAGE=audit: type=1400 audit(1700000000.126:48): avc:  denied  { read } \
             for pid=12 comm=\"z\"\n\n\
             _TRANSPORT=kernel\nMESSAGE=usb 1-1: new device\n";
        let walls = kernel_walls(export);
        assert_eq!(
            walls.iter().map(|wall| wall.layer).collect::<Vec<_>>(),
            [Layer::Seccomp, Layer::AccessControl, Layer::Unread]
        );
        assert!(walls[0].record.contains("syscall=101"), "{walls:?}");
        assert!(walls[1].record.contains("/etc/y"), "{walls:?}");
        assert!(walls[2].record.contains("avc:  denied"), "{walls:?}");
    }

    /// Verifies: R18.10. Technique: partition. Oracle: specification
    /// (`libnftables-json(5)`).
    #[test]
    fn the_firewall_s_refusals_are_the_counters_of_its_dropping_and_rejecting_rules() {
        // Partition over how a rule counts and what it does: its own
        // counter before a drop, a named counter whose packets its own
        // object says, a rule that rejects, a rule that accepts and counts,
        // which is no refusal, and a dropping rule that counts nothing.
        let listing = r#"{"nftables": [
            {"metainfo": {"version": "1.1.3", "json_schema_version": 1}},
            {"counter": {"family": "inet", "name": "dropped.feed", "table": "atomos",
                         "handle": 2, "packets": 4, "bytes": 240}},
            {"rule": {"family": "inet", "table": "atomos", "chain": "input", "handle": 7,
                      "expr": [{"counter": {"packets": 3, "bytes": 180}}, {"drop": null}]}},
            {"rule": {"family": "inet", "table": "atomos", "chain": "input", "handle": 8,
                      "comment": "the feed",
                      "expr": [{"counter": "dropped.feed"}, {"drop": null}]}},
            {"rule": {"family": "inet", "table": "atomos", "chain": "input", "handle": 9,
                      "expr": [{"counter": {"packets": 5, "bytes": 300}},
                               {"reject": {"type": "tcp reset"}}]}},
            {"rule": {"family": "inet", "table": "atomos", "chain": "input", "handle": 10,
                      "expr": [{"counter": {"packets": 9, "bytes": 540}}, {"accept": null}]}},
            {"rule": {"family": "inet", "table": "atomos", "chain": "input", "handle": 11,
                      "expr": [{"drop": null}]}}
        ]}"#;
        let counts = refusing_counts(listing);
        assert_eq!(
            counts,
            BTreeMap::from([
                ("inet atomos input handle 7".to_owned(), 3),
                ("inet atomos input handle 8 (the feed)".to_owned(), 4),
                ("inet atomos input handle 9".to_owned(), 5),
            ])
        );
        // What a case is held to: the rules that counted more while it ran.
        let mut after = counts.clone();
        after.insert("inet atomos input handle 9".to_owned(), 7);
        assert_eq!(
            firewall_walls(&counts, &after),
            [Wall {
                layer: Layer::Firewall,
                record: "2 packets refused while it ran by inet atomos input handle 9".to_owned()
            }]
        );
        assert_eq!(firewall_walls(&counts, &counts), []);
    }

    /// Verifies: R18.10. Technique: fault-injection. Oracle: specification.
    #[test]
    #[should_panic(
        expected = "inet atomos input handle 8 (the feed) counts into the counter dropped.feed, \
                    which the listing does not hold"
    )]
    fn a_rule_counting_into_a_counter_the_listing_does_not_hold_fails_the_suite() {
        // The named counter is another table's (`ip`, not the rule's
        // `inet`): its drops would read as none.
        refusing_counts(
            r#"{"nftables": [
            {"counter": {"family": "ip", "name": "dropped.feed", "table": "atomos",
                         "handle": 2, "packets": 4, "bytes": 240}},
            {"rule": {"family": "inet", "table": "atomos", "chain": "input", "handle": 8,
                      "comment": "the feed",
                      "expr": [{"counter": "dropped.feed"}, {"drop": null}]}}
        ]}"#,
        );
    }

    /// Verifies: R18.10. Technique: fault-injection. Oracle: specification.
    #[test]
    #[should_panic(expected = "inet atomos input handle 7's counter says no packets")]
    fn a_rule_whose_counter_says_no_packets_fails_the_suite() {
        refusing_counts(
            r#"{"nftables": [
            {"rule": {"family": "inet", "table": "atomos", "chain": "input", "handle": 7,
                      "expr": [{"counter": {"bytes": 180}}, {"drop": null}]}}
        ]}"#,
        );
    }

    /// Verifies: R18.10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_case_s_status_is_the_runner_s_last_line() {
        assert_eq!(ended_with("x\n\nworkflow-status=0\n"), Some(0));
        assert_eq!(
            ended_with("workflow-status=1\nworkflow-status=2\n"),
            Some(2)
        );
        assert_eq!(ended_with("workflow-status=0\nmore\n"), None);
        assert_eq!(ended_with("nothing\n"), None);
    }
}
