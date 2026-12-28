// SPDX-License-Identifier: Apache-2.0

//! The program against Unbound itself (decision 0077): Debian's pinned
//! Unbound, started in namespaces of the test's own with a control socket
//! in the test's directory and the network's subdomain a static zone, as a
//! router's is; the program's rounds run on Kea's files in that directory
//! and told to it over the socket -- a lease's name answered as it is
//! served, forgotten by Unbound's reload -- by atomos's own reload program,
//! built from this checkout and run as Unbound's unit runs it, on the
//! socket where an image has it -- and answered again by the first query
//! after the program's reload, and taken back as the lease is
//! released; and the lease zone the sink was weighed against, measured: a
//! zone Unbound reads beneath the network's static zone, or beneath its
//! default zones for the private networks (RFC 6303), is never answered.

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::process::{ChildStdin, ChildStdout, Stdio};
use std::time::Duration;

use atomos_journal::notify::Supervisor;
use atomos_lease_names::program::{self, Context, Wait, Woken};
use atomos_lease_names::sink::Unbound;
use atomos_lease_names::source::Source;
use atomos_lease_names::source::kea::Kea;
use atomos_testkit::timeout::Timeout;

/// Kea's header, as Kea 2.6 writes its lease file.
const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,\
                      fqdn_rev,hostname,state,user_context,pool_id";

/// Kea's lease file in `kea` holding `line`, a lease of the laptop's.
fn leased(kea: &Path, line: &str) {
    std::fs::write(
        atomos_ingress_definition::leases::of(kea, "lan"),
        format!("{HEADER}\n{line}\n"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// The laptop's lease of 192.168.10.100, for `lifetime` seconds from now:
/// none -- a release -- at nought.
fn laptop(lifetime: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    format!(
        "192.168.10.100,02:00:00:00:00:01,,{lifetime},{},7,0,0,laptop,0,,0",
        now + 3600
    )
}

/// Unbound's configuration in `at`: answering on the loopback's port 5353,
/// the network's subdomain a static zone, its control socket in `at`.
fn configured(at: &Path) {
    std::fs::write(
        at.join("unbound.conf"),
        format!(
            "server:\n    username: \"\"\n    chroot: \"\"\n    directory: \"{at}\"\n    \
             pidfile: \"\"\n    use-syslog: no\n    verbosity: 2\n    \
             interface: 127.0.0.1@5353\n    do-ip6: no\n    \
             access-control: 127.0.0.0/8 allow\n    module-config: \"iterator\"\n    \
             local-zone: \"lan.example.\" static\n\n\
             remote-control:\n    control-enable: yes\n    \
             control-interface: \"{at}/control\"\n",
            at = at.display()
        ),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// What a script asks Unbound with `dig`, a line `<label>=<answer>`.
fn asked(label: &str, name: &str, kind: &str) -> String {
    format!("echo \"{label}=$(dig +short +time=1 +tries=1 -p 5353 @127.0.0.1 '{name}' {kind})\"\n")
}

/// The script's steps, each run once the test says `go`, then `ready`.
struct Scripted {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    said: Vec<String>,
    steps: std::collections::VecDeque<(Woken, Option<String>)>,
    kea: std::path::PathBuf,
    /// Whether the script's step that reloads the resolver, as its unit
    /// reloads it, is still to come after the first.
    reloading: bool,
}

impl Scripted {
    /// One step of the script run: what it said, kept.
    fn stepped(&mut self) {
        self.input
            .write_all(b"go\n")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        loop {
            let mut line = String::new();
            self.output
                .read_line(&mut line)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            if line == "ready\n" || line.is_empty() {
                break;
            }
            self.said.push(line);
        }
    }
}

impl Wait for Scripted {
    fn wait(&mut self, _: &dyn Source, _: Option<Duration>) -> Result<Woken, std::io::Error> {
        self.stepped();
        if std::mem::take(&mut self.reloading) {
            self.stepped();
        }
        let (woken, lease) = self.steps.pop_front().unwrap_or((Woken::Stop, None));
        if let Some(lease) = lease {
            leased(&self.kea, &lease);
        }
        Ok(woken)
    }
}

/// systemd, as nobody: what it is told is not this test's.
struct Nobody;

impl Supervisor for Nobody {
    fn tell(&mut self, _: &str) {}

    fn watchdog(&self) -> Option<Duration> {
        None
    }
}

/// The script run in the namespace: the test's directory where an image has
/// Unbound's control socket's (`/run/unbound`), Unbound started, then each
/// step after the test said `go` -- the name asked; Unbound reloaded by
/// atomos's program at `reload`, as its unit reloads it, and the name asked
/// before the lease names' program heard of it; asked again after that
/// program's reload; asked after the release.
fn script(at: &Path, reload: &Path) -> String {
    format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {laid}\nat={at}\n\
         mount -t tmpfs tmpfs /run && mkdir /run/unbound && mount --bind \"$at\" /run/unbound\n\
         ip link set lo up\n\
         unbound -d -c \"$at/unbound.conf\" > \"$at/unbound.log\" 2>&1 &\nunbound=$!\n\
         until=$(( $(date +%s) + {start} ))\n\
         until [ -S \"$at/control\" ]; do [ $(date +%s) -lt $until ] || \
         {{ echo 'no control socket within {start} s'; exit 1; }}; sleep 0.05; done\n\
         echo ready\nread go\n{named}{reverse}\
         echo ready\nread go\n\
         r=0; {reload} 2>> \"$at/reload.log\" || r=$?; echo \"reload=$r\"\n{forgotten}\
         echo ready\nread go\n{reloaded}echo ready\nread go\n{released}echo ready\nread go\n\
         kill $unbound\nwait\n",
        laid = atomos_testkit::oracle::laid_over(),
        at = at.display(),
        reload = reload.display(),
        start = Timeout::Start.duration().as_secs(),
        named = asked("named", "laptop.lan.example", "A"),
        reverse = asked("reverse", "100.10.168.192.in-addr.arpa", "PTR"),
        forgotten = asked("forgotten", "laptop.lan.example", "A"),
        reloaded = asked("reloaded", "laptop.lan.example", "A"),
        released = asked("released", "laptop.lan.example", "A"),
    )
}

/// The script started in namespaces of its own, a user's, a mount's and a
/// network's, its errors in `script.log`, Unbound reloaded by `reload`.
fn started(at: &Path, reload: &Path) -> std::process::Child {
    atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--fork",
            "--kill-child",
            "timeout",
            &Timeout::Start.duration().as_secs().to_string(),
            "sh",
            "-c",
            &script(at, reload),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(
            std::fs::File::create(at.join("script.log"))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        )
        .spawn()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: decision 0076 (a lease's name answered while it is served,
/// again after the resolver's reload, and no longer once released).
/// Technique: scenario. Oracle: Unbound's answers, asked with `dig`.
#[test]
#[ignore = "an oracle: needs the pinned unbound and dig, ip and unshare, and the mechanism stage runs it"]
fn a_lease_s_name_is_answered_again_by_the_first_query_after_a_reload_and_gone_once_released() {
    // Shallow: Unbound's control socket is in it, and a socket's address
    // holds 108 bytes (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("lease-names")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let at = directory.path();
    configured(at);
    let context = Context {
        names: at.join("names"),
        kea: at.join("kea"),
        state: at.join("state"),
        socket: at.join("control"),
    };
    for made in [&context.names, &context.kea, &context.state] {
        std::fs::create_dir(made).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    std::fs::write(
        atomos_lease_names_definition::file(&context.names, "lan"),
        "network 7 192.168.10.0 24 lan.example\nrefused wpad\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    leased(&context.kea, &laptop(3600));
    // Unbound's reload as its unit runs it: the program built from this
    // checkout (decision 0313), never its library linked here.
    let reload = atomos_testkit::workspace::program(
        "atomos-unbound-reload",
        "atomos-unbound-reload",
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
    let mut child = started(at, &reload);
    let log = || {
        ["unbound.log", "script.log", "reload.log"]
            .map(|name| std::fs::read_to_string(at.join(name)).unwrap_or_default())
            .join("\n")
    };
    let mut output = BufReader::new(child.stdout.take().unwrap_or_else(|| panic!("its output")));
    let mut line = String::new();
    output
        .read_line(&mut line)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(line, "ready\n", "{}", log());
    let mut wait = Scripted {
        input: child.stdin.take().unwrap_or_else(|| panic!("its input")),
        output,
        said: Vec::new(),
        // Woken by the reload once Unbound's own is done; then by the
        // release Kea writes; then stopped.
        steps: [
            (Woken::Reload, None),
            (Woken::Leases, Some(laptop(0))),
            (Woken::Stop, None),
        ]
        .into(),
        kea: context.kea.clone(),
        reloading: true,
    };
    let mut source = Kea::on(&context.kea, &["lan".to_owned()])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut journal = Vec::new();
    let ended = program::run(
        &context,
        &["lan".to_owned()],
        (
            &mut source,
            &mut Unbound {
                socket: context.socket.clone(),
            },
            &mut Nobody,
            &mut wait,
        ),
        &mut journal,
        None,
    );
    assert_eq!(ended, 0, "{}\n{}", String::from_utf8_lossy(&journal), log());
    wait.stepped();
    assert!(
        atomos_testkit::run::reaped(&mut child, Timeout::Start)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .success(),
        "{}",
        log()
    );
    assert_eq!(
        wait.said,
        [
            "named=192.168.10.100\n",
            "reverse=laptop.lan.example.\n",
            // Reloaded by atomos's program, which ended once Unbound served
            // the configuration read again ...
            "reload=0\n",
            // ... and Unbound forgot the name ...
            "forgotten=\n",
            // ... which the program's reload, after Unbound's, told it again.
            "reloaded=192.168.10.100\n",
            "released=\n",
        ],
        "{}\n{}",
        String::from_utf8_lossy(&journal),
        log()
    );
}

/// A zone file in `at` named `file`: `zone`'s start of authority and
/// `records`, each a line of the master file format (RFC 1035 §5).
fn zone(at: &Path, file: &str, zone: &str, records: &str) {
    std::fs::write(
        at.join(file),
        format!(
            "$ORIGIN {zone}\n@ 3600 IN SOA ns.{zone} hostmaster.{zone} 1 3600 600 86400 300\n\
             {records}\n"
        ),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Unbound's configuration in `at` with the lease zone the sink was weighed
/// against: the network's subdomain a static local zone, as a router's is,
/// and an authority zone of the same name Unbound reads from a file, as a
/// zone of leases would be; the reverse zone of the network's /24 an
/// authority zone beneath Unbound's own default local zone for
/// 192.168.0.0/16 (RFC 6303); and one authority zone under no local zone.
fn zoned(at: &Path) {
    let authority = |name: &str, file: &str| {
        format!(
            "auth-zone:\n    name: \"{name}\"\n    zonefile: \"{at}/{file}\"\n    \
             for-downstream: yes\n    for-upstream: no\n    fallback-enabled: no\n",
            at = at.display()
        )
    };
    std::fs::write(
        at.join("unbound.conf"),
        format!(
            "server:\n    username: \"\"\n    chroot: \"\"\n    directory: \"{at}\"\n    \
             pidfile: \"\"\n    use-syslog: no\n    verbosity: 2\n    \
             interface: 127.0.0.1@5353\n    do-ip6: no\n    \
             access-control: 127.0.0.0/8 allow\n    module-config: \"iterator\"\n    \
             local-zone: \"lan.example.\" static\n\n\
             remote-control:\n    control-enable: yes\n    \
             control-interface: \"{at}/control\"\n\n{lan}{reverse}{elsewhere}",
            at = at.display(),
            lan = authority("lan.example.", "lan.zone"),
            reverse = authority("10.168.192.in-addr.arpa.", "reverse.zone"),
            elsewhere = authority("elsewhere.example.", "elsewhere.zone"),
        ),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    zone(
        at,
        "lan.zone",
        "lan.example.",
        "laptop 300 IN A 192.168.10.100",
    );
    zone(
        at,
        "reverse.zone",
        "10.168.192.in-addr.arpa.",
        "100 300 IN PTR laptop.lan.example.",
    );
    zone(
        at,
        "elsewhere.zone",
        "elsewhere.example.",
        "laptop 300 IN A 192.168.10.100",
    );
}

/// What Unbound answers each question the script asked: the response code
/// of the header dig prints, and the records of the answer section.
fn answers(printed: &str) -> Vec<(String, String, Vec<String>)> {
    let mut out: Vec<(String, String, Vec<String>)> = Vec::new();
    for line in printed.lines() {
        if let Some(label) = line.strip_prefix("@@ ") {
            out.push((label.to_owned(), String::new(), Vec::new()));
        } else if let Some(last) = out.last_mut() {
            if let Some((_, status)) = line.split_once("status: ") {
                status
                    .split(',')
                    .next()
                    .unwrap_or_default()
                    .clone_into(&mut last.1);
            } else if !line.starts_with(';') && !line.trim().is_empty() {
                last.2
                    .push(line.split_whitespace().collect::<Vec<_>>().join(" "));
            }
        }
    }
    out
}

/// Verifies: decision 0076's amendment of 2026-12-25 (the sink chosen by
/// evidence: a zone of leases Unbound reads is no way to answer them).
/// Technique: experiment against the pinned Unbound, a control beside each
/// case. Oracle: Unbound's answers, asked with `dig`.
#[test]
#[ignore = "an oracle: needs the pinned unbound and dig, ip and unshare, and the mechanism stage runs it"]
fn a_zone_unbound_reads_beneath_a_local_zone_is_never_answered() {
    let directory = atomos_testkit::shallow::directory("lease-zone")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let at = directory.path();
    zoned(at);
    let ask = |label: &str, name: &str, kind: &str| {
        format!(
            "echo '@@ {label}'; dig +noall +comments +answer +time=1 +tries=1 -p 5353 \
             @127.0.0.1 '{name}' {kind}\n"
        )
    };
    let script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {laid}\nat={at}\n\
         ip link set lo up\n\
         unbound -d -c \"$at/unbound.conf\" > \"$at/unbound.log\" 2>&1 &\nunbound=$!\n\
         until=$(( $(date +%s) + {start} ))\n\
         until [ -S \"$at/control\" ]; do [ $(date +%s) -lt $until ] || \
         {{ echo 'no control socket within {start} s'; exit 1; }}; sleep 0.05; done\n\
         {lan}{reverse}{unanswered}{elsewhere}\
         kill $unbound\nwait\n",
        laid = atomos_testkit::oracle::laid_over(),
        at = at.display(),
        start = Timeout::Start.duration().as_secs(),
        lan = ask("lan", "laptop.lan.example", "A"),
        reverse = ask("reverse", "100.10.168.192.in-addr.arpa", "PTR"),
        unanswered = ask("unanswered", "101.10.168.192.in-addr.arpa", "PTR"),
        elsewhere = ask("elsewhere", "laptop.elsewhere.example", "A"),
    );
    let output = atomos_testkit::run::Run::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--fork",
            "--kill-child",
            "sh",
            "-c",
            &script,
        ])
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let printed = String::from_utf8_lossy(&output.stdout);
    let log = std::fs::read_to_string(at.join("unbound.log")).unwrap_or_default();
    let answer = |status: &str, records: &[&str]| {
        (
            status.to_owned(),
            records.iter().map(|record| (*record).to_owned()).collect(),
        )
    };
    assert_eq!(
        answers(&printed)
            .into_iter()
            .map(|(label, status, records)| (label, (status, records)))
            .collect::<Vec<_>>(),
        [
            // The network's static zone answers first: the zone of the same
            // name Unbound read is never asked.
            ("lan".to_owned(), answer("NXDOMAIN", &[])),
            // Unbound's default static zone for 192.168.0.0/16 (RFC 6303)
            // answers before the /24's authority zone: every reverse zone of
            // a private network would have to be undone first.
            ("reverse".to_owned(), answer("NXDOMAIN", &[])),
            ("unanswered".to_owned(), answer("NXDOMAIN", &[])),
            // The control: an authority zone beneath no local zone answers.
            (
                "elsewhere".to_owned(),
                answer(
                    "NOERROR",
                    &["laptop.elsewhere.example. 300 IN A 192.168.10.100"]
                ),
            ),
        ],
        "{printed}\n{log}"
    );
}
