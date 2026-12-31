// SPDX-License-Identifier: Apache-2.0

//! The reload against Unbound itself (decision 0077), and measurement 0441's
//! method: Debian's pinned Unbound, started in namespaces of the test's own
//! with systemd's notification socket in the test's directory, its control
//! socket where an image has it (`/run/unbound/control`, the test's
//! directory mounted there), and 60,000 records of its own, so that reading
//! its configuration takes a moment, as measurement 0225 gave it. Each
//! round changes the modules it runs and reloads it as its unit does -- the
//! program built from this checkout, run in the namespaces, its standard
//! error and Unbound's in one file as the unit's journal holds both: the
//! program ends once Unbound said `RELOADING=1` and `READY=1` -- the
//! configuration read again and served -- and its status names the new
//! modules; systemd counts a `Type=notify` unit's reload done when its
//! `ExecReload=` ends, so the program's end is the order systemd sees.
//! Beside it, `reload`'s answer alone, as Debian's `unbound-control reload`
//! returned: counted, how often it came before `READY=1`. Last, a fragment
//! Unbound cannot parse: it ends at the reload, its own words name the
//! fragment's file and line, and the program's failure, after them, names
//! the configuration and the fragments' directory.

use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::{ChildStdin, ChildStdout, Stdio};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_testkit::timeout::Timeout;
use atomos_unbound_control::command::Command;
use atomos_unbound_control::reply::Reply;

/// How many records Unbound reads with its configuration.
const RECORDS: usize = 60_000;

/// How many reloads each way, as measurement 0225 made of
/// `unbound-control reload`.
const ROUNDS: usize = 30;

/// Unbound's configuration in `at`, running `modules`, its records read
/// from a file of their own, its control socket in `at`, and the fragments
/// of `at/atomos.d` read last, as an image's configuration reads
/// `/etc/unbound/atomos.d`.
fn configured(at: &Path, modules: &str) {
    std::fs::write(
        at.join("unbound.conf"),
        format!(
            "server:\n    username: \"\"\n    chroot: \"\"\n    directory: \"{at}\"\n    \
             pidfile: \"\"\n    use-syslog: no\n    verbosity: 1\n    \
             interface: 127.0.0.1@5353\n    do-ip6: no\n    \
             access-control: 127.0.0.0/8 allow\n    module-config: \"{modules}\"\n    \
             local-zone: \"big.example.\" static\n    include: \"{at}/records.conf\"\n\n\
             remote-control:\n    control-enable: yes\n    \
             control-interface: \"{at}/control\"\n\n\
             include-toplevel: \"{at}/atomos.d/*.conf\"\n",
            at = at.display()
        ),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// [`RECORDS`] records under `big.example.`, as Unbound reads them.
fn records(at: &Path) {
    let lines = (0..RECORDS).fold(String::from("server:\n"), |mut lines, at| {
        let _ = writeln!(
            lines,
            "    local-data: \"r{at}.big.example. 60 IN A 192.0.2.1\""
        );
        lines
    });
    std::fs::write(at.join("records.conf"), lines)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Everything Unbound has said to systemd since it was last asked, a
/// notification each.
fn notified(socket: &UnixDatagram) -> Vec<String> {
    let mut said = Vec::new();
    let mut buffer = [0; 4096];
    while let Ok(length) = socket.recv(&mut buffer) {
        said.push(
            String::from_utf8_lossy(&buffer[..length])
                .trim_end()
                .to_owned(),
        );
    }
    said
}

/// Unbound's first notification, waited for within `within`: what it says
/// to systemd once it serves.
fn first(socket: &UnixDatagram, within: Duration) -> String {
    let mut buffer = [0; 4096];
    let length = Uninterrupted::new(socket, within)
        .received(|socket| socket.recv(&mut buffer))
        .unwrap_or_else(|error| {
            panic!(
                "nothing said within {within:?}: {}",
                atomos_error::said(&error)
            )
        });
    socket
        .set_nonblocking(true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    String::from_utf8_lossy(&buffer[..length])
        .trim_end()
        .to_owned()
}

/// The modules Unbound is told to run in `round`, and how its status names
/// them.
fn modules(round: usize) -> (&'static str, &'static str) {
    if round % 2 == 0 {
        ("validator iterator", "modules: 2 [ validator iterator ]")
    } else {
        ("iterator", "modules: 1 [ iterator ]")
    }
}

/// The script in the namespaces, which the test drives over its standard
/// input and output.
struct Script {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Script {
    /// `word` told the script, and the line it answers.
    fn told(&mut self, word: &str) -> String {
        self.input
            .write_all(format!("{word}\n").as_bytes())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut line = String::new();
        self.output
            .read_line(&mut line)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        line
    }
}

/// What the rounds found: how long each reload by the program took, from
/// the word to its end, and how often `reload`'s reply alone came before
/// Unbound said `READY=1`.
struct Measured {
    taken: Vec<Duration>,
    answered_before_ready: usize,
}

/// [`ROUNDS`] reloads as the unit does them, each followed by `reload`'s
/// reply alone.
fn rounds(
    at: &Path,
    script: &mut Script,
    notify: &UnixDatagram,
    log: &dyn Fn() -> String,
) -> Measured {
    let socket = at.join("control");
    let mut measured = Measured {
        taken: Vec::new(),
        answered_before_ready: 0,
    };
    for round in 0..ROUNDS {
        // As its unit reloads it: the program, ended well, and Unbound's
        // notifications all said before its end.
        let (asked, named) = modules(round);
        configured(at, asked);
        let began = Instant::now();
        let ended = script.told("reload");
        measured.taken.push(began.elapsed());
        assert_eq!(ended, "reload=0\n", "round {round}\n{}", log());
        assert_eq!(
            notified(notify),
            ["RELOADING=1", "READY=1"],
            "round {round}: said to systemd before the program ended\n{}",
            log()
        );
        assert!(status(&socket).contains(named), "round {round}\n{}", log());
        // The reply alone, as Debian's program returned at it.
        let (asked, named) = modules(round + 1);
        configured(at, asked);
        let replied =
            atomos_unbound_control::tell(&socket, &Command::Reload, Timeout::Start.duration());
        assert!(matches!(replied, Ok(Reply::Done)), "{replied:?}\n{}", log());
        if !notified(notify).iter().any(|said| said == "READY=1") {
            measured.answered_before_ready += 1;
        }
        // Served again before the next round.
        assert!(status(&socket).contains(named), "round {round}\n{}", log());
        notified(notify);
    }
    measured
}

/// The status Unbound answers now: once it serves, by the exchange's own
/// wait.
fn status(socket: &Path) -> String {
    match atomos_unbound_control::tell(socket, &Command::Status, Timeout::Start.duration()) {
        Ok(Reply::Said(status)) => status,
        other => panic!("{other:?}"),
    }
}

/// The script run in the namespaces: the test's directory mounted where an
/// image has Unbound's control socket, Unbound started; then, for each
/// `reload` the test says, the program at `reload` run as the unit runs it
/// and its exit status said; at `end`, Unbound's own.
fn script(at: &Path, reload: &Path) -> String {
    format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {laid}\nat={at}\n\
         mount -t tmpfs tmpfs /run && mkdir /run/unbound && mount --bind \"$at\" /run/unbound\n\
         ip link set lo up\n\
         NOTIFY_SOCKET=\"$at/notify\" unbound -d -c \"$at/unbound.conf\" >> \"$at/unit.log\" \
         2>&1 &\nunbound=$!\n\
         echo started\n\
         while read word && [ \"$word\" = reload ]; do r=0; {reload} 2>> \"$at/unit.log\" || r=$?; \
         echo \"reload=$r\"; done\n\
         r=0; wait $unbound || r=$?; echo \"ended=$r\"\n",
        laid = atomos_testkit_oracles::oracle::laid_over(),
        at = at.display(),
        reload = reload.display(),
    )
}

/// The script started in namespaces of its own, a user's, a mount's and a
/// network's, Unbound reloaded by `reload`, its errors in `script.log`.
fn started(at: &Path, reload: &Path) -> (std::process::Child, Script) {
    let mut child = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--fork",
            "--kill-child",
            "timeout",
            &Timeout::Scenario.duration().as_secs().to_string(),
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
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let script = Script {
        input: child.stdin.take().unwrap_or_else(|| panic!("its input")),
        output: BufReader::new(child.stdout.take().unwrap_or_else(|| panic!("its output"))),
    };
    (child, script)
}

/// Verifies: REQ-UNBOUND-20 (Unbound's reload by atomos's own program, done
/// once the configuration is read again and served, and failed after
/// Unbound's own words where it cannot parse it). Technique: scenario,
/// fault-injection, the reply alone beside it as a control. Oracle:
/// Unbound's notifications to systemd, its status and its own words.
#[test]
#[ignore = "an oracle: needs the pinned unbound, ip and unshare, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_reload_returns_once_unbound_serves_the_configuration_read_again() {
    // Shallow: the control and the notification sockets are in it, and a
    // socket's address holds 108 bytes (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("unbound-reload")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let at = directory.path();
    records(at);
    std::fs::create_dir(at.join("atomos.d"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(
        at.join("atomos.d/lan.conf"),
        "server:\n    local-zone: \"lan.example.\" static\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    configured(at, "iterator");
    let notify = UnixDatagram::bind(at.join("notify"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The program as its unit runs it, built from this checkout.
    let reload = atomos_testkit_programs::workspace::program(
        "atomos-unbound-reload",
        "atomos-unbound-reload",
        Path::new(env!("CARGO_TARGET_TMPDIR")),
    );
    let (mut child, mut script) = started(at, &reload);
    let log = || {
        ["unit.log", "script.log"]
            .map(|name| std::fs::read_to_string(at.join(name)).unwrap_or_default())
            .join("\n")
    };
    let mut line = String::new();
    script
        .output
        .read_line(&mut line)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(line, "started\n", "{}", log());
    // Served: it says so to systemd, as its unit waits for (`Type=notify`),
    // and answers its status then.
    assert_eq!(
        first(&notify, Timeout::Start.duration()),
        "READY=1",
        "{}",
        log()
    );
    status(&at.join("control"));
    let measured = rounds(at, &mut script, &notify, &log);
    let mut taken: Vec<u128> = measured.taken.iter().map(Duration::as_millis).collect();
    taken.sort_unstable();
    eprintln!(
        "measurement 0441: {ROUNDS} reloads by the program, each ended after RELOADING=1 and \
         READY=1; reload's reply alone came before READY=1 in {} of {ROUNDS}; the program's \
         reloads took {taken:?} ms",
        measured.answered_before_ready
    );
    // A fragment Unbound cannot parse: it ends at the reload, its own words
    // naming the fragment's file and line; the reload fails after them,
    // naming the configuration and the fragments' directory.
    std::fs::write(
        at.join("atomos.d/zz-broken.conf"),
        "server:\n    no-such-option: yes\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(script.told("reload"), "reload=1\n", "{}", log());
    assert_eq!(script.told("end"), "ended=1\n", "{}", log());
    let mut rest = String::new();
    script
        .output
        .read_to_string(&mut rest)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        child
            .wait()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .success(),
        "{rest}\n{}",
        log()
    );
    let unit = std::fs::read_to_string(at.join("unit.log")).unwrap_or_default();
    let words = unit
        .find(&format!(
            "{}/atomos.d/zz-broken.conf:2: error: ",
            at.display()
        ))
        .unwrap_or_else(|| panic!("Unbound's own words, naming the fragment: {}", log()));
    let ended = unit
        .find("Could not read config file")
        .unwrap_or_else(|| panic!("Unbound's own end: {}", log()));
    let failed = unit
        .find(
            "<3>[unbound-not-reloaded] the resolver took the reload and did not answer again: \
             it ended, as it does on a configuration it cannot parse -- \
             /etc/unbound/unbound.conf or a fragment of /etc/unbound/atomos.d -- ",
        )
        .unwrap_or_else(|| panic!("the program's failure: {}", log()));
    assert!(words < ended && ended < failed, "{}", log());
}
