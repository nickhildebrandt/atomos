// SPDX-License-Identifier: Apache-2.0

//! The client against Unbound itself (decision 0077): Debian's pinned
//! Unbound, started in namespaces of the test's own with a control socket
//! in the test's directory, told each command by this client and then by
//! Debian's `unbound-control` -- the same answer from both, word for word
//! -- and what each command changed, asked of Unbound with `dig`.

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Stdio};

use atomos_dns::name::Name;
use atomos_testkit::timeout::Timeout;
use atomos_unbound_control::command::{self, Command, Data, InView, LocalZoneType, Record, View};
use atomos_unbound_control::reply::Reply;
use atomos_unbound_control::tell;

/// A zone file of `zone` whose name `address.<zone>` has the address
/// `address`.
fn zone_file(zone: &str, address: &str) -> String {
    format!(
        "$ORIGIN {zone}.\n$TTL 60\n@ IN SOA ns.{zone}. host.{zone}. 1 3600 600 86400 60\n\
         @ IN NS ns.{zone}.\nns IN A 192.0.2.53\naddress IN A {address}\n"
    )
}

/// Unbound's configuration in `at` -- its zones under `example.`, as `test.`
/// is one of Unbound's own local zones, which answers before an authority
/// zone does: a zone loaded, one whose file is
/// broken before it is read again, and one whose name holds a space, whose
/// file is never written; its control socket in `at`.
fn configured(at: &Path) {
    std::fs::write(
        at.join("unbound.conf"),
        format!(
            "server:\n    username: \"\"\n    chroot: \"\"\n    directory: \"{at}\"\n    \
             pidfile: \"\"\n    use-syslog: no\n    verbosity: 2\n    \
             interface: 127.0.0.1@5353\n    do-ip6: no\n    \
             access-control: 127.0.0.0/8 allow\n    module-config: \"iterator\"\n\n\
             auth-zone:\n    name: \"loaded.example.\"\n    zonefile: \"{at}/loaded.zone\"\n\n\
             auth-zone:\n    name: \"broken.example.\"\n    zonefile: \"{at}/broken.zone\"\n\n\
             auth-zone:\n    name: \"a\\032b.example.\"\n    zonefile: \"{at}/spaced.zone\"\n\n\
             remote-control:\n    control-enable: yes\n    \
             control-interface: \"{at}/control\"\n",
            at = at.display()
        ),
    )
    .expect("written");
    std::fs::write(
        at.join("loaded.zone"),
        zone_file("loaded.example", "192.0.2.1"),
    )
    .expect("written");
    std::fs::write(
        at.join("broken.zone"),
        zone_file("broken.example", "192.0.2.1"),
    )
    .expect("written");
}

/// What a script asks Unbound with `dig`, a line `<label>=<answer>`.
fn asked(label: &str, name: &str, kind: &str) -> String {
    format!("echo \"{label}=$(dig +short +time=1 +tries=1 -p 5353 @127.0.0.1 '{name}' {kind})\"\n")
}

/// `command` given to Debian's `unbound-control`, as the script does: its
/// records on its input, then a line `exit=<status>`.
fn replayed(command: &Command) -> String {
    let quoted = |text: &str| format!("'{text}'");
    let carried: Vec<String> = command::carried(command)
        .iter()
        .map(|line| quoted(line))
        .collect();
    let input = if carried.is_empty() {
        "true".to_owned()
    } else {
        format!("printf '%s\\n' {}", carried.join(" "))
    };
    let words: Vec<String> = command::line(command).split(' ').map(quoted).collect();
    format!(
        "r=0; {input} | unbound-control -c \"$at/unbound.conf\" {} || r=$?; echo \"exit=$r\"\n",
        words.join(" ")
    )
}

/// Unbound started in namespaces of the test's own, with `at`'s
/// configuration, running `script` after it said `ready` and was told to
/// go: the process, its input and its output.
fn contained(at: &Path, script: &str) -> (Child, ChildStdin, BufReader<ChildStdout>) {
    let script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}\nat={}\n\
         ip link set lo up\n\
         unbound -d -c \"$at/unbound.conf\" > \"$at/unbound.log\" 2>&1 &\n\
         until=$(( $(date +%s) + {start} ))\n\
         until [ -S \"$at/control\" ]; do [ $(date +%s) -lt $until ] || \
         {{ echo 'no control socket within {start} s'; exit 1; }}; sleep 0.05; done\n\
         echo ready\nread go\n{script}\
         unbound-control -c \"$at/unbound.conf\" stop > /dev/null\nwait\n",
        atomos_testkit::oracle::laid_over(),
        at.display(),
        start = Timeout::Start.duration().as_secs()
    );
    let mut child = atomos_testkit::run::command("unshare")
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
            &script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(at.join("script.log")).expect("a log"))
        .spawn()
        .expect("unshare runs");
    let input = child.stdin.take().expect("its input");
    let output = BufReader::new(child.stdout.take().expect("its output"));
    (child, input, output)
}

/// A name whose one label below `test.` holds every byte a line or a field
/// could end at, written as its escapes.
fn escaped() -> Name {
    Name::from_labels([&b"a b;c.d\n\xc3\xa9"[..], b"test"]).expect("a name")
}

/// The commands told, by this client and then by Debian's: four zones read
/// again -- loaded, unknown, broken, and one with a space in its name --
/// a lease's name and its reverse added, with a name whose label holds a
/// space, a dot, a `;`, a line's end and a byte past ASCII, and a name no
/// record has taken away.
fn commands() -> Vec<Command> {
    let name = |text: &str| -> Name { text.parse().expect("a name") };
    let reloads = [
        "loaded.example",
        "absent.example",
        "broken.example",
        "a\\032b.example",
    ]
    .map(|zone| Command::AuthZoneReload(name(zone)));
    let lease = name("lease.test");
    reloads
        .into_iter()
        .chain([
            Command::LocalDatas(vec![
                Record {
                    name: lease.clone(),
                    ttl: 60,
                    data: Data::A("192.0.2.7".parse().expect("an address")),
                },
                Record {
                    name: name("7.2.0.192.in-addr.arpa"),
                    ttl: 60,
                    data: Data::Ptr(lease),
                },
                Record {
                    name: escaped(),
                    ttl: 60,
                    data: Data::A("192.0.2.9".parse().expect("an address")),
                },
            ]),
            Command::LocalDatasRemove(vec![name("gone.test")]),
        ])
        .collect()
}

/// Verifies: REQ-UNBOUND-1, REQ-UNBOUND-2. Technique: differential, partition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control and dig, ip and unshare, and the mechanism stage runs it"]
fn unbound_answers_each_command_as_it_answers_its_own_client() {
    // Shallow: Unbound's control socket is in it, and a socket's address
    // holds 108 bytes, which the coverage stage's target directory is
    // deeper than (§5d rule 31).
    let directory = atomos_testkit::shallow::directory("unbound-control")
        .expect("a directory of the test's own");
    let at = directory.path();
    configured(at);
    let commands = commands();
    let script = [
        asked("answered", "address.loaded.example", "A"),
        asked("leased", "lease.test", "A"),
        asked("reversed", "7.2.0.192.in-addr.arpa", "PTR"),
        asked("escaped", &command::written(&escaped()), "A"),
    ]
    .into_iter()
    .chain(commands.iter().map(replayed))
    .chain([
        "echo ready\nread go\n".to_owned(),
        asked("released", "lease.test", "A"),
    ])
    .collect::<String>();
    let (mut child, mut input, mut said) = contained(at, &script);
    let log = || {
        ["unbound.log", "script.log"]
            .map(|name| std::fs::read_to_string(at.join(name)).unwrap_or_default())
            .join("\n")
    };
    let mut line = String::new();
    said.read_line(&mut line).expect("its first line");
    assert_eq!(line, "ready\n", "{}", log());
    // The loaded zone changed, and the broken one broken, before each is
    // told to be read again.
    std::fs::write(
        at.join("loaded.zone"),
        zone_file("loaded.example", "192.0.2.2"),
    )
    .expect("written");
    std::fs::write(at.join("broken.zone"), "this is no zone\n").expect("written");
    let socket = at.join("control");
    let within = Timeout::Answer.duration();
    let told = |command: &Command| tell(&socket, command, within).expect("an answer");
    let replies: Vec<Reply> = commands.iter().map(told).collect();
    assert_eq!(
        replies,
        [
            Reply::Done,
            Reply::Refused("error no auth-zone absent.example\n".to_owned()),
            Reply::Refused("error failed to read broken.example\n".to_owned()),
            // A zone whose file is not there yet reads as empty, as a feed
            // never fetched does.
            Reply::Done,
            Reply::Done,
            Reply::Done,
        ],
        "{}",
        log()
    );
    input.write_all(b"go\n").expect("told to go on");
    let mut differential = Vec::new();
    loop {
        line.clear();
        said.read_line(&mut line).expect("a line");
        if line == "ready\n" || line.is_empty() {
            break;
        }
        differential.push(line.clone());
    }
    // What this client's commands changed, as Unbound answers now.
    // The escaped name is the one label it was given: Unbound answers it,
    // asked by dig with the same escapes.
    assert_eq!(
        differential[..4],
        [
            "answered=192.0.2.2\n",
            "leased=192.0.2.7\n",
            "reversed=lease.test.\n",
            "escaped=192.0.2.9\n",
        ],
        "{differential:?}\n{}",
        log()
    );
    held_to_unbound_control(&commands, &differential[4..]);
    // The lease's name taken away by this client: Unbound no longer has it.
    let lease: Name = "lease.test".parse().expect("a name");
    assert_eq!(told(&Command::LocalDatasRemove(vec![lease])), Reply::Done);
    input.write_all(b"go\n").expect("told to go on");
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut said, &mut rest).expect("the rest of its output");
    assert!(
        child.wait().expect("it ends").success(),
        "{rest}\n{}",
        log()
    );
    assert_eq!(rest, "released=\n", "{}", log());
    // Each command read as written, by Unbound's own account of it: from
    // this client, and from Debian's, which writes a second space after
    // the magic.
    let log = log();
    for command in &commands {
        for read in [
            format!("control cmd: {}\n", command::line(command)),
            format!("control cmd:  {}\n", command::line(command)),
        ] {
            assert!(log.contains(&read), "{read:?} in:\n{log}");
        }
    }
}

/// That Debian's client, told `commands` as this client told them, said
/// the same words, and failed where this client read a refusal: `said` is
/// its output, each answer followed by `exit=<status>`.
fn held_to_unbound_control(commands: &[Command], said: &[String]) {
    let mut lines = said.iter();
    for command in commands {
        let mut answered = String::new();
        let mut status = None;
        for line in lines.by_ref() {
            if let Some(exit) = line.strip_prefix("exit=") {
                status = Some(exit.trim_end().to_owned());
                break;
            }
            answered.push_str(line);
        }
        let read = command::judged(
            command,
            atomos_unbound_control::reply::read(answered.as_bytes()).expect("an answer"),
        );
        let refused = matches!(read, Reply::Refused(_));
        assert_eq!(
            status.as_deref() == Some("1"),
            refused,
            "{command:?}: {answered:?}, {status:?}"
        );
        // The same reply as this client read of the same command.
        assert_eq!(read, expected(command), "{command:?}: {answered:?}");
    }
}

/// What Unbound answers each of [`commands`] the second time it is told:
/// as the first, records being added or taken away again alike.
fn expected(command: &Command) -> Reply {
    match command {
        Command::AuthZoneReload(zone) => match command::written(zone).as_str() {
            "absent.example" => Reply::Refused("error no auth-zone absent.example\n".to_owned()),
            "broken.example" => Reply::Refused("error failed to read broken.example\n".to_owned()),
            _ => Reply::Done,
        },
        Command::LocalDatas(_) | Command::LocalDatasRemove(_) => Reply::Done,
        // Not among them: a view's zone and the reload have a test of
        // their own, and a status changes from one asking to the next.
        Command::Reload
        | Command::Status
        | Command::ViewLocalZone(..)
        | Command::ViewLocalZoneRemove(_) => panic!("{command:?} is not among the commands"),
    }
}

/// Unbound's configuration in `at` with a view: the server's own zone
/// `club.example.` names a printer, and the view `lan`, which the loopback's
/// clients are in, answers them first (`view-first`), as a router's view
/// of a network does; its control socket in `at`.
fn viewed(at: &Path) {
    std::fs::write(
        at.join("unbound.conf"),
        format!(
            "server:\n    username: \"\"\n    chroot: \"\"\n    directory: \"{at}\"\n    \
             pidfile: \"\"\n    use-syslog: no\n    verbosity: 2\n    \
             interface: 127.0.0.1@5353\n    do-ip6: no\n    \
             access-control: 127.0.0.0/8 allow\n    module-config: \"iterator\"\n    \
             access-control-view: 127.0.0.0/8 lan\n    \
             local-zone: \"club.example.\" static\n    \
             local-data: \"printer.club.example. 60 IN A 192.0.2.5\"\n\n\
             view:\n    name: \"lan\"\n    view-first: yes\n\n\
             remote-control:\n    control-enable: yes\n    \
             control-interface: \"{at}/control\"\n",
            at = at.display()
        ),
    )
    .expect("written");
}

/// What Debian's client said to `command`, from the output of
/// [`replayed`]: its words, and whether it exited 0.
fn replies(said: &[String], count: usize) -> Vec<(String, bool)> {
    let mut lines = said.iter();
    (0..count)
        .map(|_| {
            let mut answered = String::new();
            for line in lines.by_ref() {
                if let Some(exit) = line.strip_prefix("exit=") {
                    return (answered, exit.trim_end() == "0");
                }
                answered.push_str(line);
            }
            (answered, false)
        })
        .collect()
}

/// The lines of a status that stay what they are from one asking to the
/// next: all but how long Unbound has run.
fn lasting(status: &str) -> Vec<&str> {
    status
        .lines()
        .filter(|line| !line.starts_with("uptime: "))
        .collect()
}

/// Verifies: REQ-UNBOUND-1, REQ-UNBOUND-2. Technique: differential, partition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control and dig, ip and unshare, and the mechanism stage runs it"]
fn unbound_answers_a_view_s_zone_a_status_and_a_reload_as_its_own_client() {
    let directory = atomos_testkit::shallow::directory("unbound-control-view")
        .expect("a directory of the test's own");
    let at = directory.path();
    viewed(at);
    let view = |name: &str| View::new(name).expect("a view");
    let printer = InView::new(view("lan"), "printer.club.example".parse().expect("a name"))
        .expect("within a line");
    let nowhere = InView::new(
        view("nowhere"),
        "printer.club.example".parse().expect("a name"),
    )
    .expect("within a line");
    let hidden = Command::ViewLocalZone(printer.clone(), LocalZoneType::AlwaysNxdomain);
    let shown = Command::ViewLocalZoneRemove(printer);
    let unviewed = Command::ViewLocalZone(nowhere, LocalZoneType::AlwaysNxdomain);
    let replayed_commands = [
        &hidden,
        &shown,
        &unviewed,
        &Command::Status,
        &Command::Reload,
    ];
    let script = [
        asked("before", "printer.club.example", "A"),
        "echo ready\nread go\n".to_owned(),
        asked("hidden", "printer.club.example", "A"),
        "echo ready\nread go\n".to_owned(),
        asked("shown", "printer.club.example", "A"),
    ]
    .into_iter()
    .chain(replayed_commands.iter().map(|command| replayed(command)))
    .collect::<String>();
    let (mut child, mut input, mut said) = contained(at, &script);
    let log = || {
        ["unbound.log", "script.log"]
            .map(|name| std::fs::read_to_string(at.join(name)).unwrap_or_default())
            .join("\n")
    };
    let mut line = String::new();
    said.read_line(&mut line).expect("its first line");
    assert_eq!(line, "ready\n", "{}", log());
    let socket = at.join("control");
    let within = Timeout::Answer.duration();
    let told = |command: &Command| tell(&socket, command, within).expect("an answer");
    let mut lines = |input: &mut ChildStdin| {
        input.write_all(b"go\n").expect("told to go on");
        let mut out = Vec::new();
        loop {
            line.clear();
            said.read_line(&mut line).expect("a line");
            if line == "ready\n" || line.is_empty() {
                break;
            }
            out.push(line.clone());
        }
        out
    };
    // The printer named by the server's zone ...
    assert_eq!(lines(&mut input), ["before=192.0.2.5\n"], "{}", log());
    // ... and hidden by the view's.
    assert_eq!(told(&hidden), Reply::Done, "{}", log());
    assert_eq!(lines(&mut input), ["hidden=\n"], "{}", log());
    // Shown again; a view Unbound has not, refused; the status; a reload.
    assert_eq!(told(&shown), Reply::Done, "{}", log());
    assert_eq!(
        told(&unviewed),
        Reply::Refused("no view with name: nowhere\n".to_owned())
    );
    let Reply::Said(status) = told(&Command::Status) else {
        panic!("no status: {}", log());
    };
    assert!(status.starts_with("version: "), "{status}");
    assert!(status.contains("modules: 1 [ iterator ]"), "{status}");
    assert_eq!(told(&Command::Reload), Reply::Done, "{}", log());
    // The rest of what the script says, to its end.
    let rest = lines(&mut input);
    assert_eq!(
        rest.first().map(String::as_str),
        Some("shown=192.0.2.5\n"),
        "{rest:?}"
    );
    // Debian's client, told the same: the same words -- and done where
    // Unbound has no such view, which this client refuses.
    let debian = replies(&rest[1..], replayed_commands.len());
    assert_eq!(
        debian[..3],
        [
            ("ok\n".to_owned(), true),
            ("ok\n".to_owned(), true),
            ("no view with name: nowhere\n".to_owned(), true),
        ],
        "{rest:?}\n{}",
        log()
    );
    assert_eq!(lasting(&debian[3].0), lasting(&status), "{rest:?}");
    assert_eq!(debian[4], ("ok\n".to_owned(), true), "{rest:?}\n{}", log());
    assert!(child.wait().expect("it ends").success(), "{}", log());
    // Each command read as written, by Unbound's own account of it.
    let log = log();
    for command in replayed_commands {
        let read = format!("control cmd: {}\n", command::line(command));
        assert!(log.contains(&read), "{read:?} in:\n{log}");
    }
}
