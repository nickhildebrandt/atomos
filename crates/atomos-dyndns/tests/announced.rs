// SPDX-License-Identifier: Apache-2.0

//! The program itself, run in a network of its own: a user, mount, network
//! and process namespace (`unshare`), an interface with an address (`ip`),
//! and a dyndns2 provider on the loopback, a thread of this test's
//! (`atomos_testkit::dyndns2`). What the booted machine shows only with its
//! prober beside it is shown here alone: the program reads its settings
//! where the image writes them and its secret where systemd hands it, learns
//! the interface's address from the kernel, and keeps it at the provider,
//! over HTTPS, as the program asks no other way: the provider's authority is
//! the one the program is told to trust (`SSL_CERT_FILE`, which
//! atomos-cryptography reads as the program makes its client).
//!
//! The test runs itself again inside the namespaces, where the provider
//! listens and the program is started beside it. `/etc/atomos/dyndns` is
//! where the program reads its settings, so `/etc` is laid over with a
//! directory that holds them, inside the namespace alone: written into the
//! layer before it is laid, so that nothing of the machine's `/etc` is
//! copied up by a root the namespace does not map. What it makes of
//! the addresses that come and go after -- kept once the minute after an
//! update is over -- is its loop's, which the program's own tests drive by a
//! clock of theirs (`src/main.rs`), rather than by a minute of the
//! machine's.

use std::io::BufRead as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::time::Instant;

use atomos_testkit::dyndns2::{Credentials, Provider};
use atomos_testkit::timeout::Timeout;

/// The variable that tells the test it runs inside its namespaces, and
/// where its directory is.
const INSIDE: &str = "ATOMOS_DYNDNS_ANNOUNCED_INSIDE";

/// The test's name, for it to run itself again inside.
const NAMED: &str = "namespace_address_is_kept_as_the_program_reads_its_settings_and_its_secret";

/// What the test hears once the program's standard error ended: the
/// program's end, or its closing of the stream.
const ENDED: &str = "the program's standard error ended";

/// The file of the test's directory the provider's authority is written
/// to: what the program's `SSL_CERT_FILE` names.
const AUTHORITY: &str = "authority.pem";

/// What makes the namespaces the program's world before the test runs
/// itself again in them, `$0`, as the test `$2`, in the directory `$1`:
/// the loopback up, and `uplink` with its address; and `/etc`, which the
/// test lays over inside, taken away again however it ends.
const WORLD: &str = r#"set -e
at=$1
# overlayfs leaves its work directory unreadable; made removable again on the
# way out, however the test ends.
trap 'umount /etc 2>/dev/null; chmod -R u+rwx "$at/work"' EXIT
ip link set lo up
ip link add uplink type dummy
ip link set uplink up
ip addr add 203.0.113.7/24 dev uplink
"$0" --exact "$2" --ignored --nocapture --test-threads=1
"#;

#[test]
#[ignore = "an oracle: needs unshare and ip, and the mechanism stage runs it"]
fn namespace_address_is_kept_as_the_program_reads_its_settings_and_its_secret() {
    if let Some(at) = std::env::var_os(INSIDE) {
        inside(Path::new(&at));
        return;
    }
    let temporary = tempfile::Builder::new()
        .prefix("atomos-dyndns-announced-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    for directory in ["upper/atomos", "work", "credentials"] {
        std::fs::create_dir_all(at.join(directory)).expect("a directory");
    }
    std::fs::write(
        at.join(format!("credentials/{}", atomos_dyndns::CREDENTIAL)),
        "secret",
    )
    .expect("the credential");

    // A process namespace of its own as well: whatever the test started
    // inside goes with it, however it ends. Its bound is above the test's
    // own inside, which says what was missing first.
    let out = atomos_testkit::run::command("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .args([
            "unshare",
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
            WORLD,
        ])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .arg(at)
        .arg(NAMED)
        .env(INSIDE, at)
        // The bound `timeout` is handed, past the testkit's strictest.
        .timeout(Timeout::Start)
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
    print!("{said}");
}

/// The test inside its namespaces, in `at`: the provider started, its
/// authority and the settings written, `/etc` laid over, the program
/// started beside the provider, and what both said heard until the program
/// kept the address and the provider was asked.
fn inside(at: &Path) {
    let (said, heard) = mpsc::channel();
    let credentials = Credentials::made().unwrap_or_else(|error| {
        panic!("the provider's credentials: {}", atomos_error::said(&error))
    });
    let provider = Provider::start(&credentials, {
        let said = said.clone();
        move |target| said.send(format!("provider: {target}")).unwrap_or(())
    })
    .unwrap_or_else(|error| panic!("the provider: {}", atomos_error::said(&error)));
    std::fs::write(at.join(AUTHORITY), credentials.authority()).expect("the authority");
    std::fs::write(
        at.join("upper/atomos/dyndns"),
        format!(
            "protocol dyndns2\nserver {}\nusername office\n\
             domain office.example.com\ninterface uplink\n",
            provider.update_url()
        ),
    )
    .expect("the settings, in the layer laid over /etc");
    let layers = format!(
        "lowerdir=/etc,upperdir={},workdir={}",
        at.join("upper").display(),
        at.join("work").display()
    );
    let laid = atomos_testkit::run::Run::new("mount")
        .args(["-t", "overlay", "overlay", "-o", layers.as_str(), "/etc"])
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("mount: {}", atomos_error::said(&error)));
    assert!(
        laid.status.success(),
        "/etc laid over: {}",
        String::from_utf8_lossy(&laid.stderr)
    );
    let mut program = atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-dyndns"))
        .env("CREDENTIALS_DIRECTORY", at.join("credentials"))
        .env("SSL_CERT_FILE", at.join(AUTHORITY))
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program starts");
    let told = program.stderr.take().expect("its standard error");
    // Its standard error read to its end, which is the program's: said
    // then, so that a program that ended early is heard ending, not
    // waited for.
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(told).lines().map_while(Result::ok) {
            if said.send(format!("program: {line}")).is_err() {
                return;
            }
        }
        said.send(ENDED.to_owned()).unwrap_or(());
    });

    // Both are waited for, each line as it is said within an answer's
    // liveness bound; the program is killed and reaped whichever way the
    // wait ended. The clock only stamps the log.
    let start = Instant::now();
    let mut log = Vec::new();
    let (mut kept, mut asked) = (false, false);
    while !(kept && asked) {
        let Ok(line) = atomos_testkit::waited::received(&heard, Timeout::Answer) else {
            break;
        };
        log.push(format!("{:7.3} {line}", start.elapsed().as_secs_f64()));
        if line == ENDED {
            break;
        }
        kept |= line.starts_with("program: ") && line.contains("office.example.com is 203.0.113.7");
        asked |= line.starts_with("provider: /nic/update");
    }
    let running = atomos_testkit::run::has_ended(&program).map(|ended| !ended);
    atomos_testkit::run::stopped(&mut program);
    assert!(
        kept && asked,
        "never heard the address kept and the provider asked; heard:\n{}",
        log.join("\n")
    );

    // Once, the address the interface has; and the program still ran.
    assert_eq!(
        provider.requests(),
        ["GET /nic/update?hostname=office.example.com&myip=203.0.113.7"],
        "{}",
        log.join("\n")
    );
    assert!(
        matches!(running, Ok(true)),
        "the program ended ({running:?}): {}",
        log.join("\n")
    );
}
