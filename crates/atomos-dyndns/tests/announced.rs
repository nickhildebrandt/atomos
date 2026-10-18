// SPDX-License-Identifier: Apache-2.0

//! The program itself, run in a network of its own: a user, mount and network
//! namespace (`unshare`), an interface with an address (`ip`), and a dyndns2
//! provider on the loopback (`python3`). What the booted machine cannot show
//! -- its address does not change while it is tested -- is shown here: an
//! address the kernel announces is kept the moment it is announced, and kept
//! once, not again with every announcement.
//!
//! `/etc/atomos/dyndns` is where the program reads its settings, so `/etc`
//! is laid over with a directory that holds them, inside the namespace alone.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// What runs inside the namespace: the network, the provider, the program,
/// and a change of the address while it runs.
const SCRIPT: &str = r#"set -e
at=$1
mount -t overlay overlay -o lowerdir=/etc,upperdir=$at/upper,workdir=$at/work /etc
ip link set lo up
ip link add uplink type dummy
ip link set uplink up
ip addr add 203.0.113.7/24 dev uplink
python3 "$at/provider.py" 2> "$at/asked" &
provider=$!
until grep -q listening "$at/asked"; do sleep 0.1; done
CREDENTIALS_DIRECTORY="$at/credentials" "$PROGRAM" 2> "$at/said" &
program=$!
until grep -q 'office.example.com is 203.0.113.7' "$at/said"; do sleep 0.1; done
# The new address before the old one goes: two announcements, one change.
date +%s.%N > "$at/changed"
ip addr add 198.51.100.9/24 dev uplink
ip addr del 203.0.113.7/24 dev uplink
for _ in $(seq 100); do
    grep -q 'office.example.com is 198.51.100.9' "$at/said" && break
    sleep 0.1
done
date +%s.%N > "$at/kept"
sleep 1
grep VmRSS /proc/$program/status > "$at/resident"
kill $program $provider
"#;

/// A provider that answers `good` to every update, and writes each one down.
const PROVIDER: &str = r#"import http.server, sys
class Provider(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"good\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        sys.stderr.write(self.path + "\n")
        sys.stderr.flush()
    def log_message(self, *_):
        pass
server = http.server.HTTPServer(("127.0.0.1", 8053), Provider)
sys.stderr.write("listening\n")
sys.stderr.flush()
server.serve_forever()
"#;

fn read(at: &Path, name: &str) -> String {
    std::fs::read_to_string(at.join(name)).unwrap_or_default()
}

#[test]
#[ignore = "an oracle: needs unshare, ip and python3, and the mechanism stage runs it"]
fn namespace_an_address_announced_is_kept_at_once_and_once() {
    let at = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("atomos-dyndns-announced-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    for directory in ["upper/atomos", "work", "credentials"] {
        std::fs::create_dir_all(at.join(directory)).expect("a directory");
    }
    std::fs::write(
        at.join("upper/atomos/dyndns"),
        "protocol dyndns2\nserver http://127.0.0.1:8053/nic/update\nusername office\n\
         domain office.example.com\ninterface uplink\n",
    )
    .expect("the settings");
    std::fs::write(
        at.join(format!("credentials/{}", atomos_dyndns::CREDENTIAL)),
        "secret",
    )
    .expect("the credential");
    std::fs::write(at.join("provider.py"), PROVIDER).expect("the provider");
    std::fs::write(at.join("run.sh"), SCRIPT).expect("the script");

    let out = Command::new("timeout")
        .arg("60")
        .args(["unshare", "--user", "--map-root-user", "--mount", "--net"])
        .arg("sh")
        .arg(at.join("run.sh"))
        .arg(&at)
        .env("PROGRAM", env!("CARGO_BIN_EXE_atomos-dyndns"))
        .output()
        .expect("unshare runs");
    let said = read(&at, "said");
    let asked = read(&at, "asked");
    assert!(
        out.status.success(),
        "{}\nthe program said:\n{said}\nthe provider was asked:\n{asked}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Each address kept once: the second announcement, the old address
    // going, changed nothing the provider was told.
    let updates: Vec<&str> = asked.lines().filter(|line| line.starts_with('/')).collect();
    assert_eq!(
        updates,
        [
            "/nic/update?hostname=office.example.com&myip=203.0.113.7",
            "/nic/update?hostname=office.example.com&myip=198.51.100.9",
        ],
        "{said}"
    );
    // And at once: the kernel's announcement, not the check every ten
    // minutes that catches one missed.
    let seconds = |name: &str| -> f64 { read(&at, name).trim().parse().expect("a time") };
    let took = Duration::from_secs_f64(seconds("kept") - seconds("changed"));
    assert!(took < Duration::from_secs(5), "{took:?}\n{said}");
    eprintln!(
        "kept {took:?} after the change; {}",
        read(&at, "resident").trim()
    );
    let _ = std::fs::remove_dir_all(&at);
}
