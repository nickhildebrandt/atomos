// SPDX-License-Identifier: Apache-2.0

//! The program itself, run in a network of its own: a user, mount and network
//! namespace (`unshare`), an interface with an address (`ip`), and a dyndns2
//! provider on the loopback (`python3`). What the booted machine cannot show
//! -- its address does not change while it is tested -- is shown here: an
//! address the kernel announces is kept -- no sooner than a minute after the
//! last update, as the address it is then -- once, however many changes and
//! announcements come within that minute, a flood among them that neither
//! stops the program nor is kept. The provider is asked over HTTPS, as the
//! program asks no other way: its certificate, for 127.0.0.1, is the one the
//! program is told to trust (`SSL_CERT_FILE`, which OpenSSL reads).
//!
//! `/etc/atomos/dyndns` is where the program reads its settings, so `/etc`
//! is laid over with a directory that holds them, inside the namespace alone.

use std::path::Path;
use std::time::Duration;

/// What runs inside the namespace: the network, the provider, the program,
/// and a change of the address while it runs.
const SCRIPT: &str = r#"set -e
at=$1
# overlayfs leaves its work directory unreadable; made removable again on the
# way out, however the script ends.
trap 'umount /etc 2>/dev/null; chmod -R u+rwx "$at/work"' EXIT
mount -t overlay overlay -o lowerdir=/etc,upperdir=$at/upper,workdir=$at/work /etc
ip link set lo up
ip link add uplink type dummy
ip link set uplink up
ip addr add 203.0.113.7/24 dev uplink
python3 "$at/provider.py" "$at/provider.crt" "$at/provider.key" 2> "$at/asked" &
provider=$!
until grep -q listening "$at/asked"; do sleep 0.1; done
CREDENTIALS_DIRECTORY="$at/credentials" "$PROGRAM" 2> "$at/said" &
program=$!
until grep -q 'office.example.com is 203.0.113.7' "$at/said"; do sleep 0.1; done
date +%s.%N > "$at/first"
# Within the minute after an update: the new address before the old one goes,
# two announcements, one change -- and then a flood, three thousand private
# addresses coming and going, more announcements than a netlink socket holds
# unread, none of them the public address -- and then the address it ends up
# as. Kept once, as that, when the minute is over.
ip addr add 198.51.100.9/24 dev uplink
ip addr del 203.0.113.7/24 dev uplink
until grep -q 'the address is 198.51.100.9, kept' "$at/said"; do sleep 0.1; done
seq 3000 | awk '{ printf "addr add 10.%d.%d.%d/32 dev uplink\n", int($1/65536), int($1/256)%256, $1%256 }' > "$at/added"
sed 's/^addr add/addr del/' "$at/added" > "$at/taken"
cat "$at/added" "$at/taken" > "$at/flood"
ip -batch "$at/flood"
ip addr add 192.0.2.44/24 dev uplink
ip addr del 198.51.100.9/24 dev uplink
for _ in $(seq 900); do
    grep -q 'office.example.com is 192.0.2.44' "$at/said" && break
    sleep 0.1
done
date +%s.%N > "$at/kept"
grep VmRSS /proc/$program/status > "$at/resident"
kill -0 $program && echo alive > "$at/alive"
kill $program $provider
"#;

/// A provider that answers `good` to every update, and writes each one down,
/// over TLS with the certificate made for it.
const PROVIDER: &str = r#"import http.server, ssl, sys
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
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])
server.socket = context.wrap_socket(server.socket, server_side=True)
sys.stderr.write("listening\n")
sys.stderr.flush()
server.serve_forever()
"#;

fn read(at: &Path, name: &str) -> String {
    std::fs::read_to_string(at.join(name)).unwrap_or_default()
}

#[test]
#[ignore = "an oracle: needs unshare, ip, python3 and openssl, and the mechanism stage runs it"]
fn namespace_changes_within_a_minute_are_kept_once_when_it_is_over() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-dyndns-announced-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    for directory in ["upper/atomos", "work", "credentials"] {
        std::fs::create_dir_all(at.join(directory)).expect("a directory");
    }
    std::fs::write(
        at.join("upper/atomos/dyndns"),
        "protocol dyndns2\nserver https://127.0.0.1:8053/nic/update\nusername office\n\
         domain office.example.com\ninterface uplink\n",
    )
    .expect("the settings");
    std::fs::write(
        at.join(format!("credentials/{}", atomos_dyndns::CREDENTIAL)),
        "secret",
    )
    .expect("the credential");
    std::fs::write(at.join("provider.py"), PROVIDER).expect("the provider");
    // The provider's certificate, for its address, which the program trusts.
    let made = atomos_testkit::run::command("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ])
        .args(["-nodes", "-days", "2", "-subj", "/CN=127.0.0.1"])
        .args(["-addext", "subjectAltName=IP:127.0.0.1"])
        .arg("-keyout")
        .arg(at.join("provider.key"))
        .arg("-out")
        .arg(at.join("provider.crt"))
        .output()
        .expect("openssl runs");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    std::fs::write(at.join("run.sh"), SCRIPT).expect("the script");

    // A process namespace of its own as well: whatever the script started
    // goes with it, however it ends.
    let out = atomos_testkit::run::command("timeout")
        .arg("120")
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
        ])
        .arg("sh")
        .arg(at.join("run.sh"))
        .arg(at)
        .env("PROGRAM", env!("CARGO_BIN_EXE_atomos-dyndns"))
        .env("SSL_CERT_FILE", at.join("provider.crt"))
        .output()
        .expect("unshare runs");
    let said = read(at, "said");
    let asked = read(at, "asked");
    assert!(
        out.status.success(),
        "{}\nthe program said:\n{said}\nthe provider was asked:\n{asked}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Twice: the address at the start, and the one the minute ended with --
    // not the one between, nor anything for the flood.
    let updates: Vec<&str> = asked.lines().filter(|line| line.starts_with('/')).collect();
    assert_eq!(
        updates,
        [
            "/nic/update?hostname=office.example.com&myip=203.0.113.7",
            "/nic/update?hostname=office.example.com&myip=192.0.2.44",
        ],
        "{said}"
    );
    assert_eq!(read(at, "alive").trim(), "alive", "{said}");
    // When the minute after the first update is over, and not much later:
    // the program wakes for it rather than for the check every ten minutes.
    let seconds = |name: &str| -> f64 { read(at, name).trim().parse().expect("a time") };
    let took = Duration::from_secs_f64(seconds("kept") - seconds("first"));
    assert!(
        took >= Duration::from_secs(59) && took < Duration::from_secs(65),
        "{took:?}\n{said}"
    );
    eprintln!(
        "kept {took:?} after the first update; {}",
        read(at, "resident").trim()
    );
}
