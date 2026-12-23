// SPDX-License-Identifier: Apache-2.0

//! The program itself, run in a network of its own: a user, mount and network
//! namespace (`unshare`), an interface with an address (`ip`), and a dyndns2
//! provider on the loopback (`python3`, `tests/fixtures/dyndns2/provider.py`).
//! What the booted machine shows only with its prober beside it is shown here
//! alone: the program reads its settings where the image writes them and its
//! secret where systemd hands it, learns the interface's address from the
//! kernel, and keeps it at the provider, over HTTPS, as the program asks no
//! other way: the provider's certificate, for 127.0.0.1, is the one the program
//! is told to trust (`SSL_CERT_FILE`, which OpenSSL reads).
//!
//! `/etc/atomos/dyndns` is where the program reads its settings, so `/etc` is
//! laid over with a directory that holds them, inside the namespace alone. What
//! it makes of the addresses that come and go after -- kept once the minute
//! after an update is over -- is its loop's, which the program's own tests
//! drive by a clock of theirs (`src/main.rs`), rather than by a minute of the
//! machine's.

use std::path::Path;

use atomos_testkit::timeout::Timeout;

/// What runs inside the namespace: the network, the provider and the
/// program, until the provider was asked; its waits on what the provider and
/// the program wrote end together `$WITHIN` seconds after they begin, which
/// says what was never written before the test's own bound ends it.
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
until=$(($(date +%s) + WITHIN))
waited() {
    until grep -q "$1" "$2"; do
        [ "$(date +%s)" -lt "$until" ] || { echo "never in $2: $1"; exit 1; }
        sleep 0.1
    done
}
python3 "$PROVIDER" "$at/provider.crt" "$at/provider.key" 2> "$at/asked" &
waited listening "$at/asked"
CREDENTIALS_DIRECTORY="$at/credentials" "$PROGRAM" 2> "$at/said" &
program=$!
waited 'office.example.com is 203.0.113.7' "$at/said"
waited '^/nic/update' "$at/asked"
kill -0 $program && echo alive > "$at/alive"
"#;

fn read(at: &Path, name: &str) -> String {
    std::fs::read_to_string(at.join(name)).unwrap_or_default()
}

#[test]
#[ignore = "an oracle: needs unshare, ip, python3 and openssl, and the mechanism stage runs it"]
fn namespace_address_is_kept_as_the_program_reads_its_settings_and_its_secret() {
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
    // goes with it, however it ends. Its bound is above the script's own,
    // which says what was missing first.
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
        ])
        .arg("sh")
        .arg(at.join("run.sh"))
        .arg(at)
        .env("PROGRAM", env!("CARGO_BIN_EXE_atomos-dyndns"))
        .env(
            "PROVIDER",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/dyndns2/provider.py"
            ),
        )
        .env("WITHIN", Timeout::Answer.duration().as_secs().to_string())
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

    // Once, the address the interface has; and the program still runs.
    let updates: Vec<&str> = asked.lines().filter(|line| line.starts_with('/')).collect();
    assert_eq!(
        updates,
        ["/nic/update?hostname=office.example.com&myip=203.0.113.7"],
        "{said}"
    );
    assert_eq!(read(at, "alive").trim(), "alive", "{said}");
}
