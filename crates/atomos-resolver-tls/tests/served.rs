// SPDX-License-Identifier: Apache-2.0

//! The router's resolver over TLS (Q-634, RFC 7858) as a machine of its
//! project asks it: Unbound on the configuration and the served networks'
//! files the unbound module writes, and this service in front of it, handed
//! its sockets on port 853 as systemd hands them (`systemd-socket-activate`,
//! `LISTEN_FDS`) and its certificate and key as systemd's credentials, a
//! certificate the test's authority issues for the router's name.
//!
//! §7: the oracle is what `dig` -- the claims' own client, checking the
//! certificate against the authority and the name it asked for -- and
//! Unbound make of it, never this crate's own reading.
//!
//! Marked `#[ignore]`, and run by the `mechanism` stage, which lays the
//! pinned Unbound, `dig`, `ip` and `ss` out.

use std::path::Path;

/// The service, as cargo built it for this test.
const FRONT: &str = env!("CARGO_BIN_EXE_atomos-resolver-tls");

/// The router's name, which its certificate is for.
const NAME: &str = "gw.lab.example.com";

/// Another name, which a second certificate is for.
const RENAMED: &str = "renamed.lab.example.com";

/// `contents` written at `path` under `root`, its directories made.
fn put_in_layer(root: &Path, path: &str, contents: &str) {
    let at = root.join(path.trim_start_matches('/'));
    std::fs::create_dir_all(at.parent().expect("a file in a directory"))
        .expect("a writable directory of the test's own");
    std::fs::write(&at, contents).expect("a writable directory of the test's own");
}

/// What the script said after `== <label>`, up to the next label.
fn said_under<'a>(printed: &'a str, label: &str) -> &'a str {
    let marker = format!("== {label}\n");
    let Some(from) = printed.find(&marker) else {
        panic!("nothing said of {label}:\n{printed}");
    };
    let rest = &printed[from + marker.len()..];
    // Nothing said: the next label at once.
    if rest.starts_with("== ") {
        return "";
    }
    &rest[..rest.find("\n== ").map_or(rest.len(), |end| end + 1)]
}

/// A certificate for `name` the test's authority issued, and its key, put
/// in `at`'s directory `file` under the names the keyring gives them.
fn issued_into(at: &Path, name: &str, file: &str) {
    let signed = atomos_engine::world::signed_naming(
        std::time::SystemTime::now(),
        &[],
        &[],
        &[name.to_owned()],
    )
    .expect("a certificate, signed");
    let key_at = signed
        .clock
        .find("-----BEGIN PRIVATE KEY-----")
        .expect("the key after the certificate");
    let into = at.join(file);
    std::fs::create_dir(&into).expect("a directory of its own");
    std::fs::write(
        into.join(atomos_resolver_tls::CERTIFICATE),
        &signed.clock[..key_at],
    )
    .expect("written");
    std::fs::write(into.join(atomos_resolver_tls::KEY), &signed.clock[key_at..]).expect("written");
}

/// The router's Unbound laid in `layer` as the unbound module writes it:
/// asking nobody upstream, serving `lan` (192.168.10.0/24) and `guest`
/// (192.168.20.0/24), each a view of its own, and taking this service's
/// connections on the loopback.
fn router_in_layer(layer: &Path) {
    let served = atomos_modules::unbound::Listener::new(
        vec![NAME.to_owned()],
        vec!["192.168.10.1".to_owned(), "192.168.20.1".to_owned()],
        vec!["192.168.10.0/24".to_owned(), "192.168.20.0/24".to_owned()],
        "ca_issuing_gw".to_owned(),
    );
    let router = atomos_modules::unbound::Upstream {
        root: atomos_modules::unbound::Root::Refused,
        refuse_rebinding: false,
        validate: true,
        protected: false,
        project: Vec::new(),
        served: Some(served),
        project_root: None,
    };
    put_in_layer(
        layer,
        atomos_modules::unbound::CONFIGURATION,
        &atomos_modules::unbound::configuration(&router),
    );
    put_in_layer(
        layer,
        "/etc/unbound/atomos.d/99-contained.conf",
        "server:\n    pidfile: \"\"\n    use-syslog: no\n",
    );
    for (network, third) in [("lan", 10), ("guest", 20)] {
        let network = atomos_modules::unbound::Served {
            network: network.to_owned(),
            address: format!("192.168.{third}.1"),
            subnet: format!("192.168.{third}.0/24"),
            host: "gw".to_owned(),
            full_name: NAME.to_owned(),
            domain: Some(format!("{network}.lab.example.com")),
            instance: "lab.example.com".to_owned(),
            neighbours: Vec::new(),
            shared: None,
        };
        put_in_layer(
            layer,
            &atomos_modules::unbound::served_file(&network.network),
            &atomos_modules::unbound::served(&network).expect("the network's file"),
        );
    }
}

/// The account Unbound and the service run as in the oracle's namespaces,
/// by its uid and its name in the account database there: the person
/// running the test is mapped to it, and to no other. Not root, whose end
/// of a connection the service never takes for Unbound's
/// (`atomos_resolver_tls::peer`); and not the namespace's overflow uid,
/// 65534, which the kernel says there of an end nobody accepted yet:
/// `daemon`, uid 1, which every Debian system names.
const UNBOUND_S: (&str, &str) = ("1", "daemon");

/// `script` run in namespaces of its own -- its own network, its own
/// mounts, its own processes, which die with it -- as [`UNBOUND_S`] there,
/// holding every capability of the namespace's (`--keep-caps`): what it
/// printed, and Unbound's and the service's logs after.
fn run_in_namespaces(script: &str, at: &Path) -> String {
    let out = atomos_testkit::run::command("unshare")
        .arg("--user")
        .arg(format!("--map-user={}", UNBOUND_S.0))
        .arg(format!("--map-group={}", UNBOUND_S.0))
        .args([
            "--keep-caps",
            "--net",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "sh",
            "-c",
        ])
        .arg(script)
        .output()
        .expect("unshare runs; the mechanism stage checks that it is installed");
    let mut printed = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for (heading, file) in [
        ("unbound said", "unbound.log"),
        ("the service said", "front.log"),
    ] {
        let said = std::fs::read_to_string(at.join(file)).unwrap_or_default();
        printed.push_str(&["\n-- ", heading, ":\n", &said].concat());
    }
    assert!(
        out.status.success() && printed.contains("== end"),
        "{printed}"
    );
    printed
}

#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control, dig, ip and ss, systemd-socket-activate and unshare, and the mechanism stage runs it"]
fn the_router_answers_over_tls_under_its_name_as_it_answers_the_same_client_on_53() {
    // Q-634 (RFC 7858). State transitions: Unbound started alone -- a
    // keyring that has issued nothing -- answers on port 53 and nothing
    // listens on port 853; this service started with its certificate serves
    // DNS over TLS on port 853 of each network's address, for its name
    // there, to a client that checks it against the authority, and refuses
    // the handshake to one that expects another name; started again with a
    // certificate for another name -- the keyring's watch restarts it when
    // it issues one anew -- it serves that one. Metamorphic: each question
    // answered over TLS as on port 53 to the same client -- its network's
    // view (the router's address there), a name told Unbound at run time
    // (a lease's), an address's name, and a stranger's refusal. Oracle:
    // dig's own check of the certificate (`+tls-ca`, `+tls-hostname`) and
    // its answers.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-resolver-tls-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    issued_into(at, NAME, "first");
    issued_into(at, RENAMED, "second");
    std::fs::write(
        at.join("authority.pem"),
        atomos_engine::world::authority().expect("the world's authority"),
    )
    .expect("written");
    let layer = at.join("layer");
    router_in_layer(&layer);
    let script = format!(
        "{laid}\n\
         export PATH=/usr/sbin:/usr/bin:/sbin:/bin\n\
         ip link set lo up || exit 1\n\
         for address in 192.168.10.1 192.168.10.7 192.168.20.1 192.168.20.7 10.9.9.9; do \
         ip address add $address/32 dev lo || exit 1; done\n\
         mount -t tmpfs tmpfs /run && mkdir /run/unbound || exit 1\n\
         unbound -d > {at}/unbound.log 2>&1 &\n\
         i=0; until unbound-control status > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || \
         {{ echo '== never started'; exit 1; }}; sleep 0.1; done\n\
         unbound-control local_data 'laptop.lan.lab.example.com. 300 IN A 192.168.10.50' \
         > /dev/null || exit 1\n\
         front() {{ systemd-socket-activate -E CREDENTIALS_DIRECTORY={at}/$1 -l \
         192.168.10.1:853 -l 192.168.20.1:853 {front} 127.0.0.1:{proxied} {account} {connections} \
         {networks} >> {at}/front.log 2>&1 \
         & served=$!; \
         i=0; until [ \"$(ss -Hltn 'sport = :853' | wc -l)\" -eq 2 ]; do i=$((i + 1)); \
         [ $i -lt 100 ] || {{ echo '== never served over TLS'; exit 1; }}; sleep 0.1; done; }}\n\
         plain() {{ from=$1; at=$2; shift 2; dig +tries=1 +time=5 -b $from @$at \"$@\"; }}\n\
         over_tls() {{ name=$1; from=$2; at=$3; shift 3; dig +tries=1 +time=5 +tls \
         +tls-ca={at}/authority.pem +tls-hostname=$name -b $from @$at \"$@\"; }}\n\
         asked() {{ echo \"== $1\"; shift; \"$@\" 2>&1; }}\n\
         asked unhanded plain 192.168.10.7 192.168.10.1 +short {name} A\n\
         asked unhanded-853 ss -Hltn 'sport = :853'\n\
         front first\n\
         asked plain-lan plain 192.168.10.7 192.168.10.1 +short {name} A\n\
         asked over-tls-lan over_tls {name} 192.168.10.7 192.168.10.1 +short {name} A\n\
         asked plain-guest plain 192.168.20.7 192.168.20.1 +short {name} A\n\
         asked over-tls-guest over_tls {name} 192.168.20.7 192.168.20.1 +short {name} A\n\
         asked plain-lease plain 192.168.10.7 192.168.10.1 +short laptop.lan.lab.example.com A\n\
         asked over-tls-lease over_tls {name} 192.168.10.7 192.168.10.1 +short \
         laptop.lan.lab.example.com A\n\
         asked plain-reverse plain 192.168.10.7 192.168.10.1 +short -x 192.168.10.1\n\
         asked over-tls-reverse over_tls {name} 192.168.10.7 192.168.10.1 +short -x 192.168.10.1\n\
         asked plain-stranger plain 10.9.9.9 192.168.10.1 {name} A\n\
         asked over-tls-stranger over_tls {name} 10.9.9.9 192.168.10.1 {name} A\n\
         asked another-name over_tls {renamed} 192.168.10.7 192.168.10.1 {name} A\n\
         kill $served; wait $served 2> /dev/null\n\
         front second\n\
         asked renamed over_tls {renamed} 192.168.10.7 192.168.10.1 +short {name} A\n\
         asked renamed-first over_tls {name} 192.168.10.7 192.168.10.1 {name} A\n\
         echo '== end'\n",
        laid = atomos_testkit::oracle::laid_over_with(&[&layer]),
        at = at.display(),
        front = FRONT,
        proxied = atomos_modules::unbound::PROXIED,
        connections = atomos_modules::unbound::FRONT_CONNECTIONS,
        account = UNBOUND_S.1,
        // The networks whose clients share the connections: the stranger's
        // among them, so that its connection reaches Unbound, whose access
        // control refuses it.
        networks = "192.168.10.0/24 192.168.20.0/24 10.9.9.0/24",
        name = NAME,
        renamed = RENAMED,
    );
    let printed = run_in_namespaces(&script, at);
    answered_over_tls_as_on_53(&printed);
}

/// What the oracle's script `printed`, held: before the service runs,
/// answered on 53 and nothing on port 853; then every answer over TLS the
/// one the same client has on 53, a stranger refused alike, a client that
/// expects another name refused the handshake, and the service started
/// again with another certificate serving that one.
fn answered_over_tls_as_on_53(printed: &str) {
    // Before the service runs: answered on 53, and nothing on port 853.
    assert_eq!(
        said_under(printed, "unhanded").trim(),
        "192.168.10.1",
        "{printed}"
    );
    assert_eq!(said_under(printed, "unhanded-853").trim(), "", "{printed}");
    // Answered over TLS as on 53, to the same client: each network its own
    // view, a name told at run time, an address's name.
    for (plain, over_tls, answer) in [
        ("plain-lan", "over-tls-lan", "192.168.10.1".to_owned()),
        ("plain-guest", "over-tls-guest", "192.168.20.1".to_owned()),
        ("plain-lease", "over-tls-lease", "192.168.10.50".to_owned()),
        ("plain-reverse", "over-tls-reverse", format!("{NAME}.")),
    ] {
        assert_eq!(
            said_under(printed, plain).trim(),
            answer,
            "{plain}: {printed}"
        );
        assert_eq!(
            said_under(printed, over_tls).trim(),
            said_under(printed, plain).trim(),
            "{over_tls}: {printed}"
        );
    }
    // A stranger is refused over TLS as on 53: Unbound's access control
    // sees the client, never the loopback the service asks from.
    for stranger in ["plain-stranger", "over-tls-stranger"] {
        assert!(
            said_under(printed, stranger).contains("status: REFUSED"),
            "{stranger}: {printed}"
        );
    }
    // A client that expects another name is refused the handshake.
    assert!(
        !said_under(printed, "another-name").contains("status: NOERROR"),
        "{printed}"
    );
    // Started again with a certificate for another name: that one is served,
    // and the first refused its handshake.
    assert_eq!(
        said_under(printed, "renamed").trim(),
        "192.168.10.1",
        "{printed}"
    );
    assert!(
        !said_under(printed, "renamed-first").contains("status: NOERROR"),
        "{printed}"
    );
}

#[test]
fn the_credentials_it_reads_are_those_the_keyring_gives_its_unit() {
    assert_eq!(
        atomos_resolver_tls::CERTIFICATE,
        atomos_config::schema::dns::SERVED_CERTIFICATE
    );
    assert_eq!(
        atomos_resolver_tls::KEY,
        atomos_config::schema::dns::SERVED_KEY
    );
}
