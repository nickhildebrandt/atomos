// SPDX-License-Identifier: Apache-2.0

//! `caddy` (Q-161): what the build writes for the sites, read back by what
//! reads it -- the keyring its table, Caddy its file -- and, in a namespace of
//! the oracle's own, Caddy serving every site as the claims say: each claim
//! held, broken by its own breaker, and held again once mended.

mod base;

use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::SystemTime;

use atomos_config::expectations::{self, Breaker, Check};
use atomos_config::schema::vault::{
    CA_ROOT_CERTIFICATE, CA_SERVERS_CERTIFICATE, CA_SERVERS_KEY, GIVE,
};
use atomos_keyring::credentials::Table;
use atomos_vault::authority::{ENTRY, Root};
use atomos_vault::{Cost, Vault};
use base::built;
use secrecy::ExposeSecret as _;

/// Two networks of the machine's own: `wiki` reached from private, `books`
/// from both, and a database whose port is opened as it is.
const SITES: &str = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: private\n    \
     role: provider\n    vlan: 10\n    address: 192.168.10.1/24\n  - name: lab\n    \
     role: provider\n    vlan: 20\n    address: 192.168.20.1/24\ndns:\n  upstream: [9.9.9.9, \
     149.112.112.112]\napps:\n  - name: wiki\n    description: The wiki\n    \
     command: [/usr/bin/wiki]\n    isolated: false\n    port: 8080\n    \
     reachable_from: [private]\n  - name: books\n    description: The books\n    \
     command: [/usr/bin/books]\n    isolated: false\n    port: 8081\n    \
     reachable_from: [private, lab]\n  - name: postgres\n    description: The database\n    \
     command: [/usr/bin/postgres]\n    isolated: false\n    port: 5432\n    proxied: false\n    \
     reachable_from: [private]\nvault:\n  unlock: passphrase\n";

const CADDYFILE: &str = "/etc/caddy/Caddyfile";
const TABLE: &str = "/etc/atomos/credentials.d/caddy";
const DROP_IN: &str = "/etc/systemd/system/caddy.service.d/20-atomos-ca.conf";

fn text(image: &atomos_modulekit::Rootfs, path: &str) -> String {
    String::from_utf8(
        image
            .read(path)
            .unwrap_or_else(|| panic!("{path} is written"))
            .to_vec(),
    )
    .expect("text")
}

/// The block of the Caddyfile that serves `name`.
fn block<'a>(caddyfile: &'a str, name: &str) -> &'a str {
    let start = caddyfile
        .find(&format!("\n{name} {{\n"))
        .unwrap_or_else(|| panic!("{name} is served:\n{caddyfile}"));
    let end = caddyfile[start..]
        .find("\n}\n")
        .map_or(caddyfile.len(), |end| start + end + 3);
    &caddyfile[start..end]
}

#[test]
fn each_site_is_served_from_its_own_networks_and_a_port_that_is_none_is_not() {
    let built = built(SITES);
    assert!(built.installs("caddy"));
    let caddyfile = text(&built.image, CADDYFILE);
    for line in [
        "\tadmin off\n",
        "\tskip_install_trust\n",
        "\t\tissuer internal\n",
        "\t\tprotocols tls1.3\n",
        "\t\t\t\tcert {$CREDENTIALS_DIRECTORY}/ca_servers.pem\n",
        "\t\t-Server\n",
        "\t\tprotocols h1 h2\n",
    ] {
        assert!(caddyfile.contains(line), "{line:?} in:\n{caddyfile}");
    }
    // The wiki refuses the lab's clients, whom 443 is open to for the books.
    let wiki = block(&caddyfile, "wiki.office.example.com");
    for line in [
        "\timport atomos\n",
        "\t@elsewhere remote_ip 192.168.20.0/24\n\tabort @elsewhere\n",
        "\treverse_proxy 127.0.0.1:8080\n",
    ] {
        assert!(wiki.contains(line), "{line:?} in:\n{wiki}");
    }
    let books = block(&caddyfile, "books.office.example.com");
    assert!(
        books.contains("\treverse_proxy 127.0.0.1:8081\n"),
        "{books}"
    );
    assert!(!books.contains("@elsewhere"), "reached from both:\n{books}");
    assert!(!caddyfile.contains("5432"), "{caddyfile}");
}

#[test]
fn a_site_kept_from_the_internet_lets_in_its_own_networks_and_the_machine_alone() {
    // Q-132: 443 is open to the internet for the books, so the wiki lets in
    // the private network's clients by their range, and the machine's own
    // claims -- and every other client is cut off, the lab's included.
    let built = built(
        &SITES
            .replace(
                "  - name: lab\n",
                "  - name: uplink\n    role: consumer\n    address: dhcp\n    public: true\n  \
                 - name: lab\n",
            )
            .replace("vault:\n", "exposure:\n  apps: [books]\nvault:\n"),
    );
    let caddyfile = text(&built.image, CADDYFILE);
    let wiki = block(&caddyfile, "wiki.office.example.com");
    assert!(
        wiki.contains(
            "\t@elsewhere not remote_ip 192.168.10.0/24 127.0.0.0/8\n\tabort @elsewhere\n"
        ),
        "{wiki}"
    );
    // The books are for everybody but nobody it is kept from.
    let books = block(&caddyfile, "books.office.example.com");
    assert!(!books.contains("@elsewhere"), "{books}");
    assert!(
        caddyfile.contains("# books, from private, lab, the internet.\n"),
        "{caddyfile}"
    );
}

#[test]
fn caddy_is_given_the_ca_the_keyring_issues_and_nothing_else() {
    let built = built(SITES);
    // The keyring reads the table the build wrote, and gives Caddy what it
    // says, by the names the Caddyfile reads.
    let mut table = Table::default();
    table
        .read(TABLE, &text(&built.image, TABLE))
        .expect("the keyring reads it");
    let given = [
        ("ca_root.pem", CA_ROOT_CERTIFICATE),
        ("ca_servers.pem", CA_SERVERS_CERTIFICATE),
        ("ca_servers.key", CA_SERVERS_KEY),
    ];
    for (credential, entry) in given {
        assert_eq!(table.given("caddy.service", credential), Some(entry));
    }
    assert_eq!(table.entries_given().count(), given.len());
    assert_eq!(
        built.image.entry(TABLE).expect("written").mode & 0o777,
        0o600
    );
    let drop_in = text(&built.image, DROP_IN);
    for line in [
        "Requires=atomos-keyring.service\n".to_owned(),
        "After=atomos-keyring.service\n".to_owned(),
    ]
    .into_iter()
    .chain(
        given
            .iter()
            .map(|(credential, _)| format!("LoadCredential={credential}:{GIVE}\n")),
    ) {
        assert!(drop_in.contains(&line), "{line:?} in:\n{drop_in}");
    }
    // And the keyring issues each from the root a vault holds.
    let issued = atomos_keyring::issue::issued(&table, &vault(), SystemTime::now())
        .expect("issued from the root");
    for (_, entry) in given {
        assert!(issued.get(entry).is_some(), "{entry}");
    }
}

#[test]
fn what_let_s_encrypt_gives_is_kept_on_the_first_pool_where_there_is_one() {
    // Q-202: the pool's subvolume mounted at Caddy's home, Caddy waiting for
    // it, writing there and told to keep its data there; without a pool, in
    // memory.
    let public = SITES
        .replace(
            "  - name: lab\n",
            "  - name: uplink\n    role: consumer\n    address: dhcp\n    public: true\n  \
             - name: lab\n",
        )
        .replace(
            "    port: 8080\n",
            "    port: 8080\n    certificate: public\n",
        );
    let pooled = built(&public.replace(
        "vault:\n  unlock: passphrase\n",
        "vault:\n  unlock: hypervisor\ntarget: vm\nvm:\n  pools:\n    - pool: data\n      size: 8GiB\nstorage:\n  \
         pools:\n    - name: data\n      disks: 1\n      enforce_integrity: false\n      \
         subvolumes:\n        - name: srv\n          mount: /srv\n",
    ));
    let mount = text(&pooled.image, "/etc/systemd/system/var-lib-caddy.mount");
    for line in [
        "What=/dev/disk/by-label/data\n",
        "Where=/var/lib/caddy\n",
        "Options=nodev,nosuid,subvol=/atomos-caddy,noexec\n",
    ] {
        assert!(mount.contains(line), "{line:?} in:\n{mount}");
    }
    let drop_in = text(&pooled.image, DROP_IN);
    for line in [
        "Requires=atomos-keyring.service var-lib-caddy.mount\n",
        "After=atomos-keyring.service var-lib-caddy.mount\n",
        "Environment=XDG_DATA_HOME=/var/lib/caddy\n",
        "Environment=XDG_CONFIG_HOME=/run/caddy\n",
    ] {
        assert!(drop_in.contains(line), "{line:?} in:\n{drop_in}");
    }
    let hardening = text(
        &pooled.image,
        "/etc/systemd/system/caddy.service.d/90-atomos-hardening.conf",
    );
    // Made the account's by systemd at every start: the subvolume is root's.
    assert!(hardening.contains("StateDirectory=caddy\n"), "{hardening}");
    // The mount's unit is the name the drop-in waits for.
    assert_eq!(
        atomos_modules::systemd::escaped_path(atomos_config::schema::sites::DIRECTORY),
        "var-lib-caddy"
    );
    let stateless = built(&public);
    assert!(
        !stateless
            .image
            .exists("/etc/systemd/system/var-lib-caddy.mount")
    );
    let drop_in = text(&stateless.image, DROP_IN);
    assert!(
        drop_in.contains("Environment=XDG_DATA_HOME=/run/caddy\n"),
        "{drop_in}"
    );
    assert!(
        drop_in.contains("Requires=atomos-keyring.service\n"),
        "{drop_in}"
    );
}

#[test]
fn a_machine_whose_ports_are_no_sites_has_no_caddy() {
    let built = built(
        &SITES
            .replace("    port: 8080\n", "    port: 8080\n    proxied: false\n")
            .replace("    port: 8081\n", "    port: 8081\n    proxied: false\n")
            .replace("vault:\n  unlock: passphrase\n", ""),
    );
    assert!(!built.installs("caddy"));
    for path in [CADDYFILE, TABLE, DROP_IN] {
        assert!(!built.image.exists(path), "{path}");
    }
}

/// A vault holding a root for the domain, as `atomos vault ca` makes it.
fn vault() -> Vault {
    let passphrase = atomos_vault::random_passphrase().expect("a passphrase");
    let mut vault = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    let root = Root::made("gw", "office.example.com", SystemTime::now()).expect("a root");
    vault
        .put(ENTRY, &root.entry().expect("written"))
        .expect("held");
    vault
}

// --- the oracle -----------------------------------------------------------

/// A directory of its own, gone again afterwards.
struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What stands in for systemd in the namespace: `systemctl` starts, stops and
/// restarts Caddy and the services behind it, each waited for until it
/// answers; `systemd-run` starts what the admin endpoint's breaker listens
/// with.
const SYSTEMCTL: &str = r#"#!/bin/sh
D=$(dirname "$(dirname "$0")")
gone() { [ -f "$D/$1.pid" ] && kill "$(cat "$D/$1.pid")" 2>/dev/null; rm -f "$D/$1.pid"; }
listens() { grep -qi ":$(printf '%04X' "$1") 00000000:0000 0A" /proc/net/tcp; }
case "$1" in
reset-failed) exit 0 ;;
is-active) [ -f "$D/$3.pid" ] && kill -0 "$(cat "$D/$3.pid")" 2>/dev/null ;;
stop) gone "$2" ;;
start)
  port=$(cat "$D/ports/$2")
  python3 -m http.server --bind 127.0.0.1 --directory "$D/www" "$port" > "$D/$2.log" 2>&1 &
  echo $! > "$D/$2.pid"
  n=0; until listens "$port" || [ $n -ge 50 ]; do sleep 0.1; n=$((n + 1)); done ;;
restart)
  gone caddy.service
  n=0; while listens 443 && [ $n -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
  caddy run --config "$D/Caddyfile" --adapter caddyfile >> "$D/caddy.log" 2>&1 &
  echo $! > "$D/caddy.service.pid"
  # Until every site answers with a certificate of either root: the
  # internal CA's, or the test's ACME server's.
  served() { openssl s_client -connect 127.0.0.1:443 -servername "$1" -CAfile "$2" \
    -verify_return_error < /dev/null > /dev/null 2>&1; }
  for name in $(cat "$D/names"); do
    n=0
    until served "$name" "$D/creds/ca_root.pem" || served "$name" "${TRUSTED:-/dev/null}" \
      || [ $n -ge 100 ]; do
      sleep 0.1; n=$((n + 1))
    done
  done ;;
esac
"#;

const SYSTEMD_RUN: &str = r#"#!/bin/sh
D=$(dirname "$(dirname "$0")")
unit=$(printf '%s\n' "$@" | sed -n 's/^--unit=//p')
port=$(printf '%s\n' "$@" | sed -n 's|^tcp/||p')
python3 -m http.server --bind 127.0.0.1 "$port" > "$D/$unit.log" 2>&1 &
echo $! > "$D/$unit.service.pid"
sleep 1
"#;

/// Each claim held, broken, and mended: a line of its id and the three.
const RUN: &str = r#"D=$1
ip link set lo up
export HOME="$D/home" XDG_DATA_HOME="$D/home/data" XDG_CONFIG_HOME="$D/home/config"
export CREDENTIALS_DIRECTORY="$D/creds" PATH="$D/bin:/usr/sbin:/usr/bin:/sbin:/bin"
for service in $(ls "$D/ports"); do systemctl start "$service"; done
systemctl restart caddy.service
"#;

/// Each claim the machine answers itself, held, broken and mended: a line of
/// its id and the three.
const CLAIMED: &str = r#"
asked() { if sh -c "$(cat "$1/check")" > "$1/$2.out" 2>&1; then echo held; else echo failed; fi; }
for claim in "$D"/claims/*; do
  held=$(asked "$claim" held)
  sh -c "$(cat "$claim/breaks")" > /dev/null 2>&1
  broken=$(asked "$claim" broken)
  sh -c "$(cat "$claim/mends")" > /dev/null 2>&1
  mended=$(asked "$claim" mended)
  echo "$(cat "$claim/id") $held $broken $mended"
done
"#;

/// `contents` written at `path`, with `mode`.
fn write(path: &Path, contents: &str, mode: u32) {
    std::fs::write(path, contents).expect("written");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("its mode");
}

/// What Caddy is given, as the keyring gives it, into `creds`: issued from the
/// vault's root for each credential the build's table names.
fn given(image: &atomos_modulekit::Rootfs, creds: &Path) {
    let table_text = text(image, TABLE);
    let mut table = Table::default();
    table
        .read(TABLE, &table_text)
        .expect("the keyring reads it");
    let issued = atomos_keyring::issue::issued(&table, &vault(), SystemTime::now())
        .expect("issued from the root");
    for line in table_text.lines().filter(|line| line.starts_with("give\t")) {
        let credential = line.split('\t').nth(2).expect("a credential");
        let entry = table
            .given("caddy.service", credential)
            .expect("given to Caddy");
        let bytes = issued.get(entry).expect("issued").expose_secret();
        write(
            &creds.join(credential),
            std::str::from_utf8(bytes).expect("PEM"),
            0o600,
        );
    }
}

/// Every claim about the sites of `config` the machine answers itself --
/// `count` of them -- written under `d/claims` with the machine's paths the
/// oracle's: each one's id, check, breaker and mend. What a breaker writes
/// under `/run` it writes under `d/run`, which the oracle's user may.
fn claims_in(d: &Path, config: &atomos_config::Config, count: usize) -> Vec<String> {
    let here = |script: &str| {
        script
            .replace(CADDYFILE, &d.join("Caddyfile").display().to_string())
            .replace(
                "/run/credentials/caddy.service/",
                &format!("{}/", d.join("creds").display()),
            )
            .replace("/run/", &format!("{}/", d.join("run").display()))
    };
    let claims: Vec<_> = expectations::derive(config)
        .into_iter()
        .filter(|claim| {
            claim.id.starts_with("sites:") && matches!(claim.check, Check::CommandSucceeds { .. })
        })
        .collect();
    assert_eq!(claims.len(), count, "{claims:?}");
    for (index, claim) in claims.iter().enumerate() {
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{claim:?}");
        };
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("{claim:?}");
        };
        let at = d.join("claims").join(format!("{index:02}"));
        std::fs::create_dir_all(&at).expect("a directory");
        write(&at.join("id"), &claim.id, 0o644);
        write(&at.join("check"), &here(&argv[2]), 0o644);
        write(&at.join("breaks"), &here(breaks), 0o644);
        write(&at.join("mends"), &here(mends), 0o644);
    }
    claims.into_iter().map(|claim| claim.id).collect()
}

/// A directory for Caddy to run in, `case` its own -- the oracles run side by
/// side -- as the build wrote it for `source`: the Caddyfile, what the
/// keyring gives it, the stand-ins for systemd, a page for each site's
/// service to serve, and the sites' names and ports.
fn prepared(case: &str, source: &str) -> (Scratch, atomos_config::Config) {
    let built = built(source);
    let directory =
        Scratch(std::env::temp_dir().join(format!("atomos-caddy-{case}-{}", std::process::id())));
    let d = &directory.0;
    let _ = std::fs::remove_dir_all(d);
    for sub in ["bin", "creds", "www", "ports", "claims", "home", "run"] {
        std::fs::create_dir_all(d.join(sub)).expect("a directory");
    }
    write(&d.join("Caddyfile"), &text(&built.image, CADDYFILE), 0o644);
    write(&d.join("bin/systemctl"), SYSTEMCTL, 0o755);
    write(&d.join("bin/systemd-run"), SYSTEMD_RUN, 0o755);
    write(&d.join("www/index.html"), "a site\n", 0o644);
    given(&built.image, &d.join("creds"));
    let config = atomos_config::parse("caddy.yaml", source).expect("parses");
    let mut names = String::new();
    for service in config.apps.iter().filter(|service| service.site()) {
        let _ = writeln!(
            names,
            "{}",
            service.served().site_name("office.example.com")
        );
        write(
            &d.join("ports")
                .join(format!("{}.service", service.name.value)),
            &service.port.as_ref().expect("a port").value.to_string(),
            0o644,
        );
    }
    write(&d.join("names"), &names, 0o644);
    (directory, config)
}

/// `script` run as `sh -c` in a user, network, mount and pid namespace of its
/// own, with the directory as its first argument: what it printed, and what
/// it said besides.
fn inside(d: &Path, script: &str) -> (String, String) {
    let out = std::process::Command::new("unshare")
        .args([
            "--map-root-user",
            "--net",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
            script,
            "run",
        ])
        .arg(d)
        .output()
        .expect("unshare runs");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        format!(
            "{}\ncaddy said:\n{}",
            String::from_utf8_lossy(&out.stderr),
            std::fs::read_to_string(d.join("caddy.log")).unwrap_or_default()
        ),
    )
}

#[test]
#[ignore = "an oracle: needs caddy, openssl, python3 and unshare, and the mechanism stage runs it"]
fn caddy_serves_every_site_as_its_claims_say_and_each_breaker_breaks_its_claim() {
    let (directory, config) = prepared("claims", SITES);
    let d = &directory.0;
    let claims = claims_in(d, &config, 4 * 2 + 3);
    let (said, rest) = inside(d, &format!("{RUN}{CLAIMED}"));
    let mut expected = String::new();
    for id in &claims {
        let _ = writeln!(expected, "{id} held failed held");
    }
    assert_eq!(said, expected, "{rest}");
}

/// Each site asked from an address of each network, and of the internet:
/// what Caddy answered, a status or nothing.
const ASKED_FROM: &str = r#"D=$1
ip link set lo up
for address in 192.168.10.5 192.168.20.5 203.0.113.5; do ip addr add "$address/32" dev lo; done
export HOME="$D/home" XDG_DATA_HOME="$D/home/data" XDG_CONFIG_HOME="$D/home/config"
export CREDENTIALS_DIRECTORY="$D/creds" PATH="$D/bin:/usr/sbin:/usr/bin:/sbin:/bin"
for service in $(ls "$D/ports"); do systemctl start "$service"; done
systemctl restart caddy.service
for name in $(cat "$D/names"); do
  for from in 127.0.0.1 192.168.10.5 192.168.20.5 203.0.113.5; do
    status=$(curl -s -o /dev/null -w '%{http_code}' --interface "$from" --cacert "$D/creds/ca_root.pem" \
      --resolve "$name:443:127.0.0.1" "https://$name/")
    echo "$name $from ${status:-000}"
  done
done
"#;

#[test]
#[ignore = "an oracle: needs caddy, curl, python3 and unshare, and the mechanism stage runs it"]
fn caddy_keeps_each_site_to_the_clients_it_is_for() {
    // The wiki for the private network; the books for the lab and, by the
    // exposure block, the internet (Q-132): 443 is open to all three, and
    // Caddy tells them apart by their addresses -- the machine's own asking
    // for either, as its claims do.
    let source = SITES
        .replace(
            "  - name: lab\n",
            "  - name: uplink\n    role: consumer\n    address: dhcp\n    public: true\n  \
             - name: lab\n",
        )
        .replace("reachable_from: [private, lab]", "reachable_from: [lab]")
        .replace("vault:\n", "exposure:\n  apps: [books]\nvault:\n");
    let (directory, _) = prepared("clients", &source);
    let (said, rest) = inside(&directory.0, ASKED_FROM);
    // 000: the connection closed with no answer, which is what `abort` is.
    let expected = "\
        wiki.office.example.com 127.0.0.1 200\n\
        wiki.office.example.com 192.168.10.5 200\n\
        wiki.office.example.com 192.168.20.5 000\n\
        wiki.office.example.com 203.0.113.5 000\n\
        books.office.example.com 127.0.0.1 200\n\
        books.office.example.com 192.168.10.5 000\n\
        books.office.example.com 192.168.20.5 200\n\
        books.office.example.com 203.0.113.5 200\n";
    assert_eq!(said, expected, "{rest}");
}

/// The machine and the world in two network namespaces, a pair of cards
/// between them. The world runs Pebble, Let's Encrypt's own test server, at
/// Let's Encrypt's name and address, and the resolver Pebble asks for the
/// sites' names, which are the machine's. The machine runs the build's Caddy
/// as a test image does: told the world's ACME server's directory, Pebble's
/// `/dir`, and trusting the world's authority for its certificate beside
/// every other. Each site, once Caddy has its certificate: whether the world
/// trusts it by Pebble's root, and what the world and the machine itself are
/// answered.
const ACME: &str = r#"set -u
D=$1
ip link set lo up
unshare --net sleep 600 &
world=$!
sleep 0.2
w() { nsenter --net=/proc/$world/ns/net "$@"; }
ip link add m0 type veth peer name w0 netns "$world"
ip addr add 203.0.113.10/24 dev m0
ip link set m0 up
ip route add default via 203.0.113.1
w ip link set lo up
w ip addr add 203.0.113.1/24 dev w0
w ip link set w0 up
w ip addr add 172.65.32.248/32 dev lo
w pebble-challtestsrv -defaultIPv4 203.0.113.10 -defaultIPv6 "" -dns01 127.0.0.53:53 -http01 "" \
  -https01 "" -tlsalpn01 "" -doh "" -management 127.0.0.53:8055 > "$D/resolver.log" 2>&1 &
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 w pebble -config "$D/pebble.json" \
  -dnsserver 127.0.0.53:53 > "$D/pebble.log" 2>&1 &
n=0
until w curl -sk -o "$D/pebble-root.pem" https://127.0.0.1:15000/roots/0 && grep -q BEGIN "$D/pebble-root.pem" \
  || [ $n -ge 100 ]; do sleep 0.1; n=$((n + 1)); done
mount --bind "$D/hosts" /etc/hosts
export HOME="$D/home" XDG_DATA_HOME="$D/home/data" XDG_CONFIG_HOME="$D/home/config"
export CREDENTIALS_DIRECTORY="$D/creds" PATH="$D/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export SSL_CERT_DIR="/etc/ssl/certs:$D/world" TRUSTED="$D/pebble-root.pem"
export ATOMOS_ACME_DIRECTORY=https://acme-v02.api.letsencrypt.org/dir
for service in $(ls "$D/ports"); do systemctl start "$service"; done
systemctl restart caddy.service
for name in $(cat "$D/names"); do
  n=0
  until w openssl s_client -connect 203.0.113.10:443 -servername "$name" -CAfile "$TRUSTED" \
    -verify_return_error < /dev/null > /dev/null 2>&1 || [ $n -ge 300 ]; do sleep 0.1; n=$((n + 1)); done
done
for name in $(cat "$D/names"); do
  if w openssl s_client -connect 203.0.113.10:443 -servername "$name" -CAfile "$TRUSTED" \
    -verify_return_error < /dev/null > /dev/null 2>&1; then trusted=trusted; else trusted=untrusted; fi
  world_said=$(w curl -s -o /dev/null -w '%{http_code}' --cacert "$TRUSTED" \
    --resolve "$name:443:203.0.113.10" "https://$name/")
  itself_said=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$TRUSTED" \
    --resolve "$name:443:127.0.0.1" "https://$name/")
  echo "$name $trusted ${world_said:-000} ${itself_said:-000}"
done
"#;

#[test]
#[ignore = "an oracle: needs caddy, pebble, curl, openssl, python3 and unshare, and the mechanism \
            stage runs it"]
fn caddy_obtains_certificates_every_browser_trusts_by_acme() {
    // Q-202: the wiki the internet reaches, its challenge on 443 or 80; the
    // books it does not, their challenge on 80 alone, which is open for it.
    let source = SITES
        .replace(
            "  - name: lab\n",
            "  - name: uplink\n    role: consumer\n    address: dhcp\n    public: true\n  \
             - name: lab\n",
        )
        .replace(
            "    port: 8080\n",
            "    port: 8080\n    certificate: public\n",
        )
        .replace(
            "    port: 8081\n    reachable_from: [private, lab]\n",
            "    port: 8081\n    certificate: public\n    reachable_from: [lab]\n",
        )
        .replace("vault:\n", "exposure:\n  apps: [wiki]\nvault:\n");
    let (directory, config) = prepared("acme", &source);
    let d = &directory.0;
    // Each certified as well as served, as the machine asks it.
    let claims = claims_in(d, &config, 5 * 2 + 3);
    let world = atomos_engine::world::signed(
        SystemTime::now(),
        &atomos_config::schema::time::SERVERS.map(str::to_owned),
    )
    .expect("the world, certified");
    let key_at = world
        .clock
        .find("-----BEGIN PRIVATE KEY-----")
        .expect("a key");
    write(&d.join("world.pem"), &world.clock[..key_at], 0o644);
    write(&d.join("world.key"), &world.clock[key_at..], 0o600);
    std::fs::create_dir_all(d.join("world")).expect("a directory");
    write(
        &d.join("world/authority.pem"),
        &atomos_engine::world::authority().expect("the world's authority"),
        0o644,
    );
    write(
        &d.join("pebble.json"),
        &format!(
            "{{\"pebble\": {{\"listenAddress\": \"172.65.32.248:443\", \
             \"managementListenAddress\": \"127.0.0.1:15000\", \"certificate\": \"{d}/world.pem\", \
             \"privateKey\": \"{d}/world.key\", \"httpPort\": 80, \"tlsPort\": 443, \
             \"ocspResponderURL\": \"\", \"externalAccountBindingRequired\": false}}}}\n",
            d = d.display()
        ),
        0o644,
    );
    write(
        &d.join("hosts"),
        &format!(
            "127.0.0.1 localhost\n{} {}\n",
            std::net::Ipv4Addr::from(atomos_config::expectations::world::ACME.1),
            atomos_config::expectations::world::ACME.0
        ),
        0o644,
    );
    let (said, rest) = inside(d, &format!("{ACME}{CLAIMED}"));
    let mut expected = "\
        wiki.office.example.com trusted 200 200\n\
        books.office.example.com trusted 000 200\n"
        .to_owned();
    for id in &claims {
        let _ = writeln!(expected, "{id} held failed held");
    }
    assert_eq!(
        said,
        expected,
        "{rest}\nPebble said:\n{}",
        std::fs::read_to_string(d.join("pebble.log")).unwrap_or_default()
    );
}
