// SPDX-License-Identifier: Apache-2.0

//! The machine's runtime vault and the two sockets that give and keep its
//! entries (decision 0033), held to what they say over real sockets: systemd's
//! way of asking for a credential -- its end named for the unit -- and a unit
//! handing something over. Who asks is the test itself: the kernel's word on
//! the other end is what the keyring checks, and here that is this process, as
//! its own user, in whichever unit the test tells the keyring the kernel says
//! it is in.

use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use atomos_keyring::credentials::Table;
use atomos_keyring::give::{self, Giver};
use atomos_keyring::issue::{self, Issued};
use atomos_keyring::keep::{self, Keeper};
use atomos_keyring::kept::{self, Kept, Place};
use atomos_vault::{Cost, Runtime, Vault};
use secrecy::{ExposeSecret as _, SecretBox};

/// A vault with one entry, at the floor's cost.
fn a_vault() -> Vault {
    let passphrase = SecretBox::new("a long passphrase".to_owned().into_boxed_str());
    let mut vault = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    vault
        .put(
            "api_token",
            &SecretBox::new(Box::new(b"the token".to_vec())),
        )
        .expect("put");
    vault
}

/// A directory of the test's own.
fn directory(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("atomos-keyring-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("a directory");
    path
}

/// The table the tests ask by.
fn table() -> Table {
    let mut table = Table::default();
    table
        .read(
            "test",
            "give\tssh.service\tssh_host_ed25519_key\tssh_host_ed25519_key\n\
             give\tssh.service\ttoken\tapi_token\n\
             keep\tkeeper.service\tssh_host_ed25519_key\n\
             keep\tkeeper.service\tapi_token\n",
        )
        .expect("a table");
    table
}

/// The unit the test is, to the keeper: the one the table lets keep, for
/// any process asking.
#[allow(clippy::unnecessary_wraps)] // the keeper's question is whose unit a process is, which can have no answer
fn the_keeper(_: u32) -> Option<String> {
    Some("keeper.service".to_owned())
}

/// What the keyring gives over a connection whose end is named as systemd
/// names it, for `unit` and `credential`.
fn asked_as_systemd(socket: &Path, unit: &str, credential: &str) -> Vec<u8> {
    use std::io::Read as _;
    let end = rustix::net::socket(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::STREAM,
        None,
    )
    .expect("a socket");
    let name = format!("{:016x}/unit/{unit}/{credential}", std::process::id());
    rustix::net::bind(
        &end,
        &rustix::net::SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("a name"),
    )
    .expect("bound");
    rustix::net::connect(
        &end,
        &rustix::net::SocketAddrUnix::new(socket).expect("a path"),
    )
    .expect("connected");
    let mut given = Vec::new();
    UnixStream::from(end).read_to_end(&mut given).expect("read");
    given
}

#[test]
fn a_first_boot_makes_the_runtime_vault_and_later_boots_open_it() {
    let at = directory("first-boot");
    let file = at.join(kept::FILE);
    let marks = at.join("marks");
    let vault = a_vault();
    let mut kept = Kept::open(
        Place::File(file.clone()),
        vault.runtime_key().expect("a key"),
        &vault,
        Some(marks.clone()),
    )
    .expect("made");
    assert!(file.exists() && kept.is_empty());
    kept.keep(
        "ssh_host_ed25519_key",
        &SecretBox::new(Box::new(b"the host key".to_vec())),
    )
    .expect("kept");
    assert!(marks.join("ssh_host_ed25519_key").exists());

    // The next boot, with marks made afresh.
    std::fs::remove_dir_all(&marks).expect("marks gone");
    let again = Kept::open(
        Place::File(file.clone()),
        vault.runtime_key().expect("a key"),
        &vault,
        Some(marks.clone()),
    )
    .expect("opened");
    assert_eq!(
        again
            .get("ssh_host_ed25519_key")
            .expect("held")
            .expose_secret()
            .as_slice(),
        b"the host key"
    );
    assert!(marks.join("ssh_host_ed25519_key").exists());

    // Another vault's image does not read it, and says so.
    let other = a_vault();
    let refused = Kept::open(
        Place::File(file),
        other.runtime_key().expect("a key"),
        &other,
        None,
    )
    .expect_err("refused");
    assert!(
        refused.to_string().contains("another vault made it"),
        "{refused}"
    );
    let _ = std::fs::remove_dir_all(at);
}

#[test]
fn a_name_in_both_halves_is_refused_when_the_machine_starts() {
    let at = directory("both-halves");
    let file = at.join(kept::FILE);
    let vault = a_vault();
    let mut runtime = Runtime::create(vault.runtime_key().expect("a key")).expect("a vault");
    runtime
        .put("api_token", &SecretBox::new(Box::new(b"kept".to_vec())))
        .expect("put");
    std::fs::write(&file, runtime.written().expect("written")).expect("written");
    let refused = Kept::open(
        Place::File(file),
        vault.runtime_key().expect("a key"),
        &vault,
        None,
    )
    .expect_err("refused");
    assert!(
        refused.to_string().starts_with("api_token is both in"),
        "{refused}"
    );
    let _ = std::fs::remove_dir_all(at);
}

#[test]
fn systemd_is_given_a_unit_s_credential_and_nobody_else_is() {
    let at = directory("give");
    let socket = at.join("give");
    let vault = Arc::new(a_vault());
    let mut kept = Kept::open(
        Place::Memory,
        vault.runtime_key().expect("a key"),
        &vault,
        None,
    )
    .expect("a runtime vault");
    kept.keep(
        "ssh_host_ed25519_key",
        &SecretBox::new(Box::new(b"the host key".to_vec())),
    )
    .expect("kept");
    let kept = Arc::new(Mutex::new(kept));
    let me = rustix::process::getuid().as_raw();
    let giving = |user: u32, unit_of: fn(u32) -> Option<String>| {
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).expect("bound");
        let giver = Giver {
            table: table(),
            vault: Arc::clone(&vault),
            kept: Arc::clone(&kept),
            issued: Arc::new(RwLock::new(Issued::default())),
            user,
            unit_of,
        };
        std::thread::spawn(move || give::serve(&listener, &giver));
    };

    // Asked from within ssh.service, as systemd asks for it.
    giving(me, |_| Some("ssh.service".to_owned()));
    // From the runtime half, and from the vault the image carries.
    assert_eq!(
        asked_as_systemd(&socket, "ssh.service", "ssh_host_ed25519_key"),
        b"the host key"
    );
    assert_eq!(
        asked_as_systemd(&socket, "ssh.service", "token"),
        b"the token"
    );
    // Another credential, which the table does not give: nothing.
    assert_eq!(asked_as_systemd(&socket, "ssh.service", "other"), b"");

    // A unit the table gives nothing, asking from within itself: nothing --
    // and naming its end for ssh.service, nothing either: the name is the
    // asker's to choose, the unit it is in is not.
    giving(me, |_| Some("evil.service".to_owned()));
    assert_eq!(
        asked_as_systemd(&socket, "evil.service", "ssh_host_ed25519_key"),
        b""
    );
    assert_eq!(
        asked_as_systemd(&socket, "ssh.service", "ssh_host_ed25519_key"),
        b""
    );

    // From a process in no unit, or as another user than systemd sets a
    // unit's credentials up as, the same name gets nothing.
    giving(me, |_| None);
    assert_eq!(
        asked_as_systemd(&socket, "ssh.service", "ssh_host_ed25519_key"),
        b""
    );
    giving(me.wrapping_add(1), |_| Some("ssh.service".to_owned()));
    assert_eq!(
        asked_as_systemd(&socket, "ssh.service", "ssh_host_ed25519_key"),
        b""
    );
    let _ = std::fs::remove_dir_all(at);
}

#[test]
fn a_unit_the_table_names_hands_over_what_is_kept_once() {
    let at = directory("keep");
    let socket = at.join("keep");
    let file = at.join(kept::FILE);
    let vault = Arc::new(a_vault());
    let kept = Arc::new(Mutex::new(
        Kept::open(
            Place::File(file.clone()),
            vault.runtime_key().expect("a key"),
            &vault,
            None,
        )
        .expect("a runtime vault"),
    ));
    let listener = UnixListener::bind(&socket).expect("bound");
    let keeper = Keeper {
        table: table(),
        vault: Arc::clone(&vault),
        kept: Arc::clone(&kept),
        unit_of: the_keeper,
    };
    std::thread::spawn(move || keep::serve(&listener, &keeper));

    let handed = |entry: &str, secret: &[u8]| {
        keep::hand_over(&socket, entry, secret).expect("the keyring answered")
    };
    assert_eq!(handed("ssh_host_ed25519_key", b"the host key"), Ok(()));
    for (entry, secret, why) in [
        ("ssh_host_ed25519_key", &b"another key"[..], "kept already"),
        ("api_token", b"x", "in the vault this image was built with"),
        ("another", b"x", "may not keep another"),
    ] {
        let refused = handed(entry, secret).expect_err("refused");
        assert!(refused.contains(why), "{entry}: {refused}");
    }
    let too_much = vec![b'x'; keep::MOST + 1];
    assert!(
        handed("ssh_host_ed25519_key", &too_much)
            .expect_err("refused")
            .contains("more than")
    );

    // Written to the pool before it answered, and the same on the next boot.
    let again = Kept::open(
        Place::File(file),
        vault.runtime_key().expect("a key"),
        &vault,
        None,
    )
    .expect("opened");
    assert_eq!(
        again
            .get("ssh_host_ed25519_key")
            .expect("held")
            .expose_secret()
            .as_slice(),
        b"the host key"
    );
    let _ = std::fs::remove_dir_all(at);
}

#[test]
fn a_unit_the_table_names_is_given_the_intermediate_issued_at_start() {
    // Q-201: from the root in the vault, at every start, and to the unit the
    // table gives it -- the root's certificate beside it.
    use atomos_vault::authority::{ENTRY, Root};

    let mut vault = a_vault();
    let root =
        Root::made("gw", "office.example.com", std::time::SystemTime::now()).expect("a root");
    vault
        .put(ENTRY, &root.entry().expect("written"))
        .expect("put");
    let mut table = Table::default();
    table
        .read(
            "caddy",
            "give\tcaddy.service\troot.pem\tca_root_certificate\n\
             give\tcaddy.service\tservers.pem\tca_servers_certificate\n\
             give\tcaddy.service\tservers.key\tca_servers_key\n",
        )
        .expect("a table");
    let issued = issue::issued(&table, &vault, std::time::SystemTime::now()).expect("issued");

    let at = directory("issued");
    let socket = at.join("give");
    let listener = UnixListener::bind(&socket).expect("bound");
    let vault = Arc::new(vault);
    let giver = Giver {
        table,
        vault: Arc::clone(&vault),
        kept: Arc::new(Mutex::new(
            Kept::open(
                Place::Memory,
                vault.runtime_key().expect("a key"),
                &vault,
                None,
            )
            .expect("a runtime vault"),
        )),
        issued: Arc::new(RwLock::new(issued)),
        user: rustix::process::getuid().as_raw(),
        unit_of: |_| Some("caddy.service".to_owned()),
    };
    std::thread::spawn(move || give::serve(&listener, &giver));
    let caddy_has = |credential: &str| {
        String::from_utf8(asked_as_systemd(&socket, "caddy.service", credential)).expect("text")
    };
    let (root_pem, servers_pem, key_pem) = (
        caddy_has("root.pem"),
        caddy_has("servers.pem"),
        caddy_has("servers.key"),
    );
    assert_eq!(root_pem, root.certificate().expect("its certificate"));
    let root_certificate = openssl::x509::X509::from_pem(root_pem.as_bytes()).expect("a root");
    let servers = openssl::x509::X509::from_pem(servers_pem.as_bytes()).expect("an intermediate");
    assert!(
        servers
            .verify(&root_certificate.public_key().expect("its key"))
            .expect("checked"),
        "signed by the root"
    );
    let key = openssl::pkey::PKey::private_key_from_pem(key_pem.as_bytes()).expect("a key");
    assert!(servers.public_key().expect("its key").public_eq(&key));
    let _ = std::fs::remove_dir_all(at);
}

#[test]
fn a_unit_the_table_names_is_given_a_server_s_certificate_for_its_names() {
    // Q-263: chrony's, to serve NTS with -- issued at every start from the
    // intermediate issued with it, for the names the table says, and its key
    // the certificate's.
    use atomos_vault::authority::{ENTRY, Root};

    let mut vault = a_vault();
    let root =
        Root::made("gw", "office.example.com", std::time::SystemTime::now()).expect("a root");
    vault
        .put(ENTRY, &root.entry().expect("written"))
        .expect("put");
    let mut table = Table::default();
    table
        .read(
            "chrony",
            "issue\tchrony.service\tnts.pem\tnts.key\tgw.office.example.com,gw.lan.office.example.com\n",
        )
        .expect("a table");
    let issued = issue::issued(&table, &vault, std::time::SystemTime::now()).expect("issued");

    let at = directory("server");
    let socket = at.join("give");
    let listener = UnixListener::bind(&socket).expect("bound");
    let vault = Arc::new(vault);
    let giver = Giver {
        table,
        vault: Arc::clone(&vault),
        kept: Arc::new(Mutex::new(
            Kept::open(
                Place::Memory,
                vault.runtime_key().expect("a key"),
                &vault,
                None,
            )
            .expect("a runtime vault"),
        )),
        issued: Arc::new(RwLock::new(issued)),
        user: rustix::process::getuid().as_raw(),
        unit_of: |_| Some("chrony.service".to_owned()),
    };
    std::thread::spawn(move || give::serve(&listener, &giver));
    let chrony_has = |credential: &str| {
        String::from_utf8(asked_as_systemd(&socket, "chrony.service", credential)).expect("text")
    };
    let (chain, key_pem) = (chrony_has("nts.pem"), chrony_has("nts.key"));
    let certificates = openssl::x509::X509::stack_from_pem(chain.as_bytes()).expect("a chain");
    assert_eq!(
        certificates.len(),
        2,
        "the server's, and the intermediate: {chain}"
    );
    let (server, intermediate) = (&certificates[0], &certificates[1]);
    assert!(
        server
            .verify(&intermediate.public_key().expect("its key"))
            .expect("checked"),
        "signed by the intermediate"
    );
    let named: Vec<String> = server
        .subject_alt_names()
        .expect("names")
        .iter()
        .filter_map(|name| name.dnsname().map(str::to_owned))
        .collect();
    assert_eq!(
        named,
        ["gw.office.example.com", "gw.lan.office.example.com"]
    );
    let key = openssl::pkey::PKey::private_key_from_pem(key_pem.as_bytes()).expect("a key");
    assert!(server.public_key().expect("its key").public_eq(&key));
    let _ = std::fs::remove_dir_all(at);
}

#[test]
fn nothing_is_issued_for_nobody_and_nothing_from_no_root() {
    use atomos_vault::authority::SERVERS_KEY;

    // A table that gives none of the CA's names: no key made.
    let vault = a_vault();
    assert!(
        issue::issued(&table(), &vault, std::time::SystemTime::now())
            .expect("nothing to issue")
            .is_empty()
    );
    // One that does, and a vault with no root: said, with what to do.
    let mut asking = Table::default();
    asking
        .read(
            "caddy",
            &format!("give\tcaddy.service\tservers.key\t{SERVERS_KEY}\n"),
        )
        .expect("a table");
    let why = issue::issued(&asking, &vault, std::time::SystemTime::now())
        .expect_err("no root to issue from");
    assert!(why.contains("`atomos vault ca`"), "{why}");
    assert!(issue::issues(SERVERS_KEY) && !issue::issues("api_token"));
}

#[test]
fn an_app_s_client_intermediate_is_issued_with_the_key_it_had_at_the_start_before() {
    // Q-279: the certificate issued afresh at every start, its key the same,
    // so that a device's certificate from one start verifies at the next.
    use atomos_vault::authority::{ENTRY, Root};
    use openssl::x509::X509;

    let mut vault = a_vault();
    let root =
        Root::made("gw", "office.example.com", std::time::SystemTime::now()).expect("a root");
    vault
        .put(ENTRY, &root.entry().expect("written"))
        .expect("put");
    let mut table = Table::default();
    table
        .read(
            "clients",
            "clients\tcaddy.service\tclients_notes.pem\t-\tnotes\n\
             clients\tnotes.service\tclients.pem\tclients.key\tnotes\n",
        )
        .expect("a table");
    let now = std::time::SystemTime::now();
    let public = |issued: &Issued| {
        let entry = atomos_keyring::credentials::clients_as("notes");
        let certificate =
            X509::from_pem(issued.get(&entry).expect("issued").expose_secret()).expect("PEM");
        let key = openssl::pkey::PKey::private_key_from_pem(
            issued
                .get(&format!("{entry}/key"))
                .expect("issued")
                .expose_secret(),
        )
        .expect("PEM");
        assert!(certificate.public_key().expect("its key").public_eq(&key));
        certificate
            .public_key()
            .and_then(|key| key.public_key_to_der())
            .expect("DER")
    };
    let first = issue::issued(&table, &vault, now).expect("issued");
    let later =
        issue::issued(&table, &vault, now + std::time::Duration::from_hours(1)).expect("issued");
    assert_eq!(public(&first), public(&later));
    // A table that names no app's issues none.
    assert!(
        issue::issued(&Table::default(), &vault, now)
            .expect("nothing")
            .is_empty()
    );
}

#[test]
fn the_postgresql_clients_authority_is_issued_as_a_root_of_its_own_and_no_key() {
    // Q-264: the server is given its certificate, which only checks; the key
    // that signs a client is the build machine's, derived from the root's as
    // well, so the same at every start.
    use atomos_keyring::credentials::POSTGRES_CLIENTS;
    use atomos_vault::authority::{ENTRY, Root};
    use openssl::x509::X509;

    let mut vault = a_vault();
    let root =
        Root::made("gw", "office.example.com", std::time::SystemTime::now()).expect("a root");
    vault
        .put(ENTRY, &root.entry().expect("written"))
        .expect("put");
    let mut table = Table::default();
    table
        .read(
            "postgres",
            "postgres\tatomos-postgresql.service\tclients.pem\n",
        )
        .expect("a table");
    assert!(issue::issues(POSTGRES_CLIENTS));
    let now = std::time::SystemTime::now();
    let issued = issue::issued(&table, &vault, now).expect("issued");
    let certificate = X509::from_pem(
        issued
            .get(POSTGRES_CLIENTS)
            .expect("issued")
            .expose_secret(),
    )
    .expect("PEM");
    assert!(issued.get(&format!("{POSTGRES_CLIENTS}/key")).is_none());
    let on_the_build_machine = root.postgres_clients(now).expect("issued");
    assert!(
        certificate.public_key().expect("its key").public_eq(
            &X509::from_pem(on_the_build_machine.certificate().as_bytes())
                .expect("PEM")
                .public_key()
                .expect("its key")
        )
    );
    assert_eq!(
        format!("{:?}", certificate.subject_name()),
        format!("{:?}", certificate.issuer_name()),
        "its own root"
    );
}
