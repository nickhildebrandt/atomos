// SPDX-License-Identifier: Apache-2.0

//! The machine's own OpenSSL configuration: the standard's TLS, said once
//! for every program on a machine that speaks it through OpenSSL and says
//! nothing of its own -- the image's one `openssl.cnf` (the standard's
//! section 3.5, roadmap M4.25).
//!
//! OpenSSL reads its configuration file as a program initialises it, and
//! applies its `system_default` section to every TLS context the program
//! makes, before the program says anything of its own
//! (`config(5ossl)`, `SSL_CONF_cmd(3ossl)`). So a program that sets a
//! version, a suite or a group itself is held to what it set -- every
//! client and server of this crate's, and a connection whose service is
//! declared to need TLS 1.2 -- and every other program to what this file
//! says, Unbound asking its resolvers among them: the `tls-*` options of
//! its `unbound.conf(5)`, at 1.26.3, name ciphers, suites and versions,
//! never a group or a curve:
//!
//! - **TLS 1.3 at the least** (`MinProtocol`), the version a client of
//!   atomos's speaks to a server that is not atomos's
//!   ([`crate::policy::TLS_FOREIGN`]; D-20261222-2056-2);
//! - **the two suites of 256 bits** (`Ciphersuites`,
//!   [`crate::policy::TLS13_SUITES`]), as the row of TLS's versions and
//!   suites says them for both directions;
//! - **the groups a client of atomos's offers such a server** (`Groups`,
//!   [`super::GROUPS`]): the highest level listed, the middle level's share
//!   sent, no classical group -- never OpenSSL's own list, which a release
//!   may change and which holds `ffdhe2048` (decision 0066 as amended);
//! - **no certificate compressed** (`Options`, [`OPTIONS`]), in either
//!   direction (RFC 8879; decision 0261, item 5): no peer is asked to send
//!   a certificate that is inflated before anything of it is
//!   authenticated. Today this file alone switches it off, for atomos's own
//!   programs too: atomos-openssl switches off only compression of the
//!   records (`SSL_OP_NO_COMPRESSION`). Once tlscontext (roadmap M4.217)
//!   lands, the binding sets the same two bits on every context it makes,
//!   after OpenSSL has read this file, and this file says it for every
//!   other program. Its test holds a context made under it to the two bits:
//!   today only the file can have set them; once the binding sets them, the
//!   test no longer tells the file from the binding.
//!
//! It activates no provider and includes no other file: a provider
//! activated here would be loaded into every program on the machine, where
//! the rulings on the recipes load the legacy provider in a library context
//! of its own for the two programs that need it (`docs/build/recipes.md`).

use crate::policy::{TLS_FOREIGN, TLS13_SUITES, TlsVersion};

/// The section OpenSSL reads its configuration from (`openssl_conf`).
const INITIALISATION: &str = "atomos";

/// The section that names the TLS's own, `ssl_conf`.
const TLS: &str = "atomos_tls";

/// The section of the commands every TLS context starts with:
/// `system_default`'s.
const SYSTEM_DEFAULT: &str = "atomos_system_default";

/// The oldest version, as `MinProtocol` names it: the foreign profile's,
/// the one a client of atomos's speaks to a server that is not atomos's.
const OLDEST: &str = match TLS_FOREIGN.oldest {
    TlsVersion::Tls12 => "TLSv1.2",
    TlsVersion::Tls13 => "TLSv1.3",
};

/// What `system_default` switches off of OpenSSL's options
/// (`SSL_CONF_cmd(3ossl)`, `Options`, each name with `-` in front for off):
/// certificate compression, sent and received
/// (`SSL_OP_NO_TX_CERTIFICATE_COMPRESSION`,
/// `SSL_OP_NO_RX_CERTIFICATE_COMPRESSION`).
pub const OPTIONS: &str = "-TxCertificateCompression, -RxCertificateCompression";

/// The machine's `openssl.cnf`, whole, as OpenSSL's configuration syntax
/// says it (`config(5ossl)`): the TLS of [the module](self).
#[must_use]
pub fn configuration() -> String {
    format!(
        "openssl_conf = {INITIALISATION}\n\
         \n\
         [{INITIALISATION}]\n\
         ssl_conf = {TLS}\n\
         \n\
         [{TLS}]\n\
         system_default = {SYSTEM_DEFAULT}\n\
         \n\
         [{SYSTEM_DEFAULT}]\n\
         MinProtocol = {OLDEST}\n\
         Ciphersuites = {TLS13_SUITES}\n\
         Groups = {}\n\
         Options = {OPTIONS}\n",
        super::GROUPS
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Read as _, Write as _};
    use std::path::Path;

    use atomos_openssl::ssl::{SslConnector, SslMethod, SslOptions};

    use super::{OPTIONS, configuration};
    use crate::policy::{CLASSICAL, TLS_FOREIGN_TLS12, TLS13_SUITES};
    use crate::tls::tests::{Server, again, certificates, connected, directory};
    use crate::tls::{GROUPS, spoken};

    /// Set in a test run again, to what its run is to hold: the machine's
    /// configuration, or none.
    const AGAIN: &str = "ATOMOS_CRYPTOGRAPHY_TEST_SYSTEM";

    /// `text`'s sections as `config(5ossl)` reads them: each name -- the
    /// default section's the empty one -- with its `name = value` pairs.
    /// Every line is a comment, a blank, a section's header or a pair.
    fn sections(text: &str) -> BTreeMap<String, BTreeMap<String, String>> {
        let mut read = BTreeMap::from([(String::new(), BTreeMap::new())]);
        let mut current = String::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            {
                current = name.trim().to_owned();
                assert!(
                    read.insert(current.clone(), BTreeMap::new()).is_none(),
                    "[{current}] twice"
                );
                continue;
            }
            let (name, value) = line
                .split_once('=')
                .unwrap_or_else(|| panic!("{line:?} is no pair"));
            let section = read.get_mut(&current).expect("the section read");
            assert!(
                section
                    .insert(name.trim().to_owned(), value.trim().to_owned())
                    .is_none(),
                "{name} twice in [{current}]"
            );
        }
        read
    }

    /// `pairs` as a section's.
    fn section(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// Verifies: REQ-SEC-244. Technique: exhaustive -- every section and
    /// every key of the file, read as OpenSSL reads them. Oracle: the policy's own
    /// values -- the foreign profile's one version, [`TLS13_SUITES`] and
    /// [`GROUPS`] -- and `config(5ossl)`'s chain from `openssl_conf`
    /// through `ssl_conf` to `system_default`.
    #[test]
    fn the_machine_s_configuration_says_the_policy_s_tls_and_nothing_else() {
        let read = sections(&configuration());
        let chained = |section: &str, name: &str| -> String {
            let pairs = &read[section];
            assert_eq!(pairs.len(), 1, "[{section}] names {name} alone: {pairs:?}");
            pairs[name].clone()
        };
        let initialisation = chained("", "openssl_conf");
        let tls = chained(&initialisation, "ssl_conf");
        let system_default = chained(&tls, "system_default");
        assert_eq!(
            read[&system_default],
            section(&[
                ("MinProtocol", "TLSv1.3"),
                ("Ciphersuites", TLS13_SUITES),
                ("Groups", GROUPS),
                ("Options", OPTIONS),
            ])
        );
        // Four sections and no other: no provider activated, no file
        // included, nothing of another library's.
        let names: Vec<&str> = read.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            ["", "atomos", "atomos_system_default", "atomos_tls"],
            "{read:?}"
        );
    }

    /// What a client that says nothing of its own makes of the server at
    /// `port`, trusting the root in `at` and asking `registry.test`: the
    /// version, the suite and `s_server -www`'s page, which says what the
    /// client offered -- or why the handshake was refused, in OpenSSL's
    /// words. Where `its_own` is, the client says its TLS itself, as a
    /// connection declared to need TLS 1.2 does: that exception's profile,
    /// its version, suites and groups.
    fn asked(at: &Path, port: u16, its_own: bool) -> Result<(String, String, String), String> {
        let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a connector");
        builder.set_ca_file(at.join("root.crt")).expect("the root");
        if its_own {
            spoken(&mut builder, &TLS_FOREIGN_TLS12).expect("its own TLS");
        }
        let mut stream = builder
            .build()
            .connect("registry.test", connected(port))
            .map_err(|refused| atomos_error::said(&refused))?;
        let version = stream.ssl().version_str().to_owned();
        let suite = stream
            .ssl()
            .current_cipher()
            .expect("a suite agreed")
            .name()
            .to_owned();
        stream
            .write_all(b"GET / HTTP/1.0\r\nHost: registry.test\r\n\r\n")
            .expect("asked");
        let mut page = String::new();
        stream
            .read_to_string(&mut page)
            .expect("the page, ended by TLS's closure");
        Ok((version, suite, page))
    }

    /// The servers the runs ask, each by what it alone speaks: what each
    /// run is to make of them. The server of TLS 1.2 names its classical
    /// groups itself: the machine's file, which it reads too, holds none
    /// that TLS 1.2 can agree.
    const ONLY_TLS_1_2: &[&str] = &["-tls1_2", "-groups", CLASSICAL];
    const ONLY_A_128_BIT_SUITE: &[&str] = &["-ciphersuites", "TLS_AES_128_GCM_SHA256"];
    const ONLY_FFDHE2048: &[&str] = &["-groups", "ffdhe2048"];

    /// Verifies: REQ-SEC-245. Technique: partition, differential -- one program run
    /// under the machine's configuration and under an empty one, against a
    /// server of each kind the policy refuses (TLS 1.2 alone, a suite of
    /// 128 bits alone, a finite-field group alone) and one that speaks
    /// everything. Oracle: the policy's version, suites and groups, and
    /// OpenSSL's own defaults (`SSL_CTX_new(3ossl)`, the
    /// `TLS_DEFAULT_CIPHERSUITES` and the groups of `ssl/t1_lib.c` at 3.5),
    /// which take all three; `s_server -www`'s page, which names the groups
    /// the client offered in the order of its hello; ssl.h's bits of no
    /// certificate compression, on a context made under the file.
    #[test]
    fn a_program_that_says_nothing_itself_speaks_the_machine_s_tls_and_one_that_says_its_own_keeps_it()
     {
        match std::env::var(AGAIN).as_deref() {
            Ok("machine") => under_the_machine_s_configuration(),
            Ok("none") => under_none(),
            _ => {
                let temporary = directory("system");
                let machine = temporary.path().join("openssl.cnf");
                std::fs::write(&machine, configuration()).expect("written");
                let none = temporary.path().join("none.cnf");
                std::fs::write(&none, "").expect("written");
                let name = "tls::system::tests::a_program_that_says_nothing_itself_speaks_the_machine_s_tls_and_one_that_says_its_own_keeps_it";
                for (run, file) in [("machine", &machine), ("none", &none)] {
                    again(
                        name,
                        &[(AGAIN, run.as_ref()), ("OPENSSL_CONF", file.as_os_str())],
                        &[],
                    );
                }
            }
        }
    }

    /// OpenSSL's options of no certificate compression, sent and received:
    /// `SSL_OP_NO_TX_CERTIFICATE_COMPRESSION` and
    /// `SSL_OP_NO_RX_CERTIFICATE_COMPRESSION`, `SSL_OP_BIT(32)` and
    /// `SSL_OP_BIT(33)` of ssl.h.
    const NO_CERTIFICATE_COMPRESSION: u64 = (1 << 32) | (1 << 33);

    /// The run under the machine's configuration.
    fn under_the_machine_s_configuration() {
        // A context the program makes without a word of its own has no
        // certificate compressed, either way: the options the file says.
        // On this base atomos-openssl sets neither bit itself (only
        // SSL_OP_NO_COMPRESSION), so only the file can have set them. Not
        // asked under no file: once tlscontext (M4.217) lands, the binding
        // sets the two on every context it makes, whatever the file, and
        // this assertion then says only that they are set.
        let options = SslConnector::builder(SslMethod::tls_client())
            .expect("a connector")
            .set_options(SslOptions::empty())
            .bits();
        assert_eq!(
            options & NO_CERTIFICATE_COMPRESSION,
            NO_CERTIFICATE_COMPRESSION,
            "{options:#x}"
        );
        let temporary = directory("system-machine");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at, &[]);
        let (version, suite, page) =
            asked(at, server.port(), false).unwrap_or_else(|why| panic!("refused: {why}"));
        assert_eq!(
            (version.as_str(), suite.as_str()),
            ("TLSv1.3", "TLS_AES_256_GCM_SHA384")
        );
        // The policy's groups, in its order, without the mark of a share.
        assert!(
            page.contains(&format!("Supported groups: {}\n", GROUPS.replace('*', ""))),
            "{page}"
        );
        drop(server);
        for refused in [ONLY_TLS_1_2, ONLY_A_128_BIT_SUITE, ONLY_FFDHE2048] {
            let server = Server::start(at, refused);
            let asked = asked(at, server.port(), false);
            assert!(asked.is_err(), "{refused:?}: {asked:?}");
        }
        // A program that says its own TLS -- as a connection declared to
        // need TLS 1.2 does -- is held to what it said.
        let server = Server::start(at, ONLY_TLS_1_2);
        let (version, _, _) =
            asked(at, server.port(), true).unwrap_or_else(|why| panic!("refused: {why}"));
        assert_eq!(version, "TLSv1.2");
    }

    /// The run under an empty configuration: OpenSSL's defaults, which take
    /// what the machine's refuses -- so that it is the file that refuses.
    fn under_none() {
        let temporary = directory("system-none");
        let at = temporary.path();
        certificates(at, "registry.test");
        for taken in [ONLY_TLS_1_2, ONLY_A_128_BIT_SUITE, ONLY_FFDHE2048] {
            let server = Server::start(at, taken);
            let asked = asked(at, server.port(), false);
            assert!(asked.is_ok(), "{taken:?}: {asked:?}");
        }
    }
}
