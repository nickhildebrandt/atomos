# 0192 -- Kanidm 1.12.4 counted for atomos Identity

**Date:** 2026-12-22
**Question:** Which parts of Kanidm can atomos Identity take in as code
(Q-346, Q-596), and what does each cost to bring to atomos's standard?
Three counts decide it, for [decision
0280](../decisions/0280-atomos-identity-written-new-from-the-standards.md):
how large each part is without its tests; how tightly it is bound to
Kanidm's own entry model, which the Database Design Standard refuses on
PostgreSQL (DDS-011, DDS-012); and which cryptography it reaches, as OpenSSL is the one library
(Q-363).
**Answer:**

- **Kanidm 1.12.4 is 228,800 lines of Rust in 465 files; the census's
  parts hold 166,712 lines that are not tests.** The parts decision
  0280's draft took in as code (since 2026-12-22, 21:43, nothing is taken,
  and the counts size what Identity writes new and studies) -- the
  authentication sessions, the credentials, the
  credential update sessions and the OAuth 2.0 and OpenID Connect
  provider's logic -- are **10,703** of them (6.4 %), with **246** of the
  14,637 entry-model references: 144 in the credential update sessions, 99
  in the provider's logic, **3** in the authentication sessions and **none**
  in the credentials. The parts that make Kanidm an entry store -- the
  directory engine, the query server, the access controls, the plugins and
  the domain migrations -- are **67,107** lines and **12,656** of the
  references (86 %).
- **Kanidm left OpenSSL in 1.10.0.** The workspace manifest of 1.9.4 names
  `openssl` beside `crypto-glue` 0.1.12 and `rustls`; those of 1.10.0,
  1.11.0 and 1.12.4 name no `openssl`. In 1.12.4, Kanidm's cryptography and
  that of the crates it depends on for it -- `webauthn-rs` 0.6.3,
  `compact_jwt` 0.6.0, `kanidm-hsm-crypto` 0.4.0, `sshkey-attest` 0.6.3 --
  goes through `crypto-glue` 0.2.3, a facade over RustCrypto (`aes-gcm`,
  `argon2`, `ecdsa`, `p256`, `p384`, `p521`, `rsa`, `sha2`, `x509-cert` and
  more), but for direct uses: Kanidm's server calls `rand` directly
  (`idm/oauth2.rs`, `credential/totp.rs`), and its own password library,
  `libs/crypto`, calls `rand` and `sha2` directly, and `md4`, `md-5` and
  `sha-crypt` for imported hashes. TLS is
  `rustls` on `aws-lc-rs`. None of these crates may be a dependency of
  atomos (Q-363, CONTRIBUTING §4).
- **`webauthn-rs-core` 0.6.3 reaches `crypto-glue` in five files**
  (`crypto.rs`, `attestation.rs`, `interface.rs`, `fake.rs`, `error.rs`),
  and `webauthn-attestation-ca` in one. Every signature it verifies goes
  through `crypto.rs` (731 lines); `attestation.rs` reads the attestation
  certificates' extensions through `crypto_glue::x509`; `interface.rs`
  holds the key types, `fake.rs` an HMAC for credentials it makes up so
  that an unknown account cannot be told apart. It cannot verify EdDSA:
  `crypto.rs` refuses every OKP key, as RustCrypto offered it no Ed25519.
- **Kanidm, `webauthn-rs`, `compact_jwt`, `kanidm-hsm-crypto`,
  `sshkey-attest` and `crypto-glue` are MPL-2.0.**
- **Kanidm's server library is published on crates.io only up to 1.7.4**
  (`kanidmd_lib`), so a release of 1.12.4 cannot be followed there;
  `webauthn-rs-core` and `-proto` 0.6.3 are published.

## The input

- Kanidm, tag `v1.12.4`, commit `791b39d5be4f3ba222002f47d6be6ec9b6d2f692`
  (2026-12-15, the newest release tag on 2026-12-22), cloned shallow from
  <https://github.com/kanidm/kanidm>.
- From crates.io, each `.crate` checked against the SHA-256 that Kanidm's
  `Cargo.lock` records:

| Crate | SHA-256 of the `.crate` |
|---|---|
| `webauthn-rs-core` 0.6.3 | `3e2fc6468ea579afe16689604ef2122e7098ab69c5436e0089c024f06d0564e9` |
| `webauthn-rs-proto` 0.6.3 | `ded2cec68c9a9f8125c02b2fd5d258d765eb75bba6832db2146bf99f2894c67e` |
| `webauthn-rs` 0.6.3 | `34992d03c5424a5b84cf36911c6c7cc9a92cc2be21ae7627f0eb0b14cf86b532` |
| `webauthn-attestation-ca` 0.6.3 | `329f817bd9eb937d2b9c7177c63577ccc712dd2ae110f02647cf53b73252b350` |
| `compact_jwt` 0.6.0 | `df92276dad9974530bd01a54740e0cdeac37c0d17d391ea635529f7d708f7bfe` |
| `kanidm-hsm-crypto` 0.4.0 | `c43150dbe23367186bb3374b2a1a1548f83531ecd60456f0dbe3463423e7ef02` |
| `crypto-glue` 0.2.3 | `57d90fe73514cb72a4ad8568a184472dfb4c2ffa65409a8e85720b83202cec83` |
| `sshkey-attest` 0.6.3 | `e86f57c9736208e56a7cc02905dda3af2a921254179351a0fb1776a34bf177e6` |

- The hardware does not matter: every number is a count of source text.
  Counted on Debian 13 (kernel 6.12.121) with Python 3.13.5.

## The method

- **Lines** are newline characters, as `wc -l` counts them, in every `.rs`
  file under a part's paths.
- **Not tests** counts a file's lines before its first `#[cfg(test)]` at the
  start of a line -- Kanidm's place for its test module -- and leaves out
  files under `tests/` and files named `tests.rs`; the test kit's own
  crates count whole.
- **Entry-model references** count, in the lines that are not tests, the
  tokens through which code reads or writes Kanidm's entries:
  `filter!`, `filter_all!`, `qs_read`, `qs_write`, `internal_search`,
  `impersonate_search`, `internal_modify`, `Attribute::`, `EntryClass::`,
  `ModifyList`, `Entry<`, `Value::`, `ValueSet`. Each marks a place where
  the code assumes an entry of attributes and value sets, which a
  relational schema rewrites.
- **The census covers every `.rs` file but seven** of 465 (449 lines:
  three build scripts, a benchmark, `proto/src/backup.rs`,
  `proto/src/cli.rs` and `proto/src/constants/uri.rs`), and counts one,
  `server/core/src/actors/v1_scim.rs` (555 lines), in two parts: 228,800 −
  449 + 555 = 228,906, the parts' sum.
- **`crypto-glue`'s modules** are counted from every `use crypto_glue::...`
  tree, by the first path segment of each item it imports, over Kanidm and
  the crates above but `crypto-glue` itself.
- **The standard's findings** are counted in the lines that are not tests
  of the files named in their own table's scope, by these patterns:
  `.unwrap()` or `.expect(`; `panic!`, `todo!`, `unimplemented!`,
  `unreachable!`; the word `unsafe`; `#[allow(` and `#![allow(`; `as`
  followed by an integer type (`u8` to `u128`, `usize`, `i8` to `i128`,
  `isize`); the logging macros `error!`, `warn!`, `info!`, `debug!`,
  `trace!` with Kanidm's `admin_` and `security_` prefixes; `async fn`.
  A pattern found in a comment counts too, and is named where it is so.

The commands, run in a scratch directory with the clone in `kanidm-src/`
and the crates unpacked in `crates/x/`:

```sh
git clone -q -c advice.detachedHead=false --depth 1 --branch v1.12.4 \
    https://github.com/kanidm/kanidm kanidm-src
mkdir -p crates/x
for nv in webauthn-rs-core/0.6.3 webauthn-rs/0.6.3 webauthn-rs-proto/0.6.3 \
          webauthn-attestation-ca/0.6.3 compact_jwt/0.6.0 \
          kanidm-hsm-crypto/0.4.0 crypto-glue/0.2.3 sshkey-attest/0.6.3; do
    n=${nv%/*}; v=${nv#*/}
    curl -sSfL -o crates/$n-$v.crate "https://static.crates.io/crates/$n/$n-$v.crate"
    sha256sum crates/$n-$v.crate     # held to the table above
    tar -xzf crates/$n-$v.crate -C crates/x
done
find kanidm-src -name '*.rs' -print0 | xargs -0 cat | wc -l   # 228800
python3 -I census.py kanidm-src crates/x                        # the census
python3 -I uses.py kanidm-src crates/x                          # crypto-glue's modules
python3 -I hygiene.py                                           # the standard's findings
for v in v1.9.4 v1.10.0 v1.11.0; do
    curl -sSfL "https://raw.githubusercontent.com/kanidm/kanidm/$v/Cargo.toml" |
        grep -E '^(openssl|crypto-glue|rustls|webauthn-rs|compact_jwt) '
done
curl -s https://crates.io/api/v1/crates/kanidmd_lib    # max_version 1.7.4
```

`census.py`, `uses.py` and `hygiene.py` are given whole at the end of this record.

## The raw numbers

### The census

| Part | Lines | Of them not tests | Entry-model references |
|---|---:|---:|---:|
| Directory engine: entries, values, filters, schema | 29,903 | 18,989 | 1,887 |
| Query server: transactions, create, modify, delete, recycle bin | 9,114 | 6,430 | 583 |
| Access control profiles | 6,039 | 3,486 | 318 |
| Key objects (signing keys in the database) | 3,179 | 730 | 5 |
| Plugins (referential integrity, `memberof`, uniqueness, ...) | 10,713 | 4,965 | 515 |
| Schema and data migrations, domain levels | 33,814 | 33,237 | 9,353 |
| SQLite backend and its caches | 8,895 | 7,081 | 88 |
| Replication | 8,941 | 4,481 | 65 |
| LDAP and application passwords | 4,000 | 1,629 | 66 |
| RADIUS | 1,803 | 1,562 | 11 |
| Authentication sessions (state machine, mechanisms) | 5,066 | 2,472 | 3 |
| Credentials: password, TOTP, backup codes, soft lock | 1,994 | 1,468 | 0 |
| Credential update sessions (enrolment, reset) | 6,036 | 2,906 | 144 |
| OAuth 2.0 and OpenID Connect provider logic | 9,049 | 3,857 | 99 |
| IDM server facade, accounts, groups, service accounts, policies | 7,654 | 1,242 | 126 |
| Self-service extras: sign-up, identity verification, application links | 1,083 | 533 | 61 |
| Kanidm's SCIM synchronisation and SCIM API | 9,141 | 5,801 | 291 |
| HTTP: OAuth 2.0 and OpenID Connect endpoints | 1,445 | 1,445 | 27 |
| HTTP: Kanidm's v1 REST API and its actors | 10,461 | 9,971 | 397 |
| Web pages: login, credential reset, enrolment, OAuth 2.0 consent and device | 4,030 | 3,843 | 0 |
| Web pages: administration, profile, applications, sign-up, recovery | 1,664 | 1,664 | 54 |
| Server frame: daemon, configuration, TLS, administration socket, intervals | 5,396 | 5,352 | 15 |
| Wire types (`proto`) without SCIM | 4,805 | 4,501 | 417 |
| Kanidm's own cryptography (password hashes, imports) | 1,661 | 1,347 | 0 |
| Unix client: resolver, offline cache, tasks | 11,160 | 8,899 | 2 |
| Unix client: NSS modules | 817 | 204 | 0 |
| Unix client: PAM modules | 2,272 | 1,167 | 0 |
| Client library and command line | 12,328 | 12,123 | 9 |
| Tools: load test, migrations from FreeIPA and LDAP, mail, testers | 7,690 | 7,108 | 32 |
| Support libraries (actors, sketching, profiles, templating, users, file permissions) | 2,277 | 1,743 | 3 |
| Test kit and macros | 6,476 | 6,476 | 66 |
| **Kanidm 1.12.4, the parts above** | **228,906** | **166,712** | **14,637** |
| *within them:* `proto/src/oauth2.rs` alone | 1,021 | 791 | 0 |
| *within them:* the Unix resolver's logic (`resolver.rs`, `idprovider/interface.rs`, `idprovider/kanidm.rs`) | 2,666 | 2,666 | 0 |
| *within them:* Kanidm as an OAuth 2.0 client (in the authentication sessions and the provider) | 454 | 454 | 12 |
| `webauthn-rs-core` 0.6.3 | 8,992 | 5,972 | -- |
| `webauthn-rs-proto` 0.6.3 | 1,891 | 1,548 | -- |
| `webauthn-rs` 0.6.3 (the safe API over the core) | 2,351 | 2,335 | -- |
| `webauthn-attestation-ca` 0.6.3 | 381 | 381 | -- |
| `compact_jwt` 0.6.0 (JWS, JWE, JWK) | 6,238 | 4,409 | -- |
| `kanidm-hsm-crypto` 0.4.0 (the TPM) | 4,386 | 3,504 | -- |
| `crypto-glue` 0.2.3 (the RustCrypto facade) | 1,896 | 1,896 | -- |
| `sshkey-attest` 0.6.3 | 622 | 352 | -- |
| **The crates above** | **26,757** | **20,397** | -- |

### The cryptography reached through `crypto-glue`

`crypto_glue::<module>` imported, counted over Kanidm and the crates above
but `crypto-glue` itself (94 files):

| Module | Imports | | Module | Imports |
|---|---:|---|---|---:|
| `traits` | 51 | | `aes256gcm`, `spki` | 4 each |
| `x509` | 28 | | `argon2`, `der`, `zeroize` | 3 each |
| `s256` (SHA-256) | 26 | | `oiddb`, `profile`, `x509b64`, `hex`, `x509_digest_public_key_sha256` | 2 each |
| `ecdsa_p256` | 14 | | `pbkdf2`, `s384`, `s512`, `ec`, `pkcs8`, `tls`, `pkeyb64`, `hmac_s1`, `hmac_s512`, `hkdf_s256`, `ecdsa_p521`, `aes128gcm`, `aes128kw`, `aes256kw`, `ecdh_p256`, `aes256cbc`, `block_padding`, `x509_verify_signature`, `uuid_to_serial` | 1 each |
| `hmac_s256` | 14 | | | |
| `aes256` | 14 | | | |
| `rsa` | 12 | | | |
| `rand` | 5 | | | |
| `aes128` | 5 | | | |
| `sha1` | 4 | | | |
| `ecdsa_p384` | 4 | | | |

In `webauthn-rs-core`, `-proto` and `-attestation-ca` alone: `x509` 5,
`traits` 4, `ecdsa_p256` 2, `s256` 2, and `ecdsa_p384`, `ecdsa_p521`,
`rsa`, `hmac_s256`, `der` and `oiddb` once each.

### The standard's findings in the parts taken in

| Scope (files) | `unwrap`/`expect` | `panic!` and kin | `unsafe` | `#[allow]` | `as` to an integer | Logging macros | `async fn` |
|---|---:|---:|---:|---:|---:|---:|---:|
| Authentication sessions: `idm/authsession/`, `idm/authentication.rs`, `idm/reauth.rs` | 0 | 0 | 0 | 5 | 1 | 82 | 1 |
| Credentials: `credential/mod.rs`, `totp.rs`, `softlock.rs` | 0 | 1 (commented out, `softlock.rs`) | 0 | 6 | 2 | 9 | 0 |
| Credential update sessions: `idm/credupdatesession.rs` | 0 | 0 | 0 | 2 | 2 | 136 | 0 |
| Provider logic: `idm/oauth2.rs` (without `oauth2_client.rs`) | 0 | 0 | **1** | 4 | 14 | 167 | 0 |
| HTTP endpoints: `https/oauth2.rs`, `https/v1_oauth2.rs` | 19 | 0 | 0 | 17 | 0 | 11 | 38 |
| Pages: `views/login.rs`, `reset.rs`, `enrol.rs`, `oauth2.rs` | 0 | 0 | 0 | 6 | 0 | 32 | 46 |
| Unix resolver: `resolver.rs`, `idprovider/` | 1 | 0 | 0 | 5 | 0 | 100 | 81 |
| `webauthn-rs-core` | 14 | 0 | 0 | 13 | 13 | 73 | 0 |
| `webauthn-rs-proto` | 40 | 0 | 0 | 6 | 2 | 0 | 0 |

- The one `unsafe` is in `idm/oauth2.rs` (line 3049): a reference to an
  OAuth 2.0 client's record cast through a raw pointer to strip its
  lifetime, which its own comment calls "DANGER".
- `webauthn-rs-proto`'s 40 `unwrap`s are its WebAssembly bindings
  (`serde_wasm_bindgen`, `js_sys`), which atomos does not take.
- Other dependencies the parts taken in reach, each replaced or removed
  when adopted: `zxcvbn` (`idm/credupdatesession.rs`), `rand` and
  `rand_chacha`, `der-parser` and `nom` (attestation certificates and
  CBOR), `serde_cbor_2`, `serde_with`, `url`, `uuid`, `base64` and
  `base64urlsafedata`.

## The conclusion

1. **The entry store is not worth taking.** 86 % of the entry-model
   references sit in the parts that make Kanidm an entry store, which a
   relational schema by the Design Standard replaces; the logic atomos
   needs is 6.4 % of Kanidm without its tests, and its centre -- the
   authentication state machine and the credentials -- is almost free of
   the entry model (3 references in 3,940 lines).
2. **Q-363's one library, applied to Kanidm's cryptography, means all
   of it.** Upstream holds none of it on OpenSSL since 1.10.0.
   Taking 1.9.4 or `webauthn-rs` 0.5 to keep their OpenSSL code would trade
   a year of upstream's fixes to the logic for code that
   `atomos-cryptography` replaces anyway (CONTRIBUTING §4: no crate but it
   names an algorithm).
3. **The code taken in is already almost free of `unwrap`, `expect` and
   panics** where Kanidm's own lints hold it (the server's library). Its
   cost to the standard is the entry model, the logging, the errors, the
   dependencies listed above and 100 % coverage -- and the one `unsafe`,
   which goes.
4. **Licence:** any file taken from these sources stays MPL-2.0, which
   CONTRIBUTING §11 does not allow outside `atomos-manual-build`.

## Appendix: `census.py`

```python
import os,re,sys
R=sys.argv[1]; X=sys.argv[2]
G=[ # (part, paths)
("Directory engine: entries, values, filters, schema", ["server/lib/src/entry.rs","server/lib/src/value.rs","server/lib/src/valueset","server/lib/src/filter.rs","server/lib/src/schema.rs","server/lib/src/modify.rs","server/lib/src/event.rs","server/lib/src/constants","server/lib/src/macros.rs","server/lib/src/utils.rs","server/lib/src/time.rs","server/lib/src/status.rs","server/lib/src/lib.rs","server/lib/src/testkit.rs"]),
("Query server: transactions, create/modify/delete, recycle bin", ["server/lib/src/server/mod.rs","server/lib/src/server/create.rs","server/lib/src/server/modify.rs","server/lib/src/server/delete.rs","server/lib/src/server/recycle.rs","server/lib/src/server/batch_modify.rs","server/lib/src/server/assert.rs","server/lib/src/server/identity.rs","server/lib/src/server/utils.rs","server/lib/src/server/scim.rs"]),
("Access control profiles", ["server/lib/src/server/access"]),
("Key objects (signing keys in the database)", ["server/lib/src/server/keys"]),
("Plugins (referential integrity, memberof, uniqueness, ...)", ["server/lib/src/plugins"]),
("Schema and data migrations, domain levels", ["server/lib/src/migration_data","server/lib/src/server/migrations.rs"]),
("SQLite backend and its caches", ["server/lib/src/be"]),
("Replication", ["server/lib/src/repl","server/core/src/repl"]),
("LDAP and application passwords", ["server/lib/src/idm/ldap.rs","server/core/src/ldaps.rs","server/lib/src/idm/application.rs","server/lib/src/credential/apppwd.rs"]),
("RADIUS", ["server/lib/src/idm/radius.rs","server/core/src/https/views/radius.rs","rlm_kanidm"]),
("Authentication sessions (state machine, mechanisms)", ["server/lib/src/idm/authsession","server/lib/src/idm/authentication.rs","server/lib/src/idm/reauth.rs"]),
("Credentials: password, TOTP, backup codes, softlock", ["server/lib/src/credential/mod.rs","server/lib/src/credential/totp.rs","server/lib/src/credential/softlock.rs"]),
("Credential update sessions (enrolment, reset)", ["server/lib/src/idm/credupdatesession.rs"]),
("OAuth2 and OIDC provider logic", ["server/lib/src/idm/oauth2.rs","server/lib/src/idm/oauth2_client.rs"]),
("IDM server facade, accounts, groups, service accounts, policies", ["server/lib/src/idm/server.rs","server/lib/src/idm/account.rs","server/lib/src/idm/group.rs","server/lib/src/idm/serviceaccount.rs","server/lib/src/idm/accountpolicy.rs","server/lib/src/idm/event.rs","server/lib/src/idm/delayed.rs","server/lib/src/idm/audit.rs","server/lib/src/idm/mod.rs"]),
("Self-service extras: signup, identity verification, app links", ["server/lib/src/idm/account_signup.rs","server/lib/src/idm/identityverification.rs","server/lib/src/idm/applinks.rs"]),
("Kanidm's SCIM sync and SCIM API", ["server/lib/src/idm/scim.rs","server/core/src/https/v1_scim.rs","server/core/src/actors/v1_scim.rs","server/core/src/https/scim","libs/scim_proto","proto/src/scim_v1"]),
("HTTP: OAuth2/OIDC endpoints", ["server/core/src/https/oauth2.rs","server/core/src/https/v1_oauth2.rs"]),
("HTTP: Kanidm's v1 REST API and actors", ["server/core/src/https/v1.rs","server/core/src/https/v1_domain.rs","server/core/src/actors","server/core/src/https/apidocs","server/core/src/https/extractors","server/core/src/https/middleware","server/core/src/https/mod.rs","server/core/src/https/errors.rs","server/core/src/https/generic.rs","server/core/src/https/manifest.rs","server/core/src/https/trace.rs","server/core/src/https/javascript.rs","server/core/src/https/cache_buster.rs"]),
("Web pages: login, credential reset, enrolment, OAuth2 consent/device", ["server/core/src/https/views/login.rs","server/core/src/https/views/reset.rs","server/core/src/https/views/enrol.rs","server/core/src/https/views/oauth2.rs","server/core/src/https/views/reauth.rs","server/core/src/https/views/csrf.rs","server/core/src/https/views/cookies.rs","server/core/src/https/views/errors.rs","server/core/src/https/views/mod.rs","server/core/src/https/views/constants.rs","server/core/src/https/views/navbar.rs"]),
("Web pages: administration, profile, apps, signup, recovery", ["server/core/src/https/views/admin","server/core/src/https/views/profile.rs","server/core/src/https/views/apps.rs","server/core/src/https/views/signup.rs","server/core/src/https/views/recover.rs"]),
("Server frame: daemon, configuration, TLS, admin socket, intervals", ["server/core/src/lib.rs","server/core/src/config.rs","server/core/src/crypto.rs","server/core/src/admin.rs","server/core/src/interval.rs","server/core/src/tcp.rs","server/core/src/utils.rs","server/daemon"]),
("Wire types (proto) without SCIM", ["proto/src/oauth2.rs","proto/src/attribute.rs","proto/src/internal","proto/src/constants.rs","proto/src/messages.rs","proto/src/v1","proto/src/lib.rs"]),
("Kanidm's own cryptography (password hashes, imports)", ["libs/crypto"]),
("Unix client: resolver, offline cache, tasks", ["unix_integration/resolver_common","unix_integration/common","unix_integration/resolver_kanidm"]),
("Unix client: NSS modules", ["unix_integration/nss_kanidm","unix_integration/nss_sparkle","unix_integration/nss_sparkle_common"]),
("Unix client: PAM modules", ["unix_integration/pam_kanidm","unix_integration/pam_sparkle","unix_integration/pam_sparkle_common"]),
("Client library and CLI", ["libs/client","tools/cli"]),
("Tools: load test, migrations from FreeIPA/LDAP, mail, testers", ["tools/orca","tools/iam_migrations","tools/mail_sender","tools/device_flow","tools/oauth2-tester"]),
("Support libraries (actors, sketching, profiles, templating, users, file permissions)", ["libs/actors","libs/sketching","libs/profiles","libs/templating","libs/users","libs/file_permissions"]),
("Test kit and macros", ["server/testkit","server/testkit-macros","server/lib-macros"]),
]
D=[
("Wire types: proto/src/oauth2.rs alone", ["proto/src/oauth2.rs"]),
("Unix client: the resolver's logic (resolver.rs, idprovider/interface.rs, idprovider/kanidm.rs)", ["unix_integration/resolver_common/src/resolver.rs","unix_integration/resolver_common/src/idprovider/interface.rs","unix_integration/resolver_common/src/idprovider/kanidm.rs"]),
("Kanidm as an OAuth2 client (inside the authentication sessions and the provider)", ["server/lib/src/idm/oauth2_client.rs","server/lib/src/idm/authsession/handler_oauth2_client.rs"]),
]
XG=[("webauthn-rs-core 0.6.3",["webauthn-rs-core-0.6.3/src"]),("webauthn-rs-proto 0.6.3",["webauthn-rs-proto-0.6.3/src"]),("webauthn-rs 0.6.3 (the safe API)",["webauthn-rs-0.6.3/src"]),("webauthn-attestation-ca 0.6.3",["webauthn-attestation-ca-0.6.3/src"]),("compact_jwt 0.6.0 (JWS, JWE, JWK)",["compact_jwt-0.6.0/src"]),("kanidm-hsm-crypto 0.4.0 (TPM)",["kanidm-hsm-crypto-0.4.0/src"]),("crypto-glue 0.2.3 (RustCrypto facade)",["crypto-glue-0.2.3/src"]),("sshkey-attest 0.6.3",["sshkey-attest-0.6.3/src"])]
EM=re.compile(r'filter!|filter_all!|qs_read|qs_write|internal_search|impersonate_search|internal_modify|Attribute::|EntryClass::|ModifyList|Entry<|Value::|ValueSet')
def files(p):
  if os.path.isfile(p): yield p; return
  for dp,dn,fn in os.walk(p):
    for f in fn:
      if f.endswith('.rs'): yield os.path.join(dp,f)
def count(root,paths):
  tot=code=em=0; seen=set()
  for p in paths:
    for f in files(os.path.join(root,p)):
      if f in seen: continue
      seen.add(f); T_=open(f,errors='ignore').read(); L=T_.split('\n'); n_=T_.count('\n'); tot+=n_
      if '/tests/' in f or f.endswith('/tests.rs') or '/testkit' in f:
        if 'testkit' not in p: continue
      cut=n_
      for i,l in enumerate(L):
        if l.startswith('#[cfg(test)]'): cut=i; break
      code+=cut; em+=len(EM.findall('\n'.join(L[:cut])))
  return tot,code,em
T=[0,0]
print("| Part | Lines | Of them not tests | Entry-model references |"); print("|---|---:|---:|---:|")
for n,ps in G:
  t,c,e=count(R,ps); T[0]+=t; T[1]+=c; print(f"| {n} | {t} | {c} | {e} |")
E=sum(count(R,ps)[2] for n,ps in G)
print(f"| **Kanidm 1.12.4, the parts above** | {T[0]} | {T[1]} | {E} |")
for n,ps in D:
  t,c,e=count(R,ps); print(f"| (within the parts above) {n} | {t} | {c} | {e} |")
XT=[0,0]
for n,ps in XG:
  t,c,e=count(X,ps); XT[0]+=t; XT[1]+=c; print(f"| {n} | {t} | {c} | -- |")
print(f"| **the crates above** | {XT[0]} | {XT[1]} | -- |")
allf=set(os.path.join(dp,f) for dp,dn,fn in os.walk(R) for f in fn if f.endswith('.rs'))
cov={}
for n,ps in G:
  for p in ps:
    for f in files(os.path.join(R,p)): cov.setdefault(f,[]).append(n)
print("uncovered:",sorted(f[len(R)+1:] for f in allf-set(cov)))
print("twice:",[ (f[len(R)+1:],v) for f,v in cov.items() if len(v)>1])
```

## Appendix: `uses.py`

```python
import re,sys,os,collections
cnt=collections.Counter(); files=collections.Counter()
for root in sys.argv[1:]:
  for dp,dn,fn in os.walk(root):
    if 'crypto-glue-' in dp: continue
    for f in fn:
      if not f.endswith('.rs'): continue
      p=os.path.join(dp,f); s=open(p,errors='ignore').read()
      for m in re.finditer(r'use\s+crypto_glue::(\{(?:[^{}]|\{[^{}]*\})*\}|[^;]+);',s,re.S):
        body=re.sub(r'\s+','',m.group(1))
        for top in re.findall(r'(?:^|[{,])([a-z_0-9]+)(?=::|[,}]|$)',body):
          cnt[top]+=1; files[p.split('/')[1] if p.startswith('crates') else p.split('/')[1]]+=0
        files[os.path.relpath(p).split('/')[0]+'/'+os.path.relpath(p).split('/')[1]]+=1
print(sorted(cnt.items(),key=lambda x:-x[1])); print(files)
```

## Appendix: `hygiene.py`

Run from the scratch directory, so its paths begin with `kanidm-src/` and `crates/x/`.

```python
import os,re,sys
parts={"authsession":["kanidm-src/server/lib/src/idm/authsession","kanidm-src/server/lib/src/idm/authentication.rs","kanidm-src/server/lib/src/idm/reauth.rs"],
"credential":["kanidm-src/server/lib/src/credential/mod.rs","kanidm-src/server/lib/src/credential/totp.rs","kanidm-src/server/lib/src/credential/softlock.rs"],
"credupdate":["kanidm-src/server/lib/src/idm/credupdatesession.rs"],
"oauth2":["kanidm-src/server/lib/src/idm/oauth2.rs"],
"https-oauth2":["kanidm-src/server/core/src/https/oauth2.rs","kanidm-src/server/core/src/https/v1_oauth2.rs"],
"views":["kanidm-src/server/core/src/https/views/login.rs","kanidm-src/server/core/src/https/views/reset.rs","kanidm-src/server/core/src/https/views/enrol.rs","kanidm-src/server/core/src/https/views/oauth2.rs"],
"resolver":["kanidm-src/unix_integration/resolver_common/src/resolver.rs","kanidm-src/unix_integration/resolver_common/src/idprovider"],
"webauthn-core":["crates/x/webauthn-rs-core-0.6.3/src"],"webauthn-proto":["crates/x/webauthn-rs-proto-0.6.3/src"]}
pat={"unwrap/expect":r'\.unwrap\(\)|\.expect\(',"panic/todo/unreachable":r'panic!|todo!|unimplemented!|unreachable!',"unsafe":r'\bunsafe\b',"allow attrs":r'#!?\[allow\(',"as casts":r'\bas (u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)\b',"indexing [..]":r'\[[a-z_0-9]+\]',"crypto_glue/openssl uses":r'crypto_glue|openssl|compact_jwt|kanidm_hsm_crypto',"serde derive":r'Serialize|Deserialize',"tracing macros":r'(?:admin_|security_)?(?:error|warn|info|debug|trace)!\(', "async fn":r'async fn'}
def files(p):
  if os.path.isfile(p): yield p; return
  for dp,dn,fn in os.walk(p):
    for f in fn:
      if f.endswith('.rs'): yield os.path.join(dp,f)
print("| part | "+" | ".join(pat)+" |")
for n,ps in parts.items():
  txt=""
  for p in ps:
    for f in files(p):
      if '/tests' in f: continue
      L=open(f,errors='ignore').read().split('\n'); cut=len(L)
      for i,l in enumerate(L):
        if l.startswith('#[cfg(test)]'): cut=i;break
      txt+='\n'.join(L[:cut])
  print("| "+n+" | "+" | ".join(str(len(re.findall(v,txt))) for v in pat.values())+" |")
```
