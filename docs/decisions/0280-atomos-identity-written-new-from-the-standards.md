# 0280 -- atomos Identity written new from the standards: what Kanidm teaches, what is not taken, and the crates it lives in

**Date:** 2026-12-22 · **Status:** amended 2026-12-29 under D-20261229-1822 (DPoP
struck) and 2026-12-24 by 0291 (its devices
as directory objects); accepted 2026-12-22: Q1 and Q2 by the
owner (voice, ~21:43 and ~21:44; the evening list notes them at ~22:20 and
~22:28), Q3 and Q4 the coordinator's as recommended (the evening list,
15.8); the map of roadmap M6.5; built of it: nothing. It amends Q-346 and
Q-596 ('adopted' becomes 'studied'; recorded by 00-tonightrecords I-9) and
follows Q-339, Q-347, Q-354, Q-356, Q-363, Q-482, Q-489, Q-512, [decision
0149](0149-the-event-loop-adopted-from-calloop.md) and [decision
0230](0230-the-database-standards.md) · **Amends:**
[0074](0074-the-cryptography-crate.md) (its standing exception EX-5 names
the verification an authenticator's protocol dictates, verification only:
"The answers", Q2) · **Paragraphs:** §3, §4, §5, §5d, §11, §12g, §14 ·
[measurement 0192](../measurements/0192-kanidm-census-for-atomos-identity.md) ·
**Amended by:** [0291](0291-one-device-identity-admitted-once-proven-at-every-contact.md) (2026-12-24, recorded 2026-12-30: its devices as
directory objects -- an administrator's act admits a device, the admission
register logs it, Identity shows it); D-20261229-1822 (the owner, 2026-12-29: no web app of atomos; under it the
coordinator's answers to coretech-r59's web cut (recorded 2026-12-29 18:54) strike DPoP, which came for the
password manager's web app for phones; sections 3, 6 and 10, amended 2026-12-29)

In this record, "section n" is a section of the record and "§n" a
paragraph of CONTRIBUTING.

## Context

The owner decided on 2026-12-12 that Kanidm becomes atomos Identity (Q-346):
only the parts atomos needs are taken in, each brought to atomos's standard
on entry, and the code is expected to move far from Kanidm, with no patch
series and no upstream tracking. On 2026-12-20 he named it adoption, not a
fork (Q-596): code taken in is atomos's own. Identity's scope is people,
groups and devices as directory objects, OpenID Connect and OAuth 2.0, the
Unix client, and single sign-on from the desktop login into web
applications; Kerberos, Windows integration, SAML and LDAP are out, and
there is no web interface beyond the unavoidable login and passkey pages.
Its data is in PostgreSQL (Q-347, kept by Q-512), its cryptography
OpenSSL's (Q-363).

Roadmap M6.5 asks for the map: what of Kanidm is taken and what is not,
and the crates laid out by Q-339. Measurement 0192 counted Kanidm 1.12.4,
the newest release (2026-12-15), and the crates it does its cryptography
through. Four findings decide what atomos Identity can learn from Kanidm:

1. **Kanidm's directory is an entity-attribute-value store.** An entry is
   a map from attribute names to value sets, kept serialised in SQLite and
   queried by Kanidm's own filter language; its schema, access controls,
   referential integrity and uniqueness are entries and plugins over that
   store. The Database Design Standard, decided after Q-347, refuses that
   shape on PostgreSQL -- DDS-011 (a multi-valued fact is a table of its
   own) and DDS-012 (attributes are not rows of names and values) -- and
   its worked example is the start of Identity's relational schema. The
   entry store's parts hold 86 % of the counted references to the entry
   model and 67,107 of Kanidm's 166,712 lines without tests.
2. **Upstream left OpenSSL in 1.10.0.** In 1.12.4 the cryptography of
   Kanidm, `webauthn-rs`, `compact_jwt` and `kanidm-hsm-crypto` goes
   through one RustCrypto facade, `crypto-glue`, but for direct uses of
   `rand` and of the hashes Kanidm imports; TLS goes through `rustls` on
   `aws-lc-rs`. Q-363's one library therefore leaves none of that cryptography
   in atomos, and `webauthn-rs` can no more be a dependency as published
   than Kanidm can.
3. **Kanidm, `webauthn-rs` and `compact_jwt` are MPL-2.0.** A file taken
   from them stays MPL-2.0. §11 allows nothing copyleft but mdBook's files
   in `atomos-manual-build` and the Desktop's GPL crates behind their
   boundary.
4. **atomos is synchronous** (§14: "No async, no tokio in the engine
   tree"; the `contract` stage refuses `async fn` outside `atomos-oci` and
   the desktop's crates). Kanidm is built on `tokio`, `axum` and
   `concread`. The engine's parts Identity studies are nearly synchronous already
   (one `async fn` in the authentication sessions); its HTTP layer and its
   Unix resolver are not (38 and 81).

What atomos needs of the rest is already, or is planned as, atomos's own:
the one cryptography crate (`atomos-cryptography`, decision 0074) over the
adopted OpenSSL binding `atomos-openssl` (the owner's decisions of
2026-12-22 (~05:20, ~20:34): OpenSSL's C library through atomos's own
binding layer -- rust-openssl adopted as that layer's own code, not
depended on as the crates.io crate -- insecure algorithms made
impossible at that place (the openssladopt block, [decision
0261](0261-atomos-openssl-the-one-openssl-boundary.md))), Varlink
(`atomos-varlink`, decision 0136) with
Debian's `libnss-systemd` on every image (the [`nss`](../modules/nss.md)
module), the login daemon's PAM transaction (`atomos-login`, M22.16, with
Linux-PAM's binding in `atomos-syscall`, DQ-12) and atomos's own PAM step
(M6.27), the one password policy (`atomos-password-policy`, the
passwordpolicy block of 2026-12-22, not yet on `develop`), the HTTPS client
(`atomos-https`, Q-237), the velocity brake (`atomos-brake`, decision
0097), the ledger (`atomos-ledger`, M18.6), the database client
(`atomos-db`, M5.29, whose synchronous form the Access Standard recommends,
R-62), the TPM (`atomos-tpm`, M18.4), the CA that admits devices (M18,
Q-485), the one management API with its kinds and event stream (Q-354,
M9.17, M9.18) and the vault as the one place for a service's private keys
(Q-489).

## Decision

### 1. Two ways a part of Kanidm is treated

- **Studied (design):** atomos writes the code new, against the
  specification the part implements, and names the Kanidm part it learned
  from in the crate's `ATTRIBUTION.md`; no file is copied.
- **Not taken:** ruled out by a decision, replaced by atomos's own
  mechanism, or not needed.

"The core" of M6.5's row is read as **the identity logic** -- a person's
authentication step by step, the credentials, their enrolment and reset,
and the provider's decisions -- and not as Kanidm's directory engine, which
decision 0230's DDS-011 and DDS-012 rule out on PostgreSQL. This stays
within Q-346, which takes "only the parts atomos needs".

### 2. The map

Lines are Kanidm 1.12.4's without tests (measurement 0192); the rows of
the roadmap are where the work falls.

| Kanidm's part | Lines | Treated | Why | Where in atomos | Row |
|---|---:|---|---|---|---|
| Authentication sessions: the state machine, the mechanisms (password, TOTP, passkey, attested passkey), re-authentication | 2,472 | **design** | Written new; Kanidm's part read for behaviour and pitfalls. The logic of a login, 3 entry-model references | `atomos_identity::authentication` | M6.6 |
| Credentials: password, TOTP | 1,468 | **design**, but backup codes | Written new; Kanidm's part read for behaviour and pitfalls. Free of the entry model. The soft lock becomes the one policy's throttle (passwordpolicy); backup codes are not taken: recovery is a credential reset an administrator issues (M6.26), never a printed code | `atomos_identity::credentials` | M6.6 |
| Credential update sessions: enrolment, reset, the reset token | 2,906 | **design** | Written new; Kanidm's part read for behaviour and pitfalls. M6.26's invitation is this token as a link or QR code; its 144 entry-model references not carried over; its `zxcvbn` check gives way to the one password policy | `atomos_identity::enrolment` | M6.6, M6.26 |
| OAuth 2.0 and OpenID Connect provider: authorisation, PKCE, tokens, refresh, introspection, revocation, device flow, discovery | 3,857 | **design**, but Kanidm as an OAuth 2.0 client (454 lines within this row and the first) | Written new; Kanidm's part read for behaviour and pitfalls. The provider's decisions; its one `unsafe` not repeated; token formats re-cut (section 6) | `atomos_identity::provider` | M6.6, M6.12 |
| IDM server facade: the account a login authenticates, groups, policies, service accounts | 1,242 | **design**, but service accounts | The account the engine authenticates is read from the relational store; account policy on groups, strictest wins, becomes configuration with runtime assignments (Q-356, Q-486); machines are authenticated by the CA's certificates (Q-489) and automation by the management API's client credentials | `atomos_identity::policy` | M6.10, M6.13 |
| `webauthn-rs-core` and `-proto` 0.6.3 | 7,520 | **design** | Written new; `webauthn-rs`'s part read for behaviour and pitfalls. The ceremonies and attestation formats are intricate; their cryptography, in five files of 0.6.3, is `atomos-cryptography`'s from the start (section 5); EdDSA, which 0.6.3 cannot verify, is verified | `atomos-webauthn` | M6.7 |
| `webauthn-rs` 0.6.3, the safe API over the core | 2,335 | not taken | A wrapper of policy choices atomos makes in the engine | -- | -- |
| `webauthn-attestation-ca` 0.6.3 | 381 | **design** | The allow-list of authenticator models, held as configuration | `atomos_webauthn::attestation` | M6.7 |
| `sshkey-attest` 0.6.3: SSH keys made on a security key, with attestation | 352 | not taken | A person's SSH key is their personal key (Q-587), held as a public key; attestation of SSH keys is not in Q-346's scope | -- | -- |
| `compact_jwt` 0.6.0: JWS, JWE, JWK | 4,409 | not taken | JWS and JWK are a structure around OpenSSL's signatures, which §4 lets atomos write and Q-345's rule ("small, protocol-defined subsets are written in atomos; ... cryptography ... imported") puts in atomos: the signatures are OpenSSL's, the structure atomos's; JWE is not needed (section 6) | `atomos_cryptography::jose` | M6.7 |
| Wire types: `proto/src/oauth2.rs` | 791 | **design** | Rewritten from the RFCs as one leaf the provider and the Unix client both speak; the rest of `proto` (3,710) is Kanidm's v1 API | `atomos-oauth` | M6.12 |
| HTTP: the OAuth 2.0 and OpenID Connect endpoints | 1,445 | **design** | Kanidm's handlers are asynchronous `axum` handlers over its actors; atomos's are synchronous (§14) | `atomos-identityd` | M6.12 |
| Web pages: login, credential set-up and reset, device-code entry, re-authentication | 3,843 | **design** | The unavoidable login and passkey pages (Q-346), written new, accessible, with one script of atomos's own for the browser's WebAuthn call and no third-party script or style sheet (Kanidm ships Bootstrap and htmx) | `atomos_identityd::pages` | M6.6 |
| OAuth 2.0 consent page | (in the above) | not taken | Every client is registered by administrators, a rule by Q-356's criterion, so its consent is theirs; a consent page is not unavoidable | -- | -- |
| Unix client: the resolver's logic | 2,666 of 8,899 | **design** | Every interface around it is replaced (below); its states -- online, offline, a bounded cache refreshed in the background -- are what is learned | `atomos-identity-unix` | M6.14 |
| Unix client: NSS modules | 204 | not taken | systemd's user records over Varlink (`io.systemd.UserDatabase`), read by Debian's `nss-systemd`: no NSS module and no C ABI (section 4) | `atomos-identity-unix` | M6.14 |
| Unix client: PAM modules | 1,167 | not taken | atomos's own PAM step (M6.27) asks Identity, and offline the person's TPM-bound wrap; the PAM module is that step's | (M6.27) | M6.27 |
| Unix client: the tasks daemon (home directories) | in the 8,899 | not taken | A person's home is a ZFS dataset the login stack opens (M6.27) | -- | -- |
| Unix client: its SQLite cache | in the 8,899 | not taken | A file of atomos's own, sealed by `atomos-cryptography` and written whole; it holds records, never a password verifier (section 4) | `atomos-identity-unix` | M6.14 |
| Unix client: `kanidm-hsm-crypto` (the TPM) | 3,504 | not taken | The device's key is the CA's TPM-born key (Q-485); TPM calls are `atomos-tpm`'s (M18.4) | (M18.4) | M6.14 |
| Unix client: Kanidm's own authentication API for the desktop login | -- | not taken | The device authenticated by its certificate (RFC 8705) and a first-party login as the IETF OAuth working group's Internet-Draft "OAuth 2.0 for First-Party Applications" describes -- a draft, not a standard, its state checked when M6.14 starts, and M6.14's to replace if it does not progress -- never the password grant, which RFC 9700 forbids | `atomos-identity-unix`, `atomos-oauth` | M6.14 |
| Single sign-on from the desktop login into the browser | -- | (none in Kanidm) | New design | -- | M6.14 |
| Devices as directory objects | -- | (none in Kanidm) | Kanidm has no device class (research `identity-vs-active-directory.md` §2.2); the CA admits, Identity records (Q-485, Q-486) **Amended 2026-12-24 by [decision 0291](0291-one-device-identity-admitted-once-proven-at-every-contact.md)** (recorded 2026-12-30): an administrator's signed act admits a device, the admission register logs it ([decision 0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)), the CA issues only from a proof, and Identity shows the register | `atomos-identity`, the schema | M6.11 |
| Directory engine: entries, value sets, filters, schema as entries | 18,989 | not taken | DDS-011, DDS-012: a relational schema (section 8) | -- | M6.9 |
| Query server: transactions, create, modify, delete, recycle bin | 6,430 | not taken | PostgreSQL's transactions and `SERIALIZABLE` writes (the Access Standard); history is the ledger's, erasure by crypto-shredding (M6.21) | -- | M6.9 |
| Plugins: referential integrity, uniqueness, `memberof`, dynamic groups, SPN, GID numbers | 4,965 | not taken | Foreign keys and unique constraints; nested and dynamic groups not taken (Q4); a person's and a group's numeric id are the schema's (section 8) | -- | M6.10 |
| Access control profiles | 3,486 | not taken | Rights arise only in configuration (Q-356); administrators' rights are the fixed catalogue (Q-482); delegated operational roles are M6.17's | -- | M6.17 |
| Key objects: signing keys kept in the database | 730 | not taken | A service's private keys live in the vault, never in a database (Q-489) | -- | M6.7 |
| Schema and data migrations, domain levels | 33,237 | not taken | One schema by its own migrations (DDS); nothing older to migrate before 1.0 (decision 0082) | -- | M6.9 |
| SQLite backend and caches | 7,081 | not taken | Q-347 | -- | M6.9 |
| Replication | 4,481 | not taken | Q-347; CloudNativePG replicates | -- | M6.9 |
| LDAP and application passwords | 1,629 | not taken | Q-346 | -- | -- |
| RADIUS | 1,562 | not taken | RADIUS is EAP-TLS by certificate, without Identity (Q-348) | -- | -- |
| Kanidm's SCIM synchronisation and SCIM API | 5,801 | not taken | SCIM is a dialect of the one management API, fully by RFC 7643 and RFC 7644 (Q-354, Q-419) | -- | M6.18 |
| Kanidm's v1 REST API and its actors | 9,971 | not taken | Identity's kinds are served as the one management API's (Q-354, M9.17) | `atomos-identityd` | M6.19 |
| Client library and command line | 12,123 | not taken | `atomos login` and verbs generated from the OpenAPI description (M6.19) | -- | M6.19 |
| Kanidm as an OAuth 2.0 client of another provider | (454, above) | not taken | Not in Q-346's scope | -- | -- |
| Self-service: sign-up, identity verification, application links | 533 | not taken | People are invited (Q-483) | -- | -- |
| Pages: administration, profile, applications, sign-up, recovery | 1,664 | not taken | No web interface beyond login (Q-346); administrators work through the CLI with their key (Q-482); views are Grafana's | -- | -- |
| Kanidm's own password hashes and their imports (PBKDF2, crypt-MD5, SHA-crypt, NT hashes) | 1,347 | not taken | Argon2id alone, `atomos_cryptography::password`; nothing imported before 1.0 | -- | -- |
| Server frame: daemon, configuration file, TLS, administration socket | 5,352 | not taken | The plane's server, decided with M9.17 (section 3), and the container atomos builds (Q-377, M6.24) | `atomos-identityd` | M6.24 |
| Tools: `orca` load test, FreeIPA and LDAP migrations, mail sender, testers | 7,108 | not taken | Scale is measured by atomos's own load (M6.22); mail goes through the plane's relay (Q-514) | -- | M6.22 |
| Support libraries: actors, sketching (tracing), profiles, templating, users, file permissions | 1,743 | not taken | The journal through one function (§5d rule 27), the ledger for audit (M6.16) | -- | M6.16 |
| Test kit and macros | 6,476 | not taken | Tests are rewritten without the query server (M6.8) | -- | M6.8 |

The lines Identity's own code stands in for: **18,223** -- **10,703** of
Kanidm's and **7,520** of `webauthn-rs`'s, 9.7 % of the 187,109 counted
without tests.

### 3. The crates, laid out by Q-339

Five crates, by the workspace's existing pattern: protocol leaves that do
no input or output (`atomos-dhcp`'s codec and state machine,
`atomos-pgwire`), an engine with no input or output (`atomos-pooler`), and
programs (`atomos-node`, `atomos-scand`).

| Crate | Its sentence for §5's table | Kind | Licence | Origin |
|---|---|---|---|---|
| `atomos-webauthn` | WebAuthn as a relying party verifies it (Level 3): the registration and authentication ceremonies, the authenticator's data and its attestation statements read and judged, credential public keys in COSE, and the CBOR an authenticator writes, with no input or output | leaf | Apache-2.0 | written new |
| `atomos-oauth` | OAuth 2.0 and OpenID Connect as atomos speaks them: every request and response of a provider's endpoints read and written, the metadata of the provider and of its clients, and the checks the specifications ask of each -- PKCE, client assertions, redirect URIs -- with no input or output (DPoP proofs struck 2026-12-29, D-20261229-1822) | leaf | Apache-2.0 | written new |
| `atomos-identity` | atomos Identity's engine: people, groups, devices and their credentials as Identity holds them, a person's authentication step by step, the enrolment and reset of credentials, and every decision of the OAuth 2.0 and OpenID Connect provider, with no input or output | engine | Apache-2.0 | written new |
| `atomos-identityd` | The atomos Identity server: the engine served over HTTP -- the OpenID Connect and OAuth 2.0 endpoints, the login and passkey pages, and Identity's kinds of the management API -- its data in PostgreSQL, its keys from the vault and every change in the ledger | program (the container, Q-377) | Apache-2.0 | written new |
| `atomos-identity-unix` | atomos Identity's Unix client: Identity's people and groups served to the device's name service as systemd user records over Varlink, a person's password asked of Identity for the device's PAM step, the device's session with Identity for single sign-on, and a person's SSH keys for sshd | program (on each device) | Apache-2.0 | written new |

No file carries a `From` line, since nothing is adopted; each crate's
`ATTRIBUTION.md` names the part of Kanidm or `webauthn-rs` it studied
(section 1).

`atomos-cryptography` grows four modules rather than a crate (section 5):
no crate but it names an algorithm (§4).

```text
                         atomos-cryptography (over atomos-openssl)
             + jose, signature, certificate, one_time
              ^           ^              ^                     ^
              |           |              |                     |
      atomos-webauthn  atomos-oauth      |                     |
        (leaf)          (leaf)           |                     |
           ^   ^          ^   ^          |                     |
           |    \        /    |          |                     |
           |   atomos-identity (engine)  |                     |
           |          ^                  |                     |
           |          |                  |                     |
         atomos-identityd ---------------+       atomos-identity-unix
   (+ atomos-db, atomos-ledger,                 (+ atomos-varlink, atomos-https,
      atomos-brake, atomos-jinja,                  atomos-oauth, atomos-tpm,
      atomos-password-policy,                      atomos-syscall)
      the plane's HTTP server)
```

- **The direction is one way**: no leaf depends on the engine, the engine
  on no program, and the Unix client never on the engine -- a device holds
  no server code.
- **Synchronous, with threads** (§14): every crate. The engine is
  written without `async fn`; `atomos-identityd` serves on threads, each wait bounded,
  behind the ingress, which speaks TLS and HTTP/2 to the world (M6.15).
  The HTTP server it and the Management Server (M9.17) share is one
  choice for both, made with M9.17 under §14 and §4 -- a synchronous server
  of the protocol's small subset behind the ingress, or an exception to §14
  argued on its own; Identity takes the same.
- **Names:** `atomos-identityd` is a daemon as `atomos-scand` and
  `atomos-settingsd` are; `atomos-identity-unix` is named, as
  `atomos-polkit-agent` is, for whose and what it is: the decisions' "Unix
  client", with "client" left out since every program that asks Identity
  is one.
- **Modules** follow §5d: `read` for every parser, one `Error` per module
  made with `thiserror`, British identifiers (Kanidm already writes
  "authorise"; the names OAuth fixes -- `authorization_endpoint`,
  `client_id` -- go on `ci/foreign-words.tsv` with the RFC that fixes
  them), modules `pub` in the leaves, whose modules are their vocabulary
  (§5d rule 11).
- **Fuzz targets**, one for every parser and state machine, named for their
  format as the workspace names them (`read_dbus_match_rule`,
  `drive_dhcp4_client`):
  - `atomos-webauthn`: `read_webauthn_attestation_object`,
    `read_webauthn_authenticator_data`, `read_webauthn_client_data`,
    `read_webauthn_cose_key`, `read_webauthn_cbor`,
    `read_webauthn_tpm_attestation` (`certInfo` and `pubArea`),
    `read_webauthn_certificate_extensions`;
  - `atomos-oauth`: `read_oauth_authorization_request`,
    `read_oauth_pushed_request`, `read_oauth_token_request`,
    `read_oauth_device_request`, `read_oauth_introspection_request`,
    `read_oauth_revocation_request`, `read_oauth_client_metadata`,
    `read_oauth_client_assertion`, `read_oidc_logout_token` (a reader of
    DPoP proofs struck 2026-12-29, D-20261229-1822);
  - `atomos_cryptography::jose`: `read_jose_jws`, `read_jose_jwk_set`;
  - `atomos-identity`: `drive_identity_authentication`,
    `drive_identity_enrolment`;
  - `atomos-identityd`: `read_identity_form` (the pages' form bodies and
    cookies);
  - `atomos-identity-unix`: `read_userdb_query`.
  X.509 is parsed by OpenSSL. A person's SSH key is Ed25519, as §4's
  standing exception for SSH and Q-587's personal key make every SSH key
  atomos holds, and is read by the reader administrators' keys already have
  (`read_administrator_key`); a key of another type is refused with the
  reason.

### 4. The Unix client without an NSS module, and without a password cache

- **Names.** systemd's user and group records are served by any program
  that answers `io.systemd.UserDatabase` on a socket in
  `/run/systemd/userdb/`; a client contacts every socket there, or
  `systemd-userdbd`'s multiplexer where it runs, and `nss-systemd`, which
  every image carries, answers `getpwnam(3)` and the other lookups from
  them. So Identity's people and groups become Unix accounts through
  `atomos-varlink` alone, with no NSS module, no C ABI and no new `unsafe`.
  `userdbctl` is the reference client its tests ask.
- **Passwords.** A record names no password hash, and the Unix client
  keeps no verifier: online, atomos's PAM step asks Identity through it;
  offline, the person's TPM-bound wrap is the verifier (M6.27; the storage
  design: a separate offline cache would be a verifier root could guess
  against). Its sealed cache holds records alone -- names, numeric ids,
  groups, SSH keys -- bounded in size and age.
- **The PAM step** is a PAM module and so a C ABI. Linux-PAM's application
  binding already lives in `atomos-syscall` under PAM-1 to PAM-5 (DQ-12);
  whether the module's side joins it there, or the step runs without a
  module of atomos's own (`pam_exec` starting a program that asks the Unix
  client), is M6.27's to argue under §3, not this record's.

### 5. Its cryptography on OpenSSL

Every `crypto-glue` module Kanidm and `webauthn-rs` use maps to
`atomos-cryptography`, built on `atomos-openssl`; nothing of RustCrypto,
`rustls`, `aws-lc-rs` or `rand` comes in.

| `crypto-glue` modules and direct uses | In atomos |
|---|---|
| `s256`, `s384`, `s512`, `sha1` | `digest` |
| `hmac_s256`, `hmac_s512`, `hmac_s1` | `mac`; HMAC-SHA-1 only inside `one_time` (Q2) |
| `ecdsa_p256`, `ecdsa_p384`, `ecdsa_p521`, `rsa`, `traits`, `ec`, `pkcs8`, `spki`, `pkeyb64` | `key`'s `PublicKey::verifies` (built, identitycrypto1): the one verification of a signature another party made, judged by the purpose its caller names -- a token's (`SignedTokens`) by a scheme of the closed list of the policy's `SignatureScheme`, each a row: ECDSA P-384, and P-256 only where EX-3 grants it (a key inside a TPM; an ACME account key, decision 0385); a document's (`ForeignSignatures`) by the wide list; an authenticator's COSE key, a client's JWK for RFC 7523, Ed25519 and the exceptions of Q2 are identitycrypto2's rows; signing stays `signature`'s and the key's own (the composite) |
| `x509`, `x509b64`, `oiddb`, `profile`, `der`, `x509_verify_signature`, `x509_digest_public_key_sha256`, `uuid_to_serial` | **new** `certificate`: a chain verified to roots the caller names (attestation; RFC 8705's client certificates) and the extensions WebAuthn reads (the AAGUID, a TPM's subject alternative names) |
| JWS and JWK (`compact_jwt`) | **new** `jose`: JWS compact serialisation (RFC 7515), JWK and JWK Sets (RFC 7517), RFC 7638 thumbprints |
| `aes128`, `aes256`, `aes256gcm`, `aes128gcm`, `aes128kw`, `aes256kw`, `aes256cbc`, `block_padding`, `kbkdf`, `hkdf_s256`, `ecdh_p256` | `seal` and `derive`, only where needed: a TOTP seed is sealed (decision 0230's `one_time_passwords`). The rest served JWE, Kanidm's encrypted session tokens and its key objects, none taken |
| `argon2`, `pbkdf2`, `md4`, `md-5`, `sha-crypt` | `password`: Argon2id alone |
| `rand`, `rand_chacha` | `random` |
| `zeroize`, `hex` | `secret`'s wiped types; `hex` as §5d rule 28 already takes it |
| TOTP (RFC 6238) and HOTP (RFC 4226) | **new** `one_time` |
| base64url | `base64`'s URL alphabet without padding (RFC 4648 §5), built before M6.7 and used by `jose` |
| `tls` (`rustls`) | `tls`; whether `atomos-identityd` itself speaks TLS behind the ingress is M6.15's and M6.24's placement |

`atomos-openssl`'s subset must carry
what these need: ECDSA P-256, P-384 and P-521 verification, Ed25519
verification, ECDSA P-256 signatures (ES256 for a client held to FAPI
2.0, Q2), RSA PKCS#1 v1.5 signatures (RS256, Q2; no PS256), HMAC-SHA-1
for HOTP alone, and X.509 chain verification.

*Amended 2026-12-27* (identitycrypto1, roadmap M6.7 part 1 of 4): the map
as built. `jose` is atomos's one JWS and JWK, seeded from atomos-acme's,
which moved onto it (coretech-r3's rulings 5 and 6): both serialisations,
the flattened one ACME speaks; its algorithms a closed enum of the
policy's -- ES384, ES256 for a key inside a TPM (EX-3), HS256 for ACME's
External Account Binding -- and a `Signer` for a key held elsewhere. The
row "new `signature`" is not a module of that name: `signature` had
become the composite every signature of atomos's is (cryptosig) before
this part, and `key`'s `PublicKey::verifies` already verified a signature
someone else made (the policy's `ForeignSignatures`, D-20261224-1413-3).
A token's signature goes through it too -- one path, two scopes: the
caller names the purpose, and `SignedTokens`, the tokens and proofs
atomos's own services accept, is a protocol atomos chooses, so a closed
list, each scheme a value of the policy's `SignatureScheme` and a row of
its own; a token is never judged by the wide list of documents.
identitycrypto2 adds the schemes Q2 grants as variants and rows there. `one_time` and `certificate`'s
extensions are as the table says; base64url was built before this part.
HMAC-SHA-512 is `one_time`'s alone, through `mac`'s one HMAC. This part
was written from the RFCs; Kanidm 1.12.4 was read for its behaviour
alone, none of it taken (Q1) -- its TOTP (`server/lib/src/credential/
totp.rs`), its enrolment (`idm/credupdatesession.rs`) and its release
notes' security advisories. What it taught: Kanidm takes a code of the
present step or the one before it, compared as integers, and keeps no
record of a step taken, so a code it took is taken again within its
window -- `one_time` compares in constant time and takes a step only
after the last one its caller took; Kanidm's step before the present is
`counter - 1` on an unsigned count, which a clock at 1970 underflows --
`one_time` bounds its window by saturating arithmetic; Google
Authenticator and Authy ignore the algorithm an enrolment names and
compute HMAC-SHA-1, which Kanidm meets by trying SHA-1 on a first code
that fails and asking the person to accept it -- the question this part
leaves to 15.8 Q2 (identitycrypto2) and the enrolment
(identitycrypto3); and its advisory of a client secret compared in
variable time -- every MAC and code here is compared by
`secret::equal`. No file of `webauthn-rs` or `compact_jwt` was read for
it.

### 6. The protocol baseline

- **The floor is RFC 9700**, the OAuth 2.0 Security Best Current
  Practice, for every client: the authorisation code flow with PKCE
  (`S256`), exact redirect URIs, no implicit and no password grant, the
  issuer in every authorisation response (RFC 9207), a public client's
  refresh tokens sender-constrained or rotated. Kanidm's per-client
  switches that weaken it -- PKCE disabled, RS256 as "legacy cryptography"
  -- are not taken; RS256 itself is Q2's.
- **What M6.12 adds, and Kanidm lacks:** pushed authorisation requests
  (RFC 9126), `private_key_jwt` (RFC 7523, OpenID Connect
  Core §9), mutual-TLS client authentication and certificate-bound tokens
  (RFC 8705), RP-initiated and back-channel logout (OpenID Connect
  RP-Initiated Logout 1.0, Back-Channel Logout 1.0). **Amended
  2026-12-29** (D-20261229-1822; the coordinator's answers recorded 18:54): DPoP
  (RFC 9449) is struck from this list. It came for a key held in a
  browser, the password manager's web app for phones, which is not built,
  and no client of atomos needs it: a machine binds its tokens by its
  certificate (RFC 8705), and a client held to FAPI 2.0's profile is
  sender-constrained by mutual TLS. A public client without a certificate
  has its refresh tokens rotated, as RFC 9700's floor allows.
- **FAPI 2.0's Security Profile is a profile per client**, not of the
  server as a whole: a confidential client registered to it is held to it
  -- `private_key_jwt` or mutual TLS, pushed requests, sender-constrained
  tokens -- while a public client such as `kubectl` follows RFC 9700 with
  PKCE. Such a client's tokens are signed with ES256, entered per client
  as an acknowledgement as RS256 is (Q2), since the profile names PS256,
  ES256 and EdDSA and not ES384; PS256 is not offered.
- **Tokens:**
  - Access tokens are JWTs by RFC 9068, so that a resource server -- the
    forward authentication of M6.15, vmauth's check of M5.100 -- verifies
    them without asking. The client holding one reads it too (RFC 9068
    §6), so it carries the audience, the scopes, the times, a subject
    identifier pairwise per client (OpenID Connect Core §8.1) and the
    person's roles for that audience alone -- what the resource server
    decides by (M5.95, M5.100), and no other personal data; the roles a
    person holds elsewhere are not disclosed.
  - ID tokens are JWS.
  - Refresh tokens and sessions are 256 random bits whose SHA-256 alone is
    stored (decision 0230's `sessions`).
  - Nothing is encrypted as JWE.
- **Behind the ingress.** Mutual-TLS client authentication (RFC 8705)
  needs the client's certificate where the token is issued. So the
  provider publishes its
  mutual-TLS endpoints under a host name of their own
  (`mtls_endpoint_aliases`, RFC 8705 §5) that the ingress passes through
  by SNI without terminating TLS, and `atomos-identityd` terminates that
  TLS itself, with `atomos-cryptography`'s TLS server; every other
  endpoint is terminated at the ingress. M6.15's header stripping stays
  whole. This is M6.15's and M6.24's to build. **Amended 2026-12-29**
  (D-20261229-1822): with DPoP struck, no proof names the URL the client
  called, and nothing checks one against the external URL.
- **Signing keys** come from the vault and rotate with it (Q-489), the JWK
  Set naming the current and the next.
- **Oracles at stage 3:** the OpenID Foundation's conformance suite (the
  OpenID Provider's basic and configuration profiles; FAPI 2.0's security
  profile for a client registered to it) against `atomos-identityd` in its
  container, the suite's clients registered as any client is: RS256 for
  the basic profile, ES256 for the FAPI profile, each by its
  acknowledgement (Q2); the FIDO Alliance's server conformance tests against its
  WebAuthn endpoints; and the relying parties themselves -- Grafana and the
  k3s API server, whose Go verifiers share no code with OpenSSL. At every
  gate: the WebAuthn Level 3 test vectors and the RFCs' examples.

### 7. Upstream

- **Nothing follows an upstream file.** `atomos-webauthn` is not adopted
  code: it has no row in `ci/adopted.tsv` and no `adopted.py watch`, and
  no crate of Identity's follows Kanidm or `webauthn-rs`.
- **Their security advisories are read** (Q3, as decided): the advisories
  of Kanidm and of `webauthn-rs` are read against Identity's own logic,
  each answered within the vulnerability scan's deadlines. The mechanism is
  a feed in the scan's extension (M4.82, which took in M4.4); until it is built, the reading has
  no mechanism in the repository.

### 8. The schema beyond the worked example

Decision 0230's worked example illustrates the standard; "attributes beyond
what illustrates the standard are Identity's own design (M6.5--M6.11)". The
cut adds to it, each by the Design Standard:

- a person's and a group's numeric id for their Unix records, unique, from
  a range systemd's user records and the images' system accounts leave
  free (M6.10, M6.14);
- a person's SSH public keys (Q-587) and mail address (Q-483's
  invitations);
- an external person's sponsor and end date (Q-587, M6.25);
- the OAuth 2.0 clients as configuration delivers them, the authorisation
  codes, the pushed requests, the device codes and the refresh tokens --
  ephemeral tables of their class;
- a passkey's AAGUID, its attestation format and the backup flags WebAuthn
  Level 3 reports, so that the configuration's allow-list of authenticator
  models can be held;
- the policies' runtime assignments (Q-486).

### 9. What each part costs to reach the standard

| Work | What the standard asks of it | Days | Row |
|---|---|---:|---|
| `atomos-webauthn`, written new | written new against WebAuthn Level 3 and CTAP on `atomos-cryptography`, `webauthn-rs-core` and `-proto` read for behaviour and pitfalls; a CBOR reader of its own; EdDSA verified; no WebAssembly bindings and no `android-safetynet` (withdrawn by Google); errors and names by §5d; seven fuzz targets; the Level 3 test vectors | 7 | M6.7 |
| `atomos-cryptography`: `jose`, `signature` (Ed25519 and RSA included), `certificate`, `one_time`, base64url, and their policy rows | written new over `atomos-openssl`, each against its RFC's vectors | 5 | M6.7 |
| `atomos-oauth` | written new from the RFCs; Kanidm's `proto/src/oauth2.rs` a checklist; ten fuzz targets | 5 | M6.12 |
| `atomos-identity`, the engine, written new | written new from the standards against a store of the relational schema, the 10,703 lines of Kanidm's logic read for behaviour and pitfalls (LDAP, RADIUS, application passwords, backup codes, service accounts, the separate Unix password and the OAuth 2.0 client not written); synchronous; logging through the journal's one function and the ledger's events; tests written without a query server | 12 | M6.6 |
| `atomos-identityd`: its frame, the pages | written new; the pages to WCAG 2.2 AA, in English (Q-475), one script of its own | 5 | M6.6 |
| `atomos-identityd`: the protocol endpoints | written new, synchronous | 3 | M6.12 |
| The relational schema and its store | the worked example and section 8 | 10 | M6.9 |
| `atomos-identity-unix` | written new: user records over Varlink, the PAM step's online answer, the sealed cache of records, the first-party login, SSH keys | 6 | M6.14 |
| 100 % coverage, mutation testing, fault injection | as planned, over the WebAuthn crate too, which M6.8 did not count | 20 | M6.8 |

The table's days are the estimates of adopting the two crates; writing
them new adds about 6 days beyond them (identitycut's (b)); where they fall is the rewritten identity
briefs' (47-identitycrypto1 to -3, 47-identitycoverage1 to -3 and
47-identityowner; archreview-r19 R19-15), not a split of this table's.

Not costed here, as other rows carry them: the plane's HTTP server (M9.17),
`atomos-db` (M5.29), `atomos-openssl` (the openssladopt block), the PAM step
(M6.27).

### 10. Tests, by requirement

Each test traces to a decision above and names its technique and oracle:

- **`atomos-webauthn`:** WebAuthn Level 3's test vectors (specification);
  registrations and assertions recorded by atomos from real
  authenticators and the FIDO Alliance's conformance tools, with the
  verdicts WebAuthn Level 3 gives them, as fixtures (recorded oracle, no
  RustCrypto in any build), the cases `webauthn-rs`'s own tests cover read
  as a list of cases, no file of theirs copied; a byte changed
  anywhere in a signed region refuses the ceremony (property); every
  attestation format's breakers (partition by format and defect); the
  CBOR reader against what authenticators write, its strictness about
  ordering decided by those recordings before it is fixed (boundary,
  fuzz).
- **`atomos-oauth`:** each RFC's examples read and written back unchanged
  (specification, round trip); every refusal RFC 9700 asks -- a missing or
  wrong PKCE verifier, a redirect URI that differs by one character, a
  reused code (partition, boundary); the DPoP proof's refusals are struck
  with DPoP (2026-12-29, D-20261229-1822).
- **`jose` and `one_time`:** RFC 7520's, RFC 7638's, RFC 4226's and RFC
  6238's vectors (specification); at stage 3 the relying parties' Go
  verifiers (differential).
- **`atomos-identity`:** the authentication state machine walked in every
  sequence of mechanisms its policies allow and refuse (state transition,
  model-based); no path ends in success without every factor the policy
  asks (property); offering the same credentials in another order gives the
  same verdict (metamorphic).
- **`atomos-identityd`:** the conformance suites of section 6 (stage 3);
  every page with a keyboard alone and through a screen reader's tree
  (accessibility).
- **`atomos-identity-unix`:** `userdbctl` and `getent` through
  `nss-systemd` see what Identity holds (reference client, a QEMU claim
  with breakers); the cache never holds more than its bound and never
  answers past its age (property); Identity unreachable mid-login leaves
  the PAM step to the offline wrap and never succeeds without a verifier
  (fault injection).

## Consequences

- **Nothing is built by this record.** Roadmap M6.5 is the map; the rows
  that build follow it.
- **The rows it would change, proposed to the coordinator** (+19.5 days,
  and about 6 more since Q1 is answered (b), section 9):
  - M6.6, 13 to 17 days: "the core" is the identity logic of section 2 in
    `atomos-identity`, with `atomos-identityd`'s frame and pages; "the
    `atomos-service` frame" names a crate no decision defines -- the frame
    is the plane's server, chosen with M9.17.
  - M6.7, 6 to 12 days: `atomos-crypto` reads `atomos-cryptography`
    (decision 0074). The "spike first on a facade for webauthn-rs" is
    answered by measurement 0192: `webauthn-rs-core`'s own `crypto.rs` is
    the facade, and `atomos-webauthn`, written new, is on
    `atomos-cryptography` from the start. The 6 days assumed
    `webauthn-rs` could be used as published.
  - M6.8, 18 to 20 days: the WebAuthn crate's lines more under coverage.
  - M6.9, 8 to 10 days: "the backend moved from SQLite, replication
    removed" reads "the relational schema of decision 0230's worked example
    and section 8; Kanidm's backend and replication not taken". One writer
    by an advisory lock (Q-347) stays: the ledger's sequencer needs it
    (DDS-806), no longer Kanidm's engine.
  - M6.12, 8 to 12 days: the six features were planned on Kanidm's
    message types and handlers; without them `atomos-oauth` (5) and the
    synchronous endpoints (3) come on top, less about 4 days of message
    work the 8 already held.
  - M6.14, 4.5 to 6 days: user records over Varlink, the PAM step's online
    answer and the first-party login (sections 2 and 4).
  - The roadmap's "Dropped or changed": Kanidm's entry store, its NSS and
    PAM modules, its SQLite cache on devices, `compact_jwt` and JWE.
- **Conflicts found, for the coordinator:**
  - Q-347 promises that "a site cut off from the primary logs in from its
    read replica", while decision 0230's `sessions` table writes a row at
    every login, which a read replica refuses. How a cut-off site's login
    makes its session is M6.9's to design.
  - M6.27's "atomos's own PAM step" is a PAM module, whose C ABI §3 does
    not yet place (section 4).
  - Q-475's "no cryptographic exception" for Grafana's login should hold
    if Grafana verifies ES384, which its verifier's library (go-jose)
    supports; M6.15's test will check it, and whether Grafana checks the ID
    token's signature at all. The RS256 that OpenID Connect requires of a
    provider is Q2's.
- **Dependencies on rows not built:** `atomos-db` (M5.29), `atomos-ledger`
  (M18.6), `atomos-tpm` (M18.4), the management API (M9.17, M9.18), the
  PAM step (M6.27), `atomos-password-policy` (the passwordpolicy block),
  `atomos-openssl` (the openssladopt block).

## The answers

- **Q1 (b), the owner (voice, ~21:43):** atomos Identity is Apache-2.0 like
  all of atomos. Nothing of Kanidm's or `webauthn-rs`'s code is taken:
  Identity is written new from the standards (WebAuthn Level 3, CTAP,
  OAuth 2.1, OpenID Connect, SCIM) with a design of atomos's own. Kanidm is
  studied for its behaviour, its pitfalls and its advisories, never copied
  or translated file by file. `webauthn-rs` as an ordinary MPL-2.0
  dependency is no way around this: atomos writes its own code on
  `atomos-cryptography`. About 6 days more (section 9).
- **Q2, the owner (voice, ~21:44):** a web application that can only
  verify RS256 gets it one by one, entered as an ordinary acknowledgement:
  the same mechanism, reason and lapse as any other, with no switch of its
  own. Everyone else gets the modern signature alone (ES384). The
  coordinator's details: an RSA key of at least 3,072 bits (the draft's
  4,096, in the vault, meets it); the algorithm named in the finding;
  never `none`, and never chosen by the application at run time. A client
  held to FAPI 2.0's Security Profile (section 6), whose algorithms are
  PS256, ES256 and EdDSA and not ES384, gets ES256 per client through the
  same acknowledgement, the algorithm named in the finding; PS256 is not
  offered, since one algorithm the profile allows is enough and RSA is
  not brought in anew (the coordinator, 2026-12-24 10:45; carried by
  M6.12).
- **Verifying what others sign** (the coordinator's reading of 21:44,
  2026-12-23 00:04): TOTP's HMAC-SHA-1 (RFC 6238, which the authenticator
  apps people have compute) and an authenticator's ES256, EdDSA or RS256
  (WebAuthn) are verification that the protocol dictates, of what others
  sign or compute, nothing atomos signs. They are named in decision 0074's
  standing exception EX-5 (a protocol whose peer dictates), verification
  only and without a switch; no signing by atomos is widened. Both rest on
  the owner's decision that passkeys and, alternatively, one-time codes
  from a phone app are atomos Identity's second factor, nowhere else in
  atomos (Nick, 2026-12-23 07:33).
- **Q3, the coordinator as recommended:** section 7.
- **Q4, the coordinator as recommended:** no nested and no dynamic groups.
  A group whose members a rule selects is a rule, which Q-356 puts in
  configuration -- a role's selector there, not a group at run time -- and
  nested groups make who holds a right a walk through a graph that access
  reviews (M6.17) must then repeat.

## Alternatives

- **Q1 (a), a boundary of MPL-2.0 crates** (`atomos-webauthn` and
  `atomos-identity` adopted under MPL-2.0 beside an Apache-2.0 atomos):
  refused (the owner, 21:43). MPL-2.0 files stay MPL-2.0 however much they
  change, and Identity is Apache-2.0.
- **Kanidm whole, its backend moved to PostgreSQL as an entry store**
  (M6.9 as worded): refused by DDS-011 and DDS-012, and 166,712 lines to
  bring to 100 % coverage where about 18,000 do the work.
- **Kanidm 1.9.4 and `webauthn-rs` 0.5**, the last that name OpenSSL (1.9.4
  beside `crypto-glue` and `rustls` already): a year of upstream's fixes to
  the logic traded for code `atomos-cryptography` replaces anyway (§4).
- **Kanidm's NSS module**, through a further `unsafe` exception: needless,
  since `nss-systemd` and Varlink do the same with none (section 4).
- **`compact_jwt` adopted**: 4,409 lines for JWS and JWK, which are a few
  hundred around OpenSSL's signatures, with JWE, which is not needed.
- **`ciborium` as the CBOR reader**: a general CBOR library and a new
  dependency, for the definite-length subset authenticators write.
- **A differential test against the published `webauthn-rs-core`**: it
  would bring RustCrypto into the test build, which Q-363 and the
  cryptography check refuse; fixtures recorded from real authenticators
  give the same oracle without it.
