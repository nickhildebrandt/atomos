# 0261 -- `atomos-openssl`: rust-openssl adopted, the one boundary to OpenSSL, and `atomos-cryptography` its only dependent

**Date:** 2026-12-22 · **Status:** amended; accepted (the owner's, by voice,
2026-12-22 ~05:20: rust-openssl is taken into the repository, in place of
an `unsafe` exception for ML-KEM alone and of a pull request upstream; its
shape the coordinator's; **granted** by the owner, by voice, on the
evening of 2026-12-22, relayed by the coordinator at 20:34, with
requirements beyond it -- "The grant" below) · **Paragraphs:** §3, §4, §5, §7, §11, §15 ·
**Amends:** [0040](0040-openssl-everywhere.md) (the `openssl` crate),
[0074](0074-the-cryptography-crate.md) (the checker's handshake, and who
may link OpenSSL), roadmap M4.17 · **Exception:** OS (CONTRIBUTING §3,
§15.1) · **Amended by:** the coordinator's ruling of 2026-12-23 15:51,
D-20261223-1551: the end of a TLS stream, with the ruling of 22:42 (atomos's
own endpoints strict, the closure after a complete message); and archreview-r32 R32-7 and
r35 R35-5: the two fences as rules of `atomos-conformance`, the group a
key was agreed in read through OpenSSL -- see the two amendments at the
end; the owner's rule of 2026-12-22 for C libraries,
[below, 2026-12-24](#amended-2026-12-24-one-generator-for-every-c-librarys-binding)
(the generator in Rust, `cargo xtask binding`, for every C library's
binding); the coordinator's ruling of 2026-12-25 on the reactor's review:
TLS 1.3 tickets for the servers of the edge; and the coordinator's ruling
of 2026-12-26 on train M's finding: the tickets taken out again -- see the
two amendments after it; block tlscontext, 2026-12-26 (adoptedoptimise, the
owner's rule of 2026-12-26 12:00): a context starts from no store and takes
no compressed certificate, and the machine's roots are looked up by their
hashed names -- see [its
amendment](#amendment-2026-12-26-block-tlscontext-what-a-context-starts-from);
the owner's ruling
D-20261224-1413-3, carried by block trustedlistport: a fourth class of the
binding's algorithms,
`Verified` -- see [its
amendment](#amendment-2026-12-28-block-trustedlistport-what-is-verified-and-never-made);
the coordinator's ruling of 2026-12-28 on the review of block devicetlsleaf: a
device's certificate verified in place of OpenSSL's verification of a chain
-- item 10 of the decision; the coordinator's ruling of 2026-12-28 on
block tpmkeys' review, carried by block oaepbinding: RSA-OAEP for a TPM
credential's seed -- see [its
amendment](#amendment-2026-12-30-block-oaepbinding-rsa-oaep-for-a-tpm-credentials-seed);
[0422](0422-one-standard-for-binding-a-c-library.md) (2026-12-29: one
standard for binding a C library); block opensslfloor (2026-12-26, the
owner's rule of that day on adopted code): the floor at OpenSSL 3.5.10
with the fixes atomos's calls need, the release package's libssl held to
it, and a cipher context that takes no associated data after its data --
see [its
amendment](#amendment-2026-12-26-block-opensslfloor-the-floor-at-the-release-atomoss-calls-need-and-associated-data-before-the-data);
the coordinator's ruling of 2026-12-29 16:17 on norms-r1 (D1): the
closure's departure from RFC 9846 section 6.1 named, the cut kept, and
the proof no longer citing the clause as support -- see [the
amendment of
2026-12-30](#amendment-2026-12-30-block-normeditions2-the-edition-of-rfc-9846-and-where-the-closure-departs-from-it);
and block pinnedleaf, 2026-12-30: `tls::Pinned` judged by the same
callback, a refusal by the key told as `certificate_unknown`, and the
peer's certificates bounded -- item 10's amendment;
and the coordinator's ruling of 2026-12-25 on roadmap M4.158: a digest
fed in parts, and RSA verified over a digest -- see [its
amendment](#amendment-2026-12-25-block-openpgpstream-a-digest-fed-in-parts-and-rsa-verified-over-a-digest);
and block forwardingkey (2026-12-31, 07-edgekeys items 2 to 2b, roadmap
M5.290): the forwarding key object's provider in `raw/forwarding/` -- see
[its
amendment](#amendment-2026-12-31-block-forwardingkey-a-key-whose-signature-its-holder-makes)

> **Amended 2026-12-29** by
> [decision 0422](0422-one-standard-for-binding-a-c-library.md) (the
> owner's D-20261227-1953-5; block bindingstandard, roadmap M0.620). The
> amendment of 2026-12-24 below, "one generator for every C library's
> binding", is now section 3 of decision 0422, and the generator's form is
> every binding's: `--use-core` and `--generate-cstr` beside the options
> named below, a Rust `enum` refused, `va_list` as `core::ffi::VaList`,
> a list line's `safe`, `newtype` and `fallback` words, and
> `handles.list`, from which the generator writes `raw/handles.rs`. This
> crate keeps its place as OpenSSL's binding, `atomos-cryptography` its one
> dependent, and is a row of the table of binding crates
> (`atomos_conformance::bindings`), which the `unsafe` stage and the
> sanitizers stage read. Its QUIC callbacks contain their panics through
> `atomos_foreign::contain`, the one way every binding's callbacks do; its
> hand-written `raw/header_macros.rs` is held to OpenSSL's headers by the
> header probe (0422 section 7.2), its first rows. What 0422 asks beyond --
> `raw/foreign.rs` replaced by generated handles, the headers of atomos's
> own build from the sysroot (04-bindingsysroot) -- is
> 03-opensslstandard's (its study addendum).

## Context

Every cryptographic operation of atomos is Debian's OpenSSL
([0040](0040-openssl-everywhere.md), Q-204), reached through the
`openssl` crate (rust-openssl 0.10) and its `openssl-sys`. Three things
made that boundary wrong for the standard atomos holds itself to:

- **What the vault's recipients need was not there.** The cryptography
  standard's HPKE suite, ML-KEM-1024 with P-384 (roadmap M4.18), needs
  OpenSSL 3.5's `EVP_PKEY_encapsulate` and `EVP_PKEY_decapsulate`;
  rust-openssl has no safe binding of either, and its ML-KEM work has
  waited for review since June 2026. The alternatives were an `unsafe`
  exception in `atomos-cryptography` for two functions, a reviewed
  `[patch]` (roadmap M4.17, which decision 0149 had already ruled out for
  forks), or waiting.
- **The binding is security code nobody here held.** rust-openssl is
  about 1,240 `unsafe` sites and openssl-sys about 9,100 lines of
  declarations, written for every OpenSSL since 1.0.1, LibreSSL, BoringSSL
  and AWS-LC; its own advisories (a short signing buffer written past its
  end, fixed after 0.10.83) were in code every one of atomos's signatures
  went through. CONTRIBUTING §3 holds atomos's `unsafe` to named modules
  with named preconditions, and none of that applied there.
- **Eight crates linked OpenSSL directly.** Decision 0074 made
  `atomos-cryptography` the one place that chooses cryptography, but left
  the engine, the vault, the test daemon, the modules, the OCI client, the
  keyring's tests and the command's tests on rows of
  `ci/cryptography-dependents.tsv`, each naming OpenSSL's types and
  choosing digests and paddings itself.

## Decision

**`atomos-openssl` is rust-openssl adopted: the one crate whose code calls
OpenSSL, and `atomos-cryptography` is the only crate allowed to depend on
it.** Every other crate asks `atomos-cryptography`, whose API chooses the
algorithm, the digest and the padding and hands no OpenSSL type on.

1. **The binding, generated once and checked in.** `src/raw/ffi.rs` is
   bindgen's output against Debian 13's OpenSSL 3.5 headers
   (`libssl-dev` 3.5.10), for an explicit list of symbols
   (`crates/atomos-openssl/bindings.list`, 544 symbols at acceptance, 560
   since ML-DSA-87's signing and P-384's points were added, 570 since
   2026-12-23's ten for Network Time Security (item 9): what the safe
   layer calls and the types their declarations name) and nothing else, with the
   bindgen version, the `libssl-dev` version and the command line in its
   header; what made it again byte for byte was `generate/generate.sh`
   beside it until 2026-12-24, and is now `cargo xtask binding` (below):
   bindgen, then fixed changes: a `///` per item naming its C
   declaration and header, the layout assertions' lint, parameter names,
   the `SAFETY:` comments. The `deps` stage holds that
   claim (the coordinator, 2026-12-22): bindgen-cli 0.73.2 is a row of
   `ci/tools.tsv`, which `cargo xtask setup` installs with
   `cargo install --locked`, and where a change touches `generate/`,
   `bindings.list`, `bindings.h` or `ffi.rs`, or the `libssl-dev` installed
   is not the one the file names, the stage's job `deps/binding`
   (`atomos-ci`'s `binding`, the driver's own, as CONTRIBUTING's "new checks
   are written only in Rust" asks) runs the
   generator into a scratch path and compares the two byte for byte -- a
   file edited by hand, or one older than its inputs, fails it. A symbol
   is added by the generator, never by hand. No build script, no detection of other versions:
   OpenSSL 3.5 or newer only, refused otherwise -- by the dynamic loader,
   which refuses a program whose binding needs a symbol of version
   `OPENSSL_3.5.0` against an older library, and by the crate's
   initialisation, which checks `OpenSSL_version_num`. The C macros the
   binding cannot express are written from OpenSSL's own headers; nothing
   of `openssl-sys` (MIT) is taken.
2. **The safe layer, trimmed.** rust-openssl 0.10.83's modules, with every
   branch for another library or an older OpenSSL removed and every
   function no crate of atomos calls removed; the public paths stay
   rust-openssl's (`atomos_openssl::x509::X509`), so that the code above it
   reads as it did. `openssl-macros`, `cfg-if` and `once_cell` are gone
   with it, and `foreign-types`' two traits are `raw::foreign`. Upstream's
   fix for the short signing buffer (9c5f077) is taken over. Left out
   whole, as nothing of atomos reaches them: `aes`, `cms`, `conf`, `dsa`,
   `ecdsa`, `encrypt`, `envelope`, `fips`, `lib_ctx`, `md_ctx`, `ocsp`,
   `pkcs12`, `pkcs7`, `provider`, `srtp` and the build script. What stays
   is about 16,500 lines beside the 2,300 generated ones, with about 550
   `unsafe` blocks, functions and implementations, where rust-openssl had
   1,240 `unsafe` sites.
3. **ML-KEM.** `PkeyCtxRef::{encapsulate, decapsulate}` over
   `EVP_PKEY_encapsulate` and `EVP_PKEY_decapsulate`, their two output
   buffers taken as a pair so that no call hands OpenSSL one buffer and a
   null; held to draft-ietf-hpke-pq-05's appendix A.3 known answer.
   `atomos-cryptography` offers ML-KEM-1024's encapsulation and
   decapsulation (`kem`) for the vault's HPKE (roadmap M4.18), with no
   exception beyond this one.
4. **One `unsafe` module, exception OS.** The crate root says
   `#![deny(unsafe_code)]`; `src/raw/mod.rs` lifts it once, and every
   `unsafe` of the crate is under it, each block after a `// SAFETY:`
   comment naming the preconditions OS-1 to OS-11 defined in
   `raw/mod.rs`, and every line of it run by the crate's tests (the
   coverage stage holds the files whole).
   The `unsafe` stage holds the path, as it holds atomos-syscall's.
5. **`atomos-cryptography` the only dependent, and a misuse-resistant
   API.** Each kind of key signs with its one scheme (`key`: Ed25519 pure,
   ECDSA P-384 with SHA-384, RSA with PKCS #1 v1.5 over SHA-256 where
   EX-1 or EX-3b dictates RSA); a certificate is issued by one function
   from a request that says its role, purpose, names and name constraint
   (`certificate`), the digest following the issuing key; SHA-1 and MD5
   are digests of formats under names that say so
   (`digest::sha1_fingerprint` for an OpenPGP v4 key, EX-5;
   `digest::md5_listed` for dpkg's md5sums, item 24), never a signature's.
   **Not offered at all,** by `atomos-cryptography` and by the binding
   beneath it: a block-cipher mode without a MAC as a cipher of its own --
   the binding fetches ciphers by their own names alone --
   `Cipher::aes_256_gcm_siv` for the seal (**Amended 2026-12-24**
   (objectseal, archreview-r28 R28-10): and `Cipher::aes_256_gcm` for the
   object seal, STREAM under a key used once, `policy::OBJECT_SEAL`,
   measurement 0335 -- an AEAD too), and AES-SIV's two sizes for
   NTS (item 9) -- and no name of a caller's own, so ECB or a bare CBC is no
   argument away, and AES-256-CBC is reached only by
   `symm::encrypt_pbes2`, PBES2's encryption inside an encrypted PKCS #8
   key, one operation; RSA PKCS #1 v1.5 encryption; MD5 or SHA-1 in a
   signature; custom Diffie-Hellman groups -- the binding has no `dh`
   module, no reader of DH parameters and no `SSL_CTX_set_tmp_dh`, and
   Mozilla's "intermediate" acceptor, which loaded `ffdhe2048`, is left
   out with them: a server that must speak TLS 1.2 narrows the modern one
   to it and to ECDHE; and the TLS knobs of renegotiation and compression,
   of records and of certificates (RFC 8879) -- *amended 2026-12-26,
   block tlscontext: certificates added; see the amendment at the end*.
   The one Diffie-Hellman group the binding knows is the Secret Service's
   (decision 0242, EX-5), RFC 2409's 1024-bit group, with AES-128-CBC:
   both are reached only through `atomos_openssl::secret_service`, whose
   functions take no group, no cipher and no mode, so that no other
   caller can ask for either.
   A cipher fetched by any name, a bare encryption under a cipher of the
   caller's choice, the `dh` module and the intermediate acceptor are each
   a `compile_fail` doctest of the binding, which fails where one comes
   back.
6. **The TLS checker's handshake moves, its fence stays.** Decision 0074
   kept the handshake that offers what the policy refuses (OpenSSL's
   security level nought, Q-249) in `atomos-testd`'s program so that
   production code could not name it. It is now `atomos-cryptography`'s
   `tls::audit`, compiled only with the crate's feature `audit`, and the
   `contract` stage's cryptography audit fails any member but
   `atomos-testd` that enables the feature (by a dependency or a feature
   of its own) or names the module (or imports `tls` under another name
   or by a glob, which would hide it from that reading). The fence is
   that check, no longer the program boundary decision 0074 drew: Cargo
   unifies features, so a build of the whole workspace compiles the module
   into `atomos-cryptography` -- but only a crate that names it links it,
   and none but `atomos-testd` may.
7. **Held by the contract stage.** `ci/cryptography.py` takes
   `atomos-openssl` for a cryptography crate by its name and fails every
   edge into it from a member but `atomos-cryptography`, whatever a row
   of the list says: no row can admit it.
8. **Adopted, and watched.** `ATTRIBUTION.md` names rust-openssl 0.10.83
   (Apache-2.0, as the crate is), foreign-types 0.3.2 and
   foreign-types-shared 0.1.1 (MIT or Apache-2.0, taken under the latter)
   and, module by module, the upstream files the code follows;
   `ci/adopted.tsv` and `ci/adopted/<upstream>.sha256` record them (the
   foreign-types pair followed to 0.5.0 and 0.3.1, read on 2026-12-22),
   and a newer release that changes one of them is a dated work item of
   the scheduled job `upstream-watch` until it is read (*amended
   2026-12-26*, block onewatch2: before, the `deps` stage's
   `ci/adopted.py`). Its parsers are fuzzed through
   `atomos-cryptography`, the only crate that may name it: X.509 in DER and
   PEM (`decode_certificate`), PKCS #8, a traditional private key and SPKI
   in PEM (`decode_key`), and encrypted PKCS #8 in PEM, its PBES2
   parameters among them, under a fixed passphrase
   (`decode_encrypted_key`). *Amended 2026-12-24* (block originmanifest,
   roadmap M0.377; [decision 0125](0125-atomos-syscall.md)'s amendment of
   that day): `ci/adopted.tsv` is deleted; the three upstreams are declared
   in the crate's manifest, `[package.metadata.atomos.origin]`, stage 1's
   rule C-ORIGIN-1 holds `ATTRIBUTION.md` to them and to the `.sha256`
   files, and a newer release is a dated work item of the watch, no failure
   of the `deps` stage.
9. **Network Time Security (added 2026-12-23, the coordinator's ruling
   that day).** For the time service's key exchange and packets (RFC
   8915; the time service, roadmap M5.133), which `atomos-cryptography` alone speaks
   (`nts`, `tls::NtsClient`, and the test's `tls::server`), seven calls
   of rust-openssl 0.10.83 are taken in and trimmed as the rest, and
   nothing more: `SslContextBuilder::set_alpn_protos` and
   `set_alpn_select_callback` with `AlpnError` (here `Unagreed`), `SslRef::
   selected_alpn_protocol` and `export_keying_material`,
   `X509VerifyResult::as_raw`, `SslRef::param_mut` made public, and
   AES-SIV's two sizes by their own names (`Cipher::aes_128_siv`,
   `aes_256_siv`; NTS's `AEAD_AES_SIV_CMAC_256` and `_512`) -- no name of
   a caller's. Ten symbols come with them, through `bindings.list` and
   `generate.sh`: `CRYPTO_EX_INDEX_SSL_CTX`, `SSL_CTX_alpn_select_cb_func`,
   `SSL_CTX_get_ex_data`, `SSL_CTX_set_alpn_protos`,
   `SSL_CTX_set_alpn_select_cb`, `SSL_CTX_set_ex_data`,
   `SSL_TLSEXT_ERR_ALERT_FATAL`, `SSL_TLSEXT_ERR_OK`,
   `SSL_export_keying_material` and `SSL_get0_alpn_selected`; none bears
   an algorithm, and the fetch's row of the table now names the two SIV
   ciphers beside AES-256-GCM-SIV. The ALPN callback is code OpenSSL calls
   into: no panic crosses it (caught, the handshake refused, resumed once
   it returned), the client's list is borrowed for the call alone, and a
   server that chooses none, or one the client did not offer, ends the
   handshake with RFC 7301 section 3.2's fatal alert -- upstream's
   `NOACK`, which went on with none agreed, is not kept.
10. **A peer verified in place of OpenSSL's verification of a chain
   (added 2026-12-28, the coordinator's ruling on the review of block
   devicetlsleaf; archreview-r91 R91-9, CVE-2026-120664; roadmap
   M4.273).** `tls::Device` takes a scanner or printer by its own
   certificate's key alone (decision 0224), and had passed over every
   error above that certificate in a verification callback, so that
   OpenSSL built and walked whatever chain a device sent -- the place
   where RFC 3779's quadratic check of OpenSSL's advisory of 2026-12-22
   is met. Four symbols come in through `bindings.list` and the generator:
   `SSL_CTX_set_cert_verify_callback`, `X509_STORE_CTX_get0_cert`,
   `X509_STORE_CTX_set_error` and `X509_V_ERR_APPLICATION_VERIFICATION`;
   none bears an algorithm. The public items, each with its one user
   and why nothing the binding had serves it:
   - `SslContextBuilder::set_cert_verify_callback`, whose closure is
     handed the store context and answers in place of
     `X509_verify_cert`: `tls::Device`, and since block pinnedleaf
     `tls::Pinned` beside it, both through `tls::pinning`. A session's verification
     callback (`SslRef::set_verify_callback`) is called from inside
     `X509_verify_cert`, so the chain is built and walked before it is
     asked; only this callback replaces the verification whole. rust-
     openssl 0.10.83 binds none, so the item is atomos's own.
   - `X509StoreContextRef::certificate` (`X509_STORE_CTX_get0_cert`), the
     peer's own certificate: the device's verification, since block
     pinnedleaf `tls::pinning`'s for both peers taken by their key.
     `current_cert` is null until `X509_verify_cert` walks a
     certificate, which no longer happens.
   - `X509VerifyResult::APPLICATION_VERIFICATION`: what the callback
     writes into the store context where no closure answers -- none kept,
     a panic, a refusal said as `X509_V_OK` (over
     `X509_STORE_CTX_set_error`), read by
     `atomos-cryptography`'s `tls::unmet` through the session's verify
     result, which would otherwise say "ok" of a refused handshake.
   - `X509StoreContext::ssl_index` and `X509StoreContextRef::ex_data`,
     public again as upstream has them: the session a store context
     verifies for, which the device's verification (since block
     pinnedleaf `tls::pinning`'s) reads its judgement
     from. With `Ssl::new_ex_index` and `SslRef::{ex_data, set_ex_data}`,
     public already for the time service's reading of a client's hello,
     the device's judgement of one connection -- the key confirmed for it
     and what the device showed -- is kept in the session for the
     context's callback to find. OpenSSL gives that callback one argument
     per context; a context per connection would load the machine's roots
     at each (`SslConnector::builder`), and nothing else of the binding
     carries a connection's own state into a context's callback.

   What stays private: `SslContextBuilder::set_ex_data` and the context's
   slot of the closure (`cert_verifier_index`). The callback's soundness
   rests on it: OpenSSL is handed a pointer into that slot as the
   callback's argument, and only `set_cert_verify_callback` replaces the
   slot's value, with the argument, through `&mut` of a builder from which
   no session can be made. A closure answers `Ok` or the verify result its
   refusal is, and the binding writes it (*amended 2026-12-30*, below):
   the pinned machine's key the register holds withdrawn is refused so,
   as `X509_V_ERR_CERT_REVOKED`. `X509StoreContextRef::set_error`
   (`X509_STORE_CTX_set_error`) is public since the one revocation check
   of every handshake (decision 0415 item 5, roadmap M4.296), whose
   session's verification callback (`SslRef::set_verify_callback`, which
   answers yes or no) refuses a chain OpenSSL found valid as revoked, so
   that the peer hears `certificate_revoked`, which no yes or no says. It
   stays public as that check was turned (2026-12-30): the callback and
   its refusal stay in `atomos_cryptography::tls::revocation` whatever
   source the check asks, and a refusal a callback cannot say apart from
   any other failed verification would tell the peer nothing of why. The
   callback is code OpenSSL calls into, as item 9's: a panic is
   caught, refuses the peer, and is resumed once the handshake returned
   (REQ-CRYPTO-82); the answer is 0 or 1, never the negative one OpenSSL
   takes as a verification to retry; a context with no closure kept
   refuses every peer (REQ-CRYPTO-282). The other verifications keep
   OpenSSL's.

   *Amended 2026-12-30 (block pinnedleaf; devicetlsleaf's review, finding
   3; norms-r17-5; archreview-r145 R145-6; roadmap M4.273).* `tls::Pinned`,
   which takes a machine by its key alone too, had taken it in a session's
   verification callback, where OpenSSL built and walked the chain the
   machine sent and the callback refused above depth 0 -- one error passed
   there by a later edit would have reached the chain's parsers with a
   stranger's bytes. It is on this callback now, beside `tls::Device`: one
   module of `atomos-cryptography`, `tls::pinning`, judges a peer by its
   key alone for both -- the whole `SubjectPublicKeyInfo` for a machine's
   pin (DANE-EE `3 1 0`), its SHA-256 for a device's fingerprint (`3 1 1`)
   -- and the session callback's form is gone. Two things come with it,
   by two symbols through `bindings.list` and the generator,
   `X509_V_ERR_RPK_UNTRUSTED` and `SSL_CTRL_SET_MAX_CERT_LIST`, neither
   bearing an algorithm:
   - **The refusal is told as a certificate's.** The closure answers
     `Result<(), X509VerifyResult>`, and a refusal is the session's verify
     result as it said it; libssl tells the peer the alert its table gives
     that result (`ssl_x509err2alert`), its default for one it does not
     list. A key not the one expected is
     `X509VerifyResult::RPK_UNTRUSTED` -- what OpenSSL's own verification
     answers of a raw public key (RFC 7250) it does not trust, the same
     judgement by a key alone -- which the table does not list, so that
     the peer is told its default,
     `certificate_unknown` (RFC 9846 section 6.2: the certificate rendered
     unacceptable); it had been told `handshake_failure` by the device
     client (no parameters agreed) and `unknown_ca` by `Pinned` (no
     authority found), neither of which the refusal means. User:
     `tls::pinning`. `bad_certificate`, which OpenSSL's own DANE gives a key
     that matches no record, is not taken: RFC 9846 gives it to a corrupt
     or badly signed certificate, and the peer's is neither; nor is
     `access_denied`, access control applied to a peer authenticated.
   - **The peer's certificates are bounded.**
     `SslContextBuilder::set_max_cert_list` (`SSL_CTX_set_max_cert_list`,
     a control of `SSL_CTX_ctrl` in `header_macros`): the most bytes the
     handshake message that carries the peer's certificates may hold.
     OpenSSL refuses a longer one by its header, before its body is read
     -- with `illegal_parameter` -- so before any certificate in it is
     decoded, which it does for every certificate it is sent before the
     verification is asked (on the client, 233,623 instructions a
     certificate: 28.8 M at a hundred issuers against 5.5 M with none;
     archreview-r145 R145-6, measured on develop 188f5c33ac9). User:
     `tls::pinning`, bounding both forms to 2^14 bytes beyond the
     message's header, as many as one record's plaintext carries, which a
     device's ML-DSA-87 certificate and an issuer of its kind fit; a
     certificate an issuer signed with SLH-DSA (up to 49,856 bytes) does
     not, and its peer is refused unread. A `tls::Receiver` takes its
     clients in a session's callback still, OpenSSL's default bound in
     force: the block's report names it for a block of its own.

## The grant

On the evening of 2026-12-22 the owner granted the block by voice; the
coordinator relayed it at 20:34 in these words: "OpenSSL's C library
through our own connecting layer, not rust-openssl", with four
requirements beyond what was built. `atomos-openssl` is that layer:
rust-openssl's code taken in and made atomos's own (no `openssl` or
`openssl-sys` in either lock, the declarations generated from OpenSSL's
headers), not a dependency on rust-openssl. Requirement by requirement:

1. **"The hand-over at the boundary is absolutely safe, and fast."**
   Met. Every `unsafe` of the crate is in `raw`, after a `SAFETY:`
   comment naming the preconditions OS-1 to OS-11 it rests on; each
   OpenSSL object has one owner that frees it once (OS-5) and borrowed
   forms whose lifetimes cover their calls (OS-3); every buffer is passed
   with its length (OS-6), every string as a `CStr` (OS-7), every
   callback catches a panic before it reaches C (OS-8); the error queue
   is drained into `ErrorStack` at each failed call; every line of the
   crate is run by its tests. Nothing is copied at the boundary that the
   C interface does not copy itself: the calls are the C functions,
   linked dynamically against libcrypto and libssl -- Debian 13's
   today, atomos's own build of the official release after the exit
   from Debian (the owner, 2026-12-23 02:06) -- with no layer of
   dispatch between.
2. **"It exposes what makes sense, not only what we need today, modern
   OpenSSL features included."** Not met: the binding is trimmed to what
   atomos calls. Roadmap M4.121 adds, through the generator, ML-DSA and
   SLH-DSA (ML-DSA-87's seed keys, signing and verifying under a context
   string pulled forward on 2026-12-23 for RFC 10073's composite
   signature, M4.16, with P-384's point arithmetic and RFC 6979's
   deterministic nonce), OpenSSL's own HPKE, the hybrid ML-KEM groups of TLS 1.3 by
   name, opaque symmetric keys and QUIC where a component asks for it.
3. **"What is insecure is impossible at that very place: no old cipher,
   digest, curve or mode is reachable through it, by construction (they
   are not in the generated binding), with a positive test of what is
   offered."** Partly met. The positive test is built:
   `raw::tests::the_algorithms_the_binding_offers_are_these_and_no_more`
   holds every algorithm-bearing symbol of `bindings.list` -- a cipher's
   or a digest's constructor, a fetch by name, a kind of key, an object
   identifier, a one-shot digest, a padding, a protocol's version, a
   fixed group -- to a table that says of each what it is for:
   `Standard`, `Recognised` (an identifier compared with, so that a
   peer's algorithm is named and refused) or `Exception`; a symbol added
   to the list fails the test until it is a row. Every fetch by name is
   of the crate's own names (AES-256-GCM-SIV, AES-128-SIV, AES-256-SIV; HKDF, Argon2id; ML-KEM-1024,
   Ed25519 from a seed, DH), none of a caller's. What is not met: thirteen
   rows are `Exception` (twelve until 2026-12-24), below the standard and in the binding because a
   protocol or format atomos speaks dictates them -- the Secret Service's
   1024-bit group and AES-128-CBC (EX-5, decision 0242), MD5 (CHAP's
   response, dpkg's md5sums), SHA-1 and SHA-224 (OpenPGP v4 fingerprints
   and revocations), RSA and its PKCS #1 v1.5 padding (EX-1, EX-3b),
   AES-256-CBC (PBES2 in an encrypted PKCS #8 key), TLS 1.0, 1.1 and 1.2 (the
   TLS checker's handshake, which offers them to find a server that takes
   them; TLS 1.2 was `Standard` until 2026-12-24, when every client of
   atomos's came to speak TLS 1.3 alone, D-20261222-2056-2, block
   standardscrypto, and is reached besides by a declared exception's
   `tls_1_2` for the one server it names, D-20261227-2253-12). Taking them out of this binding is roadmap M4.122; whether the
   dictated ones then live in a second, purpose-bound crate or stay here,
   named and tested, is the owner's question, as the requirement and the
   standing exceptions EX-1 to EX-5 meet at it.
4. **"Check whether atomos-openssl should stay a crate of its own beside
   atomos-cryptography, and write the reason into 0261."** It stays a
   crate of its own:
   - **The `unsafe` exception is scoped by crate.** CONTRIBUTING §3 names
     the module that may say `unsafe` and the crate that holds it; with
     the binding in its own crate, `atomos-cryptography` stays
     `forbid(unsafe_code)` whole, and the 550 `unsafe` sites are in one
     crate whose root denies them but for `raw`. Merged, the policy crate
     would carry the exception, and every change to its API would be a
     change to a crate that may say `unsafe`.
   - **The fence is an edge.** The contract stage refuses every
     dependency on `atomos-openssl` but `atomos-cryptography`'s; that is
     a check of Cargo's graph, which a module inside
     `atomos-cryptography` could not have -- a module's visibility is
     Rust's, and `pub(crate)` would not keep the policy's own modules from
     the raw calls.
   - **Adoption is watched by crate.** `ATTRIBUTION.md`, `ci/adopted.tsv`
     and the generator check belong to the crate that holds the adopted
     and the generated code; the policy above it is atomos's from the
     start and is reviewed as such. *Amended 2026-12-24* (decision 0125's
     amendment of that day): for `ci/adopted.tsv` read the crate's
     manifest, `[package.metadata.atomos.origin]`.
   - **Two layers, two reviews.** A change of the binding (a symbol, a
     `SAFETY:` comment) is reviewed for memory safety; a change of the
     policy (which algorithm a purpose gets) for cryptography. One crate
     each keeps the two apart in every diff, and lets Cargo build the
     binding once while the policy crate is rebuilt.

The generator check, the job `deps/binding`, is in the `deps` stage, beside, not inside, the
`contract` stage's `check_protocol_code_generated` (M22.74): both hold
checked-in generated code to its generator byte for byte, but the Wayland
generator reads XML pinned in the tree and needs no tool of the host,
while this one reads the host's `libssl-dev` headers through bindgen and
clang -- a dependency of the host, which is what `deps` judges, and which
would make every machine of the `contract` stage install them.

## Alternatives

| Alternative | Why not |
| --- | --- |
| **An `unsafe` exception in `atomos-cryptography` for ML-KEM alone** | Two functions in a second place that calls OpenSSL beside rust-openssl, and the rest of the binding still nobody's; the owner chose adoption |
| **A pull request upstream, carried as a `[patch]` meanwhile** | Decision 0149 ended patched forks; upstream's ML-KEM stack had no review in six months; the owner withdrew it |
| **rust-openssl kept as a dependency, the dependents moved alone** | Leaves 1,240 `unsafe` sites for four libraries under every signature, and ML-KEM still missing |
| **A binding written anew** | The safe layer's ownership rules (`ForeignType`, the reference counts) are a decade of fixed bugs; adoption keeps them and cuts what atomos does not call |
| **`libcrux` or RustCrypto for ML-KEM** | A second cryptography library, against Q-204 and Q-363 |
| **The binding as a module of `atomos-cryptography`** | The crate that chooses cryptography would carry the `unsafe` exception, and the fence that only it reaches OpenSSL would be a module's visibility rather than a dependency edge the contract stage checks ("The grant", 4) |

## Consequences

- `openssl`, `openssl-sys`, `openssl-macros`, `foreign-types` and
  `foreign-types-shared` leave both locks; `ci/cryptography-crates.tsv`
  lists `atomos-openssl` instead, and every `openssl` row of
  `ci/cryptography-dependents.tsv` is struck.
- The world's authority and the internal CA issue through one function, so
  small differences between them are gone (the world's root gains
  `cRLSign`, every leaf a subject key identifier). A Secure Boot `db`
  certificate is now a version 3 leaf like every other: a critical
  `keyUsage` of `digitalSignature`, a critical `basicConstraints` of
  `CA:FALSE` and a subject key identifier, where it had no extension;
  `sbverify` accepts it, and the Secure Boot tests on QEMU hold the
  firmware's. Its signing key is RSA of 2048, 3072 or 4096 bits under the
  exponent 65537 alone.
- A chain `certificate::verify` checks is held to OpenSSL's security
  level 2 (no signature over SHA-1 or MD5, no key under 112 bits), which
  OpenSSL applies outside TLS only when asked.
- Every server of the policy's issues no session ticket and resumes no
  session, as the receiver of pushes already did: no client of atomos's
  resumes one. A test holds both sides: OpenSSL's own client is given no
  session by a server of the policy's, and a client of atomos's resumes
  none of OpenSSL's `s_server`, which resumes its own client's (the
  control).
- A function of OpenSSL's atomos needs later is added here, with its
  symbol in `bindings.list`, its `SAFETY:` comment and its tests -- never
  by a crate's own `unsafe` and never by a second binding.
- Every machine that runs the `deps` stage has bindgen-cli 0.73.2, clang
  19's `clang`, `c-index-test` and libclang, and `libssl-dev`: the
  preflight starts no `deps` run without them.

## Left

This block is the binding and the KEM (the coordinator, 2026-12-22). The
vault's recipients (roadmap M4.18, block vaulthpke) add, through the
generator and `atomos-cryptography`:

- HPKE (RFC 9180), the hybrid suite ML-KEM-1024 with P-384 among its
  suites, over this block's `kem`;
- SHAKE256 and SHA3-256, which the hybrid's combiner and key schedule
  use;
- P-384 point encoding (`EC_POINT_point2oct` and its reader), for the
  hybrid's classical half;
- `DeriveKeyPair`, a key pair derived from a seed as RFC 9180 section 7.1.3
  says it.

## Amendment (2026-12-23, block tlsboundary): the end of a TLS stream

**Ruling** (coordinator, 2026-12-23 15:51, a technical ruling on the
owner's veto list; archreview-r32 R32-7, r35 R35-5): between atomos's own
programs a TLS stream ends only with `close_notify`, and any other end is
an error; foreign HTTPS follows RFC 9112 section 9.8 -- complete by its
framing, else an error.

**The proof.** As adopted, `SslStream`'s `Read` took an end without
`close_notify`, and a failure with no error of its own, for the end of the
data, "as rust-openssl 0.10.83 reads it". Run on line K (a481b97102)
against Debian's OpenSSL 3.5.10 (archreview-r35, `Q2/vm-run-1.log`), every
cut of a stream read as its clean end: a cut inside the last data record
answered `Ok(0)` with that record's bytes silently gone, a cut after it the
whole body. The cause (`Q2/vm-run-2.log`, a 12-line scratch patch): the
crate's BIO answered 0 to every control but `BIO_CTRL_FLUSH`, so OpenSSL's
record layer never learnt that its stream had ended, and reported
`SSL_ERROR_SYSCALL` with an empty queue, which the binding read as the end.
With the BIO answering `BIO_CTRL_EOF`, OpenSSL itself reports every such cut
as `SSL_R_UNEXPECTED_EOF_WHILE_READING` (SSL_get_error(3), OpenSSL 3.0 and
later). RFC 9846 section 6.1 (RFC 8446's, when this was written) gives the
alert its meaning: unless a party has sent an error alert, it sends
`close_notify` before it closes its write side, so an end without either is
the truncation the alert exists to expose. The clause gives the alert its
meaning and does not support the closure rule below, which departs from it
where a connection fails (amendment of 2026-12-30). The update report's
receiver read such a stream to its end (`atomos-cli`,
`publish/receiver.rs`), and updates are security under Q-643.

**The rule, at its root, in `atomos-openssl`.** The stream's BIO answers
`BIO_CTRL_EOF` once a read of its stream brought nothing. OpenSSL's
`SSL_R_UNEXPECTED_EOF_WHILE_READING` is the error `ssl::Error::Truncated`,
which `Read` returns as `io::ErrorKind::UnexpectedEof`; `Read` answers 0 at
the peer's `close_notify` and at nothing else, and a failure of the system
under the session is its error, not the end. `SSL_OP_IGNORE_UNEXPECTED_EOF`,
which would read such an end as the close, is taken out of every context
as it is made, so that a machine's `openssl.cnf` asking for it
(`Options = IgnoreUnexpectedEOF` in its `system_default`) changes nothing.
Tests: a state-transition table over a session of the crate's own server
and client (a cut before the data record, inside its header, inside its
body, between it and the close, inside the close, the close itself, and a
reset), oracle RFC 8446 sections 5.2 and 6.1; and the same cut under such
a configuration, which a context OpenSSL makes alone is shown to carry.

**Every caller keeps the strict end**, all of them over
`atomos_cryptography::tls::Stream`, whose `close` sends `close_notify`.
The rule of its writers (the coordinator's ruling of 2026-12-23 22:42):
**close after a complete message, an answer or an error record**, and
after nothing else -- a connection that failed, or a peer that left before
its message ended, is dropped without the closure, the cut being the
truthful end:

- `atomos publish` to a machine's receiver (decision 0098): the report,
  read to its end, and the push's conversation, both sides
  (`atomos-cli` `publish/receiver.rs`; `atomos-update` `receive.rs` and
  `push.rs`). The receiver closes once the report is written whole or the
  verdict relayed, and a receiver that fails ends the connection without
  the closure; `atomos publish` says a connection so ended was cut short,
  and takes nothing of it.
- Network Time Security's key exchange (RFC 8915 section 4), both sides,
  between machines of atomos's: the client (`atomos-time`
  `key_exchange.rs`, `exchange`) closes once its keys are drawn from the
  answer read whole; the server (`atomos-time serve`, `serve.rs`,
  `exchanged`) closes once its answer or its Error record is written, and
  drops a connection that failed, or a client that left before its request
  ended, without it. The test daemon's client of it (`atomos-testd`
  `nts.rs`) closes as `atomos-time`'s does.
- The test daemon's own servers: its resolver over TLS (RFC 7858,
  `atomos-testd` `dns.rs`) closes after its last reply written whole, and
  never after a conversation that failed.
- The test daemon's TLS checker (`tls::audit`), which reads a server's
  answer up to the end of its head. *Amended 2026-12-30* (block
  httpleftovers): the audit speaks no HTTP; it hands its stream by
  `Met::connection`, and the test daemon's `headers` (`atomos-testd`
  `tls.rs`) writes the request by atomos-http's writer and reads the
  answer's head by `atomos_http::receive`, nothing past it.
- The clients and servers of `atomos-cryptography`'s `tls` themselves
  (`Client`, `Pinned`, `Receiver`, `Server`, `Device`).
- The HTTPS agents of atomos's own endpoints, below.

**The one lenient reader: `atomos-https` to the world's and devices'
servers, by RFC 9112 section 9.8.**
`ureq` 3.4.2 takes an unexpected end of the file, a reset and an abort
alike for the end of the connection, and a body without a length as
complete at it. So `atomos-https`'s TLS transport follows each response as
it passes (`closure`, over the crate's `framing` follower of IPP over USB)
and hands `ureq` an end without the closure as such -- which `ureq` takes
for the close, ending the body by its own framing -- only where the
response came whole by its framing: its `Content-Length` reached, or its
terminal chunk, a trailer cut after it included. Anywhere else it is
`atomos_https::Incomplete`, an error `ureq` does not take for the end; a
body without a length is complete only with `close_notify`. A caller
is told a response cut short, by `ureq`'s framing or by an incomplete
close, as `atomos_https::Unread::CutShort`, the one bounded read's word for
it (the eSCL client's page cut off, over TLS as over HTTP; amended
2026-12-25, roadmap M3.239: every body is read by
`atomos_https::Answer`, CONTRIBUTING.md §5d rule 38). This holds for the HTTPS requests to the world's servers
(registries, feeds, forecasts, a dynamic-DNS provider) and to devices (a
scanner): the clients of the machine's store (`Client::new`,
`Client::through`) and `Client::for_device`. An HTTP message whose framing says where it ends is
never read past that end.

**Strict where atomos speaks to its own endpoints** (the coordinator's
ruling of 2026-12-23 22:42, answering the question this amendment first
left open): a client trusting only a pinned certificate or the internal
authority (`Client::trusting_only`, `Client::trusting_only_presenting` -- the
node's shipper, the feeds' and forecasts' worlds, the published names'
resolution) takes no end without `close_notify`, whole by its framing or
not, without the leniency of RFC 9112 section 9.8. The constructor decides
by the kind of trust it is given, so no caller can choose wrong; where
`ureq` reads past a framed response -- a trailer cut after the terminal
chunk, a body without a length -- the end without the closure is
`atomos_https::Incomplete`.
Tests: a boundary table through a server of `atomos-cryptography`'s (a body exactly at its `Content-Length` and one
byte short, chunked with and without its last chunk, the trailer cut, a
body without a length with and without the closure, a trailer cut inside
a line; and over one connection, a response after one read whole and
after a `HEAD`'s), oracle RFC 9112 section 9.8; the same cuts through an
agent of atomos's own servers, every one `Incomplete`, oracle the ruling.
`set_options` masks `SSL_OP_IGNORE_UNEXPECTED_EOF` out of whatever bits
it is given, so that no caller adds it back (a test of the raw bit).

## Amendment (2026-12-23, block tlsboundary): the fences as rules, and the group through OpenSSL

Two findings of the architecture reviews (archreview-r32 R32-7, r35
R35-5), built with the end of a TLS stream above.

**The two fences are positive rules of `atomos-conformance`** (the `deps`
stage, decision 0279's ids), and `ci/cryptography.py` no longer holds
them. Points 6 and 7 stand as rules; what holds them is:

- **C-CRYPTO-1** (class P): the packages that depend on `atomos-openssl`
  are exactly `{atomos-cryptography}` -- one row of data, compared as a set
  with every table of dependencies of every member's manifest and the fuzz
  targets', a target's included, under whatever key. A second dependent is
  found, and so is the policy without its binding.
- **C-CRYPTO-2** (class S): no package but `atomos-testd` enables the
  feature `audit` -- in its dependency's features, the workspace's entry or
  a feature of its own under the dependency's key -- no feature of the
  policy's but `audit` itself turns it on (`default` among them), and no
  Rust but the policy's and the test daemon's names `tls::audit`: by its
  path, in a group at any depth, by a glob or a macro's metavariable, or
  through `tls` imported under another name; a raw identifier is read by
  its word, and a macro's body is read too. An absence held as an absence because it is
  the security property itself: the handshake offers what the policy
  refuses, and a second crate that reaches it could speak below the
  policy.

Each has its breakers in the rule's source, found for the reason its
row of the crate's table of expected findings names. The rules read
manifests rather than what Cargo resolved: a dependency on a path crate
of the workspace is declared in a manifest of the workspace, and §5's
rule (every crate under `crates/` a member) leaves no other place it
could be declared.

**The group a key was agreed in is OpenSSL's to name.** Decision 0066
read it from the wire with a parser of atomos's own (`tls::hello::read`,
fuzzed as `read_server_hello`) because the `openssl` crate had no safe
accessor for `SSL_get0_group_name` and its C function was out of reach
without `unsafe`. The binding is atomos's now: `SslRef::group_name` calls
it -- after `SSL_get_session` says the session has begun, since OpenSSL
reads the session's `SSL_SESSION` there without asking whether there is
one -- and `tls::audit`'s `Met::group`, the receiver's and the server's
tests read it through that. The hand-made reader, its 64 KiB recording of
what a server sent and its fuzz target are gone: one parser fewer, and no
second reading of a handshake OpenSSL has already read. TLS 1.2's
ephemeral exchange is named too (`x25519`, `secp256r1`), and a key agreed
by RSA's key transport in none, which the checker says as "agreed in no
group". No ClientHello of atomos's own making was taken for decision
0066's checks (block recipeeffective had not started at the time), so no
strict wire reader is kept.

## Amendment (2026-12-24, block quicprovider): QUIC, where a component asked

The grant's item 2 named "QUIC where a component asks for it"; the link
attestation between two atomos devices asked (the owner, 2026-12-24,
D-20261224-1337; roadmap M4.189). The binding gained, through the
generator and `bindings.list`, OpenSSL 3.5's interface for the QUIC stacks
of others (`SSL_set_quic_tls_cbs`, `SSL_set_quic_tls_transport_params`),
TLS 1.3's external pre-shared keys (`SSL_CTX_set_psk_find_session_callback`,
`SSL_CTX_set_psk_use_session_callback` and the session they hand over),
AES-128-GCM and AES-256-GCM, and HKDF's two halves with TLS 1.3's
`HKDF-Expand-Label` (`TLS13-KDF`). The callbacks live in `raw/quic/`, each
`unsafe` with its `SAFETY:` comment and a test pinning its preconditions;
`quic::QuicTls` hands the handshake's bytes and secrets to safe code, and
AES-ECB is reachable only as header protection's one-block mask
(`quic::HeaderProtection`). ALPN, the exporter and the agreed group are
`raw/ssl`'s, the same wrappers NTS and the TLS checker use
(`set_alpn_protos`, `set_alpn_select_callback`, `export_keying_material`,
`group_name`), not twins of them. No type of OpenSSL's leaves for
any crate but `atomos-cryptography`, whose `quic` module is the provider.

## Amended 2026-12-24: one generator for every C library's binding

**Why.** The owner's rule of 2026-12-22 for every C library -- generated,
one checked wrapper, only what atomos uses -- is this decision's pattern,
and Linux-PAM was the second library to follow it (decision 0039's
amendment of the same day, roadmap M4.131). The generator was this crate's
own, `generate/generate.sh` and `generate/ffi.py`, with OpenSSL written
into it: a second binding would have needed a copy of both, and a shell
script and a Python program are what decision 0200 takes out of the
repository's checks.

**What.** The one generator of every C library's binding is
`cargo xtask binding [<crate>...]`, atomos-ci's `binding`, in Rust: the
same bindgen command, the same index and macro definitions read from
clang, the same changes to bindgen's output and rustfmt, with what is a
library's own -- its package and headers, its name, its opaque types, the
names of its parameters, the precondition its callbacks name -- in one
table, `BINDINGS`, and its link attributes and `SAFETY:` comment in its
crate's `generate/safety.txt`. Run over OpenSSL's inputs it writes this
crate's `src/raw/ffi.rs` byte for byte as the script did, but for the
header (measured on atomos-build5, 2026-12-24): it names the new command
and lists its options one a line, says a renaming as `name` for `type`,
and records the libclang and the rustfmt that made the file as each names
its own version (`clang --version`, `rustfmt --version`) where the
script's text wrote them by hand; the script and the Python program are gone. The `deps`
stage's job `deps/binding` holds every binding of the table to it, each
where its inputs, the generator's own code (`crates/atomos-ci/src/binding/`,
where `generate/` held the script) or its package's headers installed
changed.

## Amendment (2026-12-25, block reactor): TLS 1.3 tickets for the servers of the edge

The coordinator's ruling on the independent review of block reactor
(finding 4), a detail of the shape this decision leaves to the
coordinator: a server of the edge may resume a session by a TLS 1.3
ticket. The decision said, among its consequences:

> Every server of the policy's issues no session ticket and resumes no
> session, as the receiver of pushes already did: no client of atomos's
> resumes one.

and the server's own code gave the rest of the reason: "a resumed
session shows no certificate again (which a `Receiver` admits by), and a
ticket is sealed under a key of the server's whose loss would open every
session resumed under it."

Each part is answered by a bound, not by a weaker policy:

- *No client of atomos's resumes one.* Still so: `Client` offers no
  session, so that no server can link one of atomos's connections to an
  earlier one. The edge serves the world's clients, which do resume; a
  resumption spares the server's signature and its certificate chain at
  each handshake of a client that comes back, which is what an edge
  spends most on.
- *A resumed session shows no certificate again.* So tickets are refused
  for every server that asks a client for a certificate or decides
  anything by one, since a resumption would pass over a revocation: the
  type that takes them, `tls::nonblocking::Acceptor`, asks no client for
  one, and `Server` and `Receiver`, which may, take none. Every other
  server of atomos's stays without.
- *The key's loss would open every session resumed under it.* A ticket
  is resumed by `psk_dhe_ke` alone (`SSL_OP_ALLOW_NO_DHE_KEX` stays
  unset): every resumption agrees a new key in the policy's groups, so
  that a stolen ticket key opens no recorded traffic; it would let its
  holder resume, as the server, the sessions of the tickets it sealed.
  So the key lives in memory alone, never on a disk; the caller rotates
  it, the one before still opening what it sealed until the next
  rotation; and a key older than 24 hours neither seals nor opens a
  ticket, rotated or not. A ticket lives at most 24 hours
  (`SSL_CTX_set_timeout`), its caller's lifetime from a second to a day.
  No early data is accepted (`SSL_CTX_set_max_early_data` stays 0), so
  nothing a ticket carries can be replayed; and each ticket is opened
  once -- its IV, drawn anew for every ticket, remembered until its
  lifetime ends, at most 2^18 of them -- the resumed session issued a
  new one in its place (RFC 8446 appendix C.4).

It stays off by default in the type: `Acceptor::presenting` and
`Acceptor::self_certified` take `Option<&Tickets>`, and with `None` the
acceptor issues no ticket and resumes nothing, as before. The keys are
`tls::Tickets`; the callback is OpenSSL's own,
`SSL_CTX_set_tlsext_ticket_key_evp_cb`, bound in atomos-openssl
(`SslContextBuilder::set_ticket_keys`, `TicketKey`, AES-256-CBC under
HMAC-SHA-256, OpenSSL's own ticket format). A ticket that cannot be
opened -- its key gone or past its day, or opened before -- is passed
over for a full handshake, never refused. Held by tests: a ticket sealed under a key is opened under
it by its name and IV, a ticket whose key is not answered is passed over,
a panic of the keys ends the handshake (atomos-openssl); a session is
resumed once by each ticket and issued another, a server without tickets
resumes nothing, a key seals and opens for a day and no longer, a rotated
key opens what it sealed until the next rotation, a ticket is forgotten
once it can no longer be resumed (atomos-cryptography); and OpenSSL's own
`s_client` resumes once by a ticket of a server given them, and not
again by the same ticket.

## Amendment (2026-12-26, train M): the tickets taken out again

The coordinator's ruling on train M's finding of 2026-12-26: the code of
the amendment before, which no server called, is taken out of the tree,
and every server of atomos's again issues no session ticket and resumes
no session, as the consequences above say. The finding: a ticket's IV was
remembered as opened before the ticket's HMAC was checked, so that any
client that had once been issued a ticket, and so knew a live key's name,
could fill the remembered IVs with forged ones and pass every genuine
resumption over for a full handshake until they expired -- a denial of
resumption, no key and no session given away. Code nobody runs is no
place to keep a flaw: `tls::Tickets`, the acceptor's `Option<&Tickets>`
and its tests went from atomos-cryptography; and from atomos-openssl the
binding of `SSL_CTX_set_tlsext_ticket_key_evp_cb` with its callback,
`TicketKey`, `TicketAsk`, a context's session timeout and a session's
getter and setter, with the bindings only they used.

Session tickets for the servers of the edge stay the owner's question
(tk-1). Their last state is kept as `refs/lanes/foldtrainm-tickets-e329e0a384`:
if the owner wants them, that ref is the start, and a ticket's IV is then
remembered only after the ticket's HMAC holds.

## Amendment (2026-12-25, block hpkesuite): the Left list, built

The "Left" list above names block vaulthpke; its items were built instead
by block hpkesuite, roadmap M4.92, split out of M4.18 on 2026-12-21.
`atomos-cryptography`'s `hpke` module is HPKE (RFC 9180) in base mode
with the suite MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM, over this
block's `kem` and OpenSSL's P-384, as draft-ietf-hpke-pq-05 and
draft-irtf-cfrg-hybrid-kems-12 write it, held to the draft's vector A.6
and to the ten vectors of draft-irtf-cfrg-concrete-hybrid-kems-04
appendix B.3. The binding gained, through the generator and
`bindings.list`, SHA3-256 and SHAKE256 (`EVP_sha3_256`, `EVP_shake256`,
`EVP_DigestFinalXOF`, with `EVP_MD_get_flags` so that an extendable
output is refused for a digest of fixed length, which OpenSSL 3.5 would
fill only in part), and HKDF's expansion alone.

Two items read otherwise than the list says:

- `DeriveKeyPair` is not RFC 9180 section 7.1.3's, which covers the
  Diffie-Hellman KEMs alone. For the KEM 0x0051 it is the draft's:
  `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)` to the KEM's
  seed (draft-ietf-hpke-pq-05 section 4, the one-stage derivation of
  draft-ietf-hpke-hpke-06), then the hybrid's `expandDecapsKeyG`:
  SHAKE256 of the seed to ML-KEM-1024's `d` and `z` and to P-384's
  scalar by rejection sampling (draft-irtf-cfrg-concrete-hybrid-kems-04
  section 3.1.1), not by the reduction of roadmap M4.31, which would give
  other keys than the specification's (the coordinator's ruling of
  2026-12-25 on M4.31: the reduction for every key whose derivation
  atomos chooses, the sampling only where a specification fixes it).
- P-384 point encoding is SEC 1's uncompressed form alone: OpenSSL's
  reader also takes the hybrid form (tag 6 or 7, as long as the
  uncompressed), which the draft does not, so it is refused before
  OpenSSL reads the point.

This list is the grant of CONTRIBUTING's line for the HPKE layer (a
construction OpenSSL lacks, above its primitives in
`atomos-cryptography`), which goes when OpenSSL's own HPKE offers the
suite.

## Amendment (2026-12-26, block tlscontext): what a context starts from

**Why.** The owner, in writing, 2026-12-26 12:00: adopted packages are
optimised for speed, security and stability, those adopted already too.
The adoptedoptimise study's strand on `atomos-openssl` measured two
defects of the adopted binding on develop 9a4eb681d9 (its §2.3).

**No default store.** rust-openssl's `SslConnector::builder` loaded
OpenSSL's default store (`SSL_CTX_set_default_verify_paths`), parsing the
whole bundle where OpenSSL's build looks -- on trixie 148 roots, 222 KB --
at every client's construction: 3.37 ms, 39,196 of OpenSSL's allocations
and 771,776 bytes kept a client, for a store no caller of atomos's uses
(the machine's client replaced it and parsed the bundle a second time, the
device's, the pinned and the checker's clients replaced it with an empty
one, and the clients trusting only their own roots set a verify store
beside it). The binding loads it no more, and has no call that does:
every context starts with an empty store, and a caller gives it the roots
it trusts.

**The machine's roots by their hashed names.** `tls::trust` leaves
Debian's bundle, `/etc/ssl/certs/ca-certificates.crt`, unread where its own
directory, `/etc/ssl/certs`, is among the directories the store looks in:
`update-ca-certificates` (Debian's and Alpine's, and atomos's `trust`
module, which writes as it) writes the bundle and the directory's hashed
names from one list in one run, so the directory finds every root the
bundle holds, one root at a time as a server's chain asks for it. Every
atomos image has both, and a test image's units name the directory beside
the world's authority. Any other bundle is read as before, its directory
hashed or not, since another program writes it than the names a person may
have made beside it; so is a file `SSL_CERT_FILE` names, and the bundle
where the directory is not hashed (the static command line on a
distribution without the names, decision 0045) or `SSL_CERT_DIR` names
other directories alone. A directory yields a root only where OpenSSL
would find one: one certificate, in a regular file under the first name of
its subject's hash. Where the bundle and the names were written together,
this changes no root a client trusts, only when it is read; a root put into
Debian's bundle by hand and never linked is no longer found, and
`update-ca-certificates` or `openssl rehash` links it.

**No certificate compression.** Debian's libssl is built with zlib and
zstd, and OpenSSL 3.5 offers certificate compression (RFC 8879) unless told
not to: every client of atomos's offered the `compress_certificate`
extension in its hello, and every server of atomos's that asks for a
client's certificate offered it in its request, so a peer's certificate was
inflated before anything of it was authenticated (CVE-2025-66199 was in
that path). Measured with OpenSSL's own client and server on Debian 13: a
client compresses its certificate for any request that offers it, and a
server compresses its own only where it was compressed beforehand
(`SSL_CTX_compress_certs`, which the binding does not have), so atomos's
servers never sent one compressed, while its clients that present a
certificate would have. `SslContextBuilder::new`, the one constructor of
every context, sets `SSL_OP_NO_RX_CERTIFICATE_COMPRESSION` and
`SSL_OP_NO_TX_CERTIFICATE_COMPRESSION` after `SSL_CTX_new` has read the
machine's configuration, so that none turns them on again; no caller is
offered either. atomos's P-384 chains are one to two kilobytes, which
compression would not shorten enough to be worth its decoder. Item 5 says
so. The image's own `openssl.cnf` (block opensslpolicy) is to say the same
for every other user of OpenSSL on the machine (`Options =
NoRxCertificateCompression, NoTxCertificateCompression` in its
`system_default`).

**Tests.** The binding: a connector's, an acceptor's and a hand-made
context hold no root and both bits; a client's `ClientHello`, read off the
wire, offers no extension 27, where a context with the bits cleared again
offers it (the control; oracle RFC 8879 section 3). `atomos-cryptography`:
a server of the policy's that asks for a client's certificate is sent it
whole by OpenSSL's own client, which sends it compressed to `openssl
s_server -verify 1` (the control), and sends its own whole; a client of
hashed directories alone verifies a server one of their roots certifies,
refuses another, and holds no root whole; a directory without a root
OpenSSL would find is refused naming it; Debian's bundle alone is left
unread beside its directory. Measured in [measurement
0420](../measurements/0420-a-tls-context-from-no-store.md).

## Amendment (2026-12-28, block trustedlistport): what is verified and never made

The owner's ruling D-20261224-1413-3: a signature someone else made is
verified with every algorithm in common use, RSA-PSS and P-521 included,
and atomos signs with its highest standard alone. The fence of "The grant"
point 3 takes a fourth class beside `Standard`, `Recognised` and
`Exception`: `Verified`, an algorithm the binding verifies a foreign
signature under and never makes one with (EX-5 of the cryptography
standard). Its rows are `EVP_PKEY_RSA_PSS` (a key restricted to PSS),
`NID_secp521r1` (P-521) and `RSA_PKCS1_PSS_PADDING`, set by
`sign::Verifier::set_rsa_pss` alone, which takes the mask's digest and the
salt's length with it; `Signer` has no such setter. The binding alone
does not make "never made" true -- a key restricted to PSS signs PSS by
OpenSSL's defaults, and a P-521 key signs -- so it is held where atomos
signs: `atomos-cryptography`'s keys sign only by the kinds its policy
names, and its tests hold a P-521 key and a key restricted to PSS refused
by signing and by issuing. `NID_countryName`, an
X.509 name's attribute, is `Standard`. Each wrapper's `unsafe` is a call
under OS-3, as every setter of a key's context before it, and the fence
test lists the three `Verified` rows by name. ECDSA's signature is written
in DER by `atomos-cryptography`'s own writer in safe Rust, so that
`ECDSA_SIG_*` stays outside the binding.

## Amendment (2026-12-30, block oaepbinding): RSA-OAEP for a TPM credential's seed

The coordinator's ruling of 2026-12-28 on block tpmkeys' review (its
finding 3): a credential is made for an RSA endorsement key too, so that a
TPM whose only certificate is the EK Credential Profile's L-1 (RSA 2048),
H-6 (RSA 3072) or H-7 (RSA 4096) can be challenged (TPM 2.0 Part 1, §24).
Such a key's seed is not agreed but encrypted to it by RSAES-OAEP, under
the key's name algorithm as OAEP's digest and its MGF1's and the label
`IDENTITY` with its terminating nought (Part 1, Annex B.10.3).

The binding gained, through the generator and `bindings.list`,
`EVP_PKEY_encrypt_init`, `EVP_PKEY_encrypt`, `EVP_PKEY_CTX_set_rsa_oaep_md`
and `RSA_PKCS1_OAEP_PADDING`, the last a row of "The grant" point 3's table
of class `Exception`: below the standard as all RSA is, reached because
the TPM dictates it (EX-3, keys inside a TPM): the twelve rows that point
counts are thirteen. EX-3's row in `atomos-cryptography`'s policy names
the keys it covers -- P-256 and RSA-2048 of the low range, which every
PC's TPM makes, and P-384, RSA-3072 and RSA-4096 of the high range, which
makers certify beside them or instead -- and the OAEP an RSA key's seed is
encrypted by; only the TPM's own keys cite it, which the policy's test and
this table's hold (the coordinator's ruling of 2026-12-30 on this block's
review). It is reached by one
function, `tpm_credential::encrypt_seed`, beside the credential's AES-CFB in
the module bound to that construction: it takes an RSA key alone, a name
algorithm of SHA-256, SHA-384 or SHA-512 and the label as a C string, so
that its nought is never forgotten. The context's encryption
(`PkeyCtxRef::encrypt_init`, `set_rsa_oaep`, `encrypt`) is crate-private,
a `compile_fail` doctest of the module holding it so: the binding offers no
RSA encryption of another padding or purpose, and no RSA decryption at all
-- the TPM decrypts. The label is set through the one checked setter of a
parameter, `pkey_ctx::set_param` (moved there from `sign`), which asks the
operation's settable parameters first, so that a label OpenSSL did not
know would be refused rather than dropped. Held by tests: the `openssl`
command's own decryption opens the seed under the same digest and label,
and refuses it under another label, the label without its nought and
another digest (atomos-openssl); `atomos-cryptography`'s credential for an
RSA key of each of the three sizes is the one the seed that decryption
gives seals; and swtpm opens a credential made without a TPM for its L-1
key, kept and made, for any secret, and refuses one made for another Name
(atomos-tpm).

## Amendment (2026-12-26, block opensslfloor): the floor at the release atomos's calls need, and associated data before the data

**Why.** The owner, in writing, 2026-12-26 12:00: when adopting, always
optimise for speed, security and stability, and that holds for packages
already adopted too. Read against that, the binding's floor was OpenSSL
3.5.0: `init_crypto`, which `init` calls first, compared
`OpenSSL_version_num` with 3.5.0, and the loader's gate, the symbol version `OPENSSL_3.5.0`, cannot tell patch
releases apart, since every 3.5 release exports the same versions. A
library of 3.5.0 to 3.5.9 therefore ran, though calls atomos makes reach
defects fixed since. And a cipher context took associated data at any
point of a message, which OpenSSL before 3.5.10 left out of AES-SIV's tag
when it came after the plaintext, answering success.

**The floor.** `raw::libcrypto::MINIMUM_VERSION` is 3.5.10
(`0x305000a0`), checked by `init_crypto` -- which `init` calls first --
before anything else is called; `VERSION_GATE` stays at
`OPENSSL_3.5.0`, the newest symbol version a 3.5 library has. The
defects of the series a call of atomos meets -- today, or through the
binding's interface, which a caller may use as its documentation allows
-- each with the upstream release that fixed it, read from OpenSSL
3.5.10's own `NEWS.md` and `CHANGES.md` (Debian's changelog names other
versions where it carried a fix as a backport onto an earlier release);
`MINIMUM_VERSION`'s documentation holds the same table:

| Fixed in | Defect | Where a call of atomos meets it |
|---|---|---|
| 3.5.5 | CVE-2025-66199: a TLS 1.3 `CompressedCertificate` allocates up to 22 MiB before its size is checked | today: every TLS endpoint over a libssl built with zlib or zstd (Debian's; the OpenSSL recipe builds `no-comp`) |
| 3.5.7 | CVE-2026-7383: a heap overflow in the multibyte string conversion (`ASN1_mbstring_ncopy`) | today: a foreign certificate's names read (`ASN1_STRING_to_UTF8`), a name written (`X509_NAME_add_entry_by_NID`) |
| 3.5.7 | CVE-2026-34180: a heap over-read of a DER element longer than 2 GiB | today: every DER reader of a foreign certificate or key |
| 3.5.7 | CVE-2026-45446: the tag of an empty message in AES-GCM-SIV and AES-SIV, forgeable with any associated data | today: the vault's seal over nothing (Q-100); NTS's request, which seals no plaintext |
| 3.5.9 | (no CVE) `EVP_DecryptFinal` answers a stale success for AES-SIV after an earlier message opened on the same context | through the binding: a `CipherCtx` kept across messages (NTS makes one a message today) |
| 3.5.10 | CVE-2026-88823: AES-GCM-SIV takes a piece of associated data of no length as a reset of the pieces before it | through the binding: `CipherCtx`'s associated data in pieces (the seal gives its own in one) |
| 3.5.10 | CVE-2026-95692: AES-GCM-SIV reads past an IV shorter than its nonce and cuts a longer one | nowhere: `CipherCtx` refuses an IV of another length before OpenSSL reads one |
| 3.5.10 | CVE-2026-120666: AES-SIV leaves associated data given after the plaintext out of its tag | nowhere: `CipherCtx` refuses associated data after the data |

The defects a call of atomos meets today are all fixed by 3.5.7; 3.5.10
is the floor for CVE-2026-88823, which the binding's interface reaches,
and the two that `CipherCtx` now refuses before OpenSSL sees them are held
by the floor too. Named in the strand that found this, or by the series,
and met by no call of atomos: CVE-2026-31789 (3.5.6), a hexadecimal
conversion of a large OCTET STRING, overflows on 32-bit platforms alone,
and atomos builds for x86-64; CVE-2026-107493 (3.5.10) hurts only a
caller of `PEM_X509_INFO_read_bio_ex` that passes a stack of its own,
which OpenSSL's own loaders do not and atomos binds no such call;
CVE-2026-2673 (3.5.6) misplaces a server's group tuples only where its
list says `DEFAULT`, which no list of atomos's does; the CRL defects of
the series (CVE-2026-28388, -35189, -121482) are met only where a store's
CRLs are checked, which no verification of atomos's asks for.

**The rule.** The floor is raised in the commit that learns of a fix
atomos's calls need: the `deps` stage's reading of a new OpenSSL release,
or a row added to this table and to `MINIMUM_VERSION`'s, which a test of
atomos-openssl holds to the same rows. A distribution's backport that
keeps an older version number is refused on purpose: the number is all a
program can read of a library.

**Where Debian's libssl still runs.** atomos's images carry atomos's own
OpenSSL, at the floor by its recipe, from stage B5 of decision 0300 on,
which ends the package path; its program on other systems from the
archive of D-20261225-0919 on (one archive that brings all it needs,
which leaves the host only its glibc; carried by block 05-hoststore,
amending decision 0069). Until then both take Debian 13's libssl
(`libssl3t64`), 3.5.10 from trixie-security, and the floor holds there
so:

- the release package depends on `libssl3t64 (>= 3.5.10)` beside
  `$auto` (`crates/atomos-cli/Cargo.toml`): dpkg-shlibdeps reads symbol
  versions, which name 3.5.0 at most, so `$auto` alone would let apt
  install the package beside a libssl `atomos` refuses at its start. A
  test of atomos-openssl holds the package's version to
  `MINIMUM_VERSION`, and the package stage counts the name once;
- an image's project lock that pins `libssl3t64` below the floor is not
  refused yet: its programs would refuse to start at their first call of
  OpenSSL. Roadmap M4.224 refuses such a lock before the build, naming
  the package, its version and the floor;
- every build VM and the router's VM run 3.5.10 (`3.5.10-1~deb13u1`,
  read 2026-12-26: the lane 21 of the 23 build VMs, the release VM among
  them, the coordinator the other two and the router's VM). The test
  laptop's image is open: QA reads its libssl from the image's own list.

**Associated data before the data, by construction.** `CipherCtx` is a
type of its own around OpenSSL's object and keeps its message's phase:
once data went through it (an update with an output) or the message was
finished, associated data is refused (`Refusal::OutOfOrder`) until a key
or an IV starts the next message; an initialisation with neither leaves
the phase as it was. Its borrowed form, `CipherCtxRef`, is gone, so no
update passes the phase. AES-SIV's associated data stays a vector of
strings, one update each (RFC 5297's S2V), as many as come before the
data. No caller changed: the seal, NTS, `symm`, HPKE's context and
QUIC's packet protection and Retry tag give their associated data first;
the object's stream, QUIC's header protection and the TPM credential's
AES-CFB give none. Held by a state-transition test over ChaCha20-Poly1305,
AES-256-GCM-SIV and AES-128-SIV both ways, a property that associated
data in up to five pieces, pieces of nothing among them, seals as the
whole of it, RFC 8439's and RFC 8452's vectors with their associated data
in pieces, and Wycheproof's empty messages for both AEADs of the seal and
of NTS. The seal's time did not change (measurement 0421).

## Amendment (2026-12-30, block normeditions2): the edition of RFC 9846, and where the closure departs from it

**The edition.** RFC 9846 (July 2026) obsoletes RFC 8446 as TLS 1.3's
specification, and atomos cites the newest edition (block normeditions).
This record's citations of RFC 8446 by section read in RFC 9846 as follows;
each keeps its number:

- The proof in the amendment of 2026-12-23, "RFC 8446 section 6.1": RFC
  9846 section 6.1, "Closure Alerts". Corrected in place, below.
- The oracle of that amendment's tests, "RFC 8446 sections 5.2 and 6.1":
  RFC 9846 sections 5.2, "Record Payload Protection", and 6.1. Left as
  written. It judges the reader -- the peer's `close_notify` alone reads as
  the end, and every other end is `Truncated` -- which is what section 6.1
  gives the alert to mean, and the test itself
  (`crates/atomos-openssl/src/raw/ssl/tests.rs`, `mod end`) names RFC 9846
  already.
- The tickets' amendment of 2026-12-25, "RFC 8446 appendix C.4": RFC 9846
  appendix C.4, now titled "Client and Server Tracking Prevention", whose
  rule that a server issues a new ticket with every connection is
  unchanged. Left as written; the code it describes was taken out on
  2026-12-26.

**The closure departs from RFC 9846 section 6.1.** The clause requires
each party to send `close_notify` before it closes its write side of the
connection, unless it has sent an error alert already. The rule of the
writers in the coordinator's ruling of 2026-12-23 22:42 (with D-20261223-1551,
the amendment of 2026-12-23 above) closes "after a complete message, an
answer or an error record, and after nothing else": a connection that
failed after its handshake, or a peer that left before its message ended,
is dropped with no alert at all, neither `close_notify` nor an error alert.
Where OpenSSL finds the fault itself, in the handshake or in a record it
cannot open, it sends its own error alert as before; the departure is the
end atomos's code chooses. It has two reasons. OpenSSL 3.5 has no public
call that sends an error alert after the handshake: the alert functions of
its `ssl.h` (3.5.10) name an alert and send none. And a `close_notify`
would present a cut as a whole end, which the strict reader above takes
for the complete stream. By the coordinator's ruling of 2026-12-29 16:17
on norms-r1 (D1), the cut is kept, as the safer end: the peer reads it as
`Truncated`, never as complete. The alternative, binding OpenSSL's
internal alert path (about a day), would take into the binding a function
OpenSSL's headers do not offer, where this record binds a listed set of
symbols from them. What it costs: a peer cannot tell from the end whether
atomos's side failed or the network cut the connection; both read as a
truncation.

**Corrected in place.** The proof's sentence in the amendment of
2026-12-23 read: "RFC 8446 section 6.1: each party must send
`close_notify` before it closes its write side; an end without it is the
truncation the alert exists to expose." It cited as support the clause the
closure rule departs from, and now reads: "RFC 9846 section 6.1 (RFC
8446's, when this was written) gives the alert its meaning: unless a party
has sent an error alert, it sends `close_notify` before it closes its
write side, so an end without either is the truncation the alert exists
to expose. The clause gives the alert its meaning and does not support the
closure rule below, which departs from it where a connection fails
(amendment of 2026-12-30)." No other sentence of this record cites section
6.1 for the closure: the tests' oracle above judges the reader, and the
rule of the writers cites no clause.

## Amendment (2026-12-25, block openpgpstream): a digest fed in parts, and RSA verified over a digest

**Ruling** (coordinator, 2026-12-25, answering the block's question before
any binding was added, within the owner's grant of 2026-12-22 -- "a
function of OpenSSL's that atomos needs later is added there, with its
symbol in `bindings.list`, its `SAFETY` comment and its tests"): five
symbols at most, inside `raw` alone, each precondition named in its
`SAFETY:` comment and pinned as roadmap M0.269 pins every site of the
crate -- the coordinator ruled on the block's review (2026-12-25) that
this crate-wide pinning discharges the condition, since an OS row of
`ci/unpinned-preconditions.tsv` names a precondition of the whole crate,
which no one site's test can retire; a digest that takes any algorithm
stays inside `atomos-cryptography`, which offers SHA-1 and SHA-224 only
by its purpose-bound types. The block is ordered after foldfleft's
(f9317940eb), which declares `EVP_DigestInit_ex` and `EVP_DigestFinal_ex`
for `sha::Sha256`: both types stay, each over the same three calls.

**Why.** An OpenPGP signature is over the signed data, then its own
hashed part and trailer (RFC 9580, 5.2.4). `atomos-cryptography` offered
SHA-384 and SHA-512 only at once, and an RSA check only over the message,
so the engine copied a release's file and the trailer into one buffer:
a release of 1 GiB cost 1 GiB more, one signed decompressed 2 GiB more
([measurement 0375](../measurements/0375-a-source-verified-without-a-second-copy.md)).
The streaming `Verifier` alone would not serve: the two bytes a signature
carries of its digest (gpgv refuses a mismatch), an Ed25519 version-4
signature, which signs the digest itself, and a revocation over SHA-1 or
SHA-224 all need the digest, which a verifier never gives back.

**What is taken in**, from rust-openssl 0.10.83 and trimmed as the rest:

- `hash::Hasher` over `EVP_DigestInit_ex`, `EVP_DigestUpdate` and
  `EVP_DigestFinal_ex`, without its states, its `Clone` and `Write`:
  `finish` takes the hasher, so nothing is fed after the digest was read
  and nothing is reset. The S3 protocol's checksums took the same
  `Hasher` in first (roadmap M23.1, this crate's ATTRIBUTION.md), and it
  stood on the tree when this block was laid (2026-12-31, train
  foldtrainb48): the one `Hasher` serves both, nothing of it added.
- `PkeyCtxRef::{verify_init, set_signature_md, verify}` over
  `EVP_PKEY_verify_init`, `EVP_PKEY_CTX_set_signature_md` and
  `EVP_PKEY_verify`: RSA PKCS #1 v1.5 checked over a digest computed
  once, its `DigestInfo` naming the algorithm -- what `EVP_DigestVerify`
  does after hashing, without hashing the data a second time.
  `set_signature_md` takes a `MessageDigest`, as the `Verifier` does.

Three symbols come with them: `EVP_PKEY_CTX_set_signature_md`,
`EVP_PKEY_verify_init` and `EVP_PKEY_verify`; `hash::Hasher` calls
`EVP_DigestInit_ex` and `EVP_DigestFinal_ex`, which foldfleft's
`sha::Sha256` brought: of the five symbols the ruling allows, three are
new in `bindings.list`. Their `unsafe` blocks rest on OS-2 to
OS-6, each named in its `SAFETY:` comment; like every other site of the
crate, they are pinned by no test that says `Verifies:` an id yet -- OS-1
to OS-11 are rows of `ci/unpinned-preconditions.tsv` until roadmap M0.269
pins them crate-wide, which the ruling above takes as its condition met
-- and their contracts are held by the crate's tests: a
digest fed in every split equal to `EVP_Digest` of the whole, for each
algorithm a signature names (`hash`, `tests/core.rs`'s property); an RSA
signature over a digest holding for that digest and algorithm alone, a
changed signature and another algorithm's `DigestInfo` refused, a context
not prepared and a key that verifies nothing refused (`pkey_ctx`). The
one-shot `sha::sha224` stays, though `atomos-cryptography` no longer
calls it: the binding offers what makes sense, not only what atomos calls
today (roadmap M4.121, the grant), and it is held to its known answers
and to `EVP_Digest` there.

**What atomos-cryptography offers.** `digest::Digesting<D>`, a digest fed
in parts, and `digest::Digested<D>`, its result with its algorithm, for
`D` the sealed `SignatureDigest`: `Sha2` (any signature) or `Revoking`
(an OpenPGP revocation alone). `PublicKey::verify_rsa_with` and
`verify_rsa_revocation` take a `Digested` of their set, so an RSA
signature is verified only over a digest computed here, of the algorithm
it says. `Revoking::of`, the one-shot form of a revocation's digest, is
gone: a revocation's digest is computed one way. `Sha2::of`, a
signature's SHA-2 of bytes in memory at once under the format that names
it, stays for the formats that sign such bytes -- SSHSIG, ECDSA, CMS,
XAdES -- which hand OpenSSL the message itself; OpenPGP's signatures,
over a file of any length, are digested in parts alone.

## Amendment (2026-12-31, block forwardingkey): a key whose signature its holder makes

**Why.** The edge's key process holds the edge's TLS keys apart from the
programs that serve TLS, and a TPM holds others (07-edgekeys items 2 to
2b; roadmap M5.290): a TLS server of atomos must present a certificate
whose private key it never holds. OpenSSL's way to that is its provider
interface: a key of a provider of the program's own, whose signature the
provider makes however it will.

**What.** The binding gained, through the generator and `bindings.list`,
OpenSSL 3.5's provider interface for one built-in provider
(`OSSL_PROVIDER_add_builtin`, `OSSL_PROVIDER_load` into a library context
of its own, `OSSL_LIB_CTX_new`; the dispatch tables of a key management
and of a signature, and the parameters they read and answer), its
asynchronous jobs (`ASYNC_pause_job` and the wait context's descriptors;
`SSL_MODE_ASYNC`, `SSL_ERROR_WANT_ASYNC`, `SSL_get_all_async_fds`), and
the error queue's writers (`ERR_new`, `ERR_set_debug`, `ERR_set_error`), so
that a holder's refusal is said in the handshake's error. The provider is
`raw/forwarding/`, beside `raw/quic/` and of its kind: `extern "C"`
functions in static tables that OpenSSL calls, each `unsafe` with its
`SAFETY:` comment and each panic contained before it reaches C, then
resumed on the caller's thread once the call into OpenSSL has returned
(OS-13); a function's type is cast to the table's one untyped entry as
`core_dispatch.h` declares every entry, and back by OpenSSL by the entry's
number alone, each entry written out as `raw/quic/`'s are (D-20261224-1337),
with no macro. Its key holds a certificate's public part and a holder
(`forwarding::Forward`) alone, never a private part, and its digest-sign
hands the holder the whole of what is signed, never a digest; its
signature's name is the crate's own (`ATOMOS-FORWARDED-ECDSA`), so that
no key of the default library context reaches it. While the holder
answers, the handshake's asynchronous job is paused on the holder's
connection and a deadline's alarm, whose descriptors the session hands
its caller borrowed for as long as the job waits (OS-14). The key
management imports a key and answers its parameters, and exports
nothing: OpenSSL matches it to its certificate by importing the
certificate's key. A job runs on a stack of the crate's own, a mebibyte
set by `ASYNC_set_mem_functions` before OpenSSL makes the first, as
OpenSSL's own 32 KiB have no guard page; it is resumed on the thread it
paused on alone, as OpenSSL ends a job on that thread's stack -- a step of
the session on another is refused (`ssl::Error::Moved`); a read or a
write makes the handshake first (`SSL_is_init_finished`,
`SSL_do_handshake`), so that no job keeps its buffer, and a session leaves
the asynchronous mode once its handshake is done (`SSL_CTRL_CLEAR_MODE`);
a session let go on its thread ends its job (`SSL_waiting_for_async`);
one let go on another leaves its job paused for ever, holding one of its
key's signatures in flight (REQ-CRYPTO-287 says it; the edge's workers keep
a session on one thread).

**The stacks' ruling (the coordinator, 2026-12-31, D-20261227-1526-33:
`unsafe` in the sanctioned raw modules is the coordinator's to allow).**
Allowed: the jobs' stacks taken from Rust's allocator, of one fixed
`Layout`, a mebibyte, and handed to OpenSSL by `ASYNC_set_mem_functions`.
The reason: OpenSSL's own default is a smaller block of the heap with no
guard page either, so the allocator's stacks guard no less and are
thirty-two times larger, while a guard page would need a second syscall
path (`mmap`, `mprotect`) in this crate, which has none. A stack is zeroed
when it is made, at no cost where the allocator maps it fresh (its pages
are zero, and the system backs those a job touches alone), and at a
mebibyte cleared and resident where it reuses a block of its heap (glibc
does once a freed mapped block has raised its threshold); either way once
for each stack, as OpenSSL keeps a thread's ended jobs with their stacks
for its next. It is zeroed so that how deep a job's calls reached is
read from it (`forwarding::deepest_job_stack`): a signature on the
deepest path -- the
handshake, the provider, the key object and atomos-signer's holder over
its socket -- reaches less than half of it, which a test of each crate
holds. No algorithm
was added: what is signed is ECDSA, by the holder, and what OpenSSL
verifies is unchanged. `atomos-cryptography`'s `tls::forwarding` is the
one key object over it (REQ-CRYPTO-286 to REQ-CRYPTO-288).
