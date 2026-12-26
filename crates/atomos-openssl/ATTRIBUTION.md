# Attribution

This crate, OpenSSL 3.5 behind a safe interface, is adopted code: the
`openssl` crate of **rust-openssl 0.10.83** (repository
<https://github.com/rust-openssl/rust-openssl>, crates.io's
`openssl-0.10.83.crate`, SHA-256
`5afbb421262f92493420c49d81f59a59357241666f42859ed77403785685df51`), taken
in, trimmed to OpenSSL 3.5 and newer and to what atomos calls, and
restructured, as the owner's decision of 2026-12-22 and decision 0261
record. rust-openssl is named here as the origin only; the code is atomos's
own, held to atomos's whole standard, and compatible with nothing upstream.
Upstream's fix of 2026-12-18 for a short signing buffer, commit `9c5f077`
("Fix out-of-bounds write when signing into a short buffer", after 0.10.83),
is taken over where it touches code kept here.

Nothing of `openssl-sys` (MIT) is taken: OpenSSL's C interface is generated
by bindgen from OpenSSL's own headers (`raw::ffi`, from `bindings.list`
and `bindings.h` by `generate/generate.sh`), and what the headers
define as a macro is written from the headers (`raw::header_macros`).

## Licence

rust-openssl's `openssl` crate is licensed under the Apache License 2.0, as
is this crate; its notice, word for word from the crate's `LICENSE`:

    Copyright 2011-2017 Google Inc.
              2013 Jack Lloyd
              2013-2014 Steven Fackler

    Licensed under the Apache License, Version 2.0 (the "License");
    you may not use this file except in compliance with the License.
    You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing, software
    distributed under the License is distributed on an "AS IS" BASIS,
    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
    See the License for the specific language governing permissions and
    limitations under the License.

`raw::foreign` follows **foreign-types 0.3.2** and
**foreign-types-shared 0.1.1** by Steven Fackler (SHA-256
`f6f339eb8adc052cd2ca78910fda869aefa38d22d5cb648e6485e4d3fc06f3b1` and
`00b0228411908ca8685dba7fc2cdd70ec9990a6e753e89b6ac91a84c40fbaf4b`),
licensed MIT or Apache 2.0 at the licensee's choice; this crate takes them
under the Apache License 2.0. OpenSSL 3's headers, which `ffi.rs` and `header_macros.rs`
are made from, are under the Apache License 2.0 (OpenSSL's `LICENSE.txt`,
Debian's `/usr/share/doc/libssl-dev/copyright`). The licence's text is in
`LICENSES/Apache-2.0.txt`. The test certificates and keys under
`tests/fixtures/tls/` are rust-openssl's `openssl/test/` files, unchanged.

## What was taken, and how it changed

Upstream is watched as decision 0125 watches adopted code
(`ci/adopted.tsv`, `ci/adopted.py`): the code follows rust-openssl 0.10.83,
foreign-types 0.5.0 and foreign-types-shared 0.3.1, read on 2026-12-22, and
a later release that changes a file named below fails the `deps` stage until
it is read. Of the two foreign-types releases since the versions taken,
foreign-types-shared 0.3.1 made the two traits `unsafe` with their
contracts written out, added `into_ptr`, and asserts a non-null pointer in
a debug build -- the contracts are `raw::foreign`'s OS-3 to OS-5, the
assertion is in it, and `into_ptr` is nothing atomos calls; foreign-types
0.5.0 moved its declaring macro into a procedural macro crate, which
nothing here takes (`raw::foreign`'s macros are rust-openssl's).

All of the modules are under `raw`, the one module of the crate that may
say `unsafe` (CONTRIBUTING §3), and the crate's root re-exports them so
that every public path is rust-openssl's (`atomos_openssl::x509::X509`).
File by file, the upstream file each module follows:

- rust-openssl `src/asn1.rs`, `src/base64.rs`, `src/bio.rs`, `src/bn.rs`,
  `src/cipher.rs`, `src/cipher_ctx.rs`, `src/derive.rs`,
  `src/ec.rs`, `src/error.rs`, `src/ex_data.rs`, `src/hash.rs`,
  `src/kdf.rs`, `src/md.rs`, `src/memcmp.rs`, `src/nid.rs`,
  `src/ossl_param.rs`, `src/pkcs5.rs`, `src/pkey.rs`, `src/pkey_ctx.rs`,
  `src/rand.rs`, `src/rsa.rs`, `src/sha.rs`, `src/sign.rs`,
  `src/stack.rs`, `src/string.rs`, `src/symm.rs` and `src/util.rs` -> the
  `raw` module of the same name;
- rust-openssl `src/lib.rs` -> the crate's root (the module list and
  `cvt`, `cvt_p`, `cvt_n`) and `raw::init`;
- rust-openssl `src/macros.rs` -> `raw::macros` (DER and PEM) and
  `raw::foreign` (the two declaring macros);
- rust-openssl `src/ssl/mod.rs`, `src/ssl/bio.rs`,
  `src/ssl/callbacks.rs`, `src/ssl/connector.rs` and `src/ssl/error.rs`
  -> `raw::ssl` and its modules of the same names (upstream's `test/`
  directory, rewritten, as `raw::ssl::tests`);
- rust-openssl `src/x509/mod.rs`, `src/x509/extension.rs`,
  `src/x509/store.rs` and `src/x509/verify.rs` -> `raw::x509` and its
  modules of the same names (upstream's x509 tests in `raw::x509`'s tests);
- foreign-types `src/lib.rs` and foreign-types-shared `src/lib.rs` ->
  `raw::foreign` (the owner and borrowed-form traits).

Left out whole: `aes`, `cms`, `conf`, `dsa`, `ecdsa`, `encrypt`, `lib_ctx`,
`envelope`, `fips`, `md_ctx`, `ocsp`, `pkcs12`, `pkcs7`, `provider`,
`srtp` and `version`, which atomos does not reach, and the build script; and `dh`, with
`SslContextBuilder::set_tmp_dh` and `SslAcceptor::mozilla_intermediate_v5`,
which loaded its `ffdhe2048`: no Diffie-Hellman group of a caller's own is
read (decision 0261). `raw::secret_service`, the Secret Service's fixed
group and cipher (decision 0242), is atomos's own, written over
`EVP_PKEY_fromdata` and the crate's `derive` and `symm`, not taken from `dh`.

Changed throughout:

- **One library, one version.** Every branch for LibreSSL, BoringSSL,
  AWS-LC or an OpenSSL before 3.5 is removed and every branch for 3.0 to
  3.5 made unconditional, `cfg_if!` resolved the same way; the
  configuration is Debian 13's (`OPENSSL_NO_IDEA` the one `osslconf` that
  holds).
- **Trimmed to what atomos reaches.** Every function, method, constant,
  type, enum variant and field that `atomos-cryptography` (its library,
  unit and integration tests, all features) does not reach, directly or
  through what it calls, is removed, and so is every trait implementation
  it builds without (the conversions between key types, the arithmetic
  operators and orderings of `BigNum` and `Asn1Time`, `Write` for the
  hashers and signers, most of a stack's iterators), and every flag of a
  flag set it does not name. The upstream tests of what stays are kept,
  rewritten where they reached what went through a removed helper; the
  tests and examples of what went are removed.
- **Borrowed-only types.** An OpenSSL type atomos only ever borrows
  (`Asn1StringRef`, `X509NameEntryRef`,
  `X509AlgorithmRef`) is declared without its owner, by
  `foreign_type_ref_and_impl_send_sync!` in `raw::foreign`.
- **No helper crates.** `foreign-types` became `raw::foreign` (its traits
  and the two declaring macros of rust-openssl's `macros.rs`, together);
  `openssl-macros`' `#[corresponds]` attributes are dropped; `cfg-if` is
  resolved; `openssl-sys`' `init` is `raw::init`, which also refuses a
  library older than 3.5.10, the first release of the 3.5 series with
  every fix atomos's calls need (`raw::MINIMUM_VERSION`'s table; 3.5
  until 2026-12-26), beside `raw::VERSION_GATE`, which makes the dynamic
  loader refuse one older than 3.5.
- **The C interface's own types.** Where bindgen declares a type other than
  `openssl-sys` did, the safe layer follows the header: the option, mode
  and flag constants are converted to their sets' types (`as _`, `c_ulong`,
  `c_uint`); `point_conversion_form_t` is an integer with named constants
  rather than a Rust `enum`, so that no value OpenSSL returns is undefined
  behaviour; `GENERAL_NAME`'s `d` is the header's union, written and read
  through its pointer member; a callback's type is the header's `Option` of
  a function (`CRYPTO_EX_free`, `BIO_meth_set_write`), in place of
  `openssl-sys`' `__fixed_rust` declarations; OpenSSL 3 has no function
  codes, so an error's text says `func(0)` where `ERR_GET_FUNC` was read.
- **No panic where a caller can be told.** A length beyond a C `int`, a
  string with a NUL, a buffer shorter than OpenSSL may write, a cipher
  context asked about before it has a cipher: each is an `ErrorStack` of
  the crate's own (`ErrorStack::refused`), not an assertion or an
  `unwrap`, wherever the function answers a `Result`; its kind is a
  variant of `error::Refusal`, which a caller matches
  (`ErrorStack::refusal`), never the words. Base64's encoder and
  the random fillers work in pieces, so no length is too long for them;
  `memcmp::eq` answers "not equal" for two lengths instead of panicking.
- **The core trimmed further.** `hash::Hasher`'s states are gone:
  `Hasher::finish` takes the hasher, so nothing is fed after the digest
  was read and nothing is reset, and its `Clone`, `Write`, XOF, `Send`
  and `Sync` are left out (decision 0261, amended 2026-12-25). It takes
  the algorithm a caller names, over the digest calls `sha::Sha256`
  takes SHA-256 through. `hash::hash` is one `EVP_Digest` call, and
  `hash::hash`, `Hasher::finish` and a certificate's digest are written
  through `DigestBytes::written`, which bounds the length OpenSSL
  reports. `symm` keeps only `encrypt_aead` and `decrypt_aead` over its
  two ciphers (AES-256-CBC, ChaCha20-Poly1305), which refuse the one with
  no tag, and `encrypt_pbes2`, AES-256-CBC alone, in place of `encrypt`
  over any cipher; its `Crypter`, `Mode`, the CCM and OCB branches and the
  key and IV length setters (which those two ciphers refuse) are gone, and
  a key or IV of another length than the cipher's is refused. `Cipher`
  (`cipher`) fetches three ciphers, each by a function of its own name
  (`aes_256_gcm_siv`, `aes_128_siv`, `aes_256_siv`), in place of `fetch`
  of any name. `Md` holds no
  digest of its own (OpenSSL's are static). `ErrorStack::put` and
  `Error::put` are gone, and an error's data is always copied off
  OpenSSL's queue. The `unsafe` `cipher_update_unchecked` and
  `cipher_final_unchecked` are folded into the checked calls.
- **A soundness fix.** `CipherCtxRef::cipher_update` with no output, which
  rust-openssl documents as additional authenticated data, handed OpenSSL
  a null output for any cipher; a cipher that is no AEAD one writes
  through it. Without an output, the cipher must now be an AEAD cipher
  (`EVP_CIPH_FLAG_AEAD_CIPHER`), and is refused otherwise.
- **Associated data before the data (2026-12-26, block opensslfloor).**
  rust-openssl's `CipherCtx` took associated data at any point of a
  message; OpenSSL before 3.5.10 left AES-SIV's late associated data out
  of the tag while it answered success (CVE-2026-120666). `CipherCtx` is
  now a type of its own around OpenSSL's object that keeps the message's
  phase: associated data after the data or after the message was
  finished is refused (`Refusal::OutOfOrder`) until a key or an IV starts
  the next message. `CipherCtxRef`, the borrowed form every update went
  through, is gone, so that no update passes the phase; every method of
  the context is `CipherCtx`'s.
- **Secrets and refusals.** A PEM reader handed no passphrase refuses an
  encrypted PEM through a callback of its own (`util::refuse_passphrase`)
  where rust-openssl handed OpenSSL none, whose default asks the terminal;
  every passphrase callback refuses (-1) rather than answering the empty
  passphrase (0) where its closure fails; `private_key_from_pem_passphrase`
  writes the passphrase into OpenSSL's buffer through the callback, not a
  `CString` copy of its own left on the heap, and takes a NUL inside it as
  a byte. A parameter array (`OSSL_PARAM`) wipes the values it copied --
  a KDF's key and password, a key's seed -- before it is freed. An AEAD
  tag of another length than 16 bytes is refused, never checked on fewer
  bytes. `X509StoreContext::{init, verify_cert}` are the owner's, not the
  borrowed form's a verification callback is handed, which could free the
  chain OpenSSL is walking. `SubjectAlternativeName::build` takes no
  context it never read. `X509VerifyParamRef::set_auth_level` is added, and
  `X509VerifyParamRef::set_purpose` over `X509_VERIFY_PARAM_set_purpose`,
  its purposes an enum of the two TLS handshakes (`X509Purpose`), and the
  host flag `X509CheckFlags::NEVER_CHECK_SUBJECT`; `X509Ref::extended_key_usage`
  over `X509_get_extended_key_usage`, its TLS bits `X509ExtendedKeyUsage`
  and `None` for the extension's absence.
- **The error queue of a TLS call.** The thread's queue of OpenSSL's
  errors is emptied before every `SSL_connect`, `SSL_accept`,
  `SSL_read_ex`, `SSL_write_ex` and `SSL_shutdown`, as `SSL_get_error(3)`
  asks, and read whole after every failure: rust-openssl read it only for
  some outcomes, and an entry a failed write left (a reset met) made the
  next read answer the peer's alert as the stream's end.
- **The end of a TLS stream** (decision 0261, amended 2026-12-23). The
  stream's BIO answers `BIO_CTRL_EOF` once a read of its stream brought
  nothing, which rust-openssl's never did, so that OpenSSL tells a stream
  that ended without the peer's `close_notify` from a failed one
  (`SSL_R_UNEXPECTED_EOF_WHILE_READING`); that end is the error
  `Error::Truncated`, read through `Read` as `UnexpectedEof`. rust-openssl
  read it, and a stream that failed with no error of its own, as the end
  of the data, so a stream cut inside its last record read as complete
  without the bytes of that record. Only the peer's `close_notify` reads
  as the end now.
- **Held to atomos's standard** (archreview-r35, 2026-12-24). The
  bindings are generated with `OPENSSL_API_COMPAT` 30500 and
  `OPENSSL_NO_DEPRECATED` (`bindings.h`), so that no function OpenSSL 3
  deprecated is declared at all: a key is generated, made from its parts
  and read through the provider interface -- `PKey::{generate_ec,
  generate_rsa}` over `EVP_PKEY_keygen` with its parameters,
  `PKey::{private_key_from_ec_components, public_key_from_ec_point,
  public_key_from_rsa_components}` over `EVP_PKEY_fromdata`, and
  `PKeyRef::{ec_curve, rsa_modulus, rsa_public_exponent}` over
  `EVP_PKEY_get_group_name` and `EVP_PKEY_get_bn_param` -- in place of
  `EcKey` and `Rsa`, which are gone with `PKey::{from_ec_key, from_rsa,
  ec_key, rsa}` (`rsa` keeps `Padding` alone); `PKeyRef::public_eq` is
  `EVP_PKEY_eq`, `Deriver::set_dh_pad` the parameter `pad`, and
  `sha::Sha256` an `EVP_MD_CTX` of SHA-256, not `SHA256_CTX`. The DER
  readers refuse bytes after the one encoding they read
  (`Refusal::TrailingBytes`), and `CipherCtx`'s initialisers a key or
  an IV of another length than the cipher's, which OpenSSL would read
  past or leave partly unread. `SslVersion`, `Unagreed`, `pkey::Id`,
  `rsa::Padding`, `bn::MsbOption`, `ec::PointConversionForm` and
  `pkey_ctx::NonceType` are written by name in their `Debug`. Gone, as
  nothing calls them: the `version` module, `SslRef::version2`,
  `symm::Cipher::iv_len`, `BigNumRef::{checked_add, checked_mul,
  is_prime_fasttest}`, the AES CCM and OCB identifiers and the Poly1305
  key identifier; every item no crate outside this one names is
  `pub(crate)`.
  Kept though only a test calls it: `BigNumRef::is_const_time`, a
  `#[cfg(test)]` method over `BN_get_flags`, the one symbol of
  `bindings.list` no shipped code calls. OpenSSL shows the constant-time
  flag in nothing a caller sees, so without it no test could tell
  `set_const_time` from a method that does nothing; the flag a secret
  number carries is what keeps its modular arithmetic out of the
  branches and table lookups that leak it by time.
- **Macros by path.** The declaring macros of `raw::foreign` and the
  DER and PEM macros of `raw::macros` are imported by path, not by
  `#[macro_use]`, and a declared type may be `pub(crate)`.
- **Rust 2024.** The edition's rules: an `unsafe` operation inside an
  `unsafe fn` is a block of its own, `gen` is a keyword, and items no
  caller outside the crate can name are `pub(crate)`.

Added for atomos:

- `PkeyCtxRef::{verify_init, set_signature_md, verify}` over
  `EVP_PKEY_verify_init`, `EVP_PKEY_CTX_set_signature_md` and
  `EVP_PKEY_verify`, taken from rust-openssl 0.10.83 (decision 0261,
  amended 2026-12-25, roadmap M4.158): an RSA signature verified over a
  digest computed once, piece by piece (`hash::Hasher`), whose
  `set_signature_md` takes a `MessageDigest` as the `Verifier` does; a
  verdict is read as the `Verifier`'s (`sign::verified`), with tests of a
  signature that holds, another digest, a changed signature, another
  algorithm's `DigestInfo`, a context not prepared and a key that signs
  nothing.

- `PkeyCtxRef::{encapsulate_init, encapsulate, decapsulate_init,
  decapsulate}` over
  `EVP_PKEY_encapsulate_init`, `EVP_PKEY_encapsulate`,
  `EVP_PKEY_decapsulate_init` and `EVP_PKEY_decapsulate`, the two output
  buffers of an encapsulation taken as a pair, with their tests: an
  ML-KEM-1024 round trip, the length probes, implicit rejection, short
  buffers refused, and draft-ietf-hpke-pq-05's appendix A.3 decapsulated to
  its shared secret (`pkey_ctx`).
- For RFC 10073's composite signature of ML-DSA-87 and ECDSA P-384
  (roadmap M4.16; M4.121's ML-DSA part pulled forward, 2026-12-23), taken
  from rust-openssl 0.10.83 and trimmed as the rest: `KeyType::ML_DSA_87`;
  `ec`'s `EcPoint` (`new`, `from_bytes`, `mul_generator`, `to_bytes`),
  `PointConversionForm::UNCOMPRESSED` alone, `EcGroupRef::order`, and
  the key of a scalar and a point and of a point alone (upstream's
  `EcKey::from_private_components` and `EcKey::from_public_key`, made
  `PKey`'s over `EVP_PKEY_fromdata` since), upstream's sound `mul_generator2`
  under the name its deprecated, unsound `mul_generator` (a shared
  `BigNumContext` that OpenSSL mutates) left free; and `NonceType` with
  `DETERMINISTIC_K` alone. Upstream sets a nonce type and an ML-DSA
  context string on `PkeyCtxRef`, reached through `md_ctx`, which this
  crate leaves out: here `Signer::{set_nonce_type, set_context_string}`
  and `Verifier::set_context_string` set them on the key context they
  hold, through one `EVP_PKEY_CTX_set_params`. Their tests are known
  answers: RFC 6979's P-384 key of appendix A.2.6, its point and its
  deterministic signature of "sample"; P-384's order and generator; RFC
  10073's ML-DSA-87 half, its seed's key and its signature under its
  context string alone (`ec`, `sign`).
- From `9c5f077`: `Signer::sign` and `Signer::sign_oneshot` check the
  output buffer against the signature's length before OpenSSL writes it,
  and its tests for HMAC and the one-shot form (`sign`; its Poly1305 test
  is left out, as atomos makes no Poly1305 key). Its
  change to `MdCtxRef::digest_sign_final` and `digest_sign` concerns
  methods atomos does not call, which are not kept.
- For Network Time Security (RFC 8915; the time service, roadmap M5.133,
  through `atomos-cryptography`'s `nts` and `tls::NtsClient`), taken from
  rust-openssl 0.10.83 on 2026-12-23 and trimmed as the rest:
  `SslContextBuilder::{set_alpn_protos, set_alpn_select_callback}`,
  `AlpnError` with `ALERT_FATAL` alone (named `Unagreed` here, as the
  workspace names no type by an Error suffix), `SslRef::{selected_alpn_protocol,
  export_keying_material}`, `X509VerifyResult::as_raw`, and
  `SslRef::param_mut` made public; AES-SIV's two sizes fetched by their
  own names, `Cipher::{aes_128_siv, aes_256_siv}`. Changed from upstream:
  a server's choice is refused with the fatal alert RFC 7301 section 3.2
  asks for -- `AlpnError::NOACK`, which went on with no protocol agreed, is
  not kept -- and so is a choice that is none of the client's protocols,
  whose entry of the client's own list is what OpenSSL is handed; the
  choice is kept in the context's extra data and reached through the
  callback's argument, not through `SSL_get_SSL_CTX`; its panic is caught
  at the boundary and resumed once the handshake has returned, as the
  verification's is (OS-8); and the length of a protocol list is never an
  assertion. Their tests: a protocol agreed on both sides, none asked of a
  client that offers none, a refusal, a choice not offered, a panic, a
  context whose choice was not kept, a list not of the wire's form, and
  the exporter's keys the same at both ends under RFC 8915's label and
  contexts and another under another (`raw::ssl::tests`).
- The tests of the binding itself: `bindings.list` and `ffi.rs` name the
  same symbols, the list is sorted, a version before 3.5 is refused, and
  the test program's own ELF image needs libcrypto's `OPENSSL_3.5.0`
  (`raw::tests`), and the header macros' arithmetic (`header_macros`).
- The preconditions OS-1 to OS-11 of `raw` (its module docs), which every
  `SAFETY:` comment names, and the tests that pin them, each saying
  `Verifies:` its id and each seen to fail with its precondition broken:
  the point forms are SEC 1's first bytes (`ec`, OS-1); each core
  constructor initialises OpenSSL first, in a process of its own
  (`raw::tests`, OS-2); an owner's borrowed form is its live object, and
  cannot outlive it, a compile-fail doctest (`raw::foreign`, OS-3); a null
  pointer is never wrapped (the crate's root, OS-4); an owner frees its
  object once (`raw::foreign`, OS-5); an answer beyond a passphrase's
  buffer is no passphrase (`raw::util`, OS-6); a string with a NUL inside
  is refused (`raw::ssl::tests`, OS-7); a passphrase callback's panic is
  resumed only after OpenSSL returned (`raw::util`, OS-8); every object
  type is `Send` and `Sync`, and one certificate and one key are read
  from two threads at once (`tests/x509.rs`, OS-9); every certificate
  read from DER changed by any one bit holds its required fields
  (`tests/x509.rs`, OS-10); a key holds the part its type says, and a
  public key has no private writer, a compile-fail doctest
  (`tests/pkey.rs`, `pkey`, OS-11). And property tests of base64 and of
  the digests' interfaces against each other (`tests/core.rs`).
