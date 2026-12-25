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
  `src/stack.rs`, `src/string.rs`, `src/symm.rs`, `src/util.rs` and
  `src/version.rs` -> the `raw` module of the same name;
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
`envelope`, `fips`, `md_ctx`, `ocsp`, `pkcs12`, `pkcs7`, `provider` and
`srtp`, which atomos does not reach, and the build script; and `dh`, with
`SslContextBuilder::set_tmp_dh` and `SslAcceptor::mozilla_intermediate_v5`,
which loaded its `ffdhe2048`: no Diffie-Hellman group of a caller's own is
read (decision 0261). `raw::secret_service`, the Secret Service's fixed
group and cipher (decision 0242), is atomos's own, written over
`EVP_PKEY_fromdata` and the crate's `derive` and `symm`, not taken from `dh`.
`raw::pem`, one PEM block of a label of the caller's over OpenSSL's generic
`PEM_write_bio` and `PEM_read_bio` (RFC 10073's composite public key, which
OpenSSL has no type of), is atomos's own too: rust-openssl reaches PEM only
through each type's own functions.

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
  library older than 3.5, beside `raw::VERSION_GATE`, which makes the
  dynamic loader refuse one.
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
  the crate's own (`ErrorStack::internal_error`), not an assertion or an
  `unwrap`, wherever the function answers a `Result`. Base64's encoder and
  the random fillers work in pieces, so no length is too long for them;
  `memcmp::eq` answers "not equal" for two lengths instead of panicking.
- **The core trimmed further.** `hash::Hasher` keeps `new`, `update` and a
  `finish` that takes the hasher, for `atomos-cryptography`'s protocol
  checksums -- S3's MD5, SHA-1, SHA-256 and SHA-512 over a body streamed
  past it (roadmap M23.1); its states, its reset, its `Clone`, its `Write`
  and the extendable-output calls are gone. `hash::hash` is one
  `EVP_Digest` call, and a certificate's digest is
  written through `DigestBytes::written`, which bounds the length OpenSSL
  reports. `symm` keeps only `encrypt_aead` and `decrypt_aead` over its
  two ciphers (AES-256-CBC, ChaCha20-Poly1305), which refuse the one with
  no tag, and `encrypt_pbes2`, AES-256-CBC alone, in place of `encrypt`
  over any cipher; its `Crypter`, `Mode`, the CCM and OCB branches and the
  key and IV length setters (which those two ciphers refuse) are gone, and
  a key or IV of another length than the cipher's is refused. `Cipher`
  (`cipher`) fetches four ciphers, each by a function of its own name
  (`aes_256_gcm_siv`, `aes_128_siv`, `aes_256_siv`, and `aes_256_gcm`
  since 2026-12-24, for the object seal), in place of `fetch`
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
  context it never read. `X509VerifyParamRef::set_auth_level` is added.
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
- **Macros by path.** The declaring macros of `raw::foreign` and the
  DER and PEM macros of `raw::macros` are imported by path, not by
  `#[macro_use]`, and a declared type may be `pub(crate)`.
- **Rust 2024.** The edition's rules: an `unsafe` operation inside an
  `unsafe fn` is a block of its own, `gen` is a keyword, and items no
  caller outside the crate can name are `pub(crate)`.

Added for atomos:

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
  `PointConversionForm::UNCOMPRESSED` alone, `EcGroupRef::order`,
  `EcKeyRef::public_key`, `EcKey::from_public_key` and
  `EcKey::from_private_components`, upstream's sound `mul_generator2`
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
  and its tests for HMAC, Poly1305 and the one-shot form (`sign`). Its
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
- For the reactor's TLS over sockets that do not wait and the edge's
  session tickets (decision 0381; decision 0261 as amended on
  2026-12-25), taken from rust-openssl 0.10.83 on 2026-12-25 and trimmed
  as the rest: `SslStream::{new, connect, accept, ssl_read, ssl_write}`,
  `ConnectConfiguration::into_ssl`, `SslContextBuilder::clear_options`,
  `SslRef::{session, set_session, set_alpn_protos}` with `SslSession`
  and no method of its, and `select_next_proto`. Changed from upstream:
  `SslRef::session` answers a session of the caller's own
  (`SSL_get1_session`), not one borrowed from the connection
  (`SSL_get_session`); `set_session` is safe, since OpenSSL takes a
  reference of its own and a session it cannot resume is one it makes
  anew; and the choice `select_next_proto` answers is always the
  client's own entry, which OpenSSL 3.3 and later point into the
  server's list for. Atomos's own, upstream having neither:
  `SslContextBuilder::set_session_timeout` (`SSL_CTX_set_timeout`, in
  seconds as a `u32`), and the ticket keys over OpenSSL 3's EVP callback,
  `SslContextBuilder::set_ticket_keys` over
  `SSL_CTX_set_tlsext_ticket_key_evp_cb`: the caller asked for a
  `TicketKey` to seal under or to open a ticket's name and IV by, its
  secrets drawn into a box of their own and wiped as it is dropped, a
  ticket opened answered with a new one issued in its place, and a
  panic caught at the boundary and resumed once the handshake has
  returned (OS-8). Their tests: a ticket sealed and opened under a key by
  its name and IV and replaced once opened, one whose key is not
  answered passed over for a full handshake, a panic of the keys, a
  choice from the client's list in the server's order, and a client's
  connection offering its own protocols (`raw::ssl::tests`).
- The tests of the binding itself: `bindings.list` and `ffi.rs` name the
  same symbols, the list is sorted, a version before 3.5 is refused, and
  the test program's own ELF image needs libcrypto's `OPENSSL_3.5.0`
  (`raw::tests`), and the header macros' arithmetic (`header_macros`).
- The preconditions OS-1 to OS-11 of `raw` (its module docs), which every
  `SAFETY:` comment names, and the tests that pin them: each core
  constructor initialises OpenSSL first, in a process of its own (OS-2);
  an owner frees its object once, a copy answered as null is never owned,
  and a borrowed form cannot outlive its owner, a compile-fail doctest
  (`raw::foreign`, OS-3 to OS-5); a passphrase callback's panic is resumed
  only after OpenSSL returned, and an answer beyond its buffer is no
  passphrase (`raw::util`, `tests/core.rs`, OS-6, OS-8); and property tests
  of base64 and of the digests' interfaces against each other
  (`tests/core.rs`).
