# 0384 -- KMS v2 at the pinned k3s: the spike's findings, the plugin's core and one protobuf wire

**Date:** 2026-12-25 · **Status:** proposed 2026-12-25 by the etcdkms1
block (roadmap M5.36, part 1), for the coordinator's review; amended
2026-12-30 by the block kmsremoval: decision 2 and the parts §4 lets wait
withdrawn, decisions 1 and 3 standing
([below](#amended-2026-12-30-the-plugin-withdrawn)) ·
**Paragraphs:** §5, §5a, §7, §14

## Amended 2026-12-30: the plugin withdrawn

*Amended 2026-12-30 (block kmsremoval; the coordinator's ruling of
2026-12-29 on simpler-r3-2).* The ruling struck the plugin unless an
attack could be named, in this record or in the class C volume keys, that
the TPM-keyed pool and the vault-held token do not stop; its weighing
found none. A stolen disk or a discarded machine needs the key the TPM
seals, which opens the plugin's key's vault as well; a copied etcd
snapshot needs the backup key or the token, held in the same vault with
the same recipients; the backup hub's operator holds the class C volume
keys' copies only wrapped to that backup key; root on a server reads the
service's memory (the threat model below); a leaving administrator's
holdings are ended by rotation, the key encryption key's no more than
`k3s_<site>`'s. So:

- **Decision 2 is withdrawn:** the plugin's core, `atomos-kms`, is deleted
  with its tests, its pinned `api.proto`, the fuzz target
  `read_kms_request` and its row of `ci/oracles.tsv`; and with it every
  part §4 lets wait -- the service on `/run/atomos-kms/kms.sock`, its unit
  and QEMU test, the key encryption key's vault entry, the spike's
  observation, the plugin identity's policies, decrypt-only generations,
  rotation and its migration, the peer check and the confinement.
  Roadmap M5.36 is struck. REQ-KMS-6 to 10 and REQ-CLUSTER-133 to 136 are
  superseded by this amendment.
- **etcd's Secrets stay under k3s's own `secretbox`** on the member's
  encrypted pool, the lasting form
  ([decision 0148](0148-k3s-the-cluster-of-a-site.md#what-k3s-is-told), as
  amended the same day); the class C volume keys, which the context
  below calls "encrypted at rest by `atomos-kms`", are Secrets under it
  like every other.
- **Decision 1 stands:** `atomos-protobuf` is the workspace's one protocol
  buffers' wire format, atomos-node's OTLP its caller; REQ-FORMAT-252 and
  253 stay in force.
- **Decision 3 stands:** gRPC is one component on the one HTTP library.
  Its users are now the CSI drivers (45-csidriver1) and the device plugin
  of [decision 0386](0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md),
  which the kubelet asks over a Unix socket as the API server would have
  asked the plugin; the kubelet runs in the same k3s binary and speaks the
  same grpc-go, so what decision 3 asks of the HTTP library -- h2c on a
  Unix socket's listener, and the wire's facts the spike read -- holds for
  them alike.
- The spike's findings stay below as what was read, carried by no row.

## Context

Roadmap M5.36 makes etcd's encryption at rest the vault's, through
Kubernetes' KMS v2: a host service on each server of a site's cluster
seals the data encryption keys' seeds of the API server under a key
encryption key (KEK) of the project's vault (the cluster-secrets research,
section 4.4; section 5, S1 and C3). The row's cited decisions, 0079 and
Q-434, were superseded on 2026-12-20 (reconciliation R-44); the work was
not: class C volume keys live in Kubernetes Secrets behind
`nodeStageSecretRef`, "encrypted at rest by `atomos-kms`" (decision 0127;
the replication review, section 3.3), and M5.37's workload secrets the
same. Until then k3s encrypts Secrets with its own `secretbox` key on the
member's encrypted pool (decision 0148, "What k3s is told").

The block's brief asked for the spike S1 first, a synchronous gRPC server
over HTTP/2 and HPACK written by hand (CONTRIBUTING §14), the plugin's core
and its unit wiring. Since the brief was written, the owner decided on
2026-12-25 at 09:02 (D-20261225-0902) that atomos has one HTTP library of
its own, the standard for every program and API, its base adopted from the
best Rust code; the study `httpcore` chose h2 for HTTP/2, adopted without
I/O into `atomos-http` (brief 03-http2, held for the owner's question
hc-3: h2 rebuilt to atomos's synchronous form, or kept with a small
runtime). An HTTP/2 stack written for the plugin alone would be a second
one. So this decision takes the brief's parts that do not depend on the
transport, and leaves the transport to the one library.

## The spike (S1), read in the sources at the pinned releases, not yet observed

Every finding below was **read in the sources of v1.37.4+k3s1, not yet
observed**: no API server, k3s or plugin was run for it. Each names the
file and lines it was read in, so that none is taken for a measurement;
the QEMU test of the service (45-kmsservice) observes each on three
servers, and its brief carries them as the claims it must observe (the
coordinator's ruling on the review of this block, 2026-12-25).

The sources, read on 2026-12-25 at their tags: Kubernetes `v1.37.4`
(commit f1f5c455cad34a306c94bf844cc68f5feb1ee861); k3s `v1.37.4+k3s1`
(7543011913203918f19d4049d8cc58ab42d67605), which builds its API server
from the fork `k3s-io/kubernetes` `v1.37.4-k3s1`, whose trees for KMS,
the encryption configuration, the feature gates and the storage migration
are the same Git objects as upstream's, so every Kubernetes line below
holds for k3s's binary; grpc-go `v1.83.2`, the client k3s pins (its
`go.mod` replaces upstream's v1.82.1); golang.org/x/net `v0.60.0`, its
HPACK encoder. Paths are Kubernetes' unless marked k3s (`S`) or grpc-go
(`G`): `ENV` = `staging/src/k8s.io/apiserver/pkg/storage/value/encrypt/envelope/kmsv2`,
`CFG` = `staging/src/k8s.io/apiserver/pkg/server/options/encryptionconfig/config.go`,
`VAL` = `staging/src/k8s.io/apiserver/pkg/apis/apiserver/validation/validation_encryption.go`.

- **The service** (read in the sources of v1.37.4+k3s1, not yet observed:
  `staging/src/k8s.io/kms/apis/v2/api.proto:18-90`,
  `api_grpc.pb.go:55-57`). `api.proto`, proto3, package `v2`, SHA-256
  707c98c686bfcfa9c068263bc40eb97b95a194fdf0aa2d8d7ddb60a147b8cd1c (Git
  object be4752f477ec7b35251f41a1b378f7e845b61abe), pinned in
  `crates/atomos-kms/tests/fixtures/kms-proto` -- the one fact here that
  is checked, by its hash. Methods
  `/v2.KeyManagementService/{Status,Decrypt,Encrypt}`.
- **What the API server holds a plugin to** (read in the sources of
  v1.37.4+k3s1, not yet observed: `ENV/envelope.go:83-88`, `:449-488`;
  `CFG:419`, `CFG:488-500`): a key ID and a sealed seed each non-empty and
  at most 1024 bytes; annotations at most 32,768 bytes, keys and values
  together, each key a fully qualified domain name of two labels or more;
  `Status`'s `healthz` exactly `ok`, its `version` `v2` (or `v2beta1`) and
  never changing; the key ID `Encrypt` answers equal to the one `Status`
  names, or the rotation fails.
- **What it sends** (read in the sources of v1.37.4+k3s1, not yet
  observed: `ENV/envelope.go:101`, `:130-137`, `:206-235`, `:274-276`,
  `:367-419`;
  `staging/src/k8s.io/apiserver/pkg/storage/value/encrypt/aes/aes_extended_nonce.go:45-47`;
  `CFG:91-96`, `:133-139`, `:405-411`, `:460-461`, `:815-853`). `Encrypt`
  receives a fresh 32-byte seed (`MinSeedSizeExtendedNonceGCM`; the key
  derivation is always on), once for each key ID `Status` names and once
  at each start, never per object. `Decrypt` receives exactly what
  `Encrypt` answered -- the sealed seed, its key ID and annotations --
  with a fresh UUID, on a miss of a cache whose entries live 24 hours.
  `Status` is polled every minute, every 10 seconds while it fails;
  without one success for 3 minutes, writes are refused; before the first
  `Status` and `Encrypt` succeed, encrypted objects can be neither read
  nor written.
- **What etcd keeps** (read in the sources of v1.37.4+k3s1, not yet
  observed: `CFG:65`, `:793`; `ENV/envelope.go:299-317`, `:344-350`;
  `ENV/v2/api.proto:24-60`): `k8s:enc:kms:v2:<name>:` and an
  `EncryptedObject` (`ENV/v2/api.proto`, SHA-256
  225c62df7ff5d5904a680276ceb9f5eb058956624102b6f9fd901a17c72369fe): the
  object's ciphertext, the key ID, the sealed seed, the annotations and
  the seed's type, `HKDF_SHA256_XNONCE_AES_GCM_SEED`. For the provider
  `atomos` the prefix is `k8s:enc:kms:v2:atomos:` -- what the service's
  QEMU test reads in etcd's raw value (§4).
- **The configuration** (read in the sources of v1.37.4+k3s1, not yet
  observed:
  `encryptionconfig/testdata/valid-configs/kmsv2-first.yaml:1-11`;
  `staging/src/k8s.io/apiserver/pkg/apis/apiserver/v1/defaults.go:28-50`;
  `staging/src/k8s.io/apiserver/pkg/features/kube_features.go:404-408`;
  `CFG:145`, `:592-596`, `:744-747`; `VAL:376-447`). `apiVersion:
  apiserver.config.k8s.io/v1`, `kind: EncryptionConfiguration`, for
  `secrets` a provider `kms` with `apiVersion: v2` -- required: the
  default is v1, and v1 is gated off since Kubernetes 1.29 -- `name:
  atomos` (no `:`), `endpoint: unix:///run/atomos-kms/kms.sock`, `timeout`
  3 seconds by default; `cachesize` is refused for v2. Decoding is strict.
  A provider after it reads what was written before: k3s's `secretbox` for
  the Secrets of today, `identity: {}` for any written in plain text.
- **k3s** (read in the sources of v1.37.4+k3s1, not yet observed: `S
  pkg/cli/cmds/server.go:630-634`; `S
  pkg/daemons/control/server.go:269-272`; `S pkg/util/args.go:29-72`; `S
  pkg/daemons/config/types.go:303`, `:317`; `S
  pkg/server/handlers/secrets-encrypt.go:83-86`; `S
  pkg/util/api.go:107-108`; `CFG:827-834`). With `secrets-encryption:
  false`, k3s passes a `--kube-apiserver-arg=encryption-provider-config=`
  through unchanged and adds nothing; it neither distributes the file to
  the other servers nor reports it (`k3s secrets-encrypt status` says
  nothing), so each server's file is its own, as atomos writes every
  server's files anyway. k3s waits for `/readyz?exclude=kms-providers`: it
  starts without its plugin, and only its writes of Secrets fail -- so the
  plugin's unit must order k3s after it and k3s's must require it, as the
  research's design has it. That order rests on this reading alone until
  the service's QEMU test observes it.
- **The storage version migration needs nothing switched on** (read in the
  sources of v1.37.4+k3s1, not yet observed:
  `pkg/features/kube_features.go:1194-1198`, `:2205-2209`;
  `pkg/controlplane/instance.go:486`, `:498`;
  `pkg/registry/storagemigration/rest/storage_storagemigration.go:74-86`;
  `cmd/kube-controller-manager/app/storageversionmigrator.go:34-55`; `S
  pkg/daemons/control/server.go:111`): `StorageVersionMigrator` is GA and
  on by default at 1.37 (the gates `KMSv2` and `KMSv2KDF` no longer
  exist), `storagemigration.k8s.io/v1` is served by default, and the
  controller `storage-version-migrator-controller` runs under k3s's
  `*,tokencleaner`.
- **The wire, for the transport's block** (read in the sources of
  v1.37.4+k3s1, not yet observed: `G
  internal/transport/http2_client.go:440-475`, `:579-614`, `:1469-1666`;
  `G internal/transport/bdp_estimator.go:47`, `:85-100`; `G
  internal/transport/defaults.go:28-30`; `G
  internal/transport/http_util.go:46-47`; `G
  internal/grpcutil/encode_duration.go:41-62`; x/net
  `http2/hpack/encode.go:13`, `:217-229`; grpc's `doc/PROTOCOL-HTTP2.md`
  at e460b7c8ea, lines 106-120): the client speaks HTTP/2 with prior
  knowledge over the Unix socket, requires a `SETTINGS` frame as the
  server's first, encodes headers with HPACK's Huffman code and dynamic
  table, sends a `PING` after each response's data, needs `WINDOW_UPDATE`s
  as its requests' data is taken (or it stalls after 64 KiB on the
  connection), reads frames of at most 16,384 bytes, and sends
  `grpc-timeout` in any of its six units; an answer is `:status 200`,
  `content-type: application/grpc`, the length-prefixed message and the
  trailer `grpc-status: 0`, or one trailers-only `HEADERS` with the status
  and a percent-encoded message.

## Decision

1. **One protocol buffers' wire format for the workspace,
   `atomos-protobuf`:** atomos-node's hand-written wire of OTLP (decision
   0122 §4) moved, not copied, into a crate of its own that depends on
   nothing of this project; atomos-node's OTLP and the plugin both read
   and write through it. No code generator and no runtime, as 0122 chose.
   Its requirements are the shared formats' (REQ-FORMAT-252 and 253),
   not the plugin's, which hold only what each message is.
2. **The plugin's core, `atomos-kms`**, with no input or output: the six
   messages of the pinned proto read and written by hand -- requests read
   as proto3 reads them within 64 KiB, a seed read straight into the box
   every secret is held in; the key ID; and the three calls answered from
   a request's bytes to a response's bytes or a refusal, for the gRPC
   server that will carry them. It holds one generation, the active one.
   - **The key encryption key is never used as it is:** each use takes a
     key derived of it by the policy's HKDF-SHA-256 under a label of its
     own (`atomos_cryptography::derive`, decision 0074: "a label of its own
     for every use"), `atomos kms seal` for the seal and `atomos kms key id`
     for the key ID, so that the key ID the plugin publishes is no output of
     the key that seals.
   - **`Encrypt`** seals a seed of exactly 32 bytes -- no API server sends
     another -- with AES-256-GCM-SIV (`atomos_cryptography::seal`, Q-236)
     under the derived key, bound first to the purpose, then to the
     cluster's name and the key ID, each after its length as a 64-bit
     big-endian number, so that a sealing moved to another cluster,
     presented under another key ID or meant for another purpose does not
     open.
   - **The key ID** is `<cluster>.<generation>.` and the hexadecimal 32
     bytes derived of the key under `atomos kms key id`: the generation
     makes two generations' IDs differ by construction, the name two
     clusters', and the derived bytes two keys of one generation (a vault
     made anew), while revealing nothing of the key. The research wrote
     HMAC-SHA-384 of a label under the key itself; HKDF-Expand is that
     HMAC construction over the policy's digest, and taken by its own label
     it keeps the key's two uses apart, as the policy requires. A cluster's
     name is a DNS label, at most 63 bytes, so a key ID is at most 139
     bytes.
   - **`Decrypt`** opens only under the key ID the plugin holds, and only a
     request without annotations: atomos writes none, so one that carries
     any is not of its sealing.
   - **`Status`** answers `v2`, `ok` and the active key ID. A plugin is
     proved when it is made -- a seed sealed under its key and opened again,
     which proves the OpenSSL linked has AES-256-GCM-SIV -- so a plugin that
     exists serves, and one that cannot fails at its start (CONTRIBUTING
     §14b).
   - **Reading is proto3's,** with one stricter choice: a field the schema
     knows, on the wire as another type than the schema gives it, is
     refused, where Google's runtimes keep it as an unknown field; no API
     server writes one.
   - **A request's bytes hold a seed** (an `Encrypt`'s): the plugin takes it
     into the box every secret is held in at once, and the transport holds
     the bytes it read in a buffer it wipes; that is a requirement on the
     gRPC component below.
3. **The transport is the one HTTP library's.** The plugin is served over
   HTTP/2 by `atomos-http` (03-http2, D-20261225-0902), never by an HTTP/2
   of its own. gRPC above it -- the length-prefixed messages, the request's
   headers and `grpc-timeout`, the trailers and the trailers-only refusal,
   a server for unary calls over a Unix socket -- is one component every
   gRPC server of atomos takes (the KMS plugin, the CSI driver of
   45-csidriver1), written once on that library; its brief is the
   coordinator's to write, after 03-http2. What this needs of 03-http2,
   which its brief does not yet say: HTTP/2 with prior knowledge (h2c) on a
   **Unix socket's listener** -- 03-http2's item 5 has h2c "never on a
   listener", which a KMS plugin and a CSI driver, whose clients the API
   server and the kubelet speak it to a socket, cannot keep -- and the
   wire's facts above (a `SETTINGS` frame first, `PING` answered,
   `WINDOW_UPDATE`s as data is taken, frames of at most 16,384 bytes).
4. **What part 1 is:** the spike, the protobuf wire, the plugin's core and
   their tests. What waits, and why:
   - **The service** -- the program serving `/run/atomos-kms/kms.sock`, its
     unit (`Before=k3s.service`, k3s `Requires=atomos-kms.service`, both
     with time limits, decision 0051), k3s's configuration switched to the
     provider above with k3s's `secretbox` after it, and the QEMU test --
     waits for the gRPC component: a unit k3s requires that cannot answer
     would stop every cluster. The brief's claims of that test, which go
     with it:
     - **the raw value in etcd:** a Secret written after the switch is kept
       in etcd's raw value under `k8s:enc:kms:v2:atomos:` (oracle: KMS v2's
       storage format, above), not under k3s's `k8s:enc:secretbox:`, which
       a wrong order of the providers would leave; and a Secret written
       before the switch is still read after it;
     - **the breaker:** with the plugin stopped, k3s fails visibly within
       its time limit of decision 0051, never serving Secrets it cannot
       seal;
     - **three servers:** the test runs on a cluster of three servers, each
       with its own plugin and its own configuration, as k3s distributes
       neither;
     - and every finding of the spike above, observed where it was only
       read.
   - **The key encryption key's vault entry,** made by the build for a
     site's cluster and given by the keyring to the service's unit, lands
     with the service: an entry made into every server's vault before any
     program reads it would be a secret carried for nothing.
   - **The spike's observation:** the findings above are read in the
     sources of v1.37.4+k3s1, not yet observed. The half that needs no
     plugin -- the argument passed through with `secrets-encryption:
     false`, `/readyz?exclude=kms-providers`, `storagemigration.k8s.io/v1`
     served with no gate -- could be watched on k3s today; by the
     coordinator's ruling the service's QEMU test observes all of it at
     once (45-kmsservice), and nothing built here depends on it. The other
     half needs a plugin that serves; the Kubernetes mock plugin is Go, and
     the build VMs carry no Go toolchain.
   - **The admission and audit policies of the plugin's identity:** the
     plugin itself never asks the API server; the identity `atomos:kms`
     exists only to create a `StorageVersionMigration` at a rotation, so its
     policies are the rotation's, part 2's.
   - Decrypt-only generations, rotation and its storage version migration,
     the peer check and the confinement are part 2's (45-etcdkms2), as
     before.

## Threat model (STRIDE, per boundary; Shostack's four questions)

What is built: a pure library; its boundaries are those the service will
have, and the library's share of each is stated.

| Boundary | Threat | What holds it |
| --- | --- | --- |
| The API server to the plugin (the socket) | Spoofing: another local process asks the plugin to open seeds | the service's peer check by `SO_PEERCRED` and cgroup (part 2); the library opens only sealings bound to its cluster and key ID |
| | Tampering: a sealed seed changed in etcd | AES-256-GCM-SIV's authenticity: any change of a bit, a cut or a sealing bound to another purpose, cluster or key ID does not open (REQ-KMS-9) |
| | Information disclosure: the seed in memory | read into the box every secret is held in, wiped when it goes, never printed; the transport's buffer wiped (requirement on the gRPC component) |
| | Denial of service: large or malformed requests | a request read only within 64 KiB, every length held to what remains, no panic on any input (REQ-KMS-6, REQ-FORMAT-252, fuzzed) |
| | Elevation of privilege | the library does no input or output; the service's confinement is part 2's |
| The vault to the plugin (the key) | Information disclosure: the key ID reveals the key | the key ID is derived of the key under its own label, apart from the key that seals (REQ-KMS-10) |
| | Repudiation | none of the library's; the API server's audit log records its calls |
| etcd at rest | Information disclosure: a copy of etcd's files | every Secret under a seed sealed by a key that never leaves the vault and the service's memory |

What can go wrong that this does not stop: a process with root on a
server reads the service's memory; the vault is the boundary there
(decision 0065). What is next: part 2's peer check and confinement.

## Alternatives

- **HTTP/2, HPACK and gRPC written for the plugin, as the brief asked.**
  Refused: a second HTTP/2 beside the one D-20261225-0902 makes, and the
  attack surface the study `httpcore` (section 4) names the riskiest
  atomos writes, twice.
- **tonic and h2 on tokio, the addendum's measurement.** Not measured:
  its question -- may a network server leave §14 -- is the owner's
  question hc-3 now, asked with the study `httpcore`'s measurements of the
  same library; a plugin answering one `Encrypt` per key ID and one
  `Decrypt` per cache miss adds no load that could decide it.
- **The plugin reading the proto with a generated reader (`prost`).**
  Refused by decision 0122's reasons, which hold here: six messages.
- **Refusing a field given twice.** proto3 takes the last; the plugin reads
  as protobuf reads, which the differential oracle holds it to
  (`protoc_decodes_a_field_given_twice_to_the_value_the_plugin_reads`).
- **The key ID as HMAC of a label under the key itself**, as the research
  wrote it. Refused: it uses the key that seals for a second purpose, whose
  output is published; the policy's derivation keeps each use apart.

## Consequences

- atomos-node's OTLP errors of the wire are `atomos_protobuf::Error`,
  carried in `otlp::Error::Wire`; its readers are unchanged otherwise.
- The fuzz target `read_kms_request` drives the plugin's three calls with
  any bytes; protoc (Google's C++ runtime) over the pinned proto is the
  messages' differential oracle (`ci/oracles.tsv`).
- 45-csidriver1's header waits for the gRPC component, not for this block;
  03-http2's brief takes h2c on a Unix socket's listener.
- M5.36's later parts start from the findings above -- the configuration's
  form, the prefix the claim reads, the start order, and no feature gate --
  as readings of the sources that the service's QEMU test is to observe,
  not as measurements.
