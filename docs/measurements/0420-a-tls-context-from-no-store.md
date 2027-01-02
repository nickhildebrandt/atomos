# 0420 -- A TLS context from no store

**Date:** 2026-12-26
**Question:** What does a TLS client of atomos's cost to make, to verify
its first server with and to keep, before and after block tlscontext --
the binding's connector without OpenSSL's default store, and the
machine's roots looked up in the distribution's hashed directory instead
of parsed from its bundle -- and does its hello still offer certificate
compression (decision 0261, item 5, amended 2026-12-26)?
**Answer:** On the tree handed over, measured on one VM at a load of 0.6
to 0.8 a core (run 4, atomos-build18, three rounds): **making the
connector costs a 29th to a 58th of what it did, the machine's client a
22nd to a 31st, and that client's first verified handshake a seventh to an
eighth.** The binding's connector: 3.97 to 7.10 ms and 39,199 of
OpenSSL's allocations before, 91 to 137 µs and 389 after (each the median
of a round). The machine's client (`Client::machine`): 7.99 to 11.24 ms
and 78,037 allocations before, 260 to 334 µs (the machine's own store)
and 307 to 434 µs (a test image's, the distribution's directory and the
world's authority) after. A machine's client made and its first verified
handshake with a 16-byte exchange: 9.92 to 15.98 ms before, 1.50 to
2.01 ms after. Later handshakes on one client: 1.03 to 1.25 ms before,
0.90 to 1.17 ms after -- within the spread. OpenSSL's heap a client
keeps: 771,096 to 772,480 bytes before, 17,112 to 17,280 after. The hello
no longer offers `compress_certificate` (27), and is 9 bytes shorter.
**Consequence:** the brief's bounds on the tree handed over:
- **Held in every round:** the connector's 400 allocations (389), and the
  machine's client's heap of 20 KB and the roots looked up (17,112 to
  17,280 bytes).
- **Held in the quietest round alone:** the connector's 0.1 ms (round 1:
  91.0 and 93.4 µs; round 3: 97.6 µs for the machine's store, 101.1 µs
  for a test image's; round 2: 137.0 and 135.6 µs), and a machine's
  client made with its first verified handshake within 1.6 ms (round 1:
  1.50 ms; rounds 2 and 3: 2.01 and 1.75 ms). The before side moved alike
  (the connector 3.97 to 7.10 ms): the VM served other lanes' builds, and
  none of the lanes' VMs was idle when it was chosen. These two misses
  are reported to the coordinator.
- **Above the bound:** a client trusting only its own roots keeps 21,168
  to 21,232 bytes, 4,080 of them the root it is given (the fixture root,
  RSA 2,048), against the brief's 20 KB for it: the empty context is
  17,080 to 17,192 bytes, and the root is the caller's.
- **Earlier runs:** run 1 measured the tree before its review on another
  VM (atomos-build20, 0.7 to 1.3 a core): the connector 0.083 ms and the
  first handshake 1.24 ms. The connector runs the same code in both trees;
  the review changed the directory's check and the bundle's rule, which
  the machine's client runs. Runs 2 and 3, of the tree as stage 1 first
  judged it, at 0.9 to 1.7 a core, gave ratios of the same order: the
  connector 39 to 43 times, the machine's client 26 to 34, its first
  verified handshake 6.0 to 7.2.

The runs' whole output (the four runs' logs) is not in the repository: the
build machines' own lines in it name the measuring account's home folder. Its
lines are quoted below.

## Method

One harness, built twice in one tree on one VM: once against develop
9a4eb681d9's `atomos-openssl` and `atomos-cryptography` ("before", the
commit's tree extracted by `git archive`), once against the block's staged
tree ("after"). The two binaries ran alternately, before then after, two
rounds in run 1 and three in runs 2 to 4.
- **Run 4** measured the tree handed over, after the review's fixes, on a
  VM chosen as the quietest of the lanes' VMs and named for the run.
- **Runs 2 and 3** measured the tree as stage 1 first judged it (tree
  93e16d786154), whose measured paths are run 4's: the review's fixes
  changed an error's text, tests, and a symbol of the binding no code
  called.
- **Run 1** measured the tree before its self-review, which differs on
  these paths in the directory's check alone (`trust::hashed` reads its
  first root through `Hashed::read`, from a regular file of 64 KiB at the
  most) and in the bundle's rule, narrowed to Debian's bundle, which is the
  VMs' own.

The harness source lies beside this record as text, the lab's as it ran,
[Cargo.toml.txt](0420-a-tls-context-from-no-store/Cargo.toml.txt) and
[main.rs.txt](0420-a-tls-context-from-no-store/main.rs.txt) -- a package's `Cargo.toml` and
`src/main.rs`, `TREE` standing for the tree's path -- and is no package
of the workspace (CONTRIBUTING §10: no bench target no stage runs).

- **Timing:** a warm-up of a fifth of the iterations, then N = 21
  samples, each the mean of a fixed count of iterations (10 for a
  construction, 5 for a first handshake, 10 for a later one); the median,
  minimum, maximum and quartiles of the 21.
- **Allocations:** Rust's by a counting global allocator; OpenSSL's by
  `CRYPTO_set_mem_functions`, counted over 20 further iterations, which
  also gives OpenSSL's live heap (`malloc_usable_size`); "kept" is the
  live heap after the client is made, minus before.
- **The server:** the binding's modern acceptor on the loopback with the
  crate's fixture certificate (`foobar.com`, RSA 2,048, by
  `tests/fixtures/tls/root-ca.pem`); each connection a handshake, 16 bytes
  read, 16 written, the close.
- **The stores:** "testimage" -- `SSL_CERT_DIR=/etc/ssl/certs:<world>`, as
  a test image's units say it, `<world>` a directory of the fixture root
  under its hashed name (`openssl rehash`: `9da13359.0`); "machine" --
  neither variable, the VM's own `/etc/ssl/certs` (149 hashed names) and
  `ca-certificates.crt` (148 certificates). Before, both read the bundle;
  after, neither does. The first handshake is measured on "testimage"
  alone, where the fixture root is found.
- **The hello:** a client's first record read off a raw listener and its
  extensions listed (RFC 8446 section 4.1.2).

Hardware: atomos-build20 (run 1), atomos-build8 (run 2) and
atomos-build18 (runs 3 and 4), each an AMD EPYC 9V45 with 64 vCPU and
251 GiB, Linux 6.12.122+deb13-cloud-amd64; Debian 13's libssl3t64 and
openssl 3.5.10-1~deb13u1, ca-certificates 20250419+deb13u1. The VMs
served other lanes: a load of 47 to 86 (0.7 to 1.3 a core) during run 1,
58 to 83 (0.9 to 1.3) during run 2, 83 to 106 (1.3 to 1.7) during run 3
and 37 to 53 (0.6 to 0.8) during run 4, as `uptime` said between the
rounds; every command ran at `nice` 19. Release build: opt-level 3, fat
LTO, one codegen unit, `panic = "abort"`, overflow checks on.

Command (run 1 had two rounds; run 4 left out `retained_handshake` and the
machine store's hello; on the build VM, from the root of a scratch
checkout, as `bash -c '...'`):

```
W=$PWD/tlsbench-world; mkdir "$W"; cp crates/atomos-openssl/tests/fixtures/tls/root-ca.pem "$W/"; openssl rehash "$W"
(cd tlsbench/before && cargo build --release --offline --target-dir ../../tlsbench-target-before)
(cd tlsbench/after && cargo build --release --offline --target-dir ../../tlsbench-target-after)
for round in 1 2 3; do for side in before after; do bin=$PWD/tlsbench-target-$side/release/tlscontext-bench
  (cd tlsbench/$side && SSL_CERT_DIR=/etc/ssl/certs:$W $bin $side-testimage ctx handshake retained retained_handshake hello \
    && env -u SSL_CERT_DIR -u SSL_CERT_FILE $bin $side-machine ctx retained hello)
done; done
```

## Results

Run 4 (atomos-build18, the tree handed over). The median of each round's
21 samples, in microseconds, before to after; allocations a client or a
handshake (Rust, OpenSSL), the same in every round:

| Case | Round 1 | Round 2 | Round 3 | Allocations, before to after |
| --- | --- | --- | --- | --- |
| the connector, testimage | 4,029 to 91.0 | 3,967 to 137.0 | 5,903 to 101.1 | 1, 39,199 to 1, 389 |
| the connector, machine | 4,163 to 93.4 | 7,103 to 135.6 | 5,457 to 97.6 | 1, 39,196 to 1, 389 |
| `Client::trusting_only`, testimage | 4,129 to 131.8 | 4,064 to 193.4 | 3,980 to 139.2 | 8, 39,450 to 8, 640 |
| `Client::machine`, testimage | 8,191 to 306.5 | 9,616 to 434.4 | 11,243 to 414.8 | 32, 78,037 to 64, 1,038 |
| `Client::machine`, machine | 8,150 to 259.8 | 8,169 to 334.0 | 7,985 to 289.2 | 22, 78,031 to 37, 802 |
| made, first verified handshake | 9,918 to 1,500.6 | 15,984 to 2,010.5 | 13,775 to 1,750.4 | 36, 79,978 to 68, 2,978 |
| a later verified handshake | 1,060 to 899.2 | 1,029 to 1,165.9 | 1,255 to 1,034.5 | 4, 1,667 to 4, 1,665 |

OpenSSL's heap kept in run 4, bytes: the connector 771,504-772,424
before, 17,080-17,192 after; trusting only the fixture root
775,368-776,544 before, 21,168-21,232 after; the machine's client
771,096-772,480 before, 17,112-17,280 after. The hello of
`Client::machine` (testimage): before, 1,502 bytes with extension 27;
after, 1,493 bytes without it.

Run 1 (atomos-build20, the tree before its review). Nanoseconds a client
or a handshake, median [minimum-maximum] of 21 samples; allocations a
client or a handshake (Rust, OpenSSL).

| Case | Before, round 1 | Before, round 2 | After, round 1 | After, round 2 |
| --- | --- | --- | --- | --- |
| `SslConnector::builder(..).build()` | 3,552,960 [3,548,121-3,561,355]; 1, 39,199 | 3,563,462 [3,551,707-3,576,183] | 82,922 [82,352-87,111]; 1, 389 | 82,247 [81,224-86,051] |
| `Client::trusting_only` | 3,593,360 [3,584,433-3,602,701]; 8, 39,450 | 3,606,105 | 113,301 [112,088-116,337]; 8, 640 | 112,055 |
| `Client::machine`, testimage | 7,200,036 [7,181,515-7,220,281]; 32, 78,037 | 7,218,674 | 257,328 [254,424-267,091]; 46, 1,034 | 255,061 |
| `Client::machine`, machine | 7,209,600 [7,193,922-7,637,144]; 22, 78,031 | 7,261,230 | 226,465 [224,265-234,023]; 28, 800 | 224,903 |
| made, first verified handshake, 16 B each way | 8,600,418 [8,577,830-8,631,047]; 36, 79,978 | 8,590,747 | 1,248,587 [1,235,692-1,297,227]; 50, 2,974 | 1,239,261 [1,225,435-1,283,779] |
| a later verified handshake on one client | 807,422 [797,847-831,043]; 4, 1,667 | 781,511 [774,003-809,632] | 801,662 [786,913-824,486]; 4, 1,665 | 778,872 [769,096-799,313] |

OpenSSL's heap kept, bytes:

| Client | Before | After |
| --- | --- | --- |
| the connector alone | 771,832 | 17,160 |
| trusting only the fixture root | 775,904 | 21,296 |
| the machine's, testimage | 771,360 | 17,216 |
| the machine's, machine | 771,096 | 17,176 |

The hello of `Client::machine`, both stores: before, 1,502 bytes,
extensions `[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]`; after,
1,493 bytes, `[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]`.

Runs 2 (atomos-build8) and 3 (atomos-build18), the tree handed over: the
median of each round's 21 samples, in microseconds, before and after:

| Case | Run 2, rounds 1 / 2 / 3 | Run 3, rounds 1 / 2 / 3 |
| --- | --- | --- |
| the connector | 5,905 / 3,834 / 4,111 to 139.5 / 98.7 / 150.9 | 5,766 / 5,744 / 5,506 to 134.8 / 135.1 / 120.7 |
| `Client::trusting_only` | 4,265 / 3,809 / 3,987 to 194.0 / 135.1 / 204.6 | 5,784 / 5,779 / 5,215 to 184.0 / 185.2 / 165.4 |
| `Client::machine`, testimage | 8,566 / 7,891 / 7,839 to 304.1 / 327.0 / 465.1 | 10,487 / 10,468 / 10,650 to 411.3 / 414.8 / 369.0 |
| `Client::machine`, machine | 8,819 / 8,862 / 10,399 to 263.1 / 272.6 / 364.8 | 10,517 / 11,426 / 10,383 to 355.0 / 355.2 / 313.7 |
| made, first verified handshake | 10,945 / 9,947 / 9,481 to 1,513.1 / 1,590.4 / 2,097.7 | 13,246 / 12,594 / 12,630 to 1,979.1 / 1,977.9 / 1,770.5 |
| a later verified handshake | 1,143 / 1,217 / 993 to 1,059.6 / 1,022.7 / 1,430.4 | 1,247 / 1,102 / 1,182 to 1,312.6 / 1,306.9 / 1,109.1 |

OpenSSL's allocations are the same in every run but for the machine's
client after: 1,038 (testimage) and 802 (machine) on the tree handed over,
against 1,034 and 800 before its review -- the directory's check reads its
first root through `Hashed::read`. The heap kept is the same within 150
bytes (runs 2 and 3: the connector 17,096 to 17,208, trusting only 21,152
to 21,232, the machine's 17,168 to 17,264).

## Reading

- The connector's 4 ms were the default store alone: the empty context
  costs 0.09 ms at its quietest, and before, every client paid the
  bundle's 148 roots once more for a store it replaced or set aside.
- `Client::machine` paid the bundle twice before (the default store and
  its own file); after, it reads no root when it is made: the directory
  is looked into for one hashed name that holds its root. That and the
  client's own settings (its suites, groups and floor, which
  `Client::trusting_only` pays too, 0.03 ms over the connector) are the
  0.14 to 0.17 ms over the connector in run 1; the store's finding is
  0.11 to 0.14 ms of it there, and 0.13 to 0.28 ms under run 4's load.
- The first handshake after finds its root by its subject's hash, one
  file read; later handshakes are the same either way, since the root
  found stays in the client's store.
- A client trusting only its roots keeps the roots it was given; 4 KB of
  the 21 KB is the fixture's one root.
- The heap after a first handshake (the `retained` lines
  `client_machine_after_first_handshake`) is read in a process whose
  loopback server runs on another thread, whose sessions' memory is
  counted with the client's: run 2's third round read -13,664 bytes there,
  the server freeing an earlier connection's state meanwhile. It is no
  measure of the client alone, and nothing is concluded from it.
- Later handshakes on one client move with the VM's load alone, before and
  after alike: the root found stays in the client's store either way.

## Raw lines

The runs' whole output was kept in the block's logs, not in the
repository (above); their lines, as printed (`case`, median, minimum,
maximum, first quartile, third quartile, Rust allocations, OpenSSL
allocations; a `retained` line the bytes kept). Runs 3 and 4 left out
the heap after a first handshake and the machine store's hello.

Run 1:

```
tls_client_ctx/connector_builder/before-testimage	3552960.3	3548121.0	3561354.8	3550206.2	3554847.1	1.0	39199.0
tls_client_ctx/client_trusting_only/before-testimage	3593360.2	3584433.0	3602701.1	3591214.1	3596085.3	8.0	39450.0
tls_client_ctx/client_machine/before-testimage	7200036.2	7181514.8	7220281.3	7193937.3	7205128.8	32.0	78037.0
first_verified_handshake/client_machine/before-testimage	8600417.6	8577830.0	8631046.8	8588724.0	8612207.0	36.0	79978.0
later_verified_handshake/client_machine/before-testimage	807422.2	797847.0	831043.3	804605.1	822625.9	4.0	1666.7
retained/connector_builder/before-testimage	771832
retained/client_trusting_only/before-testimage	775904
retained/client_machine/before-testimage	771360
retained/client_machine_after_first_handshake/before-testimage	786408
client_hello/client_machine/before-testimage	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
tls_client_ctx/connector_builder/before-machine	3556770.4	3547007.9	3569616.5	3553961.2	3562648.2	1.0	39196.0
tls_client_ctx/client_trusting_only/before-machine	3611073.0	3605865.3	3625969.1	3608704.5	3613809.1	8.0	39447.0
tls_client_ctx/client_machine/before-machine	7209599.5	7193922.2	7637144.0	7200658.2	7215841.7	22.0	78031.0
retained/connector_builder/before-machine	771504
retained/client_trusting_only/before-machine	775368
retained/client_machine/before-machine	771096
client_hello/client_machine/before-machine	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
rc_before_1=0
tls_client_ctx/connector_builder/after-testimage	82922.0	82352.2	87111.3	82446.4	83514.9	1.0	389.0
tls_client_ctx/client_trusting_only/after-testimage	113301.2	112088.3	116336.7	112401.8	114753.3	8.0	640.0
tls_client_ctx/client_machine/after-testimage	257327.9	254423.6	267091.4	255780.6	259598.3	46.0	1034.0
first_verified_handshake/client_machine/after-testimage	1248587.0	1235691.8	1297227.2	1244961.6	1255785.6	50.0	2974.0
later_verified_handshake/client_machine/after-testimage	801661.8	786912.8	824485.6	797599.7	816690.0	4.0	1664.7
retained/connector_builder/after-testimage	17160
retained/client_trusting_only/after-testimage	21296
retained/client_machine/after-testimage	17216
retained/client_machine_after_first_handshake/after-testimage	31040
client_hello/client_machine/after-testimage	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
tls_client_ctx/connector_builder/after-machine	83010.2	82299.2	88430.2	82756.8	84725.7	1.0	389.0
tls_client_ctx/client_trusting_only/after-machine	113204.0	111696.7	121959.0	112239.6	116079.2	8.0	640.0
tls_client_ctx/client_machine/after-machine	226465.1	224264.8	234023.4	226156.6	229154.1	28.0	800.0
retained/connector_builder/after-machine	17256
retained/client_trusting_only/after-machine	21280
retained/client_machine/after-machine	17176
client_hello/client_machine/after-machine	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
rc_after_1=0
tls_client_ctx/connector_builder/before-testimage	3563462.4	3551707.0	3576183.3	3558971.7	3565354.2	1.0	39199.0
tls_client_ctx/client_trusting_only/before-testimage	3606104.8	3602857.8	3613623.8	3605362.6	3610764.6	8.0	39450.0
tls_client_ctx/client_machine/before-testimage	7218674.1	7199951.3	7241504.0	7214044.2	7227708.5	32.0	78037.0
first_verified_handshake/client_machine/before-testimage	8590747.2	8569609.8	8650478.2	8584696.2	8601785.6	36.0	79978.0
later_verified_handshake/client_machine/before-testimage	781510.8	774002.6	809631.5	779141.3	796587.2	4.0	1666.9
retained/connector_builder/before-testimage	771832
retained/client_trusting_only/before-testimage	775904
retained/client_machine/before-testimage	771360
retained/client_machine_after_first_handshake/before-testimage	786408
client_hello/client_machine/before-testimage	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
tls_client_ctx/connector_builder/before-machine	3570268.6	3563961.1	3581507.3	3568535.9	3571490.4	1.0	39196.0
tls_client_ctx/client_trusting_only/before-machine	3627267.1	3622247.7	3635400.2	3624314.7	3630014.3	8.0	39447.0
tls_client_ctx/client_machine/before-machine	7261230.2	7236228.0	7309140.9	7244317.1	7272572.1	22.0	78031.0
retained/connector_builder/before-machine	771504
retained/client_trusting_only/before-machine	775368
retained/client_machine/before-machine	771096
client_hello/client_machine/before-machine	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
rc_before_2=0
tls_client_ctx/connector_builder/after-testimage	82247.1	81223.5	86050.7	81774.4	82955.1	1.0	389.0
tls_client_ctx/client_trusting_only/after-testimage	112055.3	110599.1	114534.9	111226.1	113185.0	8.0	640.0
tls_client_ctx/client_machine/after-testimage	255060.5	252159.2	265765.4	254057.1	257320.9	46.0	1034.0
first_verified_handshake/client_machine/after-testimage	1239261.0	1225434.8	1283779.2	1230746.6	1248797.2	50.0	2974.0
later_verified_handshake/client_machine/after-testimage	778871.9	769096.4	799313.3	776706.7	796009.3	4.0	1664.7
retained/connector_builder/after-testimage	17160
retained/client_trusting_only/after-testimage	21296
retained/client_machine/after-testimage	17216
retained/client_machine_after_first_handshake/after-testimage	31040
client_hello/client_machine/after-testimage	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
tls_client_ctx/connector_builder/after-machine	83637.2	82920.1	87985.6	83262.6	85217.5	1.0	389.0
tls_client_ctx/client_trusting_only/after-machine	112795.4	111732.8	118210.4	112477.9	114448.9	8.0	640.0
tls_client_ctx/client_machine/after-machine	224902.8	221920.3	248355.5	223859.2	226931.7	28.0	800.0
retained/connector_builder/after-machine	17256
retained/client_trusting_only/after-machine	21280
retained/client_machine/after-machine	17176
client_hello/client_machine/after-machine	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
rc_after_2=0
```

Run 2:

```
tls_client_ctx/connector_builder/before-testimage	5904773.6	4163818.6	6135492.0	5752838.6	5951083.7	1.0	39199.0
tls_client_ctx/client_trusting_only/before-testimage	4264923.7	4158837.1	4732697.0	4217270.5	4308097.1	8.0	39450.0
tls_client_ctx/client_machine/before-testimage	8566305.5	8263525.1	12884872.3	8391869.5	9893910.6	32.0	78037.0
first_verified_handshake/client_machine/before-testimage	10944930.0	10306996.2	13164126.2	10701151.4	11621278.0	36.0	79978.0
later_verified_handshake/client_machine/before-testimage	1143413.6	1021027.3	1530806.9	1110632.5	1210382.9	4.0	1666.7
retained/connector_builder/before-testimage	771832
retained/client_trusting_only/before-testimage	775904
retained/client_machine/before-testimage	771360
retained/client_machine_after_first_handshake/before-testimage	831048
client_hello/client_machine/before-testimage	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
tls_client_ctx/connector_builder/before-machine	4339672.1	4027626.0	6443054.7	4167421.4	4403232.4	1.0	39196.0
tls_client_ctx/client_trusting_only/before-machine	4035817.2	3938755.3	6022649.4	3977084.3	4217809.8	8.0	39447.0
tls_client_ctx/client_machine/before-machine	8818808.3	7797613.8	11148554.5	8589502.3	9778649.1	22.0	78031.0
retained/connector_builder/before-machine	771504
retained/client_trusting_only/before-machine	775368
retained/client_machine/before-machine	771096
client_hello/client_machine/before-machine	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
rc_before_1=0
tls_client_ctx/connector_builder/after-testimage	139535.2	137163.6	146677.0	138685.9	142520.7	1.0	389.0
tls_client_ctx/client_trusting_only/after-testimage	193960.6	190358.1	202381.3	192586.5	195540.0	8.0	640.0
tls_client_ctx/client_machine/after-testimage	304130.3	297462.2	325128.1	299939.0	307793.9	64.0	1038.0
first_verified_handshake/client_machine/after-testimage	1513146.2	1458831.8	1659541.8	1492362.6	1546424.6	68.0	2978.0
later_verified_handshake/client_machine/after-testimage	1059603.8	869387.8	1128824.4	1002486.3	1087509.0	4.0	1664.7
retained/connector_builder/after-testimage	17096
retained/client_trusting_only/after-testimage	21216
retained/client_machine/after-testimage	17168
retained/client_machine_after_first_handshake/after-testimage	31072
client_hello/client_machine/after-testimage	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
tls_client_ctx/connector_builder/after-machine	88591.1	87753.8	93639.7	88197.5	90402.8	1.0	389.0
tls_client_ctx/client_trusting_only/after-machine	119760.3	118636.5	128406.4	119289.6	120890.9	8.0	640.0
tls_client_ctx/client_machine/after-machine	263084.2	247735.9	329660.9	255665.9	266010.7	37.0	802.0
retained/connector_builder/after-machine	17208
retained/client_trusting_only/after-machine	21232
retained/client_machine/after-machine	17208
client_hello/client_machine/after-machine	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
rc_after_1=0
tls_client_ctx/connector_builder/before-testimage	3834066.0	3734304.0	4410042.7	3801475.5	3879939.3	1.0	39199.0
tls_client_ctx/client_trusting_only/before-testimage	3808610.4	3641309.2	4355559.2	3671398.7	3894259.0	8.0	39450.0
tls_client_ctx/client_machine/before-testimage	7891344.8	7579658.8	11805138.6	7773986.1	8529392.3	32.0	78037.0
first_verified_handshake/client_machine/before-testimage	9947092.0	9066402.6	10452495.0	9342010.0	10199880.4	36.0	79978.0
later_verified_handshake/client_machine/before-testimage	1217345.8	1004717.0	1483057.6	1055713.2	1353243.5	4.0	1666.7
retained/connector_builder/before-testimage	771832
retained/client_trusting_only/before-testimage	775904
retained/client_machine/before-testimage	771360
retained/client_machine_after_first_handshake/before-testimage	786408
client_hello/client_machine/before-testimage	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
tls_client_ctx/connector_builder/before-machine	4423599.4	4082742.5	6738107.1	4172962.1	5496633.8	1.0	39196.0
tls_client_ctx/client_trusting_only/before-machine	5989188.4	4150539.0	6785596.0	4572866.4	6277117.3	8.0	39447.0
tls_client_ctx/client_machine/before-machine	8862067.3	8283711.8	12081525.9	8665947.5	10368224.3	22.0	78031.0
retained/connector_builder/before-machine	771504
retained/client_trusting_only/before-machine	775368
retained/client_machine/before-machine	771096
client_hello/client_machine/before-machine	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
rc_before_2=0
tls_client_ctx/connector_builder/after-testimage	98734.5	96967.8	104129.7	98173.6	101556.7	1.0	389.0
tls_client_ctx/client_trusting_only/after-testimage	135072.5	131519.1	149440.3	133324.8	136019.9	8.0	640.0
tls_client_ctx/client_machine/after-testimage	327018.0	321739.1	336196.9	325503.8	331814.3	64.0	1038.0
first_verified_handshake/client_machine/after-testimage	1590425.8	1467928.4	1705229.8	1518010.2	1617344.4	68.0	2978.0
later_verified_handshake/client_machine/after-testimage	1022703.4	1004756.2	1058285.2	1011825.0	1033491.7	4.0	1664.8
retained/connector_builder/after-testimage	17096
retained/client_trusting_only/after-testimage	21216
retained/client_machine/after-testimage	17168
retained/client_machine_after_first_handshake/after-testimage	31072
client_hello/client_machine/after-testimage	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
tls_client_ctx/connector_builder/after-machine	98301.8	96510.1	112675.6	97009.9	100231.8	1.0	389.0
tls_client_ctx/client_trusting_only/after-machine	132870.2	131102.5	143215.8	132054.9	134763.0	8.0	640.0
tls_client_ctx/client_machine/after-machine	272602.7	266208.0	290224.4	270616.8	275122.5	37.0	802.0
retained/connector_builder/after-machine	17208
retained/client_trusting_only/after-machine	21232
retained/client_machine/after-machine	17208
client_hello/client_machine/after-machine	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
rc_after_2=0
tls_client_ctx/connector_builder/before-testimage	4111341.5	4031350.5	4176995.0	4091551.6	4126425.5	1.0	39199.0
tls_client_ctx/client_trusting_only/before-testimage	3987138.6	3889298.5	6565467.2	3959759.1	4163551.1	8.0	39450.0
tls_client_ctx/client_machine/before-testimage	7839446.0	7639163.8	9451238.3	7731920.1	7899815.3	32.0	78037.0
first_verified_handshake/client_machine/before-testimage	9480802.2	9351728.6	12270818.6	9439473.2	9532981.0	36.0	79978.0
later_verified_handshake/client_machine/before-testimage	992676.8	944964.7	1036066.5	970458.2	1006286.6	4.0	1666.7
retained/connector_builder/before-testimage	771832
retained/client_trusting_only/before-testimage	775904
retained/client_machine/before-testimage	771360
retained/client_machine_after_first_handshake/before-testimage	786408
client_hello/client_machine/before-testimage	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
tls_client_ctx/connector_builder/before-machine	3771423.0	3603271.3	5252469.9	3632035.9	3863330.1	1.0	39196.0
tls_client_ctx/client_trusting_only/before-machine	3718295.5	3653122.8	5401450.9	3680697.7	3797667.7	8.0	39447.0
tls_client_ctx/client_machine/before-machine	10399404.5	10244368.1	15928195.8	10334204.1	10806483.4	22.0	78031.0
retained/connector_builder/before-machine	771504
retained/client_trusting_only/before-machine	775368
retained/client_machine/before-machine	771096
client_hello/client_machine/before-machine	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
rc_before_3=0
tls_client_ctx/connector_builder/after-testimage	150928.9	133171.1	211717.8	145760.1	157833.3	1.0	389.0
tls_client_ctx/client_trusting_only/after-testimage	204612.0	198229.4	222943.7	203278.0	209766.7	8.0	640.0
tls_client_ctx/client_machine/after-testimage	465068.2	445679.1	478532.7	456743.7	469181.5	64.0	1038.0
first_verified_handshake/client_machine/after-testimage	2097659.6	2062803.0	2180028.2	2082468.8	2122984.2	68.0	2978.0
later_verified_handshake/client_machine/after-testimage	1430361.0	1352915.1	1862655.4	1381580.4	1449254.6	4.0	1664.7
retained/connector_builder/after-testimage	17112
retained/client_trusting_only/after-testimage	21152
retained/client_machine/after-testimage	17264
retained/client_machine_after_first_handshake/after-testimage	-13664
client_hello/client_machine/after-testimage	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
tls_client_ctx/connector_builder/after-machine	145288.4	135646.8	795330.1	140778.6	225375.3	1.0	389.0
tls_client_ctx/client_trusting_only/after-machine	197990.9	182373.5	235249.3	191253.8	201417.2	8.0	640.0
tls_client_ctx/client_machine/after-machine	364824.9	355985.6	385427.1	359544.0	369034.2	37.0	802.0
retained/connector_builder/after-machine	17208
retained/client_trusting_only/after-machine	21232
retained/client_machine/after-machine	17208
client_hello/client_machine/after-machine	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
rc_after_3=0
```

Run 3:

```
tls_client_ctx/connector_builder/before-testimage	5765721.4	5199978.6	5879971.3	5697365.3	5798120.2	1.0	39199.0
tls_client_ctx/client_trusting_only/before-testimage	5784177.0	5187021.6	5855242.7	5283075.7	5833427.5	8.0	39450.0
tls_client_ctx/client_machine/before-testimage	10486726.0	10423439.4	10640355.3	10453755.2	10504065.6	32.0	78037.0
first_verified_handshake/client_machine/before-testimage	13245615.0	12050855.4	13638472.0	13085566.2	13510130.2	36.0	79978.2
later_verified_handshake/client_machine/before-testimage	1247224.9	1210594.7	1298849.3	1235201.1	1260049.9	4.0	1666.8
retained/connector_builder/before-testimage	771864
retained/client_trusting_only/before-testimage	776160
retained/client_machine/before-testimage	771728
client_hello/client_machine/before-testimage	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
tls_client_ctx/connector_builder/before-machine	5155149.5	4659534.4	5229103.9	5138695.1	5173414.5	1.0	39196.0
tls_client_ctx/client_trusting_only/before-machine	5213378.7	5186471.9	5244284.4	5209204.5	5224953.8	8.0	39447.0
tls_client_ctx/client_machine/before-machine	10516506.7	10374773.0	11654192.7	10395483.7	11529329.0	22.0	78031.0
retained/connector_builder/before-machine	771504
retained/client_trusting_only/before-machine	775368
retained/client_machine/before-machine	771096
rc_before_1=0
tls_client_ctx/connector_builder/after-testimage	134792.5	133243.1	139731.7	133691.8	135377.3	1.0	389.0
tls_client_ctx/client_trusting_only/after-testimage	184002.3	180819.5	192125.2	182381.8	184531.0	8.0	640.0
tls_client_ctx/client_machine/after-testimage	411255.4	407977.6	425660.7	410229.9	411973.5	64.0	1038.0
first_verified_handshake/client_machine/after-testimage	1979147.8	1962373.0	2050435.4	1971845.0	1992036.8	68.0	2978.0
later_verified_handshake/client_machine/after-testimage	1312596.8	1298144.5	1348525.0	1308004.1	1337423.5	4.0	1664.7
retained/connector_builder/after-testimage	17160
retained/client_trusting_only/after-testimage	21232
retained/client_machine/after-testimage	17280
client_hello/client_machine/after-testimage	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
tls_client_ctx/connector_builder/after-machine	135205.0	133497.5	139578.5	134306.6	136833.5	1.0	389.0
tls_client_ctx/client_trusting_only/after-machine	185284.1	176427.0	563560.7	183829.9	222371.9	8.0	640.0
tls_client_ctx/client_machine/after-machine	354967.1	350194.0	367145.2	352910.2	356122.9	37.0	802.0
retained/connector_builder/after-machine	17192
retained/client_trusting_only/after-machine	21184
retained/client_machine/after-machine	17112
rc_after_1=0
tls_client_ctx/connector_builder/before-testimage	5744168.7	5706321.8	5776983.3	5735511.9	5754631.2	1.0	39199.0
tls_client_ctx/client_trusting_only/before-testimage	5778702.8	5680543.5	5802488.0	5769980.8	5785543.8	8.0	39450.0
tls_client_ctx/client_machine/before-testimage	10468179.1	10368391.6	11112425.2	10455177.0	10503027.9	32.0	78037.0
first_verified_handshake/client_machine/before-testimage	12594171.0	12076493.4	13802254.0	12126220.8	13565597.8	36.0	79978.0
later_verified_handshake/client_machine/before-testimage	1102228.4	1085228.2	1144018.3	1098085.2	1124358.2	4.0	1666.7
retained/connector_builder/before-testimage	772264
retained/client_trusting_only/before-testimage	776192
retained/client_machine/before-testimage	772048
client_hello/client_machine/before-testimage	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
tls_client_ctx/connector_builder/before-machine	5175646.7	5040963.5	5747337.4	5121230.3	5729914.7	1.0	39196.0
tls_client_ctx/client_trusting_only/before-machine	5351549.9	5115893.4	5992254.6	5182848.3	5773962.8	8.0	39447.0
tls_client_ctx/client_machine/before-machine	11425988.0	10427539.3	11654187.7	11393352.9	11467346.3	22.0	78031.0
retained/connector_builder/before-machine	771504
retained/client_trusting_only/before-machine	775368
retained/client_machine/before-machine	771096
rc_before_2=0
tls_client_ctx/connector_builder/after-testimage	135083.9	133478.4	539914.6	134470.9	135705.7	1.0	389.0
tls_client_ctx/client_trusting_only/after-testimage	185187.9	183912.0	192809.2	184473.9	187060.7	8.0	640.0
tls_client_ctx/client_machine/after-testimage	414759.5	410982.0	426679.1	412225.7	417124.0	64.0	1038.0
first_verified_handshake/client_machine/after-testimage	1977875.6	1951282.2	2038246.8	1964111.2	1997408.6	68.0	2978.0
later_verified_handshake/client_machine/after-testimage	1306946.8	1287550.0	1355172.2	1302430.1	1332074.1	4.0	1664.7
retained/connector_builder/after-testimage	17160
retained/client_trusting_only/after-testimage	21232
retained/client_machine/after-testimage	17280
client_hello/client_machine/after-testimage	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
tls_client_ctx/connector_builder/after-machine	137100.8	135265.2	180739.4	136039.3	138058.3	1.0	389.0
tls_client_ctx/client_trusting_only/after-machine	187672.7	184610.2	222865.8	186267.6	189167.9	8.0	640.0
tls_client_ctx/client_machine/after-machine	355209.5	352760.0	398395.5	354136.0	357735.3	37.0	802.0
retained/connector_builder/after-machine	17192
retained/client_trusting_only/after-machine	21184
retained/client_machine/after-machine	17112
rc_after_2=0
tls_client_ctx/connector_builder/before-testimage	5505767.5	4156878.7	5748320.3	5378728.5	5679449.3	1.0	39199.0
tls_client_ctx/client_trusting_only/before-testimage	5214687.7	5154128.1	5521505.7	5201018.6	5322490.2	8.0	39450.0
tls_client_ctx/client_machine/before-testimage	10650101.1	10361887.7	10981214.0	10405674.5	10854667.8	32.0	78037.0
first_verified_handshake/client_machine/before-testimage	12630135.6	12110583.0	13071823.2	12435620.2	12882341.0	36.0	79978.0
later_verified_handshake/client_machine/before-testimage	1181549.8	1145623.6	1219808.2	1172741.7	1202771.2	4.0	1666.8
retained/connector_builder/before-testimage	727512
retained/client_trusting_only/before-testimage	776416
retained/client_machine/before-testimage	772096
client_hello/client_machine/before-testimage	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
tls_client_ctx/connector_builder/before-machine	5416522.1	4824470.4	5559309.9	5331555.4	5463181.7	1.0	39196.0
tls_client_ctx/client_trusting_only/before-machine	5205328.3	5146274.0	5395424.5	5189292.6	5320119.2	8.0	39447.0
tls_client_ctx/client_machine/before-machine	10383151.0	10324201.8	10680731.2	10370664.5	10413087.3	22.0	78031.0
retained/connector_builder/before-machine	771504
retained/client_trusting_only/before-machine	775368
retained/client_machine/before-machine	771096
rc_before_3=0
tls_client_ctx/connector_builder/after-testimage	120692.5	118831.7	124554.2	119399.7	121136.1	1.0	389.0
tls_client_ctx/client_trusting_only/after-testimage	165388.6	163386.6	171345.4	165142.3	166890.9	8.0	640.0
tls_client_ctx/client_machine/after-testimage	368973.8	366893.7	375717.7	367840.1	369863.1	64.0	1038.0
first_verified_handshake/client_machine/after-testimage	1770462.6	1759462.4	1840127.8	1766845.4	1784099.0	68.0	2978.0
later_verified_handshake/client_machine/after-testimage	1109132.1	1091364.3	1208962.2	1097876.9	1170162.8	4.0	1664.7
retained/connector_builder/after-testimage	17160
retained/client_trusting_only/after-testimage	21232
retained/client_machine/after-testimage	17280
client_hello/client_machine/after-testimage	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
tls_client_ctx/connector_builder/after-machine	120853.7	119672.0	124255.8	120428.1	121649.9	1.0	389.0
tls_client_ctx/client_trusting_only/after-machine	164518.3	163197.4	169435.7	164088.8	165925.4	8.0	640.0
tls_client_ctx/client_machine/after-machine	313722.0	311371.6	319514.6	312612.4	314762.6	37.0	802.0
retained/connector_builder/after-machine	17192
retained/client_trusting_only/after-machine	21184
retained/client_machine/after-machine	17112
rc_after_3=0
```

Run 4:

```
tls_client_ctx/connector_builder/before-testimage	4029114.7	3981182.8	4156237.8	4005329.5	4062088.5	1.0	39199.0
tls_client_ctx/client_trusting_only/before-testimage	4128852.3	4043652.2	4218508.9	4098565.4	4146113.9	8.0	39450.0
tls_client_ctx/client_machine/before-testimage	8190634.3	8024612.7	14588781.3	8092660.4	8393548.5	32.0	78037.0
first_verified_handshake/client_machine/before-testimage	9917560.0	9736672.2	10341515.0	9830056.4	10254131.4	36.0	79978.0
later_verified_handshake/client_machine/before-testimage	1060129.2	1018231.2	1170135.9	1036335.9	1076749.7	4.0	1666.7
retained/connector_builder/before-testimage	772200
retained/client_trusting_only/before-testimage	776240
retained/client_machine/before-testimage	772480
client_hello/client_machine/before-testimage	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
tls_client_ctx/connector_builder/before-machine	4162782.4	4109016.9	5006781.9	4139192.6	4205814.1	1.0	39196.0
tls_client_ctx/client_trusting_only/before-machine	4130036.0	4093876.5	4174691.1	4114058.4	4147387.6	8.0	39447.0
tls_client_ctx/client_machine/before-machine	8149742.8	7994998.0	9290927.8	8101384.4	8198353.8	22.0	78031.0
retained/connector_builder/before-machine	771504
retained/client_trusting_only/before-machine	775368
retained/client_machine/before-machine	771096
rc_before_1=0
tls_client_ctx/connector_builder/after-testimage	91041.6	89957.1	95604.4	90429.8	91654.6	1.0	389.0
tls_client_ctx/client_trusting_only/after-testimage	131790.0	123188.2	190056.1	127930.3	150909.2	8.0	640.0
tls_client_ctx/client_machine/after-testimage	306483.3	300166.0	312303.0	302669.7	307621.1	64.0	1038.0
first_verified_handshake/client_machine/after-testimage	1500585.6	1437486.4	1650883.8	1463168.4	1536336.6	68.0	2978.0
later_verified_handshake/client_machine/after-testimage	899174.1	870330.4	1076658.0	881904.5	997871.0	4.0	1664.7
retained/connector_builder/after-testimage	17080
retained/client_trusting_only/after-testimage	21168
retained/client_machine/after-testimage	17184
client_hello/client_machine/after-testimage	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
tls_client_ctx/connector_builder/after-machine	93435.2	92261.5	100150.1	92819.3	94804.2	1.0	389.0
tls_client_ctx/client_trusting_only/after-machine	126869.7	125447.6	138445.8	126357.9	127718.9	8.0	640.0
tls_client_ctx/client_machine/after-machine	259812.3	255016.2	273040.9	256961.0	266094.6	37.0	802.0
retained/connector_builder/after-machine	17192
retained/client_trusting_only/after-machine	21184
retained/client_machine/after-machine	17112
rc_after_1=0
tls_client_ctx/connector_builder/before-testimage	3966489.1	3891864.8	5234762.2	3951973.6	4013427.5	1.0	39199.0
tls_client_ctx/client_trusting_only/before-testimage	4063554.2	4003027.2	4862229.1	4027136.9	4113199.1	8.0	39450.0
tls_client_ctx/client_machine/before-testimage	9616273.0	8625693.3	15584954.7	9001820.8	10559743.0	32.0	78037.0
first_verified_handshake/client_machine/before-testimage	15984193.4	10869096.8	18575559.8	12445784.8	18223637.2	36.0	79978.0
later_verified_handshake/client_machine/before-testimage	1028733.2	936534.8	1646939.9	977944.5	1191439.5	4.0	1666.7
retained/connector_builder/before-testimage	772200
retained/client_trusting_only/before-testimage	776240
retained/client_machine/before-testimage	772480
client_hello/client_machine/before-testimage	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
tls_client_ctx/connector_builder/before-machine	7102491.4	4358781.6	7618030.3	6522888.8	7442781.9	1.0	39196.0
tls_client_ctx/client_trusting_only/before-machine	5162634.0	4422002.2	7469013.7	4941629.1	5815027.4	8.0	39447.0
tls_client_ctx/client_machine/before-machine	8168624.4	7909217.1	11279269.3	8079845.6	9076366.1	22.0	78031.0
retained/connector_builder/before-machine	771504
retained/client_trusting_only/before-machine	775368
retained/client_machine/before-machine	771096
rc_before_2=0
tls_client_ctx/connector_builder/after-testimage	136983.6	133598.6	142410.7	135531.5	139470.3	1.0	389.0
tls_client_ctx/client_trusting_only/after-testimage	193410.1	185064.7	198945.3	188584.9	194766.1	8.0	640.0
tls_client_ctx/client_machine/after-testimage	434387.5	406508.3	454562.4	412726.5	446619.6	64.0	1038.0
first_verified_handshake/client_machine/after-testimage	2010453.6	1812112.4	2139116.0	1880573.6	2046561.0	68.0	2978.0
later_verified_handshake/client_machine/after-testimage	1165923.1	1101769.6	1307693.2	1125527.8	1194204.3	4.0	1664.7
retained/connector_builder/after-testimage	17160
retained/client_trusting_only/after-testimage	21232
retained/client_machine/after-testimage	17280
client_hello/client_machine/after-testimage	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
tls_client_ctx/connector_builder/after-machine	135613.6	131374.3	160027.7	133630.7	141152.8	1.0	389.0
tls_client_ctx/client_trusting_only/after-machine	178720.3	174366.9	199251.7	176309.8	180771.3	8.0	640.0
tls_client_ctx/client_machine/after-machine	333995.0	328206.4	341318.9	331271.0	336096.1	37.0	802.0
retained/connector_builder/after-machine	17192
retained/client_trusting_only/after-machine	21184
retained/client_machine/after-machine	17112
rc_after_2=0
tls_client_ctx/connector_builder/before-testimage	5903122.4	4017902.0	6571655.1	5295530.7	5956608.4	1.0	39199.0
tls_client_ctx/client_trusting_only/before-testimage	3979667.3	3946427.2	6623363.6	3966692.2	5659434.9	8.0	39450.0
tls_client_ctx/client_machine/before-testimage	11242817.4	8334739.9	13500117.1	11202176.2	11316800.8	32.0	78037.0
first_verified_handshake/client_machine/before-testimage	13775092.8	13044412.2	14015756.8	13596982.4	13885434.0	36.0	79978.0
later_verified_handshake/client_machine/before-testimage	1254613.8	1115927.5	1581871.8	1206618.8	1314397.7	4.0	1666.5
retained/connector_builder/before-testimage	772424
retained/client_trusting_only/before-testimage	776544
retained/client_machine/before-testimage	771952
client_hello/client_machine/before-testimage	1502	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51, 27]	compress_certificate(27)=true
tls_client_ctx/connector_builder/before-machine	5457087.0	4150551.5	8949403.8	4483159.4	7268250.0	1.0	39196.0
tls_client_ctx/client_trusting_only/before-machine	4071744.8	3985177.8	4716238.2	4021480.5	4156443.5	8.0	39447.0
tls_client_ctx/client_machine/before-machine	7985006.3	7844080.8	9867085.2	7932594.8	8108303.8	22.0	78031.0
retained/connector_builder/before-machine	771504
retained/client_trusting_only/before-machine	775368
retained/client_machine/before-machine	771096
rc_before_3=0
tls_client_ctx/connector_builder/after-testimage	101086.5	96187.3	108513.6	99224.8	103310.9	1.0	389.0
tls_client_ctx/client_trusting_only/after-testimage	139168.9	134253.6	210195.9	137085.8	146955.4	8.0	640.0
tls_client_ctx/client_machine/after-testimage	414833.6	325000.7	552138.8	364768.6	478376.5	64.0	1038.0
first_verified_handshake/client_machine/after-testimage	1750407.4	1454645.6	2406740.0	1602768.8	2195447.6	68.0	2978.0
later_verified_handshake/client_machine/after-testimage	1034528.2	985152.2	1251663.5	999869.9	1084440.5	4.0	1665.0
retained/connector_builder/after-testimage	17080
retained/client_trusting_only/after-testimage	21168
retained/client_machine/after-testimage	17184
client_hello/client_machine/after-testimage	1493	bytes	[65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51]	compress_certificate(27)=false
tls_client_ctx/connector_builder/after-machine	97641.4	96187.2	116584.4	97190.7	99826.6	1.0	389.0
tls_client_ctx/client_trusting_only/after-machine	131796.0	130466.0	159702.3	131046.9	133298.1	8.0	640.0
tls_client_ctx/client_machine/after-machine	289223.8	285861.8	299252.7	288471.7	292183.2	37.0	802.0
retained/connector_builder/after-machine	17192
retained/client_trusting_only/after-machine	21184
retained/client_machine/after-machine	17112
rc_after_3=0
```
