# The test kinds of each crate

Which kinds of test each crate has, and why it has none of a kind where it
has none (M0.17). The lint stage holds this table to the tree, by the
rule "§7 test kinds" of `atomos-conformance`: a crate without a row fails,
and so do a row for no crate, a second row for one, a row of other than
four kinds, a cell that is neither `yes` nor `no -- <why>`, and a row that
says `yes` where the tree has no such test, or `no` where it has one. A
kind a crate lacks is said here with its reason, which a reviewer reads.

What the tree is asked, kind by kind, read from the tokens of its files --
a comment or a string is no test:

- **Unit**: an item under `#[test]`, or any test attribute whose path ends
  in `test`, in a Rust file under the crate's `src/`.
- **Integration**: a test target Cargo finds under the crate's `tests/`:
  `tests/<name>.rs` or `tests/<name>/main.rs`.
- **Property**: a `proptest!` invocation, or `proptest::proptest!`, in any
  Rust file of the crate.
- **Fuzz**: a target directly under `fuzz/targets/` that names the crate's
  library by a path -- `atomos_x::..`, `use atomos_x` -- the name whole:
  a target of `atomos_x_model` fuzzes the model, not `atomos-x`.

The kinds of a module -- its golden cases, its oracle, its claims and their
breakers, its scenario and its fault injections -- are each module's row in
`crates/atomos-modules/tests/contract.rs`, held there.

| Crate | Unit | Integration | Property | Fuzz |
| --- | --- | --- | --- | --- |
| atomos-access | no -- every module held through its public interface, by the tests of `tests/`, as the authority and every asker use it | yes | yes | yes |
| atomos-accounts | yes | yes | yes | yes |
| atomos-acme | yes | yes | yes | yes |
| atomos-aosh | yes | yes | no -- none in fish; the Shell's module blocks add them where an invariant holds (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-colour | yes | no -- a part of the atomos Shell, held through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- none in fish; the Shell's module blocks add them where an invariant holds (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-common | yes | no -- a part of the atomos Shell, held through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- no `proptest!` yet: its escape round trips are property-tested by the Shell's seeded `property` helper in atomos-aosh-util, until 00-sharedlicence2 moves them onto proptest (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-fallback | yes | no -- a part of the atomos Shell, held through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- none in fish; the Shell's module blocks add them where an invariant holds (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-feature-flags | yes | no -- a part of the atomos Shell, held through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- none in fish; the Shell's module blocks add them where an invariant holds (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-help | yes | yes | no -- its inputs are the Shell's pages and the reader's breakers, each named in a unit test (M24.47) | no -- its target `read_shell_help_page` waits for the Shell's fuzz programs' licence class, 04-aoshfuzzlicence (M24.47) |
| atomos-aosh-pcre2 | yes | no -- a part of the atomos Shell, held through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- none in fish; the Shell's module blocks add them where an invariant holds (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-printf | yes | no -- a part of the atomos Shell, held through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- none in fish; the Shell's module blocks add them where an invariant holds (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-sys | yes | no -- a part of the atomos Shell, its calls held by its own tests on a build VM and through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- the Shell's blocks U1 to U4 add them where a call's precondition is an invariant (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-tempfile | yes | no -- a part of the atomos Shell, held through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- none in fish; the Shell's module blocks add them where an invariant holds (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-util | yes | no -- a part of the atomos Shell, held through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- none in fish; the Shell's module blocks add them where an invariant holds (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-wcstringutil | yes | no -- a part of the atomos Shell, held through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- none in fish; the Shell's module blocks add them where an invariant holds (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-wgetopt | yes | no -- a part of the atomos Shell, held through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- none in fish; the Shell's module blocks add them where an invariant holds (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-widecharwidth | yes | no -- a part of the atomos Shell, held through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- none in fish; the Shell's module blocks add them where an invariant holds (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-aosh-widestring | yes | no -- a part of the atomos Shell, held through the program by fish's checks once blocks D1 and D2 run them (M24.47) | no -- no `proptest!` yet: its decoder's two directions and its bytes written back whole are property-tested by the Shell's seeded `property` helper in atomos-aosh-util, until 00-sharedlicence2 moves them onto proptest (M24.47) | no -- the Shell's fuzz targets are block F1's, in a package of their own, as the Shell links no atomos crate (M24.47) |
| atomos-archive | yes | yes | yes | yes |
| atomos-archive-decoder | yes | no -- every format held through the decoder's public interface by its unit tests, each built with the families it reads, so that a family's own tests run with its feature and the formats left off are refused; and every reader of a compressed stream by its own integration tests | yes | yes |
| atomos-archive-read | yes | yes | yes | yes |
| atomos-archive-encoder | yes | no -- one type over its libraries' encoders, each stream held byte for byte to its library's own and decoded by the one decoder in its unit tests, and every archive the engine writes in each compression by the Archive Manager's integration tests | yes | yes |
| atomos-archive-methods | yes | no -- types alone, with no code of either side; held by their unit tests and by the encoder's and the decoder's tests, which write and read by them | no -- it holds no state | yes |
| atomos-archive-manager | yes | yes | no -- an archive's bytes are atomos-archive-read's and the reader's to read, held by their property tests and fuzz targets | no -- no target under fuzz/targets/ names its library; they fuzz atomos-archive-manager-model |
| atomos-archive-manager-model | yes | yes | yes | yes |
| atomos-archive-reader | yes | yes | yes | yes |
| atomos-arguments | yes | yes | yes | yes |
| atomos-attestation | yes | yes | yes | yes |
| atomos-authority-model | no -- every module held through its public interface, by the tests of `tests/`, as the build and the authority use it | yes | yes | yes |
| atomos-base-line | yes | yes | yes | yes |
| atomos-brake | yes | no -- pure over what its executor hands it, held executed by atomos-update's tests of the brake and read from a project by atomos-config's | yes | yes |
| atomos-cache | yes | yes | yes | yes |
| atomos-calculator | yes | yes | no -- what a person types is the model's to read, held by the model's property tests | no -- no target under fuzz/targets/ names its library; they fuzz atomos-calculator-model |
| atomos-calculator-answers | no -- its work is the helper confined in a process of its own, run whole by its integration tests, the reference trace and the breakers | yes | no -- the questions and answers it reads and writes are the model's, held by the model's property tests | no -- no target under fuzz/targets/ names its library; read_calculator_question and read_calculator_answer fuzz atomos-calculator-model's reading of them |
| atomos-calculator-model | yes | yes | yes | yes |
| atomos-camera | yes | yes | no -- what a camera, the portal and PipeWire hand it is GStreamer's and the model's to read, held by the model's property tests | no -- no target under fuzz/targets/ names its library; they fuzz atomos-camera-model |
| atomos-camera-model | yes | yes | yes | yes |
| atomos-encoding | yes | yes | yes | yes |
| atomos-code-coverage | yes | yes | yes | yes |
| atomos-toolchain-file | yes | no -- one reader over a text, held by its unit tests and by its callers' integration tests: the deps stage's, which hold the index's pin to it | yes | yes |
| atomos-roadmap | yes | no -- one reader over a text, held by its unit tests and by its callers' integration tests: the repository's rules' test over the repository's own roadmap, and the manual's build of the website | yes | yes |
| atomos-intake | yes | yes | yes | yes |
| atomos-tsv | yes | no -- one reader over a text, held by its unit and property tests and by its callers' integration tests: the rules' over the repository's lists, the driver's over its tables, the product's over theirs | yes | yes |
| atomos-oscal | no -- one reader of one document, every refusal and every control's place held through its public function by its integration tests | yes | yes | yes |
| atomos-compliance | yes | yes | no -- its rows are constants, each property held over every row exhaustively; the pin's reader is held over arbitrary bytes by its fuzz target | yes |
| atomos-kiosk-options | no -- every function held through its public interface, by the tests of `tests/`, as the configuration and the compositor use it | yes | yes | yes |
| atomos-kubernetes | yes | yes | yes | yes |
| atomos-cargo | yes | no -- it reads text it is handed and the files it is named; its unit tests read the resolved features and the workspace's configuration of Cargo's, and atomos-epoch's, the driver's -- the deps stage holds a tree's configurations to it -- and the repository's processor rule (atomos-conformance) holds the workspace's to it in every stage 1 | yes | yes |
| atomos-cargo-workspace | yes | yes | yes | yes |
| atomos-catalogue | yes | yes | yes | yes |
| atomos-ci | yes | yes | yes | yes |
| atomos-task-grammar | yes | no -- the tree is data both programs read: `atomos-ci`'s and `atomos-xtask`'s tests run every command's words through it, and its help and surface are their goldens | no -- its words are closed lists and the reading of a word is `atomos-arguments`', whose property tests hold it; its own readings of a quantity and a trigger's name are held at their boundaries by unit tests | yes |
| atomos-claims | yes | no -- a program the driver starts, held by its unit tests over records of the tests' own | no -- one count over records, each case a record of the unit tests | no -- it reads the records the test kit writes, never another's bytes; the transcript within them is read by atomos-test-world's fuzzed reader |
| atomos-clipboard-history | yes | yes | yes | no -- it reads the compositor's events, which wayland-client reads and the compositor's side of which `drive_clipboard_history` and `drive_data_control` fuzz, and a copy's bytes, which it only counts against its bound and asks std whether they are UTF-8; any order of those events, and any bytes of a copy, are held by its property tests, and the bound by its unit tests |
| atomos-clocks | yes | yes | no -- the records it keeps are the model's to read, held by the model's property tests | no -- no target under fuzz/targets/ names its library; they fuzz atomos-clocks-model |
| atomos-clocks-model | yes | yes | yes | yes |
| atomos-operations | yes | yes | yes | yes |
| atomos-places | yes | yes | yes | yes |
| atomos-sysroot | yes | yes | yes | yes |
| atomos-sysroot-check | no -- its `main` is the whole program, a call of `atomos-sysroot`'s check and answer, run end to end by its integration test | yes | no -- it reads no input of its own but its one argument, whose three cases its integration test runs; the pins it holds the sysroot to are `atomos-sysroot`'s, held by that crate's property tests | no -- it reads no input of its own; the pins are read by `atomos-sysroot`, fuzzed as `read_sysroot_pin` |
| atomos-watch | yes | no -- a program the driver starts, held by its unit tests over checkouts, archives and a stand-in of the network of the tests' own | yes | yes |
| atomos-weather | yes | yes | no -- the forecasts, places and searches it shows are the model's to read, held by the model's property tests | no -- no target under fuzz/targets/ names its library; they fuzz atomos-weather-model |
| atomos-weather-model | yes | yes | yes | yes |
| atomos-clocks-interface | yes | no -- what it shares is held where it is used: the service's tests on a private bus and the Clocks' window tests | yes | no -- the bytes of a file or a call are GLib's to read into a value of its type, and the records it holds the model's, fuzzed in the model's target |
| atomos-clocks-alarms | yes | yes | no -- what follows a reading of the clocks is the model's schedule, held by its property tests across zones, daylight saving time and clocks set | no -- the records of its file and its calls are the model's to read, fuzzed in the model's target, and their bytes GLib's |
| atomos-doc-model | yes | yes | yes | yes |
| atomos-document-scanner | yes | yes | no -- what the scan service and a draft hand it is the model's to read, held by the model's property tests and fuzz targets | no -- no target under fuzz/targets/ names its library; they fuzz atomos-document-scanner-model |
| atomos-document-scanner-model | yes | yes | yes | yes |
| atomos-files | yes | yes | no -- what a person types and what a folder holds are the model's to read, held by the model's property tests and fuzz targets | no -- no target under fuzz/targets/ names its library; they fuzz atomos-files-model, atomos-files-thumbnailer and atomos-files-thumbnailer-interface |
| atomos-files-model | yes | yes | yes | yes |
| atomos-trash | yes | yes | yes | yes |
| atomos-files-thumbnailer | yes | yes | no -- the protocol it speaks is atomos-files-thumbnailer-interface's, held by that crate's property tests and the read_thumbnail fuzz target | yes |
| atomos-files-thumbnailer-interface | no -- a request and an answer held through its public interface, by the tests of `tests/`, as Files's model and the thumbnailer use them | yes | yes | yes |
| atomos-conformance | yes | yes | yes | yes |
| atomos-secret-patterns | yes | no -- each function reads a string or a file's bytes handed to it, held by its unit tests; its readers hold it in theirs: the secrets stage, the test kit's records, the image's audit, the test daemon's `no-private-keys`, the configuration's check of an SSH key and a variable's value | yes | yes |
| atomos-patterns | yes | yes | yes | yes |
| atomos-manual-build | yes | yes | yes | no -- reads only the repository's own manual and the grammar compiled into it, never what a user hands it; its readers are held by property tests |
| atomos-manual-pictures | yes | no -- two small formats, held by their round trip and by both readers' tests: the manual's build over a workspace of its own, and the repository's rule's breakers | no -- a lock and a list, each line read whole; the round trip is the property | no -- reads only the repository's own manual/pictures.yaml and manual/pictures.lock |
| atomos-sound-recorder | yes | yes | no -- the one file it reads itself, the waveform cache, is the model's to read, held by the model's property tests; its media are GStreamer's to read | no -- no target under fuzz/targets/ names its library; they fuzz atomos-sound-recorder-model |
| atomos-sound-recorder-model | yes | yes | yes | yes |
| atomos-compositor | yes | yes | yes | yes |
| atomos-text-editor | yes | yes | no -- what a person or a file hands it is the model's to read, held by the model's property tests | no -- no target under fuzz/targets/ names its library; they fuzz atomos-text-editor-model |
| atomos-text-editor-model | yes | yes | yes | yes |
| atomos-text-location | yes | no -- a type and the index of a text's lines, held by its unit tests and by every reader's refusal tests that assert the place | no -- it reads nothing of its own: its places are counted over texts its unit tests write by hand, and over every input of the readers' property tests | yes |
| atomos-system-monitor | yes | yes | no -- what the kernel hands it is the model's to read, held by the model's property tests and fuzz target | no -- no target under fuzz/targets/ names its library; they fuzz atomos-system-monitor-model |
| atomos-system-monitor-model | yes | yes | yes | yes |
| atomos-system-settings | yes | yes | no -- what the services and the machine's files hand it is the model's to read, held by the model's property tests and fuzz target | no -- no target under fuzz/targets/ names its library; they fuzz atomos-system-settings-model |
| atomos-pulseaudio | yes | no -- held against PipeWire's own `PulseAudio` server by the Settings' `tests/pulse.rs`, whose test daemon the Sound page's window tests share | yes | yes |
| atomos-system-settings-model | yes | yes | yes | yes |
| atomos-console | yes | yes | no -- what a program writes into the terminal is VTE's to frame and the model's to read, held by the model's property tests | no -- no target under fuzz/targets/ names its library; they fuzz atomos-console-model and atomos-console-host |
| atomos-console-model | yes | yes | yes | yes |
| atomos-console-host | yes | yes | yes | yes |
| atomos-activation | no -- its whole surface is public and held by `tests/`: names, paths, platform data and each request's form, and the call on a private bus by the desktop kit's `activation` test | yes | yes | no -- it reads nothing: a desktop file ID is the caller's, checked against the D-Bus Specification's name rules, which the property tests cover |
| atomos-matching | yes | yes | yes | yes |
| atomos-find | yes | yes | yes | yes |
| atomos-metrics | yes | yes | yes | yes |
| atomos-search | yes | yes | yes | yes |
| atomos-search-feed | yes | yes | no -- what a peer sends it is a Varlink call without parameters, read by atomos-varlink, and a byte that asks; the refusals and frames it writes are atomos-search-feed-interface's, whose properties hold them | no -- the same: the call is atomos-varlink's to read, and what it answers is the interface's, fuzzed by read_feed_answers |
| atomos-search-feed-interface | yes | yes | yes | yes |
| atomos-search-interface | yes | yes | yes | yes |
| atomos-secret | yes | no -- each reader is a function of a stream or of a file, held by its unit tests on files of a directory of the test's own; the services that read through it hold it in theirs | yes | yes |
| atomos-desktop-entry | yes | yes | yes | yes |
| atomos-desktop-kit | yes | yes | yes | no -- it reads nothing a person or a file hands it: its schemas are GLib's to read, its catalogues the C library's |
| atomos-desktop-testkit | yes | yes | yes | no -- test machinery: it reads what its own runs draw and write, and the repository's own sources -- each app's interface definitions, metainfo, schema, catalogues and descriptions -- held by every app's translation test; no outside input |
| atomos-cli | yes | yes | yes | no -- its arguments are clap's to read |
| atomos-config | yes | yes | yes | yes |
| atomos-confinement | yes | yes | yes | yes |
| atomos-dyndns | yes | yes | yes | yes |
| atomos-dyndns-interface | yes | no -- two constants, held by its unit tests and by the tests of each side that names them: the client's own and the configuration's claims | no -- reads nothing | no -- reads nothing |
| atomos-resolver-tls | yes | yes | yes | no -- what it reads of a client is DNS's messages on a stream, read by atomos-dns's one reader (fuzzed as `read_dns_frames`), inside OpenSSL's TLS; the PROXY header it writes and never reads |
| atomos-node | yes | yes | yes | yes |
| atomos-device-plugin | yes | no -- its whole surface is public and held by its unit, property and doc tests as a caller uses it; the program that drives it, and the integration tests of its socket, come with its transport (decision 0386) | yes | no -- the one input of another's it reads yet, the identifiers the kubelet names, is read by `FromStr` and held by a property test over every text; the kubelet's messages and their reader, fuzzed as `read_device_plugin_request`, come with its transport (decision 0386, roadmap M9.54) |
| atomos-ntp | yes | yes | yes | yes |
| atomos-time | yes | yes | yes | yes |
| atomos-time-record | yes | yes | yes | yes |
| atomos-time-interface | yes | no -- one constant, held by its unit tests and by the tests of each side that names it: the time service's own and the configuration's claims and coherence | no -- reads nothing | no -- reads nothing |
| atomos-engine | yes | yes | yes | yes |
| atomos-example-operation | yes | no -- data and one loop, held to the examples as checked out and to a stand-in `atomos` by its unit tests, and taken by the bench's tests and by the effect stage's test of each example, which operates and builds every example it founds | no -- what it reads is what a build of atomos's own says, by lines: constants, two rules over a text and the refusals' lines, each partition held by its unit tests | no -- it reads nothing anybody hands it: only what a build of atomos's own says |
| atomos-error | yes | no -- one function over the standard library's `Error`, held by its unit tests and by every report of the workspace's that says through it | no -- it reads nothing: it says an error it is handed, whose chain its unit tests build by hand | yes |
| atomos-cryptography | yes | yes | yes | yes |
| atomos-openssl | yes | yes | yes | no -- its parsers are fuzzed through `atomos-cryptography`'s `decode_certificate` (X.509 in DER and PEM), `decode_signing_request` (a certification request, PKCS #10, in DER: `X509_REQ`'s decoder, its extension request and the names it asks for), `decode_key` (PKCS #8, a traditional private key and SPKI, in PEM), `decode_encrypted_key` (encrypted PKCS #8 in PEM, its PBES2 parameters among them), `read_composite_key` (a PEM block of a label of its caller's, RFC 10073's composite public key) and `decode_base64` (base64, behind the strict reader in front of `EVP_DecodeBlock`), which call them and nothing else, and its QUIC layer through `read_quic_handshake` (a starter's CRYPTO bytes through the QUIC TLS callbacks of `raw/quic`) and `open_quic_packet` (header protection's AES-ECB mask under QUIC's Initial keys), and P-384's point decoder and ML-KEM-1024's key decoder through `read_hpke_key` and `open_hpke_message` (HPKE's MLKEM1024-P384, its keys read and a message decapsulated and opened); no crate but `atomos-cryptography` may name this one (decision 0261) |
| atomos-foreign | yes | no -- its surface is one type, three functions and two errors, each held whole by its unit and property tests; the crossing it serves is each binding's, held by that binding's tests (atomos-openssl's QUIC handshake panics inside OpenSSL and is resumed through it) | yes | no -- it reads no format: a C string is held to UTF-8 by the standard library's own validation, and every text, payload and answer it is handed is drawn by its property tests |
| atomos-epoch | yes | yes | yes | yes |
| atomos-gettext | yes | yes | yes | yes |
| atomos-git-object | no -- every module held through its public interface by the tests of `tests/`, as the build's fetch of one object reads an answer | yes | yes | yes |
| atomos-cyclonedx | yes | yes | no -- its one property, a literal pattern found exactly where a text holds it, is the matcher's and moved with it to atomos-ecmascript-pattern; the checker's verdicts are held to CycloneDX's 90 published examples, each to its verdict | yes |
| atomos-cyclonedx-form | no -- types and their one writer, held through their public interface by `tests/form.rs` and by the bills the engine and the hardware write with them | yes | yes | yes |
| atomos-report-oracles | yes | no -- each reader is a module's, held by its unit tests to its specification's own examples and breaches, and used whole by atomos-cli's tests of its writers and its QEMU test | no -- what it reads is what atomos's writers write, generated by their property tests in atomos-cli, which hold every generated report to it | no -- test machinery, reading only the reports atomos's own writers write in a test |
| atomos-dbus | yes | yes | yes | yes |
| atomos-bluetooth | yes | yes | yes | yes |
| atomos-debian | yes | yes | yes | yes |
| atomos-bus | yes | yes | yes | yes |
| atomos-bus-launch | no -- its main reads its command line by the launcher's tree and runs the launcher's work, both held by `atomos-bus`'s unit tests | yes | no -- it reads nothing of its own: its command line is read by the launcher's tree in `atomos-bus` (`launcher::command_line`), whose unit tests hold it, and systemd's variables by `atomos-bus`'s launcher, whose property tests hold them | no -- it parses nothing: `atomos-bus`'s fuzz targets read what its launcher reads |
| atomos-bus-policy | yes | no -- a library that reads and writes no file, socket or process: its surface is held by its own unit and property tests as the bus, the build and the modules call it, and on a running bus by `atomos-bus`'s integration tests of the policy | yes | yes |
| atomos-systemd-client | yes | yes | yes | yes |
| atomos-textdomain | yes | yes | yes | no -- it reads nothing a person or a file hands it: it hands two strings to the C library, and what it reads back of a locale is the C library's own compiled data, each convention a character or a day held against the locale's source by its oracle |
| atomos-quantity-notation | yes | yes | yes | yes |
| atomos-checksum | yes | yes | yes | yes |
| atomos-monotonic | yes | no -- a seam of a few readings, its two clocks and a deadline, held by its unit tests and by every caller's tests on a moved clock: the waits of atomos-cli and atomos-testd, the compositor's screens, the clients' windows, the network service's clock | yes | yes |
| atomos-erasure | yes | yes | yes | yes |
| atomos-fnmatch | yes | yes | yes | yes |
| atomos-png | yes | yes | yes | yes |
| atomos-append | yes | yes | yes | yes |
| atomos-json | yes | yes | yes | yes |
| atomos-uri | yes | yes | yes | yes |
| atomos-jsonpath | yes | yes | yes | yes |
| atomos-graph | yes | yes | yes | yes |
| atomos-grafana | yes | yes | yes | yes |
| atomos-migrate | yes | no -- the contract and the planner are held module by module in `src/`, and whole by atomos-migrate-simulator's runs, which drive the planner and a reconciler through it | yes | no -- it reads no input: what it is handed is typed, and drive_migrations fuzzes the simulation the planner is driven through |
| atomos-migrate-simulator | yes | yes | yes | yes |
| atomos-composition | yes | yes | yes | yes |
| atomos-objects | yes | no -- the composition's integration tests declare every kind of resource keyed in its objects, and the test daemon's tests say a machine's sockets, bus names and kernel settings in them | yes | yes |
| atomos-programs | yes | yes | yes | no -- it reads no outside input when a program runs: its table is generated, and the manifests it is derived from are read by `atomos-epoch`'s reader, fuzzed as `read_cargo_manifest` |
| atomos-graphics | yes | yes | yes | yes |
| atomos-multiprecision | yes | yes | yes | yes |
| atomos-giac | yes | yes | yes | yes |
| atomos-hardware | yes | yes | yes | yes |
| atomos-http | yes | yes | yes | yes |
| atomos-https | yes | yes | yes | yes |
| atomos-etcd | yes | yes | yes | yes |
| atomos-http-agent | yes | yes | yes | yes |
| atomos-qemu | yes | yes | yes | yes |
| atomos-image | yes | yes | yes | yes |
| atomos-image-viewer-model | yes | yes | yes | yes |
| atomos-metadata | yes | yes | yes | yes |
| atomos-picture | yes | yes | yes | yes |
| atomos-picture-loader | yes | yes | yes | yes |
| atomos-colour | yes | yes | yes | yes |
| atomos-ingress | yes | yes | yes | yes |
| atomos-ingress-definition | yes | no -- data and pure readers, each held by its unit and property tests where it is, and what the build and the units make of them by atomos-modules' and atomos-config's integration tests | yes | yes |
| atomos-init | yes | yes | yes | yes |
| atomos-init-interface | yes | yes | yes | yes |
| atomos-installer | yes | yes | yes | yes |
| atomos-jinja | yes | yes | yes | yes |
| atomos-journal | yes | yes | yes | yes |
| atomos-journal-export | yes | no -- pure readers over bytes, held by its unit tests and by its callers' integration tests and oracles: journald's own export and native datagrams read back by atomos-journal's, journalctl's by atomos-node's | yes | yes |
| atomos-keyring | yes | yes | yes | yes |
| atomos-ledger | yes | yes | yes | yes |
| atomos-machine-ledger | yes | no -- one library over a log's store: its log written, opened again and read beside its writer by its unit tests over a directory store, and the planner reads it in atomos-migrate's | yes | yes |
| atomos-statement | yes | no -- a pure reader and writer of one form with no input or output of its own, held by its unit tests here and by atomos-project-ledger's integration tests, which read every entry through it, an entry OpenSSH signed among them | yes | yes |
| atomos-project-ledger | yes | yes | yes | yes |
| atomos-drive-model | yes | yes | yes | yes |
| atomos-machine-record | yes | yes | yes | yes |
| atomos-project-store | yes | yes | yes | yes |
| atomos-login | yes | yes | yes | yes |
| atomos-pam | yes | yes | yes | no -- it parses nothing: Linux-PAM's messages reach the caller's conversation as they came, and the login daemon's PAM exchange is held by `atomos-login`'s tests |
| atomos-password-policy | yes | yes | yes | yes |
| atomos-modulekit | yes | yes | yes | yes |
| atomos-modules | yes | yes | yes | no -- what it reads at a boundary, a kernel module's `.modinfo` and the modules built in, is atomos-kernel-modules' reader, fuzzed as `read_modinfo` and `read_module_tree`, and linux-firmware's `WHENCE` atomos-kernel-firmware's, fuzzed as `read_whence` |
| atomos-kernel-modules | yes | yes | yes | yes |
| atomos-elf | yes | yes | yes | yes |
| atomos-kernel-firmware | yes | yes | yes | yes |
| atomos-plugin-registries | yes | no -- each reader is a function over a file's text, held by its unit tests on the upstream release files under `tests/fixtures/` and by atomos-engine's tests, which draw every registry of a tree | yes | yes |
| atomos-mounts | yes | no -- one parser and the file it reads, held by its unit tests and its callers' | yes | yes |
| atomos-backup | yes | no -- a program of one binary, held by its unit tests on real files and the kernel's flags, by the modules' model tests of the units that start it, and as the machine runs it by the guest tests `backed_up::` of atomos-cli | no -- what it judges is a handful of cases a decision table covers; the reads of a tree and of a sparse file are held at their bounds by unit tests | no -- what it reads of ZFS's answers is read by atomos-zfs-model, which `read_zfs_answers` fuzzes; its own words come from root's files the image carries |
| atomos-backup-moment | yes | no -- a reader of a moment's grammar and one of the backup's own files, each held by its unit tests and by its callers' integration tests, the configuration's, the backup module's and Files's | yes | yes |
| atomos-recipe | yes | yes | yes | yes |
| atomos-recipe-runner | yes | yes | yes | no -- the tar it unpacks is read by atomos-archive's reader, fuzzed there; what it lays of any archive is held by a property test over archives of every escaping form |
| atomos-release-index | yes | yes | yes | yes |
| atomos-register | yes | yes | yes | yes |
| atomos-secret-bundle | yes | no -- one library, held through its public functions by its unit tests, which write bundles and open them as Setup will and offer Setup's admission to the register's own writer | yes | yes |
| atomos-revocation | yes | yes | yes | yes |
| atomos-clubcard | yes | no -- the query adopted from clubcard, held through atomos-revocation's integration tests of Mozilla's encoding read in place | no -- its answers are held by atomos-revocation's property tests over filters built for drawn sets and its differential against clubcard-crlite | no -- reads no bytes itself: the columns and blocks it queries are laid by atomos-revocation's reader, fuzzed by read_crlite_filter and read_revocation_list |
| atomos-oci | yes | yes | yes | yes |
| atomos-openraster | yes | yes | yes | yes |
| atomos-output | yes | no -- what it prints is read in the command line's transcripts | yes | no -- reads nothing |
| atomos-pgwire | yes | yes | yes | yes |
| atomos-pooler | yes | yes | yes | yes |
| atomos-database-terms | yes | no -- pure functions over names, held through their callers' integration tests too: the configuration's, which shows `my-shop`'s roles, and `atomos-db`'s oracles, which grant them on a real server | yes | no -- it reads no input of a format: a name it is handed is the configuration's, checked where it is read |
| atomos-db | yes | yes | yes | yes |
| atomos-reactor | yes | yes | yes | no -- it reads no format of a peer's: what a connection sends goes to its service's handler as it came, and the one byte its steering reads of a datagram, at a fixed place, is held to the kernel's verdicts by a test of crafted datagrams and to its stamp over every input by a property test |
| atomos-pools | yes | yes | no -- what it decides is the model's, held by the model's property tests | no -- no target under fuzz/targets/ names its library; they fuzz atomos-pools-model |
| atomos-pool-members | yes | yes | yes | yes |
| atomos-pools-model | yes | yes | yes | yes |
| atomos-zfs | yes | yes | no -- what crosses is the model's to read and write, held by its property tests and fuzz target | no -- no target under fuzz/targets/ names its library; they fuzz atomos-zfs-model |
| atomos-zfs-model | yes | no -- pure over the bytes and lists it is handed, held through atomos-zfs against libnvpair itself | yes | yes |
| atomos-provider-simulator | yes | yes | no -- test code that answers what a machine under test sends; the codecs it reads with are atomos-pppoe's for PPPoE and PPP and atomos-packet's for Ethernet, ARP and IPv4, held by their property tests | no -- test code: what it reads comes from the machine under test, through atomos-pppoe's and atomos-packet's fuzzed readers |
| atomos-pppoe | yes | no -- its two ends are its integration: atomos-network-pppoe's and atomos-provider-simulator's tests speak every layer and the automaton over it | yes | yes |
| atomos-realtime | yes | yes | yes | yes |
| atomos-removal | yes | no -- four functions over the file system, held by their unit tests and by their callers' tests of what they take away | yes | no -- reads nothing a person or a file hands it |
| atomos-replication | yes | yes | yes | yes |
| atomos-revision | yes | yes | yes | yes |
| atomos-scan | yes | yes | yes | yes |
| atomos-settings | yes | yes | yes | yes |
| atomos-setting-lines | yes | no -- one reader and one writer over a text, held by its unit tests and its documentation's example, and read through by the integration tests of the services that read their settings by it and of the build's modules that write them | yes | yes |
| atomos-setup | yes | yes | yes | no -- what it reads is read by its libraries' readers, each fuzzed there: the declared installation (`read_installation`), the settings (`read_settings`), the verified root's words (`read_verity_parameters`, which holds `verity::rooted` too) and systemd-boot's entry (`check_boot_entry`) |
| atomos-syscall | yes | yes | yes | yes |
| atomos-syscall-process | yes | yes | yes | yes |
| atomos-template | yes | yes | yes | yes |
| atomos-test-handed | yes | no -- one bounded unpacking, held by its unit tests and by its readers' tests of what the host packs | no -- a round trip and each refusal, by its unit tests | no -- the bytes are the decoder's to read, fuzzed in atomos-archive-decoder |
| atomos-test-world | yes | no -- one format, held by its unit tests and by both its readers' tests of what the build writes | yes | yes |
| atomos-image-names | yes | no -- seven constants, held by its unit tests and by the tests of each side that writes or reads them: the test fitting's, the identity module's, atomos-init's and the daemon's | no -- reads nothing | no -- reads nothing |
| atomos-lexical-path | yes | no -- one pure function on a path's text, held by its unit and property tests and by its callers' | yes | no -- it parses no format: a path's words split at `/` |
| atomos-layer-memory | yes | no -- one pure function of two numbers and its constants, held by its unit and property tests and by its callers': atomos-init's, the requirements', and the modules' test that holds the claims' shell and systemd to it | yes | no -- it parses no format: a size and a share in, numbers out |
| atomos-test-image | yes | yes | yes | no -- it parses nothing of its own: the UKI it is handed is read by atomos-image's reader (`read_image`), and the world's lines by atomos-test-world's (`read_world`) |
| atomos-testd | yes | yes | yes | yes |
| atomos-hotplug | yes | yes | yes | no -- it reads no format of its own: the decision reads what the kernel made of a device, and logind's messages through atomos-dbus's reader, which is fuzzed |
| atomos-terminal-emulator | yes | yes | yes | yes |
| atomos-terminal-input | yes | yes | yes | yes |
| atomos-terminal-text | yes | yes | yes | yes |
| atomos-node-health | yes | yes | yes | yes |
| atomos-test-setup | yes | yes | no -- it reads its own words and files whole; the installation it makes is atomos-tpm's, and the files it writes atomos-tpm's and atomos-vault's, held by those crates' property tests, and the NV indices it defines are atomos-tpm's too, held by its software-TPM oracles | no -- what it writes is read by atomos-tpm and atomos-vault, which read_vault_seal, read_device_master_wrap, read_device_key_wrap and read_device_key_escrow fuzz |
| atomos-text | yes | yes | no -- proptest would bring regex-syntax's tables of Unicode 16 into the text stack, which C-UNICODE-2 refuses (decision 0397): its tests compare every code point of the whole code space and every case of Unicode's conformance files, and hold the segmentation's properties over every text of two characters of a character of each value of Line_Break, Grapheme_Cluster_Break, Word_Break and Sentence_Break and of each script the dictionaries read, and of up to three of a smaller pool of the classes that meet most in the rules, and over any input in the fuzz target `segment_text` | yes |
| atomos-testkit | yes | yes | yes | yes |
| atomos-fat | yes | yes | yes | yes |
| atomos-uefi-variables | yes | no -- its five calls are held by its unit tests on its stand-in, which holds a write to the kernel's rules of efivarfs, and on a directory of the test's own; and through its callers' integration tests -- the installer's boot entries, Setup's one-shot entry, the updater's -- and the QEMU tests, which write the boot entries through a real efivarfs | yes | yes |
| atomos-feeds | yes | yes | yes | yes |
| atomos-firewall | yes | yes | yes | yes |
| atomos-firewall-interface | yes | yes | yes | yes |
| atomos-forecasts-interface | yes | yes | yes | yes |
| atomos-forecasts | yes | yes | yes | yes |
| atomos-exchange-rates | yes | yes | yes | yes |
| atomos-instance-channel | no -- every frame and the issuer's interface held through the public interface, by the tests of `tests/`, as the listener, the issuer and the fuzz target use them | yes | yes | yes |
| atomos-instance-listener | no -- every module held through its public interface, by the tests of `tests/`, the program among them as systemd starts it | yes | no -- what a guest sends is the channel's to read, held by the channel's property tests and fuzz target; the program only relays frames read whole | yes |
| atomos-intrusion-protocols | yes | yes | yes | yes |
| atomos-ip-address | yes | yes | yes | yes |
| atomos-intrusion-rules | yes | yes | yes | yes |
| atomos-intrusion-detection | yes | yes | yes | yes |
| atomos-packet | yes | yes | yes | yes |
| atomos-network-plan | yes | yes | yes | yes |
| atomos-network-manager | yes | yes | yes | yes |
| atomos-vrrp | no -- every module held through its public interface, by the tests of `tests/`, as the reconciler and the heartbeat use it | yes | yes | yes |
| atomos-netlink | yes | yes | yes | yes |
| atomos-ruleset | yes | yes | yes | yes |
| atomos-location | yes | yes | yes | yes |
| atomos-peer | yes | yes | yes | yes |
| atomos-tpm | yes | yes | yes | yes |
| atomos-signer | yes | no -- its client and the records it reads are held against the signer itself by atomos-device-signer's tests | yes | yes |
| atomos-build-signer | yes | no -- it is asked by atomos-engine's and atomos-cli's integration tests, whose builds sign through it | yes | yes |
| atomos-device-signer | yes | yes | no -- the records it reads are atomos-signer's, held by its property tests and fuzz target | no -- what a caller sends is read by atomos-signer's reader, which read_signer_request fuzzes |
| atomos-permissions | yes | yes | yes | yes |
| atomos-polkit-agent | yes | yes | no -- what it decides on input is the model's, held by the model's property tests | no -- no target under fuzz/targets/ names its library; they fuzz atomos-polkit-agent-model |
| atomos-polkit-agent-model | yes | no -- the model is held module by module in `src/`, and through its public interface by the agent's window tests | yes | yes |
| atomos-greeter | yes | yes | no -- what it decides on input is the model's, held by the model's property tests | no -- no target under fuzz/targets/ names its library; read_login_reply fuzzes atomos-greeter-model, which reads the login daemon's replies |
| atomos-greeter-model | yes | no -- the model is held module by module in `src/`, and through its public interface by the greeter's window tests | yes | yes |
| atomos-login-client | no -- every module needs GTK on a display or a socket on GLib's main loop, and each is held through its public interface on a headless one: the password buffer by its own tests, the connection and the prompt by the greeter's window tests, as the greeter uses them | yes | no -- what it decides on input is the model's, held by the model's property tests | no -- it reads nothing of its own: a reply is cut into messages by atomos-varlink and read by the model's reader, which `read_login_reply` fuzzes |
| atomos-dhcp | no -- every module held through its public interface, by the tests of `tests/`, as the engine, the test daemon and the probe use it | yes | yes | yes |
| atomos-port-access | no -- every module held through its public interface, by the tests of `tests/`, as the authenticator's program uses it | yes | yes | yes |
| atomos-settingsd | yes | yes | yes | yes |
| atomos-dns | yes | yes | yes | yes |
| atomos-dns-exchange | no -- its one module is held through its public interface, by the tests of `tests/`, against servers of the test's own as the time service, the feeds and the dynamic DNS client use it | yes | no -- what it reads is atomos-dns's codec's, held by its property tests; its own decisions are on what a server sends, one server for each class | yes |
| atomos-budget | yes | yes | yes | yes |
| atomos-pdf-font | yes | yes | yes | yes |
| atomos-pdf-syntax | yes | yes | yes | yes |
| atomos-pdf-write | yes | yes | yes | yes |
| atomos-unbound-control | yes | yes | yes | yes |
| atomos-lease-names | yes | yes | yes | yes |
| atomos-lease-names-definition | yes | no -- one file's definition, its writer and its pure reader, held by its unit and property tests where it is, and what the build writes of it by atomos-modules' integration tests | yes | yes |
| atomos-unbound-reload | yes | yes | no -- it reads nothing but Unbound's two answers, read by the client's reader, which the client's property tests hold to any bytes | no -- it parses nothing of its own: the client's reply reader is fuzzed (`read_unbound_control_reply`) |
| atomos-resample | no -- its filter and transfer are private behind `resized`, and held through it by the crate's tests: the light averaged, a transparent pixel's colour kept out, the bands' pixels the same in any number | yes | yes | yes |
| atomos-paint | no -- every module is held through the public interface the PDF engine, the drawing kit and the image editor draw by: tiles against the whole page, blend modes against the W3C formulas, groups, glyphs, images, paints and stops | yes | yes | yes |
| atomos-scene | yes | yes | yes | yes |
| atomos-renderer | yes | yes | yes | no -- it reads no input from outside its process: it draws the scene its own application built, which `atomos-scene`'s reader and its fuzz target `read_scene` hold where a scene is read |
| atomos-pdf-lab | yes | yes | yes | yes |
| atomos-directories | yes | yes | yes | yes |
| atomos-pdf-image | yes | yes | yes | yes |
| atomos-pdf-interpret | yes | yes | yes | yes |
| atomos-ccitt | yes | yes | yes | yes |
| atomos-jbig2 | yes | yes | yes | yes |
| atomos-jpeg2000 | yes | yes | yes | yes |
| atomos-jq | yes | yes | yes | yes |
| atomos-jpeg | yes | yes | yes | yes |
| atomos-varlink | yes | yes | yes | yes |
| atomos-power | yes | yes | yes | yes |
| atomos-network-pppoe | yes | yes | yes | yes |
| atomos-secret-service | yes | yes | yes | yes |
| atomos-publicsuffix | no -- one reader and two questions, held through its public interface by the tests of `tests/` against Debian's list | yes | yes | yes |
| atomos-session-manager | yes | yes | yes | no -- it parses nothing itself: the bus's messages are atomos-dbus's, fuzzed there, and what a call carries is taken by its type alone, each partition held by its interface tests |
| atomos-tui | yes | no -- the installer's interface, not built yet (V4) | no -- reads only keys | no -- reads only keys |
| atomos-update | yes | yes | yes | yes |
| atomos-update-interface | yes | no -- a name, a version and a digest, held by its unit tests; the updater's and the rollout's tests hold them as each reads a manifest and a plan | yes | yes |
| atomos-vault | yes | yes | yes | yes |
| atomos-version | yes | no -- three constants and a line, held by its unit tests and by every program's own test of what it says to `--version` | no -- reads nothing; the revision stated is read by `atomos-revision`, which has them | no -- reads nothing |
| atomos-motion | yes | no -- two curves and three constants, pure functions held by its unit and property tests; the desktop kit's motion test holds both curves to libadwaita's own easings, and the compositor's tests its overview and flash | yes | no -- reads nothing; a curve is a function of a number, held by its property test over every number |
| atomos-layout | yes | yes | yes | no -- it reads nothing: a tree is built by the view runtime's code, never from bytes, and a leaf's measures are its content's, a paragraph's from atomos-text, which reads and fuzzes the text |
| atomos-semantics | yes | yes | yes | no -- it reads nothing: a tree is read from the nodes of the app's own runtime, never from bytes, and its text is written, not read back; its wire form went with accessibility (decision 0393) |
| atomos-view | yes | yes | yes | no -- it reads no input: a view's state and elements are the program's own values, never bytes, and its changes are handed on, not read back |
| atomos-watchdog | yes | no -- a watchdog and its thread, held by its unit tests against real threads and the kernel's word of them; the view runtime's time test and the desktop kit's window test mark it through each loop | no -- its one reckoning, the sleep until a wait's quarter second, is held by its boundary test at each tenth of it, on a clock the test moves | no -- it reads only what the kernel says of a thread of its own process in `proc(5)`, never a person's or a file's input |
| atomos-namespace | yes | yes | yes | yes |
| atomos-openapi | yes | no -- one pure function over bytes, `read`, whose unit tests read whole documents and whose callers' tests, the API Standard's lint's, read the standard's example and every breaker made from it through it | yes | yes |
| atomos-ecmascript-pattern | yes | no -- one pure matcher with no file, process or other crate of its own to meet, whose callers' tests, CycloneDX's published examples and the API Standard's lint, read whole schemas through it | yes | yes |
| atomos-palette | yes | no -- an enumeration and constants: the desktop test kit holds each accent's bytes to libadwaita's own `adw_accent_color_to_rgba`, the compositor's window tests read its background back from the screen, the portal's settings tests the accents it serves, and the desktop's QEMU test the backdrop and the accent | yes | no -- a word is looked up among nine, which its property test holds over any text; the untrusted word a provider sends is read through `atomos-shell-model`, whose target `read_provided_items` fuzzes it |
| atomos-style | yes | yes | yes | no -- it reads nothing: its values are written in its look's module, its tokens are closed enumerations, and the extract its tests read is checked in, never input |
| atomos-monitor | yes | yes | yes | yes |
| atomos-display-scale | yes | no -- one type and its arithmetic, pure functions held by its unit and property tests; `atomos-wayland`'s output and fractional-scale tests tell clients by it, and the compositor's window tests draw by it | yes | yes |
| atomos-event-loop | yes | yes | yes | yes |
| atomos-serving | yes | yes | yes | no -- it reads no format: a connection's bytes are its service's protocol's, fuzzed by that protocol's own targets, and what the module decides -- caps, pauses, the order of a dispatch -- is held by its property tests and by `drive_event_loop` beneath it |
| atomos-wake | yes | yes | yes | no -- what a peer sends it is read by atomos-wake-interface's reader, and the files a peer is judged by by atomos-peer's, both fuzzed by read_wake_request |
| atomos-resident | yes | yes | no -- its one input is the list, read by atomos-resident-interface, whose property test holds the reader to any list the writer writes | no -- its one input is the list, read by atomos-resident-interface's reader, which the target read_resident_list fuzzes |
| atomos-resident-interface | yes | yes | yes | yes |
| atomos-wake-interface | yes | no -- eight bytes and one, held by its unit tests; the broker's tests and the alarm service's hold them as each writes and reads them over a socket | yes | yes |
| atomos-mdns | yes | yes | yes | yes |
| atomos-escl | yes | yes | yes | yes |
| atomos-device-simulator | yes | no -- its integration is its callers': the eSCL scanner and the IPP printer are served by it, and the scan and print services, atomos-https's links and the eSCL and IPP clients speak HTTP to it over TCP, TLS and IPP over USB end to end in their tests | no -- test code that answers what a client under test sends; what is held to any input is the clients' reading of its answers, by atomos-https's, atomos-escl's and atomos-ipp's property tests | no -- test code: what it reads comes from the client under test, whose own readers are fuzzed |
| atomos-escl-simulator | yes | no -- its integration is its callers': atomos-escl's client, the scan service and the Document Scanner speak eSCL to it end to end in their tests, and the scan service in QEMU to ten of it that atomos-testd stands up | no -- test code that answers what a client under test asks; what is held to any input is the client's reading of its answers, by atomos-escl's property tests | no -- test code: what it reads comes from the client under test, through atomos-escl's fuzzed readers |
| atomos-scand | yes | yes | yes | yes |
| atomos-reflect | yes | yes | yes | yes |
| atomos-usb | yes | yes | yes | yes |
| atomos-portal | yes | yes | yes | yes |
| atomos-document-store | yes | yes | yes | yes |
| atomos-portal-interface | yes | no -- two values and the controls of each, held by its unit tests; the portal's tests hold them as it tells them, the desktop's harness as GTK draws them | no -- a locale's name is read by its language and territory alone, every class held by the unit tests' partitions | no -- it reads no bytes from outside but a locale's name, by a total function over any text |
| atomos-scanner-interface | no -- every module held through its public interface, by the tests of `tests/`: the client against the real scan service and the eSCL simulator, and each reply read | yes | yes | yes |
| atomos-ipp | yes | yes | yes | yes |
| atomos-printd | yes | yes | yes | yes |
| atomos-printer-raster | yes | yes | yes | yes |
| atomos-wayland | yes | yes | yes | yes |
| atomos-wayland-protocols | yes | yes | no -- what varies is the XML, which the scanner's property tests and fuzz target hold | yes |
| atomos-wayland-scanner | yes | yes | yes | yes |
| atomos-s3 | yes | yes | yes | yes |
| atomos-s3-generator | yes | yes | no -- what varies is AWS's model, which it reads only as pinned, held to its SHA-256 before a byte is read, and the golden tests hold each output of a fixture model whole | no -- reads no input from outside: the one model it reads is pinned by its SHA-256 and checked in, and it runs by cargo xtask alone, never in a build or on a machine |
| atomos-wayland-server | yes | no -- its integration with the compositor's protocols is `atomos-wayland`'s, whose `clients`, `connections`, `stray_descriptors` and `descriptors_cut` targets drive it over real sockets | yes | yes |
| atomos-xml | yes | yes | yes | yes |
| atomos-trusted-list | yes | yes | yes | yes |
| atomos-xtask | no -- its `main` hands its arguments to `atomos_ci::task`, held by `atomos-ci`'s tests | yes | no -- reads nothing itself; the driver's readers are held by `atomos-ci`'s property tests | no -- reads nothing itself; the driver's parsers have their targets |
| atomos-yaml | yes | yes | yes | yes |
| atomos-yaml-edit | yes | yes | yes | yes |
| atomos-frametrace | yes | yes | yes | yes |
| atomos-compositor-interface | yes | no -- one record, its reader and its writer, held by its unit tests; the harness's tests hold it as it reads the records a run kept | yes | yes |
| atomos-synthetic | yes | no -- `atomos-cli`'s test of `validate` plans the project it writes and validates the reference it grows by desks, and `atomos-ci`'s tests measure it | yes | no -- it reads no input but its scale and the schema's reference, which `atomos-yaml` reads, fuzzed there; the plan's text it counts is atomos's own, held by its unit test |
| atomos-hardware-harness | yes | yes | yes | yes |
| atomos-session-driver | yes | no -- its seams, a uinput device, the compositor's socket and the kernel's files, are each faked in its unit tests by what the kernel writes -- a socket pair, whose events tell a device attached as the compositor tells it once libinput added it, and a laid-out hierarchy -- and the whole is driven against a booted machine by the QEMU test of the session road (`atomos-cli`'s `session_road`) | no -- what it reads that varies is the observation's events, the interface crate's, whose property test holds their reader, and a rollup's or a listing's lines, read by a line's prefix and a number, held by unit tests at each edge | no -- reads the compositor's observation through the interface crate's reader, fuzzed there, and the kernel's files of a machine it drives, which the kernel alone writes |
| atomos-shell-model | yes | yes | yes | yes |
| atomos-shell-interface | yes | yes | yes | no -- the bytes of a call are GLib's to read into a value of its type, and the items it holds the model's, fuzzed in the model's target (`read_provided_items`); a desktop entry is GLib's key-file reader's, and the file action's keys the model's, fuzzed in `read_file_action` |
| atomos-shell | yes | yes | no -- what the compositor tells and what apps send its dock are the model's to read, held by the model's property tests and fuzz targets | no -- no target under fuzz/targets/ names its library; they fuzz atomos-shell-model |
| atomos-notifications | yes | yes | yes | yes |
| atomos-qr | yes | yes | yes | yes |
| atomos-microphones | yes | yes | yes | no -- what a device says of a source is GStreamer's and the sound server's to read; the choice over the sources read is pure, held by its property tests |
| atomos-gstreamer | yes | yes | no -- it takes no input: one start a process, whose outcome is GStreamer's | no -- it reads nothing |
| atomos-connection-table | yes | yes | yes | no -- it reads two files: a share, read by `atomos_hardware::memory::Share::read`, and `/etc/atomos/handshakes.nft`, the build's own, whose `limit <name> {` lines `handshakes` finds by a `strip_prefix` and a `strip_suffix` and writes under `/run` for the table in force, a file only root writes, held by its unit test that what it writes it reads back to the same, and by `atomos-modules`' property test over random ports and tables; the rest is arithmetic over the memory, held by its property test |
| atomos-pipewire | yes | yes | yes | yes |
| atomos-program-manifest | yes | yes | yes | no -- it reads nothing: a description is Rust the build holds, compiled into lines systemd's own reader and the verifier read |
| atomos-trial-generator | yes | yes | no -- a decision over a few files, each state of it enumerated by the unit tests; what it parses -- the boot counter's variable, the ESP's names, a unit's `FailureAction=` -- atomos-init's `slot` and `esp` read, and their own tests hold | no -- it parses nothing of its own: the boot counter's variable, the ESP's names and a unit's `FailureAction=` are read by atomos-init's `slot` and `esp`, the boot count fuzzed there (`read_boot_count`, `read_esp`) |
| atomos-cbor | yes | yes | yes | yes |
| atomos-cddl | yes | no -- its one surface, `generate`, is a pure function its unit tests and its example take whole; its callers, `cargo xtask build generated` and the lint stage's C-GENERATED-3, hold what it makes to the tree | yes | yes |
| atomos-web-protocol | yes | yes | yes | yes |
| atomos-preferences-model | yes | no -- a library of pure functions without a file or a process, every module held by its unit tests and its root's doc test | yes | yes |
| atomos-preferences | yes | yes | yes | no -- it reads what `atomos-preferences-model` reads, whose readers `read_preferences_file` and `read_image_settings_file` fuzz; its own part is the file on the disk, held by fault injection |
| atomos-pki | yes | yes | yes | yes |
| atomos-protobuf | yes | no -- a leaf of functions with no input or output: its unit tests read and write every wire type, error and bound within the crate, and the OTLP agent tests it through its messages | yes | yes |
| atomos-security-documents | yes | yes | yes | yes |
| atomos-recovery | yes | yes | yes | yes |
| atomos-app-id | yes | no -- one library with no program and no file it reads: its unit tests are its whole surface | yes | yes |
| atomos-app-profile | yes | yes | yes | yes |
| atomos-statistics | yes | yes | yes | no -- it reads no text and no bytes: its inputs are numbers, each refused where it is not finite, and its properties and simulations are its tests (decision 0343) |
| atomos-status | yes | yes | yes | yes |
| atomos-system-clock | yes | yes | yes | no -- it reads nothing a person or a file hands it: the kernel's timers say a count, and the zone is jiff's to read |
| atomos-diff | yes | yes | yes | no -- it parses nothing: it compares two sequences and writes their difference, held by its property tests, which apply each difference back as `patch` does |
| atomos-ecosystem | yes | yes | yes | yes |
| atomos-font | yes | yes | yes | yes |
| atomos-diagram | yes | yes | yes | no -- it reads no bytes: a drawing is made of the caller's typed model, held whole by the check's property tests, and the one parser beneath it, a font's metrics, is atomos-font's, fuzzed there (`read_font`) |
| atomos-rollout | yes | yes | yes | yes |
| atomos-test-harness | yes | yes | yes | no -- it parses nothing of its own: a test program's words are read by atomos-arguments' reader, which `read_command_line` fuzzes, and the harness takes what it read |
| atomos-tree-digest | no -- its one function is held through its public interface, by the tests of `tests/`, as every reader of a tree calls it | yes | yes | no -- it parses nothing: a tree is handed to it typed, entry by entry, and its property tests drive it over any tree read in any order |
| atomos-tree-walk | yes | yes | yes | no -- it parses nothing a person hands it: a directory's entries are the kernel's getdents64(2) records, read by atomos-syscall's `Dir`, and its property tests walk any generated tree, links and renames among it |
| atomos-identity | yes | yes | yes | no -- it reads no serialized form: an act, a name and a published configuration are typed values its callers make, the names by the configuration's reader of names (fuzzed there); the management API's reader of a request is roadmap M9.17's |
| atomos-concordance | yes | no -- one judgement over what images carry and one reader of a run's directory, held by its unit and property tests and by its callers' integration tests: the acceptance tests' join of every image a run builds, two machines of one project held to it, and the CI's driver's verdict over two parts' runs | yes | yes |
| atomos-drafts | yes | yes | yes | yes |
| atomos-quic | yes | yes | yes | yes |
| atomos-mime | yes | yes | yes | yes |
| atomos-unit-file | yes | yes | yes | yes |
| atomos-hexadecimal | yes | no -- a codec over bytes and text, held against the standard library's formatting and parsing by its unit, property and doc tests, and by the 94 crates that write and read hexadecimal through it | yes | yes |
| atomos-selinux-policy | yes | yes | yes | yes |
| atomos-selinux-compiler | yes | yes | yes | no -- it reads no input; the model's one reader is atomos-selinux-policy's, fuzzed by read_selinux_policy |
| atomos-web-model | yes | yes | yes | yes |
| atomos-collection | yes | yes | yes | yes |
| atomos-lookup | yes | yes | yes | no -- it reads no input: a table over the standard library's, held to a BTreeMap's order by its property test for any order of insertion, and its refusal of std's tables proved by Clippy over its integration test |
