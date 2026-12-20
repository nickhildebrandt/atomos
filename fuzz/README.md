# Fuzz targets

One target per surface that takes input from outside the project (§7: every
parser boundary):

| Target | What it reads | From |
| --- | --- | --- |
| `check_machine` | A machine's file, read and checked as the one machine of a project | The person writing it |
| `read_metadata` | A squashfs metadata block | An image on a disk |
| `read_registry_answer` | An image index or manifest, under the media type it claims | A registry |
| `read_layer` | A layer: gzip, then tar, then folded | A registry |
| `read_tar` | A tar archive, before its compression: every member and its contents | A registry's layers, Debian's packages |
| `read_deb` | A Debian package: the `ar` archive, its `data.tar` in each form, and each file's kind, mode and owners | Debian's archive, through the package cache |
| `read_modinfo` | A kernel module's ELF object: its section headers, extended numbering included, and the `key=value` strings of its `.modinfo` | Debian's kernel package, through dpkg |
| `read_names` | An image reference, a digest, a token challenge | A configuration, a registry |
| `read_settings` | The settings file | The installer, on the target |
| `apply_layer` | A step's result as the cache keeps it | A disk |
| `edit` | A file read as a document to edit, and an operation at any of its places -- set, insert, remove, append, rename, comment -- refused with the document unchanged, or made so that a judge independent of the editor's model agrees: `atomos-yaml` reads the result as the text before with the change, and its comment events are those before but for what a removal takes and a comment writes; a text the editor reads that the reader refuses, and a result the editor itself finds read otherwise than intended, are crashes | The person writing a file the assistant edits |
| `read_edit_journal` | The journal of a write of several files a crash cut short, which the next atomos command reads beside a configuration: its seal checked under the user's journal key first -- no bytes open without the key -- then read or refused, never a panic; what it reads written again reads as the same journal, and sealed under the key opens as that text | Anyone who can put a file beside a project's: a repository cloned |
| `render_config` | A configuration's variables, rendered into it, and the result parsed | The person writing it, and the files and commands it reads |
| `read_yaml` | atomos's own YAML reader (decision 0126), which every configuration, settings file and template is read with: any text as events -- each span inside the text, in the order the events begin, every collection ended as it was started, no deeper than `MOST_DEPTH`, a table's keys scalars and none twice, a scalar its bytes, a comment its `#` to its line's end, each comment once -- the prefix of a text refused stopped by that refusal, at a place whose line and column are counted again, at the first character no YAML file holds as it is or at what begins the construct refused; any value read exactly where the events are and JSON has room for each value -- no whole number past 64 bits, no null as a key -- as the events make it, and written back as JSON, compact and indented, read as the same value; an untagged choice the shape of that value; and a table of typed fields with their places, each place inside the text. Its seeds are hand-made -- block and flow collections, every quoting and escape, literal blocks with every header, comments, numbers and words, the typed table -- one file for each construct the subset refuses, three of the repository's examples, and the shapes a campaign found handing on events out of order -- a value written as nothing before its comment, a comment before its closing bracket, an empty literal block before its header's comment | Whoever writes a configuration, a settings file or a template, or hands one over |
| `read_cmdline` | The kernel command line, read by PID 1 and held to the image's own (decision 0102) | The bootloader, the firmware's boot entry, or the person at it |
| `check_boot_entry` | The entry systemd-boot says it started, read by PID 1 from its EFI variables | Whoever reaches the ESP, who names its files |
| `read_partition_table` | What `atomos install --beside` reads of a disk that holds another system: the front of its GPT, its partitions, its backup, and the table with the slots added (decision 0061) | The disk, another system's tool |
| `read_esp` | What PID 1 reads to find the ESP and the machine's ID: the firmware's variable, a GPT, the ID's file, the kernel's module tables | The firmware, the disk, the image |
| `repair_esp` | The ESP as PID 1 reads and repairs it before it is mounted, and `atomos install --beside` writes it: FAT32's boot sector, tables, directories and long names, the names a cut power left on one chain, and what of each is forgotten (decision 0067) | The disk, a power cut, another system's tool |
| `read_dns_answer` | What a DNS server answers `atomos-dyndns`: the SOA a zone is found by, and the signed answer to an update | The zone's primary server, over a network anybody between can write to |
| `render_template` | A template, compiled and rendered against a value of every kind | Whoever writes one: a configuration, a module, a file it ships |
| `render_operator_template` | atomos's layer over the engine: a template rendered as a file's and as a configuration's YAML, against a value of every kind -- an unset name an error, a value printed into YAML one value | Whoever writes one: a configuration, a file it ships |
| `read_image` | An image file as `atomos test` reads it: a UKI, a raw disk, a fixed VHD, a qcow2, a stream-optimised VMDK; then the GPT for the ESP, and FAT32 for the boot file. Its seeds are a small disk in the two formats that hold one in less than its size | Whoever hands `atomos test` an image |
| `read_pppoe_frame` | What a PPPoE server sends a machine that dials out: an Ethernet frame, a discovery packet and its tags, a PPP control packet and its options, a PAP request | The provider's server, or anybody on the segment |
| `read_https_head` | The head of the HTTP answer the test daemon's TLS checker reads | The server under test |
| `read_tcp_segment` | A TCP segment inside its IPv4 packet, as the test daemon's prober reads it off a packet socket: the IPv4 header, its length, version, protocol and fragment, the TCP header's ports, offset, flags and window | Anybody on the network's wire |
| `read_key_file` | A desktop entry or a `mimeapps.list`, as GLib's `GKeyFile` reads it and the test daemon reads it to say what a page opens in: groups, keys with and without a locale, comments, escapes, lists split at each unescaped `;` -- read, or refused at the first line GLib refuses | Any package's file on a desktop session's machine |
| `read_manual_page` | A page of the atomos Manual as the test daemon reads it to say whether it is there whole: each `href` and `src` of its own, its query and fragment left off, and the search index its script names -- or a value whose quote never closes | The machine's file, which anything on it may have changed |
| `read_dns_frames` | DNS messages on a TCP or TLS stream, each after its two octets of length, as the test daemon's world resolvers and the provider's zone server read them: a message, the stream's end, or a stream cut within a length or a message; what was read framed again is what the stream began with | Any client of the world the test daemon stands for |
| `read_server_hello` | What a TLS server sends before its first encrypted record: the records, the handshake across them, a retry passed over, the warnings and `HelloRequest`s OpenSSL passes over, and the hello's group (decision 0066). Its seeds are OpenSSL's `s_server` answering one hello of atomos's client: the hybrid, X25519, a retry for P-256, TLS 1.2, an alert | The server under test |
| `read_world` | The world file `atomos test` hands the prober: each line's kind and fields, escaped, held to how many fields its kind has | `atomos test`, from a project anybody may write; the build and the prober read it |
| `read_mountinfo` | The kernel's mount table, `/proc/self/mountinfo`: each mount's device, place -- unescaped -- options and type | The kernel, writing paths anybody may name; `atomos write-image`, the build sandbox and the test daemon read it |
| `read_vault` | A vault's file up to where a key is needed: the header, the Argon2id parameters and salt, the sealed master key, each entry, the seal | Whoever commits the project, or hands one over |
| `read_lock` | The project's lock list: the base image's digest, the archive's state, each release file and its indexes, each package pinned and the images that install it -- read only as atomos writes it | Whoever commits the project, or hands one over |
| `read_bill_of_materials` | An image's bill of materials as `atomos scan` reads it: CycloneDX's JSON, each component's package URL and ancestors, the source packages a scan matches; and the bytes as one package URL | Whoever built the image and hands its bill over |
| `read_vulnerability_feeds` | The feeds `atomos scan` reads, the first byte picking the reader: Debian's tracker's export, an OSV record, OSV's ZIP archive with every entry inflated and held to its size and CRC-32, NVD's feed and its `.meta`, CISA's catalogue, FIRST's scores, and the feeds an earlier report names. Its seeds are the scan's test fixtures, one for each | Each feed's publisher, over the network; a report, whoever hands one over |
| `read_networks` | Spamhaus's DROP list as its publisher serves it and the loader reads it again: each network once, in order, none shorter than a `/8`, written back as read; its cover holding every address it listed, the machine's resolvers taken out of it, written as the loader's `nft` transaction | Spamhaus, over the network; the fetcher's own state, which the loader trusts no more |
| `read_country_table` | DB-IP's IP to Country Lite database, the first byte saying whether the rest is gzip -- unpacked within 128 MiB -- or the table's text: ranges in order and apart, no range of a country wider than four `/8`s, written back as read, a country's networks holding each of its ranges | DB-IP, over the network; the fetcher's own state, which the loader trusts no more |
| `read_conntrack_dump` | A read of the kernel's connection tracker over `ctnetlink`, as `atomos-feeds settle` reads its dump and the answer to each delete: each IPv4 entry with both ends of its original direction, named by the attributes the read held, which the delete carries back after its headers | The kernel, whose answer the program reads as bytes |
| `read_socket_diagnostics` | A part of the kernel's socket diagnostics dump (`NETLINK_SOCK_DIAG`), as the test harness reads it to prove a test's server's port: each socket's family, address, port and inode, and whether an IPv6 socket is IPv6's alone; a refusal, an end and its status | The kernel, whose answer the harness reads as bytes |
| `read_plan` | A machine's network plan as the Network Manager reads it at its start: networks, links, addresses, routes, rules and what they name held together, written again and read back as itself; its intended state, compared with a kernel that has nothing, makes links and rules and takes nothing away | atomos-settings, which writes it into the image; whoever can change the image |
| `read_route_netlink` | A datagram of the kernel's route netlink answer as the Network Manager reads it: the messages of its dump's sequence -- links, addresses, routes, rules --, a refusal, an end, a message of the answer that cannot be read refusing it whole; what the objects say together | The kernel, whose answer the program reads as bytes |
| `read_control_messages` | A connection's bytes on the Network Manager's socket, its messages apart by NUL, each read into the one call it is (decision 0136): Varlink's fields, the interface's methods and parameters, every value held to its bound -- at most 64 facts, elements or networks, IPv4 hosts that name one host, RFC 1123 host names, a set's name nftables takes, an element its network's prefix, a printable cause of 256 bytes at most --; what reads is within those bounds, and written again reads as the same request | Every agent that may connect to the socket, any of which may be compromised |
| `read_varlink_message` | A Varlink message as `atomos-varlink` reads it: a call's or a reply's JSON object, its fields those the protocol defines and each of its type, a method's or an error's name an interface's followed by a member's; written again, read back as itself | The peer at the other end of any Varlink socket atomos speaks on |
| `read_model_snapshot` | The model the Network Manager keeps in systemd's descriptor store across a restart of its own, as it takes it up: its form, and each lease, served lease and enforcement element held together with its key; written again, read back as itself | The memfd systemd hands back, written by the previous run of the program |
| `read_threat_feeds` | What `atomos-feeds` reads, the first byte picking the reader: a provider's response policy zone and a list of addresses as a feed serves them, each written again as the resolver's zone; a `Retry-After`; the fetcher's settings and what it kept of a feed, each read back as written; and a resolver's answer, as `atomos dns why` reads it -- its id held, its sections stepped through compression pointers, its texts printable | A feed's publisher, over the network; the build, and the fetcher's own state; a resolver, or whoever answers in its place |
| `read_xdp_attachment` | An attachment of the XDP program as `atomos-ingress` reads it from its units' command lines: the network's number from 1, without a leading nought, `:`, an interface's name within the kernel's fifteen bytes, the VLAN a network arriving tagged is, after `/`, from 1 to 4094, the sockets a bond's cards sit in, each after `+` -- a hardware address or a PCI slot as udev writes them, none twice --, `=`, protections apart by commas, none twice, and the subnet Kea serves where DHCP is limited -- written again as read, and read back the same | The build, which writes the units; whoever can change a unit |
| `read_kea_leases` | Kea's lease file as `atomos-ingress clients` reads it to know who holds a lease: the header's columns, a line per change, the last of an address its lease, read whole and as two files -- no more clients known than lines, and the first time a lease ends only where one is held | Kea, which writes it from what every DHCP client sends |
| `read_directory_entries` | A directory's entries as getdents64(2) writes them and `atomos-syscall` reads every batch: each record's length, its name to the NUL, none read past the bytes | The kernel, writing names anybody who can make a file may choose |
| `read_socket_address` | A socket's address as the kernel writes it and `atomos-syscall` reads it: the family, and an IPv4 or IPv6 address only from one of its family and length, its port and address as the bytes say | The kernel, writing what a peer on the network chose |
| `read_link_fdinfo` | A descriptor's information in `/proc/self/fdinfo`, as `atomos-ingress` reads which port each pinned XDP link runs on | The kernel |
| `read_protection` | A network's statement that the XDP program protects it, as the boot's assessment (`atomos-ingress assess`) and the claim `ingress:served` read it: the index of the port the program judges the network on, from 1, in decimal without a leading nought, and a line break -- written again exactly as read, and read back the same | `atomos-ingress attach`, which writes it in the network's runtime directory; whoever is root |
| `read_administrator_key` | An administrator's public key as the project's file lists it: `ssh-ed25519`, its base64, the wire blob, the Ed25519 key -- and the point the vault is encrypted to it by | Whoever commits to the project |
| `read_recovery_key` | The project's recovery key as a person types it back from paper: white space, one case, Bech32m's alphabet and checksum, the human-readable part, the five-bit values regrouped into a seed -- and the key it makes, printed again | Whoever types it, or hands over a paper |
| `read_verification_key` | The journal's verification key as `atomos-keyring escrow` reads it from `journalctl --setup-keys` (Q-439): the seed's four groups of hexadecimal digits, the `/`, the first epoch and the epoch's length -- then its epochs | The program at the other end of the pipe |
| `read_journal_file` | A journal file's header as `atomos journal verify` reads it before anything else (decision 0095): signature, flags, state, sizes, every offset and count held to the file | Whoever was root on the machine, who can write the journal's files |
| `judge_journal_file` | A journal file judged as `atomos journal verify` judges it (decision 0095): header, every object walked and checked, every tag's HMAC under its epoch's key, the entry arrays and the data hash table followed -- with the tests' key, so a seed sealed with it reaches every check behind the seal. Each input is judged as it is and sealed again over what it holds (`atomos_testkit::sealed::Resealer`), so that a byte changed under a seal reaches the checks behind it; the verifier keeps nothing from one input for the next. Its seeds are files journald sealed, cut to the end of their last object, and each input a campaign found crashing it, named for what it is | Whoever was root on the machine, who can write the journal's files |
| `read_ssh_signature` | A signature armoured as `ssh-keygen -Y sign` writes it: the armour, the base64, the blob and its strings, checked over nothing | Whoever commits an admission, or pushes a signed commit |
| `read_commit` | A Git commit object: its headers, the committer's time, the `gpgsig` header taken out of what was signed | Whoever pushes |
| `read_project_vault` | A project's vault up to where a key is needed: its first line, each recipient's fingerprint and wrapped key, the anchor's sealed line, each entry's name, sealed value and mark | Whoever commits the project, or hands one over |
| `read_project` | A project's file: its machines, sites and networks, and its administrators -- each key and its days, mail address and rights, the admission over them and every renewal, verified link by link back to the first administrator -- and its recovery key: each replacement linked by an administrator's signature over the uses it covers, each use and acknowledgement signed | Whoever commits to the project |
| `read_variables` | OVMF's variable store: the firmware volume's header, its map of blocks and checksum, the store's header, each variable's header, name and padding, the erased flash after the last; a store read written back as it was, and enrolled, read again | Debian's `ovmf`, whose empty store `atomos test` enrols a project's certificate in |
| `read_load_option` | A UEFI boot entry, `EFI_LOAD_OPTION`: its attributes, the length of its device paths, its UCS-2 description, each node of its first device path -- a hard drive's partition, a file's path, any other kept as it is -- to the one that ends it, and the optional data; an entry read written back as it was, the boot order read and written back, and the same bytes as a signature database, `EFI_SIGNATURE_LIST` after `EFI_SIGNATURE_LIST`, read, written back and its certificates listed | The firmware's variables, which another system's installer, the firmware itself or anybody root on the machine writes, read by `atomos install --beside` before it writes its own -- and `db`, held to the project's certificate where Secure Boot is on (decision 0061) |
| `state_revision` | What the build script of atomos-version says to Cargo of a revision stated: `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE`, each set or not -- refused where only one is or either is not of its form, and said otherwise as three lines of Cargo's, none with a control character, the commit and the day as stated (decision 0068) | Whoever starts a build of atomos |
| `read_update_manifest` | An update's manifest, before its signature is checked: its version line, the project, the machine, the version, the version it requires, the root hash, each part's size and SHA-256, the two lines of what the version needs of the machine's hardware, the day it expires, what the version declares -- its administrator lines, the recovery key's line and the velocity brake's limit lines (decision 0097) -- and the armoured signatures after them, every size held to its slot's | Whoever hands the machine a version -- the administrator's `atomos publish`, or whoever stands between it and the machine (decisions 0067, 0098) |
| `read_machine_report` | What `atomos publish` reads from a machine, the first byte picking the reader (decision 0098): the machine's report -- its first line, the project, the machine, the version, whether it is proven, the root hash, where it is in its life, the minimum's day -- written again as read and read back the same; a writer's verdict; and the writer's questions, answered from a version's files until its verdict -- never a file that is not the version's | The machine, or whoever stands between it and the administrator |
| `relay_push` | What a machine's receiver carries between the free slot's writer and an administrator's connection it admitted (decision 0098): the writer's lines, each read to its bound and handed on as it came, and each file the administrator hands over, piece by piece -- the administrator told nothing the writer did not say, in its order, and the writer handed no more than the administrator handed over | The administrator's side, once admitted, or whoever holds a certificate an administrator issued; the writer, which judges what it is handed |
| `judge_admission` | A client's certificate as a machine's receiver judges it in the TLS handshake (decision 0098): read as DER, issued and signed by an administrator the machine admits, valid now and for an hour at most, a leaf alone, its one principal the machine's -- refused, or admitting that administrator for that principal alone. Its seed a certificate the target's administrator issued, valid at its fixed now | Anybody who reaches the receiver's port on a network it answers on |
| `read_requirements` | What an image needs of a machine's hardware: the minimum's line and the recommended level's, each key in its place with its value in its one way of being written, the recommended at least the minimum everywhere; read written back as the very text | The project's update address, or whoever stands between it and the machine: the lines are read before the signature over them is checked (decision 0099) |
| `read_hardware` | A machine's hardware as the kernel says it and the record of it: the fields of sysfs it reads -- a memory block's size in hexadecimal, a switch, a count, an ACPI device's `_ADR`, a USB interface's number, an `NVMe` namespace's EUI-64, a uevent's `DEVTYPE=` -- and Secure Boot's state from the firmware's two variables, each read written back as it was; the list of processors online, `0-3,8`; and the record the hardware unit leaves the writer in `/run` -- its memory, processors, capabilities, Secure Boot's state, disks and ports, names escaped; a record read written back line for line | The kernel's files, and the record in `/run` the writer reads confined (Q-318, decision 0099); the files the installer names a disk by as the firmware does (decision 0102) |
| `read_brake_ledger` | The velocity brake's ledger as an executor reads it from the ESP (decision 0097): every entry chained to the one before, its clocks, its record -- an act and its objects and outcome, an epoch's cause, a carried act, an anchor -- read back the same once written out | Anything that wrote the ESP: root, another system, a power cut |
| `read_brake_approval` | An approval of the velocity brake's, before any signature is checked: the project, the reason, each statement with its signer and every act it names, and the signatures after them | Whoever hands the machine a version -- the administrator's `atomos publish`, or whoever stands between it and the machine (decisions 0097, 0098) |
| `read_brake_clock` | What the brake's clock unit leaves for the writer: the boot's identifier and `tpm2_readclock`'s answer -- the TPM's clock, its reset count and whether it is safe | `tpm2-tools`, and the TPM behind it |
| `read_brake_limits` | The velocity brake's limits as the image carries them: a line for each class, one administrator's and the project's an hour and a day | The image's build |
| `read_cache_root` | A root of atomos's cache as a collection reads it: the line that says what it is anchored at -- a record's path in hexadecimal, the SHA-256 of its bytes and where the file was seen, or a name -- the line that says whose project it is, and the entries it reaches, one a line, in order, each once; the same lines as a step's references; each read written back as it was | Whoever can write the cache's directory |
| `read_content_range` | A `Content-Range` as the fetch scheduler reads it from an answer to a part of a file: `bytes first-last/size`, or `*` for a size not known, the first byte not past the last and the last inside the size | An archive or any host a build fetches from, over a network anybody between can write to where it is plain HTTP |
| `judge_partial_answer` | An answer to a request for part of a file as the fetch scheduler judges it: the status and `Content-Range` against the span asked, where its partial file ends and the file's size -- the range asked only where the answer names exactly it, checked without overflow, the whole file only for a span from the first byte, a range the host would not give fetched whole | An archive or any host a build fetches from, over a network anybody between can write to where it is plain HTTP |
| `read_proxy` | A proxy as `atomos build` reads it from `http_proxy` or `https_proxy`, and the hosts `no_proxy` exempts (after a NUL): its scheme, credentials, host and port, each entry of `no_proxy` read or refused, and whether a host is asked through it | The build machine's environment, whoever set it |
| `judge_proxy_heads` | The heads atomos exchanges with a proxy, the first byte picking which: the answer to `CONNECT` -- a tunnel only on `HTTP/1.0` or `HTTP/1.1`, a space and a `2xx` -- and a request rewritten for a forward proxy -- a GET or HEAD of a path alone, its line in absolute form, the credentials after it and the rest as it was; the credentials never said | A proxy, or whoever answers in its place; the HTTP client's own requests |
| `reckon_retry_after` | A `Retry-After` against a moment the first eight bytes name: seconds, or an HTTP date as an IMF-fixdate, an RFC 850 date or an asctime date (RFC 9110 section 5.6.7) -- seconds what they say, no date past 9999, and a date of four-digit year the same moment whenever it is read | A host the build fetches from, or a feed's publisher, over a network anybody between can write to where it is plain HTTP |
| `check_texture_upload` | The geometry of a client's pixels before GL reads them (decision 0113): a format, a size, a stride and the bytes there are -- accepted only where every stride holds a whole row of whole pixels and the bytes reach the last pixel of the last row, the arithmetic done again in a width that cannot overflow. Its seeds are a fitting buffer, a full-HD one, and one of each refusal | A Wayland client, which chooses each of them for its `wl_shm` buffer |
| `check_shm_buffer` | A client's shared-memory buffer against its pool before the compositor reads a byte (decision 0112): an offset, a width, a height and a stride, and the pool's size -- accepted only where every row lies inside the pool, the arithmetic done again in a width that cannot overflow. Its seeds are a fitting buffer, a full-HD one at an offset, the largest numbers, and one of each refusal | A Wayland client, which chooses each of them in `wl_shm_pool.create_buffer` |
| `read_keyboard_layout` | The machine's keyboard layout as the compositor reads `/etc/default/keyboard` (decision 0116): the four XKB assignments of a fragment of shell, each a word of XKB's own characters, bare or quoted once, anything a shell would expand refused -- read or refused naming a line within the text, never a name that leaves XKB's directory; XKB compiles what reads or refuses it; the fallback to `us` taken exactly where it is refused. Its seeds are Debian's file, a layout with a variant and options, two groups, and one of each refusal | The machine's `keyboard` module, and whoever can write the file |
| `read_cursor` | An X cursor file as the compositor reads the theme's pointer image (decision 0116), the first two bytes the size asked for: its images read or refused, never a panic; the image chosen holds exactly its width times its height of four-byte pixels, its hotspot within it. Its seeds are a cursor of one size, of three, a truncated one and a file that is none | The cursor theme in the icon directories, or `XCURSOR_PATH` |
| `read_multiprecision_numbers` | An integer in a radix the first byte picks, a fraction and a hexadecimal float of a precision the second byte picks, read before GMP and MPFR read them (decision 0131): each read or refused, never a panic or a fault in the libraries; what is read written and read back the same, a fraction in its lowest terms | The Calculator's store of variables and functions, and the person typing |

The vault's file is read as far as no key is needed (`read_vault`, through `Vault::names`): a vault whose header parses goes on to derive a key with a gibibyte of memory, which no fuzzer can do millions of times an hour, and its sealed parts are held by property tests inside its own crate. So are the test daemon's readers
— the claims file and the JSON it is asked in and reads `nft` with — which run
only inside a test image (Q-102).

They are a cargo project of their own rather than workspace members, because
AFL builds its targets with instrumentation the rest of the tree must not
inherit.

## Running

```sh
cargo install cargo-afl                       # once
cargo afl build --manifest-path fuzz/Cargo.toml --target-dir fuzz/target-afl
AFL_SKIP_CPUFREQ=1 cargo afl fuzz -i fuzz/corpus/check_machine \
    -o fuzz/out/check_machine fuzz/target-afl/debug/check_machine
```

The instrumented build goes into a target directory of its own: the same
binary built two ways in one place has the two builds overwriting each other.

A template is words before it is anything else, and AFL finds Jinja's slowly
byte by byte: a campaign on `render_template` gives it them, with
`-x fuzz/dict/render_template.dict`.

`AFL_SKIP_CPUFREQ` because AFL otherwise refuses to start on any machine whose
governor is on demand, which is every laptop. It costs throughput, and for a
smoke run throughput is not the point. For a real campaign, switch the governor
as AFL suggests.

`ci/run-all.sh fuzz` does a 30-second smoke run of the same thing, by name
only: fuzzing is in no tier ([decision
0059](../docs/decisions/0059-the-test-strategy.md)). The coverage-guided runs
happen on the server around the clock, and anything they find becomes a corpus
entry and a regression test, which then runs in stages 2 and 3.

## Reproducing a crash

Every target also compiles without AFL, reading one input from stdin:

```sh
cargo run --manifest-path fuzz/Cargo.toml --bin check_machine < fuzz/out/check_machine/crashes/id:000000,...
```

That is the form to use under a debugger, and it is why the fuzz stage can
check that the targets still compile on a machine that has no fuzzer installed.

## The corpus is committed

A corpus that starts empty on every run never gets deep: AFL spends its first
minutes rediscovering that the file begins with `schema:`. The seeds under
`corpus/` are the shapes worth starting from — a full example, a minimal one,
the empty file, and one file per area that reaches a different part of the
model.

Every seed is run through its target before the smoke run. A seed that already
crashes would make the run fail for a reason that has nothing to do with the
commit under test, and the stage would report the wrong thing.

**A campaign's queue is not committed wholesale.** Thirty seconds already
produces some fifteen hundred inputs, and `cargo afl cmin` narrows that to
eight hundred — all of them anonymous, none of them readable. Committing that
would replace a set of shapes somebody can read with a directory nobody ever
opens. What gets promoted into `corpus/` is an input that found something: a
crash, or a genuinely new shape. It gets a name saying what it is, like every
seed already there.

## What the fuzz stage actually checks

Three things, and each was verified by causing it to fail:

1. the targets still compile, on a machine with no fuzzer installed;
2. no committed seed crashes its target;
3. a 30-second instrumented run saves no crash — AFL reports a finding by
   writing it to disk rather than by failing, so a stage that only looked at
   the exit status would pass with crashes sitting in `out/`.
