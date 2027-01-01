# The standards, the rules and their checks

This page is generated from the registry of decision 0279: the standards of
`ci/rules/standards.tsv`, the rules of every book with their ids beside them,
and the checks that say in their own definitions which rules they hold. A
change is written there -- a rule in its book, a check in its definition, a
review's reason in `ci/rules/reviews.tsv` -- and the page is generated again:
`ATOMOS_BLESS=1 cargo test -p atomos-conformance --test repository`.

## In numbers

| | Count |
| --- | ---: |
| Standards recorded | 457 |
| Standards to be replaced | 1 |
| Standards unconfirmed | 2 |
| Standards withdrawn | 9 |
| Rules of `CONTRIBUTING.md` | 569 |
| Rules of `docs/schema/rules.md` | 109 |
| Rules of `docs/desktop/rules.md` | 188 |
| Rules of `docs/api/standard.md` | 173 |
| Rules of `docs/cli/standard.md` | 54 |
| Rules of `docs/database/design.md` | 119 |
| Rules of `docs/database/access.md` | 103 |
| Rules held by a check | 412 |
| Rules held by a check in part, the rest by review | 112 |
| Rules held by review alone | 791 |

## The standards

| Standard | State | Statement | Held by |
| --- | --- | --- | --- |
| STD-SEC-01 | recorded | The default is the most secure option: hardening has no switch, no relaxed mode or profile and no global off; security is removed only at single named points, never wholesale, and each removal is documented loudly. | review: held by hardening in part |
| STD-SEC-02 | recorded | A weakening is written only centrally in the project YAML, from a fixed vocabulary, acknowledged with a reason and listed in one overview; writing the standard itself is refused; no per-machine, install-time or ad-hoc exception; crypto weakenings (one service, one machine) use the same one interface for modules and plugins; an unacknowledged weakening holds the build; impossibilities and operational events are never acknowledgeable. | review: held by construction, warnings::held stops validate/build until acknowledged in part |
| STD-SEC-03 | recorded | Declared exceptions carry a review date at most one year ahead, after which the build refuses them until renewed while running machines keep running; administrator keys expire after one year by default and are good for at most one year, and an expired key signs nothing new. | review: held by administrators[].expires in schema in part |
| STD-SEC-04 | recorded | Findings are proportionate: the project's risk analysis (role, services, reachability, data, scale, physical exposure) decides whether a finding exists; one finding per root cause; error for too insecure or impossible, warning otherwise, never both; related findings merged; each says why it fires here; a protected ordinary service builds silently; the risk score drives recommendations (UPS, backup, logging, redundancy). | review: held by warnings_catalogue in part |
| STD-SEC-05 | recorded | No own cryptography: established implementations only (OpenSSL; kernel WireGuard, wpa_supplicant MKA, strongSwan for protocols), control logic in own Rust; what OpenSSL can do (PEM, base64, DER, digests) OpenSSL does; FSPRG (EX-5) is the one port, another needs the owner. | review: held by review only |
| STD-SEC-06 | recorded | Debian's OpenSSL is the one cryptography library for code atomos writes (never RustCrypto, rustls, ring); a shipped third-party program with another library (chrony/GnuTLS, Chromium/BoringSSL) is a named exception held to its strongest groups; the cryptography crate list only shrinks. | review: held by cryptography_dependents in part |
| STD-SEC-07 | recorded | Only atomos-cryptography chooses cryptography: one policy allowlist as typed data for every primitive, parameter, TLS client and secret type, at the strongest setting under which nothing required breaks, changed only by decision; no OpenSSL type leaves it; atomos-openssl is the only crate with unsafe on OpenSSL; dangerous primitives are never exposed; secrets wiped, compared in constant time, drawn from OpenSSL's private RNG. | review: until M4.34 |
| STD-SEC-08 | recorded | Every signature atomos makes is hybrid COMPSIG-MLDSA87-ECDSA-P384-SHA512 (P-384 the one classical curve); standing exceptions only Secure Boot RSA, CA P-384, SSH Ed25519, TPM; SHA-1 is never trusted; keys are pinned by fingerprint. | review: until M4.14 |
| STD-SEC-09 | recorded | TLS by direction: what atomos serves is TLS 1.3 alone with hybrid post-quantum key agreement alone (such as X25519MLKEM768) and 256-bit suites, and a client that cannot do it does not connect; what it consumes offers TLS 1.3 with 256-bit suites and the groups of tls::GROUPS, X25519MLKEM768 first then X25519, never a library default, classical groups accepted only where the peer has nothing else; TLS 1.2 (ECDHE with AEAD only) only by a declared exception, such as a DynDNS provider without 1.3; really insecure ciphers never; legacy archive encryption may be read, never written. | review: held by test holds script text to GROUPS in part |
| STD-SEC-10 | recorded | Key exchange is post-quantum hybrid wherever atomos chooses it: TLS offers or agrees an ML-KEM hybrid first (X25519MLKEM768 first among the groups atomos's clients offer, hybrid groups alone on atomos's servers, CloudNativePG's PostgreSQL 18 included); SSH key exchange is mlkem768x25519-sha256 alone; WireGuard adds a random preshared key per peer pair. | review: held by nothing yet |
| STD-SEC-11 | recorded | Vault KDF is Argon2id (p=4, 128-bit salt, 256-bit tag, t=3, m calibrated to ~1 s, ~1 GiB) with PHC parameters in the header; below the floor m=64 MiB t=3 p=4 is refused; fast test parameters exist only under cfg(test), unreachable from release. | review: held by construction, Cost::FLOOR assertion test |
| STD-SEC-12 | recorded | Every secret floor (the SAE passphrase's 12 characters, the TSIG secret's floor, and the floors of other network and provider credentials) lives in one mechanism and is checked against the role each vault entry has wherever the vault is read, at the build of a project's machine and in atomos test. | review: held by nothing yet |
| STD-SEC-13 | recorded | Secrets are never plaintext or literals: only `vault:` references (refused by type), delivered as systemd credentials never on disk, each service reaching only its own secret, no own FUSE; across a network a certificate, never a password. | review: held by construction |
| STD-SEC-14 | recorded | Key material is split: runtime machine secrets in its vault; persons' and clients' private keys never in image or vault, only in the one operator dir (`--keys`, 0600, never overwritten); supplied material reused, identity never silently rotated; no shared baked-in host key; the journal sealing key never copied, snapshots and backups only via `Config::backed_up` minus `never_snapshotted`. | review: held by claim journal:sealed, config test in part |
| STD-SEC-15 | recorded | No secret (and no personal data) is committed: the repository is public; the scan covers changed files and every commit since the base; exceptions only by digest. | review: until M0.82 |
| STD-SEC-16 | recorded | No error cause under a secret path carries the secret, and an error quotes only a non-secret value or typed name, never surrounding lines. | review: held by error_chains in part |
| STD-SEC-17 | recorded | Trust roots and high-value secrets stay with administrators: one offline trust root per project, a CA root key never on a machine, no high-value secret typed on an untrusted device, install media carry secrets encrypted only to scoped admin keys. | review: held by nothing yet |
| STD-SEC-18 | recorded | Privacy: personal data is marked (API `x-atomos-personal-data`, DB dictionary) and never in paths, query strings, names, logs or errors; logs hold metadata, not bodies; no device location centrally; personal caches per person; nothing leaves while typing. | review: held by nothing yet |
| STD-SEC-19 | recorded | Whatever atomos takes from outside with a signature on it is verified before use, always and with no switch to skip it, against a key atomos carries and never one that arrived with the thing checked; for Debian's archive that is InRelease against the archive keyring, a file past its Valid-Until refused like a forged one, and each package's SHA-256 looked up in the indexes the verified InRelease names. | review: held by construction, own OpenPGP verifier with sqv/gpgv oracle, fuzzed |
| STD-SEC-20 | recorded | One uniform, strict and paranoid supply-chain check for every artefact whatever its source: pinned, signature-checked against trust roots fixed in atomos, in the SBOM and scanned, any failure aborting with no switch to skip it; integrity checks catch every kind of alteration; new upstream versions wait in quarantine for some days, while security fixes take a fast path. | review: held by adopted, cargo deny sources in part |
| STD-SEC-21 | recorded | Every download, from every source present or future, goes through one mechanism into one shared content-addressed cache under one bound; each cached file is checked against its signed checksum on every read and fetched again if broken, and each build gets its own clone or copy, never a hard link; --fresh runs every step again but never downloads again, and only atomos cache clean empties the cache; a file whose publisher signs nothing is pinned by address, SHA-256 and size. | review: held by hosts guard in part |
| STD-SEC-22 | recorded | Packages are pinned in `atomos.project.lock` (version, SHA-256, archive state), raised daily on trixie-security changes; a build behind the archive says so loudly; CI uses `--locked`. | review: held by nothing yet |
| STD-SEC-23 | recorded | SBOMs are CycloneDX only (BSI TR-03183-2) for every image and atomos itself, the image SBOM being the finished image; every artefact and image is signed with signed provenance. | review: held by lane sbomtruth, lane 15-releasebill |
| STD-SEC-24 | withdrawn: superseded by Q-567 | `atomos vulnerability-scan` (project or image) covers configuration-caused issues, every dependency's CVEs and best practice, shows acknowledged findings as non-critical, ranks by risk, outputs machine-readable data; a penetration test runs by default, separate from `atomos test`; delivered images are rescanned with open-CVE counts on the dashboard; the scan in `atomos build --test` fails the build. | review: held by nothing yet |
| STD-SEC-25 | recorded | The finished image is checked once, in one step that absorbs the vulnerability scan, against a large index of software atomos advises against (what atomos already provides, such as Avahi, what goes against its principles, and what is obsolete, unmaintained or vulnerable, old versions included), fed automatically wherever possible with only two hand lists; a hit is reported at the one rule's levels (a hint needs no acknowledgement, a warning withholds the image until the project acknowledges it with a reason, an error cannot be acknowledged); the check is fast and has no false positives. | review: held by nothing yet |
| STD-SEC-26 | recorded | Foreign software comes as official minimal images pinned by digest and verified; atomos's own containers are static Rust `FROM scratch`/distroless, never Debian-based, no apt. | review: held by nothing yet |
| STD-SEC-27 | recorded | Images are minimal by context: no package tooling (apt, dpkg db, debconf, ucf, adduser), no interpreter unless a real hard dependency needs it (then kept without warning or special case), no Recommends, no X11; every removal listed and decided item by item. | review: held by claim packages:tooling_absent in part |
| STD-SEC-28 | recorded | Debian-shipped files are never edited or deleted (drop-ins and own files only, extras neutralised); a build fails when a package overwrites a module-written file or anything touches an atomos-managed file outside `replaces_atomos: true`; hardening places are never copy destinations. | review: held by construction, build refuses writes under the unit dirs |
| STD-SEC-29 | recorded | Builds are isolated and run once: every image is built exactly once, in a fresh disposable build VM, and the secure build environment is left only by an acknowledgement in the project; the sandbox enters its namespaces from inside the binary, with nothing intercepted or emulated and no fallback; the package path maps the builder's subordinate ids only through newuidmap and newgidmap at /usr/bin with an empty environment, and a recipe's sandbox maps the builder's own id with no helper; dpkg runs only in the build sandbox, from the image being built, with no network, in a fixed environment and with every service start forbidden; the build facility runs a recipe's fixed commands over a verified pinned source, with no network and no private key inside. | review: held by §15 allowlists in no_external_commands in part |
| STD-SEC-30 | recorded | All four Debian components are read, but non-free, patent-encumbered or unknown-provenance software ships only with the `proprietary:` consent (no default); microcode and firmware on real machines. | review: held by mechanism stage + build refusal |
| STD-SEC-31 | recorded | Security outranks performance, and every available hardening (kernel, IDS, every network layer) is on where it costs no measurable performance; no flow offload, XDP only for early drops stricter than the firewall; optimisations are established, never hacky. | review: held by review only |
| STD-SEC-32 | recorded | Every service runs under the shared unit module's hardened baseline (MemoryDenyWriteExecute, closed device policy, capabilities, devices, paths and families granted positively), as its own user never root, in the most secure configuration under which it fully works; standards live in the shared module, never as parameters; baseline exceptions only the named §15 cases (MDWE browser, ProcSubset journal-seal). | review: held by hardening |
| STD-SEC-33 | recorded | Service accounts are made only by `Account::service` (system id, same-name group, no password, no shell, home /nonexistent); DynamicUser services leave nothing; root only without network from a closed list with PrivatePIDs; no configured account under atomos's names; datasets owned and moded from creation. | review: held by construction + six-property test |
| STD-SEC-34 | recorded | Every enabled packaged daemon is cut to atomos: dated research (vendor, CIS, BSI), a hardening drop-in with an exposure ceiling tested against `systemd-analyze security` and a boot test, measured cost, recheck within 183 days, order security > stability > logging > performance; exceptions only in `AS_SHIPPED`. | review: held by cut_to_atomos in part |
| STD-SEC-35 | recorded | One responsibility and least privilege per program: own unit and user, a function only in the tool it belongs to, split where privilege requires, no network code beside kernel capabilities, shared code in crates, no needless split, lower layers never depend on upper; blast radius limited by construction (one client intermediate CA per issuing app). | review: held by dependency_direction in part |
| STD-SEC-36 | recorded | Privileged D-Bus/Varlink methods judge the caller by pidfd and unit through atomos-peer, never by bus name or pid. | review: held by atomos-peer dependency fence in part |
| STD-SEC-37 | recorded | Kernel: signed modules only (`lockdown=integrity`, `module.sig_enforce=1`); non-hardware protocols, legacy filesystems, firewire and vivid blocked with dependents and not shipped; the running command line equals the image's. | review: held by kernel step refuses |
| STD-SEC-38 | recorded | AppArmor enforces on every image, adding value without ever over-blocking: a profile atomos takes from upstream is extended where a reason justifies it and never overwritten, and a rule is removed only after consulting the owner; programs without a profile get one generated from their context and the configuration; system services and trusted session services are confined by generated, enforced profiles, while apps and helpers are confined by the atomos sandbox with one coarse AppArmor backstop at exec, the terminal and apps with host access outside it; an AppArmor denial in a VM test fails it. | review: held by nothing yet |
| STD-SEC-39 | recorded | Own software is confined but never at the cost of use: systemd sandboxing, no network unless declared (none: empty netns; declared: internet, LAN only if declared), every app's `sandbox.toml` rights each exercised by a test, seccomp list regenerated from QEMU traces, every restriction tested against real workflows (terminal, Chromium, development). | review: held by R22.14 tests in part |
| STD-SEC-40 | recorded | Foreign input is hostile and bounded: every reader takes the one `Limits` and a deadline; untrusted parsers and foreign C/C++ decoders run in a confined helper (Landlock, seccomp), never in the app process; every archive and decompressor has bomb limits. | review: held by nothing yet |
| STD-SEC-41 | recorded | Every parser of untrusted data has a fuzz target; a shared protocol crate is fuzzed once. | review: until M3.89 |
| STD-SEC-42 | recorded | A desktop helper starts only through atomos-syscall's pidfd_spawn (an explicit map of descriptors, an environment written whole, no PATH) from two callers, the confinement launcher and, in the interim, the compositor's greeter starter, which starts only the greeter by its absolute path and never again; a helper confines itself before its work, ends with exit 71 if a layer cannot be laid, and its system-call list never names a call of the one REFUSED set; a transient unit is asked of the service manager (StartTransientUnit) only by the Console host's shell.rs for the person's shell and by the environments' privileged service for its one unit form. | review: held by no_external_commands in part |
| STD-SEC-43 | recorded | No product code starts an external program except the numbered §15 exceptions; apps never shell out; linking established C libraries is allowed; CI starts programs only via `atomos_ci::process` (tools.tsv, fixed env, deadline); only `atomos test` starts QEMU/swtpm from `testing/qemu.rs`. | review: until M0.85 |
| STD-SEC-44 | recorded | Variable commands never run through a shell: argument list, no PATH, fixed env, logged and in the manifest, on the build machine only, never on target or in the library; a timeout always (default 60 s, `timeout: 0` only written). | review: held by §14b contract in part |
| STD-SEC-45 | recorded | Unsafe: every crate root forbids unsafe except granted raw crates (deny + one allow on the raw module); every unsafe block has a SAFETY comment naming precondition id, why it holds, what a violation does; a raw function makes one foreign call; additions need the owner's grant. | review: held by stage unsafe for presence |
| STD-SEC-46 | recorded | Every QEMU process that runs guests (tests, atomos run, the build VM) runs under QEMU's -sandbox with obsolete calls, privilege elevation, spawning and resource control denied; a job pod that runs one is unprivileged (Restricted pod security, RuntimeDefault seccomp, every capability dropped, no privilege escalation) and holds no secret of the plane, no service-account token and no reach into the cluster's networks, a restore test's per-job wrapped data key the one exception. | review: held by check_one_hypervisor_command_line in part |
| STD-SEC-47 | recorded | The rescue shell is reachable only by an explicit kernel parameter in the signed UKI. | review: held by nothing yet |
| STD-SEC-48 | recorded | Whatever another wrote reaches the terminal only escaped, in every command: atomos-output escapes every text where it enters, before layout and colour, by one classification of control characters (C0 and C1 controls, DELETE, bidirectional formatting characters, ill-formed UTF-8) and one injective escaped form, and no display path filters or escapes by a rule of its own. | review: held by construction via check_one_way_of_speaking |
| STD-SEC-49 | recorded | Firewall: inbound denied, outbound and replies allowed, no ICMP from outside, TCP/UDP only, nothing between networks; always on; allow-only entries that only narrow; rules on the correct interface by atomos; contradictory ports a build error; the same firewall on every network, the own network recognised only cryptographically, no fast path past it. | review: held by construction |
| STD-SEC-50 | recorded | Every protection layer is configured correctly for every project in every topology and variant: a build-time protection matrix says per network and flow class which layers apply (isolation, nftables, XDP, Suricata, honeypots, rate limits), the risk analysis fails or warns on any gap, the topology tests in QEMU claim each layer, and the documentation explains the matrix. | review: held by nothing yet |
| STD-SEC-51 | recorded | Reachability has one expression, `reachable_from`: services, never ports or firewall rules; absent, nothing reaches; rules derived, project-wide. | review: held by construction |
| STD-SEC-52 | recorded | Exposure is judged by risk: the internet is an ordinary source, only unusual exposure (DHCP, DNS, NTP, databases, admin UIs, self-signed certificates) warns with an explanation; exposed services encrypted by default and tested from outside; the build report and `atomos doc` list every internet-reachable service. | review: held by warnings_catalogue in part |
| STD-SEC-53 | recorded | Rate limits are on by default everywhere (DNS, DHCP, every service and template), per source, at high documented bounds, never unlimited; limits only narrow, per entry, group and client, strictest wins, each direction counts. | review: held by nothing yet |
| STD-SEC-54 | recorded | One global velocity brake guards every security-critical act done in numbers (administrators, persons, devices, deletions and the like), counted per actor and project-wide per class, with realistic default limits (about 100 persons or devices a day, backup deletions very low) configured once uniformly; crossing a limit blocks, except that a full administrator is never blocked by a hard limit, only recorded with alarm and warning; a block is released only by people through the CLI, by four eyes where several administrators are trusted, else by the lone administrator or the recovery key; every mass limit is an instance of it; raising a limit is a weakening; no waiting time releases anything. | review: held by nothing yet |
| STD-SEC-55 | recorded | Four eyes for security-critical decisions: with two or more administrators every weakening and every publication needs the signature of a second, different person, while a lone administrator acts alone; strengthening takes effect at once, and any full administrator may suspend another administrator's key alone; no delay before a security-relevant change takes effect, anywhere; where the risk analysis judges one administrator out of proportion to the infrastructure, a finding recommends several. | review: held by nothing yet |
| STD-SEC-56 | withdrawn: superseded by D-20261225-0852 | Admin accounts are apart from ordinary identity management; admin permissions are granular, defined by atomos alone, identical with and without Identity. | review: held by nothing yet |
| STD-SEC-57 | recorded | SSH is key-only for every account, each enabled explicitly with its method (never inferred from keys), no hardening knobs; host keys Ed25519, sk-ssh-ed25519 accepted, NIST ECDSA excluded. | review: held by claims in part |
| STD-SEC-58 | recorded | Insecure configurations are inexpressible: internal services expose a curated, tested option set and cannot be configured broken, infrastructure is a documented black box, one mechanism per question; forbidden: SSH password, plaintext logins, plain NTP, unvalidated DNS, TLS < 1.3 where atomos writes it, service as root, unsigned packages; warned: DNSSEC off, no SB keys, data without pool. | review: held by schema types in part |
| STD-SEC-59 | recorded | Everything leaving a machine is secured by default: DNS to upstream resolvers goes over TLS, plain DNS only as an acknowledged deviation; the machine's own clock is set only through NTS; backups leave only as ciphertext, pulled by a hub that holds no key; a database is never reached unencrypted, a password login for an outside system only by acknowledgement; mail is submitted over TLS only, its certificates verified. | review: held by claims in part |
| STD-SEC-60 | recorded | External access to platform services is certificate-based; password only with an acknowledgement; never unencrypted; database transport a certificate, SCRAM-in-TLS only with an acknowledgement; an ambassador only where a service cannot natively. | review: held by nothing yet |
| STD-SEC-61 | recorded | Every connection to a database goes through the atomos pooler, the cluster's own replication, WAL archive, backup and instance manager excepted; applications hold no database credentials; the database servers admit the poolers alone; an application's direct connection is refused and tested as refused. | review: held by nothing yet |
| STD-SEC-62 | recorded | Mail leaves only through atomos's own mail relay, which delivers over TLS alone to the SMTP servers the project names, routed per application; applications authenticate to the relay and never hold the SMTP credentials; the Management Plane bundles alerts; devices never send mail and hold no SMTP credentials. | review: held by nothing yet |
| STD-SEC-63 | recorded | atomos's own fetches never pass a proxy that breaks TLS: a site's proxy is used only as a CONNECT tunnel with TLS validated end to end against public roots, never trusting a customer CA; interception is detected and the error names the forged certificate's issuer and the domains to exempt; atomos uses a proxy the site already has and passes it on to the machines that need it, but runs no proxy of its own. | review: held by nothing yet |
| STD-SEC-64 | recorded | One service speaks to another on the same machine over a Unix socket wherever the software can; 127.0.0.1 only where a socket cannot be had; no TCP listener nobody needs. | review: held by claims in part |
| STD-SEC-65 | recorded | Every network isolates its clients by default (isolation: clients), atomos switches bringing port isolation; devices reach each other only where the YAML allows it explicitly, and isolation: none stays possible with a warning; network behaviour is built from a few switches (internet on or off, client isolation on or off) and one bundle, for: guests, rather than many presets; within a network the protection is port isolation, not rules derived for it. | review: held by nothing yet |
| STD-SEC-66 | recorded | Wired devices are admitted by 802.1X alone by default; MAC authentication only where explicitly switched on for a named port or device, with a warning that must be acknowledged, and a device admitted by MAC is always an isolated client; 802.1X can be switched off per network only as an acknowledged weakening (admission: any), which a for: guests network derives without a warning of its own; every cable between two atomos machines is encrypted with MACsec by default. | review: held by nothing yet |
| STD-SEC-67 | recorded | atomos never offers UPnP port mapping (the Internet Gateway Device), nor its successors NAT-PMP and PCP; a port towards the outside is written in the project as a public service. | review: held by nothing yet |
| STD-SEC-68 | recorded | One filter model across the DNS and IP filters blocks security threats only by default, with advertising and other content categories opt-in, from well-maintained lists that do not over-block; automatic blocking is a graded containment that covers every case, never blocks a project's own addresses as such yet can still contain a captured device or cluster, and never uses rules that depend on the time of day; every list or feed taken from the internet keeps itself current and manages itself, its state and metrics shown in Grafana. | review: held by nothing yet |
| STD-SEC-69 | unconfirmed | A router presupposes the control plane and with it the project's one CA; adding a CA never weakens the TPM as a factor, the CA issuing and renewing only against a fresh TPM quote; every identity that is not a person's is a device certificate of the project CA, and inventory reports use mutual authentication; certificates renew automatically; tests never reach a real ACME server. | review: held by hosts guard in part |
| STD-SEC-70 | withdrawn: superseded by Q-484 | Device enrolment uses one code per device, valid ~16 minutes; no enrolment files. | review: held by nothing yet |
| STD-SEC-71 | recorded | One platform: x86-64 UEFI with Secure Boot and TPM 2.0 always (VMs too, no software-key fallback), CPU baseline x86-64-v3 enforced by the installer, dm-verity; no PXE, no ARM; targets installation and vm. | review: held by check_processor_target in part |
| STD-SEC-72 | recorded | Every pool is encrypted by default, an unencrypted pool only written per pool in the image and acknowledged, never for a pool holding backups, the state datasets always encrypted; Setup measures the machine's encryption speed and warns where encryption is the bottleneck, never refusing; integrity requirements are stated per pool, the risk analysis deciding where one is required, which the configuration may acknowledge, and the installer refuses hardware that cannot meet a pool's stated requirements. | review: held by nothing yet |
| STD-SEC-73 | recorded | The physical-access protection declared for each image decides the unlock: an open machine unlocks by TPM and PIN by default, going without the PIN an acknowledged weakening, while a controlled or restricted machine unlocks by the TPM alone, and a PIN remains an option for any machine; a machine with a PIN needs it typed by hand at every start, updates included, so it never restarts unattended into an unlocked state; the same rule holds for every machine whatever its kind. | review: held by nothing yet |
| STD-SEC-74 | recorded | Every machine keeps a record and history of its hardware, every change logged with serial numbers, centralised and evaluated in Grafana, with firmware versions, updates and known firmware vulnerabilities tracked and acted on; while a machine is locked or unoccupied, new hardware gets no driver, except charging, displays, a keyboard and mouse reaching only the password field, what was plugged in at the lock, and a dock released before; unlocked, a new device works at once; the same rule holds for every machine. | review: held by nothing yet |
| STD-SEC-75 | recorded | One password policy per project, whether or not it runs Identity, its default the state of the art (NIST SP 800-63B-4: no composition rules, no periodic expiry, a check against a list of compromised passwords), a weaker setting an acknowledged weakening, enforced everywhere through one implementation; console and graphical login are equally strict, with one authentication path and one shared rate limit; failures meet a growing wait, never a permanent lock. | review: held by lane 08-passwordpolicy |
| STD-SEC-76 | recorded | One permission model for every sensitive resource (camera, microphone, location, screen capture, Bluetooth, USB devices and secrets): one consent dialog, one store and one code path; a grant is never read from anything a person's processes may write; the subject is identified by its sandbox, or for a service of the image by its unit; on a machine with persons the person at it alone grants a personal resource, and no project sets or presupposes it; each app sees only its own secrets, another app's reached only through the same dialog; the secrets are kept by atomos's own keyring speaking the standard interface, with no separate Secret Service. | review: held by lane 12-permissions |
| STD-SEC-77 | recorded | Fail closed and loud: a port is served only once its protection is attached; a vault or TPM that does not unseal leaves the verified image running without secrets, with a loud alarm; a TPM that does not answer is never taken as proof that a record is gone; a check that reaches no verdict is reported incomplete, never a pass; a missing served port or an unmounted pool is a loud fault, and the services on that pool do not start; nothing falls back silently. | review: held by review only |
| STD-SEC-78 | recorded | Protection against resource-exhaustion attacks is part of the risk analysis and the penetration tests for all of atomos: a catalogue of them (fork, thread and memory bombs, disk and inode fill, file descriptors, log flood, memory file systems; decompression bombs, XML and YAML expansion, regular expressions, hash flooding; SYN floods, slowloris, the connection tracker's table, resolver floods and amplification, DHCP starvation) runs as a test kind against every image, each claiming that the base keeps serving and the attacker's slice is the one throttled or killed. | review: until M4.88 |
| STD-SEC-79 | recorded | Updates and identity come from authenticated content: every update path checks target fit and a compatible jump; versions and identity from signed or measured content, never a replaceable name, file or cmdline; time judgements only on the authenticated clock. | review: held by nothing yet |
| STD-SEC-80 | recorded | atomos follows ISO/IEC 27001/27035, IEC 62443-4-1/4-2, NIST SP 800-61r3, NIS2, CRA, CIS Debian and BSI TR-03183-2 project-wide; every block keeps the compliance mapping current, an unmapped requirement is a listed gap. | review: held by nothing yet |
| STD-SEC-81 | recorded | Before atomos designs a security mechanism of its own, it surveys how the world does it -- existing products, recommendations and norms -- and derives its design from that survey. | review: held by review only |
| STD-SEC-82 | recorded | atomos never reads configuration from a platform's user data -- no cloud-init, no SSH keys from the platform's console; platform metadata is read only as observed facts (the NIC map, subnets, a signed identity). | review: held by construction |
| STD-SEC-83 | recorded | The website loads nothing from other sites: CSP `default-src 'none'`, no inline script or style. | review: held by site build refuses + self-check |
| STD-SEC-84 | withdrawn: no source found (standardsanswers) | No no_new_privs bypass and no sudo on the workstation. | review: held by coordination only |
| STD-PRIN-01 | recorded | Best by default: the default is the most secure, performant and highest-quality option, so no setting is ever needed to reach security or quality; manual configuration exists only for a special environment or for a deliberate weakening, which is written only as such and acknowledged. | review: held by review only |
| STD-PRIN-02 | recorded | An improvement whose cost is small is switched on by default; an upstream default is kept unless there is a reason to depart from it. | review: held by cut_to_atomos in part |
| STD-PRIN-03 | recorded | No fixed device class and no roles: contents, risk and recommendations derive from the configuration; no if-router-then rules; one behaviour for every machine; each image only what it needs, from clusters to kiosk. | review: held by review only |
| STD-PRIN-04 | recorded | Nothing unasked, nothing silent: every account, group, network, directory, key, file, unit, certificate and firewall opening atomos makes is declared or documented and argued. | review: held by review only |
| STD-PRIN-05 | recorded | Solutions are clean and established, never hacky: no tool is bent to fit and nothing impersonates another, and a makeshift is used only bounded hard in time where it brings speed and never shipped; the whole security design is state of the art, free of conflict, never in the way of the user, without loss of performance, and proven by tests and measurements. | review: held by review only |
| STD-PRIN-06 | recorded | Adopted or ported code is never taken over as it is: its code, issues and comments are studied and it is improved in performance, security and stability; it owes upstream no compatibility, and no effort is spent to make it differ from upstream. | review: held by adopted in part |
| STD-PRIN-07 | recorded | Every facility atomos has for its own services (databases and their pooler, backup, reverse proxy, S3 storage, cache, SMTP relay, authentication, monitoring, log analysis and Grafana) is offered to the applications users host, as on Azure, GCP or AWS but simpler, so nothing is reinvented; databases and the pooler also serve systems hosted outside atomos. | review: held by review only |
| STD-PRIN-08 | recorded | atomos abstracts the whole complexity of clustering and high availability away from the user and makes it simple; an availability check shows how well each service is protected against failure, in one uniform machine-readable format. | review: held by nothing yet |
| STD-PRIN-09 | recorded | Server workloads, HTTP services and anything behind a reverse proxy run as containers on Kubernetes (k3s), even on a single node, and software where a container makes no sense runs as a native service; Podman is dropped. | review: held by stale_components one-off |
| STD-PRIN-10 | recorded | Out of scope: SMS alerts and witness devices or members; mobile broadband (4G sticks run as USB network cards); remote control of a desktop (screen sharing stays) and input-sharing portals; Kerberos and LDAP; CUPS (printing is an own service); HFS+; GPS; X11 in 1.0; Roughtime; certification of atomos itself; FIDO2 security keys for the data of persons; a replacement of systemd. | review: held by review only |
| STD-PRIN-11 | recorded | Every free external feed is recommended for everyone and written by init into the project, with its licence as its comment, leaving one out a weakening; a feed that needs an account is activated explicitly, its credentials kept in the vault and named by the configuration, so that its use is documented. | review: held by nothing yet |
| STD-TEST-01 | recorded | Every applicable test kind is used for every change, on atomos and on the images, with every component stating each kind yes or no-with-reason and gates failing a missing required kind. | review: held by check_test_kinds in part |
| STD-TEST-02 | recorded | All code reaches 100 % whole-file line coverage from fixed asserting tests measured once per run, with per-line owner-approved exceptions (what, why, covered how), a shrink-only gaps list whose temporary rows carry an expiry date and roadmap row, and no 90/95 % floor. | review: held by coverage for lines |
| STD-TEST-03 | recorded | Every check, guard, fix and claim proves it can fail by a breaker that must fail it and a passer that must pass it, asked before it answers, and a check that reports falsely is fixed at once. | review: held by check_breaker_list in part |
| STD-TEST-04 | recorded | Every test traces to a requirement (an EARS sentence with a REQ-<AREA>-n id, or a desktop rule R-id) and names its technique and oracle, with depth by integrity level, every ISO/IEC 25010 quality characteristic covered (function, performance, resources and the rest, security not first), and the test of a found defect written as an instance of its class, never oddly specific. | review: until M0.131 |
| STD-TEST-05 | recorded | A wrong state is made impossible by construction and its tests state positively what a thing does, never a scan that a forbidden thing or a past symptom stays absent; kept are only an absence that is itself a security or supply-chain requirement, verified where the property is decided, and the other half of a positive requirement. | review: until M0.155 |
| STD-TEST-06 | recorded | Every file atomos writes in another program's grammar is validated in tests by the program that reads it, a pinned Debian oracle package laid in a test namespace (never installed, under its unit's seccomp filter), judging only atomos's files, never called from build paths, a missing one a named skip and a pinned one never skipped. | review: held by check_test_gates + oracle groups in mechanism/affected, pinned fails ... |
| STD-TEST-07 | recorded | Every parser (every public `read`, every decompressor; PID 1 and security code first) has an afl.rs fuzz target plus proptest from the day it is written, with a committed growing corpus, no cargo-fuzz and no fuzzing without coverage feedback. | review: held by check_parser_names in part |
| STD-TEST-08 | recorded | A parser is a pure function over bytes or text, with no I/O and no global state. | review: held by check_parser_names, names only |
| STD-TEST-09 | recorded | Fuzzing runs continuously on the router VM, every crash input becomes a regression case replayed in stages 2 and 3, and no release ships with a found crash open. | review: until M0.28 |
| STD-TEST-10 | recorded | Each fuzz seed runs within 250 ms instrumented CPU time, the AFL timeout is derived, and slow-by-design inputs go to unit tests. | review: held by fuzz-seeds.py, but its stage is in no tier |
| STD-TEST-11 | recorded | Skips are never silent: a self-disabling stage prints SKIP, the summary counts skips and never says "all green", exit 2 means passed with skips, `--strict` makes a skip a failure, and without KVM the run says the image was not tested. | review: held by check_skips_allowed + driver skip judgement |
| STD-TEST-12 | recorded | Everything is tested by default and switched off only by an explicit flag, and speed comes from parallelism, placing long runs where they cost no waiting, and faster tests, never from switching off or weakening a test or check. | review: held by TEST-11, driver time judge in part |
| STD-TEST-13 | recorded | Tests are hermetic: they declare their inputs, never touch the host's buses, units, network, polkit or machine-wide state, run floods in their own netns, do not depend on evictable Spot VMs, and go to the VM tier when they need a real system. | review: until M0.59 |
| STD-TEST-14 | recorded | Every test that uses D-Bus gets buses of its own, system and session, through the testkit (atomos_testkit::bus), never the machine bus; that bus is atomos-bus, the broker atomos ships, and dbus-daemon stays only as the differential oracle of its conformance suite. | review: held by lane polkitenv2 |
| STD-TEST-15 | recorded | A flaky test is mended at its cause, never retried into a pass, and tests wait for events (readiness, a server saying so), never sleeps, and fix what their result depends on. | review: held by flakes, flakes-machine-bound.tsv 7 |
| STD-TEST-16 | recorded | Every wait in a test has a testkit timeout category (Answer 30 s ... Acceptance 3 h), never a literal or shorter than an old bound, failing with the test's name, workspace programs run on their own CPU time, and test times are judged against the machine's 20-run median. | review: held by check_test_durations, check_bounded_programs, both 0182 R |
| STD-TEST-17 | recorded | Every declaration is a checkable claim: a deterministic expectation set, embedded in the image, negatives as systematic as positives, checked purely, offline and booted from every declared network, every schema field yielding one or listed unassertable with one of three reasons. | review: held by check_expectation_coverage in part |
| STD-TEST-18 | recorded | The operator's own YAML assertions use the modules' claim trait and can fail the build, and a declared module that does not exist is a parse-time error. | review: held by construction |
| STD-TEST-19 | recorded | A claim checks the state in effect on the running system (live keymap, regdomain, /proc microcode, `nft -j list ruleset`), never what was configured. | review: held by review only |
| STD-TEST-20 | recorded | `atomos test` proves a whole project before rollout: every integrated technology brings tests, the configured combination boots against atomos's own simulators of the outside with failure events and derived permutations, a user test costs a few lines, and nothing untested rolls out or is published. | review: until M0.45 |
| STD-TEST-21 | recorded | There are exactly three official stages, cheap first (1 per commit, 2 at feature merge, 3 at release, performance of changed code in 3), with no nightly stage and fuzz and mutation on the router in no stage. | review: held by construction, Stage enum + tiers, golden plans |
| STD-TEST-22 | recorded | The release stage holds all of stage 2 on the whole tree, cross-distro builds (Ubuntu, Fedora, Arch, openSUSE), update from the last release with rollback, full reproducibility, an extended TLS audit, mutation since the last release, fuzz replay, ageing, and `atomos test`'s full arsenal against the example library, taking up to 1-2 days. | review: until M0.45 |
| STD-TEST-23 | recorded | No stage or check repeats another's work, coverage is measured once, and the release adds every sensible check of the artefact before it is published. | review: until M0.7 |
| STD-TEST-24 | recorded | Each property is tested once, in its most meaningful category, by the cheapest proving test, and tests are selectable by kind, category, claim, name or machine. | review: until M0.76 |
| STD-TEST-25 | recorded | Mutation testing covers all code, every survivor is closed by a test or a reasoned exclusion, critical code keeps none and a major module's score never falls. | review: until M0.28 |
| STD-TEST-26 | recorded | Every error branch has a fault-injection test, data and security first, with seams only in test builds and fault injection a category of its own. | review: until M0.23 |
| STD-TEST-27 | recorded | Coverage comes from asserting tests, never from folded arms or execute-only tests, and impossible states are unrepresentable. | review: held by review only |
| STD-TEST-28 | recorded | Coverage is measured for every test kind and for images (configuration statements and build contents asked by a claim, claims a breaker fails), and users get coverage analysis and migration tests for their own workloads. | review: until M0.30 |
| STD-TEST-29 | recorded | Tests are organised by level, not cargo target kind: L1 never proves alone, anything exposed needs L3/L4, image-needing tests run only in VMs, acceptance lives in atomos-testkit and builds from nothing, and stopping below the reachable level is documented in `Tests()`. | review: held by check_test_levels in part |
| STD-TEST-30 | recorded | The tested image differs from the shipped one only by test equipment in an extra UKI section, a `--test` image is never a user artefact, and test-environment code lives only in listed places. | review: held by §15 allow-list of test-environment files in part |
| STD-TEST-31 | recorded | The specification is the oracle, another implementation only a differential addition, and every reimplemented or adopted format gets a differential test, fuzzing and measurement where speed or size matters. | review: held by lane teststrategy |
| STD-TEST-32 | recorded | Tests are our own, designed for our interfaces after studying how others test, never upstream suites run as they are as a standing part of the strategy (a one-off exploratory run allowed); they are sensible and fast, and free of needless dependencies such as a VM where a test can run without one. | review: held by review only |
| STD-TEST-33 | recorded | Every image kind gets a long run of >=36 h machine time on the virtual clock with resources filled, faults injected and all timed events, resources judged by slope against day 1. | review: until M0.78 |
| STD-TEST-34 | recorded | Claims are proven by tests and measurements, never left on suspicion, and the performance of what a change touches is measured before and after it, the release before against the candidate in turn. | review: until M0.137 |
| STD-TEST-35 | recorded | Before every atomos publish where backups exist, atomos test restores the newest real backup into its simulation and runs the new images against that data, and for a cluster it tests the cluster migration there, never in live operation. | review: until M0.45 |
| STD-TEST-36 | recorded | `atomos test` holds an automated penetration test derived from each project's YAML for every security feature, run in simulation, never against production. | review: until M4.81 |
| STD-TEST-37 | recorded | A single image, a selection or the whole networked infrastructure boots in QEMU without installing, for manual testing and exploring (atomos run), through the tests' own QEMU logic, reused and generalised; atomos test runs through interchangeable back ends, one executing QEMU, one running on the cluster. | review: held by check_one_hypervisor_command_line |
| STD-TEST-38 | recorded | Inputs are chosen by named techniques: pairwise configuration combinations via the testkit and exhaustive bad input (missing, wrong type, contradictory, boundary). | review: held by atomos_testkit::pairwise in part |
| STD-TEST-39 | recorded | Multi-boot tests cover first boot, restart, update keeping settings and rollback, and every kept place gets a reboot claim on its content. | review: held by nothing yet |
| STD-TEST-40 | recorded | Everything a build generates has a golden blessed on purpose (`ATOMOS_BLESS=1`), data lives in the fixed test places, and test files atomos writes come from the product's own writer. | review: held by check_module_golden_cases, check_data_places, check_shared_helpers |
| STD-TEST-41 | recorded | A test server binds port 0 itself and reports it, or runs in its own netns. | review: held by check_released_ports |
| STD-TEST-42 | recorded | Test directories are `TempDir` under CARGO_TARGET_TMPDIR and short socket paths come from `/proc/self/fd/N` or `shallow::directory`, never `temp_dir`. | review: held by clippy disallowed-methods |
| STD-TEST-43 | recorded | Tests clean up after themselves (permissions included), know their processes by descent, and their daemons die with them. | review: held by review only |
| STD-TEST-44 | recorded | Each source file has one `#[cfg(test)] mod tests` as its last item, topics nested, no `super::*`. | review: held by check_test_modules |
| STD-TEST-45 | recorded | A helper two test files need lives in `tests/common/`, one two crates need in atomos-testkit. | review: held by check_test_helpers |
| STD-TEST-46 | recorded | `#[ignore]` carries only the verbatim oracle or measurement reason and outside resources sit behind per-file features. | review: held by check_test_gates |
| STD-TEST-47 | recorded | Property tests use the tier's PROPTEST_CASES, overridden only via `with_cases` with a comment. | review: held by check_property_cases |
| STD-TEST-48 | recorded | A test starts its crate's binaries only by `CARGO_BIN_EXE_<name>`. | review: held by check_own_binaries |
| STD-TEST-49 | recorded | The effect stage builds exactly the release's programs from one list, and tests take them from one table. | review: held by tests/released.rs, validate.rs |
| STD-TEST-50 | recorded | The `affected` scope is crate + dependents + path references, workspace files select all, root-naming crates are refused. | review: held by ci/affected.py fixed cases |
| STD-TEST-51 | recorded | Operator tests read the journal only through one structured assertion (MESSAGE_ID), and testd refuses raw journalctl. | review: until M0.112 |
| STD-TEST-52 | recorded | The offline path, a machine without network updated by stick, must work cleanly and is tested; the installer lays out a disk of either sector size (512 or 4096 bytes) through one parametric path, and installation, boot and update are tested on each. | review: held by effect stage variants in part |
| STD-TEST-53 | recorded | Test output shows each single test as it passes, never results in waves. | review: held by per-job logs in part |
| STD-TEST-54 | recorded | Know, do not guess: every test and run collects logs, errors and information as verbosely as possible and reads them back, and free compute researches each configuration by measurement, so that the best, stable and correct configuration is known rather than assumed; a flaky test is mended at its cause and every escaped defect records its root cause. | review: held by coordination only |
| STD-TEST-55 | recorded | No `unsafe` without a test that pins its precondition. | review: held by nothing yet |
| STD-TEST-56 | recorded | The installer live-validates what it writes about hardware and refuses or reports, and everything atomos does is possible through the CLI with a settings file. | review: held by review only |
| STD-DOC-01 | recorded | Documentation is complete, detailed, English and current (one cross-linked brain in docs/, a manual in manual/), every change updates its pages, and the docs check is built hard at every commit so nothing is lost. | review: held by docs stage in part |
| STD-DOC-02 | recorded | Every feature block adds its explanation page, planned pages exist as `status: planned`, a roadmap row is done only when its pages pass, and features also update Grafana and the release document. | review: held by manual check knows status in part |
| STD-DOC-03 | recorded | The manual explains principles, standards, protocols and technologies beneath each feature, states caveats openly, leaves no black box, teaches readers without background, one Diataxis kind and template per page, one place per concept. | review: held by check_manual in part |
| STD-DOC-04 | recorded | Diagrams come from one tool (Graphviz) in the house theme with colour, never overloaded or overlapping, accessible contrast, checked by eye, alt text only as text equivalent, reproducible to the byte. | review: held by check_manual, check_manual_in_a_browser, manual-diagrams.sh |
| STD-DOC-05 | recorded | The manual uses only mdBook's official settings and themes, a numbered grouped sidebar held by hard tests, one wide content width, and many current screenshots made from test goldens, with basic site tests only. | review: held by check_manual_in_a_browser, manual check in part |
| STD-DOC-06 | recorded | Prose follows written, always-applied guidelines: Google style adapted to British English, no Oxford comma, no contractions, one terminology file for Vale and the glossary, every Vale warning failing stage 1. | review: held by check_manual_style |
| STD-DOC-07 | recorded | End-user documentation has one source for HTML and man pages with nothing twice, generated reference never in the tree, every command documented from the grammar, a reproducible offline mdBook build, shipped with every release and package. | review: until M14.7 |
| STD-DOC-08 | recorded | Help is the locally shipped manual opened offline (no online help, no help app), manual and man pages stay in images, and docs are reachable from the CLI. | review: held by check_desktop_conformance in part |
| STD-DOC-09 | recorded | Every example and transcript is run or read (`{{#include}}` listings, refusals refused at their field, trycmd transcripts with `[..]` only for what moves, build/boot ones in stage 3), whole configurations validate and write exactly the choices that apply, and transcripts never need a re-paste or reach the network. | review: until M3.57 |
| STD-DOC-10 | recorded | Every command declares its examples once in the grammar, help, man EXAMPLES and the manual derive from them, each runs as a test, at least one per non-hidden command. | review: until M14.15 |
| STD-DOC-11 | recorded | Every src file opens with SPDX and `//!`, every item visible beyond its module has `///`, cargo doc has no warnings, no crate README. | review: held by check_module_docs, check_item_docs, missing_docs, cargo doc -D ... |
| STD-DOC-12 | recorded | Dead links break the build, and every page is reachable from docs/README.md or the manual's summary. | review: until M3.81 |
| STD-DOC-13 | recorded | Every module page has the nine sections, every module parameter an example, and every schema field one row in fields.md (kind, absence meaning, schema order). | review: until M14.14 |
| STD-DOC-14 | recorded | A rule's level is BCP 14 in capitals, one per rule, and a SHOULD departure is written at its place with rule id and reason. | review: held by check_api_standard, check_database_standards |
| STD-DOC-15 | recorded | The README is a standard open-source front door (what, build, install incl. .deb, start, links, professional, no question numbers), updated in the same change as CLI, build, package or roadmap. | review: held by check_readme, tests/readme.rs, release readme stage |
| STD-DOC-16 | recorded | For every project, atomos automatically generates a signed project document with every release, as JSON and HTML, interactive and complete in content (what ISO/IEC 27001, IEC 62443 and the other mapped standards demand, the project's structure, its migrations with their steps and checklists, each part only once it is built), independent of Grafana; it uses no Typst and needs no print form. | review: until M14.1 |
| STD-DOC-17 | recorded | Every build ends with a summary table that shows the image's hardware requirements, derived from what it contains, at a minimum and a recommended level. | review: held by nothing yet |
| STD-DOC-18 | recorded | Every exception and every derived limit is written down with its reason where it is decided, so that it is not reopened. | review: held by reason columns, check_allow_comments, allow_attributes_without_reason in part |
| STD-DOC-19 | recorded | Comments and docs state only what is proven or true, and stale wording is fixed when found. | review: held by review only |
| STD-DOC-20 | recorded | The website is English, static, framework-, third-party- and cookie-free under a strict CSP, WCAG 2.2 AA with reduced motion, SEO-complete, one deploy-ready webroot, every number and picture generated from measurements, presenting 1.0 as done and kept current. | review: held by site build in part |
| STD-NAME-01 | recorded | Code, names, documentation, dashboards and everything else of the project use professional, precise, academic and dignified language with the established terms of the standards and the industry, never colloquial or childish labels; older text is corrected where found; everything in the repository is English, quotations of the owner included. | review: held by Vale + terminology.yaml in part |
| STD-NAME-02 | recorded | One concept has one word and spelling everywhere (YAML, CLI, Rust, API, DB) from the glossary: whole British-English words, only listed abbreviations, foreign names in foreign-words.tsv, positive booleans, snake_case, no collision with atomos terms, no utils/common/helpers. | review: held by check_identifier_words, check_schema_words, foreign-words.tsv 55 |
| STD-NAME-03 | recorded | Everything is in English, text files are UTF-8 without non-ASCII letters or invisible characters outside catalogues, and app UI strings are fully translated. | review: held by check_language |
| STD-NAME-04 | recorded | Every identifier atomos coins lives under atomos.ts13.de (reverse DNS de.ts13.atomos), made by one leaf crate; contact info@ts13.de. | review: until M0.49 |
| STD-NAME-05 | recorded | Every crate name begins with atomos-; the product is the atomos Desktop; its apps keep the generic names they have in GNOME (Calculator, Files), with no atomos prefix, and GNOME is never part of a product name. | review: held by nothing yet |
| STD-NAME-06 | recorded | The main error is `Error`, others named for the condition, all deriving thiserror, bound as `error` (`why` for String), never `e`/`err`. | review: held by check_error_names, _impls, _bindings |
| STD-NAME-07 | recorded | Parsers are named `read`, "not one of these" is `FromStr`, infallible functions are named for their answer, and `read_*` targets feed a `read`. | review: held by check_parser_names |
| STD-NAME-08 | recorded | Variant text is `word()` for files, `Display` for people and `said()` for logs, never `as_str`/`name`/`shown`/`described`. | review: held by check_text_methods |
| STD-NAME-09 | recorded | Block modules carry their key identically under schema/, coherence/, expectations/, a CLI subcommand is one module, no inflection-only siblings, and `tests`/`operator_tests`/`predicates` are fixed names. | review: held by check_module_names, check_test_modules |
| STD-NAME-10 | recorded | A test is named as the sentence its class proves, without `test_` and without requirement ids (those go in the trace line). | review: held by check_test_names, clippy redundant_test_prefix |
| STD-NAME-11 | recorded | A rename is carried out everywhere at once: crate, unit, claims and documentation. | review: held by review only |
| STD-NAME-12 | recorded | An image's version is a moment, never a number: the newest moment among the image's locked inputs, UTC to the minute, carried inside the signed image; every build is the next version, and a medium always carries the newest build. | review: held by construction |
| STD-NAME-13 | recorded | (syntax) Derives follow one order and imports are grouped std / external+workspace / own / re-exports. | review: held by check_derive_order, check_import_groups |
| STD-NAME-14 | recorded | (syntax) Every value kind has one type and one reader (binary sizes, one duration unit, `tcp/n` ports, absolute-path program lists). | review: held by construction |
| STD-PROC-01 | recorded | Every rule a program can check is a hard CI gate written together with its check; a registry maps every standard and rule to its check(s) or to a stated review reason; an unmapped rule fails, and a rule whose check is missing binds review as a named debt. | review: until M0.2 |
| STD-PROC-02 | recorded | An exception to a rule (unsafe, external command, coverage, testkit, hardening lift) is granted only by the owner through a recorded question (occasion, scope, risk, alternative, grant); exceptions form one closed numbered list, keep their number for ever, and a self-granted one is a violation. | review: held by stage_unsafe allow-lists, check_no_external_commands inline lists in part |
| STD-PROC-03 | recorded | Every debt or allowance list (exceptions, gaps, awaiting breakers, outstanding skips) only shrinks; each row carries an expiry and a roadmap row, and a row past its date or whose row is built fails. | review: held by check_temporary_exceptions, check_breaker_list, check_skips_allowed in part |
| STD-PROC-04 | recorded | Work lands only on the gate's own exit 0 over exactly the committed tree: every develop commit passes stage 1 on its own, develop moves on stage-2 exit 0, main only to a stage-3-green develop commit, red stage 3 is bisected and is the next task, feature branches are rebased never merged. | review: held by check_block_commits + hook in part |
| STD-PROC-05 | recorded | Every check runs in exactly one of three stages, none dropped: stage 1 at every commit compiles nothing and holds the ~45 read-only text rules within its time bound (aim < 1 min, 3 min bound); stage 2 judges a finished block and its dependents without VM, fuzzing or mutation; stage 3 runs everything continuously on develop; fuzz and mutation run on the router VM; where driver and stage table disagree, the table rules. | review: held by driver Stage::tiers, golden plan/check tests, time judge in part |
| STD-PROC-06 | recorded | The CI is one typed, tested Rust program (`cargo xtask ci`); new checks are written in Rust only, judge the commit's index (never the working tree), fail when they read nothing, and every scheduled job is defined once as a portable job; there is no hosted CI configuration. | review: until M0.82 |
| STD-PROC-07 | recorded | A commit message is a Conventional Commit (type from the list, subject <= 72 characters, line 2 blank, no fixup!), its trailers come from a closed vocabulary, and no commit, PR or source names an AI model or assistant as author. | review: held by check_one_commit_message for messages |
| STD-PROC-08 | recorded | One commit carries one thought (a subject needing "and" is two commits) and its message says why. | review: held by review only |
| STD-PROC-09 | recorded | A toolchain raise is its own commit with its own justification. | review: held by nothing yet |
| STD-PROC-10 | recorded | A commit that drops languages from an app's `po/LINGUAS` names exactly those languages in `Languages-Dropped:` trailers with why. | review: held by check_dropped_languages |
| STD-PROC-11 | recorded | Nothing secret is committed (keys, passwords, tokens by pattern and entropy), vault files only encrypted, judged over every version each commit of the scope wrote. | review: until M0.82 |
| STD-PROC-12 | recorded | Every wait and every long run has a realistic time limit, sized from how long it may realistically take, so that nothing waits endlessly for something that will not happen; every step of a build and of the CI declares its own limit. | review: held by product CI |
| STD-PROC-13 | recorded | Questions and decisions have one log each with sequential numbers never reused: a question gives context, options, recommendation, interim action and status; a decision record exists for every new dependency, settling measurement and self-made decision; the newer stands and the older names its successor; numbers come from the claim tool. | review: held by check_unique_ids in part |
| STD-PROC-14 | recorded | Before proposing or building, every earlier decision is consulted with its newest amendment; nothing is decided or built twice; every decision is recorded with date and place, only as the owner actually made it (never a batch approval); planned work is never lost and is reconciled nightly; every report has a "Decisions consulted" section. | review: held by coordination only |
| STD-PROC-15 | recorded | Conformance first: code that still builds on a decision since changed is brought to the newest decision, and that, decided but unbuilt items and the restructuring of the repository take priority in the order of work. | review: held by lane 00-conformance + recordsreconcile |
| STD-PROC-16 | recorded | Implementation details are the builder's and are recorded with reasons; only product, risk, money, public-facing, expensive (speed, threads, function) and departure questions go to the owner, one at a time with full context, options and a recommendation; nothing unclear is guessed (log the question, continue elsewhere); a contradiction with a rule is named, never resolved silently. | review: held by coordination only |
| STD-PROC-17 | withdrawn: STD-PROC-16 | A wrong rule is changed through a recorded question and never worked around; the earlier rule that the owner confirms every proposed rule change and the preflight-questions round are superseded by full autonomy for details. | review: held by review only |
| STD-PROC-18 | recorded | Every rule applies to every contribution, human or agent, however urgent; every agent works under the same rules, stages and context. | review: held by gates apply to all in part |
| STD-PROC-19 | recorded | Every block gets an independent fresh-agent review against every rule and decision, plus a self-review before every report; each review finding is verified against the code. | review: held by coordination only |
| STD-PROC-20 | recorded | A continuous, always running review questions the whole design at every level (local, cluster, site, IoT, minimal), the decisions and the rules the owner set included: is it thought through, secure, performant, supported, the best; it merges similar blocks, splits tangled ones, removes makeshift tools and tightens the rule set; the performance and security analysis still pending is written down per feature. | review: held by coordination only |
| STD-PROC-21 | recorded | Every solution aims at best in class: before designing our own, research how existing products, recommendations and norms solve it, read upstream documentation in full, decide by evidence, challenge every decision, his own included, and implement at once without asking an improvement that is established, not hacky and breaks nothing; norms are followed so that customers can comply, norm-based statements state the number of persons, and atomos itself is not certified. | review: held by review only |
| STD-PROC-22 | recorded | No tool is bent: where one would have to be, an equally clean own solution is built; any hack, bent tool, disharmony or makeshift is told to the owner at once, before it is built in, so that a proper solution is found; an incident is learned from, analysed in full and fixed cleanly. | review: held by coordination only |
| STD-PROC-23 | recorded | Nothing is built that is uncertain and might have to be undone later; no tests, coverage or other effort are spent on what is going away anyway; no transition solution is built while atomos is not in production, and a makeshift only bounded hard in time where it brings speed. | review: held by review only |
| STD-PROC-24 | recorded | Work runs autonomously and never idles, with maximal parallelism on all build machines and compute; the agent orders the work, within the two streams the owner put first (the desktop, and the move off Debian with the build basics), server and network work filling the gaps; the pace target is 140 work-days per calendar day with at least the present pace held; build-phase rhythm until 1.0; quality and every gate are never traded for speed. | review: held by coordination only |
| STD-PROC-25 | recorded | Spending stays inside budgets: at most 85-90 % of weekly usage, overflow on Azure within the credit, build VMs within their cost caps, IP-restricted and expiring; router VM <= 45 GB RAM, all cores but one, lowered priority, one-way firewall; `target/` never above 200 GB. | review: held by coordination only |
| STD-PROC-26 | recorded | The dashboard, plan, docs, questions and to-do files are always current, each with a single writer, regenerated after every landing: percent done, milestones as Gantt, end date, open topics, test-stage durations and offloadable stages, QEMU verdicts, without overload. | review: held by coordination only |
| STD-PROC-27 | recorded | On voice calls everything he asks for, research above all, is presented in full, never pointed to a written text, one topic at a time, slowly and sorted, without interrupting oneself, new items after; open questions come written in the chat as a block with context, not read aloud, and he answers them bundled; only grave matters and what he must decide are raised. | review: held by coordination only |
| STD-PROC-28 | recorded | Hosting uses Git only, no GitHub features; the public mirror force-mirrors all branches; `develop` is the default branch until the first release; nobody pushes by hand. | review: held by coordination only |
| STD-PROC-29 | recorded | Nothing is sent upstream, no report and no pull request: a defect found in foreign or adopted code is fixed in the atomos tree, properly and with a regression test; the earlier rule to report upstream as well is superseded. | review: held by coordination only |
| STD-PROC-30 | recorded | Nothing is left out of or removed from an image at random: each item is decided and every removal is listed for the owner; the build leftovers, caches and machine-unique keys are accepted removals; unnecessary or old things are gladly dropped, but discussed with him first; in the agent's own workspace, what is verified as no longer needed is deleted without asking. | review: held by coordination only |
| STD-PROC-31 | recorded | Each machine has one role: the workstation never boots a VM or measures hardware (builds, clippy and tests on VMs), the build VMs run all VM tests, the release VM builds releases and nightlies, the laptop signs and runs hardware tests, the router VM fuzzes and mutates. | review: held by coordination only |
| STD-PROC-32 | withdrawn: no source found (standardsanswers) | Agent hygiene on shared trees: never check out develop, never edit under a running gate, replace running scripts by rename, read `date` before writing a time, no local links through a shim library path. | review: held by coordination only |
| STD-PROC-33 | recorded | The development environment is portable: one documented setup step from `ci/tools.tsv`, a preflight naming every missing tool before a run, jobs sized from measured cores and memory, nothing hard-coded. | review: held by driver preflight + check_host_tools + planner tests |
| STD-PROC-34 | recorded | The CI holds the minimum tool set from commit 1 (fmt, source order, clippy pedantic as errors, tests, QEMU, deny, audit, machete, coverage, direction, docs, manual, site, commit format, fuzz). | review: held by golden stage->check test in part |
| STD-PROC-35 | withdrawn: no source found (standardsanswers) | Hand-over discipline: contract, clippy and lint run before a gate request; fix commits go to QA only after a full stage 2; a hand-off ends at "PIPELINE: done", never straight to QA. | review: held by coordination only |
| STD-PROC-36 | recorded | A block touches only the files it needs (lanes on disjoint files, no tool run that rewrites untouched files such as `cargo fmt` in fuzz/), and shared lists take appended rows only. | review: held by coordination only |
| STD-PROC-37 | recorded | When the rules are silent, precedence is: the seven principles, the hardening maxim, the schema maxim, the simpler path; the choice is recorded as a decision and a question. | review: held by review only |
| STD-PROC-38 | recorded | A working step of development with Azure, such as the independent review of work by a fresh Azure session before its commit, is neither quality assurance nor a stage of the product pipeline; it is written down as a working step. | review: held by coordination only |
| STD-REL-01 | recorded | 1.0 ships everything decided unless the owner explicitly defers it (deferred so far: cloud VM images, Wi-Fi access points, screen reader, magnifier and live captions, an interface for AI assistants): no feature cut, no quality trade; the date is orientation only and may move; 1.0 is released together with atomos's own desktop; what cannot be done properly is not supported rather than shipped half-baked; the website, published only with 1.0, never shows anything after 1.0. | review: held by review only |
| STD-REL-02 | recorded | No release ships while a crash found by fuzzing is open. | review: held by nothing yet |
| STD-REL-03 | recorded | The list of skipped release checks (`outstanding`) only shrinks; a new skip or exception needs the owner's approval; release notes list the open gaps; a release never repeats stages 1-2. | review: held by check_skips_allowed in part |
| STD-REL-04 | recorded | A release is a Debian 13 amd64 `.deb` built by cargo-deb from stage 3's exact bytes (glibc, jemalloc; musl and cargo-dist superseded), installing to `/usr/lib/atomos` with a `/usr/bin` link, depending only on what its ELF files name, lintian-clean, with a CycloneDX SBOM and SLSA provenance; CI tests Debian only. | review: held by package stage in part |
| STD-REL-05 | recorded | Before a release artefact is published every sensible check runs (RustSec/OSV, licences with texts, ELF hardening, leak and secret scan, reproducible pack twice, version and commit identity, clean install on Debian 13) and the results are shown on the release page. | review: held by package stage in part |
| STD-REL-06 | recorded | Builds are reproducible: every build writes a lock list, and a second build from that list alone in changed surroundings (path, user, time, zone, locale, cores) gives the same bytes, fresh cryptographic material excepted, with diffoscope naming any difference; SOURCE_DATE_EPOCH is the named suite's InRelease date; installations need not be reproducible. | review: until M0.12 |
| STD-REL-07 | recorded | A release is signed only where two independent builders produced the same bytes; a mismatch stops it and an unreproduced artefact is never published. | review: until M2.14 |
| STD-REL-08 | withdrawn: superseded by D-20261223-0652-2 | The release key lives in the laptop's TPM and the laptop only signs; it is generated again on a clean atomos image before 1.0; releases are built on the release VM. | review: held by review only |
| STD-REL-09 | recorded | Every program names its exact version and commit through `atomos-version`, from `ATOMOS_COMMIT`/`ATOMOS_COMMIT_DATE` computed by Git itself (gitoxide removed). | review: held by check_revision_statement + check_version_identity |
| STD-REL-10 | recorded | atomos runs on one machine type, stated openly and refused below: x86-64-v3, UEFI, Secure Boot under project keys, TPM 2.0, boot disk >= 20 GB of 512/4096-byte sectors; the build host is Debian 13. | review: until M0.77 |
| STD-REL-11 | recorded | Every machine is set up through the installer, with no separate first-start setup step, the installer doing the hardware assignment and creating the pools; every image carries the installer except an atomos VM image inside atomos; every real delivery, a VM image for a hypervisor included, goes through the installer, while tests and atomos run start an image directly; write-image is removed in favour of a command that writes the installer, and writing from the build PC states clearly that the hardware selection is the configured one, not the target's. | review: held by nothing yet |
| STD-REL-12 | recorded | Image content is decided item by item, never swept: nothing is deleted at random, and content leaves only by an explicit decision; kernel modules an image blocks and OpenZFS's debug information, test suite and Python diagnostics are not shipped; musl is refused; a finished image carries no package tooling and no interpreter it does not need at run time (apt, dpkg, debconf, Perl, Python); size never justifies dropping function: every codec ships and there is no size gate. | review: until M15.67 |
| STD-REL-13 | recorded | A new image that fails to start falls back to the image before it, judged by systemd's own boot assessment, so a failed update never strands a machine; once a new image passes its boot assessment it is the version, the TPM-anchored minimum version is raised (rollback protection), and problems after that are fixed forward by a new update. | review: held by nothing yet |
| STD-REL-14 | recorded | Every artefact atomos publishes (images, packages, bills of materials, provenance, release pages, the website) is made by code in the repository and tested. | review: held by lane 15-releasebill |
| STD-REL-15 | recorded | `atomos build` refuses to run as root, on every host. | review: held by nothing yet |
| STD-REL-16 | recorded | info@ts13.de is the one contact address wherever atomos needs one; a SECURITY.md at the repository's root sends vulnerability reports there and describes what happens next, an acknowledgement within 7 days, the supported versions and coordinated disclosure. | review: held by deb review checks Maintainer in part |
| STD-REL-17 | recorded | The website is one upload-ready output that uploads nothing: security.txt, compressed copies, headers from one table; `--release` refuses placeholder URL, date or Impressum; same inputs give the same bytes; a release carries SHA256SUMS of exactly five files and the published key fingerprints. | review: held by site build and its tests |
| STD-REL-18 | recorded | Image programs are separate files beside `atomos`, found by it, never through a shell, linked against the image's libraries. | review: held by build checks the image holds them in part |
| STD-REL-19 | recorded | The manifest and a CycloneDX 1.7 SBOM list every package with version and checksum, and the SBOM describes the finished image; the build timestamp is recorded. | review: held by CycloneDX schema test in part |
| STD-DEP-01 | recorded | Everything central (kernel, drivers, modules, firmware) comes only from the official Debian archive with all four components enabled (main, contrib, non-free, non-free-firmware); OpenZFS is the one module exception and userspace exceptions are named and argued; upstream tools come from their official upstream; every source is verified equally strictly, with quarantine. | review: held by construction, the package module is the only installer in part |
| STD-DEP-02 | recorded | One atomos version builds on exactly one Debian stable (trixie), named in one place; another codename is a hard error; a warning comes 6 months before security support ends; a new Debian is a prepared port; Debian's systemd and desktop libraries are used, with no backports (core components never) except bug, performance or security ports; missing software is built from source in the sandbox, never DKMS. | review: held by atomos_config::debian constant in part |
| STD-DEP-03 | recorded | Software uses the newest maintained versions and standards: for every software source its LTS release where one exists, else the latest stable release (e.g. PostgreSQL 18, OpenAPI 3.2); parallel versions are kept to a minimum: no duplicate crate versions, no second cryptography library. | review: held by deny multiple-versions = deny, check_toolchain in part |
| STD-DEP-04 | recorded | Programs link dynamically against Debian's shared libraries (no vendored, bundled or static `-sys` feature, no build script compiling C), each binary links only the libraries its decision names and carries no copy of a Debian library, and OpenSSL is the one cryptography library. | review: held by check_linked_from_debian + tests/linked.rs in part |
| STD-DEP-05 | recorded | atomos' own build starts no external program: everything is in the compiled binary, linking mature C libraries is allowed, the only command exceptions are named and narrow (newuidmap/newgidmap; build-machine variable commands), and external tools otherwise serve only as test oracles. | review: until M0.155 |
| STD-DEP-06 | recorded | The Debian/systemd standard path wins over own solutions; the Debian kernel and its modules stay untouched; nothing is removed from Debian's minimal standard (package tooling aside), additions are opt-in and visible. | review: held by construction, package module the only installer ... |
| STD-DEP-07 | recorded | Dependencies are chosen, not collected: prefer one integrated Rust service over many tools; small or stable algorithms are written in-house against official vectors, complex, cryptographic or kernel-near code is taken from the best-maintained battle-tested library (licence secondary); heavy or single-maintainer crates are replaced; one tool per job (Graphviz only), no extra runtime (npm); a standing simplification audit reports every dependency that could be simpler, faster or our own. | review: held by review only |
| STD-DEP-08 | recorded | Every direct dependency (shipped and development) is versioned once in `[workspace.dependencies]`, has a decision record paragraph (what, why, alternative, cost to drop), and a row in the two dependency tables (size, sub-dependency count, maintenance, pain factor) whose counts are derived. | review: until M3.101 |
| STD-DEP-09 | recorded | No unused dependency (cargo-machete `--with-metadata`, every ignore commented), no known vulnerability, no yanked or banned crate, no incompatible licence, no duplicate version, crates.io the only source, and no advisory exception without an end date. | review: held by cargo machete, cargo deny, cargo audit |
| STD-DEP-10 | recorded | Advisories are judged offline in stages 1-2 against a local snapshot at most 24 h old (older fails with the refresh command); stage 3 and every release refresh it first. | review: held by advisory_snapshot |
| STD-DEP-11 | recorded | `fuzz/Cargo.lock` is refreshed in the same commit as every dependency change at the workspace's versions, and every lock merge is proven with `--locked`. | review: held by check_fuzz_lock in part |
| STD-DEP-12 | recorded | Code from others is a published dependency as released or is adopted into `crates/` as internal atomos code under every rule (coverage, standards; unused features removed): never a fork, no `forks/` folder or fork naming, no `[patch]`/`[replace]`, no verbatim copy, no upstream compatibility; ATTRIBUTION.md and sha256 lists name the origin; adopted upstreams are watched offline against a recorded snapshot (vulnerability or unsound advisories gate at once, "unmaintained" is a note). | review: held by check_published_or_adopted |
| STD-DEP-13 | recorded | Adopting is improving, never copying: the original's code, its issues and upstream's newer releases are studied, then ported and improved; for all of atomos' own tools the surrounding upstream projects keep being watched, and their improvements are taken in. | review: held by review only |
| STD-DEP-14 | recorded | Licences: own code Apache-2.0; GNOME-derived desktop crates GPL-3.0-or-later from the first commit and other GPL/LGPL-derived parts take the licence they require; no Apache crate reaches a GPL crate; dependency licences come from deny.toml's allow-list (a new licence is asked first but never blocks adoption); LICENSES/ per SPDX id, ATTRIBUTION.md per GPL crate, an SPDX header matching the crate on every source file; mdBook's MPL/CC-BY fenced to atomos-manual-build; GNOME never in a product name. | review: held by cargo deny licenses, check_licence_boundary, check_licence_fence ... |
| STD-DEP-15 | recorded | Copyleft code enters atomos only in the atomos Desktop's GPL-3.0-or-later ports of GNOME; elsewhere GPL/LGPL code is learnt from and never copied one to one: its code is studied for how it solves problems and atomos writes its own improved Rust, without making it artificially different; the credits name the studied libraries as inspirations. | review: held by review only |
| STD-DEP-16 | recorded | Tooling used only at build time, such as mdBook and the crates of the manual's toolchain, is never linked into a shipped program. | review: held by construction, deny.toml [bans] wrappers + check_licence_fence |
| STD-DEP-17 | recorded | No crate of atomos carries Git code or reads a Git repository: a project lives in atomos's own project store, whose history, signatures, approvals, ledger and erasure are written in Rust; whoever wants may put Git over the project folder for reviews and branches, and atomos neither works against it nor depends on it; atomos's own build identity is computed by Git's own command line in the development tooling, and the build reads only that statement. | review: held by deny bans gix in part |
| STD-DEP-18 | recorded | No Python (not even as a test oracle) and no Perl in atomos: the CI's `.py` checks move into Rust and Python leaves tooling where possible. | review: until M0.82 |
| STD-DEP-19 | recorded | Foreign software runs from its maker's official container image, as small as it comes, pinned by digest and checked; atomos builds container images only for what belongs to atomos. | review: held by review only |
| STD-API-01 | recorded | Every API follows the one written atomos API Standard (RFCs, then the rulebook, Google AIP, Azure, Zalando) on the newest specification (OpenAPI 3.2): one OpenAPI document written before code, linted, diffed for breaking changes against the last release, fuzzed from the description and system-tested in stage 3; uniform for every API, so few doors are open. | review: held by check_api_standard in part |
| STD-API-02 | recorded | The command line follows one CLI standard checked in CI: `--json` output on every command, `--yes` everywhere, one exit-code table, whole words, typed confirmation of what is lost for irreversible acts, FORCE_COLOR, `-` for stdin/stdout, no Q-ids in `--help`; a generated surface file and a gap list that only shrinks. | review: until M3.39 |
| STD-API-03 | recorded | Everything atomos does can be done non-interactively with the `atomos` command and the YAML files, for scripts and AI; as much as possible can also be done interactively in an easily navigated TUI; guided assistants (adding a module with its dependencies, writing a target onto a medium) exist both as command-line flags and as a TUI, the module assistant validating input as it is entered; writing a target onto a medium is done by atomos in Rust, with no manual step. | review: held by review only |
| STD-API-04 | recorded | Every tool of atomos's own is fully manageable from its command line; runtime data change through the one management interface and configuration through the YAML and `atomos publish`; Grafana only displays and analyses, and never controls; there is no management web interface. | review: held by review only |
| STD-API-05 | recorded | An API changes runtime data only, never configuration; everything that happens at runtime (data, state, rights) is reachable through the management server's API, ready for a self-service portal. | review: held by review only |
| STD-API-06 | recorded | `atomos publish` of a configuration change first shows its plan, per machine and per service, with overviews and a risk analysis of the change, applies exactly what it showed, and never publishes what was not built and tested; a change of runtime data acts directly. | review: held by nothing yet |
| STD-API-07 | recorded | Where industry-standard interfaces exist (for example SCIM) atomos provides them, declared, off by default, scoped and audited. | review: held by review only |
| STD-API-08 | withdrawn: superseded by 0311 | A user module written in Rust is equal to atomos' own (caching, performance, standards): atomos' modules use the same SDK, whose API is documented and versioned. | review: held by lane 01-primitives |
| STD-API-09 | recorded | Every facility atomos has for its own services (databases, backups, reverse proxy, maintenance, observation in Grafana) is offered to applications users host on atomos, easily and as managed services, so that nothing is reinvented and everything works together. | review: held by review only |
| STD-API-10 | recorded | A Rust item has one public path: no re-export of another workspace crate, foreign types in public signatures re-exported once at the crate root with a comment, the per-crate surface shape listed. | review: until M3.79 |
| STD-STAB-01 | recorded | Same inputs give byte-identical outputs for everything atomos produces (binaries, squashfs, disks, UIDs/UUIDs/times from config); every build writes a lock list (packages+checksums, container digests, toolchain, source); a rebuild from it with changed path, user, time, TZ, locale, cores matches per file, deviations named by cause; no random sources (Jinja `random`/`lipsum`). | review: held by package, check_manual, outstanding Q-328 skip in part |
| STD-STAB-02 | recorded | Nothing degrades silently: a fallback (mirror from cache, last address) warns in report and manifest; a module that cannot do what was asked fails; unanticipated values are errors; a check that cannot run is a counted SKIP failing unless `ci/skips-allowed.tsv` allows it (never a missing tool, never `--strict`); a missing place or tool error fails; character checks run in UTF-8. | review: held by check_skips_allowed, exit codes + --strict, rules.rs empty-tree FAIL ... |
| STD-STAB-03 | recorded | Every build step (modules, plugins) declares its own time and resource limits as a type: `Limit::seconds` < 1 h, `Limit::long(d, why)`; no global default; sized 5x the slowest of three runs; the watchdog names step, module, package, last script; render limits (16 MiB, 100 000 values) name the number. | review: held by construction, Step::new requires Limit |
| STD-STAB-04 | recorded | Every wait in tests and tools is bounded: testkit `Timeout` categories counting the program's own CPU time; programs run via `atomos_testkit::run::Run`; every `accept` bounded; servers die with their test; each cargo test step has a deadline (3x max of last five, >=5 min, 30 unmeasured); tests wait for events, not time. | review: held by check_test_durations, check_bounded_programs, check_test_steps ... in part |
| STD-STAB-05 | recorded | Nothing on a running machine formats a disk on its own; every configuration is stateless except disks and pools; first-start pool creation fails closed (marked partitions, no `-f`, label checksums, no foreign signature); foreign partitions never touched; only a configuration-bearing machine fails for want of configuration. | review: held by acceptance expected-failure list |
| STD-STAB-06 | recorded | The installer confirms every hardware binding live in the same step (uplink, WLAN, disk size) or refuses before the operator leaves. | review: held by installer acceptance test incl. failure in part |
| STD-STAB-07 | recorded | Each image's minimum/recommended hardware (RAM, CPU features, disk) is derived once in code, signed in the manifest, printed in the end-of-build table, checked by installer, update and doctor. | review: held by generated table golden in part |
| STD-STAB-08 | recorded | Planned operations (updates, shutdowns, maintenance), manual or automatic, run without users noticing: nothing with two or more instances shows a user-visible error; migrations are computed, simulated and tested with atomos test beforehand, units leave traffic, migrate, test and verify themselves and only then rejoin; a cluster never shrinks in place: shrinking means a new cluster and a move, with tested tooling, and the manual says so. | review: held by nothing yet |
| STD-STAB-09 | recorded | Before 1.0 atomos keeps no compatibility with its own earlier forms: an unknown or former field, value or command is refused with a clear error, never translated or migrated, and no format of its own carries a version; migrations of third-party state (k3s, PostgreSQL, ZFS) are built before 1.0; migrations are fully automatic, built from small, conditional, testable units in one framework into which modules declare their own; from 1.0 versions N and N-1 work together, held by mixed-version tests; a pure software migration needs no manual step, only hardware changes do. | review: held by atomos-config tests/spellings.rs, schema::removed |
| STD-STAB-10 | recorded | atomos is state-of-the-art resilient on a single machine and in a cluster: no hardware failure takes everything down; devices without network access are kept working and updated offline; disk, pool, boot-disk and server changes are planned, tested migrations; high availability lies in the application; storage is ZFS or none, Ceph is dropped; atomos's own S3 runs on ZFS with real redundancy, and a server holding S3 on a pool without parity needs an explicit acknowledgement. | review: held by nothing yet |
| STD-STAB-11 | recorded | ZFS is atomos's primary filesystem, hardened for every operating situation and configuration (reserved headroom, redundancy), its pools maintained by atomos itself (scrub, trim, health) and its caches and layout configurable and advised per kind of disk; defaults that cost capacity are taken (RAID-Z2 from four HDDs, a three-way mirror at three disks, headroom 10 % on HDDs and 5 % on flash) and boot redundancy is 1, 2 (default) or 3 disks, enforced at installation; a weaker choice needs an explicit acknowledgement; data integrity and parity are analysed in the risk analysis in every respect, with no fiddly manual timers. | review: held by pool-room health watch in part |
| STD-STAB-12 | recorded | On every machine what is provided at a lower layer (network, routing, firewall, DHCP, DNS, storage, time) never depends on what runs above it (k3s, databases, the plane, apps), with no rules by role; one slice hierarchy on every machine, the upper layers' workloads in their own limited slice below the base services; one test pattern on every machine: the upper layer killed, the lower keeps serving; management tools may run on a machine that provides to others, never in the way of its lower layer; the mail relay always runs as a k3s workload, a one-node k3s included. | review: until M4.84 |
| STD-STAB-13 | recorded | A machine runs for ever: nothing grows without bound, each bound a claim proven by a long run (>=36 h per image kind, resource slope judged). | review: until M0.78 |
| STD-STAB-14 | recorded | A flaky test is a defect: repeated once only to classify, fixed at its proven cause, never retried into a pass; the `flakes` stage runs changed crates' tests 42 rounds over 6 condition rows. | review: held by flakes |
| STD-STAB-15 | recorded | Tests are hermetic: no test reaches the host's services; host tests run in a namespace sandbox without system/session bus. | review: until M0.74 |
| STD-STAB-16 | recorded | Concurrent builds never affect each other: own sandbox and bounded build directory (space, inodes), only download caches shared, narrow locks (apt run only), orphans removed by rule. | review: held by nothing yet |
| STD-STAB-17 | recorded | A build fails when a package replaces a file a module wrote; expected replacements declared in the writing module. | review: held by package module check |
| STD-STAB-18 | recorded | Everything runs unattended: package setup never waits; every command runs with `--yes`, checks all answers up front naming missing ones, refuses without a terminal. | review: held by test runs every command with --yes, no terminal |
| STD-STAB-19 | recorded | One fixed disk layout (ESP 1 GiB, two 8 GiB slots + 256 MiB verity, ~20 GB minimum); UKI < 4 GiB - 1 (FAT32) as a hard failure naming size, limit, reason; an update aborts before writing without room. | review: held by constants + tests |
| STD-STAB-20 | recorded | Quality is uncompromising: no bugs, one uniform and coherent product, stable and operable for years; no duct-tape solutions, only officially supported, robust ways, never a nightly check of what others changed; an infrastructure once set up keeps itself up to date and runs unattended; every hack, bent tool or disharmony goes to the owner at once with a proper solution, and no makeshift is built in without telling him. | review: held by review only |
| STD-STAB-21 | recorded | atomos's package installation gives exactly Debian's result, no per-package exceptions; nothing removed from Debian's minimal standard but package tooling; additions opt-in; Debian's kernel untouched. | review: held by package module the only installer |
| STD-STAB-22 | recorded | A host-side fix holds for every supported host distribution, today the newest Debian, Ubuntu LTS, Fedora and Arch, whether it uses AppArmor or SELinux, never for one distribution alone. | review: held by nothing yet |
| STD-STAB-23 | recorded | The build runs as many integrity checks as can be had, each accurate (tested both ways, with a breaker) and with its cost measured, dearer ones for a large gain with numbers; the build report lists every deviation from the original package. | review: held in part, check not named |
| STD-STAB-24 | recorded | atomos's own services always work; an operator rule disabling one is honoured but reported. | review: held by check step reachability |
| STD-STAB-25 | recorded | The build reads nothing from the build machine: files take Git's mode (never umask), facts are embedded and curated. | review: held by input check + mode tests |
| STD-STAB-26 | recorded | Long operations keep running when their app crashes, and on reopening the app shows what finished, runs or was interrupted; media playback, slideshows, web video and running operations inhibit suspend through one kit interface; closing an app while its work runs asks; a small keep-awake toggle in the quick settings switches idle and suspend off and on. | review: held by check_kit_inhibitor in part |
| STD-STAB-27 | recorded | The shell's components run as processes of their own, separate from the compositor, which starts and supervises them under narrow bounds. | review: held by nothing yet |
| STD-STAB-28 | recorded | Timed socket reads survive EINTR via `tls::Uninterrupted`; no hand-set timeouts; ureq agents only from atomos-https. | review: held by check_uninterrupted_streams |
| STD-STAB-29 | recorded | Test servers listen on ports proven their own; no sleep to wait for a listener. | review: held by check_released_ports |
| STD-STAB-30 | recorded | A file a test starts is written by its own process (`executable::write`), never via the test's descriptor (ETXTBSY). | review: held by check_executables_written_apart |
| STD-STAB-31 | recorded | A Unix socket in a non-fixed directory is reached via the directory fd (`Directory::address`), never by path. | review: held by QEMU refusal + tests in part |
| STD-STAB-32 | recorded | Listing-based decisions are order-independent (sorted, `prop_shuffle`); directories known by a file removed via `taken_away`. | review: held by review only |
| STD-STAB-33 | recorded | Locks released by name via `atomos_syscall::fs::Locked`, never by close. | review: held by config:clippy disallowed-methods File::lock* |
| STD-PERF-01 | recorded | Performance is measured, never estimated, from day one: each change measures its effect before/after against a real Debian rootfs from atomos's build path, peak memory included, in `docs/measurements/`; a missed budget is never relaxed (parallelism, SIMD, lower level, trade recorded); decisions rest on measurement and research. | review: held by review only |
| STD-PERF-02 | recorded | Efficiency comes first: every available optimisation (parallelism, SIMD, allocation discipline, no redundant passes) is taken in new and existing code, on the happy and especially the unhappy path; atomos chooses the most efficient method itself (copies verified according to whether the target filesystem keeps checksums, the fastest mirror chosen automatically); a performance loss is never accepted as a residual, and a mechanism that cannot stay efficient is adapted or replaced; cost is paid only where it is needed. | review: held by review only |
| STD-PERF-03 | recorded | Every performance budget is one row: quantity, unit, number, instrument, noise model, measurement, breaker; a gate counts what the code controls (process CPU, `own_time`, syscalls, bytes, allocations, size); wall clock only as measurement or A/B regression; a budget change carries its measurement. | review: held by nothing yet |
| STD-PERF-04 | recorded | An image holds only what its configuration needs: a disabled feature is not installed, neither its packages nor its kernel module (an image needing no ZFS gets no ZFS); VM images carry no hardware tooling; a finished image carries no package tooling (apt, dpkg, debconf and the Perl they bring); the footprint is measured and shown, never gated. | review: held by claim packages:tooling_absent in part |
| STD-PERF-05 | recorded | Every service, the kernel and Debian are tailored per image and hardware with official options (minimal exposure, journald, performance), beneath security; upstream defaults unless measured better; each target (VM, installed, kiosk) its own optimisations; re-checked regularly. | review: held by check_cut_to_atomos in part |
| STD-PERF-06 | recorded | Priority: security, then correctness/stability/integrity, then runtime performance and energy, then build time; secure default, resource-saving only as a named switch. | review: held by review only |
| STD-PERF-07 | recorded | One CPU baseline for all of atomos, documented, self-built components compiled for it; atomos-init optimised for size; each setting measured before it stays. | review: held by check_processor_target |
| STD-PERF-08 | recorded | Desktop apps start warm <=220 ms, cold <=320 ms, PSS <=150 MiB, never worse than the GNOME counterpart; RAM after login beats GNOME on Debian 13 (~700-800 MB); app binary size questioned early. | review: held by lane appmemory |
| STD-PERF-09 | recorded | Motion is fluid and GPU-rendered: zero dropped frames (vkms 60 Hz, 20 valid runs; 120/144 Hz recorded until calibrated), frame work <=8/4/3.5 ms p99, idle wakeups <=1/min (compositor <=6); boot-to-session transitions animated, no black screen, nothing initialised twice. | review: until M22.31 |
| STD-PERF-10 | recorded | Image run-time performance (start, memory, size, databases, web, I/O, network) measured in stage 3 against the previous release, only significant differences, host load named. | review: until M15.49 |
| STD-PERF-11 | recorded | Own implementations meet their references: Argon2id ~1 s, floor m=64 MiB t=3 p=4 (below refused, also from a header); squashfs writer >= mksquashfs (7 s / 1.07 GiB); `write-image` >= `dd` (BLKZEROOUT); own compression within single-digit % of C zstd, <=~50 % longer. | review: held by construction, Cost::FLOOR |
| STD-PERF-12 | recorded | The architecture of long operations costs no measurable speed (within the noise, not 2 %) and runs at the machine's full speed; the operations service picks the most efficient schedule per target device itself; a mechanism's cost is measured before it is built in. | review: held by nothing yet |
| STD-PERF-13 | recorded | Desktop apps and their services start when they are used, never all permanently in the background; a small, always-needed service such as the alarm service, which must work while its app is closed, may stay running. | review: held by nothing yet |
| STD-PERF-14 | recorded | Power management is thorough, advanced and well optimised where it matters, machines with a battery first; it is driven by what the hardware has (battery, profiles, idle, suspend), never by a machine's role; it supports only what makes sense for the hardware, with no power caps on any machine. | review: held by check_one_power_writer |
| STD-BUILD-01 | recorded | Build time is sacred and never grows: cold/warm time by phase and module, cache hit rate and utilisation measured on the reference projects (examples office, studio, lobby, laptop-desktop, ci; archive move; kernel update) and a deterministic synthetic heavy user project; a regression fails CI; an identical rebuild hits the cache. | review: until M0.12 |
| STD-BUILD-02 | recorded | Speed optimised in every step: resolve once at the start, then execute; all downloads of every kind start up front in parallel; order from declared reads/writes (`after` only with why), expensive first; a project's machines build at once; parallelism where measured to pay. | review: held by declaration check, contract, property tests |
| STD-BUILD-03 | recorded | Cache keys are computed, never maintained: a step's key covers the closure of code and inputs that can change its result (variables, InRelease digests, base-image digest, module source and callees, package name/version/SHA-256); a fixed epoch is refused; a changed input reruns its chain. | review: held by check_cache_epoch, build script |
| STD-BUILD-04 | recorded | The cache never grows without bound and is never wrong: every entry hash-checked on use; one store kept by reachability, old versions invalidated, pruned during builds never by timer, optional size cap per project. | review: held by tests in part |
| STD-BUILD-05 | recorded | Caching is as effective and cheap as possible so that repeated builds are fast; build results are kept in a project cache and a global cache shared by every project on the build machine; container images are built in the same build as the OS images, in parallel where independent and cached; project and cluster builds of several images run in parallel with a central cache; build and test work is spread per image, never inside one image, over machines explicitly assigned to building or testing. | review: until M0.12 |
| STD-BUILD-06 | recorded | The build stays simple: plain `cargo build` in a clean environment, standard release tool; image programs link dynamically against Debian, built for its GNU target, initramfs with its loader and libc; the `atomos` tool static for every distribution; OpenSSL stays. | review: held by tests/linked.rs, check_linked_from_debian |
| STD-BUILD-07 | recorded | CI and tooling are Rust (`cargo xtask ci`), no Python or Bash: one driver, maximally parallel, faster than the scripts, shared logic, itself tested; only `atomos_ci::process` starts programs; tooling links no product crate; scripts live in the CI area; runs on any Debian 13, no hosted CI. | review: until M0.82 |
| STD-BUILD-08 | recorded | Portable dev environment: one setup step; every tool a pinned `ci/tools.tsv` row in the same change; a preflight names what is missing; nothing hand-installed on gate VMs; no host name or machine size written; jobs adapt to measured cores and memory. | review: held by preflight + check_host_tools |
| STD-BUILD-09 | recorded | A commit check spends at most one minute, measured as processor time rather than clock time, the bound falling step by step from its measured level to 60 s, compiles nothing of the product and checks conventions only; the full quality assurance runs when a feature is finished; everything else runs at release; nothing is dropped, every check runs at the moment it is most effective. | review: held by driver judge |
| STD-BUILD-10 | recorded | CI and test times judged per machine against a moving level (median of 20, >6 robust spreads and >1 min fails), never fixed limits; suite < 1 h, long run under half; sections runnable alone; acceptance tests own scope, memory-admitted, slowest first; tests side by side, racing ones mended at cause. | review: held by atomos_ci::judge |
| STD-BUILD-11 | recorded | Build directories swept each run by rule (bound 200 GB); the dispatcher prunes by disk use. | review: held by ci/build-sweep.py + check_build_sweep |
| STD-DIAG-01 | recorded | Every diagnostic (warning and error) is an entry of one catalogue: hyphenated id never reused, kind (held, operational, information, refused), category, why, action, page `docs/warnings/<id>.md`, said `warning[<id>]`/`error[<id>]`, raised never printed, collected at build end; held warnings block until acknowledged in YAML with reason and stay visible; errors never acknowledgeable; hints audited for security. | review: until M3.114 |
| STD-DIAG-02 | recorded | Every error names what (item, expectation), where (YAML file:line:column, every line of a contradiction, module, step), what was observed and what to do; provenance carried parser -> validation -> planner -> module; CI failures name stage, file and action. | review: held by validation tests on messages in part |
| STD-DIAG-03 | recorded | An error says its cause once (message or `source()`) and is shown whole via `atomos_error::said`; no bare `{error}`/`{error:#}`/`to_string()`; Debug only without Display. | review: held by check_error_causes, check_error_chains |
| STD-DIAG-04 | recorded | Everything logs to journald: no own log files, rsyslog or logrotate; apt/dpkg files redirected; wtmp.db the one exception; logging never off, sensible levels, no debug by default; place and retention decided once; who logs where documented and checked on a booted machine. | review: held by claims journal:no_log_files, journal:read_whole + audit in part |
| STD-DIAG-05 | recorded | Every component logs structured with standard levels through one helper (`say(Priority, ..)`, kit `journal::say`, `print_literal`), read centrally via atomos tools; messages independent of build profile; progress and debug depth at every level; the desktop reports its own malfunctions; a silent failure is a defect. | review: held by check_shared_helpers, check_one_way_of_speaking in part |
| STD-DIAG-06 | recorded | One Grafana, its dashboards generated from the project's configuration, is the one place for every log, metric and analysis: every failure (SMART and pool health, crashing services, backups, failed builds, open CVEs) and every enabled feature's metrics; an overview first says at once whether all is well, with the needed actions, then drill-down; nothing is shown twice unless another context is the point; no empty field and no panel of a feature left out; atomos machines expected up but down are shown; thresholds are derived and retention set from the configuration; it displays and analyses and never controls; in English; its login is through atomos Identity, with roles the project defines in its YAML; atomos's analyses are shown, and export is possible. | review: held by nothing yet |
| STD-DIAG-07 | recorded | Findings are proportionate: one finding per root cause, its dependents raising its severity instead of repeating it, severity from impact and scale, and an imbalance between sites found with a concrete recommendation; a local volume per replica is warned of only where its risk is provably known, with no 'replication not verified' text; each machine's risk score, derived from its configuration, drives recommendations (UPS, backups, redundancy) in one uniform machine-readable format. | review: held by review only |
| STD-DIAG-08 | recorded | Without a Management Server each machine keeps its alarms and its diagnostics report locally in the same quality, seen when read out and mailed through the project's SMTP configuration, and it is updated from the administrator's computer; only history needs the Management Server and Grafana, and no machine keeps a local history. | review: held by nothing yet |
| STD-DIAG-09 | recorded | Journal events tests or operators rely on carry a stable 128-bit `MESSAGE_ID`; tests match the id, not prose. | review: held by lane diagnostics |
| STD-DIAG-10 | recorded | Every derived implicit decision is printed by `validate` and `build` with its source. | review: held by one derivation fn in part |
| STD-DIAG-11 | recorded | Measured state is Prometheus text `<unit>/<what>.prom`, renamed atomically, timestamps not ages, one gauge per state value. | review: held by nothing yet |
| STD-DIAG-12 | recorded | A check of the CI that reports falsely is fixed at once, each fix with a breaker, and the real violations it uncovers are fixed too. | review: held by coordination only |
| STD-DATA-01 | recorded | Schemas and access follow the Design Standard (119 `DDS-`) and Access Standard (103 `DAS-`), each rule with BCP 14 level and check: migration lint in stage 1, catalogue and plan tests against real PostgreSQL in stage 2. | review: held by check_database_standards |
| STD-DATA-02 | recorded | One application, one ORM (Diesel async, Tokio), one database written only by its migrations, restorable alone; three least-privilege roles; access only via `atomos-db` + pooler over TLS 1.3; one CNPG cluster per service; vetted extensions; atomos's databases walled from users'; Postgres tuned from the project. | review: until M5.29 |
| STD-DATA-03 | recorded | Scale up only, never down: moving up (into Identity, to a larger cluster) is always possible; `validate` and `publish` compare the configuration with the last published one and refuse every transition that loses data or history (Identity back to the ledger, a pool with data removed, a database backend downgraded), each transition one tested entry; a lossless removal is a weakening under four eyes and an acknowledgement; a cluster never shrinks in place, a smaller cluster being a new cluster and a move. | review: held by nothing yet |
| STD-DATA-04 | recorded | Backups need no human: rotation and pruning run on their own by the retention set in the YAML, the backup hub thinning the copies it holds; a cluster or project is backed up coherently, each part backing itself up consistently; a missing backup is a finding of the risk analysis that must be acknowledged; backup and restore are per service or application, dependent services restored together or the partial restore refused, and security-relevant data guarded against being rolled back; an emergency switch carries out only the plan published before, with no new configuration. | review: held by backup play-through test in part |
| STD-DATA-05 | recorded | Configuration, runtime data and observed state are separate, precisely named kinds of data: configuration is the project's YAML, changed by editing it and `atomos publish`, built and tested end to end; runtime data are changed online through the command line and the management interface, acting at once without a rollout; everything belonging to a project lives in the project and its history, and the project holds no database; persistent runtime data are forbidden by default in containers and virtual machines alike, durable state living in platform services and a local volume only as an acknowledged exception. | review: held by nothing yet |
| STD-DATA-06 | recorded | Every sensitive setting, the retention of data above all, is configurable by the user; its defaults follow norms and literature and agree across features, with no two values for information one feature needs from another; related parameters are bundled so that nobody sets hundreds. | review: held by nothing yet |
| STD-DATA-07 | recorded | Each service schema passes a design review by author and second person, re-run six-monthly. | review: held by review only |
| STD-STRUCT-01 | recorded | The codebase is structured and uniform like a large professional Rust project: one written standard per kind of code (library, build helper, machine program, CLI tool, module, desktop app, adopted code, harness, tests, fuzz targets), each in its ecosystem's idiom; a missing rule is written first, where CONTRIBUTING is silent the Rust API Guidelines/Style Guide/rustc-cargo practice decides and is written in, and every rule names its check. | review: until M3.31 |
| STD-STRUCT-02 | recorded | Crates live in domain folders (`crates/<domain>[/<group>]/<crate>/`, a folder per desktop component), each folder named exactly as its package; every crate is visibly product, test harness or development tool by name or place; development/test crates sit apart from product crates. | review: held by nothing yet |
| STD-STRUCT-03 | recorded | One protocol per layer: system-layer services speak Varlink only, through the one `atomos-varlink` crate; desktop and applications speak D-Bus (GDBus inside GTK processes, the one libdbus-based crate elsewhere, zbus nowhere) on atomos's own Rust broker; no third-party D-Bus tool drives a system service. | review: held by nothing yet |
| STD-STRUCT-04 | recorded | atomos first uses the facilities of the software it ships, as they are meant (systemd's own mechanisms, Kubernetes secrets, mdBook's stock themes), rather than building its own wheel; an own component needs a clear reason and must harmonise with those facilities; standard tools keep working, each person reading their own journal with plain journalctl; upstream software, systemd included, is built from its official release and never patched, unneeded parts deselected by official build switches only. | review: held by dependency_docs in part |
| STD-STRUCT-05 | recorded | Dependencies follow the written direction table on every edge cargo sees (config never knows engine; modulekit no module; target programs nothing of the build side; pure leaves nothing; cryptography unreachable from init; desktop a closed family, models no GTK, no app on another; GPL only by GPL); harness crates are only dev-dependencies; atomos-revision/-epoch only build-dependencies; domain folders have checked boundaries. | review: held by dependency_direction, a text scan |
| STD-STRUCT-06 | recorded | Every desktop app follows one uniform, modern Model-View-ViewModel architecture, enforced for all apps: a folder per app holding its program crate atomos-<app> and its model crate atomos-<app>-model, which is free of the UI toolkit, with the app's data/, po/ and help/ beside them; code the apps share lives once, in the desktop kit and the desktop test kit. | review: held by desktop_conformance in part |
| STD-STRUCT-07 | recorded | One global dependency model for all of atomos drives the build order, the CI, the modules, updates and migrations and the proportionate risk findings; everything an image ships is derived from roots and verified against the built image, the SBOM comes from the same graph, and no static program lists are kept. | review: until M15.60 |
| STD-STRUCT-08 | recorded | Every machine belongs to a project, even a single one; the project file holds what machines share (the domain, networks, sites, the vault, the internal CA); each machine entry states, with no default, whether it is a single machine, a class or a router pair; tests and vulnerability scans run on the whole project or on single images; clusters and high availability are designed in from the start. | review: held by construction, project::Project/MachineFile, project::alone in part |
| STD-STRUCT-09 | recorded | No source file exceeds 3,000 lines; files are split along their structure, never trimmed to fit; `ci/long-files.tsv` only shrinks. | review: held by long_files |
| STD-STRUCT-10 | recorded | A build only composes: every step runs through the build sandbox, the central facility, and its project and global caches; atomos builds what it ships through its own facilities, never around them, and a release builds all of it, nothing compiled at the person's place; every build runs once, in a disposable VM of its own, which only an acknowledgement in the project switches off. | review: held by no_external_commands in part |
| STD-STRUCT-11 | recorded | Every program is `src/main.rs` with a thin `main` (<=30 lines) over `program::run(&arguments, &Context, &mut stderr) -> u8`; `Context` is the one reader of systemd variables and the clock; `--version` goes through atomos_version; `src/lib.rs` only for what fuzz/tests/xtask link (its `//!` says which); no `src/bin/`. | review: held by contract refuses src/bin in part |
| STD-STRUCT-12 | recorded | Each data format (gzip/xz/zstd/bzip2, deb822, GPT, FAT, TOML, ...) has exactly one owning crate, so no two parsers drift; ownership is held by a dependency allow-list (which crates may depend on format library X), never by a text scan. | review: held by lane 14-boundeddecoder, 20-codecowners, 13-debianformats, 12-dnscodec ... |
| STD-STRUCT-13 | recorded | Every script, tool and helper of the project, the release producers included, lives versioned in the CI folder, which since decision 0200 means ci/ or the CI's own crates, and none in a scratchpad. | review: held by lane foldtools, lane 15-releasebill |
| STD-STRUCT-14 | recorded | No program of atomos starts an external command beyond the exceptions section 15 grants, and the build starts none (section 3); ZFS is driven in Rust through libzfs and libzfs_core, never through the zfs and zpool commands; no shell script, sh -c line or unit command run past its sandbox ships in an image, the remaining ones being a closed list that only shrinks and expires. | review: held by no_external_commands + conformance §15.15 |
| STD-STRUCT-15 | recorded | Generated code and data are generated once into checked-in readable files, never at build time by a macro and never edited by hand; a repository command regenerates them (optionally from the newest verified upstream) and a check holds each file to its source. | review: held by protocol_code_generated for Wayland |
| STD-STRUCT-16 | recorded | A crate exists only for a genuinely new, named responsibility with its reason written; CONTRIBUTING §5 has one row per member and no other; the manifest `description` is the §5 sentence; crate counts are written nowhere by hand. | review: held by crate_table |
| STD-STRUCT-17 | recorded | Each item has one public path; no crate re-exports another crate's items; no re-export below the root. | review: held by public_surfaces |
| STD-STRUCT-18 | recorded | Unit tests live in `<module>/tests.rs`; each crate has one integration-test binary (`tests/suite/main.rs` + `tests/common/`), further targets only for rule 49's four named reasons, said in the `[[test]]` comment; the one `#[path]` is `../common/mod.rs`. | review: held by test_modules enforces the superseded form |
| STD-STRUCT-19 | recorded | A crate folder holds only Cargo.toml, src/, tests/, build.rs, data/, ATTRIBUTION.md, proptest-regressions/; only Rust under src/, compiled-in data in data/, test data in tests/fixtures/<topic>/ or tests/golden/<id>/; no crate reads another's src/ or tests/; CI scripts read facts from there and never duplicate them. | review: held by data_places in part |
| STD-STRUCT-20 | recorded | A helper two places need is written once in their lowest common crate, else a widely used crate (`hex`), else a leaf crate named for its content, never `util`/`common`; build-script code two crates share lives in a build-dependency crate named for what it holds. | review: held by shared_helpers in part |
| STD-STRUCT-21 | recorded | A module with submodules is `foo/mod.rs`; each atomos module has one identifier used for its file, folder, docs page and golden directory, with a generated module index. | review: held by clippy self_named_module_files |
| STD-STRUCT-22 | recorded | Every module is atomos's own and follows the same rules, atomos having no external plugins (whoever wants more adds a module to atomos's own code); the core build engine and its facilities are kept apart from the modules that use them, a building-block principle held for existing code too. | review: held by dependency_direction in part |
| STD-STRUCT-23 | recorded | Each system resource has one writing component: state directories come from systemd; only the storage module writes tmpfiles.d rules. | review: held by test only_the_storage_module_writes_a_tmpfiles_rule |
| STD-STRUCT-24 | recorded | What a person writes (`project::Project`, `project::MachineFile`) and what atomos assembles are types apart; assembled types derive no Deserialize; tests write only the two files or `project::alone`. | review: held by construction + contract schema_fields walk |
| STD-STRUCT-25 | recorded | CI is one driver with named stages, cheap first, that names the stage, crate and action of every failure and maps mechanically to a pipeline. | review: held by construction, Stage enums, plan golden tests, stage<->check golden |
| STD-STRUCT-26 | recorded | atomos targets Linux on x86-64 alone, at the x86-64-v3 level; it configures established third-party software and writes a service of its own only where a decision chooses one, control logic being atomos's own Rust and cryptographic protocols established implementations. | review: held by processor_target |
| STD-STRUCT-27 | recorded | Machines are always set up by an installation, never by a first-start step: every image carries the installer, atomos Setup, and every real delivery, a VM image for another hypervisor included, goes through it, the image's first start being the installer where written directly; only the images of atomos's own virtual machines have no installer and are prepared by their host. | review: held by construction |
| STD-STRUCT-28 | recorded | Building, testing and deploying third-party application software is not atomos's job, atomos replacing no CI; the app install feature and local runtimes are dropped, applications coming as container images run in k3s; whatever can sensibly run in k3s, atomos's own services included, runs there in minimal, well-supported images, never giant containers. | review: held by stale_components |
| STD-STRUCT-29 | recorded | atomos's configuration describes infrastructure state, a change being configuration exactly when it changes an artefact or a rule; runtime data (people, groups, devices and their assignments) change online through the management API and are audited, never configuration; observed state is reported, never set; rights arise only in configuration. | review: held by nothing yet |
| STD-STRUCT-30 | recorded | Where it makes sense, atomos can address systems that are not its own, as for logging and metrics, without becoming ultra-flexible: a trivial integration is built, an effortful one (an external reverse proxy) is researched and put to the owner, and a function anchored deep in atomos never talks to a foreign system. | review: held by nothing yet |
| STD-STRUCT-31 | recorded | Large data (VM images, container images) is no part of the image loaded into memory: it is a build output beside the UKI and lands on a storage pool of its own, which the installer creates. | review: held by construction |
| STD-UNI-01 | recorded | One way, no relocation: each function has one mechanism, one place and one code path; configuration changes only the source, never where or how code runs; no fallback or second copy, no competing standards in parallel; a second path only for a real, stated gain. | review: held by review only |
| STD-UNI-02 | recorded | Each function has one implementation in one crate and no duplicate reader or helper (one git reader, one QEMU command line, one man-page generator, one feed catalogue, one bus helper, one PNG walker, one bounded HTTP body read, one unit writer, hex via `hex`, one CRC-32, one graph engine, one secret type, one peer identity, one power writer). | review: held by one_hypervisor_command_line, one_power_writer, shared_helpers ... in part |
| STD-UNI-03 | recorded | One technology per job: atomos makes the technology decision, the user only configuration; one stack per function (PipeWire the only sound stack, own printing without CUPS, own eSCL scanning until 1.0, own NTP from adopted ntpd-rs with >=2-3 default sources and no chrony, own network manager), and the user is warned when adding a second one. | review: held by nothing yet |
| STD-UNI-04 | recorded | atomos knows no server, client or router: whether a machine is one cannot be known, so nothing is built on the distinction and the same rules hold for every machine, with no role special cases or permutations; behaviour follows only from what the configuration declares (its components, listeners, logins, physical-access protection), the risk analysis and the hardware really present. | review: held by nothing yet |
| STD-UNI-05 | recorded | Every fact is written once and the rest derived: registries generated (module list), thresholds and retention written once with defaults from norms, hardware requirements in one place from which docs, installer, updates and `doctor` derive, counts never by hand. | review: until M3.60 |
| STD-UNI-06 | recorded | The repository is English throughout (identifiers, comments, docs, commits, CLI output, errors, test/file/directory names); other languages only in `po/<lang>.po` and translation fixtures, msgids English; code is ASCII. | review: held by language |
| STD-UNI-07 | recorded | One home per thing: everything is created and declared in exactly one block and only referenced elsewhere; a second declaration is refused; the same name in two stores is an error. | review: held by atomos-config coherence in part |
| STD-UNI-08 | recorded | Every normative rule in every rulebook has a stable identifier, never reused or renumbered (a withdrawn rule keeps its row); each rulebook extends CONTRIBUTING, never contradicts it, and lists its extensions `(extends §n)`. | review: held by api_standard, database_standards in part |
| STD-UNI-09 | recorded | The command line follows one written standard (`docs/cli/standard.md`: noun-verb grammar, closed verb list, common flags, exit-code table, global `--json`, one `--verbose`, one `--yes`), modelled on renowned projects, uncluttered, checked continuously; every irreversible act asks for the typed name of what is lost. | review: held by a test over every command in part |
| STD-UNI-10 | recorded | Options and combinations are reduced on purpose, for less attack surface and a smaller test matrix: fixed rules say where each service runs; there is exactly one machine type and one way to install it, with no network boot; the management services form one indivisible Management Plane on one chosen machine or one cluster, fixed in the configuration. | review: held by nothing yet |
| STD-UNI-11 | recorded | atomos takes the best possible solution, effort not being the main criterion: state of the art and best in class, researched against how other systems solve it, fit for enterprises to build on, one uniform concept on the facilities it already has instead of special solutions, following all applicable standards and established best practice rigorously. | review: held by nothing yet |
| STD-UNI-12 | recorded | All terminal output goes through atomos-output and all prompts through atomos-tui (terminal libraries nowhere else); atomos-output alone decides colour (clap without `color`); one `-v/--verbose` with no levels; one `--yes`. | review: held by one_way_of_speaking |
| STD-UNI-13 | recorded | Source form is uniform: derive order fixed; imports in three groups plus re-exports; crate root order (`//!`, unsafe attribute, `#![warn(missing_docs)]`); lint levels only in `[workspace.lints]`, every member inherits; member manifests in one section order with sorted keys, `publish` inherited. | review: held by derive_order, import_groups |
| STD-UNI-14 | recorded | A VM build produces one image every supported hypervisor can take, the one sparse raw image with no output format per hypervisor (VMware reads it through a flat-VMDK descriptor beside it). | review: held by construction |
| STD-UNI-15 | recorded | The configuration speaks of services, protocols and properties (DNS, DHCP), never of the programs behind them (dnsmasq), a program's name appearing only where a package is meant; it follows one written rulebook of uniform, recurring patterns and central rules. | review: held by schema_words in part |
| STD-RUST-01 | recorded | `unsafe` is forbidden in every crate root except owner-granted boundary crates (atomos-syscall, -syscall-process, -graphics, -textdomain, -multiprecision, -giac, `-sys`), each lifting the lint once in one `raw` module; every block has a `SAFETY:` comment citing the module's numbered preconditions, held by tests; one CI-held table with stable ids lists them; additions need the owner; each use is reviewed for whether it is still needed. | review: held by stage_unsafe in part |
| STD-RUST-02 | unconfirmed | atomos prefers Rust: upstream C is neither patched nor maintained as atomos's code; components are written or adopted in Rust where that is best on the merits (the desktop, the network manager replacing libnm, the RAW decoder ported wholly to Rust, the PDF engine, PPPoE, CAKE control), while established implementations of cryptographic protocols (wpa_supplicant, strongSwan) are reused and a battle-tested, rarely changing library (giac) is wrapped by a thin binding crate. | review: held by nothing yet |
| STD-RUST-03 | recorded | Code builds without a warning under clippy pedantic with all features and `-D warnings` (deprecation included) and is rustfmt-formatted; functions stay within clippy's `too_many_lines` (100); a lint is suppressed only by `#[expect(lint, reason)]`, `#[allow]` only for a configuration-dependent lint, with a reason. | review: held by clippy stage |
| STD-RUST-04 | recorded | Library errors are the crate's own `thiserror` types, one enum per module named `Error`; no `String`/`&str` error outside cli/tests and no `type Result` alias; `anyhow` only in atomos-cli; every reported error names its whole cause once through `atomos_error::said`. | review: held by string_errors, error_impls, error_names, error_causes ... |
| STD-RUST-05 | recorded | The toolchain is stable only: MSRV = current stable pinned concretely in rust-toolchain.toml; edition 2024; no beta/nightly, unstable feature or flag; fuzzing uses afl.rs (cargo-afl) plus proptest, not cargo-fuzz. | review: held by toolchain in part |
| STD-RUST-06 | recorded | No `unwrap`/`expect`/`panic!` outside tests, except a genuine programming error whose message names the assumption. | review: held by no_unwrap in part |
| STD-RUST-07 | recorded | Macros only for generated code and clear repetition, never a control-flow mini-language; no proc macros; adopted minijinja macros are listed debt; gtk-rs macros only from an allow-list. | review: held by macros |
| STD-RUST-08 | recorded | Code is synchronous with threads; async only in atomos-oci (private) and desktop crates on GLib's main context; no runtime crates; no async type crosses a crate boundary; HTTP is encapsulated; every wait is bounded. | review: held by no_async |
| STD-RUST-09 | recorded | No silent behaviour in code: when in doubt the program fails; a value nobody anticipated, an impossible or an overflowing one included, is an error carried up, never a silent default or a silently saturated value, and a module that cannot do what it was asked fails rather than doing something close. | review: held by nothing yet |
| STD-RUST-10 | recorded | FFI lives only in `-sys`/binding crates inside the unsafe boundary and links Debian's shared libraries through pkg-config, never bundled or vendored. | review: held by linked_from_debian + tests/linked.rs in 19 crates |
| STD-RUST-11 | recorded | Errors are told apart by their kind (a typed variant, `io::ErrorKind`, a code), never by their message text, which changes with language and version. | review: held by nothing yet |
| STD-RUST-12 | recorded | Struct fields are all public (a record) or all private (an invariant); no `#[non_exhaustive]`, no `#[macro_use]`; every `unreachable!` says why. | review: held by clippy partial_pub_fields in part |
| STD-HYG-01 | recorded | No duct tape, patchwork or hacks: no special cases, OS-specific workarounds, bent tools or patched upstream code; only officially supported, robust ways; a failure is made impossible by construction rather than tolerated or imitated; nothing half-finished ships. | review: held by review only |
| STD-HYG-02 | recorded | No needless complexity: no extra tool, oracle, layer or test dependency unless nothing simpler proves it, no invented steps; reimplement only for a bug, performance or security reason; everything is audited for something simpler, faster or with fewer dependencies, and the owner is told. | review: held by dependency_docs in part |
| STD-HYG-03 | recorded | Dead, obsolete and parallel code is removed in the block that obsoletes it; existing code is adapted at once when a decision changes, and code built on superseded decisions is fixed before new features; every round includes a cleanup. | review: held by cargo machete in part |
| STD-HYG-04 | recorded | There is no compatibility before 1.0: no migration, no versioning of schemas, languages or APIs, no former spelling read or translated, no repair of old state, nothing imported from v1; a key the language lacks is refused at its line; compatibility code is dead code. | review: held by atomos-config tests/spellings.rs |
| STD-HYG-05 | recorded | What is removed stays removed: removed components (Caddy, Podman, Quadlet, dnsmasq, apps module, restic, SPDX, native PG module, ...) never return in code or docs outside marked history, and each removal names its replacing decision. | review: held by stale_components |
| STD-HYG-06 | recorded | Every exception row (coverage, lint, rule, allow-list) is either a debt that names its last day, at most 92 days ahead, and the roadmap row whose work ends it, failing once the day has passed or that row is built, or a standing exception granted by the owner and citing his settled question; an exception list grows, or a debt's day moves later, only by his grant, so that no exception can be forgotten. | review: held by temporary_exceptions in part |
| STD-HYG-07 | recorded | Build output stays bounded: tests and caches leave no artefact in the source tree; a test's own temporary directory is removed whether the test passes or fails; the build directory target/ is kept from growing unchecked by a cleanup step or a limit. | review: held by the build sweeper in part |
| STD-HYG-08 | recorded | Every network atomos serves, switches or routes is IPv4 only, inside and outside, and the IPv6 code for them is removed as dead code; a machine that joins as a client a network atomos does not manage supports IPv6 fully, with privacy addresses, and its firewall covers IPv6 like IPv4. | review: held by nothing yet |
| STD-HYG-09 | recorded | Every hack, tool bent to fit or disharmony between components is reported to the owner at once, so that a proper solution is found. | review: held by coordination only |
| STD-HYG-10 | recorded | A CI check is added only where it brings direct value, such as security; no check merely proves a symptom absent or keeps it from creeping back, the wrong state being made impossible by construction and tests stating positively what a thing is; every check names the rules it holds and declares its class. | review: held by lane 31-ruleregistry |
| STD-HYG-11 | recorded | Every source file (Rust, scripts, hooks) carries its crate's SPDX licence header. | review: held by license_headers |
| STD-HYG-12 | recorded | An image neutralises, never deletes (package tooling aside); `path-exclude` only for decided paths with a reason; translations are kept. | review: held by construction, atomos_engine::tooling the only remover |
| STD-YAML-01 | recorded | The configuration language follows one written, fixed rulebook (docs/schema/rules.md): uniform rules and recurring patterns, deterministic, self-explanatory, little boilerplate; a new case extends the rulebook instead of getting a one-off answer, and fragmentation is guarded continuously. | review: until M3.54 |
| STD-YAML-02 | recorded | Every fact is written at least once and at most once. What follows from the project is derived and never written. A sole provider is used without being named; several need an explicit choice, and a missing one is an error that names the candidates, never a guess. Each relation is declared on one side only, and a derived value written by hand is refused. | review: until M3.54 |
| STD-YAML-03 | recorded | Absence means nothing, never something. Every real choice is written where it applies and only there, and `validate` refuses a missing one at once (`choice-not-written`) with the recommended line. The standard itself is not written, so projects rise with it, and is written only to weaken it. No silent default, no guess, no command-line flag for an opt-out; when in doubt, fail. | review: until M3.54 |
| STD-YAML-04 | recorded | Validation runs on two levels before any build work: first syntax (atomos's reader, typed values, an unknown key refused per block with the keys it takes), then the coherence of the whole project. Every error names the file, line and column, what was expected, what was found, and what to write. | review: held by closed key sets in the types, atomos-yaml positions ... in part |
| STD-YAML-05 | recorded | atomos reads YAML with its own bounded subset reader: no anchors, aliases, tags, document markers or folded text; one spelling per scalar kind; bounded size, depth and count (<=100,000 values); every refusal at a line and column. | review: until M3.103 |
| STD-YAML-06 | recorded | Values have one spelling per kind and name properties: `true`/`false` only; decimal numbers; named values instead of booleans mixed with strings; file modes as quoted octal strings; owners by name; sizes with a unit; one spelling for a vault reference. An ambiguous plain scalar (`yes`, `0644`, `1:30`) is refused with what to write. | review: held by the schema types for scalar forms |
| STD-YAML-07 | recorded | The language has no loops, conditions, inheritance or overrides: declare once, refer by name, derive. References are one-way and read-only. Templating in the YAML is `${name}` only, never Jinja (Jinja only in template files, fully supported). A templated value prints as one quoted scalar and never becomes structure (`raw` is abolished). | review: held by construction, the schema types, in part |
| STD-YAML-08 | recorded | Home zone: every thing is created in exactly one place, its own block, in the project file or the machine's file as P2 says, and is referenced elsewhere by name. A second creation (the same name in both vault halves, a network bound in both YAML and settings) is an error that names both lines. | review: held by the reference check in part |
| STD-YAML-09 | recorded | The configuration is semantic. It states facts and intents (protocols, services, standards, applications) and never programs, daemon options, mechanisms, atomos internals, ports, hardware or RAM figures. It names services, never ports, and the firewall is derived. Standard terms are reused as their standards name them (RFC, Kubernetes), so anyone who knows the standards can operate atomos. Kubernetes is written as intents, never as raw manifests. Every underlying mechanism can still be reached through a typed field. | review: held by check_schema_words in part |
| STD-YAML-10 | recorded | One thing has one spelling everywhere. One word per concept in keys and values (the glossary); keys are whole English `snake_case` words; a list block is a plural noun and a map block a singular one; a field sits on the noun it belongs to, with nesting only for ownership; a property shared by several blocks is spelled and typed alike in each. | review: held by check_schema_words in part |
| STD-YAML-11 | recorded | No compatibility before 1.0: no former spelling is read or translated, a renamed key is refused with its successor named, our files carry no format version, and v1 is never a measure. | review: held by the types, tests/spellings.rs, schema::removed |
| STD-YAML-12 | recorded | The surface is curated and complete. Only tested options and combinations are exposed. There is no free-form blob, passthrough, raw configuration or advanced section, and a missing field is a gap in the language to close. | review: held by closed key sets in the types in part |
| STD-YAML-13 | recorded | A JSON Schema of the configuration language, generated from the one schema registry, is published with every release so that editors and IDEs can complete the YAML. | review: until M3.2 |
| STD-YAML-14 | recorded | What must be agreed and cannot be derived is required and explicit (D4): a VLAN id per internal network (one native network per port, with the PPPoE-only exception), subdomains, two upstream resolvers, and the hardware a machine has (`drivers`). Hardware assignment and the host name never sit in the image's file; the installer or the settings set them. | review: held by the check, Settings::read_for, the class tests |
| STD-YAML-15 | recorded | atomos defines no kinds of machine and no image types: whether a machine is a server or a desktop is never asked, guessed or built on, and image and machine names are free text that is never read; behaviour derives from what the configuration contains and from hardware really present, one set of rules for every machine; firmware and drivers follow from the features configured, a selection narrowed by readable family names where wanted; the documentation presents features as a capability catalogue. | review: held by review only |
| STD-YAML-16 | recorded | General project metadata (the organisation, the project's name and the like) is mandatory in the YAML; contacts such as an emergency contact are optional. | review: held by check_field_kinds in part |
| STD-YAML-17 | recorded | Retention is set in the YAML, a backup's period by `keep` and the periods of logs and other kept data by the project's one `retention` block, and rotation and cleanup run on their own, with no human step, so that no backup disk ever fills. | review: held by check_expectation_coverage in part |
| STD-SEM-01 | recorded | The seven principles are the highest authority in any doubt: the YAML describes a state, not a procedure; modules are prefabricated building blocks; secure by default, and not switchable; modules compose into a flat, traceable plan; tests are inherited; `atomos build --test` is the verification loop; standard library first. Where the documents are silent, the order of precedence is the principles, the hardening maxim, the schema maxim (what is built is seen at a glance), then the simpler path, and the decision is recorded and logged as a question; the quality target is production readiness in an enterprise setting, and v1 is never the benchmark for scope or quality. | review: held by review only |
| STD-SEM-02 | recorded | Nothing happens in the shadow. atomos creates or decides nothing unasked (accounts, networks, directories, keys, files). Every derived value is printed among the build's decisions with what it came from. There is no silent fallback, drop or default. Statefulness and persistence are derived properties of the configuration, and are printed. | review: held by §6a mechanism in part |
| STD-SEM-03 | recorded | Coherence is searched systematically: every field and combination, per module and across the whole project. Contradictions and valid-but-unsafe combinations are flagged, each naming every line involved. The guards stay fixed and are checked across the project. | review: held by the coherence module in part |
| STD-SEM-04 | recorded | Findings have four kinds (decision 0154, which supersedes 0042's flags): refused, what cannot be, which stops always and is never acknowledged; held until acknowledged with a reason, every finding about the configuration's described state, security, reliability, correctness or anything unclear; operational, what an operation met, recorded, signed and shown, never acknowledged; information, a small listed class with no bearing on security, reliability or correctness; there is no recommendation tier that lets a finding pass. | review: held by the catalogue's kinds, warnings::held, check_warnings_catalogue in part |
| STD-SEM-05 | recorded | An acknowledgement answers only the described state, never a runtime event. It answers one finding (its identifier, plus a subject where there are several), is recorded in the project with its reason, and is repeated as a warning at every build. One that nothing raises is refused, and each file answers its own lines. Runtime events are recorded, signed and shown; four eyes run in the approval flow. | review: held by the coherence check of acknowledge, catalogue subjects, unraised ... |
| STD-SEM-06 | recorded | The risk analysis is proportionate and built on facts. It derives findings from the project (reach, traffic, data, users, sites, RPO/RTO, physical security) with researched thresholds that are adjusted in one place. One root cause gives one finding, with severity from impact x scale and no flood of warnings. It decides whether a finding exists, never whether a security finding holds. | review: until M5.16 |
| STD-SEM-07 | recorded | What follows from the infrastructure is derived, not asked: the backup strategy, thresholds that switch on at N servers, redundancy from the server count, statefulness from the presence of a pool. The person gets only the important levers. Where atomos cannot derive something, it reports an error or a recommendation, never a guess. | review: held by a check and derivation tests per module in part |
| STD-SEM-08 | recorded | The project describes only what atomos manages, and what atomos does not manage is runtime data: foreign devices (phones, tablets, printers) and their access (Wi-Fi access, WireGuard keys) are managed at run time, a device named in the YAML only where other configuration refers to it; policy is configuration and membership runtime data, so whatever changes what a class of device can do (networks, services, allowances, mDNS reflection) is a change to the project, rebuilt and retested. | review: held by review only |
| STD-SEM-09 | recorded | Best by default: every option is at its highest security, quality and performance by default. A harmful option is not offered, and a safety feature that is always on has no switch. Manual work is needed only for a special environment or to weaken a setting knowingly, and every weakening is a held finding. | review: until M3.56 |
| STD-SEM-10 | recorded | A field never promises what it does not deliver: every field's effect is checked on the built machine. | review: held by check_expectation_coverage in part |
| STD-SEM-11 | recorded | Everything is resolved once at the start, then only executed. Modules read only through `Sources`; nothing is looked up or run on the target. Variables are part of the cache keys, and the rendered configuration is what is checked and built. What can be computed is computed, never maintained: cache epochs come from the source, and registries are generated. | review: held by check_modules_resolve_nothing in part |
| STD-SEM-12 | recorded | A setup only grows, from smaller to larger (from the project's own device ledger to Identity, to a larger cluster), and never goes back where data or history would be lost; what may live in one of two places (the device directory in the project or in Identity) is never kept in both at once, and the move between them is possible. | review: held by nothing yet |
| STD-DESK-01 | recorded | Desktop baseline: GTK 4 and libadwaita only (no GTK 2 or 3) and Wayland only; atomos installs no X server, and Xorg cannot start. Nothing deprecated, no JavaScript or plugins, no changes to GTK. GNOME's look is taken 1:1, with its HIG plus atomos's rules; the newest GNOME is studied; Debian 13's library versions are the ceiling. | review: held by feature levels plus clippy -D warnings make a deprecated item an error in part |
| STD-DESK-02 | recorded | Every app is polished as one piece to GNOME's HIG and atomos's interaction patterns (R23): a Nautilus-like layout, the kit's standard group in the primary menu, tabs where sensible, one loading and progress pattern with combined progress and one operations indicator, uniform empty states, one motion standard, Help opening the local manual, About showing the version alone (no commit), no colour-scheme setting, and one way to write dates and ages. | review: held by check_desktop_conformance with conformance::violations |
| STD-DESK-03 | recorded | Behaviour shared by the whole desktop exists once, in the kit (loading states, long operations, the one inhibitor, empty states, motion), never as per-app code. No button label has an ellipsis. An empty state is an icon, "No X" and "Add X", made by one kit widget rather than checked by a lint. | review: held by check_kit_inhibitor in part |
| STD-DESK-04 | to be replaced: R4.2's GObject ViewModels and R4.3's GtkBuilder bindings, by the own interface library (D-20261226-1736) | Apps are MVVM: a toolkit-free model crate, a ViewModel with properties, declarative bindings, and commands as actions; a mirror function exists only where no binding can express it, with its reason; Relm4 is not used. | R4.1, R4.2, R4.3, R4.4, R4.5, R4.7 |
| STD-DESK-05 | recorded | Every desktop app is always fully translated, and a dropped language is named in the commit. | review: held by check_shipped_languages, check_dropped_languages, check_block_commits |
| STD-DESK-06 | recorded | The desktop is fluid and drawn on the GPU: every reference animation presents every frame at 60, 120 and 144 Hz with no dropped frame, within the frame-time budgets of apps and compositor, and each app keeps its start-time and memory budgets; the start flow from power-on through the greeter to the desktop and back is smooth and animated throughout, with no graphics glitch, no black screen, no wasted time and nothing initialised twice. | review: until M22.31 |
| STD-DESK-07 | recorded | One sound stack, PipeWire: `validate` refuses or warns about a second, and all capture goes through PipeWire with an indicator. | review: held by nothing yet |
| STD-DESK-08 | recorded | The command line speaks one way, through `atomos-output`: the route first (step N of M), one line per running step, a check mark on finished steps, the full terminal width with times right-aligned, the live detail on its own framed line, and no progress bar. There are no emoji; the check mark is the one symbol; colour is never the only carrier of meaning; clap runs without `color`. | review: held by check_one_way_of_speaking, check_one_colour_policy ... in part |
| STD-DESK-09 | recorded | A destructive device write names the disk (vendor, model, size, removable) and asks first; `--yes` serves scripts; without a terminal it is refused; privileges are checked before writing, so it never fails midway. Build and deploy are separate, and every command runs without a person. | review: held by review only |
| STD-DESK-10 | recorded | The configuration assistant's input, on the command line and in the TUI, is validated as it is entered by the same reader as `atomos validate`, guiding the user and offering selections. | review: held by review only |
| STD-DESK-11 | recorded | The manual loads nothing from other sites, adds as little as possible to mdBook's theme, meets WCAG 2.2 AA, lists the third-party notices, and keeps its sidebar shallow (at most 4 levels and 50 folded lines, with unique titles). | review: held by check_manual, check_manual_in_a_browser, check_links |
| STD-MOD-01 | recorded | Every atomos module is composed of the primitives, typed resources: file, directory, link, permissions, edits, unit, account, group, sysctl, kernel module, command-line parameter, tmpfiles entry, alternative, package, download. A module returns resources, the base modules realise them, and nothing outside them writes a file, writes a unit or runs a command. Footprints are derived, never written by hand. | review: held by the run loop's footprint check, the one-writer record ... in part |
| STD-MOD-02 | recorded | Every primitive declares its footprint (claims as namespaced keys, exclusive or contributed; what it reads; what it needs), its idempotence and its cache key, and brings its result check (expectations at the model, artefact and machine levels). | review: held by nothing yet |
| STD-MOD-03 | recorded | What two modules need is one base module (units, packages, system files...). Modules call modules through Rust interfaces, never by generating configuration source, and composers expand to typed steps. The standards live inside the shared module and are not parameters; there is no second implementation and no private helper. | review: held by check_no_configuration_from_code, check_shared_helpers ... in part |
| STD-MOD-04 | recorded | Every base module has two faces: a rich internal Rust interface (everything the thing can do, minus what the project decided) and a curated, small block for the user. The global standards are built in, and neither face can switch them off. | review: held by check_hardening in part |
| STD-MOD-05 | recorded | Modules are the one concept (roles are modules). Internal modules and external plugins are the same thing, under one API and SDK, separate from the engine. Dependencies on the same machine are pulled in and configured automatically at every depth, each shown with its reason. Across machines nothing is placed; an error or warning names the best-suited machine. Optional components are never preconditions, and nothing behaves differently because a Management Server exists. | review: until M3.60 |
| STD-MOD-06 | recorded | Every module meets the full contract: its schema part, golden cases, an oracle, claims each with a negative counterpart and a breaker, fault injections, a VM scenario, and a page with the nine sections. Every new module stands at the level of the existing ones. | review: held by check_module_golden_cases, check_module_contract, module pages ... in part |
| STD-MOD-07 | recorded | Debian's packages stay Debian's: no shipped file or unit is edited or deleted; behaviour changes only through drop-ins and our own configuration files; neutralise, never delete; Debian's kernel and modules stay untouched; a package that takes one of our files fails the build. | review: held by apt guarded/taken, audit no_unit_in_a_packaged_ones_place, the ... in part |
| STD-MOD-08 | recorded | The Debian or upstream standard way comes before our own (console-setup, systemd `.link`, NetworkManager, apt's caching, Caddy for ACME). The minimal Debian standard stays, with only additions. All network configuration goes through NetworkManager (no ifupdown, no hand-written interface files), and IPv6 is off. | review: held by review only |
| STD-MOD-09 | recorded | A feature is offered in every case where it makes sense and is never tied to a cluster, to another feature or to a kind of machine without reason; every feature works professionally on a single machine and in small environments. | review: held by review only |
| STD-MOD-10 | recorded | People's project tests run through the same runner as atomos's own. There is one test language in the YAML (`tests:` with declarative checks, scenarios and fixtures), run in VMs built from the project, with results as JUnit, TAP, and JSON with stable ids. The primitives' derived expectations give every project its basic tests for free. | review: held by the tests: block and testd claims in part |
| STD-MOD-11 | recorded | People customise freely, but every conflict between what they add and the atomos components actually in that image is detected per image. That covers packages and their versions, configuration and file edits, commands, units, accounts, ports, D-Bus names, sysctls, kernel modules and functional roles. Each conflict is one held finding per root cause, naming the objects and the ways to resolve it, and is answered by a signed acknowledgement or resolved. Unknown effects are reported as unknown. Touching a file atomos manages needs an explicit exception in the YAML, never a command-line flag. Every conflict kind has a test. | review: held by the one-writer record, apt guarded, replaces_atomos and the refusal ... in part |

## The rules of `CONTRIBUTING.md`

| Rule | Where | Held by |
| --- | --- | --- |
| C-RULES-2 | [Contributing to atomos](../CONTRIBUTING.md#contributing-to-atomos) | rule C-RULES-2 (P); test `a_finding_names_each_kind_of_check_where_it_is_defined` in `crates/atomos-conformance/src/registry/contract.rs`; test `a_function_of_a_target_that_runs_its_own_harness_is_a_test` in `crates/atomos-conformance/src/registry/holders.rs`; test `a_held_says_its_id_and_its_class` in `crates/atomos-conformance/src/registry/holders.rs`; test `a_run_covers_one_book_s_rules_from_its_first_to_its_last_and_a_wrong_one_none` in `crates/atomos-conformance/src/registry/contract.rs`; test `a_setting_holds_the_rules_its_reason_names_in_either_string` in `crates/atomos-conformance/src/registry/holders.rs`; test `a_test_a_proptest_block_declares_holds_what_it_verifies` in `crates/atomos-conformance/src/registry/holders.rs`; test `check_registry.rs` in `fuzz/targets/check_registry.rs`; test `the_jobs_declare_the_rules_they_hold` in `crates/atomos-ci/src/plan.rs` |
| C-RULES-3 | [Contributing to atomos](../CONTRIBUTING.md#contributing-to-atomos) | rule C-RULES-3 (B); test `check_registry.rs` in `fuzz/targets/check_registry.rs` |
| C-RULES-1 | [Contributing to atomos](../CONTRIBUTING.md#contributing-to-atomos) | rule C-RULES-1 (P); test `check_registry.rs` in `fuzz/targets/check_registry.rs` |
| C-RULES-4 | [Contributing to atomos](../CONTRIBUTING.md#contributing-to-atomos) | review: a contributor's conduct towards a rule is the prose of a review; no oracle |
| C-LANGUAGE-1 | [§1 Language](../CONTRIBUTING.md#1-language) | rule C-LANGUAGE-1 (P); in part -- review: the rule holds the letters and the encoding; that the words are English is the prose of a review |
| C-TOOLCHAIN-1 | [§2 Toolchain and edition](../CONTRIBUTING.md#2-toolchain-and-edition) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-TOOLCHAIN-2 | [§2 Toolchain and edition](../CONTRIBUTING.md#2-toolchain-and-edition) | review: no rule reads the members' edition |
| C-TOOLCHAIN-3 | [§2 Toolchain and edition](../CONTRIBUTING.md#2-toolchain-and-edition) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-TOOLCHAIN-4 | [§2 Toolchain and edition](../CONTRIBUTING.md#2-toolchain-and-edition) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-MACHINE-1 | [The build machine](../CONTRIBUTING.md#the-build-machine) | review: no check reads the tree for host names or machine sizes |
| C-MACHINE-2 | [The build machine](../CONTRIBUTING.md#the-build-machine) | `check_host_tools` of the shell (P); in part -- review: the check reads only the cargo programs the shell stages run; packages and programs a test or measurement needs are not held to a row |
| C-MACHINE-3 | [The build machine](../CONTRIBUTING.md#the-build-machine) | review: a gate host's setup (ci/host-setup.sh) makes it; no check reads a gate host |
| C-UNSAFE-1 | [§3 unsafe and the no-C policy](../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy) | rule C-UNSAFE-1 (S) |
| C-GENERATED-4 | [§3 unsafe and the no-C policy](../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-UNSAFE-2 | [§3 unsafe and the no-C policy](../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy) | rule C-UNSAFE-2 (T) |
| C-BINDING-1 | [A binding names what it binds](../CONTRIBUTING.md#a-binding-names-what-it-binds) | review: until M0.224 |
| C-PROCESS-4 | [C libraries may be linked. External commands may not be called.](../CONTRIBUTING.md#c-libraries-may-be-linked-external-commands-may-not-be-called) | `clippy.toml` (C); `deny.toml` (C) |
| C-LINKING-1 | [Linked dynamically, against Debian's](../CONTRIBUTING.md#linked-dynamically-against-debians) | `deny.toml` (C); test `it_links_debian_s_libraries_and_no_others` in `crates/atomos-cli/tests/linked.rs`; in part -- review: each program carries a linked.rs test of its own (28 today); a program without one is held by nothing |
| C-LINKING-2 | [Linked dynamically, against Debian's](../CONTRIBUTING.md#linked-dynamically-against-debians) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-LINKING-3 | [Linked dynamically, against Debian's](../CONTRIBUTING.md#linked-dynamically-against-debians) | test `it_links_debian_s_libraries_and_no_others` in `crates/atomos-cli/tests/linked.rs`; in part -- review: the loader each linked.rs test asserts is the GNU one; a program without such a test is held by nothing |
| C-LINKING-4 | [Linked dynamically, against Debian's](../CONTRIBUTING.md#linked-dynamically-against-debians) | review: until M24.18 |
| C-SANDBOX-1 | [What the ban is about, and the one module it does not reach](../CONTRIBUTING.md#what-the-ban-is-about-and-the-one-module-it-does-not-reach) | review: until M15.105; today the compile_fail doc tests of atomos_modulekit::sandbox::Grant hold it, which the trace does not read |
| C-CONFINEMENT-1 | [What the ban is about, and the one module it does not reach](../CONTRIBUTING.md#what-the-ban-is-about-and-the-one-module-it-does-not-reach) | `clippy.toml` (C) |
| C-CONFINEMENT-2 | [What the ban is about, and the one module it does not reach](../CONTRIBUTING.md#what-the-ban-is-about-and-the-one-module-it-does-not-reach) | test `a_helper_that_cannot_confine_itself_ends_and_never_works_unconfined` in `crates/atomos-confinement/tests/confinement.rs` |
| C-CONFINEMENT-3 | [What the ban is about, and the one module it does not reach](../CONTRIBUTING.md#what-the-ban-is-about-and-the-one-module-it-does-not-reach) | test `a_call_no_helper_may_make_is_refused_on_every_list_with_why` in `crates/atomos-confinement/src/system_calls.rs` |
| C-PROCESS-5 | [What the ban is about, and the one module it does not reach](../CONTRIBUTING.md#what-the-ban-is-about-and-the-one-module-it-does-not-reach) | review: until M3.201 |
| C-PROCESS-3 | [What the ban is about, and the one module it does not reach](../CONTRIBUTING.md#what-the-ban-is-about-and-the-one-module-it-does-not-reach) | rule C-PROCESS-3 (P) |
| C-PROCESS-2 | [What the ban is about, and the one module it does not reach](../CONTRIBUTING.md#what-the-ban-is-about-and-the-one-module-it-does-not-reach) | rule C-PROCESS-2 (S) |
| C-DEPS-3 | [§4 Dependencies](../CONTRIBUTING.md#4-dependencies) | review: judgement of a dependency's maintenance and use; no oracle |
| C-DEPS-4 | [§4 Dependencies](../CONTRIBUTING.md#4-dependencies) | review: judgement of design; no oracle |
| C-DEPS-1 | [§4 Dependencies](../CONTRIBUTING.md#4-dependencies) | rule C-DEPS-1 (P); in part -- review: the rule holds that the paragraph exists; its four parts are the prose of a review |
| C-DEPS-5 | [§4 Dependencies](../CONTRIBUTING.md#4-dependencies) | job at `crates/atomos-ci/src/plan.rs` (P); in part -- review: an ignore's comment is read by review; no crate holds an ignore today |
| C-DEPS-6 | [§4 Dependencies](../CONTRIBUTING.md#4-dependencies) | job at `crates/atomos-ci/src/plan.rs` (S) |
| C-DEPS-7 | [§4 Dependencies](../CONTRIBUTING.md#4-dependencies) | `deny.toml` (C) |
| C-FORMATS-1 | [One owner per data format (C-FORMATS-1, C-FORMATS-2)](../CONTRIBUTING.md#one-owner-per-data-format-c-formats-1-c-formats-2) | `deny.toml` (C); rule C-FORMATS-1 (C) |
| C-FORMATS-2 | [One owner per data format (C-FORMATS-1, C-FORMATS-2)](../CONTRIBUTING.md#one-owner-per-data-format-c-formats-1-c-formats-2) | rule C-FORMATS-2 (T) |
| C-FORMATS-3 | [One owner per data format (C-FORMATS-1, C-FORMATS-2)](../CONTRIBUTING.md#one-owner-per-data-format-c-formats-1-c-formats-2) | rule C-FORMATS-3 (P); test `a_first_line_by_a_numbered_placeholder_and_by_a_writer_is_found_by_its_use` in `crates/atomos-conformance/src/formats/versions.rs`; test `a_first_line_ends_before_its_end_and_what_pads_it` in `crates/atomos-conformance/src/formats/versions.rs`; test `a_magic_is_found_in_every_form_of_its_literal_exactly_where_it_ends_in_a_digit` in `crates/atomos-conformance/src/formats/versions.rs`; test `a_member_names_a_version_by_the_word_at_its_end` in `crates/atomos-conformance/src/formats/versions.rs`; test `constants_that_name_each_other_in_a_circle_hold_no_value` in `crates/atomos-conformance/src/formats/versions.rs`; test `each_breaker_is_found_where_and_as_it_breaks_the_rule` in `crates/atomos-conformance/src/formats/versions.rs`; test `each_form_of_a_first_line_the_rule_reads_is_told_apart` in `crates/atomos-conformance/src/formats/versions.rs`; test `each_form_of_a_member_the_rule_reads_is_told_apart` in `crates/atomos-conformance/src/formats/versions.rs`; test `what_it_finds_says_where_and_why` in `crates/atomos-conformance/src/formats/versions.rs` |
| C-CRYPTO-3 | [Cryptography: one library, the standard, never our own](../CONTRIBUTING.md#cryptography-one-library-the-standard-never-our-own) | `clippy.toml` (C); `deny.toml` (C); job at `crates/atomos-ci/src/plan.rs` (P); in part -- review: the job reads the Rust graphs; a program of the image beyond them (Chromium's BoringSSL, named) is held by review |
| C-CRYPTO-11 | [Cryptography: one library, the standard, never our own](../CONTRIBUTING.md#cryptography-one-library-the-standard-never-our-own) | review: judgement of design; no oracle |
| C-CRYPTO-5 | [Cryptography: one library, the standard, never our own](../CONTRIBUTING.md#cryptography-one-library-the-standard-never-our-own) | test `the_code_does_what_its_profile_says` in `crates/atomos-cryptography/tests/policy.rs`; in part -- review: the test holds the code to the decided profile; whether a strength is the strongest that works is the owner's decision |
| C-CRYPTO-6 | [Cryptography: one library, the standard, never our own](../CONTRIBUTING.md#cryptography-one-library-the-standard-never-our-own) | review: judgement of design; no oracle |
| C-CRYPTO-7 | [Cryptography: one library, the standard, never our own](../CONTRIBUTING.md#cryptography-one-library-the-standard-never-our-own) | test `every_script_offers_the_groups_every_client_of_atomos_s_offers` in `crates/atomos-config/src/expectations/asks.rs`; in part -- review: the servers' groups are held by their claims on a running machine, which name no id |
| C-CRYPTO-8 | [Cryptography: one library, the standard, never our own](../CONTRIBUTING.md#cryptography-one-library-the-standard-never-our-own) | review: until M4.14 |
| C-CRYPTO-9 | [The one cryptography crate](../CONTRIBUTING.md#the-one-cryptography-crate) | job at `crates/atomos-ci/src/plan.rs` (P); in part -- review: an algorithm named in a string or a configuration line, or assembled at run time, is unseen by the job (the standard's item 21) |
| C-CRYPTO-11 | [The one cryptography crate](../CONTRIBUTING.md#the-one-cryptography-crate) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-CRYPTO-1 | [The one cryptography crate](../CONTRIBUTING.md#the-one-cryptography-crate) | rule C-CRYPTO-1 (P); test `atomos_s_own_workspace_holds_the_binding_and_the_rule_judges_it` in `crates/atomos-conformance/src/cryptography/fences.rs` |
| C-CRYPTO-2 | [The one cryptography crate](../CONTRIBUTING.md#the-one-cryptography-crate) | rule C-CRYPTO-2 (S) |
| C-CRYPTO-10 | [Own Rust for control logic, established implementations for cryptographic protocols](../CONTRIBUTING.md#own-rust-for-control-logic-established-implementations-for-cryptographic-protocols) | review: judgement of design; no oracle |
| C-CRATES-1 | [§5 Workspace and dependency direction](../CONTRIBUTING.md#5-workspace-and-dependency-direction) | rule C-CRATES-1 (P); in part -- review: that no count of crates is written by hand is read by review (M0.111 removed the last) |
| C-WORKSPACE-1 | [§5 Workspace and dependency direction](../CONTRIBUTING.md#5-workspace-and-dependency-direction) | rule C-WORKSPACE-1 (P) |
| C-CRATES-4 | [§5 Workspace and dependency direction](../CONTRIBUTING.md#5-workspace-and-dependency-direction) | review: judgement of design; no oracle |
| C-CRATES-2 | [§5 Workspace and dependency direction](../CONTRIBUTING.md#5-workspace-and-dependency-direction) | `deny.toml` (C); rule C-CRATES-2 (P) |
| C-HYPERVISOR-1 | [§5 Workspace and dependency direction](../CONTRIBUTING.md#5-workspace-and-dependency-direction) | `check_one_hypervisor_command_line` of the shell (debt) |
| C-CRATES-5 | [§5 Workspace and dependency direction](../CONTRIBUTING.md#5-workspace-and-dependency-direction) | `check_revision_statement` of the shell (P); `check_version_identity` of the shell (P); `deny.toml` (C) |
| C-CRATES-6 | [§5 Workspace and dependency direction](../CONTRIBUTING.md#5-workspace-and-dependency-direction) | `check_epoch_unshipped` of the shell (debt) |
| C-VAULT-1 | [§5 Workspace and dependency direction](../CONTRIBUTING.md#5-workspace-and-dependency-direction) | review: each service's access to the vault is read by review; no check holds it |
| C-OPTIMISATION-1 | [Shipping](../CONTRIBUTING.md#shipping) | review: a setting's measurement is the prose of a review |
| C-PROCESSOR-1 | [Shipping](../CONTRIBUTING.md#shipping) | rule C-PROCESSOR-1 (P) |
| C-PROGRAMS-1 | [Shipping](../CONTRIBUTING.md#shipping) | test `the_table_is_what_the_workspace_s_manifests_declare` in `crates/atomos-programs/tests/table.rs` |
| C-PROGRAMS-2 | [Shipping](../CONTRIBUTING.md#shipping) | test `every_program_lives_in_its_role_s_directory_under_its_name` in `crates/atomos-programs/tests/table.rs` |
| C-BUILD-1 | [Shipping](../CONTRIBUTING.md#shipping) | test `two_machines_of_one_project_carry_one_build_of_everything_they_share` in `crates/atomos-cli/tests/qemu/carried.rs`; in part -- review: that no build instrumented for coverage, fuzzing, mutation or sanitizers is laid into a shipped image is read by review |
| C-BUILD-2 | [Shipping](../CONTRIBUTING.md#shipping) | review: until M15.111 |
| C-RELEASE-1 | [Shipping](../CONTRIBUTING.md#shipping) | review: ci/package-check.sh checks the package the release step makes, in stage 3 and outside the gates' checks; review of each release |
| C-MODULES-3 | [§5a Shared logic is a module, not a copy](../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy) | review: judgement of design; no oracle |
| C-MODULES-4 | [§5a Shared logic is a module, not a copy](../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy) | rule C-HARDENING-2 (C); in part -- review: the rule holds the unit writer alone; a second implementation of other shared work is read by review |
| C-MODULES-5 | [Modules call modules through Rust, never through YAML](../CONTRIBUTING.md#modules-call-modules-through-rust-never-through-yaml) | `check_no_configuration_from_code` of the shell (debt) |
| C-MODULES-6 | [The standards live inside the shared module](../CONTRIBUTING.md#the-standards-live-inside-the-shared-module) | rule C-HARDENING-3 (S); in part -- review: the rule holds the hardening; the other shared modules' standards are read by review |
| C-ARCHITECTURE-1 | [One way, no relocation](../CONTRIBUTING.md#one-way-no-relocation) | `check_one_power_writer` of the shell (debt) |
| C-ARCHITECTURE-2 | [One way, no relocation](../CONTRIBUTING.md#one-way-no-relocation) | review: judgement of design; no oracle |
| C-ARCHITECTURE-3 | [The architecture rules](../CONTRIBUTING.md#the-architecture-rules) | review: judgement of design; no oracle |
| C-ARCHITECTURE-4 | [The architecture rules](../CONTRIBUTING.md#the-architecture-rules) | review: judgement of design; no oracle |
| C-ARCHITECTURE-5 | [The architecture rules](../CONTRIBUTING.md#the-architecture-rules) | review: until M15.49 |
| C-MODULES-7 | [§5b Two levels: rich inside, curated outside](../CONTRIBUTING.md#5b-two-levels-rich-inside-curated-outside) | review: judgement of design; no oracle |
| C-HYGIENE-1 | [§5c Every round leaves less behind](../CONTRIBUTING.md#5c-every-round-leaves-less-behind) | job at `crates/atomos-ci/src/plan.rs` (P); in part -- review: unused dependencies alone are held; the rest is named in the round's plan and read by review |
| C-HYGIENE-2 | [§5c Every round leaves less behind](../CONTRIBUTING.md#5c-every-round-leaves-less-behind) | review: judgement of design; no oracle |
| C-CODE-45 | [§5d Code structure and conventions](../CONTRIBUTING.md#5d-code-structure-and-conventions) | review: judgement of design; no oracle |
| C-DEPS-2 | [The workspace](../CONTRIBUTING.md#the-workspace) | `deny.toml` (C); rule C-DEPS-2 (P) |
| C-MANIFEST-1 | [The workspace](../CONTRIBUTING.md#the-workspace) | rule C-MANIFEST-1 (P) |
| C-FORM-1 | [The workspace](../CONTRIBUTING.md#the-workspace) | rule C-FORM-1 (P) |
| C-CRATES-3 | [The workspace](../CONTRIBUTING.md#the-workspace) | rule C-CRATES-3 (P) |
| C-CRATES-7 | [The workspace](../CONTRIBUTING.md#the-workspace) | rule C-CRATES-2 (P); in part -- review: the direction table holds who may link each harness crate; that the dev-only ones stay under [dev-dependencies] is held for the two test kits, the rest by review |
| C-CRATES-8 | [A crate](../CONTRIBUTING.md#a-crate) | review: no check on this base refuses a src/bin/ or a crate README (the enforcement paragraph names one that is not found); main by its tree is M3.85 |
| C-RUSTDOC-1 | [A crate](../CONTRIBUTING.md#a-crate) | rule C-RUSTDOC-1 (P); in part -- review: the README half has no check (the enforcement names one not found); the SPDX line is C-LICENCE-2's |
| C-RUSTDOC-3 | [A crate](../CONTRIBUTING.md#a-crate) | review: until M0.224 |
| C-FORM-2 | [A crate](../CONTRIBUTING.md#a-crate) | rule C-FORM-2 (P) |
| C-DATA-1 | [A crate](../CONTRIBUTING.md#a-crate) | rule C-DATA-1 (P) |
| C-DATA-2 | [A crate](../CONTRIBUTING.md#a-crate) | review: until M0.224 |
| C-HELPERS-1 | [A crate](../CONTRIBUTING.md#a-crate) | rule C-HELPERS-1 (C) |
| C-EXAMPLES-1 | [A crate](../CONTRIBUTING.md#a-crate) | rule C-EXAMPLES-1 (T) |
| C-FILES-1 | [Modules and files](../CONTRIBUTING.md#modules-and-files) | `Cargo.toml` (C) |
| C-LENGTH-1 | [Modules and files](../CONTRIBUTING.md#modules-and-files) | rule C-LENGTH-1 (P) |
| C-SURFACE-1 | [Modules and files](../CONTRIBUTING.md#modules-and-files) | rule C-SURFACE-1 (P) |
| C-SURFACE-2 | [Modules and files](../CONTRIBUTING.md#modules-and-files) | `Cargo.toml` (C) |
| C-RUSTDOC-2 | [Modules and files](../CONTRIBUTING.md#modules-and-files) | rule C-RUSTDOC-2 (P) |
| C-NAMES-1 | [Names](../CONTRIBUTING.md#names) | rule C-NAMES-1 (P) |
| C-ERROR-2 | [Names](../CONTRIBUTING.md#names) | rule C-ERROR-2 (P) |
| C-ERROR-3 | [Names](../CONTRIBUTING.md#names) | rule C-ERROR-3 (P) |
| C-NAMES-2 | [Names](../CONTRIBUTING.md#names) | rule C-NAMES-2 (P) |
| C-REFUSALS-2 | [Names](../CONTRIBUTING.md#names) | test `the_reference_tool_s_rules` in `crates/atomos-wayland-scanner/tests/reader.rs`; in part -- review: until M22.74 for the Wayland scanner; until M0.2 for every other reader |
| C-NAMES-3 | [Names](../CONTRIBUTING.md#names) | rule C-NAMES-3 (P) |
| C-NAMES-4 | [Names](../CONTRIBUTING.md#names) | rule C-NAMES-4 (P) |
| C-TESTCODE-1 | [Names](../CONTRIBUTING.md#names) | rule C-TESTCODE-1 (P) |
| C-ERROR-4 | [Writing](../CONTRIBUTING.md#writing) | rule C-ERROR-4 (P) |
| C-ERROR-5 | [Writing](../CONTRIBUTING.md#writing) | rule C-ERROR-5 (P) |
| C-ERROR-1 | [Writing](../CONTRIBUTING.md#writing) | rule C-ERROR-1 (P) |
| C-LINTS-1 | [Writing](../CONTRIBUTING.md#writing) | rule C-LINTS-1 (P) |
| C-FORM-3 | [Writing](../CONTRIBUTING.md#writing) | rule C-FORM-3 (P) |
| C-FORM-4 | [Writing](../CONTRIBUTING.md#writing) | rule C-FORM-4 (P) |
| C-FORM-5 | [Writing](../CONTRIBUTING.md#writing) | rule C-FORM-5 (P) |
| C-HELPERS-2 | [Writing](../CONTRIBUTING.md#writing) | rule C-HELPERS-2 (C) |
| C-HELPERS-3 | [Writing](../CONTRIBUTING.md#writing) | rule C-HELPERS-3 (C); in part -- review: the rule holds hexadecimal and the mount table; other helpers written twice are review's |
| C-TESTCODE-2 | [Tests](../CONTRIBUTING.md#tests) | rule C-TESTCODE-2 (P) |
| C-TESTCODE-3 | [Tests](../CONTRIBUTING.md#tests) | rule C-TESTCODE-3 (P) |
| C-TESTCODE-7 | [Tests](../CONTRIBUTING.md#tests) | `clippy.toml` (C); rule C-TESTCODE-7 (P); in part -- review: the coverage stage's deep build directory (legacy check_sockets_out_of_reach) holds the socket half; the GIO trash directories by review |
| C-TESTCODE-8 | [Tests](../CONTRIBUTING.md#tests) | test `a_workspace_is_named_for_the_file_that_asks_for_it` in `crates/atomos-testkit/src/qemu/tests.rs`; in part -- review: whether a QEMU test makes its directory another way is beyond a reading of the source |
| C-TESTCODE-9 | [Tests](../CONTRIBUTING.md#tests) | rule C-DATA-1 (P); in part -- review: that no code but Mode::asked reads ATOMOS_BLESS is held by review |
| C-GOLDEN-1 | [Tests](../CONTRIBUTING.md#tests) | rule C-GOLDEN-1 (C) |
| C-TESTCODE-10 | [Tests](../CONTRIBUTING.md#tests) | review: judgement of a test's design; no oracle |
| C-TESTCODE-11 | [Tests](../CONTRIBUTING.md#tests) | review: which fixture is generated is beyond a reading of the tree |
| C-HELPERS-4 | [Tests](../CONTRIBUTING.md#tests) | rule C-HELPERS-4 (C) |
| C-YAML-1 | [Tests](../CONTRIBUTING.md#tests) | rule C-YAML-1 (P) |
| C-TESTCODE-4 | [Tests](../CONTRIBUTING.md#tests) | rule C-TESTCODE-4 (P) |
| C-TESTCODE-12 | [Tests](../CONTRIBUTING.md#tests) | rule C-TESTCODE-4 (P); in part -- review: which test needs something outside the machine is beyond a reading of the source |
| C-TESTCODE-13 | [Tests](../CONTRIBUTING.md#tests) | review: the gate's own namespace fails a test that reaches past the machine; the target's form is review's |
| C-TESTCODE-14 | [Tests](../CONTRIBUTING.md#tests) | `check_property_cases` of the shell (debt) |
| C-TESTCODE-6 | [Tests](../CONTRIBUTING.md#tests) | rule C-TESTCODE-6 (C) |
| C-WAITS-2 | [Tests](../CONTRIBUTING.md#tests) | `check_test_durations` of the shell (debt) |
| C-WAITS-3 | [Tests](../CONTRIBUTING.md#tests) | `check_bounded_programs` of the shell (debt); in part -- review: a path handed to a function and started there, and a Bound's use, are beyond the reading |
| C-TESTCODE-15 | [Tests](../CONTRIBUTING.md#tests) | `check_executables_written_apart` of the shell (debt) |
| C-TESTCODE-16 | [Tests](../CONTRIBUTING.md#tests) | `check_released_ports` of the shell (debt); in part -- review: that a server is started by listening::started is review's |
| C-SOCKETS-1 | [Tests](../CONTRIBUTING.md#tests) | `clippy.toml` (C) |
| C-SOCKETS-2 | [Tests](../CONTRIBUTING.md#tests) | `clippy.toml` (C); `deny.toml` (C) |
| C-ERROR-7 | [Tests](../CONTRIBUTING.md#tests) | rule C-ERROR-7 (P) |
| C-SOCKETS-3 | [Tests](../CONTRIBUTING.md#tests) | `check_sockets_out_of_reach` of the shell (P); test `a_socket_under_a_directory_deeper_than_an_address_is_bound_connected_and_sent_to` in `crates/atomos-qemu/src/directory.rs` |
| C-LISTING-1 | [Tests](../CONTRIBUTING.md#tests) | test `a_directory_is_walked_the_same_in_every_order_listed` in `crates/atomos-testd/src/answer/mod.rs`; test `a_listing_is_sorted_out_the_same_in_every_order` in `crates/atomos-removal/src/lib.rs`; test `a_listing_is_the_same_whatever_order_its_entries_were_made_in` in `crates/atomos-files-model/tests/listing.rs`; test `eviction_is_the_same_in_every_order_the_directory_lists` in `crates/atomos-forecasts/src/cache.rs`; test `the_choice_is_the_same_in_every_order` in `crates/atomos-settingsd/src/backlight.rs`; test `the_order_a_directory_lists_in_changes_no_machine` in `crates/atomos-power/tests/machine.rs`; test `the_order_supplies_are_listed_in_changes_nothing` in `crates/atomos-power/tests/supply.rs`; test `the_same_files_in_any_order_compile_to_the_same_table` in `crates/atomos-authority-model/tests/table.rs`; test `the_sources_and_their_faults_are_the_same_in_every_order_listed` in `crates/atomos-manual-build/src/manual/diagrams.rs`; test `what_a_directory_holds_already_is_named_the_same_in_every_order_listed` in `crates/atomos-cli/src/init.rs`; test `what_a_listing_gives_is_the_same_in_every_order` in `crates/atomos-desktop-testkit/src/translations/mod.rs`; test `whatever_order_the_files_are_in_they_are_read_back_in_k3s_s` in `crates/atomos-vault/tests/authority.rs`; in part -- review: whether the order of a listing reaches a result, and whether every such decision has its property test, is beyond a reading of the source; the prop_shuffle tests are listed in notes.md |
| C-LISTING-2 | [Tests](../CONTRIBUTING.md#tests) | test `a_removal_that_stops_part_of_the_way_leaves_the_directory_out_of_its_name` in `crates/atomos-removal/src/lib.rs` |
| C-LOCKS-1 | [Tests](../CONTRIBUTING.md#tests) | `clippy.toml` (C); in part -- review: what a test asserts after a close is review's |
| C-TESTCODE-17 | [Tests](../CONTRIBUTING.md#tests) | test `descendants_are_followed_down_by_each_process_s_parent` in `crates/atomos-testkit/src/processes.rs`; in part -- review: whether a test's reading of /proc finds a process by what it carries is beyond a reading of the source |
| C-WAITS-4 | [Tests](../CONTRIBUTING.md#tests) | `ci/flakes.py` of the shell (P); in part -- review: what a test depends on is beyond a reading of the source; the flakes stage varies it, review holds the rest |
| C-WAITS-1 | [Tests](../CONTRIBUTING.md#tests) | rule C-WAITS-1 (C) |
| C-WAITS-5 | [Tests](../CONTRIBUTING.md#tests) | `clippy.toml` (C) |
| C-TEST-44 | [Tests](../CONTRIBUTING.md#tests) | `clippy.toml` (C); rule C-TEST-44 (P); test `a_day_is_one_the_calendar_has` in `crates/atomos-conformance/src/pauses.rs`; test `a_file_is_a_test_s_by_its_crate_s_place` in `crates/atomos-conformance/src/pauses.rs`; test `an_id_is_its_form_alone` in `crates/atomos-conformance/src/roadmap.rs` |
| C-CODE-44 | [Tests](../CONTRIBUTING.md#tests) | `clippy.toml` (C); rule C-CODE-44 (P); test `a_day_is_one_the_calendar_has` in `crates/atomos-conformance/src/pauses.rs`; test `a_file_is_a_test_s_by_its_crate_s_place` in `crates/atomos-conformance/src/pauses.rs`; test `an_id_is_its_form_alone` in `crates/atomos-conformance/src/roadmap.rs` |
| C-BUDGET-1 | [Tests](../CONTRIBUTING.md#tests) | review: whether a bound in a test is a budget is beyond a reading of the source |
| C-BUDGET-2 | [Tests](../CONTRIBUTING.md#tests) | review: judgement of a test's design; no oracle |
| C-MACROS-1 | [Tests](../CONTRIBUTING.md#tests) | rule C-MACROS-1 (P) |
| C-SECRET-4 | [Tests](../CONTRIBUTING.md#tests) | `deny.toml` (C) |
| C-SECRET-1 | [Tests](../CONTRIBUTING.md#tests) | rule C-SECRET-1 (S) |
| C-MOTION-1 | [Tests](../CONTRIBUTING.md#tests) | rule C-MOTION-1 (C) |
| C-TESTCODE-18 | [Tests](../CONTRIBUTING.md#tests) | review: until M0.224 |
| C-REPLACEMENT-1 | [Tests](../CONTRIBUTING.md#tests) | `clippy.toml` (C) |
| C-REPLACEMENT-2 | [Tests](../CONTRIBUTING.md#tests) | `clippy.toml` (C) |
| C-REPLACEMENT-3 | [Tests](../CONTRIBUTING.md#tests) | job at `crates/atomos-ci/src/plan.rs` (P); in part -- review: the graph holds tempfile out of shipped programs (REQ-DEP-11); that a program's directory is TemporaryDirectory is review's |
| C-ADOPTED-1 | [Another's code](../CONTRIBUTING.md#anothers-code) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-ADOPTED-2 | [Another's code](../CONTRIBUTING.md#anothers-code) | `check_adopted_advisories` of the shell (S); in part -- review: held to every rule by every check of this document; the markers' form waits for check_attribution (M3.88) |
| C-ORIGIN-1 | [Another's code](../CONTRIBUTING.md#anothers-code) | rule C-ORIGIN-1 (P) |
| C-REFUSALS-3 | [Another's code](../CONTRIBUTING.md#anothers-code) | test `the_reference_tool_s_rules` in `crates/atomos-wayland-scanner/tests/reader.rs`; in part -- review: the Wayland scanner's reader is the first; every other such reader until M22.74 and M0.2 |
| C-ADOPTED-3 | [Another's code](../CONTRIBUTING.md#anothers-code) | review: held by every check of this document and by review (decision 0279 section 7) |
| C-ADOPTED-4 | [Another's code](../CONTRIBUTING.md#anothers-code) | review: judgement of design; no oracle |
| C-ADOPTED-5 | [Another's code](../CONTRIBUTING.md#anothers-code) | review: judgement of design; no oracle |
| C-ADOPTED-6 | [Another's code](../CONTRIBUTING.md#anothers-code) | review: until M3.88 |
| C-ADOPTED-7 | [Another's code](../CONTRIBUTING.md#anothers-code) | review: until 06-waylandspec (wlcs) and 01-wlbackend (libwayland's tests); no roadmap row named |
| C-ADOPTED-8 | [Another's code](../CONTRIBUTING.md#anothers-code) | review: until M3.88 |
| C-TESTCODE-5 | [Another's code](../CONTRIBUTING.md#anothers-code) | rule C-TESTCODE-5 (P) |
| C-ERROR-9 | [§6 Error handling](../CONTRIBUTING.md#6-error-handling) | `deny.toml` (C) |
| C-PANIC-1 | [§6 Error handling](../CONTRIBUTING.md#6-error-handling) | rule C-PANIC-1 (C) |
| C-PANIC-2 | [§6 Error handling](../CONTRIBUTING.md#6-error-handling) | rule C-FORM-5 (P); in part -- review: whether a failure is a programming error is judgement; C-FORM-5 holds only an unreachable! without its message |
| C-ERROR-6 | [§6 Error handling](../CONTRIBUTING.md#6-error-handling) | rule C-ERROR-6 (P) |
| C-ERROR-8 | [§6 Error handling](../CONTRIBUTING.md#6-error-handling) | rule C-ERROR-8 (S) |
| C-ERROR-10 | [Error messages are a product feature](../CONTRIBUTING.md#error-messages-are-a-product-feature) | review: the prose of a review: what a message must name is beyond a reading of the source |
| C-ERROR-11 | [Error messages are a product feature](../CONTRIBUTING.md#error-messages-are-a-product-feature) | review: validation tests assert the rendered place where they exist; that every layer keeps it is review's |
| C-ERROR-12 | [Error messages are a product feature](../CONTRIBUTING.md#error-messages-are-a-product-feature) | review: judgement of design; no oracle |
| C-ERROR-15 | [Error messages are a product feature](../CONTRIBUTING.md#error-messages-are-a-product-feature) | review: a remedy's sense is judgement: the catalogue's entries hold what to do for warnings and refused findings, and other errors are read in review until they have identifiers |
| C-ERROR-13 | [Error messages are a product feature](../CONTRIBUTING.md#error-messages-are-a-product-feature) | review: whether a message quotes surrounding text is beyond a reading of the source |
| C-REFUSALS-1 | [Error messages are a product feature](../CONTRIBUTING.md#error-messages-are-a-product-feature) | rule C-REFUSALS-1 (P) |
| C-ERROR-16 | [Error messages are a product feature](../CONTRIBUTING.md#error-messages-are-a-product-feature) | review: the book names no check: each such program's own tests run it against a peer's faults, and name no rule yet |
| C-ERROR-14 | [Error messages are a product feature](../CONTRIBUTING.md#error-messages-are-a-product-feature) | review: whether a message depends on the profile is beyond a reading of the source |
| C-SILENCE-1 | [§6a No silent behaviour](../CONTRIBUTING.md#6a-no-silent-behaviour) | review: the contract stage fails a skip under --strict; the rest is the habit of review |
| C-SILENCE-2 | [A decision the build derives is a decision it says out loud](../CONTRIBUTING.md#a-decision-the-build-derives-is-a-decision-it-says-out-loud) | review: a construction (atomos_config::decisions, the one function both commands print from); a derivation made elsewhere is beyond a reading |
| C-SILENCE-3 | [Nothing is made in the shadow](../CONTRIBUTING.md#nothing-is-made-in-the-shadow) | test `an_account_or_a_group_nobody_declared_is_refused_by_its_name` in `crates/atomos-engine/tests/derived.rs`; in part -- review: accounts and groups are held by atomos_engine::derived; files until M15.67; the rest by review |
| C-COMPOSITION-1 | [Nothing is made in the shadow](../CONTRIBUTING.md#nothing-is-made-in-the-shadow) | test `a_composition_that_breaks_the_vocabulary_is_refused_naming_what` in `crates/atomos-composition/src/record.rs`; test `every_refusal_names_the_rule_it_holds_and_its_class` in `crates/atomos-composition/src/record.rs` |
| C-COMPOSITION-2 | [Nothing is made in the shadow](../CONTRIBUTING.md#nothing-is-made-in-the-shadow) | review: until M15.67, the composition record's checks |
| C-COMPOSITION-3 | [Nothing is made in the shadow](../CONTRIBUTING.md#nothing-is-made-in-the-shadow) | review: until M15.67, the composition record's checks |
| C-COMPOSITION-4 | [Nothing is made in the shadow](../CONTRIBUTING.md#nothing-is-made-in-the-shadow) | review: until M15.67, the composition record's checks |
| C-COMPOSITION-5 | [Nothing is made in the shadow](../CONTRIBUTING.md#nothing-is-made-in-the-shadow) | review: until M15.67, the composition record's checks |
| C-COMPOSITION-6 | [Nothing is made in the shadow](../CONTRIBUTING.md#nothing-is-made-in-the-shadow) | review: until M15.67, the composition record's checks |
| C-COMPOSITION-7 | [Nothing is made in the shadow](../CONTRIBUTING.md#nothing-is-made-in-the-shadow) | test `a_composition_that_breaks_the_vocabulary_is_refused_naming_what` in `crates/atomos-composition/src/record.rs`; test `claims_writers_groups_and_attributes_are_tied_by_construction` in `crates/atomos-composition/src/record.rs`; test `every_reason_handed_over_is_held_to_the_grammar_whatever_its_order` in `crates/atomos-composition/src/record.rs`; test `every_refusal_names_the_rule_it_holds_and_its_class` in `crates/atomos-composition/src/record.rs` |
| C-COMPOSITION-8 | [Nothing is made in the shadow](../CONTRIBUTING.md#nothing-is-made-in-the-shadow) | test `a_composition_that_breaks_the_vocabulary_is_refused_naming_what` in `crates/atomos-composition/src/record.rs`; test `a_resource_for_an_account_or_group_debian_makes_is_refused` in `crates/atomos-composition/tests/accounts.rs`; test `claims_writers_groups_and_attributes_are_tied_by_construction` in `crates/atomos-composition/src/record.rs`; test `every_refusal_names_the_rule_it_holds_and_its_class` in `crates/atomos-composition/src/record.rs` |
| C-COMPOSITION-9 | [Nothing is made in the shadow](../CONTRIBUTING.md#nothing-is-made-in-the-shadow) | test `a_resource_that_owns_a_file_cannot_also_be_its_writer` in `crates/atomos-composition/src/record.rs`; test `a_writer_must_claim_the_path_it_writes` in `crates/atomos-composition/src/record.rs`; test `an_attribute_out_of_place_is_refused` in `crates/atomos-composition/src/record.rs`; test `claims_writers_groups_and_attributes_are_tied_by_construction` in `crates/atomos-composition/src/record.rs`; test `every_refusal_names_the_rule_it_holds_and_its_class` in `crates/atomos-composition/src/record.rs` |
| C-COMPOSITION-10 | [Nothing is made in the shadow](../CONTRIBUTING.md#nothing-is-made-in-the-shadow) | test `a_node_whose_text_is_not_its_own_is_refused` in `crates/atomos-composition/src/record.rs`; test `every_refusal_names_the_rule_it_holds_and_its_class` in `crates/atomos-composition/src/record.rs` |
| C-COMPOSITION-11 | [Nothing is made in the shadow](../CONTRIBUTING.md#nothing-is-made-in-the-shadow) | test `a_membership_nobody_declared_and_a_declared_one_missing_are_each_refused` in `crates/atomos-engine/tests/derived.rs`; test `an_account_a_package_installed_makes_and_a_declared_one_are_each_missed_by_name` in `crates/atomos-engine/tests/derived.rs`; test `an_account_or_a_group_nobody_declared_is_refused_by_its_name` in `crates/atomos-engine/tests/derived.rs` |
| C-WARNINGS-1 | [Every warning has an identifier](../CONTRIBUTING.md#every-warning-has-an-identifier) | `clippy.toml` (C); rule C-WARNINGS-1 (P) |
| C-WARNINGS-4 | [Every warning has an identifier](../CONTRIBUTING.md#every-warning-has-an-identifier) | review: the four kinds are atomos-catalogue's enumeration; the test holds their labels, the absence of a tier is the type's |
| C-WARNINGS-5 | [Every warning has an identifier](../CONTRIBUTING.md#every-warning-has-an-identifier) | test `a_held_entry_is_known_before_any_operation_and_an_operation_s_is_never_held` in `crates/atomos-config/tests/warnings.rs`; in part -- review: that each new finding is raised held is review's |
| C-WARNINGS-3 | [Every warning has an identifier](../CONTRIBUTING.md#every-warning-has-an-identifier) | rule C-WARNINGS-3 (P) |
| C-WARNINGS-2 | [Every warning has an identifier](../CONTRIBUTING.md#every-warning-has-an-identifier) | rule C-WARNINGS-2 (P) |
| C-REGISTER-1 | [A register is one construction](../CONTRIBUTING.md#a-register-is-one-construction) | review: each register is built so by its own block (05-keykinds, 01-tpmnv); that an enum or table is the register, its page generated and its property test both ways, is a review of the block's design, the warnings' catalogue the model |
| C-OUTPUT-1 | [One way of showing progress, everywhere](../CONTRIBUTING.md#one-way-of-showing-progress-everywhere) | `Cargo.toml` (C); `clippy.toml` (C) |
| C-OUTPUT-2 | [One way of showing progress, everywhere](../CONTRIBUTING.md#one-way-of-showing-progress-everywhere) | test `the_route_is_said_with_its_length_and_every_step_numbered_from_one` in `crates/atomos-output/src/lib.rs` |
| C-OUTPUT-3 | [One way of showing progress, everywhere](../CONTRIBUTING.md#one-way-of-showing-progress-everywhere) | review: no test holds that a running step is one line with its activity indicator on it: atomos-output's tests hold the plan's header and the steps' count, not the live line; review of a change to the progress display |
| C-OUTPUT-4 | [One way of showing progress, everywhere](../CONTRIBUTING.md#one-way-of-showing-progress-everywhere) | test `a_step_that_fails_on_a_planned_route_says_so_in_its_place` in `crates/atomos-output/src/lib.rs`; in part -- review: that a failed step stops the run is review's |
| C-OUTPUT-5 | [One way of showing progress, everywhere](../CONTRIBUTING.md#one-way-of-showing-progress-everywhere) | review: the prose of a review: a step's wording is beyond a reading of the source |
| C-OUTPUT-6 | [One way of showing progress, everywhere](../CONTRIBUTING.md#one-way-of-showing-progress-everywhere) | test `the_summary_is_framed_as_wide_as_a_line_and_its_columns_line_up` in `crates/atomos-output/src/lib.rs` |
| C-OUTPUT-7 | [One way of showing progress, everywhere](../CONTRIBUTING.md#one-way-of-showing-progress-everywhere) | job at `crates/atomos-ci/src/plan.rs` (C); in part -- review: ci/deny-shipped.toml holds clap's colour out; no emoji and colour as the only carrier by review |
| C-OUTPUT-8 | [Another's text is shown escaped, and measured by one table](../CONTRIBUTING.md#anothers-text-is-shown-escaped-and-measured-by-one-table) | test `a_relayed_program_s_lines_are_said_as_written_with_what_moves_the_cursor_shown` in `crates/atomos-output/src/lib.rs`; test `a_sandboxed_program_s_sequences_are_shown_and_the_display_s_own_colour_drawn` in `crates/atomos-output/src/lib.rs` |
| C-UNICODE-1 | [Another's text is shown escaped, and measured by one table](../CONTRIBUTING.md#anothers-text-is-shown-escaped-and-measured-by-one-table) | rule C-UNICODE-1 (P) |
| C-COMMAND-1 | [One switch for detail](../CONTRIBUTING.md#one-switch-for-detail) | test `every_command_takes_one_switch_for_detail_and_one_for_nobody_there` in `crates/atomos-cli/tests/says.rs` |
| C-COMMAND-2 | [One terminal interface](../CONTRIBUTING.md#one-terminal-interface) | `deny.toml` (C) |
| C-COMMAND-3 | [Every command runs without a person](../CONTRIBUTING.md#every-command-runs-without-a-person) | test `every_command_runs_to_its_end_without_a_person` in `crates/atomos-cli/tests/says.rs` |
| C-COMMAND-4 | [One written standard for the command line](../CONTRIBUTING.md#one-written-standard-for-the-command-line) | review: a CLI rule without a check binds review through the standard's checklist |
| C-COMMAND-5 | [One written standard for the command line](../CONTRIBUTING.md#one-written-standard-for-the-command-line) | test `letters_cluster_and_take_their_arguments_as_getopt_reads_them` in `crates/atomos-arguments/src/scan.rs`; in part -- review: until M3.85 (every program on atomos-arguments) |
| C-INVENTORY-1 | [§7 Tests](../CONTRIBUTING.md#7-tests) | rule C-INVENTORY-1 (T) |
| C-TEST-45 | [§7 Tests](../CONTRIBUTING.md#7-tests) | review: the landing is QA's (qa-land.sh), outside the repository's checks |
| C-TEST-46 | [The level hierarchy](../CONTRIBUTING.md#the-level-hierarchy) | review: whether a test's oracle is independent of the code is review's (7a rule 16) |
| C-TEST-47 | [The level hierarchy](../CONTRIBUTING.md#the-level-hierarchy) | review: which module exposes what is beyond a reading of the source; the effect stage runs the L3 and L4 tests |
| C-ORACLE-1 | [Generated configuration is validated by the tool that reads it](../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it) | review: whether a file is in another's grammar, and asked, is beyond a reading of the source |
| C-ORACLE-2 | [Generated configuration is validated by the tool that reads it](../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it) | review: the skips' list and the mechanism stage's layout hold it in part; review holds the rest |
| C-ORACLES-1 | [Generated configuration is validated by the tool that reads it](../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it) | rule C-ORACLES-1 (P) |
| C-ORACLES-2 | [Generated configuration is validated by the tool that reads it](../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it) | rule C-ORACLES-2 (P) |
| C-ORACLE-3 | [Generated configuration is validated by the tool that reads it](../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it) | review: whether an oracle's daemon is started confined is beyond a reading of the source |
| C-ORACLE-4 | [Generated configuration is validated by the tool that reads it](../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it) | rule C-HELPERS-5 (C); in part -- review: a name held in a constant first, and a walk of the machine's tree, are review's |
| C-HELPERS-5 | [Generated configuration is validated by the tool that reads it](../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it) | rule C-HELPERS-5 (C) |
| C-INSTALLER-1 | [What the installer binds, it proves](../CONTRIBUTING.md#what-the-installer-binds-it-proves) | review: the installer's acceptance test drives the confirmations; that every binding has one is review's |
| C-GENERATED-1 | [Generated files: checked in, marked, and regenerated by one command](../CONTRIBUTING.md#generated-files-checked-in-marked-and-regenerated-by-one-command) | rule C-GENERATED-1 (P); test `every_release_a_source_names_is_named_by_its_table_as_a_word` in `crates/atomos-conformance/src/generated.rs` |
| C-TEST-48 | [Further obligations](../CONTRIBUTING.md#further-obligations) | review: whether a module's switches are combined pairwise is beyond a reading of the source |
| C-TEST-49 | [Further obligations](../CONTRIBUTING.md#further-obligations) | review: until M0.131 (a technique a requirement demands, held by the trace) |
| C-TEST-50 | [Further obligations](../CONTRIBUTING.md#further-obligations) | review: the catalogue's completeness is review's |
| C-TEST-51 | [Further obligations](../CONTRIBUTING.md#further-obligations) | review: the prose of a review: which scenarios exist is beyond a reading of the source |
| C-TEST-52 | [Further obligations](../CONTRIBUTING.md#further-obligations) | review: until M22.348, M22.349, M22.350 and M22.351 (and 01-pdfcorpus, 02-mediacorpus); a reader without its corpus is a debt row |
| C-ACCURACY-1 | [The accuracy statement](../CONTRIBUTING.md#the-accuracy-statement) | rule C-ACCURACY-1 (P) |
| C-ACCURACY-2 | [The accuracy statement](../CONTRIBUTING.md#the-accuracy-statement) | rule C-ACCURACY-1 (P); in part -- review: the rule reads one tree; never added back needs the merge base |
| C-TEST-53 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: until M0.118 (the tests that still claim the real world through a user network) |
| C-SIMULATOR-1 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: judgement of design; no oracle |
| C-SIMULATOR-2 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: judgement of design; no oracle |
| C-SIMULATOR-3 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: judgement of design; no oracle |
| C-FUZZ-4 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: C-NAMES-2 holds that a read_* target calls a read; every read named by a target or a row waits for M3.89 |
| C-FUZZ-2 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | job at `crates/atomos-ci/src/replay.rs` (T); test `each_finding_names_its_rule_and_the_job_holds_both` in `crates/atomos-ci/src/replay.rs` |
| C-FUZZ-11 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | job at `crates/atomos-ci/src/replay.rs` (P); test `each_finding_names_its_rule_and_the_job_holds_both` in `crates/atomos-ci/src/replay.rs` |
| C-FUZZ-5 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | `ci/fuzz-seeds.py` of the shell (B) |
| C-FUZZ-6 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: no check refuses another fuzzing tool |
| C-PARSER-1 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: whether a reader recurses is beyond a reading of the source |
| C-FUZZ-7 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: which crate keeps such state is beyond a reading of the source |
| C-FUZZ-8 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: until 00-gptbound for the partition table and the ESP; until M0.224 for every target (M0.226 the PNG targets) |
| C-CHECKSUMS-1 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | rule C-CHECKSUMS-1 (T) |
| C-FUZZ-1 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | `clippy.toml` (C); test `a_fuzz_target_whose_main_is_not_one_call_of_the_harness_is_found` in `crates/atomos-conformance/src/owners/mod.rs`; test `a_recursion_within_the_lowered_limit_passes_and_one_beyond_it_ends_the_program` in `crates/atomos-syscall/tests/stack.rs` |
| C-DEPTH-1 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | test `a_chain_of_soft_dependencies_is_walked_without_the_thread_s_stack` in `crates/atomos-kernel-modules/src/tree.rs`; test `a_statement_is_held_as_deep_as_the_bound_and_no_deeper` in `crates/atomos-pgwire/src/classifier.rs`; test `parentheses_nest_as_deep_as_the_bound_and_no_deeper` in `crates/atomos-ci/src/deps/licences.rs` |
| C-SIMULATION-1 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: which logic is distributed is beyond a reading of the source |
| C-FUZZ-9 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: judgement of design; no oracle |
| C-COVERAGE-1 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | `check_machine_tests` of the shell (T); `check_property_names` of the shell (T); `ci/coverage.py` of the shell (P); `deny.toml` (C) |
| C-TEMPORARY-1 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | rule C-TEMPORARY-1 (P) |
| C-GENERATED-2 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | `deny.toml` (C); rule C-GENERATED-2 (P) |
| C-COVERAGE-2 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: judgement of design; no oracle |
| C-MUTATION-1 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | review: until M0.133 (the mutation thresholds); the router's runs are no gate |
| C-INVENTORY-2 | [A fully testable build, and the simulators that make it one](../CONTRIBUTING.md#a-fully-testable-build-and-the-simulators-that-make-it-one) | rule C-INVENTORY-2 (P) |
| C-TEST-54 | [A test never reaches the services of the machine it runs on](../CONTRIBUTING.md#a-test-never-reaches-the-services-of-the-machine-it-runs-on) | `clippy.toml` (C); in part -- review: the driver's closed buses refuse most ways; a set-user-ID program and a root tool are review's until M0.74 |
| C-TEST-55 | [A test never reaches the services of the machine it runs on](../CONTRIBUTING.md#a-test-never-reaches-the-services-of-the-machine-it-runs-on) | review: whether a test reaches a bus of the machine's in its own process is review's (M0.103) |
| C-TEST-56 | [A test never reaches the services of the machine it runs on](../CONTRIBUTING.md#a-test-never-reaches-the-services-of-the-machine-it-runs-on) | review: until M0.248 (the older stand-ins moved) |
| C-TEST-57 | [A test never reaches the services of the machine it runs on](../CONTRIBUTING.md#a-test-never-reaches-the-services-of-the-machine-it-runs-on) | `clippy.toml` (C) |
| C-TEST-58 | [Unit test your operating system](../CONTRIBUTING.md#unit-test-your-operating-system) | review: judgement of design; no oracle |
| C-TEST-59 | [Unit test your operating system](../CONTRIBUTING.md#unit-test-your-operating-system) | review: judgement of design; no oracle |
| C-TEST-60 | [Unit test your operating system](../CONTRIBUTING.md#unit-test-your-operating-system) | test `every_claim_of_every_module_is_broken_by_its_kind_by_its_module_or_says_why_not` in `crates/atomos-config/tests/breakers.rs` |
| C-TEST-61 | [Unit test your operating system](../CONTRIBUTING.md#unit-test-your-operating-system) | review: which places are kept is beyond a reading of the source |
| C-TEST-62 | [Unit test your operating system](../CONTRIBUTING.md#unit-test-your-operating-system) | test `every_module_has_its_row_and_every_test_a_row_names_is_there` in `crates/atomos-modules/tests/contract.rs`; in part -- review: the contract test holds each module's fault injections; every I/O path is review's until M0.131 |
| C-TEST-63 | [Unit test your operating system](../CONTRIBUTING.md#unit-test-your-operating-system) | rule C-MODULES-2 (T); in part -- review: C-MODULES-2 holds every module's golden cases; other generated artefacts by review |
| C-TEST-64 | [Unit test your operating system](../CONTRIBUTING.md#unit-test-your-operating-system) | review: until M0.137 and M0.142 (the judge of times) |
| C-TEST-65 | [Unit test your operating system](../CONTRIBUTING.md#unit-test-your-operating-system) | review: the prose of a review: which artefacts a build makes is beyond a reading of the source |
| C-TEST-66 | [Unit test your operating system](../CONTRIBUTING.md#unit-test-your-operating-system) | review: until M0.131 (a requirement in force that no test verifies) |
| C-TEST-67 | [Unit test your operating system](../CONTRIBUTING.md#unit-test-your-operating-system) | review: judgement of design; no oracle |
| C-TEST-68 | [Unit test your operating system](../CONTRIBUTING.md#unit-test-your-operating-system) | review: judgement of design; no oracle |
| C-MODULES-1 | [The module contract](../CONTRIBUTING.md#the-module-contract) | rule C-MODULES-1 (P); in part -- review: the contract test crates/atomos-modules/tests/contract.rs::every_module_has_its_row_and_every_test_a_row_names_is_there holds the rows |
| C-MODULES-2 | [The module contract](../CONTRIBUTING.md#the-module-contract) | rule C-MODULES-2 (T) |
| C-EXPECTATIONS-1 | [Expectations derived from the configuration](../CONTRIBUTING.md#expectations-derived-from-the-configuration) | review: whether each expectation has its negative is beyond a reading of the source |
| C-EXPECTATIONS-2 | [Expectations derived from the configuration](../CONTRIBUTING.md#expectations-derived-from-the-configuration) | test `every_field_is_claimed_by_an_expectation_or_listed_as_unassertable` in `crates/atomos-config/tests/schema_fields.rs` |
| C-EXPECTATIONS-3 | [Expectations derived from the configuration](../CONTRIBUTING.md#expectations-derived-from-the-configuration) | review: the reproducibility stage holds the bytes; that the set is embedded is review's |
| C-EXPECTATIONS-4 | [Expectations derived from the configuration](../CONTRIBUTING.md#expectations-derived-from-the-configuration) | review: judgement of design; no oracle |
| C-EXPECTATIONS-5 | [Expectations derived from the configuration](../CONTRIBUTING.md#expectations-derived-from-the-configuration) | review: judgement of design; no oracle |
| C-EXPECTATIONS-6 | [Expectations derived from the configuration](../CONTRIBUTING.md#expectations-derived-from-the-configuration) | review: whether every disagreement is found is beyond a reading of the source |
| C-TRACE-1 | [§7a The test strategy](../CONTRIBUTING.md#7a-the-test-strategy) | rule C-TRACE-1 (T); in part -- review: the traceability check holds every test's trace and its ids; that its technique and oracle fit the requirement's risk is review's |
| C-SPEC-1 | [The specification](../CONTRIBUTING.md#the-specification) | rule C-SPEC-1 (P) |
| C-RULES-5 | [The specification](../CONTRIBUTING.md#the-specification) | rule C-RULES-1 (P); in part -- review: the registry's contract waits for M0.2 |
| C-SPEC-7 | [The specification](../CONTRIBUTING.md#the-specification) | review: until M0.129 (the rulebook records each rule's source, status, quality and level) |
| C-SPEC-2 | [The specification](../CONTRIBUTING.md#the-specification) | rule C-SPEC-2 (P) |
| C-SPEC-5 | [The specification](../CONTRIBUTING.md#the-specification) | review: the order of writing within a block is beyond a reading of the tree |
| C-TRACE-2 | [The trace](../CONTRIBUTING.md#the-trace) | rule C-TRACE-2 (P); test `check_registry.rs` in `fuzz/targets/check_registry.rs` |
| C-TRACE-12 | [The trace](../CONTRIBUTING.md#the-trace) | rule C-TRACE-12 (T) |
| C-TRACE-3 | [The trace](../CONTRIBUTING.md#the-trace) | rule C-TRACE-3 (T); in part -- review: the traceability check holds each technique a requirement's row demands; which kinds a requirement needs is its author's and review's |
| C-TRACE-4 | [The trace](../CONTRIBUTING.md#the-trace) | review: until M0.131 |
| C-TRACE-5 | [The trace](../CONTRIBUTING.md#the-trace) | review: which implementation follows an established format is beyond a reading of the source |
| C-TRACE-6 | [The trace](../CONTRIBUTING.md#the-trace) | review: until M0.131 for the name; an oracle's independence is review's (rule 16) |
| C-TRACE-7 | [The trace](../CONTRIBUTING.md#the-trace) | review: the prose of a review: a class against an instance is judgement |
| C-TRACE-8 | [The trace](../CONTRIBUTING.md#the-trace) | rule C-TESTCODE-1 (P); in part -- review: C-TESTCODE-1 holds a name of three words; the rest by review |
| C-SPEC-3 | [Depth by integrity level](../CONTRIBUTING.md#depth-by-integrity-level) | rule C-SPEC-3 (P) |
| C-TRACE-9 | [Depth by integrity level](../CONTRIBUTING.md#depth-by-integrity-level) | review: until M0.132 (coverage by level) and M0.133 (the mutation thresholds) |
| C-TRACE-10 | [Depth by integrity level](../CONTRIBUTING.md#depth-by-integrity-level) | review: until M0.131 (the decision-table technique of a critical requirement) |
| C-QUALITY-1 | [Every quality characteristic](../CONTRIBUTING.md#every-quality-characteristic) | review: until M0.131 (a requirement's quality key and techniques) |
| C-QUALITY-2 | [Every quality characteristic](../CONTRIBUTING.md#every-quality-characteristic) | review: the prose of a review: a threat model's completeness is judgement |
| C-QUALITY-3 | [Every quality characteristic](../CONTRIBUTING.md#every-quality-characteristic) | review: the book names no check: each shared type's assertion and concurrent-use test are its crate's, and name no rule yet |
| C-ESCAPES-1 | [Escapes, flaky tests and reviews](../CONTRIBUTING.md#escapes-flaky-tests-and-reviews) | review: which defect escaped is beyond a reading of the tree |
| C-QUARANTINE-3 | [Escapes, flaky tests and reviews](../CONTRIBUTING.md#escapes-flaky-tests-and-reviews) | rule C-QUARANTINE-1 (P); in part -- review: the driver's five repetitions classify; that a cause is mended is review's |
| C-TRACE-11 | [Escapes, flaky tests and reviews](../CONTRIBUTING.md#escapes-flaky-tests-and-reviews) | review: the review itself; no machine holds it |
| C-CONSTRUCTION-1 | [Construction before absence checks](../CONTRIBUTING.md#construction-before-absence-checks) | review: until M0.155 (the conversion); review holds new absence checks |
| C-OWNERS-1 | [Construction before absence checks](../CONTRIBUTING.md#construction-before-absence-checks) | rule C-OWNERS-1 (C) |
| C-PEERS-1 | [Real peers, recorded](../CONTRIBUTING.md#real-peers-recorded) | review: until M0.487 |
| C-INVENTORY-3 | [Real peers, recorded](../CONTRIBUTING.md#real-peers-recorded) | rule C-INVENTORY-3 (T) |
| C-DOCS-15 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | review: judgement of design; no oracle |
| C-DOCS-3 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | rule C-DOCS-3 (P) |
| C-DOCS-9 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | `check_documented_examples` of the shell (P) |
| C-DOCS-10 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | `check_documented_transcripts` of the shell (P) |
| C-DOCS-11 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | test `every_other_character_is_held_as_it_is` in `crates/atomos-testkit/src/transcript.rs`; in part -- review: that a page shows no value true of one commit only is review's |
| C-DOCS-12 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | test `every_field_is_mentioned_in_the_schema_s_pages` in `crates/atomos-config/tests/schema_fields.rs`; in part -- review: the test holds a mention; an example of each parameter is review's |
| C-DOCS-2 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | test `every_command_people_see_has_an_example_and_every_example_a_command` in `crates/atomos-cli/tests/examples.rs` |
| C-DOCS-4 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | test `the_page_s_build_ends_with_the_requirements_its_configuration_derives` in `crates/atomos-cli/src/build.rs` |
| C-RECORDS-2 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | rule C-RECORDS-1 (P) |
| C-RECORDS-1 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | rule C-RECORDS-1 (P); test `a_milestone_s_heading_written_again_is_found_at_the_later_one` in `crates/atomos-conformance/src/records/ids.rs`; test `a_page_is_read_as_the_rows_it_was_made_of` in `crates/atomos-conformance/src/roadmap.rs`; test `a_row_says_its_id_its_line_and_its_done_counted_from_its_end` in `crates/atomos-conformance/src/roadmap.rs`; test `an_id_is_its_form_alone` in `crates/atomos-conformance/src/roadmap.rs`; test `an_id_is_read_from_the_first_cell_of_its_row` in `crates/atomos-conformance/src/records/ids.rs`; test `the_table_of_what_was_dropped_or_changed_runs_from_its_heading_to_the_end` in `crates/atomos-conformance/src/roadmap.rs` |
| C-DOCS-6 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | rule C-DOCS-6 (P) |
| C-DOCS-8 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | rule C-DOCS-8 (P) |
| C-DOCS-13 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | review: no check names it |
| C-DOCS-1 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | rule C-DOCS-1 (P) |
| C-DOCS-14 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | review: the prose of a review: what a change should have documented is judgement |
| C-README-1 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | `check_readme` of the shell (P); in part -- review: its content and voice are review's |
| C-README-2 | [§8 Documentation](../CONTRIBUTING.md#8-documentation) | `check_readme` of the shell (P) |
| C-MANUAL-1 | [§8a The manual](../CONTRIBUTING.md#8a-the-manual) | `check_manual` of the shell (P) |
| C-MANUAL-2 | [§8a The manual](../CONTRIBUTING.md#8a-the-manual) | `check_manual` of the shell (P); in part -- review: that a feature's pages are written when its row is done is review's |
| C-MANUAL-3 | [§8a The manual](../CONTRIBUTING.md#8a-the-manual) | `check_manual` of the shell (P) |
| C-MANUAL-4 | [§8a The manual](../CONTRIBUTING.md#8a-the-manual) | `check_manual` of the shell (P) |
| C-MANUAL-5 | [§8a The manual](../CONTRIBUTING.md#8a-the-manual) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-MANUAL-6 | [§8a The manual](../CONTRIBUTING.md#8a-the-manual) | `check_manual` of the shell (P) |
| C-MANUAL-7 | [§8a The manual](../CONTRIBUTING.md#8a-the-manual) | `check_manual` of the shell (P) |
| C-MANUAL-8 | [§8a The manual](../CONTRIBUTING.md#8a-the-manual) | `check_manual_in_a_browser` of the shell (P); `check_manual` of the shell (P) |
| C-MANUAL-9 | [§8a The manual](../CONTRIBUTING.md#8a-the-manual) | `check_manual` of the shell (P); in part -- review: the Foundations' sections are checked; that every feature explains its principles is review's |
| C-MANUAL-10 | [§8a The manual](../CONTRIBUTING.md#8a-the-manual) | `check_manual` of the shell (P) |
| C-MANUAL-11 | [§8a The manual](../CONTRIBUTING.md#8a-the-manual) | `check_manual` of the shell (P) |
| C-MANUAL-12 | [§8a The manual](../CONTRIBUTING.md#8a-the-manual) | test `a_destination_in_above_or_beside_other_files_is_refused_and_its_own_is_built_again` in `crates/atomos-manual-build/src/manual/book.rs` |
| C-SITE-1 | [§8b The website](../CONTRIBUTING.md#8b-the-website) | test `every_server_is_told_the_same_headers_in_its_own_form` in `crates/atomos-manual-build/src/site/serving.rs`; in part -- review: the headers' one table is held; the output's files are the build's own check (legacy check_manual) |
| C-SITE-2 | [§8b The website](../CONTRIBUTING.md#8b-the-website) | `check_manual` of the shell (P); in part -- review: the docbuild stage builds it dated and without --draft; the rest by the build's tests and review |
| C-SITE-3 | [§8b The website](../CONTRIBUTING.md#8b-the-website) | review: judgement of design; no oracle |
| C-SITE-4 | [§8b The website](../CONTRIBUTING.md#8b-the-website) | test `every_figure_a_measurement_no_longer_holds_is_named_with_why` in `crates/atomos-manual-build/src/site/figures.rs` |
| C-SITE-5 | [§8b The website](../CONTRIBUTING.md#8b-the-website) | test `a_transcript_is_cut_from_its_command_to_the_line_it_stops_before_or_its_blocks_end` in `crates/atomos-manual-build/src/site/terminals.rs`; in part -- review: the pictures' making is the pictures module's tests; no mock-up is review's |
| C-SITE-6 | [§8b The website](../CONTRIBUTING.md#8b-the-website) | test `a_claim_is_held_to_its_rows_its_decisions_and_the_pages` in `crates/atomos-manual-build/src/site/claims.rs` |
| C-SITE-7 | [§8b The website](../CONTRIBUTING.md#8b-the-website) | test `a_release_that_is_not_its_sums_is_refused_naming_why` in `crates/atomos-manual-build/src/site/release.rs` |
| C-SITE-8 | [§8b The website](../CONTRIBUTING.md#8b-the-website) | `check_manual` of the shell (P); in part -- review: the build refuses a page against the policy and a request to a third party; no cookie is review's |
| C-SITE-9 | [§8b The website](../CONTRIBUTING.md#8b-the-website) | `check_manual` of the shell (P); in part -- review: keyboard operation and motion are review's |
| C-COMMIT-2 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-COMMIT-3 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | review: the prose of a review: a commit's thought is judgement |
| C-COMMIT-4 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | review: the prose of a review |
| C-COMMIT-5 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | job at `crates/atomos-ci/src/plan.rs` (P); in part -- review: the commit job reads messages; a pull request and the source are review's |
| C-COMMIT-6 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | review: the commit-msg hook runs stage 1 before a commit exists; no gate judges a landed commit's stage 1 after the fact |
| C-COMMIT-7 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | review: QA's landing (qa-land.sh) and the mirror, outside the repository's checks |
| C-COMMIT-8 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | review: QA's process; fold check holds the stack when QA runs it |
| C-COMMIT-1 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | rule C-COMMIT-1 (P) |
| C-HISTORY-1 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | review: provenance of a file is beyond a reading of the tree |
| C-HISTORY-2 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | review: judgement of design; no oracle |
| C-OBSOLETE-1 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | review: a contributor's conduct towards what is on its way out is the prose of a review |
| C-OBSOLETE-2 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-OBSOLETE-3 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | review: that a commit removes what it makes obsolete with its tests is judgement of a change; no oracle |
| C-OBSOLETE-4 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | `check_left_out_handed` of the shell (P); job at `crates/atomos-ci/src/plan.rs` (P) |
| C-OBSOLETE-5 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-OBSOLETE-6 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | review: a contributor's conduct towards what is on its way out is the prose of a review |
| C-COMMIT-9 | [§9 Commits and Git](../CONTRIBUTING.md#9-commits-and-git) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-PIPELINE-1 | [§10 CI and quality tooling](../CONTRIBUTING.md#10-ci-and-quality-tooling) | review: a fact of the history since the first commit; only removing the pipeline could break it, and review sees that |
| C-PIPELINE-2 | [§10 CI and quality tooling](../CONTRIBUTING.md#10-ci-and-quality-tooling) | review: the stages are listed by the plan's test; that each runs the table's tool is read in review |
| C-LINTS-2 | [§10 CI and quality tooling](../CONTRIBUTING.md#10-ci-and-quality-tooling) | `Cargo.toml` (C) |
| C-RULES-6 | [One driver](../CONTRIBUTING.md#one-driver) | review: the prose of a review: a new function of ci/legacy.sh is read at intake |
| C-RULES-7 | [One driver](../CONTRIBUTING.md#one-driver) | test `a_rule_that_judges_file_by_file_finds_the_same_read_whole_or_a_file_at_a_time` in `crates/atomos-conformance/src/lib.rs` |
| C-PIPELINE-3 | [One driver](../CONTRIBUTING.md#one-driver) | test `a_failure_ends_the_others_unless_the_run_keeps_going` in `crates/atomos-ci/tests/run.rs`; test `a_machine_is_measured_by_its_kernel_s_files` in `crates/atomos-ci/src/machine.rs`; test `a_machine_that_lacks_a_tool_starts_no_job_and_names_it` in `crates/atomos-xtask/tests/ci.rs` |
| C-PIPELINE-4 | [One driver](../CONTRIBUTING.md#one-driver) | test `a_variable_of_the_project_s_own_is_handed_on_only_where_it_is_an_input` in `crates/atomos-ci/src/inputs.rs`; test `a_writer_mode_of_the_caller_s_reaches_no_job_and_a_planted_difference_still_fails` in `crates/atomos-xtask/tests/ci.rs` |
| C-PIPELINE-5 | [One driver](../CONTRIBUTING.md#one-driver) | test `the_stages_are_the_tiers_of_decision_0059` in `crates/atomos-ci/src/model.rs`; in part -- review: the order and tiers are tested; what each row holds is held by the ids the row names |
| C-SECRET-5 | [One driver](../CONTRIBUTING.md#one-driver) | job at `crates/atomos-ci/src/plan.rs` (S); test `a_key_committed_and_taken_out_again_is_found_in_the_history` in `crates/atomos-ci/src/secrets.rs`; test `a_row_allows_one_key_of_a_file_and_the_second_is_found` in `crates/atomos-ci/src/secrets.rs` |
| C-LINTS-3 | [One driver](../CONTRIBUTING.md#one-driver) | review: the script's stage_clippy runs the second pass, a stage of the script and no check of the legacy table; until the driver ports the stage (M0.89) |
| C-DOCTEST-1 | [One driver](../CONTRIBUTING.md#one-driver) | job at `crates/atomos-ci/src/plan.rs` (T) |
| C-BENCH-1 | [One driver](../CONTRIBUTING.md#one-driver) | rule C-BENCH-1 (P); test `an_id_is_its_form_alone` in `crates/atomos-conformance/src/roadmap.rs` |
| C-TEST-69 | [Every test target is run](../CONTRIBUTING.md#every-test-target-is-run) | job at `crates/atomos-ci/src/plan.rs` (T); test `a_target_in_no_stage_fails_the_check_saying_what_to_do` in `crates/atomos-ci/src/suites.rs` |
| C-PIPELINE-6 | [The snapshots, portable jobs](../CONTRIBUTING.md#the-snapshots-portable-jobs) | job at `crates/atomos-ci/src/plan.rs` (P); test `without_a_current_snapshot_the_advisories_are_not_judged_and_the_rest_is` in `crates/atomos-ci/tests/deps.rs`; in part -- review: the toolchain snapshot's age and copies are held by the toolchain job; no test of each refusal was confirmed |
| C-PIPELINE-7 | [The snapshots, portable jobs](../CONTRIBUTING.md#the-snapshots-portable-jobs) | test `docs_ci_md_says_the_table_of_the_definition` in `crates/atomos-ci/src/schedule.rs`; test `the_units_and_the_table_say_the_definition` in `crates/atomos-ci/src/schedule.rs` |
| C-TEST-70 | [The test stages follow the level hierarchy, not cargo's target kinds](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds) | review: a test's level is a judgement of what it proves; no oracle |
| C-TEST-71 | [The test stages follow the level hierarchy, not cargo's target kinds](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds) | job at `crates/atomos-ci/src/plan.rs` (T) |
| C-TEST-72 | [The test stages follow the level hierarchy, not cargo's target kinds](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds) | test `a_run_is_held_to_its_level_failed_only_far_and_a_minute_over_it` in `crates/atomos-ci/src/judge.rs`; test `the_tests_weigh_ten_times_the_builds_which_take_three_quarters_of_the_machine_at_most` in `crates/atomos-ci/src/control_groups.rs`; in part -- review: the judge and the groups are tested; the admission by memory and the slowest-first order are the shell's, unheld |
| C-PIPELINE-8 | [The test stages follow the level hierarchy, not cargo's target kinds](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds) | test `on_a_fresh_home_the_times_are_kept_in_the_ci_s_own_state_directory_and_never_in_atomos_s` in `crates/atomos-xtask/tests/ci.rs`; test `the_history_s_directories_are_made_the_user_s_alone_beside_atomos_s` in `crates/atomos-ci/src/history.rs` |
| C-PIPELINE-9 | [The test stages follow the level hierarchy, not cargo's target kinds](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds) | test `a_time_is_judged_on_the_processor_and_a_loaded_clock_changes_nothing` in `crates/atomos-ci/src/judge.rs`; test `an_injected_slow_job_is_judged_on_its_processor_time_whatever_the_clock` in `crates/atomos-ci/src/times.rs` |
| C-TEST-73 | [The test stages follow the level hierarchy, not cargo's target kinds](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds) | review: the prose of a review |
| C-TEST-74 | [The test stages follow the level hierarchy, not cargo's target kinds](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds) | test `each_command_s_programs_are_the_ones_its_grammar_takes_and_names` in `crates/atomos-cli/tests/released.rs`; test `the_tests_hand_every_program_the_debian_package_puts_beside_atomos` in `crates/atomos-cli/tests/released.rs`; in part -- review: that no acceptance test starts another atomos was not found asserted |
| C-TEST-75 | [The test stages follow the level hierarchy, not cargo's target kinds](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds) | `check_test_steps` of the shell (P); test `three_times_the_most_of_the_last_five_runs` in `crates/atomos-ci/src/deadline.rs` |
| C-PIPELINE-10 | [The test stages follow the level hierarchy, not cargo's target kinds](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds) | test `a_job_past_its_deadline_is_ended_with_its_group_and_named` in `crates/atomos-ci/tests/run.rs`; test `a_job_s_deadline_is_its_stage_s_by_its_stage_s_runs` in `crates/atomos-ci/src/deadline.rs` |
| C-TEST-76 | [The test stages follow the level hierarchy, not cargo's target kinds](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds) | `check_side_by_side` of the shell (P); `check_test_steps` of the shell (P) |
| C-BINARIES-1 | [The test stages follow the level hierarchy, not cargo's target kinds](../CONTRIBUTING.md#the-test-stages-follow-the-level-hierarchy-not-cargos-target-kinds) | rule C-BINARIES-1 (P) |
| C-PIPELINE-11 | [Three stages](../CONTRIBUTING.md#three-stages) | test `the_stages_are_the_tiers_of_decision_0059` in `crates/atomos-ci/src/model.rs`; in part -- review: that no check is dropped is read in review |
| C-PIPELINE-12 | [Three stages](../CONTRIBUTING.md#three-stages) | review: which machine runs a command is the pipeline's operation outside the tree; no oracle |
| C-RELEASE-2 | [Three stages](../CONTRIBUTING.md#three-stages) | test `a_key_sealed_to_one_tpm_signs_where_that_tpm_opens_it_and_another_tpm_opens_nothing` in `crates/atomos-ci/tests/release.rs`; test `the_signer_checks_for_itself_and_signs_nothing_it_was_not_given_to_check` in `crates/atomos-ci/tests/release.rs`; in part -- review: that the key never reaches a rented machine is the laptop's operation |
| C-RELEASE-3 | [Three stages](../CONTRIBUTING.md#three-stages) | rule C-LISTS-2 (B); in part -- review: the list's growth is held by C-LISTS-2 on ci/skips-allowed.tsv; main's move and the release notes are the release lane's |
| C-TEST-77 | [Three stages](../CONTRIBUTING.md#three-stages) | review: ci/affected.py chooses the crates the script's test stages run, machinery of a stage and no check of the legacy table; until the driver ports the test stages (M0.89) |
| C-PIPELINE-13 | [Three stages](../CONTRIBUTING.md#three-stages) | test `a_whole_commit_tier_above_its_bound_fails_and_one_without_a_bound_never_starts` in `crates/atomos-xtask/tests/ci.rs`; test `stage_one_s_bound_is_read_from_its_file_and_only_ever_lowers` in `crates/atomos-ci/src/times.rs` |
| C-FUZZ-10 | [Three stages](../CONTRIBUTING.md#three-stages) | test `each_crash_becomes_a_task_or_a_regression` in `crates/atomos-ci/src/continuous/import.rs`; test `the_router_s_finds_are_imported_and_its_campaigns_recorded` in `crates/atomos-xtask/tests/ci.rs`; in part -- review: the campaigns themselves run outside the tree; a stale job is said by ci/continuous-jobs.tsv |
| C-CONTINUOUS-1 | [Three stages](../CONTRIBUTING.md#three-stages) | test `a_job_is_warned_of_once_its_last_good_run_is_more_than_a_day_old` in `crates/atomos-ci/src/continuous/watch.rs`; test `a_warning_is_marked_and_ends_the_watch_with_its_status` in `crates/atomos-ci/src/continuous/watch.rs`; test `an_age_is_said_in_its_two_largest_whole_units` in `crates/atomos-ci/src/continuous/watch.rs`; test `each_job_is_said_with_its_last_good_run_and_a_warning_says_why` in `crates/atomos-ci/src/continuous/watch.rs`; test `the_long_running_jobs_are_watched_at_a_commit` in `crates/atomos-xtask/tests/ci.rs`; test `the_router_s_jobs_are_read_from_the_table_a_commit_holds` in `crates/atomos-ci/src/continuous/watch.rs`; test `the_warned_jobs_are_exactly_those_past_the_bound` in `crates/atomos-ci/src/continuous/watch.rs` |
| C-CONTINUOUS-2 | [Three stages](../CONTRIBUTING.md#three-stages) | review: until M0.88 |
| C-PIPELINE-14 | [Three stages](../CONTRIBUTING.md#three-stages) | review: judgement of a block's hand-over; no oracle |
| C-PIPELINE-15 | [Three stages](../CONTRIBUTING.md#three-stages) | review: the prose of a review |
| C-TEST-78 | [A test that passes now and then is found before it costs a gate](../CONTRIBUTING.md#a-test-that-passes-now-and-then-is-found-before-it-costs-a-gate) | `ci/flakes.py` of the shell (P) |
| C-TEST-79 | [A test that passes now and then is found before it costs a gate](../CONTRIBUTING.md#a-test-that-passes-now-and-then-is-found-before-it-costs-a-gate) | `ci/flakes.py` of the shell (P); in part -- review: row 6 runs every unlisted test in a namespace of its own; that a listed test is mended is the list's debt |
| C-PIPELINE-16 | [Nothing disables itself silently](../CONTRIBUTING.md#nothing-disables-itself-silently) | test `a_run_s_status_is_its_signal_s_its_failure_s_its_time_s_or_its_skips` in `crates/atomos-ci/src/task/tests.rs`; test `a_skip_ends_in_two_and_in_one_where_the_run_is_strict` in `crates/atomos-xtask/tests/ci.rs` |
| C-PIPELINE-17 | [Nothing disables itself silently](../CONTRIBUTING.md#nothing-disables-itself-silently) | review: how the gates are called is the coordinator's pipeline, outside the tree |
| C-PIPELINE-18 | [Nothing disables itself silently](../CONTRIBUTING.md#nothing-disables-itself-silently) | `check_skips_allowed` of the shell (P); test `a_job_s_skips_are_judged_by_the_list_and_by_strictness` in `crates/atomos-ci/src/skips.rs` |
| C-RULES-8 | [Nothing disables itself silently](../CONTRIBUTING.md#nothing-disables-itself-silently) | review: each check's own breakers hold its places; no rule reads every check for it |
| C-RULES-9 | [Nothing disables itself silently](../CONTRIBUTING.md#nothing-disables-itself-silently) | `check_breaker_list` of the shell (T); test `every_rule_finds_its_breakers_as_they_expect_and_passes_its_passers` in `crates/atomos-conformance/src/lib.rs` |
| C-PIPELINE-19 | [Nothing disables itself silently](../CONTRIBUTING.md#nothing-disables-itself-silently) | `check_skips_allowed` of the shell (P) |
| C-PIPELINE-20 | [Nothing disables itself silently](../CONTRIBUTING.md#nothing-disables-itself-silently) | `check_host_tools` of the shell (P) |
| C-LISTS-1 | [Lists of data and lists of exceptions (C-LISTS-1, C-LISTS-2)](../CONTRIBUTING.md#lists-of-data-and-lists-of-exceptions-c-lists-1-c-lists-2) | rule C-LISTS-1 (P); test `a_change_is_judged_against_its_base` in `crates/atomos-ci/src/rules.rs`; test `a_day_is_read_only_where_the_calendar_has_it` in `crates/atomos-conformance/src/day.rs`; test `a_debt_is_said_in_its_last_fourteen_days` in `crates/atomos-conformance/src/lists/mod.rs`; test `a_declaration_says_its_optional_keys` in `crates/atomos-conformance/src/lists/declaration.rs`; test `a_finding_says_what_is_wrong_and_what_to_do` in `crates/atomos-conformance/src/lists/mod.rs`; test `a_header_declares_its_kind_and_columns_once_each` in `crates/atomos-conformance/src/lists/declaration.rs`; test `a_line_is_cut_at_every_bar_no_backslash_escapes` in `crates/atomos-conformance/src/roadmap.rs`; test `a_page_is_read_as_the_rows_it_was_made_of` in `crates/atomos-conformance/src/roadmap.rs`; test `a_question_id_is_its_form_alone` in `crates/atomos-conformance/src/lists/questions.rs`; test `a_question_is_settled_unless_its_row_says_open` in `crates/atomos-conformance/src/lists/questions.rs`; test `a_reasonless_list_s_debt_ends_its_rows` in `crates/atomos-conformance/src/lists/row.rs`; test `a_row_is_read_by_its_list_s_columns` in `crates/atomos-conformance/src/lists/row.rs`; test `a_row_of_a_whole_list_names_its_scope_by_a_key_or_the_word_whole` in `crates/atomos-conformance/src/lists/row.rs`; test `a_row_says_its_id_its_line_and_its_done_counted_from_its_end` in `crates/atomos-conformance/src/roadmap.rs`; test `an_id_is_its_form_alone` in `crates/atomos-conformance/src/roadmap.rs`; test `any_list_is_read_without_a_panic` in `crates/atomos-conformance/src/lists/mod.rs`; test `days_are_added_without_overflowing` in `crates/atomos-conformance/src/day.rs`; test `every_day_of_the_form_reads_back_as_itself` in `crates/atomos-conformance/src/day.rs`; test `the_days_between_two_days_are_counted_whole` in `crates/atomos-conformance/src/day.rs`; test `the_table_of_what_was_dropped_or_changed_runs_from_its_heading_to_the_end` in `crates/atomos-conformance/src/roadmap.rs` |
| C-LISTS-2 | [Lists of data and lists of exceptions (C-LISTS-1, C-LISTS-2)](../CONTRIBUTING.md#lists-of-data-and-lists-of-exceptions-c-lists-1-c-lists-2) | rule C-LISTS-2 (B); test `a_base_that_is_no_commit_is_nothing_before_only_at_the_history_s_start` in `crates/atomos-ci/src/rules.rs`; test `a_change_is_judged_against_its_base` in `crates/atomos-ci/src/rules.rs`; test `a_change_is_judged_as_a_whole_against_its_base_besides_each_commit` in `crates/atomos-conformance/src/lists/mod.rs`; test `a_change_is_judged_commit_by_commit_from_its_base` in `crates/atomos-ci/src/rules.rs`; test `a_change_that_cannot_be_read_says_why` in `crates/atomos-ci/src/rules.rs`; test `a_change_whose_commits_the_clone_does_not_hold_says_so` in `crates/atomos-ci/src/rules.rs`; test `a_commit_of_the_change_that_cannot_be_read_is_said_as_that_commit` in `crates/atomos-ci/src/rules.rs`; test `a_commit_that_breaks_a_list_is_no_way_past_it_for_the_next_that_mends_it_wider` in `crates/atomos-conformance/src/lists/mod.rs`; test `a_figure_counts_to_its_crate_by_its_name_across_the_move` in `crates/atomos-conformance/src/lists/mod.rs`; test `a_figure_counts_to_its_crate` in `crates/atomos-conformance/src/lists/mod.rs`; test `a_file_of_ci_reads_as_the_rule_reads_it` in `crates/atomos-conformance/src/lists/mod.rs`; test `a_finding_says_what_is_wrong_and_what_to_do` in `crates/atomos-conformance/src/lists/mod.rs`; test `a_grant_is_not_given_again_by_a_row_taken_out_and_put_back` in `crates/atomos-conformance/src/lists/mod.rs`; test `a_last_day_written_as_no_day_is_found_where_it_is_written` in `crates/atomos-conformance/src/lists/mod.rs`; test `a_list_only_falls_against_its_base` in `crates/atomos-conformance/src/lists/mod.rs`; test `a_list_put_back_from_the_base_raises_no_sum_the_tree_before_did_not_reach` in `crates/atomos-conformance/src/lists/mod.rs`; test `any_list_is_read_without_a_panic` in `crates/atomos-conformance/src/lists/mod.rs`; test `each_introduction_named_is_the_commit_that_brought_its_subject_in` in `crates/atomos-ci/src/rules.rs`; test `the_base_is_where_the_change_parts_from_develop` in `crates/atomos-ci/src/repository.rs` |
| C-QUARANTINE-1 | [The quarantine of flaky tests (C-QUARANTINE-1, C-QUARANTINE-2)](../CONTRIBUTING.md#the-quarantine-of-flaky-tests-c-quarantine-1-c-quarantine-2) | rule C-QUARANTINE-1 (P); test `a_cause_enters_the_quarantine_once` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `a_cause_is_its_file_and_message_without_its_line` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `a_commit_that_breaks_the_ledger_is_no_way_past_it_for_the_next_that_mends_it_wider` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `a_list_that_is_no_quarantine_says_each_place_that_does_not_read` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `a_normal_form_is_its_own` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `a_panic_has_one_signature_wherever_it_is_checked_out` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `a_row_reads_into_its_entry` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `a_signature_is_the_site_within_its_crate_and_the_message_s_kinds` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `a_test_in_quarantine_failed_and_passed` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `an_entry_stands_quarantined_then_expired_unless_mended` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `an_entry_stands_seven_days_at_most` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `any_text_is_read_without_a_panic` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `the_ledger_only_grows` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `three_hundred_passes_in_a_row_mend_a_test` in `crates/atomos-conformance/src/quarantine/tests.rs` |
| C-QUARANTINE-2 | [The quarantine of flaky tests (C-QUARANTINE-1, C-QUARANTINE-2)](../CONTRIBUTING.md#the-quarantine-of-flaky-tests-c-quarantine-1-c-quarantine-2) | rule C-QUARANTINE-2 (S); test `a_binary_s_tests_are_found_in_its_root` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `a_test_is_guarded_by_its_crate_its_program_or_its_module` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `a_test_of_a_crate_the_tree_does_not_hold_is_refused` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `a_test_of_security_enters_only_traced_outside_security` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `every_guarded_part_is_of_one_kind` in `crates/atomos-conformance/src/quarantine/tests.rs`; test `the_security_rule_reads_every_guarded_crate` in `crates/atomos-conformance/src/quarantine/tests.rs` |
| C-PIPELINE-21 | [The quarantine of flaky tests (C-QUARANTINE-1, C-QUARANTINE-2)](../CONTRIBUTING.md#the-quarantine-of-flaky-tests-c-quarantine-1-c-quarantine-2) | test `a_failure_ends_in_one_and_names_how_to_run_it_again_alone` in `crates/atomos-xtask/tests/ci.rs`; in part -- review: each message's content is its check's; the driver names the job and how to run it again |
| C-LICENCE-3 | [§11 Licence](../CONTRIBUTING.md#11-licence) | job at `crates/atomos-ci/src/plan.rs` (P); in part -- review: the graph job holds each member to Apache-2.0 or GPL-3.0-or-later; which crate ports GNOME is judgement |
| C-LICENCE-4 | [§11 Licence](../CONTRIBUTING.md#11-licence) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-LICENCE-5 | [The atomos Desktop's licence boundary](../CONTRIBUTING.md#the-atomos-desktops-licence-boundary) | job at `crates/atomos-ci/src/plan.rs` (P); in part -- review: the graph job holds the licences admitted; whether a crate derives from GNOME is judgement |
| C-LICENCE-6 | [The atomos Desktop's licence boundary](../CONTRIBUTING.md#the-atomos-desktops-licence-boundary) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-LICENCE-7 | [The atomos Desktop's licence boundary](../CONTRIBUTING.md#the-atomos-desktops-licence-boundary) | job at `crates/atomos-ci/src/plan.rs` (P) |
| C-LICENCE-2 | [The atomos Desktop's licence boundary](../CONTRIBUTING.md#the-atomos-desktops-licence-boundary) | rule C-LICENCE-2 (P) |
| C-LICENCE-8 | [The atomos Desktop's licence boundary](../CONTRIBUTING.md#the-atomos-desktops-licence-boundary) | job at `crates/atomos-ci/src/plan.rs` (P); in part -- review: the file's presence is held; its contents, the about dialog and the product name are read in review |
| C-PRIORITY-1 | [§11a What ranks above what](../CONTRIBUTING.md#11a-what-ranks-above-what) | review: judgement of design; no oracle |
| C-PRIORITY-2 | [§11a What ranks above what](../CONTRIBUTING.md#11a-what-ranks-above-what) | review: judgement of design; the bench stage measures builds but judges no trade-off |
| C-CURATION-1 | [§11b The surface is curated, not configurable](../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable) | test `every_field_is_claimed_by_an_expectation_or_listed_as_unassertable` in `crates/atomos-config/tests/schema_fields.rs`; in part -- review: every field is claimed or listed; that every combination is tested is review's |
| C-CURATION-2 | [§11b The surface is curated, not configurable](../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable) | test `an_unknown_field_inside_a_block_is_rejected` in `crates/atomos-config/tests/schema/reading.rs`; in part -- review: a named block of fixed fields called advanced would pass the walk |
| C-CURATION-3 | [§11b The surface is curated, not configurable](../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable) | review: held by review against the rulebook's R1.8 (decision 0279 section 7) |
| C-HOME-1 | [§11c The home zone: one place per thing](../CONTRIBUTING.md#11c-the-home-zone-one-place-per-thing) | test `a_name_nobody_declared_is_refused_with_the_names_near_it` in `crates/atomos-config/tests/substitution.rs`; test `a_route_naming_an_undeclared_network_is_refused` in `crates/atomos-config/tests/coherence/firewall.rs`; test `ssh_cannot_grant_access_to_an_account_that_does_not_exist` in `crates/atomos-config/tests/coherence/ssh.rs`; in part -- review: pools have no reference by name to test, and a vault entry is checked for its form only |
| C-HOME-2 | [§11c The home zone: one place per thing](../CONTRIBUTING.md#11c-the-home-zone-one-place-per-thing) | test `a_key_is_never_substituted` in `crates/atomos-config/tests/substitution.rs`; test `a_name_the_project_and_a_machine_both_declare_is_refused_naming_both` in `crates/atomos-config/tests/substitution.rs`; test `a_name_two_variables_of_a_file_have_is_refused_naming_the_first` in `crates/atomos-config/tests/schema/variables.rs` |
| C-HOME-3 | [§11c The home zone: one place per thing](../CONTRIBUTING.md#11c-the-home-zone-one-place-per-thing) | test `every_block_serde_fills_in_is_reached_from_a_file_a_person_writes` in `crates/atomos-config/tests/schema_fields.rs` |
| C-HOME-4 | [A block may require what another declares](../CONTRIBUTING.md#a-block-may-require-what-another-declares) | test `a_kiosk_runs_as_a_declared_service_account` in `crates/atomos-config/tests/coherence/kiosk.rs`; in part -- review: the fallback read from its one place (the kiosk's locale and keyboard) has no test |
| C-NETWORK-1 | [A VLAN id is a property of the network, not of the wiring](../CONTRIBUTING.md#a-vlan-id-is-a-property-of-the-network-not-of-the-wiring) | test `a_network_this_machine_runs_says_which_vlan_it_is` in `crates/atomos-config/tests/schema/networks.rs` |
| C-NETWORK-2 | [A VLAN id is a property of the network, not of the wiring](../CONTRIBUTING.md#a-vlan-id-is-a-property-of-the-network-not-of-the-wiring) | test `a_socket_with_only_tagged_networks_is_refused_unless_they_are_sessions` in `crates/atomos-settings/tests/settings.rs`; test `two_networks_untagged_on_one_socket_are_refused` in `crates/atomos-settings/tests/settings.rs` |
| C-INFRASTRUCTURE-1 | [§11d atomos's own services always work](../CONTRIBUTING.md#11d-atomoss-own-services-always-work) | review: judgement of design; what the configuration cannot say is held by the schema (C-CURATION) |
| C-INFRASTRUCTURE-3 | [A service that hangs is found](../CONTRIBUTING.md#a-service-that-hangs-is-found) | review: until 05-servicehangs |
| C-INFRASTRUCTURE-2 | [The boundary](../CONTRIBUTING.md#the-boundary) | review: no test of a disabling rule being reported; the firewall schema has only routes today |
| C-DEVIATION-1 | [§11e Departures from the plan are reported, never repaired](../CONTRIBUTING.md#11e-departures-from-the-plan-are-reported-never-repaired) | review: until M17.43 |
| C-DEVIATION-2 | [§11e Departures from the plan are reported, never repaired](../CONTRIBUTING.md#11e-departures-from-the-plan-are-reported-never-repaired) | review: until M4.143 |
| C-DEVIATION-3 | [§11e Departures from the plan are reported, never repaired](../CONTRIBUTING.md#11e-departures-from-the-plan-are-reported-never-repaired) | review: until M17.43 |
| C-HARDENING-4 | [§12 The hardening maxim](../CONTRIBUTING.md#12-the-hardening-maxim) | review: judgement of design; no oracle |
| C-HARDENING-3 | [§12 The hardening maxim](../CONTRIBUTING.md#12-the-hardening-maxim) | rule C-HARDENING-3 (S); in part -- review: the rule approximates the property by the names a switch is spelled with |
| C-HARDENING-5 | [§12 The hardening maxim](../CONTRIBUTING.md#12-the-hardening-maxim) | rule C-HARDENING-1 (P); in part -- review: the baseline is held to its page; that no mode loosens a set is judged in review |
| C-HARDENING-6 | [§12 The hardening maxim](../CONTRIBUTING.md#12-the-hardening-maxim) | review: the argument's quality is review's; the unit module's exceptions are a closed type |
| C-HARDENING-7 | [Forbidden, or warned](../CONTRIBUTING.md#forbidden-or-warned) | test `a_broken_signature` in `crates/atomos-engine/tests/environment.rs`; test `a_kiosk_runs_as_its_account_and_never_as_root` in `crates/atomos-config/tests/coherence/kiosk.rs`; test `keys_are_the_only_way_in` in `crates/atomos-modules/tests/ssh.rs`; in part -- review: plaintext logins (telnet, FTP) are not refused, and TLS below 1.3 is held per place only |
| C-HARDENING-8 | [Forbidden, or warned](../CONTRIBUTING.md#forbidden-or-warned) | test `a_network_with_its_own_clock_names_it_and_never_plain_ntp` in `crates/atomos-modules/tests/time.rs`; test `answers_are_checked_unless_the_file_says_otherwise` in `crates/atomos-config/tests/schema/dns.rs` |
| C-HARDENING-9 | [What is exposed is encrypted](../CONTRIBUTING.md#what-is-exposed-is-encrypted) | test `the_internet_reaching_a_service_is_judged_by_its_protocol_wherever_it_listens` in `crates/atomos-config/tests/services.rs`; test `the_scan_from_outside_is_made_from_the_list_of_what_the_internet_reaches` in `crates/atomos-config/tests/protection.rs` |
| C-HARDENING-10 | [What is exposed is encrypted](../CONTRIBUTING.md#what-is-exposed-is-encrypted) | test `what_the_machine_answers_is_held_to_the_protocol_its_opening_declares` in `crates/atomos-config/tests/traffic.rs`; in part -- review: no test that an exposed service gets the internal CA's certificate by default or that plaintext is redirected |
| C-HARDENING-11 | [What is exposed is encrypted](../CONTRIBUTING.md#what-is-exposed-is-encrypted) | test `what_the_internet_reaches_is_what_the_ruleset_accepts_and_the_scan_expects_no_more` in `crates/atomos-modules/tests/firewall.rs`; test `what_the_machine_asks_is_encrypted_or_its_declared_way_of_asking_names` in `crates/atomos-config/tests/traffic.rs` |
| C-HARDENING-12 | [What a server reads before it knows who speaks](../CONTRIBUTING.md#what-a-server-reads-before-it-knows-who-speaks) | review: until M0.486 |
| C-HARDENING-13 | [Service to service over a socket](../CONTRIBUTING.md#service-to-service-over-a-socket) | review: the claims of what listens where cover socket-started units only |
| C-HARDENING-14 | [The build notices when foreign software takes one of our files](../CONTRIBUTING.md#the-build-notices-when-foreign-software-takes-one-of-our-files) | test `a_package_that_replaces_one_of_our_files_stops_the_build` in `crates/atomos-modules/tests/clobbering.rs` |
| C-HARDENING-15 | [A file atomos manages is touched only where the configuration says so](../CONTRIBUTING.md#a-file-atomos-manages-is-touched-only-where-the-configuration-says-so) | test `a_copy_replaces_only_what_atomos_writes_of_its_own_accord` in `crates/atomos-config/tests/coherence/files.rs`; test `a_copy_where_the_hardening_lives_is_refused_naming_what_to_use_instead` in `crates/atomos-config/tests/schema/files.rs`; test `a_second_writer_is_refused_whether_or_not_the_first_came_from_the_cache` in `crates/atomos-engine/tests/one_writer.rs` |
| C-HARDENING-16 | [Everything has a rate limit, and nobody has to switch it on](../CONTRIBUTING.md#everything-has-a-rate-limit-and-nobody-has-to-switch-it-on) | test `every_kind_of_opening_is_walked_and_has_a_limit_of_its_own_kind` in `crates/atomos-config/src/openings.rs`; test `every_opening_s_rule_carries_the_limit_the_opening_does` in `crates/atomos-modules/tests/limits.rs`; test `the_manual_s_table_of_limits_is_the_table_the_firewall_writes_from` in `crates/atomos-modules/tests/limits.rs` |
| C-HARDENING-17 | [Everything has a rate limit, and nobody has to switch it on](../CONTRIBUTING.md#everything-has-a-rate-limit-and-nobody-has-to-switch-it-on) | test `a_source_flooding_an_opening_is_dropped_above_its_ceiling_and_another_is_answered_in_full` in `crates/atomos-modules/tests/limits.rs` |
| C-HARDENING-18 | [The base never starves for what runs above it](../CONTRIBUTING.md#the-base-never-starves-for-what-runs-above-it) | test `every_image_is_claimed_to_keep_its_base_and_the_pool_s_room_only_where_it_has_one` in `crates/atomos-config/tests/expectations/layers.rs`; test `every_service_says_the_slice_of_the_layer_decision_0152_assigns_it` in `crates/atomos-modules/tests/layers.rs`; in part -- review: upward edges are not checked yet (decision 0152's DM-e) |
| C-HARDENING-19 | [Not every service needs the same hardening](../CONTRIBUTING.md#not-every-service-needs-the-same-hardening) | review: each service's need is judged per service; the grants are positive by the unit module's construction |
| C-HARDENING-20 | [Not every service needs the same hardening](../CONTRIBUTING.md#not-every-service-needs-the-same-hardening) | test `the_sbom_is_cyclonedx_with_the_image_and_every_package_in_it` in `crates/atomos-engine/tests/index.rs`; in part -- review: held for images; the release's other artefacts are not asserted |
| C-HARDENING-21 | [Not every service needs the same hardening](../CONTRIBUTING.md#not-every-service-needs-the-same-hardening) | test `a_release_build_that_attests_its_commit_is_signed_by_both_halves_over_its_own_list` in `crates/atomos-ci/tests/release.rs`; in part -- review: the release's list is signed; images an operator builds are signed with the operator's keys |
| C-HARDENING-22 | [Not every service needs the same hardening](../CONTRIBUTING.md#not-every-service-needs-the-same-hardening) | test `a_flipped_bit_in_the_system_is_repaired_by_its_parity_and_the_machine_starts` in `crates/atomos-cli/tests/qemu/slotted.rs`; test `a_signed_image_boots_under_secure_boot_and_one_changed_byte_does_not` in `crates/atomos-cli/tests/qemu.rs` |
| C-HARDENING-1 | [Every daemon atomos enables is hardened, by a drop-in](../CONTRIBUTING.md#every-daemon-atomos-enables-is-hardened-by-a-drop-in) | rule C-HARDENING-1 (P) |
| C-HARDENING-23 | [Every daemon atomos enables is hardened, by a drop-in](../CONTRIBUTING.md#every-daemon-atomos-enables-is-hardened-by-a-drop-in) | test `every_unit_is_held_by_its_ceiling_as_shipped_or_by_a_debt_row` in `crates/atomos-config/tests/expectations/services.rs`; test `systemd_analyze_scores_every_hardened_daemon_under_its_ceiling` in `crates/atomos-modules/tests/hardened.rs` |
| C-HARDENING-24 | [Every daemon atomos enables is hardened, by a drop-in](../CONTRIBUTING.md#every-daemon-atomos-enables-is-hardened-by-a-drop-in) | review: until M4.143 |
| C-HARDENING-25 | [Two directives, decided](../CONTRIBUTING.md#two-directives-decided) | test `a_browser_is_a_case_with_three_differences_and_one_call_more` in `crates/atomos-modules/tests/systemd_exceptions.rs`; test `nothing_may_make_a_page_writable_and_then_executable` in `crates/atomos-modules/tests/systemd.rs` |
| C-HARDENING-26 | [Two directives, decided](../CONTRIBUTING.md#two-directives-decided) | test `a_device_is_something_a_service_asks_for_and_nothing_else_reaches` in `crates/atomos-modules/tests/systemd.rs`; in part -- review: that PrivateDevices= stays out of the baseline is held only as C-HARDENING-1 holds the table to its page |
| C-HARDENING-27 | [Module loading stays open — a guarantee given up, on purpose](../CONTRIBUTING.md#module-loading-stays-open--a-guarantee-given-up-on-purpose) | test `a_test_image_is_the_shipped_image_with_a_serial_line` in `crates/atomos-test-image/tests/fitted.rs` |
| C-HARDENING-28 | [Module loading stays open — a guarantee given up, on purpose](../CONTRIBUTING.md#module-loading-stays-open--a-guarantee-given-up-on-purpose) | test `every_name_of_the_list_is_on_the_command_line_once_as_the_kernel_spells_it` in `crates/atomos-config/tests/expectations/blocklist.rs`; test `the_blocklist_is_asked_of_the_kernel_and_squashfs_stays_loadable` in `crates/atomos-config/tests/expectations/hardening.rs` |
| C-HARDENING-29 | [Module loading stays open — a guarantee given up, on purpose](../CONTRIBUTING.md#module-loading-stays-open--a-guarantee-given-up-on-purpose) | test `a_blocked_module_the_filter_did_not_keep_out_refuses_the_image` in `crates/atomos-modules/tests/kernel.rs`; test `a_kernel_with_a_blocked_module_built_in_refuses_the_image_naming_it` in `crates/atomos-modules/tests/kernel.rs`; test `a_module_that_needs_a_blocked_one_refuses_the_image_naming_both` in `crates/atomos-modules/tests/kernel.rs` |
| C-DEBIAN-1 | [§12a Debian's packages stay Debian's](../CONTRIBUTING.md#12a-debians-packages-stay-debians) | test `a_module_that_writes_a_packaged_unit_stops_the_build` in `crates/atomos-engine/tests/audit.rs`; in part -- review: only /usr/lib/systemd/system is exercised; a package's other files are held by the clobbering check |
| C-DEBIAN-2 | [§12a Debian's packages stay Debian's](../CONTRIBUTING.md#12a-debians-packages-stay-debians) | review: the base line's recipes are not built yet (roadmap M24); their intake will hold it |
| C-DEBIAN-3 | [Neutralise, never delete](../CONTRIBUTING.md#neutralise-never-delete) | test `dpkg_s_filters_leave_out_what_they_exclude_and_nothing_else` in `crates/atomos-modules/src/apt.rs`; in part -- review: that no other code removes a shipped file is unheld; the filters' reasons are a golden file read in review |
| C-DEBIAN-4 | [Neutralise, never delete](../CONTRIBUTING.md#neutralise-never-delete) | test `a_file_is_laid_without_its_set_id_bits_and_a_directory_keeps_its_group_s` in `crates/atomos-engine/src/unprivileged.rs`; test `a_file_that_raises_a_privilege_is_refused_whatever_raises_it` in `crates/atomos-engine/tests/audit.rs` |
| C-DEBIAN-5 | [The package tooling is not part of a finished image](../CONTRIBUTING.md#the-package-tooling-is-not-part-of-a-finished-image) | test `every_image_claims_it_carries_no_package_tooling_its_list_does_not_name` in `crates/atomos-config/tests/expectations/packages.rs`; test `the_tooling_goes_by_its_lists_and_what_stays_is_listed` in `crates/atomos-engine/src/tooling.rs`; in part -- review: that the tooling step is the only code taking a package's file out is unheld |
| C-ACCOUNTS-1 | [§12b A service user is a service user](../CONTRIBUTING.md#12b-a-service-user-is-a-service-user) | test `a_service_user_is_the_same_six_things_every_time` in `crates/atomos-modules/tests/account.rs` |
| C-ACCOUNTS-2 | [§12b A service user is a service user](../CONTRIBUTING.md#12b-a-service-user-is-a-service-user) | test `an_account_logged_in_at_by_keys_takes_a_program_atomos_writes_as_its_shell_and_no_other` in `crates/atomos-modules/tests/account.rs` |
| C-ACCOUNTS-3 | [§12b A service user is a service user](../CONTRIBUTING.md#12b-a-service-user-is-a-service-user) | test `only_the_storage_module_writes_a_tmpfiles_rule` in `crates/atomos-modules/tests/contract.rs`; in part -- review: that every service directory is a StateDirectory= is not asserted |
| C-ACCOUNTS-4 | [§12b A service user is a service user](../CONTRIBUTING.md#12b-a-service-user-is-a-service-user) | test `a_user_of_the_moment_says_why_it_leaves_nothing_behind` in `crates/atomos-modules/tests/systemd_users.rs`; test `a_user_of_the_moment_that_may_leave_something_behind_is_refused` in `crates/atomos-engine/tests/audit.rs` |
| C-ACCOUNTS-5 | [§12b A service user is a service user](../CONTRIBUTING.md#12b-a-service-user-is-a-service-user) | test `root_is_one_of_the_cases_argued_here_said_in_the_unit_and_never_a_name` in `crates/atomos-modules/tests/systemd_users.rs`; test `root_with_a_socket_its_case_does_not_argue_or_running_on_in_a_namespace_is_refused` in `crates/atomos-modules/tests/systemd_runs.rs` |
| C-ACCOUNTS-6 | [§12b A service user is a service user](../CONTRIBUTING.md#12b-a-service-user-is-a-service-user) | test `a_unit_of_roots_written_for_the_machine_runs_in_a_pid_namespace_of_its_own` in `crates/atomos-engine/tests/audit.rs`; test `every_unit_of_roots_written_for_the_machine_is_claimed_in_a_pid_namespace_of_its_own` in `crates/atomos-config/tests/expectations/hardening.rs`; test `root_runs_only_what_runs_to_its_end` in `crates/atomos-modules/tests/systemd_users.rs` |
| C-HARDENING-2 | [§12b A service user is a service user](../CONTRIBUTING.md#12b-a-service-user-is-a-service-user) | rule C-HARDENING-2 (C); test `the_system_file_writer_refuses_the_directories_systemd_reads_units_from` in `crates/atomos-modules/tests/build.rs` |
| C-ACCOUNTS-7 | [§12b A service user is a service user](../CONTRIBUTING.md#12b-a-service-user-is-a-service-user) | test `an_account_is_not_named_like_one_atomos_makes_for_itself` in `crates/atomos-config/tests/coherence/users.rs` |
| C-MINIMAL-1 | [§12c The minimal standard, and only additions](../CONTRIBUTING.md#12c-the-minimal-standard-and-only-additions) | review: a removal is the owner's decision item by item; no oracle names what was decided |
| C-MINIMAL-2 | [§12c The minimal standard, and only additions](../CONTRIBUTING.md#12c-the-minimal-standard-and-only-additions) | test `a_module_that_needs_a_blocked_one_refuses_the_image_naming_both` in `crates/atomos-modules/tests/kernel.rs`; in part -- review: that no other module is removed or rebuilt is unheld |
| C-MINIMAL-3 | [§12c The minimal standard, and only additions](../CONTRIBUTING.md#12c-the-minimal-standard-and-only-additions) | test `the_archive_is_the_release_atomos_builds_its_updates_and_its_security_suite` in `crates/atomos-modules/tests/archive.rs` |
| C-MINIMAL-4 | [§12c The minimal standard, and only additions](../CONTRIBUTING.md#12c-the-minimal-standard-and-only-additions) | test `what_a_step_would_install_is_refused_before_it_runs_with_the_step_that_asks` in `crates/atomos-engine/src/build/consent.rs`; test `what_the_tree_holds_is_refused_by_component_codec_and_provenance_alike` in `crates/atomos-engine/src/build/consent.rs` |
| C-MINIMAL-5 | [§12c The minimal standard, and only additions](../CONTRIBUTING.md#12c-the-minimal-standard-and-only-additions) | test `a_real_machine_of_a_project_that_consents_takes_its_microcode_and_firmware` in `crates/atomos-config/tests/proprietary.rs`; test `a_virtual_machine_takes_no_microcode_or_firmware_whatever_the_project_consents_to` in `crates/atomos-config/tests/proprietary.rs` |
| C-MINIMAL-6 | [§12c The minimal standard, and only additions](../CONTRIBUTING.md#12c-the-minimal-standard-and-only-additions) | review: until M24.13 |
| C-ORIGIN-3 | [Where software comes from](../CONTRIBUTING.md#where-software-comes-from) | review: packages come only from the lock list; a vendor installer or download is judged in review |
| C-ORIGIN-2 | [Where software comes from](../CONTRIBUTING.md#where-software-comes-from) | review: the base line's intake is not built yet (roadmap M24) |
| C-DEBIAN-6 | [One atomos, one Debian](../CONTRIBUTING.md#one-atomos-one-debian) | test `the_end_of_the_debian_s_support_is_said_from_half_a_year_before` in `crates/atomos-engine/src/build/mod.rs`; in part -- review: named in one place is not held: atomos-scan's matching.rs names trixie again |
| C-DEBIAN-7 | [One atomos, one Debian](../CONTRIBUTING.md#one-atomos-one-debian) | review: effective at stage B5 of roadmap M24; no base line is built yet |
| C-DISPLAY-1 | [The display server is not ours to decide](../CONTRIBUTING.md#the-display-server-is-not-ours-to-decide) | review: the prose of a review |
| C-JOURNAL-1 | [§12d Everything logs to the journal](../CONTRIBUTING.md#12d-everything-logs-to-the-journal) | rule C-JOURNAL-1 (C); test `every_machine_is_asked_that_nothing_keeps_a_log_beside_the_journal` in `crates/atomos-config/tests/journal.rs` |
| C-JOURNAL-9 | [§12d Everything logs to the journal](../CONTRIBUTING.md#12d-everything-logs-to-the-journal) | test `a_log_daemon_is_refused_naming_what_brought_it` in `crates/atomos-engine/tests/audit.rs`; test `log_rotation_is_refused_and_named_when_nothing_asked_for_it` in `crates/atomos-engine/tests/audit.rs` |
| C-JOURNAL-10 | [§12d Everything logs to the journal](../CONTRIBUTING.md#12d-everything-logs-to-the-journal) | review: a level's sense is judgement; no oracle |
| C-JOURNAL-4 | [§12d Everything logs to the journal](../CONTRIBUTING.md#12d-everything-logs-to-the-journal) | review: the prose of a review |
| C-JOURNAL-5 | [§12d Everything logs to the journal](../CONTRIBUTING.md#12d-everything-logs-to-the-journal) | test `every_machine_is_asked_that_nothing_keeps_a_log_beside_the_journal` in `crates/atomos-config/tests/journal.rs`; in part -- review: journal:read_whole asks the booted machine; the page's table per program is not held to the programs |
| C-JOURNAL-6 | [§12d Everything logs to the journal](../CONTRIBUTING.md#12d-everything-logs-to-the-journal) | review: until M4.123 |
| C-JOURNAL-7 | [§12d Everything logs to the journal](../CONTRIBUTING.md#12d-everything-logs-to-the-journal) | test `each_person_reads_their_own_entries_and_an_administrator_all_where_the_pool_keeps_them` in `crates/atomos-config/tests/journal.rs` |
| C-JOURNAL-8 | [§12d Everything logs to the journal](../CONTRIBUTING.md#12d-everything-logs-to-the-journal) | rule C-HELPERS-2 (C); test `a_line_says_its_burst_then_is_left_out_and_counted_until_its_interval_ends` in `crates/atomos-journal/src/limit.rs`; test `an_identified_entry_carries_its_message_id_and_its_own_fields` in `crates/atomos-journal/src/entry.rs`; in part -- review: matching by identity rather than prose, and audit records outside the limit, are unheld |
| C-METRICS-1 | [§12d Everything logs to the journal](../CONTRIBUTING.md#12d-everything-logs-to-the-journal) | test `a_step_without_what_it_names_is_refused` in `crates/atomos-modules/tests/telemetry.rs`; in part -- review: no metrics file or text exposition is refused by any check |
| C-METRICS-2 | [§12d Everything logs to the journal](../CONTRIBUTING.md#12d-everything-logs-to-the-journal) | review: the prose of a review |
| C-TAILORING-1 | [§12e Every service is cut to atomos](../CONTRIBUTING.md#12e-every-service-is-cut-to-atomos) | review: judgement of each service's configuration; no oracle |
| C-TAILORING-2 | [§12e Every service is cut to atomos](../CONTRIBUTING.md#12e-every-service-is-cut-to-atomos) | rule C-DOCS-7 (P); in part -- review: the page's section, sources, measurement and date are held; their quality is review's |
| C-DOCS-7 | [§12e Every service is cut to atomos](../CONTRIBUTING.md#12e-every-service-is-cut-to-atomos) | rule C-DOCS-7 (P) |
| C-CERTIFICATES-1 | [§12f Certificates come from the internal CA](../CONTRIBUTING.md#12f-certificates-come-from-the-internal-ca) | review: the prose of a review; the keyring's issuing is tested, not that nothing else serves a certificate |
| C-DATABASE-2 | [§12g A database is designed and reached by its two standards](../CONTRIBUTING.md#12g-a-database-is-designed-and-reached-by-its-two-standards) | review: until M0.69 |
| C-DATABASE-3 | [§12g A database is designed and reached by its two standards](../CONTRIBUTING.md#12g-a-database-is-designed-and-reached-by-its-two-standards) | review: the design review is a person's reading |
| C-DATABASE-1 | [§12g A database is designed and reached by its two standards](../CONTRIBUTING.md#12g-a-database-is-designed-and-reached-by-its-two-standards) | rule C-DATABASE-1 (P) |
| C-API-1 | [§12g A database is designed and reached by its two standards](../CONTRIBUTING.md#12g-a-database-is-designed-and-reached-by-its-two-standards) | rule C-API-1 (P) |
| C-LOCK-1 | [§13 Reproducibility and cache](../CONTRIBUTING.md#13-reproducibility-and-cache) | test `a_lock_list_behind_the_archive_says_the_security_suite_loudest` in `crates/atomos-engine/tests/lock.rs`; test `an_image_held_to_its_lock_list_holds_exactly_what_it_pins` in `crates/atomos-engine/tests/lock.rs`; in part -- review: the daily raise is the updater's and unheld here |
| C-LOCK-2 | [§13 Reproducibility and cache](../CONTRIBUTING.md#13-reproducibility-and-cache) | review: until M24.9 |
| C-LOCK-3 | [§13 Reproducibility and cache](../CONTRIBUTING.md#13-reproducibility-and-cache) | test `a_build_held_to_the_lock_list_refuses_a_step_whose_download_it_does_not_pin` in `crates/atomos-engine/tests/download.rs`; test `a_download_is_a_line_of_its_own_between_the_release_files_and_the_packages` in `crates/atomos-engine/tests/lock.rs`; in part -- review: that a module never fetches a file itself is unheld |
| C-REPRODUCIBILITY-1 | [§13 Reproducibility and cache](../CONTRIBUTING.md#13-reproducibility-and-cache) | test `the_same_configuration_built_twice_is_the_same_image` in `crates/atomos-cli/tests/qemu/reproduced.rs` |
| C-REPRODUCIBILITY-2 | [§13 Reproducibility and cache](../CONTRIBUTING.md#13-reproducibility-and-cache) | review: judgement; the twin build hands its keys on and compares the rest |
| C-REPRODUCIBILITY-3 | [The builder's umask reaches nothing](../CONTRIBUTING.md#the-builders-umask-reaches-nothing) | test `a_copy_without_a_declared_mode_has_gits_whatever_the_checkout_made_it` in `crates/atomos-modules/tests/files.rs`; test `a_files_mode_in_the_image_is_gits_whatever_the_checkout_made_it` in `crates/atomos-modulekit/tests/sources.rs` |
| C-REPRODUCIBILITY-4 | [The builder's umask reaches nothing](../CONTRIBUTING.md#the-builders-umask-reaches-nothing) | test `a_file_private_on_disk_needs_a_declared_mode` in `crates/atomos-config/tests/inputs.rs`; test `a_link_out_of_the_project_on_the_way_to_a_source_needs_a_declared_mode` in `crates/atomos-config/tests/inputs.rs` |
| C-REPRODUCIBILITY-5 | [What the build relies on, it carries](../CONTRIBUTING.md#what-the-build-relies-on-it-carries) | review: the prose of a review |
| C-MATERIAL-1 | [A build hands over two things](../CONTRIBUTING.md#a-build-hands-over-two-things) | test `a_private_key_is_readable_by_its_owner_and_nobody_else` in `crates/atomos-cli/src/material.rs`; test `the_material_of_a_configuration_sits_beside_it` in `crates/atomos-cli/src/material.rs`; in part -- review: not finished until both are on disk is not asserted as such |
| C-MATERIAL-2 | [A build hands over two things](../CONTRIBUTING.md#a-build-hands-over-two-things) | test `a_key_that_is_already_there_is_left_exactly_as_it_is` in `crates/atomos-cli/src/material.rs`; test `a_key_that_was_handed_in_comes_back_exactly_as_it_was` in `crates/atomos-engine/tests/material.rs` |
| C-MATERIAL-3 | [A build hands over two things](../CONTRIBUTING.md#a-build-hands-over-two-things) | test `a_machine_keeps_the_host_key_its_first_boot_made` in `crates/atomos-cli/tests/qemu/host_key.rs`; in part -- review: that a build hands no runtime secret over is unheld |
| C-REPRODUCIBILITY-6 | [A build hands over two things](../CONTRIBUTING.md#a-build-hands-over-two-things) | test `the_sbom_is_cyclonedx_with_the_image_and_every_package_in_it` in `crates/atomos-engine/tests/index.rs`; test `what_dpkg_says_is_installed_is_what_the_record_lists` in `crates/atomos-engine/tests/manifest.rs` |
| C-CACHE-1 | [Cache key](../CONTRIBUTING.md#cache-key) | test `a_change_to_what_an_entry_reaches_is_a_new_epoch_and_any_other_change_is_not` in `crates/atomos-epoch/tests/derived.rs`; test `every_module_s_epoch_and_whether_it_installs_are_the_table_s` in `crates/atomos-modules/src/lib.rs` |
| C-CACHE-2 | [Cache key](../CONTRIBUTING.md#cache-key) | job at `crates/atomos-ci/src/plan.rs` (P); test `what_cargo_resolves_is_written_per_root_and_the_check_holds_the_file_to_it` in `crates/atomos-xtask/tests/features.rs` |
| C-CACHE-3 | [Cache key](../CONTRIBUTING.md#cache-key) | test `a_build_is_laid_with_exactly_what_its_key_holds` in `crates/atomos-recipe/tests/keys.rs`; test `rust_keys_a_cargo_build_alone_and_its_check_runs_in_its_crate` in `crates/atomos-recipe/tests/keys.rs` |
| C-DIGEST-1 | [Cache key](../CONTRIBUTING.md#cache-key) | rule C-DIGEST-1 (C) |
| C-ORDER-1 | [The order is worked out, never written down](../CONTRIBUTING.md#the-order-is-worked-out-never-written-down) | test `a_step_comes_after_what_it_reads_and_a_cheap_step_a_program_needs_comes_first` in `crates/atomos-engine/src/order.rs` |
| C-ORDER-2 | [The order is worked out, never written down](../CONTRIBUTING.md#the-order-is-worked-out-never-written-down) | test `a_step_that_reads_more_than_it_says_is_refused_with_the_path` in `crates/atomos-engine/tests/declared.rs`; test `a_step_that_writes_more_than_it_says_is_refused_with_the_path` in `crates/atomos-engine/tests/declared.rs`; test `needs_that_go_round_are_refused_by_their_path` in `crates/atomos-modulekit/tests/registry.rs` |
| C-ORDER-3 | [The order is worked out, never written down](../CONTRIBUTING.md#the-order-is-worked-out-never-written-down) | test `declarations_that_contradict_each_other_stop_the_plan_and_say_why` in `crates/atomos-engine/tests/plan.rs` |
| C-ORDER-4 | [The order is worked out, never written down](../CONTRIBUTING.md#the-order-is-worked-out-never-written-down) | `check_modules_leave_the_record` of the shell (debt) |
| C-CACHE-4 | [Two caches across every build, and never a stale one](../CONTRIBUTING.md#two-caches-across-every-build-and-never-a-stale-one) | review: freshness is the lock list's raise; no test asks a cache's freshness per build |
| C-CACHE-5 | [Two caches across every build, and never a stale one](../CONTRIBUTING.md#two-caches-across-every-build-and-never-a-stale-one) | test `what_is_in_the_way_goes_and_what_is_handed_over_is_the_builds_own` in `crates/atomos-engine/src/pool.rs` |
| C-CACHE-6 | [Two caches across every build, and never a stale one](../CONTRIBUTING.md#two-caches-across-every-build-and-never-a-stale-one) | test `a_blob_that_is_not_what_it_says_it_is_is_not_served` in `crates/atomos-engine/tests/cache.rs`; test `a_kept_file_that_is_not_its_package_is_fetched_again` in `crates/atomos-engine/src/pool.rs` |
| C-SIGNATURE-1 | [A signature that can be checked is checked](../CONTRIBUTING.md#a-signature-that-can-be-checked-is-checked) | test `a_pinned_key_file_holds_the_pinned_certificates_alone_or_is_refused` in `crates/atomos-engine/src/openpgp/key.rs`; test `a_release_file_past_its_valid_until_is_no_answer` in `crates/atomos-engine/tests/upstream.rs`; test `an_answer_that_does_not_verify_is_no_answer` in `crates/atomos-engine/tests/upstream.rs`; in part -- review: no switch to skip, and a key that came with the thing refused, are unheld |
| C-LOCK-4 | [The extractor's cache, and the lock list's idea of fresh](../CONTRIBUTING.md#the-extractors-cache-and-the-lock-lists-idea-of-fresh) | test `every_image_claims_it_carries_no_package_tooling_its_list_does_not_name` in `crates/atomos-config/tests/expectations/packages.rs`; in part -- review: no apt in the image is held; no apt in the build is the package module's design |
| C-BEHAVIOUR-1 | [A record of the archive is of the list's state](../CONTRIBUTING.md#a-record-of-the-archive-is-of-the-lists-state) | rule C-BEHAVIOUR-1 (P) |
| C-PERFORMANCE-1 | [Performance is a standing job](../CONTRIBUTING.md#performance-is-a-standing-job) | review: judgement; a change's measurement is read in review |
| C-PERFORMANCE-2 | [Performance is a standing job](../CONTRIBUTING.md#performance-is-a-standing-job) | review: no test or bench scenario compares writing a disk with dd |
| C-PERFORMANCE-3 | [Performance is a standing job](../CONTRIBUTING.md#performance-is-a-standing-job) | review: bounds are proven claim by claim; no oracle holds that nothing grows |
| C-PERFORMANCE-4 | [Performance is a standing job](../CONTRIBUTING.md#performance-is-a-standing-job) | review: judgement of design; no oracle |
| C-TECHNOLOGY-1 | [Performance is a standing job](../CONTRIBUTING.md#performance-is-a-standing-job) | rule C-TECHNOLOGY-1 (P); test `a_cell_names_carriers_questions_records_and_attributions_only_whole` in `crates/atomos-conformance/src/documents/technology.rs`; test `a_decision_is_out_of_force_superseded_whole_absorbed_or_withdrawn` in `crates/atomos-conformance/src/records/decisions.rs`; test `a_gap_is_carried_by_a_row_or_by_an_open_question` in `crates/atomos-conformance/src/documents/technology.rs`; test `a_record_the_register_reads_that_is_not_there_is_said` in `crates/atomos-conformance/src/documents/technology.rs`; test `any_page_is_read_to_findings_in_the_page` in `crates/atomos-conformance/src/documents/technology.rs`; test `every_breaker_of_a_row_is_found_at_the_line_that_breaks_it` in `crates/atomos-conformance/src/documents/technology.rs`; test `every_breaker_of_the_register_s_form_is_found_where_it_breaks` in `crates/atomos-conformance/src/documents/technology.rs`; test `the_register_is_the_first_table_of_its_section` in `crates/atomos-conformance/src/documents/technology.rs` |
| C-TECHNOLOGY-2 | [Performance is a standing job](../CONTRIBUTING.md#performance-is-a-standing-job) | rule C-TECHNOLOGY-2 (B); test `a_lapsed_row_of_the_register_is_noted_by_the_lint_stage_and_refused_by_none` in `crates/atomos-ci/src/rules.rs`; test `a_mechanical_rename_is_no_change_and_a_changed_word_is_one` in `crates/atomos-conformance/src/documents/technology.rs`; test `a_row_a_change_writes_is_looked_at_within_sixty_days` in `crates/atomos-conformance/src/documents/technology.rs`; test `a_row_no_change_touches_lapses_into_the_scheduled_job` in `crates/atomos-conformance/src/documents/technology.rs`; test `any_page_is_read_to_findings_in_the_page` in `crates/atomos-conformance/src/documents/technology.rs`; test `the_scheduled_job_fails_on_a_look_older_than_sixty_days` in `crates/atomos-ci/src/schedule.rs`; test `the_technology_choices_job_is_the_router_s_and_its_units_say_it` in `crates/atomos-ci/src/schedule.rs`; test `the_technology_choices_job_reads_the_commit_it_runs_in` in `crates/atomos-xtask/tests/schedule.rs` |
| C-FORMAT-1 | [§13a Our files carry no version](../CONTRIBUTING.md#13a-our-files-carry-no-version) | review: the prose of a review |
| C-FORMAT-2 | [§13a Our files carry no version](../CONTRIBUTING.md#13a-our-files-carry-no-version) | review: from 1.0; decision 0082 suspends it before |
| C-FORMAT-3 | [§13a Our files carry no version](../CONTRIBUTING.md#13a-our-files-carry-no-version) | review: the prose of a review |
| C-FORMAT-4 | [§13a Our files carry no version](../CONTRIBUTING.md#13a-our-files-carry-no-version) | review: the prose of a review |
| C-FORMAT-5 | [§13a Our files carry no version](../CONTRIBUTING.md#13a-our-files-carry-no-version) | test `a_file_that_is_not_one_of_ours_is_a_miss_rather_than_a_payload` in `crates/atomos-cache/tests/store.rs`; in part -- review: held format by format; no check covers every format or a JSON version member |
| C-RUNTIME-1 | [§14 Runtime model](../CONTRIBUTING.md#14-runtime-model) | `deny.toml` (C) |
| C-RUNTIME-2 | [§14 Runtime model](../CONTRIBUTING.md#14-runtime-model) | `clippy.toml` (C); in part -- review: the one agent is held by the owner table; every wait bounded is review's |
| C-RUNTIME-3 | [§14 Runtime model](../CONTRIBUTING.md#14-runtime-model) | `deny.toml` (C); in part -- review: a hand-written executor is held by review |
| C-RUNTIME-4 | [§14 Runtime model](../CONTRIBUTING.md#14-runtime-model) | review: judgement; a measurement is read in review |
| C-RUNTIME-5 | [§14 Runtime model](../CONTRIBUTING.md#14-runtime-model) | test `what_is_in_the_way_goes_and_what_is_handed_over_is_the_builds_own` in `crates/atomos-engine/src/pool.rs`; in part -- review: concurrent builds are not run against each other by a test |
| C-SANDBOX-2 | [The build sandbox](../CONTRIBUTING.md#the-build-sandbox) | test `no_new_privs_and_a_helper_not_installed_are_refused_first` in `crates/atomos-engine/src/sandbox/subordinate.rs`; test `no_range_and_too_small_a_range_are_each_named_with_the_way_to_one` in `crates/atomos-engine/src/sandbox/subordinate.rs` |
| C-SANDBOX-3 | [The build sandbox](../CONTRIBUTING.md#the-build-sandbox) | test `the_map_makes_the_builder_root_and_maps_nobody_else` in `crates/atomos-engine/src/sandbox/own.rs`; in part -- review: an undeclared set-ID bit in /out is dropped, not refused, and a file capability is untested |
| C-SANDBOX-4 | [The build sandbox](../CONTRIBUTING.md#the-build-sandbox) | test `no_further_reach` in `crates/atomos-engine/tests/sandbox.rs`; in part -- review: that no service or container starts in a build is unheld |
| C-SANDBOX-5 | [The build sandbox](../CONTRIBUTING.md#the-build-sandbox) | review: judgement of each kernel interface used; no oracle |
| C-TARGETS-1 | [§14a Every target is optimised for where it runs](../CONTRIBUTING.md#14a-every-target-is-optimised-for-where-it-runs) | review: the machine type is a decision; no oracle |
| C-TARGETS-2 | [§14a Every target is optimised for where it runs](../CONTRIBUTING.md#14a-every-target-is-optimised-for-where-it-runs) | review: judgement of each target's optimisation |
| C-TARGETS-3 | [§14a Every target is optimised for where it runs](../CONTRIBUTING.md#14a-every-target-is-optimised-for-where-it-runs) | test `a_stateless_image_says_it_is_one_and_a_persistent_one_names_its_pool` in `crates/atomos-config/tests/decisions.rs`; test `without_a_pool_each_place_is_claimed_in_memory_as_the_build_says` in `crates/atomos-config/tests/expectations/state.rs` |
| C-TARGETS-4 | [One machine type, and no kind of machine](../CONTRIBUTING.md#one-machine-type-and-no-kind-of-machine) | review: review carries it where no type reaches, the records and the manual; MachineName holds the name's half |
| C-TARGETS-5 | [One machine type, and no kind of machine](../CONTRIBUTING.md#one-machine-type-and-no-kind-of-machine) | review: host_name() and as_reference() hand out the text; no compile_fail test holds the rest |
| C-LAYOUT-1 | [One layout, the same sizes on every boot disk](../CONTRIBUTING.md#one-layout-the-same-sizes-on-every-boot-disk) | test `a_system_larger_than_its_slot_is_refused_naming_both_sizes` in `crates/atomos-image/tests/disk.rs` |
| C-LAYOUT-2 | [One layout, the same sizes on every boot disk](../CONTRIBUTING.md#one-layout-the-same-sizes-on-every-boot-disk) | test `a_foreign_partition_is_never_shrunk_and_one_of_atomos_s_keeps_its_margin` in `crates/atomos-image/tests/disk.rs` |
| C-TARGETS-6 | [Only a machine that needs configuration fails for the want of it](../CONTRIBUTING.md#only-a-machine-that-needs-configuration-fails-for-the-want-of-it) | test `a_router_serves_its_network_to_a_machine_on_it` in `crates/atomos-cli/tests/qemu/routed.rs`; in part -- review: expected failures are listed per scenario, not per target; no test boots an unconfigured installation |
| C-RESOLUTION-1 | [§14b Everything is resolved once, at the start](../CONTRIBUTING.md#14b-everything-is-resolved-once-at-the-start) | `check_modules_resolve_nothing` of the shell (debt); test `what_a_value_holds_is_never_substituted_again` in `crates/atomos-config/tests/substitution.rs`; in part -- review: the scan reads atomos-modules for std::fs, net and env alone, not std::process |
| C-RESOLUTION-2 | [§14b Everything is resolved once, at the start](../CONTRIBUTING.md#14b-everything-is-resolved-once-at-the-start) | test `a_changed_variable_changes_the_key_of_every_step_it_feeds` in `crates/atomos-engine/tests/variables.rs` |
| C-RESOLUTION-3 | [§14b Everything is resolved once, at the start](../CONTRIBUTING.md#14b-everything-is-resolved-once-at-the-start) | review: judgement of each unit's start; no oracle |
| C-RESOLUTION-4 | [§14b Everything is resolved once, at the start](../CONTRIBUTING.md#14b-everything-is-resolved-once-at-the-start) | test `the_values_resolved_are_the_ones_the_machine_s_file_is_read_with` in `crates/atomos-engine/tests/variables.rs` |
| C-EXCEPTIONS-1 | [§15 Exceptions](../CONTRIBUTING.md#15-exceptions) | rule C-OWNERS-1 (C); rule C-UNSAFE-1 (S); in part -- review: that the owner table's entries are exactly the section's is held entry by entry, not counted against it |
| C-EXCEPTIONS-2 | [§15 Exceptions](../CONTRIBUTING.md#15-exceptions) | rule C-LISTS-2 (B); in part -- review: C-LISTS-2 refuses a grant the change settles itself on the lists of ci/; other exceptions are read in review |
| C-APPLICABILITY-1 | [§16 Applicability](../CONTRIBUTING.md#16-applicability) | review: judgement; no oracle |
| C-APPLICABILITY-2 | [§16 Applicability](../CONTRIBUTING.md#16-applicability) | review: judgement; no oracle |
| C-QUESTIONS-1 | [When this document is silent](../CONTRIBUTING.md#when-this-document-is-silent) | review: judgement; no oracle |
| C-QUESTIONS-2 | [Asking instead of guessing](../CONTRIBUTING.md#asking-instead-of-guessing) | review: judgement; no oracle |
| C-QUESTIONS-3 | [Asking instead of guessing](../CONTRIBUTING.md#asking-instead-of-guessing) | rule C-RECORDS-1 (P); in part -- review: numbers unique and references resolving are held; the entry's fields are read in review |

## The rules of `docs/schema/rules.md`

| Rule | Where | Held by |
| --- | --- | --- |
| S-LANGUAGE-1 | [The language](schema/rules.md#the-language) | review: the book holds it by review: the paragraph is what the other rules hold together, and they are held each |
| S-LANGUAGE-2 | [The language](schema/rules.md#the-language) | review: until M3.179 |
| S-LANGUAGE-3 | [The language](schema/rules.md#the-language) | review: the book holds it by the classes and S-SHAPE-2, each held apart, and by review where a block is designed (S-EXTEND-1) |
| S-PRINCIPLE-1 | [The principles](schema/rules.md#the-principles) | review: the book holds it by the rules that serve it, each held apart, and by review of every block that touches the schema |
| S-PRINCIPLE-2 | [The principles](schema/rules.md#the-principles) | review: the book holds it by the rules that serve it, each held apart, and by review of every block that touches the schema |
| S-PRINCIPLE-3 | [The principles](schema/rules.md#the-principles) | review: the book holds it by the rules that serve it, each held apart, and by review of every block that touches the schema |
| S-PRINCIPLE-4 | [The principles](schema/rules.md#the-principles) | review: the book holds it by the rules that serve it, each held apart, and by review of every block that touches the schema |
| S-PRINCIPLE-5 | [The principles](schema/rules.md#the-principles) | review: the book holds it by the rules that serve it, each held apart, and by review of every block that touches the schema |
| S-PRINCIPLE-6 | [The principles](schema/rules.md#the-principles) | test `client_groups_are_no_key_and_a_network_of_their_own_is_said` in `crates/atomos-config/tests/spellings.rs`; test `postgres_is_no_key_and_cloudnativepg_in_k3s_is_said` in `crates/atomos-config/tests/spellings.rs` |
| S-PRINCIPLE-7 | [The principles](schema/rules.md#the-principles) | test `a_service_s_ports_are_no_key_and_q_336_and_decision_0082_are_said` in `crates/atomos-config/tests/services.rs`; test `what_is_no_entry_of_speaks_is_refused_at_its_line_saying_what_to_write` in `crates/atomos-config/tests/services.rs` |
| S-FILE-1 | [The files](schema/rules.md#the-files) | test `the_examples_plans_are_held_to_their_goldens` in `crates/atomos-modules/tests/golden.rs` |
| S-FILE-2 | [The files](schema/rules.md#the-files) | test `a_key_no_home_takes_is_said_nowhere` in `crates/atomos-config/src/layout.rs`; test `a_key_of_several_homes_names_each` in `crates/atomos-config/src/layout.rs`; test `a_key_refused_inside_a_block_names_its_home` in `crates/atomos-config/src/layout.rs`; test `a_project_s_allowance_holds_on_its_machines_for_the_networks_they_serve` in `crates/atomos-config/tests/threats.rs`; test `a_type_that_reads_any_key_has_no_keys_of_its_own` in `crates/atomos-config/src/layout.rs`; test `each_home_reads_the_keys_of_its_type` in `crates/atomos-config/src/layout.rs`; test `each_home_s_keys_are_the_layout_s_rows_for_it` in `crates/atomos-config/tests/layout.rs`; test `every_key_written_in_another_home_is_refused_at_its_line_naming_its_home` in `crates/atomos-config/tests/layout.rs`; test `the_allowances_written_in_an_image_s_resolver_are_refused_at_their_line` in `crates/atomos-config/tests/layout.rs`; test `the_layout_reads_each_home_s_keys_from_the_type_the_walk_reads` in `crates/atomos-config/tests/layout.rs`; test `the_office_s_gateway_writing_the_domain_is_refused_at_that_line` in `crates/atomos-config/tests/layout.rs`; test `the_office_s_project_writing_its_gateway_s_keyboard_is_refused_at_that_line` in `crates/atomos-config/tests/layout.rs`; test `the_resolver_s_block_written_in_the_project_is_refused_with_its_home` in `crates/atomos-config/tests/choices.rs`; test `the_settings_file_s_keys_are_the_layout_s_rows_for_the_installation` in `crates/atomos-settings/src/text.rs`; test `what_is_the_project_s_is_refused_in_a_machine_s_file` in `crates/atomos-config/tests/project/machines.rs`; test `what_is_the_project_s_to_say_is_no_key_of_a_machine_s_file` in `crates/atomos-config/tests/spellings.rs` |
| S-FILE-3 | [The files](schema/rules.md#the-files) | review: until M3.56 |
| S-FILE-4 | [The files](schema/rules.md#the-files) | test `a_truth_value_is_true_or_false_written_plain` in `crates/atomos-yaml/tests/serde.rs`; test `a_whole_number_is_refused_by_what_was_written_instead` in `crates/atomos-yaml/tests/serde.rs`; test `every_construct_left_out_is_refused_by_a_text_that_writes_it` in `crates/atomos-yaml/tests/grammar.rs`; test `where_a_value_of_any_kind_goes_a_word_other_readers_type_is_refused` in `crates/atomos-yaml/tests/serde.rs` |
| S-FILE-5 | [The files](schema/rules.md#the-files) | test `a_whole_value_takes_its_variable_s_value_with_its_kind` in `crates/atomos-config/tests/substitution.rs`; test `the_variables_are_read_out_of_a_file_whose_values_are_not_yet_put_in` in `crates/atomos-config/tests/schema/variables.rs` |
| S-DATA-1 | [Three kinds of data](schema/rules.md#three-kinds-of-data) | review: the book holds it by review: a word's sense is not a program's to judge; the manual's terminology holds `device vault` as a term |
| S-DATA-2 | [Three kinds of data](schema/rules.md#three-kinds-of-data) | review: the schema's types hold it by construction, no block having a key for a person or a client device, and `tests/spellings.rs` refuses `client_groups` without naming the rule; people and devices as runtime data until M6.10 |
| S-DATA-3 | [Three kinds of data](schema/rules.md#three-kinds-of-data) | review: the book holds it by review: a word's sense is not a program's to judge; the manual's terminology holds `device vault` as a term |
| S-DATA-4 | [Three kinds of data](schema/rules.md#three-kinds-of-data) | review: the administrator list's type holds it by construction, a right one of its five words (decision 0096), and no test names it; a person's rights through a role until M6.10 |
| S-DATA-5 | [Three kinds of data](schema/rules.md#three-kinds-of-data) | review: until M9.17 |
| S-DATA-6 | [Three kinds of data](schema/rules.md#three-kinds-of-data) | review: until M9.17 |
| S-DATA-7 | [Three kinds of data](schema/rules.md#three-kinds-of-data) | review: until M9.14 |
| S-WORD-1 | [Words](schema/rules.md#words) | review: the book holds it by review: a word's sense or a block's design is not a program's to judge |
| S-WORD-2 | [Words](schema/rules.md#words) | review: the book holds it by review: a word's sense or a block's design is not a program's to judge |
| S-WORD-3 | [Words](schema/rules.md#words) | test `a_row_out_of_the_glossary_s_form_is_refused_with_its_word` in `crates/atomos-config/tests/glossary.rs`; test `a_row_outside_the_glossary_s_closed_sets_is_refused_at_its_line` in `crates/atomos-config/tests/glossary.rs`; test `a_row_without_what_its_source_requires_is_refused_with_its_word` in `crates/atomos-config/tests/glossary.rs`; test `every_row_of_the_glossary_names_its_source_as_its_kind_requires` in `crates/atomos-config/tests/glossary.rs`; test `the_rulebook_s_glossary_is_the_one_its_data_generates` in `crates/atomos-config/tests/glossary.rs` |
| S-WORD-4 | [Words](schema/rules.md#words) | review: until M3.179 |
| S-WORD-5 | [Words](schema/rules.md#words) | review: until M3.179 |
| S-WORD-6 | [Words](schema/rules.md#words) | test `a_word_of_several_homes_names_one_noun_in_each` in `crates/atomos-config/tests/layout.rs` |
| S-WORD-7 | [Words](schema/rules.md#words) | test `a_key_short_of_the_rules_words_is_found_with_its_reason` in `crates/atomos-config/tests/schema_fields.rs`; test `every_key_is_a_word_of_the_rules` in `crates/atomos-config/tests/schema_fields.rs` |
| S-WORD-8 | [Words](schema/rules.md#words) | review: the schema's types hold it by each enumeration's `rename_all`, a construction no test names (cheap: a test over the schema's enumerations that every word is snake_case or its owner's spelling) |
| S-BLOCK-1 | [Blocks](schema/rules.md#blocks) | review: the book holds it by review: a word's sense or a block's design is not a program's to judge |
| S-BLOCK-2 | [Blocks](schema/rules.md#blocks) | review: the book holds it by review: a word's sense or a block's design is not a program's to judge |
| S-BLOCK-3 | [Blocks](schema/rules.md#blocks) | review: the book holds it by review: a word's sense or a block's design is not a program's to judge |
| S-NAME-1 | [Names](schema/rules.md#names) | test `a_name_is_one_grammar_for_everything_the_operator_names` in `crates/atomos-config/src/schema/units.rs`; test `network_names_that_cannot_be_interface_aliases_are_rejected` in `crates/atomos-config/tests/schema/networks.rs` |
| S-NAME-2 | [Names](schema/rules.md#names) | test `a_class_is_refused_an_entry_the_build_keeps_for_one_machine` in `crates/atomos-config/tests/project/classes.rs`; test `a_link_named_as_a_pod_s_interface_is_refused_at_its_name` in `crates/atomos-config/tests/project/links.rs`; test `network_names_that_cannot_be_interface_aliases_are_rejected` in `crates/atomos-config/tests/schema/networks.rs` |
| S-NAME-3 | [Names](schema/rules.md#names) | test `a_machine_and_a_network_of_one_name_are_refused_naming_both` in `crates/atomos-config/tests/project/networks.rs`; test `two_networks_under_one_name_are_rejected_at_the_second` in `crates/atomos-config/tests/coherence/networks.rs`; test `two_pools_under_one_name_are_rejected` in `crates/atomos-config/tests/coherence/storage.rs` |
| S-NAME-4 | [Names](schema/rules.md#names) | test `a_machine_that_only_joins_networks_needs_no_domain` in `crates/atomos-config/tests/coherence/networks.rs`; test `a_machine_that_serves_a_network_needs_the_instance_s_domain` in `crates/atomos-config/tests/coherence/networks.rs` |
| S-NAME-5 | [Names](schema/rules.md#names) | test `a_name_another_machine_serves_or_reaches_is_refused_at_a_subdomain` in `crates/atomos-config/tests/project/networks.rs`; test `a_name_the_machine_serves_under_a_network_s_subdomain_is_refused` in `crates/atomos-config/tests/coherence/networks.rs`; test `a_subdomain_that_is_a_machine_s_name_is_refused_across_the_project` in `crates/atomos-config/tests/project/networks.rs` |
| S-VALUE-1 | [Values](schema/rules.md#values) | test `a_duration_has_one_unit_and_minutes_are_min` in `crates/atomos-config/src/schema/units.rs`; test `a_rate_counts_packets_or_bytes_over_a_second_a_minute_or_an_hour` in `crates/atomos-config/src/schema/units.rs`; test `a_size_is_a_whole_number_and_a_binary_unit_and_nothing_else` in `crates/atomos-config/src/schema/units.rs`; test `a_time_of_day_is_written_unquoted_in_a_field_that_says_its_kind` in `crates/atomos-config/src/schema/units.rs`; test `a_truth_value_is_true_or_false_written_plain` in `crates/atomos-yaml/tests/serde.rs`; test `what_is_no_entry_of_speaks_is_refused_at_its_line_saying_what_to_write` in `crates/atomos-config/tests/services.rs` |
| S-VALUE-2 | [Values](schema/rules.md#values) | review: the schema's types hold it by construction, one type and one reader per kind, and no test names it; the port's two types end with M3.177 |
| S-SHAPE-1 | [Shapes](schema/rules.md#shapes) | review: until M3.179 |
| S-SHAPE-2 | [Shapes](schema/rules.md#shapes) | review: until M3.179 |
| S-SHAPE-3 | [Shapes](schema/rules.md#shapes) | review: until M3.179 |
| S-SHAPE-4 | [Shapes](schema/rules.md#shapes) | review: until M3.179 |
| S-SHAPE-5 | [Shapes](schema/rules.md#shapes) | review: until M3.179 |
| S-SHAPE-6 | [Shapes](schema/rules.md#shapes) | review: the schema's types hold it by construction, and no test names it |
| S-SHAPE-7 | [Shapes](schema/rules.md#shapes) | review: the schema's types hold it by construction, and no test names it |
| S-SHAPE-8 | [Shapes](schema/rules.md#shapes) | review: the schema's types hold it by construction, and no test names it; the `tls_name: none` part comes with M3.178 |
| S-BOOLEAN-1 | [Yes, no, or one of several](schema/rules.md#yes-no-or-one-of-several) | review: withdrawn into S-BOOLEAN-6, which holds it; its bullet keeps the reason, nothing left to hold |
| S-BOOLEAN-2 | [Yes, no, or one of several](schema/rules.md#yes-no-or-one-of-several) | review: the book holds it by review: a word's sense or a block's design is not a program's to judge |
| S-BOOLEAN-3 | [Yes, no, or one of several](schema/rules.md#yes-no-or-one-of-several) | test `a_written_weakening_holds_the_build_on_every_machine_until_acknowledged` in `crates/atomos-config/tests/warnings.rs` |
| S-BOOLEAN-4 | [Yes, no, or one of several](schema/rules.md#yes-no-or-one-of-several) | review: the book holds it by review: a word's sense or a block's design is not a program's to judge |
| S-BOOLEAN-5 | [Yes, no, or one of several](schema/rules.md#yes-no-or-one-of-several) | review: the book holds it by review: a word's sense or a block's design is not a program's to judge |
| S-BOOLEAN-6 | [Yes, no, or one of several](schema/rules.md#yes-no-or-one-of-several) | test `a_key_short_of_the_rules_words_is_found_with_its_reason` in `crates/atomos-config/tests/schema_fields.rs`; test `every_key_is_a_word_of_the_rules` in `crates/atomos-config/tests/schema_fields.rs` |
| S-CLASS-9 | [Defaults and absence](schema/rules.md#defaults-and-absence) | test `each_way_the_table_is_broken_is_found_as_its_rule_says` in `crates/atomos-config/tests/field_kinds.rs`; test `every_field_is_a_row_of_its_file_s_section_with_its_kind_and_its_absence` in `crates/atomos-config/tests/field_kinds.rs` |
| S-CLASS-10 | [Defaults and absence](schema/rules.md#defaults-and-absence) | review: until M3.56 |
| S-CLASS-11 | [The kinds](schema/rules.md#the-kinds) | test `each_way_the_table_is_broken_is_found_as_its_rule_says` in `crates/atomos-config/tests/field_kinds.rs`; test `every_field_is_a_row_of_its_file_s_section_with_its_kind_and_its_absence` in `crates/atomos-config/tests/field_kinds.rs` |
| S-CLASS-12 | [The kinds](schema/rules.md#the-kinds) | test `a_removed_key_is_a_key_of_no_block_but_as_its_refusal` in `crates/atomos-config/tests/spellings.rs`; test `each_removed_field_is_refused_at_its_line_with_what_follows_it` in `crates/atomos-config/tests/choices.rs`; test `each_way_the_table_is_broken_is_found_as_its_rule_says` in `crates/atomos-config/tests/field_kinds.rs`; test `every_field_is_a_row_of_its_file_s_section_with_its_kind_and_its_absence` in `crates/atomos-config/tests/field_kinds.rs`; test `postgres_is_no_key_and_cloudnativepg_in_k3s_is_said` in `crates/atomos-config/tests/spellings.rs` |
| S-CLASS-13 | [The kinds](schema/rules.md#the-kinds) | test `each_way_the_table_is_broken_is_found_as_its_rule_says` in `crates/atomos-config/tests/field_kinds.rs`; test `every_field_is_a_row_of_its_file_s_section_with_its_kind_and_its_absence` in `crates/atomos-config/tests/field_kinds.rs` |
| S-CLASS-1 | [The rules](schema/rules.md#the-rules) | test `a_field_written_with_nothing_in_it_is_refused_by_its_path` in `crates/atomos-config/tests/schema/reading.rs`; test `an_empty_list_that_says_something_of_its_own_is_kept` in `crates/atomos-config/tests/schema/reading.rs` |
| S-CLASS-2 | [The rules](schema/rules.md#the-rules) | review: the book holds it by review where a recommendation is chosen: what protects best is a judgement |
| S-CLASS-3 | [The rules](schema/rules.md#the-rules) | review: until M3.56 |
| S-CLASS-4 | [The rules](schema/rules.md#the-rules) | test `a_bond_an_account_and_an_application_s_display_are_facts_written` in `crates/atomos-config/tests/choices.rs` |
| S-CLASS-5 | [The rules](schema/rules.md#the-rules) | review: until M3.56 |
| S-CLASS-6 | [The rules](schema/rules.md#the-rules) | test `a_pool_without_redundancy_is_a_finding_only_where_the_risk_analysis_requires_it` in `crates/atomos-config/tests/warnings.rs`; test `a_written_weakening_holds_the_build_on_every_machine_until_acknowledged` in `crates/atomos-config/tests/warnings.rs` |
| S-CLASS-7 | [The rules](schema/rules.md#the-rules) | test `every_choice_missing_is_refused_at_once` in `crates/atomos-config/tests/choices.rs`; test `no_example_writes_the_standard` in `crates/atomos-config/tests/defaults.rs`; test `the_table_s_defaults_are_the_schema_s` in `crates/atomos-config/tests/defaults.rs` |
| S-CLASS-8 | [The rules](schema/rules.md#the-rules) | test `a_way_out_the_project_derives_is_said_and_one_of_the_machine_s_own_is_not` in `crates/atomos-config/tests/decisions.rs`; test `a_way_out_written_on_the_derived_one_states_it_and_on_another_is_refused` in `crates/atomos-config/tests/project/routes.rs` |
| S-CLASS-14 | [The rules](schema/rules.md#the-rules) | test `a_choice_written_where_it_does_not_apply_is_refused_at_its_line` in `crates/atomos-config/tests/choices.rs` |
| S-CLASS-15 | [The rules](schema/rules.md#the-rules) | test `a_bond_an_account_and_an_application_s_display_are_facts_written` in `crates/atomos-config/tests/choices.rs`; test `a_list_that_says_one_thing_twice_is_refused_at_the_second` in `crates/atomos-config/tests/schema/reading.rs`; test `the_standard_s_fifteen_written_is_turned_away` in `crates/atomos-config/src/schema/passwords.rs`; test `two_networks_under_one_name_are_rejected_at_the_second` in `crates/atomos-config/tests/coherence/networks.rs` |
| S-CLASS-16 | [The rules](schema/rules.md#the-rules) | test `every_example_writes_every_choice_that_applies` in `crates/atomos-config/tests/defaults.rs`; test `what_is_the_project_s_is_refused_in_a_machine_s_file` in `crates/atomos-config/tests/project/machines.rs`; test `what_is_the_project_s_to_say_is_no_key_of_a_machine_s_file` in `crates/atomos-config/tests/spellings.rs` |
| S-REF-1 | [References](schema/rules.md#references) | test `a_route_naming_an_undeclared_network_is_refused` in `crates/atomos-config/tests/coherence/firewall.rs` |
| S-REF-2 | [References](schema/rules.md#references) | review: until M3.179 |
| S-REF-3 | [References](schema/rules.md#references) | test `an_allowance_narrowed_to_a_machine_that_asks_nobody_upstream_is_refused` in `crates/atomos-config/tests/threats.rs`; test `an_allowance_no_machine_of_it_serves_the_clients_of_is_refused_at_its_line` in `crates/atomos-config/tests/threats.rs` |
| S-REF-4 | [References](schema/rules.md#references) | review: the schema's types hold it by construction, and no test names it |
| S-REF-5 | [References](schema/rules.md#references) | test `a_route_naming_an_undeclared_network_is_refused` in `crates/atomos-config/tests/coherence/firewall.rs`; test `ssh_cannot_answer_on_an_undeclared_network` in `crates/atomos-config/tests/coherence/ssh.rs` |
| S-INSTANCE-1 | [Single machine or class](schema/rules.md#single-machine-or-class) | test `a_project_is_held_to_its_own_rules` in `crates/atomos-config/tests/project/machines.rs` |
| S-INSTANCE-2 | [Single machine or class](schema/rules.md#single-machine-or-class) | test `a_class_is_refused_a_tunnel_s_key` in `crates/atomos-config/tests/project/classes.rs`; test `a_class_takes_its_address_from_dhcp_and_provides_nothing` in `crates/atomos-config/tests/project/machines.rs`; test `a_link_is_refused_at_its_line_where_it_cannot_be_one` in `crates/atomos-config/tests/project/links.rs` |
| S-INSTANCE-3 | [Single machine or class](schema/rules.md#single-machine-or-class) | test `a_pair_is_known_by_its_name_and_each_member_by_its_own` in `crates/atomos-config/tests/project/pair.rs`; test `a_pair_is_read_as_its_two_members` in `crates/atomos-config/tests/project/pair.rs` |
| S-INSTANCE-4 | [Single machine or class](schema/rules.md#single-machine-or-class) | test `a_class_is_refused_a_tunnel_s_key` in `crates/atomos-config/tests/project/classes.rs`; test `a_class_is_refused_an_entry_the_build_keeps_for_one_machine` in `crates/atomos-config/tests/project/classes.rs`; test `a_class_s_file_is_refused_a_card_s_hardware_address` in `crates/atomos-config/tests/project/classes.rs`; test `a_class_s_file_is_refused_a_host_name_of_its_own` in `crates/atomos-config/tests/project/classes.rs`; test `a_class_s_vault_holds_only_what_every_device_shares` in `crates/atomos-config/tests/project/classes.rs`; test `what_only_a_single_machine_may_say_is_refused_in_a_class` in `crates/atomos-config/tests/project/machines.rs` |
| S-INSTANCE-5 | [Single machine or class](schema/rules.md#single-machine-or-class) | test `a_class_s_data_no_hub_pulls_is_said_with_where_it_goes_instead` in `crates/atomos-config/tests/backup.rs`; test `a_class_s_vault_holds_only_what_every_device_shares` in `crates/atomos-config/tests/project/classes.rs`; test `a_pool_that_holds_the_backups_makes_its_machine_the_hub_that_pulls_its_site` in `crates/atomos-config/tests/backup.rs` |
| S-REACH-1 | [Reachability](schema/rules.md#reachability) | test `each_port_is_opened_on_each_network_it_is_reached_from_and_on_no_other` in `crates/atomos-config/tests/services.rs`; test `ssh_cannot_answer_on_an_undeclared_network` in `crates/atomos-config/tests/coherence/ssh.rs` |
| S-REACH-2 | [Reachability](schema/rules.md#reachability) | test `what_the_internet_reaches_is_said_where_it_has_no_business_there` in `crates/atomos-config/src/caveats.rs`; test `what_the_internet_reaches_is_said_where_there_is_an_internet` in `crates/atomos-config/tests/decisions.rs` |
| S-REACH-3 | [Reachability](schema/rules.md#reachability) | test `a_route_from_a_network_the_internet_reaches_into_is_refused` in `crates/atomos-config/tests/coherence/firewall.rs` |
| S-REACH-4 | [Reachability](schema/rules.md#reachability) | review: the schema's types hold it by construction, `reachable_from` the one field that opens, and no test names it beyond the removed `ports` |
| S-SECRET-1 | [Secrets](schema/rules.md#secrets) | test `a_passphrase_written_out_is_refused_and_never_repeated` in `crates/atomos-config/tests/schema/vault_ref.rs`; test `every_secret_a_configuration_names_is_collected_in_one_place` in `crates/atomos-config/tests/schema/vault_ref.rs`; test `the_pppoe_password_is_a_vault_reference_and_not_a_password` in `crates/atomos-config/tests/schema/networks.rs` |
| S-SECRET-2 | [Secrets](schema/rules.md#secrets) | test `a_wireguard_peer_is_a_name_an_address_and_a_public_key_or_generate` in `crates/atomos-config/tests/schema/wireguard.rs`; test `root_logs_in_by_a_generated_key_or_by_a_key_of_its_own` in `crates/atomos-config/tests/coherence/ssh.rs` |
| S-SECRET-3 | [Secrets](schema/rules.md#secrets) | test `a_class_is_refused_a_tunnel_s_key` in `crates/atomos-config/tests/project/classes.rs`; test `a_class_is_refused_an_entry_the_build_keeps_for_one_machine` in `crates/atomos-config/tests/project/classes.rs` |
| S-SECRET-4 | [Secrets](schema/rules.md#secrets) | test `a_password_is_for_an_outside_system_alone` in `crates/atomos-config/tests/workloads/references.rs` |
| S-ACK-1 | [Acknowledging a deviation](schema/rules.md#acknowledging-a-deviation) | test `every_identifier_is_one_entry_s_and_written_as_a_page_is_named` in `crates/atomos-config/src/warnings.rs`; test `information_is_said_as_a_note_and_nothing_else_is` in `crates/atomos-config/src/warnings.rs` |
| S-ACK-2 | [Acknowledging a deviation](schema/rules.md#acknowledging-a-deviation) | test `a_written_weakening_holds_the_build_on_every_machine_until_acknowledged` in `crates/atomos-config/tests/warnings.rs`; test `information_is_said_as_a_note_and_nothing_else_is` in `crates/atomos-config/src/warnings.rs` |
| S-ACK-3 | [Acknowledging a deviation](schema/rules.md#acknowledging-a-deviation) | test `a_pool_without_redundancy_is_a_finding_only_where_the_risk_analysis_requires_it` in `crates/atomos-config/tests/warnings.rs`; test `a_written_weakening_holds_the_build_on_every_machine_until_acknowledged` in `crates/atomos-config/tests/warnings.rs` |
| S-ACK-4 | [Acknowledging a deviation](schema/rules.md#acknowledging-a-deviation) | test `a_subject_is_written_where_its_entry_has_one_and_nowhere_else` in `crates/atomos-config/tests/warnings.rs`; test `a_warning_acknowledged_with_a_reason_is_said_as_acknowledged` in `crates/atomos-config/tests/warnings.rs`; test `an_acknowledgement_answers_the_facts_it_names_until_they_change_or_it_expires` in `crates/atomos-config/tests/warnings.rs` |
| S-ACK-5 | [Acknowledging a deviation](schema/rules.md#acknowledging-a-deviation) | test `information_and_an_error_cannot_be_acknowledged` in `crates/atomos-config/tests/warnings.rs`; test `what_the_operation_met_cannot_be_acknowledged` in `crates/atomos-config/tests/warnings.rs` |
| S-ACK-6 | [Acknowledging a deviation](schema/rules.md#acknowledging-a-deviation) | test `an_acknowledgement_nothing_answers_is_refused_once_every_finding_is_known` in `crates/atomos-config/tests/warnings.rs`; test `an_acknowledgement_of_a_warning_raised_no_more_is_refused_saying_why` in `crates/atomos-config/tests/warnings.rs` |
| S-ACK-7 | [Acknowledging a deviation](schema/rules.md#acknowledging-a-deviation) | test `the_project_acknowledges_a_warning_raised_at_its_own_lines` in `crates/atomos-config/tests/warnings.rs`; test `the_project_does_not_acknowledge_what_a_machine_s_own_lines_raise` in `crates/atomos-config/tests/warnings.rs` |
| S-DERIVE-1 | [Derived, and said](schema/rules.md#derived-and-said) | test `a_machine_s_host_name_is_its_name_in_the_project_and_a_class_s_device_s_is_derived` in `crates/atomos-config/tests/decisions.rs`; test `an_address_nothing_writes_and_no_name_leads_to_is_said_with_where_it_comes_from` in `crates/atomos-config/tests/decisions.rs` |
| S-DERIVE-2 | [Derived, and said](schema/rules.md#derived-and-said) | test `a_machine_s_host_name_is_its_name_in_the_project_and_a_class_s_device_s_is_derived` in `crates/atomos-config/tests/decisions.rs`; test `a_way_out_the_project_derives_is_said_and_one_of_the_machine_s_own_is_not` in `crates/atomos-config/tests/decisions.rs`; test `an_address_nothing_writes_and_no_name_leads_to_is_said_with_where_it_comes_from` in `crates/atomos-config/tests/decisions.rs` |
| S-DERIVE-3 | [Derived, and said](schema/rules.md#derived-and-said) | review: the schema's types hold it by construction, holding no loop, condition or override, and no test names it |
| S-ERROR-1 | [Errors](schema/rules.md#errors) | review: until M3.179 |
| S-SUBST-1 | [Substitution](schema/rules.md#substitution) | test `the_variables_are_read_out_of_a_file_whose_values_are_not_yet_put_in` in `crates/atomos-config/tests/schema/variables.rs`; test `what_a_value_holds_is_never_substituted_again` in `crates/atomos-config/tests/substitution.rs` |
| S-SUBST-2 | [Substitution](schema/rules.md#substitution) | test `a_key_is_never_substituted` in `crates/atomos-config/tests/substitution.rs`; test `a_list_or_a_table_inside_text_is_refused_at_its_opening` in `crates/atomos-config/tests/substitution.rs`; test `a_whole_value_takes_its_variable_s_value_with_its_kind` in `crates/atomos-config/tests/substitution.rs` |
| S-SUBST-3 | [Substitution](schema/rules.md#substitution) | test `a_variable_that_refers_to_another_variable_is_refused_at_its_opening` in `crates/atomos-config/tests/schema/variables.rs`; test `what_a_value_holds_is_never_substituted_again` in `crates/atomos-config/tests/substitution.rs` |
| S-SUBST-4 | [Substitution](schema/rules.md#substitution) | test `a_name_the_project_and_a_machine_both_declare_is_refused_naming_both` in `crates/atomos-config/tests/substitution.rs`; test `a_variable_needs_exactly_one_source` in `crates/atomos-config/tests/schema/variables.rs`; test `a_variable_nothing_uses_is_refused_at_its_name` in `crates/atomos-config/tests/substitution.rs` |
| S-SUBST-5 | [Substitution](schema/rules.md#substitution) | test `a_name_nobody_declared_is_refused_with_the_names_near_it` in `crates/atomos-config/tests/substitution.rs`; test `a_refusal_of_a_value_put_in_names_its_opening_and_the_variable` in `crates/atomos-config/tests/substitution.rs` |
| S-FORM-1 | [The canonical form](schema/rules.md#the-canonical-form) | review: until M3.183 |
| S-EXTEND-1 | [Extending the language](schema/rules.md#extending-the-language) | review: the book holds it by the checks of every rule above and by review for a word's meaning: a new block's design is a judgement |
| S-DOC-1 | [The documentation](schema/rules.md#the-documentation) | test `the_rulebook_s_glossary_is_the_one_its_data_generates` in `crates/atomos-config/tests/glossary.rs` |
| S-DOC-2 | [The documentation](schema/rules.md#the-documentation) | test `every_configuration_the_repository_keeps_passes_the_check` in `crates/atomos-config/tests/configurations.rs`; test `every_example_in_a_module_page_is_what_it_says_it_is` in `crates/atomos-config/tests/documented.rs` |
| S-DOC-3 | [The documentation](schema/rules.md#the-documentation) | test `every_word_the_manual_s_terms_write_is_a_word_of_the_glossary` in `crates/atomos-config/tests/glossary.rs` |

## The rules of `docs/desktop/rules.md`

| Rule | Where | Held by |
| --- | --- | --- |
| R1.1 | [1. What the atomos Desktop is](desktop/rules.md#1-what-the-atomos-desktop-is) | review: the book names no check: the owner's direction for the desktop, held by the reviewer against the table of what the page adds |
| R1.2 | [1. What the atomos Desktop is](desktop/rules.md#1-what-the-atomos-desktop-is) | review: the book names no check: the owner's direction for the desktop, held by the reviewer against the table of what the page adds |
| R1.3 | [1. What the atomos Desktop is](desktop/rules.md#1-what-the-atomos-desktop-is) | review: the book names no check: the owner's direction for the desktop, held by the reviewer against the table of what the page adds |
| R1.4 | [1. What the atomos Desktop is](desktop/rules.md#1-what-the-atomos-desktop-is) | review: the book names no check: the owner's direction for the desktop, held by the reviewer against the table of what the page adds |
| R1.5 | [1. What the atomos Desktop is](desktop/rules.md#1-what-the-atomos-desktop-is) | review: the book names no check: the owner's direction for the desktop, held by the reviewer against the table of what the page adds |
| R1.6 | [1. What the atomos Desktop is](desktop/rules.md#1-what-the-atomos-desktop-is) | test `night_light_is_found_nowhere` in `crates/atomos-system-settings-model/src/panel.rs` |
| R1.7 | [1. What the atomos Desktop is](desktop/rules.md#1-what-the-atomos-desktop-is) | review: the book names no check: the owner's direction for the desktop, held by the reviewer against the table of what the page adds |
| R1.8 | [1. What the atomos Desktop is](desktop/rules.md#1-what-the-atomos-desktop-is) | rule R1.8 (P) |
| R2.1 | [2. Targets and bindings](desktop/rules.md#2-targets-and-bindings) | review: the book names no check of its own: the workspace's dependencies and the `deprecated` lint are CONTRIBUTING's checks, naming their own ids (cheap: a manifest check that every desktop crate takes gtk4 and libadwaita from the workspace at the feature levels) |
| R2.2 | [2. Targets and bindings](desktop/rules.md#2-targets-and-bindings) | review: the book names no check of its own: the workspace's dependencies and the `deprecated` lint are CONTRIBUTING's checks, naming their own ids (cheap: a manifest check that every desktop crate takes gtk4 and libadwaita from the workspace at the feature levels) |
| R2.3 | [2. Targets and bindings](desktop/rules.md#2-targets-and-bindings) | test `the_modes_carry_libadwaita_s_nicks` in `crates/atomos-desktop-kit/src/sidebar/mode.rs` |
| R3.1 | [3. The workspace and the crates](desktop/rules.md#3-the-workspace-and-the-crates) | review: the book names the direction table of ci/legacy.sh and CONTRIBUTING section 5, whose checks name CONTRIBUTING's ids, not this one |
| R3.2 | [3. The workspace and the crates](desktop/rules.md#3-the-workspace-and-the-crates) | review: the book names no check: a crate's layout is held by review against the table of what the page adds (cheap: a tree check that an app is a model crate and a program crate, a widget one module) |
| R3.3 | [3. The workspace and the crates](desktop/rules.md#3-the-workspace-and-the-crates) | review: the book names no check: a crate's layout is held by review against the table of what the page adds (cheap: a tree check that an app is a model crate and a program crate, a widget one module) |
| R3.4 | [3. The workspace and the crates](desktop/rules.md#3-the-workspace-and-the-crates) | review: the book names no check: a crate's layout is held by review against the table of what the page adds (cheap: a tree check that an app is a model crate and a program crate, a widget one module) |
| R3.5 | [3. The workspace and the crates](desktop/rules.md#3-the-workspace-and-the-crates) | review: the book names no check: a crate's layout is held by review against the table of what the page adds (cheap: a tree check that an app is a model crate and a program crate, a widget one module) |
| R4.1 | [4. Model, ViewModel and View](desktop/rules.md#4-model-viewmodel-and-view) | review: the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review |
| R4.2 | [4. Model, ViewModel and View](desktop/rules.md#4-model-viewmodel-and-view) | review: the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review |
| R4.3 | [4. Model, ViewModel and View](desktop/rules.md#4-model-viewmodel-and-view) | review: the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review |
| R4.4 | [4. Model, ViewModel and View](desktop/rules.md#4-model-viewmodel-and-view) | review: the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review |
| R4.5 | [4. Model, ViewModel and View](desktop/rules.md#4-model-viewmodel-and-view) | review: the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review |
| R4.6 | [4. Model, ViewModel and View](desktop/rules.md#4-model-viewmodel-and-view) | review: the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review |
| R4.7 | [4. Model, ViewModel and View](desktop/rules.md#4-model-viewmodel-and-view) | review: the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review |
| R5.1 | [5. Interface definitions](desktop/rules.md#5-interface-definitions) | review: the book names no check: held by review (cheap: a tree check refusing Blueprint files and GResource bundles in desktop crates) |
| R5.2 | [5. Interface definitions](desktop/rules.md#5-interface-definitions) | review: the book names no check: held by review (cheap: a tree check refusing Blueprint files and GResource bundles in desktop crates) |
| R5.3 | [5. Interface definitions](desktop/rules.md#5-interface-definitions) | review: the book names no check: held by review (cheap: a tree check refusing Blueprint files and GResource bundles in desktop crates) |
| R5.4 | [5. Interface definitions](desktop/rules.md#5-interface-definitions) | review: the book names no check: held by review (cheap: a tree check refusing Blueprint files and GResource bundles in desktop crates) |
| R5.5 | [5. Interface definitions](desktop/rules.md#5-interface-definitions) | review: the book names no check: held by review (cheap: a tree check refusing Blueprint files and GResource bundles in desktop crates) |
| R5.6 | [5. Interface definitions](desktop/rules.md#5-interface-definitions) | review: no test holds that every template is built: the apps' window tests build them on their way, and coverage shows it, but none fails for a template left out; review of each app's templates |
| R6.1 | [6. GObject types](desktop/rules.md#6-gobject-types) | review: the book names no check: where a GObject type is needed and how a closure holds a widget are judged in review |
| R6.2 | [6. GObject types](desktop/rules.md#6-gobject-types) | review: the book names no check: where a GObject type is needed and how a closure holds a widget are judged in review |
| R6.3 | [6. GObject types](desktop/rules.md#6-gobject-types) | review: held by `#![forbid(unsafe_code)]` and the unsafe stage, whose conformance rule names CONTRIBUTING's ids, not this one (cheap: add it to that rule's verifies) |
| R6.4 | [6. GObject types](desktop/rules.md#6-gobject-types) | review: the book names no check: where a GObject type is needed and how a closure holds a widget are judged in review |
| R6.5 | [6. GObject types](desktop/rules.md#6-gobject-types) | rule R6.5 (S) |
| R6.6 | [6. GObject types](desktop/rules.md#6-gobject-types) | test `a_number_moves_within_its_range` in `crates/atomos-desktop-testkit/src/properties.rs`; test `each_step_is_told_where_it_changes_and_never_where_not` in `crates/atomos-desktop-testkit/src/properties.rs` |
| R7.1 | [7. Actions and keys](desktop/rules.md#7-actions-and-keys) | review: the book names no check: whether an app takes the kit's actions and dialog is judged in review |
| R7.2 | [7. Actions and keys](desktop/rules.md#7-actions-and-keys) | review: the book names no check: whether an app takes the kit's actions and dialog is judged in review |
| R7.3 | [7. Actions and keys](desktop/rules.md#7-actions-and-keys) | test `keys_broken` in `crates/atomos-desktop-testkit/tests/conformance.rs`; test `keys_kept` in `crates/atomos-desktop-testkit/tests/conformance.rs` |
| R7.4 | [7. Actions and keys](desktop/rules.md#7-actions-and-keys) | review: the book names no check: whether an app takes the kit's actions and dialog is judged in review |
| R8.1 | [8. Settings](desktop/rules.md#8-settings) | review: the apps' window tests hold the enumeration nicks alone; that the schema id is the app id, its path, its gettext-domain and every key's summary and description is review of each schema |
| R8.2 | [8. Settings](desktop/rules.md#8-settings) | review: the book names no check: how settings are opened and written is judged in review (cheap: clippy's disallowed methods for `gio::Settings::new` and `delay`) |
| R8.3 | [8. Settings](desktop/rules.md#8-settings) | review: the book names no check: how settings are opened and written is judged in review (cheap: clippy's disallowed methods for `gio::Settings::new` and `delay`) |
| R8.4 | [8. Settings](desktop/rules.md#8-settings) | test `compiled_schema` in `crates/atomos-archive-manager/tests/window.rs`; test `compiled_schema` in `crates/atomos-calculator/tests/window.rs`; test `compiled_schema` in `crates/atomos-camera/tests/window/application.rs`; test `compiled_schema` in `crates/atomos-clocks/tests/window/faces.rs`; test `compiled_schema` in `crates/atomos-console/tests/window.rs`; test `compiled_schema` in `crates/atomos-document-scanner/tests/window/application.rs`; test `compiled_schema` in `crates/atomos-files/tests/window/drawn.rs`; test `compiled_schema` in `crates/atomos-sound-recorder/tests/window/application.rs`; test `compiled_schema` in `crates/atomos-system-monitor/tests/window/application.rs`; test `compiled_schema` in `crates/atomos-system-settings/tests/window/application.rs`; test `compiled_schema` in `crates/atomos-text-editor/tests/window.rs`; test `compiled_schema` in `crates/atomos-weather/tests/window/application.rs`; test `the_shell_s_schema_is_the_compiled_fixture_s` in `crates/atomos-shell/tests/window/overview.rs` |
| R9.1 | [9. Translations](desktop/rules.md#9-translations) | review: the book names no check: an app's domain and its messages' constants are judged in review |
| R9.2 | [9. Translations](desktop/rules.md#9-translations) | test `a_value_is_never_read_for_placeholders` in `crates/atomos-gettext/src/filling.rs`; test `each_placeholder_takes_its_value` in `crates/atomos-gettext/src/filling.rs` |
| R9.3 | [9. Translations](desktop/rules.md#9-translations) | review: the book names no check: an app's domain and its messages' constants are judged in review |
| R9.4 | [9. Translations](desktop/rules.md#9-translations) | test `a_catalogue_that_is_not_the_template_s_says_each_difference` in `crates/atomos-desktop-testkit/src/translations/catalogues.rs`; test `a_template_that_is_missing_differs_or_is_no_catalogue_is_found` in `crates/atomos-desktop-testkit/src/translations/catalogues.rs`; test `interface_definitions_give_their_translatable_elements_in_the_order_of_their_names` in `crates/atomos-desktop-testkit/src/translations/template.rs` |
| R9.5 | [9. Translations](desktop/rules.md#9-translations) | rule R9.5 (P); test `a_row_that_names_no_message_or_is_out_of_the_template_s_order_is_found` in `crates/atomos-desktop-testkit/src/translations/catalogues.rs`; test `linguas_that_differs_from_the_complete_languages_and_a_listed_incomplete_language_are_found` in `crates/atomos-desktop-testkit/src/translations/catalogues.rs` |
| R9.6 | [9. Translations](desktop/rules.md#9-translations) | review: the book names no check: an app's domain and its messages' constants are judged in review |
| R10.1 | [10. Stylesheets and icons](desktop/rules.md#10-stylesheets-and-icons) | review: the book names no check: a stylesheet's place and Adwaita's classes first are judged in review |
| R10.2 | [10. Stylesheets and icons](desktop/rules.md#10-stylesheets-and-icons) | review: the book names no check: a stylesheet's place and Adwaita's classes first are judged in review |
| R10.3 | [10. Stylesheets and icons](desktop/rules.md#10-stylesheets-and-icons) | review: no test holds that icons come from Adwaita and the app's two icons alone: four apps have a resource oracle; review of each app's resources |
| R11.1 | [11. Names, roles and the keyboard](desktop/rules.md#11-names-roles-and-the-keyboard) | test `accessible` in `crates/atomos-greeter/tests/window.rs`; test `accessible` in `crates/atomos-polkit-agent/tests/window.rs`; test `character_code` in `crates/atomos-calculator/tests/window.rs`; test `compared_preferences` in `crates/atomos-system-monitor/tests/window/preferences.rs`; test `compared` in `crates/atomos-archive-manager/tests/window.rs`; test `compared` in `crates/atomos-document-scanner/tests/window/drawn.rs`; test `compared` in `crates/atomos-files/tests/window.rs`; test `compared` in `crates/atomos-system-monitor/tests/window/pages.rs`; test `dialog_compared` in `crates/atomos-archive-manager/tests/window.rs`; test `drawn_and_named` in `crates/atomos-camera/tests/window.rs`; test `drawn_and_named` in `crates/atomos-console/tests/window.rs`; test `drawn_and_named` in `crates/atomos-sound-recorder/tests/window.rs`; test `drawn_and_named` in `crates/atomos-system-monitor/tests/window/dialogs.rs`; test `drawn_and_named` in `crates/atomos-system-settings/tests/window.rs`; test `every_view` in `crates/atomos-calculator/tests/window.rs`; test `financial` in `crates/atomos-calculator/tests/window.rs`; test `german` in `crates/atomos-weather/tests/window/views.rs`; test `info_bar_named` in `crates/atomos-text-editor/tests/window/shell.rs`; test `looks` in `crates/atomos-clocks/tests/window.rs`; test `looks` in `crates/atomos-shell/tests/window.rs`; test `looks` in `crates/atomos-weather/tests/window.rs`; test `named` in `crates/atomos-text-editor/tests/window.rs`; test `pictures` in `crates/atomos-calculator/tests/window/history.rs`; test `preferences_chosen` in `crates/atomos-sound-recorder/tests/window/interaction.rs`; test `preferences` in `crates/atomos-calculator/tests/window.rs`; test `recorder_tree` in `crates/atomos-sound-recorder/tests/window/recording.rs`; test `smallest_window` in `crates/atomos-text-editor/tests/window/print_preview.rs` |
| R11.2 | [11. Names, roles and the keyboard](desktop/rules.md#11-names-roles-and-the-keyboard) | review: no test holds a custom widget's role, states, focus, activation by Enter and Space and focus ring; review of each custom widget |
| R11.3 | [11. Names, roles and the keyboard](desktop/rules.md#11-names-roles-and-the-keyboard) | review: the book names no check: an announcement where the focus is not is judged in review |
| R11.4 | [11. Names, roles and the keyboard](desktop/rules.md#11-names-roles-and-the-keyboard) | review: the keyboard walk (`child_focus`) is missing in six apps (camera, console, document scanner, greeter, polkit agent, system monitor), the dark and high-contrast pictures in some, and text scaled 1.5 in all but the clocks; review of each app until each has them |
| R11.5 | [11. Names, roles and the keyboard](desktop/rules.md#11-names-roles-and-the-keyboard) | review: the keyboard walk (`child_focus`) is missing in six apps (camera, console, document scanner, greeter, polkit agent, system monitor), the dark and high-contrast pictures in some, and text scaled 1.5 in all but the clocks; review of each app until each has them |
| R11.6 | [11. Names, roles and the keyboard](desktop/rules.md#11-names-roles-and-the-keyboard) | review: the keyboard walk (`child_focus`) is missing in six apps (camera, console, document scanner, greeter, polkit agent, system monitor), the dark and high-contrast pictures in some, and text scaled 1.5 in all but the clocks; review of each app until each has them |
| R12.1 | [12. Async work and threads](desktop/rules.md#12-async-work-and-threads) | review: the book names no check: where async code runs and what blocks the main thread are design judgements of review |
| R12.2 | [12. Async work and threads](desktop/rules.md#12-async-work-and-threads) | test `a_panic_of_the_work_is_its_result_after_what_it_sent` in `crates/atomos-desktop-kit/src/worker.rs`; test `a_zone_is_read_three_ways_and_an_unwatched_file_is_told` in `crates/atomos-system-clock/src/lib.rs` |
| R12.3 | [12. Async work and threads](desktop/rules.md#12-async-work-and-threads) | test `a_receiver_that_stops_cancels_the_work_and_receives_no_more` in `crates/atomos-desktop-kit/src/worker.rs`; test `an_owner_gone_while_its_work_runs_is_let_go_here_and_cancels_the_work` in `crates/atomos-desktop-kit/src/worker.rs` |
| R12.4 | [12. Async work and threads](desktop/rules.md#12-async-work-and-threads) | `clippy.toml` (C); test `a_failed_start_ends_in_its_error_and_is_said` in `crates/atomos-gstreamer/src/lib.rs`; test `gdk_s_value_transformations_are_registered_as_the_application_is_made` in `crates/atomos-desktop-kit/tests/transformations.rs`; test `gstreamer_is_started_once_with_every_lazy_transformation_and_said_unstarted_before` in `crates/atomos-gstreamer/tests/start.rs` |
| R12.5 | [12. Async work and threads](desktop/rules.md#12-async-work-and-threads) | `clippy.toml` (C) |
| R13.1 | [13. Errors](desktop/rules.md#13-errors) | review: the book names no check: an error's one boundary is a design judgement of review |
| R13.2 | [13. Errors](desktop/rules.md#13-errors) | test `bell_failing` in `crates/atomos-clocks/tests/window/alarms.rs`; test `bell_stream_failing` in `crates/atomos-clocks/tests/window/alarms.rs`; test `catalogue_offers` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `catalogue_reads` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `each_refusal_says_what_it_refuses` in `crates/atomos-shell-model/src/file_action.rs`; test `preview_failing` in `crates/atomos-clocks/tests/window/alarms.rs` |
| R13.3 | [13. Errors](desktop/rules.md#13-errors) | test `command_line` in `crates/atomos-archive-manager/tests/window.rs`; test `command_line` in `crates/atomos-calculator/tests/window.rs`; test `command_line` in `crates/atomos-files/tests/window/drawn.rs`; test `command_line` in `crates/atomos-text-editor/tests/window.rs`; test `program` in `crates/atomos-console/tests/window.rs`; test `unknown` in `crates/atomos-system-settings/tests/window/application.rs`; test `version` in `crates/atomos-camera/tests/window/application.rs`; test `version` in `crates/atomos-clocks/tests/window/application.rs`; test `version` in `crates/atomos-document-scanner/tests/window/application.rs`; test `version` in `crates/atomos-sound-recorder/tests/window/application.rs`; test `version` in `crates/atomos-system-monitor/tests/window/application.rs`; test `version` in `crates/atomos-system-settings/tests/window/application.rs`; test `version` in `crates/atomos-weather/tests/window/application.rs`; test `without_schema` in `crates/atomos-text-editor/tests/window/shell.rs`; test `without_settings` in `crates/atomos-calculator/tests/window/application.rs`; test `without_settings` in `crates/atomos-camera/tests/window/application.rs`; test `without_settings` in `crates/atomos-clocks/tests/window/application.rs`; test `without_settings` in `crates/atomos-document-scanner/tests/window/application.rs`; test `without_settings` in `crates/atomos-sound-recorder/tests/window/application.rs`; test `without_settings` in `crates/atomos-system-monitor/tests/window/application.rs`; test `without_settings` in `crates/atomos-system-settings/tests/window/application.rs`; test `without_settings` in `crates/atomos-weather/tests/window/application.rs` |
| R14.1 | [14. D-Bus](desktop/rules.md#14-d-bus) | test `every_call_is_a_method_of_the_introspection_and_reads_back_whole` in `crates/atomos-clocks-interface/src/interface.rs`; test `every_refusal_is_named_in_the_interface_s_own_errors` in `crates/atomos-clocks-interface/src/interface.rs` |
| R14.2 | [14. D-Bus](desktop/rules.md#14-d-bus) | review: a statement of decision 0041 as amended by 0150 in force, with no behaviour of its own to test |
| R14.3 | [14. D-Bus](desktop/rules.md#14-d-bus) | test `a_count_is_one_number_a_range_or_an_open_range_within_the_bound` in `crates/atomos-shell-model/src/file_action.rs`; test `a_declaration_of_every_required_key_reads_with_its_defaults` in `crates/atomos-shell-model/src/file_action.rs`; test `a_key_missing_repeated_or_unknown_refuses_the_declaration` in `crates/atomos-shell-model/src/file_action.rs`; test `a_name_too_long_or_with_a_hidden_character_is_refused` in `crates/atomos-shell-model/src/file_action.rs`; test `an_action_or_an_icon_that_is_no_name_is_refused` in `crates/atomos-shell-model/src/file_action.rs`; test `an_icon_and_changes_are_read_where_given` in `crates/atomos-shell-model/src/file_action.rs`; test `any_declaration_is_read_within_its_bounds_or_refused` in `crates/atomos-shell-model/tests/properties.rs`; test `catalogue_read_again` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `catalogue_reads` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `changes_is_true_or_false_alone` in `crates/atomos-shell-model/src/file_action.rs`; test `each_kind_is_declared_by_its_interface` in `crates/atomos-shell-model/src/provided.rs`; test `image_entries_alone` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `providers_held` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `read_file_action.rs` in `fuzz/targets/read_file_action.rs`; test `read_overtaken` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `the_kinds_declared_are_those_of_the_known_interfaces_each_once` in `crates/atomos-shell-model/src/provided.rs`; test `types_read_as_rfc_6838_writes_them_and_no_more_than_their_bound` in `crates/atomos-shell-model/src/file_action.rs` |
| R15.1 | [15. Tests](desktop/rules.md#15-tests) | review: its test (atomos-calculator-model tests/budget.rs) is written inside `proptest!`, whose functions the registry does not see (cheap: the Verifies on a plain #[test] beside it) |
| R15.2 | [15. Tests](desktop/rules.md#15-tests) | test `a_runtime_directory_is_removed_whole_or_its_removal_said` in `crates/atomos-desktop-testkit/src/display.rs`; test `each_test_is_a_trial_ignored_as_it_says` in `crates/atomos-desktop-testkit/src/harness.rs`; test `the_child_is_given_a_run_s_switches_and_nothing_of_a_session` in `crates/atomos-desktop-testkit/src/harness.rs` |
| R15.3 | [15. Tests](desktop/rules.md#15-tests) | rule R15.3 (P) |
| R15.4 | [15. Tests](desktop/rules.md#15-tests) | test `the_fonts_are_the_one_family_and_its_cache_the_display_s` in `crates/atomos-desktop-testkit/src/display.rs` |
| R15.5 | [15. Tests](desktop/rules.md#15-tests) | review: the book names no check of its own: coverage is CONTRIBUTING's stage, naming its own ids |
| R16.1 | [16. Performance](desktop/rules.md#16-performance) | review: the budgets are measured against GNOME into docs/measurements/, and no gate holds them yet |
| R16.2 | [16. Performance](desktop/rules.md#16-performance) | review: the budgets are measured against GNOME into docs/measurements/, and no gate holds them yet |
| R16.3 | [16. Performance](desktop/rules.md#16-performance) | review: the budgets are measured against GNOME into docs/measurements/, and no gate holds them yet |
| R18.1 | [18. Security](desktop/rules.md#18-security) | review: the book names no check: what an app may reach is the confinement's decisions (Q-576 and the like), judged in review |
| R18.2 | [18. Security](desktop/rules.md#18-security) | test `a_code_shaped_as_a_link_is_offered_exactly_where_it_is_one` in `crates/atomos-camera-model/tests/code.rs`; test `a_count_is_one_number_a_range_or_an_open_range_within_the_bound` in `crates/atomos-shell-model/src/file_action.rs`; test `a_key_missing_repeated_or_unknown_refuses_the_declaration` in `crates/atomos-shell-model/src/file_action.rs`; test `a_link_offered_is_printable_ascii_with_a_web_scheme` in `crates/atomos-camera-model/tests/code.rs`; test `a_name_too_long_or_with_a_hidden_character_is_refused` in `crates/atomos-shell-model/src/file_action.rs`; test `a_web_address_is_a_link_to_open` in `crates/atomos-camera-model/tests/code.rs`; test `an_action_named_as_the_menu_s_own_item_or_as_another_is_withheld` in `crates/atomos-shell-model/src/file_action.rs`; test `an_action_or_an_icon_that_is_no_name_is_refused` in `crates/atomos-shell-model/src/file_action.rs`; test `an_update_no_entry_could_take_waits_for_nobody` in `crates/atomos-shell-model/src/launcher.rs`; test `any_declaration_is_read_within_its_bounds_or_refused` in `crates/atomos-shell-model/tests/properties.rs`; test `calls_to_catch_up_past_the_bound_or_of_another_shape_are_refused` in `crates/atomos-search/tests/served.rs`; test `every_other_text_is_only_copied` in `crates/atomos-camera-model/tests/code.rs`; test `image_entries_alone` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `never_answering` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `one_app_s_many_connections_keep_no_other_app_off_the_dock` in `crates/atomos-shell-model/src/launcher.rs`; test `read_file_action.rs` in `fuzz/targets/read_file_action.rs`; test `types_read_as_rfc_6838_writes_them_and_no_more_than_their_bound` in `crates/atomos-shell-model/src/file_action.rs`; test `what_waits_and_who_is_held_are_bounded` in `crates/atomos-shell-model/src/launcher.rs` |
| R18.3 | [18. Security](desktop/rules.md#18-security) | review: the book names no check: what an app may reach is the confinement's decisions (Q-576 and the like), judged in review |
| R18.4 | [18. Security](desktop/rules.md#18-security) | review: the book names no check: what an app may reach is the confinement's decisions (Q-576 and the like), judged in review |
| R18.5 | [18. Security](desktop/rules.md#18-security) | review: the book names no check: what an app may reach is the confinement's decisions (Q-576 and the like), judged in review |
| R18.6 | [18. Security](desktop/rules.md#18-security) | test `a_focus_given_afresh_hears_no_key_held_before_it_nor_its_release` in `crates/atomos-wayland/tests/seat.rs`; test `a_frame_presented_for_another_showing_hands_no_question_the_keyboard` in `crates/atomos-compositor/src/desktop/prompt.rs`; test `a_key_held_before_the_question_shows_never_reaches_it` in `crates/atomos-compositor/tests/prompt.rs`; test `a_key_held_in_a_question_is_told_to_nobody_after_it` in `crates/atomos-compositor/tests/prompt.rs`; test `a_lock_ends_every_question_open_and_one_asked_while_locked_shows_above_it` in `crates/atomos-compositor/tests/prompt.rs`; test `a_popup_of_the_question_is_held_below_the_top_bar_s_region` in `crates/atomos-compositor/tests/prompt.rs`; test `a_question_is_above_every_client_every_output_dimmed_and_its_badge_in_the_top_bar` in `crates/atomos-compositor/tests/prompt.rs`; test `a_second_question_takes_the_keyboard_from_its_own_first_frame` in `crates/atomos-compositor/tests/prompt.rs`; test `an_announced_switch_ends_every_question_before_logind_is_asked` in `crates/atomos-compositor/tests/prompt.rs`; test `keys_reach_the_question_alone_whatever_takes_the_focus_meanwhile` in `crates/atomos-compositor/tests/prompt.rs`; test `leaving_the_front_ends_every_question_and_is_told` in `crates/atomos-compositor/tests/prompt.rs`; test `neither_the_input_method_nor_a_virtual_keyboard_reaches_a_question` in `crates/atomos-compositor/tests/prompt.rs`; test `no_question_outlives_a_lock_or_the_front` in `crates/atomos-compositor/tests/prompt.rs`; test `the_dialog_is_granted_no_activation_token_without_a_press` in `crates/atomos-compositor/tests/prompt.rs`; test `the_pointer_is_the_compositor_s_own_while_a_question_shows_and_a_cursor_is_held_small` in `crates/atomos-compositor/tests/prompt.rs`; test `the_prompt_holds_no_privileged_global` in `crates/atomos-wayland/src/access.rs`; test `the_prompt_s_window_under_its_question_is_its_badge_and_no_other_role_s_is` in `crates/atomos-compositor/src/desktop/shell.rs`; test `the_switch_to_a_terminal_is_the_one_key_of_the_compositor_s_a_question_leaves` in `crates/atomos-compositor/tests/prompt.rs`; test `the_top_bar_s_region_is_the_compositor_s_whatever_the_top_bar_commits` in `crates/atomos-compositor/tests/prompt.rs` |
| R18.7 | [18. Security](desktop/rules.md#18-security) | review: the book names no check: what an app may reach is the confinement's decisions (Q-576 and the like), judged in review |
| R18.8 | [18. Security](desktop/rules.md#18-security) | review: the book names no check: what an app may reach is the confinement's decisions (Q-576 and the like), judged in review |
| R18.9 | [18. Security](desktop/rules.md#18-security) | test `handed_as_granted` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `handed_over` in `crates/atomos-files/tests/window/file_actions.rs`; test `image_entries_alone` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `launched_with_a_token` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `offered` in `crates/atomos-files/tests/window/file_actions.rs`; test `offered` in `crates/atomos-text-editor/tests/window/file_actions.rs`; test `run_on_choice` in `crates/atomos-text-editor/tests/window/file_actions.rs` |
| R19.1 | [19. Upstream, afterwards](desktop/rules.md#19-upstream-afterwards) | review: the book names no check: ATTRIBUTION.md's records are judged in review |
| R19.2 | [19. Upstream, afterwards](desktop/rules.md#19-upstream-afterwards) | review: the book names no check: a porting record's content is judged in review |
| R19.3 | [19. Upstream, afterwards](desktop/rules.md#19-upstream-afterwards) | review: the book names no check: a porting record's content is judged in review |
| R20.1 | [20. Fluidity and rendering](desktop/rules.md#20-fluidity-and-rendering) | test `an_app_in_software_fails_and_the_person_s_apps_are_never_touched` in `crates/atomos-hardware-harness/src/claims/app_memory.rs` |
| R20.2 | [20. Fluidity and rendering](desktop/rules.md#20-fluidity-and-rendering) | review: until M22.31 |
| R20.3 | [20. Fluidity and rendering](desktop/rules.md#20-fluidity-and-rendering) | review: until M22.31 |
| R20.4 | [20. Fluidity and rendering](desktop/rules.md#20-fluidity-and-rendering) | review: the book names no check that runs today: what draws how is a design judgement of review until the fluidity harness |
| R20.5 | [20. Fluidity and rendering](desktop/rules.md#20-fluidity-and-rendering) | review: the book names no check that runs today: what draws how is a design judgement of review until the fluidity harness |
| R20.6 | [The one motion (decision 0257)](desktop/rules.md#the-one-motion-decision-0257) | test `fade_out` in `crates/atomos-desktop-kit/tests/motion.rs`; test `flash` in `crates/atomos-desktop-kit/tests/motion.rs`; test `kinds` in `crates/atomos-desktop-kit/tests/motion.rs`; test `moved` in `crates/atomos-desktop-kit/tests/motion.rs`; test `popover_opening` in `crates/atomos-desktop-kit/tests/motion.rs`; test `pulse` in `crates/atomos-desktop-kit/tests/motion.rs`; test `reload` in `crates/atomos-desktop-kit/tests/motion.rs` |
| R20.7 | [The one motion (decision 0257)](desktop/rules.md#the-one-motion-decision-0257) | test `the_curves_are_ease_and_ease_out_cubic` in `crates/atomos-motion/src/lib.rs` |
| R20.8 | [The one motion (decision 0257)](desktop/rules.md#the-one-motion-decision-0257) | test `motion_coded` in `crates/atomos-desktop-testkit/tests/conformance.rs`; test `motion_declared` in `crates/atomos-desktop-testkit/tests/conformance.rs`; test `motion_templates` in `crates/atomos-desktop-testkit/tests/conformance.rs`; test `motions` in `crates/atomos-desktop-testkit/tests/conformance.rs` |
| R20.9 | [The one motion (decision 0257)](desktop/rules.md#the-one-motion-decision-0257) | review: the book names no check that runs today: what draws how is a design judgement of review until the fluidity harness |
| R20.10 | [The one motion (decision 0257)](desktop/rules.md#the-one-motion-decision-0257) | test `crossfade_back` in `crates/atomos-desktop-kit/tests/motion.rs`; test `fade_out` in `crates/atomos-desktop-kit/tests/motion.rs`; test `moved` in `crates/atomos-desktop-kit/tests/motion.rs`; test `popover_opening` in `crates/atomos-desktop-kit/tests/motion.rs`; test `pulse` in `crates/atomos-desktop-kit/tests/motion.rs`; test `reload` in `crates/atomos-desktop-kit/tests/motion.rs` |
| R20.11 | [The one motion (decision 0257)](desktop/rules.md#the-one-motion-decision-0257) | review: until M22.103 |
| R20.12 | [The one motion (decision 0257)](desktop/rules.md#the-one-motion-decision-0257) | review: the book says the checks cannot see it: whether content moves for another reason is review's judgement |
| R21.1 | [21. Acceptance criteria for the shell and Settings](desktop/rules.md#21-acceptance-criteria-for-the-shell-and-settings) | test `a_changed_zone_file_has_the_zone_read_again_and_told` in `crates/atomos-system-clock/src/lib.rs` |
| R21.2 | [21. Acceptance criteria for the shell and Settings](desktop/rules.md#21-acceptance-criteria-for-the-shell-and-settings) | test `a_caller_whose_unit_is_app_x_cannot_post_as_app_y` in `crates/atomos-notifications/tests/service.rs`; test `a_notification_is_numbered_bounded_reduced_and_unread` in `crates/atomos-notifications/src/store.rs`; test `a_relative_state_home_is_ignored_for_the_one_in_the_home` in `crates/atomos-notifications/tests/program.rs`; test `it_serves_and_keeps_what_it_holds_across_a_restart` in `crates/atomos-notifications/tests/program.rs`; test `the_host_notifies_as_the_app_it_names` in `crates/atomos-notifications/tests/service.rs` |
| R21.3 | [21. Acceptance criteria for the shell and Settings](desktop/rules.md#21-acceptance-criteria-for-the-shell-and-settings) | test `do_not_disturb_holds_back_every_banner_but_a_critical_one` in `crates/atomos-notifications/src/store.rs` |
| R21.4 | [21. Acceptance criteria for the shell and Settings](desktop/rules.md#21-acceptance-criteria-for-the-shell-and-settings) | review: an acceptance criterion of the shell, held by review until its acceptance test exists |
| R21.5 | [21. Acceptance criteria for the shell and Settings](desktop/rules.md#21-acceptance-criteria-for-the-shell-and-settings) | review: an acceptance criterion of the shell, held by review until its acceptance test exists |
| R21.6 | [21. Acceptance criteria for the shell and Settings](desktop/rules.md#21-acceptance-criteria-for-the-shell-and-settings) | test `a_feed_that_fails_while_catching_up_ends_the_follower_and_meets_no_ask` in `crates/atomos-search/tests/follower.rs`; test `a_file_made_is_found_by_one_search_once_the_index_caught_up` in `crates/atomos-search/tests/served.rs`; test `a_home_followed_by_nothing_is_caught_up_with_by_its_walk` in `crates/atomos-search/tests/follower.rs`; test `a_home_that_never_rests_is_caught_up_with_by_one_reading` in `crates/atomos-search/tests/follower.rs`; test `an_ask_to_catch_up_is_met_once_every_change_made_before_it_is_in_the_index` in `crates/atomos-search/tests/follower.rs` |
| R21.7 | [21. Acceptance criteria for the shell and Settings](desktop/rules.md#21-acceptance-criteria-for-the-shell-and-settings) | test `a_click_on_the_switcher_s_list_lists_an_application_of_several_windows_or_raises_one` in `crates/atomos-compositor/tests/shell.rs`; test `a_click_raises_an_application_of_one_window_and_lists_one_of_several` in `crates/atomos-compositor/src/input/switcher.rs`; test `a_dialog_answering_a_close_from_the_overview_leaves_the_overview_to_be_answered` in `crates/atomos-compositor/tests/windows.rs`; test `a_window_closed_from_the_overview_fades_out_the_others_move_up_and_a_refusing_client_has_it_back` in `crates/atomos-compositor/tests/windows.rs`; test `alt_tab_lists_and_raises_a_window_of_another_workspace_showing_it` in `crates/atomos-compositor/tests/input.rs`; test `the_choice_is_always_a_window_held` in `crates/atomos-compositor/src/input/switcher.rs`; test `the_list_marks_from_the_start_the_window_letting_go_raises` in `crates/atomos-compositor/src/input/switcher.rs`; test `windows_closed_one_after_the_other_from_the_overview_come_back_each_at_the_end_of_its_own_fade` in `crates/atomos-compositor/tests/windows.rs` |
| R21.8 | [21. Acceptance criteria for the shell and Settings](desktop/rules.md#21-acceptance-criteria-for-the-shell-and-settings) | test `a_choice_latches_its_text_with_the_kind_its_item_was_shown_with` in `crates/atomos-matching/src/usage/mod.rs`; test `a_count_is_held_below_its_ceiling_and_a_use_forgotten_after_ten_half_lives` in `crates/atomos-matching/src/usage/frecency.rs`; test `a_horizon_or_a_latch_left_ahead_by_a_clock_set_wrong_counts_no_more_than_its_ceiling` in `crates/atomos-matching/src/usage/mod.rs`; test `a_keystroke_ranks_a_thousand_results_within_its_budget` in `crates/atomos-matching/tests/budgets.rs`; test `a_latch_just_made_is_kept_though_a_clock_set_back_ties_every_latch` in `crates/atomos-matching/src/usage/mod.rs`; test `a_latch_made_for_no_longer_text_than_shown_takes_no_top` in `crates/atomos-matching/src/usage/typing.rs`; test `a_match_is_of_the_closest_kind_of_its_terms_least_close` in `crates/atomos-matching/src/pattern.rs`; test `a_pattern_extends_what_was_typed_before_it_and_itself` in `crates/atomos-matching/src/pattern.rs`; test `a_store_holds_its_most_records_and_its_file_its_most_bytes` in `crates/atomos-matching/src/usage/file.rs`; test `a_store_is_written_as_its_format_says_and_read_back_as_itself` in `crates/atomos-matching/src/usage/file.rs`; test `a_text_longer_than_a_latch_latches_nothing_but_is_still_a_use` in `crates/atomos-matching/src/usage/mod.rs`; test `a_text_not_of_the_format_is_refused_at_its_line` in `crates/atomos-matching/src/usage/file.rs`; test `a_text_stays_latched_to_its_choice_and_the_text_typed_on_while_it_matches_as_closely` in `crates/atomos-matching/src/usage/mod.rs`; test `a_top_of_equal_kind_is_kept_against_a_better_score_and_yields_to_a_longer_latch` in `crates/atomos-matching/src/usage/typing.rs`; test `a_top_that_still_matches_as_closely_stays_on_top_unless_a_longer_latch_takes_it` in `crates/atomos-matching/src/usage/typing.rs`; test `a_use_counts_one_and_halves_every_half_life` in `crates/atomos-matching/src/usage/frecency.rs`; test `an_item_is_named_by_a_bounded_identifier_without_a_control_character` in `crates/atomos-matching/src/usage/mod.rs`; test `an_item_that_keeps_its_kind_stays_ahead_of_one_it_led_unless_that_one_gains_a_longer_latch` in `crates/atomos-matching/src/usage/mod.rs`; test `any_store_a_person_makes_is_read_back_from_its_file_as_itself` in `crates/atomos-matching/src/usage/file.rs`; test `any_text_is_read_or_refused_and_what_reads_is_written_to_read_the_same` in `crates/atomos-matching/src/usage/file.rs`; test `each_section_keeps_its_top_while_typed_in_whatever_order_the_sections_answer` in `crates/atomos-matching/src/usage/typing.rs`; test `every_defect_says_what_is_wrong_with_its_line` in `crates/atomos-matching/src/usage/file.rs`; test `for_the_same_text_what_was_shown_keeps_its_place_and_a_later_result_comes_below` in `crates/atomos-matching/src/usage/typing.rs`; test `horizons_order_items_as_their_counts_do_at_every_moment_and_a_use_never_lowers_one` in `crates/atomos-matching/src/usage/frecency.rs`; test `of_one_kind_the_item_used_more_and_later_ranks_first_but_never_above_a_closer_kind` in `crates/atomos-matching/src/usage/mod.rs`; test `read_search_usage.rs` in `fuzz/targets/read_search_usage.rs`; test `the_count_is_the_sum_of_every_use_s_halved_weight` in `crates/atomos-matching/src/usage/frecency.rs`; test `the_largest_store_a_person_can_make_is_written_within_the_most_bytes_and_read_back` in `crates/atomos-matching/src/usage/file.rs`; test `the_store_keeps_its_most_and_forgets_after_ten_half_lives` in `crates/atomos-matching/src/usage/mod.rs`; test `the_top_goes_when_it_no_longer_matches_and_another_text_is_ordered_afresh` in `crates/atomos-matching/src/usage/typing.rs`; test `what_is_forgotten_by_the_moment_ranked_at_counts_for_nothing_before_the_next_use` in `crates/atomos-matching/src/usage/mod.rs`; test `what_matches_a_text_typed_on_matches_the_text_before_and_no_less_closely` in `crates/atomos-matching/src/pattern.rs` |
| R22.1 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: held by `#![forbid(unsafe_code)]` and the unsafe stage, whose conformance rule names CONTRIBUTING's ids, not this one (cheap: add it to that rule's verifies) |
| R22.2 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.3 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it (cheap: clippy's disallowed methods for `std::env::set_var` and `setlocale` in desktop crates) |
| R22.4 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `a_changed_zone_file_has_the_zone_read_again_and_told` in `crates/atomos-system-clock/src/lib.rs` |
| R22.5 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.6 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `read_portal_input.rs` in `fuzz/targets/read_portal_input.rs` |
| R22.7 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `an_app_past_its_budget_fails_and_one_within_holds` in `crates/atomos-hardware-harness/src/claims/app_memory.rs`; test `every_app_of_the_kit_has_one_budget_none_past_r22_9` in `crates/atomos-hardware-harness/src/claims/app_memory.rs`; test `the_processor_converts_a_1080p_frame_within_a_frame_s_period` in `crates/atomos-camera/src/pipeline/tests.rs`; test `the_verdict_follows_the_median` in `crates/atomos-hardware-harness/src/claims/app_memory.rs` |
| R22.8 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.9 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `a_run_on_the_wrong_renderer_is_refused` in `crates/atomos-hardware-harness/src/claims/app_memory.rs`; test `an_app_past_its_budget_fails_and_one_within_holds` in `crates/atomos-hardware-harness/src/claims/app_memory.rs`; test `each_app_is_started_cold_and_warm_alone_and_judged` in `crates/atomos-hardware-harness/src/claims/app_memory.rs`; test `every_app_of_the_kit_has_one_budget_none_past_r22_9` in `crates/atomos-hardware-harness/src/claims/app_memory.rs` |
| R22.10 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.11 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.12 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: until M22.103 |
| R22.13 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `typed_into_nothing` in `crates/atomos-text-editor/tests/window/restoring.rs` |
| R22.14 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.15 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: the apps have no system-call list yet (until M22.3); atomos-confinement's `the_list_is_the_trace_of_the_work` holds the probe's list alone |
| R22.16 | [22. Quality rules](desktop/rules.md#22-quality-rules) | `clippy.toml` (C) |
| R22.17 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.18 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `a_dmabuf_the_sink_takes_passes_the_conversion_untouched` in `crates/atomos-camera/src/pipeline/tests.rs`; test `a_format_the_sink_takes_passes_the_way_untouched` in `crates/atomos-camera/src/pipeline/tests.rs`; test `bell_stream_failing` in `crates/atomos-clocks/tests/window/alarms.rs` |
| R22.19 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.20 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.21 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.22 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.23 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.24 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.25 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.26 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.27 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.28 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.29 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `a_greeter_darkened_before_a_frame_drew_it_is_told_on_its_return_that_it_is_not_suspended` in `crates/atomos-compositor/tests/greeter.rs`; test `a_greeter_suspended_in_the_dark_is_shown_again_only_as_it_draws_after_its_return` in `crates/atomos-compositor/tests/greeter.rs`; test `a_greeter_withheld_on_its_return_hides_its_popup_and_is_no_picture_in_the_overview` in `crates/atomos-compositor/tests/greeter.rs`; test `a_half_typed_password_is_wiped_while_suspended_and_the_attempt_runs_on` in `crates/atomos-greeter/tests/window/suspension.rs`; test `a_lock_s_window_suspended_in_the_dark_is_shown_again_only_as_it_draws_after_its_return` in `crates/atomos-compositor/tests/lock.rs`; test `an_application_s_window_suspended_in_the_dark_returns_as_it_was` in `crates/atomos-compositor/tests/windows.rs`; test `only_the_greeter_s_the_lock_s_and_the_prompt_s_windows_are_drawn_anew` in `crates/atomos-compositor/src/desktop/occlusion.rs` |
| R22.30 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.31 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.32 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `a_handler_that_panics_ends_its_client_alone` in `crates/atomos-wayland/tests/clients.rs`; test `a_panic_as_a_client_s_objects_are_destroyed_ends_that_client_alone` in `crates/atomos-wayland/tests/clients.rs` |
| R22.33 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `a_client_may_hold_its_bound_of_objects_and_not_one_more` in `crates/atomos-wayland/tests/clients.rs`; test `a_daemon_that_reads_nothing_is_given_up_once_its_queue_is_full` in `crates/atomos-compositor/src/questions.rs`; test `a_question_whose_end_cannot_be_received_is_refused_alone` in `crates/atomos-compositor/tests/prompt_exhausted.rs`; test `a_refused_connection_pauses_the_socket_and_is_served_once_descriptors_are_free` in `crates/atomos-compositor/tests/program.rs`; test `descriptors_the_kernel_could_not_hand_over_end_the_connection_or_mark_their_message` in `crates/atomos-varlink/tests/exhausted.rs`; test `the_ended_cookies_remembered_are_bounded_oldest_forgotten_first` in `crates/atomos-compositor/src/questions.rs` |
| R22.34 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `a_connection_is_admitted_once_for_a_live_question_of_this_session_alone` in `crates/atomos-compositor/src/questions.rs`; test `a_connection_without_a_live_question_of_this_session_is_refused` in `crates/atomos-compositor/tests/prompt.rs`; test `a_daemon_that_reads_nothing_more_is_given_up_at_the_first_word` in `crates/atomos-compositor/tests/prompt.rs`; test `a_public_client_that_binds_atomos_shell_v1_by_a_guessed_name_is_ended` in `crates/atomos-compositor/tests/shell.rs`; test `a_question_s_connection_sees_the_public_globals_alone_and_plays_no_part_until_it_shows` in `crates/atomos-compositor/tests/prompt.rs`; test `a_question_whose_end_cannot_be_received_is_refused_alone` in `crates/atomos-compositor/tests/prompt_exhausted.rs`; test `a_word_is_one_to_sixty_four_letters_digits_dashes_and_underscores` in `crates/atomos-compositor/src/questions.rs`; test `an_ended_question_and_a_daemon_gone_end_its_connection_and_its_windows` in `crates/atomos-compositor/tests/prompt.rs`; test `an_opened_question_carries_its_one_end_and_an_ended_one_none` in `crates/atomos-compositor/src/questions.rs`; test `an_opened_question_is_read_exactly_where_it_is_well_formed` in `crates/atomos-compositor/src/questions.rs`; test `each_connection_is_offered_exactly_the_globals_the_porting_record_lists` in `crates/atomos-compositor/tests/shell.rs`; test `every_role_but_the_dialog_s_is_handed_as_itself` in `crates/atomos-compositor/src/shell/mod.rs`; test `read_leader_event.rs` in `fuzz/targets/read_leader_event.rs`; test `the_dialog_is_granted_no_activation_token_without_a_press` in `crates/atomos-compositor/tests/prompt.rs`; test `the_loop_reads_the_daemon_until_it_is_gone_and_a_connection_not_served_is_refused` in `crates/atomos-compositor/tests/prompt.rs`; test `the_prompt_holds_no_privileged_global` in `crates/atomos-wayland/src/access.rs`; test `whatever_else_the_daemon_says_is_malformed` in `crates/atomos-compositor/src/questions.rs` |
| R22.35 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `a_bus_that_does_not_answer_within_the_wait_given_says_nobody` in `crates/atomos-desktop-kit/src/credentials.rs`; test `a_caller_of_another_user_is_refused` in `crates/atomos-console-host/src/caller.rs`; test `a_caller_whose_unit_is_app_x_cannot_post_as_app_y` in `crates/atomos-notifications/tests/service.rs`; test `a_launcher_entry_update_for_another_app_is_ignored` in `crates/atomos-shell-model/src/launcher.rs`; test `a_name_outside_the_convention_or_a_unit_s_names_no_app` in `crates/atomos-peer/src/unit.rs`; test `a_number_reused_between_the_bus_s_word_and_the_judgment_names_the_caller_alone` in `crates/atomos-notifications/tests/caller.rs`; test `a_person_s_instance_of_an_app_s_unit_is_named_by_the_convention` in `crates/atomos-peer/src/unit.rs`; test `a_sender_is_a_bus_name_by_its_length` in `crates/atomos-shell-model/src/launcher.rs`; test `a_sender_is_the_app_its_unit_names_and_nothing_else_is_an_app` in `crates/atomos-shell/src/launcher_entry.rs`; test `a_sender_is_the_app_whose_unit_its_process_runs_in_or_the_host` in `crates/atomos-notifications/tests/caller.rs`; test `a_sender_of_no_app_sets_nothing_and_one_untold_is_asked_again` in `crates/atomos-shell-model/src/launcher.rs`; test `a_sender_that_leaves_while_it_is_told_leaves_nothing` in `crates/atomos-shell-model/src/launcher.rs`; test `a_terminal_s_shell_is_the_host_and_nothing_like_it_is` in `crates/atomos-peer/src/unit.rs`; test `a_transient_unit_named_as_an_app_is_asked_only_this_time` in `crates/atomos-permissions/src/decision.rs`; test `a_unit_in_the_apps_slice_is_its_app_or_refused_never_the_host` in `crates/atomos-peer/src/unit.rs`; test `a_unit_is_installed_only_as_the_image_wrote_it` in `crates/atomos-systemd-client/src/unit.rs`; test `a_unit_named_as_an_app_s_is_never_a_unit_of_the_person_s` in `crates/atomos-permissions/src/subject.rs`; test `a_unit_named_as_an_app_s_is_refused_as_a_unit_of_the_person_s` in `crates/atomos-permissions/tests/properties.rs`; test `a_unit_outside_the_apps_slice_named_as_no_app_s_is_no_app` in `crates/atomos-peer/src/unit.rs`; test `a_unit_s_name_names_the_app_systemd_reads_it_as` in `crates/atomos-peer/src/unit.rs`; test `a_unit_s_name_reaches_a_command_as_written` in `crates/atomos-cli/tests/acceptance/desktop.rs`; test `an_answer_without_a_pidfd_or_a_user_or_of_another_shape_names_nobody` in `crates/atomos-dbus/src/connection.rs`; test `an_answer_without_a_pidfd_or_a_user_or_of_another_shape_names_nobody` in `crates/atomos-desktop-kit/src/credentials.rs`; test `an_app_id_is_one_systemd_takes` in `crates/atomos-peer/src/unit.rs`; test `an_app_is_granted_only_in_its_own_unit` in `crates/atomos-peer/src/unit.rs`; test `an_app_is_told_by_its_id_and_none_is_the_host` in `crates/atomos-portal/src/caller.rs`; test `an_app_s_id_is_a_d_bus_name` in `crates/atomos-permissions/src/subject.rs`; test `an_app_s_id_is_a_well_known_name_its_unit_can_be_named_by` in `crates/atomos-peer/src/unit.rs`; test `an_app_s_own_unit_is_named_by_the_convention` in `crates/atomos-peer/src/unit.rs`; test `an_app_s_own_unit_is_read_back_to_the_app` in `crates/atomos-peer/src/unit.rs`; test `an_app_s_unit_in_the_apps_slice_names_the_app` in `crates/atomos-peer/src/unit.rs`; test `an_app_told_by_a_transient_unit_is_kept_in_no_table` in `crates/atomos-permissions/src/table.rs`; test `an_app_told_by_a_unit_the_image_did_not_install_is_never_remembered` in `crates/atomos-permissions/src/subject.rs`; test `an_error_answered_is_said_with_its_name` in `crates/atomos-dbus/src/connection.rs`; test `an_owner_of_another_user_is_a_stranger` in `crates/atomos-console/src/host.rs`; test `another_user_s_process_or_a_sender_untold_is_nobody` in `crates/atomos-notifications/tests/caller.rs`; test `every_app_s_unit_the_image_lays_is_read_back_as_its_app_and_none_as_another` in `crates/atomos-modules/tests/desktop.rs`; test `every_form_of_the_convention_names_its_app` in `crates/atomos-peer/src/unit.rs`; test `every_other_unit_in_the_apps_slice_or_named_as_an_app_s_is_refused` in `crates/atomos-peer/src/unit.rs`; test `launcher_entries_arrive_on_the_bus` in `crates/atomos-shell/tests/window/overview.rs`; test `only_an_app_s_own_unit_is_granted_and_a_unit_bearing_its_name_is_not` in `crates/atomos-peer/src/unit.rs`; test `presence_is_read_and_told_only_where_it_differs_from_what_was_told` in `crates/atomos-compositor/src/questions.rs`; test `read_portal_input.rs` in `fuzz/targets/read_portal_input.rs`; test `the_answer_names_the_user_and_the_process_by_the_descriptor_at_its_index` in `crates/atomos-dbus/src/connection.rs`; test `the_answer_names_the_user_and_the_process_by_the_descriptor_at_its_index` in `crates/atomos-desktop-kit/src/credentials.rs`; test `the_app_a_process_runs_as_is_its_unit_s_or_none_for_the_host` in `crates/atomos-peer/src/unit.rs`; test `the_app_s_unit_the_narrowing_property_drew_is_refused_and_left_out` in `crates/atomos-permissions/tests/properties.rs`; test `the_bus_names_a_caller_s_user_and_its_process_and_never_another_that_took_its_number` in `crates/atomos-dbus/tests/bus.rs`; test `the_bus_names_a_connection_s_user_and_process_and_nobody_for_a_name_it_does_not_know` in `crates/atomos-desktop-kit/src/credentials.rs`; test `the_bus_names_nobody_for_a_connection_it_does_not_know` in `crates/atomos-dbus/tests/bus.rs`; test `the_bus_s_word_and_the_unit_name_the_caller_of_the_portal_s_own_user_alone` in `crates/atomos-portal/src/caller.rs`; test `the_focused_application_is_told_by_its_process_s_pidfd` in `crates/atomos-compositor/tests/prompt.rs`; test `the_host_notifies_as_the_app_it_names` in `crates/atomos-notifications/tests/service.rs` |
| R22.36 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `a_lock_ends_every_question_open_and_one_asked_while_locked_shows_above_it` in `crates/atomos-compositor/tests/prompt.rs`; test `no_question_outlives_a_lock_or_the_front` in `crates/atomos-compositor/tests/prompt.rs` |
| R22.37 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `a_client_older_than_version_three_drags_and_drops_by_its_acceptance_alone` in `crates/atomos-wayland/tests/drag.rs`; test `a_client_past_its_data_devices_is_ended_with_no_memory` in `crates/atomos-wayland/tests/data_device.rs`; test `a_client_without_the_keyboard_s_focus_is_offered_no_selection` in `crates/atomos-wayland/tests/data_device.rs`; test `a_compositor_that_grants_nothing_sets_no_selection` in `crates/atomos-wayland/tests/data_device.rs`; test `a_copy_for_an_older_press_one_from_before_the_focus_moved_or_another_client_s_is_refused` in `crates/atomos-compositor/tests/selections.rs`; test `a_copy_for_its_client_s_own_key_is_offered_to_the_window_focused_next_and_its_data_passes` in `crates/atomos-compositor/tests/selections.rs`; test `a_device_is_made_for_its_seat` in `crates/atomos-wayland/tests/data_device.rs`; test `a_device_made_with_the_focus_is_offered_at_once_and_a_surface_of_the_same_client_changes_nothing` in `crates/atomos-wayland/tests/data_device.rs`; test `a_device_of_a_seat_none_of_the_compositor_s_ends_its_client` in `crates/atomos-wayland/tests/data_device.rs`; test `a_drag_and_drop_source_made_the_selection_is_invalid_source` in `crates/atomos-wayland/tests/data_device.rs`; test `a_drag_ends_cleanly_when_its_source_goes_or_the_compositor_cancels_it` in `crates/atomos-wayland/tests/drag.rs`; test `a_drag_follows_the_pointer_to_another_client_s_window_its_icon_drawn_and_drops_there` in `crates/atomos-compositor/tests/selections.rs`; test `a_drag_for_a_press_let_go_is_refused_and_one_let_go_over_nothing_or_left_away_is_cancelled` in `crates/atomos-compositor/tests/selections.rs`; test `a_drag_from_press_to_finish_reaches_the_target_alone_and_its_data_arrives` in `crates/atomos-wayland/tests/drag.rs`; test `a_drag_holds_every_button_ends_with_its_source_and_is_never_granted_for_a_key` in `crates/atomos-compositor/tests/selections.rs`; test `a_drag_moved_on_tells_the_surface_it_left_and_only_then_the_one_it_entered` in `crates/atomos-wayland/tests/drag.rs`; test `a_drag_named_by_another_client_s_held_press_is_refused` in `crates/atomos-compositor/tests/selections.rs`; test `a_drag_the_compositor_does_not_grant_or_a_second_one_begins_nothing` in `crates/atomos-wayland/tests/drag.rs`; test `a_drag_without_a_source_reaches_its_own_client_alone` in `crates/atomos-wayland/tests/drag.rs`; test `a_drop_on_a_target_that_took_no_type_or_no_action_is_cancelled` in `crates/atomos-wayland/tests/drag.rs`; test `a_dropped_offer_destroyed_unfinished_cancels_its_source` in `crates/atomos-wayland/tests/drag.rs`; test `a_global_the_client_is_not_shown_is_left_unbound` in `crates/atomos-wayland/src/harness/wire.rs`; test `a_mime_type_longer_than_any_type_ends_the_client_with_invalid_method` in `crates/atomos-wayland/tests/data_device.rs`; test `a_new_selection_cancels_the_old_source_and_is_offered_at_once` in `crates/atomos-wayland/tests/data_device.rs`; test `a_primary_offer_let_go_asks_nothing_of_its_source` in `crates/atomos-wayland/tests/primary_selection.rs`; test `a_primary_selection_made_by_a_click_is_offered_to_the_window_focused_next_and_its_data_passes` in `crates/atomos-compositor/tests/selections.rs`; test `a_primary_source_offering_past_the_count_ends_the_client_with_no_memory` in `crates/atomos-wayland/tests/primary_selection.rs`; test `a_primary_source_s_mime_type_past_the_longest_type_ends_the_client` in `crates/atomos-wayland/tests/primary_selection.rs`; test `a_receive_after_its_source_ended_reads_nothing` in `crates/atomos-wayland/tests/data_device.rs`; test `a_released_device_gives_its_place_under_the_bound_back` in `crates/atomos-wayland/tests/data_device.rs`; test `a_released_manager_is_forgotten_and_what_it_made_lives_on` in `crates/atomos-wayland/tests/data_device.rs`; test `a_sandboxed_client_drags_and_is_dragged_to_as_any_and_the_lock_screen_is_offered_none` in `crates/atomos-wayland/tests/drag.rs`; test `a_sandboxed_client_s_copy_is_offered_as_any_and_the_lock_screen_s_never` in `crates/atomos-wayland/tests/data_device.rs`; test `a_selection_is_set_only_by_the_focused_client_for_its_own_handed_out_and_newer_input` in `crates/atomos-wayland/tests/data_device.rs`; test `a_selection_s_offer_takes_no_actions_and_no_finish` in `crates/atomos-wayland/tests/drag.rs`; test `a_source_keeps_each_mime_type_offered_once_up_to_the_longest_a_type_can_be` in `crates/atomos-wayland/tests/data_device.rs`; test `a_source_keeps_its_actions` in `crates/atomos-wayland/tests/data_device.rs`; test `a_source_offering_past_the_bound_ends_the_client_with_no_memory` in `crates/atomos-wayland/tests/data_device.rs`; test `a_source_older_than_version_three_copies_and_hears_nothing_newer` in `crates/atomos-wayland/tests/drag.rs`; test `a_source_that_set_no_actions_offers_none_and_its_drop_is_refused` in `crates/atomos-wayland/tests/drag.rs`; test `a_target_older_than_version_three_copies_and_finishes_by_letting_the_offer_go` in `crates/atomos-wayland/tests/drag.rs`; test `actions_set_after_the_drag_started_are_invalid_action_mask` in `crates/atomos-wayland/tests/data_device.rs`; test `actions_set_twice_are_invalid_action_mask` in `crates/atomos-wayland/tests/data_device.rs`; test `an_action_outside_the_protocol_s_is_invalid_action_mask` in `crates/atomos-wayland/tests/data_device.rs`; test `an_icon_with_another_role_is_the_role_error` in `crates/atomos-wayland/tests/drag.rs`; test `an_offer_kept_past_the_focus_or_the_selection_asks_nothing_of_the_source` in `crates/atomos-wayland/tests/data_device.rs`; test `an_offer_refuses_what_the_protocol_refuses_each_with_its_error` in `crates/atomos-wayland/tests/drag.rs`; test `an_offer_the_drag_left_tells_its_source_no_acceptance` in `crates/atomos-wayland/tests/drag.rs`; test `every_act_of_the_compositor_reaches_the_windows_popups_and_tokens` in `crates/atomos-wayland/src/harness/wire.rs`; test `neither_the_input_method_nor_a_virtual_keyboard_reaches_a_question` in `crates/atomos-compositor/tests/prompt.rs`; test `the_action_chosen_is_the_preferred_one_both_take_else_the_first_shared` in `crates/atomos-wayland/src/data_device.rs`; test `the_client_given_the_focus_is_offered_the_clipboard_and_reads_it_from_the_source` in `crates/atomos-wayland/tests/data_device.rs`; test `the_client_the_focus_leaves_is_told_its_primary_selection_is_none` in `crates/atomos-wayland/tests/primary_selection.rs`; test `the_driver_reads_and_writes_the_wire_at_its_edges` in `crates/atomos-wayland/src/harness/wire.rs`; test `the_focused_client_is_offered_the_primary_selection_and_reads_it_from_the_source` in `crates/atomos-wayland/tests/primary_selection.rs`; test `the_harness_grants_the_latest_serial_and_a_drag_ends_with_its_source` in `crates/atomos-wayland/src/harness/mod.rs`; test `the_lock_screen_is_offered_no_drag` in `crates/atomos-wayland/tests/drag.rs`; test `the_lock_screen_is_offered_no_selection_and_a_sandboxed_client_is_offered_as_any` in `crates/atomos-wayland/tests/data_device.rs`; test `the_lock_screen_takes_no_part_in_the_primary_selection_and_a_sandboxed_client_takes_part_as_any` in `crates/atomos-wayland/tests/primary_selection.rs`; test `the_manager_is_offered_at_the_version_served` in `crates/atomos-wayland/tests/data_device.rs`; test `the_manager_is_offered_to_every_client_at_its_one_version` in `crates/atomos-wayland/tests/primary_selection.rs`; test `the_primary_selection_cleared_for_an_input_is_told_as_none` in `crates/atomos-wayland/tests/primary_selection.rs`; test `the_primary_selection_is_replaced_cancelled_and_gone_as_the_protocol_says` in `crates/atomos-wayland/tests/primary_selection.rs`; test `the_primary_selection_is_set_only_for_the_focused_client_s_granted_input` in `crates/atomos-wayland/tests/primary_selection.rs`; test `the_selection_goes_with_its_source_and_with_its_client` in `crates/atomos-wayland/tests/data_device.rs` |
| R22.38 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.39 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: no test holds the compositor's 20 s watchdog (atomos-power's unit test cites the id for its own 120 s), so review holds it |
| R22.40 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.41 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.42 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.43 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.44 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.45 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.46 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.47 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `a_caller_whose_realtime_time_is_not_bounded_is_refused_and_said` in `crates/atomos-realtime/tests/grant.rs`; test `a_thread_that_is_not_the_caller_s_or_none_is_refused_and_said` in `crates/atomos-realtime/tests/grant.rs`; test `the_compositor_of_the_session_at_a_seat_s_screen_may_ask` in `crates/atomos-realtime/tests/caller.rs` |
| R22.48 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.49 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.50 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.51 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.52 | [22. Quality rules](desktop/rules.md#22-quality-rules) | test `a_process_that_connected_and_ended_is_refused_though_its_number_passes` in `crates/atomos-wake/tests/serving.rs`; test `another_unit_another_person_s_service_or_a_person_not_logged_in_is_refused` in `crates/atomos-wake/tests/serving.rs` |
| R22.53 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: until M22.31 |
| R22.54 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.55 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.56 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.57 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.58 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.59 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.60 | [22. Quality rules](desktop/rules.md#22-quality-rules) | review: a quality rule of desktop-quality section 15 that no test names yet: review holds it |
| R22.61 | [22. Quality rules](desktop/rules.md#22-quality-rules) | rule R22.61 (S) |
| R23.1 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | test `a_client_gone_holding_a_press_a_drag_or_a_menu_leaves_the_next_click_to_its_window` in `crates/atomos-compositor/tests/input/taken.rs`; test `a_gtk_menu_opened_by_its_key_again_and_again_leaves_its_window_taking_clicks_and_drags` in `crates/atomos-compositor/tests/gtk.rs`; test `after_any_way_the_pointer_was_taken_the_next_click_reaches_its_window` in `crates/atomos-compositor/tests/input/taken.rs` |
| R23.2 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | test `a_client_gone_holding_a_press_a_drag_or_a_menu_leaves_the_next_click_to_its_window` in `crates/atomos-compositor/tests/input/taken.rs`; test `a_grab_dismissed_by_a_press_outside_is_not_taken_again_with_an_older_serial` in `crates/atomos-compositor/tests/input.rs`; test `a_gtk_menu_opened_by_its_key_again_and_again_leaves_its_window_taking_clicks_and_drags` in `crates/atomos-compositor/tests/gtk.rs`; test `a_key_s_release_after_a_click_is_judged_by_the_keyboard_s_focus` in `crates/atomos-compositor/tests/input.rs`; test `a_menu_granted_its_grab_before_it_shows_goes_with_its_window` in `crates/atomos-compositor/tests/input.rs`; test `a_menu_s_grab_named_by_another_client_s_input_or_a_click_left_is_refused_and_said` in `crates/atomos-compositor/tests/input.rs`; test `a_menu_s_grab_named_by_its_key_s_release_is_granted_and_one_no_press_grants_is_refused_and_said` in `crates/atomos-compositor/tests/input.rs`; test `a_press_grants_its_menus_and_their_submenus_until_the_next_press` in `crates/atomos-compositor/tests/input.rs`; test `a_submenu_granted_its_grab_before_it_shows_goes_with_its_menu` in `crates/atomos-compositor/tests/input.rs`; test `a_submenu_named_by_the_key_s_release_after_its_menu_is_granted` in `crates/atomos-compositor/tests/input.rs`; test `after_any_way_the_pointer_was_taken_the_next_click_reaches_its_window` in `crates/atomos-compositor/tests/input/taken.rs`; test `menu_with_file_actions` in `crates/atomos-desktop-testkit/tests/conformance.rs` |
| R23.3 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | review: the kit's check for it runs in no #[test], or none exists: review holds it at the interaction review (R23.14) |
| R23.4 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | rule R23.4 (C) |
| R23.5 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | test `a_large_part_outweighs_a_small_one` in `crates/atomos-desktop-kit/src/operations/mod.rs`; test `a_part_of_unknown_size_weighs_the_mean_known_size` in `crates/atomos-desktop-kit/src/operations/mod.rs`; test `the_properties_say_the_progress_and_whether_it_shows` in `crates/atomos-desktop-kit/src/operations/launcher.rs` |
| R23.6 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | test `emptiness` in `crates/atomos-files/tests/window/browsing.rs`; test `loading` in `crates/atomos-files/tests/window/browsing.rs`; test `made_at_recent` in `crates/atomos-files/tests/window/browsing.rs` |
| R23.7 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | test `coded` in `crates/atomos-desktop-testkit/tests/conformance.rs`; test `conditions` in `crates/atomos-desktop-testkit/tests/conformance.rs`; test `fits` in `crates/atomos-desktop-testkit/tests/conformance.rs`; test `too_wide` in `crates/atomos-desktop-testkit/tests/conformance.rs` |
| R23.8 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | review: the kit's check for it runs in no #[test], or none exists: review holds it at the interaction review (R23.14) |
| R23.9 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | review: no test holds the fixed key meanings (Ctrl+N, T, F, L, F9, Alt+Return, F11, zoom, F10) and the actions' uniform names; review of each app's shortcuts |
| R23.10 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | review: the kit's check for it runs in no #[test], or none exists: review holds it at the interaction review (R23.14) |
| R23.11 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | test `manual_kept` in `crates/atomos-desktop-testkit/tests/conformance.rs`; test `manual_missing` in `crates/atomos-desktop-testkit/tests/conformance.rs`; test `the_manual_s_own_desktop_part_lists_every_page_of_its_directory_once` in `crates/atomos-config/tests/schema/desktop.rs` |
| R23.12 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | test `the_version_shown_is_the_release_alone_and_the_commit_is_left_to_the_debug_info` in `crates/atomos-desktop-kit/src/about.rs` |
| R23.13 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | review: the kit's check for it runs in no #[test], or none exists: review holds it at the interaction review (R23.14) |
| R23.14 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | review: the interaction review is a review by its own words: a person's judgement of a port's interaction |
| R23.15 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | `clippy.toml` (C); test `a_bus_that_cannot_be_reached_ends_the_start` in `crates/atomos-session-manager/tests/serving.rs`; test `a_call_that_comes_in_the_bytes_of_the_name_s_grant_is_answered` in `crates/atomos-session-manager/tests/serving.rs`; test `a_call_whose_arguments_do_not_read_is_refused` in `crates/atomos-session-manager/tests/interface.rs`; test `a_confirmed_end_logind_refuses_is_said_and_the_session_goes_on` in `crates/atomos-session-manager/tests/ending.rs`; test `a_confirmed_logout_ends_the_graphical_session` in `crates/atomos-session-manager/tests/ending.rs`; test `a_connection_is_held_to_thirty_two_inhibitions` in `crates/atomos-session-manager/tests/inhibitions.rs`; test `a_cookie_after_the_largest_is_the_first_free_past_zero` in `crates/atomos-session-manager/src/inhibition.rs`; test `a_desktop_app_s_unsaved_work_holds_the_session_s_end` in `crates/atomos-cli/tests/qemu/desktop_session.rs`; test `a_desktop_s_keep_awake_is_held_by_the_session_while_it_is_on` in `crates/atomos-cli/tests/qemu/desktop_session.rs`; test `a_forced_logout_asks_nobody_whatever_is_held` in `crates/atomos-session-manager/tests/ending.rs`; test `a_held_end_with_no_shell_to_ask_is_refused_and_the_session_kept` in `crates/atomos-session-manager/tests/ending.rs`; test `a_held_logout_opens_the_shell_s_dialog_with_the_busy_apps_and_a_cancel_keeps_the_session` in `crates/atomos-session-manager/tests/ending.rs`; test `a_logout_logind_cannot_name_the_person_for_is_refused` in `crates/atomos-session-manager/tests/ending.rs`; test `a_logout_s_mode_is_one_of_gnome_session_s_three` in `crates/atomos-session-manager/tests/ending.rs`; test `a_logout_with_nothing_held_ends_the_graphical_session_alone_at_once` in `crates/atomos-session-manager/tests/ending.rs`; test `a_logout_without_confirmation_and_nothing_held_comes_at_once_though_a_shell_is_there` in `crates/atomos-session-manager/tests/ending.rs`; test `a_method_with_arguments_not_its_own_is_refused_as_invalid` in `crates/atomos-session-manager/tests/interface.rs`; test `a_normal_logout_is_asked_of_the_person_through_the_shell_even_with_nothing_held` in `crates/atomos-session-manager/tests/ending.rs`; test `a_person_without_a_graphical_session_has_none_to_log_out_of` in `crates/atomos-session-manager/tests/ending.rs`; test `a_power_off_and_a_restart_with_nothing_held_are_asked_of_logind_interactively` in `crates/atomos-session-manager/tests/ending.rs`; test `a_question_unanswered_in_its_time_is_closed_and_the_session_kept` in `crates/atomos-session-manager/tests/ending.rs`; test `a_restart_chosen_in_a_power_off_s_dialog_is_asked_of_logind_the_apps_inhibitors_held` in `crates/atomos-session-manager/tests/ending.rs`; test `a_second_service_finds_the_name_held_and_ends` in `crates/atomos-session-manager/tests/serving.rs`; test `a_session_holds_no_more_than_its_bound_whoever_asks` in `crates/atomos-session-manager/src/inhibition.rs`; test `a_shell_that_refuses_to_ask_refuses_the_end` in `crates/atomos-session-manager/tests/ending.rs`; test `a_switch_alone_is_held_by_the_session_and_asks_nothing_of_logind` in `crates/atomos-session-manager/tests/inhibitions.rs`; test `an_answer_that_comes_in_the_bytes_of_the_greeting_is_let_go_at_once` in `crates/atomos-session-manager/tests/serving.rs`; test `an_app_that_leaves_the_bus_lets_go_of_all_it_held_and_another_s_hold` in `crates/atomos-session-manager/tests/inhibitions.rs`; test `an_app_that_names_no_identifier_is_named_by_its_connection_at_logind` in `crates/atomos-session-manager/tests/inhibitions.rs`; test `an_identifier_or_a_reason_past_its_bound_is_refused` in `crates/atomos-session-manager/tests/held.rs`; test `an_inhibition_asked_as_gtk_asks_is_forwarded_to_logind_in_block_mode_in_the_app_s_name` in `crates/atomos-session-manager/tests/inhibitions.rs`; test `an_inhibition_given_back_is_let_go_at_logind_and_the_rest_hold` in `crates/atomos-session-manager/tests/inhibitions.rs`; test `an_inhibition_logind_refuses_is_held_by_the_session_and_said` in `crates/atomos-session-manager/tests/inhibitions.rs`; test `an_inhibition_of_idle_or_suspend_alone_does_not_hold_the_end` in `crates/atomos-session-manager/tests/ending.rs`; test `an_inhibition_s_object_answers_its_own_methods_alone` in `crates/atomos-session-manager/tests/interface.rs`; test `an_inhibition_s_path_names_its_cookie_in_decimal_alone` in `crates/atomos-session-manager/tests/interface.rs`; test `an_inhibition_without_a_sender_is_refused` in `crates/atomos-session-manager/tests/interface.rs`; test `an_inhibitor_logind_hands_without_its_descriptor_is_none_and_said` in `crates/atomos-session-manager/tests/inhibitions.rs`; test `each_inhibition_is_an_object_the_shell_reads_and_its_coming_and_going_is_announced` in `crates/atomos-session-manager/tests/inhibitions.rs`; test `every_object_answers_the_standard_interfaces_and_refuses_what_it_has_not` in `crates/atomos-session-manager/tests/serving.rs`; test `flags_are_gtk_s_defined_bits_and_at_least_one` in `crates/atomos-session-manager/tests/held.rs`; test `flags_that_name_nothing_are_refused_and_hold_nothing` in `crates/atomos-session-manager/tests/inhibitions.rs`; test `gtk_s_inhibit_is_taken_whole_from_its_sender` in `crates/atomos-session-manager/tests/interface.rs`; test `it_links_debian_s_libraries_and_no_others` in `crates/atomos-session-manager/tests/linked.rs`; test `logind_is_told_decision_0209_s_mapping_of_any_flags` in `crates/atomos-session-manager/tests/held.rs`; test `logind_s_refusal_of_an_end_is_the_call_s_answer` in `crates/atomos-session-manager/tests/ending.rs`; test `logind_s_table_is_decision_0209_s_one_line_a_flag` in `crates/atomos-session-manager/src/inhibition.rs`; test `only_the_connection_that_holds_an_inhibition_gives_it_back` in `crates/atomos-session-manager/tests/inhibitions.rs`; test `only_the_shell_that_was_asked_answers_for_the_person` in `crates/atomos-session-manager/tests/ending.rs`; test `systemd_is_told_the_service_lives_at_half_its_watchdog_s_time` in `crates/atomos-session-manager/tests/serving.rs`; test `the_ends_and_their_questions_are_handed_to_the_service` in `crates/atomos-session-manager/tests/interface.rs`; test `the_objects_introspect_as_their_interfaces_with_each_inhibition_a_child` in `crates/atomos-session-manager/tests/serving.rs`; test `the_places_are_the_buses_the_environment_names` in `crates/atomos-session-manager/tests/serving.rs`; test `the_program_says_its_version_and_the_commit_it_was_built_from` in `crates/atomos-session-manager/tests/program.rs`; test `the_program_serves_tells_systemd_it_is_ready_and_ends_with_its_bus` in `crates/atomos-session-manager/tests/program.rs`; test `the_program_without_its_session_bus_says_so_and_ends` in `crates/atomos-session-manager/tests/program.rs`; test `the_service_ends_when_its_session_bus_goes` in `crates/atomos-session-manager/tests/serving.rs`; test `the_shell_gone_while_it_asks_keeps_the_session` in `crates/atomos-session-manager/tests/ending.rs`; test `what_is_held_is_what_was_asked_and_not_given_back` in `crates/atomos-session-manager/tests/held.rs`; test `what_is_no_call_is_not_answered` in `crates/atomos-session-manager/tests/interface.rs`; test `whether_the_machine_may_end_is_false_where_logind_cannot_say` in `crates/atomos-session-manager/tests/ending.rs`; test `whether_the_machine_may_end_is_logind_s_word_for_the_person` in `crates/atomos-session-manager/tests/ending.rs` |
| R23.16 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | test `black_and_white_are_21_to_1_and_a_colour_with_itself_1_to_1` in `crates/atomos-desktop-testkit/src/colour.rs`; test `every_colour_is_libadwaita_s_accent_colour_of_its_word` in `crates/atomos-desktop-testkit/src/colour.rs`; test `the_label_colours_are_the_palette_s_accents_word_for_word_in_its_order` in `crates/atomos-label-colour/tests/palette.rs` |
| R23.17 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | test `a_file_s_own_type_fits_before_a_type_above_it_a_media_type_and_any_file` in `crates/atomos-shell-model/src/file_action.rs`; test `a_folder_is_offered_only_what_takes_folders` in `crates/atomos-shell-model/src/file_action.rs`; test `a_label_is_compared_without_its_marks_ellipsis_spacing_and_case` in `crates/atomos-shell-model/src/file_action.rs`; test `an_action_named_as_the_menu_s_own_item_or_as_another_is_withheld` in `crates/atomos-shell-model/src/file_action.rs`; test `an_action_takes_a_selection_of_a_number_it_takes_whose_every_file_fits` in `crates/atomos-shell-model/src/file_action.rs`; test `catalogue_offers` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `catalogue_read_again` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `handed_over` in `crates/atomos-files/tests/window/file_actions.rs`; test `labels_of_a_menu` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `menu_with_file_actions` in `crates/atomos-desktop-testkit/tests/conformance.rs`; test `never_answering` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `offered` in `crates/atomos-files/tests/window/file_actions.rs`; test `offered` in `crates/atomos-text-editor/tests/window/file_actions.rs`; test `run_on_choice` in `crates/atomos-text-editor/tests/window/file_actions.rs`; test `section_of_an_offer` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `sections_inserted` in `crates/atomos-shell-interface/tests/file_actions.rs`; test `the_closest_fits_come_first_then_by_name_and_past_three_under_more` in `crates/atomos-shell-model/src/file_action.rs`; test `what_a_menu_offers_keeps_its_rule_in_any_order_of_the_actions` in `crates/atomos-shell-model/tests/properties.rs` |
| R23.18 | [23. Interaction patterns](desktop/rules.md#23-interaction-patterns) | test `a_context_menu_ends_as_far_below_its_last_item_as_above_its_first_at_every_scale` in `crates/atomos-compositor/tests/gtk.rs`; test `context_menu_broken` in `crates/atomos-desktop-testkit/tests/conformance.rs`; test `context_menu_kept` in `crates/atomos-desktop-testkit/tests/conformance.rs`; test `context_menu_placed` in `crates/atomos-desktop-kit/tests/patterns.rs`; test `context_menu_refocused` in `crates/atomos-desktop-kit/tests/patterns.rs`; test `context_menu_whole` in `crates/atomos-desktop-kit/tests/patterns.rs` |

## The rules of `docs/api/standard.md`

| Rule | Where | Held by |
| --- | --- | --- |
| API-001 | [Scope: the native API, dialects and protocol endpoints](api/standard.md#scope-the-native-api-dialects-and-protocol-endpoints) | review: until M0.35 |
| API-002 | [Scope: the native API, dialects and protocol endpoints](api/standard.md#scope-the-native-api-dialects-and-protocol-endpoints) | review: the book names review alone: a word's sense or a model's fitness is not a program's to judge |
| API-003 | [Scope: the native API, dialects and protocol endpoints](api/standard.md#scope-the-native-api-dialects-and-protocol-endpoints) | review: the book names review alone: a word's sense or a model's fitness is not a program's to judge |
| API-010 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-011 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-012 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-013 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-014 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-015 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-016 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-017 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-018 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-019 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-020 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-021 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-022 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-023 | [The description](api/standard.md#the-description) | review: until M0.35 |
| API-100 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-101 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-102 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-103 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-104 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-105 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-106 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-107 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-108 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-109 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-130 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-131 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-132 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-133 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-134 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-135 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-136 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-137 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-138 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-139 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-140 | [The resource model](api/standard.md#the-resource-model) | review: the book names review alone: a word's sense or a model's fitness is not a program's to judge |
| API-141 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-142 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-143 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-144 | [The resource model](api/standard.md#the-resource-model) | review: until M0.35 |
| API-200 | [Names](api/standard.md#names) | review: until M0.35 |
| API-201 | [Names](api/standard.md#names) | review: until M0.35 |
| API-202 | [Names](api/standard.md#names) | review: until M0.35 |
| API-203 | [Names](api/standard.md#names) | review: until M0.35 |
| API-204 | [Names](api/standard.md#names) | review: until M0.35 |
| API-205 | [Names](api/standard.md#names) | review: the book names review alone: a word's sense or a model's fitness is not a program's to judge |
| API-206 | [Names](api/standard.md#names) | review: until M0.35 |
| API-207 | [Names](api/standard.md#names) | review: the book names review alone: a word's sense or a model's fitness is not a program's to judge |
| API-208 | [Names](api/standard.md#names) | review: until M0.35 |
| API-209 | [Names](api/standard.md#names) | review: until M0.35 |
| API-210 | [Names](api/standard.md#names) | review: until M0.35 |
| API-211 | [Names](api/standard.md#names) | review: until M0.35 |
| API-220 | [Names](api/standard.md#names) | review: until M0.35 |
| API-221 | [Names](api/standard.md#names) | review: until M0.35 |
| API-222 | [Names](api/standard.md#names) | review: until M0.35 |
| API-300 | [Values and representations](api/standard.md#values-and-representations) | review: until M0.35 |
| API-301 | [Values and representations](api/standard.md#values-and-representations) | review: until M0.35 |
| API-302 | [Values and representations](api/standard.md#values-and-representations) | review: until M0.35 |
| API-303 | [Values and representations](api/standard.md#values-and-representations) | review: until M0.35 |
| API-304 | [Values and representations](api/standard.md#values-and-representations) | review: until M0.35 |
| API-305 | [Values and representations](api/standard.md#values-and-representations) | review: until M0.35 |
| API-306 | [Values and representations](api/standard.md#values-and-representations) | review: until M0.35 |
| API-307 | [Values and representations](api/standard.md#values-and-representations) | review: until M0.35 |
| API-308 | [Values and representations](api/standard.md#values-and-representations) | review: until M0.35 |
| API-309 | [Values and representations](api/standard.md#values-and-representations) | review: until M0.35 |
| API-400 | [Methods and status codes](api/standard.md#methods-and-status-codes) | review: until M0.35 |
| API-401 | [Methods and status codes](api/standard.md#methods-and-status-codes) | review: until M0.35 |
| API-402 | [Methods and status codes](api/standard.md#methods-and-status-codes) | review: until M0.35 |
| API-403 | [Methods and status codes](api/standard.md#methods-and-status-codes) | review: until M0.35 |
| API-404 | [Methods and status codes](api/standard.md#methods-and-status-codes) | review: until M0.35 |
| API-405 | [Methods and status codes](api/standard.md#methods-and-status-codes) | review: until M0.35 |
| API-406 | [Methods and status codes](api/standard.md#methods-and-status-codes) | review: until M0.35 |
| API-407 | [Methods and status codes](api/standard.md#methods-and-status-codes) | review: until M0.35 |
| API-408 | [Methods and status codes](api/standard.md#methods-and-status-codes) | review: until M0.35 |
| API-409 | [Methods and status codes](api/standard.md#methods-and-status-codes) | review: until M0.35 |
| API-410 | [Methods and status codes](api/standard.md#methods-and-status-codes) | review: until M0.35 |
| API-500 | [Errors](api/standard.md#errors) | review: until M0.35 |
| API-501 | [Errors](api/standard.md#errors) | review: until M0.35 |
| API-502 | [Errors](api/standard.md#errors) | review: until M0.35 |
| API-503 | [Errors](api/standard.md#errors) | review: until M0.35 |
| API-504 | [Errors](api/standard.md#errors) | review: until M0.35 |
| API-505 | [Errors](api/standard.md#errors) | review: until M0.35 |
| API-506 | [Errors](api/standard.md#errors) | review: until M0.35 |
| API-507 | [Errors](api/standard.md#errors) | review: until M0.35 |
| API-508 | [Errors](api/standard.md#errors) | review: until M0.35 |
| API-600 | [Concurrency](api/standard.md#concurrency) | review: until M0.35 |
| API-601 | [Concurrency](api/standard.md#concurrency) | review: until M0.35 |
| API-602 | [Concurrency](api/standard.md#concurrency) | review: until M0.35 |
| API-603 | [Concurrency](api/standard.md#concurrency) | review: until M0.35 |
| API-604 | [Concurrency](api/standard.md#concurrency) | review: until M0.35 |
| API-610 | [Idempotency](api/standard.md#idempotency) | review: until M0.35 |
| API-611 | [Idempotency](api/standard.md#idempotency) | review: until M0.35 |
| API-612 | [Idempotency](api/standard.md#idempotency) | review: until M0.35 |
| API-613 | [Idempotency](api/standard.md#idempotency) | review: until M0.35 |
| API-614 | [Idempotency](api/standard.md#idempotency) | review: until M0.35 |
| API-615 | [Idempotency](api/standard.md#idempotency) | review: until M0.35 |
| API-700 | [Collections: pagination, filtering, ordering](api/standard.md#collections-pagination-filtering-ordering) | review: until M0.35 |
| API-701 | [Collections: pagination, filtering, ordering](api/standard.md#collections-pagination-filtering-ordering) | review: until M0.35 |
| API-702 | [Collections: pagination, filtering, ordering](api/standard.md#collections-pagination-filtering-ordering) | review: until M0.35 |
| API-703 | [Collections: pagination, filtering, ordering](api/standard.md#collections-pagination-filtering-ordering) | review: until M0.35 |
| API-704 | [Collections: pagination, filtering, ordering](api/standard.md#collections-pagination-filtering-ordering) | review: until M0.35 |
| API-705 | [Collections: pagination, filtering, ordering](api/standard.md#collections-pagination-filtering-ordering) | review: until M0.35 |
| API-706 | [Collections: pagination, filtering, ordering](api/standard.md#collections-pagination-filtering-ordering) | review: until M0.35 |
| API-707 | [Collections: pagination, filtering, ordering](api/standard.md#collections-pagination-filtering-ordering) | review: until M0.35 |
| API-708 | [Collections: pagination, filtering, ordering](api/standard.md#collections-pagination-filtering-ordering) | review: until M0.35 |
| API-709 | [Collections: pagination, filtering, ordering](api/standard.md#collections-pagination-filtering-ordering) | review: until M0.35 |
| API-800 | [Long-running operations](api/standard.md#long-running-operations) | review: until M0.35 |
| API-801 | [Long-running operations](api/standard.md#long-running-operations) | review: until M0.35 |
| API-802 | [Long-running operations](api/standard.md#long-running-operations) | review: until M0.35 |
| API-803 | [Long-running operations](api/standard.md#long-running-operations) | review: until M0.35 |
| API-804 | [Long-running operations](api/standard.md#long-running-operations) | review: the book names review alone: a word's sense or a model's fitness is not a program's to judge |
| API-805 | [Long-running operations](api/standard.md#long-running-operations) | review: until M0.35 |
| API-806 | [Long-running operations](api/standard.md#long-running-operations) | review: until M0.35 |
| API-807 | [Long-running operations](api/standard.md#long-running-operations) | review: until M0.35 |
| API-808 | [Long-running operations](api/standard.md#long-running-operations) | review: until M0.35 |
| API-820 | [The event stream](api/standard.md#the-event-stream) | review: until M0.35 |
| API-821 | [The event stream](api/standard.md#the-event-stream) | review: until M0.35 |
| API-822 | [The event stream](api/standard.md#the-event-stream) | review: until M0.35 |
| API-823 | [The event stream](api/standard.md#the-event-stream) | review: until M0.35 |
| API-824 | [The event stream](api/standard.md#the-event-stream) | review: until M0.35 |
| API-825 | [The event stream](api/standard.md#the-event-stream) | review: until M0.35 |
| API-827 | [The event stream](api/standard.md#the-event-stream) | review: until M0.35 |
| API-828 | [The event stream](api/standard.md#the-event-stream) | review: until M0.35 |
| API-829 | [The event stream](api/standard.md#the-event-stream) | review: until M0.35 |
| API-826 | [The event stream](api/standard.md#the-event-stream) | review: until M0.35 |
| API-900 | [Behaviour under load](api/standard.md#behaviour-under-load) | review: until M0.35 |
| API-901 | [Behaviour under load](api/standard.md#behaviour-under-load) | review: until M0.35 |
| API-902 | [Behaviour under load](api/standard.md#behaviour-under-load) | review: until M0.35 |
| API-903 | [Behaviour under load](api/standard.md#behaviour-under-load) | review: until M0.35 |
| API-904 | [Behaviour under load](api/standard.md#behaviour-under-load) | review: until M0.35 |
| API-905 | [Behaviour under load](api/standard.md#behaviour-under-load) | review: until M6.19 |
| API-906 | [Behaviour under load](api/standard.md#behaviour-under-load) | review: until M0.35 |
| API-1000 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M0.35 |
| API-1001 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M0.35 |
| API-1002 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M0.35 |
| API-1003 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M0.35 |
| API-1004 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M0.35 |
| API-1005 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M0.35 |
| API-1006 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M0.35 |
| API-1007 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M0.35 |
| API-1010 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M0.35 |
| API-1011 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M0.35 |
| API-1012 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M0.35 |
| API-1013 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M0.35 |
| API-1014 | [Versioning and compatibility](api/standard.md#versioning-and-compatibility) | review: until M6.19 |
| API-1100 | [Security](api/standard.md#security) | review: until M9.17 |
| API-1101 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1102 | [Security](api/standard.md#security) | review: until M9.17 |
| API-1103 | [Security](api/standard.md#security) | review: until M9.17 |
| API-1104 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1105 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1106 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1107 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1108 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1109 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1110 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1111 | [Security](api/standard.md#security) | review: until M9.17 |
| API-1112 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1113 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1114 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1115 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1116 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1117 | [Security](api/standard.md#security) | review: until M0.35 |
| API-1118 | [Security](api/standard.md#security) | test `a_source_holds_at_most_its_bound_of_connections` in `crates/atomos-reactor/tests/serving.rs` |
| API-1200 | [Observability](api/standard.md#observability) | review: until M0.35 |
| API-1201 | [Observability](api/standard.md#observability) | review: until M0.35 |
| API-1202 | [Observability](api/standard.md#observability) | review: until M0.35 |
| API-1300 | [Dialects](api/standard.md#dialects) | review: until M0.35 |
| API-1301 | [Dialects](api/standard.md#dialects) | review: until M0.35 |
| API-1302 | [Dialects](api/standard.md#dialects) | review: until M0.35 |
| API-1303 | [Dialects](api/standard.md#dialects) | review: until M0.35 |

## The rules of `docs/cli/standard.md`

| Rule | Where | Held by |
| --- | --- | --- |
| CLI-001 | [Grammar](cli/standard.md#grammar) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-002 | [Grammar](cli/standard.md#grammar) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs`; test `the_book_s_lists_are_the_ones_the_grammar_is_held_to` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-003 | [Grammar](cli/standard.md#grammar) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs`; test `the_book_s_lists_are_the_ones_the_grammar_is_held_to` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-004 | [Grammar](cli/standard.md#grammar) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs`; test `every_word_of_the_vocabulary_is_lower_case_ascii_once_in_order_and_of_one_kind` in `crates/atomos-cli/src/command_line/standard.rs`; test `the_book_s_lists_are_the_ones_the_grammar_is_held_to` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-005 | [Grammar](cli/standard.md#grammar) | review: the book names review: whether two effects differ is a design judgement of the grammar |
| CLI-006 | [Grammar](cli/standard.md#grammar) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-010 | [Verbs](cli/standard.md#verbs) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs`; test `the_book_s_lists_are_the_ones_the_grammar_is_held_to` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-011 | [Verbs](cli/standard.md#verbs) | review: until M6.19 |
| CLI-012 | [Verbs](cli/standard.md#verbs) | review: until M3.45 |
| CLI-013 | [Verbs](cli/standard.md#verbs) | review: the book names a run test with the first `create`, and no verb `create` exists yet |
| CLI-014 | [Verbs](cli/standard.md#verbs) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-015 | [Verbs](cli/standard.md#verbs) | review: the book names review: one code and one catalogue behind two reports is a design judgement (cheap: a test that `validate` and `scan` say one finding with the same identifier) |
| CLI-020 | [Arguments](cli/standard.md#arguments) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs`; test `the_book_s_lists_are_the_ones_the_grammar_is_held_to` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-021 | [Arguments](cli/standard.md#arguments) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `clap_refuses_a_positional_after_an_optional_one_and_takes_the_real_and_conforming_grammars` in `crates/atomos-cli/src/command_line/standard.rs`; test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs`; test `the_book_s_lists_are_the_ones_the_grammar_is_held_to` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-022 | [Arguments](cli/standard.md#arguments) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-023 | [Arguments](cli/standard.md#arguments) | review: the book names review; the common table's `--machine` part is the tree test's CLI-035 (cheap: a tree check that no positional or flag value is a machine's path) |
| CLI-024 | [Arguments](cli/standard.md#arguments) | review: the book names review, and the objects' part is the tree test's CLI-020 (cheap: a tree check that every path flag is named for its kind) |
| CLI-025 | [Arguments](cli/standard.md#arguments) | review: the book names review, and the run test of 15-clisecrets for the recovery key's file, not built (cheap: a tree check of `--<noun>`, `--<noun>-file` and `-o/--output` path flags) |
| CLI-026 | [Arguments](cli/standard.md#arguments) | review: the book names the run test of 15-clisecrets, not built (cheap: a tree check that at most one path flag of a command takes `-`) |
| CLI-027 | [Arguments](cli/standard.md#arguments) | review: the book names review, and a run of 26-clicontract for `--right` and `--disk`, not built |
| CLI-028 | [Arguments](cli/standard.md#arguments) | review: the book names review: a word entering the vocabulary (CLI-004) (cheap: a tree check refusing a long name that begins with `no-`, `not-`, `disable-`, `enable-` or `is-`) |
| CLI-029 | [Arguments](cli/standard.md#arguments) | review: the book names review: a word entering the vocabulary (CLI-004) (cheap: a tree check refusing a long name that ends in a unit) |
| CLI-030 | [Arguments](cli/standard.md#arguments) | job at `crates/atomos-cli/src/command_line/standard.rs` (S); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-031 | [Arguments](cli/standard.md#arguments) | test `a_flag_wins_over_its_variable_and_the_variable_over_the_default` in `crates/atomos-arguments/src/reader.rs` |
| CLI-033 | [Arguments](cli/standard.md#arguments) | review: the book names review: where a command keeps what it keeps is read in its code, not in the grammar |
| CLI-035 | [Common flags: one meaning, one spelling](cli/standard.md#common-flags-one-meaning-one-spelling) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs`; test `the_book_s_lists_are_the_ones_the_grammar_is_held_to` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-036 | [Common flags: one meaning, one spelling](cli/standard.md#common-flags-one-meaning-one-spelling) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-037 | [Common flags: one meaning, one spelling](cli/standard.md#common-flags-one-meaning-one-spelling) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `an_argument_takes_values_unless_it_is_a_switch_or_a_count` in `crates/atomos-cli/src/command_line/tree.rs`; test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-038 | [Common flags: one meaning, one spelling](cli/standard.md#common-flags-one-meaning-one-spelling) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-040 | [Output](cli/standard.md#output) | review: until M3.19 |
| CLI-041 | [Output](cli/standard.md#output) | review: until M3.19 |
| CLI-042 | [Output](cli/standard.md#output) | review: binds from 1.0 alone (decision 0082): before it no schema of `--json` is kept compatible, so nothing is held yet |
| CLI-043 | [Output](cli/standard.md#output) | review: until M3.45 |
| CLI-044 | [Output](cli/standard.md#output) | review: the book names the run test of 15-clisecrets, not built |
| CLI-050 | [Exit codes](cli/standard.md#exit-codes) | review: until M3.42 |
| CLI-051 | [Exit codes](cli/standard.md#exit-codes) | review: until M3.42 |
| CLI-052 | [Exit codes](cli/standard.md#exit-codes) | review: withdrawn in the book, its row keeps the reason: nothing left to hold |
| CLI-055 | [Interactivity, confirmation, rehearsal](cli/standard.md#interactivity-confirmation-rehearsal) | review: held by atomos-cli's `tests/says.rs`, which names no id yet: the lead wires it there |
| CLI-056 | [Interactivity, confirmation, rehearsal](cli/standard.md#interactivity-confirmation-rehearsal) | review: until M3.45 |
| CLI-060 | [Interactivity, confirmation, rehearsal](cli/standard.md#interactivity-confirmation-rehearsal) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-070 | [Help, manual and completion](cli/standard.md#help-manual-and-completion) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-071 | [Help, manual and completion](cli/standard.md#help-manual-and-completion) | test `a_command_line_is_read_as_a_shell_reads_it` in `crates/atomos-cli/tests/documented.rs`; test `a_command_s_program_is_found_past_its_prompt_assignments_and_wrappers` in `crates/atomos-cli/tests/documented.rs`; test `a_transcript_s_commands_are_its_prompted_lines_and_a_script_s_every_line` in `crates/atomos-cli/tests/documented.rs`; test `every_command_line_the_documentation_the_manual_and_the_help_show_is_one_the_grammar_takes` in `crates/atomos-cli/tests/documented.rs` |
| CLI-072 | [Help, manual and completion](cli/standard.md#help-manual-and-completion) | review: the book names review: a default worked out at run time is said in prose the grammar cannot judge (cheap: a tree check that every constant default is declared in the model) |
| CLI-073 | [Help, manual and completion](cli/standard.md#help-manual-and-completion) | review: until M3.46 |
| CLI-074 | [Help, manual and completion](cli/standard.md#help-manual-and-completion) | review: the book names review and the contract stage's language check: British English is a reader's judgement |
| CLI-075 | [Help, manual and completion](cli/standard.md#help-manual-and-completion) | review: until M3.220 |
| CLI-076 | [Help, manual and completion](cli/standard.md#help-manual-and-completion) | review: until M3.45 |
| CLI-080 | [Renames](cli/standard.md#renames) | review: withdrawn in the book, its row keeps the reason: nothing left to hold |
| CLI-081 | [Renames](cli/standard.md#renames) | review: withdrawn in the book, its row keeps the reason: nothing left to hold |
| CLI-082 | [Renames](cli/standard.md#renames) | job at `crates/atomos-cli/src/command_line/standard.rs` (P); test `a_long_name_taken_by_a_prefix_is_no_departure_from_cli_082` in `crates/atomos-cli/src/command_line/standard.rs`; test `every_check_finds_exactly_its_breakers_departures_and_none_in_the_conforming_grammar` in `crates/atomos-cli/src/command_line/standard.rs` |
| CLI-090 | [One language with the configuration and the API](cli/standard.md#one-language-with-the-configuration-and-the-api) | review: the book names review: whether a noun is the configuration's block or the API's kind is a judgement of sense (cheap: a tree check that every flag setting a YAML field is the field's name kebab-cased) |
| CLI-091 | [One language with the configuration and the API](cli/standard.md#one-language-with-the-configuration-and-the-api) | review: the book names review: an error's form is held by CONTRIBUTING's section 6, not by the grammar |
| CLI-092 | [One language with the configuration and the API](cli/standard.md#one-language-with-the-configuration-and-the-api) | review: until M9.14 |
| CLI-095 | [The surface is reviewed as a whole](cli/standard.md#the-surface-is-reviewed-as-a-whole) | test `every_form_of_an_argument_is_written_as_a_person_types_it` in `crates/atomos-cli/src/command_line/surface.rs`; test `the_surface_file_is_the_one_the_grammar_writes` in `crates/atomos-cli/src/command_line/surface.rs` |

## The rules of `docs/database/design.md`

| Rule | Where | Held by |
| --- | --- | --- |
| DDS-002 | [Every application's database](database/design.md#every-applications-database) | review: until M0.70 |
| DDS-003 | [Every application's database](database/design.md#every-applications-database) | review: until M5.29 |
| DDS-004 | [Every application's database](database/design.md#every-applications-database) | review: until M5.29 |
| DDS-005 | [Every application's database](database/design.md#every-applications-database) | review: until M5.29 |
| DDS-006 | [Every application's database](database/design.md#every-applications-database) | test `a_cluster_s_databases_are_one_consistency_group_s` in `crates/atomos-config/tests/workloads/references.rs`; test `a_workload_that_keeps_nothing_joins_no_consistency_group` in `crates/atomos-config/tests/workloads/references.rs`; test `the_plane_and_the_project_never_share_an_entry` in `crates/atomos-config/tests/workloads/references.rs` |
| DDS-001 | [Scope](database/design.md#scope) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-010 | [The relational model](database/design.md#the-relational-model) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-011 | [The relational model](database/design.md#the-relational-model) | review: until M0.70 |
| DDS-012 | [The relational model](database/design.md#the-relational-model) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-013 | [The relational model](database/design.md#the-relational-model) | review: until M0.70 |
| DDS-014 | [The relational model](database/design.md#the-relational-model) | review: until M0.70 |
| DDS-015 | [The relational model](database/design.md#the-relational-model) | review: until M5.29 |
| DDS-016 | [The relational model](database/design.md#the-relational-model) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-017 | [The relational model](database/design.md#the-relational-model) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-100 | [Table classes](database/design.md#table-classes) | review: until M0.70 |
| DDS-101 | [Table classes](database/design.md#table-classes) | review: until M0.70 |
| DDS-102 | [Table classes](database/design.md#table-classes) | review: until M0.70 |
| DDS-103 | [Table classes](database/design.md#table-classes) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-104 | [Table classes](database/design.md#table-classes) | review: until M0.70 |
| DDS-200 | [Names](database/design.md#names) | review: until M0.69 |
| DDS-201 | [Names](database/design.md#names) | review: until M0.69 |
| DDS-202 | [Names](database/design.md#names) | review: until M0.69 |
| DDS-203 | [Names](database/design.md#names) | review: until M0.69 |
| DDS-204 | [Names](database/design.md#names) | review: until M0.69 |
| DDS-205 | [Names](database/design.md#names) | review: until M0.69 |
| DDS-206 | [Names](database/design.md#names) | review: until M0.69 |
| DDS-207 | [Names](database/design.md#names) | review: until M0.69 |
| DDS-300 | [Types](database/design.md#types) | review: until M0.69 |
| DDS-301 | [Types](database/design.md#types) | review: until M0.69 |
| DDS-302 | [Types](database/design.md#types) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-310 | [Types](database/design.md#types) | review: until M0.69 |
| DDS-311 | [Types](database/design.md#types) | review: until M0.69 |
| DDS-312 | [Types](database/design.md#types) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-313 | [Types](database/design.md#types) | review: until M5.29 |
| DDS-314 | [Types](database/design.md#types) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-315 | [Types](database/design.md#types) | review: until M0.69 |
| DDS-316 | [Types](database/design.md#types) | review: until M0.70 |
| DDS-317 | [Types](database/design.md#types) | review: until M0.71 |
| DDS-318 | [Types](database/design.md#types) | review: until M0.70 |
| DDS-319 | [Types](database/design.md#types) | review: until M0.69 |
| DDS-320 | [Types](database/design.md#types) | review: until M0.69 |
| DDS-321 | [Types](database/design.md#types) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-322 | [Types](database/design.md#types) | review: until M0.69 |
| DDS-323 | [Types](database/design.md#types) | review: until M0.70 |
| DDS-324 | [Types](database/design.md#types) | review: until M0.69 |
| DDS-325 | [Types](database/design.md#types) | review: until M0.69 |
| DDS-326 | [Types](database/design.md#types) | review: until M0.70 |
| DDS-400 | [Constraints](database/design.md#constraints) | review: until M0.70 |
| DDS-401 | [Constraints](database/design.md#constraints) | review: until M0.70 |
| DDS-402 | [Constraints](database/design.md#constraints) | review: until M0.70 |
| DDS-403 | [Constraints](database/design.md#constraints) | review: until M0.70 |
| DDS-404 | [Constraints](database/design.md#constraints) | review: until M0.70 |
| DDS-405 | [Constraints](database/design.md#constraints) | review: until M0.70 |
| DDS-406 | [Constraints](database/design.md#constraints) | review: until M0.70 |
| DDS-407 | [Constraints](database/design.md#constraints) | review: until M0.70 |
| DDS-408 | [Constraints](database/design.md#constraints) | review: until M0.70 |
| DDS-409 | [Constraints](database/design.md#constraints) | review: until M0.70 |
| DDS-410 | [Constraints](database/design.md#constraints) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-500 | [Indexes](database/design.md#indexes) | review: until M0.70 |
| DDS-501 | [Indexes](database/design.md#indexes) | review: until M0.71 |
| DDS-502 | [Indexes](database/design.md#indexes) | review: until M0.70 |
| DDS-503 | [Indexes](database/design.md#indexes) | review: until M0.71 |
| DDS-504 | [Indexes](database/design.md#indexes) | review: until M0.71 |
| DDS-505 | [Indexes](database/design.md#indexes) | review: until M0.71 |
| DDS-506 | [Indexes](database/design.md#indexes) | review: until M0.71 |
| DDS-507 | [Indexes](database/design.md#indexes) | review: until M0.70 |
| DDS-508 | [Indexes](database/design.md#indexes) | review: until M0.70 |
| DDS-509 | [Indexes](database/design.md#indexes) | review: until M5.29 |
| DDS-510 | [Indexes](database/design.md#indexes) | review: until M0.71 |
| DDS-511 | [Indexes](database/design.md#indexes) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-600 | [Data that ends: retention, partitions, compaction](database/design.md#data-that-ends-retention-partitions-compaction) | review: until M0.70 |
| DDS-601 | [Data that ends: retention, partitions, compaction](database/design.md#data-that-ends-retention-partitions-compaction) | review: until M5.29 |
| DDS-602 | [Data that ends: retention, partitions, compaction](database/design.md#data-that-ends-retention-partitions-compaction) | review: until M5.29 |
| DDS-603 | [Data that ends: retention, partitions, compaction](database/design.md#data-that-ends-retention-partitions-compaction) | review: until M5.29 |
| DDS-604 | [Data that ends: retention, partitions, compaction](database/design.md#data-that-ends-retention-partitions-compaction) | review: until M5.29 |
| DDS-610 | [Data that ends: retention, partitions, compaction](database/design.md#data-that-ends-retention-partitions-compaction) | review: until M0.70 |
| DDS-611 | [Data that ends: retention, partitions, compaction](database/design.md#data-that-ends-retention-partitions-compaction) | review: until M0.71 |
| DDS-612 | [Data that ends: retention, partitions, compaction](database/design.md#data-that-ends-retention-partitions-compaction) | review: until M0.70 |
| DDS-613 | [Data that ends: retention, partitions, compaction](database/design.md#data-that-ends-retention-partitions-compaction) | review: until M0.69 |
| DDS-614 | [Data that ends: retention, partitions, compaction](database/design.md#data-that-ends-retention-partitions-compaction) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-620 | [Data that ends: retention, partitions, compaction](database/design.md#data-that-ends-retention-partitions-compaction) | review: withdrawn in the book, its row keeps the reason: nothing left to hold |
| DDS-621 | [Data that ends: retention, partitions, compaction](database/design.md#data-that-ends-retention-partitions-compaction) | review: until M0.70 |
| DDS-700 | [Bloat, vacuum and storage](database/design.md#bloat-vacuum-and-storage) | review: until M0.70 |
| DDS-701 | [Bloat, vacuum and storage](database/design.md#bloat-vacuum-and-storage) | review: until M0.70 |
| DDS-702 | [Bloat, vacuum and storage](database/design.md#bloat-vacuum-and-storage) | review: until M0.70 |
| DDS-703 | [Bloat, vacuum and storage](database/design.md#bloat-vacuum-and-storage) | review: until M0.70 |
| DDS-704 | [Bloat, vacuum and storage](database/design.md#bloat-vacuum-and-storage) | review: until M5.29 |
| DDS-705 | [Bloat, vacuum and storage](database/design.md#bloat-vacuum-and-storage) | review: until M0.69 |
| DDS-706 | [Bloat, vacuum and storage](database/design.md#bloat-vacuum-and-storage) | review: until M0.71 |
| DDS-707 | [Bloat, vacuum and storage](database/design.md#bloat-vacuum-and-storage) | review: until M0.70 |
| DDS-800 | [History, audit and time](database/design.md#history-audit-and-time) | review: until M0.70 |
| DDS-801 | [History, audit and time](database/design.md#history-audit-and-time) | review: until M5.29 |
| DDS-802 | [History, audit and time](database/design.md#history-audit-and-time) | review: until M0.70 |
| DDS-803 | [History, audit and time](database/design.md#history-audit-and-time) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-804 | [History, audit and time](database/design.md#history-audit-and-time) | review: until M0.70 |
| DDS-805 | [History, audit and time](database/design.md#history-audit-and-time) | review: until M0.70 |
| DDS-806 | [History, audit and time](database/design.md#history-audit-and-time) | review: until M5.29 |
| DDS-900 | [Personal and secret data](database/design.md#personal-and-secret-data) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-901 | [Personal and secret data](database/design.md#personal-and-secret-data) | review: until M0.70 |
| DDS-902 | [Personal and secret data](database/design.md#personal-and-secret-data) | review: until M5.29 |
| DDS-903 | [Personal and secret data](database/design.md#personal-and-secret-data) | review: until M5.29 |
| DDS-904 | [Personal and secret data](database/design.md#personal-and-secret-data) | review: until M0.70 |
| DDS-905 | [Personal and secret data](database/design.md#personal-and-secret-data) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-906 | [Personal and secret data](database/design.md#personal-and-secret-data) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-1000 | [Tenancy and row security](database/design.md#tenancy-and-row-security) | review: the book names review alone: the per-service design review judges it, no program can |
| DDS-1001 | [Tenancy and row security](database/design.md#tenancy-and-row-security) | review: until M5.29 |
| DDS-1002 | [Tenancy and row security](database/design.md#tenancy-and-row-security) | review: until M0.70 |
| DDS-1100 | [Changing a schema without downtime](database/design.md#changing-a-schema-without-downtime) | review: until M0.69 |
| DDS-1101 | [Changing a schema without downtime](database/design.md#changing-a-schema-without-downtime) | review: until M0.69 |
| DDS-1102 | [Changing a schema without downtime](database/design.md#changing-a-schema-without-downtime) | review: until M0.69 |
| DDS-1103 | [Changing a schema without downtime](database/design.md#changing-a-schema-without-downtime) | review: until M0.69 |
| DDS-1104 | [Changing a schema without downtime](database/design.md#changing-a-schema-without-downtime) | review: until M0.69 |
| DDS-1105 | [Changing a schema without downtime](database/design.md#changing-a-schema-without-downtime) | review: until M0.69 |
| DDS-1106 | [Changing a schema without downtime](database/design.md#changing-a-schema-without-downtime) | review: until M0.69 |
| DDS-1107 | [Changing a schema without downtime](database/design.md#changing-a-schema-without-downtime) | review: until M5.29 |
| DDS-1200 | [Testing a schema](database/design.md#testing-a-schema) | review: until M0.70 |
| DDS-1201 | [Testing a schema](database/design.md#testing-a-schema) | review: until M0.71 |
| DDS-1202 | [Testing a schema](database/design.md#testing-a-schema) | review: until M0.71 |
| DDS-1203 | [Testing a schema](database/design.md#testing-a-schema) | review: until M5.29 |

## The rules of `docs/database/access.md`

| Rule | Where | Held by |
| --- | --- | --- |
| DAS-001 | [The shape](database/access.md#the-shape) | review: the book names review alone: the per-service design review judges it, no program can |
| DAS-002 | [The shape](database/access.md#the-shape) | review: until M0.70 |
| DAS-003 | [The shape](database/access.md#the-shape) | review: until M5.29 |
| DAS-004 | [The shape](database/access.md#the-shape) | review: until M5.29 |
| DAS-010 | [Every application's database](database/access.md#every-applications-database) | review: until M0.70 |
| DAS-011 | [Every application's database](database/access.md#every-applications-database) | review: until M5.29 |
| DAS-012 | [Every application's database](database/access.md#every-applications-database) | review: until M0.70 |
| DAS-013 | [Every application's database](database/access.md#every-applications-database) | review: until M5.29 |
| DAS-014 | [Every application's database](database/access.md#every-applications-database) | review: until M5.29 |
| DAS-100 | [Roles and privileges](database/access.md#roles-and-privileges) | review: until M0.70 |
| DAS-101 | [Roles and privileges](database/access.md#roles-and-privileges) | review: until M0.70 |
| DAS-102 | [Roles and privileges](database/access.md#roles-and-privileges) | review: until M0.70 |
| DAS-103 | [Roles and privileges](database/access.md#roles-and-privileges) | review: until M0.69 |
| DAS-104 | [Roles and privileges](database/access.md#roles-and-privileges) | review: until M0.70 |
| DAS-105 | [Roles and privileges](database/access.md#roles-and-privileges) | review: until M0.70 |
| DAS-106 | [Roles and privileges](database/access.md#roles-and-privileges) | review: until M0.70 |
| DAS-107 | [Roles and privileges](database/access.md#roles-and-privileges) | review: until M5.29 |
| DAS-108 | [Roles and privileges](database/access.md#roles-and-privileges) | review: until M0.70 |
| DAS-200 | [Connection security](database/access.md#connection-security) | review: until M5.29 |
| DAS-201 | [Connection security](database/access.md#connection-security) | review: until M5.29 |
| DAS-202 | [Connection security](database/access.md#connection-security) | review: until M5.29 |
| DAS-203 | [Connection security](database/access.md#connection-security) | review: until M5.29 |
| DAS-204 | [Connection security](database/access.md#connection-security) | review: until M5.29 |
| DAS-205 | [Connection security](database/access.md#connection-security) | review: until M5.29 |
| DAS-206 | [Connection security](database/access.md#connection-security) | test `a_password_is_for_an_outside_system_alone` in `crates/atomos-config/tests/workloads/references.rs` |
| DAS-207 | [Connection security](database/access.md#connection-security) | review: until M5.29 |
| DAS-1400 | [A user's application gets its database](database/access.md#a-users-application-gets-its-database) | review: until M5.29 |
| DAS-1401 | [A user's application gets its database](database/access.md#a-users-application-gets-its-database) | test `a_consequence_written_is_refused` in `crates/atomos-config/tests/workloads/fields.rs`; test `migrations_are_one_source_beside_a_database` in `crates/atomos-config/tests/workloads/fields.rs`; test `migrations_of_two_sources_name_both` in `crates/atomos-config/tests/workloads/fields.rs` |
| DAS-1402 | [A user's application gets its database](database/access.md#a-users-application-gets-its-database) | review: until M5.29 |
| DAS-1403 | [A user's application gets its database](database/access.md#a-users-application-gets-its-database) | review: until M5.29 |
| DAS-1404 | [A user's application gets its database](database/access.md#a-users-application-gets-its-database) | review: until M5.29 |
| DAS-1405 | [A user's application gets its database](database/access.md#a-users-application-gets-its-database) | review: until M5.29 |
| DAS-1406 | [A user's application gets its database](database/access.md#a-users-application-gets-its-database) | review: until M5.29 |
| DAS-1500 | [Outside systems and people](database/access.md#outside-systems-and-people) | review: until M5.29 |
| DAS-1501 | [Outside systems and people](database/access.md#outside-systems-and-people) | review: until M5.29 |
| DAS-1502 | [Outside systems and people](database/access.md#outside-systems-and-people) | review: until M5.29 |
| DAS-1503 | [Outside systems and people](database/access.md#outside-systems-and-people) | review: until M5.29 |
| DAS-1504 | [Outside systems and people](database/access.md#outside-systems-and-people) | review: until M5.29 |
| DAS-1505 | [Outside systems and people](database/access.md#outside-systems-and-people) | review: until M5.29 |
| DAS-300 | [The pooler, connections and pools](database/access.md#the-pooler-connections-and-pools) | review: until M5.29 |
| DAS-301 | [The pooler, connections and pools](database/access.md#the-pooler-connections-and-pools) | review: until M5.29 |
| DAS-302 | [The pooler, connections and pools](database/access.md#the-pooler-connections-and-pools) | review: until M5.29 |
| DAS-303 | [The pooler, connections and pools](database/access.md#the-pooler-connections-and-pools) | review: until M5.29 |
| DAS-304 | [The pooler, connections and pools](database/access.md#the-pooler-connections-and-pools) | review: until M5.29 |
| DAS-305 | [The pooler, connections and pools](database/access.md#the-pooler-connections-and-pools) | review: until M5.29 |
| DAS-306 | [The pooler, connections and pools](database/access.md#the-pooler-connections-and-pools) | review: until M5.29 |
| DAS-307 | [The pooler, connections and pools](database/access.md#the-pooler-connections-and-pools) | review: until M5.29 |
| DAS-400 | [Sessions and timeouts](database/access.md#sessions-and-timeouts) | review: until M5.29 |
| DAS-401 | [Sessions and timeouts](database/access.md#sessions-and-timeouts) | review: until M5.29 |
| DAS-402 | [Sessions and timeouts](database/access.md#sessions-and-timeouts) | review: until M5.29 |
| DAS-403 | [Sessions and timeouts](database/access.md#sessions-and-timeouts) | review: until M5.29 |
| DAS-404 | [Sessions and timeouts](database/access.md#sessions-and-timeouts) | review: until M5.29 |
| DAS-500 | [Transactions, isolation and retries](database/access.md#transactions-isolation-and-retries) | review: until M5.29 |
| DAS-501 | [Transactions, isolation and retries](database/access.md#transactions-isolation-and-retries) | review: until M5.29 |
| DAS-502 | [Transactions, isolation and retries](database/access.md#transactions-isolation-and-retries) | review: the book names review alone: the per-service design review judges it, no program can |
| DAS-503 | [Transactions, isolation and retries](database/access.md#transactions-isolation-and-retries) | review: the book names review alone: the per-service design review judges it, no program can |
| DAS-504 | [Transactions, isolation and retries](database/access.md#transactions-isolation-and-retries) | review: the book names review alone: the per-service design review judges it, no program can |
| DAS-505 | [Transactions, isolation and retries](database/access.md#transactions-isolation-and-retries) | review: until M5.29 |
| DAS-506 | [Transactions, isolation and retries](database/access.md#transactions-isolation-and-retries) | review: until M5.29 |
| DAS-507 | [Transactions, isolation and retries](database/access.md#transactions-isolation-and-retries) | review: until M5.29 |
| DAS-600 | [Statements](database/access.md#statements) | review: until M5.29 |
| DAS-601 | [Statements](database/access.md#statements) | review: until M0.71 |
| DAS-602 | [Statements](database/access.md#statements) | review: until M0.69 |
| DAS-603 | [Statements](database/access.md#statements) | review: until M0.69 |
| DAS-604 | [Statements](database/access.md#statements) | review: until M0.71 |
| DAS-605 | [Statements](database/access.md#statements) | review: the book names review alone: the per-service design review judges it, no program can |
| DAS-606 | [Statements](database/access.md#statements) | review: until M5.29 |
| DAS-607 | [Statements](database/access.md#statements) | review: the book names review alone: the per-service design review judges it, no program can |
| DAS-700 | [The checked layer for jsonb](database/access.md#the-checked-layer-for-jsonb) | review: until M5.29 |
| DAS-701 | [The checked layer for jsonb](database/access.md#the-checked-layer-for-jsonb) | review: until M5.29 |
| DAS-702 | [The checked layer for jsonb](database/access.md#the-checked-layer-for-jsonb) | review: the book names review alone: the per-service design review judges it, no program can |
| DAS-800 | [Errors](database/access.md#errors) | review: until M5.29 |
| DAS-801 | [Errors](database/access.md#errors) | review: until M5.29 |
| DAS-802 | [Errors](database/access.md#errors) | review: until M5.29 |
| DAS-900 | [Migrations](database/access.md#migrations) | review: until M0.69 |
| DAS-901 | [Migrations](database/access.md#migrations) | review: until M5.29 |
| DAS-902 | [Migrations](database/access.md#migrations) | review: until M0.69 |
| DAS-903 | [Migrations](database/access.md#migrations) | review: until M0.69 |
| DAS-904 | [Migrations](database/access.md#migrations) | review: until M5.29 |
| DAS-905 | [Migrations](database/access.md#migrations) | review: until M5.29 |
| DAS-906 | [Migrations](database/access.md#migrations) | review: until M0.70 |
| DAS-907 | [Migrations](database/access.md#migrations) | review: until M0.70 |
| DAS-1000 | [Replicas, failover, leadership and notifications](database/access.md#replicas-failover-leadership-and-notifications) | review: until M5.29 |
| DAS-1001 | [Replicas, failover, leadership and notifications](database/access.md#replicas-failover-leadership-and-notifications) | review: until M5.29 |
| DAS-1002 | [Replicas, failover, leadership and notifications](database/access.md#replicas-failover-leadership-and-notifications) | review: until M5.29 |
| DAS-1010 | [Replicas, failover, leadership and notifications](database/access.md#replicas-failover-leadership-and-notifications) | review: until M5.29 |
| DAS-1011 | [Replicas, failover, leadership and notifications](database/access.md#replicas-failover-leadership-and-notifications) | review: until M5.29 |
| DAS-1020 | [Replicas, failover, leadership and notifications](database/access.md#replicas-failover-leadership-and-notifications) | review: until M5.29 |
| DAS-1021 | [Replicas, failover, leadership and notifications](database/access.md#replicas-failover-leadership-and-notifications) | review: until M5.29 |
| DAS-1100 | [Tests](database/access.md#tests) | review: the book names review alone: the per-service design review judges it, no program can |
| DAS-1101 | [Tests](database/access.md#tests) | review: until M5.29 |
| DAS-1102 | [Tests](database/access.md#tests) | review: until M5.29 |
| DAS-1103 | [Tests](database/access.md#tests) | review: until M5.29 |
| DAS-1104 | [Tests](database/access.md#tests) | review: until M5.29 |
| DAS-1200 | [Observability](database/access.md#observability) | review: until M5.29 |
| DAS-1201 | [Observability](database/access.md#observability) | review: until M5.29 |
| DAS-1202 | [Observability](database/access.md#observability) | review: until M5.29 |
| DAS-1203 | [Observability](database/access.md#observability) | review: until M5.29 |
| DAS-1204 | [Observability](database/access.md#observability) | review: until M5.29 |
| DAS-1300 | [Upgrades, backups and restores](database/access.md#upgrades-backups-and-restores) | review: until M5.29 |
| DAS-1301 | [Upgrades, backups and restores](database/access.md#upgrades-backups-and-restores) | review: until M5.29 |
| DAS-1302 | [Upgrades, backups and restores](database/access.md#upgrades-backups-and-restores) | review: until M5.29 |
| DAS-1303 | [Upgrades, backups and restores](database/access.md#upgrades-backups-and-restores) | review: until M5.29 |

## The review checklist

What review holds, rule by rule: a reviewer judges each rule a change touches against its line at intake (decision 0279, question 12.6 (a)); no language model is a gate. A rule a check holds in part is judged for the part its reason names.

### `CONTRIBUTING.md`

- [ ] C-RULES-4 -- a contributor's conduct towards a rule is the prose of a review; no oracle
- [ ] C-LANGUAGE-1 -- in part: the rule holds the letters and the encoding; that the words are English is the prose of a review
- [ ] C-TOOLCHAIN-2 -- no rule reads the members' edition
- [ ] C-MACHINE-1 -- no check reads the tree for host names or machine sizes
- [ ] C-MACHINE-2 -- in part: the check reads only the cargo programs the shell stages run; packages and programs a test or measurement needs are not held to a row
- [ ] C-MACHINE-3 -- a gate host's setup (ci/host-setup.sh) makes it; no check reads a gate host
- [ ] C-BINDING-1 -- until M0.224
- [ ] C-LINKING-1 -- in part: each program carries a linked.rs test of its own (28 today); a program without one is held by nothing
- [ ] C-LINKING-3 -- in part: the loader each linked.rs test asserts is the GNU one; a program without such a test is held by nothing
- [ ] C-LINKING-4 -- until M24.18
- [ ] C-SANDBOX-1 -- until M15.105; today the compile_fail doc tests of atomos_modulekit::sandbox::Grant hold it, which the trace does not read
- [ ] C-PROCESS-5 -- until M3.201
- [ ] C-DEPS-3 -- judgement of a dependency's maintenance and use; no oracle
- [ ] C-DEPS-4 -- judgement of design; no oracle
- [ ] C-DEPS-1 -- in part: the rule holds that the paragraph exists; its four parts are the prose of a review
- [ ] C-DEPS-5 -- in part: an ignore's comment is read by review; no crate holds an ignore today
- [ ] C-CRYPTO-3 -- in part: the job reads the Rust graphs; a program of the image beyond them (Chromium's BoringSSL, named) is held by review
- [ ] C-CRYPTO-11 -- judgement of design; no oracle
- [ ] C-CRYPTO-5 -- in part: the test holds the code to the decided profile; whether a strength is the strongest that works is the owner's decision
- [ ] C-CRYPTO-6 -- judgement of design; no oracle
- [ ] C-CRYPTO-7 -- in part: the servers' groups are held by their claims on a running machine, which name no id
- [ ] C-CRYPTO-8 -- until M4.14
- [ ] C-CRYPTO-9 -- in part: an algorithm named in a string or a configuration line, or assembled at run time, is unseen by the job (the standard's item 21)
- [ ] C-CRYPTO-10 -- judgement of design; no oracle
- [ ] C-CRATES-1 -- in part: that no count of crates is written by hand is read by review (M0.111 removed the last)
- [ ] C-CRATES-4 -- judgement of design; no oracle
- [ ] C-VAULT-1 -- each service's access to the vault is read by review; no check holds it
- [ ] C-OPTIMISATION-1 -- a setting's measurement is the prose of a review
- [ ] C-BUILD-1 -- in part: that no build instrumented for coverage, fuzzing, mutation or sanitizers is laid into a shipped image is read by review
- [ ] C-BUILD-2 -- until M15.111
- [ ] C-RELEASE-1 -- ci/package-check.sh checks the package the release step makes, in stage 3 and outside the gates' checks; review of each release
- [ ] C-MODULES-3 -- judgement of design; no oracle
- [ ] C-MODULES-4 -- in part: the rule holds the unit writer alone; a second implementation of other shared work is read by review
- [ ] C-MODULES-6 -- in part: the rule holds the hardening; the other shared modules' standards are read by review
- [ ] C-ARCHITECTURE-2 -- judgement of design; no oracle
- [ ] C-ARCHITECTURE-3 -- judgement of design; no oracle
- [ ] C-ARCHITECTURE-4 -- judgement of design; no oracle
- [ ] C-ARCHITECTURE-5 -- until M15.49
- [ ] C-MODULES-7 -- judgement of design; no oracle
- [ ] C-HYGIENE-1 -- in part: unused dependencies alone are held; the rest is named in the round's plan and read by review
- [ ] C-HYGIENE-2 -- judgement of design; no oracle
- [ ] C-CODE-45 -- judgement of design; no oracle
- [ ] C-CRATES-7 -- in part: the direction table holds who may link each harness crate; that the dev-only ones stay under [dev-dependencies] is held for the two test kits, the rest by review
- [ ] C-CRATES-8 -- no check on this base refuses a src/bin/ or a crate README (the enforcement paragraph names one that is not found); main by its tree is M3.85
- [ ] C-RUSTDOC-1 -- in part: the README half has no check (the enforcement names one not found); the SPDX line is C-LICENCE-2's
- [ ] C-RUSTDOC-3 -- until M0.224
- [ ] C-DATA-2 -- until M0.224
- [ ] C-REFUSALS-2 -- in part: until M22.74 for the Wayland scanner; until M0.2 for every other reader
- [ ] C-HELPERS-3 -- in part: the rule holds hexadecimal and the mount table; other helpers written twice are review's
- [ ] C-TESTCODE-7 -- in part: the coverage stage's deep build directory (legacy check_sockets_out_of_reach) holds the socket half; the GIO trash directories by review
- [ ] C-TESTCODE-8 -- in part: whether a QEMU test makes its directory another way is beyond a reading of the source
- [ ] C-TESTCODE-9 -- in part: that no code but Mode::asked reads ATOMOS_BLESS is held by review
- [ ] C-TESTCODE-10 -- judgement of a test's design; no oracle
- [ ] C-TESTCODE-11 -- which fixture is generated is beyond a reading of the tree
- [ ] C-TESTCODE-12 -- in part: which test needs something outside the machine is beyond a reading of the source
- [ ] C-TESTCODE-13 -- the gate's own namespace fails a test that reaches past the machine; the target's form is review's
- [ ] C-WAITS-3 -- in part: a path handed to a function and started there, and a Bound's use, are beyond the reading
- [ ] C-TESTCODE-16 -- in part: that a server is started by listening::started is review's
- [ ] C-LISTING-1 -- in part: whether the order of a listing reaches a result, and whether every such decision has its property test, is beyond a reading of the source; the prop_shuffle tests are listed in notes.md
- [ ] C-LOCKS-1 -- in part: what a test asserts after a close is review's
- [ ] C-TESTCODE-17 -- in part: whether a test's reading of /proc finds a process by what it carries is beyond a reading of the source
- [ ] C-WAITS-4 -- in part: what a test depends on is beyond a reading of the source; the flakes stage varies it, review holds the rest
- [ ] C-BUDGET-1 -- whether a bound in a test is a budget is beyond a reading of the source
- [ ] C-BUDGET-2 -- judgement of a test's design; no oracle
- [ ] C-TESTCODE-18 -- until M0.224
- [ ] C-REPLACEMENT-3 -- in part: the graph holds tempfile out of shipped programs (REQ-DEP-11); that a program's directory is TemporaryDirectory is review's
- [ ] C-ADOPTED-2 -- in part: held to every rule by every check of this document; the markers' form waits for check_attribution (M3.88)
- [ ] C-REFUSALS-3 -- in part: the Wayland scanner's reader is the first; every other such reader until M22.74 and M0.2
- [ ] C-ADOPTED-3 -- held by every check of this document and by review (decision 0279 section 7)
- [ ] C-ADOPTED-4 -- judgement of design; no oracle
- [ ] C-ADOPTED-5 -- judgement of design; no oracle
- [ ] C-ADOPTED-6 -- until M3.88
- [ ] C-ADOPTED-7 -- until 06-waylandspec (wlcs) and 01-wlbackend (libwayland's tests); no roadmap row named
- [ ] C-ADOPTED-8 -- until M3.88
- [ ] C-PANIC-2 -- in part: whether a failure is a programming error is judgement; C-FORM-5 holds only an unreachable! without its message
- [ ] C-ERROR-10 -- the prose of a review: what a message must name is beyond a reading of the source
- [ ] C-ERROR-11 -- validation tests assert the rendered place where they exist; that every layer keeps it is review's
- [ ] C-ERROR-12 -- judgement of design; no oracle
- [ ] C-ERROR-15 -- a remedy's sense is judgement: the catalogue's entries hold what to do for warnings and refused findings, and other errors are read in review until they have identifiers
- [ ] C-ERROR-13 -- whether a message quotes surrounding text is beyond a reading of the source
- [ ] C-ERROR-16 -- the book names no check: each such program's own tests run it against a peer's faults, and name no rule yet
- [ ] C-ERROR-14 -- whether a message depends on the profile is beyond a reading of the source
- [ ] C-SILENCE-1 -- the contract stage fails a skip under --strict; the rest is the habit of review
- [ ] C-SILENCE-2 -- a construction (atomos_config::decisions, the one function both commands print from); a derivation made elsewhere is beyond a reading
- [ ] C-SILENCE-3 -- in part: accounts and groups are held by atomos_engine::derived; files until M15.67; the rest by review
- [ ] C-COMPOSITION-2 -- until M15.67, the composition record's checks
- [ ] C-COMPOSITION-3 -- until M15.67, the composition record's checks
- [ ] C-COMPOSITION-4 -- until M15.67, the composition record's checks
- [ ] C-COMPOSITION-5 -- until M15.67, the composition record's checks
- [ ] C-COMPOSITION-6 -- until M15.67, the composition record's checks
- [ ] C-WARNINGS-4 -- the four kinds are atomos-catalogue's enumeration; the test holds their labels, the absence of a tier is the type's
- [ ] C-WARNINGS-5 -- in part: that each new finding is raised held is review's
- [ ] C-REGISTER-1 -- each register is built so by its own block (05-keykinds, 01-tpmnv); that an enum or table is the register, its page generated and its property test both ways, is a review of the block's design, the warnings' catalogue the model
- [ ] C-OUTPUT-3 -- no test holds that a running step is one line with its activity indicator on it: atomos-output's tests hold the plan's header and the steps' count, not the live line; review of a change to the progress display
- [ ] C-OUTPUT-4 -- in part: that a failed step stops the run is review's
- [ ] C-OUTPUT-5 -- the prose of a review: a step's wording is beyond a reading of the source
- [ ] C-OUTPUT-7 -- in part: ci/deny-shipped.toml holds clap's colour out; no emoji and colour as the only carrier by review
- [ ] C-COMMAND-4 -- a CLI rule without a check binds review through the standard's checklist
- [ ] C-COMMAND-5 -- in part: until M3.85 (every program on atomos-arguments)
- [ ] C-TEST-45 -- the landing is QA's (qa-land.sh), outside the repository's checks
- [ ] C-TEST-46 -- whether a test's oracle is independent of the code is review's (7a rule 16)
- [ ] C-TEST-47 -- which module exposes what is beyond a reading of the source; the effect stage runs the L3 and L4 tests
- [ ] C-ORACLE-1 -- whether a file is in another's grammar, and asked, is beyond a reading of the source
- [ ] C-ORACLE-2 -- the skips' list and the mechanism stage's layout hold it in part; review holds the rest
- [ ] C-ORACLE-3 -- whether an oracle's daemon is started confined is beyond a reading of the source
- [ ] C-ORACLE-4 -- in part: a name held in a constant first, and a walk of the machine's tree, are review's
- [ ] C-INSTALLER-1 -- the installer's acceptance test drives the confirmations; that every binding has one is review's
- [ ] C-TEST-48 -- whether a module's switches are combined pairwise is beyond a reading of the source
- [ ] C-TEST-49 -- until M0.131 (a technique a requirement demands, held by the trace)
- [ ] C-TEST-50 -- the catalogue's completeness is review's
- [ ] C-TEST-51 -- the prose of a review: which scenarios exist is beyond a reading of the source
- [ ] C-TEST-52 -- until M22.348, M22.349, M22.350 and M22.351 (and 01-pdfcorpus, 02-mediacorpus); a reader without its corpus is a debt row
- [ ] C-ACCURACY-2 -- in part: the rule reads one tree; never added back needs the merge base
- [ ] C-TEST-53 -- until M0.118 (the tests that still claim the real world through a user network)
- [ ] C-SIMULATOR-1 -- judgement of design; no oracle
- [ ] C-SIMULATOR-2 -- judgement of design; no oracle
- [ ] C-SIMULATOR-3 -- judgement of design; no oracle
- [ ] C-FUZZ-4 -- C-NAMES-2 holds that a read_* target calls a read; every read named by a target or a row waits for M3.89
- [ ] C-FUZZ-6 -- no check refuses another fuzzing tool
- [ ] C-PARSER-1 -- whether a reader recurses is beyond a reading of the source
- [ ] C-FUZZ-7 -- which crate keeps such state is beyond a reading of the source
- [ ] C-FUZZ-8 -- until 00-gptbound for the partition table and the ESP; until M0.224 for every target (M0.226 the PNG targets)
- [ ] C-SIMULATION-1 -- which logic is distributed is beyond a reading of the source
- [ ] C-FUZZ-9 -- judgement of design; no oracle
- [ ] C-COVERAGE-2 -- judgement of design; no oracle
- [ ] C-MUTATION-1 -- until M0.133 (the mutation thresholds); the router's runs are no gate
- [ ] C-TEST-54 -- in part: the driver's closed buses refuse most ways; a set-user-ID program and a root tool are review's until M0.74
- [ ] C-TEST-55 -- whether a test reaches a bus of the machine's in its own process is review's (M0.103)
- [ ] C-TEST-56 -- until M0.248 (the older stand-ins moved)
- [ ] C-TEST-58 -- judgement of design; no oracle
- [ ] C-TEST-59 -- judgement of design; no oracle
- [ ] C-TEST-61 -- which places are kept is beyond a reading of the source
- [ ] C-TEST-62 -- in part: the contract test holds each module's fault injections; every I/O path is review's until M0.131
- [ ] C-TEST-63 -- in part: C-MODULES-2 holds every module's golden cases; other generated artefacts by review
- [ ] C-TEST-64 -- until M0.137 and M0.142 (the judge of times)
- [ ] C-TEST-65 -- the prose of a review: which artefacts a build makes is beyond a reading of the source
- [ ] C-TEST-66 -- until M0.131 (a requirement in force that no test verifies)
- [ ] C-TEST-67 -- judgement of design; no oracle
- [ ] C-TEST-68 -- judgement of design; no oracle
- [ ] C-MODULES-1 -- in part: the contract test crates/atomos-modules/tests/contract.rs::every_module_has_its_row_and_every_test_a_row_names_is_there holds the rows
- [ ] C-EXPECTATIONS-1 -- whether each expectation has its negative is beyond a reading of the source
- [ ] C-EXPECTATIONS-3 -- the reproducibility stage holds the bytes; that the set is embedded is review's
- [ ] C-EXPECTATIONS-4 -- judgement of design; no oracle
- [ ] C-EXPECTATIONS-5 -- judgement of design; no oracle
- [ ] C-EXPECTATIONS-6 -- whether every disagreement is found is beyond a reading of the source
- [ ] C-TRACE-1 -- in part: the traceability check holds every test's trace and its ids; that its technique and oracle fit the requirement's risk is review's
- [ ] C-RULES-5 -- in part: the registry's contract waits for M0.2
- [ ] C-SPEC-7 -- until M0.129 (the rulebook records each rule's source, status, quality and level)
- [ ] C-SPEC-5 -- the order of writing within a block is beyond a reading of the tree
- [ ] C-TRACE-3 -- in part: the traceability check holds each technique a requirement's row demands; which kinds a requirement needs is its author's and review's
- [ ] C-TRACE-4 -- until M0.131
- [ ] C-TRACE-5 -- which implementation follows an established format is beyond a reading of the source
- [ ] C-TRACE-6 -- until M0.131 for the name; an oracle's independence is review's (rule 16)
- [ ] C-TRACE-7 -- the prose of a review: a class against an instance is judgement
- [ ] C-TRACE-8 -- in part: C-TESTCODE-1 holds a name of three words; the rest by review
- [ ] C-TRACE-9 -- until M0.132 (coverage by level) and M0.133 (the mutation thresholds)
- [ ] C-TRACE-10 -- until M0.131 (the decision-table technique of a critical requirement)
- [ ] C-QUALITY-1 -- until M0.131 (a requirement's quality key and techniques)
- [ ] C-QUALITY-2 -- the prose of a review: a threat model's completeness is judgement
- [ ] C-QUALITY-3 -- the book names no check: each shared type's assertion and concurrent-use test are its crate's, and name no rule yet
- [ ] C-ESCAPES-1 -- which defect escaped is beyond a reading of the tree
- [ ] C-QUARANTINE-3 -- in part: the driver's five repetitions classify; that a cause is mended is review's
- [ ] C-TRACE-11 -- the review itself; no machine holds it
- [ ] C-CONSTRUCTION-1 -- until M0.155 (the conversion); review holds new absence checks
- [ ] C-PEERS-1 -- until M0.487
- [ ] C-DOCS-15 -- judgement of design; no oracle
- [ ] C-DOCS-11 -- in part: that a page shows no value true of one commit only is review's
- [ ] C-DOCS-12 -- in part: the test holds a mention; an example of each parameter is review's
- [ ] C-DOCS-13 -- no check names it
- [ ] C-DOCS-14 -- the prose of a review: what a change should have documented is judgement
- [ ] C-README-1 -- in part: its content and voice are review's
- [ ] C-MANUAL-2 -- in part: that a feature's pages are written when its row is done is review's
- [ ] C-MANUAL-9 -- in part: the Foundations' sections are checked; that every feature explains its principles is review's
- [ ] C-SITE-1 -- in part: the headers' one table is held; the output's files are the build's own check (legacy check_manual)
- [ ] C-SITE-2 -- in part: the docbuild stage builds it dated and without --draft; the rest by the build's tests and review
- [ ] C-SITE-3 -- judgement of design; no oracle
- [ ] C-SITE-5 -- in part: the pictures' making is the pictures module's tests; no mock-up is review's
- [ ] C-SITE-8 -- in part: the build refuses a page against the policy and a request to a third party; no cookie is review's
- [ ] C-SITE-9 -- in part: keyboard operation and motion are review's
- [ ] C-COMMIT-3 -- the prose of a review: a commit's thought is judgement
- [ ] C-COMMIT-4 -- the prose of a review
- [ ] C-COMMIT-5 -- in part: the commit job reads messages; a pull request and the source are review's
- [ ] C-COMMIT-6 -- the commit-msg hook runs stage 1 before a commit exists; no gate judges a landed commit's stage 1 after the fact
- [ ] C-COMMIT-7 -- QA's landing (qa-land.sh) and the mirror, outside the repository's checks
- [ ] C-COMMIT-8 -- QA's process; fold check holds the stack when QA runs it
- [ ] C-HISTORY-1 -- provenance of a file is beyond a reading of the tree
- [ ] C-HISTORY-2 -- judgement of design; no oracle
- [ ] C-OBSOLETE-1 -- a contributor's conduct towards what is on its way out is the prose of a review
- [ ] C-OBSOLETE-3 -- that a commit removes what it makes obsolete with its tests is judgement of a change; no oracle
- [ ] C-OBSOLETE-6 -- a contributor's conduct towards what is on its way out is the prose of a review
- [ ] C-PIPELINE-1 -- a fact of the history since the first commit; only removing the pipeline could break it, and review sees that
- [ ] C-PIPELINE-2 -- the stages are listed by the plan's test; that each runs the table's tool is read in review
- [ ] C-RULES-6 -- the prose of a review: a new function of ci/legacy.sh is read at intake
- [ ] C-PIPELINE-5 -- in part: the order and tiers are tested; what each row holds is held by the ids the row names
- [ ] C-LINTS-3 -- the script's stage_clippy runs the second pass, a stage of the script and no check of the legacy table; until the driver ports the stage (M0.89)
- [ ] C-PIPELINE-6 -- in part: the toolchain snapshot's age and copies are held by the toolchain job; no test of each refusal was confirmed
- [ ] C-TEST-70 -- a test's level is a judgement of what it proves; no oracle
- [ ] C-TEST-72 -- in part: the judge and the groups are tested; the admission by memory and the slowest-first order are the shell's, unheld
- [ ] C-TEST-73 -- the prose of a review
- [ ] C-TEST-74 -- in part: that no acceptance test starts another atomos was not found asserted
- [ ] C-PIPELINE-11 -- in part: that no check is dropped is read in review
- [ ] C-PIPELINE-12 -- which machine runs a command is the pipeline's operation outside the tree; no oracle
- [ ] C-RELEASE-2 -- in part: that the key never reaches a rented machine is the laptop's operation
- [ ] C-RELEASE-3 -- in part: the list's growth is held by C-LISTS-2 on ci/skips-allowed.tsv; main's move and the release notes are the release lane's
- [ ] C-TEST-77 -- ci/affected.py chooses the crates the script's test stages run, machinery of a stage and no check of the legacy table; until the driver ports the test stages (M0.89)
- [ ] C-FUZZ-10 -- in part: the campaigns themselves run outside the tree; a stale job is said by ci/continuous-jobs.tsv
- [ ] C-CONTINUOUS-2 -- until M0.88
- [ ] C-PIPELINE-14 -- judgement of a block's hand-over; no oracle
- [ ] C-PIPELINE-15 -- the prose of a review
- [ ] C-TEST-79 -- in part: row 6 runs every unlisted test in a namespace of its own; that a listed test is mended is the list's debt
- [ ] C-PIPELINE-17 -- how the gates are called is the coordinator's pipeline, outside the tree
- [ ] C-RULES-8 -- each check's own breakers hold its places; no rule reads every check for it
- [ ] C-PIPELINE-21 -- in part: each message's content is its check's; the driver names the job and how to run it again
- [ ] C-LICENCE-3 -- in part: the graph job holds each member to Apache-2.0 or GPL-3.0-or-later; which crate ports GNOME is judgement
- [ ] C-LICENCE-5 -- in part: the graph job holds the licences admitted; whether a crate derives from GNOME is judgement
- [ ] C-LICENCE-8 -- in part: the file's presence is held; its contents, the about dialog and the product name are read in review
- [ ] C-PRIORITY-1 -- judgement of design; no oracle
- [ ] C-PRIORITY-2 -- judgement of design; the bench stage measures builds but judges no trade-off
- [ ] C-CURATION-1 -- in part: every field is claimed or listed; that every combination is tested is review's
- [ ] C-CURATION-2 -- in part: a named block of fixed fields called advanced would pass the walk
- [ ] C-CURATION-3 -- held by review against the rulebook's R1.8 (decision 0279 section 7)
- [ ] C-HOME-1 -- in part: pools have no reference by name to test, and a vault entry is checked for its form only
- [ ] C-HOME-4 -- in part: the fallback read from its one place (the kiosk's locale and keyboard) has no test
- [ ] C-INFRASTRUCTURE-1 -- judgement of design; what the configuration cannot say is held by the schema (C-CURATION)
- [ ] C-INFRASTRUCTURE-3 -- until 05-servicehangs
- [ ] C-INFRASTRUCTURE-2 -- no test of a disabling rule being reported; the firewall schema has only routes today
- [ ] C-DEVIATION-1 -- until M17.43
- [ ] C-DEVIATION-2 -- until M4.143
- [ ] C-DEVIATION-3 -- until M17.43
- [ ] C-HARDENING-4 -- judgement of design; no oracle
- [ ] C-HARDENING-3 -- in part: the rule approximates the property by the names a switch is spelled with
- [ ] C-HARDENING-5 -- in part: the baseline is held to its page; that no mode loosens a set is judged in review
- [ ] C-HARDENING-6 -- the argument's quality is review's; the unit module's exceptions are a closed type
- [ ] C-HARDENING-7 -- in part: plaintext logins (telnet, FTP) are not refused, and TLS below 1.3 is held per place only
- [ ] C-HARDENING-10 -- in part: no test that an exposed service gets the internal CA's certificate by default or that plaintext is redirected
- [ ] C-HARDENING-12 -- until M0.486
- [ ] C-HARDENING-13 -- the claims of what listens where cover socket-started units only
- [ ] C-HARDENING-18 -- in part: upward edges are not checked yet (decision 0152's DM-e)
- [ ] C-HARDENING-19 -- each service's need is judged per service; the grants are positive by the unit module's construction
- [ ] C-HARDENING-20 -- in part: held for images; the release's other artefacts are not asserted
- [ ] C-HARDENING-21 -- in part: the release's list is signed; images an operator builds are signed with the operator's keys
- [ ] C-HARDENING-24 -- until M4.143
- [ ] C-HARDENING-26 -- in part: that PrivateDevices= stays out of the baseline is held only as C-HARDENING-1 holds the table to its page
- [ ] C-DEBIAN-1 -- in part: only /usr/lib/systemd/system is exercised; a package's other files are held by the clobbering check
- [ ] C-DEBIAN-2 -- the base line's recipes are not built yet (roadmap M24); their intake will hold it
- [ ] C-DEBIAN-3 -- in part: that no other code removes a shipped file is unheld; the filters' reasons are a golden file read in review
- [ ] C-DEBIAN-5 -- in part: that the tooling step is the only code taking a package's file out is unheld
- [ ] C-ACCOUNTS-3 -- in part: that every service directory is a StateDirectory= is not asserted
- [ ] C-MINIMAL-1 -- a removal is the owner's decision item by item; no oracle names what was decided
- [ ] C-MINIMAL-2 -- in part: that no other module is removed or rebuilt is unheld
- [ ] C-MINIMAL-6 -- until M24.13
- [ ] C-ORIGIN-3 -- packages come only from the lock list; a vendor installer or download is judged in review
- [ ] C-ORIGIN-2 -- the base line's intake is not built yet (roadmap M24)
- [ ] C-DEBIAN-6 -- in part: named in one place is not held: atomos-scan's matching.rs names trixie again
- [ ] C-DEBIAN-7 -- effective at stage B5 of roadmap M24; no base line is built yet
- [ ] C-DISPLAY-1 -- the prose of a review
- [ ] C-JOURNAL-10 -- a level's sense is judgement; no oracle
- [ ] C-JOURNAL-4 -- the prose of a review
- [ ] C-JOURNAL-5 -- in part: journal:read_whole asks the booted machine; the page's table per program is not held to the programs
- [ ] C-JOURNAL-6 -- until M4.123
- [ ] C-JOURNAL-8 -- in part: matching by identity rather than prose, and audit records outside the limit, are unheld
- [ ] C-METRICS-1 -- in part: no metrics file or text exposition is refused by any check
- [ ] C-METRICS-2 -- the prose of a review
- [ ] C-TAILORING-1 -- judgement of each service's configuration; no oracle
- [ ] C-TAILORING-2 -- in part: the page's section, sources, measurement and date are held; their quality is review's
- [ ] C-CERTIFICATES-1 -- the prose of a review; the keyring's issuing is tested, not that nothing else serves a certificate
- [ ] C-DATABASE-2 -- until M0.69
- [ ] C-DATABASE-3 -- the design review is a person's reading
- [ ] C-LOCK-1 -- in part: the daily raise is the updater's and unheld here
- [ ] C-LOCK-2 -- until M24.9
- [ ] C-LOCK-3 -- in part: that a module never fetches a file itself is unheld
- [ ] C-REPRODUCIBILITY-2 -- judgement; the twin build hands its keys on and compares the rest
- [ ] C-REPRODUCIBILITY-5 -- the prose of a review
- [ ] C-MATERIAL-1 -- in part: not finished until both are on disk is not asserted as such
- [ ] C-MATERIAL-3 -- in part: that a build hands no runtime secret over is unheld
- [ ] C-CACHE-4 -- freshness is the lock list's raise; no test asks a cache's freshness per build
- [ ] C-SIGNATURE-1 -- in part: no switch to skip, and a key that came with the thing refused, are unheld
- [ ] C-LOCK-4 -- in part: no apt in the image is held; no apt in the build is the package module's design
- [ ] C-PERFORMANCE-1 -- judgement; a change's measurement is read in review
- [ ] C-PERFORMANCE-2 -- no test or bench scenario compares writing a disk with dd
- [ ] C-PERFORMANCE-3 -- bounds are proven claim by claim; no oracle holds that nothing grows
- [ ] C-PERFORMANCE-4 -- judgement of design; no oracle
- [ ] C-FORMAT-1 -- the prose of a review
- [ ] C-FORMAT-2 -- from 1.0; decision 0082 suspends it before
- [ ] C-FORMAT-3 -- the prose of a review
- [ ] C-FORMAT-4 -- the prose of a review
- [ ] C-FORMAT-5 -- in part: held format by format; no check covers every format or a JSON version member
- [ ] C-RUNTIME-2 -- in part: the one agent is held by the owner table; every wait bounded is review's
- [ ] C-RUNTIME-3 -- in part: a hand-written executor is held by review
- [ ] C-RUNTIME-4 -- judgement; a measurement is read in review
- [ ] C-RUNTIME-5 -- in part: concurrent builds are not run against each other by a test
- [ ] C-SANDBOX-3 -- in part: an undeclared set-ID bit in /out is dropped, not refused, and a file capability is untested
- [ ] C-SANDBOX-4 -- in part: that no service or container starts in a build is unheld
- [ ] C-SANDBOX-5 -- judgement of each kernel interface used; no oracle
- [ ] C-TARGETS-1 -- the machine type is a decision; no oracle
- [ ] C-TARGETS-2 -- judgement of each target's optimisation
- [ ] C-TARGETS-4 -- review carries it where no type reaches, the records and the manual; MachineName holds the name's half
- [ ] C-TARGETS-5 -- host_name() and as_reference() hand out the text; no compile_fail test holds the rest
- [ ] C-TARGETS-6 -- in part: expected failures are listed per scenario, not per target; no test boots an unconfigured installation
- [ ] C-RESOLUTION-1 -- in part: the scan reads atomos-modules for std::fs, net and env alone, not std::process
- [ ] C-RESOLUTION-3 -- judgement of each unit's start; no oracle
- [ ] C-EXCEPTIONS-1 -- in part: that the owner table's entries are exactly the section's is held entry by entry, not counted against it
- [ ] C-EXCEPTIONS-2 -- in part: C-LISTS-2 refuses a grant the change settles itself on the lists of ci/; other exceptions are read in review
- [ ] C-APPLICABILITY-1 -- judgement; no oracle
- [ ] C-APPLICABILITY-2 -- judgement; no oracle
- [ ] C-QUESTIONS-1 -- judgement; no oracle
- [ ] C-QUESTIONS-2 -- judgement; no oracle
- [ ] C-QUESTIONS-3 -- in part: numbers unique and references resolving are held; the entry's fields are read in review

### `docs/schema/rules.md`

- [ ] S-LANGUAGE-1 -- the book holds it by review: the paragraph is what the other rules hold together, and they are held each
- [ ] S-LANGUAGE-2 -- until M3.179
- [ ] S-LANGUAGE-3 -- the book holds it by the classes and S-SHAPE-2, each held apart, and by review where a block is designed (S-EXTEND-1)
- [ ] S-PRINCIPLE-1 -- the book holds it by the rules that serve it, each held apart, and by review of every block that touches the schema
- [ ] S-PRINCIPLE-2 -- the book holds it by the rules that serve it, each held apart, and by review of every block that touches the schema
- [ ] S-PRINCIPLE-3 -- the book holds it by the rules that serve it, each held apart, and by review of every block that touches the schema
- [ ] S-PRINCIPLE-4 -- the book holds it by the rules that serve it, each held apart, and by review of every block that touches the schema
- [ ] S-PRINCIPLE-5 -- the book holds it by the rules that serve it, each held apart, and by review of every block that touches the schema
- [ ] S-FILE-3 -- until M3.56
- [ ] S-DATA-1 -- the book holds it by review: a word's sense is not a program's to judge; the manual's terminology holds `device vault` as a term
- [ ] S-DATA-2 -- the schema's types hold it by construction, no block having a key for a person or a client device, and `tests/spellings.rs` refuses `client_groups` without naming the rule; people and devices as runtime data until M6.10
- [ ] S-DATA-3 -- the book holds it by review: a word's sense is not a program's to judge; the manual's terminology holds `device vault` as a term
- [ ] S-DATA-4 -- the administrator list's type holds it by construction, a right one of its five words (decision 0096), and no test names it; a person's rights through a role until M6.10
- [ ] S-DATA-5 -- until M9.17
- [ ] S-DATA-6 -- until M9.17
- [ ] S-DATA-7 -- until M9.14
- [ ] S-WORD-1 -- the book holds it by review: a word's sense or a block's design is not a program's to judge
- [ ] S-WORD-2 -- the book holds it by review: a word's sense or a block's design is not a program's to judge
- [ ] S-WORD-4 -- until M3.179
- [ ] S-WORD-5 -- until M3.179
- [ ] S-WORD-8 -- the schema's types hold it by each enumeration's `rename_all`, a construction no test names (cheap: a test over the schema's enumerations that every word is snake_case or its owner's spelling)
- [ ] S-BLOCK-1 -- the book holds it by review: a word's sense or a block's design is not a program's to judge
- [ ] S-BLOCK-2 -- the book holds it by review: a word's sense or a block's design is not a program's to judge
- [ ] S-BLOCK-3 -- the book holds it by review: a word's sense or a block's design is not a program's to judge
- [ ] S-VALUE-2 -- the schema's types hold it by construction, one type and one reader per kind, and no test names it; the port's two types end with M3.177
- [ ] S-SHAPE-1 -- until M3.179
- [ ] S-SHAPE-2 -- until M3.179
- [ ] S-SHAPE-3 -- until M3.179
- [ ] S-SHAPE-4 -- until M3.179
- [ ] S-SHAPE-5 -- until M3.179
- [ ] S-SHAPE-6 -- the schema's types hold it by construction, and no test names it
- [ ] S-SHAPE-7 -- the schema's types hold it by construction, and no test names it
- [ ] S-SHAPE-8 -- the schema's types hold it by construction, and no test names it; the `tls_name: none` part comes with M3.178
- [ ] S-BOOLEAN-1 -- withdrawn into S-BOOLEAN-6, which holds it; its bullet keeps the reason, nothing left to hold
- [ ] S-BOOLEAN-2 -- the book holds it by review: a word's sense or a block's design is not a program's to judge
- [ ] S-BOOLEAN-4 -- the book holds it by review: a word's sense or a block's design is not a program's to judge
- [ ] S-BOOLEAN-5 -- the book holds it by review: a word's sense or a block's design is not a program's to judge
- [ ] S-CLASS-10 -- until M3.56
- [ ] S-CLASS-2 -- the book holds it by review where a recommendation is chosen: what protects best is a judgement
- [ ] S-CLASS-3 -- until M3.56
- [ ] S-CLASS-5 -- until M3.56
- [ ] S-REF-2 -- until M3.179
- [ ] S-REF-4 -- the schema's types hold it by construction, and no test names it
- [ ] S-REACH-4 -- the schema's types hold it by construction, `reachable_from` the one field that opens, and no test names it beyond the removed `ports`
- [ ] S-DERIVE-3 -- the schema's types hold it by construction, holding no loop, condition or override, and no test names it
- [ ] S-ERROR-1 -- until M3.179
- [ ] S-FORM-1 -- until M3.183
- [ ] S-EXTEND-1 -- the book holds it by the checks of every rule above and by review for a word's meaning: a new block's design is a judgement

### `docs/desktop/rules.md`

- [ ] R1.1 -- the book names no check: the owner's direction for the desktop, held by the reviewer against the table of what the page adds
- [ ] R1.2 -- the book names no check: the owner's direction for the desktop, held by the reviewer against the table of what the page adds
- [ ] R1.3 -- the book names no check: the owner's direction for the desktop, held by the reviewer against the table of what the page adds
- [ ] R1.4 -- the book names no check: the owner's direction for the desktop, held by the reviewer against the table of what the page adds
- [ ] R1.5 -- the book names no check: the owner's direction for the desktop, held by the reviewer against the table of what the page adds
- [ ] R1.7 -- the book names no check: the owner's direction for the desktop, held by the reviewer against the table of what the page adds
- [ ] R2.1 -- the book names no check of its own: the workspace's dependencies and the `deprecated` lint are CONTRIBUTING's checks, naming their own ids (cheap: a manifest check that every desktop crate takes gtk4 and libadwaita from the workspace at the feature levels)
- [ ] R2.2 -- the book names no check of its own: the workspace's dependencies and the `deprecated` lint are CONTRIBUTING's checks, naming their own ids (cheap: a manifest check that every desktop crate takes gtk4 and libadwaita from the workspace at the feature levels)
- [ ] R3.1 -- the book names the direction table of ci/legacy.sh and CONTRIBUTING section 5, whose checks name CONTRIBUTING's ids, not this one
- [ ] R3.2 -- the book names no check: a crate's layout is held by review against the table of what the page adds (cheap: a tree check that an app is a model crate and a program crate, a widget one module)
- [ ] R3.3 -- the book names no check: a crate's layout is held by review against the table of what the page adds (cheap: a tree check that an app is a model crate and a program crate, a widget one module)
- [ ] R3.4 -- the book names no check: a crate's layout is held by review against the table of what the page adds (cheap: a tree check that an app is a model crate and a program crate, a widget one module)
- [ ] R3.5 -- the book names no check: a crate's layout is held by review against the table of what the page adds (cheap: a tree check that an app is a model crate and a program crate, a widget one module)
- [ ] R4.1 -- the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review
- [ ] R4.2 -- the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review
- [ ] R4.3 -- the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review
- [ ] R4.4 -- the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review
- [ ] R4.5 -- the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review
- [ ] R4.6 -- the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review
- [ ] R4.7 -- the book names no check: where a decision sits, and that a view binds declaratively, are design judgements of review
- [ ] R5.1 -- the book names no check: held by review (cheap: a tree check refusing Blueprint files and GResource bundles in desktop crates)
- [ ] R5.2 -- the book names no check: held by review (cheap: a tree check refusing Blueprint files and GResource bundles in desktop crates)
- [ ] R5.3 -- the book names no check: held by review (cheap: a tree check refusing Blueprint files and GResource bundles in desktop crates)
- [ ] R5.4 -- the book names no check: held by review (cheap: a tree check refusing Blueprint files and GResource bundles in desktop crates)
- [ ] R5.5 -- the book names no check: held by review (cheap: a tree check refusing Blueprint files and GResource bundles in desktop crates)
- [ ] R5.6 -- no test holds that every template is built: the apps' window tests build them on their way, and coverage shows it, but none fails for a template left out; review of each app's templates
- [ ] R6.1 -- the book names no check: where a GObject type is needed and how a closure holds a widget are judged in review
- [ ] R6.2 -- the book names no check: where a GObject type is needed and how a closure holds a widget are judged in review
- [ ] R6.3 -- held by `#![forbid(unsafe_code)]` and the unsafe stage, whose conformance rule names CONTRIBUTING's ids, not this one (cheap: add it to that rule's verifies)
- [ ] R6.4 -- the book names no check: where a GObject type is needed and how a closure holds a widget are judged in review
- [ ] R7.1 -- the book names no check: whether an app takes the kit's actions and dialog is judged in review
- [ ] R7.2 -- the book names no check: whether an app takes the kit's actions and dialog is judged in review
- [ ] R7.4 -- the book names no check: whether an app takes the kit's actions and dialog is judged in review
- [ ] R8.1 -- the apps' window tests hold the enumeration nicks alone; that the schema id is the app id, its path, its gettext-domain and every key's summary and description is review of each schema
- [ ] R8.2 -- the book names no check: how settings are opened and written is judged in review (cheap: clippy's disallowed methods for `gio::Settings::new` and `delay`)
- [ ] R8.3 -- the book names no check: how settings are opened and written is judged in review (cheap: clippy's disallowed methods for `gio::Settings::new` and `delay`)
- [ ] R9.1 -- the book names no check: an app's domain and its messages' constants are judged in review
- [ ] R9.3 -- the book names no check: an app's domain and its messages' constants are judged in review
- [ ] R9.6 -- the book names no check: an app's domain and its messages' constants are judged in review
- [ ] R10.1 -- the book names no check: a stylesheet's place and Adwaita's classes first are judged in review
- [ ] R10.2 -- the book names no check: a stylesheet's place and Adwaita's classes first are judged in review
- [ ] R10.3 -- no test holds that icons come from Adwaita and the app's two icons alone: four apps have a resource oracle; review of each app's resources
- [ ] R11.2 -- no test holds a custom widget's role, states, focus, activation by Enter and Space and focus ring; review of each custom widget
- [ ] R11.3 -- the book names no check: an announcement where the focus is not is judged in review
- [ ] R11.4 -- the keyboard walk (`child_focus`) is missing in six apps (camera, console, document scanner, greeter, polkit agent, system monitor), the dark and high-contrast pictures in some, and text scaled 1.5 in all but the clocks; review of each app until each has them
- [ ] R11.5 -- the keyboard walk (`child_focus`) is missing in six apps (camera, console, document scanner, greeter, polkit agent, system monitor), the dark and high-contrast pictures in some, and text scaled 1.5 in all but the clocks; review of each app until each has them
- [ ] R11.6 -- the keyboard walk (`child_focus`) is missing in six apps (camera, console, document scanner, greeter, polkit agent, system monitor), the dark and high-contrast pictures in some, and text scaled 1.5 in all but the clocks; review of each app until each has them
- [ ] R12.1 -- the book names no check: where async code runs and what blocks the main thread are design judgements of review
- [ ] R13.1 -- the book names no check: an error's one boundary is a design judgement of review
- [ ] R14.2 -- a statement of decision 0041 as amended by 0150 in force, with no behaviour of its own to test
- [ ] R15.1 -- its test (atomos-calculator-model tests/budget.rs) is written inside `proptest!`, whose functions the registry does not see (cheap: the Verifies on a plain #[test] beside it)
- [ ] R15.5 -- the book names no check of its own: coverage is CONTRIBUTING's stage, naming its own ids
- [ ] R16.1 -- the budgets are measured against GNOME into docs/measurements/, and no gate holds them yet
- [ ] R16.2 -- the budgets are measured against GNOME into docs/measurements/, and no gate holds them yet
- [ ] R16.3 -- the budgets are measured against GNOME into docs/measurements/, and no gate holds them yet
- [ ] R18.1 -- the book names no check: what an app may reach is the confinement's decisions (Q-576 and the like), judged in review
- [ ] R18.3 -- the book names no check: what an app may reach is the confinement's decisions (Q-576 and the like), judged in review
- [ ] R18.4 -- the book names no check: what an app may reach is the confinement's decisions (Q-576 and the like), judged in review
- [ ] R18.5 -- the book names no check: what an app may reach is the confinement's decisions (Q-576 and the like), judged in review
- [ ] R18.7 -- the book names no check: what an app may reach is the confinement's decisions (Q-576 and the like), judged in review
- [ ] R18.8 -- the book names no check: what an app may reach is the confinement's decisions (Q-576 and the like), judged in review
- [ ] R19.1 -- the book names no check: ATTRIBUTION.md's records are judged in review
- [ ] R19.2 -- the book names no check: a porting record's content is judged in review
- [ ] R19.3 -- the book names no check: a porting record's content is judged in review
- [ ] R20.2 -- until M22.31
- [ ] R20.3 -- until M22.31
- [ ] R20.4 -- the book names no check that runs today: what draws how is a design judgement of review until the fluidity harness
- [ ] R20.5 -- the book names no check that runs today: what draws how is a design judgement of review until the fluidity harness
- [ ] R20.9 -- the book names no check that runs today: what draws how is a design judgement of review until the fluidity harness
- [ ] R20.11 -- until M22.103
- [ ] R20.12 -- the book says the checks cannot see it: whether content moves for another reason is review's judgement
- [ ] R21.4 -- an acceptance criterion of the shell, held by review until its acceptance test exists
- [ ] R21.5 -- an acceptance criterion of the shell, held by review until its acceptance test exists
- [ ] R22.1 -- held by `#![forbid(unsafe_code)]` and the unsafe stage, whose conformance rule names CONTRIBUTING's ids, not this one (cheap: add it to that rule's verifies)
- [ ] R22.2 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.3 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it (cheap: clippy's disallowed methods for `std::env::set_var` and `setlocale` in desktop crates)
- [ ] R22.5 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.8 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.10 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.11 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.12 -- until M22.103
- [ ] R22.14 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.15 -- the apps have no system-call list yet (until M22.3); atomos-confinement's `the_list_is_the_trace_of_the_work` holds the probe's list alone
- [ ] R22.17 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.19 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.20 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.21 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.22 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.23 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.24 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.25 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.26 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.27 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.28 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.30 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.31 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.38 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.39 -- no test holds the compositor's 20 s watchdog (atomos-power's unit test cites the id for its own 120 s), so review holds it
- [ ] R22.40 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.41 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.42 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.43 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.44 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.45 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.46 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.48 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.49 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.50 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.51 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.53 -- until M22.31
- [ ] R22.54 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.55 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.56 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.57 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.58 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.59 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R22.60 -- a quality rule of desktop-quality section 15 that no test names yet: review holds it
- [ ] R23.3 -- the kit's check for it runs in no #[test], or none exists: review holds it at the interaction review (R23.14)
- [ ] R23.8 -- the kit's check for it runs in no #[test], or none exists: review holds it at the interaction review (R23.14)
- [ ] R23.9 -- no test holds the fixed key meanings (Ctrl+N, T, F, L, F9, Alt+Return, F11, zoom, F10) and the actions' uniform names; review of each app's shortcuts
- [ ] R23.10 -- the kit's check for it runs in no #[test], or none exists: review holds it at the interaction review (R23.14)
- [ ] R23.13 -- the kit's check for it runs in no #[test], or none exists: review holds it at the interaction review (R23.14)
- [ ] R23.14 -- the interaction review is a review by its own words: a person's judgement of a port's interaction

### `docs/api/standard.md`

- [ ] API-001 -- until M0.35
- [ ] API-002 -- the book names review alone: a word's sense or a model's fitness is not a program's to judge
- [ ] API-003 -- the book names review alone: a word's sense or a model's fitness is not a program's to judge
- [ ] API-010 -- until M0.35
- [ ] API-011 -- until M0.35
- [ ] API-012 -- until M0.35
- [ ] API-013 -- until M0.35
- [ ] API-014 -- until M0.35
- [ ] API-015 -- until M0.35
- [ ] API-016 -- until M0.35
- [ ] API-017 -- until M0.35
- [ ] API-018 -- until M0.35
- [ ] API-019 -- until M0.35
- [ ] API-020 -- until M0.35
- [ ] API-021 -- until M0.35
- [ ] API-022 -- until M0.35
- [ ] API-023 -- until M0.35
- [ ] API-100 -- until M0.35
- [ ] API-101 -- until M0.35
- [ ] API-102 -- until M0.35
- [ ] API-103 -- until M0.35
- [ ] API-104 -- until M0.35
- [ ] API-105 -- until M0.35
- [ ] API-106 -- until M0.35
- [ ] API-107 -- until M0.35
- [ ] API-108 -- until M0.35
- [ ] API-109 -- until M0.35
- [ ] API-130 -- until M0.35
- [ ] API-131 -- until M0.35
- [ ] API-132 -- until M0.35
- [ ] API-133 -- until M0.35
- [ ] API-134 -- until M0.35
- [ ] API-135 -- until M0.35
- [ ] API-136 -- until M0.35
- [ ] API-137 -- until M0.35
- [ ] API-138 -- until M0.35
- [ ] API-139 -- until M0.35
- [ ] API-140 -- the book names review alone: a word's sense or a model's fitness is not a program's to judge
- [ ] API-141 -- until M0.35
- [ ] API-142 -- until M0.35
- [ ] API-143 -- until M0.35
- [ ] API-144 -- until M0.35
- [ ] API-200 -- until M0.35
- [ ] API-201 -- until M0.35
- [ ] API-202 -- until M0.35
- [ ] API-203 -- until M0.35
- [ ] API-204 -- until M0.35
- [ ] API-205 -- the book names review alone: a word's sense or a model's fitness is not a program's to judge
- [ ] API-206 -- until M0.35
- [ ] API-207 -- the book names review alone: a word's sense or a model's fitness is not a program's to judge
- [ ] API-208 -- until M0.35
- [ ] API-209 -- until M0.35
- [ ] API-210 -- until M0.35
- [ ] API-211 -- until M0.35
- [ ] API-220 -- until M0.35
- [ ] API-221 -- until M0.35
- [ ] API-222 -- until M0.35
- [ ] API-300 -- until M0.35
- [ ] API-301 -- until M0.35
- [ ] API-302 -- until M0.35
- [ ] API-303 -- until M0.35
- [ ] API-304 -- until M0.35
- [ ] API-305 -- until M0.35
- [ ] API-306 -- until M0.35
- [ ] API-307 -- until M0.35
- [ ] API-308 -- until M0.35
- [ ] API-309 -- until M0.35
- [ ] API-400 -- until M0.35
- [ ] API-401 -- until M0.35
- [ ] API-402 -- until M0.35
- [ ] API-403 -- until M0.35
- [ ] API-404 -- until M0.35
- [ ] API-405 -- until M0.35
- [ ] API-406 -- until M0.35
- [ ] API-407 -- until M0.35
- [ ] API-408 -- until M0.35
- [ ] API-409 -- until M0.35
- [ ] API-410 -- until M0.35
- [ ] API-500 -- until M0.35
- [ ] API-501 -- until M0.35
- [ ] API-502 -- until M0.35
- [ ] API-503 -- until M0.35
- [ ] API-504 -- until M0.35
- [ ] API-505 -- until M0.35
- [ ] API-506 -- until M0.35
- [ ] API-507 -- until M0.35
- [ ] API-508 -- until M0.35
- [ ] API-600 -- until M0.35
- [ ] API-601 -- until M0.35
- [ ] API-602 -- until M0.35
- [ ] API-603 -- until M0.35
- [ ] API-604 -- until M0.35
- [ ] API-610 -- until M0.35
- [ ] API-611 -- until M0.35
- [ ] API-612 -- until M0.35
- [ ] API-613 -- until M0.35
- [ ] API-614 -- until M0.35
- [ ] API-615 -- until M0.35
- [ ] API-700 -- until M0.35
- [ ] API-701 -- until M0.35
- [ ] API-702 -- until M0.35
- [ ] API-703 -- until M0.35
- [ ] API-704 -- until M0.35
- [ ] API-705 -- until M0.35
- [ ] API-706 -- until M0.35
- [ ] API-707 -- until M0.35
- [ ] API-708 -- until M0.35
- [ ] API-709 -- until M0.35
- [ ] API-800 -- until M0.35
- [ ] API-801 -- until M0.35
- [ ] API-802 -- until M0.35
- [ ] API-803 -- until M0.35
- [ ] API-804 -- the book names review alone: a word's sense or a model's fitness is not a program's to judge
- [ ] API-805 -- until M0.35
- [ ] API-806 -- until M0.35
- [ ] API-807 -- until M0.35
- [ ] API-808 -- until M0.35
- [ ] API-820 -- until M0.35
- [ ] API-821 -- until M0.35
- [ ] API-822 -- until M0.35
- [ ] API-823 -- until M0.35
- [ ] API-824 -- until M0.35
- [ ] API-825 -- until M0.35
- [ ] API-827 -- until M0.35
- [ ] API-828 -- until M0.35
- [ ] API-829 -- until M0.35
- [ ] API-826 -- until M0.35
- [ ] API-900 -- until M0.35
- [ ] API-901 -- until M0.35
- [ ] API-902 -- until M0.35
- [ ] API-903 -- until M0.35
- [ ] API-904 -- until M0.35
- [ ] API-905 -- until M6.19
- [ ] API-906 -- until M0.35
- [ ] API-1000 -- until M0.35
- [ ] API-1001 -- until M0.35
- [ ] API-1002 -- until M0.35
- [ ] API-1003 -- until M0.35
- [ ] API-1004 -- until M0.35
- [ ] API-1005 -- until M0.35
- [ ] API-1006 -- until M0.35
- [ ] API-1007 -- until M0.35
- [ ] API-1010 -- until M0.35
- [ ] API-1011 -- until M0.35
- [ ] API-1012 -- until M0.35
- [ ] API-1013 -- until M0.35
- [ ] API-1014 -- until M6.19
- [ ] API-1100 -- until M9.17
- [ ] API-1101 -- until M0.35
- [ ] API-1102 -- until M9.17
- [ ] API-1103 -- until M9.17
- [ ] API-1104 -- until M0.35
- [ ] API-1105 -- until M0.35
- [ ] API-1106 -- until M0.35
- [ ] API-1107 -- until M0.35
- [ ] API-1108 -- until M0.35
- [ ] API-1109 -- until M0.35
- [ ] API-1110 -- until M0.35
- [ ] API-1111 -- until M9.17
- [ ] API-1112 -- until M0.35
- [ ] API-1113 -- until M0.35
- [ ] API-1114 -- until M0.35
- [ ] API-1115 -- until M0.35
- [ ] API-1116 -- until M0.35
- [ ] API-1117 -- until M0.35
- [ ] API-1200 -- until M0.35
- [ ] API-1201 -- until M0.35
- [ ] API-1202 -- until M0.35
- [ ] API-1300 -- until M0.35
- [ ] API-1301 -- until M0.35
- [ ] API-1302 -- until M0.35
- [ ] API-1303 -- until M0.35

### `docs/cli/standard.md`

- [ ] CLI-005 -- the book names review: whether two effects differ is a design judgement of the grammar
- [ ] CLI-011 -- until M6.19
- [ ] CLI-012 -- until M3.45
- [ ] CLI-013 -- the book names a run test with the first `create`, and no verb `create` exists yet
- [ ] CLI-015 -- the book names review: one code and one catalogue behind two reports is a design judgement (cheap: a test that `validate` and `scan` say one finding with the same identifier)
- [ ] CLI-023 -- the book names review; the common table's `--machine` part is the tree test's CLI-035 (cheap: a tree check that no positional or flag value is a machine's path)
- [ ] CLI-024 -- the book names review, and the objects' part is the tree test's CLI-020 (cheap: a tree check that every path flag is named for its kind)
- [ ] CLI-025 -- the book names review, and the run test of 15-clisecrets for the recovery key's file, not built (cheap: a tree check of `--<noun>`, `--<noun>-file` and `-o/--output` path flags)
- [ ] CLI-026 -- the book names the run test of 15-clisecrets, not built (cheap: a tree check that at most one path flag of a command takes `-`)
- [ ] CLI-027 -- the book names review, and a run of 26-clicontract for `--right` and `--disk`, not built
- [ ] CLI-028 -- the book names review: a word entering the vocabulary (CLI-004) (cheap: a tree check refusing a long name that begins with `no-`, `not-`, `disable-`, `enable-` or `is-`)
- [ ] CLI-029 -- the book names review: a word entering the vocabulary (CLI-004) (cheap: a tree check refusing a long name that ends in a unit)
- [ ] CLI-033 -- the book names review: where a command keeps what it keeps is read in its code, not in the grammar
- [ ] CLI-040 -- until M3.19
- [ ] CLI-041 -- until M3.19
- [ ] CLI-042 -- binds from 1.0 alone (decision 0082): before it no schema of `--json` is kept compatible, so nothing is held yet
- [ ] CLI-043 -- until M3.45
- [ ] CLI-044 -- the book names the run test of 15-clisecrets, not built
- [ ] CLI-050 -- until M3.42
- [ ] CLI-051 -- until M3.42
- [ ] CLI-052 -- withdrawn in the book, its row keeps the reason: nothing left to hold
- [ ] CLI-055 -- held by atomos-cli's `tests/says.rs`, which names no id yet: the lead wires it there
- [ ] CLI-056 -- until M3.45
- [ ] CLI-072 -- the book names review: a default worked out at run time is said in prose the grammar cannot judge (cheap: a tree check that every constant default is declared in the model)
- [ ] CLI-073 -- until M3.46
- [ ] CLI-074 -- the book names review and the contract stage's language check: British English is a reader's judgement
- [ ] CLI-075 -- until M3.220
- [ ] CLI-076 -- until M3.45
- [ ] CLI-080 -- withdrawn in the book, its row keeps the reason: nothing left to hold
- [ ] CLI-081 -- withdrawn in the book, its row keeps the reason: nothing left to hold
- [ ] CLI-090 -- the book names review: whether a noun is the configuration's block or the API's kind is a judgement of sense (cheap: a tree check that every flag setting a YAML field is the field's name kebab-cased)
- [ ] CLI-091 -- the book names review: an error's form is held by CONTRIBUTING's section 6, not by the grammar
- [ ] CLI-092 -- until M9.14

### `docs/database/design.md`

- [ ] DDS-002 -- until M0.70
- [ ] DDS-003 -- until M5.29
- [ ] DDS-004 -- until M5.29
- [ ] DDS-005 -- until M5.29
- [ ] DDS-001 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-010 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-011 -- until M0.70
- [ ] DDS-012 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-013 -- until M0.70
- [ ] DDS-014 -- until M0.70
- [ ] DDS-015 -- until M5.29
- [ ] DDS-016 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-017 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-100 -- until M0.70
- [ ] DDS-101 -- until M0.70
- [ ] DDS-102 -- until M0.70
- [ ] DDS-103 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-104 -- until M0.70
- [ ] DDS-200 -- until M0.69
- [ ] DDS-201 -- until M0.69
- [ ] DDS-202 -- until M0.69
- [ ] DDS-203 -- until M0.69
- [ ] DDS-204 -- until M0.69
- [ ] DDS-205 -- until M0.69
- [ ] DDS-206 -- until M0.69
- [ ] DDS-207 -- until M0.69
- [ ] DDS-300 -- until M0.69
- [ ] DDS-301 -- until M0.69
- [ ] DDS-302 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-310 -- until M0.69
- [ ] DDS-311 -- until M0.69
- [ ] DDS-312 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-313 -- until M5.29
- [ ] DDS-314 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-315 -- until M0.69
- [ ] DDS-316 -- until M0.70
- [ ] DDS-317 -- until M0.71
- [ ] DDS-318 -- until M0.70
- [ ] DDS-319 -- until M0.69
- [ ] DDS-320 -- until M0.69
- [ ] DDS-321 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-322 -- until M0.69
- [ ] DDS-323 -- until M0.70
- [ ] DDS-324 -- until M0.69
- [ ] DDS-325 -- until M0.69
- [ ] DDS-326 -- until M0.70
- [ ] DDS-400 -- until M0.70
- [ ] DDS-401 -- until M0.70
- [ ] DDS-402 -- until M0.70
- [ ] DDS-403 -- until M0.70
- [ ] DDS-404 -- until M0.70
- [ ] DDS-405 -- until M0.70
- [ ] DDS-406 -- until M0.70
- [ ] DDS-407 -- until M0.70
- [ ] DDS-408 -- until M0.70
- [ ] DDS-409 -- until M0.70
- [ ] DDS-410 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-500 -- until M0.70
- [ ] DDS-501 -- until M0.71
- [ ] DDS-502 -- until M0.70
- [ ] DDS-503 -- until M0.71
- [ ] DDS-504 -- until M0.71
- [ ] DDS-505 -- until M0.71
- [ ] DDS-506 -- until M0.71
- [ ] DDS-507 -- until M0.70
- [ ] DDS-508 -- until M0.70
- [ ] DDS-509 -- until M5.29
- [ ] DDS-510 -- until M0.71
- [ ] DDS-511 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-600 -- until M0.70
- [ ] DDS-601 -- until M5.29
- [ ] DDS-602 -- until M5.29
- [ ] DDS-603 -- until M5.29
- [ ] DDS-604 -- until M5.29
- [ ] DDS-610 -- until M0.70
- [ ] DDS-611 -- until M0.71
- [ ] DDS-612 -- until M0.70
- [ ] DDS-613 -- until M0.69
- [ ] DDS-614 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-620 -- withdrawn in the book, its row keeps the reason: nothing left to hold
- [ ] DDS-621 -- until M0.70
- [ ] DDS-700 -- until M0.70
- [ ] DDS-701 -- until M0.70
- [ ] DDS-702 -- until M0.70
- [ ] DDS-703 -- until M0.70
- [ ] DDS-704 -- until M5.29
- [ ] DDS-705 -- until M0.69
- [ ] DDS-706 -- until M0.71
- [ ] DDS-707 -- until M0.70
- [ ] DDS-800 -- until M0.70
- [ ] DDS-801 -- until M5.29
- [ ] DDS-802 -- until M0.70
- [ ] DDS-803 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-804 -- until M0.70
- [ ] DDS-805 -- until M0.70
- [ ] DDS-806 -- until M5.29
- [ ] DDS-900 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-901 -- until M0.70
- [ ] DDS-902 -- until M5.29
- [ ] DDS-903 -- until M5.29
- [ ] DDS-904 -- until M0.70
- [ ] DDS-905 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-906 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-1000 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DDS-1001 -- until M5.29
- [ ] DDS-1002 -- until M0.70
- [ ] DDS-1100 -- until M0.69
- [ ] DDS-1101 -- until M0.69
- [ ] DDS-1102 -- until M0.69
- [ ] DDS-1103 -- until M0.69
- [ ] DDS-1104 -- until M0.69
- [ ] DDS-1105 -- until M0.69
- [ ] DDS-1106 -- until M0.69
- [ ] DDS-1107 -- until M5.29
- [ ] DDS-1200 -- until M0.70
- [ ] DDS-1201 -- until M0.71
- [ ] DDS-1202 -- until M0.71
- [ ] DDS-1203 -- until M5.29

### `docs/database/access.md`

- [ ] DAS-001 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DAS-002 -- until M0.70
- [ ] DAS-003 -- until M5.29
- [ ] DAS-004 -- until M5.29
- [ ] DAS-010 -- until M0.70
- [ ] DAS-011 -- until M5.29
- [ ] DAS-012 -- until M0.70
- [ ] DAS-013 -- until M5.29
- [ ] DAS-014 -- until M5.29
- [ ] DAS-100 -- until M0.70
- [ ] DAS-101 -- until M0.70
- [ ] DAS-102 -- until M0.70
- [ ] DAS-103 -- until M0.69
- [ ] DAS-104 -- until M0.70
- [ ] DAS-105 -- until M0.70
- [ ] DAS-106 -- until M0.70
- [ ] DAS-107 -- until M5.29
- [ ] DAS-108 -- until M0.70
- [ ] DAS-200 -- until M5.29
- [ ] DAS-201 -- until M5.29
- [ ] DAS-202 -- until M5.29
- [ ] DAS-203 -- until M5.29
- [ ] DAS-204 -- until M5.29
- [ ] DAS-205 -- until M5.29
- [ ] DAS-207 -- until M5.29
- [ ] DAS-1400 -- until M5.29
- [ ] DAS-1402 -- until M5.29
- [ ] DAS-1403 -- until M5.29
- [ ] DAS-1404 -- until M5.29
- [ ] DAS-1405 -- until M5.29
- [ ] DAS-1406 -- until M5.29
- [ ] DAS-1500 -- until M5.29
- [ ] DAS-1501 -- until M5.29
- [ ] DAS-1502 -- until M5.29
- [ ] DAS-1503 -- until M5.29
- [ ] DAS-1504 -- until M5.29
- [ ] DAS-1505 -- until M5.29
- [ ] DAS-300 -- until M5.29
- [ ] DAS-301 -- until M5.29
- [ ] DAS-302 -- until M5.29
- [ ] DAS-303 -- until M5.29
- [ ] DAS-304 -- until M5.29
- [ ] DAS-305 -- until M5.29
- [ ] DAS-306 -- until M5.29
- [ ] DAS-307 -- until M5.29
- [ ] DAS-400 -- until M5.29
- [ ] DAS-401 -- until M5.29
- [ ] DAS-402 -- until M5.29
- [ ] DAS-403 -- until M5.29
- [ ] DAS-404 -- until M5.29
- [ ] DAS-500 -- until M5.29
- [ ] DAS-501 -- until M5.29
- [ ] DAS-502 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DAS-503 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DAS-504 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DAS-505 -- until M5.29
- [ ] DAS-506 -- until M5.29
- [ ] DAS-507 -- until M5.29
- [ ] DAS-600 -- until M5.29
- [ ] DAS-601 -- until M0.71
- [ ] DAS-602 -- until M0.69
- [ ] DAS-603 -- until M0.69
- [ ] DAS-604 -- until M0.71
- [ ] DAS-605 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DAS-606 -- until M5.29
- [ ] DAS-607 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DAS-700 -- until M5.29
- [ ] DAS-701 -- until M5.29
- [ ] DAS-702 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DAS-800 -- until M5.29
- [ ] DAS-801 -- until M5.29
- [ ] DAS-802 -- until M5.29
- [ ] DAS-900 -- until M0.69
- [ ] DAS-901 -- until M5.29
- [ ] DAS-902 -- until M0.69
- [ ] DAS-903 -- until M0.69
- [ ] DAS-904 -- until M5.29
- [ ] DAS-905 -- until M5.29
- [ ] DAS-906 -- until M0.70
- [ ] DAS-907 -- until M0.70
- [ ] DAS-1000 -- until M5.29
- [ ] DAS-1001 -- until M5.29
- [ ] DAS-1002 -- until M5.29
- [ ] DAS-1010 -- until M5.29
- [ ] DAS-1011 -- until M5.29
- [ ] DAS-1020 -- until M5.29
- [ ] DAS-1021 -- until M5.29
- [ ] DAS-1100 -- the book names review alone: the per-service design review judges it, no program can
- [ ] DAS-1101 -- until M5.29
- [ ] DAS-1102 -- until M5.29
- [ ] DAS-1103 -- until M5.29
- [ ] DAS-1104 -- until M5.29
- [ ] DAS-1200 -- until M5.29
- [ ] DAS-1201 -- until M5.29
- [ ] DAS-1202 -- until M5.29
- [ ] DAS-1203 -- until M5.29
- [ ] DAS-1204 -- until M5.29
- [ ] DAS-1300 -- until M5.29
- [ ] DAS-1301 -- until M5.29
- [ ] DAS-1302 -- until M5.29
- [ ] DAS-1303 -- until M5.29
