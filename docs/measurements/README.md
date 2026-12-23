# Measurements

Numbers that were measured rather than assumed, with enough detail that a third
party can reproduce them (CONTRIBUTING.md §13).

A measurement document is not a benchmark blog post. It records what was run, on
what, and what came out, so that the decision built on it can be re-examined
when the hardware, the input, or the tool changes.

## What every document states

| Item | Why |
| --- | --- |
| The question | What decision hangs on this number |
| The input | Exactly what was measured against, and how it was produced |
| The hardware | CPU, core count, memory, storage, kernel |
| The command lines | Verbatim, including every flag and environment variable |
| The raw numbers | Not only the summary — the runs, including the outliers |
| The conclusion | What follows, stated so it can be checked later |

A measurement that cannot be reproduced is an anecdote. If the input cannot be
committed because of its size, say precisely how to regenerate it.

## Index

| Document | Question |
| --- | --- |
| [0001](0001-squashfs-backhand-vs-mksquashfs.md) | Can `backhand` replace `mksquashfs` for writing the root filesystem image? |
| [0002](0002-serde-saphyr-acceptance.md) | Does `serde-saphyr` read the schema 2 design, typed, with source locations? |
| [0003](0003-unprivileged-boot-harness.md) | Can the test harness run unprivileged, and does an image built by our own encoders boot? |
| [0004](0004-squashfs-writer-against-mksquashfs.md) | Is our squashfs writer as fast as `mksquashfs`, and does it reproduce a real tree exactly? |
| [0005](0005-block-size.md) | What does the 128 KiB squashfs block size cost? |
| [0006](0006-the-package-step.md) | How long does installing packages take, and what does the sandbox boundary cost on top? |
| [0007](0007-the-initramfs-compressor.md) | What does compressing an initramfs that holds an already compressed squashfs buy? |
| [0008](0008-the-vault-derivation-cost.md) | What does the vault's key derivation cost on the machines it runs on? |
| [0009](0009-the-package-cache.md) | What is a package cache shared by every build worth, and does it change the image? |
| [0010](0010-the-manifest-by-digest.md) | Where does a warm build's base image time go, and what may be kept of it? |
| [0011](0011-the-kept-base-tree.md) | What does keeping the folded base image save, and is the image the same? |
| [0012](0012-what-is-compiled.md) | What do x86-64-v3, fat LTO and a size-optimised init buy? |
| [0013](0013-packing-the-image.md) | Where does a warm build go, and what does keeping compressed blocks save? |
| [0014](0014-reading-a-layer.md) | What does reading a layer straight from the decoder, and folding by moving, save? |
| [0015](0015-a-zstd-context-per-block.md) | Does reusing a zstd context across blocks make an image faster? |
| [0016](0016-the-esp-as-pieces.md) | What does writing a `vm` disk cost once the ESP is handed on as pieces? |
| [0017](0017-where-a-builds-memory-goes.md) | Where does a build's memory go, and how much of it is the allocator? |
| [0018](0018-a-walk-per-write.md) | What did syncing every cache entry and walking the store after it cost? |
| [0019](0019-the-audit-on-every-core.md) | What does looking through the finished tree for private keys cost? |
| [0020](0020-the-tree-on-every-core.md) | What does the sandbox's boundary cost on a finished image's tree, path by path and on every core? |
| [0021](0021-the-tree-through-a-pipe.md) | What does handing the tree back through a named pipe instead of a file cost? |
| [0022](0022-what-changes-the-image.md) | Which of the things a build does not choose reach the image anyway? |
| [0023](0023-the-copies-last.md) | What does a build cost after a copied file is edited, and once the copies run last? |
| [0024](0024-the-name-and-the-zone-late.md) | What do the name, the timezone and an SSH key cost to edit, and the first two once they come late? |
| [0025](0025-the-allocator-three-ways.md) | Do jemalloc and mimalloc give back what a build freed, and at what cost in time? |
| [0026](0026-the-order-worked-out.md) | What does an edit cost once the order is worked out from what steps read and write? |
| [0027](0027-where-a-package-step-goes.md) | Where does installing packages go — download, unpack, configure — and what would a dpkg patch or our own fetching buy? |
| [0028](0028-writing-an-image.md) | How fast does `write-image` (since [decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md) `atomos installer write`) put an image into a file, against `dd`, and how does it zero a device's holes? |
| [0029](0029-one-index-check-per-build.md) | What does refreshing apt's lists once per build, rather than at every package step, save? |
| [0030](0030-the-tree-kept-from-run-to-run.md) | What does keeping the tree from one package step to the next, and reading back only the overlay's upper layer, save? |
| [0031](0031-the-template-engine.md) | What does atomos's own template engine cost against MiniJinja, which it came from? |
| [0032](0032-paying-for-work-inside-values.md) | What does paying fuel for the work inside values cost a template, and what did that work cost unpaid? |
| [0033](0033-placing-many-values.md) | What does a configuration that prints many values cost to render, at the bound of 100,000 and before it? |
| [0034](0034-printing-as-python.md) | What does printing a list or a table as Jinja2 does — Python's quotes, escapes and floats — cost the engine? |
| [0035](0035-the-build-directory.md) | What filled the build directory, what may go, and what does a test build's debug information cost? |
| [0036](0036-the-journal.md) | What do forwarding to a syslog daemon that is not there, and compressing, cost journald? |
| [0037](0037-ssh.md) | What does cutting `sshd` to post-quantum key exchange, AES-GCM and no compression cost a login and a transfer, and what does a scanner say? |
| [0038](0038-time.md) | What does chrony expose on a machine, and what does closing its command port change? |
| [0039](0039-dnsmasq.md) | How much of a network's names does dnsmasq's cache keep, and does it pass on an answer naming a private address? |
| [0040](0040-networkmanager.md) | Who may make NetworkManager do anything, before and after the cut? |
| [0041](0041-kernel.md) | What did the kernel's settings leave open on a machine, and what does closing it cost a boot? |
| [0042](0042-kiosk.md) | What does a kiosk's browser put in front of a passer-by, let them past, and send to Google on its own, before and after the cut? |
| [0043](0043-firewall.md) | What does a machine whose ruleset fails to load do on its networks, before and after they wait for it, and what does forwarding cost a router? |
| [0044](0044-dyndns.md) | How much does `atomos-dyndns` hold, what does it cost at rest, and how long after the kernel announces a new address is the record kept? |
| [0045](0045-the-flowtable-on-veth.md) | What does the flowtable fast path save a router whose forward chain has atomos's shape? |
| [0046](0046-debians-libzstd.md) | What does compressing with Debian's libzstd cost, against the one compiled for x86-64-v3? |
| [0047](0047-the-allocator-again.md) | Does Debian's jemalloc still give back what a build frees, and how does glibc's allocator compare today? |
| [0048](0048-openssls-argon2id.md) | Is the vault's key the same through OpenSSL's Argon2id, and what does a derivation at the shipped cost take? |
| [0049](0049-the-tar-reader.md) | Does the tar reader written here read a real base image's layer as the formats say, and what does it cost against the `tar` crate? |
| [0050](0050-acceptance-tests-in-parallel.md) | Run as processes of their own, three at a time, what do the acceptance tests cost, and what does each? |
| [0051](0051-the-connection-table.md) | What does one entry of the connection table cost, what does the kernel choose on its own, and what should the image choose? |
| [0052](0052-what-a-login-can-take.md) | Can somebody who merely logs in take the machine down by writing, and what bounds a login? |
| [0053](0053-what-checking-names-costs.md) | What does checking every name's DNSSEC signatures cost a router, and is the opt-out worth its warning? |
| [0054](0054-what-a-site-costs.md) | What does serving a page as a site, through Caddy with the internal CA, cost a router against its own port? |
| [0055](0055-what-postgresql-costs.md) | What does PostgreSQL cost a machine, and do more buffers than its default earn their memory? |
| [0056](0056-what-a-container-costs.md) | What does a container cost a machine, a further one and a pod, and does what Debian adds with Podman belong there? |
| [0057](0057-files-stored-once.md) | What does storing files with the same contents once save in the image and in memory, and what does it cost? |
| [0058](0058-a-cable-pulled-out.md) | Why did a network's resolver not answer again after its cable was pulled out and plugged back, and what keeps a machine's servers through it? |
| [0059](0059-dhcp-gone.md) | How long after its DHCP server is back does a machine have its address again, and does that depend on how long it was gone? |
| [0060](0060-every-port-from-every-network.md) | What does a scan of every port on each network cost a round of the prober's, and how fast can it ask without losing what it asks? |
| [0061](0061-weeks-in-minutes.md) | How fast does a machine's virtual time pass under QEMU's icount, idle -- can the long run's weeks pass that way in minutes? |
| [0062](0062-mutants-of-the-core.md) | What does trying every mutant of the core cost a night, and how many survive the tests as they are? |
| [0063](0063-the-kernels-command-line.md) | Which of the Kernel Self-Protection Project's command line words change a running atomos machine, and what does each cost a program, the network and the boot? |
| [0064](0064-a-radio-of-its-own.md) | Can a test stand for a WLAN's access point on simulated radios faithfully enough to ask everything a wired network is asked, and what does confining wpa_supplicant cost? |
| [0065](0065-what-nts-costs.md) | What does keeping the clock over NTS cost a machine against plain NTP from the same servers: time to a clock, traffic, processor and memory? |
| [0066](0066-acceptance-tests-four-at-a-time.md) | The suite has an hour and the merge tier took 62 minutes: what does a fourth acceptance test at a time buy, and what does it cost each test and the memory? |
| [0067](0067-the-vaulted-machine-s-half-hour.md) | The merge tier went past its hour again: where do the vaulted machine's 36 minutes go, and what of it does another test of the merge tier ask already? |
| [0068](0068-the-round-a-breaking-boot-asked-again.md) | The merge tier went past its hour again, by seconds: where does the test that answers, breaks and tampers with the gateway's image spend its twenty minutes? |
| [0069](0069-one-prober-for-every-test.md) | Every acceptance test builds the same prober from nothing: what does each give back when it finds it built? |
| [0070](0070-the-slowest-first-by-the-runs-that-passed.md) | The merge tier passed every test and went ten minutes past its hour: why did the stage that runs them four at a time take so much longer than its tests? |
| [0071](0071-the-vault-at-128-mib.md) | Argon2 drops to 128 MiB for a vault made today (Q-245): what does a derivation cost now? |
| [0072](0072-a-cache-of-fifty-gibibytes.md) | The cache's ceiling goes from eight gibibytes a store to fifty for all of it, its packages counted (Q-213): what does a walk of it cost, and trimming it? |
| [0073](0073-where-a-breaking-boot-spends-its-time.md) | The merge tier at 3,477 s: does breaking every claim on every machine cost it, and where does a breaking boot's time go? |
| [0074](0074-how-much-a-tests-time-varies.md) | How far an acceptance test's time strays on one machine, and where a rule that fails a run on it sits (Q-269) |
| [0075](0075-what-each-acceptance-test-holds.md) | Three merges ran three acceptance tests at a time, sized at nine gigabytes each, and missed the hour: what does each test hold at the most (Q-288)? |
| [0076](0076-acceptance-tests-five-at-a-time.md) | The merge tier passed twenty seconds under its hour, four acceptance tests at a time: what do five give, three threads each? |
| [0077](0077-a-test-on-the-virtual-clock.md) | Does `atomos test` work with a machine on QEMU's virtual clock, its prober beside it, and what does it cost (Q-266)? |
| [0078](0078-the-first-long-run.md) | A machine on the virtual clock left to itself for 45 minutes, its periods short: how much of its own time passes, does what it renews renew, and does every claim hold after (Q-266)? |
| [0079](0079-smartd-confined.md) | `smartd` under atomos's drop-in: how exposed is it, and does it still open the disks it is to watch (V5)? |
| [0080](0080-the-first-backup.md) | A machine's first backup with restic over SFTP: how long from the unit's start to its end, and what it holds meanwhile (V6)? |
| [0081](0081-a-minimal-gnome.md) | The owner's GNOME 48 list without recommends: what it pulls in, how large the image, how much memory idle and with applications open, and does it run without Xwayland (V8)? |
| [0082](0082-how-long-a-step-takes.md) | How long each step of a build takes, so that each limit rests on a measurement (Q-303, decision 0051)? |
| [0083](0083-a-flood-of-calls.md) | How the build sandbox holds up under a flood of calls, and where an answer's time goes (M15.10, R8)? |
| [0084](0084-how-long-a-machine-settles.md) | How long a booted machine's claims take to hold, now that no Caddy waits for a certificate: what the test daemon's settling time is to be (F12)? |
| [0085](0085-packages-fetched-at-once.md) | How a package step's `.deb` files are fetched fastest -- how many at once, in what order -- and what a build gains? |
| [0086](0086-subordinate-ids.md) | With real subordinate ids instead of the owners emulation, what does a package-heavy build cost, and is its image the same, path for path (M15.23)? |
| [0087](0087-openzfs-built-in-the-sandbox.md) | Can the build sandbox build upstream OpenZFS against the image's Debian kernel, how long does it take cold and from the cache, and how is the module signed (M19.1, decision 0054)? |
| [0088](0088-zed-confined.md) | How exposed is ZFS's event daemon, `zed`, under atomos's drop-in, against OpenZFS's unit alone (M19.4)? |
| [0089](0089-the-memory-a-large-uki-boots-in.md) | A UKI of 834 MB booted once in 3.5 GiB and not again: what has to fit below 4 GiB, which machine holds up, and can trixie's kernel take its initrd above 4 GiB? |
| [0090](0090-interpreters-and-package-tooling.md) | Which interpreters reach an image unneeded, what apt, dpkg, debconf, Perl and the package database weigh in each, what needs them on a running machine, and how the engine takes them out? |
| [0091](0091-a-root-from-debians-packages.md) | With no base image, which installer lays a root: dpkg made fast, an unpacker of our own, or dpkg replaced? And what did `debian:trixie-slim` give without saying so? |
| [0092](0092-erofs-or-squashfs.md) | EROFS or squashfs for the system image in its slot -- size per compressor, build time, sequential and random reads through dm-verity, memory, maturity, the writer -- and how large the ESP, the slot, the verity partition and a boot disk must be? |
| [0093](0093-the-package-free-image.md) | What does taking the package tooling out of a finished image save on `examples/ci`, what goes, and what is said? |
| [0094](0094-unbound-and-kea.md) | What do Unbound and Kea cost in memory where dnsmasq did both, does Unbound's cache keep a network's names, and how long does Kea's program take to name a lease? |
| [0095](0095-what-a-packet-socket-sees-before-the-filters.md) | Can a drop at a device's ingress, by `tc` or nftables, keep a frame from Kea's packet socket, and can its replies be stopped on the way out? |
| [0096](0096-the-build-directory-in-cargo-s-new-layout.md) | Cargo 1.100's build directory: what tells a unit still used from one superseded, what does a sweep on that free, and how does it keep away from the builds and runs beside it? |
| [0097](0097-floods-forgeries-and-the-connection-table.md) | What does the SYN proxy keep out of the connection table under a flood of forged SYNs, what does an entry cost, forwarded and translated, and do the filters before the tracker cost a forwarded flow anything? |
| [0098](0098-what-a-journal-s-verification-costs.md) | What does atomos's own journal verifier take for an epoch, a file and its master key, and does the one-minute epoch still hold? |
| [0099](0099-an-empty-sys-in-the-build-sandbox.md) | Does an image built with an empty, read-only `/sys` in the sandbox differ from one built with a sysfs of its own or with the build machine's `/sys`? |
| [0100](0100-the-configuration-editor.md) | What does an edit of a configuration file cost, read and verified by the configuration's own parser, against the line editor `atomos admin` used before? |
| [0101](0101-one-fetch-scheduler.md) | What does one fetch scheduler for every source -- packages asked for ahead of their steps, sixteen connections a host, fewer only on refusals and losses (at first 4 to 16 chosen from the goodput), large files in ranges -- save on the build VM and on the home line, against 0085's order? |
| [0102](0102-arbitrary-precision-for-the-calculator.md) | Does a library in Rust alone give the Calculator MPFR's numbers at 2,048 bits, as fast, with gamma and complex numbers, or is `rug` over Debian's MPFR and MPC the better choice? |
| [0103](0103-the-calculator-s-start-and-memory.md) | Does the Calculator's port start as fast and take as little memory as Debian's GNOME Calculator on the same machine? |
| [0104](0104-the-clocks-start-and-memory.md) | Does the Clocks' port start as fast and take as little memory as Debian's GNOME Clocks on the same machine? |
| [0105](0105-the-sound-recorder-s-start-and-memory.md) | Does the Sound Recorder's port start as fast and take as little memory as Debian's GNOME Sound Recorder 43.beta on the same machine? |
| [0106](0106-the-compositor-s-frame-time-headless.md) | How long does a frame of the compositor take on its headless screen, on the GPU and on llvmpipe, against the rulebook's frame-time budget? |
| [0107](0107-the-order-a-directory-lists-in.md) | Does the order a directory lists its entries in differ between the file systems the build machines and tests run on? |
| [0108](0108-a-clock-no-world-keeps.md) | Can a machine on the virtual clock be kept within a second of the world's time servers, and does a budget it refills by its own time hold against the prober's seconds? |
| [0109](0109-what-images-leave-out.md) | How much does an image grow when it keeps every package's translations, ships what OpenZFS installs beyond the old whitelist, and leaves out the kernel modules it blocks? |
| [0111](0111-atomos-yaml.md) | Which constructs of YAML do atomos's files use, does `atomos-yaml` read every configuration as `serde-saphyr` did, and how fast? |
| [0112](0112-the-cyclonedx-checker-against-jsonschema.md) | Do `atomos-cyclonedx` and `jsonschema` give the same verdicts on CycloneDX's examples and 18,000 documents near them, which is right where they differ, and what does the checker cost? |
| [0113](0113-the-replication-model-check.md) | How much does the replication model check explore, does every rule taken away break what it protects, and what does optimising the crate in a debug build save? |
| [0114](0114-a-router-pair-s-dhcp-failover.md) | Which timings of Kea's High Availability hook make a router pair's standby take over from a dead primary and never from a living one whose channel is lost, how long do the clients wait, and what stays uncovered? |
| [0119](0119-the-adopted-multiprecision-crate.md) | When `rug` and `gmp-mpfr-sys` give way to the adopted `atomos-multiprecision` (decision 0131), does the Calculator count the same to the bit, and what happens to its build time, binary and speed? |
| [0120](0120-the-world-keeps-the-machine-s-clock.md) | How fast does a machine's clock run on the virtual clock, idle and at work, and do time servers serving its own time, read from its QEMU per request, keep chrony within a second with a source selected? |
| [0123](0123-a-close-is-not-the-moment-and-a-timeout-is-the-program-s.md) | What made five tests fail once and pass again -- a lock and a socket a copy of their descriptor kept, a program's work bounded by the clock, an IPv6-only socket's port taken for IPv4, a decoder not ready before its source -- and what holds? |
| [0124](0124-the-archive-formats-against-tar-and-zip.md) | What do atomos's own tar and ZIP cost or save against the `tar` and `zip` crates in a binary's size, a clean build, and reading and writing speed? |
| [0126](0126-time-to-an-address.md) | How long does `atomos-dhcp`'s client take from its start to a lease bound by Kea, by discovery and by INIT-REBOOT, and where does the time go? |
| [0127](0127-the-wake-s-latency.md) | How close to the instant asked does the real-time clock wake a suspended machine, how long does its resume take, and how much of the alarm service's 30-second lead is left when it rings? |
| [0128](0128-the-start-of-a-helper.md) | How long do a desktop helper's confinement layers take against SE-3's 3 ms at p95, and how long from its parent's request to its first word? |
| [0130](0130-a-virtual-machine-s-disk-written-by-the-installer.md) | What does `atomos installer write` of a virtual machine's disk cost -- the command's time, the file's size and what it takes of the host's disk -- in each format, and does the sector size change it? |
| [0132](0132-the-sound-recorder-s-quality-steps.md) | Which encoder and muxer does `encodebin` pick for each of the Sound Recorder's profiles on GStreamer 1.26, does a setting on the encoding profile reach the encoder, and what do the quality steps give in bitrate, size and processor time on speech and noise (decision 0143)? |
| [0138](0138-the-keyring-on-atomos-dbus.md) | When the keyring leaves libdbus for atomos's own D-Bus client (decision 0150), what does that do to its binary, the libraries it maps, its build, and the time a call through the bus takes? |
| [0129](0129-the-archive-manager-s-list-at-100000-entries.md) | What do the interim Archive Manager's list operations cost on an archive of 100,000 entries, and where does writing the narrow list's line belong? |
| [0140](0140-what-protects-the-base.md) | Which of the kernel's and systemd's controls keep a machine's base serving while what runs above it misbehaves, with which values, and which do nothing however they are set? |
| [0143](0143-kernel-mode-setting-on-vkms.md) | Do `atomos_syscall::drm`'s requests (decision 0157) do on vkms, the kernel's virtual KMS driver, what the kernel's documentation says: a mode set, every page flip shown at a vertical blank its event says, and each refusal answered as documented? |
| [0146](0146-the-dependency-model-s-engine.md) | Does `atomos-graph` give the dependency-model lab's answers to the byte on the lab's own project -- order, cycle, affected sets, cut sets -- and how fast is it there and on its tests' project? |
| [0147](0147-the-coarsened-position-under-averaging.md) | How close does an application that averages a minute's approximate positions for a day, a week or a month come to the truth, with the location service's offset kept across its restarts, and with one drawn afresh at each start? |
| [0155](0155-the-compositor-s-frames-drawn-by-their-damage.md) | What does drawing only a frame's damage, and no frame that changed nothing, do to the compositor's drawing time, the share of the output drawn and the frames shown late -- on a GPU, on llvmpipe and softpipe headless, and in the desktop image under QEMU? |
| [0159](0159-the-size-of-a-desktop-image.md) | How large is a typical atomos Desktop image as atomos delivers it, and how large is its system once unpacked? |
| [0165](0165-postgresql-behaviour-the-database-standards-rest-on.md) | Which claims of the database standards does PostgreSQL's documentation leave implicit, and do the ones it states hold on PostgreSQL 19 -- keys, fillfactor, rewrites, serialization, the lock queue, collations, identity visibility, the server log, a ledger's positions, what applications in one cluster share, whose rights a maintenance step runs code with, partitions, UUIDv7? |
| [0162](0162-the-broker-s-in-place-body-check.md) | What does the broker's in-place check of a body cost against decoding it into values, in time and allocations, for the bodies a bus carries (decision 0228)? |
| [0169](0169-the-system-monitor-s-look-at-the-kernel.md) | What does the System Monitor's look at the kernel cost with the processes and without them, and what does reading the processes only for a table save? |
| [0163](0163-the-second-flake-round.md) | What made the Text Editor's narrowest golden, atomos-confinement's processor-time limit test, the Sound Recorder's cancelled-recording test, atomos-clocks' boot-read coverage and atomos-wake's answer to a service that left fail, or reach a line only sometimes, in the stage-2 runs of 2026-12-21, and do the fixes hold under the load they failed under? |
| [0133](0133-where-stage-2-s-time-goes.md) | Where does stage 2's time go -- compiling or running, which tests, idle cores, serial sections -- and what makes it faster without dropping anything it checks? |
| [0167](0167-the-image-editor-s-adjustments-at-24-megapixels.md) | How long does each adjustment of the Image Viewer's first editing slice take on the CPU at 24 megapixels, for an export and for a slider's drag on the proxy, and what does the calibrated noise reduction cost? |
| [0153](0153-a-windows-style-udf-disc-read-only.md) | Is the UDF image the `udf_read_only` claim writes a Windows-style disc to readers not atomos's, and does Debian 13's kernel refuse it read and written, mount it read-only and read it back past 4 GiB; does udisks 2.10.1 with the module's file mount every UDF read-only and refuse `rw`, a forced `udf` type included, and what does it do without the file (decision 0203)? |
| [0137](0137-the-adopted-event-loop.md) | When calloop 0.14.5 gives way to the adopted `atomos-event-loop` (decision 0149), does a timer still fire as early, and what does a dispatch cost in time and system calls? |
| [0134](0134-the-pppoe-client-s-reconnection.md) | How long does atomos's own PPPoE client take from a session's end -- its own renewal, or the concentrator's Terminate-Request -- to IPv4 again, against the provider simulator, rp-pppoe and accel-ppp, and where does the time go? |
| [0164](0164-the-camera-s-video-encoder.md) | Which royalty-free encoder, at which settings, keeps up with a camera of 720p and 1080p at 30 frames a second on four processors: VP9 in real time against VP8 (decision 0223)? |
| [0154](0154-the-flake-hunt.md) | Which of the workspace's tests pass only now and then, and on what does each depend? And how often, under which conditions, must the release tier's `flakes` stage run the tests to catch the next one? |
| [0160](0160-the-fluidity-harness-on-vkms.md) | Does `atomos-frametrace` count a client's missed blanks exactly on a real kernel's trace, with no false drop in a steady flip stream, at 60 and 120 Hz; do its recorder's tracefs writes work; and what does a shared build VM's noise do to its validity rule? |
| [0151](0151-the-names-index-s-memory-and-speed.md) | What does the central search's names index take in memory, how long do its searches take at a hundred thousand and a million names, how long does a walk take, and how fast is its kept file read? |
| [0174](0174-the-image-editor-s-kernel-precision.md) | Does the research's 16-bit fixed-point kernel keep the image editor's light and colour steps within one 8-bit step of a double-precision reference at every slider's corners, does the render as built, and how should the kept planes code their 16 bits? |
| [0175](0175-the-image-editor-s-slider-drag-vectorised.md) | With the light and colour steps fused and vectorised in safe Rust, does a slider's drag in the image editor keep its frame within 16 ms of the busiest thread's processor time, on the proxy and on the half-size drag proxy? |
| [0166](0166-what-wakes-an-idle-router.md) | What wakes an idle router on QEMU's virtual clock, so that it ages less in the long run's 45 minutes, and what of that is the image's own doing? |
| [0135](0135-how-current-each-feed-is.md) | Is the OSV archive `atomos scan` fetched still written, which archive holds Debian 13's records now, what does reading it cost, and how long does each feed's publisher leave its content unchanged? |
| [0171](0171-the-broker-s-budgets-measured.md) | What does a desktop's session bus hold per connection at its peak, what do the system bus's ownership policies need, how many calls does a session bus's caller wait for at once, what do the references refuse, and what do `AddMatch`, `RemoveMatch` and a broadcast cost with each form of the match index (decision 0240)? |
| [0170](0170-the-third-flake-round.md) | What made the tests of the coordinator's items 6 to 18 of 2026-12-21 fail now and then on the shared build machines -- empty pictures, a terminal read by its prompt, servers taken for ready by their socket files, a flood that counted another client, budgets on the wall clock, AFL's seed dry run -- and do the fixes hold under the load they failed under? |
| [0168](0168-the-weather-s-start-and-memory.md) | Does `atomos-weather` start as fast and take as little memory as Debian's GNOME Weather 48 on the same machine (R16.1), on the welcome page and with one place shown? |
| [0178](0178-which-upstream-releases-of-adopted-code-are-urgent.md) | Which lines of an upstream release of adopted code show that it is urgent to read -- the words "security", "soundness" and "CVE" alone, or a changed safety comment too (decision 0125 §6)? |
| [0179](0179-mesa-s-gbm-platform-answers-the-buffer-age-question.md) | Does Mesa's GBM platform on its software rasteriser offer `EGL_EXT_buffer_age` and answer a back buffer's age, so that the desktop machine reaches the scene's question? |
| [0183](0183-a-call-inside-glib-s-connection-start.md) | Is the standalone Text Editor's `check_unclosed: FLAG_INITIALIZED` critical in QA's coverage runs a race of the program's, or a call the test made inside GLib's connection start, can it be forced, and does the mend hold under coverage and load? |
| [0157](0157-the-media-stack-s-closure-and-confinement.md) | What does the desktop's media stack add to a desktop session's image, with and without the consent, against the research's 130 packages and 300 MiB; what does confining PipeWire's three user units buy, what does the kernel hold each running service to, and does sound play and record through a card under it? |
| [0172](0172-the-settings-sound-client.md) | Which client should the Settings' Sound page speak to PipeWire with -- libpipewire, libpulse or atomos's own `PulseAudio` protocol client -- by start time, memory and unsafe surface (decision 0241)? |
| [0176](0176-dot-to-the-real-quad9.md) | Does an atomos router on QEMU's user network reach the real Quad9 over TLS under the name the product pins, from the host it runs on -- and is the router's acceptance test, its way out a wire to the prober, independent of anything outside that host? |
| [0190](0190-what-one-forecast-cache-for-the-machine-saved.md) | What did one forecast cache for the whole machine save -- requests to MET Norway, bytes and the second person's wait -- which decision 0206's amendment gives up so that each person's forecasts are that person's own? |
| [0201](0201-a-dialog-s-focus-at-its-second-frame.md) | Why did the System Monitor's narrow preferences picture differ by exactly 432 pixels in some runs, what decides it, and does a wait for the dialog's own event make it the same in every run, plain and under coverage? |
| [0173](0173-the-decode-helper-s-first-frame.md) | How much processor time does the decode helper take from its start to the first frame of a 24-megapixel JPEG for a screen of 2560 by 1600, against the research's 100 ms, and does zune-jpeg's reduced decode make it faster? |
| [0177](0177-the-fold-check-over-landed-picks.md) | Does `cargo xtask fold check` find a deletion a pick lost, and how often does it call one lost that was not, over the 111 picks that landed from 2026-12-18 to 2026-12-22? |
| [0194](0194-stage-durations-and-the-bounds-of-a-job.md) | How long did each stage of the CI take on the build machines, and between which bounds must the deadline rule hold each stage's job so that it ends a hung job and never a healthy one? |
| [0193](0193-the-memory-of-a-desktop-session.md) | What may the logins of a machine with a desktop session hold of its memory, whose person's session runs as logins do, so that the session runs and no login -- an SSH login, or a program of the session itself -- takes the services down (Q-229)? |
| [0182](0182-the-tests-sampled-region-coverage-and-asan-on-stable.md) | What are atomos's tests, read against 29119-4's techniques and their oracles, in a random sample of 60 and in the 26 places that cite an incident? What does region coverage see that line coverage does not? Does AddressSanitizer run on the pinned stable toolchain without an unstable flag? Which of the CI's checks and the tests' assertions only prove that something is absent? |
| [0199](0199-the-switch-holds-a-degraded-link.md) | Does the test world's switch hold the `delay` and `loss` disturbances' profiles (ITU-T Y.1541 class 0, 3GPP TS 23.203 QCI 1) over a run of frames through its real sockets and threads, every frame in its order, and what does the switch itself add? |
| [0197](0197-how-current-osv-s-crates-are.md) | What does OSV's archive of `crates.io` hold -- whose records, which forms and ratings -- and how long is it left unchanged (its freshness lifetime), and what does it say of the workspace's crates? |
| [0184](0184-the-test-laptop-s-hardware-claims.md) | What does the test laptop answer to each claim of the hardware test harness, and which bounds can each hold? Sleep (resume 744 to 782 ms, the deepest state 966 to 982 per mille over 60 s), the lid, heat (91 °C, 19 K under its trip, no throttle), the GPU, the camera and the sound card hold; the pointer's and the touchpad's input to latch fail FL-8 decisively (p95 20.20 and 19.85 ms against 17.66 ms); the overview (17 frames dropped in 5 of 10 runs) and the window switcher (12 in 6 of 10) fail on develop's shell; the reboot fails on a host key the image does not keep; the rollback through the laptop's own boot counting holds (back in 2 min 24 s); since its boot the first resume of each suspend run takes ~1.07 s, over the bound; power at idle 647 to 727 mW recorded; Wi-Fi unmet |
| [0185](0185-the-camera-s-av1-encoder.md) | Can the Camera offer AV1 as a video format, which encoder and setting keep up in real time, and should AV1 replace VP9 as the default? |
| [0187](0187-the-firmware-s-logo-through-debian-s-kernel.md) | Does the firmware's logo stay on the screen from power-on until the compositor takes it on Debian's own kernel, where does the screen go black, and does the handover frame of decision 0269 take the screen with no black picture between? |
| [0209](0209-the-portal-s-judgment-on-a-starved-session.md) | How long does the compositor's judgment of a privileged call take on an idle, a busy and a starved desktop machine, what does it wait for, and does half the caller's 25 s serve the portal's own unit and refuse a shadowed one by its unit, never by time, where the old second refused? |
| [0207](0207-a-shell-part-s-unit-identity.md) | Can a process of the person take a shell part's user-unit identity, as the compositor would judge it by its pidfd, and what does each start path of a part cost? |
| [0210](0210-the-fourth-flake-round.md) | Which causes stand behind the reds that repeated in the stage-2 logs of 2026-12-21 and 2026-12-22 without an owner -- the Camera's, Files' and the Archive Manager's window tests, the thumbnailer's confined helper, Files' coverage line -- and do the fixes hold where the reds came from? |
| [0215](0215-x86-64-v2-against-v3.md) | Which of atomos's own Rust paths would lose speed at x86-64-v2 against the baseline x86-64-v3, and would the image editor's drag keep 16 ms a frame at v2? |
| [0231](0231-the-build-sandbox-s-tests-in-a-namespace-of-their-own.md) | Can the flakes stage's sixth row run the tests that make the build sandbox in a user and network namespace of their own? |
| [0221](0221-the-refused-connection-test.md) | Why did the compositor's refused-connection test fail the stage 2 of eight lanes, and does the test that waits for the program's own lines pass where it failed? |
| [0212](0212-the-networking-oracles-flakes.md) | What did the networking oracles that failed now and then on the build machines -- the lease name's breaker, the SYN proxy's two, the pair's two, the reputation test -- and the notifications' bus, atomos-scand's page and atomos-dyndns' minute each wait for that they did not see, and does a wait for that event make each pass in every run at the machines' own load? |
| [0206](0206-the-tree-taken-away-through-descriptors.md) | What does taking the sandbox's tree away through descriptors on every core, following no link, cost against the removal path by path on every core and one path after another? |
| [0214](0214-a-gio-close-s-end-is-not-the-moment-the-connection-refuses.md) | Does a GIO connection refuse a send once its close has returned, or only once it has said `closed`, and can a listener hear a list served on a connection after its close? |
| [0208](0208-the-desktop-s-time-to-serve.md) | How long does a person wait from the kernel's start to the desktop -- the compositor serving on the screen -- on the desktop test's machine, started the first time and again, and how much of the 30 s bound's reds was the machine's own time and how much the host's load? |
| [0203](0203-a-full-pool-s-room.md) | When nothing more can be written to a ZFS pool, how full do `zpool list`'s `capacity` and the root dataset's `used` against `used` and `available` say it is, and which can the room watch read to reach its warning at nine tenths (Q-296)? |
| [0198](0198-the-program-behaviour-catalogue-generated.md) | How many of Debian's packages the program behaviour catalogue selects, what a package's root and its observation cost, how long a run at a raise of the lock takes, how large the table is and how alike two runs are, against the conflict detection's lab |
| [0205](0205-a-raw-disk-takes-what-it-holds.md) | What does a virtual machine's raw disk hold and take of the host's disk, and why did it take 92.7 MB more than it held (corrects 0130)? |
| [0204](0204-a-warm-build-collected-once-a-command.md) | Which input to a step key of the office's file server moves between two warm builds -- or, none moving, what runs its 19 steps again (measurement 0191's finding)? |
| [0195](0195-the-archive-reader-s-channel-and-budgets.md) | Which channel carries an archive's data from the confined archive reader to the engine, and does the engine keep its budgets reading every archive through the reader -- the first entry within 10 ms, listing and extraction at nine tenths of the speed in its own process (roadmap M12.26)? |
| [0202](0202-the-text-editor-s-large-file-thresholds.md) | What do a large document and a long line cost the Text Editor -- to read, hold, draw and type into, highlighted and not -- and which thresholds keep it within the desktop's budgets? |
| [0180](0180-coverage-counters-and-processes-ended-inside-a-call.md) | Do the coverage build's counters lose increments between threads, and if not, what makes a process's counts cancel another's line in the coverage stage, and what does evaluating each process alone cost? |
| [0196](0196-the-system-read-from-its-slot.md) | Now that the system is read from its slot through dm-verity (decision 0061), do squashfs's 128 KiB blocks, zstd's level 15 and the uncompressed initramfs still hold -- size, build time, boot, cold starts, random reads and page cache in booted machines -- and what does FEC cost? |
| [0188](0188-the-realtime-threads-the-sound-server-holds.md) | How many threads does the desktop's sound server ask the grant of realtime scheduling for, so that a person's sound server is held to what it uses rather than to RealtimeKit's 25 a person? |
| [0191](0191-the-bench-s-baseline.md) | How long do develop's builds and `atomos test` take on a shared build machine, cold and warm, by phase, and how far apart are two runs of the same version there -- the baseline the performance work measures itself against, the noise the performance gate judges a candidate against, and how often it fails a release that changed nothing? |
| [0218](0218-x86-64-v3-against-v2.md) | Is code compiled for x86-64-v3 noticeably faster than the same code for x86-64-v2, once atomos builds its programs and libraries itself? On Zen 5 (EPYC 9V45), three runs a level: the image editor's drag keeps vibrance within 16 ms only at v3 (at most 15.7 against at least 16.7 ms; the quietest runs 9.9 against 18.0 ms), every slider at once misses at both levels in most runs; of the C libraries only pixman's gradient (×0.89) and mask fill (×0.91) pass 5 %, most others within wide intervals around ×1.00; stopped by the owner's decision for v3 (2026-12-23), with where v3 alone still misses the limit |
| [0220](0220-the-processor-time-of-stage-1.md) | What does stage 1 spend of the processor on develop, stage by stage, against the 60 s its jobs may spend together (decision 12.2 of 2026-12-22)? With the rules of cirust5a to 5c in the driver's own jobs, 98.4 to 116.2 s on a build VM as it is and 146.7 to 159.1 s with every processor busy -- `lint/rules` 46 to 82 s, `format/rustfmt` 11 to 20 s -- so its bound is 230 s, the level and three spreads; on line J 56 to 87 s and 115 s; before, 204 s, each stage reading the whole tree for every commit |
| [0222](0222-the-proof-s-run-time.md) | How long does the proof before the version (decision 0309) take on a router of six networks -- its ruleset rendered, read, evaluated and V1 and V2 proved -- and can every validation afford it? |
| [0223](0223-the-critical-share-of-the-code-and-the-cost-of-critical-depth.md) | With every module levelled by path in the specification, how much of the code is critical, and what would critical depth cost? 37.1 % of the lines and 37.8 % of the regions, in 602 of 2,225 files, under 0259 §6 as amended 2026-12-23; every region, MC/DC decision tables and no surviving mutant cost about 190 work-days at assumed rates (4,142 regions hidden under run lines, 2,675 decisions, 473 survivors). |
| [0161](0161-bluetoothd-confined.md) | What does the drop-in over Debian's `bluetooth.service` cost `bluetoothd`, what does `systemd-analyze security` score it before and after, and does BlueZ's policy reach the controller (roadmap M22.20)? |
| [0232](0232-a-device-provider-against-a-socket-started-sound-server.md) | Does `pulsedeviceprovider`, started while the sound server's socket listens and the server does not run yet, wait for the server its connection starts, and what does it do when the server ends after the start? |
| [0226](0226-the-document-scanner-s-pictures-under-load.md) | Why did the Document Scanner's dark and German pictures differ under a coverage run's load and pass alone, what was drawn differently, and does the mend hold under the same load? |
| [0217](0217-the-pdf-syntax-s-open-its-hash-and-the-one-inflater.md) | How fast does `atomos-pdf-syntax` open a document to its page count against hayro-syntax at its pin and against qpdf, what does SipHash cost against FxHash, and which of the lock's inflaters is the workspace's one, and what activates `zlib-rs`? |
| [0200](0200-the-pointer-s-input-to-the-screen-on-the-laptop.md) | Where does the time go from a pointer's or touchpad's motion to the laptop's screen, and does the cursor plane moved at the latch's deadline hold FL-8 (decision 0289)? |
| [0227](0227-where-the-running-root-hash-is-read.md) | Where can `atomos-update` read the root hash the running system was verified against -- the device-mapper's table, the command line, or the verified root's identifier in `/sys` -- and what does each expose to the writer's and the reporter's sandboxes? |
| [0234](0234-what-a-skipped-unit-triggers.md) | Does a unit its `ExecCondition=` skipped, or one ending in a `SuccessExitStatus=`, trigger its `OnSuccess=` and `SuccessAction=`, and one a `Condition*=` skipped; does systemd take a oneshot with `SuccessAction=` and no command; does a confined unit's preserved runtime directory reach a unit conditioned on it (systemd 257 run, v263 read)? |
| [0136](0136-a-k3s-server-s-memory.md) | How much memory does a k3s server with embedded etcd take, as a member of a cluster of three with no workload, and what does a member's start take? |
| [0237](0237-the-compositor-s-shader-cache.md) | Would a shader cache of its own make the desktop compositor's first frame come sooner or its first ten seconds smoother on a GPU, enough to give it a directory it writes -- and does `GALLIUM_DRIVER=softpipe` keep it, or anything it reaches, from drawing on the GPU? |
| [0233](0233-the-calculator-s-uncancellable-calls.md) | How long does one call into MPC's complex `tan` and `tanh` and MPFR's `lgamma` and `gamma` take, which no cancel flag reaches, and where must the Calculator bound or go round them? |
