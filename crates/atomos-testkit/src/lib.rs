// SPDX-License-Identifier: Apache-2.0

//! The test harness that boots an image under QEMU and reads what it says.
//! The claims it is booted for are made in `atomos-config` and answered on the
//! machine by `atomos-testd`; this is what gets them there. And the
//! configurations tests build: the schema's pairwise [`variants`], each the
//! project of one machine a command reads. And a server that says
//! something before its first word, [`prefaced`], and a [`mod@line`] to
//! one, metered and cut where a test asks. And an [`executable`] a test
//! puts in place, written so that starting it is never refused as busy,
//! and the [`mode`] a test gives every other file, never one that lets it
//! be started. And a server a test starts, proven to be [`listening`] on a
//! port of its own, by the [`sockets`] the kernel lists on the port. And
//! the [`processes`] a test's process
//! started, and theirs, by which a test finds its own. And documents
//! [`published`] over HTTPS, as a feed's publisher publishes them. And
//! Debian's programs an oracle test asks, laid over the machine's own:
//! [`oracle`]. And whether the client's end of a TCP connection is held
//! open, as the kernel's [`sockets`] diagnostics and the client's
//! descriptors say. And the log a test [`heard`], its own and no other
//! test's. And what a page's [`transcript`] shows, held to what the program
//! printed. And the writes to a QEMU VGA card's registers its trace kept,
//! which time a mode set's black by QEMU's own events: [`vbe`]. And
//! journald's own files, with journalctl asked as their
//! reader's oracle: [`journal_files`]; and journal files of boots whose
//! clock the time service set and stepped, [`stepped`]. And systemd
//! [`credentials`] sealed every way systemd seals one. And a program a test
//! [`run`]s to its end, typed its input, what it says kept, within a
//! timeout of its own time that ends its whole process group.
//! And `systemd-analyze verify` asked of atomos's own units, looked up where
//! an image has them, never in the machine's own configuration:
//! [`systemd`]. The simulated devices of the local network a test stands
//! up are crates of their own, which the test daemon serves too: the eSCL
//! scanner (`atomos-escl-simulator`) and the IPP Everywhere printer
//! (`atomos-ipp-simulator`), on one server (`atomos-device-simulator`).
//! And the dyndns2 provider a program that keeps a domain asks, served by
//! that same server: [`dyndns2`].
//! And a D-Bus [`bus`] of a test's own -- atomos's own broker, listening
//! once it is started -- and both of the machine's buses closed to every
//! program the testkit starts; and Debian's [`dbus_daemon`], the reader a
//! bus policy an image ships is held on while the images run it; and
//! whether a program a test started is [`accepting`] on its socket. And the
//! [`own_time`] of a piece of work: the clock less what its thread waited
//! for a processor. And a test's work in a process of its own
//! whose [`address_space`] is bounded, so that a loop without end ends that
//! process and not the machine. And a performance [`budget`]'s trial in a `harness =
//! false` target, judged in every build but the one measured for coverage,
//! and the one processor the processes a budget compares are held to.
//! And a directory in the system's temporary directory whose path does not
//! depend on where the checkout lies, for a test's sockets reached by their
//! paths and the paths a test reads back whole: [`shallow`].
//! And a run of the acceptance tests [`measured`] for coverage, each
//! machine's programs counting onto a share of its own; the directory of
//! the run of the CI driver a test is part of, [`driver_run`]; and a
//! directory of atomos's programs a test hands `--programs`, each a link:
//! [`programs`].
//! And the Wayland [`wire`] spoken by hand, as a hostile client speaks it.
//! And whether a run compares with its golden files or blesses them, the
//! one reading of `ATOMOS_BLESS`: [`golden`].
//! And a software [`tpm`] a test asks as a program asks the machine's,
//! with an image's PCR-policy key of the run's own.
//! And the builds a test runs weighed below the test and its machines, and the
//! load a timed bound met: [`contention`]; and the [`case`] a test picked
//! as it ran, told to the run that times it; and a point of a boot, its time
//! by the kernel's clock, waited for within a liveness bound, and a boot
//! that hangs said with its whole console and its slowest stretch:
//! [`timed`].
//! And a network of a test process's own, the loopback alone, with the
//! world's resolvers stood in for on it, and one of a single test's own,
//! where the ports a protocol fixes are the test's: [`network_namespace`].
//! And a kernel module's object, as far as its `.modinfo` is read:
//! [`kernel_module`]; and a program's or a library's, as far as the loader
//! reads it: [`elf`].
//! And each kind of call the backup's programs make of `zfs`, and what
//! OpenZFS answered to them, which a `zfs` is held to: [`zfs_answers`].
//! And what a program a test started has [`told`] it through a named pipe,
//! the write the event the test waits for; and a state of the file system
//! [`watched`] for, looked at again as the kernel says its directory
//! changed, and a file another process writes, read again as the kernel
//! says it grew. And a program a test follows line by line as it says
//! them, each line the event a wait wakes on: [`followed`].
//! And the one way a property test draws a float from a range, an integer
//! scaled onto it, never proptest's own sampler, which fails now and then:
//! [`floats`].
//! And the deterministic [`simulation`] of atomos's own distributed parts:
//! a tick clock, faults on a schedule a seed draws, and every failure
//! replayed from its seed.
//! And Debian's journald [`held_journald`] while a sender says its line
//! and ends, so that it reads the line after its sender is gone, as a
//! loaded machine's journald does by chance (decision 0256 §1).
//! And the lines a program a test started says, searched for the first
//! that matches within one deadline for the whole search: [`said_lines`];
//! and a change a stand-in tells each time it has done something, a test's
//! wait looked at again as each is told: [`changed`].
//! And a QEMU test's [`evidence`]: its phases' times and its machines'
//! consoles, kept whether it passed or failed, and every answer its
//! machines said of a claim, as [`claims`].
//! And the configuration every property test runs by, its case count the
//! tier's or one a test sets with its reason, and its failing cases kept
//! beside the test that finds them again: [`properties`].
//! And a wait with a bound -- a value on a channel, a change a
//! condition variable is told of, a connection -- [`waited`] for within a
//! timeout's category, never a duration.
//! And the [`port`] of a socket a test bound, read only while the socket
//! stays bound.
//! And the tests of other crates the module contract names, which each of
//! them holds to its own tests: [`module_contract`].
//! And the one HTTP/1.1 server on the loopback of which every server here
//! that speaks HTTP is a configuration: [`http`] -- but for the IPP
//! printer's (atomos-ipp-simulator's), which reads a request's body in
//! chunks, as no reader of [`http`]'s may until atomos-http reads chunks
//! (decision 0336).
//! And the [`workspace`]'s crates as a test of the repository itself finds
//! them in its checkout, wherever they lie.
//! And a network [`card`] of a test's own namespace, waited for until a
//! frame sent out of it leaves it, and the cards a test makes there.
//! And what a program keeps of work it repeats -- its heap's places that
//! grow with every repetition, each named by the stack that allocated it,
//! and its descriptors and threads -- under Valgrind's memcheck:
//! [`retained`].
//! And a program of the workspace a test runs as an image carries it, built
//! by cargo from the checkout alone: [`workspace`].
//! And the one shape of a test of a fetcher's body bound -- its length
//! read, a byte more refused: [`bound`].
//! And a whole disk of the machine a test runs on, which a test that is not
//! root is refused writing onto: [`disks`].
//! And programs of a few instructions, written as bytes, that make one
//! system call no library of atomos's makes and end with its answer, or
//! make it through another architecture's ABI: [`machine_code`], what a
//! seccomp filter's breakers run.
//! And the message udev sends of a device it has handled, as a test sends
//! it: [`udev`].
//! And a Git [`repository`] a test makes, Git's housekeeping off in its
//! own configuration, so that no command run in it leaves a process
//! behind.
//! And what a refusal withholds -- no part of a secret seeded where it
//! follows, no run of the input that is no word of the reader's -- judged
//! by the one oracle of every reader's property tests and fuzz targets:
//! [`withheld`].
//! And whether two files hold the same bytes, a raw disk of twenty
//! gigabytes compared a mebibyte at a time for what it holds: [`sparse`].
//!
//! Level 1 is never proof on its own. Everything exposing a port, a user or a file
//! is proven at level 3 or 4 against a running system (§7).

#![forbid(unsafe_code)]

pub mod accepting;
pub mod address_space;
pub mod blocked;
pub mod bound;
pub mod budget;
pub mod bus;
pub mod card;
pub mod case;
pub mod changed;
pub mod claims;
pub mod contention;
pub mod credentials;
pub mod dbus_daemon;
pub mod descriptors;
pub mod disks;
pub mod driver_run;
pub mod dyndns2;
pub mod elf;
pub mod evidence;
pub mod executable;
pub mod floats;
pub mod followed;
pub mod golden;
pub mod heard;
pub mod held_journald;
pub mod hosted;
pub mod http;
pub mod journal_files;
pub mod kernel_module;
pub mod line;
pub mod listening;
pub mod logind;
pub mod machine_code;
pub mod measured;
pub mod mode;
pub mod module_contract;
mod namespaces;
pub mod network_namespace;
pub mod oracle;
pub mod own_time;
pub mod pairwise;
pub mod peers;
pub mod polled;
pub mod port;
pub mod prefaced;
pub mod processes;
pub mod programs;
pub mod properties;
pub mod published;
pub mod qemu;
pub mod received;
pub mod repository;
pub mod retained;
pub mod run;
pub mod said_lines;
pub mod screen;
pub mod served;
pub mod shallow;
pub mod simulation;
pub mod sockets;
pub mod sparse;
pub mod stepped;
pub mod systemd;
pub mod timed;
pub mod timeout;
pub mod told;
pub mod tpm;
pub mod transcript;
pub mod udev;
pub mod variants;
pub mod vbe;
pub mod waited;
pub mod watched;
pub mod wire;
pub mod withheld;
pub mod workspace;
pub mod zfs_answers;
