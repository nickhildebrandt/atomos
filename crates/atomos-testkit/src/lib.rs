// SPDX-License-Identifier: Apache-2.0

//! The test harness that boots an image under QEMU and reads what it says.
//! The claims it is booted for are made in `atomos-config` and answered on the
//! machine by `atomos-testd`; this is what gets them there. And the
//! configurations tests build: the schema's pairwise [`variants`], each the
//! project of one machine a command reads. And what a program is
//! [`linked`] against. And a server that says something before its first
//! word, [`prefaced`]. And an [`executable`] a test puts in place, written
//! so that starting it is never refused as busy, and the [`mode`] a test
//! gives every other file, never one that lets it be started. And a server a
//! test starts,
//! proven to be [`listening`] on a port of its own, by the [`sockets`] the
//! kernel lists on the port. And the [`processes`] a test's process
//! started, and theirs, by which a test finds its own. And documents
//! [`published`] over HTTPS, as a feed's publisher publishes them. And
//! Debian's programs an oracle test asks, laid over the machine's own:
//! [`oracle`]. And whether the client's end of a TCP connection is held
//! open, as the kernel's [`sockets`] diagnostics and the client's
//! descriptors say. And the
//! log of a test's process, [`heard`]. And what a page's [`transcript`]
//! shows, held to what the program printed. And journald's own files, with
//! journalctl asked as their reader's oracle: [`journal_files`]; and journal
//! files of boots whose clock the time service set and stepped, [`stepped`].
//! And systemd
//! [`credentials`] sealed every way systemd seals one. And a program a test
//! [`run`]s to its end, typed its input, what it says kept, within a
//! timeout of its own time that ends its whole process group.
//! And `systemd-analyze verify` asked of atomos's own units, looked up where
//! an image has them, never in the machine's own configuration:
//! [`systemd`]. And an eSCL scanner a test stands up, scripted to fail
//! as real devices fail, over HTTP and over TLS: [`escl`]; and the same
//! scanner on IPP over USB, over in-memory interfaces: [`ippusb`]; and an
//! IPP Everywhere printer, scripted the same way: [`ipp`] -- the scanners
//! and the printer served as one device's HTTP server is.
//! And a D-Bus [`bus`] of a test's own -- atomos's own broker, listening
//! once it is started -- and both of the machine's buses closed to every
//! program the testkit starts; and
//! whether a program a test started is [`accepting`] on its socket. And the
//! [`own_time`] of a piece of work: the clock less what its thread waited
//! for a processor. And a performance [`budget`]'s trial in a `harness =
//! false` target, judged in every build but the one measured for coverage.
//! And a directory in the system's temporary directory whose path does not
//! depend on where the checkout lies, for a test's sockets reached by their
//! paths and the paths a test reads back whole: [`shallow`].
//! And a run of the acceptance tests [`measured`] for coverage, each
//! machine's programs counting onto a share of its own.
//! And the Wayland [`wire`] spoken by hand, as a hostile client speaks it.
//! And the builds a test runs weighed below the test and its machines, and the
//! load a timed bound met: [`contention`]; and a point of a boot, its time
//! by the kernel's clock, waited for within a liveness bound, and a boot
//! that hangs said with its whole console and its slowest stretch:
//! [`timed`].
//! And a network of a test process's own, the loopback alone, with the
//! world's resolvers stood in for on it: [`network_namespace`].
//! And a kernel module's object, as far as its `.modinfo` is read:
//! [`kernel_module`].
//! And each kind of call the backup's programs make of `zfs`, and what
//! OpenZFS answered to them, which a `zfs` is held to: [`zfs_answers`].
//! And what a program a test started has [`told`] it through a named pipe,
//! the write the event the test waits for; and a state of the file system
//! [`watched`] for, looked at again as the kernel says its directory
//! changed.
//! And the one way a property test draws a float from a range, an integer
//! scaled onto it, never proptest's own sampler, which fails now and then:
//! [`floats`].
//! And a wait with a bound -- a value on a channel, a change a
//! condition variable is told of, a connection -- [`waited`] for within a
//! timeout's category, never a duration. And the [`property`] tests' case
//! count, the tier's or one a test sets with its reason.
//! And the [`port`] of a socket a test bound, read only while the socket
//! stays bound.
//! And the tests of other crates the module contract names, which each of
//! them holds to its own tests: [`module_contract`].
//!
//! Level 1 is never proof on its own. Everything exposing a port, a user or a file
//! is proven at level 3 or 4 against a running system (§7).

#![forbid(unsafe_code)]

pub mod accepting;
pub mod budget;
pub mod bus;
pub mod contention;
pub mod credentials;
pub mod escl;
pub mod executable;
pub mod floats;
pub mod heard;
pub mod hosted;
mod http_device;
pub mod ipp;
pub mod ippusb;
pub mod journal_files;
pub mod kernel_module;
pub mod linked;
pub mod listening;
pub mod measured;
pub mod mode;
pub mod module_contract;
pub mod network_namespace;
pub mod oracle;
pub mod own_time;
pub mod pairwise;
pub mod peers;
mod polled;
pub mod port;
pub mod prefaced;
pub mod processes;
pub mod property;
pub mod published;
pub mod qemu;
pub mod received;
pub mod run;
pub mod screen;
pub mod served;
pub mod shallow;
pub mod sockets;
pub mod stepped;
pub mod systemd;
pub mod timed;
pub mod timeout;
pub mod told;
pub mod transcript;
pub mod variants;
pub mod waited;
pub mod watched;
pub mod wire;
pub mod zfs_answers;
