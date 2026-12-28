// SPDX-License-Identifier: Apache-2.0

//! How much of the machine a program may use.

/// How much of the machine a service may use, and what of it is counted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Limits {
    /// A hard ceiling on memory, as systemd writes it: `512M`, `2G`.
    pub memory: Option<String>,
    /// A ceiling on processes and threads.
    pub tasks: Option<u32>,
    /// A share of one core, as a percentage: `50%` is half a core.
    pub cpu: Option<String>,
    /// How long it may run, as systemd writes a span: `30s`, `6h` -- a
    /// oneshot to its end (`TimeoutStartSec=`, its start being its run),
    /// any other from its start (`RuntimeMaxSec=`). Past it the unit
    /// fails, said as a timeout (decision 0051's rule, on the machine).
    pub time: Option<String>,
    /// A ceiling on open files, soft and hard alike (`LimitNOFILE=`): above
    /// systemd's 1024 where that is too few -- one for each client a daemon
    /// holds open --, or below it for a program that holds a known few,
    /// whose hard ceiling it lowers from systemd's 524288 as well -- a
    /// link's engine of the atomos Network Manager, before the program
    /// lowers its own.
    pub files: Option<u32>,
    /// Whether none of its memory may leave it -- neither for a swap device
    /// nor the kernel's compressed cache of one (`MemorySwapMax=0`,
    /// `MemoryZSwapMax=0`), nor as a core dump when it crashes
    /// (`LimitCORE=0`): for a service whose memory holds a secret, which a
    /// page swapped out or a dump written would leave on a device root
    /// reads.
    pub unswapped: bool,
    /// Whether what it reads from and writes to block devices is counted
    /// (`IOAccounting=`): said, beside its processor time and its memory
    /// peak, in the line systemd logs as it stops -- which systemd logs
    /// where a run read or wrote more than a mebibyte, however little it
    /// held. For a service that writes a device, so that each run says
    /// what it wrote and held at most, on a console that ends with it
    /// (measurement 0240).
    pub io_counted: bool,
    /// How much memory it may lock in, as systemd writes a size
    /// (`LimitMEMLOCK=`, soft and hard alike), the kernel's bound on what
    /// `mlock(2)` takes; the calls that lock are `@system-service`'s own
    /// (`@memlock` is in it in systemd 257), so no filter is added. For the
    /// one service that holds files in memory (decision 0400); none locks
    /// anything otherwise, and the bound is the kernel's default.
    pub locked: Option<String>,
}
