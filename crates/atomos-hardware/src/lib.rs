// SPDX-License-Identifier: Apache-2.0

//! The hardware an image needs and a machine has (Q-289, Q-318, Q-343, the
//! owner's decision of 2026-12-16): one place in the code for both, so that
//! the build, the installer, the updater on the machine and `atomos doctor`
//! judge a machine by one comparison.
//!
//! - [`requirements`]: what an image needs, at its minimum and its
//!   recommended level -- derived from its configuration by
//!   `atomos_config::requirements`, carried in its build's record and
//!   signed in its manifest, as two lines this module writes and reads;
//! - [`asked`]: what a configuration asks of a machine before the UKI its
//!   image is installed with is known, and the one rule that closes it over
//!   that UKI, which the build and atomos Setup both hold an image to;
//! - [`capability`]: what a processor and a platform can do, by name;
//! - [`graphics`]: the graphics cards a machine has, and which of them
//!   atomos 1.0 draws a session on (decision 0407);
//! - [`inventory`]: what a machine has, read from what its kernel says
//!   ([`sysfs`] and [`cpulist`] read the kernel's files) and what its
//!   processor answers ([`cpuid`]);
//! - [`disk`]: what each disk of the machine's own is -- its class,
//!   sectors, write cache, zone model, error recovery control, RAID,
//!   controller and place -- which the plan of its pools reads (Q-507);
//! - [`esp`]: the ESP the boot loader started the running machine from,
//!   the one carrier of its GUID on the disk its root is read from, and
//!   every other carrier beside it -- the one judgement the test daemon's
//!   claim of the machine's ID and the hardware harness's rollback trial
//!   hold a machine to (decision 0067, amended 2026-12-31);
//! - [`serial`]: a disk's serial, read once from what the kernel shows and
//!   spelled as udev spells it -- the one string the record, atomos
//!   Setup, the installer and a settings file all name a disk by;
//! - [`transport`]: what carries a disk, fixed in the machine or not -- the
//!   one definition the pools, the installer and the inventory share;
//! - [`fact`]: what a reading is -- known, not reported, unread, or a
//!   virtual machine's host's -- so that nothing is judged on less than a
//!   known fact;
//! - [`judged`]: the one comparison of the two, with the rules of
//!   [`fitness`] beyond the dimensions -- the processor's flaws
//!   ([`vulnerability`]), judged only on a machine of its own
//!   ([`hypervisor`]) -- whether the processor encrypts memory
//!   ([`memory_encryption`]) and the graphics cards amdgpu refuses under
//!   it ([`graphics`]);
//! - [`hwmon`] and [`edac`]: what the machine's own sensors and memory
//!   controllers say of its health -- the hardware monitors' alarms and
//!   temperatures against their critical marks, the controllers' counts of
//!   corrected and uncorrected errors -- which the health watch
//!   (`atomos-node-health`, roadmap M7.16) reads -- the kernel's
//!   announcement that a monitor came, went or changed is heard and read by
//!   atomos-syscall's one listener of them;
//! - [`devices`]: the devices a configuration may use, and which of them
//!   the system that runs has no driver for, by the image's driver tables
//!   ([`drivers`], the one reader of them, which decision 0310's choice of
//!   a USB interface's driver reads too);
//! - [`parts`]: what each part of a machine is -- maker, model, serial,
//!   firmware -- the record of its hardware every machine keeps and what
//!   changed between two of them (Q-594, M17.3), with the two structures
//!   of the firmware's it reads, [`smbios`]'s memory devices and
//!   [`signatures`]' Secure Boot databases;
//! - [`edid`]: what a display says it is -- its maker, product, serials,
//!   name, size and preferred timing -- read from its EDID by the one
//!   reader the compositor and the hardware test harness both use, and
//!   its serials taken out of it for a capture;
//! - [`memory`]: a share of the memory the machine has, which the kernel's
//!   tables an image sizes by it -- the ARC, the connection table -- are
//!   given at every start;
//! - [`throttling`]: what holds the machine's GPUs and processors back now,
//!   and what they counted of it -- the one reader of the hardware's
//!   throttling, with the binary metrics of an AMD GPU [`gpu_metrics`]
//!   reads (M7.83);
//! - [`redundancy`]: how many of its disks a pool survives by the standard,
//!   for its members' medium and count, and the layout that keeps a number
//!   -- the one table `validate`, the installation's plan and the pools'
//!   creation read -- and [`headroom`], the share of a pool kept free of
//!   every dataset by its members' medium (Q-509);
//! - [`free`]: the memory a machine has free now, its control group's room
//!   among it, which `atomos test` sizes how many machines it boots at once
//!   by;
//! - [`taken`]: what a virtual machine's host took from it over a span --
//!   its processors' steal, and the time none of them was accounted --
//!   which the test daemon says first in every failed answer;
//! - the readers of waiting (M7.93), which atomos-node's collector alone
//!   calls, at the pace its readers ask: [`pressure`], how much of the
//!   time work waited for the processor, memory, I/O and interrupts, and
//!   the trigger the kernel wakes when a stall is reached; [`processes`],
//!   the threads counted by what they do and by their control group, each
//!   waiting in the kernel by name; [`usage`], the load beside the runnable
//!   count, what reclaim cost and each processor's clock against the
//!   most it runs at; [`cgroups`], a control group's pressure, limit events, I/O
//!   and the files whose change the kernel notifies; [`network`], listen
//!   queues, retransmissions, backlogs and connection tracking;
//!   [`storage`], each block device's waits and in-flight operations and a
//!   file system's inodes beside its blocks -- each file read through
//!   [`kernel_file`], bounded, a file gone said apart from one refused.
//!
//! ```
//! use std::time::Duration;
//!
//! use atomos_hardware::pressure::{Threshold, Window};
//!
//! // A pressure trigger's threshold: a stall of a microsecond or more,
//! // at most its window, which is a multiple of two seconds up to ten.
//! let threshold = Threshold::new(Duration::from_millis(150), Window::Two)
//!     .expect("within its window");
//! assert_eq!(threshold.window().length(), Duration::from_secs(2));
//! assert_eq!(Threshold::new(Duration::from_secs(3), Window::Two), None);
//! ```
//!
//! ## Why it is a crate of its own
//!
//! The build side derives requirements and the target side holds an update
//! to them, and §5 lets neither reach the other: no crate both may reach
//! held the responsibility (§5d rule 28). It depends on nothing of this
//! project but `atomos-error`, the leaf every crate may reach, by which a
//! file of the hardware's throttling that does not read is said with every
//! cause under it (§5d rule 39); the one reader of the kernel's module
//! tables (`atomos-kernel-modules`, pure as it is); `atomos-syscall-process`,
//! whose one readers of `/proc/meminfo` and of a control group's bound and
//! what it holds say the memory a machine has free ([`free`]), whose
//! `control_group` is the one reader of a control group's `cpu.stat`,
//! `memory.stat` and `memory.events` and of every pressure file, the
//! machine's too, and whose error numbers tell a file gone from one
//! refused; `atomos-syscall`, for statvfs(3); and
//! `atomos-event-loop`, whose source a pressure trigger and a group's
//! notifying file are waited on as (M7.93). It reaches no process and no
//! network: what it reads, it reads under a root it is handed, and the
//! processor's answer to CPUID; the one cryptography library's SHA-256,
//! which [`parts`] takes a digest with, it is handed by its caller.

#![forbid(unsafe_code)]

pub mod asked;
pub mod capability;
pub mod cgroups;
pub mod cpuid;
pub mod cpulist;
pub mod devices;
pub mod disk;
pub mod drivers;
pub mod edac;
pub mod edid;
pub mod esp;
pub mod fact;
pub mod fitness;
pub mod free;
pub mod gpu_metrics;
pub mod graphics;
pub mod headroom;
pub mod hwmon;
pub mod hypervisor;
pub mod inventory;
pub mod judged;
pub mod kernel_file;
pub mod level;
pub mod memory;
pub mod memory_encryption;
pub mod network;
pub mod parts;
pub(crate) mod pci;
pub mod pressure;
pub mod processes;
pub mod redundancy;
pub mod requirements;
pub mod serial;
pub mod signatures;
pub mod smbios;
pub mod storage;
pub mod sysfs;
pub mod taken;
pub mod throttling;
pub mod transport;
pub mod usage;
pub mod vulnerability;

/// The finding atomos Setup ends on, nothing written, where a disk the
/// settings name holds anything -- an atomos installation, this machine's
/// own or another's, or anything else it recognises -- and its erasure was
/// not confirmed by the machine's name typed out at the console (roadmap
/// M8.50 as amended 2026-12-29): the catalogue's entry of that identifier
/// (decision 0154), which Setup -- a program that reaches no catalogue --
/// says by this one string, as the installer says a hardware shortfall by
/// its finding's ([`judged::Dimension::finding`]).
pub const ERASURE_UNCONFIRMED: &str = "erasure-unconfirmed";
