// SPDX-License-Identifier: Apache-2.0

//! What the forecast service is held to: the connections it answers at
//! once, and the memory and the tasks its unit lets it have. The service
//! admits by them (`atomos_forecasts::program`), and the `desktop` module,
//! which writes the service's unit, writes its `MemoryMax=` and
//! `TasksMax=` again, its test holding the two equal to these -- one
//! definition, so that neither links the other (CONTRIBUTING section 5d
//! rule 4).

/// The most connections the service answers at once: as many as [`TASKS`]
/// holds three threads for, beside the one that accepts -- two people's
/// [`CONNECTIONS_A_USER`].
pub const CONNECTIONS: usize = 8;

/// The most connections of one user's the service answers at once.
pub const CONNECTIONS_A_USER: usize = 4;

/// The most memory the service's unit lets it hold, in mebibytes
/// (`MemoryMax=`). Measured on 2026-12-21, the release program in a scope
/// of its own, MET stood for on the loopback: sixteen connections at once
/// -- twice the [`CONNECTIONS`] it admits since 2026-12-29 -- two users'
/// eight, each asking for a cell of its own and answered with the largest
/// answer it reads -- 200 steps, a mebibyte unpacked, packed in gzip's
/// stored blocks to a mebibyte too, so that both are held -- peaked at
/// 65.4 MiB charged to the cgroup and 71.3 MiB resident (`VmHWM`); one
/// connection at 6.3 and 14.5 MiB; sixteen answered from the cache alone at
/// 32.7 MiB. 96 leaves 34 % above the larger; the service's memory test
/// holds its [`CONNECTIONS`], packed both ways, under it.
pub const MEMORY_MEBIBYTES: u64 = 96;

/// The most tasks the service's unit lets it have (`TasksMax=`): the
/// thread that accepts, a thread for each of its [`CONNECTIONS`], a thread
/// for each of their lookups of MET's name (atomos-https's client resolves
/// on a thread of its own to hold its deadline), and as many again for
/// lookups a deadline gave up on, which run on until the resolver answers.
/// A thread past them is not started, and its connection is answered
/// `TooMany`. The sum is what the workload's bound of tasks leaves it on a
/// desktop of the least memory (decision 0152 section 4: 96 at 1 GiB, of
/// which the desktop's other units declare 70).
pub const TASKS: usize = 1 + 3 * CONNECTIONS;
