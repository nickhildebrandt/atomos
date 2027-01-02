// SPDX-License-Identifier: Apache-2.0

//! The pools' model's messages it says from more than one place, each said
//! here once, side by side (C-WARNINGS-2, CONTRIBUTING §6a): every other
//! line calls them.

use atomos_journal::Priority;
use atomos_journal::message::pools::{
    DATASET_MAKING, DATASET_RECORD_ABSENT, DATASET_RECORD_NOT_READ, DATASET_RECORD_NOT_WRITTEN,
    POOL_AS_GIVEN, POOL_BOUND, POOL_NOT_BOUND, POOL_RECORD_PLACE_LAID, POOL_RECORD_PLACE_REFUSED,
    POOL_ROOM_READ, POOL_ROOM_SHORT, POOL_SHARE_GIVEN, POOL_TRIMMED, POOL_UNHEALTHY, THING_LOST,
    THING_MADE, THING_NOT_MADE,
};

use crate::acts::Told;

/// Says in `told` that a pool, or its datasets' room, is as atomos gives
/// it, `line` saying which and how: information.
#[track_caller]
pub(crate) fn as_given(told: &mut Told, line: String) {
    told.say(Priority::Info, &POOL_AS_GIVEN, line);
}

/// Says in `told` that a dataset of a pool keeps less room than it is
/// given, or that its room could not be read, `line` saying which: an
/// error, and the act failed.
#[track_caller]
pub(crate) fn room_short(told: &mut Told, line: String) {
    told.fail(&POOL_ROOM_SHORT, line);
}

/// Says in `told` what the trim of a pool's disks did, `line` saying of
/// which: information.
#[track_caller]
pub(crate) fn trimmed(told: &mut Told, line: String) {
    told.say(Priority::Info, &POOL_TRIMMED, line);
}

/// Says in `told` that a pool is not healthy, `line` saying what of it:
/// an error, and the act failed.
#[track_caller]
pub(crate) fn unhealthy(told: &mut Told, line: String) {
    told.fail(&POOL_UNHEALTHY, line);
}

/// Says in `told` that the record of a pool's datasets was not read, `line`
/// saying why and what follows: an error. Where that fails the act, its
/// caller fails it ([`Told::failing`]).
#[track_caller]
pub(crate) fn record_not_read(told: &mut Told, line: String) {
    told.say(Priority::Error, &DATASET_RECORD_NOT_READ, line);
}

/// Says in `told` that a pool carries no record of its datasets, `line`
/// saying what follows: an error.
#[track_caller]
pub(crate) fn record_absent(told: &mut Told, line: String) {
    told.say(Priority::Error, &DATASET_RECORD_ABSENT, line);
}

/// Says in `told` that a dataset of a pool is made, `line` saying which and
/// why: a notice.
#[track_caller]
pub(crate) fn making(told: &mut Told, line: String) {
    told.say(Priority::Notice, &DATASET_MAKING, line);
}

/// Says in `told` that the record of a pool's datasets was not written,
/// `line` saying why: an error, and the act failed.
#[track_caller]
pub(crate) fn record_not_written(told: &mut Told, line: String) {
    told.fail(&DATASET_RECORD_NOT_WRITTEN, line);
}

/// Says in `told` that the diagnostic record's place was laid or taken
/// away, `line` saying which: information.
#[track_caller]
pub(crate) fn record_place_laid(told: &mut Told, line: String) {
    told.say(Priority::Info, &POOL_RECORD_PLACE_LAID, line);
}

/// Says in `told` that the diagnostic record's place was left as it is,
/// `line` saying why: an error, and the act failed.
#[track_caller]
pub(crate) fn record_place_refused(told: &mut Told, line: String) {
    told.fail(&POOL_RECORD_PLACE_REFUSED, line);
}

/// Says in `told` that a thing on a pool was made, `line` saying which:
/// information.
#[track_caller]
pub(crate) fn thing_made(told: &mut Told, line: String) {
    told.say(Priority::Info, &THING_MADE, line);
}

/// Says in `told` that a thing on a pool could not be made, `line` saying
/// which and why: an error.
#[track_caller]
pub(crate) fn thing_not_made(told: &mut Told, line: String) {
    told.say(Priority::Error, &THING_NOT_MADE, line);
}

/// Says in `told`, at `priority`, that a thing on a pool is lost, `line`
/// saying which and what of it.
#[track_caller]
pub(crate) fn thing_lost(told: &mut Told, priority: Priority, line: String) {
    told.say(priority, &THING_LOST, line);
}

/// Says in `told` how full a pool is, `line` saying of what: information.
#[track_caller]
pub(crate) fn room_read(told: &mut Told, line: String) {
    told.say(Priority::Info, &POOL_ROOM_READ, line);
}

/// Says in `told` that the datasets of a backed-up pool are bounded
/// together beside its snapshots' room, `line` saying below what:
/// information.
#[track_caller]
pub(crate) fn bound(told: &mut Told, line: String) {
    told.say(Priority::Info, &POOL_BOUND, line);
}

/// Says in `told`, at `priority`, that the datasets of a backed-up pool
/// are bounded by no quota that keeps its snapshots' room, `line` saying
/// why. Where that fails the act, its caller fails it
/// ([`Told::failing`]).
#[track_caller]
pub(crate) fn not_bound(told: &mut Told, priority: Priority, line: String) {
    told.say(priority, &POOL_NOT_BOUND, line);
}

/// Says in `told` that a machine a backup hub receives is bounded by its
/// share of the hub's pool, `line` saying which and below what:
/// information.
#[track_caller]
pub(crate) fn share_given(told: &mut Told, line: String) {
    told.say(Priority::Info, &POOL_SHARE_GIVEN, line);
}
