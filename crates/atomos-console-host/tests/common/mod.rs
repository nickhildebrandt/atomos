// SPDX-License-Identifier: GPL-3.0-or-later

//! What the service's tests share: a bus of the test's own, a service
//! manager of the test's own on it, and the service started on it.

pub(crate) mod bus;
pub(crate) mod systemd;
pub(crate) mod world;
