// SPDX-License-Identifier: GPL-3.0-or-later

//! What the service's tests share: a service manager of the test's own on
//! a bus of the test's own (atomos-testkit-bus'), and the service started on
//! it.

pub(crate) mod systemd;
pub(crate) mod world;
