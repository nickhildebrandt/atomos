// SPDX-License-Identifier: Apache-2.0

//! A bus of the test's own: atomos-testkit's, atomos's own broker as a
//! person's session bus, which the portal is on -- listening once it is
//! started, and nothing of the machine's read.

use std::time::Duration;

use atomos_testkit::timeout::Timeout;

pub(crate) use atomos_testkit::bus::Bus;

/// How long every answer on a bus is waited for.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();
