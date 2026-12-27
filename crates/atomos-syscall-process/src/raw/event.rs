// SPDX-License-Identifier: Apache-2.0
//
// The call follows rustix 1.1.6's libc backend (`backend/libc/event`) by Dan
// Gohman and the rustix contributors, under the Apache License 2.0
// (ATTRIBUTION.md).

//! Waiting for descriptors: poll(2), the one wrapper of the call.

use super::checked;
use crate::Errno;

/// `ppoll(2)`, with no signal mask: `None` waits for as long as it takes.
pub(crate) fn ppoll(
    descriptors: &mut [libc::pollfd],
    timeout: Option<&libc::timespec>,
) -> Result<usize, Errno> {
    let timeout = timeout.map_or(std::ptr::null(), std::ptr::from_ref);
    let count = libc::nfds_t::try_from(descriptors.len()).map_err(|_| Errno::INVAL)?;
    // SAFETY: SC-3 and SC-4 -- the slice of `pollfd`s the call reads and
    // writes the answers into, and its length; each descriptor in it is
    // borrowed for the slice's life by `event::PollFd` (SC-2). The timeout
    // is a borrowed `timespec` or null, and the signal mask is null, which
    // the call takes as "unchanged".
    let ready = checked(unsafe {
        libc::ppoll(descriptors.as_mut_ptr(), count, timeout, std::ptr::null())
    })?;
    Ok(usize::try_from(ready).unwrap_or(0).min(descriptors.len()))
}
