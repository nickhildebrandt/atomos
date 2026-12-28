// SPDX-License-Identifier: Apache-2.0

//! The download's realiser (decision 0275 points 1 and 2; roadmap M3.144,
//! its first part). A download is fetched outside every image
//! ([`crate::Place::Outside`]), into the one cache once for its digest
//! (Q-307, roadmap M15.13). The build resolves it before any step runs:
//! taken as the lock pins it -- its bytes fetched only when a file that
//! holds them is realised, from the cache or its address, held to the pin
//! -- or fetched now and pinned. Its realisation adds nothing to the tree;
//! it holds the download to a pin, so that a download the lock pins not is
//! refused where it is declared, not only at a file that reads it.

use crate::realise::{Patch, Refusal, View};
use crate::resource::Download;

/// What `download` adds to the tree: nothing, once the lock pins it.
///
/// # Errors
///
/// [`Refusal::Unmet`] for a download the lock pins not.
pub(crate) fn realise(download: &Download, view: &mut dyn View) -> Result<Patch, Refusal> {
    view.pin(&download.name).ok_or_else(|| {
        Refusal::Unmet(format!(
            "the download {} from {} is pinned by no lock: `atomos lock` pins it",
            download.name.text(),
            download.url.text()
        ))
    })?;
    Ok(Patch::new())
}
