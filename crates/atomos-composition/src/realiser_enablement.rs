// SPDX-License-Identifier: Apache-2.0

//! The enablement's realiser (decision 0275 points 1 to 3; roadmap
//! M3.142): the link that says how a unit is started, as `systemctl
//! enable`, `add-wants`, `add-requires` and `mask` make it -- to the unit's
//! file by its absolute path, the machine's own or a package's, an
//! instance by its template's file, a masked unit to `/dev/null`. It writes
//! no text, and reaches the writer of a unit's not.
//!
//! | Start | Link | Target |
//! |---|---|---|
//! | wanted by, required by | `<by>.wants/<unit>`, `<by>.requires/<unit>` | the unit's file |
//! | an alias | the alias, of the unit's own type | the unit's file |
//! | masked | the unit's own name | `/dev/null` |

use atomos_objects::TreePath;

use crate::realise::{Body, Entry, Patch, Refusal, View};
use crate::resource::{Enablement, Mode, Start};

/// Where a package's units are, which an enablement of one links to by
/// their absolute path, as `systemctl enable` does.
const PACKAGED: &str = "/usr/lib/systemd/system";

/// Where the machine's own units are written, which an enablement of one
/// links to by their absolute path, as `systemctl enable` does.
const WRITTEN: &str = "/etc/systemd/system";

/// What a masked unit's link points to (`systemctl mask`).
const MASKED: &str = "/dev/null";

/// The entry `enablement` adds to the tree: its link, `root`'s.
///
/// # Errors
///
/// [`Refusal::Unmet`] for an alias of another type than its unit's.
pub(crate) fn realise(enablement: &Enablement, view: &mut dyn View) -> Result<Patch, Refusal> {
    let unit = &enablement.unit;
    let target = match &enablement.start {
        Start::Masked => MASKED.to_owned(),
        start => {
            if let Start::Alias(alias) = start
                && alias.kind() != unit.kind()
            {
                return Err(Refusal::Unmet(format!(
                    "{unit}: an alias names a unit of its own type, and {alias} does not \
                     (systemd.unit(5), Alias=)"
                )));
            }
            // The unit's file, the template's for an instance, where it
            // is: the machine's own, or a package's.
            let file = unit.file();
            if view.absent(&enablement.own()) {
                format!("{PACKAGED}/{file}")
            } else {
                format!("{WRITTEN}/{file}")
            }
        }
    };
    Patch::new().with(
        enablement.link(),
        Entry {
            body: Body::Link(TreePath::built(target)),
            mode: Mode::LINK,
            uid: 0,
            gid: 0,
        },
    )
}
