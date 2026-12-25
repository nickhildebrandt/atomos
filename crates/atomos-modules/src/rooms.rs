// SPDX-License-Identifier: Apache-2.0

//! How much each kind of step's programs may write (Q-308): each step that
//! runs one names its own room, from these or a room of its module's, and
//! none falls back on a default. A step that installs packages is given
//! more for what they weigh once the build has read the archive's index --
//! as its limit is ([`crate::limits`]) -- and these are what it needs
//! besides.

use atomos_modulekit::room::Room;

/// A step that installs packages, besides what each package adds: dpkg's
/// own records of them, what their maintainer scripts and triggers make --
/// caches, indexes, accounts -- and every file of the image those change,
/// which the overlay copies up whole before it is changed. Sized as the
/// limits are, five times the most measured, rounded up to a power of two
/// (measurement 0382): of four real builds, the most a step's programs
/// wrote past what its packages say they unpack to was 25.4 MiB, the
/// desktop's 165 packages; the most files, 8,859, the same step's.
pub const INSTALLS: Room = Room::mebibytes(128, 65_536);
