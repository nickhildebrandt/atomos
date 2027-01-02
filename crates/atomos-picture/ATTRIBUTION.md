# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| glycin | git+https://gitlab.gnome.org/GNOME/glycin | 2.2.6 | - | MPL-2.0 OR LGPL-2.1-or-later |

This crate, the program's side of the decode helper of the atomos Desktop
(decision 0247), takes the place of the client of **glycin** (repository
<https://gitlab.gnome.org/GNOME/glycin>), the sandboxed image loading GNOME
uses, as the crates `glycin` 2.2.6, `glycin-core` 4.0.5, `glycin-common`
2.0.0 and `glycin-utils` 5.0.1 publish it (MPL-2.0 OR LGPL-2.1-or-later).
GNOME is named here as the origin only.

What it takes from upstream is behaviour, read and rewritten, not code:

| Upstream file | What is followed | atomos file |
| --- | --- | --- |
| `glycin-core/src/api/loader.rs` (`validate_frame`) | a frame held to its header before a pixel is read: its size, its planes packed one after another, its memory's length | `src/client/mod.rs` (`checked`, `sealed`) |
| `glycin-utils/src/memory/shared.rs` | the pixels in a memory file sealed against every change before the client reads them | `src/client/mod.rs` (`SEALS`, `sealed`) |
| `glycin-common/src/memory_format.rs` | a frame's memory format, its channels, alpha and sample bits, said in its header | `src/protocol.rs` (`Header`, `read_layout`, `read_sample`, `read_alpha`) |

Where it departs from upstream, deliberately: the transport is a datagram
socket pair of fixed binary messages (the archive reader's kind, roadmap
M12.26), not peer-to-peer D-Bus; the metadata is the record of atomos's
one reader (decision 0233), re-read by the client, not the loader's own
key-value lists; and colours are managed in the helper, not converted to
sRGB in the client (`glycin-core/src/icc.rs` clips a wide gamut, which the
image editor's colour policy does not, research §7.4); and the client makes
the frame's memory, hands it to the helper beside the request and seals it
itself, where glycin's loader makes and seals it and hands it back: a
descriptor's send is refused while its sender's user has more in flight
than the sender may open, and the helper may open eight (decision 0247,
§3 as amended 2026-12-23).

## Licence

This crate is GPL-3.0-or-later, as every crate of the atomos Desktop is
(decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`. It holds no
code of glycin's, so glycin's licence binds none of it; it is named here
for what was learned from it.
