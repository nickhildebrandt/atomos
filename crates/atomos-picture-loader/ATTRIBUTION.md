# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| glycin | git+https://gitlab.gnome.org/GNOME/glycin | 2.2.6 | - | MPL-2.0 OR LGPL-2.1-or-later |

This crate, the decode helper of the atomos Desktop (decision 0247), takes
the place of the loaders of **glycin** (repository
<https://gitlab.gnome.org/GNOME/glycin>), the sandboxed image loading GNOME
uses, as the crates `glycin` 2.2.6, `glycin-core` 4.0.5 and `glycin-utils`
5.0.1 publish it (MPL-2.0 OR LGPL-2.1-or-later). GNOME is named here as
the origin only.

What it takes from upstream is behaviour, read and rewritten, not code:

| Upstream file | What is followed | atomos file |
| --- | --- | --- |
| `glycin-utils/src/memory/shared.rs` | the frame written into a memory file; here the program makes and seals it (`atomos-picture`'s `src/client.rs`), and the helper only writes into it | `src/memory.rs` |
| `glycin-core/src/icc.rs` | the ICC profile a picture embeds applied with `moxcms`, a profile that does not read ignored | `src/colour.rs` |
| glycin's loader for JPEG and PNG (`glycin-loaders/glycin-image-rs`) | the decoders, `zune-jpeg` (through atomos's one JPEG decoder, `atomos-jpeg`) and `png`, the memory-safe Rust ones (decision 0235) | `src/decode/` |

The transport `src/memory.rs` hands its frames to,
`atomos-confinement`'s `src/frame.rs` (Apache-2.0), follows no upstream
file: it was written anew from the protocol of decision 0247 and the
manual pages `memfd_create(2)` and `fcntl(2)` (file sealing), and holds
neither glycin's code nor its text.

Where it departs from upstream, deliberately: the helper confines itself
with `atomos-confinement`'s layers -- its limits, no new privileges,
Landlock without paths and a seccomp allow-list that is the trace of its
reference work (decision 0139) -- rather than bubblewrap and glycin's own
filter; the first frame is the picture decoded at the smallest scale of its inverse
DCT that holds it, never resized in the helper -- the program scales it as it
draws (decision 0247, §6, as decision 0421 point 7 amends it); the colours are
managed in the helper by the image editor's policy (research §7.4) -- sRGB and Display P3
kept, any other profile converted into BT.2020's primaries at sixteen bits
-- not converted to sRGB in the client; the metadata is read by the one
reader (decision 0233); and the helper writes the frame into a memory file
the program made and seals, and hands over no descriptor (decision 0247,
§3 as amended 2026-12-23). Its own code, its list of system calls
(`data/system-calls`) and its tests are atomos's.

## Licence

This crate is GPL-3.0-or-later, as every crate of the atomos Desktop is
(decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`. It holds no
code of glycin's. It links the crate `png` (MIT OR Apache-2.0), through `atomos-jpeg`
(Apache-2.0) `zune-jpeg` and `zune-core` (MIT OR Apache-2.0 OR Zlib), and, through `atomos-colour`,
`moxcms` and `pxfm` (BSD-3-Clause OR Apache-2.0) statically, used as published, not adopted.
