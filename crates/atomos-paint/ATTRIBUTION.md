# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | - | Apache-2.0 OR MIT |

This crate, the display list and its rasteriser of atomos's PDF engine and
drawing kit ([decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
§2-§4), draws through **vello_cpu** 0.5.0 (repository
<https://github.com/linebender/vello>, Apache-2.0 OR MIT), linked as
published, not adopted. hayro (repository <https://github.com/LaurenzV/hayro>,
Apache-2.0 OR MIT), whose `hayro` crate draws its interpreter's output with
vello_cpu, was read at upstream commit
`abc33a272b68c018b12c9f56b918925fe97e54d4` (2026-12-22) for how it uses
vello_cpu; both are named here as the origin only.

What it takes from hayro is behaviour, read and rewritten, not code:

| Upstream file | What is followed | atomos file |
| --- | --- | --- |
| `hayro/src/glyph_cache.rs` | a glyph's coverage drawn once at a quantised size and sub-pixel offset and reused | `src/raster/glyph.rs` |
| `hayro/src/mask.rs` | a soft mask drawn as a scene of its own and read as alpha or as luminosity | `src/raster/draw.rs` |
| `hayro/src/tiling.rs` | a tiling pattern's cell drawn into a texture repeated as an image paint | `src/raster/draw.rs` |

Where it departs from hayro, deliberately: every region is drawn as blocks
of one fixed grid, so tiles equal the whole page by construction; knockout
and non-isolated groups are drawn, the nearest form named where vello_cpu
has no exact one, which hayro leaves out; every buffer is reserved from the
document's budget, a request's generation stops the work, and glyph
coverage and images are entries of the document's one store; colours keep
their source space. Its code and its tests are atomos's.

## Licence

This crate is Apache-2.0. It holds no code of hayro's or vello's.
