# Attribution

This crate, the display list of atomos's PDF engine and drawing kit
([decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
§2-§3, amended by [decision
0423](../../docs/decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md)),
is atomos's own: no program's code is taken into it. Its rasteriser drew
through **vello_cpu** 0.5.0 (repository <https://github.com/linebender/vello>,
Apache-2.0 OR MIT), linked as published, and followed how hayro (repository
<https://github.com/LaurenzV/hayro>, Apache-2.0 OR MIT) used it, read at
commit `abc33a272b68c018b12c9f56b918925fe97e54d4`; both left with the
rasteriser (decision 0423, roadmap M22.708).

## Data

- `tests/golden/frozen/`: every scene the rasteriser's tests drew, drawn
  once more by vello_cpu 0.5.0 before the rasteriser was removed -- each
  scene's record (its request, the forms drawn only approximately, and its
  list) and its pixels, premultiplied RGBA in a portable arbitrary map
  compressed by gzip. The pixels are vello_cpu's output for atomos's own
  scenes; no code or data of vello's is in them. The tests read them as the
  oracle of the drawers that follow (decision 0423 point 3).
