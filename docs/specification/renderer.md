# Specification: the user interface's renderer

The requirements of the renderer, which draws an application's scene into
a buffer on the graphics unit (`atomos-renderer`, roadmap M22.474,
[decision
0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)),
each once, with a stable identifier that is never reused (decision 0259:
the test strategy's specification, a page per area). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-RENDERER-<n>`. The renderer draws the scene its own
application built, through `atomos-graphics`' OpenGL ES 3 context (the
owner, 2026-12-26, D-20261226-1651); an application draws on the graphics
unit alone (D-20261226-1714), so a fault is a window drawn wrongly or not
at all, visible.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-RENDERER-1 | The renderer shall draw on a context of OpenGL ES 3.0 or newer, robust where the display offers `EGL_EXT_create_context_robustness`, and if the graphics unit offers no OpenGL ES 3.0, then the context shall be refused saying "the graphics unit offers OpenGL ES 3.0? no". | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | compatibility.interoperability | major | test: partition |
| REQ-RENDERER-2 | The renderer shall draw with four programs of its own -- a quad, a box shadow, a picture and an external picture -- and link at a frame only the programs that frame draws with and that are not yet linked, all given to the driver at once before the first is waited for. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | performance.time-behaviour | major | test: boundary, scenario |
| REQ-RENDERER-3 | The renderer shall draw a rounded rectangle's or a border's edges in bands along its corners and strips along its sides alone, its interior as a plain fill, and an opaque plain fill without blending wherever drawing it before the blended pieces of its batch changes no pixel. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | performance.resource-utilisation | major | test: partition, boundary, decision-table |
| REQ-RENDERER-4 | The renderer shall compute every shape in high precision, so that a shape taller than 4,096 pixels is drawn in its corner bands as exactly as a short one. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: boundary, metamorphic |
| REQ-RENDERER-5 | When a scene is drawn again into the buffer it was drawn into last, the renderer shall draw only the union of the bounds of the fragments and textures that changed, each rectangle of it under its own scissor, so that the frame equals the scene drawn whole; into another buffer, it shall draw the scene whole; and it shall count each frame's draws, draws without blending, programs bound, quads and damaged area. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | performance.time-behaviour | major | test: property, metamorphic, state-transition |
| REQ-RENDERER-6 | The renderer shall cut a rectangle clip whose edges lie on whole pixels by the scissor and any other clip in each piece it cuts -- a rounded clip whose edges lie on whole pixels only in the rows its corners reach, the rows between by the scissor --, cut a piece or a child's fragment that reaches past its fragment's bounds at them, and draw an opacity group, and a rounded clip inside another, apart and lay it over as a whole. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: partition, boundary |
| REQ-RENDERER-7 | The renderer shall place every quad by the references and the affine transforms above it, a fragment at its reference's whole-pixel origin as the window's coordinates would place it, and smooth every edge over one device pixel however the transforms turn or stretch it. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: partition, boundary, differential |
| REQ-RENDERER-8 | The renderer shall sample a texture as its format says -- red or blue first, with or without alpha -- and refuse a scene that names a texture it was not given. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: partition |
| REQ-RENDERER-9 | The renderer shall draw a box shadow as CSS Backgrounds and Borders Level 3 §7.1 does -- its blur a Gaussian of half the blur radius, its spread grown or shrunk, outside its box or inside it. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: partition, boundary |

REQ-RENDERER-1's floor is atomos's floor of a graphics unit
(D-20261224-1343): OpenGL ES 3.0, fences of the kernel's own and GBM
buffers with format modifiers, asked by one function of
`atomos-graphics` (`Context::floor`, `Renderer::floor`) for the
compositor and every application to call at their start; the
compositor's saying of what is missing comes with its move onto this
renderer. A robust context is told of a reset of the graphics unit
(`Context::reset`, `glGetGraphicsResetStatus`, OpenGL ES 3.2); its
caller, the application's runtime, then makes the renderer again from
its scene.

REQ-RENDERER-2's programs are hand-written, fixed and few (3 to 5); the
masks' program is the text's, and comes with roadmap M22.475
(uirenderer2). A driver with `GL_KHR_parallel_shader_compile` compiles
them on its own threads while the first frame is prepared.

REQ-RENDERER-3's bands keep the distance to a rounded edge, the costly
part of a shape, off the plain interior, which is most of its pixels.

REQ-RENDERER-5's damage is a frame's against the last frame drawn into
the same buffer; a buffer's age (`atomos-graphics`' `age.rs`) joins it
with the presentation of a window's buffers. The damaged rectangles are
joined into at most four.

The oracles: each program's pixels on llvmpipe, by hand from the
geometry and held as golden pictures (`tests/drawing.rs`, design C5);
damage drawn against the same scene drawn whole, a property over
generated frames (`tests/damage.rs`); the first frame's programs and
phases (`tests/start.rs`).
