# 0430 -- Every surface shown in the panel's own colours, by the CRTC's colour matrix or a pass of the composition; HDR content's one mapping to an ordinary display

**Date:** 2026-12-28 · **Status:** accepted: the owner's answer to r80-5,
(a), "automatisch richtig darstellen", HDR content shown rightly, quick,
safe and stable, HDR output out (2026-12-27 15:26, D-20261227-1526-28);
the means are the block screencolour's; item 7's method the coordinator's
ruling of 2026-12-28 13:05 on the review's finding 2 · **Evidence:**
colour-science 0.4.7 (the matrices, PQ and HLG), `edid-decode` (the EDIDs'
colours), the test laptop's EDID (fuzz/corpus/read_edid), Report ITU-R
BT.2446-1 (2021) and Report ITU-R BT.2408-8 (2024), and item 7's table,
computed apart from atomos-colour · roadmap M22.391 · **Amends:**
nothing; HDR output stays struck (D-20261225-0414-6)

## Context

atomos's compositor composes every surface in sRGB and hands the frame to
the panel unchanged (docs/planning/performance.md, layer Rendering). A
panel whose primaries are wider than sRGB's shows every sRGB pixel too
saturated -- "photos too colourful", skin reddish --, one narrower than
sRGB's too pale. The owner asked for colours shown rightly, automatically,
with no setting (r80-5 (a)), and for HDR content -- PQ and HLG pictures and
videos -- shown rightly on an ordinary panel, quick, safe, stable and
reliable; HDR output itself, `wp_color_management_v1` for clients and HDR
signalling to the panel, stays out (D-20261225-0414-6, -1526-28).

The test laptop's panel (HP EliteBook 650 G10) is narrow: its EDID states
red 0.5752 0.3457, green 0.3467 0.5723, blue 0.1582 0.1172 -- about 45 % of
NTSC's area, smaller than sRGB's. The case the question was asked for, a
wide panel (Display P3 and wider: Apple's, most OLED laptops'), is held by
real EDIDs from the Linux Hardware Project's collection.

## Decision

1. **The panel's colours come from its EDID, read by the one reader**
   (`atomos-hardware`'s `edid`): the base block's chromaticities, ten bits a
   coordinate, and its feature bit that declares sRGB the default colour
   space; a `DisplayID` 2 extension's Display Parameters block's native
   chromaticities, twelve bits, CIE 1931 alone. Each extension block is
   read under its own checksum, and a `DisplayID` section under its own
   checksum and lengths: one that fails leaves the colours unread whole --
   the monitor is still known by its base block. Where `DisplayID` states a
   gamut, it is taken where it agrees with the base block's within two of
   the base block's steps, and the EDID is taken to state no gamut where it
   does not. CTA-861's Colorimetry block is not read: it names the
   colorimetries the display accepts in a signal, which atomos never sends.
   `DisplayID` 1's Color Characteristics block is not read: it names
   primaries and white points of temporal or spatial colour without saying
   which are the panel's native ones.
2. **The mapping is a linear-light matrix of sRGB onto the panel's
   primaries**, the white adapted by Bradford (atomos-colour's `gamut`:
   SMPTE RP 177's normalised primary matrices, the Bradford transform of
   ICC.1:2022 Annex E, in `f64`, held to colour-science's within 1e-6). The
   white stays the panel's white, a grey stays its grey, only
   chromaticities move; the transfer stays sRGB's both ways, so that what a
   panel does with a grey is what it did before.
3. **It runs on the card, in the CRTC's colour pipeline where the CRTC has
   it**: `DEGAMMA_LUT` takes sRGB's transfer off, `CTM` maps, `GAMMA_LUT`
   puts the transfer back, each a blob of the sizes the driver names, set
   with the mode in the one atomic commit that sets everything; a CRTC of
   no head, or of a head not mapped there, has each of the three it has set
   to nought, so that nothing another program left stays. The pipeline maps every plane
   the CRTC shows, the pointer's too. It costs no frame time: the display
   engine applies it as it scans out. **Where the CRTC has not the whole
   pipeline** -- amdgpu's display engines before DCN name no
   `DEGAMMA_LUT` -- **or the device refuses it** -- will not hold its
   tables, or refuses them in a test commit of the configuration it takes
   without them, at any number of heads the fit tries --, the same matrix
   runs, for that head until its step or its CRTC changes, in a pass of
   the composition on the card: the frame is composed, by its damage as
   before, into a canvas of the head's size, and one draw of a shader
   (`atomos-graphics`'s `Frame::draw_mapped`: sRGB's transfer off, the
   matrix, the transfer on, in `highp` where the GPU has it) puts the
   canvas, mapped, over the whole of the surface's buffer. It costs one
   full-screen draw a frame on those heads alone. The pointer on a cursor
   plane is not mapped there: its black, white and greys need no mapping.
4. **Out of gamut:** onto a wider panel nothing is (sRGB's cube lies inside
   Display P3's and BT.2020's: a test). Onto a narrower one, a colour
   outside the panel's gamut is clipped channel by channel -- by the
   pipeline where it clamps before `GAMMA_LUT`, by the pass always; a
   perceptual mapping would need a three-dimensional table, which the
   CRTC's properties have not.
5. **No mapping, with the reason said once**, where the monitor needs
   none or the mapping would be a guess: no EDID that reads; colours that
   do not read; the sRGB default declared (QEMU's virtual panel declares
   it); primaries within one ten-bit step of sRGB's in every coordinate;
   two gamuts stated; a gamut no display has (a corner off the diagram,
   the primaries not red, green and blue in their places, their triangle
   under a quarter of sRGB's -- the narrow panels of cheap laptops span
   some 63 %, and a lying EDID's primaries huddled about its white would
   stretch every colour --, the white outside their triangle, a matrix
   with a coefficient past two -- BT.2020's onto sRGB's reaches 1.66, a
   lying EDID's white a hair inside an edge tens --; an EDID of nought
   chromaticities is one). The last two and a colour block that
   does not read are said as warnings, and so is an EDID that declares
   sRGB and states primaries further than 0.03 from sRGB's in a
   coordinate -- E-EDID 1.4 has the colour characteristics be sRGB's
   where the bit is set, and 0.03 is the tolerance panel makers' data
   sheets give their chromaticities --, said with the primaries, and a
   device's refusal of the CRTC's pipeline, which the pass then takes over
   (detect and warn, D-20261223-0423-2): a monitor is never given up, and
   never shown by a wrong mapping, for its colours. A refusal of a mode's
   own blob is the mode set's refusal, and flags no colours.
6. **Nothing to set.** No setting, no switch: the panel's EDID decides.
   GNOME's Colour panel gives each display an ICC profile, by default the
   automatic one colord makes of its EDID, and lets the person assign
   another, measured with a colorimeter. atomos sets nothing: the owner
   asked for the right colours automatically and with no setting (r80-5
   (a)), the EDID's figures give them without a profile, and what GNOME
   offers is the upper bound of the desktop's settings, never a list to
   fill (CONTRIBUTING §11b, D-20261223-0251-3). The desktop takes no
   display profile; a person's measured profile is a decision of its own,
   not a field added here.
7. **HDR content's one mapping to an ordinary display** is atomos-colour's
   `tone`: ST 2084's PQ and BT.2100's HLG with its OOTF on the 1000 cd/m^2
   reference display give display light in cd/m^2, and Report ITU-R
   BT.2446-1's conversion method C (section 6.1.4) maps its luminance, each
   pixel's chromaticity kept (equations 11 to 13; the crosstalk's alpha at
   nought, which section 6.1.2 allows): `k1 Y` below an inflection,
   `k2 ln(Y / inflection - k3) + k4` above it, value and slope continuous
   there (equations 5, 7 and 8). The Report derives its parameters from
   its conditions for its intent -- a 1000 cd/m^2 HLG picture onto a 100
   cd/m^2 SDR display, equation 10, which `Curve::derived` reproduces to
   its five places -- and says another intent derives others. The
   desktop's are three conditions:
   - **the gain is the SDR rendering's**: one over 203, so that HDR
     reference white (BT.2408-8 Table 1, 203 cd/m^2: diffuse white, a
     sheet of paper) is the panel's white -- the inverse of the
     display-referred mapping of SDR into HDR, BT.2408-8 section 5.1 --
     and a grey card's, skin's and every mid tone's light is where the
     SDR rendering of the picture has it, up to the inflection;
   - **reference white lands at 95 % of the panel's white light**: within
     5 % of the white beside it. The Report asks "approximately 95 % SDR
     signal level" of method C (section 6), a signal, 88 % of the light by
     BT.1886's 2.4, which would leave paper a step greyer than a white
     window; the desktop holds the light;
   - **the inflection is where the content's mastering peak lands on the
     panel's white**, solved for each peak (1000 cd/m^2 where the content
     states none), at or above 110 cd/m^2, the top of BT.2408-8 Table 2's
     lightest skin: nothing is clipped, and only what lies above it is
     rolled off -- above 187.8 cd/m^2 for a 1000 cd/m^2 master, 188.9 for
     a 4000. A peak below 215.9 cd/m^2 leaves no room for the roll-off:
     it is shown by the gain alone, what little lies above reference white
     at the panel's white.

   **The methods compared**, by numbers over a ramp -- BT.2408-8's grey
   card (26 cd/m^2), skin (65 and 110, Table 2's lightest), HDR reference
   white (203), two highlights and a 4000 cd/m^2 master's peak -- in % of
   the panel's white light, each method's own published formula computed
   apart from atomos-colour (Python, the block's review, 2026-12-28):

   | Master | Method | 26 | 65 | 110 | 203 | 500 | 1000 | 4000 |
   | --- | --- | --- | --- | --- | --- | --- | --- | --- |
   | -- | the SDR rendering, L / 203 (the reference) | 12.8 | 32.0 | 54.2 | 100 | 100 | 100 | 100 |
   | 1000 | BT.2408-8 Annex 5's EETF into 203 cd/m^2 | 12.8 | 32.0 | 53.2 | 78.3 | 98.0 | 100 | 100 |
   | 1000 | the same EETF into 348 cd/m^2, its knee at reference white, over 348 | 7.5 | 18.7 | 31.6 | 58.3 | 95.6 | 100 | 100 |
   | 1000 | BT.2446-1 method A | 7.2 | 15.8 | 24.5 | 40.6 | 73.1 | 100 | 100 |
   | 1000 | BT.2446-1 method C, equation 10, clipped at white | 21.8 | 54.5 | 76.2 | 90.7 | 100 | 100 | 100 |
   | 1000 | **BT.2446-1 method C, the desktop's** | 12.8 | 32.0 | 54.2 | 95.0 | 98.8 | 100 | 100 |
   | 4000 | BT.2408-8 Annex 5's EETF into 203 cd/m^2 | 12.8 | 30.7 | 45.1 | 63.0 | 85.3 | 95.4 | 100 |
   | 4000 | the same EETF into 556 cd/m^2, over 556 | 4.7 | 11.7 | 19.8 | 36.5 | 70.8 | 90.3 | 100 |
   | 4000 | BT.2446-1 method A | 3.6 | 7.5 | 11.3 | 17.9 | 34.6 | 54.2 | 100 |
   | 4000 | BT.2446-1 method C, equation 10, clipped at white | 21.8 | 54.5 | 76.2 | 90.7 | 100 | 100 | 100 |
   | 4000 | **BT.2446-1 method C, the desktop's** | 12.8 | 32.0 | 54.2 | 95.0 | 97.7 | 98.6 | 100 |

   The desktop's method C is the one that holds reference white within 5 %
   of the panel's white, keeps the grey card and every skin tone exactly
   where the SDR rendering has them, and rolls off only what lies above
   188 cd/m^2. The EETF (BT.2390 up to its -8, BT.2408-8 Annex 5 since)
   into the panel's white keeps the mid tones but shows paper at 78 % --
   63 % for a 4000 cd/m^2 master --, grey beside the white of every SDR
   window; normalised so that its knee holds reference white, it shows the
   whole picture darker than its SDR rendering, paper at 58 % and 36.5 %.
   Method A's perceptual curve, made for a 100 cd/m^2 SDR display from a
   picture's full range, darkens paper to 41 % and 18 %. Equation 10's
   parameters are made for SDR at 100 cd/m^2 with its skin at 70 % SDR:
   on the desktop they lift grey and skin far above the SDR rendering and
   clip from 333 cd/m^2. Method B gives a curve by an example and no
   closed formula, so it is not compared. The price of the desktop's
   choice is in the highlights: 188 to 1000 cd/m^2 share the top 7.5 % of
   the panel's light, so that bright clouds and lamps keep their order
   but little of their gradation.

   The functions are the reference the programs on the card take a curve's
   five numbers from (`Curve::for_display`, once for a picture's
   mastering peak) and copy the mapping of (`Curve::shown`) -- the UI
   renderer's texture program and atomos Media's renderer --, and a test
   of each holds its copy to them; nothing maps HDR on the processor at
   display. A gain map (ISO 21496-1) needs no decode for display: on an
   SDR panel its weight is nought and the SDR base is shown.

   **What is to be looked at on the test laptop's panel**, with the first
   image that carries a renderer of it: an HDR photograph holding a sheet
   of white paper, shown beside a white window -- the paper as white as the
   window, no grey step between them; a face and a grey card in it as in
   the same picture's SDR version; its bright sky and lamps brighter than
   the paper, in order, none a flat white patch where the picture shows
   detail; no hue turning in saturated highlights; and an HLG video's skin
   as the SDR broadcast of it shows it.

## Alternatives

- **The mapping in the composition pass on every head**: costs a
  full-screen draw on every frame, where the CRTC's pipeline costs
  nothing; kept for the CRTCs without it.
- **No mapping where the CRTC has not the pipeline**: amdgpu's display
  engines before DCN, within 1.0's hardware scope, have a `CTM` and a
  `GAMMA_LUT` but no `DEGAMMA_LUT`, and a matrix on encoded values is
  wrong; their wide panels would show sRGB too saturated.
- **The matrix on the CRTC with its `GAMMA_LUT` alone and the composition
  decoding sRGB**: the composition would blend in linear light, which
  changes every edge and every translucent surface against today's; the
  pass keeps the composition as it is.
- **An ICC profile made of the EDID, through the ICC engine**: the same
  matrix by a longer way, the profile's fixed-point colorants rounding it
  to 1.5e-5; the standards' arithmetic is twenty lines and exact.
- **The EDID's gamma byte for the transfer**: one number, often a
  placeholder; using it would change every grey the person sees today,
  where the matrix moves chromaticities alone.
- **A colour-management protocol for clients** (`wp_color_management_v1`):
  out with HDR output (D-20261225-0414-6).

## Consequences

- A panel of a gamut other than sRGB's shows sRGB content rightly from its
  first frame; the journal says, once per monitor, the figures it is
  mapped by and whether by its CRTC or by a pass, or why it is not.
- A head mapped by the pass is drawn whole into its surface every frame:
  scanout's buffers get no partial frames there, and its frames cost a
  full-screen draw more (the laptop claim measures the CRTC's way; the
  pass's is the same GPU work as a full-screen frame of one texture).
- Pictures wider than sRGB are still made sRGB in the app before they
  reach the compositor (02-uirenderer3): on a wide panel a Display P3
  photograph shows sRGB's colours rightly, its colours outside sRGB
  clipped to sRGB's edge. Shown in their full gamut they would need
  values beyond sRGB's to reach this step: surfaces in extended-range
  linear half floats, composition in linear light. That waits for the
  coordinator's ruling between the image library's (a) and (b); until it,
  "every picture in its right colours" holds for every colour sRGB has.
- A mode set that maps a head's colours another way than the frame on its
  screen was drawn by -- the CRTC's refused or taken again, another
  panel's matrix -- has that head drawn whole at its next frame, asked of
  the session though nothing on it changed: no frame stays shown unmapped
  or mapped twice until the desktop changes.
- Seen on a real driver: the QEMU claim
  `on_a_wide_panel_without_a_colour_pipeline_every_pixel_is_mapped_by_the_pass`
  gives the virtio GPU's connector a Display P3 panel's EDID by
  `drm.edid_firmware`, which the machine's kernel reads in place of
  QEMU's, and holds every pixel of the screen to the one before mapped by
  its own matrix.
- HDR's mapping is the reference alone until the renderers copy it
  (02-uirenderer3, 05-mediarender1); its look on a panel is to be looked
  at with the first image that carries one (item 7).
- The sRGB transfer's tables are made by a copy of the transfer in the
  compositor's colour module until `atomos-contrast` holds the one CPU
  form (05-srgbonce), which moves it.
