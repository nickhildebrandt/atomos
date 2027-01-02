# Specification: colour

The requirements of atomos's one description of pixels in memory and of
their colour, `atomos-raster` (roadmap M22.686; [decision
0421](../decisions/0421-one-picture-library-of-atomos-s-own.md) point 1):
a raster made only where its planes hold its form, every bound its own;
and of atomos's one owner of colour transforms,
`atomos-colour` (roadmap M22.637; [decision
0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)),
where they are its own arithmetic rather than its ICC engine's: Y'CbCr
converted to R'G'B' and back by the code points of ITU-T H.273 (V4,
07/2024) -- the matrix coefficients, the range and where the chroma lies --
for the renderers' programs, which take their coefficients from it, and
for the processor's conversion of a frame's planes, which the converter
on a machine without a graphics card is made by and the tests of the
card's conversion take as their oracle. Each requirement once, with a stable identifier that
is never reused (decision 0259). A test names the requirement it verifies
in the first line of its doc comment, as `Verifies: REQ-COLOUR-<n>`. A
fault shows a picture in wrong colours, visibly, and a frame's samples
come from a decoder of a file anybody may send, read inside its caller's
confinement: the integrity level is major.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-COLOUR-1 | atomos-colour shall convert Y'CbCr code values to R'G'B' and back by H.273's equations 27-38 and 45-50 for the matrix coefficients 0, 1, 4, 5, 6, 7 and 9, in limited and full range, at every depth from 8 to 16 bits, rounding half away from zero and clipping into the depth, so that every code decoded and encoded again is itself. | M22.637; [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); ITU-T H.273 (V4) clause 8.3 | in force | functional.correctness | major | test: partition, boundary, property, differential |
| REQ-COLOUR-2 | If a conversion is asked for a number H.273 reserves, for matrix coefficients other than 0, 1, 2, 4, 5, 6, 7 and 9, or for a depth outside 8 to 16 bits, then atomos-colour shall refuse it, naming the reserved number as reserved, the code point and its name, or the depth. | M22.637; ITU-T H.273 (V4) tables 4 and 8 | in force | functional.correctness | major | test: partition, boundary |
| REQ-COLOUR-3 | Where a picture's matrix coefficients are unspecified, atomos-colour shall take BT.601's for a picture lower than 720 rows and BT.709's for one of 720 rows or more, as Firefox and Chromium take them, and shall refuse to convert by unspecified coefficients unresolved. | M22.637 | in force | compatibility.interoperability | major | test: boundary, partition |
| REQ-COLOUR-4 | atomos-colour shall give the coefficients of a code point, range and depth as one affine map each way, the one its own conversion applies, for every renderer's programs to take. | M22.637; [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) | in force | functional.correctness | major | test: partition |
| REQ-COLOUR-5 | When a raster's planes of Y'CbCr are converted on the processor, atomos-colour shall upsample 4:2:0, 4:2:2, 4:1:1 and 4:4:0 chroma bilinearly from where H.273's table 8 places its samples -- a span of other than two luma samples sited in halves of the span from its first luma sample to its last -- an edge's sample repeated past the edge, convert by the coefficients and transform into the caller's profile, and shall refuse a raster not of three planes of integer samples, samples of another depth than the conversion's, the identity's planes subsampled and a transform not of RGB into RGB, naming which. | M22.637; M22.686; ITU-T H.273 (V4) clause 8.7 | in force | functional.correctness | major | test: partition, boundary, property, metamorphic |
| REQ-COLOUR-6 | atomos-raster shall make a raster only where its planes hold its form exactly -- as many planes as its layout has, each stride a whole number of samples and no shorter than a row, each plane ending where its last row ends, a chroma plane of each subsampling as large as its luma plane's sides divided by the factors and rounded up -- and shall refuse any other, naming the plane and the reason. | M22.686; [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); ITU-T H.273 (V4) clause 8.7 | in force | functional.correctness | major | test: property, boundary, partition |
| REQ-COLOUR-7 | atomos-raster shall refuse a raster with a side outside 1 to 65,535 or more than 2^28 pixels, an alpha its layout does not carry or a layout's alpha unsaid, sixteen-bit samples of other than 9 to 16 significant bits, colourants outside 1 to 32, and a colour that cannot describe its samples -- code points other than the identity's beside grey or RGB, a colour of its own beside CMYK or colourants, planes of Y'CbCr without their code points -- naming the reason. | M22.686; [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md) | in force | functional.correctness | major | test: partition, boundary, property |
| REQ-COLOUR-8 | atomos-raster shall hold a closed form of a colour to its bounds: chromaticities inside the diagram, a named transfer that is specified, one or three sampled curves of 2 to 4,096 entries from nought to one each, and a table of colours of 2 to 33 samples a side with as many finite colours as the side cubed, refusing any other by name. | M22.686; [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md) | in force | functional.correctness | major | test: boundary, partition |
| REQ-COLOUR-9 | atomos-raster shall refuse an animation's frame past its 10,000th, a frame whose bytes take its frames past the budget of its request, and a frame that does not lie on its canvas, keeping the frames before it. | M22.686; [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md) | in force | reliability.fault-tolerance | major | test: boundary |
| REQ-COLOUR-10 | atomos-raster shall read every number H.273 defines for colour primaries, transfer characteristics, matrix coefficients, the range flag and the chroma sample location type as its code point, and refuse every number H.273 reserves as reserved, naming its kind and number. | M22.686; ITU-T H.273 (V4) tables 2, 3, 4 and 8 | in force | functional.correctness | major | test: partition, boundary |
| REQ-COLOUR-11 | atomos-colour shall convert a codec's Y'CbCr and Adobe's YCCK -- interleaved samples of eight bits, and planes of floats each at its own depth -- by the conversion of REQ-COLOUR-1, rounding eight-bit results half away from zero and clipping them as ITU-T T.871 clause 7 does, so that atomos-jpeg's and atomos-jpeg2000's samples are converted in one place. | M22.686; ITU-T T.871 clause 7; ITU-T T.801 M.11.7.2 | in force | functional.correctness | major | test: partition, boundary, property |
