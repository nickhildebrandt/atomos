# qpdf's reading of the crate's fixtures

What qpdf 12.2.0 (Debian trixie's `qpdf` and `libqpdf30` 12.2.0-1, under
Apache-2.0) says of five of the crate's fixtures, the reference that
`tests/differential.rs` holds the syntax to (decision 0254, roadmap M22.187).
qpdf is never installed on a build machine and never called by a test: these
outputs were made once, on 2026-12-23, in a throwaway `debian:trixie-slim`
container, and checked byte for byte against the same version unpacked (not
installed) on a build VM.

For each input `<f>` the container ran, from the directory holding it:

    qpdf --show-xref <f>          > <f>.xref.txt     2> <f>.xref.stderr.txt
    qpdf --show-npages <f>        > <f>.npages.txt   2> <f>.npages.stderr.txt
    qpdf --show-encryption <f>    > <f>.encryption.txt

of which this directory keeps the files the table below names.
The inputs are the crate's own fixtures, byte for byte the pdf.js test files
of the same names: `../filters/issue22486.pdf` and `../repair/*.pdf`. In the
messages qpdf wrote, the repair fixtures are named `fixture-repair-<f>`, the
name the inputs had in the container.

Two inputs are written for this comparison (`../written/`, made by a short
script of the block's lab): `object-stream.pdf`, whose catalogue, page tree
and page are members of an object stream named by a cross-reference stream,
and `incremental-update.pdf`, whose update rewrites the page, frees its
annotation (object 4, its next generation 1) and reuses number 5 at
generation 1. Their outputs were made on 2026-12-23 by the same qpdf 12.2.0
unpacked, never installed, into a build VM's scratch directory (`apt-get
download qpdf libqpdf30`, SHA-256 `c3971a15...` and `913cb4ff...`, then
`dpkg-deb -x`), which was removed after the run: the build VMs run no
containers. `SHA256SUMS` holds the SHA-256 of every input and output.

| File | What qpdf said |
| --- | --- |
| `issue22486.pdf.xref.txt`, `issue22486.pdf.npages.txt` | its eight objects, each at its offset; one page (exit 0) |
| `object-stream.pdf.xref.txt`, `object-stream.pdf.npages.txt` | three members of object stream 4, each at its index, and two objects at their offsets; one page (exit 0) |
| `incremental-update.pdf.xref.txt`, `incremental-update.pdf.npages.txt` | the update's objects in force: 4 freed is not listed, 5 at generation 1 only, 3 at the update's offset; one page (exit 0) |
| `encrypted-attachment.pdf.encryption.txt` | the standard security handler, revision 6 (AES-256); the empty password refused (exit 0) |
| `issue15590.pdf.xref.stderr.txt` | the table rebuilt; the page tree's root has no `/Kids` (exit 2) |
| `poppler-742-0-fuzzed.pdf.xref.stderr.txt` | the table rebuilt; no trailer found, so no document (exit 2) |
| `poppler-937-0-fuzzed.pdf.xref.stderr.txt` | the table rebuilt; the page tree's root has no `/Kids` array (exit 2) |
