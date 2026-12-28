# 0503 -- The PDF corpus's CMaps read whole, by atomos-pdf-font and by hayro-cmap

**Date:** 2026-12-28
**Question:** `atomos-pdf-font` refuses a CMap whole where one part of it
does not read (`cmap/mod.rs`, `CMap::read`: "a half-read one would give
wrong CIDs silently"). Over mutated maps, archreview-r89 counted 505 maps
it refuses that hayro-cmap 0.1.2 reads (8.4 %), and asked what the
design costs on real documents: how many of the corpus's Type 0 fonts and
`ToUnicode` maps does atomos refuse whole, and which side is the other
reader on each?
**Answer:** **None that hayro-cmap reads.** Of the 14,884 maps the 2,360
corpus files with fonts carry, atomos reads every embedded CMap of a Type
0 font (106) and refuses 5 `ToUnicode` maps of 14,778 whole (0.034 %), each
for a token its lexer cannot read; hayro-cmap at the commit the crate
follows refuses the same 5. hayro-cmap refuses 3 maps more that atomos
reads (2 embedded CMaps, 1 `ToUnicode` map). Neither reader panicked. The
whole-map refusal costs nothing measured on the corpus, and stays.

---

## Input and hardware

- **Input:** the corpus table `crates/atomos-pdf-lab/data/corpus.tsv` at
  develop 3b033c2131a (7,177 files of 15 sources, decision 0254 section 8),
  fetched by `cargo xtask pdf-lab fill`: 7,176 files, 3.0 GiB; one `.link`
  of pdf.js named a server that answered nothing
  (`pdfjs-linked/issue4648.pdf`, at the Internet Archive).
- **Hardware:** `atomos-build11`, AMD EPYC 9V45, 64 processors, 251 GiB,
  Linux 6.12.122+deb13-cloud-amd64.
- **The readers:** `atomos-pdf-font` at develop 3b033c2131a, `CMap::read`
  with a budget of 1 GiB and no limit of work; hayro-cmap at hayro
  abc33a272b68c018b12c9f56b918925fe97e54d4, `CMap::parse` with its
  predefined maps (`load_embedded`), built from hayro's workspace with its
  own lock (`cargo build --locked --release -p hayro-cmap --all-features`).

## How

A scratch test beside `atomos-pdf-font`'s tests, never committed, opened
each file with `atomos-pdf-syntax` (a budget of 1 GiB), walked the first
2,000 pages' resources and the resources of their form XObjects four deep,
and took each font dictionary once by its object: of a Type 0 font its
`/Encoding` where that is a stream, of every font its `/ToUnicode`. Each
map's decoded bytes were read by `CMap::read`, written to a file of their
own and read again by a program over hayro-cmap. The harness and both
verdict tables lie with the lane's scratch
(`~/tcc/offload-scratch/pdfcorpus2/cmap/`: `q2cmap.rs`, `upcmap/main.rs`,
`cmapcount.sh`, `at-cmap.tsv`, `up-cmap.tsv`, and the eight maps below).

```
cargo --locked xtask pdf-lab fill --into <store>
Q2_IN=<the store's files> Q2_MAPS=<maps> Q2_OUT=at-cmap.tsv \
  prlimit --as=17179869184 -- cargo test --release --locked -p atomos-pdf-font \
  --test q2cmap -- --ignored q2cmap
<hayro>/target/release/examples/q2cmap <maps' list> up-cmap.tsv
```

## Raw numbers

| Map | atomos | hayro-cmap | Maps | Files |
| --- | --- | --- | ---: | ---: |
| Type 0 font's embedded CMap | read | read | 104 | 91 |
| Type 0 font's embedded CMap | read | refused | 2 | 2 |
| `ToUnicode` | read | read | 14,772 | 2,332 |
| `ToUnicode` | read | refused | 1 | 1 |
| `ToUnicode` | refused whole | refused | 5 | 5 |
| any | refused whole | read | 0 | 0 |

The eight maps on which a reader refuses, by corpus file:

| Corpus file | Font | Map | atomos | hayro-cmap |
| --- | --- | --- | --- | --- |
| `pdfjs/issue4875.pdf` | 13 0 R, TrueType | `ToUnicode`, 365 bytes | read | refused |
| `hayro-custom/font_cid_embedded_usecmap.pdf` | 4 0 R, Type 0 | embedded CMap, 287 bytes | read | refused |
| `verapdf/TWG test files/TWG test suite A025-pdfa2-fail-a.pdf` | 11 0 R, Type 0 | embedded CMap, 3,502 bytes | read | refused |
| `pdfjs/issue11651.pdf` | 5 0 R, Type 0 | `ToUnicode`, 480 bytes | a token not lexed | refused |
| `pdfjs/poppler-395-0-fuzzed.pdf` | 8 0 R, TrueType | `ToUnicode`, 1,908 bytes | a token not lexed | refused |
| `pdfjs/issue19802.pdf` | 5 0 R, Type 0 | `ToUnicode`, 1,628 bytes | a token not lexed | refused |
| `pdfjs/issue8061.pdf` | 4 0 R, Type 0 | `ToUnicode`, 345 bytes | a token not lexed | refused |
| `govdocs1/000/000594.pdf` | 31 0 R, TrueType | `ToUnicode`, 577 bytes | a token not lexed | refused |

The scratch test took 15 s for the 7,176 files (release); the fill 659 s.

## Conclusion

On the corpus the design's cost is nil: every map atomos refuses whole,
hayro-cmap refuses too, and where the two part atomos is the one that
reads. The 505 maps of the mutation differential are not maps documents
carry. Once roadmap M22.193 builds the lab's font differential, which
will read the same maps beside FreeType's and fontTools' readings of the
programs, the figure will be held by it whenever the corpus grows; until
then it stands as measured here.
