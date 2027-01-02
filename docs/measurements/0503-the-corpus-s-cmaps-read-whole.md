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
own and read again by a program over hayro-cmap. The harness lies in
[0503-the-corpus-s-cmaps-read-whole/](0503-the-corpus-s-cmaps-read-whole/),
the lab's as it ran with the paths made the repository's:
[`cmapcount.sh`](0503-the-corpus-s-cmaps-read-whole/cmapcount.sh), which
runs it all from the root of a checkout, the test
[`q2cmap.rs.txt`](0503-the-corpus-s-cmaps-read-whole/q2cmap.rs.txt) and
hayro's side
[`upcmap/main.rs.txt`](0503-the-corpus-s-cmaps-read-whole/upcmap/main.rs.txt)
(each a `.rs` file as it ran, named `.txt` beside the records so that no
rule of the workspace's Rust reads it), and hayro-cmap's verdicts
[`up-cmap.tsv`](0503-the-corpus-s-cmaps-read-whole/up-cmap.tsv).
atomos's verdicts, `at-cmap.tsv`, 1,621,712 bytes, SHA-256
`9d971739c277371473d3578b3c5dc907b92b60efd498862c152a91dbcfcc0303`, are
not in the repository; `cmapcount.sh` writes them again. Nor are the eight
maps of the second table below: they are the work of the corpus files'
authors, one with Adobe's copyright and licence text. `cmapcount.sh` takes
them out of the eight corpus files again, which
`crates/atomos-pdf-lab/data/corpus.tsv` names by their SHA-256, into
`q2scratch/out/maps/`; each map's own SHA-256 follows the second table,
with the name the measured run gave it. A run names the maps by their count
in the order `find` lists the store, which is not fixed, so a map is
matched by its digest, and its row of `at-cmap.tsv` names its corpus file.
The archive the run kept them in, `refused-maps.tgz`, 5,849 bytes, SHA-256
`49b6258562a60279cd89aedee69773f99604b429aed29ba30b8c20e70bf9d641`, is
named by that digest alone: `cmapcount.sh`'s `REFUSED-MAPS` line makes such
an archive again, but with each member's time and owner and the gzip
header's time of its own run, so its digest differs.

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

The eight maps, in the table's order, by their SHA-256 and the names the
measured run gave them:

```
98480405e2d0f405ff38c4d47366a6b91f75c3f67ade48427c9f1ec26a596d66  000485.cmap
d2d97106f97e1e37f4408dcdd24cd3b6491fa6ffc85a0afb9cf6a2eb5a5bf017  002565.cmap
a6bfa988ced7466cc1e497d365a0c7de718ed9a8bae65d556c3a18e7063d30d7  002837.cmap
022cb7cc5a374c440863c180a01bf21beddbcf2b05623ad55b49e2c8cef416ec  002972.cmap
5649557f2487a1c1a81df22c033cf77e514ff18d6a6d9ed4dca392c19529145c  012467.cmap
32adedf1cc72830f9a40b07e3ed9da177417ece6255db71590aea0c231c711e1  013122.cmap
fe6f56bd2abc2da62a790ad7a3f2900f00ccb2d213ebc53b990bab4175e70991  014153.cmap
57a6dc17c64d43949d33c4d24e882f040a08fccd008fe1d250ca6ccee3cfcbb6  014288.cmap
```

The scratch test took 15 s for the 7,176 files (release); the fill 659 s.

## Conclusion

On the corpus the design's cost is nil: every map atomos refuses whole,
hayro-cmap refuses too, and where the two part atomos is the one that
reads. The 505 maps of the mutation differential are not maps documents
carry. Once roadmap M22.193 builds the lab's font differential, which
will read the same maps beside FreeType's and fontTools' readings of the
programs, the figure will be held by it whenever the corpus grows; until
then it stands as measured here.
