# How the atomos Manual is written

The rules are in [CONTRIBUTING §8a](../CONTRIBUTING.md#8a-the-manual), and
each has its check. This page is how to write a page that passes them: the
voice, the kinds of page and their templates, the markers a page uses, and
where its examples live.

## The voice

The manual follows the
[Google developer documentation style guide](https://developers.google.com/style),
which `.vale.ini` applies through Vale, with these adaptations:

- **British English**: colour, licence (the noun), organise, behaviour.
  `styles/atomos/British.yml` names the American spellings it refuses.
- **No Oxford comma**: "names, keys and secrets".
- **No contractions**, anywhere: "do not", "it is".
- **The present tense**, and the reader as "you": "the build writes", not
  "the build will write". A tutorial's first section is *What you build*.
- **The terminology is one file**, `terminology.yaml`. A term the manual
  uses is defined there once, with the words not to use for it and the way
  the code writes it; the glossary and Vale's vocabulary are generated from
  it with `cargo xtask build generated vocabulary`. A new word a page needs goes
  there first.
- Lists start with a capital letter. An item that is a sentence ends with a
  full stop; a list of short items has none.

## Front matter

Every page opens with it:

```yaml
---
type: how-to          # tutorial, how-to, reference, explanation, overview, troubleshooting
area: networking      # where a guide or concept belongs; optional
since: "0.2"          # the release the page first describes; optional
status: planned       # only on a page not yet written
listing: networking/vlan   # the project its transcripts run in; optional
offscreen: [Keys]     # a desktop page's sections that show no picture
awaiting:             # its sections whose picture a row still builds
  Print: M22.44
---
```

A planned page is exactly its H1 and one paragraph saying what it will
hold. The build adds the note that tells the reader so.

## Where a page goes

`src/SUMMARY.md` is the sidebar. It has seven parts, each a `# Title`, and
every page is a numbered chapter in one of them (Q-503):

- **A page goes under the chapter of its group**, never at the top of a
  part: a guide under its area's chapter, a concept under one of the five
  groups of *Concepts*. A group's chapter is a short overview page that
  lists its pages, each with what it explains.
- **No chapter has its part's title**, and no two chapters share one.
- **A page is headed by its title in the sidebar**, `# Desktop apps` for
  the sidebar's *Desktop apps*, and a link that reads a part's title
  opens the part's first chapter.
- **Four levels at most**, and the sidebar folded shows 50 lines at most:
  a part that would grow past that gains a group chapter instead.
- **A link names a page by its path and reads its title**, *The build
  cache* to `concepts/the-build-cache.md`. Never "chapter 23" or a link
  that reads `23.3`, the number of the chapter it opens: the numbers move
  when a chapter is inserted before. Another work's chapter, "chapter 10
  of the Debian Policy Manual", is that work's, and a version, `1.2`, no
  chapter.
- **The reference is nested by the build**: each command's page under its
  command, `atomos vault set` under `atomos vault`.
- **A command is linked by the build**: a page names a command as code,
  `atomos build` or `atomos validate gw --expectations`, and the build
  links it to the page of the command its words begin with. No page
  writes a link to a command's page: the pages are generated, and the
  link checker of the sources finds no file there.
- **A task is two links from the first page**: a written tutorial,
  how-to or troubleshooting page is linked from a page the first page
  links -- a guide from *Guides*, which lists every written guide by its
  task, a tutorial from a page of *Start here*. The build refuses a
  written task page the first page does not reach by two links of the
  pages' text.

The build refuses a sidebar that breaks any of these.

## The templates

| Kind | Sections, in this order |
| --- | --- |
| Tutorial | *What you build*, *Before you begin*, numbered steps (`## 1. Make a project`), *What you learned*, *Next* |
| How-to | *Before you begin*, the steps, *Verify*, *Related* |
| Explanation | the explanation, in sections of its own, then *Related* |
| Reference | generated: write the doc comments it is generated from |
| Overview, troubleshooting | one H1, no level skipped |

A tutorial teaches by doing one thing from start to end and works every
time; a how-to answers one task for someone who knows what they want; a
reference is looked up and is complete; an explanation says why.

## Foundations

The Foundations teach the standards, protocols and principles atomos
rests on, from the ground up, for a reader who knows none of them
(decision 0087, Q-503). They say nothing of atomos beyond where it uses
each. A chapter is an overview, `src/foundations/<chapter>/index.md`, that
lists its pages with what each explains; every page beneath it is an
explanation with one arc:

1. **The opening paragraph**: the problem the technology solves, in a
   sentence, then what the page explains. Where the page assumes others,
   a sentence names them, each a link to it: "This page builds on
   *Subnets, prefixes and CIDR*."
2. **How it works**, in sections of its own, at whatever depth the subject
   needs, with at least one diagram: a protocol's exchange as a sequence
   diagram, a life cycle as states, a network as its topology.
3. **Caveats**: what fails, misleads or is attacked, stated openly.
4. **Where atomos uses it**: the chapters of atomos that use it, each
   linked. A planned use says it is planned.
5. **Specifications**: the standards, specifications, manual pages or
   papers that define it, each linked by `https://`, with its title.
6. **Related**: the neighbouring pages of the Foundations.

The last four are the page's last sections, in that order, and the build
refuses a page of the Foundations without its diagram, without them, with
no specification linked by `https://`, with no page outside the
Foundations linked under *Where atomos uses it*, or with a heading that
speaks of atomos anywhere else. A deeper heading groups what its section
holds -- specifications by their publisher, `### IETF` -- and its links
count in that section. A work is cited in a list as a link and then its
title in italics, as its publisher writes it: `- [RFC 2131](https://...),
*Dynamic Host Configuration Protocol*`. Vale leaves such a title as it is
and reads everything else. A term a page introduces
goes into `terminology.yaml` with `explained:`, the page's path beneath
`src/`, and the glossary links the term to the page.

## Examples

A page shows no configuration of its own. Every configuration is a whole
project under `listings/`, which `atomos validate` reads in the tests, and
a page includes a file of it whole:

````markdown
```yaml
{{#include ../../listings/get-started/first-image/first-image.atomos.yaml}}
```
````

A mistake a page shows -- what `atomos` refuses, and how it says so -- is a
project under `listings/refused/`, fenced with the field it is refused at:
`yaml refused syntax`, `yaml refused network.uplink`.

A transcript is a `console` block in trycmd's format:

````markdown
<!-- listing: refused/first-image-mistake -->
```console
$ atomos validate
? failed
...
   [2/6] Check schema and coherence                                               failed after [..] s
error[schema-mismatch]: sleep: expected one of allowed, never here, and found another word
  --> ./first-image.atomos.yaml:12:8
   |
12 | sleep: ******
   |        ^^^^^^
   = help: did you mean `allowed`?
error: refused: 1 refusal above
```
````

- `$ ` before each command; `atomos` is the only program a run transcript
  runs.
- `? failed`, or `? 2`, on the line after a command that does not succeed.
- What it prints, standard error included, as a terminal shows it, every
  line whole and in order, to the end. `...` on a line of its own stands for
  lines left out. `[..]` stands for one field of a line -- a value without
  white space: a time, a digest, a path that is each reader's own -- and the
  white space beside it for any run of white space, so a column keeps its
  width; every other character is held as it is. A line of several words
  that changes is shown as it is or left out, never as one `[..]`. The rule
  is the documentation's too, in one implementation,
  `atomos_testkit::transcript` (CONTRIBUTING §8).
- A box as the program draws it without a terminal, a hundred columns wide,
  every corner, rule and side written in full, as the first tutorial's
  summary of `atomos validate` is. Only a value in it is left open, as
  `[..]` with the white space after it up to its side, so that the side
  stands where the box's others do.
- This notation is for the tests alone: the reader never meets it. The
  build shows every transcript as the terminal showed it
  (`atomos_terminal_text::transcript::rendered`): no `? failed` under a
  command whose output says it failed, `(exit status <n>)` at the end of one
  whose output does not, or `(failed)` where the source holds no number, no
  step's time, `failed` for `failed after [..] s` and `no answer` for
  `no answer after [..] s`, an ellipsis for every other `[..]` and for
  `...`, the latter at its line's indentation, and a command whose whole
  output is `...` alone. So a page never explains `[..]`.
- It runs where its reader is: in a project `atomos init` made, with the
  files of the listing the page's `listing:` names -- or the one a
  `<!-- listing: ... -->` comment just above the block names -- written over
  it. A listing shows no administrator and no recovery key: those are each
  reader's own, and init writes them.
- A command that builds, boots or asks a person is fenced `console,ignore`
  with why it is not run here above it:
  `<!-- stage 3: a build fetches Debian's packages and takes minutes -->`.
  Stage 3 follows the page: every transcript in its order, each command as
  written, `atomos`, `mkdir` and `cd` alone. Its output is shown too, `...`
  for what the page leaves out.
- A block is fenced `console`, `yaml` or `text`, and nothing else: every
  other block would be checked by nothing.

## Diagrams

A principle is often clearest drawn (decision 0087). A diagram is a Graphviz
source, `diagrams/<name>.dot`, and a page shows it on a line of its own:

```markdown
{{#diagram trust-and-keys}}
```

The build puts a figure there: the drawing, inline, and its caption. The
diagram in words is in the drawing too, as its description, which a screen
reader reads, Vale checks and nobody sees (Q-502). Graphviz is the one tool,
for every kind of diagram: flows, states, structures, topologies and
sequences alike.

The house style is the recipe's, not the source's: rounded boxes, their
spacing, 13-point labels and 11-point edge labels, a cluster's label at its
foot. A source says its structure and its words, nothing of how it looks.
The theme fills and strokes each shape from the colours of the theme the
reader picks. A source:

- **Names its graph with the caption**, a sentence of what it shows:
  `digraph "Where a packet coming in meets the filters" {`. A graph with no
  name is refused.
- **Sets no colour, no font and no style of its own.** What stands out
  says why with a class, by its meaning:

  | Class | For | The words add |
  | --- | --- | --- |
  | *(none)* | a step, a thing | nothing |
  | `accent` | the subject of the diagram | (the subject) |
  | `check` | a check or a decision | (a check) |
  | `good` | what succeeds or is kept | (succeeds) |
  | `refused` | what is dropped, refused or fails | (refused) |
  | `atomos` | an atomos machine, mostly a cluster | (an atomos machine) |
  | `external` | the internet, a client, anything outside atomos | (outside atomos) |
  | `store` | a disk, a vault, a list kept | (stored data) |
  | `planned` | a step or an edge decided and not built: dashed | (planned) |

  A node may have two, `class="good accent"`. The words leave out what the
  label says already: a node labelled "Refused whole" is not said twice.
- **Writes a node's label as a title and its detail**, `"Title\ndetail"`:
  the first line is drawn as the title, the lines below it smaller. Make
  the title a few words that name the thing, and let the detail say the
  rest, not a sentence broken in two.
- **Sets a default the recipe sets inside a subgraph, never at its
  root**: Graphviz lets the recipe's defaults win over one a source sets
  at its root, so `node [shape=point]` there draws boxes all the same. The
  recipe sets, for nodes, `fontname`, `fontsize`, `shape`, `style`,
  `margin` and `penwidth`; for edges, `fontname`, `fontsize`, `penwidth`
  and `arrowsize`; and for the graph, `fontname`, `fontsize`, `nodesep`,
  `ranksep`, `pad`, `newrank`, `labelloc` and `style`
  (`manual/diagrams.recipe`). Set any of these at the root and the build
  refuses the source; in a subgraph it holds. Every other default works
  at the root: `edge [style=invis]`, `node [class="planned"]`, or the
  template's `edge [class="lifeline", arrowhead=none, weight=100]`.
- **Keeps its labels clear of the lines.** A cluster's label stands at its
  foot by default; where an edge leaves the cluster through it, give the
  cluster `labelloc=t` or `labeljust=l`, and shorten a cluster's label
  rather than let a line cross it. Look at the drawing before you hand it
  in, in a light theme and a dark one.
- **Names its nodes with letters, digits and `_`**, and draws edges between
  nodes, not ports: the words read each edge as from its tail to its head.
- **Puts the words on the labels**: a cluster's label and each node's and
  edge's are what Vale reads of the drawing, so each says what it is in
  the manual's vocabulary. The words write each cluster with what is in
  it, and each edge with its label, in parentheses.
- **Is shown by one page**, the one that explains it; a source no page shows
  fails the build. The directive begins its line and stands outside a code
  block; one in a code block is shown as it is, as above.

### Sequence diagrams

A protocol's exchange -- a handshake, DHCP's four messages, a TLS session --
is a sequence diagram, drawn by Graphviz from this template: participants in
a row, a lifeline down from each, a row an instant, the messages between
neighbouring columns. Copy it and change the names and the words:

```text
digraph "How the client and the server agree" {
    class="sequence";

    client [label="Client\nwhat it is"];
    server [label="Server\nwhat it is"];

    // A row an instant: each participant's instants named after it,
    // <participant>_<n>, in order, kept in their columns.
    edge [style=invis];
    {rank=same; client -> server;}
    subgraph instants {
        node [shape=point, class="instant"];
        {rank=same; client_1 -> server_1;}
        {rank=same; client_2 -> server_2;}
    }

    edge [style=solid, class="lifeline", arrowhead=none, weight=100];
    client -> client_1 -> client_2;
    server -> server_1 -> server_2;

    edge [class="", arrowhead=normal, weight=1];
    client_1 -> server_1 [label="the request\nwhat it carries"];
    server_2 -> client_2 [label="the answer", class="reply"];
}
```

- **One message a row**, between neighbouring participants. A message
  past a column is drawn around it; draw it as two hops, each on its row.
- **A reply is `class="reply"`**, dashed. A participant may have a class
  of its meaning, as any node may.
- **The words are the participants, then each message in order**, from the
  participant whose lifeline it leaves to the one whose lifeline it
  reaches. An instant not named after a participant fails the build, and
  so do `instant`, `lifeline` and `reply` in a graph that is no sequence.
  [The SYN proxy](src/concepts/floods-and-forgeries.md) shows one.

Graphviz runs in the CI scripting, never in the task:
`ci/manual-diagrams.sh` draws every source into the target directory, by
the recipe `diagrams.recipe` -- Debian 13's Graphviz, its plugins, its
arguments and the house style -- each named by the SHA-256 of the recipe
and the source together, and the task reads the drawing of the source as
it is. A source Graphviz warns about fails. Drawing needs Debian 13's
Graphviz, 2.42.4-3; another version is refused. `ci/manual-layout.py`
holds every label of every drawing to 4.5:1 on what it is set on, in each
of mdBook's five themes.

## Pictures

A page of the desktop's chapter shows what it describes, as the tests draw
it: a picture is a test's reference picture, a window test's golden
(`tests/golden/<topic>/<name>.png` of its crate, flat or in its place:
`crates/[<place>/]<crate>/tests/golden/...`) or a QEMU test's screen
(`.ppm.gz`), never a screenshot taken by hand.

- **Its main view under its title.** A page of an app or of a part of the
  desktop opens with its subject as a person first sees it, between the
  paragraphs under the title and the first section.
- **A picture in every section on screen.** A section that describes what
  the window shows -- a page, a dialog, a state -- shows it. A section that
  describes nothing on screen -- a table of keys, a command line, how it
  works inside, what is still to come -- is named in the front matter,
  `offscreen: [Keys, From a terminal]`, by its title. A section that
  describes what a row of the roadmap is still to build -- a dialog drawn
  by a part not built yet -- is named under `awaiting`, with that row;
  the build refuses a row that is done, dropped or not in the roadmap.
- **No golden yet?** Write the window test that draws that state, in the
  app's `tests/window.rs`, its name the requirement it holds, and bless it
  with `ATOMOS_BLESS=1`; then look at it.
- **Named once, in `pictures.yaml`:**

  ```yaml
  - id: calculator-history
    source: crates/atomos-calculator/tests/golden/history/wide.png
    alt: "Calculator in a wide window: the history pane beside the buttons, ..."
    caption: "Where the window is wide enough, the history stays open beside the buttons."
  ```

  The alt text says what the picture shows, for whoever cannot see it:
  one line of 155 characters at most, no square bracket, never beginning
  "Image of" or "Screenshot of", which the build refuses. The caption
  says what to notice, in the section's context, and never repeats the
  alt text. Both are prose of the manual, which Vale reads.
- **Shown on its own line**, where the section needs it:
  `{{#picture calculator-history}}`.
- **Pinned to what it shows.** Run `cargo xtask manual update` once the
  words are read against the picture: it pins the picture's pixels and
  its source's bytes. When a test's golden changes, the `lint` stage
  names every picture of it at the commit (C-PICTURES-1), and the build
  every one whose pixels changed: look at it, mend its words where they
  no longer hold, and pin again, in the same commit as the golden.

## Cards

A card is a page that holds no secret and is kept on paper, where no
machine answers to serve the manual: the cold-start card. Its text is one
constant of `atomos_status::card`, and the page that explains it shows it
with the line `{{#card <name>}}`, at the start of a line, outside a code
block and under a heading of the second level; the build draws the card in
there, its parts as headings of the third level. The paper is made from
the same text, so a card is changed in the code and never on the page.
What a card says that atomos does not do yet is marked on the card, with
the roadmap's row where one carries it, as a page marks it. The build
refuses a name that is no card and a row that no longer carries what the
card marks, and Vale reads each card's text with the pages the build
generates.

## Building and checking

```console,ignore
ci/manual-diagrams.sh             # the diagrams, from the repository's root
cargo xtask build manual          # into target/manual/html
cargo xtask validate manual       # everything stage 2 asks
cargo xtask manual update         # the pictures' words read against them
vale --config .vale.ini src       # the prose, from manual/
```
