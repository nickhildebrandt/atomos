# supplier-document-unassessed

**A supplier's document holds part of the image from the advisory step.** ·
Category: security · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the machine's file](README.md#acknowledging-a-finding),
naming the copy and the document as its subject.

## What it says

A copy the configuration makes carries a document its supplier attached
with `security_documents` ([files](../modules/files.md#a-suppliers-documents);
[decision 0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md),
R3), and the software-advisory step cannot hold to any feed what that
document declares the copy holds -- a package of an ecosystem it has no feed
for yet, a component named by no package URL -- or could not read the
document the image's bill refers to at all: no machine was named whose
configuration names it, no file of its digest is named there any more, or
it does not read. It names the copy, the document, and each component it
leaves unassessed with why:

```text
warning[supplier-document-unassessed]: shop: the supplier's document vendor/shop.cdx.json of /usr/local/bin/shop: it declares 2 components the step cannot assess, said of the document and not as the image's own: github.com/google/uuid (a package of `golang`, for which a scan has no feed yet (roadmap M4.82)); libbundled (declared by its supplier with no package URL, which a feed knows a component by)
```

The report lists each such document under the image's `supplied`.

## Why it is held

What the step cannot assess may hold anything. A component the image holds
that no feed covers leaves the whole image at no verdict (exit 3,
[`not-assessed`](not-assessed.md)); what a supplier declares is not
atomos's measurement of the image, so a document that alone would hold the
image there is a finding of its own instead (decision 0281, R7), held as a
warning is when in doubt (Q-479): someone says, in the machine's file, that
the project knows these components are not assessed. Its severity is its
entry's impact, high, raised by the machine's exposure and held against its
project's scale, as every held finding's.

Its facts are the document's digest and the components it leaves
unassessed: another release of the document, or another component it cannot
assess, asks again.

## What to do

Where the supplier publishes its components with package URLs of an
ecosystem the step covers, attach that bill. Where a document was not read,
name the machine (`atomos scan --machine <name>`), or attach the document
the image was built with again. Or acknowledge it in the machine's file,
with why the project accepts it:

```yaml
acknowledge:
  - warning: supplier-document-unassessed
    subject: /usr/local/bin/shop vendor/shop.cdx.json
    digest: <the digest its refusal says>
    because: the supplier's Go modules are checked by its own pipeline, whose report we keep
```
