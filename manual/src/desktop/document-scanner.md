---
type: reference
area: desktop
offscreen: [The draft, Keys, How a scanner is reached, What is not there yet]
---

# Document Scanner

**Document Scanner is not in the images yet:** it reaches every scanner
through the system's scan service, and it comes into the images together
with that service, which no image has yet.

Document Scanner scans paper -- a letter, a form, a photograph -- with a
scanner on your network, and saves it as a PDF or as pictures. You can turn
the pages, crop them, put them in order and delete them before you save. It
is a Rust port of GNOME Document Scanner.

Document Scanner reaches a scanner only through the system's scan service,
and only a scanner that speaks eSCL, the network scanning protocol of
Apple's AirScan and of Mopria, over an encrypted connection to a key you
confirmed. The last section, *How a scanner is reached*, explains why.

{{#picture document-scanner-ready}}

Like every app of the desktop, Document Scanner takes its light or dark
style from the system ([The look comes from the
system](index.md#the-look-comes-from-the-system)). In the dark style:

{{#picture document-scanner-dark}}

## Choose a scanner

When the window opens, it looks for scanners on your local network and
says **Searching for Scanners…**. Then it lists the scanners it found and
says **Ready to Scan**; the scanner you scanned from last is chosen again.
Choose another from the list; **Refresh Device List**, the button beside
it, looks for scanners again.

Where it finds none, the window says **No Scanners Detected** and shows
neither the list nor its button. Switch the scanner on, connect it to the
same network as the computer, wait until it is ready, then close Document
Scanner and open it again: it looks for scanners each time it opens.

{{#picture document-scanner-no-scanners}}

## Confirm a scanner

The first time Document Scanner uses a scanner, as soon as it is chosen,
it asks you to confirm it in a dialog titled **Confirm the Scanner**. The
dialog shows two fingerprints of the scanner's key, **Certificate
(SHA-256)** and **Public key (SHA-256)**, each a long row of pairs of
letters and digits separated by colons.

Compare them with what the scanner itself shows, on its panel or on its
own web page, which many network scanners serve at their address. In a web
browser, open that page and view its certificate. Firefox shows the
certificate's SHA-256 fingerprint, and Chrome the SHA-256 of its public
key. Choose **Confirm** only if one of the two is the same, every pair of
it. Document Scanner then goes on: the scanner is ready, or the scan you
asked for starts. **Cancel** is the default: pressing Enter without looking
confirms nothing.

{{#picture document-scanner-confirm}}

A scanner you confirmed stays confirmed when it renews its certificate for
the same key.

If a scanner you confirmed before shows a different key, the dialog says
so first, and its **Confirm** button is red. Confirm it again only if you
know why: the scanner was reset, repaired or replaced, or someone gave it a
new key. Otherwise choose **Cancel** and do not scan with it, since another
device on the network may be answering in its place.

## Scan

**Scan** in the header bar scans as its arrow, **Scan Options**, is set:

- **Single Page** (Ctrl+1) scans one page from the glass.
- **All Pages From Feeder** (Ctrl+F) scans every page in the document
  feeder: both sides of each sheet where **Scan Sides** in Preferences is
  **Both** and the feeder can turn the sheet, otherwise the front.
- **Multiple Pages From Flatbed** (Ctrl+M) scans one page from the glass,
  waits, and scans the next, until you stop it. Turn the page while it
  waits; **Delay in Seconds** in Preferences sets how long, three seconds at
  first.

In **Scan Options**, choose **Text** or **Image** too. Text is scanned in
grey at the text resolution, 150 dots per inch at first; an image in
colour at the image resolution, 300 dots per inch at first. Both are set in
Preferences, with the paper's size. Where the scanner does not offer the
resolution you chose, it scans at its own nearest.

{{#picture document-scanner-preferences}}

A page appears in the window once the scanner has sent it whole. **Stop**,
or Escape, ends a scan: the page the scanner was sending is dropped, and
the pages it sent before stay.

Some scanners send their pages only as JPEG, a format that saves space by
leaving out detail the eye seldom notices. For such a scanner, a banner
under the header bar says **This scanner sends compressed pages only: fine
detail may be lost**. Small print and thin lines may then show blur or
blotches around their edges.

{{#picture document-scanner-lossy}}

## Work with the pages

The pages are shown side by side. Click a page to select it; the bar under
the pages acts on the page selected:

- **Rotate Left (counter-clockwise)** and **Rotate Right (clockwise)** turn
  it by a quarter.
- **Crop Selected Page** opens the crop menu. **None** removes the crop; a
  paper size -- A4, A5, A6, Letter, Legal, 4×6 or A3 -- crops to that size,
  centred on the page; **Custom** starts at four fifths of the page.
  **Rotate Crop** turns the crop by a quarter about its centre. What lies
  outside the crop is dimmed. Drag inside the crop to move it, or drag an
  edge or a corner to change its size.
- **Delete Selected Page** removes it.

`<` and `>` move the page selected one place to the left or the right.

{{#picture document-scanner-pages}}

**Reorder Pages** in the main menu puts together a document scanned one
side at a time through a feeder that does not turn the sheets: scan the
fronts, turn the stack over, scan the backs, and choose how the backs came:

- **Combine sides** puts each back after its front, where the backs came
  in the same order as the fronts.
- **Combine sides (reverse)** does the same where the backs came last page
  first, as they do from a stack turned over.
- **Flip odd pages upside-down** and **Flip even pages upside-down** turn
  every second page by half a turn.
- **Reverse** reverses the order of all pages.

A turn or a crop changes nothing of what the scanner sent: turn the page
back, or choose **None** in the crop menu, and the page is as it was.

## Save the document

Choose **Export** in the header bar, or press Ctrl+S. Choose a folder, a
name and one of three formats:

| Format | What is saved |
| --- | --- |
| PDF | One file of every page. A page the scanner sent as JPEG and that is not cropped goes in as the scanner sent it. Any other page goes in compressed without loss, or as JPEG where that is smaller, at the **Compression** set in Preferences |
| PNG | One file a page, without loss |
| JPEG | One file a page. A page the scanner sent as JPEG and that is neither turned nor cropped is the scanner's own file; any other page is compressed at the **Compression** set in Preferences |

To keep every page as it was scanned, without the loss of JPEG, save as
PNG. A page a scanner sent with sixteen bits a colour is saved with eight.

A document of several pages saved as PNG or JPEG is one file a page, each
named with its number: `letter.png` becomes `letter-1.png`, `letter-2.png`
and so on. Where files of those names are already in the folder, you are
asked about each before it is replaced. A name without an extension is
given the one of the format you saved in last time.

{{#picture document-scanner-replace}}

What a crop leaves out is not in the saved file. A file is written whole
or not at all: if the disk fills up or the computer stops while it is
written, the file that was there before stays as it was. Document Scanner
remembers the folder and the format for the next time, and says
**Document Saved** when it is done.

## The draft

Document Scanner keeps your document while you work. Half a second after
each change, it writes the pages and what you did to them to a draft in
`~/.local/state/atomos/document-scanner/drafts`, a folder only you can
read.
If Document Scanner or the computer stops before you have saved, the next
time Document Scanner opens it shows the document as it was, without
asking.
The draft holds each page as the scanner sent it, so it takes no more
space than the scans themselves.
If the draft's pages cannot be shown when Document Scanner opens -- the
computer too busy to read them in time, say -- the draft is kept as it
is, and read again when you next change the document. Once it can be
read, its pages come before the ones you scanned since. Until then,
Document Scanner says **Earlier pages not shown yet** once, and the new
pages are kept only when you save the document. If the earlier pages then
turn out to be unreadable, Document Scanner says **Earlier pages could not
be read** once, and keeps the pages you scanned since in their place.
If you have no place to keep a draft in -- no home folder, say --
Document Scanner still starts, and a bar at the top says that the scanned
pages are not kept until they are saved, and why.

The draft is removed once you save the document, discard its changes or
start a new one. **New Document** (Ctrl+N) and closing the window ask
first while the document has changes you did not save, and logging out
or shutting down is held off while it has them.

## When something goes wrong

Every problem is a dialog that names what failed and says what to do:

| The dialog says | What to do |
| --- | --- |
| The scan service is not running | Restart the computer. If scanning still fails, ask the computer's administrator to check the scan service |
| The scanner was not found again | Check that the scanner is switched on and on this network, then refresh the list of scanners |
| Another person on this computer is scanning with this scanner | Wait until their scan is finished |
| This scanner offers no encrypted connection | Turn on HTTPS in the scanner's own settings |
| The scanner could not be reached | Check that the scanner is switched on and on the network. A scanner that offers only an older encryption cannot be used yet |
| The scanner answered in a way no scanner should | Switch the scanner off and on again |
| This scanner cannot scan from there, both sides of a page, the colour or resolution asked for, or the chosen paper size | Choose another scan type in **Scan Options**, or another setting in Preferences |
| The scanner is busy, calibrating or stopped, its feeder is empty, jammed or open, or it took two sheets at once | Do what the sentence says, then scan again |
| The scan stopped because this computer did not keep up | Close other programs and scan again |
| The confirmed scanners cannot be read on this computer | Ask the computer's administrator to check the scan service |
| The page could not be received completely | Scan it again, at a lower resolution if it is very large |
| The scanner sent the page in a format Document Scanner cannot show yet | Use another scanner |
| The scanner sent a damaged page | Scan it again; if it is damaged again, switch the scanner off and on |
| The page is too large to keep | Scan it at the resolution the message names, or lower, which works at any colour depth; where it names none, at a lower resolution |
| The pages scanned last time could not be shown yet | Save the document to keep the pages you scanned now. The earlier pages stay kept, and come back once they can be read |
| The pages scanned last time are no longer kept | Nothing needs doing: the pages scanned since are kept in their place. Scan the earlier pages again if you still need them |
| The file could not be written | Choose another folder, or free some space, and save again |

{{#picture document-scanner-refused}}

A scan you stopped yourself is no failure, and says nothing.

## Keys

| Keys | Action |
| --- | --- |
| F1 | Opens this page |
| F10 | Opens the main menu |
| Ctrl+? | Lists the keys |
| Shift+Ctrl+P | Finds a command by its name |
| Ctrl+, | Opens Preferences |
| Ctrl+W | Closes the window |
| Ctrl+Q | Quits |
| Ctrl+1 | Scans a single page |
| Ctrl+F | Scans every page in the feeder |
| Ctrl+M | Scans page after page from the glass |
| Escape | Stops the scan |
| `[` | Turns the page selected to the left |
| `]` | Turns the page selected to the right |
| `<` | Moves the page selected to the left |
| `>` | Moves the page selected to the right |
| Delete | Deletes the page selected |
| Ctrl+N | Starts a new document |
| Ctrl+S | Saves the document |

## How a scanner is reached

**Only through the scan service.** Document Scanner holds no driver and no
way to the network of its own. It asks the system's scan service, which
finds the scanners, speaks to them and hands each page to the app as it
arrives. A flaw in how a scanner or the network answers stays in the
service, which runs as a user of its own, and the service lets one person
at a time scan with each scanner.

**eSCL, found on the local network.** eSCL is a protocol of HTTP requests
that many network scanners and multifunction printers speak, under the
names AirScan and Mopria. The service finds scanners by asking the
local network once, by multicast DNS, each time the list is refreshed; it
leaves no listener running. A scanner whose answer names an address
outside the local network, or one of this computer's own, is passed over.

**Encrypted, to the key you confirmed.** A scanner's certificate is one it
made itself, which no authority vouches for, so the service takes a
scanner by its key, which only that device holds, and by your
confirmation that the key is the one the scanner shows. A device that does
not hold the confirmed key receives no request at all. The connection is
TLS 1.3, its key agreed by a post-quantum exchange, as with every server
that is not atomos's. Caveat: many scanners offer only TLS 1.2 or no
encryption, and few have a post-quantum exchange; atomos cannot yet name
such a scanner as an exception, so those scanners cannot be used yet.

**Lossless first.** Wherever a scanner offers PNG, which keeps every
detail, the service asks for it; otherwise for TIFF, then for JPEG at the
least compression the scanner offers. Document Scanner shows PNG and JPEG pages;
a scanner that offers only TIFF or PDF sends pages it cannot show yet. Each
page is decoded by decoders written in a memory-safe language, and its
size is checked before any memory is taken for it, so a damaged or hostile
page is refused, never shown in part.

## What is not there yet

Scanners connected by USB, scanning the back of a sheet alone, brightness
and contrast, TIFF and PDF pages, saving as WebP, emailing and printing
the document, and copying a page come in a later version.
