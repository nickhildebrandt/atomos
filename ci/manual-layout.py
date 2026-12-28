# SPDX-License-Identifier: Apache-2.0
"""The manual's own customisation, seen in a browser (CONTRIBUTING §8a, Q-503).

    python3 -I ci/manual-layout.py <built manual> [--screenshots <directory>] [--measure]

A built manual -- `cargo xtask manual verify` leaves one in
<target>/manual/check/first -- is opened in Chromium, headless, driven over
the DevTools protocol on a pipe, with nothing but the Python standard
library and no network. What is checked is what atomos adds to mdBook, and
nothing of mdBook's own:

- the width: `--content-max-width` is the one width the text, the search
  bar and the search results follow, a page's text leaves the page-turn
  arrows 120 pixels on each side wherever mdBook shows them beside it and
  takes the whole column where it does not, and nothing overlaps an arrow
  with the search open, at five widths of a window, with the sidebar shut
  and open;
- the colours: in each of mdBook's five themes, a link of the text and the
  sidebar's entry for the open page are at 4.5:1 or more on what they are
  read on, as the browser computes them -- which fails when a variable the
  theme corrects stops applying;
- the diagrams: on every page that shows one, in each theme, every label
  of a drawing is at 4.5:1 or more on what it is set on -- its node's
  fill, over each cluster's tint it lies within, over the page -- every
  line, arrow and outline at 3:1 or more on what is around it (WCAG 2.2,
  1.4.11), every label of a node within its box, and each drawing shown no
  wider than Graphviz drew it;
- the colours of a reader who prefers dark and runs no scripts, mdBook's
  sixth set: the links of the pages, scripts off, the browser told the
  reader prefers dark;
- and that each was measured at all: a link in every theme, a label of a
  diagram, the arrows where mdBook shows them, a result of the search.

Before it answers it asks itself its breakers (BREAKERS): views of the
built manual broken on purpose -- the search gone, its results hidden, a
label set on a cluster's tint it fails on, a page reading a file beside
it -- and each must be caught, or the check fails and answers nothing.
A check that cannot fail holds nothing (CONTRIBUTING §10).

--screenshots writes a chapter at 1440 and 390 pixels in each theme, for a
person to look at. --measure says how many characters a line of the text
holds at each width, the measurement the width was chosen by.

Chromium is the CI scripting's, as Graphviz is (§3): the task never runs
it. Without it the check fails; it does not skip.
"""

import base64
import json
import os
import select
import shutil
import signal
import statistics
import sys
import tempfile
import time
from pathlib import Path

# The page with a drawing, a table and a list that every check opens, and
# the home page: two kinds of page, each with the text column.
PAGES = ("concepts/updates-and-boot-assessment.html", "index.html")

# Window widths in CSS pixels: a phone, mdBook's own breakpoint for the
# arrows, a laptop, the brief's desktop, a wide monitor.
WIDTHS = (390, 1080, 1280, 1440, 1920)

# mdBook's five themes, by the id of the button that picks each.
THEMES = ("light", "rust", "coal", "navy", "ayu")

# mdBook's sixth set of colours, a reader's who prefers dark and runs no
# scripts, as the faults name it.
NO_SCRIPT = "the dark without scripts"

# The room the text leaves the arrows on each side, from atomos.css.
ROOM = 120

TEXT = 4.5

# A line, an arrow, an outline: a graphical object (WCAG 2.2, 1.4.11).
LINE = 3

# How long the browser has to answer one message, and the search to show
# its results: a build machine under nice 19 is slow, never this slow.
ANSWER_WITHIN = 120
SEARCH_WITHIN = 15


def fail(message):
    print(f"manual-layout: {message}", file=sys.stderr)
    sys.exit(1)


class Browser:
    """Chromium, headless, spoken to over --remote-debugging-pipe: a
    message is JSON ended by a NUL byte, written to the browser's fd 3 and
    read from its fd 4."""

    def __init__(self):
        program = shutil.which("chromium")
        if program is None:
            fail("Chromium is not installed (§8a): apt install chromium, as ci/host-setup.sh does")
        self.profile = tempfile.mkdtemp(prefix="atomos-manual-layout-")
        to_browser, self.out = os.pipe()
        self.inp, from_browser = os.pipe()
        arguments = [
            program,
            "--headless=new",
            "--remote-debugging-pipe",
            f"--user-data-dir={self.profile}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-gpu",
            "--hide-scrollbars",
            "--force-color-profile=srgb",
            # Nothing of the manual comes from the network, and nothing goes.
            "--host-resolver-rules=MAP * ~NOTFOUND",
            "--proxy-server=127.0.0.1:9",
        ]
        # Chromium keeps its sandbox; as root it refuses to start with it,
        # and a build machine's CI may run as root.
        if os.geteuid() == 0:
            arguments.append("--no-sandbox")
        arguments.append("about:blank")
        self.pid = os.posix_spawn(
            program,
            arguments,
            os.environ,
            file_actions=[
                (os.POSIX_SPAWN_DUP2, to_browser, 3),
                (os.POSIX_SPAWN_DUP2, from_browser, 4),
                (os.POSIX_SPAWN_OPEN, 1, os.devnull, os.O_WRONLY, 0),
                (os.POSIX_SPAWN_OPEN, 2, os.devnull, os.O_WRONLY, 0),
            ],
        )
        os.close(to_browser)
        os.close(from_browser)
        self.buffer = b""
        self.next_id = 0
        self.events = []
        target = self.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        self.session = self.call("Target.attachToTarget", {"targetId": target, "flatten": True})[
            "sessionId"
        ]
        self.call("Page.enable", session=True)
        self.call("Runtime.enable", session=True)

    def message(self):
        while b"\0" not in self.buffer:
            ready, _, _ = select.select([self.inp], [], [], ANSWER_WITHIN)
            if not ready:
                fail(f"Chromium did not answer within {ANSWER_WITHIN} s")
            chunk = os.read(self.inp, 1 << 16)
            if not chunk:
                fail("Chromium closed its pipe")
            self.buffer += chunk
        line, self.buffer = self.buffer.split(b"\0", 1)
        return json.loads(line)

    def call(self, method, params=None, session=False):
        self.next_id += 1
        sent = {"id": self.next_id, "method": method, "params": params or {}}
        if session:
            sent["sessionId"] = self.session
        os.write(self.out, json.dumps(sent).encode() + b"\0")
        while True:
            answer = self.message()
            if answer.get("id") == self.next_id:
                if "error" in answer:
                    fail(f"{method}: {answer['error']}")
                return answer.get("result", {})
            self.events.append(answer)

    def wait(self, event):
        while True:
            for at, seen in enumerate(self.events):
                if seen.get("method") == event:
                    del self.events[: at + 1]
                    return
            self.events.append(self.message())

    def evaluate(self, expression):
        result = self.call(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": True},
            session=True,
        )
        if "exceptionDetails" in result:
            fail(f"a page's script failed: {result['exceptionDetails']}")
        return result["result"].get("value")

    def open(self, url, width, height=900, scripted=True, dark=False):
        """The page at `url` in a window `width` pixels wide; without its
        scripts, and for a reader who prefers dark, where asked."""
        self.call(
            "Emulation.setDeviceMetricsOverride",
            {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 600},
            session=True,
        )
        self.call("Emulation.setScriptExecutionDisabled", {"value": not scripted}, session=True)
        self.call(
            "Emulation.setEmulatedMedia",
            {"features": [{"name": "prefers-color-scheme", "value": "dark" if dark else "light"}]},
            session=True,
        )
        self.events.clear()
        self.call("Page.navigate", {"url": url}, session=True)
        self.wait("Page.loadEventFired")

    def screenshot(self, path):
        data = self.call("Page.captureScreenshot", {"format": "png"}, session=True)["data"]
        path.write_bytes(base64.b64decode(data))

    def close(self):
        """Chromium told to close, and given ten seconds to; killed, it being
        this script's own child, where it does not. Its answer is not waited
        for: it closes the pipe as it goes."""
        self.next_id += 1
        try:
            os.write(self.out, json.dumps({"id": self.next_id, "method": "Browser.close"}).encode() + b"\0")
        except OSError:
            pass
        for _ in range(100):
            if os.waitpid(self.pid, os.WNOHANG)[0]:
                break
            time.sleep(0.1)
        else:
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        for descriptor in (self.inp, self.out):
            os.close(descriptor)
        shutil.rmtree(self.profile, ignore_errors=True)


# The script each check runs in the page: WCAG's ratio of two computed
# colours, the colour a node's label is set on, and the geometry.
HELPERS = r"""
const rgb = (text) => {
  const found = text.match(/rgba?\(([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?/);
  if (found) return [+found[1], +found[2], +found[3], found[4] === undefined ? 1 : +found[4]];
  const srgb = text.match(/color\(srgb ([\d.]+) ([\d.]+) ([\d.]+)(?: \/ ([\d.]+))?/);
  if (srgb) return [srgb[1] * 255, srgb[2] * 255, srgb[3] * 255, srgb[4] === undefined ? 1 : +srgb[4]];
  return null;
};
const luminance = (c) => {
  const [r, g, b] = c.slice(0, 3).map((v) => {
    v /= 255;
    return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const ratio = (a, b) => {
  const [x, y] = [luminance(a), luminance(b)];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
};
const over = (top, under) => top[3] >= 1 ? top :
  [0, 1, 2].map((i) => top[i] * top[3] + under[i] * (1 - top[3])).concat([1]);
const background = (element) => {
  const stack = [];
  for (let at = element; at; at = at.parentElement) {
    const c = rgb(getComputedStyle(at).backgroundColor);
    if (c && c[3] > 0) stack.push(c);
    if (c && c[3] >= 1) break;
  }
  let colour = [255, 255, 255, 1];
  for (const c of stack.reverse()) colour = over(c, colour);
  return colour;
};
const rect = (element) => {
  if (!element) return null;
  const r = element.getBoundingClientRect();
  const style = getComputedStyle(element);
  if (r.width === 0 || r.height === 0 || style.display === 'none' || style.visibility === 'hidden') return null;
  return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width };
};
const overlaps = (a, b) => a && b && a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
"""

LAYOUT = (
    HELPERS
    + r"""
(async () => {
  const found = [];
  const toggle = document.getElementById('mdbook-search-toggle');
  const bar = document.getElementById('mdbook-searchbar');
  if (!toggle || !bar)
    return [`no search ${toggle ? 'bar, #mdbook-searchbar' : 'button, #mdbook-search-toggle'}: the search cannot be opened to be measured`];
  toggle.click();
  bar.value = 'machine';
  // The search loads its index when it opens, which takes a while on a
  // slow machine: it is asked again until it answers, or the time is up.
  const deadline = Date.now() + SEARCH_WITHIN * 1000;
  while (!document.querySelector('#mdbook-searchresults li') && Date.now() < deadline) {
    bar.dispatchEvent(new Event('input', { bubbles: true }));
    bar.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true, key: 'e' }));
    await new Promise((done) => setTimeout(done, 200));
  }
  if (!document.querySelector('#mdbook-searchresults li'))
    found.push(`the search for "machine" shows no result within ${SEARCH_WITHIN} s, so its results cannot be measured`);
  const main = document.querySelector('.content main');
  const content = document.querySelector('.content');
  const style = getComputedStyle(content);
  const column = content.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
  const wide = getComputedStyle(document.querySelector('.nav-wide-wrapper')).display !== 'none';
  const wanted = wide ? column - 2 * ROOM : column;
  const width = main.getBoundingClientRect().width;
  if (Math.abs(width - wanted) > 1)
    found.push(`the text is ${width.toFixed(0)} px wide, and ${wanted.toFixed(0)} px is the width --content-max-width gives it (${wide ? 'the arrows beside it' : 'no arrows beside it'})`);
  const arrows = [...document.querySelectorAll('.nav-wide-wrapper .nav-chapters')].map(rect).filter(Boolean);
  if (wide && !arrows.length) found.push('mdBook shows its page-turn arrows beside the text, and none was found to measure');
  const things = [['the text', main], ['the search bar', bar],
                  ['the search results', document.getElementById('mdbook-searchresults-outer')]];
  for (const [named, element] of things) {
    const box = rect(element);
    if (!box) {
      found.push(`${named}: hidden with the search open`);
      continue;
    }
    for (const arrow of arrows)
      if (overlaps(box, arrow)) found.push(`${named} lies under a page-turn arrow`);
  }
  return found;
})()
""".replace("ROOM", str(ROOM)).replace("SEARCH_WITHIN", str(SEARCH_WITHIN))
)

COLOURS = (
    HELPERS
    + r"""
((scripted) => {
  const found = [];
  const links = [...document.querySelectorAll('.content main a[href]:not(.header)')]
    .filter((link) => !link.closest('figure, pre'));
  for (const link of links) {
    const r = ratio(rgb(getComputedStyle(link).color), background(link));
    if (r < TEXT) found.push(`the link "${link.textContent.trim()}" is at ${r.toFixed(2)}:1`);
  }
  // Without scripts the sidebar is a frame of its own, toc.html.
  if (scripted) {
    const active = document.querySelector('#mdbook-sidebar .chapter a.active');
    if (active) {
      const r = ratio(rgb(getComputedStyle(active).color), background(active));
      if (r < TEXT) found.push(`the sidebar's entry for the open page is at ${r.toFixed(2)}:1`);
    } else found.push('no entry of the sidebar marked as the open page');
  }
  // What a label or a line is set on: the page, and each cluster's tint
  // its middle lies within, from the outermost in -- an edge inside a
  // cluster is drawn outside the cluster's group, on its tint all the
  // same; a label of a node, on the node's fill besides. A cluster's own
  // outline is set on what is around the cluster.
  const filled = (shape) => {
    const fill = shape && rgb(getComputedStyle(shape).fill);
    return fill && fill[3] > 0 ? fill : null;
  };
  const within = (box, at) => box.left <= at[0] && at[0] <= box.right && box.top <= at[1] && at[1] <= box.bottom;
  const middle = (box) => [(box.left + box.right) / 2, (box.top + box.bottom) / 2];
  let labels = 0;
  for (const figure of document.querySelectorAll('figure.diagram')) {
    const svg = figure.querySelector('svg');
    const page = background(figure);
    const tints = [...svg.querySelectorAll('g.cluster')]
      .map((cluster) => cluster.querySelector('path, polygon'))
      .filter(filled)
      .map((shape) => ({ shape, fill: filled(shape), box: shape.getBoundingClientRect() }))
      .sort((one, two) => two.box.width * two.box.height - one.box.width * one.box.height);
    const beneath = (box, except) => {
      let colour = page;
      for (const tint of tints)
        if (tint.shape !== except && within(tint.box, middle(box))) colour = over(tint.fill, colour);
      return colour;
    };
    for (const text of svg.querySelectorAll('text')) {
      const at = text.getBoundingClientRect();
      let under = beneath(at, null);
      const node = text.closest('g.node');
      const outline = node && node.querySelector('path, polygon, ellipse');
      const fill = filled(outline);
      if (fill) under = over(fill, under);
      const colour = rgb(getComputedStyle(text).fill);
      const r = colour ? ratio(over(colour, under), under) : 0;
      if (r < TEXT) found.push(`${figure.id}: its label "${text.textContent}" is at ${r.toFixed(2)}:1`);
      const box = outline && outline.getBoundingClientRect();
      if (box && (at.left < box.left - 1 || at.right > box.right + 1))
        found.push(`${figure.id}: its label "${text.textContent}" runs past its box, ${(Math.max(box.left - at.left, at.right - box.right)).toFixed(1)} px`);
      labels += 1;
    }
    // Each kind of line at its faintest, once a drawing.
    const faintest = new Map();
    const shapes = svg.querySelectorAll(
      'g.node > path, g.node > polygon, g.node > ellipse, g.cluster > path, g.cluster > polygon, g.edge > path, g.edge > polygon');
    for (const shape of shapes) {
      if (!shape.getClientRects().length) continue;
      const stroke = rgb(getComputedStyle(shape).stroke);
      if (!stroke || stroke[3] === 0) continue;
      const around = beneath(shape.getBoundingClientRect(), shape);
      const r = ratio(over(stroke, around), around);
      const group = shape.parentElement;
      const kind = group.classList.contains('lifeline') ? 'a lifeline' :
        group.classList.contains('edge') ? (shape.tagName === 'path' ? 'an edge' : 'an arrow') :
        group.classList.contains('cluster') ? "a cluster's outline" : "a node's outline";
      if (r < LINE && !(faintest.get(kind) <= r)) faintest.set(kind, r);
    }
    for (const [kind, r] of faintest)
      found.push(`${figure.id}: ${kind} is at ${r.toFixed(2)}:1 on what is around it, and a line is 3:1 at least`);
    const drawn = parseFloat(svg.getAttribute('width')) * 4 / 3;
    const shown = svg.getBoundingClientRect().width;
    if (shown > drawn + 1) found.push(`${figure.id} is shown ${shown.toFixed(0)} px wide, wider than the ${drawn.toFixed(0)} px it is drawn`);
  }
  return { found, links: links.length, labels };
})(SCRIPTED)
""".replace("TEXT", str(TEXT)).replace("LINE", str(LINE))
)


def colours(scripted):
    return COLOURS.replace("SCRIPTED", "true" if scripted else "false")


MEASURE = r"""
(() => {
  const lengths = [];
  for (const paragraph of document.querySelectorAll('.content main > p')) {
    const range = document.createRange();
    const walker = document.createTreeWalker(paragraph, NodeFilter.SHOW_TEXT);
    const lines = new Map();
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      for (let at = 0; at < node.length; at++) {
        range.setStart(node, at);
        range.setEnd(node, at + 1);
        const box = range.getClientRects()[0];
        if (!box) continue;
        const key = Math.round(box.top);
        lines.set(key, (lines.get(key) || 0) + 1);
      }
    }
    const counted = [...lines.values()];
    counted.pop();  // the last line of a paragraph is not full
    lengths.push(...counted);
  }
  return {
    column: document.querySelector('.content main').getBoundingClientRect().width,
    lengths,
  };
})()
"""


# The breakers: a view of the built manual broken on purpose, the script
# that measures it, and what the check must say of it.
#
# - the search's button gone: the text can no longer be measured with the
#   search open, and the check once passed then without a word;
# - the search's results hidden: nothing to hold clear of the arrows;
# - a label of an edge set on a cluster's tint it fails on, though it
#   passes on the page: the check once measured it on the page;
# - an edge too faint on that tint, and a label running past its node's
#   box: lines and boxes were once not measured at all;
# - the links of a reader who prefers dark and runs no scripts at mdBook's
#   own colour: that set of colours was once not measured;
# - a page reading a file beside it: the browser lets a page read none.
BREAKER_FIGURE = """
const figure = document.createElement('figure');
figure.className = 'diagram';
figure.id = 'diagram-breaker';
figure.innerHTML = '<svg width="150pt" height="75pt" viewBox="0 0 200 100">' +
  '<g class="graph"><g class="cluster"><polygon style="fill: rgb(200, 200, 200)" ' +
  'points="0,0 200,0 200,100 0,100"/></g>' +
  '<g class="edge"><path style="fill: none; stroke: rgb(215, 215, 215)" d="M 60 85 L 190 85"/>' +
  '<text x="100" y="50" style="fill: rgb(118, 118, 118)">on the tint</text></g>' +
  '<g class="node"><polygon style="fill: rgb(255, 255, 255); stroke: rgb(0, 0, 0)" ' +
  'points="10,10 40,10 40,30 10,30"/><text x="12" y="25" style="fill: rgb(0, 0, 0)">' +
  'far too long a label</text></g></g></svg>';
document.querySelector('.content main').append(figure);
"""
FAINT_LINKS = (
    "document.head.insertAdjacentHTML('beforeend', '<style>@media (prefers-color-scheme: dark) "
    "{ html:not(.js) { --links: #2b79a2 !important; } }</style>')"
)
READ_A_FILE = r"""
new Promise((done) => {
  const request = new XMLHttpRequest();
  request.onload = () => done('read');
  request.onerror = () => done('refused');
  try {
    request.open('GET', 'toc.html');
    request.send();
  } catch (error) {
    done('refused');
  }
})
"""


def found_with(start):
    return lambda said: any(fault.startswith(start) for fault in said["found"])


# Each: what it breaks, whether the page runs its scripts, the script that
# breaks it, the script that measures it, and what that must say.
BREAKERS = (
    ("the search's button gone", True, "document.getElementById('mdbook-search-toggle').remove()",
     LAYOUT, lambda said: any("no search button" in fault for fault in said)),
    ("the search's results hidden", True,
     "document.head.insertAdjacentHTML('beforeend', "
     "'<style>#mdbook-searchresults-outer { display: none !important; }</style>')", LAYOUT,
     lambda said: "the search results: hidden with the search open" in said),
    ("a label on a cluster's tint", True, BREAKER_FIGURE, colours(True),
     found_with('diagram-breaker: its label "on the tint"')),
    ("an edge too faint on a cluster's tint", True, BREAKER_FIGURE, colours(True),
     found_with("diagram-breaker: an edge is at")),
    ("a label past its node's box", True, BREAKER_FIGURE, colours(True),
     found_with('diagram-breaker: its label "far too long a label" runs past its box')),
    ("mdBook's links without scripts, in the dark", False, FAINT_LINKS, colours(False),
     found_with("the link ")),
    ("a page reading a file beside it", True, "", READ_A_FILE, lambda said: said == "refused"),
)


def breakers(browser, built):
    """Each breaker's view, measured; a line for each the check let pass."""
    unseen = []
    for named, scripted, breaking, measuring, caught in BREAKERS:
        browser.open((built / "index.html").as_uri(), 1440, scripted=scripted, dark=not scripted)
        if scripted:
            pick(browser, "light")
        if breaking:
            browser.evaluate(breaking)
        said = browser.evaluate(measuring)
        if not caught(said):
            unseen.append(f"its breaker went unseen, {named}: it said {json.dumps(said)[:300]}")
    return unseen


def pick(browser, theme):
    browser.evaluate(
        f"document.getElementById('mdbook-theme-{theme}').click(); "
        "new Promise((done) => setTimeout(done, 600))"
    )


def sidebar(browser, shown):
    browser.evaluate(
        "(() => { const box = document.getElementById('mdbook-sidebar-toggle-anchor');"
        f" if (box && box.checked !== {str(shown).lower()}) document.getElementById('mdbook-sidebar-toggle').click(); }})()"
    )


def main():
    arguments = sys.argv[1:]
    if not arguments:
        fail("usage: ci/manual-layout.py <built manual> [--screenshots <directory>] [--measure]")
    built = Path(arguments.pop(0)).resolve()
    shots = None
    measure = False
    while arguments:
        argument = arguments.pop(0)
        if argument == "--screenshots" and arguments:
            shots = Path(arguments.pop(0))
            shots.mkdir(parents=True, exist_ok=True)
        elif argument == "--measure":
            measure = True
        else:
            fail(f"an argument it does not know: {argument}")
    for page in PAGES:
        if not (built / page).is_file():
            fail(f"{built / page} is not there: name the directory `cargo xtask manual` built into")

    faults = []
    checked = 0
    linked = {}
    labels = {}
    browser = None
    try:
        browser = Browser()
        unseen = breakers(browser, built)
        if unseen:
            for line in unseen:
                print(f"manual-layout: {line}", file=sys.stderr)
            fail("it cannot fail where it should, and answers nothing of the manual: mend the check, not the breaker (§10)")
        for page in PAGES:
            url = (built / page).as_uri()
            for width in WIDTHS:
                for shown in (False, True):
                    browser.open(url, width)
                    sidebar(browser, shown)
                    for fault in browser.evaluate(LAYOUT):
                        faults.append(f"{page} at {width} px, sidebar {'open' if shown else 'shut'}: {fault}")
                    checked += 1
        # The colours: on the two pages, on every page that shows a
        # diagram, whose every label and line is held in every theme, and on
        # every page with a plain quotation, whose background no corrected
        # pair holds (contrast.rs); then each again without scripts, for a
        # reader who prefers dark.
        texts = {
            str(path.relative_to(built)): path.read_text(errors="replace")
            for path in built.rglob("*.html")
            if path.name != "print.html"
        }
        diagrammed = sorted(page for page, text in texts.items() if 'class="diagram"' in text)
        quoting = sorted(page for page, text in texts.items() if "<blockquote>" in text)
        if not diagrammed:
            faults.append('no page shows a diagram, `class="diagram"`, to measure')
        views = [(theme, True) for theme in THEMES] + [(NO_SCRIPT, False)]
        for page in dict.fromkeys([*PAGES, *diagrammed, *quoting]):
            for theme, scripted in views:
                browser.open((built / page).as_uri(), 1440, scripted=scripted, dark=not scripted)
                if scripted:
                    pick(browser, theme)
                coloured = browser.evaluate(colours(scripted))
                for fault in coloured["found"]:
                    faults.append(f"{page} in {theme}: {fault}")
                linked[theme] = linked.get(theme, 0) + coloured["links"]
                labels[theme] = labels.get(theme, 0) + coloured["labels"]
                checked += 1
        for theme, _ in views:
            if not linked.get(theme):
                faults.append(f"no page has a link to measure in {theme}")
            if diagrammed and not labels.get(theme):
                faults.append(f"no label of a diagram was measured in {theme}")
        if shots is not None:
            page = PAGES[0]
            for theme in THEMES:
                for width in (1440, 390):
                    browser.open((built / page).as_uri(), width, 900 if width > 600 else 844)
                    pick(browser, theme)
                    sidebar(browser, width > 600)
                    browser.evaluate("new Promise((done) => setTimeout(done, 150))")
                    browser.screenshot(shots / f"{theme}-{width}.png")
            print(f"manual-layout: {2 * len(THEMES)} screenshots in {shots}")
        if measure:
            for width in (1280, 1440, 1920, 2560):
                lengths, column = [], 0
                for page in PAGES:
                    browser.open((built / page).as_uri(), width)
                    sidebar(browser, True)
                    measured = browser.evaluate(MEASURE)
                    lengths += measured["lengths"]
                    column = max(column, measured["column"])
                if lengths:
                    print(
                        f"manual-layout: {width} px, sidebar open: the text {column:.0f} px wide, "
                        f"{statistics.median(lengths):.0f} characters a line (median), "
                        f"{max(lengths)} at most, over {len(lengths)} full lines"
                    )
    finally:
        if browser is not None:
            browser.close()
    if faults:
        print(f"manual-layout: {len(faults)} of what atomos adds to mdBook does not hold (§8a, Q-503):", file=sys.stderr)
        for fault in faults:
            print(f"  {fault}", file=sys.stderr)
        sys.exit(1)
    print(f"manual-layout: {checked} views held: the width, the arrows, the themes' colours, the diagrams")


if __name__ == "__main__":
    main()
