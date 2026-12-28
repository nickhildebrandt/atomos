---
type: reference
area: desktop
offscreen: [Keys, From a terminal, How it computes]
---

# Calculator

Calculator solves what you type or press, from a sum to a function of a
complex number. It converts between units and between number bases, and
holds the formulas of finance. It is GNOME Calculator 51.1, rewritten in
Rust: the same language of expressions and the same keys, arranged in
views, with tabs.

{{#picture calculator-basic}}

Like every app of the desktop, Calculator takes its light or dark style
from the system ([The look comes from the
system](index.md#the-look-comes-from-the-system)). In the dark style:

{{#picture calculator-dark}}

## Views

The view picker, the button in the middle of the header bar, chooses the
view of the tab: each view lists its icon and what it is for. Each view
shows other buttons beside the same display; in a window too short for
them all, the buttons scroll below the display, which stays in sight, and
a button reached with Tab scrolls into view:

| View | What its buttons do |
| --- | --- |
| Basic | The four operations, percentages, the remainder of a division and brackets |
| Scientific | Functions, powers, logarithms, trigonometry, complex numbers, variables and your own functions |
| Programming | Whole numbers in base 2, 8, 10 or 16, the bits of a number, bitwise operations and shifts |
| Financial | Ten financial calculations, each in a dialog of its own |
| Conversion | Converts a value from one unit to another of the same kind |

{{#picture calculator-views}}

{{#picture calculator-scientific}}

{{#picture calculator-short-window}}

The **Keypad** switch under the views, or Ctrl+Alt+K, hides the buttons of
every view, leaving the display alone for typing, and shows them again.

{{#picture calculator-keypad-hidden}}

## Work in tabs

Each tab is a worksheet of its own: its view, its history, its values and
functions, its angle unit, its number base and word size, and the units
it last converted. **New Tab** in the main menu, or Ctrl+T, opens one;
Ctrl+W closes it, and on a window's only tab closes the window, which keeps
the tab as the close button does; Shift+Ctrl+T opens the
tab you closed last again, with its history and its names. The tab bar
shows once a window has two tabs; in a narrow window, a button in the
header bar shows all tabs instead. Drag a tab out of the window, or choose
**Move to New Window** in its menu, to give it a window of its own.

{{#picture calculator-tabs}}

Calculator keeps your windows and their tabs from one start to the next,
each as you left it. Closing one of several windows forgets that window;
the last one you close, or quitting, keeps them all. Where the windows of
the last start cannot be read, Calculator keeps the file aside as
`windows.unreadable` in its data folder (or `windows.unreadable.2` and on,
where that name is taken), says so, and starts anew; where all 99 names
are taken, it keeps nothing until you move them.

## Calculate

Type an expression, or press its buttons, and press Enter or the equals
button. The result replaces the expression, ready for the next step, and
the history keeps each expression with its result. Press
Escape to clear the display. A result too large or too slow to compute in
a moment is stopped and said, rather than left running, and Escape stops a
calculation in progress too.

{{#picture calculator-failure}}

A percentage after a sum or a difference is a share of what it is added
to: `200 + 10%` is 220, and `200 - 10%` is 180.

## Fractions and exact results

A result that is a fraction is kept exact, and shown first as a decimal.
The button beside the result, or Shift+Ctrl+F, switches it to its
fraction, `7⁄4`, to its mixed number, `1 3⁄4`, and, where its digits
recur, to its recurring decimal, whose repeating digits carry a line
over them: `1/6` is `0.16̅`, `1/7` is `0.1̅4̅2̅8̅5̅7̅`. A period longer than
1000 digits is not written out. A result whose text is not exactly its
value, such as a rounded decimal, is marked `≈`. Fractions and recurring
decimals you copy are written as Unicode writes them, so that pasted
back, or typed, they are the same exact number.

{{#picture calculator-fractions}}

The Fractions functions show more:

| Function | What it gives |
| --- | --- |
| `cfrac(x)` | The continued fraction of `x`, `[a₀; a₁, a₂, …]`: all its terms for an exact fraction, `cfrac(7/4)` is `[1; 1, 3]`, up to 1000 terms; for a value such as `π` the terms until they agree with it to the number of decimals set in Preferences, then `…` and the `≈` mark: `[3; 7, 15, 1, 292, …]` |
| `fromcfrac(a₀; a₁; …)` | The fraction a continued fraction's terms make: `fromcfrac(1; 1; 3)` is `7⁄4` |
| `bestfrac(x; n)` | The fraction nearest `x` whose denominator is at most `n`: `bestfrac(π; 1000)` is `355⁄113`. For a value such as `π`, which Calculator holds to a fixed number of digits, a bound larger than those digits determine is refused, and the message says the largest they do |

A calculation that is one of these functions alone is shown in its form;
inside a longer expression its value is an ordinary number. A continued
fraction from the history goes back into the display as the
`fromcfrac` of its terms, since brackets round a number.

## Use the history

The history is a pane at the side of the window. It lists each
calculation of the window with the newest at the top: the result in bold,
and the expression under it. The **History** button in the header bar, or
F9, shows and hides it. Where the window is wide enough, the history sits
beside the buttons and stays open; Calculator remembers whether you hid
it there. In a narrower window the history opens over the buttons, and in
a narrow one it rises from the bottom as a sheet; either way it starts
hidden, and closes again once you have used a row, with Escape, or when
you click the dimmed buttons. In the narrowest window the button leaves
the header bar, and F9 opens the history. The Conversion view has no
display to reuse a result in, and so no history.

{{#picture calculator-history}}

- **Reuse a result**: click a row, or move to it and press Enter or
  Space. Its result goes into the display at the cursor, so that you
  can go on calculating with it.
- **Copy a result**: right-click a row, or press and hold it, or press
  the Menu key or Shift+F10 on it. **Copy Result** copies the result
  alone, and **Copy Calculation** copies the whole line, such as
  `6×7 = 42`. Ctrl+C on a row copies its result too.
- **Search**: type while a row has the focus. The history then shows
  only the calculations whose expression or result holds what you typed,
  whatever its case, and says **No Results** where none does. Escape ends
  the search. Once the history holds more than eight calculations, the
  search field shows at its top by itself and stays there; Escape then
  clears what you typed.

{{#picture calculator-history-narrowest}}

Alt+Left and Alt+Right step through the earlier expressions in the
display. Each tab keeps its own history, its last hundred calculations.
**Clear History** in the main menu, or Ctrl+Escape, empties the history
of the tab.

## Keep values and functions

Type `x = 5` to keep the value 5 under the name `x`; `x` then stands for
it in every expression. The **x** button, Variables and Constants,
lists them, and stores the current result under a name you type.

Type `name(x) = expression` to define a function of your own, its
parameters separated by `;`, and add a description after an `@`:
`area(w;h) = w*h @ area of a rectangle`. A function may call another,
but none may call itself, directly or through others: such a definition
is refused, and the display names the circle, such as
`twice → half → twice`. The tab keeps its values and functions exactly as
they are, with its other work, from one start to the next.

{{#picture calculator-variables}}

## Convert units and bases

In any view, a conversion is an expression: `1 inch in cm` is 2.54, and
`10 in hex` is A in base 16. The Conversion view does the same with two
fields: choose the kind of unit and the two units, and type in either
field. The kinds are angle, length, area, volume, mass, speed, duration,
frequency, temperature, energy, pressure, digital storage and number base.
Each unit is defined by its exact factor, so a conversion such as inches
to centimetres is exact, not rounded.

{{#picture calculator-conversion}}

Calculator does not convert currencies. Exchange rates change by the
minute and would have to be fetched from a server, and an app of the
atomos Desktop opens no network connection unless networking is its
function.

## Work with bits

In the Programming view, Ctrl+B, Ctrl+O, Ctrl+D and Ctrl+H show the
number in base 2, 8, 10 or 16. The bits below the display show the number
one bit at a time, and selecting a bit switches it. The word size, from 8
to 64 bits, is chosen with the view's word size button. Further buttons insert a character's
code, swap the order of the bytes and take the two's complement.

{{#picture calculator-bits}}

## Set the result's format

Preferences, in the main menu or with Ctrl+,, sets how a result is
written:

| Setting | What it does |
| --- | --- |
| Result Format | **Automatic**, **Fixed**, **Scientific** or **Engineering**; Automatic at first |
| Number of Decimals | How many digits after the decimal mark a result shows; 9 at first |
| Trailing Zeroes | Shows the zeros at the end of a result's decimals |
| Group Digits | Separates thousands as your language does |

These apply to every tab. The angle unit for trigonometry, degrees at
first, is the tab's, and the Scientific view's angle button steps it
through degrees, radians and gradians.

{{#picture calculator-preferences}}

## Keys

| Keys | Action |
| --- | --- |
| F1 | Opens this page |
| F10 | Opens the main menu |
| Ctrl+, | Opens Preferences |
| Ctrl+? | Lists the keys |
| Shift+Ctrl+P | Finds a command by its name |
| Ctrl+N | Opens a new window |
| Ctrl+T | Opens a new tab |
| Ctrl+W | Closes the tab; on the only tab, the window |
| Shift+Ctrl+T | Opens the tab closed last again |
| Ctrl+Page Down, Ctrl+Page Up | Selects the next or the previous tab |
| Ctrl+Q | Quits, keeping every window for the next start |
| F9 | Shows or hides the history |
| Ctrl+Escape | Clears the history |
| Ctrl+Alt+B | Basic view |
| Ctrl+Alt+S | Scientific view |
| Ctrl+Alt+P | Programming view |
| Ctrl+Alt+F | Financial view |
| Ctrl+Alt+C | Conversion view |
| Ctrl+Alt+K | Shows or hides the keypad |
| Ctrl+B, Ctrl+O, Ctrl+D, Ctrl+H | Base 2, 8, 10 or 16, in the Programming view |
| `*` | Multiplies |
| `/` | Divides |
| Ctrl+2 | Squares |
| Ctrl+I | Inserts the inverse, a power of minus one |
| Ctrl+' | Inserts the degree sign |
| Alt+[ | Inserts the floor brackets |
| Ctrl+[ | Inserts the ceiling brackets |
| Ctrl+E | Inserts an exponent of ten, for scientific notation |
| Alt with a digit | Types the digit as a subscript |
| Ctrl with a digit | Types the digit as a superscript |
| Ctrl+- | Types a superscript minus |
| Ctrl+C | Copies the display, or the result of the history row that has the focus |
| Ctrl+V | Pastes into the display |
| Ctrl+Z | Undoes |
| Shift+Ctrl+Z | Redoes |
| Alt+Left | Shows the previous expression |
| Alt+Right | Shows the next expression |
| Escape | Clears the display, and stops a calculation in progress |
| Shift+Ctrl+F | Switches the result between its decimal, its fractions and its recurring decimal |

Holding Shift shows the inverse functions on the buttons, such as the
inverse sine in place of the sine.

Pi, the square root and factorising have buttons and no key: across the
desktop Ctrl+P prints, Ctrl+R refreshes and Ctrl+F finds, so the
Calculator, which does none of these, leaves the three keys unused. A
few keys mean something of the Calculator's own, as it opens, zooms and
browses nothing; these are Ctrl+O, Ctrl+H, Ctrl+0, Ctrl+-, Alt+Left and
Alt+Right.

## From a terminal

`atomos-calculator --solve "expression"` prints the result and ends, with
the same precision and the same messages as the window, and the exit
status 1 where the expression has an error. `--view` opens a tab in a
view, by its name in lower case, such as `--view programming`, and
`--equation` a tab with an expression in the display; a Calculator
already running opens the tab in its window.

## How it computes

Calculator computes with MPFR, GNU's library of floating-point arithmetic
at a precision you set, at 2000 bits, about 600 decimal digits; a result
that is a fraction is kept exact as long as it can be. A calculation runs
apart from the window, within bounds of time and of size, so that no
expression, however large, freezes the app: `9^9^9^9` ends with a
message instead of filling the memory. Calculator reads and writes nothing
but its settings and its windows with their worksheets, and opens no
network connection.
