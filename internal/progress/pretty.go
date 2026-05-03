package progress

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pterm/pterm"
)

// Pretty is the colourful, spinner-driven UI used when stdout is a TTY.
// Each step is rendered as one line that animates while the module runs
// and switches to a final glyph (✓/⏵/✗) when the step completes.
type Pretty struct {
	out               io.Writer
	spinner           *pterm.SpinnerPrinter
	curStep           string
	stepStart         time.Time
	tailLines         int
	buf               *outputBuffer
	testBannerPending bool
}

// NewPretty constructs a Pretty UI bound to the given output.
func NewPretty(out io.Writer) *Pretty {
	return &Pretty{out: out, tailLines: 4, buf: newOutputBuffer(500)}
}

func (p *Pretty) Header(name, image, backend string) {
	body := pterm.Bold.Sprint(name) + "\n" +
		pterm.Gray("  base    ") + image + "\n" +
		pterm.Gray("  cache   ") + backend
	rendered := pterm.DefaultBox.
		WithTitle(pterm.LightBlue("atomos build")).
		WithTitleTopCenter().
		Sprint(body)

	// If TestBanner was called earlier in this run, render its
	// horizontal rule now — at the exact width pterm just chose for
	// the box — so the two stack tidily. We need the rendered string
	// to measure the width because pterm sizes the box to fit its
	// content (and content is variable: image hash length differs
	// per registry).
	if p.testBannerPending {
		p.testBannerPending = false
		p.printTestBanner(boxWidth(rendered))
	}
	pterm.Print(rendered + "\n")
}

// TestBanner marks the next Header call as "test mode": Pretty's
// Header consumes the flag and prints the TEST IMAGE rule above the
// header box at matching width. The deferred-print pattern avoids
// having to know the box width here (Header is what determines it).
func (p *Pretty) TestBanner() { p.testBannerPending = true }

// printTestBanner draws one full-width horizontal rule with a
// centered TEST IMAGE label, sized to match the build header's box.
// `width` is the rune count of the box's top border, including the
// corner characters.
func (p *Pretty) printTestBanner(width int) {
	const label = " TEST IMAGE  ·  ephemeral build, discarded after assertions run "
	labelW := utf8.RuneCountInString(label)
	if width < labelW+2 {
		width = labelW + 2
	}
	leftFill := (width - labelW) / 2
	rightFill := width - labelW - leftFill
	line := strings.Repeat("━", leftFill) + label + strings.Repeat("━", rightFill)
	style := pterm.NewStyle(pterm.FgLightRed, pterm.Bold)
	pterm.Println()
	pterm.Println(style.Sprint(line))
}

// boxWidth returns the rune-width of the first line of a rendered
// pterm box (the line carrying the top border). ANSI colour codes
// are stripped before counting.
func boxWidth(rendered string) int {
	clean := pterm.RemoveColorFromString(rendered)
	first := clean
	if i := strings.IndexByte(first, '\n'); i >= 0 {
		first = first[:i]
	}
	return utf8.RuneCountInString(first)
}

func (p *Pretty) Defaults(items []string) {
	if len(items) == 0 {
		return
	}
	pterm.Info.Println("Using default values for fields you did not set:")
	for _, it := range items {
		pterm.FgGray.Print("    • ")
		pterm.Println(it)
	}
}

func (p *Pretty) StepStart(id, module string) {
	p.curStep = id
	p.stepStart = time.Now()
	label := fmt.Sprintf("%s %s", pterm.Bold.Sprint(id), pterm.Gray("("+module+")"))
	sp, _ := pterm.DefaultSpinner.
		WithRemoveWhenDone(false).
		WithShowTimer(false).
		WithText(label).
		Start()
	p.spinner = sp
}

func (p *Pretty) StepHit(id, module string, dur time.Duration) {
	if p.spinner != nil {
		p.spinner.Success(fmt.Sprintf("%s %s %s",
			pterm.Bold.Sprint(id),
			pterm.Gray("("+module+")"),
			pterm.LightCyan("cached "+formatDuration(dur))))
		p.spinner = nil
	} else {
		pterm.Println(pterm.LightCyan("⏵ "), pterm.Bold.Sprint(id), pterm.Gray("("+module+")"), pterm.LightCyan("cached"))
	}
	p.buf.Clear(id)
	p.curStep = ""
}

func (p *Pretty) StepDone(id, module string, dur time.Duration) {
	if p.spinner != nil {
		p.spinner.Success(fmt.Sprintf("%s %s %s",
			pterm.Bold.Sprint(id),
			pterm.Gray("("+module+")"),
			pterm.LightGreen("done "+formatDuration(dur))))
		p.spinner = nil
	}
	p.buf.Clear(id)
	p.curStep = ""
}

func (p *Pretty) StepError(id, module string, dur time.Duration, err error) {
	if p.spinner != nil {
		p.spinner.Fail(fmt.Sprintf("%s %s %s",
			pterm.Bold.Sprint(id),
			pterm.Gray("("+module+")"),
			pterm.LightRed("failed "+formatDuration(dur))))
		p.spinner = nil
	}
	p.dumpBuffered(id)
	pterm.Error.Println(err.Error())
	p.curStep = ""
}

// PhaseStart starts a spinner for an internal phase (squashfs, initramfs,
// uki). It looks the same as StepStart but uses the phase id as the
// label since there is no module name to disambiguate.
func (p *Pretty) PhaseStart(id, label string) {
	p.curStep = id
	p.stepStart = time.Now()
	full := pterm.Bold.Sprint(label)
	sp, _ := pterm.DefaultSpinner.
		WithRemoveWhenDone(false).
		WithShowTimer(false).
		WithText(full).
		Start()
	p.spinner = sp
}

func (p *Pretty) PhaseDone(id string, dur time.Duration, info string) {
	if p.spinner != nil {
		txt := pterm.LightGreen("done " + formatDuration(dur))
		if info != "" {
			txt = txt + pterm.Gray("  ·  ") + info
		}
		p.spinner.Success(fmt.Sprintf("%s %s",
			pterm.Bold.Sprint(humaniseLabel(id)), txt))
		p.spinner = nil
	}
	p.buf.Clear(id)
	p.curStep = ""
}

func (p *Pretty) PhaseError(id string, dur time.Duration, err error) {
	if p.spinner != nil {
		p.spinner.Fail(fmt.Sprintf("%s %s",
			pterm.Bold.Sprint(humaniseLabel(id)),
			pterm.LightRed("failed "+formatDuration(dur))))
		p.spinner = nil
	}
	p.dumpBuffered(id)
	pterm.Error.Println(err.Error())
	p.curStep = ""
}

// dumpBuffered prints the captured stdout/stderr trail of the failing
// step or phase. Called by StepError / PhaseError to give the operator
// the context that led up to the failure — without it, the spinner UI
// only retains the last single line.
func (p *Pretty) dumpBuffered(id string) {
	lines := p.buf.Drain(id)
	if len(lines) == 0 {
		return
	}
	pterm.FgRed.Println("── output of " + id + " (last " +
		fmt.Sprintf("%d", len(lines)) + " lines) ──")
	for _, l := range lines {
		pterm.FgGray.Print("  ")
		pterm.Println(l)
	}
}

// humaniseLabel converts a snake/kebab phase id back into a friendly
// label for the success line. PhaseStart already shows a label, but we
// only stash the id; this keeps the closing line consistent.
func humaniseLabel(id string) string {
	if id == "" {
		return ""
	}
	return strings.ReplaceAll(id, "-", " ")
}

func (p *Pretty) CommandOutput(stepID, line string, lvl slog.Level) {
	if line == "" {
		return
	}
	// Buffer the full line so StepError / PhaseError can dump the trail
	// of output that led up to a failure. The buffer is bounded inside
	// outputBuffer.
	p.buf.Append(stepID, line)
	// Pterm's spinner repaints on every Println we send, which would
	// flood the screen for verbose apt output. Instead we update the
	// spinner's tagline with the most recent line so the developer
	// sees it without losing the spinner animation.
	if p.spinner != nil {
		short := strings.TrimSpace(line)
		if len(short) > 90 {
			short = short[:87] + "…"
		}
		p.spinner.UpdateText(fmt.Sprintf("%s %s %s",
			pterm.Bold.Sprint(stepID),
			pterm.Gray(short), ""))
	}
}

func (p *Pretty) Outputs(efiPath, efiDigest string) {
	pterm.Println()
	pterm.NewStyle(pterm.FgLightCyan, pterm.Bold).Println("Artifacts")
	pterm.Println("  ", pterm.LightGreen("✓"), pterm.Bold.Sprint(efiPath))
	pterm.Println("  ", pterm.Gray("digest "), efiDigest)
}

func (p *Pretty) Summary(total time.Duration, hits, misses int) {
	pterm.Println()
	pterm.NewStyle(pterm.FgLightCyan, pterm.Bold).Println("Done")
	parts := []string{
		pterm.LightGreen(fmt.Sprintf("%d steps run", misses)),
		pterm.LightCyan(fmt.Sprintf("%d cache hits", hits)),
		pterm.Bold.Sprint(formatDuration(total) + " total"),
	}
	pterm.Println("  " + strings.Join(parts, pterm.Gray("  ·  ")))
}

// testPassPrinter / testFailPrinter / testSkipPrinter override the
// default green "SUCCESS" / red "ERROR" badges the spinner renders
// for module steps. Tests use a blue PASS badge so the eye can sort
// build steps from test assertions in a long output.
var (
	testPassPrinter = pterm.PrefixPrinter{
		MessageStyle: pterm.NewStyle(pterm.FgLightBlue),
		Prefix: pterm.Prefix{
			Style: pterm.NewStyle(pterm.FgBlack, pterm.BgLightBlue),
			Text:  " PASS ",
		},
	}
	testFailPrinter = pterm.PrefixPrinter{
		MessageStyle: pterm.NewStyle(pterm.FgLightRed),
		Prefix: pterm.Prefix{
			Style: pterm.NewStyle(pterm.FgBlack, pterm.BgLightRed),
			Text:  " FAIL ",
		},
	}
	testSkipPrinter = pterm.PrefixPrinter{
		MessageStyle: pterm.NewStyle(pterm.FgGray),
		Prefix: pterm.Prefix{
			Style: pterm.NewStyle(pterm.FgBlack, pterm.BgGray),
			Text:  " SKIP ",
		},
	}
)

// TestStart begins one test assertion. Renders identically to a step
// spinner (so the operator sees the same loading animation), with
// custom Success/Fail printers wired so the closing line displays a
// blue PASS / red FAIL badge — visually distinct from the green
// module SUCCESS badges that precede it.
//
// pterm exposes SuccessPrinter / FailPrinter as struct fields (not
// With-methods), so we copy the default spinner template and assign
// the test-specific printers before chaining the standard With*
// methods.
func (p *Pretty) TestStart(name string) {
	p.curStep = name
	p.stepStart = time.Now()
	tmpl := pterm.DefaultSpinner
	pp, fp := testPassPrinter, testFailPrinter
	tmpl.SuccessPrinter = &pp
	tmpl.FailPrinter = &fp
	sp, _ := tmpl.
		WithRemoveWhenDone(false).
		WithShowTimer(false).
		WithText(pterm.Bold.Sprint(name) + " " + pterm.Gray("(test)")).
		Start()
	p.spinner = sp
}

// TestPass closes a TestStart with a successful assertion (blue PASS
// badge from testPassPrinter).
func (p *Pretty) TestPass(name string, dur time.Duration) {
	if p.spinner != nil {
		p.spinner.Success(fmt.Sprintf("%s %s %s",
			pterm.Bold.Sprint(name),
			pterm.Gray("(test)"),
			pterm.LightBlue("ok "+formatDuration(dur))))
		p.spinner = nil
	}
	p.buf.Clear(name)
	p.curStep = ""
}

// TestFail closes a TestStart with a failed assertion (red FAIL
// badge from testFailPrinter). The error message is printed indented
// under the failure line so the operator gets the comparison detail
// without scrolling.
func (p *Pretty) TestFail(name string, dur time.Duration, err error) {
	if p.spinner != nil {
		p.spinner.Fail(fmt.Sprintf("%s %s %s",
			pterm.Bold.Sprint(name),
			pterm.Gray("(test)"),
			pterm.LightRed("failed "+formatDuration(dur))))
		p.spinner = nil
	}
	if err != nil {
		pterm.FgRed.Println("    " + err.Error())
	}
	p.buf.Clear(name)
	p.curStep = ""
}

// TestSkip records a test the operator excluded with --skip. Rendered
// with a gray SKIP badge so it stays out of the way visually.
func (p *Pretty) TestSkip(name, reason string) {
	msg := pterm.Bold.Sprint(name) + " " + pterm.Gray("(test)")
	if reason != "" {
		msg += " " + pterm.Gray(reason)
	}
	testSkipPrinter.Println(msg)
}

// TestSummary prints the test-only result block right after the
// build's own Summary has been displayed. Two short blocks read
// cleanly: one tells you what was built, the next tells you what the
// assertions said about it.
func (p *Pretty) TestSummary(s TestStats) {
	pterm.Println()
	pterm.NewStyle(pterm.FgLightCyan, pterm.Bold).Println("Tests")
	parts := []string{pterm.LightBlue(fmt.Sprintf("%d passed", s.Passed))}
	if s.Failed > 0 {
		parts = append(parts, pterm.LightRed(fmt.Sprintf("%d failed", s.Failed)))
	} else {
		parts = append(parts, pterm.Gray("0 failed"))
	}
	if s.Skipped > 0 {
		parts = append(parts, pterm.Gray(fmt.Sprintf("%d skipped", s.Skipped)))
	}
	parts = append(parts, pterm.Bold.Sprint(formatDuration(s.Total)+" total"))
	pterm.Println("  " + strings.Join(parts, pterm.Gray("  ·  ")))
}

func (p *Pretty) Info(msg string, args ...any) {
	pterm.Info.Println(formatKV(msg, args))
}

func (p *Pretty) Warn(msg string, args ...any) {
	pterm.Warning.Println(formatKV(msg, args))
}

// formatDuration renders durations as humans want to read them: ms below a
// second, s.x between a second and a minute, m:ss above.
func formatDuration(d time.Duration) string {
	switch {
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%.1fs", d.Seconds())
	default:
		min := int(d / time.Minute)
		sec := int((d % time.Minute) / time.Second)
		return fmt.Sprintf("%dm%02ds", min, sec)
	}
}

func formatKV(msg string, args []any) string {
	if len(args) == 0 {
		return msg
	}
	var b strings.Builder
	b.WriteString(msg)
	b.WriteString("  ")
	for i := 0; i+1 < len(args); i += 2 {
		fmt.Fprintf(&b, "%s=%v ", pterm.Gray(fmt.Sprint(args[i])), args[i+1])
	}
	return strings.TrimSpace(b.String())
}

// IsTerminal reports whether the given file looks like an interactive
// terminal (so we should pick the Pretty UI). It is intentionally
// permissive: we accept any non-pipe writer.
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}
