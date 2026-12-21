// Command record_demo renders the offline ACLGuard mock-mode demo as a
// deterministic GIF. Every command in the scenario is executed for real
// against ./aclguard; no LDAP server, credentials, network access, or fixture
// mutation is involved.
//
// The terminal glyphs use the public-domain font8x8_basic bitmap font by
// Daniel Hepper, based on public-domain VGA font data by Marcel Sondaar.
package main

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/gif"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	width      = 960
	height     = 600
	padX       = 24
	top        = 58
	bottomPad  = 18
	headerH    = 38
	lineHeight = 18
	cellWidth  = 8
	maxCols    = 104
)

const (
	idxBackground = iota
	idxHeader
	idxHeaderText
	idxPrompt
	idxCommand
	idxOutput
	idxMuted
	idxBorder
	idxRed
	idxYellow
	idxGreen
)

var palette = color.Palette{
	color.RGBA{10, 14, 26, 255},
	color.RGBA{24, 30, 48, 255},
	color.RGBA{139, 148, 171, 255},
	color.RGBA{126, 231, 135, 255},
	color.RGBA{240, 246, 252, 255},
	color.RGBA{201, 209, 217, 255},
	color.RGBA{139, 148, 171, 255},
	color.RGBA{48, 56, 78, 255},
	color.RGBA{255, 95, 86, 255},
	color.RGBA{255, 189, 46, 255},
	color.RGBA{39, 201, 63, 255},
}

var scenario = [][]string{
	{"./aclguard", "--version"},
	{"./aclguard", "--mock", "status"},
	{"./aclguard", "--mock", "alerts", "--recent"},
	{"./aclguard", "--mock", "correlate", "--attack", "kerberoasting"},
	{"./aclguard", "--mock", "analyze", "--incident", "latest"},
	{"./aclguard", "--mock", "metrics", "--throughput"},
	{"./aclguard", "--mock", "correlate", "--attack", "privilege_escalation", "--json"},
}

const prompt = "operator@lant3rn:~/Lant3rn$"

// font8x8 contains printable ASCII U+0020 through U+007E. Each uint64 stores
// eight rows, most-significant byte first. Within a row, bit 0 is the leftmost
// pixel, matching the font8x8_basic representation.
var font8x8 = [95]uint64{
	0x0000000000000000,
	0x183C3C1818001800,
	0x3636000000000000,
	0x36367F367F363600,
	0x0C3E031E301F0C00,
	0x006333180C666300,
	0x1C361C6E3B336E00,
	0x0606030000000000,
	0x180C0606060C1800,
	0x060C1818180C0600,
	0x00663CFF3C660000,
	0x000C0C3F0C0C0000,
	0x00000000000C0C06,
	0x0000003F00000000,
	0x00000000000C0C00,
	0x6030180C06030100,
	0x3E63737B6F673E00,
	0x0C0E0C0C0C0C3F00,
	0x1E33301C06333F00,
	0x1E33301C30331E00,
	0x383C36337F307800,
	0x3F031F3030331E00,
	0x1C06031F33331E00,
	0x3F3330180C0C0C00,
	0x1E33331E33331E00,
	0x1E33333E30180E00,
	0x000C0C00000C0C00,
	0x000C0C00000C0C06,
	0x180C0603060C1800,
	0x00003F00003F0000,
	0x060C1830180C0600,
	0x1E3330180C000C00,
	0x3E637B7B7B031E00,
	0x0C1E33333F333300,
	0x3F66663E66663F00,
	0x3C66030303663C00,
	0x1F36666666361F00,
	0x7F46161E16467F00,
	0x7F46161E16060F00,
	0x3C66030373667C00,
	0x3333333F33333300,
	0x1E0C0C0C0C0C1E00,
	0x7830303033331E00,
	0x6766361E36666700,
	0x0F06060646667F00,
	0x63777F7F6B636300,
	0x63676F7B73636300,
	0x1C36636363361C00,
	0x3F66663E06060F00,
	0x1E3333333B1E3800,
	0x3F66663E36666700,
	0x1E33070E38331E00,
	0x3F2D0C0C0C0C1E00,
	0x3333333333333F00,
	0x33333333331E0C00,
	0x6363636B7F776300,
	0x6363361C1C366300,
	0x3333331E0C0C1E00,
	0x7F6331184C667F00,
	0x1E06060606061E00,
	0x03060C1830604000,
	0x1E18181818181E00,
	0x081C366300000000,
	0x00000000000000FF,
	0x0C0C180000000000,
	0x00001E303E336E00,
	0x0706063E66663B00,
	0x00001E3303331E00,
	0x3830303E33336E00,
	0x00001E333F031E00,
	0x1C36060F06060F00,
	0x00006E33333E301F,
	0x0706366E66666700,
	0x0C000E0C0C0C1E00,
	0x300030303033331E,
	0x070666361E366700,
	0x0E0C0C0C0C0C1E00,
	0x0000337F7F6B6300,
	0x00001F3333333300,
	0x00001E3333331E00,
	0x00003B66663E060F,
	0x00006E33333E3078,
	0x00003B6E66060F00,
	0x00003E031E301F00,
	0x080C3E0C0C2C1800,
	0x0000333333336E00,
	0x00003333331E0C00,
	0x0000636B7F7F3600,
	0x000063361C366300,
	0x00003333333E301F,
	0x00003F190C263F00,
	0x380C0C070C0C3800,
	0x1818180018181800,
	0x070C0C380C0C0700,
	0x6E3B000000000000,
}

type terminalLine struct {
	kind string
	text string
}

type terminalBuffer struct {
	lines   []terminalLine
	maxCols int
}

func wrapLine(line string, width int) []string {
	if len(line) <= width {
		return []string{line}
	}

	var out []string
	for len(line) > width {
		cut := width
		if idx := strings.LastIndex(line[:cut], " "); idx > 0 {
			cut = idx + 1
		}
		out = append(out, line[:cut])
		line = strings.TrimLeft(line[cut:], " ")
		if line == "" {
			return out
		}
	}
	return append(out, line)
}

func (t *terminalBuffer) add(kind, text string) {
	for _, line := range strings.Split(text, "\n") {
		for _, wrapped := range wrapLine(line, t.maxCols) {
			t.lines = append(t.lines, terminalLine{kind: kind, text: wrapped})
		}
	}
}

func (t *terminalBuffer) replaceLast(kind, text string) {
	for len(t.lines) > 0 && t.lines[len(t.lines)-1].kind == "typing" {
		t.lines = t.lines[:len(t.lines)-1]
	}
	t.add(kind, text)
}

func fillRect(img *image.Paletted, rect image.Rectangle, colorIndex uint8) {
	draw.Draw(img, rect, &image.Uniform{palette[colorIndex]}, image.Point{}, draw.Src)
}

func fillCircle(img *image.Paletted, cx, cy, radius int, colorIndex uint8) {
	for y := -radius; y <= radius; y++ {
		for x := -radius; x <= radius; x++ {
			if x*x+y*y <= radius*radius {
				setPixel(img, cx+x, cy+y, colorIndex)
			}
		}
	}
}

func setPixel(img *image.Paletted, x, y int, colorIndex uint8) {
	if image.Pt(x, y).In(img.Rect) {
		img.SetColorIndex(x, y, colorIndex)
	}
}

func drawGlyph(img *image.Paletted, x, y int, r rune, colorIndex uint8) {
	if r < 32 || r > 126 {
		r = '?'
	}
	glyph := font8x8[r-32]
	for row := 0; row < 8; row++ {
		bits := byte(glyph >> uint((7-row)*8))
		for col := 0; col < 8; col++ {
			if bits&(1<<uint(col)) != 0 {
				py := y + row*2
				setPixel(img, x+col, py, colorIndex)
				setPixel(img, x+col, py+1, colorIndex)
			}
		}
	}
}

func drawText(img *image.Paletted, x, y int, text string, colorIndex uint8) {
	col := 0
	for _, r := range text {
		drawGlyph(img, x+col*cellWidth, y, r, colorIndex)
		col++
	}
}

func textColor(kind string) uint8 {
	switch kind {
	case "prompt":
		return idxPrompt
	case "command", "typing":
		return idxCommand
	case "muted":
		return idxMuted
	default:
		return idxOutput
	}
}

func (t *terminalBuffer) render() *image.Paletted {
	img := image.NewPaletted(image.Rect(0, 0, width, height), palette)
	fillRect(img, image.Rect(0, 0, width, headerH), idxHeader)
	fillCircle(img, 22, 18, 5, idxRed)
	fillCircle(img, 42, 18, 5, idxYellow)
	fillCircle(img, 62, 18, 5, idxGreen)

	title := "ACLGuard offline mock-mode demo"
	drawText(img, (width-len(title)*cellWidth)/2, 11, title, idxHeaderText)
	for x := 0; x < width; x++ {
		setPixel(img, x, headerH, idxBorder)
	}

	maxRows := (height - top - bottomPad) / lineHeight
	start := 0
	if len(t.lines) > maxRows {
		start = len(t.lines) - maxRows
	}
	y := top
	for _, line := range t.lines[start:] {
		drawText(img, padX, y, line.text, textColor(line.kind))
		y += lineHeight
	}
	return img
}

func appendFrame(frames []*image.Paletted, delays []int, terminal *terminalBuffer, durationMS int) ([]*image.Paletted, []int) {
	frames = append(frames, terminal.render())
	delay := durationMS / 10
	if delay < 1 {
		delay = 1
	}
	delays = append(delays, delay)
	return frames, delays
}

func runCommand(root string, args []string) (string, error) {
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = root
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("demo command failed: %s\nerror: %w\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), err, stdout.String(), stderr.String())
	}
	if stderr.Len() != 0 {
		return "", fmt.Errorf("demo command wrote to stderr: %s\n%s", strings.Join(args, " "), stderr.String())
	}
	return strings.TrimRight(stdout.String(), "\n"), nil
}

func buildBinary(root string) error {
	cmd := exec.Command("make", "-s")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("make -s failed: %w\n%s", err, out)
	}
	return nil
}

func renderDemo(root, outputPath string) error {
	terminal := &terminalBuffer{maxCols: maxCols}
	frames := []*image.Paletted{}
	delays := []int{}

	terminal.add("muted", "Reproducible CLI demo - fixture-backed mock mode, no directory credentials")
	terminal.add("muted", "Every command below is executed against the built ./aclguard binary.")
	terminal.add("output", "")
	frames, delays = appendFrame(frames, delays, terminal, 1800)

	for _, args := range scenario {
		command := strings.Join(args, " ")
		terminal.add("output", "")
		promptLine := prompt + " "
		terminal.add("typing", promptLine)
		for end := 5; end < len(command)+5; end += 5 {
			typedEnd := end
			if typedEnd > len(command) {
				typedEnd = len(command)
			}
			terminal.replaceLast("typing", promptLine+command[:typedEnd])
			frames, delays = appendFrame(frames, delays, terminal, 50)
		}
		terminal.replaceLast("command", promptLine+command)
		frames, delays = appendFrame(frames, delays, terminal, 240)

		output, err := runCommand(root, args)
		if err != nil {
			return err
		}
		terminal.add("output", output)
		frames, delays = appendFrame(frames, delays, terminal, 950)
	}

	terminal.add("output", "")
	terminal.add("muted", "Replay: go run scripts/record_demo.go")
	frames, delays = appendFrame(frames, delays, terminal, 2400)

	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return err
	}
	file, err := os.Create(outputPath)
	if err != nil {
		return err
	}

	encoded := gif.GIF{Image: frames, Delay: delays, LoopCount: 0}
	if err := gif.EncodeAll(file, &encoded); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func repoRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("cannot resolve recorder source path")
	}
	return filepath.Dir(filepath.Dir(file)), nil
}

func run() error {
	root, err := repoRoot()
	if err != nil {
		return err
	}

	defaultOutput := filepath.Join(root, "assets", "demo", "lant3rn-cli-demo.gif")
	output := flag.String("output", defaultOutput, "GIF path to write")
	noBuild := flag.Bool("no-build", false, "use the existing ./aclguard binary instead of running make -s first")
	printSHA256 := flag.Bool("print-sha256", false, "print the rendered GIF SHA-256 after writing it")
	flag.Parse()

	if !*noBuild {
		if err := buildBinary(root); err != nil {
			return err
		}
	}
	binaryPath := filepath.Join(root, "aclguard")
	if st, err := os.Stat(binaryPath); err != nil || st.IsDir() {
		return fmt.Errorf("./aclguard does not exist; run make or omit --no-build")
	}

	outputPath := *output
	if !filepath.IsAbs(outputPath) {
		outputPath = filepath.Join(root, outputPath)
	}
	if err := renderDemo(root, outputPath); err != nil {
		return err
	}

	info, err := os.Stat(outputPath)
	if err != nil {
		return err
	}
	displayPath := outputPath
	if rel, err := filepath.Rel(root, outputPath); err == nil && !strings.HasPrefix(rel, "..") {
		displayPath = rel
	}
	fmt.Printf("wrote %s (%d bytes)\n", displayPath, info.Size())

	if *printSHA256 {
		content, err := os.ReadFile(outputPath)
		if err != nil {
			return err
		}
		fmt.Printf("%x\n", sha256.Sum256(content))
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "record_demo: %v\n", err)
		os.Exit(1)
	}
}
