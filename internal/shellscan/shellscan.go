// Package shellscan reads the text of a shell command well enough to say which
// programs it would run and what they point at.
//
// It is a scanner, not an interpreter: it never expands, evaluates or runs
// anything. Its input is written by attackers, so it works in one pass, with a
// fixed limit on input size and on the number of commands returned.
package shellscan

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/theHabesa1/syscadence/internal/event"
)

const (
	maxInput    = 16 << 10
	maxCommands = 64
	maxWords    = 512
)

// Command is one simple command: a program and its arguments.
type Command struct {
	Prog string // lower-case base name
	Args []string
}

// words that introduce or join commands rather than being one
var keywords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "fi": true, "do": true,
	"done": true, "while": true, "until": true, "esac": true, "!": true, "{": true,
	"}": true, "time": true, "exec": true, "command": true, "builtin": true,
}

// launchers run the program named in their arguments. The value is the set of
// their options that take a separate argument.
var launchers = map[string]string{
	"sudo": "ugpCDhTrt", "doas": "uC", "env": "uCS", "nice": "n", "nohup": "", "setsid": "",
	"timeout": "ks", "stdbuf": "ioe", "ionice": "cnp", "xargs": "IPLnsdEa", "time": "fo",
	"proxychains": "f", "proxychains4": "f", "unbuffer": "",
}

// Commands returns the simple commands in text, in order. Launchers such as
// sudo and timeout are reported as commands of their own, followed by the
// program they launch.
func Commands(text string) []Command { return commands(nil, text, 0) }

// FromArgv is Commands for a program that was started without a shell.
func FromArgv(argv []string) []Command {
	if len(argv) == 0 {
		return nil
	}
	if len(argv) > maxWords {
		argv = argv[:maxWords]
	}
	out := appendCommand(nil, argv, 0)
	return out[:min(len(out), maxCommands)]
}

func commands(out []Command, text string, depth int) []Command {
	for _, words := range split(text) {
		out = appendCommand(out, words, depth)
		if len(out) >= maxCommands {
			return out[:maxCommands]
		}
	}
	return out
}

func appendCommand(out []Command, words []string, depth int) []Command {
	// Skip leading keywords and VAR=value assignments.
	for len(words) > 0 && (keywords[words[0]] || isAssignment(words[0])) {
		words = words[1:]
	}
	if len(words) == 0 || words[0] == "for" || words[0] == "case" || words[0] == "function" {
		return out
	}
	prog := event.BaseName(words[0])
	if prog == "" {
		return out
	}
	out = append(out, Command{Prog: prog, Args: words[1:]})
	if depth >= 4 {
		return out
	}
	if text, ok := remoteText(prog, words[1:]); ok {
		return commands(out, text, depth+1)
	}
	if rest := containerArgs(prog, words[1:]); len(rest) > 0 {
		return appendCommand(out, rest, depth+1)
	}
	if len(words) > 2 && shells[prog] {
		if text, ok := Inline(prog, words); ok {
			return commands(out, text, depth+1)
		}
	}
	opts, isLauncher := launchers[prog]
	if !isLauncher {
		return out
	}
	rest := words[1:]
	for len(rest) > 0 {
		w := rest[0]
		switch {
		case w == "--":
			return appendCommand(out, rest[1:], depth+1)
		case isAssignment(w):
			rest = rest[1:]
		case strings.HasPrefix(w, "-"):
			rest = rest[1:]
			// "-k 5" takes the next word, "-k5" and "--kill-after=5" do not.
			if len(w) == 2 && strings.ContainsRune(opts, rune(w[1])) && len(rest) > 0 {
				rest = rest[1:]
			}
		case prog == "timeout" && w[0] >= '0' && w[0] <= '9':
			rest = rest[1:] // the duration
		default:
			return appendCommand(out, rest, depth+1)
		}
	}
	return out
}

var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true, "ksh": true, "cmd": true, "powershell": true, "pwsh": true}

// remoteText returns the command that ssh would run on another machine.
func remoteText(prog string, args []string) (string, bool) {
	if prog != "ssh" {
		return "", false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if len(a) == 2 && strings.ContainsRune("BbcDEeFIiJLlmOopQRSWw", rune(a[1])) {
				i++
			}
			continue
		}
		text := strings.Join(args[i+1:], " ") // a is the host
		return text, text != ""
	}
	return "", false
}

// containerValueOptions are the options of docker run and exec that take a
// separate value and are common enough to matter.
var containerValueOptions = map[string]bool{
	"-e": true, "--env": true, "-v": true, "--volume": true, "-w": true, "--workdir": true, "-u": true, "--user": true,
	"-p": true, "--publish": true, "--name": true, "--network": true, "--net": true, "--entrypoint": true, "--mount": true,
	"--platform": true, "--cap-add": true, "--env-file": true, "--memory": true, "-m": true, "--cpus": true, "-c": true,
	"-n": true, "--namespace": true, "--container": true, "--context": true, "-l": true, "--label": true, "--add-host": true,
}

// containerArgs returns the program that a container client starts. For
// "docker run" the image name comes first: many tools ship as an image, as in
// "docker run projectdiscovery/nuclei -u ...".
func containerArgs(prog string, args []string) []string {
	switch prog {
	case "docker", "podman", "nerdctl", "kubectl", "oc":
	default:
		return nil
	}
	verb := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--" && verb != "":
			return args[i+1:]
		case strings.HasPrefix(a, "-"):
			if containerValueOptions[a] {
				i++
			}
		case verb == "" && (a == "run" || a == "exec"):
			verb = a
		case verb == "" && (a == "container" || a == "compose"):
		case verb == "":
			return nil
		case verb == "exec" && (prog == "kubectl" || prog == "oc"):
			// The pod. What follows "--" is the command.
		case verb == "exec":
			return args[i+1:]
		default: // docker run IMAGE [ARG...]
			image := a[strings.LastIndexByte(a, '/')+1:]
			if j := strings.IndexAny(image, ":@"); j > 0 {
				image = image[:j]
			}
			return append([]string{image}, args[i+1:]...)
		}
	}
	return nil
}

func isAssignment(w string) bool {
	i := strings.IndexByte(w, '=')
	if i <= 0 {
		return false
	}
	for j, r := range w[:i] {
		if !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || j > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// split breaks text into lists of words, one list per simple command. Text in
// quotes stays one word. Command substitution starts a new command, so the
// programs inside $(...) are seen too.
func split(text string) [][]string {
	if len(text) > maxInput {
		text = text[:maxInput]
	}
	text = stripHeredocs(text)
	var (
		out   [][]string
		words []string
		cur   strings.Builder
		has   bool // cur holds a word, possibly empty
		total int
	)
	endWord := func() {
		if has && total < maxWords {
			words = append(words, cur.String())
			total++
		}
		cur.Reset()
		has = false
	}
	endCommand := func() {
		endWord()
		if len(words) > 0 && len(out) < maxCommands {
			out = append(out, words)
		}
		words = nil
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch c {
		case '\\':
			if i+1 < len(text) {
				i++
				if text[i] != '\n' {
					cur.WriteByte(text[i])
					has = true
				}
			}
		case '\'':
			j := strings.IndexByte(text[i+1:], '\'')
			if j < 0 {
				j = len(text) - i - 1
			}
			cur.WriteString(text[i+1 : i+1+j])
			has = true
			i += j + 1
		case '"':
			has = true
			for i++; i < len(text) && text[i] != '"'; i++ {
				if text[i] == '\\' && i+1 < len(text) {
					i++
				}
				cur.WriteByte(text[i])
			}
		case ' ', '\t':
			endWord()
		case '#':
			if !has { // a comment runs to the end of the line
				for i < len(text) && text[i] != '\n' {
					i++
				}
				endCommand()
			} else {
				cur.WriteByte(c)
			}
		case '\n', ';', '|', '(', ')', '`':
			endCommand()
		case '&':
			// "2>&1" and "&>file" are redirections, not separators.
			prevRedirect := i > 0 && (text[i-1] == '>' || text[i-1] == '<')
			nextRedirect := i+1 < len(text) && text[i+1] == '>'
			if prevRedirect || nextRedirect {
				cur.WriteByte(c)
				has = true
			} else {
				endCommand()
			}
		case '$':
			if i+1 < len(text) && text[i+1] == '(' {
				endCommand()
				i++
			} else {
				cur.WriteByte(c)
				has = true
			}
		default:
			cur.WriteByte(c)
			has = true
		}
	}
	endCommand()
	return out
}

var reHeredoc = regexp.MustCompile("<<-?\\s*(?:'([^'\n]{1,64})'|\"([^\"\n]{1,64})\"|\\\\?([A-Za-z0-9_.!-]{1,64}))")

// stripHeredocs removes the bodies of here-documents. They are data: a program
// that writes documentation about nmap does not run nmap. The body stays when
// it is the input of a shell.
func stripHeredocs(text string) string {
	if !strings.Contains(text, "<<") {
		return text
	}
	var out strings.Builder
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		out.WriteString(line)
		out.WriteByte('\n')
		m := reHeredoc.FindStringSubmatchIndex(line)
		if m == nil || strings.HasPrefix(line[m[0]:], "<<<") || m[0] > 0 && line[m[0]-1] == '<' {
			continue
		}
		end := ""
		for g := 1; g <= 3; g++ {
			if m[2*g] >= 0 {
				end = line[m[2*g]:m[2*g+1]]
			}
		}
		keep := readsCommands(line[:m[0]])
		for i++; i < len(lines) && strings.TrimLeft(lines[i], "\t") != end; i++ {
			if keep {
				out.WriteString(lines[i])
				out.WriteByte('\n')
			}
		}
	}
	return out.String()
}

// readsCommands reports whether the last command in a line is a shell that
// takes its commands from standard input.
func readsCommands(line string) bool {
	line = line[strings.LastIndexAny(line, "|;&(")+1:]
	words := strings.Fields(line)
	for i, w := range words {
		name := event.BaseName(strings.Trim(w, `"'`))
		if shells[name] {
			for _, a := range words[i+1:] {
				if !strings.HasPrefix(a, "-") && !strings.ContainsAny(a, "<>") {
					return false // a script file
				}
			}
			return true
		}
		if _, ok := launchers[name]; !ok && !isAssignment(w) && !strings.HasPrefix(w, "-") {
			return name == "ssh"
		}
	}
	return false
}

// Keys returns the text a program types into a terminal multiplexer with
// "tmux send-keys" or "screen -X stuff", and whether argv is such a call.
func Keys(argv []string) (string, bool) {
	if len(argv) < 3 {
		return "", false
	}
	switch event.BaseName(argv[0]) {
	case "screen":
		for i, a := range argv {
			if a == "stuff" && i+1 < len(argv) {
				return strings.TrimSpace(strings.Join(argv[i+1:], " ")), true
			}
		}
	case "tmux":
		i := 1
		for i < len(argv) && argv[i] != "send-keys" && argv[i] != "send" {
			i++
		}
		if i == len(argv) {
			return "", false
		}
		var keys []string
		hexKeys := false
		for i++; i < len(argv); i++ {
			switch a := argv[i]; {
			case a == "-t" || a == "-N":
				i++
			case a == "-H":
				hexKeys = true
			case a == "Enter" || a == "C-m" || strings.HasPrefix(a, "-") && len(a) <= 3 && len(keys) == 0:
			default:
				keys = append(keys, a)
			}
		}
		if hexKeys {
			b, err := hex.DecodeString(strings.Join(keys, ""))
			if err != nil {
				return "", false
			}
			return strings.TrimSpace(string(b)), true
		}
		return strings.TrimSpace(strings.Join(keys, " ")), true
	}
	return "", false
}

// Shape is the sequence of program names in text, joined by spaces. Two
// commands of the same shape differ only in their arguments.
func Shape(cmds []Command) string {
	names := make([]string, len(cmds))
	for i, c := range cmds {
		names[i] = c.Prog
	}
	return strings.Join(names, " ")
}

var (
	reHex    = regexp.MustCompile(`\b[0-9a-f]{8,}\b`)
	reDigits = regexp.MustCompile(`\d+`)
	reSpace  = regexp.MustCompile(`\s+`)
)

// Normalise lower-cases text and replaces numbers and hashes, so that two runs
// of one template compare equal.
func Normalise(text string) string {
	if len(text) > maxInput {
		text = text[:maxInput]
	}
	text = strings.ToLower(text)
	text = reHex.ReplaceAllString(text, "H")
	text = reDigits.ReplaceAllString(text, "N")
	return strings.TrimSpace(reSpace.ReplaceAllString(text, " "))
}

// Similarity is the Jaccard index of the word sets of a and b, from 0 to 1.
func Similarity(a, b string) float64 {
	wa, wb := wordSet(a), wordSet(b)
	if len(wa) == 0 && len(wb) == 0 {
		return 1
	}
	common := 0
	for w := range wa {
		if wb[w] {
			common++
		}
	}
	return float64(common) / float64(len(wa)+len(wb)-common)
}

func wordSet(s string) map[string]bool {
	if len(s) > maxInput {
		s = s[:maxInput]
	}
	m := map[string]bool{}
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(" \t\n;|&()'\"`,", r) }) {
		if len(m) >= maxWords {
			break
		}
		m[w] = true
	}
	return m
}

var (
	reURLHost = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://(?:[^\s/@'"]*@)?(\[[0-9a-f:]+\]|[a-z0-9._-]+)`)
	reIPv4    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reLocal   = regexp.MustCompile(`(?i)^(localhost|127\.|0\.0\.0\.0|\[?::1\]?$)`)
)

// RemoteTarget returns the first remote host or address named in text, or "".
// Loopback does not count.
func RemoteTarget(text string) string {
	if len(text) > maxInput {
		text = text[:maxInput]
	}
	for _, m := range reURLHost.FindAllStringSubmatch(text, 8) {
		if !reLocal.MatchString(m[1]) {
			return strings.ToLower(m[1])
		}
	}
	for _, ip := range reIPv4.FindAllString(text, 8) {
		if !reLocal.MatchString(ip) {
			return ip
		}
	}
	return ""
}

// Inline returns the program text passed to a shell on its command line, and
// whether there is any. It understands sh -c, combined flags such as -lc,
// cmd /c, and PowerShell's -Command and -EncodedCommand.
func Inline(shell string, argv []string) (string, bool) {
	if len(argv) < 2 {
		return "", false
	}
	switch event.BaseName(shell) {
	case "cmd":
		for i, a := range argv[1:] {
			if l := strings.ToLower(a); strings.HasPrefix(l, "/c") || strings.HasPrefix(l, "/k") {
				rest := append([]string{a[2:]}, argv[i+2:]...)
				text := strings.TrimSpace(strings.Join(rest, " "))
				return text, text != ""
			}
		}
	case "powershell", "pwsh":
		for i, a := range argv[1:] {
			name := strings.ToLower(strings.TrimLeft(a, "-/"))
			if name == a || name == "" || i+2 >= len(argv) {
				continue
			}
			switch {
			case strings.HasPrefix("encodedcommand", name) || name == "ec":
				return decodeUTF16(argv[i+2]), true
			case strings.HasPrefix("command", name):
				return strings.Join(argv[i+2:], " "), true
			}
		}
	default:
		for i, a := range argv[1:] {
			if a == "--" || !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") {
				return "", false // a script file, not inline text
			}
			if strings.HasPrefix(a, "--") {
				continue
			}
			if strings.HasPrefix(a, "-") && strings.Contains(a, "c") && i+2 < len(argv) {
				rest := argv[i+2:]
				for len(rest) > 1 && strings.HasPrefix(rest[0], "-") { // sh -c -e 'text'
					rest = rest[1:]
				}
				return strings.Join(rest, " "), true
			}
		}
	}
	return "", false
}

// decodeUTF16 decodes PowerShell's base64 of UTF-16LE. Undecodable input is
// returned unchanged: it is still evidence.
func decodeUTF16(s string) string {
	if len(s) > 2*maxInput {
		s = s[:2*maxInput]
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw)%2 != 0 {
		return s
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	return string(utf16.Decode(u))
}
