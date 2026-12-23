package sysmon

import (
	"slices"
	"strings"
	"testing"

	"github.com/theHabesa1/syscadence/internal/catalog"
)

func TestSplitWindows(t *testing.T) {
	tests := []struct {
		line string
		want []string
	}{
		// The examples in Microsoft's "Parsing C command-line arguments".
		{`x "a b c" d e`, []string{"x", "a b c", "d", "e"}},
		{`x "ab\"c" "\\" d`, []string{"x", `ab"c`, `\`, "d"}},
		{`x a\\\b d"e f"g h`, []string{"x", `a\\\b`, "de fg", "h"}},
		{`x a\\\"b c d`, []string{"x", `a\"b`, "c", "d"}},
		{`x a\\\\"b c" d e`, []string{"x", `a\\b c`, "d", "e"}},
		{`x a"b"" c d`, []string{"x", `ab" c d`}},

		{`"C:\Program Files\a\b.exe" -x`, []string{`C:\Program Files\a\b.exe`, "-x"}},
		{`C:\dir\ y`, []string{`C:\dir\`, "y"}},
		{"  x\t\ty  ", []string{"x", "y"}},
		{`x "" y`, []string{"x", "", "y"}},
		{`x "open end`, []string{"x", "open end"}},
		{`x C:\a\`, []string{"x", `C:\a\`}},
		{"", nil},

		// cmd.exe takes the rest of the line as one command.
		{`cmd.exe /c dir  "C:\a b" & whoami`, []string{"cmd.exe", "/c", `dir  "C:\a b" & whoami`}},
		{`cmd /c "dir C:\ & whoami"`, []string{"cmd", "/c", `dir C:\ & whoami`}},
		{`cmd /c "dir C:\Users"`, []string{"cmd", "/c", `dir C:\Users`}},
		{`cmd /d /s /c ""C:\a b\t.bat" x"`, []string{"cmd", "/d", "/s", "/c", `"C:\a b\t.bat" x`}},
		{`cmd /c "C:\Program Files\t.exe"`, []string{"cmd", "/c", `"C:\Program Files\t.exe"`}},
		{`cmd /cwhoami`, []string{"cmd", "/c", "whoami"}},
		{`cmd /C "`, []string{"cmd", "/C"}},
		{`cmd /k`, []string{"cmd", "/k"}},
		{`xcopy /c a b`, []string{"xcopy", "/c", "a", "b"}},
	}
	for _, tt := range tests {
		got, truncated := splitWindows(tt.line)
		if !slices.Equal(got, tt.want) || truncated {
			t.Errorf("%s\n got %q\nwant %q", tt.line, got, tt.want)
		}
	}
}

func TestSplitLinux(t *testing.T) {
	tests := []struct {
		line string
		want []string
	}{
		{"sh -c id; ls -la /tmp", []string{"sh", "-c", "id; ls -la /tmp"}},
		{"timeout 60 /bin/bash -lc id && ls", []string{"timeout", "60", "/bin/bash", "-lc", "id && ls"}},
		{"ping -c 3 192.0.2.1", []string{"ping", "-c", "3", "192.0.2.1"}},
		{"", nil},
	}
	for _, tt := range tests {
		got, truncated := splitLinux(catalog.Default(), tt.line)
		if !slices.Equal(got, tt.want) || truncated {
			t.Errorf("%s\n got %q\nwant %q", tt.line, got, tt.want)
		}
	}
}

func TestSplitLimits(t *testing.T) {
	d := &decoder{cat: catalog.Default()}
	for _, system := range []string{"windows", "linux"} {
		for name, line := range map[string]string{
			"many arguments": strings.Repeat("a ", 5000),
			"one long":       "x " + strings.Repeat("b", 2*maxArgBytes),
		} {
			argv, truncated := d.split(system, line)
			size := 0
			for _, a := range argv {
				size += len(a)
			}
			if !truncated || len(argv) > maxArgs || size > maxArgBytes {
				t.Errorf("%s, %s: %d arguments, %d bytes, truncated %v", system, name, len(argv), size, truncated)
			}
		}
	}
}
