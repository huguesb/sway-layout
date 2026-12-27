// Copyright (c) 2026, Hugues Bruant <hugues@betakappaphi.com>
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseShellState(t *testing.T) {
	if s, ok := parseShellState("/a\nb\x00\x00htop\x00end\x00"); !ok || s != (shellState{"/a\nb", "", "htop"}) {
		t.Errorf("got %+v, %v", s, ok)
	}
	for _, in := range []string{"", "/a\x00", "/a\x00/v\x00ssh ho", "/a\x00/v\x00ssh host\x00", "/a\x00/v\x00ssh host\x00en"} {
		if s, ok := parseShellState(in); ok {
			t.Errorf("%q was accepted: %+v", in, s)
		}
	}
}

func TestTerminalCommand(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		state shellState
		want  string
	}{
		{[]string{"alacritty"}, shellState{Dir: "/home/u"}, "alacritty"},
		{[]string{"alacritty", "-T", "a b"}, shellState{Dir: "/home/u"}, "alacritty -T 'a b'"},
		{[]string{"alacritty", "-e", "fish", "-C", "session-restore /x"}, shellState{Dir: "/home/u"}, "alacritty -e fish"},
		{[]string{"/usr/bin/alacritty"}, shellState{Dir: "/x"}, "/usr/bin/alacritty -e fish -C 'session-restore /x'"},
		{[]string{"alacritty", "-e", "fish"}, shellState{"/x", "/x/.venv", ""}, "alacritty -e fish -C 'session-restore /x /x/.venv'"},
		{[]string{"alacritty"}, shellState{"/home/u", "", "htop"}, `alacritty -e fish -C 'session-restore /home/u '\'''\'' htop'`},
		{[]string{"foot"}, shellState{Dir: "/x"}, ""},
		{nil, shellState{Dir: "/x"}, ""},
	} {
		if got := terminalCommand(tc.args, tc.state, "/home/u"); got != tc.want {
			t.Errorf("%q in %+v: got %s, want %s", tc.args, tc.state, got, tc.want)
		}
	}
}

// fish runs a script in an interactive fish with the hook loaded
func fish(t *testing.T, runtimeDir, script string) string {
	t.Helper()
	if _, err := exec.LookPath("fish"); err != nil {
		t.Skip("fish is not installed")
	}
	cmd := exec.Command("fish", "-i", "-c", "set -g sway_layout_commands wrap; source hook.fish; "+script)
	home := t.TempDir() // not --no-config: that is a private session, which the hook ignores
	cmd.Env = append(os.Environ(), "SWAYSOCK=x", "XDG_RUNTIME_DIR="+runtimeDir, "VIRTUAL_ENV=",
		"HOME="+home, "XDG_CONFIG_HOME="+home, "XDG_DATA_HOME="+home)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v", script, err)
	}
	return string(out)
}

func TestFishHook(t *testing.T) {
	state := `; cat $__sway_layout_state/$fish_pid`
	for typed, want := range map[string]string{
		"htop":                "htop",
		"ssh -p 22 host":      "ssh -p 22 host",
		"wrap repo:ws":        "wrap repo:ws",
		"vim secret":          "",
		"wrapper x":           "",
		"ssh host; rm x":      "",
		"ssh host\nrm x":      "",
		"ssh $host":           "",
		"echo token | ssh h":  "",
		`ssh host 'it\'s ok'`: `ssh host 'it\'s ok'`,
	} {
		out := fish(t, t.TempDir(), "cd /usr; emit fish_preexec "+fishQuote(typed)+state)
		if got, ok := parseShellState(out); !ok || got != (shellState{"/usr", "", want}) {
			t.Errorf("%q: got %+v, %v", typed, got, ok)
		}
	}

	out := fish(t, t.TempDir(), "emit fish_preexec htop; emit fish_prompt"+state)
	if got, ok := parseShellState(out); !ok || got.Command != "" {
		t.Errorf("at a prompt: got %+v, %v", got, ok)
	}

	dir := t.TempDir()
	fish(t, dir, "emit fish_prompt")
	if left, _ := filepath.Glob(dir + "/sway-layout/shells/*"); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestRestoreFailure(t *testing.T) {
	state := `; cat $__sway_layout_state/$fish_pid`
	fail := "function wrap; false; end; session-restore / '' 'wrap x' >/dev/null"
	for _, tc := range []struct{ script, want string }{
		{fail + "; emit fish_prompt >/dev/null", "wrap x"},
		{fail + "; emit fish_preexec 'wrap x'; false; emit fish_postexec 'wrap x'; emit fish_prompt >/dev/null", "wrap x"},
		{fail + "; emit fish_preexec 'wrap x'; true; emit fish_postexec 'wrap x'; emit fish_prompt", ""},
		{fail + "; emit fish_preexec ls; false; emit fish_postexec ls; emit fish_prompt", ""},
		{"function wrap; true; end; session-restore / '' 'wrap x' >/dev/null; emit fish_prompt", ""},
	} {
		out := fish(t, t.TempDir(), tc.script+state)
		if got, ok := parseShellState(out); !ok || got.Command != tc.want {
			t.Errorf("%s: got %+v, %v", tc.script, got, ok)
		}
	}
}

func TestSessionRestore(t *testing.T) {
	// a directory and an argument that need all of the quoting, through both shells
	odd := filepath.Join(t.TempDir(), `it's a \dir\ "$HOME"`)
	if err := os.MkdirAll(odd+"/venv/bin", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(odd+"/venv/bin/activate.fish", []byte("set -gx VIRTUAL_ENV activated"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := terminalCommand([]string{"alacritty"}, shellState{odd, odd + "/venv", `wrap 'a\'b' "c d"`}, "/")
	restore, ok := strings.CutPrefix(cmd, "alacritty -e fish -C ")
	if !ok {
		t.Fatal(cmd)
	}
	script, err := exec.Command("/bin/sh", "-c", "printf %s "+restore).Output()
	if err != nil {
		t.Fatal(err)
	}
	out := fish(t, t.TempDir(), `function wrap; printf '%s\n' "$PWD" "$VIRTUAL_ENV" $argv; cat $__sway_layout_state/$fish_pid; end; `+string(script))
	_, out, _ = strings.Cut(out, "\n") // Restoring: ...
	want := strings.Join([]string{odd, "activated", "a'b", "c d", ""}, "\n") +
		strings.Join([]string{odd, "activated", `wrap 'a\'b' "c d"`, "end", ""}, "\x00")
	if out != want {
		t.Errorf("got %q, want %q", out, want)
	}
}
