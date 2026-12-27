// Copyright (c) 2026, Hugues Bruant <hugues@betakappaphi.com>
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func win(pid int) SwayNode {
	return SwayNode{Type: "con", Layout: "none", PID: pid, Name: fmt.Sprintf("w%d", pid)}
}

func con(layout string, nodes ...SwayNode) SwayNode {
	return SwayNode{Type: "con", Layout: layout, Nodes: nodes}
}

func workspace(name, layout string, nodes ...SwayNode) SwayNode {
	return SwayNode{Type: "workspace", Name: name, Layout: layout, Nodes: nodes}
}

func TestDump(t *testing.T) {
	floating := workspace("4", "splith", win(1))
	floating.FloatingNodes = []SwayNode{win(2)}

	for _, tc := range []struct {
		name     string
		ws       SwayNode
		want     string
		warnings int
	}{
		{"flat", workspace("1", "tabbed", win(1), win(2)), `{"1":{"tabbed":["cmd1","cmd2"]}}`, 0},
		{"single window", workspace("1", "splitv", win(1)), `{"1":{"splitv":["cmd1"]}}`, 0},
		{"stacked is stacking", workspace("1", "stacked", win(1), win(2)), `{"1":{"stacking":["cmd1","cmd2"]}}`, 0},
		{"nested", workspace("1", "splith", win(1), con("tabbed", win(2), con("splitv", win(3), win(4)))),
			`{"1":{"splith":["cmd1",{"tabbed":["cmd2",{"splitv":["cmd3","cmd4"]}]}]}}`, 0},
		{"needless splits", workspace("1", "splith", con("splitv", con("tabbed", con("splith", win(1)), win(2)))),
			`{"1":{"tabbed":["cmd1","cmd2"]}}`, 0},
		{"single tab is kept", workspace("1", "splith", win(1), con("tabbed", win(2))),
			`{"1":{"splith":["cmd1",{"tabbed":["cmd2"]}]}}`, 0},
		{"windows of one process", workspace("2", "tabbed", win(1), win(1), win(2)), `{"2":{"tabbed":["cmd1","cmd2"]}}`, 1},
		{"unknown command", workspace("1", "splith", win(0), con("tabbed", win(0))), `{}`, 2},
		{"empty", workspace("1", "splith"), `{}`, 0},
		{"floating", floating, `{"4":{"splith":["cmd1"]}}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warnings := 0
			d := dumper{
				command: func(pid int) string {
					if pid == 0 {
						return ""
					}
					return fmt.Sprintf("cmd%d", pid)
				},
				warn: func(string, ...interface{}) { warnings++ },
			}
			config := d.dump(SwayNode{Type: "root", Nodes: []SwayNode{{Type: "output", Nodes: []SwayNode{tc.ws}}}})
			got, err := json.Marshal(config.Workspaces)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want || warnings != tc.warnings {
				t.Errorf("got %s with %d warnings, want %s with %d", got, warnings, tc.want, tc.warnings)
			}

			// what was dumped has to load
			var buf bytes.Buffer
			if err := writeConfig(&buf, config); err != nil {
				t.Fatal(err)
			}
			var loaded Config
			if err := json.Unmarshal(buf.Bytes(), &loaded); err != nil {
				t.Fatal(err)
			}
			for _, ws := range loaded.Workspaces {
				if _, err := buildLayoutTree(ws.Layout, ""); err != nil {
					t.Errorf("workspace %s: %v", ws.Name, err)
				}
			}
		})
	}
}

func TestShellQuote(t *testing.T) {
	args := []string{"alacritty", "", "a b", "it's", `$HOME "x" \n`, "*", "~", "a;b", "é", "--opt=/x/y"}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = shellQuote(a)
	}
	out, err := exec.Command("/bin/sh", "-c", `printf '%s\0' `+strings.Join(quoted, " ")).Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	if !reflect.DeepEqual(got, args) {
		t.Errorf("got %q, want %q", got, args)
	}
}
