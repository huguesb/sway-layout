// Copyright (c) 2026, Hugues Bruant <hugues@betakappaphi.com>
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

// scratchpadWorkspace is where sway keeps scratchpad windows
const scratchpadWorkspace = "__i3_scratch"

// SwayNode is the subset of a sway tree node needed to dump a layout
type SwayNode struct {
	ID            int        `json:"id"`
	Type          string     `json:"type"`
	Name          string     `json:"name"`
	Layout        string     `json:"layout"`
	PID           int        `json:"pid"`
	Nodes         []SwayNode `json:"nodes"`
	FloatingNodes []SwayNode `json:"floating_nodes"`
}

// dumper converts a sway tree back into the config format
type dumper struct {
	command func(pid int) string
	warn    func(format string, args ...interface{})
	seen    map[int]bool
}

func runDump() error {
	conn, err := newSwayIPC()
	if err != nil {
		return err
	}
	defer conn.Close()

	data, err := conn.GetTree()
	if err != nil {
		return err
	}
	var root SwayNode
	if err := unmarshalIPC([]byte(data), &root); err != nil {
		return fmt.Errorf("parsing sway tree: %w", err)
	}

	d := dumper{
		command: windowCommand,
		warn: func(format string, args ...interface{}) {
			fmt.Fprintf(os.Stderr, "warning: "+format+"\n", args...)
		},
	}
	return writeConfig(os.Stdout, d.dump(root))
}

func (d *dumper) dump(root SwayNode) Config {
	d.seen = make(map[int]bool)
	var config Config
	for _, output := range root.Nodes {
		for _, ws := range output.Nodes {
			if ws.Type != "workspace" {
				continue
			}
			if ws.Name == scratchpadWorkspace {
				d.skipFloating(ws, "in the scratchpad")
				continue
			}
			d.skipFloating(ws, "floating on workspace "+ws.Name)
			node := d.container(ws)
			if node == nil {
				continue
			}
			if cmd, ok := node.(string); ok {
				// the root of a workspace has to be a container
				node = map[string]interface{}{configLayout(ws.Layout): []interface{}{cmd}}
			}
			config.Workspaces = append(config.Workspaces, Workspace{ws.Name, node})
		}
	}
	return config
}

func (d *dumper) skipFloating(ws SwayNode, where string) {
	for _, w := range ws.FloatingNodes {
		d.warn("skipping %q: %s", w.Name, where)
	}
}

// container returns the config of a workspace or container, or nil if it has
// nothing to launch
func (d *dumper) container(node SwayNode) interface{} {
	var children []interface{}
	for _, child := range node.Nodes {
		var c interface{}
		if len(child.Nodes) > 0 {
			c = d.container(child)
		} else {
			c = d.window(child)
		}
		if c != nil {
			children = append(children, c)
		}
	}

	layout := configLayout(node.Layout)
	if len(children) == 0 {
		return nil
	}
	// sway leaves such containers behind as windows move around
	if len(children) == 1 && strings.HasPrefix(layout, "split") {
		return children[0]
	}
	return map[string]interface{}{layout: children}
}

func (d *dumper) window(node SwayNode) interface{} {
	// Launching an app once brings all its windows back to a single position
	if node.PID != 0 && d.seen[node.PID] {
		d.warn("skipping %q (pid %d): another window of the same process is already in the layout", node.Name, node.PID)
		return nil
	}
	cmd := d.command(node.PID)
	if cmd == "" || !utf8.ValidString(cmd) { // JSON has to be UTF-8
		d.warn("skipping %q (pid %d): cannot tell which command started it", node.Name, node.PID)
		return nil
	}
	d.seen[node.PID] = true
	return cmd
}

// configLayout maps the name of a layout in the sway tree to the one that the
// config, and sway's own layout command, use
func configLayout(layout string) string {
	if layout == "stacked" {
		return "stacking"
	}
	return layout
}

// windowCommand returns the shell command that starts the process of a window
func windowCommand(pid int) string {
	if pid == 0 {
		return ""
	}
	// A shell that hook.fish follows says more than any command line
	if state, ok := findShellState(pid); ok {
		home, _ := os.UserHomeDir()
		if cmd := terminalCommand(readCmdline(pid), state, home); cmd != "" {
			return cmd
		}
	}

	// Prefer the command as written in the config. Only for the direct child of
	// the wrapper: anything further down, such as an app started from a shell in
	// a terminal, has a command of its own.
	if parent := readCmdline(getPPID(pid)); hasSpawnMarker(parent) {
		for i, arg := range parent {
			if arg == "spawn" && i+3 < len(parent) {
				return strings.Join(parent[i+3:], " ")
			}
		}
	}

	args := readCmdline(pid)
	for i, arg := range args {
		args[i] = shellQuote(arg)
	}
	return strings.Join(args, " ")
}

func shellQuote(s string) string {
	if isPlainWord(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// isPlainWord tells whether both sh and fish take s as it is, without quotes
func isPlainWord(s string) bool {
	safe := func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("-_./:=@%+,", r)
	}
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return !safe(r) }) == -1
}

func writeConfig(w io.Writer, config Config) error {
	if err := json.MarshalWrite(w, config, jsontext.WithIndent("  ")); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w)
	return err
}
