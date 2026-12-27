// Copyright (c) 2026, Hugues Bruant <hugues@betakappaphi.com>
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// fishHook is embedded so that both sides of the state files change together
//
//go:embed hook.fish
var fishHook string

// shellState is what hook.fish records about a shell
type shellState struct {
	Dir     string
	Venv    string
	Command string // empty at a prompt
}

func parseShellState(data string) (shellState, bool) {
	// The end marker tells a complete file from one that is being written
	fields := strings.Split(data, "\x00")
	if len(fields) != 5 || fields[3] != "end" || fields[4] != "" {
		return shellState{}, false
	}
	return shellState{Dir: fields[0], Venv: fields[1], Command: fields[2]}, true
}

// findShellState returns the state of the shell that a terminal runs
func findShellState(terminalPID int) (shellState, bool) {
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		return shellState{}, false
	}
	dir := filepath.Join(runtimeDir, "sway-layout", "shells")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return shellState{}, false
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || getPPID(pid) != terminalPID {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		if state, ok := parseShellState(string(data)); ok {
			return state, true
		}
	}
	return shellState{}, false
}

// terminalCommand returns the command that opens a terminal with a shell in the
// given state, or "" for terminals whose options it does not know. args is the
// command line of the running terminal.
func terminalCommand(args []string, state shellState, home string) string {
	if len(args) == 0 || filepath.Base(args[0]) != "alacritty" {
		return ""
	}
	// Keep the terminal's own options, but not the shell it was told to run
	shell := false
	for i, arg := range args {
		if arg == "-e" || arg == "--command" {
			args, shell = args[:i], true
			break
		}
	}

	words := make([]string, len(args))
	for i, arg := range args {
		words[i] = shellQuote(arg)
	}
	if state == (shellState{Dir: home}) {
		// where any new shell starts
		if shell {
			words = append(words, "-e", "fish")
		}
		return strings.Join(words, " ")
	}

	restore := "session-restore " + fishQuote(state.Dir)
	if state.Venv != "" || state.Command != "" {
		restore += " " + fishQuote(state.Venv)
	}
	if state.Command != "" {
		restore += " " + fishQuote(state.Command)
	}
	return strings.Join(append(words, "-e", "fish", "-C", shellQuote(restore)), " ")
}

func fishQuote(s string) string {
	if isPlainWord(s) {
		return s
	}
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

func runHook(args []string) error {
	if len(args) != 1 || args[0] != "fish" {
		return fmt.Errorf("usage: hook fish")
	}
	_, err := fmt.Print(fishHook)
	return err
}
