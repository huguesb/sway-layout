// Copyright (c) 2026, Hugues Bruant <hugues@betakappaphi.com>
// SPDX-License-Identifier: BSD-3-Clause
//
// sway-layout: Declarative layout builder for Sway
//
// Approach:
//
// The challenge is correlating spawned windows back to their intended position
// in the layout tree. Sway's IPC gives us the PID of a new window, but no way
// to tag it before it appears. Our solution: launch each app via a "spawn"
// wrapper process that encodes workspace and tree-path in its cmdline. When a
// window appears, we walk up /proc/<pid>/stat to find the spawn ancestor and
// extract the placement metadata.
//
// Layout flow:
//   1. Parse config into a tree of containers and app leaves, each with a path
//      (e.g. "0.1.0" = first child's second child's first child)
//   2. Subscribe to window events; immediately move new windows to scratchpad
//      (prevents flicker while we figure out where they go)
//   3. Launch apps via: sway-layout spawn <ws> <path> <cmd>
//   4. For each new window, walk process tree to find spawn wrapper, extract
//      ws+path, record mapping of path -> con_id
//   5. Once all windows are collected (or timeout), arrange each workspace:
//      bring windows out of scratchpad in tree order, using marks and split
//      commands to build the container hierarchy
//
// Config format:
//   {"workspaces": {"1": {"tabbed": ["foot", "firefox", {"splitv": ["htop", "ncdu"]}]}}}
//
// Modes:
//   sway-layout [--force] <config.json>  - Load layout from config
//   sway-layout dump                     - Print the current layout as a config
//   sway-layout hook fish                - Print the shell hook that dump relies on
//   sway-layout version                  - Print the version and commit
//   sway-layout spawn <ws> <path> cmd... - Spawn wrapper (used internally)
//
// Build: go build -o sway-layout . (or ./build.sh, for a reproducible build)

package main

import (
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Sway IPC message types
const (
	ipcCommand       = 0
	ipcGetWorkspaces = 1
	ipcSubscribe     = 2
	ipcGetTree       = 4
	ipcGetVersion    = 7
)

var ipcMagic = []byte("i3-ipc")

// LayoutNode represents a node in the layout tree
type LayoutNode struct {
	Path     string
	Layout   string
	Children []*LayoutNode
	IsApp    bool
	AppCmd   string
}

// AppInfo contains launch information for an app
type AppInfo struct {
	Cmd       string
	Workspace string
	Path      string
}

// WindowEvent from sway IPC
type WindowEvent struct {
	Change    string `json:"change"`
	Container struct {
		ID  int `json:"id"`
		PID int `json:"pid"`
	} `json:"container"`
}

// Config is the JSON configuration structure
type Config struct {
	Workspaces Workspaces `json:"workspaces"`
}

// Workspaces is a JSON object, from workspace name to layout, that keeps the
// order of the file
type Workspaces []Workspace

type Workspace struct {
	Name   string
	Layout interface{}
}

func (w *Workspaces) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	*w = nil
	start, err := dec.ReadToken()
	if err != nil {
		return err
	}
	switch start.Kind() {
	case 'n':
		return nil
	case '{':
	default:
		return fmt.Errorf("expected an object, got %v", start)
	}
	for dec.PeekKind() != '}' {
		var ws Workspace
		if err := json.UnmarshalDecode(dec, &ws.Name); err != nil {
			return err
		}
		if err := json.UnmarshalDecode(dec, &ws.Layout); err != nil {
			return err
		}
		*w = append(*w, ws)
	}
	_, err = dec.ReadToken()
	return err
}

func (w Workspaces) MarshalJSONTo(enc *jsontext.Encoder) error {
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return err
	}
	for _, ws := range w {
		if err := enc.WriteToken(jsontext.String(ws.Name)); err != nil {
			return err
		}
		if err := json.MarshalEncode(enc, ws.Layout); err != nil {
			return err
		}
	}
	return enc.WriteToken(jsontext.EndObject)
}

// unmarshalIPC decodes a message from sway, whose window titles are up to the
// applications, and not always valid UTF-8
func unmarshalIPC(data []byte, v any) error {
	return json.Unmarshal(data, v, jsontext.AllowInvalidUTF8(true))
}

func main() {
	if len(os.Args) < 2 {
		// Default: load from standard config location, no-op if missing
		home, _ := os.UserHomeDir()
		defaultConfig := filepath.Join(home, ".config/sway/layouts/startup.json")
		if _, err := os.Stat(defaultConfig); os.IsNotExist(err) {
			// No config file, nothing to do
			os.Exit(0)
		}
		runLayout(defaultConfig, false)
		return
	}

	if os.Args[1] == "spawn" {
		runSpawn(os.Args[2:])
		return
	}

	switch os.Args[1] {
	case "dump":
		if err := runDump(); err != nil {
			fmt.Fprintf(os.Stderr, "Error dumping layout: %v\n", err)
			os.Exit(1)
		}
		return
	case "hook":
		if err := runHook(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		return
	case "version", "--version":
		printVersion(os.Stdout)
		return
	}

	// Parse flags for layout mode
	force := false
	configPath := ""
	for _, arg := range os.Args[1:] {
		if arg == "--force" || arg == "-f" {
			force = true
		} else if !strings.HasPrefix(arg, "-") {
			configPath = arg
		}
	}

	if configPath == "" {
		fmt.Fprintf(os.Stderr, "Usage: %s [--force] <config.json> | dump | hook fish | version\n", os.Args[0])
		os.Exit(1)
	}

	runLayout(configPath, force)
}

// runSpawn executes the spawn wrapper mode
// Format: spawn <workspace> <path> <command...>
func runSpawn(args []string) {
	if len(args) < 3 {
		fmt.Fprintf(os.Stderr, "Usage: spawn <workspace> <path> <command...>\n")
		os.Exit(1)
	}

	// args[0] = workspace, args[1] = path, args[2:] = command
	cmdStr := strings.Join(args[2:], " ")

	// Run the command via shell:
	//  - don't exec from golang, we need to stay in process tree
	//  - use a login shell to ensure sane PATH and other env vars
	//  - exec from the shell to remove one layer of process tree
	cmd := exec.Command("/bin/sh", "-lc", "exec "+cmdStr)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	// Forward signals to child
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start command: %v\n", err)
		os.Exit(1)
	}

	// Forward signals in background
	go func() {
		for sig := range sigChan {
			cmd.Process.Signal(sig)
		}
	}()

	// Wait for command to finish
	if err := cmd.Wait(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		os.Exit(1)
	}
}

func waitForIPC() {
	var err error
	for i := 0; i < 50; i++ { // 5 seconds
		ipc, err = newSwayIPC()
		if err == nil {
			if ipc.GetVersion() == nil {
				return
			}
			ipc.Close()
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Fprintf(os.Stderr, "Error: Cannot connect to sway IPC after 5 seconds: %v\n", err)
	os.Exit(1)
}

// runLayout executes the layout loading mode
func runLayout(configPath string, force bool) {
	// Load and validate config before connecting to sway
	config, err := loadConfig(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
		os.Exit(1)
	}

	if len(config.Workspaces) == 0 {
		fmt.Println("No workspaces defined")
		os.Exit(0)
	}

	// Build layout trees and collect apps
	workspaceTrees := make(map[string]*LayoutNode)
	var allApps []AppInfo

	for _, ws := range config.Workspaces {
		tree, err := buildLayoutTree(ws.Layout, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error in workspace %q: %v\n", ws.Name, err)
			os.Exit(1)
		}
		workspaceTrees[ws.Name] = tree
		collectApps(tree, ws.Name, &allApps)
	}

	// Now connect to sway
	waitForIPC()
	defer ipc.Close()

	// Check if target workspaces already have windows
	if !force {
		occupiedWorkspaces := getWorkspacesWithWindows()
		var conflicts []string
		for _, ws := range config.Workspaces {
			if occupiedWorkspaces[ws.Name] {
				conflicts = append(conflicts, ws.Name)
			}
		}
		if len(conflicts) > 0 {
			fmt.Printf("Workspaces %v already have windows. Use --force to override.\n", conflicts)
			os.Exit(0)
		}
	}

	if len(allApps) == 0 {
		fmt.Println("No apps to launch")
		os.Exit(0)
	}

	fmt.Printf("Launching %d apps...\n", len(allApps))

	// Start event listener
	events := make(chan WindowEvent, 100)
	stopListener := make(chan struct{})
	listenerReady := make(chan struct{})
	go subscribeToEvents(events, stopListener, listenerReady)
	<-listenerReady

	exits := make(chan AppInfo, len(allApps))
	launched := launchApps(allApps, exits)
	placedByWs := collectWindows(events, exits, launched)
	close(stopListener)

	// Arrange each workspace
	fmt.Println("\nArranging layouts...")
	for _, ws := range config.Workspaces {
		if windows, ok := placedByWs[ws.Name]; ok {
			arrangeWorkspace(ws.Name, workspaceTrees[ws.Name], windows)
		}
	}

	// Return to the first workspace of the config
	first := config.Workspaces[0].Name
	fmt.Printf("\nReturning to workspace %s\n", first)
	swaymsg(fmt.Sprintf("workspace %s", first))

	fmt.Println("\nLayout complete.")
}

const (
	// How long without a new window before the layout counts as complete
	quietTimeout = 3 * time.Second
	// How long to wait for apps that run but have not opened a window
	missingTimeout = 30 * time.Second
)

// windowTracker decides when all windows are there. An app can open any number of
// them, so what matters is which apps have one, not how many there are.
type windowTracker struct {
	missing    map[AppInfo]bool // launched, still running, no window yet
	placed     map[string]map[string][]int
	quietSince time.Time
	deadline   time.Time
}

func newWindowTracker(launched []AppInfo, now time.Time) *windowTracker {
	t := &windowTracker{
		missing:    make(map[AppInfo]bool),
		placed:     make(map[string]map[string][]int),
		quietSince: now,
		deadline:   now.Add(missingTimeout),
	}
	for _, app := range launched {
		t.missing[app] = true
	}
	return t
}

func (t *windowTracker) place(ws, path string, conID int) {
	if t.placed[ws] == nil {
		t.placed[ws] = make(map[string][]int)
	}
	t.placed[ws][path] = append(t.placed[ws][path], conID)
	for app := range t.missing {
		if app.Workspace == ws && app.Path == path {
			delete(t.missing, app)
		}
	}
}

func (t *windowTracker) done(now time.Time) bool {
	if now.Sub(t.quietSince) < quietTimeout {
		return false
	}
	return len(t.missing) == 0 || !now.Before(t.deadline)
}

func collectWindows(events <-chan WindowEvent, exits <-chan AppInfo, launched []AppInfo) map[string]map[string][]int {
	fmt.Printf("\nWaiting for the windows of %d apps...\n", len(launched))

	t := newWindowTracker(launched, time.Now())
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()

	for !t.done(time.Now()) {
		select {
		case event := <-events:
			if event.Change == "new" && event.Container.ID != 0 && event.Container.PID != 0 {
				conID := event.Container.ID
				fmt.Printf("  New window: con_id=%d, pid=%d\n", conID, event.Container.PID)

				// Immediately hide in scratchpad to prevent flickering
				swaymsg(fmt.Sprintf("[con_id=%d] move scratchpad", conID))

				ws, path := findSpawnMetadata(event.Container.PID)
				if ws != "" && path != "" {
					t.place(ws, path, conID)
					fmt.Printf("    Tracked: workspace=%s, path=%s (window %d at this path)\n", ws, path, len(t.placed[ws][path]))
				} else {
					fmt.Printf("    No placement metadata found (external window?)\n")
					// Show external windows back (not ours to manage)
					swaymsg(fmt.Sprintf("[con_id=%d] scratchpad show", conID))
				}
				t.quietSince = time.Now()
			}

		case app := <-exits:
			// No window will come from it, e.g. it failed, or handed over to an
			// instance that was already running
			if t.missing[app] {
				fmt.Printf("  Exited without a window: %s (ws=%s, path=%s)\n", app.Cmd, app.Workspace, app.Path)
				delete(t.missing, app)
			}

		case <-tick.C:
		}
	}

	for app := range t.missing {
		fmt.Printf("  Gave up waiting for: %s (ws=%s, path=%s)\n", app.Cmd, app.Workspace, app.Path)
	}
	return t.placed
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, err
	}

	return &config, nil
}

var layoutTypes = map[string]bool{
	"splith": true, "splitv": true, "tabbed": true, "stacking": true,
}

// buildLayoutTree parses a workspace definition into a layout tree.
// Format: {"layout": [...children...]} where children are commands (strings) or nested containers.
func buildLayoutTree(wsDef interface{}, basePath string) (*LayoutNode, error) {
	return parseNode(wsDef, basePath, "splith")
}

func parseNode(node interface{}, path string, parentLayout string) (*LayoutNode, error) {
	// String = app command
	if cmd, ok := node.(string); ok {
		return &LayoutNode{Path: path, IsApp: true, AppCmd: cmd}, nil
	}

	// Map = container with layout key
	m, ok := node.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("invalid node at path %q: expected string or object, got %T", path, node)
	}

	// Find the layout key (tabbed, splitv, etc.)
	var layout string
	var children []interface{}
	for key, val := range m {
		if layoutTypes[key] {
			if layout != "" {
				return nil, fmt.Errorf("invalid node at path %q: multiple layout keys (%s, %s)", path, layout, key)
			}
			layout = key
			children, _ = val.([]interface{})
		} else {
			return nil, fmt.Errorf("invalid node at path %q: unknown key %q (valid layouts: splith, splitv, tabbed, stacking)", path, key)
		}
	}

	if layout == "" {
		layout = parentLayout
	}

	result := &LayoutNode{Path: path, Layout: layout}

	for i, child := range children {
		childPath := strconv.Itoa(i)
		if path != "" {
			childPath = path + "_" + childPath
		}
		childNode, err := parseNode(child, childPath, layout)
		if err != nil {
			return nil, err
		}
		if childNode != nil {
			result.Children = append(result.Children, childNode)
		}
	}

	return result, nil
}

func collectApps(node *LayoutNode, workspace string, apps *[]AppInfo) {
	if node.IsApp {
		if node.AppCmd != "" {
			*apps = append(*apps, AppInfo{
				Cmd:       node.AppCmd,
				Workspace: workspace,
				Path:      node.Path,
			})
		}
		return
	}

	for _, child := range node.Children {
		collectApps(child, workspace, apps)
	}
}

// launchApps starts all apps, returns those that did start, and reports each one
// that exits on the exits channel, which needs room for all of them
func launchApps(apps []AppInfo, exits chan<- AppInfo) []AppInfo {
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Cannot find own executable: %v\n", err)
		return nil
	}

	var launched []AppInfo
	for _, app := range apps {
		fmt.Printf("  Launching: %s (ws=%s, path=%s)\n", app.Cmd, app.Workspace, app.Path)

		cmd := exec.Command(self, "spawn", app.Workspace, app.Path, app.Cmd)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

		if err := cmd.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "    Failed to launch: %v\n", err)
			continue
		} else {
			fmt.Printf("    pid: %v\n", cmd.Process.Pid)
		}
		launched = append(launched, app)
		go func(app AppInfo) {
			cmd.Wait()
			exits <- app
		}(app)
	}

	return launched
}

func subscribeToEvents(events chan<- WindowEvent, stop <-chan struct{}, ready chan<- struct{}) {
	sock := os.Getenv("SWAYSOCK")
	if sock == "" {
		close(ready)
		return
	}

	conn, err := net.Dial("unix", sock)
	if err != nil {
		close(ready)
		return
	}

	go func() {
		<-stop
		conn.Close()
	}()

	// Send subscribe request for window events
	payload := []byte(`["window"]`)
	msg := make([]byte, 14+len(payload))
	copy(msg[0:6], ipcMagic)
	binary.LittleEndian.PutUint32(msg[6:10], uint32(len(payload)))
	binary.LittleEndian.PutUint32(msg[10:14], ipcSubscribe)
	copy(msg[14:], payload)

	if _, err := conn.Write(msg); err != nil {
		close(ready)
		return
	}

	// Signal ready after subscribe is sent
	close(ready)

	// Read events in a loop
	header := make([]byte, 14)
	for {
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}

		respLen := binary.LittleEndian.Uint32(header[6:10])
		if respLen == 0 {
			continue
		}

		resp := make([]byte, respLen)
		if _, err := io.ReadFull(conn, resp); err != nil {
			return
		}

		var event WindowEvent
		if err := unmarshalIPC(resp, &event); err == nil {
			events <- event
		}
	}
}

func findSpawnMetadata(pid int) (workspace, path string) {
	visited := make(map[int]bool)
	current := pid

	for current > 1 && !visited[current] {
		visited[current] = true

		cmdline := readCmdline(current)
		if hasSpawnMarker(cmdline) {
			ws, p := parseSpawnArgs(cmdline)
			if ws != "" && p != "" {
				return ws, p
			}
		}

		current = getPPID(current)
	}

	return "", ""
}

func readCmdline(pid int) []string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return nil
	}

	var args []string
	for _, arg := range strings.Split(string(data), "\x00") {
		if arg != "" {
			args = append(args, arg)
		}
	}
	return args
}

func hasSpawnMarker(cmdline []string) bool {
	hasLayout, hasSpawn := false, false
	for _, arg := range cmdline {
		if strings.Contains(arg, "sway-layout") {
			hasLayout = true
		}
		if arg == "spawn" {
			hasSpawn = true
		}
	}
	return hasLayout && hasSpawn
}

func parseSpawnArgs(cmdline []string) (ws, path string) {
	// Find "spawn" in cmdline, then ws and path are the next two args
	for i, arg := range cmdline {
		if arg == "spawn" && i+2 < len(cmdline) {
			return cmdline[i+1], cmdline[i+2]
		}
	}
	return "", ""
}

func getPPID(pid int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}

	// Format: pid (comm) state ppid ...
	// Find last ) to handle comm with spaces/parens
	s := string(data)
	idx := strings.LastIndex(s, ")")
	if idx == -1 {
		return 0
	}

	fields := strings.Fields(s[idx+1:])
	if len(fields) < 2 {
		return 0
	}

	ppid, _ := strconv.Atoi(fields[1])
	return ppid
}

func getWorkspacesWithWindows() map[string]bool {
	result := make(map[string]bool)

	if ipc == nil {
		return result
	}

	treeOutput, err := ipc.GetTree()
	if err != nil {
		return result
	}

	var tree map[string]interface{}
	if err := unmarshalIPC([]byte(treeOutput), &tree); err != nil {
		return result
	}

	findWorkspacesWithWindows(tree, "", result)
	return result
}

func findWorkspacesWithWindows(node map[string]interface{}, currentWs string, result map[string]bool) {
	nodeType, _ := node["type"].(string)
	name, _ := node["name"].(string)

	if nodeType == "workspace" {
		currentWs = name
	}

	// If this node has an app_id, the workspace has windows
	if _, hasAppID := node["app_id"]; hasAppID && currentWs != "" {
		result[currentWs] = true
	}

	// Recurse into children
	if nodes, ok := node["nodes"].([]interface{}); ok {
		for _, child := range nodes {
			if childMap, ok := child.(map[string]interface{}); ok {
				findWorkspacesWithWindows(childMap, currentWs, result)
			}
		}
	}
	if floatingNodes, ok := node["floating_nodes"].([]interface{}); ok {
		for _, child := range floatingNodes {
			if childMap, ok := child.(map[string]interface{}); ok {
				findWorkspacesWithWindows(childMap, currentWs, result)
			}
		}
	}
}

// SwayIPC handles communication with sway
type SwayIPC struct {
	conn net.Conn
}

func newSwayIPC() (*SwayIPC, error) {
	sock := os.Getenv("SWAYSOCK")
	if sock == "" {
		return nil, fmt.Errorf("SWAYSOCK not set")
	}

	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, err
	}

	return &SwayIPC{conn: conn}, nil
}

func (s *SwayIPC) Close() {
	if s.conn != nil {
		s.conn.Close()
	}
}

func (s *SwayIPC) send(msgType uint32, payload []byte) ([]byte, error) {
	// Build message: magic + length + type + payload
	msg := make([]byte, 14+len(payload))
	copy(msg[0:6], ipcMagic)
	binary.LittleEndian.PutUint32(msg[6:10], uint32(len(payload)))
	binary.LittleEndian.PutUint32(msg[10:14], msgType)
	copy(msg[14:], payload)

	if _, err := s.conn.Write(msg); err != nil {
		return nil, err
	}

	// Read response header
	header := make([]byte, 14)
	if _, err := io.ReadFull(s.conn, header); err != nil {
		return nil, err
	}

	// Parse response length
	respLen := binary.LittleEndian.Uint32(header[6:10])

	// Read response payload
	resp := make([]byte, respLen)
	if respLen > 0 {
		if _, err := io.ReadFull(s.conn, resp); err != nil {
			return nil, err
		}
	}

	return resp, nil
}

func (s *SwayIPC) Command(cmd string) (bool, string) {
	resp, err := s.send(ipcCommand, []byte(cmd))
	if err != nil {
		return false, ""
	}

	// Check for success in response
	var results []struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	if err := unmarshalIPC(resp, &results); err != nil {
		return false, string(resp)
	}

	for _, r := range results {
		if !r.Success {
			fmt.Fprintf(os.Stderr, "    ipc error [%s]: %s\n", cmd, r.Error)
			return false, ""
		}
	}

	return true, string(resp)
}

func (s *SwayIPC) GetTree() (string, error) {
	resp, err := s.send(ipcGetTree, nil)
	return string(resp), err
}

func (s *SwayIPC) GetVersion() error {
	_, err := s.send(ipcGetVersion, nil)
	return err
}

// Global IPC connection (initialized in runLayout)
var ipc *SwayIPC

func swaymsg(cmd string) bool {
	if ipc == nil {
		return false
	}
	ok, _ := ipc.Command(cmd)
	return ok
}

func arrangeWorkspace(ws string, tree *LayoutNode, windowsByPath map[string][]int) {
	if len(windowsByPath) == 0 {
		return
	}

	// Count total windows
	totalWindows := 0
	for _, conIDs := range windowsByPath {
		totalWindows += len(conIDs)
	}

	fmt.Printf("  Arranging workspace %s: %d windows across %d paths, root layout=%s\n", ws, totalWindows, len(windowsByPath), tree.Layout)

	swaymsg(fmt.Sprintf("workspace %s", ws))
	swaymsg(fmt.Sprintf("layout %s", tree.Layout))

	s := arrangementState{
		windowsByPath: windowsByPath,
	}
	s.arrangeTree(tree, 0)
}

type arrangementState struct {
	windowsByPath map[string][]int
}

// helper function to find the first actual window in an arbitrarily
// nested layout subtree
func (s *arrangementState) firstWindow(node *LayoutNode) int {
	if node.IsApp {
		windows, ok := s.windowsByPath[node.Path]
		if ok && len(windows) > 0 {
			return windows[0]
		}
	} else {
		for _, c := range node.Children {
			w := s.firstWindow(c)
			if w != -1 {
				return w
			}
		}
	}
	return -1
}

// helper function to place a window from the scratchpad into
// an existing layout
//
// this is responsible for handling the slight difference of
// behavior between workspace root, and other nested containers
func placeWindow(w int, d int, n int, mark string, layout string) {
	//
	if n > 0 || d == 0 {
		swaymsg(fmt.Sprintf("[con_id=%d] scratchpad show", w))
		swaymsg(fmt.Sprintf("[con_id=%d] floating disable", w))
	}

	// because sway doesn't allow empty containers, in practice,
	// you can only create a split from an existing window, and
	// then move other windows into it (using either __focused__
	// as the implicit move target, or an explicit mark.
	// except of course the root of each workspace, which is not
	// a real container, but acts as an implicit one...
	if n == 0 {
		// first window of a container, create split and set layout
		if d > 0 {
			// keep it simple, even if not strictly optimal...
			swaymsg(fmt.Sprintf("[con_id=%d] splith", w))
			swaymsg(fmt.Sprintf("[con_id=%d] layout %s", w, layout))
		}
	} else {
		// place window into target container, immediately after mark
		swaymsg(fmt.Sprintf("[con_id=%d] move to mark %s", w, mark))
	}
	// keep moving the mark to the latest placed window, otherwise
	// we'd be adding windows from the config in reverse order after
	// the first one...
	swaymsg(fmt.Sprintf("[con_id=%d] mark --add %s", w, mark))
}

// The core insight for reliable placement of arbitrarily nested
// window hierarchy is to start at the root, place all windows at
// depth 0, and for each nested container, go depth-first to find
// one visible window that will act as a placeholder for the entire
// subtree.
// Then, once the root has a stable layout, process each subtre in
// turn, splitting the first placeholder window to fill the next
// layer of depth for that particular subtree, and keep doing so
// recursively...
func (s *arrangementState) arrangeTree(node *LayoutNode, d int) {
	n := 0
	mark := "_layout_" + node.Path

	for _, c := range node.Children {
		if c.IsApp {
			windows, ok := s.windowsByPath[c.Path]
			if !ok || len(windows) == 0 {
				continue
			}
			for _, w := range windows {
				placeWindow(w, d, n, mark, node.Layout)
				n += 1
			}
		} else {
			w := s.firstWindow(c)
			if w == -1 {
				continue
			}
			placeWindow(w, d, n, mark, node.Layout)
			n += 1
			// wait for the full base level to be populated before
			// making further splits to finish populating the subtree
			defer s.arrangeTree(c, d+1)
		}
	}
}
