package app

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"portforwarder/internal/iptables"
	"portforwarder/internal/store"
	"portforwarder/internal/ufw"
)

func cmdTUI(args []string) int {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dbPath := fs.String("db", DefaultDBPath, "db path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := runTUI(*dbPath); err != nil {
		fmt.Fprintf(os.Stderr, "tui error: %v\n", err)
		return 1
	}
	return 0
}

type tuiMode int

const (
	modeList tuiMode = iota
	modeDetail
	modeConfirm
	modeAdd
	modeDryRun
	modeDoctor
	modeExport
)

type tuiModel struct {
	dbPath          string
	list            list.Model
	mode            tuiMode
	detail          *store.Forward
	pendingDeleteID string
	status          string
	err             error
	width           int
	height          int
	add             addForm
	dryRunLines     []string
	doctorOutput    string
	exportOutput    string
	filterActive    bool
	filterExpired   bool
}

type listLoadedMsg struct {
	items []store.Forward
	err   error
}

type deleteResultMsg struct {
	id     string
	forced bool
	err    error
}

type cleanupResultMsg struct {
	count int
	prune bool
	err   error
}

type addResultMsg struct {
	forward    *store.Forward
	dryRun     bool
	dryRunText []string
	err        error
}

type doctorResultMsg struct {
	output string
	err    error
}

type exportResultMsg struct {
	output string
	err    error
}

type forwardItem struct {
	f store.Forward
}

func (i forwardItem) Title() string {
	return fmt.Sprintf("%s %s %s:%d -> %s:%d", i.f.ID, i.f.Proto, i.f.ListenIP, i.f.ListenPort, i.f.RemoteIP, i.f.RemotePort)
}

func (i forwardItem) Description() string {
	expires := i.f.ExpiresAt.Local().Format("2006-01-02 15:04")
	name := i.f.Name
	if name == "" {
		name = "-"
	}
	return fmt.Sprintf("src %s exp %s status %s name %s", i.f.SourceCIDR, expires, i.f.Status, name)
}

func (i forwardItem) FilterValue() string {
	return strings.Join([]string{i.f.ID, i.f.Name, i.f.ListenIP, i.f.RemoteIP, i.f.SourceCIDR, i.f.Proto}, " ")
}

var (
	headerStyle = lipgloss.NewStyle().Bold(true)
	statusStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("241"))
	errorStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("1"))
	helpStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	focusStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("205")).Bold(true)
)

func runTUI(dbPath string) error {
	items, err := loadForwards(dbPath, nil)
	if err != nil {
		return err
	}
	l := newListModel(items, 0, 0)
	m := tuiModel{dbPath: dbPath, list: l, mode: modeList, add: newAddForm()}
	p := tea.NewProgram(m, tea.WithAltScreen())
	_, err = p.Run()
	return err
}

func newListModel(items []store.Forward, width int, height int) list.Model {
	listItems := buildListItems(items)
	delegate := list.NewDefaultDelegate()
	l := list.New(listItems, delegate, width, height)
	l.Title = "portfwd"
	l.SetShowHelp(false)
	l.SetShowStatusBar(false)
	l.SetShowFilter(true)
	return l
}

func buildListItems(items []store.Forward) []list.Item {
	out := make([]list.Item, 0, len(items))
	for _, fwd := range items {
		out = append(out, forwardItem{f: fwd})
	}
	return out
}

func loadForwards(dbPath string, statuses []string) ([]store.Forward, error) {
	s, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return s.ListForwards(statuses)
}

func (m tuiModel) Init() tea.Cmd {
	return loadCmd(m.dbPath, statusesFromFilter(m.filterActive, m.filterExpired))
}

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		headerHeight := 2
		footerHeight := 3
		listHeight := msg.Height - headerHeight - footerHeight
		if listHeight < 5 {
			listHeight = 5
		}
		m.list.SetSize(msg.Width, listHeight)
	case listLoadedMsg:
		if msg.err != nil {
			m.status = fmt.Sprintf("load failed: %v", msg.err)
			m.err = msg.err
			return m, nil
		}
		m.list.SetItems(buildListItems(msg.items))
		m.err = nil
		m.status = fmt.Sprintf("loaded %d forwards", len(msg.items))
	case deleteResultMsg:
		if msg.err != nil {
			m.status = fmt.Sprintf("delete failed: %v", msg.err)
			return m, nil
		}
		if msg.forced {
			m.status = fmt.Sprintf("deleted %s (force)", msg.id)
		} else {
			m.status = fmt.Sprintf("deleted %s", msg.id)
		}
		return m, loadCmd(m.dbPath, statusesFromFilter(m.filterActive, m.filterExpired))
	case addResultMsg:
		if msg.err != nil {
			m.add.err = msg.err.Error()
			return m, nil
		}
		if msg.dryRun {
			m.dryRunLines = msg.dryRunText
			m.mode = modeDryRun
			return m, nil
		}
		if msg.forward != nil {
			m.status = fmt.Sprintf("created %s", msg.forward.ID)
			m.mode = modeList
			return m, loadCmd(m.dbPath, statusesFromFilter(m.filterActive, m.filterExpired))
		}
		m.status = "no result"
		return m, nil
	case cleanupResultMsg:
		if msg.err != nil {
			m.status = fmt.Sprintf("cleanup failed: %v", msg.err)
			return m, nil
		}
		if msg.prune {
			m.status = fmt.Sprintf("pruned %d forwards", msg.count)
		} else {
			m.status = fmt.Sprintf("expired %d forwards", msg.count)
		}
		return m, loadCmd(m.dbPath, statusesFromFilter(m.filterActive, m.filterExpired))
	case doctorResultMsg:
		if msg.err != nil {
			m.doctorOutput = fmt.Sprintf("doctor failed: %v", msg.err)
		} else {
			m.doctorOutput = msg.output
		}
		return m, nil
	case exportResultMsg:
		if msg.err != nil {
			m.exportOutput = fmt.Sprintf("export failed: %v", msg.err)
		} else {
			m.exportOutput = msg.output
		}
		return m, nil
	case tea.KeyMsg:
		key := msg.String()
		switch m.mode {
		case modeDetail:
			switch key {
			case "q", "esc", "enter":
				m.mode = modeList
				m.detail = nil
				return m, nil
			}
		case modeConfirm:
			switch key {
			case "y", "Y":
				id := m.pendingDeleteID
				m.pendingDeleteID = ""
				m.mode = modeList
				m.status = "deleting..."
				return m, deleteCmd(m.dbPath, id, false)
			case "f", "F":
				id := m.pendingDeleteID
				m.pendingDeleteID = ""
				m.mode = modeList
				m.status = "force deleting..."
				return m, deleteCmd(m.dbPath, id, true)
			case "n", "N", "esc", "q":
				m.pendingDeleteID = ""
				m.mode = modeList
				m.status = "delete cancelled"
				return m, nil
			}
		case modeDryRun:
			switch key {
			case "q", "esc", "enter":
				m.mode = modeAdd
				return m, nil
			}
		case modeDoctor, modeExport:
			switch key {
			case "q", "esc", "enter":
				m.mode = modeList
				return m, nil
			}
		case modeList:
			switch key {
			case "q", "ctrl+c":
				return m, tea.Quit
			case "a":
				m.add = newAddForm()
				m.mode = modeAdd
				return m, nil
			case "r":
				m.status = "refreshing..."
				return m, loadCmd(m.dbPath, statusesFromFilter(m.filterActive, m.filterExpired))
			case "c":
				m.status = "cleaning..."
				return m, cleanupCmd(m.dbPath, false)
			case "p":
				m.status = "pruning..."
				return m, cleanupCmd(m.dbPath, true)
			case "A":
				m.filterActive = !m.filterActive
				m.status = filterStatus(m.filterActive, m.filterExpired)
				return m, loadCmd(m.dbPath, statusesFromFilter(m.filterActive, m.filterExpired))
			case "X":
				m.filterExpired = !m.filterExpired
				m.status = filterStatus(m.filterActive, m.filterExpired)
				return m, loadCmd(m.dbPath, statusesFromFilter(m.filterActive, m.filterExpired))
			case "D":
				m.mode = modeDoctor
				m.doctorOutput = "running doctor..."
				return m, doctorCmd(m.dbPath)
			case "E":
				m.mode = modeExport
				m.exportOutput = "exporting..."
				return m, exportCmd(m.dbPath)
			case "d":
				item, ok := m.list.SelectedItem().(forwardItem)
				if !ok {
					m.status = "no selection"
					return m, nil
				}
				m.pendingDeleteID = item.f.ID
				m.mode = modeConfirm
				return m, nil
			case "s", "enter":
				item, ok := m.list.SelectedItem().(forwardItem)
				if !ok {
					m.status = "no selection"
					return m, nil
				}
				fwd := item.f
				m.detail = &fwd
				m.mode = modeDetail
				return m, nil
			}
	case modeAdd:
		switch key {
		case "q", "esc":
			m.mode = modeList
			return m, nil
			case "tab", "shift+tab", "up", "down":
				m.add.moveFocus(key)
				return m, nil
		case "enter":
			if m.add.isSubmitFocused() {
				m.add.err = ""
				return m, addCmd(m.dbPath, m.add)
			}
			m.add.moveFocus("tab")
			return m, nil
		case " ":
			if m.add.toggleFocusedDryRun() {
				return m, nil
			}
		}
	}
	}

	if m.mode == modeList {
		var cmd tea.Cmd
		m.list, cmd = m.list.Update(msg)
		return m, cmd
	}
	if m.mode == modeAdd {
		var cmd tea.Cmd
		m.add, cmd = m.add.Update(msg)
		return m, cmd
	}

	return m, nil
}

func (m tuiModel) View() string {
	switch m.mode {
	case modeDetail:
		return renderDetailView(m)
	case modeConfirm:
		return renderConfirmView(m)
	case modeAdd:
		return renderAddView(m)
	case modeDryRun:
		return renderDryRunView(m)
	case modeDoctor:
		return renderDoctorView(m)
	case modeExport:
		return renderExportView(m)
	default:
		return renderListView(m)
	}
}

func renderListView(m tuiModel) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render("portfwd"))
	b.WriteString("\n")
	b.WriteString(statusStyle.Render(filterStatus(m.filterActive, m.filterExpired)))
	b.WriteString("\n")
	b.WriteString(m.list.View())
	b.WriteString("\n")
	if m.status != "" {
		style := statusStyle
		if m.err != nil {
			style = errorStyle
		}
		b.WriteString(style.Render(m.status))
		b.WriteString("\n")
	}
	b.WriteString(helpStyle.Render("q quit  a add  r refresh  s/enter details  d delete  c cleanup  p prune  A active  X expired  D doctor  E export  / filter"))
	return b.String()
}

func renderDetailView(m tuiModel) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render("forward details"))
	b.WriteString("\n\n")
	if m.detail == nil {
		b.WriteString("no selection")
	} else {
		b.WriteString(renderForwardDetail(*m.detail))
	}
	b.WriteString("\n\n")
	b.WriteString(helpStyle.Render("q back  enter back"))
	return b.String()
}

func renderConfirmView(m tuiModel) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render("confirm delete"))
	b.WriteString("\n\n")
	b.WriteString(fmt.Sprintf("delete %s? (y/n)", m.pendingDeleteID))
	b.WriteString("\n\n")
	b.WriteString(helpStyle.Render("y confirm  f force  n cancel"))
	return b.String()
}

func renderAddView(m tuiModel) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render("add forward"))
	b.WriteString("\n\n")
	b.WriteString(m.add.View())
	b.WriteString("\n")
	if m.add.err != "" {
		b.WriteString(errorStyle.Render(m.add.err))
		b.WriteString("\n")
	}
	b.WriteString(helpStyle.Render("tab move  space toggle  enter submit  esc back"))
	return b.String()
}

func renderDryRunView(m tuiModel) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render("dry-run rules"))
	b.WriteString("\n\n")
	if len(m.dryRunLines) == 0 {
		b.WriteString("no rules generated\n")
	} else {
		b.WriteString(strings.Join(m.dryRunLines, "\n"))
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(helpStyle.Render("enter back  esc back"))
	return b.String()
}

func renderDoctorView(m tuiModel) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render("doctor"))
	b.WriteString("\n\n")
	if m.doctorOutput == "" {
		b.WriteString("no data\n")
	} else {
		b.WriteString(m.doctorOutput)
		if !strings.HasSuffix(m.doctorOutput, "\n") {
			b.WriteString("\n")
		}
	}
	b.WriteString("\n")
	b.WriteString(helpStyle.Render("enter back  esc back"))
	return b.String()
}

func renderExportView(m tuiModel) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render("export-iptables"))
	b.WriteString("\n\n")
	if m.exportOutput == "" {
		b.WriteString("no data\n")
	} else {
		b.WriteString(m.exportOutput)
		if !strings.HasSuffix(m.exportOutput, "\n") {
			b.WriteString("\n")
		}
	}
	b.WriteString("\n")
	b.WriteString(helpStyle.Render("enter back  esc back"))
	return b.String()
}

func renderForwardDetail(f store.Forward) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("id: %s\n", f.ID))
	b.WriteString(fmt.Sprintf("name: %s\n", f.Name))
	b.WriteString(fmt.Sprintf("listen: %s:%d\n", f.ListenIP, f.ListenPort))
	b.WriteString(fmt.Sprintf("to: %s:%d\n", f.RemoteIP, f.RemotePort))
	b.WriteString(fmt.Sprintf("proto: %s\n", f.Proto))
	b.WriteString(fmt.Sprintf("source: %s\n", f.SourceCIDR))
	if len(f.Allow) > 0 {
		b.WriteString(fmt.Sprintf("allow: %s\n", strings.Join(f.Allow, ",")))
	}
	if f.Iface != "" {
		b.WriteString(fmt.Sprintf("iface: %s\n", f.Iface))
	}
	b.WriteString(fmt.Sprintf("created: %s\n", f.CreatedAt.Local().Format(time.RFC3339)))
	b.WriteString(fmt.Sprintf("expires: %s\n", f.ExpiresAt.Local().Format(time.RFC3339)))
	b.WriteString(fmt.Sprintf("status: %s\n", f.Status))
	b.WriteString("rules:\n")
	for _, rule := range f.Rules {
		b.WriteString(fmt.Sprintf("  iptables %s\n", strings.Join(rule.Args, " ")))
	}
	return b.String()
}

func loadCmd(dbPath string, statuses []string) tea.Cmd {
	return func() tea.Msg {
		items, err := loadForwards(dbPath, statuses)
		return listLoadedMsg{items: items, err: err}
	}
}

func deleteCmd(dbPath string, id string, force bool) tea.Cmd {
	return func() tea.Msg {
		s, err := store.Open(dbPath)
		if err != nil {
			return deleteResultMsg{id: id, forced: force, err: err}
		}
		defer s.Close()
		runner := iptables.NewRunner()
		ctx := context.Background()
		fwd, err := deleteForward(ctx, runner, s, id, force)
		if err != nil {
			return deleteResultMsg{id: id, forced: force, err: err}
		}
		return deleteResultMsg{id: fwd.ID, forced: force, err: nil}
	}
}

func cleanupCmd(dbPath string, prune bool) tea.Cmd {
	return func() tea.Msg {
		s, err := store.Open(dbPath)
		if err != nil {
			return cleanupResultMsg{err: err}
		}
		defer s.Close()
		runner := iptables.NewRunner()
		ctx := context.Background()
		count, err := cleanupExpired(ctx, runner, s, prune)
		return cleanupResultMsg{count: count, prune: prune, err: err}
	}
}

func doctorCmd(dbPath string) tea.Cmd {
	return func() tea.Msg {
		ctx := context.Background()
		runner := iptables.NewRunner()
		info, iptErr := runner.Check(ctx)
		ipfwd, ipfwdErr := readIPForward()
		ufwPath, ufwErr := exec.LookPath("ufw")

		s, err := store.Open(dbPath)
		if err != nil {
			return doctorResultMsg{err: err}
		}
		defer s.Close()
		items, err := s.ListForwards([]string{store.StatusActive})
		if err != nil {
			return doctorResultMsg{err: err}
		}

		warnings := doctorWarnings(items)
		var b strings.Builder
		b.WriteString("doctor\n")
		b.WriteString(fmt.Sprintf("  uid: %d\n", os.Geteuid()))
		if iptErr != nil {
			b.WriteString(fmt.Sprintf("  iptables: error (%v)\n", iptErr))
		} else {
			b.WriteString(fmt.Sprintf("  iptables: %s (%s)\n", info.Version, info.Backend))
		}
		if ipfwdErr != nil {
			b.WriteString(fmt.Sprintf("  ip_forward: error (%v)\n", ipfwdErr))
		} else {
			b.WriteString(fmt.Sprintf("  ip_forward: %v\n", ipfwd))
		}
		if ufwErr != nil {
			b.WriteString("  ufw: not found\n")
		} else {
			b.WriteString(fmt.Sprintf("  ufw: %s\n", ufwPath))
		}
		if len(warnings) == 0 {
			b.WriteString("  warnings: none\n")
		} else {
			b.WriteString("  warnings:\n")
			for _, w := range warnings {
				b.WriteString("    - " + w + "\n")
			}
		}
		return doctorResultMsg{output: b.String()}
	}
}

func exportCmd(dbPath string) tea.Cmd {
	return func() tea.Msg {
		s, err := store.Open(dbPath)
		if err != nil {
			return exportResultMsg{err: err}
		}
		defer s.Close()
		items, err := s.ListForwards([]string{store.StatusActive})
		if err != nil {
			return exportResultMsg{err: err}
		}
		return exportResultMsg{output: exportIptables(items)}
	}
}

func statusesFromFilter(active bool, expired bool) []string {
	statuses := []string{}
	if active {
		statuses = append(statuses, store.StatusActive)
	}
	if expired {
		statuses = append(statuses, store.StatusExpired)
	}
	return statuses
}

func filterStatus(active bool, expired bool) string {
	if !active && !expired {
		return "filters: all"
	}
	parts := []string{}
	if active {
		parts = append(parts, "active")
	}
	if expired {
		parts = append(parts, "expired")
	}
	return "filters: " + strings.Join(parts, ", ")
}

type addForm struct {
	inputs []textinput.Model
	focus  int
	dryRun bool
	err    string
}

func newAddForm() addForm {
	fields := []string{
		"listen_port",
		"to_host",
		"to_port",
		"allow",
		"proto",
		"expires",
		"name",
	}
	inputs := make([]textinput.Model, len(fields))
	for i := range inputs {
		input := textinput.New()
		input.Prompt = ""
		input.CharLimit = 128
		input.Width = 40
		if i == 0 {
			input.Placeholder = "2222"
		}
		if i == 2 {
			input.Placeholder = "22"
		}
		if i == 3 {
			input.Placeholder = "1.2.3.4/32,5.6.7.8/32"
		}
		inputs[i] = input
	}
	inputs[4].SetValue("tcp")
	inputs[5].SetValue("30m")
	inputs[0].Focus()
	return addForm{inputs: inputs, focus: 0}
}

func (f addForm) Update(msg tea.Msg) (addForm, tea.Cmd) {
	if f.focus < len(f.inputs) {
		var cmd tea.Cmd
		f.inputs[f.focus], cmd = f.inputs[f.focus].Update(msg)
		return f, cmd
	}
	return f, nil
}

func (f *addForm) moveFocus(key string) {
	total := len(f.inputs) + 2
	switch key {
	case "shift+tab", "up":
		f.focus--
	default:
		f.focus++
	}
	if f.focus < 0 {
		f.focus = total - 1
	}
	if f.focus >= total {
		f.focus = 0
	}
	for i := range f.inputs {
		if i == f.focus {
			f.inputs[i].Focus()
		} else {
			f.inputs[i].Blur()
		}
	}
}

func (f *addForm) isSubmitFocused() bool {
	return f.focus == len(f.inputs)+1
}

func (f *addForm) toggleFocusedDryRun() bool {
	if f.focus == len(f.inputs) {
		f.dryRun = !f.dryRun
		return true
	}
	return false
}

func (f addForm) View() string {
	labels := []string{"listen port", "to host", "to port", "allow (ufw)", "proto", "expires", "name"}
	var b strings.Builder
	for i, input := range f.inputs {
		line := fmt.Sprintf("%-11s %s", labels[i]+":", input.View())
		if i == f.focus {
			line = focusStyle.Render("> " + line)
		} else {
			line = "  " + line
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	dryRunLine := fmt.Sprintf("dry-run: %s", checkbox(f.dryRun))
	if f.focus == len(f.inputs) {
		dryRunLine = focusStyle.Render("> " + dryRunLine)
	} else {
		dryRunLine = "  " + dryRunLine
	}
	b.WriteString(dryRunLine + "\n")
	submitLine := "submit"
	if f.focus == len(f.inputs)+1 {
		submitLine = focusStyle.Render("> " + submitLine)
	} else {
		submitLine = "  " + submitLine
	}
	b.WriteString(submitLine + "\n")
	b.WriteString("  listen ip: 0.0.0.0 (fixed)\n")
	b.WriteString("  source: 0.0.0.0/0 (fixed if allow empty)\n")
	return b.String()
}

func checkbox(value bool) string {
	if value {
		return "[x]"
	}
	return "[ ]"
}

type addSpec struct {
	Listen  string
	To      string
	Proto   string
	Source  string
	Iface   string
	Expires string
	Name    string
	Public  bool
	Allow   []string
	DryRun  bool
}

func addCmd(dbPath string, form addForm) tea.Cmd {
	return func() tea.Msg {
		listenPort := strings.TrimSpace(form.inputs[0].Value())
		toHost := strings.TrimSpace(form.inputs[1].Value())
		toPort := strings.TrimSpace(form.inputs[2].Value())
		allowRaw := strings.TrimSpace(form.inputs[3].Value())
		if listenPort == "" {
			return addResultMsg{err: fmt.Errorf("listen port is required")}
		}
		if toHost == "" {
			return addResultMsg{err: fmt.Errorf("to host is required")}
		}
		if toPort == "" && strings.Count(toHost, ":") == 1 {
			parts := strings.SplitN(toHost, ":", 2)
			if parts[0] != "" && parts[1] != "" {
				toHost = parts[0]
				toPort = parts[1]
			}
		}
		if toPort == "" {
			toPort = "22"
		}
		listen := "0.0.0.0:" + listenPort
		to := toHost + ":" + toPort
		allowList := parseAllowList(allowRaw)
		source := ""
		if len(allowList) == 0 {
			source = "0.0.0.0/0"
		}
		spec := addSpec{
			Listen:  listen,
			To:      to,
			Proto:   strings.TrimSpace(form.inputs[4].Value()),
			Source:  source,
			Iface:   "",
			Expires: strings.TrimSpace(form.inputs[5].Value()),
			Name:    strings.TrimSpace(form.inputs[6].Value()),
			Public:  true,
			Allow:   allowList,
			DryRun:  form.dryRun,
		}
		fwd, rules, err := addForwardFromSpec(dbPath, spec)
		if err != nil {
			return addResultMsg{err: err}
		}
		if spec.DryRun {
			return addResultMsg{dryRun: true, dryRunText: rules}
		}
		return addResultMsg{forward: fwd}
	}
}

func addForwardFromSpec(dbPath string, spec addSpec) (*store.Forward, []string, error) {
	if spec.Listen == "" || spec.To == "" {
		return nil, nil, fmt.Errorf("--listen and --to are required")
	}
	if spec.Proto == "" {
		spec.Proto = "tcp"
	}
	if spec.Expires == "" {
		spec.Expires = "30m"
	}
	listenIP, listenPort, err := parseListen(spec.Listen)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid --listen: %v", err)
	}
	remoteIP, remotePort, err := parseRemote(spec.To)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid --to: %v", err)
	}
	if listenIP == "" {
		listenIP = "127.0.0.1"
	}
	if isIPv6(listenIP) || isIPv6(remoteIP) {
		return nil, nil, fmt.Errorf("IPv6 is not supported yet (planned)")
	}
	if listenPort < 1 || listenPort > 65535 || remotePort < 1 || remotePort > 65535 {
		return nil, nil, fmt.Errorf("ports must be between 1 and 65535")
	}
	normProto, err := normalizeProto(spec.Proto)
	if err != nil {
		return nil, nil, err
	}
	allowList, err := normalizeAllowList(spec.Allow)
	if err != nil {
		return nil, nil, err
	}
	sourceCIDR, err := normalizeSource(spec.Source, spec.Public, listenIP)
	if err != nil {
		return nil, nil, err
	}
	if (listenIP == "0.0.0.0" || listenIP == "::") && !spec.Public {
		return nil, nil, fmt.Errorf("--public is required when listen IP is 0.0.0.0 or ::")
	}
	if spec.Public && spec.Source == "" && len(allowList) == 0 {
		return nil, nil, fmt.Errorf("--public requires explicit --source or --allow")
	}
	if len(allowList) > 0 && spec.Source == "" {
		sourceCIDR = ""
	}
	dur, err := parseDuration(spec.Expires)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid --expires: %v", err)
	}
	if dur <= 0 {
		return nil, nil, fmt.Errorf("--expires must be positive")
	}
	id, err := newID()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate id: %v", err)
	}
	rules := buildRules(id, normProto, listenIP, listenPort, remoteIP, remotePort, sourceCIDR, spec.Iface)
	if spec.DryRun {
		lines := dryRunLines(rules, allowList, listenPort, normProto, id)
		return nil, lines, nil
	}

	s, err := store.Open(dbPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to open db: %v", err)
	}
	defer s.Close()

	conflicts, err := s.ActiveConflicts(listenIP, listenPort)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to check conflicts: %v", err)
	}
	if overlapsProto(conflicts, normProto) {
		return nil, nil, fmt.Errorf("listen port already forwarded by portfwd")
	}

	runner := iptables.NewRunner()
	ctx := context.Background()
	if _, err := runner.Check(ctx); err != nil {
		return nil, nil, fmt.Errorf("iptables not available: %v", err)
	}
	if err := ensureChains(ctx, runner); err != nil {
		return nil, nil, fmt.Errorf("failed to ensure chains: %v", err)
	}
	if err := ensureIPForward(ctx); err != nil {
		return nil, nil, fmt.Errorf("failed to enable ip_forward: %v", err)
	}

	applied := []iptables.RuleCmd{}
	for _, rule := range rules {
		exists, err := runner.Exists(ctx, rule)
		if err != nil {
			rollback(ctx, runner, applied)
			return nil, nil, fmt.Errorf("iptables check failed: %v", err)
		}
		if exists {
			continue
		}
		if err := runner.Apply(ctx, rule); err != nil {
			rollback(ctx, runner, applied)
			return nil, nil, fmt.Errorf("iptables apply failed: %v", err)
		}
		applied = append(applied, rule)
	}

	now := time.Now().UTC()
	fwd := &store.Forward{
		ID:         id,
		Name:       spec.Name,
		ListenIP:   listenIP,
		ListenPort: listenPort,
		RemoteIP:   remoteIP,
		RemotePort: remotePort,
		Proto:      normProto,
		SourceCIDR: sourceCIDR,
		Allow:      allowList,
		Iface:      spec.Iface,
		CreatedAt:  now,
		ExpiresAt:  now.Add(dur),
		Status:     store.StatusActive,
		Rules:      rules,
	}
	var ufwRunner *ufw.Runner
	appliedUfw := []ufw.Rule{}
	if len(allowList) > 0 {
		ufwRunner = ufw.NewRunner()
		if err := ufwRunner.Check(); err != nil {
			rollback(ctx, runner, applied)
			return nil, nil, fmt.Errorf("ufw not available: %v", err)
		}
		appliedUfw, err = applyUfwRules(ctx, ufwRunner, allowList, listenPort, normProto, id)
		if err != nil {
			rollback(ctx, runner, applied)
			return nil, nil, err
		}
	}
	if err := s.InsertForward(fwd); err != nil {
		rollback(ctx, runner, applied)
		if ufwRunner != nil && len(appliedUfw) > 0 {
			_ = deleteUfwRules(ctx, ufwRunner, appliedUfw, true)
		}
		return nil, nil, fmt.Errorf("failed to save forward: %v", err)
	}
	return fwd, nil, nil
}

func parseAllowList(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
	out := []string{}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		out = append(out, part)
	}
	return out
}

func normalizeAllowList(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		norm, err := normalizeAllowValue(value)
		if err != nil {
			return nil, err
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

func normalizeAllowValue(value string) (string, error) {
	if strings.Contains(value, "/") {
		if _, _, err := net.ParseCIDR(value); err != nil {
			return "", fmt.Errorf("invalid allow CIDR: %v", err)
		}
		return value, nil
	}
	if ip := net.ParseIP(value); ip != nil {
		if ip.To4() != nil {
			return ip.String() + "/32", nil
		}
		return ip.String() + "/128", nil
	}
	return "", fmt.Errorf("invalid allow CIDR: %s", value)
}

func applyUfwRules(ctx context.Context, runner *ufw.Runner, allowList []string, listenPort int, proto string, id string) ([]ufw.Rule, error) {
	comment := fmt.Sprintf("portfwd:%s", id)
	protos := []string{proto}
	if proto == "both" {
		protos = []string{"tcp", "udp"}
	}
	applied := []ufw.Rule{}
	for _, allow := range allowList {
		for _, p := range protos {
			rule := ufw.Rule{From: allow, Port: listenPort, Proto: p, Comment: comment}
			if err := runner.Allow(ctx, rule); err != nil {
				_ = deleteUfwRules(ctx, runner, applied, true)
				return nil, err
			}
			applied = append(applied, rule)
		}
	}
	return applied, nil
}

func deleteUfwRules(ctx context.Context, runner *ufw.Runner, rules []ufw.Rule, force bool) error {
	var lastErr error
	for _, rule := range rules {
		if err := runner.DeleteAllow(ctx, rule); err != nil && !force {
			return err
		} else if err != nil {
			lastErr = err
		}
	}
	return lastErr
}

func dryRunLines(rules []iptables.RuleCmd, allowList []string, listenPort int, proto string, id string) []string {
	lines := []string{
		fmt.Sprintf("iptables -t nat -N %s", chainNatPre),
		fmt.Sprintf("iptables -t nat -N %s", chainNatPost),
		fmt.Sprintf("iptables -t filter -N %s", chainFilterFwd),
		fmt.Sprintf("iptables -t nat -A PREROUTING -j %s", chainNatPre),
		fmt.Sprintf("iptables -t nat -A POSTROUTING -j %s", chainNatPost),
		fmt.Sprintf("iptables -t filter -A FORWARD -j %s", chainFilterFwd),
	}
	for _, rule := range rules {
		lines = append(lines, fmt.Sprintf("iptables %s", strings.Join(rule.Args, " ")))
	}
	if len(allowList) > 0 {
		comment := fmt.Sprintf("portfwd:%s", id)
		protos := []string{proto}
		if proto == "both" {
			protos = []string{"tcp", "udp"}
		}
		for _, allow := range allowList {
			for _, p := range protos {
				lines = append(lines, fmt.Sprintf("ufw allow from %s to any port %d proto %s comment %s", allow, listenPort, p, comment))
			}
		}
	}
	return lines
}
