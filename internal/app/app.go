package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"portforwarder/internal/iptables"
	"portforwarder/internal/store"
)

const DefaultDBPath = "/var/lib/portfwd/portfwd.db"

const (
	chainNatPre    = "PORTFWD_PRE"
	chainNatPost   = "PORTFWD_POST"
	chainFilterFwd = "PORTFWD_FWD"
)

func Run(args []string) int {
	if len(args) < 1 {
		return cmdTUI(nil)
	}
	cmd := args[0]
	switch cmd {
	case "add":
		return cmdAdd(args[1:])
	case "list":
		return cmdList(args[1:])
	case "show":
		return cmdShow(args[1:])
	case "delete":
		return cmdDelete(args[1:])
	case "cleanup":
		return cmdCleanup(args[1:])
	case "doctor":
		return cmdDoctor(args[1:])
	case "export-iptables":
		return cmdExport(args[1:])
	case "tui":
		return cmdTUI(args[1:])
	case "help", "-h", "--help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		return 2
	}
}

func usage() {
	fmt.Println(`portfwd - kernel NAT port forwarder

Usage:
  portfwd add --listen [ip:]port --to host:port [options]
  portfwd list [--active] [--expired] [--json]
  portfwd show <id>
  portfwd delete <id> [--force]
  portfwd cleanup [--prune] [--quiet]
  portfwd doctor
  portfwd export-iptables
  portfwd tui

Use "portfwd <command> --help" for command-specific flags.`)
}

func cmdAdd(args []string) int {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	listen := fs.String("listen", "", "[ip:]port to listen on (required)")
	to := fs.String("to", "", "host:port to forward to (required)")
	proto := fs.String("proto", "tcp", "tcp|udp|both")
	source := fs.String("source", "", "source CIDR")
	allow := stringSliceFlag{}
	fs.Var(&allow, "allow", "allowed IP/CIDR (repeatable, uses ufw)")
	iface := fs.String("iface", "", "interface for rule specificity")
	expires := fs.String("expires", "30m", "duration (30m, 12h, 7d)")
	name := fs.String("name", "", "friendly name")
	public := fs.Bool("public", false, "required for 0.0.0.0/::")
	dryRun := fs.Bool("dry-run", false, "print rules without applying")
	jsonOut := fs.Bool("json", false, "json output")
	dbPath := fs.String("db", DefaultDBPath, "db path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *listen == "" || *to == "" {
		fmt.Fprintln(os.Stderr, "--listen and --to are required")
		return 2
	}
	spec := addSpec{
		Listen:  *listen,
		To:      *to,
		Proto:   *proto,
		Source:  *source,
		Iface:   *iface,
		Expires: *expires,
		Name:    *name,
		Public:  *public,
		Allow:   []string(allow),
		DryRun:  *dryRun,
	}
	fwd, rules, err := addForwardFromSpec(*dbPath, spec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}
	if *dryRun {
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"rules": rules})
			return 0
		}
		for _, line := range rules {
			fmt.Println(line)
		}
		return 0
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(fwd)
		return 0
	}
	fmt.Printf("created %s\n", fwd.ID)
	fmt.Printf("listen %s:%d -> %s:%d (%s)\n", fwd.ListenIP, fwd.ListenPort, fwd.RemoteIP, fwd.RemotePort, fwd.Proto)
	if len(fwd.Allow) > 0 {
		fmt.Printf("allow %s expires %s\n", strings.Join(fwd.Allow, ","), fwd.ExpiresAt.Format(time.RFC3339))
	} else {
		fmt.Printf("source %s expires %s\n", fwd.SourceCIDR, fwd.ExpiresAt.Format(time.RFC3339))
	}
	return 0
}

func cmdList(args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	active := fs.Bool("active", false, "show active")
	expired := fs.Bool("expired", false, "show expired")
	jsonOut := fs.Bool("json", false, "json output")
	dbPath := fs.String("db", DefaultDBPath, "db path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	statuses := []string{}
	if *active {
		statuses = append(statuses, store.StatusActive)
	}
	if *expired {
		statuses = append(statuses, store.StatusExpired)
	}

	s, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open db: %v\n", err)
		return 1
	}
	defer s.Close()

	items, err := s.ListForwards(statuses)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to list: %v\n", err)
		return 1
	}

	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(items)
		return 0
	}

	printList(items)
	return 0
}

func cmdShow(args []string) int {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "json output")
	dbPath := fs.String("db", DefaultDBPath, "db path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "show requires <id>")
		return 2
	}
	id := fs.Arg(0)

	s, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open db: %v\n", err)
		return 1
	}
	defer s.Close()

	fwd, err := s.GetForward(id)
	if err != nil {
		if store.IsNotFound(err) {
			fmt.Fprintln(os.Stderr, "forward not found")
			return 1
		}
		fmt.Fprintf(os.Stderr, "failed to read: %v\n", err)
		return 1
	}

	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(fwd)
		return 0
	}

	printForward(*fwd)
	return 0
}

func cmdDelete(args []string) int {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	force := fs.Bool("force", false, "ignore missing rules")
	jsonOut := fs.Bool("json", false, "json output")
	dbPath := fs.String("db", DefaultDBPath, "db path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "delete requires <id>")
		return 2
	}
	id := fs.Arg(0)

	s, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open db: %v\n", err)
		return 1
	}
	defer s.Close()

	runner := iptables.NewRunner()
	ctx := context.Background()
	fwd, err := deleteForward(ctx, runner, s, id, *force)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}

	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(fwd)
		return 0
	}

	fmt.Printf("deleted %s\n", fwd.ID)
	return 0
}

func cmdCleanup(args []string) int {
	fs := flag.NewFlagSet("cleanup", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	prune := fs.Bool("prune", false, "delete rows after cleanup")
	quiet := fs.Bool("quiet", false, "suppress output")
	dbPath := fs.String("db", DefaultDBPath, "db path")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	s, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open db: %v\n", err)
		return 1
	}
	defer s.Close()

	runner := iptables.NewRunner()
	ctx := context.Background()
	count, err := cleanupExpired(ctx, runner, s, *prune)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}
	if !*quiet {
		fmt.Printf("expired %d forwards\n", count)
	}
	return 0
}

func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "json output")
	dbPath := fs.String("db", DefaultDBPath, "db path")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx := context.Background()
	runner := iptables.NewRunner()
	info, iptErr := runner.Check(ctx)
	ipfwd, ipfwdErr := readIPForward()
	netfilterPath, netfilterErr := exec.LookPath("netfilter-persistent")
	ufwPath, ufwErr := exec.LookPath("ufw")

	s, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open db: %v\n", err)
		return 1
	}
	defer s.Close()
	items, err := s.ListForwards([]string{store.StatusActive})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to list: %v\n", err)
		return 1
	}

	warnings := doctorWarnings(items)

	if *jsonOut {
		payload := map[string]any{
			"iptables":           info,
			"iptables_error":     errString(iptErr),
			"ip_forward":         ipfwd,
			"ip_forward_error":   errString(ipfwdErr),
			"netfilter_persistent": map[string]any{
				"available": netfilterErr == nil,
				"path":      netfilterPath,
				"error":     errString(netfilterErr),
			},
			"ufw": map[string]any{
				"available": ufwErr == nil,
				"path":      ufwPath,
				"error":     errString(ufwErr),
			},
			"warnings": warnings,
		}
		_ = json.NewEncoder(os.Stdout).Encode(payload)
		return 0
	}

	fmt.Println("doctor")
	fmt.Printf("  uid: %d\n", os.Geteuid())
	if iptErr != nil {
		fmt.Printf("  iptables: error (%v)\n", iptErr)
	} else {
		fmt.Printf("  iptables: %s (%s)\n", info.Version, info.Backend)
	}
	if ipfwdErr != nil {
		fmt.Printf("  ip_forward: error (%v)\n", ipfwdErr)
	} else {
		fmt.Printf("  ip_forward: %v\n", ipfwd)
	}
	if netfilterErr != nil {
		fmt.Printf("  netfilter-persistent: not found\n")
	} else {
		fmt.Printf("  netfilter-persistent: %s\n", netfilterPath)
	}
	if ufwErr != nil {
		fmt.Printf("  ufw: not found\n")
	} else {
		fmt.Printf("  ufw: %s\n", ufwPath)
	}
	if len(warnings) == 0 {
		fmt.Println("  warnings: none")
	} else {
		fmt.Println("  warnings:")
		for _, w := range warnings {
			fmt.Printf("    - %s\n", w)
		}
	}
	return 0
}

func cmdExport(args []string) int {
	fs := flag.NewFlagSet("export-iptables", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dbPath := fs.String("db", DefaultDBPath, "db path")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	s, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open db: %v\n", err)
		return 1
	}
	defer s.Close()

	items, err := s.ListForwards([]string{store.StatusActive})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to list: %v\n", err)
		return 1
	}

	output := exportIptables(items)
	fmt.Print(output)
	return 0
}

func buildRules(id string, proto string, listenIP string, listenPort int, remoteIP string, remotePort int, sourceCIDR string, iface string) []iptables.RuleCmd {
	protos := []string{proto}
	if proto == "both" {
		protos = []string{"tcp", "udp"}
	}
	comment := fmt.Sprintf("portfwd:%s", id)
	var rules []iptables.RuleCmd
	for _, p := range protos {
		dnat := []string{"-t", "nat", "-A", chainNatPre, "-p", p}
		if listenIP != "0.0.0.0" {
			dnat = append(dnat, "-d", listenIP)
		}
		if iface != "" {
			dnat = append(dnat, "-i", iface)
		}
		dnat = append(dnat, "--dport", fmt.Sprint(listenPort))
		if sourceCIDR != "" {
			dnat = append(dnat, "-s", sourceCIDR)
		}
		dnat = append(dnat, "-m", "comment", "--comment", comment, "-j", "DNAT", "--to-destination", fmt.Sprintf("%s:%d", remoteIP, remotePort))

		fwdNew := []string{"-A", chainFilterFwd, "-p", p, "-d", remoteIP, "--dport", fmt.Sprint(remotePort)}
		if iface != "" {
			fwdNew = append(fwdNew, "-i", iface)
		}
		if sourceCIDR != "" {
			fwdNew = append(fwdNew, "-s", sourceCIDR)
		}
		fwdNew = append(fwdNew, "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED", "-m", "comment", "--comment", comment, "-j", "ACCEPT")

		fwdEst := []string{"-A", chainFilterFwd, "-p", p, "-s", remoteIP, "--sport", fmt.Sprint(remotePort)}
		if iface != "" {
			fwdEst = append(fwdEst, "-o", iface)
		}
		if sourceCIDR != "" {
			fwdEst = append(fwdEst, "-d", sourceCIDR)
		}
		fwdEst = append(fwdEst, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-m", "comment", "--comment", comment, "-j", "ACCEPT")

		snat := []string{"-t", "nat", "-A", chainNatPost, "-p", p, "-d", remoteIP, "--dport", fmt.Sprint(remotePort)}
		if iface != "" {
			snat = append(snat, "-o", iface)
		}
		snat = append(snat, "-m", "comment", "--comment", comment, "-j", "MASQUERADE")

		rules = append(rules,
			iptables.RuleCmd{Args: dnat},
			iptables.RuleCmd{Args: fwdNew},
			iptables.RuleCmd{Args: fwdEst},
			iptables.RuleCmd{Args: snat},
		)
	}
	return rules
}

func exportIptables(items []store.Forward) string {
	if len(items) == 0 {
		return "# Generated by portfwd export-iptables (empty)\n"
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].CreatedAt.Before(items[j].CreatedAt)
	})
	byTable := map[string][]string{}
	byTable["nat"] = append(byTable["nat"],
		fmt.Sprintf(":%s - [0:0]", chainNatPre),
		fmt.Sprintf(":%s - [0:0]", chainNatPost),
		fmt.Sprintf("-A PREROUTING -j %s", chainNatPre),
		fmt.Sprintf("-A POSTROUTING -j %s", chainNatPost),
	)
	byTable["filter"] = append(byTable["filter"],
		fmt.Sprintf(":%s - [0:0]", chainFilterFwd),
		fmt.Sprintf("-A FORWARD -j %s", chainFilterFwd),
	)
	for _, fwd := range items {
		for _, rule := range fwd.Rules {
			table := iptables.ExtractTable(rule.Args)
			line := strings.Join(iptables.StripTable(rule.Args), " ")
			byTable[table] = append(byTable[table], line)
		}
	}
	order := []string{"nat", "filter"}
	for table := range byTable {
		if table != "nat" && table != "filter" {
			order = append(order, table)
		}
	}
	seen := map[string]bool{}
	var out strings.Builder
	out.WriteString("# Generated by portfwd export-iptables\n")
	for _, table := range order {
		lines, ok := byTable[table]
		if !ok || seen[table] {
			continue
		}
		seen[table] = true
		out.WriteString("*")
		out.WriteString(table)
		out.WriteString("\n")
		for _, line := range lines {
			out.WriteString(line)
			out.WriteString("\n")
		}
		out.WriteString("COMMIT\n")
	}
	return out.String()
}

func printRules(rules []iptables.RuleCmd) {
	for _, rule := range rules {
		fmt.Printf("iptables %s\n", strings.Join(rule.Args, " "))
	}
}

func printChainBootstrap() {
	fmt.Printf("iptables -t nat -N %s\n", chainNatPre)
	fmt.Printf("iptables -t nat -N %s\n", chainNatPost)
	fmt.Printf("iptables -t filter -N %s\n", chainFilterFwd)
	fmt.Printf("iptables -t nat -A PREROUTING -j %s\n", chainNatPre)
	fmt.Printf("iptables -t nat -A POSTROUTING -j %s\n", chainNatPost)
	fmt.Printf("iptables -t filter -A FORWARD -j %s\n", chainFilterFwd)
}

func printList(items []store.Forward) {
	fmt.Printf("%-10s %-6s %-21s %-21s %-18s %-20s %-8s %s\n", "ID", "PROTO", "LISTEN", "TO", "SOURCE", "EXPIRES", "STATUS", "NAME")
	for _, f := range items {
		listen := fmt.Sprintf("%s:%d", f.ListenIP, f.ListenPort)
		to := fmt.Sprintf("%s:%d", f.RemoteIP, f.RemotePort)
		expires := f.ExpiresAt.Format("2006-01-02 15:04")
		fmt.Printf("%-10s %-6s %-21s %-21s %-18s %-20s %-8s %s\n", f.ID, f.Proto, listen, to, f.SourceCIDR, expires, f.Status, f.Name)
	}
}

func printForward(f store.Forward) {
	fmt.Printf("id: %s\n", f.ID)
	fmt.Printf("name: %s\n", f.Name)
	fmt.Printf("listen: %s:%d\n", f.ListenIP, f.ListenPort)
	fmt.Printf("to: %s:%d\n", f.RemoteIP, f.RemotePort)
	fmt.Printf("proto: %s\n", f.Proto)
	fmt.Printf("source: %s\n", f.SourceCIDR)
	if len(f.Allow) > 0 {
		fmt.Printf("allow: %s\n", strings.Join(f.Allow, ","))
	}
	if f.Iface != "" {
		fmt.Printf("iface: %s\n", f.Iface)
	}
	fmt.Printf("created: %s\n", f.CreatedAt.Format(time.RFC3339))
	fmt.Printf("expires: %s\n", f.ExpiresAt.Format(time.RFC3339))
	fmt.Printf("status: %s\n", f.Status)
	fmt.Println("rules:")
	for _, rule := range f.Rules {
		fmt.Printf("  iptables %s\n", strings.Join(rule.Args, " "))
	}
}

func newID() (string, error) {
	buf := make([]byte, 5)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func parseListen(value string) (string, int, error) {
	if !strings.Contains(value, ":") {
		port, err := parsePort(value)
		if err != nil {
			return "", 0, err
		}
		return "", port, nil
	}
	host, portStr, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, err
	}
	port, err := parsePort(portStr)
	if err != nil {
		return "", 0, err
	}
	return host, port, nil
}

func parseRemote(value string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, err
	}
	port, err := parsePort(portStr)
	if err != nil {
		return "", 0, err
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return "", 0, err
	}
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String(), port, nil
		}
	}
	return "", 0, fmt.Errorf("no IPv4 address found for %s", host)
}

func parsePort(value string) (int, error) {
	port, err := strconvAtoi(value)
	if err != nil {
		return 0, err
	}
	return port, nil
}

func normalizeProto(value string) (string, error) {
	p := strings.ToLower(value)
	switch p {
	case "tcp", "udp", "both":
		return p, nil
	default:
		return "", fmt.Errorf("invalid --proto: %s", value)
	}
}

func normalizeSource(value string, public bool, listenIP string) (string, error) {
	if value == "" {
		if public {
			return "", nil
		}
		if listenIP == "::" || isIPv6(listenIP) {
			return "::1/128", nil
		}
		return "127.0.0.1/32", nil
	}
	if value == "0.0.0.0/0" && !public {
		return "", errors.New("0.0.0.0/0 requires --public")
	}
	if value == "::/0" && !public {
		return "", errors.New("::/0 requires --public")
	}
	if strings.Contains(value, "/") {
		if _, _, err := net.ParseCIDR(value); err != nil {
			return "", fmt.Errorf("invalid --source CIDR: %v", err)
		}
		return value, nil
	}
	if ip := net.ParseIP(value); ip != nil {
		if ip.To4() != nil {
			return ip.String() + "/32", nil
		}
		return ip.String() + "/128", nil
	}
	return "", fmt.Errorf("invalid --source CIDR: %s", value)
}

func parseDuration(value string) (time.Duration, error) {
	if strings.HasSuffix(value, "d") {
		base := strings.TrimSuffix(value, "d")
		days, err := strconvAtoi(base)
		if err != nil {
			return 0, err
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	if strings.HasSuffix(value, "w") {
		base := strings.TrimSuffix(value, "w")
		weeks, err := strconvAtoi(base)
		if err != nil {
			return 0, err
		}
		return time.Duration(weeks) * 7 * 24 * time.Hour, nil
	}
	return time.ParseDuration(value)
}

func overlapsProto(conflicts []store.Forward, proto string) bool {
	for _, f := range conflicts {
		if protoOverlap(proto, f.Proto) {
			return true
		}
	}
	return false
}

func protoOverlap(a, b string) bool {
	if a == "both" || b == "both" {
		return true
	}
	return a == b
}

func isIPv6(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.To4() == nil
}

func ensureIPForward(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "sysctl", "-w", "net.ipv4.ip_forward=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sysctl failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func ensureChains(ctx context.Context, runner *iptables.Runner) error {
	if err := runner.EnsureChain(ctx, "nat", chainNatPre); err != nil {
		return err
	}
	if err := runner.EnsureChain(ctx, "nat", chainNatPost); err != nil {
		return err
	}
	if err := runner.EnsureChain(ctx, "filter", chainFilterFwd); err != nil {
		return err
	}
	if err := runner.EnsureJump(ctx, "nat", "PREROUTING", chainNatPre); err != nil {
		return err
	}
	if err := runner.EnsureJump(ctx, "nat", "POSTROUTING", chainNatPost); err != nil {
		return err
	}
	if err := runner.EnsureJump(ctx, "filter", "FORWARD", chainFilterFwd); err != nil {
		return err
	}
	return nil
}

func readIPForward() (string, error) {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func doctorWarnings(items []store.Forward) []string {
	var warnings []string
	for _, fwd := range items {
		if isPublicListen(fwd.ListenIP) && isWorldSource(fwd.SourceCIDR) {
			warnings = append(warnings, fmt.Sprintf("%s exposes %s:%d to the world", fwd.ID, fwd.ListenIP, fwd.ListenPort))
		}
		if isPublicListen(fwd.ListenIP) && isWorldSource(fwd.SourceCIDR) && (fwd.ListenPort == 22 || fwd.RemotePort == 22) {
			warnings = append(warnings, fmt.Sprintf("%s exposes SSH on %s:%d", fwd.ID, fwd.ListenIP, fwd.ListenPort))
		}
	}
	return warnings
}

func isPublicListen(ip string) bool {
	if ip == "0.0.0.0" || ip == "::" {
		return true
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return true
	}
	return !parsed.IsLoopback()
}

func isWorldSource(cidr string) bool {
	return cidr == "0.0.0.0/0" || cidr == "::/0"
}

func rollback(ctx context.Context, runner *iptables.Runner, applied []iptables.RuleCmd) {
	for _, rule := range applied {
		_ = runner.Delete(ctx, rule)
	}
}

func strconvAtoi(value string) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, errors.New("empty port")
	}
	if strings.HasPrefix(value, "+") {
		value = strings.TrimPrefix(value, "+")
	}
	var n int
	for _, ch := range value {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("invalid number: %s", value)
		}
		n = n*10 + int(ch-'0')
	}
	return n, nil
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(value string) error {
	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		*s = append(*s, part)
	}
	return nil
}

 
