package iptables

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

type RuleCmd struct {
	Args []string `json:"args"`
}

type BackendInfo struct {
	Binary  string
	Version string
	Backend string
}

type Runner struct {
	Binary string
}

func NewRunner() *Runner {
	return &Runner{Binary: "iptables"}
}

func (r *Runner) Check(ctx context.Context) (*BackendInfo, error) {
	out, err := r.run(ctx, []string{"--version"})
	if err != nil {
		return nil, err
	}
	info := &BackendInfo{Binary: r.Binary, Version: strings.TrimSpace(out)}
	if strings.Contains(out, "nf_tables") {
		info.Backend = "nft"
	} else if strings.Contains(out, "legacy") {
		info.Backend = "legacy"
	} else {
		info.Backend = "unknown"
	}
	return info, nil
}

func (r *Runner) Exists(ctx context.Context, cmd RuleCmd) (bool, error) {
	checkArgs, err := replaceAction(cmd.Args, "-A", "-C")
	if err != nil {
		return false, err
	}
	exitCode, stderr, err := r.runCheck(ctx, checkArgs)
	if err == nil {
		return true, nil
	}
	// iptables -C returns exit code 1 when the rule does not exist.
	if exitCode == 1 {
		return false, nil
	}
	if stderr != "" {
		return false, fmt.Errorf("iptables failed: %s", stderr)
	}
	return false, err
}

func (r *Runner) Apply(ctx context.Context, cmd RuleCmd) error {
	_, err := r.run(ctx, cmd.Args)
	return err
}

func (r *Runner) Delete(ctx context.Context, cmd RuleCmd) error {
	delArgs, err := replaceAction(cmd.Args, "-A", "-D")
	if err != nil {
		return err
	}
	_, err = r.run(ctx, delArgs)
	return err
}

func (r *Runner) EnsureChain(ctx context.Context, table string, chain string) error {
	args := []string{"-t", table, "-N", chain}
	exitCode, stderr, err := r.runCheck(ctx, args)
	if err == nil {
		return nil
	}
	if exitCode == 1 && strings.Contains(strings.ToLower(stderr), "exists") {
		return nil
	}
	if stderr != "" {
		return fmt.Errorf("iptables failed: %s", stderr)
	}
	return err
}

func (r *Runner) EnsureJump(ctx context.Context, table string, from string, to string) error {
	checkArgs := []string{"-t", table, "-C", from, "-j", to}
	exitCode, stderr, err := r.runCheck(ctx, checkArgs)
	if err == nil {
		return nil
	}
	if exitCode == 1 {
		_, err = r.run(ctx, []string{"-t", table, "-A", from, "-j", to})
		return err
	}
	if stderr != "" {
		return fmt.Errorf("iptables failed: %s", stderr)
	}
	return err
}

func replaceAction(args []string, from string, to string) ([]string, error) {
	out := append([]string{}, args...)
	for i, arg := range out {
		if arg == from {
			out[i] = to
			return out, nil
		}
	}
	return nil, fmt.Errorf("iptables args missing %s", from)
}

func (r *Runner) run(ctx context.Context, args []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	fullArgs := append([]string{"-w"}, args...)
	cmd := exec.CommandContext(ctx, r.Binary, fullArgs...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return stdout.String(), fmt.Errorf("iptables failed: %s", msg)
	}
	return stdout.String(), nil
}

func (r *Runner) runCheck(ctx context.Context, args []string) (int, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	fullArgs := append([]string{"-w"}, args...)
	cmd := exec.CommandContext(ctx, r.Binary, fullArgs...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ProcessState.ExitCode(), msg, err
		}
		if msg == "" {
			msg = err.Error()
		}
		return -1, msg, err
	}
	return 0, "", nil
}

func ExtractTable(args []string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-t" {
			return args[i+1]
		}
	}
	return "filter"
}

func StripTable(args []string) []string {
	out := []string{}
	skip := false
	for i := 0; i < len(args); i++ {
		if skip {
			skip = false
			continue
		}
		if args[i] == "-t" && i+1 < len(args) {
			skip = true
			continue
		}
		out = append(out, args[i])
	}
	return out
}
