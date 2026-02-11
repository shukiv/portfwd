package ufw

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

type Runner struct {
	Binary string
}

type Rule struct {
	From    string
	Port    int
	Proto   string
	Comment string
}

func NewRunner() *Runner {
	return &Runner{Binary: "ufw"}
}

func (r *Runner) Check() error {
	_, err := exec.LookPath(r.Binary)
	return err
}

func (r *Runner) Allow(ctx context.Context, rule Rule) error {
	args := []string{"allow", "from", rule.From, "to", "any", "port", fmt.Sprint(rule.Port), "proto", rule.Proto}
	if rule.Comment != "" {
		args = append(args, "comment", rule.Comment)
	}
	_, err := r.run(ctx, args)
	return err
}

func (r *Runner) DeleteAllow(ctx context.Context, rule Rule) error {
	args := []string{"--force", "delete", "allow", "from", rule.From, "to", "any", "port", fmt.Sprint(rule.Port), "proto", rule.Proto}
	if rule.Comment != "" {
		args = append(args, "comment", rule.Comment)
	}
	_, err := r.run(ctx, args)
	if err != nil && rule.Comment != "" {
		// Retry without comment for ufw versions that don't accept it on delete.
		args = []string{"--force", "delete", "allow", "from", rule.From, "to", "any", "port", fmt.Sprint(rule.Port), "proto", rule.Proto}
		_, err = r.run(ctx, args)
	}
	return err
}

func (r *Runner) run(ctx context.Context, args []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.Binary, args...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return stdout.String(), fmt.Errorf("ufw failed: %s", msg)
	}
	return stdout.String(), nil
}
