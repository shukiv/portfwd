package app

import (
	"context"
	"fmt"
	"time"

	"portforwarder/internal/iptables"
	"portforwarder/internal/store"
	"portforwarder/internal/ufw"
)

func deleteForward(ctx context.Context, runner *iptables.Runner, s *store.Store, id string, force bool) (*store.Forward, error) {
	fwd, err := s.GetForward(id)
	if err != nil {
		if store.IsNotFound(err) {
			return nil, fmt.Errorf("forward not found")
		}
		return nil, fmt.Errorf("failed to read: %v", err)
	}

	if fwd.Status != store.StatusActive && !force {
		return nil, fmt.Errorf("forward is %s (use --force to delete rules anyway)", fwd.Status)
	}

	for _, rule := range fwd.Rules {
		if err := runner.Delete(ctx, rule); err != nil && !force {
			return nil, fmt.Errorf("iptables delete failed: %v", err)
		}
	}
	if len(fwd.Allow) > 0 {
		ufwRunner := ufw.NewRunner()
		if err := ufwRunner.Check(); err != nil && !force {
			return nil, fmt.Errorf("ufw not available: %v", err)
		}
		if err := deleteUfwRules(ctx, ufwRunner, ufwRulesFromForward(fwd), force); err != nil && !force {
			return nil, fmt.Errorf("ufw delete failed: %v", err)
		}
	}

	if err := s.UpdateStatus(fwd.ID, store.StatusDeleted); err != nil {
		return nil, fmt.Errorf("failed to update status: %v", err)
	}

	return fwd, nil
}

func cleanupExpired(ctx context.Context, runner *iptables.Runner, s *store.Store, prune bool) (int, error) {
	now := time.Now().UTC()
	items, err := s.ListForwards([]string{store.StatusActive})
	if err != nil {
		return 0, fmt.Errorf("failed to list: %v", err)
	}

	count := 0
	for _, fwd := range items {
		if fwd.ExpiresAt.After(now) {
			continue
		}
		for _, rule := range fwd.Rules {
			_ = runner.Delete(ctx, rule)
		}
		if len(fwd.Allow) > 0 {
			ufwRunner := ufw.NewRunner()
			if err := ufwRunner.Check(); err == nil {
				_ = deleteUfwRules(ctx, ufwRunner, ufwRulesFromForward(&fwd), true)
			}
		}
		if prune {
			_ = s.DeleteRow(fwd.ID)
		} else {
			_ = s.UpdateStatus(fwd.ID, store.StatusExpired)
		}
		count++
	}
	return count, nil
}

func ufwRulesFromForward(fwd *store.Forward) []ufw.Rule {
	if fwd == nil || len(fwd.Allow) == 0 {
		return nil
	}
	protos := []string{fwd.Proto}
	if fwd.Proto == "both" {
		protos = []string{"tcp", "udp"}
	}
	comment := fmt.Sprintf("portfwd:%s", fwd.ID)
	rules := []ufw.Rule{}
	for _, allow := range fwd.Allow {
		for _, p := range protos {
			rules = append(rules, ufw.Rule{From: allow, Port: fwd.ListenPort, Proto: p, Comment: comment})
		}
	}
	return rules
}
