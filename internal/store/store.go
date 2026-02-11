package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"portforwarder/internal/iptables"
)

const (
	StatusActive  = "active"
	StatusDeleted = "deleted"
	StatusExpired = "expired"
	StatusError   = "error"
)

type Forward struct {
	ID         string
	Name       string
	ListenIP   string
	ListenPort int
	RemoteIP   string
	RemotePort int
	Proto      string
	SourceCIDR string
	Allow      []string
	Iface      string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	Status     string
	Rules      []iptables.RuleCmd
}

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS forwards (
			id TEXT PRIMARY KEY,
			name TEXT,
			listen_ip TEXT NOT NULL,
			listen_port INTEGER NOT NULL,
			remote_ip TEXT NOT NULL,
			remote_port INTEGER NOT NULL,
			proto TEXT NOT NULL,
			source_cidr TEXT NOT NULL,
			allow_list TEXT NOT NULL,
			iface TEXT,
			created_at TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			status TEXT NOT NULL,
			rules_json TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_forwards_status_expires ON forwards(status, expires_at);`,
		`CREATE INDEX IF NOT EXISTS idx_forwards_listen ON forwards(listen_ip, listen_port);`,
	}
	for _, q := range queries {
		if _, err := s.db.Exec(q); err != nil {
			return err
		}
	}
	if err := s.ensureAllowColumn(); err != nil {
		return err
	}
	return nil
}

func (s *Store) ensureAllowColumn() error {
	rows, err := s.db.Query(`PRAGMA table_info(forwards);`)
	if err != nil {
		return err
	}
	defer rows.Close()
	hasColumn := false
	for rows.Next() {
		var cid int
		var name string
		var ctype string
		var notnull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == "allow_list" {
			hasColumn = true
			break
		}
	}
	if hasColumn {
		return nil
	}
	_, err = s.db.Exec(`ALTER TABLE forwards ADD COLUMN allow_list TEXT NOT NULL DEFAULT '[]';`)
	return err
}

func (s *Store) InsertForward(f *Forward) error {
	rulesJSON, err := json.Marshal(f.Rules)
	if err != nil {
		return err
	}
	allowJSON, err := json.Marshal(f.Allow)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO forwards (
		id, name, listen_ip, listen_port, remote_ip, remote_port, proto, source_cidr, allow_list, iface, created_at, expires_at, status, rules_json
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.ID, f.Name, f.ListenIP, f.ListenPort, f.RemoteIP, f.RemotePort, f.Proto, f.SourceCIDR, string(allowJSON), f.Iface, f.CreatedAt.Format(time.RFC3339Nano), f.ExpiresAt.Format(time.RFC3339Nano), f.Status, string(rulesJSON))
	return err
}

func (s *Store) UpdateStatus(id string, status string) error {
	_, err := s.db.Exec(`UPDATE forwards SET status = ? WHERE id = ?`, status, id)
	return err
}

func (s *Store) DeleteRow(id string) error {
	_, err := s.db.Exec(`DELETE FROM forwards WHERE id = ?`, id)
	return err
}

func (s *Store) GetForward(id string) (*Forward, error) {
	row := s.db.QueryRow(`SELECT id, name, listen_ip, listen_port, remote_ip, remote_port, proto, source_cidr, allow_list, iface, created_at, expires_at, status, rules_json FROM forwards WHERE id = ?`, id)
	return scanForward(row)
}

func (s *Store) ListForwards(statuses []string) ([]Forward, error) {
	query := `SELECT id, name, listen_ip, listen_port, remote_ip, remote_port, proto, source_cidr, allow_list, iface, created_at, expires_at, status, rules_json FROM forwards`
	args := []any{}
	if len(statuses) > 0 {
		placeholders := ""
		for i, st := range statuses {
			if i > 0 {
				placeholders += ","
			}
			placeholders += "?"
			args = append(args, st)
		}
		query += fmt.Sprintf(" WHERE status IN (%s)", placeholders)
	}
	query += " ORDER BY created_at DESC"
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Forward
	for rows.Next() {
		f, err := scanForward(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *f)
	}
	return out, rows.Err()
}

func (s *Store) ActiveConflicts(listenIP string, listenPort int) ([]Forward, error) {
	rows, err := s.db.Query(`SELECT id, name, listen_ip, listen_port, remote_ip, remote_port, proto, source_cidr, allow_list, iface, created_at, expires_at, status, rules_json FROM forwards WHERE status = ?`, StatusActive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Forward
	for rows.Next() {
		f, err := scanForward(rows)
		if err != nil {
			return nil, err
		}
		if portOverlap(listenIP, listenPort, f.ListenIP, f.ListenPort) {
			out = append(out, *f)
		}
	}
	return out, rows.Err()
}

func portOverlap(listenIP string, listenPort int, otherIP string, otherPort int) bool {
	if listenPort != otherPort {
		return false
	}
	if listenIP == otherIP {
		return true
	}
	if listenIP == "0.0.0.0" || otherIP == "0.0.0.0" {
		return true
	}
	return false
}

func scanForward(row scanner) (*Forward, error) {
	var f Forward
	var created, expires string
	var rulesJSON string
	var allowJSON string
	if err := row.Scan(&f.ID, &f.Name, &f.ListenIP, &f.ListenPort, &f.RemoteIP, &f.RemotePort, &f.Proto, &f.SourceCIDR, &allowJSON, &f.Iface, &created, &expires, &f.Status, &rulesJSON); err != nil {
		return nil, err
	}
	createdAt, err := time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return nil, err
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, expires)
	if err != nil {
		return nil, err
	}
	f.CreatedAt = createdAt
	f.ExpiresAt = expiresAt
	if rulesJSON != "" {
		if err := json.Unmarshal([]byte(rulesJSON), &f.Rules); err != nil {
			return nil, err
		}
	}
	if allowJSON != "" {
		if err := json.Unmarshal([]byte(allowJSON), &f.Allow); err != nil {
			return nil, err
		}
	}
	return &f, nil
}

type scanner interface {
	Scan(dest ...any) error
}

var ErrNotFound = errors.New("forward not found")

func IsNotFound(err error) bool {
	return errors.Is(err, sql.ErrNoRows)
}
