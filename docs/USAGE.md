# portfwd Documentation

## Overview
`portfwd` is a small CLI and TUI tool that manages kernel NAT port forwards on a Linux host. It stores state in SQLite, applies iptables rules, and can expire and clean up forwards automatically.

Key features:
- TCP, UDP, or both
- Optional source CIDR restriction
- Expiration with cleanup job
- List, inspect, delete
- Persistence via `export-iptables` or netfilter-persistent
- Dedicated chains: `PORTFWD_PRE`, `PORTFWD_POST`, `PORTFWD_FWD`

## Build

```bash
go build -o portfwd ./cmd/portfwd
```

## Deployment (hostsclick)

Copy this repo to `/root/portforwarder` on the `hostsclick` SSH host:

```bash
rsync -a --delete \
  --exclude .git \
  --exclude .idea \
  --exclude .vscode \
  --exclude \"*.db\" \
  --exclude \"portfwd\" \
  --rsync-path=\"sudo rsync\" \
  ./ hostsclick:/root/portforwarder/
```

Then build on the server:

```bash
ssh hostsclick \"cd /root/portforwarder && go mod tidy && go build -o portfwd ./cmd/portfwd\"
```

Optional: install to `/usr/local/bin`:

```bash
ssh hostsclick \"install -m 0755 /root/portforwarder/portfwd /usr/local/bin/portfwd\"
```

## Quick Start

```bash
sudo ./portfwd add \
  --listen 0.0.0.0:2222 \
  --to 192.168.100.100:22 \
  --proto tcp \
  --source 0.0.0.0/0 \
  --expires 12h \
  --public
```

List and inspect:

```bash
sudo ./portfwd list
sudo ./portfwd show <id>
```

Delete:

```bash
sudo ./portfwd delete <id>
```

Cleanup expired:

```bash
sudo ./portfwd cleanup --quiet
```

## CLI Commands

If you run `portfwd` with no arguments, it opens the TUI.

### `portfwd add`
Create a forward.

Flags:
- `--listen [ip:]port` required
- `--to host:port` required
- `--proto tcp|udp|both` default `tcp`
- `--source CIDR` default `127.0.0.1/32` unless `--public`
- `--allow CIDR` repeatable allowlist (uses ufw; ufw must be installed). Comma-separated values are also accepted.
- `--iface IFACE` optional
- `--expires DURATION` default `30m`
- `--name NAME` optional
- `--public` required for `0.0.0.0` or `::` (satisfied by `--source` or `--allow`)
- `--dry-run` print rules, do not apply
- `--json` machine output
- `--db PATH` override DB path

Examples:

```bash
sudo ./portfwd add --listen 127.0.0.1:8080 --to 10.0.0.5:80
sudo ./portfwd add --listen 0.0.0.0:2222 --to 10.0.0.5:22 --source 1.2.3.4/32 --public
sudo ./portfwd add --listen 0.0.0.0:5353 --to 10.0.0.5:5353 --proto udp --source 0.0.0.0/0 --public
sudo ./portfwd add --listen 0.0.0.0:2222 --to 10.0.0.5:22 --allow 1.2.3.4/32 --allow 5.6.7.8/32 --public
```

### `portfwd list`
List stored forwards.

Flags:
- `--active` only active
- `--expired` only expired
- `--json` machine output
- `--db PATH` override DB path

### `portfwd show <id>`
Show a single forward by ID.

Flags:
- `--json` machine output
- `--db PATH` override DB path

### `portfwd delete <id>`
Delete a forward and remove rules.

Flags:
- `--force` ignore missing rules or non-active status
- `--json` machine output
- `--db PATH` override DB path

### `portfwd cleanup`
Remove expired forwards.

Flags:
- `--prune` delete DB rows
- `--quiet` suppress output
- `--db PATH` override DB path

### `portfwd doctor`
Diagnostics for iptables and ip_forward.

### `portfwd export-iptables`
Export current active rules in `iptables-restore` format.

### `portfwd tui`
Interactive terminal UI.

## TUI Usage

The TUI includes list, details, delete, add, cleanup, doctor, and export.

List view keys:
- `q` quit
- `a` add forward
- `r` refresh
- `s` or `enter` details
- `d` delete (confirm)
- `c` cleanup expired
- `p` cleanup + prune
- `A` toggle active filter
- `X` toggle expired filter
- `D` doctor
- `E` export-iptables
- `/` filter list

Add view keys:
- `tab` move between fields
- `space` toggle dry-run
- `enter` submit
- `esc` back

Add view fields (current TUI behavior):
- `listen port` only (listen IP is fixed `0.0.0.0`)
- `to host` and `to port`
- `allow (ufw)` optional allowlist CIDR/IPs (comma-separated)
- `proto`, `expires`, `name`
- `dry-run`

Notes:
- TUI always uses listen IP `0.0.0.0` and `--public`.
- If `allow (ufw)` is set, iptables source restriction is omitted and ufw handles restriction.
- If `allow (ufw)` is empty, source is set to `0.0.0.0/0`.
- Use the CLI if you need a restricted source CIDR or a non-public listen IP.

## Rule Strategy
Each forward creates rules in dedicated chains:
- `PORTFWD_PRE` (nat/PREROUTING)
- `PORTFWD_POST` (nat/POSTROUTING)
- `PORTFWD_FWD` (filter/FORWARD)

Example rules:
- DNAT in `PORTFWD_PRE`
- FORWARD allow in `PORTFWD_FWD`
- MASQUERADE in `PORTFWD_POST`

The tool installs jump rules from the built-in chains to the custom chains.

## Persistence
iptables rules are not persistent by default. Two options:

### Option A: netfilter-persistent
If you use `netfilter-persistent` or `iptables-persistent`, run:

```bash
sudo netfilter-persistent save
```

### Option B: export and restore
Generate a restore file:

```bash
sudo ./portfwd export-iptables > /etc/portfwd/rules.v4
```

Install and enable the systemd unit:

```bash
sudo cp dist/systemd/portfwd-restore.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable portfwd-restore.service
```

## Cleanup Scheduling
Systemd timer:

```bash
sudo cp dist/systemd/portfwd-cleanup.service /etc/systemd/system/
sudo cp dist/systemd/portfwd-cleanup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now portfwd-cleanup.timer
```

Cron fallback:

```bash
sudo cp dist/cron/portfwd /etc/cron.d/portfwd
```

## Data Storage
SQLite DB is stored at:

```
/var/lib/portfwd/portfwd.db
```

Override with `--db` for testing.

## Security Defaults
- CLI defaults to `source 127.0.0.1/32` unless `--public`.
- `--public` requires explicit `--source` or `--allow`.
- Always tags rules with `portfwd:<id>` comments.
- `--allow` adds matching ufw allow rules.

If you rely on `--allow`, ensure ufw default policy denies unsolicited traffic (`ufw default deny incoming`), otherwise allow rules may not have any effect.

## Troubleshooting

Common checks:

```bash
sudo sysctl net.ipv4.ip_forward
sudo iptables -t nat -S | grep PORTFWD
sudo iptables -t filter -S | grep PORTFWD
sudo ./portfwd doctor
```

If `iptables -C` errors out as “Bad rule”, upgrade iptables or use the latest `portfwd` which handles missing rules correctly.

## Limitations
- IPv6 is not supported yet.
- nftables native support is not implemented yet. `iptables` works on nft backend.
