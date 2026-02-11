#!/usr/bin/env bash
set -euo pipefail

HOST="hostsclick"
REMOTE_DIR="/root/portforwarder"
INSTALL_BIN=1
ENABLE_TIMER=0
ENABLE_RESTORE=0

usage() {
  cat <<'USAGE'
Usage: scripts/deploy.sh [options]

Options:
  --host HOST           SSH host (default: hostsclick)
  --dir DIR             Remote dir (default: /root/portforwarder)
  --no-install          Do not install binary to /usr/local/bin
  --enable-timer        Install and enable cleanup systemd timer
  --enable-restore      Install and enable restore systemd unit
  -h, --help            Show help

Examples:
  scripts/deploy.sh
  scripts/deploy.sh --host hostsclick --enable-timer
  scripts/deploy.sh --enable-timer --enable-restore
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)
      HOST="$2"
      shift 2
      ;;
    --dir)
      REMOTE_DIR="$2"
      shift 2
      ;;
    --no-install)
      INSTALL_BIN=0
      shift
      ;;
    --enable-timer)
      ENABLE_TIMER=1
      shift
      ;;
    --enable-restore)
      ENABLE_RESTORE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 2
      ;;
  esac
done

ssh "$HOST" "mkdir -p $REMOTE_DIR"

rsync -a --delete \
  --exclude .git \
  --exclude .idea \
  --exclude .vscode \
  --exclude "*.db" \
  --exclude "portfwd" \
  --rsync-path="sudo rsync" \
  ./ "$HOST:$REMOTE_DIR/"

ssh "$HOST" "cd $REMOTE_DIR && go mod tidy && go build -o portfwd ./cmd/portfwd"

if [[ $INSTALL_BIN -eq 1 ]]; then
  ssh "$HOST" "install -m 0755 $REMOTE_DIR/portfwd /usr/local/bin/portfwd"
fi

if [[ $ENABLE_TIMER -eq 1 ]]; then
  ssh "$HOST" "cp $REMOTE_DIR/dist/systemd/portfwd-cleanup.service /etc/systemd/system/ && cp $REMOTE_DIR/dist/systemd/portfwd-cleanup.timer /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now portfwd-cleanup.timer"
fi

if [[ $ENABLE_RESTORE -eq 1 ]]; then
  ssh "$HOST" "cp $REMOTE_DIR/dist/systemd/portfwd-restore.service /etc/systemd/system/ && systemctl daemon-reload && systemctl enable portfwd-restore.service"
fi

echo "Deploy complete."
