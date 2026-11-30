#!/bin/bash
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
B=https://raw.githubusercontent.com/wigfalltyrone-gif/les-archive-worker/main
T=$(mktemp -d)
curl -fsSL "$B/archive_worker.py" -o "$T/archive_worker.py"
python3 -m py_compile "$T/archive_worker.py"
install -m 0644 "$T/archive_worker.py" /opt/les/current/archive_worker.py
chown --reference=/opt/les/current/worker.py /opt/les/current/archive_worker.py
sed -e 's#^Description=.*#Description=Les team archive worker#' \
    -e 's#/opt/les/current/worker.py#/opt/les/current/archive_worker.py#' \
    /etc/systemd/system/les-worker.service > /etc/systemd/system/les-archive-worker.service
grep -q 'archive_worker.py' /etc/systemd/system/les-archive-worker.service
if [ -d /etc/systemd/system/les-worker.service.d ]; then
  mkdir -p /etc/systemd/system/les-archive-worker.service.d
  cp /etc/systemd/system/les-worker.service.d/*.conf /etc/systemd/system/les-archive-worker.service.d/
fi
systemctl daemon-reload
systemctl enable --now les-archive-worker
sleep 3
systemctl --no-pager status les-archive-worker | head -n 12
echo "les-worker untouched:"; systemctl is-active les-worker
