#!/bin/bash
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
B=https://raw.githubusercontent.com/wigfalltyrone-gif/les-archive-worker/main
T=$(mktemp -d)
curl -fsSL "$B/folio_worker.py" -o "$T/folio_worker.py"
python3 -m py_compile "$T/folio_worker.py"
install -m 0644 "$T/folio_worker.py" /opt/les/current/folio_worker.py
chown --reference=/opt/les/current/worker.py /opt/les/current/folio_worker.py
sed -e 's#^Description=.*#Description=Les Folio file worker#' \
    -e 's#/opt/les/current/worker.py#/opt/les/current/folio_worker.py#' \
    /etc/systemd/system/les-worker.service > /etc/systemd/system/les-folio-worker.service
grep -q 'folio_worker.py' /etc/systemd/system/les-folio-worker.service
if [ -d /etc/systemd/system/les-worker.service.d ]; then
  mkdir -p /etc/systemd/system/les-folio-worker.service.d
  cp /etc/systemd/system/les-worker.service.d/*.conf /etc/systemd/system/les-folio-worker.service.d/
fi
systemctl daemon-reload
systemctl enable --now les-folio-worker
sleep 3
systemctl --no-pager status les-folio-worker | head -n 12
echo "les-worker untouched:"; systemctl is-active les-worker
command -v clamdscan >/dev/null || command -v clamscan >/dev/null || echo "WARNING: ClamAV not found - Folio files will be held as unscannable"
