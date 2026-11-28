#!/bin/bash
# APEX OSINT — to'xtatish
cd "$(dirname "$0")"
if systemctl list-unit-files 2>/dev/null | grep -q apex-osint.service; then
    sudo systemctl stop apex-osint.service
    echo "[+] stop (systemd)"
else
    pkill -f "python3 main.py" 2>/dev/null
    echo "[+] stop (nohup)"
fi
