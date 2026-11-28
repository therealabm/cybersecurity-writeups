#!/bin/bash
# APEX OSINT — ishga tushirish (systemd bo'lsa: systemctl, aks holda nohup)
cd "$(dirname "$0")"
if systemctl list-unit-files 2>/dev/null | grep -q apex-osint.service; then
    echo "[*] systemd orqali ishga tushirilyapti..."
    sudo systemctl start apex-osint.service
    sudo systemctl status apex-osint.service --no-pager | head -15
else
    echo "[*] nohup orqali ishga tushirilyapti..."
    pkill -f "python3 main.py" 2>/dev/null
    sleep 1
    nohup python3 main.py >> data/logs/apex.log 2>&1 &
    echo "[+] PID: $!"
    sleep 3
fi
