#!/bin/bash
# APEX OSINT — holat
echo "=== Jarayon ==="
ps aux | grep -E "apex-osint/main.py" | grep -v grep || echo "Bot ishlamayapti"
echo "=== Log (oxirgi 20 qator) ==="
tail -20 "$(dirname "$0")/data/logs/apex.log" 2>/dev/null || echo "Log yo'q"
