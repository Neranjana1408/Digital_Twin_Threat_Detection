#!/bin/bash
# =============================================================================
# 01_master_collector.sh — complete rewrite, no SSH variable expansion issues
# =============================================================================
set -euo pipefail
source config.env

SCENARIO="${1:-normal}"
DURATION="${2:-300}"

VALID=("normal" "attack_scan" "attack_cmdi" "attack_bruteforce" "highload")
if [[ ! " ${VALID[*]} " =~ " ${SCENARIO} " ]]; then
    echo "Unknown scenario: $SCENARIO"; exit 1
fi

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
SESSION_DIR="${COLLECTION_DIR}/${SCENARIO}_${TIMESTAMP}"
mkdir -p "$SESSION_DIR"
mkdir -p "${COLLECTION_DIR}"

SYSCALL_LOG="${SESSION_DIR}/syscall.log"
PCAP_FILE="${SESSION_DIR}/network.pcap"
NET_CSV="${SESSION_DIR}/network.csv"
RESOURCE_CSV="${SESSION_DIR}/resource.csv"
META_JSON="${SESSION_DIR}/meta.json"

# ── Write helper scripts so we never pass complex commands over SSH ───────────
# This avoids ALL variable expansion and quoting issues
# We write the exact commands to files, copy them in, and run them directly

# Script 1: start_strace.sh — discovers PIDs and starts strace
cat > /tmp/start_strace.sh << 'STRACE_EOF'
#!/bin/sh
# Kill any existing strace
killall strace 2>/dev/null; sleep 1
# Build PID list
PIDS=""
for name in uhttpd shellback dropbear telnetd dnsmasq; do
    pid=$(pidof $name 2>/dev/null | awk '{print $1}')
    [ -n "$pid" ] && PIDS="$PIDS -p $pid"
done
echo "Tracing PIDs: $PIDS"
if [ -z "$PIDS" ]; then
    echo "ERROR: no PIDs found"
    exit 1
fi
SC_FILTER="read,write,open,openat,close,socket,connect,accept,bind,listen,recvfrom,sendto,recv,send,shutdown,execve,fork,clone,mmap,mprotect,munmap,stat,fstat,access,ioctl,poll,select,kill,pipe,dup,dup2,unlink,rename"
# Use setsid to detach from SSH session
setsid strace -tt -f \
    -e trace=$SC_FILTER \
    $PIDS \
    -o /tmp/syscall.log \
    -q 2>/tmp/strace_err.log &
echo "strace PID: $!"
sleep 1
# Confirm it started
if [ -f /tmp/syscall.log ]; then
    echo "syscall.log created OK"
else
    echo "ERROR: syscall.log not created"
fi
STRACE_EOF

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Scenario : $SCENARIO  |  Duration: ${DURATION}s"
echo "  Output   : $SESSION_DIR"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# ── Pre-flight SSH check ──────────────────────────────────────────────────────
echo "[*] Checking SSH..."
RESULT=$(sshpass -p "$SSH_PASS" ssh \
    -p "$SSH_PORT" \
    -oHostKeyAlgorithms=+ssh-rsa \
    -oStrictHostKeyChecking=no \
    root@localhost \
    "echo ok" 2>&1)
if [ "$RESULT" != "ok" ]; then
    echo "ERROR: SSH failed: $RESULT"; exit 1
fi
echo "    SSH OK"

# ── Upload scripts ────────────────────────────────────────────────────────────
echo "[*] Uploading scripts to guest..."
sshpass -p "$SSH_PASS" scp \
    -P "$SSH_PORT" \
    -oHostKeyAlgorithms=+ssh-rsa \
    -oStrictHostKeyChecking=no \
    /tmp/start_strace.sh \
    root@localhost:/tmp/start_strace.sh

sshpass -p "$SSH_PASS" scp \
    -P "$SSH_PORT" \
    -oHostKeyAlgorithms=+ssh-rsa \
    -oStrictHostKeyChecking=no \
    resource_collector.sh \
    root@localhost:/tmp/resource_collector.sh

sshpass -p "$SSH_PASS" ssh \
    -p "$SSH_PORT" \
    -oHostKeyAlgorithms=+ssh-rsa \
    -oStrictHostKeyChecking=no \
    root@localhost \
    "chmod +x /tmp/start_strace.sh /tmp/resource_collector.sh"
echo "    Uploaded"

# ── Write meta.json ───────────────────────────────────────────────────────────
START_EPOCH=$(python3 -c "import time; print(round(time.time(),3))")
python3 -c "
import json
print(json.dumps({
    'scenario':     '${SCENARIO}',
    'start_epoch':  ${START_EPOCH},
    'start_iso':    '$(date -u +%Y-%m-%dT%H:%M:%SZ)',
    'duration_sec': ${DURATION},
    'container_ip': '${CONTAINER_IP}',
    'docker_iface': '${DOCKER_IFACE}'
}, indent=2))
" > "$META_JSON"

# =============================================================================
# START ALL THREE COLLECTORS
# =============================================================================
echo ""
echo "[*] Starting collectors..."

# ── 1. Start strace via script file (no quoting issues) ───────────────────────
STRACE_RESULT=$(sshpass -p "$SSH_PASS" ssh \
    -p "$SSH_PORT" \
    -oHostKeyAlgorithms=+ssh-rsa \
    -oStrictHostKeyChecking=no \
    root@localhost \
    "sh /tmp/start_strace.sh" 2>&1)
echo "  Strace start result: $STRACE_RESULT"

# Stream syscall log to host
sshpass -p "$SSH_PASS" ssh \
    -p "$SSH_PORT" \
    -oHostKeyAlgorithms=+ssh-rsa \
    -oStrictHostKeyChecking=no \
    root@localhost \
    "tail -f /tmp/syscall.log 2>/dev/null" \
    > "$SYSCALL_LOG" &
TAIL_PID=$!
echo "  [1/3] strace running → syscall.log"

# ── 2. tcpdump on Docker bridge ───────────────────────────────────────────────
sudo tcpdump \
    -i "$DOCKER_IFACE" \
    host "$CONTAINER_IP" \
    -s 0 \
    -w "$PCAP_FILE" \
    2>/dev/null &
TCPDUMP_PID=$!
sleep 1
# Verify tcpdump started
if kill -0 $TCPDUMP_PID 2>/dev/null; then
    echo "  [2/3] tcpdump running PID=$TCPDUMP_PID → network.pcap"
else
    echo "  [2/3] WARNING: tcpdump failed to start"
fi

# ── 3. Resource collector inside guest ───────────────────────────────────────
sshpass -p "$SSH_PASS" ssh \
    -p "$SSH_PORT" \
    -oHostKeyAlgorithms=+ssh-rsa \
    -oStrictHostKeyChecking=no \
    root@localhost \
    "sh /tmp/resource_collector.sh ${DURATION}" \
    > "$RESOURCE_CSV" &
RESOURCE_PID=$!
echo "  [3/3] resource collector → resource.csv"

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
case "$SCENARIO" in
    normal)    echo "  Do nothing — let IoTGoat idle" ;;
    attack_*)  echo "  NEW terminal: bash 02_inject_scenarios.sh $SCENARIO" ;;
    highload)  echo "  NEW terminal: bash 02_inject_scenarios.sh highload" ;;
esac
echo "  Running ${DURATION}s — Ctrl+C to stop early"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# ── Progress ──────────────────────────────────────────────────────────────────
for ((i=1; i<=DURATION; i++)); do
    sleep 1
    if (( i % 15 == 0 || i == DURATION )); then
        SC=$(wc -l < "$SYSCALL_LOG" 2>/dev/null || echo 0)
        RS=$(wc -l < "$RESOURCE_CSV" 2>/dev/null || echo 0)
        # Check pcap size
        PC=$(stat -c%s "$PCAP_FILE" 2>/dev/null || echo 0)
        printf "\r  [%3d%%] %d/%ds  syscalls:%-6d resource:%-4d pcap:%-6d bytes" \
            "$((i*100/DURATION))" "$i" "$DURATION" "$SC" "$RS" "$PC"
    fi
done
echo ""

# ── Stop ──────────────────────────────────────────────────────────────────────
echo ""
echo "[*] Stopping..."
timeout 5 sshpass -p "$SSH_PASS" ssh \
    -p "$SSH_PORT" \
    -oHostKeyAlgorithms=+ssh-rsa \
    -oStrictHostKeyChecking=no \
    root@localhost \
    "killall strace 2>/dev/null; true" 2>/dev/null || true

kill "$TAIL_PID" 2>/dev/null || true
sudo kill -INT "$TCPDUMP_PID" 2>/dev/null || true
timeout 15 bash -c "wait $RESOURCE_PID" 2>/dev/null || true
sleep 2

# Pull complete log
echo "[*] Pulling syscall log..."
timeout 30 sshpass -p "$SSH_PASS" scp \
    -P "$SSH_PORT" \
    -oHostKeyAlgorithms=+ssh-rsa \
    -oStrictHostKeyChecking=no \
    root@localhost:/tmp/syscall.log \
    "${SESSION_DIR}/syscall_full.log" 2>/dev/null || true

FULL=$(wc -c < "${SESSION_DIR}/syscall_full.log" 2>/dev/null || echo 0)
STREAMED=$(wc -c < "$SYSCALL_LOG" 2>/dev/null || echo 0)
if (( FULL > STREAMED )); then
    cp "${SESSION_DIR}/syscall_full.log" "$SYSCALL_LOG"
    echo "    Used full log (${FULL} bytes)"
else
    echo "    Used streamed log (${STREAMED} bytes)"
fi

# Convert pcap
echo "[*] Converting pcap → CSV..."
sudo chmod 644 "$PCAP_FILE" 2>/dev/null || true
tshark -r "$PCAP_FILE" \
    -T fields \
    -e frame.time_epoch \
    -e ip.src -e ip.dst -e ip.proto \
    -e tcp.srcport -e tcp.dstport \
    -e udp.srcport -e udp.dstport \
    -e frame.len \
    -e tcp.flags.syn -e tcp.flags.rst -e tcp.flags.fin \
    -e icmp.type \
    -E header=y -E separator=, -E quote=d \
    > "$NET_CSV" 2>/dev/null

SC_L=$(wc -l < "$SYSCALL_LOG"  2>/dev/null || echo 0)
NK_L=$(wc -l < "$NET_CSV"      2>/dev/null || echo 0)
RS_L=$(wc -l < "$RESOURCE_CSV" 2>/dev/null || echo 0)
PC_S=$(stat -c%s "$PCAP_FILE"  2>/dev/null || echo 0)

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  syscall.log  : $SC_L lines"
echo "  network.csv  : $NK_L packets"
echo "  network.pcap : $PC_S bytes"
echo "  resource.csv : $RS_L samples"
echo ""
(( SC_L  < 50 )) && echo "  !! Low syscalls"
(( NK_L  < 5  )) && echo "  !! Low network packets"
(( PC_S  < 100)) && echo "  !! Pcap too small — tcpdump may have failed"
(( RS_L  < 10 )) && echo "  !! Low resource samples"
(( SC_L >= 50 && NK_L >= 5 && RS_L >= 10 )) && echo "  All three sources OK"
echo "  Session: $SESSION_DIR"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
