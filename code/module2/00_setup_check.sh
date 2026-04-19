#!/bin/bash
# =============================================================================
# 00_setup_check.sh
# Run this ONCE before any collection.
# It discovers your environment and writes config.env which all other
# scripts read automatically.
# =============================================================================
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}  [✓]${NC} $1"; }
warn() { echo -e "${YELLOW}  [!]${NC} $1"; }
fail() { echo -e "${RED}  [✗]${NC} $1"; }

echo "=============================================="
echo "  IoTGoat Module 2 — Environment Setup Check"
echo "=============================================="

ERRORS=0

# ── 1. Docker ──────────────────────────────────────────────────────────────
echo -e "\n[1] Docker"
if ! command -v docker &>/dev/null; then
    fail "docker not found"; ERRORS=$((ERRORS+1))
else
    ok "docker found: $(docker --version | cut -d' ' -f3)"
fi

# ── 2. IoTGoat container ───────────────────────────────────────────────────
echo -e "\n[2] IoTGoat container"
CONTAINER_NAME=""
for name in iotgoat iotgoat-1 iot_goat; do
    if docker ps --format '{{.Names}}' | grep -q "^${name}$"; then
        CONTAINER_NAME=$name; break
    fi
done

# also try partial match
if [ -z "$CONTAINER_NAME" ]; then
    CONTAINER_NAME=$(docker ps --format '{{.Names}}' | grep -i goat | head -1 || true)
fi

if [ -z "$CONTAINER_NAME" ]; then
    fail "IoTGoat container not running. Start it with:"
    echo "      docker run -d --name iotgoat -p 8080:80 -p 2222:22 dominicbreuker/iotgoat:latest"
    ERRORS=$((ERRORS+1))
else
    ok "Container found: $CONTAINER_NAME"

    # Get container PID (init PID as seen from host)
    CONTAINER_PID=$(docker inspect --format '{{.State.Pid}}' "$CONTAINER_NAME")
    ok "Container host PID: $CONTAINER_PID"

    # Get container IP
    CONTAINER_IP=$(docker inspect --format '{{.NetworkSettings.IPAddress}}' "$CONTAINER_NAME")
    ok "Container IP: $CONTAINER_IP"

    # Get container's process list
    echo "    Processes inside container:"
    docker exec "$CONTAINER_NAME" ps -w 2>/dev/null | grep -v "PID" | \
        awk '{print "      PID="$1, $4}' | head -20 || \
        warn "Could not list processes (container may not have ps)"
fi

# ── 3. Required host tools ─────────────────────────────────────────────────
echo -e "\n[3] Required tools on host"
TOOLS=(strace nsenter tcpdump tshark python3)
for tool in "${TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        ok "$tool"
    else
        fail "$tool not found"
        case $tool in
            strace)   echo "      sudo apt install strace" ;;
            nsenter)  echo "      sudo apt install util-linux" ;;
            tcpdump)  echo "      sudo apt install tcpdump" ;;
            tshark)   echo "      sudo apt install tshark" ;;
            python3)  echo "      sudo apt install python3" ;;
        esac
        ERRORS=$((ERRORS+1))
    fi
done

# ── 4. Python packages ─────────────────────────────────────────────────────
echo -e "\n[4] Python packages"
python3 -c "import pandas, numpy" 2>/dev/null && \
    ok "pandas, numpy available" || \
    warn "Missing Python packages — run: pip install pandas numpy scipy scikit-learn"

# ── 5. Network interface for Docker ───────────────────────────────────────
echo -e "\n[5] Docker network interface"
DOCKER_IFACE=""

# Try docker0 first (default bridge)
if ip link show docker0 &>/dev/null; then
    DOCKER_IFACE="docker0"
    ok "Default bridge: docker0"
else
    # Try to find veth peer of container
    if [ -n "${CONTAINER_PID:-}" ]; then
        NSIF=$(nsenter -t "$CONTAINER_PID" -n ip link show 2>/dev/null | \
               awk -F'[@:]' '/eth/{print $2}' | tr -d ' ' | head -1 || true)
        if [ -n "$NSIF" ]; then
            # Find veth peer on host
            VETH=$(ip link | grep -B1 "if${NSIF}:" 2>/dev/null | \
                   awk -F'[@:]' 'NR==1{print $2}' | tr -d ' ' || true)
            if [ -n "$VETH" ]; then
                DOCKER_IFACE="$VETH"
                ok "veth interface: $VETH"
            fi
        fi
    fi
fi

if [ -z "$DOCKER_IFACE" ]; then
    DOCKER_IFACE="any"
    warn "Could not find specific Docker interface, will use 'any' with IP filter"
fi

# ── 6. SSH/Telnet into IoTGoat ─────────────────────────────────────────────
echo -e "\n[6] SSH access to IoTGoat (needed for resource collector)"
SSH_PORT=2222
SSH_USER=root
# Common IoTGoat credentials
for pass in "" "admin" "password" "iotgoat" "7ujMko0vizxv"; do
    if sshpass -p "$pass" ssh -o ConnectTimeout=3 -o StrictHostKeyChecking=no \
        -p "$SSH_PORT" "${SSH_USER}@localhost" "echo ok" &>/dev/null 2>&1; then
        SSH_PASS="$pass"
        ok "SSH works — user: $SSH_USER, pass: '${pass}'"
        break
    fi
done

if [ -z "${SSH_PASS+x}" ]; then
    warn "Could not auto-detect SSH password"
    warn "Try: ssh -p 2222 root@localhost  (password is usually empty or 'iotgoat')"
    warn "If Telnet only: telnet localhost 2323"
    SSH_PASS=""
fi

# ── 7. Check IoTGoat web interface ─────────────────────────────────────────
echo -e "\n[7] IoTGoat web interface"
if curl -s --max-time 3 "http://localhost:8080" -o /dev/null; then
    ok "Web interface reachable: http://localhost:8080"
else
    warn "Web interface not responding on port 8080"
fi

# ── 8. Write config ────────────────────────────────────────────────────────
echo -e "\n[8] Writing config"
cat > config.env << EOF
# Auto-generated by 00_setup_check.sh
CONTAINER_NAME="${CONTAINER_NAME:-iotgoat}"
CONTAINER_PID="${CONTAINER_PID:-}"
CONTAINER_IP="172.18.0.2"
DOCKER_IFACE="br-631bcef3e74c"
SSH_PORT="${SSH_PORT:-2222}"
SSH_USER="${SSH_USER:-root}"
SSH_PASS="Ninju1408@"
COLLECTION_DIR="./sessions"
WINDOW_SECONDS=10
EOF

ok "config.env written"

# ── Summary ────────────────────────────────────────────────────────────────
echo ""
echo "=============================================="
if [ "$ERRORS" -eq 0 ]; then
    echo -e "${GREEN}  All checks passed. Ready to collect.${NC}"
    echo "  Next: bash 01_master_collector.sh normal"
else
    echo -e "${RED}  $ERRORS error(s) found. Fix them before collecting.${NC}"
fi
echo "=============================================="
