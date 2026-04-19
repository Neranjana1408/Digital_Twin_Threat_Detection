#!/bin/sh
# resource_collector.sh
# =====================
# Runs INSIDE the IoTGoat OpenWrt guest via SSH.
# No Python3 needed — uses only sh + awk (always available in OpenWrt/busybox).
#
# Usage (called from host):
#   ssh -p 2222 -oHostKeyAlgorithms=+ssh-rsa root@localhost \
#       "sh /tmp/resource_collector.sh 600" > resource.csv
#
# Outputs CSV to stdout, one row per second.
# Virtual energy model: P(mW) = 120 + 0.8*cpu_util + 0.05*disk_kBps + 0.15*net_kBps

DURATION=${1:-600}
NET_IFACE="br-lan"   # main LAN interface inside OpenWrt

# ── Header ────────────────────────────────────────────────────────────────────
printf "epoch_timestamp,iso_timestamp,cpu_util_pct,cpu_user_pct,cpu_sys_pct,"
printf "cpu_idle_pct,cpu_iowait_pct,mem_total_kb,mem_used_kb,mem_free_kb,"
printf "mem_cache_kb,mem_pressure,net_rx_kBps,net_tx_kBps,"
printf "disk_read_kBps,disk_write_kBps,virtual_energy_mW,"
printf "proc_uhttpd_exists,proc_shellback_exists,proc_dropbear_exists,"
printf "active_proc_count\n"

# ── Helper: read a single value from /proc/stat cpu line ─────────────────────
read_cpu_fields() {
    awk 'NR==1{print $2,$3,$4,$5,$6}' /proc/stat
}

# ── Helper: read net rx/tx bytes for an interface ─────────────────────────────
read_net_bytes() {
    # /proc/net/dev columns (after header lines):
    # iface: rx_bytes rx_pkts rx_err ... tx_bytes tx_pkts ...
    awk -F'[: ]+' -v iface="$NET_IFACE" '
        $0 ~ iface {
            # strip leading spaces, re-split cleanly
            gsub(/^[ \t]+/, "")
            split($0, a, /[: \t]+/)
            print a[2], a[10]
        }
    ' /proc/net/dev 2>/dev/null || echo "0 0"
}

# ── Helper: read disk sector counts (all non-partition block devices) ─────────
read_disk_sectors() {
    awk '
        $3 !~ /[0-9]$/ {
            reads  += $6   # sectors_read
            writes += $10  # sectors_written
        }
        END { print reads+0, writes+0 }
    ' /proc/diskstats 2>/dev/null || echo "0 0"
}

# ── Helper: check if a process name is running ────────────────────────────────
proc_exists() {
    grep -r "^Name:.*$1" /proc/*/status 2>/dev/null | head -1 | wc -l
}

# ── Initial snapshots ─────────────────────────────────────────────────────────
prev_cpu=$(read_cpu_fields)
prev_net=$(read_net_bytes)
prev_disk=$(read_disk_sectors)
prev_epoch=$(date +%s)

sleep 1

# ── Collection loop ───────────────────────────────────────────────────────────
i=0
while [ "$i" -lt "$DURATION" ]; do
    curr_cpu=$(read_cpu_fields)
    curr_net=$(read_net_bytes)
    curr_disk=$(read_disk_sectors)
    curr_epoch=$(date +%s)

    # Memory from /proc/meminfo
    mem_data=$(awk '
        /MemTotal/    {total=$2}
        /MemFree/     {free=$2}
        /^Cached:/    {cache=$2}
        /Buffers/     {buf=$2}
        END {
            used = total - free
            pressure = (total>0) ? (used-cache-buf)/total : 0
            if(pressure<0) pressure=0
            printf "%d %d %d %d %.4f", total, used, free, cache, pressure
        }
    ' /proc/meminfo)

    # Process checks (1=running, 0=not)
    uhttpd_up=$(grep -rl "uhttpd" /proc/*/comm 2>/dev/null | wc -l)
    shellback_up=$(grep -rl "shellback" /proc/*/comm 2>/dev/null | wc -l)
    dropbear_up=$(grep -rl "dropbear" /proc/*/comm 2>/dev/null | wc -l)
    proc_count=$(ls /proc | grep -c '^[0-9]' || echo 0)

    # All rate/energy computation in one awk call
    awk \
        -v pc="$prev_cpu" -v cc="$curr_cpu" \
        -v pn="$prev_net"  -v cn="$curr_net" \
        -v pd="$prev_disk" -v cd="$curr_disk" \
        -v pt="$prev_epoch" -v ct="$curr_epoch" \
        -v mem="$mem_data" \
        -v uh="$uhttpd_up" -v sb="$shellback_up" \
        -v db="$dropbear_up" -v nproc="$proc_count" \
    'BEGIN {
        # ── CPU deltas ──────────────────────────────────────────────────
        split(pc, p, " "); split(cc, c, " ")
        du = c[1]-p[1]   # user
        dn = c[2]-p[2]   # nice
        ds = c[3]-p[3]   # system
        di = c[4]-p[4]   # idle
        dw = c[5]-p[5]   # iowait
        total = du+dn+ds+di+dw
        if(total == 0) total = 1

        elapsed = ct - pt
        if(elapsed == 0) elapsed = 1

        cpu_util    = (total - di - dw) / total * 100
        cpu_user    = du / total * 100
        cpu_sys     = ds / total * 100
        cpu_idle    = di / total * 100
        cpu_iowait  = dw / total * 100

        # ── Network rates (kB/s) ────────────────────────────────────────
        split(pn, pna, " "); split(cn, cna, " ")
        rx_kBps = (cna[1]+0 - pna[1]+0) / 1024 / elapsed
        tx_kBps = (cna[2]+0 - pna[2]+0) / 1024 / elapsed
        if(rx_kBps < 0) rx_kBps = 0
        if(tx_kBps < 0) tx_kBps = 0

        # ── Disk rates (kB/s, 1 sector = 512 bytes) ─────────────────────
        split(pd, pda, " "); split(cd, cda, " ")
        disk_r_kBps = (cda[1]+0 - pda[1]+0) * 512 / 1024 / elapsed
        disk_w_kBps = (cda[2]+0 - pda[2]+0) * 512 / 1024 / elapsed
        if(disk_r_kBps < 0) disk_r_kBps = 0
        if(disk_w_kBps < 0) disk_w_kBps = 0

        # ── Virtual energy model (IoT router class) ──────────────────────
        # P(mW) = P_base + α·CPU + β·Disk_IO + γ·Net_IO
        # Coefficients: α=0.8, β=0.05, γ=0.15
        io_kBps  = disk_r_kBps + disk_w_kBps
        net_kBps = rx_kBps + tx_kBps
        energy_mW = 120.0 + 0.8*cpu_util + 0.05*io_kBps + 0.15*net_kBps

        # ── Memory ───────────────────────────────────────────────────────
        split(mem, m, " ")
        mem_total = m[1]+0; mem_used = m[2]+0
        mem_free  = m[3]+0; mem_cache = m[4]+0
        mem_pres  = m[5]+0

        # ── ISO timestamp (epoch only, host adds ISO if needed) ──────────
        printf "%d,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%d,%d,%d,%d,%.4f,%.3f,%.3f,%.3f,%.3f,%.3f,%d,%d,%d,%d\n",
            ct, ct,
            cpu_util, cpu_user, cpu_sys, cpu_idle, cpu_iowait,
            mem_total, mem_used, mem_free, mem_cache, mem_pres,
            rx_kBps, tx_kBps, disk_r_kBps, disk_w_kBps,
            energy_mW,
            (uh>0?1:0), (sb>0?1:0), (db>0?1:0), nproc
    }' /dev/null

    prev_cpu="$curr_cpu"
    prev_net="$curr_net"
    prev_disk="$curr_disk"
    prev_epoch="$curr_epoch"

    i=$((i+1))
    sleep 1
done
