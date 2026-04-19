"""
Module 3: Contextual Behavior Fingerprint (CBF) Generator  v3
=============================================================
New in v3 (feature enrichment):
  1. Port concentration (Gini + entropy) — separates bruteforce vs scan
  2. Temporal delta features (first-half vs second-half of window) — captures trends
  3. Cross-block interaction features (energy/packet, cpu/syscall etc.)
  4. Smaller window (50) + finer step (25) — ~4x more training samples
  5. Syscall n-gram diversity + dominance features
"""

import re, pickle, warnings, math
from collections import Counter
import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer

warnings.filterwarnings("ignore")

# ── CONFIG ─────────────────────────────────────────────────────────────────────
DATA_ROOT   = "./module2/sessions"
OUTPUT_DIR  = "./module3/cbf_output"
TFIDF_DIM   = 167
WINDOW_SIZE = 50    # reduced from 100 → finer resolution + more windows
WINDOW_STEP = 25    # reduced from 50

LABEL_MAP = {
    "normal":            0,
    "attack_scan":       1,
    "attack_cmdi":       2,
    "attack_bruteforce": 3,
    "highload":          4,
}

RESOURCE_COLS = [
    "cpu_util_pct", "cpu_user_pct", "cpu_sys_pct",
    "cpu_iowait_pct", "cpu_idle_pct",
    "mem_used_kb", "mem_free_kb", "mem_cache_kb", "mem_pressure",
    "virtual_energy_mw",       # all lowercase to match after df.lower()
    "disk_read_kbps", "disk_write_kbps",
    "net_rx_kbps", "net_tx_kbps",
    "active_proc_count",
    "proc_shellback_exists", "proc_uhttpd_exists", "proc_dropbear_exists",
]

KEY_SYSCALLS = [
    "execve", "fork", "clone",
    "connect", "bind", "listen", "accept",
    "read", "write", "open", "close",
    "kill", "ptrace", "socket", "sendto", "recvfrom",
]

NETWORK_BASE_FEATS = [
    "net_total_bytes", "net_packet_count", "net_mean_frame_len",
    "net_std_frame_len", "net_syn_ratio", "net_rst_ratio", "net_fin_ratio",
    "net_icmp_ratio", "net_tcp_ratio", "net_udp_ratio",
    "net_unique_src_ips", "net_unique_dst_ips", "net_unique_dst_ports",
    "net_bytes_per_packet",
    "net_dst_port_entropy",
    "net_dst_port_gini",
    "net_syn_per_unique_dst",
    "net_rst_syn_ratio",
    # Bruteforce vs Highload separators — port-specific traffic
    "net_ssh_ratio",        # traffic to port 22  — bruteforce signature
    "net_http_ratio",       # traffic to port 80/443
    "net_telnet_ratio",     # traffic to port 23  — IoT bruteforce target
    "net_low_port_ratio",   # traffic to ports <1024 (service ports)
    "net_conns_per_src_ip", # packets / unique src IPs — high = bruteforce
]


# ── HELPERS ────────────────────────────────────────────────────────────────────

def get_label(name):
    for prefix, lbl in LABEL_MAP.items():
        if name.startswith(prefix): return lbl
    return None


def safe_scale(arr):
    out = np.zeros_like(arr, dtype=float)
    for i in range(arr.shape[1]):
        lo, hi = arr[:, i].min(), arr[:, i].max()
        if hi > lo:
            out[:, i] = (arr[:, i] - lo) / (hi - lo)
    return out


def gini_coefficient(values):
    """Gini coefficient of a distribution. 0=uniform, 1=fully concentrated."""
    vals = np.array(sorted(values), dtype=float)
    if vals.sum() == 0: return 0.0
    n = len(vals)
    cumvals = np.cumsum(vals)
    return float((2 * np.sum((np.arange(1, n+1)) * vals) /
                  (n * cumvals[-1])) - (n+1)/n)


def shannon_entropy(values):
    """Shannon entropy of a distribution."""
    counts = np.array(list(Counter(values).values()), dtype=float)
    probs = counts / counts.sum()
    return float(-np.sum(probs * np.log2(probs + 1e-10)))


# ── PARSERS ────────────────────────────────────────────────────────────────────

def parse_syscall_log(path):
    RE = re.compile(
        r'^\d+\s+\d{1,2}:\d{2}:\d{2}\.\d+\s+'
        r'([a-z_][a-z0-9_]{1,40})\s*[(<]'
    )
    out = []
    try:
        with open(path, "r", errors="replace") as f:
            for line in f:
                m = RE.match(line.strip())
                if m: out.append(m.group(1))
    except FileNotFoundError:
        print(f"    [WARN] Not found: {path}")
    return out


def parse_resource_csv(path):
    try:
        df = pd.read_csv(path)
        df.columns = [c.strip().lower() for c in df.columns]
        result = {}
        for col in RESOURCE_COLS:
            result[col] = pd.to_numeric(df.get(col, pd.Series([0]*len(df))),
                                        errors="coerce").fillna(0).values
        return pd.DataFrame(result)
    except Exception as e:
        print(f"    [ERROR] resource.csv: {e}")
        return pd.DataFrame({c: [] for c in RESOURCE_COLS})


def parse_network_csv(path):
    try:
        df = pd.read_csv(path, low_memory=False)
        df.columns = [c.strip().lower() for c in df.columns]
        return df
    except Exception as e:
        print(f"    [ERROR] network.csv: {e}")
        return pd.DataFrame()


# ── NETWORK WINDOW AGGREGATION ─────────────────────────────────────────────────

def aggregate_network_window(sl):
    n = len(sl)
    if n == 0:
        return {f: 0.0 for f in NETWORK_BASE_FEATS}

    def col(name, default=0):
        return pd.to_numeric(sl.get(name, pd.Series([default]*n)),
                             errors="coerce").fillna(default)

    frame_len = col("frame_len")
    proto     = col("ip_proto")
    syn = col("tcp_flag_syn"); rst = col("tcp_flag_rst"); fin = col("tcp_flag_fin")
    icmp = (proto==1).astype(int)
    tcp  = (proto==6).astype(int)
    udp  = (proto==17).astype(int)

    tcp_dst = pd.to_numeric(sl.get("tcp_dstport", pd.Series([np.nan]*n)), errors="coerce")
    udp_dst = pd.to_numeric(sl.get("udp_dstport", pd.Series([np.nan]*n)), errors="coerce")
    all_dst_ports = pd.concat([tcp_dst, udp_dst]).dropna().astype(int).values

    total_bytes = float(frame_len.sum())
    pkt_count   = float(n)
    n_unique_dst = float(sl.get("ip_dst", pd.Series()).nunique())

    # Port entropy & Gini — key for scan vs bruteforce
    dst_port_entropy = shannon_entropy(all_dst_ports) if len(all_dst_ports) > 0 else 0.0
    port_counts = list(Counter(all_dst_ports).values()) if len(all_dst_ports) > 0 else [0]
    dst_port_gini = gini_coefficient(port_counts)

    syn_count = float(syn.sum())
    rst_count = float(rst.sum())

    return {
        "net_total_bytes":      total_bytes,
        "net_packet_count":     pkt_count,
        "net_mean_frame_len":   float(frame_len.mean()),
        "net_std_frame_len":    float(frame_len.std()) if n > 1 else 0.0,
        "net_syn_ratio":        float(syn.mean()),
        "net_rst_ratio":        float(rst.mean()),
        "net_fin_ratio":        float(fin.mean()),
        "net_icmp_ratio":       float(icmp.mean()),
        "net_tcp_ratio":        float(tcp.mean()),
        "net_udp_ratio":        float(udp.mean()),
        "net_unique_src_ips":   float(sl.get("ip_src", pd.Series()).nunique()),
        "net_unique_dst_ips":   n_unique_dst,
        "net_unique_dst_ports": float(len(set(all_dst_ports))),
        "net_bytes_per_packet": total_bytes / pkt_count if pkt_count > 0 else 0.0,
        # NEW
        "net_dst_port_entropy": dst_port_entropy,
        "net_dst_port_gini":    dst_port_gini,
        "net_syn_per_unique_dst": syn_count / max(n_unique_dst, 1),
        "net_rst_syn_ratio":    rst_count / max(syn_count, 1),
        # Bruteforce vs Highload: port-specific traffic patterns
        "net_ssh_ratio":        float((tcp_dst.dropna().astype(int) == 22).sum() / max(len(tcp_dst.dropna()), 1)),
        "net_http_ratio":       float(((tcp_dst.dropna().astype(int) == 80) | (tcp_dst.dropna().astype(int) == 443)).sum() / max(len(tcp_dst.dropna()), 1)),
        "net_telnet_ratio":     float((tcp_dst.dropna().astype(int) == 23).sum() / max(len(tcp_dst.dropna()), 1)),
        "net_low_port_ratio":   float((tcp_dst.dropna().astype(int) < 1024).sum() / max(len(tcp_dst.dropna()), 1)),
        "net_conns_per_src_ip": float(n / max(sl.get("ip_src", pd.Series()).nunique(), 1)),
    }


# ── SYSCALL FEATURES PER WINDOW ───────────────────────────────────────────────

def syscall_features(calls):
    n = max(len(calls), 1)
    counts  = Counter(calls)
    probs   = [c/n for c in counts.values()]
    entropy = -sum(p * math.log2(p) for p in probs if p > 0)

    # Top-1 dominance: how much does the most frequent syscall dominate?
    top1_dominance = max(counts.values()) / n if counts else 0.0

    ratios = {f"sc_ratio_{sc}": calls.count(sc)/n for sc in KEY_SYSCALLS}

    bigrams    = [f"{a}_{b}" for a, b in zip(calls, calls[1:])]
    bigram_str = " ".join(bigrams) if bigrams else " ".join(calls)

    return {
        "bigram_str":        bigram_str,
        "sc_entropy":        entropy,
        "sc_unique_count":   float(len(counts)),
        "sc_top1_dominance": top1_dominance,   # NEW
        **ratios,
    }


# ── SLIDING WINDOW ─────────────────────────────────────────────────────────────

def sliding_windows(syscalls, resource_df, network_df):
    records = []
    n_sys = len(syscalls)
    n_res = len(resource_df)
    n_net = len(network_df)

    for start in range(0, n_sys - WINDOW_SIZE + 1, WINDOW_STEP):
        end = start + WINDOW_SIZE
        calls = syscalls[start:end]
        record = syscall_features(calls)

        # ── Resource slice ──
        r0 = int(start/n_sys*n_res); r1 = max(r0+1, int(end/n_sys*n_res))
        res_sl = resource_df.iloc[r0:r1] if n_res > 0 else pd.DataFrame(columns=RESOURCE_COLS)
        if res_sl.empty:
            res_sl = pd.DataFrame([[0]*len(RESOURCE_COLS)], columns=RESOURCE_COLS)

        for c in RESOURCE_COLS:
            v = res_sl[c].values.astype(float)
            record[f"res_{c}_mean"] = float(np.mean(v))
            record[f"res_{c}_std"]  = float(np.std(v))
            record[f"res_{c}_max"]  = float(np.max(v))

        # NEW: temporal delta — first half vs second half of resource window
        half = max(len(res_sl)//2, 1)
        for c in ["cpu_util_pct", "virtual_energy_mw", "net_rx_kbps",
                  "mem_used_kb", "disk_write_kbps"]:
            if c in res_sl.columns:
                first  = res_sl[c].iloc[:half].mean()
                second = res_sl[c].iloc[half:].mean()
                record[f"delta_{c}"] = float(second - first)  # +ve = rising, -ve = falling
            else:
                record[f"delta_{c}"] = 0.0

        # ── Network slice ──
        n0 = int(start/n_sys*n_net); n1 = max(n0+1, int(end/n_sys*n_net))
        net_sl = network_df.iloc[n0:n1] if n_net > 0 else pd.DataFrame()
        record.update(aggregate_network_window(net_sl))

        # ── NEW: cross-block interaction features ──
        energy = record.get("res_virtual_energy_mw_mean", 0.0)
        cpu    = record.get("res_cpu_util_pct_mean", 1.0) or 1.0
        pkts   = record.get("net_packet_count", 1.0) or 1.0
        bytes_ = record.get("net_total_bytes", 0.0)

        record["cross_energy_per_packet"]  = energy / pkts
        record["cross_energy_per_cpu"]     = energy / cpu
        record["cross_bytes_per_cpu"]      = bytes_ / cpu
        record["cross_cpu_iowait_ratio"]   = (
            record.get("res_cpu_iowait_pct_mean", 0.0) /
            max(record.get("res_cpu_util_pct_mean", 1.0), 1.0)
        )

        records.append(record)
    return records


# ── LOAD ───────────────────────────────────────────────────────────────────────

def load_all_scenarios():
    all_records, all_labels = [], []
    root = Path(DATA_ROOT)
    if not root.exists():
        print(f"  [ERROR] Not found: {root.resolve()}"); return [], []

    for sdir in sorted(d for d in root.iterdir() if d.is_dir()):
        label = get_label(sdir.name)
        if label is None:
            print(f"  [SKIP] {sdir.name}"); continue

        print(f"\n  [{sdir.name}]  label={label}")
        syscalls    = parse_syscall_log(sdir / "syscall.log")
        resource_df = parse_resource_csv(sdir / "resource.csv")
        network_df  = parse_network_csv(sdir / "network.csv")

        if not syscalls:
            print(f"    [ERROR] 0 syscalls"); continue
        if len(syscalls) < WINDOW_SIZE:
            print(f"    [WARN] only {len(syscalls)} syscalls"); continue

        records = sliding_windows(syscalls, resource_df, network_df)
        all_records.extend(records)
        all_labels.extend([label]*len(records))
        print(f"    windows={len(records)}  syscalls={len(syscalls)}  "
              f"resource_rows={len(resource_df)}  network_rows={len(network_df)}")

    return all_records, all_labels


# ── BUILD CBF ──────────────────────────────────────────────────────────────────

def build_cbf_vectors(records, labels):
    # TF-IDF on bigrams
    tfidf_vec = TfidfVectorizer(max_features=TFIDF_DIM, analyzer="word",
                                token_pattern=r"[a-z_][a-z0-9_]*",
                                sublinear_tf=True, norm="l2")
    tfidf_matrix = tfidf_vec.fit_transform([r["bigram_str"] for r in records]).toarray()
    tfidf_names  = [f"tfidf_{t}" for t in tfidf_vec.get_feature_names_out()]

    # Syscall scalar features
    sc_cols = (["sc_entropy","sc_unique_count","sc_top1_dominance"] +
               [f"sc_ratio_{s}" for s in KEY_SYSCALLS])
    sc_arr    = pd.DataFrame(records)[sc_cols].fillna(0).values.astype(float)
    sc_scaled = safe_scale(sc_arr)

    # Resource features (mean/std/max)
    res_cols = [f"res_{c}_{s}" for c in RESOURCE_COLS for s in ("mean","std","max")]
    res_arr    = pd.DataFrame(records)[res_cols].fillna(0).values.astype(float)
    res_scaled = safe_scale(res_arr)

    # Delta (trend) features
    delta_cols = [f"delta_{c}" for c in ["cpu_util_pct","virtual_energy_mw",
                  "net_rx_kbps","mem_used_kb","disk_write_kbps"]]
    delta_arr    = pd.DataFrame(records)[delta_cols].fillna(0).values.astype(float)
    delta_scaled = safe_scale(delta_arr)

    # Network features
    net_arr    = pd.DataFrame(records)[NETWORK_BASE_FEATS].fillna(0).values.astype(float)
    net_scaled = safe_scale(net_arr)

    # Cross-block interaction features
    cross_cols = ["cross_energy_per_packet","cross_energy_per_cpu",
                  "cross_bytes_per_cpu","cross_cpu_iowait_ratio"]
    cross_arr    = pd.DataFrame(records)[cross_cols].fillna(0).values.astype(float)
    cross_scaled = safe_scale(cross_arr)

    cbf_matrix    = np.hstack([tfidf_matrix, sc_scaled, res_scaled,
                                delta_scaled, net_scaled, cross_scaled])
    feature_names = (tfidf_names + sc_cols + res_cols +
                     delta_cols + NETWORK_BASE_FEATS + cross_cols)

    scalers = {
        "tfidf_vec": tfidf_vec,
        "res_min": res_arr.min(0),   "res_max": res_arr.max(0),
        "net_min": net_arr.min(0),   "net_max": net_arr.max(0),
        "sc_min":  sc_arr.min(0),    "sc_max":  sc_arr.max(0),
        "delta_min": delta_arr.min(0),"delta_max": delta_arr.max(0),
        "cross_min": cross_arr.min(0),"cross_max": cross_arr.max(0),
    }

    # Summary
    total_dim = cbf_matrix.shape[1]
    print(f"\n  ── CBF Vector Summary ──────────────────────────")
    print(f"  Total dimensions : {total_dim}")
    print(f"    TF-IDF bigrams : {tfidf_matrix.shape[1]}")
    print(f"    Syscall scalars: {len(sc_cols)}  (entropy+dominance+{len(KEY_SYSCALLS)} ratios)")
    print(f"    Resource       : {len(res_cols)}  ({len(RESOURCE_COLS)} cols × 3 stats)")
    print(f"    Temporal delta : {len(delta_cols)}  (trend features)")
    print(f"    Network        : {len(NETWORK_BASE_FEATS)}  (incl. port Gini+entropy)")
    print(f"    Cross-block    : {len(cross_cols)}  (energy/packet, cpu/bytes etc.)")
    print(f"  Total windows    : {cbf_matrix.shape[0]}")
    print(f"  ────────────────────────────────────────────────")
    for name, mat in [("tfidf",tfidf_matrix),("syscall",sc_scaled),
                      ("resource",res_scaled),("delta",delta_scaled),
                      ("network",net_scaled),("cross",cross_scaled)]:
        nz = (mat!=0).mean()
        flag = "✓" if nz > 0.05 else "⚠"
        print(f"  {flag} {name:<12} non-zero: {nz:.1%}")

    return cbf_matrix, feature_names, tfidf_vec, scalers


# ── SAVE ───────────────────────────────────────────────────────────────────────

def save_outputs(cbf_matrix, labels, feature_names, tfidf_vec, scalers):
    out = Path(OUTPUT_DIR); out.mkdir(parents=True, exist_ok=True)
    df = pd.DataFrame(cbf_matrix, columns=feature_names)
    df.insert(0, "label", labels)
    df.to_csv(out/"cbf_dataset.csv", index=False)
    with open(out/"tfidf_vectorizer.pkl","wb") as f: pickle.dump(tfidf_vec,f)
    with open(out/"scalers.pkl","wb")          as f: pickle.dump(scalers,f)
    with open(out/"feature_names.txt","w")     as f: f.write("\n".join(feature_names))
    inv = {v:k for k,v in LABEL_MAP.items()}
    print(f"\n  Saved cbf_dataset.csv  ({df.shape[0]} rows × {df.shape[1]} cols)")
    for lbl, cnt in df["label"].value_counts().sort_index().items():
        print(f"    {inv[lbl]:<22} label={lbl}  {cnt} windows")


# ── MAIN ───────────────────────────────────────────────────────────────────────

def main():
    print("="*55)
    print("  MODULE 3 v3 — CBF Generator (rich features)")
    print("="*55)
    print(f"\n[1/3] Loading  (window={WINDOW_SIZE}, step={WINDOW_STEP}) ...")
    records, labels = load_all_scenarios()
    if not records:
        print("[ERROR] No records."); return
    print(f"\n[2/3] Building CBF vectors ...")
    cbf_matrix, feature_names, tfidf_vec, scalers = build_cbf_vectors(records, labels)
    print(f"\n[3/3] Saving ...")
    save_outputs(cbf_matrix, labels, feature_names, tfidf_vec, scalers)
    print("\n✓ Done. Run module3_eda.py to validate.")

if __name__ == "__main__":
    main()
