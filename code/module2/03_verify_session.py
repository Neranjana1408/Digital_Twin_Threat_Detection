#!/usr/bin/env python3
import sys, os, re, json, glob
import pandas as pd
from pathlib import Path

PASS = "  [OK]"
WARN = "  [!!]"
FAIL = "  [XX]"

def verify_session(session_dir):
    d = Path(session_dir)
    result = {"session": d.name, "passed": True, "issues": []}
    print("\n" + "="*56)
    print("  Session: " + d.name)
    print("="*56)

    # meta.json
    meta_path = d / "meta.json"
    if not meta_path.exists():
        print(FAIL + " meta.json missing")
        result["passed"] = False
        return result
    try:
        raw = meta_path.read_text(errors='ignore')
        raw = re.sub(r'[\x00-\x1f]', ' ', raw)
        meta = json.loads(raw)
        print(PASS + " meta.json: scenario=" + str(meta.get('scenario')) + " duration=" + str(meta.get('duration_sec','?')) + "s")
    except Exception as e:
        print(FAIL + " meta.json parse error: " + str(e))
        result["passed"] = False
        meta = {}

    # syscall.log
    sc_path = d / "syscall.log"
    if not sc_path.exists():
        print(FAIL + " syscall.log missing")
        result["passed"] = False
    else:
        lines = sc_path.read_text(errors='ignore').splitlines()
        total = len(lines)
        sample = lines[:300]
        ts_pat = re.compile(r'\d+:\d+:\d+\.\d+')
        ts_count = sum(1 for l in sample if ts_pat.search(l))
        ts_ratio = ts_count / max(len(sample), 1)
        if ts_ratio < 0.4:
            print(FAIL + " syscall.log: only " + str(round(ts_ratio*100)) + "% lines have timestamps")
            result["passed"] = False
        else:
            print(PASS + " syscall.log: " + str(total) + " lines, " + str(round(ts_ratio*100)) + "% timestamped")
        pid_pat = re.compile(r'^(\d+)\s+\d+:\d+')
        pids = set(m.group(1) for l in lines[:500] for m in [pid_pat.match(l)] if m)
        print(PASS + " syscall.log: " + str(len(pids)) + " PIDs traced")
        if total < 50:
            print(WARN + " Only " + str(total) + " lines — strace may not have attached")
            result["issues"].append("low_syscalls")

    # network.csv
    net_path = d / "network.csv"
    if not net_path.exists():
        print(FAIL + " network.csv missing")
        result["passed"] = False
        result["issues"].append("no_network")
    else:
        try:
            df = pd.read_csv(net_path, nrows=5, on_bad_lines='skip')
            total_rows = sum(1 for _ in open(net_path)) - 1
            print(PASS + " network.csv: " + str(total_rows) + " packets, " + str(len(df.columns)) + " columns")
            if total_rows < 5:
                print(WARN + " Very few packets")
                result["issues"].append("low_packets")
        except Exception as e:
            print(FAIL + " network.csv error: " + str(e))
            result["passed"] = False

    # resource.csv
    res_path = d / "resource.csv"
    if not res_path.exists():
        print(FAIL + " resource.csv missing")
        result["passed"] = False
        result["issues"].append("no_resource")
    else:
        try:
            df = pd.read_csv(res_path)
            rows = len(df)
            print(PASS + " resource.csv: " + str(rows) + " samples, " + str(len(df.columns)) + " columns")
            if 'virtual_energy_mW' in df.columns:
                emean = round(df['virtual_energy_mW'].mean(), 1)
                estd  = round(df['virtual_energy_mW'].std(), 1)
                print(PASS + " virtual_energy_mW: mean=" + str(emean) + "mW std=" + str(estd) + "mW")
            else:
                print(FAIL + " virtual_energy_mW column missing")
                result["issues"].append("no_energy_col")
            if 'epoch_timestamp' not in df.columns:
                print(WARN + " epoch_timestamp missing")
            else:
                print(PASS + " epoch_timestamp present")
        except Exception as e:
            print(FAIL + " resource.csv error: " + str(e))
            result["passed"] = False

    status = "PASSED" if result["passed"] else "FAILED"
    print("\n  Result: " + status)
    if result["issues"]:
        print("  Issues: " + ", ".join(result["issues"]))
    return result

def main():
    if "--all" in sys.argv:
        sessions = sorted(glob.glob("sessions/*/"))
        if not sessions:
            print("No sessions found in ./sessions/")
            return
        results = [verify_session(s) for s in sessions]
        passed = sum(1 for r in results if r["passed"])
        print("\n" + "="*56)
        print("  Summary: " + str(passed) + "/" + str(len(results)) + " sessions passed")
        print("="*56)
    elif len(sys.argv) > 1:
        verify_session(sys.argv[1])
    else:
        print("Usage: python3 03_verify_session.py --all")

if __name__ == "__main__":
    main()
