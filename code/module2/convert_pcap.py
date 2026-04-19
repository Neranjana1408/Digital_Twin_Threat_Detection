from scapy.all import rdpcap, IP, TCP, UDP, ICMP
import csv, os, sys, glob

sessions = glob.glob("sessions/*/") if len(sys.argv) == 1 else sys.argv[1:]

for session in sessions:
    pcap = session.rstrip("/") + "/network.pcap"
    csv_out = session.rstrip("/") + "/network.csv"
    if not os.path.exists(pcap):
        print(f"MISSING: {pcap}")
        continue
    print(f"Converting {session}...")
    packets = rdpcap(pcap)
    rows = []
    for pkt in packets:
        row = {
            "frame_time_epoch": float(pkt.time),
            "ip_src": "", "ip_dst": "", "ip_proto": "",
            "tcp_srcport": "", "tcp_dstport": "",
            "udp_srcport": "", "udp_dstport": "",
            "frame_len": len(pkt),
            "tcp_flag_syn": "", "tcp_flag_rst": "",
            "tcp_flag_fin": "", "icmp_type": "",
        }
        if IP in pkt:
            row["ip_src"] = pkt[IP].src
            row["ip_dst"] = pkt[IP].dst
            row["ip_proto"] = pkt[IP].proto
        if TCP in pkt:
            row["tcp_srcport"] = pkt[TCP].sport
            row["tcp_dstport"] = pkt[TCP].dport
            flags = pkt[TCP].flags
            row["tcp_flag_syn"] = 1 if flags.S else 0
            row["tcp_flag_rst"] = 1 if flags.R else 0
            row["tcp_flag_fin"] = 1 if flags.F else 0
        if UDP in pkt:
            row["udp_srcport"] = pkt[UDP].sport
            row["udp_dstport"] = pkt[UDP].dport
        if ICMP in pkt:
            row["icmp_type"] = pkt[ICMP].type
        rows.append(row)
    with open(csv_out, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"  {len(rows)} packets → {csv_out}")
print("Done")
