from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import Counter, defaultdict
from datetime import datetime

protocols = Counter()
sources = Counter()
destination_ports = defaultdict(set)
alerts = []


def analyze_packet(packet):
    if IP not in packet:
        return

    src = packet[IP].src
    dst = packet[IP].dst

    sources[src] += 1

    if TCP in packet:
        protocols["TCP"] += 1
        destination_ports[src].add(packet[TCP].dport)

        if len(destination_ports[src]) >= 15:
            alert = f"possible port scan from {src}"
            if alert not in alerts:
                alerts.append(alert)
                print("[ALERT]", alert)

    elif UDP in packet:
        protocols["UDP"] += 1

    elif ICMP in packet:
        protocols["ICMP"] += 1


print("traffic analyzer started")
print("capturing for 60 seconds..")
print("press ctrl+c to stop early")

try:
    sniff(
        iface="eth1",
        prn=analyze_packet,
        store=False,
        timeout=60,
    )
except KeyboardInterrupt:
    print("\ncapture stopped by user")

print("-----TRAFFIC REPORT----")
print("generated:", datetime.now())

print("\nprotocol count:", dict(protocols))
print("\nsource ip count:", dict(sources))

print("\nsecurity alerts:")
for alert in alerts:
    print("-", alert)

if not alerts:
    print("no suspicious port scan pattern detected")

print("\n analysis complete")
