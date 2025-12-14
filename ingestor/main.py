from scapy.all import sniff, IP, TCP, UDP
import redis
import json
import time

r = redis.Redis(host='redis', port=6379, db=0)

def packet_callback(packet):
    # Only process IP traffic
    if IP in packet:
        packet_data = {
            "src_ip": packet[IP].src,
            "dst_ip": packet[IP].dst,
            "proto": packet[IP].proto,
            "len": packet[IP].len,
            "ttl": packet[IP].ttl,
            "timestamp": time.time()
        }
        
        # Extract Ports
        if TCP in packet:
            packet_data["src_port"] = packet[TCP].sport
            packet_data["dst_port"] = packet[TCP].dport
            packet_data["flags"] = str(packet[TCP].flags)
        elif UDP in packet:
            packet_data["src_port"] = packet[UDP].sport
            packet_data["dst_port"] = packet[UDP].dport
        else:
            # Default ports for other protocols (ICMP etc)
            packet_data["src_port"] = 0
            packet_data["dst_port"] = 0

        # Publish to Redis
        r.publish('raw_packets', json.dumps(packet_data))

print("Traffic Ingestor (Flow Capable) Started...")
sniff(filter="ip", prn=packet_callback, store=0)