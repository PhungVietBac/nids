from scapy.all import sniff, IP, TCP, UDP
import redis
import json
import time

r = redis.Redis(host='redis', port=6379, db=0)

def packet_callback(packet):
    if IP in packet:
        try:
            payload = {
                "src_ip": packet[IP].src,
                "dst_ip": packet[IP].dst,
                "proto": packet[IP].proto,
                "len": packet[IP].len,
                "ttl": packet[IP].ttl,
                "timestamp": time.time()
            }
            
            # Lấy thông tin cổng (quan trọng để xác định Service)
            if TCP in packet:
                payload.update({"src_port": packet[TCP].sport, "dst_port": packet[TCP].dport, "flags": str(packet[TCP].flags)})
            elif UDP in packet:
                payload.update({"src_port": packet[UDP].sport, "dst_port": packet[UDP].dport})
            else:
                payload.update({"src_port": 0, "dst_port": 0})

            r.publish('raw_packets', json.dumps(payload))
        except:
            pass

print("🚀 Ingestor Service Started (High Performance)...")
sniff(filter="ip", prn=packet_callback, store=0)