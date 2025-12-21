import redis
import json
import numpy as np
import time

r = redis.Redis(host='redis', port=6379, db=0)
pubsub = r.pubsub()
pubsub.subscribe('raw_packets')

# Bộ nhớ tạm lưu các luồng đang hoạt động
active_flows = {}

print("🧠 CIC-Like Flow Extractor Started...")

def calculate_flow_features(flow):
    # Tính toán thống kê luồng (Flow Duration, Packet Len Std, etc.)
    dur = max(flow['last_time'] - flow['start_time'], 0.00001)
    
    pkt_lens = np.array(flow['lengths'])
    iat = np.diff(flow['timestamps']) # Inter-arrival time
    
    # Tạo Vector đặc trưng (Feature Vector) khoảng 16 chiều (Simplified CIC-IDS)
    # Thứ tự này phải khớp với đầu vào của AI
    features = [
        dur,                            # 1. Flow Duration
        float(flow['proto']),           # 2. Protocol
        len(flow['src_ports']) > 1,     # 3. Port Scan Heuristic
        flow['packet_count'],           # 4. Total Packets
        float(np.mean(pkt_lens)),       # 5. Packet Length Mean
        float(np.std(pkt_lens)) if len(pkt_lens) > 1 else 0, # 6. Packet Length Std
        float(np.max(pkt_lens)),        # 7. Packet Length Max
        float(np.min(pkt_lens)),        # 8. Packet Length Min
        flow['bytes_count'] / dur,      # 9. Bytes/s
        flow['packet_count'] / dur,     # 10. Packets/s
        float(np.mean(iat)) if len(iat) > 0 else 0, # 11. IAT Mean
        flow['syn_count'],              # 12. SYN Flag Count (DDoS detect)
        flow['fin_count'],              # 13. FIN Flag Count
        flow['urg_count'],              # 14. URG Flag Count
        flow['ack_count'],              # 15. ACK Flag Count
        flow['ttl']                     # 16. TTL
    ]
    return features

for message in pubsub.listen():
    if message['type'] == 'message':
        try:
            pkt = json.loads(message['data'])
            
            # Key định danh luồng (IP Nguồn -> IP Đích)
            flow_key = f"{pkt['src_ip']}->{pkt['dst_ip']}"
            
            if flow_key not in active_flows:
                active_flows[flow_key] = {
                    'start_time': pkt['timestamp'],
                    'last_time': pkt['timestamp'],
                    'src_ports': set(),
                    'packet_count': 0,
                    'bytes_count': 0,
                    'lengths': [],
                    'timestamps': [],
                    'proto': pkt['proto'],
                    'ttl': pkt['ttl'],
                    # Flags
                    'syn_count': 0, 'fin_count': 0, 'urg_count': 0, 'ack_count': 0
                }
            
            # Cập nhật trạng thái luồng
            f = active_flows[flow_key]
            f['last_time'] = pkt['timestamp']
            f['packet_count'] += 1
            f['bytes_count'] += pkt['len']
            f['lengths'].append(pkt['len'])
            f['timestamps'].append(pkt['timestamp'])
            f['src_ports'].add(pkt.get('src_port', 0))
            
            # Parse Flags (đơn giản hóa)
            flags = pkt.get('flags', "")
            if 'S' in flags: f['syn_count'] += 1
            if 'F' in flags: f['fin_count'] += 1
            if 'U' in flags: f['urg_count'] += 1
            if 'A' in flags: f['ack_count'] += 1
            
            # Giới hạn bộ nhớ list (chỉ giữ 100 gói gần nhất để tính toán nhanh)
            if len(f['lengths']) > 100:
                f['lengths'] = f['lengths'][-100:]
                f['timestamps'] = f['timestamps'][-100:]

            # Cứ mỗi 10 gói tin hoặc mỗi 1 giây -> Gửi đặc trưng sang AI phân tích
            if f['packet_count'] % 10 == 0 or (pkt['timestamp'] - f['start_time'] < 0.1):
                vector = calculate_flow_features(f)
                
                payload = {
                    "timestamp": pkt['timestamp'],
                    "src_ip": pkt['src_ip'],
                    "dst_ip": pkt['dst_ip'],
                    "features": vector
                }
                r.publish('features_ready', json.dumps(payload))

        except Exception as e:
            # print(e)
            pass