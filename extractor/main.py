import redis
import json
import numpy as np

r = redis.Redis(host='redis', port=6379, db=0)
pubsub = r.pubsub()
pubsub.subscribe('raw_packets')

active_flows = {}

# === DANH SÁCH ĐẶC TRƯNG MÀ MODEL COLAB CỦA BẠN CẦN ===
# (Bạn nên copy list từ file features_config.json vào đây để chính xác nhất)
# Ví dụ mẫu của UNSW-NB15:
REQUIRED_FEATURES = [
    'dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'sbytes', 'dbytes',
    'rate', 'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss',
    'sinpkt', 'dinpkt', 'sjit', 'djit', 'swin', 'stcpb', 'dtcpb', 'dwin',
    'tcprtt', 'synack', 'ackdat', 'smean', 'dmean', 'trans_depth',
    'response_body_len', 'ct_srv_src', 'ct_state_ttl', 'ct_dst_ltm',
    'ct_src_dport_ltm', 'ct_dst_sport_ltm', 'ct_dst_src_ltm',
    'is_ftp_login', 'ct_ftp_cmd', 'ct_flw_http_mthd', 'ct_src_ltm',
    'ct_srv_dst', 'is_sm_ips_ports'
]

print("Advanced Feature Extractor Started...")

for message in pubsub.listen():
    if message['type'] == 'message':
        try:
            packet = json.loads(message['data'])
            # Key luồng: SrcIP, DstIP, SrcPort, DstPort, Proto
            flow_key = (packet['src_ip'], packet['dst_ip'], packet['src_port'], packet['dst_port'], packet['proto'])
            
            if flow_key not in active_flows:
                active_flows[flow_key] = {
                    'start_time': packet['timestamp'],
                    'last_time': packet['timestamp'],
                    'spkts': 0, 'sbytes': 0,
                    'sttl': packet['ttl'],
                    'proto': 1 if packet['proto'] == 6 else (2 if packet['proto'] == 17 else 3)
                }
            
            f = active_flows[flow_key]
            f['last_time'] = packet['timestamp']
            f['spkts'] += 1
            f['sbytes'] += packet['len']
            
            # === TÍNH TOÁN CÁC GIÁ TRỊ CỐT LÕI ===
            dur = max(f['last_time'] - f['start_time'], 0.000001)
            rate = f['spkts'] / dur
            sload = (f['sbytes'] * 8) / dur
            
            # === MAP GIÁ TRỊ VÀO LIST CỦA MODEL ===
            # Tạo dictionary chứa giá trị hiện có
            current_vals = {
                'dur': dur,
                'proto': f['proto'],
                'spkts': f['spkts'],
                'sbytes': f['sbytes'],
                'rate': rate,
                'sttl': f['sttl'],
                'sload': sload,
                'smean': f['sbytes'] / f['spkts'] if f['spkts'] > 0 else 0
                # Các giá trị khác (dbytes, dload...) tạm thời = 0 vì ta chỉ bắt gói 1 chiều
            }
            
            # Tạo vector đúng thứ tự Model yêu cầu
            vector = []
            for feature_name in REQUIRED_FEATURES:
                # Nếu có tính được thì lấy, không thì điền 0
                vector.append(current_vals.get(feature_name, 0.0))
            
            # Gửi đi
            payload = {
                "metadata": packet,
                "features": vector
            }
            r.publish('features_ready', json.dumps(payload))
            
        except Exception as e:
            pass