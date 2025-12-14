import redis
import json
import numpy as np
import time

# Connect to Redis
r = redis.Redis(host='redis', port=6379, db=0)
pubsub = r.pubsub()
pubsub.subscribe('raw_packets')

# Flow Storage: {(src_ip, dst_ip, src_port, dst_port, proto): {stats}}
active_flows = {}

print("Flow Feature Extractor Started...")

# Helper to map protocols to UNSW-NB15 numeric codes
def get_proto_id(proto_num):
    # Common mappings (simplified)
    if proto_num == 6: return 1   # TCP
    if proto_num == 17: return 2  # UDP
    if proto_num == 1: return 3   # ICMP
    return 0                      # Other

# Helper to identify 'service' (http, dns, ftp)
def get_service_id(port):
    if port == 80 or port == 443: return 1 # HTTP
    if port == 53: return 2                # DNS
    if port == 21: return 3                # FTP
    if port == 22: return 4                # SSH
    return 0                               # None

for message in pubsub.listen():
    if message['type'] == 'message':
        try:
            packet = json.loads(message['data'])
            
            # 1. Define Flow ID (Unidirectional for simplicity matching UNSW-NB15 'src' perspective)
            flow_key = (packet['src_ip'], packet['dst_ip'], packet['src_port'], packet['dst_port'], packet['proto'])
            
            # 2. Retrieve or Initialize Flow
            if flow_key not in active_flows:
                active_flows[flow_key] = {
                    'start_time': packet['timestamp'],
                    'last_time': packet['timestamp'],
                    'spkts': 0,      # Source packets
                    'sbytes': 0,     # Source bytes
                    'sttl': packet['ttl'],
                    'service': get_service_id(packet['dst_port'])
                }
            
            # 3. Update Flow Stats
            flow = active_flows[flow_key]
            flow['last_time'] = packet['timestamp']
            flow['spkts'] += 1
            flow['sbytes'] += packet['len']
            
            # 4. Calculate Derived Features (The ones your AI needs)
            dur = flow['last_time'] - flow['start_time']
            effective_dur = max(dur, 0.000001)
            sload = (flow['sbytes'] * 8) / effective_dur
            rate = flow['spkts'] / effective_dur
            
            # === FEATURE VECTOR CONSTRUCTION ===
            # The order here MUST match your X_train columns from Colab.
            # Since we don't know your exact columns, we extract the "Big 5" 
            # and pad the rest. You can edit this list order.
            
            # [dur, proto, service, spkts, sbytes, rate, sttl, sload, ...zeros...]
            vector = [
                dur,                        # 1. dur
                get_proto_id(packet['proto']), # 2. proto
                flow['service'],            # 3. service
                flow['spkts'],              # 4. spkts
                flow['sbytes'],             # 5. sbytes
                rate,                       # 6. rate
                flow['sttl'],               # 7. sttl
                sload                       # 8. sload
            ]
            
            target_size = 20
            
            if len(vector) < target_size:
                vector.extend([0.0] * (target_size - len(vector)))
            elif len(vector) > target_size:
                vector = vector[:target_size]
            
            # 5. Send to AI
            payload = {
                "metadata": packet,
                "features": vector
            }
            r.publish('features_ready', json.dumps(payload))
            
            print(f"Sent Flow: Dur={dur:.4f}, Pkts={flow['spkts']}, Bytes={flow['sbytes']} -> Vector: {vector[:5]}")
            
            # Cleanup: Remove old flows to save memory (Timeout 10s)
            # In production, this would be a separate cleanup thread
            if len(active_flows) > 1000:
                active_flows.clear()

        except Exception as e:
            print(f"Error extracting flow: {e}")