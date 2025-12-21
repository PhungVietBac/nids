import redis
import json
import sys
from pymongo import MongoClient

# Kết nối Mongo
client = MongoClient("mongodb://mongo:27017/")
db = client["nids_db"]
collection = db["traffic_logs"]

# Kết nối Redis
r = redis.Redis(host='redis', port=6379, db=0)
pubsub = r.pubsub()
pubsub.subscribe('alerts')

print("✅ Logger Service Started...", flush=True)

for message in pubsub.listen():
    if message['type'] == 'message':
        try:
            # Decode dữ liệu
            raw_data = message['data'].decode('utf-8')
            alert_data = json.loads(raw_data)
            
            # Lưu vào DB
            insert_result = collection.insert_one(alert_data)
            
            # In ra log để bạn biết là nó ĐANG CHẠY
            # (Chỉ in các cảnh báo để đỡ rối, hoặc in tất cả nếu cần test)
            if alert_data.get('is_anomaly'):
                print(f"💾 Saved ALERT to DB: {alert_data['src_ip']} -> MSE: {alert_data['mse_score']:.4f}", flush=True)
            
        except Exception as e:
            print(f"❌ Error saving to DB: {e}", flush=True)