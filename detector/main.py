import redis
import json
import numpy as np
import os
import joblib
from tensorflow.keras.models import Sequential, load_model
from tensorflow.keras.layers import Dense, Input
from sklearn.preprocessing import StandardScaler

r = redis.Redis(host='redis', port=6379, db=0)
pubsub = r.pubsub()
pubsub.subscribe('features_ready')

MODEL_PATH = 'nids_autoencoder.keras'
SCALER_PATH = 'nids_scaler.pkl'
INPUT_DIM = 16  # Khớp với số lượng đặc trưng ở Extractor

# 1. Hàm tạo mô hình Deep Autoencoder
def create_autoencoder():
    model = Sequential([
        Input(shape=(INPUT_DIM,)),
        Dense(12, activation="relu"),
        Dense(8, activation="relu"), # Bottleneck (Latent Space)
        Dense(12, activation="relu"),
        Dense(INPUT_DIM, activation="linear") # Output tái tạo lại Input
    ])
    model.compile(optimizer='adam', loss='mse')
    return model

# 2. Tự động huấn luyện lại (Online Learning)
# Đây là tính năng "Tự học hành vi bình thường" trong đề cương
def train_on_captured_traffic():
    print("⏳ Collecting normal traffic for calibration...")
    data_buffer = []
    
    # Thu thập 500 mẫu giao thông thực tế
    sub = r.pubsub()
    sub.subscribe('features_ready')
    for msg in sub.listen():
        if msg['type'] == 'message':
            feat = json.loads(msg['data'])['features']
            data_buffer.append(feat)
            print(f"Collected {len(data_buffer)}/500", end='\r')
            if len(data_buffer) >= 500: break
    
    # Huấn luyện
    X_train = np.array(data_buffer)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_train)
    
    model = create_autoencoder()
    model.fit(X_scaled, X_scaled, epochs=20, batch_size=32, verbose=0)
    
    model.save(MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)
    print("✅ Model Trained & Scaler Saved!")
    return model, scaler

# 3. Load hoặc Train mới
if not os.path.exists(MODEL_PATH):
    print("⚠️ No model found. Starting Auto-Calibration Mode.")
    model, scaler = train_on_captured_traffic()
else:
    model = load_model(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    print("✅ Loaded Existing AI Model.")

# Ngưỡng phát hiện (MSE Threshold)
# Nếu sai số tái tạo > ngưỡng này => Bất thường
THRESHOLD = 0.5 

print("🛡️ AI Zero-Day Detector Started...")

for message in pubsub.listen():
    if message['type'] == 'message':
        try:
            data = json.loads(message['data'])
            features = np.array([data['features']])
            
            # Chuẩn hóa
            features_scaled = scaler.transform(features)
            
            # Dự đoán (Tái tạo)
            reconstructions = model.predict(features_scaled, verbose=0)
            
            # Tính sai số (MSE)
            mse = np.mean(np.power(features_scaled - reconstructions, 2))
            
            is_anomaly = mse > THRESHOLD
            
            # Logic "Hybrid": Nếu Rate quá cao (DDoS), cảnh báo ngay
            # Feature index 9 là packet/s
            if features[0][9] > 1000: 
                is_anomaly = True
                type_attack = "High-Rate DDoS"
            else:
                type_attack = "Zero-Day/Anomaly"

            alert = {
                "timestamp": data['timestamp'],
                "src_ip": data['src_ip'],
                "dst_ip": data['dst_ip'],
                "mse_score": float(mse),
                "is_anomaly": bool(is_anomaly),
                "type": type_attack if is_anomaly else "Normal"
            }
            
            r.publish('alerts', json.dumps(alert))
            
            if is_anomaly:
                print(f"🚨 ALERT! IP: {data['src_ip']} -> MSE: {mse:.4f} ({type_attack})")
                
        except Exception as e:
            # print(e)
            pass