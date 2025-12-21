import redis
import json
import numpy as np
import joblib
import os
import sys
import warnings

# Tắt cảnh báo UserWarning của sklearn
warnings.filterwarnings("ignore")

r = redis.Redis(host='redis', port=6379, db=0)
pubsub = r.pubsub()
pubsub.subscribe('features_ready')

# Tên file
MODEL_FILE = 'svm_binary_model.pkl'
SCALER_FILE = 'scaler.pkl'
IPCA_FILE = 'ipca.pkl'

print("⏳ Đang khởi động AI Detector (Incremental PCA)...")

# 1. Load các thành phần AI
try:
    if not os.path.exists(MODEL_FILE) or not os.path.exists(SCALER_FILE) or not os.path.exists(IPCA_FILE):
        raise FileNotFoundError("Thiếu 1 trong 3 file: model, scaler, ipca")

    model = joblib.load(MODEL_FILE)
    scaler = joblib.load(SCALER_FILE)
    ipca = joblib.load(IPCA_FILE) # Load IncrementalPCA
    
    # Lấy thông số Input cần thiết
    # Scaler chạy trước PCA, nên ta cần biết Scaler đòi bao nhiêu cột
    REQUIRED_INPUTS = getattr(scaler, "n_features_in_", 42) 
    
    print(f"✅ Đã tải xong bộ não AI. Yêu cầu đầu vào: {REQUIRED_INPUTS} đặc trưng.")

except Exception as e:
    print(f"❌ CRITICAL ERROR: {e}")
    sys.exit(1)

print("🛡️ Hệ thống đang giám sát...")

for message in pubsub.listen():
    if message['type'] == 'message':
        try:
            data = json.loads(message['data'])
            features = np.array([data['features']]) # Dữ liệu từ Extractor
            
            # === BƯỚC 1: PADDING (Điền khuyết) ===
            # Extractor tính được N cột, nhưng Scaler cần M cột (REQUIRED_INPUTS)
            current_cols = features.shape[1]
            
            if current_cols < REQUIRED_INPUTS:
                # Thiếu thì thêm số 0 vào cuối
                padding = np.zeros((1, REQUIRED_INPUTS - current_cols))
                features_padded = np.hstack((features, padding))
            elif current_cols > REQUIRED_INPUTS:
                # Thừa thì cắt bớt
                features_padded = features[:, :REQUIRED_INPUTS]
            else:
                features_padded = features

            # === BƯỚC 2: BIẾN ĐỔI DỮ LIỆU (Pipeline) ===
            
            # 2a. Scaler (Chuẩn hóa)
            features_scaled = scaler.transform(features_padded)
            
            # 2b. Incremental PCA (Giảm chiều xuống 20 cột)
            features_pca = ipca.transform(features_scaled)
            
            # === BƯỚC 3: DỰ ĐOÁN (Model) ===
            prediction = model.predict(features_pca)[0]
            
            # Tính độ tin cậy (Confidence Score)
            confidence = 0.0
            if hasattr(model, "predict_proba"):
                try:
                    confidence = np.max(model.predict_proba(features_pca))
                except: pass
            elif hasattr(model, "decision_function"):
                # Với SVM, decision_function càng xa 0 càng tin cậy
                confidence = abs(model.decision_function(features_pca)[0])

            # === BƯỚC 4: LOGIC CẢNH BÁO ===
            # Bạn cần kiểm tra lại trên Colab: Class nào là tấn công?
            # Thường là: 0=Normal, 1=Attack HOẶC tên cụ thể như 'DoS', 'Generic'
            
            is_attack = False
            attack_type = "Normal"

            # Case A: Model phân loại Binary (0/1)
            if isinstance(prediction, (int, np.integer)):
                if prediction != 0: # Giả sử 0 là Normal
                    is_attack = True
                    attack_type = f"Attack Type {prediction}"
            
            # Case B: Model phân loại String (tên tấn công)
            elif isinstance(prediction, str):
                if prediction.lower() != "normal":
                    is_attack = True
                    attack_type = prediction

            # === BỘ LỌC THỰC TẾ (REALITY FILTER) ===
            # Tránh báo động giả cho traffic nội bộ Docker
            if is_attack:
                # Nếu Duration cực ngắn và Rate thấp (ping/ack thường) -> Bỏ qua
                duration = features_padded[0][0]
                if duration < 0.0001 and confidence < 0.9:
                    is_attack = False
                    attack_type = "Normal (Filtered)"

            # === GỬI KẾT QUẢ ===
            result = {
                "timestamp": data['metadata']['timestamp'],
                "src_ip": data['metadata']['src_ip'],
                "mse_score": float(confidence), # Dùng confidence làm chỉ số hiển thị
                "is_anomaly": bool(is_attack),
                "type": str(attack_type)
            }
            
            r.publish('alerts', json.dumps(result))
            
            if is_attack:
                print(f"🚨 PHÁT HIỆN: {attack_type} | Conf: {confidence:.2f} | IP: {data['metadata']['src_ip']}")

        except Exception as e:
            print(f"Lỗi xử lý gói tin: {e}")