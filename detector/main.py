import redis
import json
import numpy as np
import joblib
import os
import sys
import warnings

# Suppress the annoying feature name warnings
warnings.filterwarnings("ignore", category=UserWarning)

# Connect to Redis
r = redis.Redis(host='redis', port=6379, db=0)
pubsub = r.pubsub()
pubsub.subscribe('features_ready')

# === CONFIGURATION ===
MODEL_FILE = 'svm_binary_model.pkl'
SCALER_FILE = 'binary_scaler.pkl'

print("Loading SVM Model...")

# 1. Load the Model
if not os.path.exists(MODEL_FILE):
    print(f"[ERROR] Model file '{MODEL_FILE}' not found!")
    sys.exit(1)

model = joblib.load(MODEL_FILE)
# Determine how many features the model expects
model_features = getattr(model, "n_features_in_", 0)
print(f"SVM Model loaded. Expects {model_features} features.")

# 2. Load Scaler (With Mismatch Check)
scaler = None
if os.path.exists(SCALER_FILE):
    try:
        temp_scaler = joblib.load(SCALER_FILE)
        scaler_features = getattr(temp_scaler, "n_features_in_", 0)
        
        if scaler_features != model_features and model_features > 0:
            print(f"[WARNING] Dimension Mismatch! Model wants {model_features}, Scaler wants {scaler_features}.")
            print("[ACTION] Disabling Scaler to prevent crashes.")
            scaler = None
        else:
            scaler = temp_scaler
            print(f"Scaler loaded successfully ({scaler_features} features).")
    except Exception as e:
        print(f"[WARNING] Failed to load scaler: {e}")
else:
    print("[INFO] No scaler found. Running without normalization.")

print("AI Detector (SVM) Started...")

for message in pubsub.listen():
    if message['type'] == 'message':
        try:
            data = json.loads(message['data'])
            # Features come in as a list [feat1, feat2, feat3, feat4]
            features = np.array([data['features']]) 
            
            # === PADDING LOGIC ===
            # Pad input to match exactly what the MODEL needs
            current_features = features.shape[1]
            if model_features > current_features:
                # Pad with zeros to reach model requirement
                padding = np.zeros((1, model_features - current_features))
                features = np.hstack((features, padding))
            
            # === SCALING (Only if scaler is valid) ===
            if scaler:
                try:
                    features = scaler.transform(features)
                except:
                    # If scaling fails, skip it and try raw features
                    pass

            # === PREDICTION ===
            prediction_class = model.predict(features)[0]
            
            # Confidence check (SVM doesn't always have probability)
            confidence = 0.0
            if hasattr(model, "predict_proba"):
                try:
                    probs = model.predict_proba(features)
                    confidence = np.max(probs)
                except: pass

            # Map result (Assuming 1 = Attack)
            is_anomaly = (prediction_class == 1) 

            result = {
                "timestamp": data['metadata']['timestamp'],
                "src_ip": data['metadata']['src_ip'],
                "model_prediction": int(prediction_class),
                "confidence": float(confidence),
                "is_anomaly": bool(is_anomaly),
                "type": "Malicious Activity" if is_anomaly else "Normal"
            }

            # Send to alerts
            r.publish('alerts', json.dumps(result))

            if is_anomaly:
                print(f"[ALERT] Attack Detected! Class: {prediction_class} Src: {data['metadata']['src_ip']}")
            else:
                print(f"[INFO] Normal Traffic. Class: {prediction_class} Src: {data['metadata']['src_ip']}")

        except Exception as e:
            # Print error but don't crash
            print(f"Error logic: {e}")