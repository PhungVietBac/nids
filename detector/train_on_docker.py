import redis
import json
import numpy as np
import joblib
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler

r = redis.Redis(host='redis', port=6379, db=0)
pubsub = r.pubsub()
pubsub.subscribe('features_ready')

print("Collecting 100 packets of NORMAL traffic for training...")
print("PLEASE GENERATE NORMAL TRAFFIC NOW (Run the Google script!)")

X_train = []
count = 0

# 1. Collect Data
for message in pubsub.listen():
    if message['type'] == 'message':
        data = json.loads(message['data'])
        features = data['features']

        # Pad/Truncate to 20
        if len(features) > 20: features = features[:20]
        if len(features) < 20: features += [0.0] * (20 - len(features))

        X_train.append(features)
        count += 1
        print(f"Collected {count}/100", end="\r")

        if count >= 100:
            break

print("\nTraining Model...")
X_train = np.array(X_train)

# 2. Scale
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X_train)

# 3. Train (OneClassSVM learns what 'Normal' looks like)
model = OneClassSVM(kernel='rbf', gamma='scale', nu=0.01)
model.fit(X_scaled)

# 4. Save
joblib.dump(model, 'svm_binary_model.pkl')
joblib.dump(scaler, 'scaler.pkl')
print("✅ Model Retrained & Saved! Restarting Detector...")