import urllib.request
import time
import random

print("=== LAUNCHING ANOMALY ATTACK ===")
print("Simulating: Malicious URI / Buffer Overflow Probe")

# Generate a massive, random malicious payload
malicious_payload = "A" * 5000  # 5KB URL (Abnormal)
target = f"http://google.com?query={malicious_payload}"

# Rapid fire burst (High Rate, Weird Payload)
for i in range(10):
    try:
        print(f"[ATTACK] Sending Burst {i+1}...")
        # We use a short timeout to force 'unnatural' flow termination behavior
        urllib.request.urlopen(target, timeout=0.5)
    except:
        # We expect errors (Google will reject this), which is part of the anomaly!
        pass
    time.sleep(0.1) # Fast interval