# normal_traffic_heavy.py
import urllib.request
import time

print("Simulating HEAVY Normal Traffic (Downloading data)...")

# Download a small image (Google Logo) to generate flow volume
url = "https://www.google.com/images/branding/googlelogo/1x/googlelogo_color_272x92dp.png"

for i in range(5):
    try:
        start = time.time()
        response = urllib.request.urlopen(url)
        data = response.read()
        duration = time.time() - start
        print(f"Request {i+1}: Downloaded {len(data)} bytes in {duration:.2f}s")
        time.sleep(1) # Pause like a human
    except Exception as e:
        print(e)