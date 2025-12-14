import redis
import json
from pymongo import MongoClient

# Connect to Mongo
client = MongoClient("mongodb://mongo:27017/")
db = client["nids_db"]
collection = db["traffic_logs"]

r = redis.Redis(host='redis', port=6379, db=0)
pubsub = r.pubsub()
pubsub.subscribe('alerts')

print("Logger Service Started...")

for message in pubsub.listen():
    if message['type'] == 'message':
        alert_data = json.loads(message['data'])
        # Insert into MongoDB
        collection.insert_one(alert_data)