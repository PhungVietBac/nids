import streamlit as st
import pandas as pd
from pymongo import MongoClient
import time

# Page Config
st.set_page_config(
    page_title="AI NIDS Live Monitor",
    page_icon="🛡️",
    layout="wide"
)

# Connect to Database
@st.cache_resource
def init_connection():
    return MongoClient("mongodb://mongo:27017/")

try:
    client = init_connection()
    db = client["nids_db"]
    collection = db["traffic_logs"]
except Exception as e:
    st.error(f"Could not connect to Database: {e}")
    st.stop()

st.title("🛡️ AI Zero-Day Attack Monitor")

# Create placeholders for live updates
col1, col2 = st.columns(2)
with col1:
    metric_total = st.empty()
with col2:
    metric_attacks = st.empty()

st.subheader("Real-Time Threat Severity")
chart_placeholder = st.empty()

st.subheader("🚨 Recent Alerts")
alerts_placeholder = st.empty()

while True:
    # 1. Fetch recent data (last 100 entries)
    cursor = collection.find().sort("timestamp", -1).limit(100)
    data = list(cursor)
    
    if data:
        df = pd.DataFrame(data)
        # Sort by time ascending for the chart
        df = df.sort_values("timestamp")
        
        # === DATA NORMALIZATION (Fixing the Key Error) ===
        # We create a standardized 'severity' column for the chart
        
        if 'mse_score' in df.columns:
            # Case 1: Autoencoder Data (MSE is the severity)
            df['severity'] = df['mse_score']
        elif 'confidence' in df.columns and 'model_prediction' in df.columns:
            # Case 2: SVM Data
            # If Attack (1), severity = confidence. If Normal (0), severity = 0.
            df['severity'] = df.apply(
                lambda x: x['confidence'] if x['model_prediction'] == 1 else 0.0, 
                axis=1
            )
        else:
            # Fallback if fields are missing
            df['severity'] = 0.0

        # === METRICS ===
        total_packets = collection.count_documents({})
        total_attacks = collection.count_documents({"is_anomaly": True})
        
        metric_total.metric("Total Packets Analyzed", total_packets)
        metric_attacks.metric("Threats Detected", total_attacks, delta_color="inverse")
        
        # === CHART ===
        # We plot 'severity' instead of 'mse_score'
        chart_data = df[['timestamp', 'severity']]
        chart_placeholder.line_chart(
            chart_data, 
            x="timestamp", 
            y="severity"
        )
        
        # === ALERTS TABLE ===
        attacks = df[df['is_anomaly'] == True]
        
        if not attacks.empty:
            # Select relevant columns dynamically
            cols_to_show = ['timestamp', 'src_ip', 'type', 'severity']
            # Add specific model columns if they exist
            if 'confidence' in attacks.columns: cols_to_show.append('confidence')
            if 'mse_score' in attacks.columns: cols_to_show.append('mse_score')
            
            # Filter just the columns we have
            final_cols = [c for c in cols_to_show if c in attacks.columns]
            
            alerts_placeholder.dataframe(
                attacks[final_cols].tail(10).style.background_gradient(axis=0, gmap=attacks['severity'], cmap='Reds'),
                use_container_width=True
            )
        else:
            alerts_placeholder.info("No active threats detected in recent traffic.")
            
    time.sleep(1) # Refresh every second