import streamlit as st
import pyshark
import pandas as pd
import joblib
import time
from datetime import datetime
import plotly.express as px

# Load trained model
model = joblib.load('flow_model.pkl')

# Choose interface
interface = 'en0'  # Wi-Fi usually

# Streamlit page config
st.set_page_config(page_title="Live Flow Prediction Dashboard", layout="wide")
st.title("🚀 Live Network Flow Prediction Dashboard")

placeholder_table = st.empty()
placeholder_chart = st.empty()

# Capture settings
num_packets = 300  # Increase for longer sessions

# Dictionary to store flows
flows = {}

# To track live predictions
predictions_data = []

# Helper function to get flow key
def get_flow_key(packet):
    if 'IP' in packet:
        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        proto = packet.transport_layer if hasattr(packet, 'transport_layer') else 'N/A'
        src_port = packet[packet.transport_layer].srcport if hasattr(packet, 'transport_layer') else 'N/A'
        dst_port = packet[packet.transport_layer].dstport if hasattr(packet, 'transport_layer') else 'N/A'
        return (src_ip, dst_ip, proto, src_port, dst_port)
    else:
        return None

# Start capture
capture = pyshark.LiveCapture(interface=interface)

for i, packet in enumerate(capture.sniff_continuously(packet_count=num_packets)):
    try:
        key = get_flow_key(packet)
        if key:
            flow = flows.get(key, {
                'flow_start_time': datetime.now(),
                'packet_count': 0,
                'byte_count': 0,
                'packet_sizes': [],
                'timestamps': []
            })

            flow['packet_count'] += 1
            flow['byte_count'] += int(packet.length)
            flow['packet_sizes'].append(int(packet.length))
            flow['timestamps'].append(packet.sniff_time.timestamp())

            flows[key] = flow

            if flow['packet_count'] >= 5:
                duration = max(flow['timestamps']) - min(flow['timestamps']) if len(flow['timestamps']) > 1 else 0
                avg_pkt_size = sum(flow['packet_sizes']) / len(flow['packet_sizes']) if flow['packet_sizes'] else 0
                iat_list = [t - s for s, t in zip(flow['timestamps'], flow['timestamps'][1:])]
                avg_iat = sum(iat_list) / len(iat_list) if iat_list else 0

                features = pd.DataFrame([[
                    duration,
                    flow['packet_count'],
                    flow['byte_count'],
                    avg_pkt_size,
                    avg_iat
                ]], columns=['flow_duration', 'total_packets', 'total_bytes', 'avg_packet_size', 'avg_inter_arrival_time'])

                prediction = model.predict(features)[0]

                predictions_data.append({
                    "Timestamp": datetime.now().strftime("%H:%M:%S"),
                    "Source IP": key[0],
                    "Destination IP": key[1],
                    "Prediction": prediction
                })

                # Update table
                df_pred = pd.DataFrame(predictions_data)
                placeholder_table.dataframe(df_pred, use_container_width=True)

                # Update pie chart
                pie_data = df_pred['Prediction'].value_counts().reset_index()
                pie_data.columns = ['Prediction', 'Count']
                fig = px.pie(pie_data, names='Prediction', values='Count', title='Live Prediction Distribution', color_discrete_map={'normal':'green', 'anomaly':'red'})
                placeholder_chart.plotly_chart(fig, use_container_width=True)

                # Remove flow after prediction
                del flows[key]

    except Exception as e:
        print(f"Error processing packet: {e}")
        continue

st.success(" Live capture session ended!")
