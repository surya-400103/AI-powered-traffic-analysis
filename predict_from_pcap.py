import pyshark
import pandas as pd
import joblib
from datetime import datetime

# Load the trained flow model
model = joblib.load('flow_model.pkl')
print(" Loaded trained flow model.")

# Load your captured packet file
capture = pyshark.FileCapture('instagram_packets.pcap')

# Dictionary to group flows
flows = {}

# Helper function to identify a flow key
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

# Process the packets
for packet in capture:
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

    except Exception as e:
        print(f"Error processing packet: {e}")
        continue

# Predict each flow
for key, flow in flows.items():
    if flow['packet_count'] >= 2:  # Require at least 2 packets for a flow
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

        print(f"\n🛰️ Flow between {key[0]} ➔ {key[1]}")
        print(f"Prediction: {prediction}")
        print("-" * 50)

print("\n All captured flows analyzed and predicted!")