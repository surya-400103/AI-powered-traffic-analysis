import pyshark
import pandas as pd
from datetime import datetime
import random

# Your network interface (Wi-Fi usually 'en0')
interface = 'en0'

# Capture settings
num_packets = 100

# Dictionary to store flows
flows = {}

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

capture = pyshark.LiveCapture(interface=interface)

print(f"🚀 Starting flow feature extraction on {interface} ...")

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

            # Update flow
            flow['packet_count'] += 1
            flow['byte_count'] += int(packet.length)
            flow['packet_sizes'].append(int(packet.length))
            flow['timestamps'].append(packet.sniff_time.timestamp())

            flows[key] = flow

    except Exception as e:
        print(f"Error processing packet: {e}")
        continue

# Process flows into DataFrame
flow_records = []

for key, flow in flows.items():
    src_ip, dst_ip, proto, src_port, dst_port = key
    duration = max(flow['timestamps']) - min(flow['timestamps']) if len(flow['timestamps']) > 1 else 0
    avg_pkt_size = sum(flow['packet_sizes']) / len(flow['packet_sizes']) if flow['packet_sizes'] else 0
    iat_list = [t - s for s, t in zip(flow['timestamps'], flow['timestamps'][1:])]
    avg_iat = sum(iat_list) / len(iat_list) if iat_list else 0

    flow_record = {
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'protocol': proto,
        'src_port': src_port,
        'dst_port': dst_port,
        'flow_duration': duration,
        'total_packets': flow['packet_count'],
        'total_bytes': flow['byte_count'],
        'avg_packet_size': avg_pkt_size,
        'avg_inter_arrival_time': avg_iat
    }
    flow_records.append(flow_record)

df_flows = pd.DataFrame(flow_records)

# Add random fake labels for testing
df_flows['label'] = df_flows['total_bytes'].apply(lambda x: random.choice(['normal', 'anomaly']))

# Save to CSV
csv_filename = 'flow_features.csv'
df_flows.to_csv(csv_filename, index=False)

print(f"\n Flow feature extraction complete. Saved to {csv_filename}")
