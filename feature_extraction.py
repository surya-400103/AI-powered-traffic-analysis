import pyshark
import pandas as pd

# Choose your interface (example: 'en0' for Wi-Fi)
interface = 'en0'

# Number of packets to capture
num_packets = 50

# List to store extracted features
feature_list = []

print(f"Starting packet capture on {interface}...")

capture = pyshark.LiveCapture(interface=interface)

for i, packet in enumerate(capture.sniff_continuously(packet_count=num_packets)):
    try:
        packet_info = {
            'timestamp': packet.sniff_time,
            'packet_length': int(packet.length),
            'highest_layer': packet.highest_layer,
            'protocol': packet.transport_layer if hasattr(packet, 'transport_layer') else 'N/A',
            'src_ip': packet.ip.src if 'IP' in packet else 'N/A',
            'dst_ip': packet.ip.dst if 'IP' in packet else 'N/A',
        }
        feature_list.append(packet_info)

        print(f"Captured Packet {i+1}: {packet_info}")

    except Exception as e:
        print(f"Error processing packet {i+1}: {e}")
        continue

# Convert list to DataFrame
df = pd.DataFrame(feature_list)

# Save features to CSV file
csv_filename = 'packet_features.csv'
df.to_csv(csv_filename, index=False)

print(f"\n Feature extraction complete. Saved to {csv_filename}")