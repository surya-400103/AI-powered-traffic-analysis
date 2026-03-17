import asyncio
import pyshark
import pandas as pd


loop = asyncio.new_event_loop()
asyncio.set_event_loop(loop)


PCAP_PATH = 'instagram.pcap'  

print(f" Loading pcap file: {PCAP_PATH}")

cap = pyshark.FileCapture(
    PCAP_PATH,
    keep_packets=False,
    eventloop=loop
)

packet_sizes = []
timestamps = []
flow_data = []

packet_count = 0
max_packets_per_flow = 10  

try:
    for packet in cap:
        try:
            # Some packets don't have length field; safely handle that
            if hasattr(packet, 'length'):
                packet_sizes.append(int(packet.length))
                timestamps.append(packet.sniff_time.timestamp())
                packet_count += 1

            if len(packet_sizes) >= max_packets_per_flow:
                # Extract flow features
                flow_duration = max(timestamps) - min(timestamps)
                total_packets = len(packet_sizes)
                total_bytes = sum(packet_sizes)
                avg_packet_size = total_bytes / total_packets if total_packets else 0

                # Store in flow_data list
                flow_data.append({
                    'flow_duration': flow_duration,
                    'total_packets': total_packets,
                    'total_bytes': total_bytes,
                    'avg_packet_size': avg_packet_size
                })

                # Reset for next flow
                packet_sizes = []
                timestamps = []
                packet_count = 0

        except Exception as e:
            print(f"⚠️ Skipping packet due to error: {e}")
            continue

except KeyboardInterrupt:
    print(" Capture stopped manually.")

cap.close()

# Save extracted features
df = pd.DataFrame(flow_data)
df.to_csv('flow_features.csv', index=False)
print(f" ✅ Features extracted and saved to flow_features.csv with {len(df)} flows.")
