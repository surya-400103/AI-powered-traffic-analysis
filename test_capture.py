import pyshark

# Choose your network interface (example: 'en0' is Wi-Fi on Mac usually)
interface = 'en0'

print(f"Starting live capture on interface: {interface}")

# Capture only 5 packets for testing
capture = pyshark.LiveCapture(interface=interface)

for i, packet in enumerate(capture.sniff_continuously(packet_count=5)):
    print(f"\nPacket #{i+1}")
    print("Timestamp:", packet.sniff_time)
    print("Packet Length:", packet.length)
    print("Highest Layer:", packet.highest_layer)
    print("Source:", packet.ip.src if 'IP' in packet else 'N/A')
    print("Destination:", packet.ip.dst if 'IP' in packet else 'N/A')

print("\n Done capturing 5 packets!")