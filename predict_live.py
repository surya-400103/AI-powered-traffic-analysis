import pyshark
import pandas as pd
import joblib

model = joblib.load('cic_ids_model.pkl')


columns = [
    'Flow Duration',
    'Total Fwd Packets',
    'Total Backward Packets',
    'Total Length of Fwd Packets',
    'Total Length of Bwd Packets'
]

label_map = {0: 'Normal', 1: 'Anomaly'}

print(" Loaded trained CIC-IDS model.")
print(" Starting live prediction from interface en0...\n")

capture = pyshark.LiveCapture(interface='en0')


packet_sizes = []
timestamps = []
packet_count = 0

try:
    for packet in capture.sniff_continuously():
        try:
            packet_sizes.append(int(packet.length))
            timestamps.append(packet.sniff_time.timestamp())
            packet_count += 1

      
            if packet_count >= 5:
                flow_duration = max(timestamps) - min(timestamps)
                total_fwd = total_bwd = total_len_fwd = total_len_bwd = 0

                for i, size in enumerate(packet_sizes):
                    if i % 2 == 0:
                        total_fwd += 1
                        total_len_fwd += size
                    else:
                        total_bwd += 1
                        total_len_bwd += size

                features = {
                    'Flow Duration': flow_duration,
                    'Total Fwd Packets': total_fwd,
                    'Total Backward Packets': total_bwd,
                    'Total Length of Fwd Packets': total_len_fwd,
                    'Total Length of Bwd Packets': total_len_bwd
                }

                features_df = pd.DataFrame([features], columns=columns)

                prediction = model.predict(features_df)[0]
                if len(model.classes_) == 2:
                    confidence = model.predict_proba(features_df)[0][prediction]
                    print(f" Prediction: {label_map[prediction]} | Confidence: {confidence:.2f} | Features: {features}")
                else:
                    print(f" Prediction: {label_map[prediction]} | Confidence: N/A | Features: {features}")

            
                packet_sizes = []
                timestamps = []
                packet_count = 0

        except Exception as e:
            print(f" Packet error: {e}")

except KeyboardInterrupt:
    print("\n Stopped by user.")

print("Live flow prediction session completed.")
