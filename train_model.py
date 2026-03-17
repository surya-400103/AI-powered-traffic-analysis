import pandas as pd
from sklearn.ensemble
import RandomForestClassifier
import joblib
import random



df = pd.read_csv('flow_features.csv')

# Separate features and labels
X = df[['flow_duration', 'total_packets', 'total_bytes', 'avg_packet_size']]
y = [1 if i % 2 == 0 else 0 for i in range(len(X))]  # Random labels for demonstration (1 = anomaly, 0 = normal)
y = [random.choice([0, 1]) for _ in range(len(X))]

model = RandomForestClassifier()
model.fit(X, y)


joblib.dump(model, 'flow_model.pkl')

print(" Flow model trained and saved to flow_model.pkl")
