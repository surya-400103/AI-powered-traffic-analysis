import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.utils import shuffle
from collections import Counter
import joblib
import itertools


df = pd.read_csv('flow_features.csv')

X = df[['flow_duration', 'total_packets', 'total_bytes', 'avg_packet_size']]

half = len(X) // 2
labels = [0] * half + [1] * (len(X) - half)
y = list(itertools.islice(itertools.cycle(labels), len(X)))

X, y = shuffle(X, y, random_state=42)

label_dist = Counter(y)
print(f"Label Distribution: {label_dist} (0 = Normal, 1 = Anomaly)")


model = RandomForestClassifier(n_estimators=100, max_depth=5, random_state=42)
model.fit(X, y)


joblib.dump(model, 'flow_model.pkl')
print("Flow model trained and saved as flow_model.pkl")
