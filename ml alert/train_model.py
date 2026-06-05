import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
import pickle

# 1. Load the dataset
print("Loading NSL-KDD dataset...")
# Make sure 'nsl_kdd.csv' is in the exact same folder as this script
df = pd.read_csv('nsl_kdd.csv')

# 2. Filter down to your required 11 columns
features = ['duration', 'protocol_type', 'service', 'flag', 'src_bytes', 
            'dst_bytes', 'count', 'srv_count', 'serror_rate', 'same_srv_rate', 'label']

try:
    df = df[features]
except KeyError as e:
    print(f"Error: Make sure your CSV has column headers! Missing: {e}")
    exit()

# 3. Map specific attacks to your 4 required classes
def map_attack_class(attack):
    dos_attacks = ['neptune', 'smurf', 'pod', 'teardrop', 'land', 'back', 'apache2', 'udpstorm', 'processtable', 'worm']
    probe_attacks = ['portsweep', 'ipsweep', 'nmap', 'satan', 'mscan', 'saint']
    
    if attack == 'normal':
        return 'Normal'
    elif attack in dos_attacks:
        return 'DoS'
    elif attack in probe_attacks:
        return 'Probe'
    else:
        # Catch-all for R2L and U2R attacks (guess_passwd, ftp_write, buffer_overflow, etc.)
        return 'Unauthorized Access'

print("Mapping attack labels...")
df['label'] = df['label'].apply(map_attack_class)

# 4. Encode Categorical Data (Text to Numbers)
categorical_cols = ['protocol_type', 'service', 'flag']
encoders = {}

print("Encoding text features...")
for col in categorical_cols:
    le = LabelEncoder()
    df[col] = le.fit_transform(df[col].astype(str))
    encoders[col] = le # Store the encoder to use later in real-time detection

# 5. Split data into Features (X) and Target (y)
X = df.drop('label', axis=1)
y = df['label']

# 6. Train the Random Forest Model
print("Training Random Forest Classifier (This might take a minute)...")
rf_model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
rf_model.fit(X, y)

# 7. Save the Model and Encoders
print("Saving model and encoders...")
with open('ids_model.pkl', 'wb') as f:
    pickle.dump(rf_model, f)

with open('encoders.pkl', 'wb') as f:
    pickle.dump(encoders, f)

print("✅ Training complete! 'ids_model.pkl' and 'encoders.pkl' are ready for deployment.")
