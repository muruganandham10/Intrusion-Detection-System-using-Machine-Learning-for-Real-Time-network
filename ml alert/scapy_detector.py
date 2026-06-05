import pickle
import pandas as pd
import sqlite3
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP

# 1. Load the trained model and encoders
print("Loading Machine Learning Model...")
try:
    with open('ids_model.pkl', 'rb') as f:
        model = pickle.load(f)
    with open('encoders.pkl', 'rb') as f:
        encoders = pickle.load(f)
    print("Model loaded successfully.")
except FileNotFoundError:
    print("Error: Model files not found. Run train_model.py first.")
    exit()

# 2. Database Logging Function
def log_intrusion(src_ip, dst_ip, protocol, src_port, dst_port, attack_type):
    conn = sqlite3.connect('ids.db')
    c = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    c.execute("""INSERT INTO logs 
                 (timestamp, source_ip, destination_ip, protocol, src_port, dst_port, attack_type, status, input_type) 
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
              (timestamp, src_ip, dst_ip, protocol, src_port, dst_port, attack_type, "ALERT", "realtime"))
    conn.commit()
    conn.close()
    
    print(f"\n[!] ⚠ INTRUSION DETECTED ⚠")
    print(f"Time: {timestamp} | Type: {attack_type}")
    print(f"Source: {src_ip}:{src_port} -> Destination: {dst_ip}:{dst_port} [{protocol}]\n")

# 3. Packet Processing Function
def process_packet(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol_type = "unknown"
        src_port = 0
        dst_port = 0
        service = "private" 
        flag = "SF"         
        src_bytes = len(packet)
        dst_bytes = 0

        if TCP in packet:
            protocol_type = "tcp"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            if dst_port == 80 or src_port == 80: service = "http"
            elif dst_port == 21 or src_port == 21: service = "ftp"
            elif dst_port == 22 or src_port == 22: service = "ssh"
            
        elif UDP in packet:
            protocol_type = "udp"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            if dst_port == 53 or src_port == 53: service = "domain_u"
            
        elif ICMP in packet:
            protocol_type = "icmp"
            service = "eco_i"

        # Construct the feature dictionary
        features = {
            'duration': 0.0,
            'protocol_type': protocol_type,
            'service': service,
            'flag': flag,
            'src_bytes': float(src_bytes),
            'dst_bytes': float(dst_bytes),
            'count': 1.0,           
            'srv_count': 1.0,       
            'serror_rate': 0.0,     
            'same_srv_rate': 1.0    
        }

        # Encode categorical features
        for col in ['protocol_type', 'service', 'flag']:
            if features[col] in encoders[col].classes_:
                features[col] = encoders[col].transform([features[col]])[0]
            else:
                features[col] = 0 

        # Predict using the ML Model
        try:
            # Create DataFrame with exact column names expected by the model
            df = pd.DataFrame([features])
            prediction = model.predict(df)[0]
            
            if prediction != "Normal":
                log_intrusion(src_ip, dst_ip, protocol_type.upper(), src_port, dst_port, prediction)
            else:
                # Print normal traffic to prove it is working
                print(f"[{protocol_type.upper()}] {src_ip}:{src_port} -> {dst_ip}:{dst_port} | Status: SAFE ✅")
                
        except Exception as e:
            # Print the error so we can fix it!
            print(f"Model Error on packet: {e}")

# 8. Start Sniffing
print("\nStarting Real-Time Network Monitoring using Scapy...")
print("Press Ctrl+C to stop.")
sniff(prn=process_packet, store=False)
