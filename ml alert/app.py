import os
import threading
from flask import Flask, render_template, request, redirect, url_for
import sqlite3
import pickle
import pandas as pd
from datetime import datetime
import time
from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import deque

# ==========================================
# 1. SETUP & INITIALIZATION
# ==========================================
template_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), 'templates'))
app = Flask(__name__, template_folder=template_dir)

# Memory Buffer for the Live Real-Time Web Page (holds last 25 packets)
LIVE_PACKETS = deque(maxlen=25)

# Memory Buffer to calculate network traffic frequency (holds last 1000 packets)
PACKET_HISTORY = deque(maxlen=1000)

# Load ML Model & Encoders
print("Loading Machine Learning Model...")
try:
    with open('ids_model.pkl', 'rb') as f:
        model = pickle.load(f)
    with open('encoders.pkl', 'rb') as f:
        encoders = pickle.load(f)
    print("✅ Model loaded successfully!")
except FileNotFoundError:
    print("❌ WARNING: Model files not found! Run train_model.py first.")
    model, encoders = None, None

# ==========================================
# 3. LOAD SEPARATE DATASETS FOR UI TABLES
# ==========================================
print("Loading Datasets for UI Tables...")
TRAINING_DATA = []
ATTACK_DATA = []

features_list = ['duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes', 'count', 'srv_count', 'serror_rate', 'same_srv_rate', 'label']

kdd_cols = ['duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes', 'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in', 'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations', 'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login', 'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count', 'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate', 'dst_host_rerror_rate', 'dst_host_srv_rerror_rate', 'label', 'difficulty_level']

def map_attack(attack):
    dos = ['neptune', 'smurf', 'pod', 'teardrop', 'land', 'back', 'apache2', 'udpstorm', 'processtable', 'worm']
    probe = ['portsweep', 'ipsweep', 'nmap', 'satan', 'mscan', 'saint']
    if attack == 'normal': return 'Normal'
    elif attack in dos: return 'DoS'
    elif attack in probe: return 'Probe'
    else: return 'Unauthorized Access'

try:
    df_train = pd.read_csv('nsl_kdd.csv')
    df_train['label'] = df_train['label'].apply(map_attack)
    df_train = df_train[features_list]
    TRAINING_DATA = df_train.head(1000).to_dict('records')
    print("✅ Training Dataset loaded successfully!")
except Exception as e:
    print(f"⚠️ Could not load nsl_kdd.csv: {e}")

try:
    df_test = pd.read_csv('KDDTest+.csv', header=None, names=kdd_cols)
    df_test['label'] = df_test['label'].apply(map_attack)
    df_test = df_test[features_list] 
    attack_df = df_test[df_test['label'] != 'Normal']
    ATTACK_DATA = attack_df.head(1000).to_dict('records')
    print("✅ Unseen Attack Dataset loaded successfully from KDDTest+.csv!")
except Exception as e:
    print(f"⚠️ Could not load KDDTest+.csv: {e}")

# ==========================================
# 2. DATABASE FUNCTIONS
# ==========================================
def init_db():
    conn = sqlite3.connect('ids.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS logs
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                 timestamp TEXT, source_ip TEXT, destination_ip TEXT,
                 protocol TEXT, src_port TEXT, dst_port TEXT,
                 attack_type TEXT, status TEXT, input_type TEXT)''')
    conn.commit()
    conn.close()

init_db()

def log_to_db(src_ip, dst_ip, protocol, src_port, dst_port, attack_type, status, input_type):
    conn = sqlite3.connect('ids.db')
    c = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute("""INSERT INTO logs 
                 (timestamp, source_ip, destination_ip, protocol, src_port, dst_port, attack_type, status, input_type) 
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
              (timestamp, src_ip, dst_ip, protocol, str(src_port), str(dst_port), attack_type, status, input_type))
    conn.commit()
    conn.close()

# ==========================================
# 3. REAL-TIME SCAPY SNIFFER (BACKGROUND)
# ==========================================
def process_packet(packet):
    if IP in packet and model is not None:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        
        # Noise Filter
        if dst_ip == "255.255.255.255" or dst_ip.startswith("224.") or src_ip == "0.0.0.0" or src_ip == "127.0.0.1":
            return

        protocol_type, service, flag = "unknown", "http", "SF" 
        src_port, dst_port = 0, 0
        src_bytes = len(packet)

        if TCP in packet:
            protocol_type, src_port, dst_port = "tcp", packet[TCP].sport, packet[TCP].dport
            if dst_port in [80, 443] or src_port in [80, 443]: service = "http"
            elif dst_port == 53 or src_port == 53: service = "domain"
            else: service = "http" 
        elif UDP in packet:
            protocol_type, src_port, dst_port = "udp", packet[UDP].sport, packet[UDP].dport
            if dst_port in [67, 68] or src_port in [67, 68]: return 
            elif dst_port == 53 or src_port == 53: service = "domain_u"
            else: service = "private"
        elif ICMP in packet:
            protocol_type, service = "icmp", "eco_i"

        # Dynamically calculate 'count' and 'srv_count'
        current_time = time.time()
        PACKET_HISTORY.append({'time': current_time, 'src': src_ip, 'dst': dst_ip})

        recent_count = 0
        recent_srv_count = 0

        for pkt in list(PACKET_HISTORY):
            if current_time - pkt['time'] <= 2.0:
                if pkt['dst'] == dst_ip:
                    recent_count += 1
                    if pkt['src'] == src_ip:
                        recent_srv_count += 1

        simulated_dst_bytes = float(src_bytes * 1.5) if src_bytes > 0 else 150.0

        features = {
            'duration': 0.0, 'protocol_type': protocol_type, 'service': service, 'flag': flag,
            'src_bytes': float(src_bytes), 'dst_bytes': simulated_dst_bytes, 
            'count': float(recent_count), 
            'srv_count': float(recent_srv_count),
            'serror_rate': 0.0, 'same_srv_rate': 1.0
        }

        for col in ['protocol_type', 'service', 'flag']:
            if features[col] in encoders[col].classes_:
                features[col] = encoders[col].transform([features[col]])[0]
            else:
                safe_fallback = 'http' if col == 'service' else ('tcp' if col == 'protocol_type' else 'SF')
                if safe_fallback in encoders[col].classes_:
                    features[col] = encoders[col].transform([safe_fallback])[0]
                else:
                    features[col] = 0

        try:
            df = pd.DataFrame([features])
            prediction = model.predict(df)[0]
            status = "ALERT" if prediction != "Normal" else "SAFE"
            
            LIVE_PACKETS.appendleft({
                'time': datetime.now().strftime("%H:%M:%S"),
                'src': src_ip, 'sport': src_port,
                'dst': dst_ip, 'dport': dst_port,
                'proto': protocol_type.upper(),
                'prediction': prediction,
                'status': status
            })

            # Always log to DB so Analytics works properly
            log_to_db(src_ip, dst_ip, protocol_type.upper(), src_port, dst_port, prediction, status, "realtime")

            if status == "SAFE":
                print(f"[+] SAFE  | [{protocol_type.upper()}] {src_ip}:{src_port} -> {dst_ip}")
            else:
                print(f"[!] ALERT | {prediction} | {src_ip}:{src_port} -> {dst_ip}")
                
        except Exception:
            pass

def start_sniffer():
    print("\n" + "="*50)
    print(">>> LIVE SCAPY PACKET SNIFFER STARTED <<<")
    print("="*50 + "\n")
    sniff(prn=process_packet, store=False)

# ==========================================
# 4. FLASK WEB ROUTES
# ==========================================
@app.route('/')
def dashboard():
    return render_template('dashboard.html')

@app.route('/analytics')
def analytics():
    conn = sqlite3.connect('ids.db')
    c = conn.cursor()
    
    c.execute("SELECT COUNT(*) FROM logs WHERE input_type='realtime'")
    total_logs = c.fetchone()[0] or 0
    
    c.execute("SELECT status, COUNT(*) FROM logs WHERE input_type='realtime' GROUP BY status")
    status_data = dict(c.fetchall())
    safe_count = status_data.get('SAFE', 0)
    alert_count = status_data.get('ALERT', 0)
    
    c.execute("SELECT attack_type, COUNT(*) FROM logs WHERE status='ALERT' AND input_type='realtime' GROUP BY attack_type ORDER BY COUNT(*) DESC LIMIT 5")
    top_attacks = c.fetchall()
    
    c.execute("SELECT source_ip, COUNT(*) FROM logs WHERE status='ALERT' AND input_type='realtime' GROUP BY source_ip ORDER BY COUNT(*) DESC LIMIT 5")
    top_ips = c.fetchall()
    
    conn.close()
    
    return render_template('analytics.html', 
                           total_logs=total_logs, 
                           safe_count=safe_count, 
                           alert_count=alert_count,
                           top_attacks=top_attacks,
                           top_ips=top_ips)

@app.route('/dataset')
def view_dataset():
    return render_template('dataset.html', data=TRAINING_DATA)

@app.route('/attack_data')
def attack_data():
    return render_template('attack_data.html', data=ATTACK_DATA)

@app.route('/realtime')
def realtime():
    return render_template('realtime.html', packets=list(LIVE_PACKETS))

@app.route('/manual', methods=['GET', 'POST'])
def manual():
    result = None
    if request.method == 'POST' and model is not None:
        form_data = request.form.to_dict()
        input_data = {}
        feat_list = ['duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes', 'count', 'srv_count', 'serror_rate', 'same_srv_rate']
        
        try:
            for f in feat_list:
                val = form_data[f]
                if f in encoders:
                    input_data[f] = encoders[f].transform([val])[0] if val in encoders[f].classes_ else 0
                else:
                    input_data[f] = float(val)

            df = pd.DataFrame([input_data])
            prediction = model.predict(df)[0]
            status = "SAFE" if prediction == "Normal" else "ALERT"
            
            log_to_db(form_data.get('src_ip'), form_data.get('dst_ip'), form_data['protocol_type'].upper(), "N/A", "N/A", prediction, status, 'manual')

            result = {
                'prediction': prediction, 'status': status,
                'src_ip': form_data.get('src_ip'), 'dst_ip': form_data.get('dst_ip'),
                'time': datetime.now().strftime("%H:%M:%S")
            }
        except Exception as e:
            result = {'error': str(e)}

    return render_template('manual.html', result=result)

@app.route('/logs')
def logs():
    conn = sqlite3.connect('ids.db')
    c = conn.cursor()
    # MODIFIED: Only fetches logs where the status is 'ALERT'
    c.execute("SELECT * FROM logs WHERE status='ALERT' ORDER BY id DESC")
    log_data = c.fetchall()
    conn.close()
    return render_template('logs.html', logs=log_data)

@app.route('/clear_logs', methods=['POST'])
def clear_logs():
    conn = sqlite3.connect('ids.db')
    c = conn.cursor()
    c.execute("DELETE FROM logs")
    c.execute("DELETE FROM sqlite_sequence WHERE name='logs'")
    conn.commit()
    conn.close()
    return redirect(url_for('logs'))

# ==========================================
# 5. START APPLICATION
# ==========================================
if __name__ == '__main__':
    sniffer_thread = threading.Thread(target=start_sniffer)
    sniffer_thread.daemon = True 
    sniffer_thread.start()
    app.run(debug=True, use_reloader=False)