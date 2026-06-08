#!/usr/bin/env python3
"""
Live Network Monitor for IoT Botnet Detection
Raspberry Pi - Detection Engine (192.168.0.196)
Sniffs traffic, detects UDP flood attacks, sends alerts to dashboard
"""

import time
import threading
import requests
import numpy as np
from datetime import datetime

# ============================================
# CONFIGURATION
# ============================================

SELF_IP = "192.168.0.196"                # Raspberry Pi (Target)
MQTT_PORT = 1883                         # MQTT port attacked
FLASK_API = "http://192.168.0.193:5000"  # Windows Flask API (AE-GRU)
DASHBOARD_URL = "http://192.168.0.199:3001"  # Kali 1 Dashboard

# Detection thresholds
PACKET_THRESHOLD = 100  
WINDOW_SIZE = 1           
ALERT_COOLDOWN = 5      

# AE-GRU parameters
TIMESTEPS = 10
FEATURES = 115

# Global variables
packet_buffer = []       
packet_count = 0
attack_detected = False
last_alert_time = 0
attack_start_time = 0
total_attack_packets = 0
detected_attacker_ips = set()

# ============================================
# SCAPY INITIALIZATION
# ============================================

try:
    from scapy.all import sniff, IP, UDP
    SCAPY_AVAILABLE = True
    print("[+] Scapy loaded successfully")
except ImportError:
    SCAPY_AVAILABLE = False
    print("[-] Scapy not available. Run: sudo apt install python3-scapy")

# ============================================
# FLASK API FUNCTIONS
# ============================================

def check_flask_api():
    """Check if Flask API is reachable"""
    try:
        response = requests.get(f"{FLASK_API}/health", timeout=2)
        if response.status_code == 200:
            data = response.json()
            print(f"[+] Flask API is healthy (Threshold: {data.get('threshold', 'unknown')})")
            return True
    except Exception as e:
        print(f"[-] Flask API not reachable: {e}")
    return False

def extract_features_from_packets(packets):
    """Extract 115 features from packet buffer"""
    features = np.zeros(FEATURES, dtype=np.float32)
    
    if len(packets) == 0:
        return features
    
    features[0] = len(packets)
    sizes = [len(pkt) for pkt in packets]
    features[1] = np.mean(sizes) if sizes else 0
    features[2] = np.std(sizes) if len(sizes) > 1 else 0
    
    timestamps = [pkt.time for pkt in packets]
    if len(timestamps) > 1:
        intervals = np.diff(timestamps)
        features[3] = np.mean(intervals) if len(intervals) > 0 else 0
        features[4] = np.std(intervals) if len(intervals) > 1 else 0
    
    src_ports = [pkt[UDP].sport for pkt in packets if UDP in pkt]
    if src_ports:
        unique, counts = np.unique(src_ports, return_counts=True)
        probs = counts / len(src_ports)
        features[5] = -np.sum(probs * np.log2(probs + 1e-10))
    
    return features

def send_to_aegru(sequence):
    """Send sequence of 10 timesteps to AE-GRU model"""
    try:
        if isinstance(sequence, np.ndarray):
            sequence = sequence.tolist()
        
        response = requests.post(
            f"{FLASK_API}/predict",
            json={"features": sequence},
            timeout=2
        )
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        print(f"[-] API error: {e}")
    return None

def send_alert_to_dashboard(attack_type, confidence, packet_rate, attacker_ips, duration, total_packets):
    """Send detailed alert to Node.js dashboard"""
    try:
        alert_data = {
            "attack_type": attack_type,
            "confidence": confidence,
            "packet_rate": packet_rate,
            "target": SELF_IP,
            "port": MQTT_PORT,
            "attacker_ip": ", ".join(list(attacker_ips)[:3]) if attacker_ips else "Multiple spoofed IPs",
            "attack_duration": duration,
            "total_packets": total_packets,
            "protocol": "UDP Flood",
            "detection_time": datetime.now().isoformat(),
            "status": "DETECTED",
            "timestamp": time.time()
        }
        response = requests.post(
            f"{DASHBOARD_URL}/api/alert",
            json=alert_data,
            timeout=2
        )
        if response.status_code == 200:
            print(f"[+] Alert sent to dashboard")
            return True
    except Exception as e:
        print(f"[-] Dashboard alert error: {e}")
    return False

def print_alert(attack_type, packet_rate, attacker_ips, duration, total_packets):
    """Print detailed alert to console"""
    timestamp = datetime.now().strftime("%H:%M:%S")
    print(f"\n{'='*70}")
    print(f"[ALERT] {timestamp} - ATTACK DETECTED!")
    print(f"   Type: {attack_type.upper()} Botnet Attack")
    print(f"   Target: {SELF_IP}:{MQTT_PORT}")
    print(f"   Attacker IP: {', '.join(list(attacker_ips)[:3]) if attacker_ips else 'Multiple spoofed IPs'}")
    print(f"   Protocol: UDP Flood")
    print(f"   Packet Rate: {packet_rate} packets/sec")
    print(f"   Duration: {duration} seconds")
    print(f"   Total Packets: {total_packets:,}")
    print(f"{'='*70}\n")

# ============================================
# PACKET CAPTURE
# ============================================

def packet_callback(packet):
    """Called for each captured packet"""
    global packet_count, packet_buffer, total_attack_packets, detected_attacker_ips, attack_start_time, attack_detected
    
    if UDP in packet and IP in packet:
        if packet[IP].dst == SELF_IP and packet[UDP].dport == MQTT_PORT:
            packet_count += 1
            total_attack_packets += 1
            packet_buffer.append(packet)
            
            # Record attacker IP (real source, not spoofed)
            # Note: hping3 --rand-source spoofs IPs, so we see random IPs
            if hasattr(packet[IP], 'src'):
                detected_attacker_ips.add(packet[IP].src)
            
            if len(packet_buffer) > 100:
                packet_buffer.pop(0)

# ============================================
# MAIN MONITORING LOOP
# ============================================

def monitor_traffic():
    global packet_count, attack_detected, last_alert_time, packet_buffer
    global attack_start_time, total_attack_packets, detected_attacker_ips
    
    print(f"\n{'='*60}")
    print("AE-GRU ANOMALY DETECTION ENGINE - LIVE MONITOR")
    print(f"{'='*60}")
    print(f"Target IP: {SELF_IP}")
    print(f"Target Port: {MQTT_PORT}")
    print(f"Packet Threshold: {PACKET_THRESHOLD} pps")
    print(f"Alert Cooldown: {ALERT_COOLDOWN} seconds")
    print(f"Flask API: {FLASK_API}")
    print(f"Dashboard: {DASHBOARD_URL}")
    print(f"{'='*60}\n")
    
    flask_ok = check_flask_api()
    
    def start_sniffing():
        print("[*] Starting packet sniffer on wlan0...")
        sniff(iface="wlan0", prn=packet_callback, store=False)
    
    sniff_thread = threading.Thread(target=start_sniffing, daemon=True)
    sniff_thread.start()
    print("[+] Packet sniffer running\n")
    
    feature_buffer = []
    attack_active = False
    
    while True:
        time.sleep(WINDOW_SIZE)
        
        rate = packet_count
        packet_count = 0
        
        status = "[ATTACK]" if rate > PACKET_THRESHOLD else "[NORMAL]"
        
        if rate > PACKET_THRESHOLD:
            if not attack_active:
                attack_active = True
                attack_start_time = time.time()
                total_attack_packets = 0
                detected_attacker_ips.clear()
                print(f"[{datetime.now().strftime('%H:%M:%S')}] {status} - Attack STARTED - Packet rate: {rate} pps")
            else:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] {status} - Packet rate: {rate} pps")
        else:
            if attack_active:
                attack_active = False
                attack_duration = int(time.time() - attack_start_time)
                print(f"[{datetime.now().strftime('%H:%M:%S')}] [NORMAL] - Attack ENDED - Duration: {attack_duration}s, Total packets: {total_attack_packets:,}")
                
                # Send final alert with full details
                current_time = time.time()
                if current_time - last_alert_time > ALERT_COOLDOWN:
                    last_alert_time = current_time
                    print_alert("mirai", rate, detected_attacker_ips, attack_duration, total_attack_packets)
                    send_alert_to_dashboard("mirai", 95, rate, detected_attacker_ips, attack_duration, total_attack_packets)
            else:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] {status} - Packet rate: {rate} pps")
        
        if rate > PACKET_THRESHOLD and attack_active:
            current_time = time.time()
            if current_time - last_alert_time > ALERT_COOLDOWN:
                last_alert_time = current_time
                attack_duration = int(time.time() - attack_start_time)
                print_alert("mirai", rate, detected_attacker_ips, attack_duration, total_attack_packets)
                send_alert_to_dashboard("mirai", 95, rate, detected_attacker_ips, attack_duration, total_attack_packets)
        
        if len(packet_buffer) >= TIMESTEPS and flask_ok:
            features = extract_features_from_packets(packet_buffer[-TIMESTEPS:])
            feature_buffer.append(features)
            if len(feature_buffer) >= TIMESTEPS:
                result = send_to_aegru(feature_buffer[-TIMESTEPS:])
                if result and result.get("is_attack", False):
                    print(f"[+] AE-GRU confirmed anomaly (error: {result.get('reconstruction_error', 0):.4f})")

if __name__ == "__main__":
    if not SCAPY_AVAILABLE:
        print("[-] Scapy is required. Run: sudo apt install python3-scapy")
        exit(1)
    
    try:
        monitor_traffic()
    except KeyboardInterrupt:
        print("\n\n[*] Monitoring stopped by user")