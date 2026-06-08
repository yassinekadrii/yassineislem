"""
Flask API for IoT Botnet Detection using AE-GRU Model
Loads trained AE-GRU model and provides sequence-based anomaly prediction endpoints
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import numpy as np
import tensorflow as tf
import json
import os
import sys
import threading
from collections import deque

# Configuration
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "models")

# Initialize Flask app
app = Flask(__name__)
CORS(app) 

# Global variables for loaded model and metadata
model = None
threshold = 8.092349  # Default fallback
feature_names = None

# Thread-safe sliding window buffer per source IP (or device ID)
BUFFER_LOCK = threading.Lock()
IP_BUFFERS = {}
TIMESTEPS = 10
FEATURE_COUNT = 115

def load_model_and_metadata():
    """Load trained AE-GRU model and preprocessing/threshold configurations"""
    global model, threshold, feature_names
    
    print("="*55)
    print("Loading AE-GRU AI Model and Configurations...")
    print("="*55)
    
    try:
        # Load Keras/H5 model without compilation for inference compatibility
        model_file = os.path.join(MODEL_PATH, "model_aegru.h5")
        if not os.path.exists(model_file):
            raise FileNotFoundError(f"Model file not found at: {model_file}")
        model = tf.keras.models.load_model(model_file, compile=False)
        print(f"[OK] AE-GRU Model loaded from: {model_file}")
        print(f"   Model input shape: {model.input_shape}")
        
        # Load Threshold
        threshold_file = os.path.join(MODEL_PATH, "threshold.json")
        if os.path.exists(threshold_file):
            with open(threshold_file, 'r') as f:
                config = json.load(f)
                threshold = float(config.get("threshold", threshold))
            print(f"[OK] Anomaly threshold loaded: {threshold:.6f}")
        else:
            print(f"[WARN] Threshold file not found, using default: {threshold:.6f}")
            
        # Load feature names
        features_file = os.path.join(MODEL_PATH, "feature_names.json")
        if os.path.exists(features_file):
            with open(features_file, 'r') as f:
                feature_names = json.load(f)
            print(f"[OK] Feature list loaded ({len(feature_names)} features)")
            
        print("="*55)
        print("[INFO] AE-GRU Anomaly Detection API Ready for Inference")
        print("="*55)
        return True
        
    except Exception as e:
        print(f"[ERROR] Error loading model: {str(e)}")
        return False

@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint"""
    return jsonify({
        "status": "ok",
        "model_loaded": model is not None,
        "anomaly_threshold": threshold,
        "model_directory": MODEL_PATH
    })

@app.route('/predict', methods=['POST'])
def predict():
    """
    Predict endpoint - receives single packet features (1D) or sequence (2D)
    and returns classification based on reconstruction error threshold
    """
    try:
        if model is None:
            return jsonify({"error": "Model not loaded"}), 503
        
        data = request.get_json()
        if not data:
            return jsonify({"error": "No JSON data provided"}), 400
        
        if "features" not in data:
            return jsonify({"error": "Missing 'features' field in request payload"}), 400
            
        src_ip = data.get("device_id", data.get("src_ip", "default_device"))
        
        raw_features = data["features"]
        features_arr = np.array(raw_features)
        
        # --- CASE A: Single packet features (1D array) ---
        if len(features_arr.shape) == 1 or (len(features_arr.shape) == 2 and features_arr.shape[0] == 1):
            features_1d = features_arr.flatten()
            
            if len(features_1d) != FEATURE_COUNT:
                if len(features_1d) < FEATURE_COUNT:
                    features_1d = np.pad(features_1d, (0, FEATURE_COUNT - len(features_1d)), mode='constant')
                else:
                    features_1d = features_1d[:FEATURE_COUNT]
            
            # Thread-safe sliding window update
            with BUFFER_LOCK:
                if src_ip not in IP_BUFFERS:
                    IP_BUFFERS[src_ip] = deque(maxlen=TIMESTEPS)
                IP_BUFFERS[src_ip].append(features_1d)
                
                # Get current sequence window
                buffer_len = len(IP_BUFFERS[src_ip])
                if buffer_len < TIMESTEPS:
                    # Warm-up / Cold-start padding (replicate current packet)
                    sequence = list(IP_BUFFERS[src_ip]) + [features_1d] * (TIMESTEPS - buffer_len)
                    sequence = np.array(sequence)
                else:
                    sequence = np.array(list(IP_BUFFERS[src_ip]))
            
            # Apply preprocessing (log1p)
            sequence_log = np.log1p(np.abs(sequence))
            
            # Reshape for GRU model: (batch_size, timesteps, features)
            input_tensor = np.expand_dims(sequence_log, axis=0)
            
            # Run prediction
            reconstruction = model.predict(input_tensor, verbose=0)
            
            # Compute reconstruction error
            error = float(np.mean(np.square(reconstruction - input_tensor)))
            is_attack = bool(error > threshold)
            
            # Calculate pseudo-confidence metric based on threshold distance
            if is_attack:
                confidence = float(min(1.0, error / threshold))
            else:
                confidence = float(max(0.0, 1.0 - (error / threshold)))
                
            result = {
                "class": "attack" if is_attack else "benign",
                "confidence": confidence,
                "is_attack": is_attack,
                "reconstruction_error": error,
                "threshold": threshold,
                "device_id": src_ip,
                "buffer_warmup_percentage": float((buffer_len / TIMESTEPS) * 100.0)
            }
            
            print(f"[PREDICT] IP: {src_ip} | Error: {error:.6f} | Alert: {'ATTACK' if is_attack else 'BENIGN'} (confidence: {confidence*100:.2f}%)")
            return jsonify(result)
            
        # --- CASE B: Batch of packets or Pre-packaged Sequence (2D array) ---
        else:
            # 2D features
            L, cols = features_arr.shape
            if cols != FEATURE_COUNT:
                if cols < FEATURE_COUNT:
                    features_arr = np.pad(features_arr, ((0, 0), (0, FEATURE_COUNT - cols)), mode='constant')
                else:
                    features_arr = features_arr[:, :FEATURE_COUNT]
                    
            if L < TIMESTEPS:
                # Pad sequence to match timesteps
                sequence = np.pad(features_arr, ((0, TIMESTEPS - L), (0, 0)), mode='edge')
                input_tensor = np.expand_dims(np.log1p(np.abs(sequence)), axis=0)
            else:
                # Create sliding window sequences
                sequences = []
                for i in range(L - TIMESTEPS + 1):
                    sequences.append(features_arr[i:i+TIMESTEPS])
                input_tensor = np.log1p(np.abs(np.array(sequences)))
                
            reconstructions = model.predict(input_tensor, verbose=0)
            errors = np.mean(np.square(reconstructions - input_tensor), axis=(1, 2))
            
            results = []
            for err in errors:
                err_val = float(err)
                is_att = bool(err_val > threshold)
                conf = float(min(1.0, err_val / threshold)) if is_att else float(max(0.0, 1.0 - (err_val / threshold)))
                results.append({
                    "class": "attack" if is_att else "benign",
                    "confidence": conf,
                    "is_attack": is_att,
                    "reconstruction_error": err_val
                })
                
            # If batch, log summary
            attacks_count = sum(r["is_attack"] for r in results)
            print(f"[PREDICT] Batch Predict | Sequences: {len(results)} | Anomaly Detections: {attacks_count}/{len(results)}")
            
            # Return either single dict or list of dicts depending on input
            if len(results) == 1:
                return jsonify(results[0])
            return jsonify(results)
            
    except Exception as e:
        print(f"[ERROR] Prediction error: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route('/predict_batch', methods=['POST'])
def predict_batch():
    """
    Alias endpoint for batch prediction
    """
    return predict()

@app.route('/clear_buffer', methods=['POST'])
def clear_buffer():
    """Clear sliding window buffer for a specific device or all devices"""
    try:
        data = request.get_json() or {}
        src_ip = data.get("device_id", data.get("src_ip", None))
        
        with BUFFER_LOCK:
            if src_ip:
                if src_ip in IP_BUFFERS:
                    IP_BUFFERS[src_ip].clear()
                    msg = f"Cleared buffer for device: {src_ip}"
                else:
                    msg = f"No buffer found for device: {src_ip}"
            else:
                IP_BUFFERS.clear()
                msg = "Cleared all device buffers"
                
        return jsonify({"status": "success", "message": msg})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/info', methods=['GET'])
def info():
    """Get model deployment information"""
    return jsonify({
        "model_type": "Autoencoder-GRU (Sequence Anomaly Detection)",
        "timesteps": TIMESTEPS,
        "expected_features": FEATURE_COUNT,
        "anomaly_threshold": threshold,
        "framework": "TensorFlow " + tf.__version__
    })

@app.route('/', methods=['GET'])
def index():
    """Index information details"""
    return jsonify({
        "service": "IoT Botnet Anomaly Detection API (AE-GRU)",
        "version": "2.0",
        "endpoints": {
            "/": "GET - Welcome & description",
            "/health": "GET - Check health status",
            "/info": "GET - Detailed model info",
            "/predict": "POST - Predict single packet or sequence",
            "/predict_batch": "POST - Predict batch of sequences",
            "/clear_buffer": "POST - Clear sliding window data buffers"
        }
    })

if __name__ == '__main__':
    print("="*55)
    print("IoT AE-GRU BOTNET DETECTION FLASK API SERVICE")
    print("="*55)
    
    # Load model and setup configurations
    success = load_model_and_metadata()
    
    if success:
        print("\n[INFO] Starting Flask server...")
        print("   Listening on all interfaces (0.0.0.0:5000)")
        print("   API Base URL: http://127.0.0.1:5000")
        print("\n   Press Ctrl+C to shutdown\n")
        print("="*55)
        
        # Run Flask app on port 5000
        app.run(host='0.0.0.0', port=5000, debug=False)
    else:
        print("\n[ERROR] Startup failed: Could not load the model files.")
        print("   Please check that the following files exist in " + MODEL_PATH)
        print("   - model_aegru.h5")
        print("   - threshold.json")
        sys.exit(1)
