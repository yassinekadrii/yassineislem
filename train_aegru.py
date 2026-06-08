"""
AE-GRU Anomaly Detection for IoT Botnet Detection
Trains only on BENIGN traffic from N-BaIoT dataset
Detects Mirai and Gafgyt attacks as anomalies
"""

import os
import json
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, precision_score, recall_score, f1_score
import tensorflow as tf
from tensorflow.keras.models import Model
from tensorflow.keras.layers import Input, Dense, GRU, RepeatVector, TimeDistributed
import joblib

print("=" * 60)
print("AE-GRU ANOMALY DETECTION - IoT BOTNET")
print("=" * 60)

# Configuration
DATASET_PATH = r"e:\iot botnet\nbaiot_dataset"
MODELS_PATH = r"e:\iot botnet\ae_gru_model\models"
os.makedirs(MODELS_PATH, exist_ok=True)

TIMESTEPS = 10
LIMIT_SAMPLES = 5000

# ============================================
# STEP 1: LOAD DATASET
# ============================================

print("\n[1] Loading N-BaIoT dataset...")

benign_files = []
mirai_files = []
gafgyt_files = []

for file in os.listdir(DATASET_PATH):
    if file.endswith('.csv'):
        if 'benign' in file.lower():
            benign_files.append(file)
        elif 'mirai' in file.lower():
            mirai_files.append(file)
        elif 'gafgyt' in file.lower():
            gafgyt_files.append(file)

print(f"    Benign files: {len(benign_files)}")
print(f"    Mirai files: {len(mirai_files)}")
print(f"    Gafgyt files: {len(gafgyt_files)}")

# ============================================
# STEP 2: CREATE SEQUENCES FROM BENIGN FILES ONLY
# ============================================

print("\n[2] Creating sequences from BENIGN traffic only...")

def create_sequences_from_file(file_path, timesteps, limit_samples):
    """Load CSV, create sequences, return sequences"""
    df = pd.read_csv(file_path)
    if len(df) > limit_samples:
        df = df.sample(n=limit_samples, random_state=42).sort_index()
    
    # Select numeric columns only
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    df = df[numeric_cols].fillna(0)
    
    # Apply log1p compression
    df_log = np.log1p(np.abs(df))
    
    # Create sequences
    sequences = []
    for i in range(len(df_log) - timesteps + 1):
        sequences.append(df_log.iloc[i:i+timesteps].values)
    
    return np.array(sequences), numeric_cols

# Collect all benign sequences
all_benign_sequences = []
feature_names = None

for file in benign_files[:5]:  # Use first 5 benign files
    print(f"    Processing: {file}")
    seqs, cols = create_sequences_from_file(
        os.path.join(DATASET_PATH, file), TIMESTEPS, LIMIT_SAMPLES
    )
    all_benign_sequences.append(seqs)
    if feature_names is None:
        feature_names = list(cols)

X_benign = np.vstack(all_benign_sequences)
print(f"\n    Total benign sequences: {X_benign.shape}")

# ============================================
# STEP 3: SPLIT BENIGN DATA (Train 80% / Val 20%)
# ============================================

print("\n[3] Splitting benign data...")

split_idx = int(len(X_benign) * 0.8)
X_train = X_benign[:split_idx]
X_val = X_benign[split_idx:]

print(f"    Training sequences: {X_train.shape}")
print(f"    Validation sequences: {X_val.shape}")

# ============================================
# STEP 4: BUILD AE-GRU MODEL
# ============================================

print("\n[4] Building AE-GRU model...")

features = X_train.shape[2]

# Encoder
inputs = Input(shape=(TIMESTEPS, features))
encoded = GRU(64, activation='relu', return_sequences=False)(inputs)
encoded = Dense(32, activation='relu')(encoded)

# Decoder
decoded = RepeatVector(TIMESTEPS)(encoded)
decoded = GRU(64, activation='relu', return_sequences=True)(decoded)
decoded = TimeDistributed(Dense(features))(decoded)

aegru_model = Model(inputs, decoded)
aegru_model.compile(optimizer='adam', loss='mse')

aegru_model.summary()

# ============================================
# STEP 5: TRAIN MODEL
# ============================================

print("\n[5] Training AE-GRU on BENIGN traffic...")

history = aegru_model.fit(
    X_train, X_train,
    validation_data=(X_val, X_val),
    epochs=30,
    batch_size=64,
    verbose=1
)

# ============================================
# STEP 6: SET THRESHOLD ON VALIDATION DATA
# ============================================

print("\n[6] Calculating anomaly threshold...")

val_reconstructions = aegru_model.predict(X_val)
val_errors = np.mean(np.square(val_reconstructions - X_val), axis=(1, 2))

# Use 99th percentile as threshold
threshold = np.percentile(val_errors, 99)
print(f"    Threshold (99th percentile): {threshold:.6f}")
print(f"    Mean validation error: {np.mean(val_errors):.6f}")

# ============================================
# STEP 7: TEST AND EVALUATE WITH DETAILED CLASSIFICATION METRICS
# ============================================

print("\n[7] Preparing test data for evaluation...")

# 7.1 Load benign test data from remaining benign files (unseen in training)
print("    Loading unseen benign test traffic...")
benign_test_sequences = []
for file in benign_files[5:7]:
    print(f"      Loading benign test: {file}")
    try:
        seqs, _ = create_sequences_from_file(
            os.path.join(DATASET_PATH, file), TIMESTEPS, LIMIT_SAMPLES
        )
        benign_test_sequences.append(seqs)
    except Exception as e:
        print(f"      Error: {e}")

if benign_test_sequences:
    X_test_benign = np.vstack(benign_test_sequences)
else:
    X_test_benign = X_val 
print(f"    Unseen benign test sequences: {X_test_benign.shape}")

# 7.2 Load Mirai attack traffic for testing
print("    Loading Mirai attack test traffic...")
mirai_test_sequences = []
for file in mirai_files[:5]: 
    print(f"      Loading Mirai test: {file}")
    try:
        seqs, _ = create_sequences_from_file(
            os.path.join(DATASET_PATH, file), TIMESTEPS, 2000
        )
        mirai_test_sequences.append(seqs)
    except Exception as e:
        print(f"      Error: {e}")

X_test_mirai = np.vstack(mirai_test_sequences)
print(f"    Mirai attack test sequences: {X_test_mirai.shape}")

# 7.3 Load Gafgyt attack traffic for testing
print("    Loading Gafgyt attack test traffic...")
gafgyt_test_sequences = []
for file in gafgyt_files[:5]: 
    print(f"      Loading Gafgyt test: {file}")
    try:
        seqs, _ = create_sequences_from_file(
            os.path.join(DATASET_PATH, file), TIMESTEPS, 2000
        )
        gafgyt_test_sequences.append(seqs)
    except Exception as e:
        print(f"      Error: {e}")

X_test_gafgyt = np.vstack(gafgyt_test_sequences)
print(f"    Gafgyt attack test sequences: {X_test_gafgyt.shape}")

# 7.4 Combine to build a mixed test set
# Benign label is 0, Attack label is 1
X_test = np.vstack([X_test_benign, X_test_mirai, X_test_gafgyt])
y_test = np.array(
    [0] * len(X_test_benign) + 
    [1] * (len(X_test_mirai) + len(X_test_gafgyt))
)
print(f"\n    Total mixed test set: {X_test.shape}")
print(f"      Benign samples (Label 0): {len(X_test_benign)}")
print(f"      Attack samples (Label 1): {len(X_test_mirai) + len(X_test_gafgyt)}")

# 7.5 Predict on test set and compute reconstruction errors
print("\n    Running model predictions on mixed test set...")
test_reconstructions = aegru_model.predict(X_test, batch_size=128)
test_errors = np.mean(np.square(test_reconstructions - X_test), axis=(1, 2))

# Classify as anomaly (1) if error exceeds threshold, else normal (0)
y_pred = (test_errors > threshold).astype(int)

# 7.6 Calculate Metrics
print("\n    Calculating classification metrics...")
acc = accuracy_score(y_test, y_pred)
prec = precision_score(y_test, y_pred)
rec = recall_score(y_test, y_pred)
f1 = f1_score(y_test, y_pred)
cm = confusion_matrix(y_test, y_pred)

# Detailed detection rates
mirai_preds = (np.mean(np.square(aegru_model.predict(X_test_mirai, batch_size=128) - X_test_mirai), axis=(1, 2)) > threshold).astype(int)
mirai_rate = np.mean(mirai_preds)

gafgyt_preds = (np.mean(np.square(aegru_model.predict(X_test_gafgyt, batch_size=128) - X_test_gafgyt), axis=(1, 2)) > threshold).astype(int)
gafgyt_rate = np.mean(gafgyt_preds)

benign_preds = (np.mean(np.square(aegru_model.predict(X_test_benign, batch_size=128) - X_test_benign), axis=(1, 2)) > threshold).astype(int)
false_alarm_rate = np.mean(benign_preds)

# Save metrics report as JSON
metrics_report = {
    "accuracy": float(acc),
    "precision": float(prec),
    "recall": float(rec),
    "f1_score": float(f1),
    "confusion_matrix": {
        "TN": int(cm[0, 0]),
        "FP": int(cm[0, 1]),
        "FN": int(cm[1, 0]),
        "TP": int(cm[1, 1])
    },
    "mirai_detection_rate": float(mirai_rate),
    "gafgyt_detection_rate": float(gafgyt_rate),
    "false_alarm_rate": float(false_alarm_rate),
    "threshold": float(threshold)
}

# ============================================
# STEP 8: SAVE MODEL, PREPROCESSORS AND METRICS
# ============================================

print("\n[8] Saving model, preprocessors and metrics...")

# Save model
model_path = os.path.join(MODELS_PATH, "model_aegru.h5")
aegru_model.save(model_path)
print(f"    Model saved to: {model_path}")

# Save threshold
threshold_path = os.path.join(MODELS_PATH, "threshold.json")
with open(threshold_path, 'w') as f:
    json.dump({"threshold": float(threshold), "percentile": 99}, f, indent=2)
print(f"    Threshold saved to: {threshold_path}")

# Save feature names
features_path = os.path.join(MODELS_PATH, "feature_names.json")
with open(features_path, 'w') as f:
    json.dump(feature_names, f, indent=2)
print(f"    Feature names saved to: {features_path}")

# Save metrics JSON
eval_metrics_path = os.path.join(MODELS_PATH, "evaluation_metrics.json")
with open(eval_metrics_path, 'w') as f:
    json.dump(metrics_report, f, indent=2)
print(f"    Metrics saved to: {eval_metrics_path}")

# Save scaler (for compatibility)
dummy_scaler = StandardScaler()
joblib.dump(dummy_scaler, os.path.join(MODELS_PATH, "scaler.pkl"))

# ============================================
# STEP 9: RESULTS SUMMARY
# ============================================

print("\n" + "=" * 60)
print("AE-GRU TRAINING AND EVALUATION COMPLETED")
print("=" * 60)
print(f"Training sequences:    {X_train.shape[0]}")
print(f"Validation sequences:  {X_val.shape[0]}")
print(f"Test sequences (total): {len(X_test)}")
print(f"  Benign test samples: {len(X_test_benign)}")
print(f"  Attack test samples: {len(X_test_mirai) + len(X_test_gafgyt)}")
print("-" * 60)
print(f"Anomaly threshold:     {threshold:.6f}")
print("-" * 60)
print(f"Classification Metrics:")
print(f"  Accuracy:            {acc:.4%}")
print(f"  Precision:           {prec:.4%}")
print(f"  Recall (Sens.):      {rec:.4%}")
print(f"  F1-Score:            {f1:.4%}")
print(f"  False Alarm Rate:    {false_alarm_rate:.4%}")
print("-" * 60)
print(f"Detection Rates by Attack:")
print(f"  Mirai:               {mirai_rate:.4%}")
print(f"  Gafgyt:              {gafgyt_rate:.4%}")
print("-" * 60)
print(f"Confusion Matrix:")
print(f"                    Predicted Benign    Predicted Anomaly")
print(f"Actual Benign       {cm[0,0]:<19d} {cm[0,1]:<19d} (TN / FP)")
print(f"Actual Anomaly      {cm[1,0]:<19d} {cm[1,1]:<19d} (FN / TP)")
print("=" * 60)
