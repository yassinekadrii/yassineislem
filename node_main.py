import RPi.GPIO as GPIO
import time
import subprocess
import json
import paho.mqtt.client as mqtt

GPIO.setwarnings(False)
GPIO.setmode(GPIO.BCM)

# Setup sensors
GPIO.setup(22, GPIO.IN)  # Flame
GPIO.setup(5, GPIO.IN)   # PIR
GPIO.setup(11, GPIO.OUT) # Ultrasonic TRIG
GPIO.setup(9, GPIO.IN)   # Ultrasonic ECHO

# MQTT Configuration
MQTT_BROKER = "192.168.0.199"
MQTT_PORT = 1883
MQTT_TOPIC = "iot/sensors"

# Connect to MQTT broker
client = mqtt.Client()
try:
    client.connect(MQTT_BROKER, MQTT_PORT, 60)
    print(f"Connected to MQTT broker at {MQTT_BROKER}")
except Exception as e:
    print(f"MQTT connection failed: {e}")
    print("Will retry on each publish")

def read_ultrasonic():
    GPIO.output(11, False)
    time.sleep(0.05)
    GPIO.output(11, True)
    time.sleep(0.00001)
    GPIO.output(11, False)
    
    pulse_start = time.time()
    pulse_end = time.time()
    
    timeout_start = time.time()
    while GPIO.input(9) == 0:
        pulse_start = time.time()
        if time.time() - timeout_start > 0.1:
            return 0
    while GPIO.input(9) == 1:
        pulse_end = time.time()
        if time.time() - timeout_start > 0.1:
            return 0
    
    duration = pulse_end - pulse_start
    distance = duration * 17150
    if distance > 400 or distance < 2:
        return 0
    return round(distance, 2)

def capture_photo():
    timestamp = int(time.time() * 1000)
    photo_filename = f"photo_{timestamp}.jpg"
    photo_path = f"/home/glitch/iot_node/data/{photo_filename}"
    result = subprocess.run(["rpicam-jpeg", "-o", photo_path, "-n", "-t", "1"], 
                            capture_output=True, text=True)
    if result.returncode == 0:
        return photo_filename  
    return None

print("=== IoT Smart Node Started ===")
print(f"Publishing to MQTT topic: {MQTT_TOPIC}")
print("Press Ctrl+C to stop")

try:
    while True:
        # Read all sensors 
        flame_value = 0 if GPIO.input(22) == 1 else 1
        motion_value = GPIO.input(5)
        distance_value = read_ultrasonic()
        
        # Capture photo
        photo_filename = capture_photo()
        
        # Prepare MQTT message
        payload = {
            "timestamp": time.time(),
            "flame": int(flame_value),
            "motion": int(motion_value),
            "distance_cm": distance_value,
            "photo_filename": photo_filename 
        }
        
        # Publish to MQTT
        try:
            client.publish(MQTT_TOPIC, json.dumps(payload))
            print(f"[{time.strftime('%H:%M:%S')}] Flame:{flame_value} Motion:{motion_value} Distance:{distance_value}cm Photo:{'OK' if photo_filename else 'FAIL'} -> MQTT sent")
        except Exception as e:
            print(f"MQTT publish error: {e}")
           
            try:
                client.connect(MQTT_BROKER, MQTT_PORT, 60)
            except:
                pass
        
        # Wait 5 seconds before next capture
        time.sleep(5)

except KeyboardInterrupt:
    print("\nIoT Smart Node stopped.")
    GPIO.cleanup()
    client.disconnect()
