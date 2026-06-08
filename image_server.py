from flask import Flask, send_file
import os

app = Flask(__name__)

PHOTO_DIR = "/home/glitch/iot_node/data"

@app.route('/photo/<filename>')
def get_photo(filename):
    photo_path = os.path.join(PHOTO_DIR, filename)
    if os.path.exists(photo_path) and filename.endswith('.jpg'):
        return send_file(photo_path, mimetype='image/jpeg')
    return "Photo not found", 404

@app.route('/')
def index():
    return "Image Server Running"

if __name__ == '__main__':
    print("Starting Image Server on port 8080...")
    app.run(host='0.0.0.0', port=8080)
