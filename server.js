const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const mqtt = require('mqtt');
const cors = require('cors');
const path = require('path');
const db = require('./data/init-db');

const app = express();
const server = http.createServer(app);
const io = socketIo(server, {
    cors: {
        origin: "*",
        methods: ["GET", "POST"]
    }
});

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// Configuration
const MQTT_BROKER = 'mqtt://192.168.0.199';
const MQTT_TOPIC = 'iot/sensors';
const PI_IP = '192.168.0.196';
const PI_IMAGE_PORT = 8080;

let mqttClient = null;
let latestReadings = [];
let attackHistory = [];

// Alert thresholds
const alertThresholds = {
    flame: 1,
    motion: 1,
    distance_min: 50
};

// Connect to MQTT
function connectMQTT() {
    mqttClient = mqtt.connect(MQTT_BROKER);
    
    mqttClient.on('connect', () => {
        console.log('✅ Connected to MQTT broker');
        mqttClient.subscribe(MQTT_TOPIC, (err) => {
            if (!err) {
                console.log(`📡 Subscribed to ${MQTT_TOPIC}`);
            }
        });
    });
    
    mqttClient.on('message', async (topic, message) => {
        try {
            const sensorData = JSON.parse(message.toString());
            
            // Convert photo filename to URL
            if (sensorData.photo_filename) {
                sensorData.photo_url = `http://${PI_IP}:${PI_IMAGE_PORT}/photo/${sensorData.photo_filename}`;
            }
            
            console.log('📥 Received from Pi:', sensorData);
            
            // Save raw sensor data to database
            saveToDatabase(sensorData);
            
            // Check physical alerts
            const physicalAlerts = checkPhysicalAlerts(sensorData);
            
            // No AI yet (Phase 3 not done)
            const aiResult = {
                class: 'benign',
                confidence: 0.99,
                is_attack: false
            };
            
            // Combine results
            const enrichedData = {
                ...sensorData,
                ai_classification: aiResult.class,
                ai_confidence: aiResult.confidence,
                is_attack: aiResult.is_attack,
                physical_alerts: physicalAlerts
            };
            
            // Store in memory
            latestReadings.unshift(enrichedData);
            if (latestReadings.length > 100) latestReadings.pop();
            
            // Track attack history
            if (aiResult.is_attack) {
                attackHistory.unshift({
                    timestamp: sensorData.timestamp,
                    attack_type: aiResult.class,
                    confidence: aiResult.confidence,
                    sensor_data: sensorData
                });
                if (attackHistory.length > 50) attackHistory.pop();
                
                console.log(`🚨 ATTACK DETECTED: ${aiResult.class}`);
            }
            
            // Emit to frontend clients
            io.emit('sensor-data', enrichedData);
            
            // Send attack alert if detected
            if (aiResult.is_attack) {
                io.emit('attack-alert', {
                    type: aiResult.class,
                    confidence: aiResult.confidence,
                    timestamp: sensorData.timestamp,
                    sensor_data: sensorData
                });
            }
            
            // Send physical alerts
            physicalAlerts.forEach(alert => {
                io.emit('alert', alert);
            });
            
        } catch (err) {
            console.error('❌ Error processing MQTT message:', err);
        }
    });
    
    mqttClient.on('error', (err) => {
        console.error('❌ MQTT error:', err);
        setTimeout(connectMQTT, 5000);
    });
}

// Save raw sensor data to SQLite
function saveToDatabase(data) {
    try {
        const stmt = db.prepare(`
            INSERT INTO sensor_readings 
            (timestamp, datetime, device_id, ip_address, flame_detected, motion_detected, distance_cm, photo_filename)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `);
        
        stmt.run(
            data.timestamp,
            new Date(data.timestamp * 1000).toISOString(),
            'raspberry_pi_01',
            '192.168.232.100',
            data.flame,
            data.motion,
            data.distance_cm,
            data.photo_filename || null
        );
        
        stmt.finalize();
    } catch (err) {
        console.error('Database insert error:', err.message);
    }
}

// Check physical sensor alerts
function checkPhysicalAlerts(data) {
    let alerts = [];
    
    if (data.flame === alertThresholds.flame) {
        alerts.push({ type: 'FIRE', message: '🔥 FLAME DETECTED! Immediate action required.', severity: 'critical' });
    }
    
    if (data.motion === alertThresholds.motion) {
        alerts.push({ type: 'INTRUSION', message: '🚶 MOTION DETECTED! Unauthorized movement.', severity: 'high' });
    }
    
    if (data.distance_cm < alertThresholds.distance_min && data.distance_cm > 0) {
        alerts.push({ type: 'PROXIMITY', message: `⚠️ OBJECT AT ${data.distance_cm}cm! Collision risk.`, severity: 'medium' });
    }
    
    // Save alerts to database
    alerts.forEach(alert => {
        saveAlert(alert.type, alert.message);
    });
    
    return alerts;
}

function saveAlert(type, message) {
    try {
        const stmt = db.prepare(`
            INSERT INTO alerts (timestamp, datetime, alert_type, message)
            VALUES (?, ?, ?, ?)
        `);
        
        stmt.run(Date.now() / 1000, new Date().toISOString(), type, message);
        stmt.finalize();
    } catch (err) {
        console.error('Alert save error:', err.message);
    }
}

// ============= API ENDPOINTS =============

// Get today's readings with photo URLs
app.get('/api/today', (req, res) => {
    db.all(`
        SELECT * FROM sensor_readings 
        WHERE date(datetime) = date('now')
        ORDER BY timestamp DESC
    `, [], (err, rows) => {
        if (err) {
            res.status(500).json({ error: err.message });
        } else {
            const rowsWithPhotos = rows.map(row => {
                let photo_url = null;
                if (row.photo_filename) {
                    photo_url = `http://${PI_IP}:${PI_IMAGE_PORT}/photo/${row.photo_filename}`;
                }
                return { ...row, photo_url };
            });
            res.json(rowsWithPhotos);
        }
    });
});

// Get all sensor data with photos (last 100 records)
app.get('/api/all-readings', (req, res) => {
    const limit = req.query.limit || 100;
    db.all(`
        SELECT * FROM sensor_readings 
        ORDER BY timestamp DESC 
        LIMIT ?
    `, [limit], (err, rows) => {
        if (err) {
            res.status(500).json({ error: err.message });
        } else {
            const rowsWithPhotos = rows.map(row => {
                let photo_url = null;
                if (row.photo_filename) {
                    photo_url = `http://${PI_IP}:${PI_IMAGE_PORT}/photo/${row.photo_filename}`;
                }
                return { ...row, photo_url };
            });
            res.json(rowsWithPhotos);
        }
    });
});

// Get latest sensor readings
app.get('/api/latest', (req, res) => {
    const limit = req.query.limit || 20;
    db.all(`
        SELECT * FROM sensor_readings 
        ORDER BY timestamp DESC 
        LIMIT ?
    `, [limit], (err, rows) => {
        if (err) {
            res.status(500).json({ error: err.message });
        } else {
            res.json(rows);
        }
    });
});

// Get alerts
app.get('/api/alerts', (req, res) => {
    const limit = req.query.limit || 50;
    db.all(`
        SELECT * FROM alerts 
        ORDER BY timestamp DESC 
        LIMIT ?
    `, [limit], (err, rows) => {
        if (err) {
            res.status(500).json({ error: err.message });
        } else {
            res.json(rows);
        }
    });
});

// Get statistics
app.get('/api/stats', (req, res) => {
    db.get(`
        SELECT 
            COUNT(*) as total_readings,
            AVG(distance_cm) as avg_distance,
            SUM(CASE WHEN flame_detected = 1 THEN 1 ELSE 0 END) as flame_count,
            SUM(CASE WHEN motion_detected = 1 THEN 1 ELSE 0 END) as motion_count,
            SUM(CASE WHEN is_attack = 1 THEN 1 ELSE 0 END) as attack_count
        FROM sensor_readings
        WHERE timestamp > ?
    `, [Date.now() / 1000 - 3600], (err, row) => {
        if (err) {
            res.status(500).json({ error: err.message });
        } else {
            res.json(row);
        }
    });
});

// Get chart data
app.get('/api/chart', (req, res) => {
    const hours = req.query.hours || 24;
    db.all(`
        SELECT 
            datetime,
            distance_cm,
            flame_detected,
            motion_detected,
            is_attack
        FROM sensor_readings
        WHERE timestamp > ?
        ORDER BY timestamp ASC
    `, [Date.now() / 1000 - (hours * 3600)], (err, rows) => {
        if (err) {
            res.status(500).json({ error: err.message });
        } else {
            res.json(rows);
        }
    });
});

// Resolve alert
app.post('/api/alerts/:id/resolve', (req, res) => {
    db.run(`
        UPDATE alerts SET is_resolved = 1 WHERE id = ?
    `, [req.params.id], function(err) {
        if (err) {
            res.status(500).json({ error: err.message });
        } else {
            res.json({ updated: this.changes });
        }
    });
});

// Get attack history
app.get('/api/attack-history', (req, res) => {
    res.json(attackHistory);
});

// Health check
app.get('/api/health', (req, res) => {
    res.json({
        status: 'ok',
        mqtt_connected: mqttClient ? mqttClient.connected : false,
        attacks_detected: attackHistory.length
    });
});

// Start server
const PORT = 3001;
server.listen(PORT, () => {
    console.log(`\n🚀 Server running on http://localhost:${PORT}`);
    console.log(`📊 Dashboard: http://localhost:${PORT}`);
    console.log(`📡 MQTT Broker: ${MQTT_BROKER}`);
    console.log(`📷 Camera Feed: http://${PI_IP}:${PI_IMAGE_PORT}`);
    console.log(`📸 Today's Data: http://localhost:${PORT}/today.html`);
    console.log(`📸 All Data: http://localhost:${PORT}/gallery.html`);
    console.log('\n' + '='.repeat(50));
    connectMQTT();
});

// Graceful shutdown
process.on('SIGINT', () => {
    console.log('\n🛑 Shutting down...');
    if (mqttClient) mqttClient.end();
    db.close();
    server.close();
    process.exit();
});
