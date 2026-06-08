const socket = io();

// Chart instances
let distanceChart, eventsChart;

// Initialize charts
function initCharts() {
    const distanceCtx = document.getElementById('distanceChart').getContext('2d');
    const eventsCtx = document.getElementById('eventsChart').getContext('2d');

    distanceChart = new Chart(distanceCtx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [{
                label: 'Distance (cm)',
                data: [],
                borderColor: '#f97316',
                backgroundColor: 'rgba(249, 115, 22, 0.1)',
                tension: 0.4,
                fill: true
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: { labels: { color: '#e0e0e0' } }
            },
            scales: {
                y: { ticks: { color: '#94a3b8' } },
                x: { ticks: { color: '#94a3b8', maxRotation: 45 } }
            }
        }
    });

    eventsChart = new Chart(eventsCtx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [
                {
                    label: 'Flame (1=Detected)',
                    data: [],
                    borderColor: '#f87171',
                    backgroundColor: 'rgba(248, 113, 113, 0.1)',
                    tension: 0.4,
                    fill: false,
                    yAxisID: 'y'
                },
                {
                    label: 'Motion (1=Detected)',
                    data: [],
                    borderColor: '#60a5fa',
                    backgroundColor: 'rgba(96, 165, 250, 0.1)',
                    tension: 0.4,
                    fill: false,
                    yAxisID: 'y'
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: { labels: { color: '#e0e0e0' } }
            },
            scales: {
                y: { min: 0, max: 1, ticks: { stepSize: 1, color: '#94a3b8' } },
                x: { ticks: { color: '#94a3b8', maxRotation: 45 } }
            }
        }
    });
}

// Update dashboard with new sensor data
function updateDashboard(data) {
    // Update stat cards
    document.getElementById('flameValue').textContent = data.flame === 1 ? '🔥 DETECTED' : 'Normal';
    document.getElementById('motionValue').textContent = data.motion === 1 ? '🚶 DETECTED' : 'Normal';
    document.getElementById('distanceValue').textContent = data.distance_cm;

    // Update stat colors
    const flameElem = document.getElementById('flameValue');
    flameElem.style.color = data.flame === 1 ? '#f87171' : '#4ade80';

    const motionElem = document.getElementById('motionValue');
    motionElem.style.color = data.motion === 1 ? '#f87171' : '#4ade80';

    // Update camera image
    if (data.photo_url) {
        const imgElement = document.getElementById('cameraImage');
        imgElement.src = data.photo_url + '?t=' + Date.now();
        imgElement.style.display = 'block';
    }

    // Update charts
    const timeStr = new Date(data.timestamp * 1000).toLocaleTimeString();

    if (distanceChart.data.labels.length > 30) {
        distanceChart.data.labels.shift();
        distanceChart.data.datasets[0].data.shift();
        eventsChart.data.labels.shift();
        eventsChart.data.datasets[0].data.shift();
        eventsChart.data.datasets[1].data.shift();
    }

    distanceChart.data.labels.push(timeStr);
    distanceChart.data.datasets[0].data.push(data.distance_cm);
    distanceChart.update();

    eventsChart.data.labels.push(timeStr);
    eventsChart.data.datasets[0].data.push(data.flame);
    eventsChart.data.datasets[1].data.push(data.motion);
    eventsChart.update();
}

// Add physical alert to list
function addAlert(alert) {
    const alertsDiv = document.getElementById('alertsList');
    const alertItem = document.createElement('div');
    alertItem.className = 'alert-item';
    alertItem.innerHTML = `
        <span>${alert.message}</span>
        <span class="alert-time">${new Date().toLocaleTimeString()}</span>
    `;
    alertsDiv.insertBefore(alertItem, alertsDiv.firstChild);

    while (alertsDiv.children.length > 10) {
        alertsDiv.removeChild(alertsDiv.lastChild);
    }
}

// Add botnet detection alert
// Add botnet detection alert with full details
function addBotnetAlert(alert) {
    const botnetDiv = document.getElementById('botnetAlertsList');
    
    // Remove placeholder if exists
    const placeholder = botnetDiv.querySelector('.alert-placeholder');
    if (placeholder) {
        placeholder.remove();
    }
    
    const alertItem = document.createElement('div');
    alertItem.className = 'alert-item botnet-alert';
    alertItem.style.background = 'rgba(220, 38, 38, 0.3)';
    alertItem.style.borderLeft = '4px solid #ef4444';
    alertItem.style.marginBottom = '10px';
    alertItem.style.padding = '15px';
    alertItem.style.borderRadius = '8px';
    
    // Format total packets with commas
    const totalPackets = alert.total_packets ? alert.total_packets.toLocaleString() : 'N/A';
    
    alertItem.innerHTML = `
        <div style="display: flex; justify-content: space-between; align-items: flex-start;">
            <div style="flex: 1;">
                <strong style="color: #ef4444; font-size: 16px;">🤖 ${alert.attack_type.toUpperCase()} BOTNET ATTACK!</strong>
                <div style="display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; margin-top: 12px; font-size: 13px;">
                    <div><span style="color: #94a3b8;">Target:</span> <strong>${alert.target}:${alert.port}</strong></div>
                    <div><span style="color: #94a3b8;">Attacker IP:</span> <strong>${alert.attacker_ip || 'Multiple spoofed IPs'}</strong></div>
                    <div><span style="color: #94a3b8;">Packet Rate:</span> <strong style="color: #ef4444;">${alert.packet_rate} pps</strong></div>
                    <div><span style="color: #94a3b8;">Protocol:</span> <strong>${alert.protocol || 'UDP Flood'}</strong></div>
                    <div><span style="color: #94a3b8;">Confidence:</span> <strong>${alert.confidence}%</strong></div>
                    <div><span style="color: #94a3b8;">Status:</span> <strong style="color: #ef4444;">${alert.status || 'DETECTED'}</strong></div>
                    ${alert.attack_duration ? `<div><span style="color: #94a3b8;">Duration:</span> <strong>${alert.attack_duration} seconds</strong></div>` : ''}
                    ${alert.total_packets ? `<div><span style="color: #94a3b8;">Total Packets:</span> <strong>${totalPackets}</strong></div>` : ''}
                </div>
            </div>
            <span class="alert-time" style="font-size: 11px;">${new Date(alert.timestamp).toLocaleTimeString()}</span>
        </div>
    `;
    
    botnetDiv.insertBefore(alertItem, botnetDiv.firstChild);
    
    // Keep only last 10 alerts
    while (botnetDiv.children.length > 10) {
        botnetDiv.removeChild(botnetDiv.lastChild);
    }
}

// Load recent readings from API
async function loadRecentReadings() {
    try {
        const response = await fetch('/api/latest?limit=20');
        const readings = await response.json();

        const tbody = document.getElementById('readingsBody');
        tbody.innerHTML = '';

        readings.forEach(reading => {
            const row = tbody.insertRow();
            row.insertCell(0).textContent = new Date(reading.datetime).toLocaleTimeString();
            row.insertCell(1).textContent = reading.flame_detected === 1 ? '🔥' : '✓';
            row.insertCell(2).textContent = reading.motion_detected === 1 ? '🚶' : '✓';
            row.insertCell(3).textContent = `${reading.distance_cm} cm`;
            row.insertCell(4).textContent = reading.is_attack === 1 ? '⚠️' : '✓';
        });
    } catch (err) {
        console.error('Error loading readings:', err);
    }
}

// Load physical alerts from API
async function loadAlerts() {
    try {
        const response = await fetch('/api/alerts?limit=10');
        const alerts = await response.json();

        const alertsDiv = document.getElementById('alertsList');
        alertsDiv.innerHTML = '';

        alerts.forEach(alert => {
            const alertItem = document.createElement('div');
            alertItem.className = 'alert-item';
            alertItem.innerHTML = `
                <span>${alert.message}</span>
                <span class="alert-time">${new Date(alert.datetime).toLocaleTimeString()}</span>
            `;
            alertsDiv.appendChild(alertItem);
        });
    } catch (err) {
        console.error('Error loading alerts:', err);
    }
}

// ============================================
// SOCKET EVENT HANDLERS
// ============================================

socket.on('connect', () => {
    console.log('Connected to server');
    updateMQTTStatus(true);
});

socket.on('disconnect', () => {
    console.log('Disconnected from server');
    updateMQTTStatus(false);
});

// Sensor data from MQTT
socket.on('sensor-data', (data) => {
    updateDashboard(data);
    loadRecentReadings();
});

// Physical sensor alerts
socket.on('alert', (alert) => {
    addAlert(alert);
    loadAlerts();
});

// AI attack alerts (from server.js)
socket.on('attack-alert', (attack) => {
    console.log('Attack alert received:', attack);
    addBotnetAlert({
        attack_type: attack.type,
        confidence: (attack.confidence * 100).toFixed(2),
        packet_rate: 'N/A',
        target: '192.168.0.196',
        port: 1883
    });
});

// Detection alerts from live_monitor.py
socket.on('detection-alert', (alert) => {
    console.log('Detection alert received:', alert);
    addBotnetAlert(alert);
});

// Update MQTT status
function updateMQTTStatus(connected) {
    const statusDiv = document.getElementById('mqttStatus');
    if (connected) {
        statusDiv.innerHTML = '<span class="status-dot connected"></span> MQTT: Connected';
    } else {
        statusDiv.innerHTML = '<span class="status-dot"></span> MQTT: Connecting...';
    }
}

// Load botnet alerts from API on page load
async function loadBotnetAlerts() {
    try {
        const response = await fetch('/api/detection-alerts?limit=10');
        const alerts = await response.json();
        
        const botnetDiv = document.getElementById('botnetAlertsList');
        botnetDiv.innerHTML = '';
        
        if (alerts.length === 0) {
            botnetDiv.innerHTML = '<div class="alert-placeholder">No botnet attacks detected</div>';
        } else {
            alerts.forEach(alert => {
                const alertItem = document.createElement('div');
                alertItem.className = 'alert-item botnet-alert';
                alertItem.style.background = 'rgba(220, 38, 38, 0.3)';
                alertItem.style.borderLeft = '4px solid #ef4444';
                alertItem.style.marginBottom = '10px';
                alertItem.style.padding = '12px';
                alertItem.style.borderRadius = '8px';
                alertItem.innerHTML = `
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <div>
                            <strong style="color: #ef4444;">🤖 ${alert.attack_type.toUpperCase()} BOTNET ATTACK!</strong>
                            <div style="font-size: 12px; color: #94a3b8; margin-top: 4px;">
                                Target: ${alert.target}:${alert.port} | Packet Rate: ${alert.packet_rate} pps | Confidence: ${alert.confidence}%
                            </div>
                        </div>
                        <span class="alert-time">${new Date(alert.timestamp).toLocaleTimeString()}</span>
                    </div>
                `;
                botnetDiv.appendChild(alertItem);
            });
        }
    } catch (err) {
        console.error('Error loading botnet alerts:', err);
    }
}

// Initial load
initCharts();
loadRecentReadings();
loadAlerts();
loadBotnetAlerts();

// Refresh data every 10 seconds
setInterval(() => {
    loadRecentReadings();
    loadAlerts();
    loadBotnetAlerts();
}, 10000);
