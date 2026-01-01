"""
API Server Module
Flask-basierte REST API für das Dashboard
"""

import functools
import os
from datetime import datetime
from typing import Any
import logging

from flask import Flask, jsonify, request, render_template, send_from_directory
from flask_cors import CORS
from flask_socketio import SocketIO, emit

logger = logging.getLogger(__name__)


def create_app(
    scanner,
    ids,
    bandwidth_monitor,
    alert_manager,
    config: dict
) -> tuple[Flask, SocketIO]:
    """
    Create and configure the Flask application
    
    Args:
        scanner: NetworkScanner instance
        ids: IntrusionDetector instance
        bandwidth_monitor: BandwidthMonitor instance
        alert_manager: AlertManager instance
        config: Application configuration
    
    Returns:
        Tuple of (Flask app, SocketIO instance)
    """
    app = Flask(
        __name__,
        static_folder='../static',
        template_folder='../templates'
    )
    
    app.config['SECRET_KEY'] = os.urandom(32).hex()
    
    CORS(app)
    socketio = SocketIO(app, cors_allowed_origins="*", async_mode='gevent')
    
    # Authentication decorator
    def require_auth(f):
        @functools.wraps(f)
        def decorated(*args, **kwargs):
            auth_config = config.get("dashboard", {}).get("auth", {})
            
            if not auth_config.get("enabled", False):
                return f(*args, **kwargs)
            
            auth = request.authorization
            
            if not auth:
                return jsonify({"error": "Authentifizierung erforderlich"}), 401
            
            if (auth.username == auth_config.get("username") and
                auth.password == auth_config.get("password")):
                return f(*args, **kwargs)
            
            return jsonify({"error": "Ungültige Anmeldedaten"}), 401
        
        return decorated
    
    # ==================== ROUTES ====================
    
    @app.route('/')
    @require_auth
    def index():
        """Render dashboard"""
        return render_template('dashboard.html')
    
    @app.route('/static/<path:filename>')
    def serve_static(filename):
        """Serve static files"""
        return send_from_directory(app.static_folder, filename)
    
    # ==================== API ROUTES ====================
    
    @app.route('/api/status')
    @require_auth
    def get_status():
        """Get overall system status"""
        return jsonify({
            "timestamp": datetime.now().isoformat(),
            "status": "online",
            "version": "1.0.0",
            "network": {
                "last_scan": scanner.last_scan.isoformat() if scanner.last_scan else None,
                "total_devices": len(scanner.known_devices)
            },
            "threats": ids.get_threat_summary(),
            "bandwidth": bandwidth_monitor.get_summary()
        })
    
    @app.route('/api/devices')
    @require_auth
    def get_devices():
        """Get all known devices"""
        return jsonify(scanner.get_device_status())
    
    @app.route('/api/devices/<mac>')
    @require_auth
    def get_device(mac: str):
        """Get specific device by MAC"""
        device = scanner.known_devices.get(mac.upper())
        
        if device:
            return jsonify(device)
        
        return jsonify({"error": "Gerät nicht gefunden"}), 404
    
    @app.route('/api/devices/<mac>/trust', methods=['POST'])
    @require_auth
    def trust_device(mac: str):
        """Mark device as trusted"""
        ids.add_trusted_device(mac.upper())
        return jsonify({"success": True, "message": f"Gerät {mac} als vertrauenswürdig markiert"})
    
    @app.route('/api/scan', methods=['POST'])
    @require_auth
    def trigger_scan():
        """Trigger manual network scan"""
        result = scanner.full_scan()
        
        # Check for new devices
        for device in result.get("new_device_list", []):
            ids.check_new_device(
                device["mac"],
                device["ip"],
                device.get("vendor", "Unknown")
            )
            
            # Check for dangerous ports
            open_ports = [p["port"] for p in device.get("open_ports", [])]
            ids.check_dangerous_ports(device["ip"], open_ports)
        
        # Emit via WebSocket
        socketio.emit('scan_complete', result)
        
        return jsonify(result)
    
    @app.route('/api/alerts')
    @require_auth
    def get_alerts():
        """Get recent alerts"""
        limit = request.args.get('limit', 100, type=int)
        level = request.args.get('level')
        alert_type = request.args.get('type')
        
        alerts = ids.get_alerts(limit=limit, level=level, alert_type=alert_type)
        
        return jsonify({
            "timestamp": datetime.now().isoformat(),
            "total": len(alerts),
            "alerts": alerts
        })
    
    @app.route('/api/threats')
    @require_auth
    def get_threats():
        """Get threat summary"""
        return jsonify(ids.get_threat_summary())
    
    @app.route('/api/bandwidth')
    @require_auth
    def get_bandwidth():
        """Get current bandwidth usage"""
        return jsonify(bandwidth_monitor.calculate_bandwidth())
    
    @app.route('/api/bandwidth/history')
    @require_auth
    def get_bandwidth_history():
        """Get bandwidth history"""
        minutes = request.args.get('minutes', 60, type=int)
        return jsonify({
            "timestamp": datetime.now().isoformat(),
            "minutes": minutes,
            "history": bandwidth_monitor.get_bandwidth_history(minutes)
        })
    
    @app.route('/api/bandwidth/top')
    @require_auth
    def get_top_bandwidth():
        """Get top bandwidth users"""
        return jsonify({
            "timestamp": datetime.now().isoformat(),
            "devices": bandwidth_monitor.get_top_bandwidth_users()
        })
    
    @app.route('/api/recommendations')
    @require_auth
    def get_recommendations():
        """Get optimization recommendations"""
        return jsonify({
            "timestamp": datetime.now().isoformat(),
            "recommendations": bandwidth_monitor.get_qos_recommendations()
        })
    
    @app.route('/api/test-alerts', methods=['POST'])
    @require_auth
    def test_alerts():
        """Send test notification"""
        result = alert_manager.test_notifications()
        return jsonify(result)
    
    # ==================== WEBSOCKET EVENTS ====================
    
    @socketio.on('connect')
    def handle_connect():
        """Handle WebSocket connection"""
        logger.info("Client connected via WebSocket")
        emit('connected', {
            "message": "Verbunden mit Heimnetz Security Agent",
            "timestamp": datetime.now().isoformat()
        })
    
    @socketio.on('disconnect')
    def handle_disconnect():
        """Handle WebSocket disconnection"""
        logger.info("Client disconnected")
    
    @socketio.on('request_status')
    def handle_status_request():
        """Handle status request via WebSocket"""
        emit('status_update', {
            "timestamp": datetime.now().isoformat(),
            "devices": len(scanner.known_devices),
            "threats": ids.get_threat_summary(),
            "bandwidth": bandwidth_monitor.get_summary()
        })
    
    # ==================== ERROR HANDLERS ====================
    
    @app.errorhandler(404)
    def not_found(e):
        return jsonify({"error": "Nicht gefunden"}), 404
    
    @app.errorhandler(500)
    def server_error(e):
        return jsonify({"error": "Interner Serverfehler"}), 500
    
    return app, socketio
