#!/usr/bin/env python3
"""
Heimnetz Security Agent
Haupteinstiegspunkt für den Sicherheits-Agenten
"""

import argparse
import logging
import os
import signal
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import yaml
from apscheduler.schedulers.background import BackgroundScheduler

from scanner import NetworkScanner, IntrusionDetector, BandwidthMonitor
from alerts import AlertManager
from api import create_app

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout)
    ]
)

logger = logging.getLogger(__name__)


class HeimnetzSecurityAgent:
    """
    Main Security Agent class
    Orchestrates all security monitoring components
    """
    
    def __init__(self, config_path: str = "config/config.yaml"):
        """
        Initialize the security agent
        
        Args:
            config_path: Path to configuration file
        """
        self.config = self._load_config(config_path)
        self.running = False
        
        # Initialize components
        logger.info("🔧 Initialisiere Komponenten...")
        
        network_config = self.config.get("network", {})
        self.scanner = NetworkScanner(
            subnet=network_config.get("subnet", "192.168.1.0/24"),
            interface=network_config.get("interface", "")
        )
        
        ids_config = self.config.get("ids", {})
        thresholds = ids_config.get("thresholds", {})
        self.ids = IntrusionDetector(
            port_scan_threshold=thresholds.get("port_scan_ports", 20),
            port_scan_window=thresholds.get("port_scan_window", 10),
            arp_spoofing_detection=thresholds.get("arp_spoofing_detection", True)
        )
        
        self.bandwidth_monitor = BandwidthMonitor(
            interface=network_config.get("interface", "")
        )
        
        self.alert_manager = AlertManager(
            self.config.get("alerts", {})
        )
        
        # Register IDS alert callback
        self.ids.register_alert_callback(self._on_alert)
        
        # Add trusted devices from config
        for device in network_config.get("trusted_devices", []):
            mac = device.get("mac", "").upper()
            if mac:
                self.ids.add_trusted_device(mac)
                logger.info(f"✅ Vertrauenswürdiges Gerät: {device.get('name', mac)}")
        
        # Initialize scheduler
        self.scheduler = BackgroundScheduler()
        
        # Create Flask app
        self.app, self.socketio = create_app(
            scanner=self.scanner,
            ids=self.ids,
            bandwidth_monitor=self.bandwidth_monitor,
            alert_manager=self.alert_manager,
            config=self.config
        )
        
        logger.info("✅ Komponenten initialisiert")
    
    def _load_config(self, config_path: str) -> dict:
        """Load configuration from YAML file"""
        path = Path(config_path)
        
        if not path.exists():
            logger.warning(f"Konfigurationsdatei nicht gefunden: {config_path}")
            logger.info("Verwende Standardkonfiguration")
            return self._default_config()
        
        with open(path, 'r') as f:
            config = yaml.safe_load(f)
        
        logger.info(f"✅ Konfiguration geladen: {config_path}")
        return config
    
    def _default_config(self) -> dict:
        """Return default configuration"""
        return {
            "network": {
                "subnet": "192.168.1.0/24",
                "interface": "",
                "trusted_devices": []
            },
            "scanning": {
                "network_interval": 60,
                "port_scan_interval": 300,
                "bandwidth_interval": 10,
                "deep_scan_interval": 3600
            },
            "ids": {
                "enabled": True,
                "thresholds": {
                    "new_device_alert": True,
                    "port_scan_ports": 20,
                    "port_scan_window": 10,
                    "arp_spoofing_detection": True,
                    "unusual_traffic_mb": 500
                }
            },
            "bandwidth": {
                "enabled": True,
                "qos_recommendations": True,
                "identify_bandwidth_hogs": True,
                "top_devices": 10
            },
            "alerts": {
                "local": {"enabled": True, "sound": True}
            },
            "dashboard": {
                "host": "0.0.0.0",
                "port": 8080,
                "auth": {
                    "enabled": True,
                    "username": "admin",
                    "password": "heimnetz-secure-2024"
                }
            },
            "logging": {
                "level": "INFO",
                "retention_days": 30,
                "path": "/data/logs"
            }
        }
    
    def _on_alert(self, alert: dict):
        """Handle incoming alerts"""
        logger.warning(f"🚨 ALERT: {alert.get('message')}")
        
        # Send through alert manager
        self.alert_manager.send_alert(alert)
        
        # Emit via WebSocket
        if hasattr(self, 'socketio'):
            self.socketio.emit('alert', alert)
    
    def _scheduled_network_scan(self):
        """Scheduled network scan task"""
        logger.info("🔍 Starte geplanten Netzwerk-Scan...")
        
        try:
            result = self.scanner.full_scan()
            
            logger.info(
                f"✅ Scan abgeschlossen: {result['total_devices']} Geräte gefunden, "
                f"{result['new_devices']} neu"
            )
            
            # Process new devices
            for device in result.get("new_device_list", []):
                if self.config.get("ids", {}).get("thresholds", {}).get("new_device_alert", True):
                    self.ids.check_new_device(
                        device["mac"],
                        device["ip"],
                        device.get("vendor", "Unknown")
                    )
                
                # Check for dangerous ports
                open_ports = [p["port"] for p in device.get("open_ports", [])]
                self.ids.check_dangerous_ports(device["ip"], open_ports)
            
            # Emit via WebSocket
            self.socketio.emit('scan_complete', result)
            
        except Exception as e:
            logger.error(f"❌ Fehler beim Netzwerk-Scan: {e}")
    
    def _scheduled_bandwidth_check(self):
        """Scheduled bandwidth check task"""
        try:
            result = self.bandwidth_monitor.calculate_bandwidth()
            
            # Check for unusual traffic
            threshold = self.config.get("ids", {}).get("thresholds", {}).get(
                "unusual_traffic_mb", 500
            )
            
            download_mbps = result.get("download_mbps", 0)
            if download_mbps > threshold:
                self.ids.check_unusual_traffic(
                    "network",
                    int(download_mbps * 1_000_000 / 8),  # Convert to bytes
                    threshold
                )
            
            # Emit via WebSocket
            self.socketio.emit('bandwidth_update', result)
            
        except Exception as e:
            logger.error(f"❌ Fehler bei Bandbreiten-Prüfung: {e}")
    
    def start(self):
        """Start the security agent"""
        logger.info("🚀 Starte Heimnetz Security Agent...")
        
        self.running = True
        
        # Setup scheduled tasks
        scanning_config = self.config.get("scanning", {})
        
        self.scheduler.add_job(
            self._scheduled_network_scan,
            'interval',
            seconds=scanning_config.get("network_interval", 60),
            id='network_scan'
        )
        
        self.scheduler.add_job(
            self._scheduled_bandwidth_check,
            'interval',
            seconds=scanning_config.get("bandwidth_interval", 10),
            id='bandwidth_check'
        )
        
        self.scheduler.start()
        
        # Run initial scan
        logger.info("🔍 Führe initialen Netzwerk-Scan durch...")
        self._scheduled_network_scan()
        
        # Start web server
        dashboard_config = self.config.get("dashboard", {})
        host = dashboard_config.get("host", "0.0.0.0")
        port = dashboard_config.get("port", 8080)
        
        logger.info(f"🌐 Web-Dashboard verfügbar auf: http://{host}:{port}")
        
        if dashboard_config.get("auth", {}).get("enabled", False):
            logger.info(f"🔐 Anmeldung erforderlich: {dashboard_config['auth']['username']}")
        
        # Run Flask app
        self.socketio.run(
            self.app,
            host=host,
            port=port,
            debug=False,
            use_reloader=False
        )
    
    def stop(self):
        """Stop the security agent"""
        logger.info("🛑 Stoppe Heimnetz Security Agent...")
        
        self.running = False
        self.scheduler.shutdown(wait=False)
        
        logger.info("✅ Agent gestoppt")


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='Heimnetz Security Agent - Schützt dein Heimnetzwerk'
    )
    
    parser.add_argument(
        '-c', '--config',
        default='config/config.yaml',
        help='Pfad zur Konfigurationsdatei (default: config/config.yaml)'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Ausführliche Ausgabe'
    )
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # ASCII Banner
    print("""
    ╔═══════════════════════════════════════════════════════════╗
    ║                                                           ║
    ║   🔒 HEIMNETZ SECURITY AGENT                              ║
    ║                                                           ║
    ║   Schützt dein Heimnetzwerk vor Bedrohungen               ║
    ║                                                           ║
    ╚═══════════════════════════════════════════════════════════╝
    """)
    
    # Create and start agent
    agent = HeimnetzSecurityAgent(config_path=args.config)
    
    # Handle shutdown signals
    def signal_handler(signum, frame):
        logger.info("Shutdown-Signal empfangen...")
        agent.stop()
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # Start agent
    agent.start()


if __name__ == '__main__':
    main()
