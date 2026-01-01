"""
Intrusion Detection System Module
Erkennt verdächtige Aktivitäten im Netzwerk
"""

import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Callable, Optional
import logging

logger = logging.getLogger(__name__)


class ThreatLevel:
    """Threat severity levels"""
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IntrusionDetector:
    """
    Intrusion Detection System for home networks
    Detects various attack patterns and suspicious activities
    """
    
    def __init__(
        self,
        port_scan_threshold: int = 20,
        port_scan_window: int = 10,
        arp_spoofing_detection: bool = True
    ):
        """
        Initialize the IDS
        
        Args:
            port_scan_threshold: Number of ports accessed to trigger alert
            port_scan_window: Time window in seconds for port scan detection
            arp_spoofing_detection: Enable ARP spoofing detection
        """
        self.port_scan_threshold = port_scan_threshold
        self.port_scan_window = port_scan_window
        self.arp_spoofing_detection = arp_spoofing_detection
        
        # Tracking data
        self.port_access_log: dict[str, list[tuple[int, datetime]]] = defaultdict(list)
        self.ip_mac_mapping: dict[str, str] = {}
        self.mac_ip_history: dict[str, list[str]] = defaultdict(list)
        self.alerts: list[dict] = []
        self.known_devices: set[str] = set()
        
        # Callbacks
        self.alert_callbacks: list[Callable] = []
        
        self._lock = threading.Lock()
        
    def register_alert_callback(self, callback: Callable):
        """Register a callback function to be called on alerts"""
        self.alert_callbacks.append(callback)
    
    def _trigger_alert(self, alert: dict):
        """Trigger alert and notify callbacks"""
        with self._lock:
            self.alerts.append(alert)
            
            # Keep only last 1000 alerts
            if len(self.alerts) > 1000:
                self.alerts = self.alerts[-1000:]
        
        logger.warning(f"ALERT: {alert['type']} - {alert['message']}")
        
        for callback in self.alert_callbacks:
            try:
                callback(alert)
            except Exception as e:
                logger.error(f"Alert callback error: {e}")
    
    def check_new_device(self, mac: str, ip: str, vendor: str = "Unknown") -> Optional[dict]:
        """
        Check if a device is new to the network
        
        Args:
            mac: MAC address
            ip: IP address
            vendor: Device vendor
        
        Returns:
            Alert dict if new device, None otherwise
        """
        with self._lock:
            if mac not in self.known_devices:
                self.known_devices.add(mac)
                
                alert = {
                    "id": f"new_device_{mac}_{datetime.now().timestamp()}",
                    "type": "new_device",
                    "level": ThreatLevel.MEDIUM,
                    "timestamp": datetime.now().isoformat(),
                    "mac": mac,
                    "ip": ip,
                    "vendor": vendor,
                    "message": f"Neues Gerät im Netzwerk entdeckt: {ip} ({mac}) - {vendor}",
                    "recommendation": "Überprüfe, ob dieses Gerät autorisiert ist."
                }
                
                self._trigger_alert(alert)
                return alert
                
        return None
    
    def check_port_scan(self, source_ip: str, target_port: int) -> Optional[dict]:
        """
        Detect port scanning activity
        
        Args:
            source_ip: IP that accessed the port
            target_port: Port that was accessed
        
        Returns:
            Alert dict if port scan detected, None otherwise
        """
        now = datetime.now()
        cutoff = now - timedelta(seconds=self.port_scan_window)
        
        with self._lock:
            # Add current access
            self.port_access_log[source_ip].append((target_port, now))
            
            # Clean old entries
            self.port_access_log[source_ip] = [
                (port, ts) for port, ts in self.port_access_log[source_ip]
                if ts > cutoff
            ]
            
            # Count unique ports
            recent_ports = set(
                port for port, ts in self.port_access_log[source_ip]
            )
            
            if len(recent_ports) >= self.port_scan_threshold:
                alert = {
                    "id": f"port_scan_{source_ip}_{now.timestamp()}",
                    "type": "port_scan",
                    "level": ThreatLevel.HIGH,
                    "timestamp": now.isoformat(),
                    "source_ip": source_ip,
                    "ports_scanned": len(recent_ports),
                    "window_seconds": self.port_scan_window,
                    "message": f"Port-Scan erkannt von {source_ip}: {len(recent_ports)} Ports in {self.port_scan_window}s",
                    "recommendation": "Möglicher Angriff! Gerät isolieren oder blockieren."
                }
                
                self._trigger_alert(alert)
                
                # Reset counter to avoid duplicate alerts
                self.port_access_log[source_ip] = []
                
                return alert
                
        return None
    
    def check_arp_spoofing(self, ip: str, mac: str) -> Optional[dict]:
        """
        Detect ARP spoofing attacks
        
        Args:
            ip: IP address
            mac: MAC address
        
        Returns:
            Alert dict if ARP spoofing detected, None otherwise
        """
        if not self.arp_spoofing_detection:
            return None
            
        with self._lock:
            # Check if IP was previously associated with different MAC
            if ip in self.ip_mac_mapping:
                previous_mac = self.ip_mac_mapping[ip]
                
                if previous_mac != mac:
                    alert = {
                        "id": f"arp_spoof_{ip}_{datetime.now().timestamp()}",
                        "type": "arp_spoofing",
                        "level": ThreatLevel.CRITICAL,
                        "timestamp": datetime.now().isoformat(),
                        "ip": ip,
                        "current_mac": mac,
                        "previous_mac": previous_mac,
                        "message": f"ARP-Spoofing erkannt! IP {ip} wechselte von {previous_mac} zu {mac}",
                        "recommendation": "KRITISCH: Möglicher Man-in-the-Middle Angriff! Netzwerk sofort überprüfen!"
                    }
                    
                    self._trigger_alert(alert)
                    return alert
            
            # Update mapping
            self.ip_mac_mapping[ip] = mac
            
            # Track IP history for MAC
            if ip not in self.mac_ip_history[mac]:
                self.mac_ip_history[mac].append(ip)
                
        return None
    
    def check_unusual_traffic(
        self,
        source_ip: str,
        bytes_per_minute: int,
        threshold_mb: int = 500
    ) -> Optional[dict]:
        """
        Detect unusual traffic patterns
        
        Args:
            source_ip: Source IP address
            bytes_per_minute: Bytes transferred per minute
            threshold_mb: Threshold in MB per minute
        
        Returns:
            Alert dict if unusual traffic detected, None otherwise
        """
        mb_per_minute = bytes_per_minute / (1024 * 1024)
        
        if mb_per_minute >= threshold_mb:
            alert = {
                "id": f"unusual_traffic_{source_ip}_{datetime.now().timestamp()}",
                "type": "unusual_traffic",
                "level": ThreatLevel.MEDIUM,
                "timestamp": datetime.now().isoformat(),
                "source_ip": source_ip,
                "traffic_mb_per_min": round(mb_per_minute, 2),
                "threshold_mb": threshold_mb,
                "message": f"Ungewöhnlich hoher Traffic von {source_ip}: {mb_per_minute:.2f} MB/min",
                "recommendation": "Prüfe, ob dieses Gerät große Datenmengen überträgt (Updates, Downloads, etc.)"
            }
            
            self._trigger_alert(alert)
            return alert
            
        return None
    
    def check_dangerous_ports(self, ip: str, open_ports: list[int]) -> list[dict]:
        """
        Check for dangerous open ports
        
        Args:
            ip: IP address
            open_ports: List of open ports
        
        Returns:
            List of alerts for dangerous ports
        """
        dangerous_ports = {
            23: ("Telnet", "Telnet ist unverschlüsselt und unsicher!"),
            21: ("FTP", "FTP ist unverschlüsselt. Nutze SFTP stattdessen."),
            3389: ("RDP", "RDP ist ein häufiges Angriffsziel."),
            445: ("SMB", "SMB ist ein häufiges Angriffsziel für Ransomware."),
            139: ("NetBIOS", "NetBIOS kann sensible Informationen preisgeben."),
            1433: ("MSSQL", "Datenbank sollte nicht direkt erreichbar sein."),
            3306: ("MySQL", "Datenbank sollte nicht direkt erreichbar sein."),
            5432: ("PostgreSQL", "Datenbank sollte nicht direkt erreichbar sein."),
        }
        
        alerts = []
        
        for port in open_ports:
            if port in dangerous_ports:
                service, warning = dangerous_ports[port]
                
                alert = {
                    "id": f"dangerous_port_{ip}_{port}_{datetime.now().timestamp()}",
                    "type": "dangerous_port",
                    "level": ThreatLevel.HIGH if port == 23 else ThreatLevel.MEDIUM,
                    "timestamp": datetime.now().isoformat(),
                    "ip": ip,
                    "port": port,
                    "service": service,
                    "message": f"Gefährlicher Port offen auf {ip}: {port} ({service})",
                    "recommendation": warning
                }
                
                self._trigger_alert(alert)
                alerts.append(alert)
                
        return alerts
    
    def get_alerts(
        self,
        limit: int = 100,
        level: Optional[str] = None,
        alert_type: Optional[str] = None
    ) -> list[dict]:
        """
        Get recent alerts
        
        Args:
            limit: Maximum number of alerts to return
            level: Filter by threat level
            alert_type: Filter by alert type
        
        Returns:
            List of alerts
        """
        with self._lock:
            alerts = self.alerts.copy()
        
        if level:
            alerts = [a for a in alerts if a.get("level") == level]
            
        if alert_type:
            alerts = [a for a in alerts if a.get("type") == alert_type]
        
        # Return most recent first
        return sorted(
            alerts,
            key=lambda x: x.get("timestamp", ""),
            reverse=True
        )[:limit]
    
    def get_threat_summary(self) -> dict:
        """Get summary of current threat status"""
        with self._lock:
            alerts = self.alerts.copy()
        
        # Count by level
        level_counts = defaultdict(int)
        type_counts = defaultdict(int)
        
        for alert in alerts:
            level_counts[alert.get("level", "unknown")] += 1
            type_counts[alert.get("type", "unknown")] += 1
        
        # Determine overall threat level
        if level_counts.get(ThreatLevel.CRITICAL, 0) > 0:
            overall = ThreatLevel.CRITICAL
        elif level_counts.get(ThreatLevel.HIGH, 0) > 0:
            overall = ThreatLevel.HIGH
        elif level_counts.get(ThreatLevel.MEDIUM, 0) > 0:
            overall = ThreatLevel.MEDIUM
        elif level_counts.get(ThreatLevel.LOW, 0) > 0:
            overall = ThreatLevel.LOW
        else:
            overall = ThreatLevel.INFO
        
        return {
            "timestamp": datetime.now().isoformat(),
            "overall_threat_level": overall,
            "total_alerts": len(alerts),
            "alerts_by_level": dict(level_counts),
            "alerts_by_type": dict(type_counts),
            "known_devices": len(self.known_devices)
        }
    
    def add_trusted_device(self, mac: str):
        """Add a device to trusted list"""
        with self._lock:
            self.known_devices.add(mac.upper())
