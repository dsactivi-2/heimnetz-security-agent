"""
Bandwidth Monitor Module
Überwacht die Bandbreitennutzung im Netzwerk
"""

import subprocess
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Optional
import logging

logger = logging.getLogger(__name__)


class BandwidthMonitor:
    """
    Monitors network bandwidth usage per device
    Identifies bandwidth hogs and provides optimization recommendations
    """
    
    def __init__(self, interface: str = ""):
        """
        Initialize bandwidth monitor
        
        Args:
            interface: Network interface to monitor (empty for auto-detect)
        """
        self.interface = interface or self._detect_interface()
        self.device_stats: dict[str, dict] = defaultdict(lambda: {
            "bytes_in": 0,
            "bytes_out": 0,
            "packets_in": 0,
            "packets_out": 0,
            "first_seen": None,
            "last_seen": None,
            "history": []
        })
        self.history: list[dict] = []
        self._lock = threading.Lock()
        
    def _detect_interface(self) -> str:
        """Auto-detect the primary network interface"""
        try:
            result = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            # Parse output like: "default via 192.168.1.1 dev eth0"
            for part in result.stdout.split():
                if part.startswith("eth") or part.startswith("en"):
                    return part
                    
            # Fallback
            return "eth0"
            
        except Exception:
            return "eth0"
    
    def get_interface_stats(self) -> dict:
        """Get current interface statistics"""
        stats = {
            "interface": self.interface,
            "timestamp": datetime.now().isoformat(),
            "bytes_in": 0,
            "bytes_out": 0,
            "packets_in": 0,
            "packets_out": 0,
            "errors_in": 0,
            "errors_out": 0
        }
        
        try:
            # Read from /sys/class/net/
            base_path = f"/sys/class/net/{self.interface}/statistics"
            
            with open(f"{base_path}/rx_bytes") as f:
                stats["bytes_in"] = int(f.read().strip())
            with open(f"{base_path}/tx_bytes") as f:
                stats["bytes_out"] = int(f.read().strip())
            with open(f"{base_path}/rx_packets") as f:
                stats["packets_in"] = int(f.read().strip())
            with open(f"{base_path}/tx_packets") as f:
                stats["packets_out"] = int(f.read().strip())
            with open(f"{base_path}/rx_errors") as f:
                stats["errors_in"] = int(f.read().strip())
            with open(f"{base_path}/tx_errors") as f:
                stats["errors_out"] = int(f.read().strip())
                
        except FileNotFoundError:
            logger.warning(f"Interface {self.interface} not found")
        except Exception as e:
            logger.error(f"Error reading interface stats: {e}")
            
        return stats
    
    def calculate_bandwidth(self, interval: float = 1.0) -> dict:
        """
        Calculate current bandwidth usage
        
        Args:
            interval: Measurement interval in seconds
        
        Returns:
            Bandwidth statistics
        """
        # Get initial stats
        stats1 = self.get_interface_stats()
        time.sleep(interval)
        stats2 = self.get_interface_stats()
        
        # Calculate rates
        bytes_in_rate = (stats2["bytes_in"] - stats1["bytes_in"]) / interval
        bytes_out_rate = (stats2["bytes_out"] - stats1["bytes_out"]) / interval
        
        result = {
            "timestamp": datetime.now().isoformat(),
            "interface": self.interface,
            "download_bps": bytes_in_rate,
            "upload_bps": bytes_out_rate,
            "download_mbps": round(bytes_in_rate * 8 / 1_000_000, 2),
            "upload_mbps": round(bytes_out_rate * 8 / 1_000_000, 2),
            "total_downloaded_gb": round(stats2["bytes_in"] / 1_000_000_000, 2),
            "total_uploaded_gb": round(stats2["bytes_out"] / 1_000_000_000, 2),
            "packets_in_rate": (stats2["packets_in"] - stats1["packets_in"]) / interval,
            "packets_out_rate": (stats2["packets_out"] - stats1["packets_out"]) / interval
        }
        
        # Store in history
        with self._lock:
            self.history.append(result)
            # Keep only last hour of data (at 10s intervals = 360 entries)
            if len(self.history) > 360:
                self.history = self.history[-360:]
        
        return result
    
    def get_top_bandwidth_users(self) -> list[dict]:
        """
        Get devices using the most bandwidth
        Note: Requires packet capture capabilities
        
        Returns:
            List of devices sorted by bandwidth usage
        """
        with self._lock:
            # Sort by total bytes (in + out)
            devices = []
            for ip, stats in self.device_stats.items():
                total_bytes = stats["bytes_in"] + stats["bytes_out"]
                devices.append({
                    "ip": ip,
                    "bytes_in": stats["bytes_in"],
                    "bytes_out": stats["bytes_out"],
                    "total_bytes": total_bytes,
                    "total_mb": round(total_bytes / 1_000_000, 2),
                    "packets_in": stats["packets_in"],
                    "packets_out": stats["packets_out"],
                    "first_seen": stats["first_seen"],
                    "last_seen": stats["last_seen"]
                })
            
            return sorted(devices, key=lambda x: x["total_bytes"], reverse=True)
    
    def get_qos_recommendations(self) -> list[dict]:
        """
        Generate QoS recommendations based on traffic patterns
        
        Returns:
            List of QoS recommendations
        """
        recommendations = []
        
        # Analyze history for patterns
        with self._lock:
            if not self.history:
                return [{
                    "type": "info",
                    "message": "Nicht genug Daten für Empfehlungen. Bitte warte ein paar Minuten.",
                    "action": None
                }]
            
            # Calculate averages
            avg_download = sum(h["download_mbps"] for h in self.history) / len(self.history)
            avg_upload = sum(h["upload_mbps"] for h in self.history) / len(self.history)
            max_download = max(h["download_mbps"] for h in self.history)
            max_upload = max(h["upload_mbps"] for h in self.history)
        
        # Generate recommendations
        if max_download > 100 and avg_download < 20:
            recommendations.append({
                "type": "bandwidth_spike",
                "priority": "medium",
                "message": "Große Bandbreiten-Schwankungen erkannt. Mögliche Downloads oder Streaming.",
                "action": "Prüfe, ob gerade große Downloads laufen. Aktiviere QoS im Router."
            })
        
        if avg_upload > avg_download * 2:
            recommendations.append({
                "type": "high_upload",
                "priority": "high",
                "message": "Ungewöhnlich hoher Upload-Traffic erkannt.",
                "action": "Prüfe auf ungewollte Uploads, Cloud-Sync, oder mögliche Malware."
            })
        
        if avg_download < 5 and avg_upload < 1:
            recommendations.append({
                "type": "low_usage",
                "priority": "low",
                "message": "Sehr geringe Netzwerknutzung.",
                "action": "Kein Handlungsbedarf. Netzwerk ist nicht ausgelastet."
            })
        
        # General recommendations
        recommendations.append({
            "type": "general",
            "priority": "info",
            "message": f"Durchschnittliche Nutzung: ⬇️ {avg_download:.1f} Mbps / ⬆️ {avg_upload:.1f} Mbps",
            "action": None
        })
        
        # Add router-specific recommendations
        recommendations.append({
            "type": "router_tip",
            "priority": "info",
            "message": "Für schnelleres Internet: Nutze 5GHz WiFi statt 2.4GHz wenn möglich.",
            "action": "Router-Einstellungen prüfen und 5GHz Band bevorzugen."
        })
        
        return recommendations
    
    def get_bandwidth_history(self, minutes: int = 60) -> list[dict]:
        """
        Get bandwidth history for the last X minutes
        
        Args:
            minutes: Number of minutes to look back
        
        Returns:
            List of bandwidth measurements
        """
        cutoff = datetime.now() - timedelta(minutes=minutes)
        
        with self._lock:
            return [
                h for h in self.history
                if datetime.fromisoformat(h["timestamp"]) > cutoff
            ]
    
    def get_summary(self) -> dict:
        """Get bandwidth usage summary"""
        stats = self.get_interface_stats()
        
        with self._lock:
            history = self.history.copy()
        
        if history:
            avg_download = sum(h["download_mbps"] for h in history) / len(history)
            avg_upload = sum(h["upload_mbps"] for h in history) / len(history)
            max_download = max(h["download_mbps"] for h in history)
            max_upload = max(h["upload_mbps"] for h in history)
        else:
            avg_download = avg_upload = max_download = max_upload = 0
        
        return {
            "timestamp": datetime.now().isoformat(),
            "interface": self.interface,
            "total_downloaded_gb": stats["total_downloaded_gb"] if "total_downloaded_gb" in stats else round(stats["bytes_in"] / 1_000_000_000, 2),
            "total_uploaded_gb": stats["total_uploaded_gb"] if "total_uploaded_gb" in stats else round(stats["bytes_out"] / 1_000_000_000, 2),
            "avg_download_mbps": round(avg_download, 2),
            "avg_upload_mbps": round(avg_upload, 2),
            "max_download_mbps": round(max_download, 2),
            "max_upload_mbps": round(max_upload, 2),
            "measurements": len(history),
            "errors_in": stats.get("errors_in", 0),
            "errors_out": stats.get("errors_out", 0)
        }
