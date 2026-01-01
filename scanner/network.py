"""
Network Scanner Module
Scannt das Heimnetzwerk nach verbundenen Geräten und offenen Ports
"""

import socket
import subprocess
import threading
import time
from datetime import datetime
from typing import Optional
import logging

logger = logging.getLogger(__name__)


class NetworkScanner:
    """
    Scans the local network for connected devices and open ports
    """
    
    def __init__(self, subnet: str = "192.168.1.0/24", interface: str = ""):
        """
        Initialize the network scanner
        
        Args:
            subnet: Network subnet in CIDR notation
            interface: Network interface to use (empty for auto-detect)
        """
        self.subnet = subnet
        self.interface = interface
        self.known_devices: dict[str, dict] = {}
        self.last_scan: Optional[datetime] = None
        self._lock = threading.Lock()
        
    def get_local_ip(self) -> str:
        """Get the local IP address of this machine"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return "127.0.0.1"
    
    def scan_network_arp(self) -> list[dict]:
        """
        Scan network using ARP requests
        Returns list of discovered devices
        """
        devices = []
        
        try:
            # Try using arp-scan if available
            result = subprocess.run(
                ["arp-scan", "--localnet", "-q"],
                capture_output=True,
                text=True,
                timeout=60
            )
            
            for line in result.stdout.strip().split("\n"):
                if line and "\t" in line:
                    parts = line.split("\t")
                    if len(parts) >= 2:
                        ip = parts[0].strip()
                        mac = parts[1].strip().upper()
                        vendor = parts[2].strip() if len(parts) > 2 else "Unknown"
                        
                        devices.append({
                            "ip": ip,
                            "mac": mac,
                            "vendor": vendor,
                            "timestamp": datetime.now().isoformat(),
                            "method": "arp-scan"
                        })
                        
        except (subprocess.TimeoutExpired, FileNotFoundError):
            # Fallback to ARP table
            devices = self._scan_arp_table()
            
        except Exception as e:
            logger.error(f"ARP scan error: {e}")
            devices = self._scan_arp_table()
        
        return devices
    
    def _scan_arp_table(self) -> list[dict]:
        """Fallback: Read from system ARP table"""
        devices = []
        
        try:
            result = subprocess.run(
                ["arp", "-a"],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            for line in result.stdout.strip().split("\n"):
                # Parse ARP table output
                if "(" in line and ")" in line:
                    try:
                        # Format: hostname (IP) at MAC [ether] on interface
                        ip_start = line.find("(") + 1
                        ip_end = line.find(")")
                        ip = line[ip_start:ip_end]
                        
                        if " at " in line:
                            mac_part = line.split(" at ")[1]
                            mac = mac_part.split()[0].upper()
                            
                            if mac != "(INCOMPLETE)":
                                devices.append({
                                    "ip": ip,
                                    "mac": mac.replace(":", "-").upper(),
                                    "vendor": "Unknown",
                                    "timestamp": datetime.now().isoformat(),
                                    "method": "arp-table"
                                })
                    except Exception:
                        continue
                        
        except Exception as e:
            logger.error(f"ARP table read error: {e}")
            
        return devices
    
    def scan_ports(self, ip: str, ports: list[int] = None) -> list[dict]:
        """
        Scan common ports on a specific IP
        
        Args:
            ip: Target IP address
            ports: List of ports to scan (default: common ports)
        """
        if ports is None:
            # Common ports to check
            ports = [
                21,    # FTP
                22,    # SSH
                23,    # Telnet
                25,    # SMTP
                53,    # DNS
                80,    # HTTP
                110,   # POP3
                139,   # NetBIOS
                143,   # IMAP
                443,   # HTTPS
                445,   # SMB
                993,   # IMAPS
                995,   # POP3S
                3306,  # MySQL
                3389,  # RDP
                5000,  # Synology DSM
                5001,  # Synology DSM HTTPS
                5432,  # PostgreSQL
                8080,  # HTTP Proxy
                8443,  # HTTPS Alt
                8888,  # Various
            ]
        
        open_ports = []
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex((ip, port))
                sock.close()
                
                if result == 0:
                    service = self._get_service_name(port)
                    open_ports.append({
                        "port": port,
                        "service": service,
                        "state": "open",
                        "timestamp": datetime.now().isoformat()
                    })
                    
            except Exception:
                continue
                
        return open_ports
    
    def _get_service_name(self, port: int) -> str:
        """Get service name for a port number"""
        services = {
            21: "FTP",
            22: "SSH",
            23: "Telnet (UNSICHER!)",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            139: "NetBIOS",
            143: "IMAP",
            443: "HTTPS",
            445: "SMB",
            993: "IMAPS",
            995: "POP3S",
            3306: "MySQL",
            3389: "RDP",
            5000: "Synology DSM",
            5001: "Synology DSM (HTTPS)",
            5432: "PostgreSQL",
            8080: "HTTP Proxy",
            8443: "HTTPS Alt",
            8888: "Web Service"
        }
        return services.get(port, f"Unknown ({port})")
    
    def full_scan(self) -> dict:
        """
        Perform a full network scan
        Returns comprehensive scan results
        """
        scan_start = datetime.now()
        
        # Scan for devices
        devices = self.scan_network_arp()
        
        # Update known devices
        with self._lock:
            new_devices = []
            for device in devices:
                mac = device["mac"]
                
                if mac not in self.known_devices:
                    device["first_seen"] = device["timestamp"]
                    device["is_new"] = True
                    new_devices.append(device)
                else:
                    device["first_seen"] = self.known_devices[mac].get(
                        "first_seen", device["timestamp"]
                    )
                    device["is_new"] = False
                
                device["last_seen"] = device["timestamp"]
                
                # Quick port scan for each device
                device["open_ports"] = self.scan_ports(device["ip"])
                
                self.known_devices[mac] = device
        
        self.last_scan = datetime.now()
        scan_duration = (self.last_scan - scan_start).total_seconds()
        
        return {
            "timestamp": self.last_scan.isoformat(),
            "duration_seconds": scan_duration,
            "total_devices": len(devices),
            "new_devices": len(new_devices),
            "devices": devices,
            "new_device_list": new_devices
        }
    
    def get_device_status(self) -> dict:
        """Get current status of all known devices"""
        with self._lock:
            return {
                "timestamp": datetime.now().isoformat(),
                "total_known": len(self.known_devices),
                "devices": list(self.known_devices.values())
            }
