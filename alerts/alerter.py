"""
Alert Manager Module
Sendet Benachrichtigungen über verschiedene Kanäle
"""

import json
import smtplib
import threading
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional
import logging

import requests

logger = logging.getLogger(__name__)


class AlertManager:
    """
    Manages alert notifications across multiple channels
    """
    
    def __init__(self, config: dict):
        """
        Initialize alert manager
        
        Args:
            config: Alert configuration from config.yaml
        """
        self.config = config
        self.alert_history: list[dict] = []
        self._lock = threading.Lock()
        
    def send_alert(self, alert: dict) -> dict:
        """
        Send alert through all configured channels
        
        Args:
            alert: Alert data
        
        Returns:
            Result of alert sending
        """
        results = {
            "timestamp": datetime.now().isoformat(),
            "alert_id": alert.get("id"),
            "channels": {}
        }
        
        # Store alert
        with self._lock:
            self.alert_history.append({
                "alert": alert,
                "timestamp": datetime.now().isoformat(),
                "sent": True
            })
        
        # Local notification (always active)
        if self.config.get("local", {}).get("enabled", True):
            results["channels"]["local"] = self._send_local(alert)
        
        # Email
        if self.config.get("email", {}).get("enabled", False):
            results["channels"]["email"] = self._send_email(alert)
        
        # Pushover
        if self.config.get("pushover", {}).get("enabled", False):
            results["channels"]["pushover"] = self._send_pushover(alert)
        
        # Webhook
        if self.config.get("webhook", {}).get("enabled", False):
            results["channels"]["webhook"] = self._send_webhook(alert)
        
        return results
    
    def _send_local(self, alert: dict) -> dict:
        """Log alert locally"""
        level = alert.get("level", "info")
        message = alert.get("message", "Unknown alert")
        
        log_message = f"[{level.upper()}] {message}"
        
        if level == "critical":
            logger.critical(log_message)
        elif level == "high":
            logger.error(log_message)
        elif level == "medium":
            logger.warning(log_message)
        else:
            logger.info(log_message)
        
        return {"success": True, "method": "local_log"}
    
    def _send_email(self, alert: dict) -> dict:
        """Send alert via email"""
        email_config = self.config.get("email", {})
        
        try:
            msg = MIMEMultipart()
            msg['From'] = email_config.get("username")
            msg['To'] = email_config.get("recipient")
            msg['Subject'] = f"🔒 Heimnetz Alert: {alert.get('type', 'Unknown')}"
            
            body = f"""
            <html>
            <body style="font-family: Arial, sans-serif;">
                <h2 style="color: {'#dc3545' if alert.get('level') == 'critical' else '#ffc107'};">
                    ⚠️ Sicherheitswarnung
                </h2>
                
                <table style="border-collapse: collapse; width: 100%;">
                    <tr>
                        <td style="padding: 10px; border: 1px solid #ddd;"><strong>Typ:</strong></td>
                        <td style="padding: 10px; border: 1px solid #ddd;">{alert.get('type', 'Unknown')}</td>
                    </tr>
                    <tr>
                        <td style="padding: 10px; border: 1px solid #ddd;"><strong>Level:</strong></td>
                        <td style="padding: 10px; border: 1px solid #ddd;">{alert.get('level', 'Unknown').upper()}</td>
                    </tr>
                    <tr>
                        <td style="padding: 10px; border: 1px solid #ddd;"><strong>Nachricht:</strong></td>
                        <td style="padding: 10px; border: 1px solid #ddd;">{alert.get('message', 'No message')}</td>
                    </tr>
                    <tr>
                        <td style="padding: 10px; border: 1px solid #ddd;"><strong>Empfehlung:</strong></td>
                        <td style="padding: 10px; border: 1px solid #ddd;">{alert.get('recommendation', 'Keine')}</td>
                    </tr>
                    <tr>
                        <td style="padding: 10px; border: 1px solid #ddd;"><strong>Zeit:</strong></td>
                        <td style="padding: 10px; border: 1px solid #ddd;">{alert.get('timestamp', 'Unknown')}</td>
                    </tr>
                </table>
                
                <p style="color: #666; margin-top: 20px;">
                    Diese Nachricht wurde automatisch vom Heimnetz Security Agent gesendet.
                </p>
            </body>
            </html>
            """
            
            msg.attach(MIMEText(body, 'html'))
            
            with smtplib.SMTP(
                email_config.get("smtp_server"),
                email_config.get("smtp_port")
            ) as server:
                server.starttls()
                server.login(
                    email_config.get("username"),
                    email_config.get("password")
                )
                server.send_message(msg)
            
            return {"success": True, "method": "email"}
            
        except Exception as e:
            logger.error(f"Email send error: {e}")
            return {"success": False, "method": "email", "error": str(e)}
    
    def _send_pushover(self, alert: dict) -> dict:
        """Send alert via Pushover"""
        pushover_config = self.config.get("pushover", {})
        
        try:
            # Map threat level to Pushover priority
            priority_map = {
                "critical": 2,  # Emergency
                "high": 1,      # High priority
                "medium": 0,    # Normal
                "low": -1,      # Low
                "info": -2      # Lowest
            }
            
            priority = priority_map.get(alert.get("level", "info"), 0)
            
            payload = {
                "token": pushover_config.get("api_token"),
                "user": pushover_config.get("user_key"),
                "title": f"🔒 Heimnetz: {alert.get('type', 'Alert')}",
                "message": f"{alert.get('message', 'Unknown')}\n\n{alert.get('recommendation', '')}",
                "priority": priority,
                "sound": "siren" if priority >= 1 else "pushover"
            }
            
            # Emergency priority needs retry/expire
            if priority == 2:
                payload["retry"] = 60
                payload["expire"] = 3600
            
            response = requests.post(
                "https://api.pushover.net/1/messages.json",
                data=payload,
                timeout=10
            )
            
            return {
                "success": response.status_code == 200,
                "method": "pushover",
                "status_code": response.status_code
            }
            
        except Exception as e:
            logger.error(f"Pushover send error: {e}")
            return {"success": False, "method": "pushover", "error": str(e)}
    
    def _send_webhook(self, alert: dict) -> dict:
        """Send alert via webhook (Discord, Slack, etc.)"""
        webhook_config = self.config.get("webhook", {})
        url = webhook_config.get("url", "")
        
        if not url:
            return {"success": False, "method": "webhook", "error": "No URL configured"}
        
        try:
            # Format for Discord/Slack compatible webhook
            level_colors = {
                "critical": 0xdc3545,
                "high": 0xfd7e14,
                "medium": 0xffc107,
                "low": 0x17a2b8,
                "info": 0x6c757d
            }
            
            # Discord format
            if "discord" in url.lower():
                payload = {
                    "embeds": [{
                        "title": f"🔒 {alert.get('type', 'Alert')}",
                        "description": alert.get("message", "Unknown"),
                        "color": level_colors.get(alert.get("level", "info"), 0x6c757d),
                        "fields": [
                            {
                                "name": "Level",
                                "value": alert.get("level", "unknown").upper(),
                                "inline": True
                            },
                            {
                                "name": "Zeit",
                                "value": alert.get("timestamp", "Unknown"),
                                "inline": True
                            },
                            {
                                "name": "Empfehlung",
                                "value": alert.get("recommendation", "Keine"),
                                "inline": False
                            }
                        ],
                        "footer": {
                            "text": "Heimnetz Security Agent"
                        }
                    }]
                }
            else:
                # Generic webhook format
                payload = alert
            
            response = requests.post(
                url,
                json=payload,
                timeout=10
            )
            
            return {
                "success": response.status_code in [200, 204],
                "method": "webhook",
                "status_code": response.status_code
            }
            
        except Exception as e:
            logger.error(f"Webhook send error: {e}")
            return {"success": False, "method": "webhook", "error": str(e)}
    
    def get_alert_history(self, limit: int = 100) -> list[dict]:
        """Get recent alert history"""
        with self._lock:
            return self.alert_history[-limit:]
    
    def test_notifications(self) -> dict:
        """Send test notification to all channels"""
        test_alert = {
            "id": f"test_{datetime.now().timestamp()}",
            "type": "test",
            "level": "info",
            "timestamp": datetime.now().isoformat(),
            "message": "🧪 Dies ist eine Test-Benachrichtigung vom Heimnetz Security Agent.",
            "recommendation": "Keine Aktion erforderlich. Dies ist nur ein Test."
        }
        
        return self.send_alert(test_alert)
