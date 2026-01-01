#!/bin/bash
# Heimnetz Security Agent - Installations-Script
# Für Synology NAS oder Linux

set -e

echo "╔════════════════════════════════════════════════════════════╗"
echo "║                                                            ║"
echo "║   🔒 HEIMNETZ SECURITY AGENT - INSTALLATION               ║"
echo "║                                                            ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""

# Check for Docker
if ! command -v docker &> /dev/null; then
    echo "❌ Docker ist nicht installiert!"
    echo "   Bitte installiere Docker/Container Manager auf deiner NAS."
    exit 1
fi

echo "✅ Docker gefunden"

# Check for docker-compose
if command -v docker-compose &> /dev/null; then
    COMPOSE_CMD="docker-compose"
elif docker compose version &> /dev/null; then
    COMPOSE_CMD="docker compose"
else
    echo "❌ Docker Compose nicht gefunden!"
    echo "   Bitte installiere Docker Compose."
    exit 1
fi

echo "✅ Docker Compose gefunden ($COMPOSE_CMD)"

# Create config if not exists
if [ ! -f "config/config.yaml" ]; then
    echo ""
    echo "⚠️  Keine Konfiguration gefunden!"
    echo "   Erstelle Standardkonfiguration..."
    
    mkdir -p config
    
    # Detect network
    SUBNET=$(ip route | grep -oP 'src \K[0-9.]+' | head -1 | sed 's/\.[0-9]*$/.0\/24/')
    if [ -z "$SUBNET" ]; then
        SUBNET="192.168.1.0/24"
    fi
    
    echo "   Erkanntes Netzwerk: $SUBNET"
    
    # Generate random password
    PASSWORD=$(openssl rand -base64 12 | tr -d '/+=' | head -c 16)
    
    cat > config/config.yaml << EOF
# Heimnetz Security Agent - Konfiguration
# Automatisch generiert am $(date)

network:
  subnet: "$SUBNET"
  interface: ""
  trusted_devices: []

scanning:
  network_interval: 60
  port_scan_interval: 300
  bandwidth_interval: 10
  deep_scan_interval: 3600

ids:
  enabled: true
  thresholds:
    new_device_alert: true
    port_scan_ports: 20
    port_scan_window: 10
    arp_spoofing_detection: true
    unusual_traffic_mb: 500

bandwidth:
  enabled: true
  qos_recommendations: true
  identify_bandwidth_hogs: true
  top_devices: 10

alerts:
  email:
    enabled: false
  pushover:
    enabled: false
  webhook:
    enabled: false
  local:
    enabled: true
    sound: true

dashboard:
  host: "0.0.0.0"
  port: 8080
  auth:
    enabled: true
    username: "admin"
    password: "$PASSWORD"

logging:
  level: "INFO"
  retention_days: 30
  path: "/data/logs"

database:
  path: "/data/security.db"
EOF

    echo ""
    echo "✅ Konfiguration erstellt!"
    echo ""
    echo "╔════════════════════════════════════════════════════════════╗"
    echo "║   WICHTIG: ZUGANGSDATEN                                    ║"
    echo "╠════════════════════════════════════════════════════════════╣"
    echo "║   Benutzername: admin                                      ║"
    echo "║   Passwort:     $PASSWORD                              ║"
    echo "╚════════════════════════════════════════════════════════════╝"
    echo ""
    echo "   Bitte notiere diese Zugangsdaten!"
    echo ""
fi

# Build and start
echo "🔨 Baue Docker Image..."
$COMPOSE_CMD build

echo ""
echo "🚀 Starte Container..."
$COMPOSE_CMD up -d

echo ""
echo "⏳ Warte auf Container-Start..."
sleep 5

# Check if running
if $COMPOSE_CMD ps | grep -q "Up"; then
    # Get IP
    HOST_IP=$(hostname -I | awk '{print $1}')
    
    echo ""
    echo "╔════════════════════════════════════════════════════════════╗"
    echo "║   ✅ INSTALLATION ERFOLGREICH!                            ║"
    echo "╠════════════════════════════════════════════════════════════╣"
    echo "║                                                            ║"
    echo "║   Dashboard: http://$HOST_IP:8080                     ║"
    echo "║                                                            ║"
    echo "║   Befehle:                                                 ║"
    echo "║   - Logs:    docker logs heimnetz-security                 ║"
    echo "║   - Stop:    docker-compose down                           ║"
    echo "║   - Start:   docker-compose up -d                          ║"
    echo "║                                                            ║"
    echo "╚════════════════════════════════════════════════════════════╝"
else
    echo ""
    echo "❌ Container konnte nicht gestartet werden!"
    echo "   Prüfe die Logs: docker logs heimnetz-security"
    exit 1
fi
