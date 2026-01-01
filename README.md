# 🔒 Heimnetz Security Agent

Ein KI-gestützter Sicherheits-Agent für dein Heimnetzwerk, optimiert für Synology NAS.

## 🎯 Features

### Netzwerk-Überwachung
- ✅ Automatisches Scannen aller verbundenen Geräte
- ✅ Erkennung neuer/unbekannter Geräte
- ✅ Port-Scanning für jedes Gerät
- ✅ Vendor/Hersteller-Erkennung

### Intrusion Detection (IDS)
- ✅ Erkennung von Port-Scans
- ✅ ARP-Spoofing-Erkennung (Man-in-the-Middle Schutz)
- ✅ Warnung bei gefährlichen offenen Ports (Telnet, SMB, etc.)
- ✅ Ungewöhnlicher Traffic-Erkennung

### Bandbreiten-Monitoring
- ✅ Echtzeit Download/Upload Überwachung
- ✅ Bandbreiten-Verlauf
- ✅ QoS-Empfehlungen
- ✅ Identifikation von "Bandbreiten-Fressern"

### Alerting
- ✅ Web-Dashboard mit Live-Updates
- ✅ E-Mail-Benachrichtigungen
- ✅ Pushover (Mobile Push)
- ✅ Webhook (Discord, Slack, etc.)

## 📦 Installation auf Synology NAS

### Voraussetzungen
- Synology NAS mit Docker-Unterstützung
- Docker & Container Manager installiert

### Schritt 1: Dateien herunterladen

```bash
# Auf deinem Computer oder direkt auf der NAS
git clone <repository-url>
cd security-agent
```

### Schritt 2: Konfiguration anpassen

Bearbeite `config/config.yaml`:

```yaml
network:
  # Dein Heimnetzwerk (z.B. 192.168.1.0/24 oder 192.168.178.0/24 für Fritzbox)
  subnet: "192.168.1.0/24"
  
  # Bekannte Geräte (werden nicht als "neu" gemeldet)
  trusted_devices:
    - mac: "AA:BB:CC:DD:EE:FF"
      name: "Mein Laptop"

# Dashboard-Passwort ändern!
dashboard:
  auth:
    username: "admin"
    password: "DEIN_SICHERES_PASSWORT"
```

### Schritt 3: Docker Container starten

**Option A: Via Docker Compose (empfohlen)**

```bash
docker-compose up -d
```

**Option B: Via Synology Container Manager**

1. Container Manager öffnen
2. "Projekt" → "Erstellen"
3. Pfad zum `security-agent` Ordner wählen
4. "Erstellen" klicken

### Schritt 4: Dashboard öffnen

Öffne im Browser:
```
http://<NAS-IP>:8080
```

Login mit den konfigurierten Zugangsdaten.

## 🔧 Konfiguration

### Netzwerk-Bereich anpassen

Finde deinen Netzwerk-Bereich:

```bash
# Linux/Mac
ip route | grep default

# Windows
ipconfig
```

Typische Werte:
- Fritzbox: `192.168.178.0/24`
- Standard: `192.168.1.0/24`
- Alternative: `192.168.0.0/24`

### E-Mail-Benachrichtigungen

```yaml
alerts:
  email:
    enabled: true
    smtp_server: "smtp.gmail.com"
    smtp_port: 587
    username: "deine.email@gmail.com"
    password: "app-spezifisches-passwort"
    recipient: "deine.email@gmail.com"
```

**Hinweis für Gmail:** Du benötigst ein [App-Passwort](https://support.google.com/accounts/answer/185833).

### Discord Webhook

```yaml
alerts:
  webhook:
    enabled: true
    url: "https://discord.com/api/webhooks/..."
```

### Pushover (Mobile Push)

```yaml
alerts:
  pushover:
    enabled: true
    user_key: "dein_user_key"
    api_token: "dein_api_token"
```

## 📊 API Endpunkte

| Endpunkt | Methode | Beschreibung |
|----------|---------|--------------|
| `/api/status` | GET | System-Status |
| `/api/devices` | GET | Alle Geräte |
| `/api/devices/<mac>` | GET | Einzelnes Gerät |
| `/api/scan` | POST | Manueller Scan |
| `/api/alerts` | GET | Aktuelle Alarme |
| `/api/threats` | GET | Bedrohungs-Übersicht |
| `/api/bandwidth` | GET | Aktuelle Bandbreite |
| `/api/bandwidth/history` | GET | Bandbreiten-Verlauf |
| `/api/recommendations` | GET | Optimierungs-Empfehlungen |

## ⚠️ Wichtige Hinweise

### Was dieser Agent KANN:
- ✅ Geräte im Netzwerk erkennen
- ✅ Vor verdächtigen Aktivitäten warnen
- ✅ Bandbreite überwachen und analysieren
- ✅ Empfehlungen zur Verbesserung geben

### Was dieser Agent NICHT kann:
- ❌ Aktiv Geräte blockieren (benötigt Router-Zugriff)
- ❌ Die tatsächliche Internet-Geschwindigkeit erhöhen
- ❌ Malware von Geräten entfernen
- ❌ Als Ersatz für eine Firewall dienen

### Sicherheitsempfehlungen:
1. **Passwort ändern:** Ändere das Standard-Dashboard-Passwort!
2. **Nur lokal:** Setze das Dashboard nicht dem Internet aus
3. **Updates:** Halte Docker und den Agent aktuell
4. **Logs prüfen:** Überprüfe regelmäßig die Alarme

## 🔍 Fehlerbehebung

### Container startet nicht

```bash
docker logs heimnetz-security
```

### Keine Geräte gefunden

1. Prüfe den Netzwerk-Bereich in der Konfiguration
2. Stelle sicher, dass `network_mode: host` gesetzt ist
3. Der Container benötigt `privileged: true` für Netzwerk-Scanning

### Dashboard nicht erreichbar

```bash
# Prüfe ob der Container läuft
docker ps

# Prüfe die Logs
docker logs heimnetz-security

# Prüfe ob Port 8080 belegt ist
netstat -tlnp | grep 8080
```

## 📜 Lizenz

MIT License - Frei verwendbar für private Nutzung.

## 🤝 Beitragen

Pull Requests sind willkommen! Bitte erstelle zuerst ein Issue für größere Änderungen.
