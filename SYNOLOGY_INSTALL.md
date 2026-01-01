# 🔒 Synology NAS Installation

Schritt-für-Schritt Anleitung zur Installation auf deiner Synology NAS.

## Voraussetzungen

- Synology NAS mit DSM 7.0 oder höher
- Container Manager (früher: Docker) aus dem Paketzentrum installiert
- SSH-Zugang aktiviert (optional, aber empfohlen)

## Installation via Container Manager

### Schritt 1: Ordner vorbereiten

1. Öffne **File Station**
2. Erstelle einen neuen Ordner: `/docker/heimnetz-security/`
3. Lade alle Dateien aus dem `security-agent` Ordner hoch

### Schritt 2: Container Manager öffnen

1. Öffne **Container Manager** (Hauptmenü)
2. Gehe zu **Projekt**
3. Klicke **Erstellen**

### Schritt 3: Projekt konfigurieren

1. **Projektname:** `heimnetz-security`
2. **Pfad:** Wähle `/docker/heimnetz-security/`
3. **Quelle:** `docker-compose.yml verwenden`

### Schritt 4: Projekt erstellen

1. Klicke **Weiter**
2. Überprüfe die Zusammenfassung
3. Klicke **Fertig**

Der Container wird jetzt gebaut und gestartet.

### Schritt 5: Dashboard öffnen

1. Öffne deinen Browser
2. Gehe zu: `http://<DEINE-NAS-IP>:8080`
3. Login mit:
   - Benutzer: `admin`
   - Passwort: `heimnetz-secure-2024` (oder dein geändertes Passwort)

---

## Installation via SSH (Alternativ)

### Schritt 1: SSH aktivieren

1. **Systemsteuerung** → **Terminal & SNMP**
2. **SSH-Dienst aktivieren** ✓
3. Port: 22 (Standard)

### Schritt 2: Verbinden

```bash
ssh admin@<DEINE-NAS-IP>
```

### Schritt 3: Dateien herunterladen

```bash
cd /volume1/docker
git clone <repository-url> heimnetz-security
cd heimnetz-security/security-agent
```

### Schritt 4: Installieren

```bash
chmod +x install.sh
sudo ./install.sh
```

---

## Konfiguration anpassen

### Netzwerk-Bereich ermitteln

Finde dein Netzwerk:

```bash
# Via SSH auf der NAS
ip route | grep default
```

Typische Werte:
- **Fritzbox:** `192.168.178.0/24`
- **Speedport:** `192.168.2.0/24`
- **Standard:** `192.168.1.0/24`

### config.yaml bearbeiten

Via SSH:
```bash
nano /volume1/docker/heimnetz-security/security-agent/config/config.yaml
```

Oder via File Station:
1. Navigiere zu `/docker/heimnetz-security/security-agent/config/`
2. Rechtsklick auf `config.yaml` → **Mit Text-Editor öffnen**

---

## Firewall-Regeln (falls aktiv)

Falls du die DSM-Firewall verwendest:

1. **Systemsteuerung** → **Sicherheit** → **Firewall**
2. **Regeln bearbeiten**
3. Neue Regel:
   - **Ports:** 8080
   - **Quell-IP:** Dein lokales Netzwerk (z.B. 192.168.1.0/24)
   - **Aktion:** Zulassen

---

## Auto-Start einrichten

Der Container startet automatisch mit der NAS neu, da `restart: unless-stopped` konfiguriert ist.

---

## Fehlerbehebung

### Container startet nicht

```bash
# Logs prüfen
docker logs heimnetz-security

# Status prüfen
docker ps -a
```

### Keine Geräte gefunden

1. Prüfe den Netzwerk-Bereich in `config.yaml`
2. Stelle sicher, dass der Container im Host-Netzwerk-Modus läuft
3. Prüfe, ob `privileged: true` gesetzt ist

### Dashboard nicht erreichbar

1. Prüfe ob Port 8080 frei ist
2. Prüfe Firewall-Einstellungen
3. Versuche: `http://<NAS-IP>:8080/api/status`

### "Permission denied" Fehler

```bash
# Container mit sudo starten
sudo docker-compose up -d
```

---

## Updates

```bash
cd /volume1/docker/heimnetz-security/security-agent
git pull
docker-compose build --no-cache
docker-compose up -d
```

---

## Deinstallation

```bash
cd /volume1/docker/heimnetz-security/security-agent
docker-compose down
docker rmi heimnetz-security-agent:latest
```

Dann den Ordner `/docker/heimnetz-security/` löschen.

---

## Support

Bei Problemen:
1. Prüfe die Logs: `docker logs heimnetz-security`
2. Erstelle ein Issue im Repository
3. Beschreibe das Problem mit:
   - DSM Version
   - Fehlermeldung
   - Was du bereits versucht hast
