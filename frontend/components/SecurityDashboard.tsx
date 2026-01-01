/**
 * Security Dashboard Component
 * React-Komponente für die Integration des Heimnetz Security Agents
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card';
import { Badge } from './ui/badge';
import { Button } from './ui/button';
import { Progress } from './ui/progress';
import { ScrollArea } from './ui/scroll-area';
import { Alert, AlertDescription, AlertTitle } from './ui/alert';
import { Tabs, TabsContent, TabsList, TabsTrigger } from './ui/tabs';

// Types
interface Device {
  ip: string;
  mac: string;
  vendor: string;
  is_new: boolean;
  first_seen: string;
  last_seen: string;
  open_ports: Array<{
    port: number;
    service: string;
    state: string;
  }>;
}

interface SecurityAlert {
  id: string;
  type: string;
  level: 'info' | 'low' | 'medium' | 'high' | 'critical';
  timestamp: string;
  message: string;
  recommendation?: string;
  ip?: string;
  mac?: string;
}

interface BandwidthStats {
  download_mbps: number;
  upload_mbps: number;
  total_downloaded_gb: number;
  total_uploaded_gb: number;
}

interface ThreatSummary {
  overall_threat_level: string;
  total_alerts: number;
  alerts_by_level: Record<string, number>;
  known_devices: number;
}

interface SecurityDashboardProps {
  /** API base URL for the security agent */
  apiUrl?: string;
  /** Refresh interval in milliseconds */
  refreshInterval?: number;
  /** Enable/disable auto-refresh */
  autoRefresh?: boolean;
}

/**
 * Security Dashboard for monitoring home network security
 * Connects to the Heimnetz Security Agent backend
 */
export const SecurityDashboard: React.FC<SecurityDashboardProps> = ({
  apiUrl = 'http://localhost:8080',
  refreshInterval = 30000,
  autoRefresh = true,
}) => {
  const [devices, setDevices] = useState<Device[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [bandwidth, setBandwidth] = useState<BandwidthStats | null>(null);
  const [threatSummary, setThreatSummary] = useState<ThreatSummary | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isScanning, setIsScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdate, setLastUpdate] = useState<Date | null>(null);

  /**
   * Fetch all data from the security agent API
   */
  const fetchData = useCallback(async () => {
    try {
      setError(null);
      
      const [devicesRes, alertsRes, bandwidthRes, threatsRes] = await Promise.all([
        fetch(`${apiUrl}/api/devices`),
        fetch(`${apiUrl}/api/alerts?limit=20`),
        fetch(`${apiUrl}/api/bandwidth`),
        fetch(`${apiUrl}/api/threats`),
      ]);

      if (!devicesRes.ok || !alertsRes.ok || !bandwidthRes.ok || !threatsRes.ok) {
        throw new Error('API-Fehler beim Laden der Daten');
      }

      const [devicesData, alertsData, bandwidthData, threatsData] = await Promise.all([
        devicesRes.json(),
        alertsRes.json(),
        bandwidthRes.json(),
        threatsRes.json(),
      ]);

      setDevices(devicesData.devices || []);
      setAlerts(alertsData.alerts || []);
      setBandwidth(bandwidthData);
      setThreatSummary(threatsData);
      setLastUpdate(new Date());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unbekannter Fehler');
    } finally {
      setIsLoading(false);
    }
  }, [apiUrl]);

  /**
   * Trigger a manual network scan
   */
  const triggerScan = async () => {
    setIsScanning(true);
    try {
      const res = await fetch(`${apiUrl}/api/scan`, { method: 'POST' });
      if (!res.ok) throw new Error('Scan fehlgeschlagen');
      
      await fetchData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan-Fehler');
    } finally {
      setIsScanning(false);
    }
  };

  // Initial load and auto-refresh
  useEffect(() => {
    fetchData();
    
    if (autoRefresh) {
      const interval = setInterval(fetchData, refreshInterval);
      return () => clearInterval(interval);
    }
  }, [fetchData, refreshInterval, autoRefresh]);

  /**
   * Get color and icon for threat level
   */
  const getThreatLevelStyle = (level: string) => {
    switch (level) {
      case 'critical':
        return { color: 'destructive' as const, icon: '🚨', text: 'KRITISCH' };
      case 'high':
        return { color: 'destructive' as const, icon: '⚠️', text: 'HOCH' };
      case 'medium':
        return { color: 'secondary' as const, icon: '⚡', text: 'MITTEL' };
      case 'low':
        return { color: 'secondary' as const, icon: 'ℹ️', text: 'NIEDRIG' };
      default:
        return { color: 'default' as const, icon: '✅', text: 'SICHER' };
    }
  };

  /**
   * Get badge variant for alert level
   */
  const getAlertBadgeVariant = (level: string) => {
    switch (level) {
      case 'critical':
      case 'high':
        return 'destructive' as const;
      case 'medium':
        return 'secondary' as const;
      default:
        return 'outline' as const;
    }
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center p-8">
        <div className="text-center">
          <div className="animate-spin text-4xl mb-4">🔒</div>
          <p className="text-muted-foreground">Lade Sicherheitsdaten...</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <Alert variant="destructive" className="m-4">
        <AlertTitle>Verbindungsfehler</AlertTitle>
        <AlertDescription>
          {error}
          <br />
          <Button variant="outline" size="sm" className="mt-2" onClick={fetchData}>
            Erneut versuchen
          </Button>
        </AlertDescription>
      </Alert>
    );
  }

  const threatStyle = getThreatLevelStyle(threatSummary?.overall_threat_level || 'info');

  return (
    <div className="p-4 space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            🔒 Heimnetz Security
          </h1>
          <p className="text-sm text-muted-foreground">
            {lastUpdate ? `Zuletzt aktualisiert: ${lastUpdate.toLocaleTimeString('de-DE')}` : 'Wird geladen...'}
          </p>
        </div>
        <Button onClick={triggerScan} disabled={isScanning}>
          {isScanning ? '⏳ Scanne...' : '🔍 Jetzt scannen'}
        </Button>
      </div>

      {/* Status Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        {/* Threat Level */}
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Bedrohungslevel</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex items-center justify-between">
              <span className="text-2xl font-bold">{threatStyle.text}</span>
              <span className="text-3xl">{threatStyle.icon}</span>
            </div>
            <p className="text-sm text-muted-foreground mt-1">
              {threatSummary?.total_alerts || 0} Warnungen
            </p>
          </CardContent>
        </Card>

        {/* Devices */}
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Geräte im Netzwerk</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex items-center justify-between">
              <span className="text-2xl font-bold">{devices.length}</span>
              <span className="text-3xl">📱</span>
            </div>
            <p className="text-sm text-muted-foreground mt-1">
              {devices.filter(d => d.is_new).length} neue
            </p>
          </CardContent>
        </Card>

        {/* Download */}
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Download</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex items-center justify-between">
              <span className="text-2xl font-bold">
                {bandwidth?.download_mbps?.toFixed(1) || '0'} Mbps
              </span>
              <span className="text-3xl">⬇️</span>
            </div>
            <p className="text-sm text-muted-foreground mt-1">
              {bandwidth?.total_downloaded_gb?.toFixed(1) || '0'} GB gesamt
            </p>
          </CardContent>
        </Card>

        {/* Upload */}
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Upload</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex items-center justify-between">
              <span className="text-2xl font-bold">
                {bandwidth?.upload_mbps?.toFixed(1) || '0'} Mbps
              </span>
              <span className="text-3xl">⬆️</span>
            </div>
            <p className="text-sm text-muted-foreground mt-1">
              {bandwidth?.total_uploaded_gb?.toFixed(1) || '0'} GB gesamt
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Main Content Tabs */}
      <Tabs defaultValue="devices" className="w-full">
        <TabsList>
          <TabsTrigger value="devices">Geräte ({devices.length})</TabsTrigger>
          <TabsTrigger value="alerts">
            Alarme ({alerts.length})
            {alerts.some(a => a.level === 'critical' || a.level === 'high') && (
              <span className="ml-1 text-red-500">●</span>
            )}
          </TabsTrigger>
        </TabsList>

        {/* Devices Tab */}
        <TabsContent value="devices">
          <Card>
            <CardHeader>
              <CardTitle>Verbundene Geräte</CardTitle>
              <CardDescription>
                Alle erkannten Geräte in deinem Netzwerk
              </CardDescription>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[400px]">
                <div className="space-y-2">
                  {devices.map((device) => (
                    <div
                      key={device.mac}
                      className={`p-3 rounded-lg border ${device.is_new ? 'border-yellow-500 bg-yellow-50 dark:bg-yellow-950/20' : 'border-border'}`}
                    >
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-3">
                          <span className="text-2xl">
                            {getDeviceIcon(device.vendor)}
                          </span>
                          <div>
                            <p className="font-medium">{device.ip}</p>
                            <p className="text-sm text-muted-foreground">{device.mac}</p>
                            <p className="text-xs text-muted-foreground">{device.vendor || 'Unbekannter Hersteller'}</p>
                          </div>
                        </div>
                        <div className="text-right">
                          {device.is_new && (
                            <Badge variant="secondary" className="mb-1">NEU</Badge>
                          )}
                          <p className="text-sm">
                            {device.open_ports?.length || 0} offene Ports
                          </p>
                          {device.open_ports?.length > 0 && (
                            <div className="flex flex-wrap gap-1 mt-1 justify-end">
                              {device.open_ports.slice(0, 3).map(p => (
                                <Badge key={p.port} variant="outline" className="text-xs">
                                  {p.port}
                                </Badge>
                              ))}
                              {device.open_ports.length > 3 && (
                                <Badge variant="outline" className="text-xs">
                                  +{device.open_ports.length - 3}
                                </Badge>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  ))}
                  {devices.length === 0 && (
                    <p className="text-center text-muted-foreground py-8">
                      Keine Geräte gefunden. Starte einen Scan.
                    </p>
                  )}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Alerts Tab */}
        <TabsContent value="alerts">
          <Card>
            <CardHeader>
              <CardTitle>Sicherheits-Alarme</CardTitle>
              <CardDescription>
                Aktuelle Warnungen und Bedrohungen
              </CardDescription>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[400px]">
                <div className="space-y-2">
                  {alerts.map((alert) => (
                    <Alert key={alert.id} variant={alert.level === 'critical' || alert.level === 'high' ? 'destructive' : 'default'}>
                      <AlertTitle className="flex items-center justify-between">
                        <span className="flex items-center gap-2">
                          <Badge variant={getAlertBadgeVariant(alert.level)}>
                            {alert.level.toUpperCase()}
                          </Badge>
                          {alert.type}
                        </span>
                        <span className="text-xs text-muted-foreground">
                          {new Date(alert.timestamp).toLocaleTimeString('de-DE')}
                        </span>
                      </AlertTitle>
                      <AlertDescription>
                        {alert.message}
                        {alert.recommendation && (
                          <p className="text-sm mt-1 text-muted-foreground">
                            💡 {alert.recommendation}
                          </p>
                        )}
                      </AlertDescription>
                    </Alert>
                  ))}
                  {alerts.length === 0 && (
                    <p className="text-center text-muted-foreground py-8">
                      ✅ Keine Alarme - Dein Netzwerk ist sicher!
                    </p>
                  )}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
};

/**
 * Get icon for device based on vendor
 */
function getDeviceIcon(vendor: string): string {
  const v = (vendor || '').toLowerCase();
  if (v.includes('apple')) return '🍎';
  if (v.includes('samsung')) return '📱';
  if (v.includes('synology')) return '💾';
  if (v.includes('intel') || v.includes('dell') || v.includes('hp') || v.includes('lenovo')) return '💻';
  if (v.includes('amazon')) return '📦';
  if (v.includes('google')) return '🔍';
  if (v.includes('microsoft')) return '🪟';
  if (v.includes('raspberry')) return '🍓';
  if (v.includes('tp-link') || v.includes('netgear') || v.includes('asus')) return '📶';
  return '📡';
}

export default SecurityDashboard;
