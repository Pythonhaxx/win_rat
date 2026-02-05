# WinRAT v1.0 — Windows Reconnaissance & Analysis Tool

Forensisches Werkzeug zur umfassenden Windows-Informationsgewinnung und Systemanalyse.

**(c) 2026 by Ing. F. Weijers, weijers@cyberprofis.de**

## Beschreibung

WinRAT sammelt umfassende Systeminformationen eines Windows-PCs für die spätere forensische Analyse. Alle Ergebnisse werden in einem ZIP-Archiv auf dem Desktop gespeichert und in einer GUI mit 8 Tabs dargestellt.

### Erfasste Informationen

| Kategorie | Details |
|-----------|---------|
| **Windows-Info** | OS-Version, Build, Installationsdatum, Bootzeit, Zeitzone, Domäne, Rolle |
| **Hardware** | CPU (Kerne, Takt, Cache), RAM (Module, Geschwindigkeit, Seriennr.), Mainboard, BIOS/UEFI, GPU, Audio |
| **Datenträger** | Physische Disks, Partitionen, logische Laufwerke (Kapazität, frei, Dateisystem, Volume-Seriennr.) |
| **Benutzerprofile** | Konten (SID, Status, Passwort), Profilpfade, Ordnergrößen (Desktop, Documents, Downloads, AppData, ...) |
| **Prozesse** | PID, Name, Pfad, Befehlszeile, Speicher, Erstellungszeit, Parent-PID, Threads, Handles |
| **Dienste** | Laufende + gestoppte Auto-Start-Dienste, Starttyp, Pfad |
| **Netzwerk-Config** | Adapter, MAC, IP, Subnetz, Gateway, DNS, DHCP, ARP-Tabelle, Routing, DNS-Cache |
| **Verbindungen** | Aktive TCP/UDP-Verbindungen (netstat), ESTABLISHED, LISTENING, PIDs |
| **Netzlaufwerke** | Zugeordnete Laufwerke, net use, lokale Freigaben, persistente Verbindungen (Registry) |
| **Verschlüsselung** | BitLocker-Status (alle Volumes), TPM-Status, verschlüsselbare Volumes |
| **Externe Geräte** | Aktuelle USB-Geräte, USB-Speicher-Historie (USBSTOR Registry), Bluetooth, Monitore |
| **Software** | Installierte Programme (64-Bit + 32-Bit Registry), Version, Hersteller, Installationsdatum |
| **Autostart** | Registry Run/RunOnce (HKLM/HKCU), Startup-Ordner, geplante Aufgaben |
| **Firewall** | Alle Profile (Domäne/Privat/Öffentlich), eingehende erlaubte Regeln |

## Anforderungen

- Windows 10 / 11 (oder Windows 7+ mit PowerShell 5.0)
- AutoIt v3.3.14+ (zum Ausführen der `.au3`-Datei) oder kompilierte `.exe`
- **Administratorrechte erforderlich**

## Nutzung

### Als AutoIt-Skript
```
Rechtsklick auf WinRAT.au3 → "Run Script (x64)"
```

### Als kompilierte EXE
```
WinRAT.exe
```

### Kompilierung
```
Aut2exe.exe /in WinRAT.au3 /out WinRAT.exe /x64
```

## ZIP-Archiv Struktur

```
win_rat_systemanalyse_YYYY-MM-DD.zip
├── 01_windows_info.txt
├── 02_hardware.txt
├── 03_datentraeger.txt
├── 04_benutzerprofile.txt
├── 05_prozesse.txt
├── 06_dienste.txt
├── 07_netzwerk_config.txt
├── 08_netzwerk_verbindungen.txt
├── 09_netzlaufwerke.txt
├── 10_verschluesselung.txt
├── 11_externe_geraete.txt
├── 12_software.txt
├── 13_autostart.txt
├── 14_firewall.txt
├── KOMPLETT_systemanalyse.txt    ← Alle Sektionen kombiniert
└── scan_log.txt
```

## GUI-Tabs

1. **Systemübersicht** — Kompletter Bericht (alle Sektionen)
2. **Hardware & Speicher** — CPU, RAM, Board, BIOS, GPU, Disks, Partitionen
3. **Benutzer & Dateien** — Konten, Profile, Ordnergrößen/-anzahl
4. **Prozesse & Dienste** — Laufende Prozesse + Windows-Dienste
5. **Netzwerk** — Config, Verbindungen, Netzlaufwerke, Freigaben
6. **Sicherheit** — Verschlüsselung, USB-Geräte, Firewall
7. **Software & Autostart** — Installierte Programme, Run-Keys, Startup
8. **Scan-Log** — Protokoll des Scan-Vorgangs

## Forensische Hinweise

- Alle Daten werden nur lesend erfasst — keine Systemänderungen
- USB-Historie wird aus der USBSTOR-Registry ausgelesen (auch entfernte Geräte)
- BitLocker-Status wird für alle Volumes erfasst
- Netzwerkverbindungen zeigen aktive Kommunikation zum Scan-Zeitpunkt
- Benutzerprofilgrößen ermöglichen Aktivitätseinschätzung
- WMI-basierte Datenerhebung für maximale Kompatibilität

## Lizenz

MIT License

## Donate

Wenn Ihnen dieses Tool hilft, freue ich mich über eine Spende:

[![Donate](https://img.shields.io/badge/PayPal-spenden-blue.svg)](https://paypal.me/IngWeijers)

**PayPal:** [https://paypal.me/IngWeijers](https://paypal.me/IngWeijers)
