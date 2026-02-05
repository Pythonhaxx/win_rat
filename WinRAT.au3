; ============================================================================
; WinRAT v1.0 - Windows Reconnaissance & Analysis Tool
; Forensisches Werkzeug zur Windows Informationsgewinnung
; ============================================================================
; (c) 2026 by Ing. F. Weijers, weijers@cyberprofis.de
; Fuer das Projekt spenden: https://paypal.me/IngWeijers
; Lizenz: MIT
; ============================================================================
; Sammelt umfassende Systeminformationen fuer forensische Analysen:
; Hardware, Datentraeger, Benutzerprofile, Prozesse, Dienste,
; Netzwerk, Verschluesselung, externe Geraete, Software, Autostart.
; Ergebnis: ZIP-Archiv auf dem Desktop + GUI-Textanzeige.
; ============================================================================

#RequireAdmin

#pragma compile(FileDescription, WinRAT - Windows Reconnaissance & Analysis Tool)
#pragma compile(FileVersion, 1.0.0.0)
#pragma compile(ProductVersion, 1.0.0.0)
#pragma compile(LegalCopyright, (c) 2026 by Ing. F. Weijers)
#pragma compile(ProductName, WinRAT)
#pragma compile(CompanyName, CyberProfis.de)
#pragma compile(ExecLevel, requireAdministrator)

#include <File.au3>
#include <Array.au3>
#include <Date.au3>
#include <GUIConstantsEx.au3>
#include <WindowsConstants.au3>
#include <EditConstants.au3>
#include <GuiTab.au3>
#include <String.au3>
#include <Misc.au3>

; ============================================================================
; Globale Variablen
; ============================================================================
Global $g_sTS = @YEAR & "-" & @MON & "-" & @MDAY & "_" & @HOUR & @MIN & @SEC
Global $g_sDate = @YEAR & "-" & @MON & "-" & @MDAY
Global $g_sZipName = "win_rat_systemanalyse_" & $g_sDate & ".zip"
Global $g_sZipPath = @DesktopDir & "\" & $g_sZipName
Global $g_sTempDir = @TempDir & "\WinRAT_" & $g_sTS

; Sektions-Texte
Global $g_sWindowsInfo = ""
Global $g_sHardware = ""
Global $g_sStorage = ""
Global $g_sUserProfiles = ""
Global $g_sProcesses = ""
Global $g_sServices = ""
Global $g_sNetConfig = ""
Global $g_sNetConns = ""
Global $g_sNetDrives = ""
Global $g_sEncryption = ""
Global $g_sExtDevices = ""
Global $g_sSoftware = ""
Global $g_sAutostart = ""
Global $g_sFirewall = ""
Global $g_sLog = ""
Global $g_sFullReport = ""

; WMI-Objekt (global fuer Performance)
Global $g_oWMI = Null

; ============================================================================
; Hauptprogramm
; ============================================================================
_Main()

Func _Main()
    _Log("[*] WinRAT v1.0 gestartet - " & $g_sTS)

    If _Singleton("WinRAT_Mutex", 1) = 0 Then
        MsgBox(48, "WinRAT", "Eine Instanz laeuft bereits.")
        Exit
    EndIf

    ; WMI initialisieren
    $g_oWMI = ObjGet("winmgmts:\\.\root\cimv2")
    If @error Then
        MsgBox(16, "WinRAT", "WMI-Zugriff fehlgeschlagen. Abbruch.")
        Exit
    EndIf

    DirCreate($g_sTempDir)

    ProgressOn("WinRAT v1.0", "Forensische Systemanalyse...", "0%", -1, -1, 16)

    ProgressSet(5, "Windows-Informationen...")
    $g_sWindowsInfo = _CollectWindowsInfo()

    ProgressSet(12, "Hardware-Analyse...")
    $g_sHardware = _CollectHardware()

    ProgressSet(20, "Datentraeger-Analyse...")
    $g_sStorage = _CollectStorage()

    ProgressSet(30, "Benutzerprofile & Ordnergroessen...")
    $g_sUserProfiles = _CollectUserProfiles()

    ProgressSet(42, "Laufende Prozesse...")
    $g_sProcesses = _CollectProcesses()

    ProgressSet(50, "Windows-Dienste...")
    $g_sServices = _CollectServices()

    ProgressSet(58, "Netzwerkkonfiguration...")
    $g_sNetConfig = _CollectNetworkConfig()

    ProgressSet(65, "Aktive Netzwerkverbindungen...")
    $g_sNetConns = _CollectNetworkConnections()

    ProgressSet(72, "Netzlaufwerke & Freigaben...")
    $g_sNetDrives = _CollectNetworkDrives()

    ProgressSet(78, "Verschluesselung...")
    $g_sEncryption = _CollectEncryption()

    ProgressSet(82, "Externe Geraete & USB...")
    $g_sExtDevices = _CollectExternalDevices()

    ProgressSet(87, "Installierte Software...")
    $g_sSoftware = _CollectSoftware()

    ProgressSet(91, "Autostart-Eintraege...")
    $g_sAutostart = _CollectAutostart()

    ProgressSet(94, "Firewall-Status...")
    $g_sFirewall = _CollectFirewall()

    ProgressSet(96, "Berichte speichern...")
    _BuildFullReport()
    _SaveAllFiles()

    ProgressSet(98, "ZIP-Archiv erstellen...")
    _CreateZip()

    ProgressSet(100, "Fertig!")
    Sleep(500)
    ProgressOff()

    _Log("[+] Analyse abgeschlossen.")
    _Log("[+] ZIP: " & $g_sZipPath)

    _ShowGUI()

    DirRemove($g_sTempDir, 1)
EndFunc

; ============================================================================
; 01 - WINDOWS-INFORMATIONEN
; ============================================================================
Func _CollectWindowsInfo()
    _Log("[*] Sammle Windows-Informationen...")
    Local $s = _SectionHeader("WINDOWS-INFORMATIONEN")

    $s &= "Computername:        " & @ComputerName & @CRLF
    $s &= "Benutzername:        " & @UserName & @CRLF
    $s &= "Domaene:             " & @LogonDomain & @CRLF
    $s &= "OS-Version:          " & @OSVersion & @CRLF
    $s &= "OS-Build:            " & @OSBuild & @CRLF
    $s &= "Architektur:         " & @OSArch & @CRLF
    $s &= "Service Pack:        " & @OSServicePack & @CRLF
    $s &= "Sprache:             " & @OSLang & @CRLF
    $s &= "Windows-Verz.:       " & @WindowsDir & @CRLF
    $s &= "System-Verz.:        " & @SystemDir & @CRLF
    $s &= "Temp-Verz.:          " & @TempDir & @CRLF
    $s &= @CRLF

    ; Detaillierte OS-Info via WMI
    Local $oOS = $g_oWMI.ExecQuery("SELECT Caption, Version, BuildNumber, OSArchitecture, " & _
        "InstallDate, LastBootUpTime, RegisteredUser, Organization, " & _
        "SerialNumber, SystemDirectory FROM Win32_OperatingSystem")
    For $o In $oOS
        $s &= "OS-Caption:          " & $o.Caption & @CRLF
        $s &= "Vollversion:         " & $o.Version & @CRLF
        $s &= "Build:               " & $o.BuildNumber & @CRLF
        $s &= "Seriennummer:        " & $o.SerialNumber & @CRLF
        $s &= "Installiert am:      " & _WMIDate($o.InstallDate) & @CRLF
        $s &= "Letzter Boot:        " & _WMIDate($o.LastBootUpTime) & @CRLF
        $s &= "Reg. Benutzer:       " & $o.RegisteredUser & @CRLF
        $s &= "Organisation:        " & $o.Organization & @CRLF
    Next
    $s &= @CRLF

    ; Zeitzone
    Local $oTZ = $g_oWMI.ExecQuery("SELECT Caption, Bias FROM Win32_TimeZone")
    For $o In $oTZ
        $s &= "Zeitzone:            " & $o.Caption & " (UTC" & _FormatBias($o.Bias) & ")" & @CRLF
    Next
    $s &= "Aktuelle Zeit:       " & @YEAR & "-" & @MON & "-" & @MDAY & " " & @HOUR & ":" & @MIN & ":" & @SEC & @CRLF
    $s &= @CRLF

    ; Uptime
    Local $oCS = $g_oWMI.ExecQuery("SELECT LastLoadInfo, SystemType, TotalPhysicalMemory, " & _
        "Manufacturer, Model, Domain, DomainRole FROM Win32_ComputerSystem")
    For $o In $oCS
        $s &= "Hersteller:          " & $o.Manufacturer & @CRLF
        $s &= "Modell:              " & $o.Model & @CRLF
        $s &= "Systemtyp:           " & $o.SystemType & @CRLF
        $s &= "Domaene:             " & $o.Domain & @CRLF
        Local $sRole = ""
        Switch $o.DomainRole
            Case 0 : $sRole = "Standalone Workstation"
            Case 1 : $sRole = "Member Workstation"
            Case 2 : $sRole = "Standalone Server"
            Case 3 : $sRole = "Member Server"
            Case 4 : $sRole = "Backup Domain Controller"
            Case 5 : $sRole = "Primary Domain Controller"
        EndSwitch
        $s &= "Rolle:               " & $sRole & @CRLF
    Next

    Return $s & @CRLF
EndFunc

; ============================================================================
; 02 - HARDWARE
; ============================================================================
Func _CollectHardware()
    _Log("[*] Sammle Hardware-Informationen...")
    Local $s = _SectionHeader("HARDWARE-INFORMATIONEN")

    ; CPU
    $s &= "--- Prozessor (CPU) ---" & @CRLF
    Local $oCPU = $g_oWMI.ExecQuery("SELECT Name, Manufacturer, NumberOfCores, " & _
        "NumberOfLogicalProcessors, MaxClockSpeed, L2CacheSize, L3CacheSize, " & _
        "Architecture, ProcessorId, SocketDesignation FROM Win32_Processor")
    For $o In $oCPU
        $s &= "  Name:              " & $o.Name & @CRLF
        $s &= "  Hersteller:        " & $o.Manufacturer & @CRLF
        $s &= "  Kerne:             " & $o.NumberOfCores & " phys. / " & $o.NumberOfLogicalProcessors & " log." & @CRLF
        $s &= "  Max. Takt:         " & $o.MaxClockSpeed & " MHz" & @CRLF
        $s &= "  L2 Cache:          " & $o.L2CacheSize & " KB" & @CRLF
        $s &= "  L3 Cache:          " & $o.L3CacheSize & " KB" & @CRLF
        $s &= "  Sockel:            " & $o.SocketDesignation & @CRLF
        $s &= "  Prozessor-ID:      " & $o.ProcessorId & @CRLF
    Next
    $s &= @CRLF

    ; RAM
    $s &= "--- Arbeitsspeicher (RAM) ---" & @CRLF
    Local $oRAM = $g_oWMI.ExecQuery("SELECT BankLabel, Capacity, Speed, Manufacturer, " & _
        "PartNumber, SerialNumber, ConfiguredClockSpeed FROM Win32_PhysicalMemory")
    Local $iTotalRAM = 0
    Local $iSlot = 0
    For $o In $oRAM
        $iSlot += 1
        Local $iCap = Number($o.Capacity)
        $iTotalRAM += $iCap
        $s &= "  Slot " & $iSlot & ": " & $o.BankLabel & @CRLF
        $s &= "    Kapazitaet:      " & _FormatSize($iCap) & @CRLF
        $s &= "    Geschw.:         " & $o.Speed & " MHz (konfig: " & $o.ConfiguredClockSpeed & " MHz)" & @CRLF
        $s &= "    Hersteller:      " & $o.Manufacturer & @CRLF
        $s &= "    Teilenr.:        " & StringStripWS($o.PartNumber, 3) & @CRLF
        $s &= "    Seriennr.:       " & $o.SerialNumber & @CRLF
    Next
    $s &= "  Gesamt-RAM:        " & _FormatSize($iTotalRAM) & " (" & $iSlot & " Module)" & @CRLF & @CRLF

    ; Mainboard
    $s &= "--- Mainboard ---" & @CRLF
    Local $oMB = $g_oWMI.ExecQuery("SELECT Manufacturer, Product, Version, SerialNumber FROM Win32_BaseBoard")
    For $o In $oMB
        $s &= "  Hersteller:        " & $o.Manufacturer & @CRLF
        $s &= "  Produkt:           " & $o.Product & @CRLF
        $s &= "  Version:           " & $o.Version & @CRLF
        $s &= "  Seriennr.:         " & $o.SerialNumber & @CRLF
    Next
    $s &= @CRLF

    ; BIOS/UEFI
    $s &= "--- BIOS/UEFI ---" & @CRLF
    Local $oBIOS = $g_oWMI.ExecQuery("SELECT Manufacturer, Name, SMBIOSBIOSVersion, " & _
        "SerialNumber, ReleaseDate, SMBIOSMajorVersion, SMBIOSMinorVersion FROM Win32_BIOS")
    For $o In $oBIOS
        $s &= "  Hersteller:        " & $o.Manufacturer & @CRLF
        $s &= "  Name:              " & $o.Name & @CRLF
        $s &= "  SMBIOS-Version:    " & $o.SMBIOSBIOSVersion & @CRLF
        $s &= "  SMBIOS:            " & $o.SMBIOSMajorVersion & "." & $o.SMBIOSMinorVersion & @CRLF
        $s &= "  Release:           " & _WMIDate($o.ReleaseDate) & @CRLF
        $s &= "  System-Seriennr.:  " & $o.SerialNumber & @CRLF
    Next
    $s &= @CRLF

    ; GPU
    $s &= "--- Grafikkarte (GPU) ---" & @CRLF
    Local $oGPU = $g_oWMI.ExecQuery("SELECT Name, AdapterRAM, DriverVersion, " & _
        "VideoProcessor, CurrentHorizontalResolution, CurrentVerticalResolution FROM Win32_VideoController")
    For $o In $oGPU
        $s &= "  Name:              " & $o.Name & @CRLF
        $s &= "  VRAM:              " & _FormatSize(Number($o.AdapterRAM)) & @CRLF
        $s &= "  Treiber:           " & $o.DriverVersion & @CRLF
        $s &= "  Prozessor:         " & $o.VideoProcessor & @CRLF
        $s &= "  Aufloesung:        " & $o.CurrentHorizontalResolution & "x" & $o.CurrentVerticalResolution & @CRLF
    Next
    $s &= @CRLF

    ; Audio
    $s &= "--- Audiogeraete ---" & @CRLF
    Local $oAud = $g_oWMI.ExecQuery("SELECT Name, Manufacturer, Status FROM Win32_SoundDevice")
    For $o In $oAud
        $s &= "  " & $o.Name & " (" & $o.Manufacturer & ") [" & $o.Status & "]" & @CRLF
    Next

    Return $s & @CRLF
EndFunc

; ============================================================================
; 03 - DATENTRAEGER & SPEICHER
; ============================================================================
Func _CollectStorage()
    _Log("[*] Analysiere Datentraeger...")
    Local $s = _SectionHeader("DATENTRAEGER & SPEICHER")

    ; Physische Festplatten
    $s &= "--- Physische Datentraeger ---" & @CRLF
    Local $oDisk = $g_oWMI.ExecQuery("SELECT Model, Size, InterfaceType, MediaType, " & _
        "SerialNumber, Partitions, BytesPerSector, Status, Index FROM Win32_DiskDrive")
    For $o In $oDisk
        $s &= "  Disk " & $o.Index & ": " & $o.Model & @CRLF
        $s &= "    Kapazitaet:      " & _FormatSize(Number($o.Size)) & @CRLF
        $s &= "    Schnittstelle:   " & $o.InterfaceType & @CRLF
        $s &= "    Medientyp:       " & $o.MediaType & @CRLF
        $s &= "    Partitionen:     " & $o.Partitions & @CRLF
        $s &= "    Seriennr.:       " & $o.SerialNumber & @CRLF
        $s &= "    Status:          " & $o.Status & @CRLF
    Next
    $s &= @CRLF

    ; Partitionen
    $s &= "--- Partitionen ---" & @CRLF
    Local $oPart = $g_oWMI.ExecQuery("SELECT Name, Size, Type, Bootable, BootPartition, " & _
        "PrimaryPartition, DiskIndex FROM Win32_DiskPartition")
    For $o In $oPart
        $s &= "  " & $o.Name & @CRLF
        $s &= "    Groesse:         " & _FormatSize(Number($o.Size)) & @CRLF
        $s &= "    Typ:             " & $o.Type & @CRLF
        $s &= "    Boot:            " & $o.BootPartition & "  Primaer: " & $o.PrimaryPartition & @CRLF
    Next
    $s &= @CRLF

    ; Logische Laufwerke
    $s &= "--- Logische Laufwerke ---" & @CRLF
    $s &= StringFormat("  %-6s %-10s %-12s %-12s %-8s %-10s %s", _
        "Lfw.", "Dateisys.", "Gesamt", "Frei", "Belegt%", "Typ", "Bezeichnung") & @CRLF
    $s &= "  " & _StringRepeat("-", 90) & @CRLF

    Local $oDrives = $g_oWMI.ExecQuery("SELECT DeviceID, FileSystem, Size, FreeSpace, " & _
        "DriveType, VolumeName, VolumeSerialNumber FROM Win32_LogicalDisk")
    For $o In $oDrives
        Local $iTotal = Number($o.Size)
        Local $iFree = Number($o.FreeSpace)
        Local $iUsedPct = 0
        If $iTotal > 0 Then $iUsedPct = Round(($iTotal - $iFree) / $iTotal * 100, 1)
        Local $sDrvType = ""
        Switch $o.DriveType
            Case 2 : $sDrvType = "Wechsel"
            Case 3 : $sDrvType = "Fest"
            Case 4 : $sDrvType = "Netzwerk"
            Case 5 : $sDrvType = "CD/DVD"
            Case 6 : $sDrvType = "RAM-Disk"
            Case Else : $sDrvType = "Unbekannt"
        EndSwitch
        $s &= StringFormat("  %-6s %-10s %-12s %-12s %-8s %-10s %s", _
            $o.DeviceID, $o.FileSystem, _FormatSize($iTotal), _FormatSize($iFree), _
            $iUsedPct & "%", $sDrvType, $o.VolumeName) & @CRLF
        $s &= "    Volume-Seriennr.: " & $o.VolumeSerialNumber & @CRLF
    Next

    Return $s & @CRLF
EndFunc

; ============================================================================
; 04 - BENUTZERPROFILE & ORDNERGROESSEN
; ============================================================================
Func _CollectUserProfiles()
    _Log("[*] Analysiere Benutzerprofile und Ordnergroessen...")
    Local $s = _SectionHeader("BENUTZERPROFILE & ORDNERGROESSEN")

    ; Benutzerkonten via WMI
    $s &= "--- Windows-Benutzerkonten ---" & @CRLF
    Local $oUsers = $g_oWMI.ExecQuery("SELECT Name, FullName, Description, Disabled, " & _
        "Lockout, PasswordRequired, SID, LocalAccount, Domain FROM Win32_UserAccount " & _
        "WHERE LocalAccount=True")
    For $o In $oUsers
        Local $sDisabled = "Aktiv"
        If $o.Disabled Then $sDisabled = "DEAKTIVIERT"
        $s &= "  " & $o.Name & " (" & $sDisabled & ")" & @CRLF
        If $o.FullName <> "" Then $s &= "    Voller Name:     " & $o.FullName & @CRLF
        $s &= "    SID:             " & $o.SID & @CRLF
        If $o.Description <> "" Then $s &= "    Beschreibung:    " & $o.Description & @CRLF
        $s &= "    Passwort noetig: " & $o.PasswordRequired & @CRLF
        If $o.Lockout Then $s &= "    >>> GESPERRT <<<" & @CRLF
    Next
    $s &= @CRLF

    ; Profilverzeichnisse via WMI
    $s &= "--- Benutzerprofile ---" & @CRLF
    Local $oProfiles = $g_oWMI.ExecQuery("SELECT LocalPath, SID, LastUseTime, Loaded, " & _
        "Special FROM Win32_UserProfile WHERE Special=False")
    For $o In $oProfiles
        Local $sPath = $o.LocalPath
        $s &= "  Profil: " & $sPath & @CRLF
        $s &= "    SID:             " & $o.SID & @CRLF
        $s &= "    Letzte Nutzung:  " & _WMIDate($o.LastUseTime) & @CRLF
        $s &= "    Geladen:         " & $o.Loaded & @CRLF

        ; Ordnergroessen berechnen
        If FileExists($sPath) Then
            $s &= _AnalyzeUserFolder($sPath)
        EndIf
        $s &= @CRLF
    Next

    Return $s & @CRLF
EndFunc

; Analysiert einen Benutzerordner (Top-Level Unterordner mit Groessen)
Func _AnalyzeUserFolder($sProfilePath)
    Local $s = ""
    Local $iTotalSize = 0

    ; Standard-Ordner analysieren
    Local $aFolders[9] = ["Desktop", "Documents", "Dokumente", "Downloads", _
        "Pictures", "Bilder", "Videos", "Music", "Musik"]

    $s &= StringFormat("    %-20s %12s %8s %8s", "Ordner", "Groesse", "Dateien", "Ordner") & @CRLF
    $s &= "    " & _StringRepeat("-", 55) & @CRLF

    For $i = 0 To UBound($aFolders) - 1
        Local $sFolder = $sProfilePath & "\" & $aFolders[$i]
        If Not FileExists($sFolder) Then ContinueLoop
        Local $aSize = DirGetSize($sFolder, 1) ; [size, files, dirs]
        If @error Then ContinueLoop
        $iTotalSize += $aSize[0]
        $s &= StringFormat("    %-20s %12s %8d %8d", _
            $aFolders[$i], _FormatSize($aSize[0]), $aSize[1], $aSize[2]) & @CRLF
    Next

    ; AppData
    Local $sAppData = $sProfilePath & "\AppData"
    If FileExists($sAppData) Then
        Local $aAD = DirGetSize($sAppData, 1)
        If Not @error Then
            $iTotalSize += $aAD[0]
            $s &= StringFormat("    %-20s %12s %8d %8d", _
                "AppData", _FormatSize($aAD[0]), $aAD[1], $aAD[2]) & @CRLF
        EndIf
    EndIf

    ; Profil-Gesamtgroesse
    Local $aTotal = DirGetSize($sProfilePath, 1)
    If Not @error Then
        $s &= "    " & _StringRepeat("-", 55) & @CRLF
        $s &= StringFormat("    %-20s %12s %8d %8d", _
            "GESAMT", _FormatSize($aTotal[0]), $aTotal[1], $aTotal[2]) & @CRLF
    EndIf

    Return $s
EndFunc

; ============================================================================
; 05 - LAUFENDE PROZESSE
; ============================================================================
Func _CollectProcesses()
    _Log("[*] Dokumentiere laufende Prozesse...")
    Local $s = _SectionHeader("LAUFENDE PROZESSE")

    $s &= StringFormat("  %-7s %-30s %-7s %-12s %-20s %s", _
        "PID", "Name", "PPID", "Speicher", "Erstellt", "Pfad") & @CRLF
    $s &= "  " & _StringRepeat("-", 120) & @CRLF

    Local $oProcs = $g_oWMI.ExecQuery("SELECT ProcessId, Name, ExecutablePath, " & _
        "CommandLine, WorkingSetSize, CreationDate, ParentProcessId, " & _
        "ThreadCount, HandleCount FROM Win32_Process")
    Local $iCount = 0

    For $o In $oProcs
        $iCount += 1
        Local $iMem = Number($o.WorkingSetSize)
        $s &= StringFormat("  %-7s %-30s %-7s %-12s %-20s %s", _
            $o.ProcessId, _
            StringLeft($o.Name, 30), _
            $o.ParentProcessId, _
            _FormatSize($iMem), _
            _WMIDate($o.CreationDate), _
            $o.ExecutablePath) & @CRLF
    Next

    $s &= @CRLF & "  Gesamt: " & $iCount & " Prozesse" & @CRLF & @CRLF

    ; Detaillierte Prozessliste mit Befehlszeilen
    $s &= "--- Detaillierte Befehlszeilen ---" & @CRLF
    Local $oProcs2 = $g_oWMI.ExecQuery("SELECT ProcessId, Name, CommandLine FROM Win32_Process " & _
        "WHERE CommandLine IS NOT NULL")
    For $o In $oProcs2
        Local $sCmd = $o.CommandLine
        If $sCmd <> "" Then
            $s &= "  [PID " & $o.ProcessId & "] " & $o.Name & @CRLF
            $s &= "    > " & $sCmd & @CRLF
        EndIf
    Next

    Return $s & @CRLF
EndFunc

; ============================================================================
; 06 - WINDOWS-DIENSTE
; ============================================================================
Func _CollectServices()
    _Log("[*] Dokumentiere Windows-Dienste...")
    Local $s = _SectionHeader("WINDOWS-DIENSTE")

    ; Laufende Dienste
    $s &= "--- Laufende Dienste ---" & @CRLF
    $s &= StringFormat("  %-30s %-45s %-12s %s", "Name", "Anzeigename", "Starttyp", "Pfad") & @CRLF
    $s &= "  " & _StringRepeat("-", 120) & @CRLF

    Local $oSvc = $g_oWMI.ExecQuery("SELECT Name, DisplayName, State, StartMode, " & _
        "PathName, ProcessId FROM Win32_Service WHERE State='Running' ORDER BY Name")
    Local $iRunning = 0
    For $o In $oSvc
        $iRunning += 1
        $s &= StringFormat("  %-30s %-45s %-12s %s", _
            StringLeft($o.Name, 30), _
            StringLeft($o.DisplayName, 45), _
            $o.StartMode, _
            $o.PathName) & @CRLF
    Next
    $s &= "  Laufende Dienste: " & $iRunning & @CRLF & @CRLF

    ; Gestoppte Dienste (nur Auto-Start)
    $s &= "--- Gestoppte Dienste (Auto-Start) ---" & @CRLF
    Local $oStopped = $g_oWMI.ExecQuery("SELECT Name, DisplayName, StartMode, PathName " & _
        "FROM Win32_Service WHERE State<>'Running' AND StartMode='Auto' ORDER BY Name")
    For $o In $oStopped
        $s &= "  [GESTOPPT] " & $o.Name & " - " & $o.DisplayName & @CRLF
        $s &= "    Pfad: " & $o.PathName & @CRLF
    Next

    Return $s & @CRLF
EndFunc

; ============================================================================
; 07 - NETZWERKKONFIGURATION
; ============================================================================
Func _CollectNetworkConfig()
    _Log("[*] Sammle Netzwerkkonfiguration...")
    Local $s = _SectionHeader("NETZWERKKONFIGURATION")

    ; Netzwerkadapter
    $s &= "--- Aktive Netzwerkadapter ---" & @CRLF
    Local $oNet = $g_oWMI.ExecQuery("SELECT Description, MACAddress, DHCPEnabled, " & _
        "DHCPServer, DNSDomain, IPAddress, IPSubnet, DefaultIPGateway, " & _
        "DNSServerSearchOrder FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=True")
    For $o In $oNet
        $s &= "  Adapter: " & $o.Description & @CRLF
        $s &= "    MAC:             " & $o.MACAddress & @CRLF
        $s &= "    DHCP:            " & $o.DHCPEnabled & @CRLF
        If $o.DHCPEnabled Then $s &= "    DHCP-Server:     " & $o.DHCPServer & @CRLF

        If IsArray($o.IPAddress) Then
            For $sIP In $o.IPAddress
                $s &= "    IP:              " & $sIP & @CRLF
            Next
        EndIf
        If IsArray($o.IPSubnet) Then
            For $sSub In $o.IPSubnet
                $s &= "    Subnetz:         " & $sSub & @CRLF
            Next
        EndIf
        If IsArray($o.DefaultIPGateway) Then
            For $sGW In $o.DefaultIPGateway
                $s &= "    Gateway:         " & $sGW & @CRLF
            Next
        EndIf
        If IsArray($o.DNSServerSearchOrder) Then
            For $sDNS In $o.DNSServerSearchOrder
                $s &= "    DNS:             " & $sDNS & @CRLF
            Next
        EndIf
        $s &= "    DNS-Domaene:     " & $o.DNSDomain & @CRLF & @CRLF
    Next

    ; ARP-Tabelle
    $s &= "--- ARP-Tabelle ---" & @CRLF
    $s &= _RunCmd("arp -a") & @CRLF

    ; Routing-Tabelle
    $s &= "--- Routing-Tabelle ---" & @CRLF
    $s &= _RunCmd("route print") & @CRLF

    ; DNS-Cache (Auszug)
    $s &= "--- DNS-Cache (letzte Eintraege) ---" & @CRLF
    $s &= _RunCmd("ipconfig /displaydns") & @CRLF

    Return $s & @CRLF
EndFunc

; ============================================================================
; 08 - AKTIVE NETZWERKVERBINDUNGEN
; ============================================================================
Func _CollectNetworkConnections()
    _Log("[*] Ermittle aktive Netzwerkverbindungen...")
    Local $s = _SectionHeader("AKTIVE NETZWERKVERBINDUNGEN")

    ; netstat -ano fuer alle Verbindungen mit PIDs
    $s &= "--- Alle Verbindungen (netstat -ano) ---" & @CRLF
    $s &= _RunCmd("netstat -ano") & @CRLF

    ; Nur ESTABLISHED-Verbindungen hervorheben
    $s &= "--- Nur aktive Verbindungen (ESTABLISHED) ---" & @CRLF
    $s &= _RunCmd("netstat -ano | findstr ESTABLISHED") & @CRLF

    ; Listening Ports
    $s &= "--- Offene Ports (LISTENING) ---" & @CRLF
    $s &= _RunCmd("netstat -ano | findstr LISTENING") & @CRLF

    Return $s & @CRLF
EndFunc

; ============================================================================
; 09 - NETZLAUFWERKE & FREIGABEN
; ============================================================================
Func _CollectNetworkDrives()
    _Log("[*] Ermittle Netzlaufwerke und Freigaben...")
    Local $s = _SectionHeader("NETZLAUFWERKE & FREIGABEN")

    ; Zugeordnete Netzlaufwerke via WMI
    $s &= "--- Zugeordnete Netzlaufwerke ---" & @CRLF
    Local $oMap = $g_oWMI.ExecQuery("SELECT Name, ProviderName, FileSystem, " & _
        "Size, FreeSpace FROM Win32_MappedLogicalDisk")
    Local $iMapped = 0
    For $o In $oMap
        $iMapped += 1
        $s &= "  " & $o.Name & " => " & $o.ProviderName & @CRLF
        $s &= "    Dateisystem:     " & $o.FileSystem & @CRLF
        $s &= "    Groesse:         " & _FormatSize(Number($o.Size)) & @CRLF
        $s &= "    Frei:            " & _FormatSize(Number($o.FreeSpace)) & @CRLF
    Next
    If $iMapped = 0 Then $s &= "  (Keine zugeordneten Netzlaufwerke)" & @CRLF
    $s &= @CRLF

    ; net use Ausgabe
    $s &= "--- net use ---" & @CRLF
    $s &= _RunCmd("net use") & @CRLF

    ; Lokale Freigaben
    $s &= "--- Lokale Freigaben ---" & @CRLF
    Local $oShares = $g_oWMI.ExecQuery("SELECT Name, Path, Description, Type FROM Win32_Share")
    For $o In $oShares
        Local $sType = ""
        Switch $o.Type
            Case 0 : $sType = "Ordner"
            Case 1 : $sType = "Drucker"
            Case 2 : $sType = "Geraet"
            Case 3 : $sType = "IPC"
            Case 2147483648 : $sType = "Admin-Ordner"
            Case 2147483649 : $sType = "Admin-Drucker"
            Case 2147483651 : $sType = "Admin-IPC"
            Case Else : $sType = "Typ " & $o.Type
        EndSwitch
        $s &= "  " & $o.Name & " => " & $o.Path & " [" & $sType & "]"
        If $o.Description <> "" Then $s &= " (" & $o.Description & ")"
        $s &= @CRLF
    Next

    ; Persistente Netzlaufwerke aus Registry
    $s &= @CRLF & "--- Persistente Netzlaufwerke (Registry) ---" & @CRLF
    Local $k = 1
    While True
        Local $sKey = RegEnumKey("HKCU\Network", $k)
        If @error Then ExitLoop
        Local $sRemote = RegRead("HKCU\Network\" & $sKey, "RemotePath")
        Local $sUser = RegRead("HKCU\Network\" & $sKey, "UserName")
        $s &= "  " & $sKey & ": => " & $sRemote
        If $sUser <> "" Then $s &= " (User: " & $sUser & ")"
        $s &= @CRLF
        $k += 1
    WEnd
    If $k = 1 Then $s &= "  (Keine)" & @CRLF

    Return $s & @CRLF
EndFunc

; ============================================================================
; 10 - VERSCHLUESSELUNG
; ============================================================================
Func _CollectEncryption()
    _Log("[*] Pruefe Verschluesselungsstatus...")
    Local $s = _SectionHeader("VERSCHLUESSELUNG & TPM")

    ; BitLocker
    $s &= "--- BitLocker-Status ---" & @CRLF
    Local $sBitLocker = _RunCmd("manage-bde -status", 15)
    If StringLen($sBitLocker) > 10 Then
        $s &= $sBitLocker & @CRLF
    Else
        $s &= "  BitLocker nicht verfuegbar oder Zugriff verweigert." & @CRLF
    EndIf
    $s &= @CRLF

    ; TPM (Trusted Platform Module)
    $s &= "--- TPM-Status ---" & @CRLF
    Local $sTPM = _RunCmd('powershell -NoProfile -Command "Get-Tpm | Format-List"', 10)
    If StringLen($sTPM) > 5 Then
        $s &= $sTPM & @CRLF
    Else
        $s &= "  TPM-Abfrage nicht verfuegbar." & @CRLF
    EndIf
    $s &= @CRLF

    ; Verschluesselte Laufwerke via WMI (Win32_EncryptableVolume)
    $s &= "--- Verschluesselbare Volumes ---" & @CRLF
    Local $oEnc = ObjGet("winmgmts:\\.\root\cimv2\security\microsoftvolumeencryption")
    If Not @error Then
        Local $oVols = $oEnc.ExecQuery("SELECT DriveLetter, ProtectionStatus, ConversionStatus FROM Win32_EncryptableVolume")
        If Not @error Then
            For $o In $oVols
                Local $sProt = ""
                Switch $o.ProtectionStatus
                    Case 0 : $sProt = "AUS"
                    Case 1 : $sProt = "AN"
                    Case 2 : $sProt = "UNBEKANNT"
                EndSwitch
                $s &= "  " & $o.DriveLetter & " - Schutz: " & $sProt & @CRLF
            Next
        EndIf
    Else
        $s &= "  (WMI-Verschluesselungs-Namespace nicht verfuegbar)" & @CRLF
    EndIf

    Return $s & @CRLF
EndFunc

; ============================================================================
; 11 - EXTERNE GERAETE & USB
; ============================================================================
Func _CollectExternalDevices()
    _Log("[*] Ermittle externe Geraete und USB-Historie...")
    Local $s = _SectionHeader("EXTERNE GERAETE & USB")

    ; Aktuell verbundene USB-Geraete
    $s &= "--- Aktuell verbundene USB-Geraete ---" & @CRLF
    Local $oUSB = $g_oWMI.ExecQuery("SELECT Name, DeviceID, Manufacturer, Status, " & _
        "Description FROM Win32_PnPEntity WHERE DeviceID LIKE 'USB%'")
    Local $iUSB = 0
    For $o In $oUSB
        $iUSB += 1
        $s &= "  " & $o.Name & @CRLF
        $s &= "    ID:              " & $o.DeviceID & @CRLF
        If $o.Manufacturer <> "" And $o.Manufacturer <> "(Standard-USB-HUB)" Then
            $s &= "    Hersteller:      " & $o.Manufacturer & @CRLF
        EndIf
        $s &= "    Status:          " & $o.Status & @CRLF
    Next
    $s &= "  Gesamt: " & $iUSB & " USB-Geraete" & @CRLF & @CRLF

    ; USB-Speichergeraete History (Registry USBSTOR)
    $s &= "--- USB-Speichergeraete Historie (USBSTOR) ---" & @CRLF
    Local $k = 1
    While True
        Local $sDevKey = RegEnumKey("HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR", $k)
        If @error Then ExitLoop

        $s &= "  Geraet: " & $sDevKey & @CRLF

        ; Untereintraege (Seriennummern)
        Local $j = 1
        While True
            Local $sSerial = RegEnumKey("HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR\" & $sDevKey, $j)
            If @error Then ExitLoop
            Local $sFriendly = RegRead("HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR\" & $sDevKey & "\" & $sSerial, "FriendlyName")
            $s &= "    Seriennr.:       " & $sSerial & @CRLF
            If $sFriendly <> "" Then $s &= "    Name:            " & $sFriendly & @CRLF
            $j += 1
        WEnd
        $k += 1
    WEnd
    If $k = 1 Then $s &= "  (Keine USBSTOR-Eintraege)" & @CRLF
    $s &= @CRLF

    ; Bluetooth-Geraete
    $s &= "--- Bluetooth-Geraete ---" & @CRLF
    Local $oBT = $g_oWMI.ExecQuery("SELECT Name, DeviceID, Status FROM Win32_PnPEntity " & _
        "WHERE DeviceID LIKE 'BTHENUM%' OR DeviceID LIKE 'BTH%'")
    Local $iBT = 0
    For $o In $oBT
        $iBT += 1
        $s &= "  " & $o.Name & " [" & $o.Status & "]" & @CRLF
    Next
    If $iBT = 0 Then $s &= "  (Keine Bluetooth-Geraete)" & @CRLF
    $s &= @CRLF

    ; Monitore
    $s &= "--- Monitore ---" & @CRLF
    Local $oMon = $g_oWMI.ExecQuery("SELECT Name, DeviceID FROM Win32_DesktopMonitor")
    For $o In $oMon
        $s &= "  " & $o.Name & " (" & $o.DeviceID & ")" & @CRLF
    Next

    Return $s & @CRLF
EndFunc

; ============================================================================
; 12 - INSTALLIERTE SOFTWARE
; ============================================================================
Func _CollectSoftware()
    _Log("[*] Ermittle installierte Software...")
    Local $s = _SectionHeader("INSTALLIERTE SOFTWARE")

    $s &= StringFormat("  %-45s %-15s %-20s %s", "Name", "Version", "Installiert", "Hersteller") & @CRLF
    $s &= "  " & _StringRepeat("-", 110) & @CRLF

    ; 64-Bit + 32-Bit Uninstall-Keys
    Local $aRegPaths[2] = [ _
        "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", _
        "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" _
    ]

    Local $iCount = 0
    Local $aNames[0] ; Duplikat-Vermeidung

    For $r = 0 To 1
        Local $k = 1
        While True
            Local $sKey = RegEnumKey($aRegPaths[$r], $k)
            If @error Then ExitLoop

            Local $sName = RegRead($aRegPaths[$r] & "\" & $sKey, "DisplayName")
            If $sName = "" Then
                $k += 1
                ContinueLoop
            EndIf

            ; Duplikat-Check
            If _ArraySearch($aNames, $sName) >= 0 Then
                $k += 1
                ContinueLoop
            EndIf
            _ArrayAdd($aNames, $sName)

            Local $sVer = RegRead($aRegPaths[$r] & "\" & $sKey, "DisplayVersion")
            Local $sPub = RegRead($aRegPaths[$r] & "\" & $sKey, "Publisher")
            Local $sInstDate = RegRead($aRegPaths[$r] & "\" & $sKey, "InstallDate")

            $s &= StringFormat("  %-45s %-15s %-20s %s", _
                StringLeft($sName, 45), _
                StringLeft($sVer, 15), _
                $sInstDate, _
                StringLeft($sPub, 30)) & @CRLF

            $iCount += 1
            $k += 1
        WEnd
    Next

    $s &= @CRLF & "  Gesamt: " & $iCount & " Programme" & @CRLF

    Return $s & @CRLF
EndFunc

; ============================================================================
; 13 - AUTOSTART-EINTRAEGE
; ============================================================================
Func _CollectAutostart()
    _Log("[*] Pruefe Autostart-Eintraege...")
    Local $s = _SectionHeader("AUTOSTART-EINTRAEGE")

    ; Registry Run-Keys
    Local $aRunKeys[4][2] = [ _
        ["HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"], _
        ["HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"], _
        ["HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"], _
        ["HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"] _
    ]

    For $i = 0 To 3
        $s &= "--- " & $aRunKeys[$i][1] & " ---" & @CRLF
        Local $k = 1
        Local $iFound = 0
        While True
            Local $sValName = RegEnumVal($aRunKeys[$i][0], $k)
            If @error Then ExitLoop
            Local $sValData = RegRead($aRunKeys[$i][0], $sValName)
            $s &= "  " & $sValName & @CRLF
            $s &= "    > " & $sValData & @CRLF
            $iFound += 1
            $k += 1
        WEnd
        If $iFound = 0 Then $s &= "  (Keine Eintraege)" & @CRLF
        $s &= @CRLF
    Next

    ; Startup-Ordner
    $s &= "--- Autostart-Ordner (Benutzer) ---" & @CRLF
    $s &= "  Pfad: " & @StartupDir & @CRLF
    Local $aStartup = _FileListToArray(@StartupDir, "*", 1)
    If Not @error Then
        For $i = 1 To $aStartup[0]
            $s &= "  " & $aStartup[$i] & @CRLF
        Next
    Else
        $s &= "  (Leer)" & @CRLF
    EndIf
    $s &= @CRLF

    $s &= "--- Autostart-Ordner (Alle Benutzer) ---" & @CRLF
    $s &= "  Pfad: " & @StartupCommonDir & @CRLF
    Local $aStartupC = _FileListToArray(@StartupCommonDir, "*", 1)
    If Not @error Then
        For $i = 1 To $aStartupC[0]
            $s &= "  " & $aStartupC[$i] & @CRLF
        Next
    Else
        $s &= "  (Leer)" & @CRLF
    EndIf
    $s &= @CRLF

    ; Geplante Aufgaben (Zusammenfassung)
    $s &= "--- Geplante Aufgaben (Zusammenfassung) ---" & @CRLF
    $s &= _RunCmd('schtasks /query /FO LIST /NH 2>nul | findstr /i "Aufgabenname TaskName"', 10) & @CRLF

    Return $s & @CRLF
EndFunc

; ============================================================================
; 14 - FIREWALL-STATUS
; ============================================================================
Func _CollectFirewall()
    _Log("[*] Pruefe Firewall-Status...")
    Local $s = _SectionHeader("FIREWALL-STATUS")

    $s &= "--- Windows Firewall Profile ---" & @CRLF
    $s &= _RunCmd("netsh advfirewall show allprofiles", 10) & @CRLF

    ; Firewall-Regeln (nur eingehend, nur erlaubt)
    $s &= "--- Eingehende Firewall-Regeln (erlaubt) ---" & @CRLF
    $s &= _RunCmd('netsh advfirewall firewall show rule name=all dir=in | findstr /i "Regelname Rule.Name Aktiviert Enabled Aktion Action"', 15) & @CRLF

    Return $s & @CRLF
EndFunc

; ============================================================================
; BERICHT & DATEIEN
; ============================================================================

; Gesamtbericht zusammenstellen
Func _BuildFullReport()
    _Log("[*] Erstelle Gesamtbericht...")

    Local $sHeader = _StringRepeat("=", 70) & @CRLF
    $sHeader &= " WINRAT v1.0 - FORENSISCHE SYSTEMANALYSE" & @CRLF
    $sHeader &= " (c) 2026 by Ing. F. Weijers, weijers@cyberprofis.de" & @CRLF
    $sHeader &= _StringRepeat("=", 70) & @CRLF
    $sHeader &= " Scan-Datum:       " & $g_sTS & @CRLF
    $sHeader &= " Computer:         " & @ComputerName & @CRLF
    $sHeader &= " Benutzer:         " & @UserName & @CRLF
    $sHeader &= " Betriebssystem:   " & @OSVersion & " " & @OSArch & @CRLF
    $sHeader &= _StringRepeat("=", 70) & @CRLF & @CRLF

    $g_sFullReport = $sHeader
    $g_sFullReport &= $g_sWindowsInfo
    $g_sFullReport &= $g_sHardware
    $g_sFullReport &= $g_sStorage
    $g_sFullReport &= $g_sUserProfiles
    $g_sFullReport &= $g_sProcesses
    $g_sFullReport &= $g_sServices
    $g_sFullReport &= $g_sNetConfig
    $g_sFullReport &= $g_sNetConns
    $g_sFullReport &= $g_sNetDrives
    $g_sFullReport &= $g_sEncryption
    $g_sFullReport &= $g_sExtDevices
    $g_sFullReport &= $g_sSoftware
    $g_sFullReport &= $g_sAutostart
    $g_sFullReport &= $g_sFirewall
EndFunc

; Alle Dateien ins Temp-Verzeichnis schreiben
Func _SaveAllFiles()
    _Log("[*] Speichere Berichtsdateien...")

    _WriteSection("01_windows_info.txt", $g_sWindowsInfo)
    _WriteSection("02_hardware.txt", $g_sHardware)
    _WriteSection("03_datentraeger.txt", $g_sStorage)
    _WriteSection("04_benutzerprofile.txt", $g_sUserProfiles)
    _WriteSection("05_prozesse.txt", $g_sProcesses)
    _WriteSection("06_dienste.txt", $g_sServices)
    _WriteSection("07_netzwerk_config.txt", $g_sNetConfig)
    _WriteSection("08_netzwerk_verbindungen.txt", $g_sNetConns)
    _WriteSection("09_netzlaufwerke.txt", $g_sNetDrives)
    _WriteSection("10_verschluesselung.txt", $g_sEncryption)
    _WriteSection("11_externe_geraete.txt", $g_sExtDevices)
    _WriteSection("12_software.txt", $g_sSoftware)
    _WriteSection("13_autostart.txt", $g_sAutostart)
    _WriteSection("14_firewall.txt", $g_sFirewall)
    _WriteSection("KOMPLETT_systemanalyse.txt", $g_sFullReport)
    _WriteSection("scan_log.txt", $g_sLog)
EndFunc

; Hilfsfunktion: Sektion in Datei schreiben
Func _WriteSection($sFileName, $sContent)
    Local $hFile = FileOpen($g_sTempDir & "\" & $sFileName, 2 + 128) ; Overwrite + UTF-8
    FileWrite($hFile, $sContent)
    FileClose($hFile)
EndFunc

; ============================================================================
; ZIP-ARCHIV ERSTELLEN
; ============================================================================
Func _CreateZip()
    _Log("[*] Erstelle ZIP: " & $g_sZipPath)

    Local $sCmd = 'powershell -NoProfile -ExecutionPolicy Bypass -Command "' & _
        'Compress-Archive -Path ''' & $g_sTempDir & '\*'' -DestinationPath ''' & $g_sZipPath & ''' -Force"'
    Local $iRet = RunWait($sCmd, "", @SW_HIDE)

    If $iRet <> 0 Or Not FileExists($g_sZipPath) Then
        _Log("[!] Compress-Archive fehlgeschlagen, Fallback...")
        $sCmd = 'powershell -NoProfile -ExecutionPolicy Bypass -Command "' & _
            'Add-Type -Assembly ''System.IO.Compression.FileSystem''; ' & _
            '[IO.Compression.ZipFile]::CreateFromDirectory(''' & $g_sTempDir & ''', ''' & $g_sZipPath & ''')"'
        RunWait($sCmd, "", @SW_HIDE)
    EndIf

    If FileExists($g_sZipPath) Then
        _Log("[+] ZIP erstellt: " & _FormatSize(FileGetSize($g_sZipPath)))
    Else
        _Log("[-] ZIP konnte nicht erstellt werden!")
        MsgBox(16, "WinRAT", "ZIP-Archiv konnte nicht erstellt werden." & @CRLF & _
            "Daten befinden sich in:" & @CRLF & $g_sTempDir)
    EndIf
EndFunc

; ============================================================================
; GUI - ERGEBNISANZEIGE
; ============================================================================
Func _ShowGUI()
    Local $iW = 1024
    Local $iH = 700

    Local $hGUI = GUICreate("WinRAT v1.0 - Systemanalyse [" & @ComputerName & "]", _
        $iW, $iH, -1, -1, BitOR($WS_SIZEBOX, $WS_MAXIMIZEBOX, $WS_MINIMIZEBOX))

    ; Header
    Local $sHdr = "WinRAT v1.0 | " & @ComputerName & " | " & @UserName & " | " & @OSVersion & " " & @OSArch & " | " & $g_sTS
    GUICtrlCreateLabel($sHdr, 10, 8, $iW - 20, 18)

    ; Tabs
    Local $hTab = GUICtrlCreateTab(8, 30, $iW - 16, $iH - 90)
    Local $iEW = $iW - 30
    Local $iEH = $iH - 142

    ; Tab 1: Gesamtuebersicht
    GUICtrlCreateTabItem("Systemuebersicht")
    Local $hE1 = GUICtrlCreateEdit($g_sFullReport, 12, 58, $iEW, $iEH, _
        BitOR($ES_MULTILINE, $ES_READONLY, $WS_VSCROLL, $WS_HSCROLL, $ES_AUTOVSCROLL))
    GUICtrlSetFont($hE1, 9, 400, 0, "Consolas")

    ; Tab 2: Hardware & Speicher
    GUICtrlCreateTabItem("Hardware & Speicher")
    Local $hE2 = GUICtrlCreateEdit($g_sHardware & $g_sStorage, 12, 58, $iEW, $iEH, _
        BitOR($ES_MULTILINE, $ES_READONLY, $WS_VSCROLL, $WS_HSCROLL, $ES_AUTOVSCROLL))
    GUICtrlSetFont($hE2, 9, 400, 0, "Consolas")

    ; Tab 3: Benutzer & Dateien
    GUICtrlCreateTabItem("Benutzer & Dateien")
    Local $hE3 = GUICtrlCreateEdit($g_sUserProfiles, 12, 58, $iEW, $iEH, _
        BitOR($ES_MULTILINE, $ES_READONLY, $WS_VSCROLL, $WS_HSCROLL, $ES_AUTOVSCROLL))
    GUICtrlSetFont($hE3, 9, 400, 0, "Consolas")

    ; Tab 4: Prozesse & Dienste
    GUICtrlCreateTabItem("Prozesse & Dienste")
    Local $hE4 = GUICtrlCreateEdit($g_sProcesses & $g_sServices, 12, 58, $iEW, $iEH, _
        BitOR($ES_MULTILINE, $ES_READONLY, $WS_VSCROLL, $WS_HSCROLL, $ES_AUTOVSCROLL))
    GUICtrlSetFont($hE4, 9, 400, 0, "Consolas")

    ; Tab 5: Netzwerk
    GUICtrlCreateTabItem("Netzwerk")
    Local $hE5 = GUICtrlCreateEdit($g_sNetConfig & $g_sNetConns & $g_sNetDrives, 12, 58, $iEW, $iEH, _
        BitOR($ES_MULTILINE, $ES_READONLY, $WS_VSCROLL, $WS_HSCROLL, $ES_AUTOVSCROLL))
    GUICtrlSetFont($hE5, 9, 400, 0, "Consolas")

    ; Tab 6: Sicherheit
    GUICtrlCreateTabItem("Sicherheit")
    Local $hE6 = GUICtrlCreateEdit($g_sEncryption & $g_sExtDevices & $g_sFirewall, 12, 58, $iEW, $iEH, _
        BitOR($ES_MULTILINE, $ES_READONLY, $WS_VSCROLL, $WS_HSCROLL, $ES_AUTOVSCROLL))
    GUICtrlSetFont($hE6, 9, 400, 0, "Consolas")

    ; Tab 7: Software & Autostart
    GUICtrlCreateTabItem("Software & Autostart")
    Local $hE7 = GUICtrlCreateEdit($g_sSoftware & $g_sAutostart, 12, 58, $iEW, $iEH, _
        BitOR($ES_MULTILINE, $ES_READONLY, $WS_VSCROLL, $WS_HSCROLL, $ES_AUTOVSCROLL))
    GUICtrlSetFont($hE7, 9, 400, 0, "Consolas")

    ; Tab 8: Log
    GUICtrlCreateTabItem("Scan-Log")
    Local $hE8 = GUICtrlCreateEdit($g_sLog, 12, 58, $iEW, $iEH, _
        BitOR($ES_MULTILINE, $ES_READONLY, $WS_VSCROLL, $WS_HSCROLL, $ES_AUTOVSCROLL))
    GUICtrlSetFont($hE8, 9, 400, 0, "Consolas")

    GUICtrlCreateTabItem("")

    ; Buttons
    Local $iBtnY = $iH - 48
    GUICtrlCreateLabel("ZIP: " & $g_sZipPath, 12, $iBtnY + 8, 520, 18)
    Local $hBtnOpen = GUICtrlCreateButton("ZIP oeffnen", $iW - 330, $iBtnY, 100, 30)
    Local $hBtnDir = GUICtrlCreateButton("Ordner oeffnen", $iW - 222, $iBtnY, 110, 30)
    Local $hBtnClose = GUICtrlCreateButton("Schliessen", $iW - 105, $iBtnY, 95, 30)

    GUISetState(@SW_SHOW, $hGUI)

    While True
        Local $nMsg = GUIGetMsg()
        Switch $nMsg
            Case $GUI_EVENT_CLOSE, $hBtnClose
                ExitLoop
            Case $hBtnOpen
                If FileExists($g_sZipPath) Then
                    ShellExecute($g_sZipPath)
                Else
                    MsgBox(48, "Fehler", "ZIP nicht gefunden.")
                EndIf
            Case $hBtnDir
                ShellExecute("explorer.exe", "/select," & $g_sZipPath)
        EndSwitch
    WEnd

    GUIDelete($hGUI)
EndFunc

; ============================================================================
; HILFSFUNKTIONEN
; ============================================================================

; Befehl ausfuehren und Ausgabe zurueckgeben
Func _RunCmd($sCmd, $iTimeoutSec = 30)
    Local $iPID = Run(@ComSpec & " /c " & $sCmd, "", @SW_HIDE, 2) ; STDOUT
    If @error Then Return "(Befehl fehlgeschlagen)"

    Local $sOutput = ""
    Local $hTimer = TimerInit()

    While True
        $sOutput &= StdoutRead($iPID)
        If @error Then ExitLoop
        If TimerDiff($hTimer) > ($iTimeoutSec * 1000) Then
            ProcessClose($iPID)
            $sOutput &= @CRLF & "(Timeout nach " & $iTimeoutSec & "s)"
            ExitLoop
        EndIf
        Sleep(10)
    WEnd

    Return $sOutput
EndFunc

; Sektions-Header formatieren
Func _SectionHeader($sTitle)
    Local $s = _StringRepeat("=", 70) & @CRLF
    $s &= " " & $sTitle & @CRLF
    $s &= " Erstellt: " & $g_sTS & @CRLF
    $s &= _StringRepeat("=", 70) & @CRLF & @CRLF
    Return $s
EndFunc

; Dateigroesse formatieren
Func _FormatSize($iBytes)
    If $iBytes <= 0 Then Return "0 B"
    If $iBytes < 1024 Then Return $iBytes & " B"
    If $iBytes < 1048576 Then Return Round($iBytes / 1024, 1) & " KB"
    If $iBytes < 1073741824 Then Return Round($iBytes / 1048576, 1) & " MB"
    If $iBytes < 1099511627776 Then Return Round($iBytes / 1073741824, 2) & " GB"
    Return Round($iBytes / 1099511627776, 2) & " TB"
EndFunc

; WMI-Datum konvertieren
Func _WMIDate($sD)
    If $sD = "" Or Not IsString($sD) Then Return ""
    If StringLen($sD) < 14 Then Return $sD
    Return StringLeft($sD, 4) & "-" & StringMid($sD, 5, 2) & "-" & StringMid($sD, 7, 2) & _
        " " & StringMid($sD, 9, 2) & ":" & StringMid($sD, 11, 2) & ":" & StringMid($sD, 13, 2)
EndFunc

; Zeitzonen-Bias formatieren
Func _FormatBias($iBias)
    If $iBias = 0 Then Return "+0"
    If $iBias < 0 Then Return "+" & Abs($iBias) / 60
    Return "-" & $iBias / 60
EndFunc

; Log-Eintrag
Func _Log($sMsg)
    $g_sLog &= "[" & @YEAR & "-" & @MON & "-" & @MDAY & " " & @HOUR & ":" & @MIN & ":" & @SEC & "] " & $sMsg & @CRLF
    ConsoleWrite($sMsg & @LF)
EndFunc
