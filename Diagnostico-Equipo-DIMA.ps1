<#
.SYNOPSIS
    Herramienta de diagnostico integral, remediacion segura y respaldo de eventos para equipos Windows DIMA.

.DESCRIPTION
    Detecta fallas activas en Event Log (System/Application), WHfB/TPM (0xC0090016),
    dependencias de LanmanWorkstation, Hyper-V Default Switch (Galaxy Connect),
    servicios huerfanos/detenidos, discos y BitLocker, certificados por vencer/vencidos,
    dispositivos PnP, perfil de PowerShell, Firewall, Defender y WSL.
    Incluye menu interactivo, modo CLI, exportacion a CSV y XLS (SpreadsheetML 3 hojas),
    remediaciones seguras locales y backup/limpieza de logs System y Application.

.PARAMETER Action
    Accion a ejecutar: Menu (por defecto), Scan, Export, Fix, BackupLogs.

.PARAMETER Days
    Dias hacia atras para revisar Event Logs y filtrar el backup (por defecto 7).

.PARAMETER OutputDir
    Carpeta destino para los reportes CSV y XLS (por defecto C:\Backups\Diagnosticos).

.PARAMETER Force
    Ejecuta Fix o BackupLogs sin pedir confirmacion interactiva.

.EXAMPLE
    .\Diagnostico-Equipo-DIMA.ps1
    Abre el menu interactivo.

.EXAMPLE
    .\Diagnostico-Equipo-DIMA.ps1 -Action Export -Days 7
    Ejecuta diagnostico completo y exporta CSV y XLS sin menu.
#>
[CmdletBinding()]
param(
    [ValidateSet('Menu', 'Scan', 'Export', 'Fix', 'BackupLogs')]
    [string]$Action = 'Menu',

    [ValidateRange(1, 90)]
    [int]$Days = 7,

    [string]$OutputDir = 'C:\Backups\Diagnosticos',

    [switch]$Force
)

$ErrorActionPreference = 'Continue'

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-Finding {
    param(
        [Parameter(Mandatory)][string]$Categoria,
        [Parameter(Mandatory)][ValidateSet('Critico', 'Alto', 'Medio', 'Bajo', 'OK')][string]$Severidad,
        [Parameter(Mandatory)][string]$Codigo,
        [Parameter(Mandatory)][string]$Hallazgo,
        [Parameter(Mandatory)][string]$Detalle,
        [Parameter(Mandatory)][string]$PosibleOrigen,
        [Parameter(Mandatory)][string]$SolucionRecomendada,
        [bool]$AutoReparable = $false
    )
    [PSCustomObject]@{
        Fecha               = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Equipo              = $env:COMPUTERNAME
        Categoria           = $Categoria
        Severidad           = $Severidad
        Codigo              = $Codigo
        Hallazgo            = $Hallazgo
        Detalle             = $Detalle
        PosibleOrigen       = $PosibleOrigen
        SolucionRecomendada = $SolucionRecomendada
        AutoReparable       = if ($AutoReparable) { 'Si' } else { 'No' }
    }
}

function Get-EventRuleMap {
    return @{
        'Service Control Manager|7000' = @{
            Severidad = 'Medio'; Origen = 'Servicio o driver huerfano cuyo binario ya no existe en disco.'
            Solucion = 'Verificar ruta con sc.exe qc <servicio>; si el binario no existe, eliminar con sc.exe delete.'; Auto = $true
        }
        'Service Control Manager|7011' = @{
            Severidad = 'Medio'; Origen = 'Timeout (30s) esperando respuesta de un servicio (ej. WSLService).'
            Solucion = 'Actualizar WSL (wsl --update) y reiniciar servicio o ejecutar wsl --shutdown.'; Auto = $true
        }
        'Service Control Manager|7023' = @{
            Severidad = 'Medio'; Origen = 'Servicio en inicio automatico que termina con error (ej. MapsBroker sin uso o LanmanWorkstation sin dependencias).'
            Solucion = 'Si es MapsBroker, pasarlo a Manual; si es LanmanWorkstation, restaurar DependOnService (Bowser/MRxSmb20/NSI).'; Auto = $true
        }
        'Service Control Manager|7034' = @{
            Severidad = 'Medio'; Origen = 'Cierre inesperado de servicio (ej. Energy Server Service queencreek / Intel DTT).'
            Solucion = 'Actualizar drivers de Chipset / Intel Dynamic Tuning Technology desde soporte del fabricante.'; Auto = $false
        }
        'Service Control Manager|7043' = @{
            Severidad = 'Bajo'; Origen = 'Servicio (ej. Defender ATP) no cerro dentro del tiempo de preshutdown.'
            Solucion = 'Comportamiento benigno durante apagados/reinicios rapidos; no requiere accion.'; Auto = $false
        }
        'Microsoft-Windows-Perflib|1008' = @{
            Severidad = 'Medio'; Origen = 'Contadores de rendimiento desincronizados tras actualizaciones de Windows.'
            Solucion = 'Reconstruir contadores con lodctr /r (System32 y SysWOW64) y winmgmt /resyncperf.'; Auto = $true
        }
        'Microsoft-Windows-Perflib|1023' = @{
            Severidad = 'Medio'; Origen = 'DLL de contador extensible no encontrada (ej. sysmain.dll).'
            Solucion = 'Reconstruir contadores con lodctr /r (System32 y SysWOW64) y winmgmt /resyncperf.'; Auto = $true
        }
        'MsiInstaller|1018' = @{
            Severidad = 'Alto'; Origen = 'Paquete MSI incompatible con la version actual de Windows (ej. LAPS heredado en Windows 11).'
            Solucion = 'Retirar el paquete/GPO de LAPS heredado en Intune/AD y usar Windows LAPS integrado.'; Auto = $false
        }
        'MsiInstaller|10005' = @{
            Severidad = 'Bajo'; Origen = 'Intento de instalar una version anterior de una aplicacion ya actualizada (ej. Notepad++).'
            Solucion = 'Actualizar la version del paquete en el catalogo de Intune/winget/GPO.'; Auto = $false
        }
        'Microsoft-Windows-BitLocker-Driver|24641' = @{
            Severidad = 'Alto'; Origen = 'Fallo temporal al recuperar la clave maestra de volumen (VMK) de BitLocker en reinicio/suspension.'
            Solucion = 'Validar estado con manage-bde -status C:, actualizar BIOS/TPM y asegurar respaldo de clave en Entra ID/AD.'; Auto = $false
        }
        'NETLOGON|5719' = @{
            Severidad = 'Alto'; Origen = 'Sin conectividad con Domain Controller para establecer sesion segura (equipo remoto sin VPN o DNS corporativo).'
            Solucion = 'Normal fuera de red corporativa; si ocurre dentro de la red, verificar DNS y ejecutar Test-ComputerSecureChannel -Repair.'; Auto = $false
        }
        'Microsoft-Windows-GroupPolicy|1085' = @{
            Severidad = 'Alto'; Origen = 'Fallo aplicando politicas MDM (posible conflicto GPO vs Intune o sincronizacion incompleta).'
            Solucion = 'Revisar DeviceManagement-Enterprise-Diagnostics-Provider y forzar sincronizacion MDM en Configuracion > Cuentas.'; Auto = $false
        }
        'Microsoft-Windows-GroupPolicy|1129' = @{
            Severidad = 'Medio'; Origen = 'Fallo de procesamiento GPO por falta de conectividad con Domain Controller.'
            Solucion = 'Conectar a red corporativa/VPN y ejecutar gpupdate /force.'; Auto = $false
        }
        'Microsoft-Windows-CertificateServicesClient-CertEnroll|15' = @{
            Severidad = 'Alto'; Origen = 'No se pudo obtener plantilla de certificados desde Policy Server.'
            Solucion = 'Conectar a red corporativa/VPN y ejecutar certutil -pulse.'; Auto = $false
        }
        'Microsoft-Windows-CertificateServicesClient-CertEnroll|67' = @{
            Severidad = 'Alto'; Origen = 'Fallo cargando politica de inscripcion de certificados (0x8007052e credenciales/canal seguro).'
            Solucion = 'Validar conectividad DC/CA, canal seguro (Test-ComputerSecureChannel) y ejecutar certutil -pulse.'; Auto = $false
        }
        'Microsoft-Windows-CertificateServicesClient-CertEnroll|68' = @{
            Severidad = 'Alto'; Origen = 'Fallo de autenticacion contra servidor de politicas de certificados.'
            Solucion = 'Validar conectividad DC/CA y canal seguro de maquina.'; Auto = $false
        }
        'Microsoft-Windows-CertificateServicesClient-AutoEnrollment|6' = @{
            Severidad = 'Alto'; Origen = 'Autoenrollment de certificado de equipo fallo (0x8007052e).'
            Solucion = 'Conectar a red corporativa/VPN, validar Test-ComputerSecureChannel y ejecutar certutil -pulse.'; Auto = $false
        }
        'Microsoft-Windows-CertificateServicesClient-AutoEnrollment|64' = @{
            Severidad = 'Alto'; Origen = 'Certificado de equipo proximo a expirar o expirado.'
            Solucion = 'Revisar en certlm.msc y renovar con certutil -pulse en red corporativa.'; Auto = $false
        }
        'Microsoft-Windows-Windows Firewall With Advanced Security|2042' = @{
            Severidad = 'Alto'; Origen = 'Fallo al leer configuracion de Firewall (Access denied / politica MDM).'
            Solucion = 'Validar perfiles con netsh advfirewall show allprofiles y revisar politicas Intune/Firewall.'; Auto = $false
        }
        'Microsoft-Windows-WindowsUpdateClient|20' = @{
            Severidad = 'Medio'; Origen = 'Fallo instalando actualizacion de Store/Windows (ej. 0x80073D02 app en uso).'
            Solucion = 'Cerrar la app afectada (ej. Microsoft Store) y reintentar la actualizacion.'; Auto = $false
        }
        'Microsoft-Windows-Kernel-PnP|219' = @{
            Severidad = 'Bajo'; Origen = 'Fallo transitorio cargando driver WUDFRd (ej. dock DisplayLink al suspender/desconectar).'
            Solucion = 'Actualizar driver DisplayLink o del dock USB si hay fallos de pantalla.'; Auto = $false
        }
        'Microsoft-Windows-DistributedCOM|10016' = @{
            Severidad = 'Bajo'; Origen = 'Permisos de activacion local DCOM (comportamiento conocido de Windows).'
            Solucion = 'Ignorar; Microsoft recomienda no alterar permisos DCOM por defecto.'; Auto = $false
        }
        'Microsoft-Windows-DistributedCOM|10010' = @{
            Severidad = 'Bajo'; Origen = 'Timeout de registro COM.'
            Solucion = 'Ignorar salvo que una aplicacion especifica falle al iniciar.'; Auto = $false
        }
        'Microsoft-Windows-Hyper-V-Hypervisor|167' = @{
            Severidad = 'Bajo'; Origen = 'Mitigaciones side-channel para VMs desactivadas porque HyperThreading esta activo.'
            Solucion = 'Comportamiento informativo normal en equipos con HyperThreading.'; Auto = $false
        }
        'Microsoft-Windows-Hyper-V-VmSwitch|15' = @{
            Severidad = 'Bajo'; Origen = 'Fallo restaurando puerto de switch virtual efimero (WSL/Docker/Hyper-V).'
            Solucion = 'Si hay problemas de red en VMs/WSL, ejecutar wsl --shutdown o reiniciar servicio hns.'; Auto = $false
        }
        'Application Error|1000' = @{
            Severidad = 'Medio'; Origen = 'Cierre inesperado de aplicacion (ej. HPAudioAnalytics.exe en ntdll.dll).'
            Solucion = 'Actualizar aplicacion/drivers del fabricante o deshabilitar telemetria no esencial.'; Auto = $false
        }
        'Service1|0' = @{
            Severidad = 'Medio'; Origen = 'Excepcion en servicio de terceros (ej. HP.Watcher NullReferenceException).'
            Solucion = 'Actualizar utilidades HP mediante HP Support Assistant / Image Assistant.'; Auto = $false
        }
        'Schannel|36882' = @{
            Severidad = 'Bajo'; Origen = 'Certificado TLS remoto emitido por CA no confiable.'
            Solucion = 'Si es un servicio interno esperado, importar la CA raiz confiable; si no, verificar proxy/endpoint.'; Auto = $false
        }
    }
}

function Get-EventLogFindings {
    param([int]$LookbackDays = 7)

    $findings = New-Object System.Collections.Generic.List[object]
    $eventRows = New-Object System.Collections.Generic.List[object]
    $ruleMap = Get-EventRuleMap

    # Eventos criticos en los ultimos 30 dias
    $critStart = (Get-Date).AddDays(-30)
    $critEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'System', 'Application'; Level = 1; StartTime = $critStart } -MaxEvents 100 -ErrorAction SilentlyContinue)
    if ($critEvents.Count -eq 0) {
        $findings.Add((New-Finding -Categoria 'EventLog' -Severidad 'OK' -Codigo 'CRIT-30D' `
            -Hallazgo 'Sin eventos criticos en los ultimos 30 dias' `
            -Detalle '0 eventos Level=1 en System y Application.' `
            -PosibleOrigen 'N/A' -SolucionRecomendada 'Sin accion requerida.'))
    }
    else {
        foreach ($grp in ($critEvents | Group-Object LogName, ProviderName, Id)) {
            $sample = $grp.Group[0]
            $msg = try { ($sample.Message -replace '\r?\n', ' ').Trim() } catch { '(sin mensaje)' }
            if ($msg.Length -gt 220) { $msg = $msg.Substring(0, 220) + '...' }
            $findings.Add((New-Finding -Categoria 'EventLog' -Severidad 'Critico' -Codigo "$($sample.ProviderName):$($sample.Id)" `
                -Hallazgo "Evento critico en $($sample.LogName) ($($grp.Count)x)" `
                -Detalle $msg `
                -PosibleOrigen 'Apagado abrupto, fallo de kernel, controlador o hardware critico.' `
                -SolucionRecomendada 'Revisar minidumps, temperatura, drivers y almacenamiento inmediatamente.'))
        }
    }

    # Errores (2) y Warnings (3) en los ultimos $LookbackDays dias
    $start = (Get-Date).AddDays(-$LookbackDays)
    $rawEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'System', 'Application'; Level = 2, 3; StartTime = $start } -MaxEvents 2000 -ErrorAction SilentlyContinue)

    $grouped = $rawEvents | Select-Object LogName, Level, ProviderName, Id, TimeCreated, @{
        N = 'Msg'; E = { try { ($_.Message -replace '\r?\n', ' ').Trim() } catch { '(sin mensaje)' } }
    } | Group-Object LogName, Level, ProviderName, Id | Sort-Object Count -Descending

    foreach ($g in $grouped) {
        $first = $g.Group[0]
        $latest = ($g.Group | Measure-Object TimeCreated -Maximum).Maximum
        $levelText = if ($first.Level -eq 2) { 'Error' } else { 'Warning' }
        $sampleMsg = if ($first.Msg.Length -gt 220) { $first.Msg.Substring(0, 220) + '...' } else { $first.Msg }
        $key = "$($first.ProviderName)|$($first.Id)"

        $eventRows.Add([PSCustomObject]@{
            LogName      = $first.LogName
            Nivel        = $levelText
            ProviderName = $first.ProviderName
            EventId      = $first.Id
            Cantidad     = $g.Count
            UltimoEvento = $latest.ToString('yyyy-MM-dd HH:mm:ss')
            MensajeMuestra = $sampleMsg
        })

        if ($ruleMap.ContainsKey($key)) {
            $rule = $ruleMap[$key]
            $findings.Add((New-Finding -Categoria 'EventLog' -Severidad $rule.Severidad -Codigo "$($first.ProviderName):$($first.Id)" `
                -Hallazgo "$levelText $($first.LogName) - $($first.ProviderName) ID $($first.Id) ($($g.Count)x)" `
                -Detalle $sampleMsg `
                -PosibleOrigen $rule.Origen `
                -SolucionRecomendada $rule.Solucion `
                -AutoReparable $rule.Auto))
        }
        elseif ($first.Level -eq 2 -and $g.Count -ge 3) {
            $findings.Add((New-Finding -Categoria 'EventLog' -Severidad 'Medio' -Codigo "$($first.ProviderName):$($first.Id)" `
                -Hallazgo "Error repetido en $($first.LogName) - $($first.ProviderName) ID $($first.Id) ($($g.Count)x)" `
                -Detalle $sampleMsg `
                -PosibleOrigen 'Error recurrente no catalogado en el diccionario base.' `
                -SolucionRecomendada 'Inspeccionar el detalle completo en Visor de Eventos.'))
        }
    }

    return [PSCustomObject]@{
        Findings   = $findings.ToArray()
        EventRows  = $eventRows.ToArray()
        TotalRaw   = $rawEvents.Count
    }
}

function Get-WhfbTpmFindings {
    # Caso historico DIMA (nbk-mjordan): TPM sano pero contenedor NGC corrupto (0xC0090016)
    $list = New-Object System.Collections.Generic.List[object]

    try {
        $tpm = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName 'Win32_Tpm' -ErrorAction Stop
        if (-not ($tpm.IsEnabled_InitialValue -and $tpm.IsActivated_InitialValue -and $tpm.IsOwned_InitialValue)) {
            $list.Add((New-Finding -Categoria 'WHfB/TPM' -Severidad 'Alto' -Codigo 'TPM-STATE' `
                -Hallazgo 'TPM deshabilitado, inactivo o sin propietario' `
                -Detalle "Enabled=$($tpm.IsEnabled_InitialValue), Activated=$($tpm.IsActivated_InitialValue), Owned=$($tpm.IsOwned_InitialValue)" `
                -PosibleOrigen 'TPM desactivado en BIOS o pendiente de inicializacion.' `
                -SolucionRecomendada 'Habilitar TPM 2.0 en BIOS/UEFI y validar con tpm.msc.'))
        }
        else {
            $list.Add((New-Finding -Categoria 'WHfB/TPM' -Severidad 'OK' -Codigo 'TPM-OK' `
                -Hallazgo 'Chip TPM operativo' `
                -Detalle "SpecVersion=$($tpm.SpecVersion), ManufacturerVersion=$($tpm.ManufacturerVersion)" `
                -PosibleOrigen 'N/A' -SolucionRecomendada 'Sin accion requerida.'))
        }
    }
    catch {
        $list.Add((New-Finding -Categoria 'WHfB/TPM' -Severidad 'Medio' -Codigo 'TPM-QUERY' `
            -Hallazgo 'No se pudo consultar WMI de TPM' `
            -Detalle $_.Exception.Message `
            -PosibleOrigen 'Falta de permisos de administrador o ausencia de TPM.' `
            -SolucionRecomendada 'Ejecutar como Administrador y revisar tpm.msc.'))
    }

    $since = (Get-Date).AddDays(-7)
    $ngcErrs = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-HelloForBusiness/Operational'; Id = 7025, 7611, 7621; StartTime = $since } -MaxEvents 20 -ErrorAction SilentlyContinue)
    $aadErrs = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-AAD/Operational'; Id = 1097, 1098; StartTime = $since } -MaxEvents 20 -ErrorAction SilentlyContinue)

    if ($ngcErrs.Count -gt 0 -or $aadErrs.Count -gt 0) {
        $list.Add((New-Finding -Categoria 'WHfB/TPM' -Severidad 'Alto' -Codigo 'NGC-0xC0090016' `
            -Hallazgo 'Posible corrupcion de contenedor WHfB/NGC o fallo PRT AAD' `
            -Detalle "HelloForBusiness(7025/7611/7621)=$($ngcErrs.Count), AAD(1097/1098)=$($aadErrs.Count)" `
            -PosibleOrigen 'Contenedor Ngc corrupto (0xC0090016 NTE_BAD_KEYSET) o token PRT danado.' `
            -SolucionRecomendada 'Validar dsregcmd /status; si KeySignTest=PASSED y NgcSet falla, renombrar Ngc tras detener NgcCtnrSvc y reiniciar.'))
    }

    try {
        $dsreg = (& dsregcmd /status 2>&1) -join "`n"
        if ($dsreg -match 'AzureAdJoined\s*:\s*NO' -and $dsreg -match 'DomainJoined\s*:\s*YES') {
            $list.Add((New-Finding -Categoria 'Identidad' -Severidad 'Medio' -Codigo 'DSREG-NO-AAD' `
                -Hallazgo 'Equipo unido a AD pero no a Entra ID (Hybrid Join)' `
                -Detalle 'AzureAdJoined: NO, DomainJoined: YES' `
                -PosibleOrigen 'Fallo en tarea de registro Hybrid Join, SCP o conectividad.' `
                -SolucionRecomendada 'Revisar logs User Device Registration y ejecutar dsregcmd /debug.'))
        }
        elseif ($dsreg -match 'KeySignTest\s*:\s*FAILED') {
            $list.Add((New-Finding -Categoria 'Identidad' -Severidad 'Alto' -Codigo 'DSREG-KEYSIGN' `
                -Hallazgo 'KeySignTest FAILED en dsregcmd' `
                -Detalle 'La clave criptografica del dispositivo en TPM no firma correctamente.' `
                -PosibleOrigen 'Clave de dispositivo corrupta en TPM.' `
                -SolucionRecomendada 'Evaluar dsregcmd /leave y re-registro en Entra ID.'))
        }
    }
    catch { }

    return $list
}

function Get-LanmanWorkstationFindings {
    # Caso historico DIMA (lpzvmad01): DependOnService vacio impide arrancar LanmanWorkstation y Netlogon
    $list = New-Object System.Collections.Generic.List[object]
    $regPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation'
    try {
        $deps = (Get-ItemProperty -Path $regPath -Name 'DependOnService' -ErrorAction Stop).DependOnService
        if (-not $deps -or $deps.Count -eq 0) {
            $list.Add((New-Finding -Categoria 'Servicios/Red' -Severidad 'Critico' -Codigo 'LANMAN-DEPS-EMPTY' `
                -Hallazgo 'LanmanWorkstation tiene DependOnService vacio' `
                -Detalle 'Sin dependencias, LanmanWorkstation y Netlogon pueden fallar al iniciar (Event 7023/7001).' `
                -PosibleOrigen 'GPO con accion Replace interrumpida o modificacion de registro.' `
                -SolucionRecomendada 'Restaurar con: sc.exe config lanmanworkstation depend= bowser/mrxsmb20/nsi'))
        }
        else {
            $list.Add((New-Finding -Categoria 'Servicios/Red' -Severidad 'OK' -Codigo 'LANMAN-DEPS-OK' `
                -Hallazgo 'Dependencias de LanmanWorkstation correctas' `
                -Detalle ("DependOnService: " + ($deps -join ', ')) `
                -PosibleOrigen 'N/A' -SolucionRecomendada 'Sin accion requerida.'))
        }
    }
    catch {
        $list.Add((New-Finding -Categoria 'Servicios/Red' -Severidad 'Alto' -Codigo 'LANMAN-DEPS-MISSING' `
            -Hallazgo 'No se encontro DependOnService en LanmanWorkstation' `
            -Detalle $_.Exception.Message `
            -PosibleOrigen 'Valor eliminado del registro del servicio.' `
            -SolucionRecomendada 'Restaurar con: sc.exe config lanmanworkstation depend= bowser/mrxsmb20/nsi'))
    }
    return $list
}

function Get-HyperVSwitchFindings {
    # Caso historico DIMA: vEthernet (Default Switch) interfiere con Galaxy Connect / Wi-Fi Direct
    $list = New-Object System.Collections.Generic.List[object]
    $adapter = Get-NetAdapter -Name 'vEthernet (Default Switch)' -ErrorAction SilentlyContinue
    if ($adapter -and $adapter.Status -eq 'Up') {
        $list.Add((New-Finding -Categoria 'Red/Hyper-V' -Severidad 'Bajo' -Codigo 'HYPERV-DEFAULT-SW' `
            -Hallazgo 'Adaptador vEthernet (Default Switch) activo' `
            -Detalle "Status=$($adapter.Status), IfIndex=$($adapter.ifIndex)" `
            -PosibleOrigen 'Hyper-V/WSL activo creando switch virtual.' `
            -SolucionRecomendada 'Normal si usas VMs/WSL NAT; si falla Samsung Galaxy Connect o Hotspot, deshabilitarlo con Toggle-HyperV-DefaultSwitch.ps1.'))
    }
    return $list
}

function Get-ServiceFindings {
    $list = New-Object System.Collections.Generic.List[object]
    $services = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)

    foreach ($svc in $services) {
        # Detectar servicios con binario inexistente en disco (huerfanos)
        if ($svc.PathName) {
            $cleanPath = $svc.PathName.Trim()
            if ($cleanPath.StartsWith('\??\')) { $cleanPath = $cleanPath.Substring(4) }
            if ($cleanPath.StartsWith('"')) {
                $cleanPath = ($cleanPath -split '"')[1]
            }
            else {
                $cleanPath = ($cleanPath -split '\s+')[0]
            }
            if ($cleanPath -match '^[A-Za-z]:\\' -and -not (Test-Path -LiteralPath $cleanPath -ErrorAction SilentlyContinue)) {
                $list.Add((New-Finding -Categoria 'Servicios' -Severidad 'Medio' -Codigo "ORPHAN:$($svc.Name)" `
                    -Hallazgo "Servicio huerfano sin binario: $($svc.Name)" `
                    -Detalle "PathName=$cleanPath (no existe en disco), StartMode=$($svc.StartMode)" `
                    -PosibleOrigen 'Desinstalacion incompleta de aplicacion o controlador.' `
                    -SolucionRecomendada "Eliminar servicio huerfano con: sc.exe delete $($svc.Name)" `
                    -AutoReparable $true))
            }
        }

        # Servicios Auto detenidos con codigo de salida distinto de 0
        if ($svc.StartMode -eq 'Auto' -and $svc.State -ne 'Running' -and $svc.ExitCode -ne 0) {
            $isMaps = ($svc.Name -eq 'MapsBroker')
            $list.Add((New-Finding -Categoria 'Servicios' -Severidad 'Medio' -Codigo "SVC-STOP:$($svc.Name)" `
                -Hallazgo "Servicio automatico detenido con error: $($svc.Name)" `
                -Detalle "DisplayName=$($svc.DisplayName), State=$($svc.State), ExitCode=$($svc.ExitCode)" `
                -PosibleOrigen $(if ($isMaps) { 'MapsBroker en inicio automatico sin soporte/uso.' } else { 'Fallo al arrancar servicio automatico.' }) `
                -SolucionRecomendada $(if ($isMaps) { 'Cambiar MapsBroker a inicio Manual (sc.exe config MapsBroker start= demand).' } else { 'Revisar dependencias y eventos del servicio en SCM.' }) `
                -AutoReparable $isMaps))
        }
    }

    if ($list.Count -eq 0) {
        $list.Add((New-Finding -Categoria 'Servicios' -Severidad 'OK' -Codigo 'SVC-OK' `
            -Hallazgo 'Sin servicios huerfanos ni servicios Auto con error' `
            -Detalle "Evaluados $($services.Count) servicios." `
            -PosibleOrigen 'N/A' -SolucionRecomendada 'Sin accion requerida.'))
    }
    return $list
}

function Get-DiskAndBitLockerFindings {
    $list = New-Object System.Collections.Generic.List[object]
    $vols = @(Get-Volume | Where-Object { $_.DriveLetter })
    foreach ($v in $vols) {
        $sizeGB = [math]::Round($v.Size / 1GB, 2)
        $freeGB = [math]::Round($v.SizeRemaining / 1GB, 2)
        $pctFree = if ($v.Size -gt 0) { [math]::Round(($v.SizeRemaining / $v.Size) * 100, 1) } else { 0 }

        if ($v.HealthStatus -ne 'Healthy' -or $v.OperationalStatus -ne 'OK') {
            $list.Add((New-Finding -Categoria 'Almacenamiento' -Severidad 'Critico' -Codigo "DISK-$($v.DriveLetter)" `
                -Hallazgo "Volumen $($v.DriveLetter): con estado anomalo" `
                -Detalle "Health=$($v.HealthStatus), Operational=$($v.OperationalStatus), Libre=$freeGB GB / $sizeGB GB" `
                -PosibleOrigen 'Corrupcion de sistema de archivos o fallo de disco.' `
                -SolucionRecomendada "Ejecutar chkdsk $($v.DriveLetter): /scan y revisar SMART del disco."))
        }
        elseif ($freeGB -lt 20 -or $pctFree -lt 15) {
            $list.Add((New-Finding -Categoria 'Almacenamiento' -Severidad 'Alto' -Codigo "SPACE-$($v.DriveLetter)" `
                -Hallazgo "Espacio bajo en unidad $($v.DriveLetter):" `
                -Detalle "Libre=$freeGB GB ($pctFree%) de $sizeGB GB." `
                -PosibleOrigen 'Acumulacion de temporales, WinSxS, caches o backups.' `
                -SolucionRecomendada 'Liberar espacio con Sensor de almacenamiento / cleanmgr.'))
        }
        else {
            $list.Add((New-Finding -Categoria 'Almacenamiento' -Severidad 'OK' -Codigo "DISK-$($v.DriveLetter)-OK" `
                -Hallazgo "Unidad $($v.DriveLetter): saludable" `
                -Detalle "Libre=$freeGB GB ($pctFree%) de $sizeGB GB." `
                -PosibleOrigen 'N/A' -SolucionRecomendada 'Sin accion requerida.'))
        }
    }

    try {
        $bde = (& manage-bde -status C: 2>&1) -join ' '
        if ($bde -match 'Protection On' -and $bde -match 'Unlocked') {
            $list.Add((New-Finding -Categoria 'Seguridad/BitLocker' -Severidad 'OK' -Codigo 'BITLOCKER-OK' `
                -Hallazgo 'BitLocker en C: activo y protegido' `
                -Detalle 'Protection Status: Protection On, Lock Status: Unlocked.' `
                -PosibleOrigen 'N/A' -SolucionRecomendada 'Sin accion requerida.'))
        }
        else {
            $list.Add((New-Finding -Categoria 'Seguridad/BitLocker' -Severidad 'Alto' -Codigo 'BITLOCKER-WARN' `
                -Hallazgo 'BitLocker en C: sin proteccion activa completa' `
                -Detalle $bde `
                -PosibleOrigen 'Cifrado suspendido, sin protectores o sin TPM listo.' `
                -SolucionRecomendada 'Revisar politicas BitLocker en Intune/AD y ejecutar manage-bde -status C:.'))
        }
    }
    catch {
        $list.Add((New-Finding -Categoria 'Seguridad/BitLocker' -Severidad 'Bajo' -Codigo 'BITLOCKER-SKIP' `
            -Hallazgo 'No se pudo consultar BitLocker' `
            -Detalle $_.Exception.Message `
            -PosibleOrigen 'Requiere ejecucion como Administrador.' `
            -SolucionRecomendada 'Ejecutar el script como Administrador.'))
    }
    return $list
}

function Get-CertificateFindings {
    $list = New-Object System.Collections.Generic.List[object]
    try {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        $now = Get-Date
        $soon = $now.AddDays(30)
        $issues = 0

        foreach ($cert in $store.Certificates) {
            if ($cert.NotAfter -lt $now) {
                $issues++
                $list.Add((New-Finding -Categoria 'Certificados' -Severidad 'Alto' -Codigo "CERT-EXP:$($cert.Thumbprint.Substring(0,8))" `
                    -Hallazgo 'Certificado de equipo expirado' `
                    -Detalle "Subject=$($cert.Subject), Issuer=$($cert.Issuer), Expiro=$($cert.NotAfter.ToString('yyyy-MM-dd'))" `
                    -PosibleOrigen 'Certificado antiguo no renovado o equipo desconectado de CA corporativa.' `
                    -SolucionRecomendada 'Renovar con certutil -pulse en red corporativa o limpiar si es obsoleto.'))
            }
            elseif ($cert.NotAfter -lt $soon) {
                $issues++
                $list.Add((New-Finding -Categoria 'Certificados' -Severidad 'Medio' -Codigo "CERT-SOON:$($cert.Thumbprint.Substring(0,8))" `
                    -Hallazgo 'Certificado de equipo proximo a expirar (<=30 dias)' `
                    -Detalle "Subject=$($cert.Subject), Expira=$($cert.NotAfter.ToString('yyyy-MM-dd'))" `
                    -PosibleOrigen 'Renovacion automatica pendiente.' `
                    -SolucionRecomendada 'Conectar a red corporativa/VPN y ejecutar certutil -pulse.'))
            }
        }
        $store.Close()

        if ($issues -eq 0) {
            $list.Add((New-Finding -Categoria 'Certificados' -Severidad 'OK' -Codigo 'CERT-OK' `
                -Hallazgo 'Sin certificados vencidos o por vencer en LocalMachine\My' `
                -Detalle 'Todos los certificados vigentes > 30 dias.' `
                -PosibleOrigen 'N/A' -SolucionRecomendada 'Sin accion requerida.'))
        }
    }
    catch {
        $list.Add((New-Finding -Categoria 'Certificados' -Severidad 'Bajo' -Codigo 'CERT-ERR' `
            -Hallazgo 'No se pudo inspeccionar almacen de certificados' `
            -Detalle $_.Exception.Message `
            -PosibleOrigen 'Error accediendo a LocalMachine\My.' `
            -SolucionRecomendada 'Revisar manualmente en certlm.msc.'))
    }
    return $list
}

function Get-PnpDeviceFindings {
    $list = New-Object System.Collections.Generic.List[object]
    $bad = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'OK' -and $_.Status -ne 'Unknown' })
    if ($bad.Count -eq 0) {
        $list.Add((New-Finding -Categoria 'Hardware/PnP' -Severidad 'OK' -Codigo 'PNP-OK' `
            -Hallazgo 'Todos los dispositivos PnP en estado OK' `
            -Detalle '0 dispositivos con error o advertencia.' `
            -PosibleOrigen 'N/A' -SolucionRecomendada 'Sin accion requerida.'))
    }
    else {
        foreach ($d in $bad) {
            $list.Add((New-Finding -Categoria 'Hardware/PnP' -Severidad 'Alto' -Codigo "PNP-$($d.Class)" `
                -Hallazgo "Dispositivo con problema: $($d.FriendlyName)" `
                -Detalle "Status=$($d.Status), Class=$($d.Class), Problem=$($d.Problem)" `
                -PosibleOrigen 'Driver faltante, danado o conflicto de hardware.' `
                -SolucionRecomendada 'Reinstalar o actualizar el controlador desde Administrador de dispositivos / fabricante.'))
        }
    }
    return $list
}

function Get-PowerShellProfileFindings {
    $list = New-Object System.Collections.Generic.List[object]
    $profilePath = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Microsoft.PowerShell_profile.ps1'

    $gpoPol = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell' -Name 'ExecutionPolicy' -ErrorAction SilentlyContinue).ExecutionPolicy
    $cuPol = (Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' -Name 'ExecutionPolicy' -ErrorAction SilentlyContinue).ExecutionPolicy
    $lmPol = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' -Name 'ExecutionPolicy' -ErrorAction SilentlyContinue).ExecutionPolicy
    $eff = if ($gpoPol) { $gpoPol } elseif ($cuPol) { $cuPol } elseif ($lmPol) { $lmPol } else { 'Restricted' }

    if ((Test-Path -LiteralPath $profilePath -ErrorAction SilentlyContinue) -and ($eff -eq 'Restricted')) {
        $list.Add((New-Finding -Categoria 'PowerShell' -Severidad 'Medio' -Codigo 'PS-EXECPOLICY' `
            -Hallazgo 'Perfil de PowerShell bloqueado por ExecutionPolicy Restricted' `
            -Detalle "Archivo=$profilePath, CurrentUser=$cuPol, Effective=$eff" `
            -PosibleOrigen 'Politica de ejecucion en Restricted bloqueando Microsoft.PowerShell_profile.ps1.' `
            -SolucionRecomendada 'Configurar CurrentUser en RemoteSigned (si no esta bloqueado por GPO).' `
            -AutoReparable $true))
    }
    else {
        $list.Add((New-Finding -Categoria 'PowerShell' -Severidad 'OK' -Codigo 'PS-EXECPOLICY-OK' `
            -Hallazgo 'Politica de ejecucion PowerShell operativa' `
            -Detalle "Effective=$eff, CurrentUser=$(if ($cuPol) { $cuPol } else { '(no definido)' })" `
            -PosibleOrigen 'N/A' -SolucionRecomendada 'Sin accion requerida.'))
    }
    return ,$list
}

function Get-SecurityAndWslFindings {
    $list = New-Object System.Collections.Generic.List[object]

    # Firewall
    try {
        $fw = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled })
        if ($fw.Count -gt 0) {
            $names = ($fw | ForEach-Object { $_.Name }) -join ', '
            $list.Add((New-Finding -Categoria 'Seguridad/Firewall' -Severidad 'Alto' -Codigo 'FW-DISABLED' `
                -Hallazgo "Perfiles de Firewall deshabilitados: $names" `
                -Detalle 'Uno o mas perfiles de Windows Defender Firewall estan apagados.' `
                -PosibleOrigen 'Desactivacion manual o politica conflictiva.' `
                -SolucionRecomendada 'Habilitar los 3 perfiles desde Defender Firewall o politica Intune.'))
        }
        else {
            $list.Add((New-Finding -Categoria 'Seguridad/Firewall' -Severidad 'OK' -Codigo 'FW-OK' `
                -Hallazgo 'Firewall activo en los 3 perfiles' `
                -Detalle 'Domain, Private y Public habilitados.' `
                -PosibleOrigen 'N/A' -SolucionRecomendada 'Sin accion requerida.'))
        }
    }
    catch { }

    # Defender
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if (-not $mp.RealTimeProtectionEnabled) {
            $list.Add((New-Finding -Categoria 'Seguridad/Defender' -Severidad 'Critico' -Codigo 'DEFENDER-RTP-OFF' `
                -Hallazgo 'Proteccion en tiempo real de Defender desactivada' `
                -Detalle "AMRunningMode=$($mp.AMRunningMode)" `
                -PosibleOrigen 'Exclusion/politica o otro AV o manipulacion local.' `
                -SolucionRecomendada 'Activar proteccion en tiempo real o validar EDR corporativo.'))
        }
        else {
            $list.Add((New-Finding -Categoria 'Seguridad/Defender' -Severidad 'OK' -Codigo 'DEFENDER-OK' `
                -Hallazgo 'Microsoft Defender activo' `
                -Detalle "RealTimeProtection=True, SignatureAgeDays=$($mp.AntivirusSignatureAge)" `
                -PosibleOrigen 'N/A' -SolucionRecomendada 'Sin accion requerida.'))
        }
    }
    catch { }

    # WSL
    $wslCmd = Get-Command wsl.exe -ErrorAction SilentlyContinue
    if ($wslCmd) {
        try {
            $wslOut = (& wsl.exe --status 2>&1) -join ' '
            if ($LASTEXITCODE -ne 0) {
                $list.Add((New-Finding -Categoria 'WSL' -Severidad 'Bajo' -Codigo 'WSL-WARN' `
                    -Hallazgo 'WSL reporto advertencia al consultar estado' `
                    -Detalle $wslOut `
                    -PosibleOrigen 'WSL desactualizado o servicio detenido.' `
                    -SolucionRecomendada 'Ejecutar wsl --update.' `
                    -AutoReparable $true))
            }
        }
        catch { }
    }

    return $list
}

function Invoke-FullDiagnostic {
    param([int]$LookbackDays = 7)

    $allFindings = New-Object System.Collections.Generic.List[object]

    Write-Host "[1/9] Analizando Event Logs (System y Application, ultimos $LookbackDays dias)..." -ForegroundColor Cyan
    $evResult = Get-EventLogFindings -LookbackDays $LookbackDays
    foreach ($f in $evResult.Findings) { $allFindings.Add($f) }

    Write-Host '[2/9] Verificando WHfB / TPM / Entra ID (dsregcmd)...' -ForegroundColor Cyan
    foreach ($f in (Get-WhfbTpmFindings)) { $allFindings.Add($f) }

    Write-Host '[3/9] Verificando dependencias de LanmanWorkstation...' -ForegroundColor Cyan
    foreach ($f in (Get-LanmanWorkstationFindings)) { $allFindings.Add($f) }

    Write-Host '[4/9] Verificando adaptador Hyper-V Default Switch...' -ForegroundColor Cyan
    foreach ($f in (Get-HyperVSwitchFindings)) { $allFindings.Add($f) }

    Write-Host '[5/9] Verificando servicios huerfanos y servicios Auto detenidos...' -ForegroundColor Cyan
    foreach ($f in (Get-ServiceFindings)) { $allFindings.Add($f) }

    Write-Host '[6/9] Verificando volumenes y BitLocker...' -ForegroundColor Cyan
    foreach ($f in (Get-DiskAndBitLockerFindings)) { $allFindings.Add($f) }

    Write-Host '[7/9] Verificando certificados locales (LocalMachine\My)...' -ForegroundColor Cyan
    foreach ($f in (Get-CertificateFindings)) { $allFindings.Add($f) }

    Write-Host '[8/9] Verificando dispositivos PnP y perfil PowerShell...' -ForegroundColor Cyan
    foreach ($f in (Get-PnpDeviceFindings)) { $allFindings.Add($f) }
    foreach ($f in (Get-PowerShellProfileFindings)) { $allFindings.Add($f) }

    Write-Host '[9/9] Verificando Firewall, Defender y WSL...' -ForegroundColor Cyan
    foreach ($f in (Get-SecurityAndWslFindings)) { $allFindings.Add($f) }

    $orderMap = @{ 'Critico' = 1; 'Alto' = 2; 'Medio' = 3; 'Bajo' = 4; 'OK' = 5 }
    $sorted = @($allFindings | Where-Object { $_ -and $_.Severidad } | Sort-Object @{ E = { $orderMap[$_.Severidad] } }, Categoria, Codigo)

    return [PSCustomObject]@{
        Findings  = $sorted
        EventRows = $evResult.EventRows
        TotalRaw  = [int]$evResult.TotalRaw
    }
}

function Show-DiagnosticSummary {
    param([Parameter(Mandatory)]$DiagResult)

    Write-Host ''
    Write-Host '================ RESUMEN DE DIAGNOSTICO ================' -ForegroundColor Yellow
    $DiagResult.Findings | Group-Object Severidad | Select-Object @{ N = 'Severidad'; E = { $_.Name } }, @{ N = 'Cantidad'; E = { $_.Count } } | Format-Table -AutoSize

    $issues = @($DiagResult.Findings | Where-Object { $_.Severidad -ne 'OK' })
    if ($issues.Count -eq 0) {
        Write-Host 'No se detectaron fallas activas. Todo en estado OK.' -ForegroundColor Green
    }
    else {
        $issues | Select-Object Severidad, Categoria, Codigo, Hallazgo, AutoReparable | Format-Table -AutoSize -Wrap
    }
}

function Export-FindingsCsv {
    param(
        [Parameter(Mandatory)]$Findings,
        [Parameter(Mandatory)][string]$FilePath
    )
    $dir = Split-Path -Path $FilePath -Parent
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $Findings | Export-Csv -Path $FilePath -NoTypeInformation -Encoding UTF8
    return $FilePath
}

function ConvertTo-XmlSafeText {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    $s = [string]$Value
    # Eliminar caracteres de control XML invalidos y escapar entidades
    $s = [regex]::Replace($s, '[\x00-\x08\x0B\x0C\x0E-\x1F]', '')
    return [System.Security.SecurityElement]::Escape($s)
}

function New-XmlWorksheet {
    param(
        [Parameter(Mandatory)][string]$SheetName,
        [Parameter(Mandatory)][string[]]$Headers,
        [Parameter(Mandatory)][array]$Rows,
        [string]$SeverityColumn = ''
    )

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("  <Worksheet ss:Name=`"$(ConvertTo-XmlSafeText $SheetName)`">")
    [void]$sb.AppendLine('    <Table>')

    foreach ($h in $Headers) {
        [void]$sb.AppendLine('      <Column ss:AutoFitWidth="1" ss:Width="150"/>')
    }

    # Encabezados
    [void]$sb.AppendLine('      <Row ss:Height="24">')
    foreach ($h in $Headers) {
        [void]$sb.AppendLine("        <Cell ss:StyleID=`"Header`"><Data ss:Type=`"String`">$(ConvertTo-XmlSafeText $h)</Data></Cell>")
    }
    [void]$sb.AppendLine('      </Row>')

    # Filas de datos
    foreach ($r in $Rows) {
        [void]$sb.AppendLine('      <Row>')
        foreach ($h in $Headers) {
            $val = $r.$h
            $style = 'Default'
            if ($SeverityColumn -and $h -eq $SeverityColumn) {
                switch ([string]$val) {
                    'Critico' { $style = 'SevCritico' }
                    'Alto'    { $style = 'SevAlto' }
                    'Medio'   { $style = 'SevMedio' }
                    'Bajo'    { $style = 'SevBajo' }
                    'OK'      { $style = 'SevOK' }
                }
            }
            $dataType = if ($val -is [int] -or $val -is [long] -or $val -is [double]) { 'Number' } else { 'String' }
            [void]$sb.AppendLine("        <Cell ss:StyleID=`"$style`"><Data ss:Type=`"$dataType`">$(ConvertTo-XmlSafeText $val)</Data></Cell>")
        }
        [void]$sb.AppendLine('      </Row>')
    }

    [void]$sb.AppendLine('    </Table>')
    [void]$sb.AppendLine('  </Worksheet>')
    return $sb.ToString()
}

function Export-FindingsXls {
    param(
        [Parameter(Mandatory)]$DiagResult,
        [Parameter(Mandatory)][string]$FilePath
    )

    $dir = Split-Path -Path $FilePath -Parent
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }

    $summaryRows = @('Critico', 'Alto', 'Medio', 'Bajo', 'OK' | ForEach-Object {
        $sev = $_
        $cnt = @($DiagResult.Findings | Where-Object { $_.Severidad -eq $sev }).Count
        [PSCustomObject]@{
            Equipo       = $env:COMPUTERNAME
            Fecha        = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
            Severidad    = $sev
            Cantidad     = $cnt
            EventosLeidos = $DiagResult.TotalRaw
        }
    })

    $styles = @'
<?xml version="1.0" encoding="UTF-8"?>
<?mso-application progid="Excel.Sheet"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet"
 xmlns:o="urn:schemas-microsoft-com:office:office"
 xmlns:x="urn:schemas-microsoft-com:office:excel"
 xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">
  <Styles>
    <Style ss:ID="Default" ss:Name="Normal">
      <Alignment ss:Vertical="Top" ss:WrapText="1"/>
      <Font ss:FontName="Calibri" ss:Size="10"/>
    </Style>
    <Style ss:ID="Header">
      <Alignment ss:Vertical="Center" ss:WrapText="1"/>
      <Font ss:FontName="Calibri" ss:Size="10" ss:Bold="1" ss:Color="#FFFFFF"/>
      <Interior ss:Color="#1F4E78" ss:Pattern="Solid"/>
    </Style>
    <Style ss:ID="SevCritico">
      <Font ss:FontName="Calibri" ss:Size="10" ss:Bold="1" ss:Color="#9C0006"/>
      <Interior ss:Color="#FFC7CE" ss:Pattern="Solid"/>
    </Style>
    <Style ss:ID="SevAlto">
      <Font ss:FontName="Calibri" ss:Size="10" ss:Bold="1" ss:Color="#9C6500"/>
      <Interior ss:Color="#FFEB9C" ss:Pattern="Solid"/>
    </Style>
    <Style ss:ID="SevMedio">
      <Font ss:FontName="Calibri" ss:Size="10" ss:Bold="1" ss:Color="#806000"/>
      <Interior ss:Color="#FFF2CC" ss:Pattern="Solid"/>
    </Style>
    <Style ss:ID="SevBajo">
      <Font ss:FontName="Calibri" ss:Size="10" ss:Color="#333333"/>
      <Interior ss:Color="#EDEDED" ss:Pattern="Solid"/>
    </Style>
    <Style ss:ID="SevOK">
      <Font ss:FontName="Calibri" ss:Size="10" ss:Bold="1" ss:Color="#006100"/>
      <Interior ss:Color="#C6EFCE" ss:Pattern="Solid"/>
    </Style>
  </Styles>
'@

    $wsResumen = New-XmlWorksheet -SheetName 'Resumen' -Headers @('Equipo', 'Fecha', 'Severidad', 'Cantidad', 'EventosLeidos') -Rows $summaryRows -SeverityColumn 'Severidad'
    $wsHallazgos = New-XmlWorksheet -SheetName 'Hallazgos' -Headers @('Fecha', 'Equipo', 'Categoria', 'Severidad', 'Codigo', 'Hallazgo', 'Detalle', 'PosibleOrigen', 'SolucionRecomendada', 'AutoReparable') -Rows $DiagResult.Findings -SeverityColumn 'Severidad'

    $evRows = if ($DiagResult.EventRows.Count -gt 0) { $DiagResult.EventRows } else {
        @([PSCustomObject]@{ LogName = 'N/A'; Nivel = 'Info'; ProviderName = 'N/A'; EventId = 0; Cantidad = 0; UltimoEvento = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); MensajeMuestra = 'Sin eventos Error/Warning en el rango.' })
    }
    $wsEventos = New-XmlWorksheet -SheetName 'Eventos' -Headers @('LogName', 'Nivel', 'ProviderName', 'EventId', 'Cantidad', 'UltimoEvento', 'MensajeMuestra') -Rows $evRows

    $xmlContent = $styles + "`n" + $wsResumen + $wsHallazgos + $wsEventos + "</Workbook>"
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($FilePath, $xmlContent, $utf8Bom)
    return $FilePath
}

function Invoke-SafeRemediation {
    param(
        [Parameter(Mandatory)]$DiagResult,
        [switch]$SkipPrompt
    )

    if (-not (Test-IsAdmin)) {
        Write-Warning 'Las remediaciones requieren ejecutar PowerShell como Administrador.'
        return
    }

    $reparables = @($DiagResult.Findings | Where-Object { $_.AutoReparable -eq 'Si' -and $_.Severidad -ne 'OK' })
    if ($reparables.Count -eq 0) {
        Write-Host 'No hay hallazgos auto-reparables pendientes.' -ForegroundColor Green
        return
    }

    Write-Host "`nHallazgos auto-reparables detectados:" -ForegroundColor Yellow
    $reparables | Select-Object Codigo, Hallazgo, SolucionRecomendada | Format-Table -AutoSize -Wrap

    # 1. Servicios huerfanos
    foreach ($orphan in ($reparables | Where-Object { $_.Codigo -like 'ORPHAN:*' })) {
        $svcName = $orphan.Codigo.Substring(7)
        $confirm = if ($SkipPrompt) { 'S' } else { Read-Host "Eliminar servicio huerfano '$svcName'? (S/N)" }
        if ($confirm -match '^[sSyY]') {
            & sc.exe delete $svcName
        }
    }

    # 2. MapsBroker a Manual
    if ($reparables | Where-Object { $_.Codigo -eq 'SVC-STOP:MapsBroker' -or $_.Codigo -eq 'Service Control Manager:7023' }) {
        $svcMaps = Get-CimInstance Win32_Service -Filter "Name='MapsBroker'" -ErrorAction SilentlyContinue
        if ($svcMaps -and $svcMaps.StartMode -eq 'Auto') {
            $confirm = if ($SkipPrompt) { 'S' } else { Read-Host 'Cambiar MapsBroker a inicio Manual (demand)? (S/N)' }
            if ($confirm -match '^[sSyY]') {
                & sc.exe config MapsBroker start= demand
            }
        }
    }

    # 3. Contadores Perflib
    if ($reparables | Where-Object { $_.Codigo -like 'Microsoft-Windows-Perflib:*' }) {
        $confirm = if ($SkipPrompt) { 'S' } else { Read-Host 'Reconstruir contadores Perflib (lodctr /r)? (S/N)' }
        if ($confirm -match '^[sSyY]') {
            & "$env:WINDIR\System32\lodctr.exe" /r
            & "$env:WINDIR\SysWOW64\lodctr.exe" /r
            & winmgmt /resyncperf
        }
    }

    # 4. ExecutionPolicy CurrentUser
    if ($reparables | Where-Object { $_.Codigo -eq 'PS-EXECPOLICY' }) {
        $confirm = if ($SkipPrompt) { 'S' } else { Read-Host 'Configurar ExecutionPolicy CurrentUser en RemoteSigned? (S/N)' }
        if ($confirm -match '^[sSyY]') {
            $regP = 'HKCU:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'
            if (-not (Test-Path $regP)) { New-Item -Path $regP -Force | Out-Null }
            Set-ItemProperty -Path $regP -Name 'ExecutionPolicy' -Value 'RemoteSigned'
            Write-Host 'ExecutionPolicy CurrentUser configurada en RemoteSigned.' -ForegroundColor Green
        }
    }

    # 5. WSL update
    if ($reparables | Where-Object { $_.Codigo -eq 'Service Control Manager:7011' -or $_.Codigo -eq 'WSL-WARN' }) {
        $confirm = if ($SkipPrompt) { 'S' } else { Read-Host 'Ejecutar wsl --update? (S/N)' }
        if ($confirm -match '^[sSyY]') {
            & wsl.exe --update
        }
    }
}

function Invoke-EventLogBackupAndClean {
    param(
        [int]$KeepDays = 7,
        [switch]$SkipPrompt
    )

    if (-not (Test-IsAdmin)) {
        Write-Warning 'Limpiar registros de eventos requiere ejecutar PowerShell como Administrador.'
        return
    }

    $dateTag = (Get-Date).ToString('yyyy-MM-dd')
    $backupDir = Join-Path 'C:\Backups\EventLogs' $dateTag
    if (-not (Test-Path -LiteralPath $backupDir)) {
        New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    }

    $ms = [int64]$KeepDays * 86400000
    $sysFull = Join-Path $backupDir "System_full_$dateTag.evtx"
    $appFull = Join-Path $backupDir "Application_full_$dateTag.evtx"
    $sysLast = Join-Path $backupDir "System_last${KeepDays}d_$dateTag.evtx"
    $appLast = Join-Path $backupDir "Application_last${KeepDays}d_$dateTag.evtx"

    Write-Host "Exportando backups en $backupDir ..." -ForegroundColor Cyan
    & wevtutil.exe epl System $sysFull /ow:true
    & wevtutil.exe epl Application $appFull /ow:true
    & wevtutil.exe epl System $sysLast /q:"*[System[TimeCreated[timediff(@SystemTime) <= $ms]]]" /ow:true
    & wevtutil.exe epl Application $appLast /q:"*[System[TimeCreated[timediff(@SystemTime) <= $ms]]]" /ow:true

    $files = @($sysFull, $appFull, $sysLast, $appLast)
    $allValid = $true
    foreach ($f in $files) {
        if (-not (Test-Path -LiteralPath $f) -or ((Get-Item -LiteralPath $f).Length -le 0)) {
            Write-Error "Fallo validando backup: $f"
            $allValid = $false
        }
    }

    if (-not $allValid) {
        Write-Warning 'No se limpiaran los logs porque uno o mas backups fallaron.'
        return
    }

    Get-ChildItem -LiteralPath $backupDir | Select-Object Name, Length | Format-Table -AutoSize

    $confirm = if ($SkipPrompt) { 'S' } else { Read-Host 'Backups validados. Limpiar logs activos System y Application ahora? (S/N)' }
    if ($confirm -match '^[sSyY]') {
        & wevtutil.exe cl System
        & wevtutil.exe cl Application
        Write-Host 'Logs System y Application limpiados correctamente (Security intacto).' -ForegroundColor Green
    }
}

function Export-BothFormats {
    param(
        [Parameter(Mandatory)]$DiagResult,
        [Parameter(Mandatory)][string]$TargetDir
    )
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $baseName = "Diagnostico_$($env:COMPUTERNAME)_$stamp"
    $csvPath = Join-Path $TargetDir "$baseName.csv"
    $xlsPath = Join-Path $TargetDir "$baseName.xls"

    Export-FindingsCsv -Findings $DiagResult.Findings -FilePath $csvPath | Out-Null
    Export-FindingsXls -DiagResult $DiagResult -FilePath $xlsPath | Out-Null

    Write-Host "CSV generado: $csvPath" -ForegroundColor Green
    Write-Host "XLS generado: $xlsPath" -ForegroundColor Green
}

function Show-Menu {
    while ($true) {
        Write-Host ''
        Write-Host '========================================================' -ForegroundColor Cyan
        Write-Host "  DIAGNOSTICO INTEGRAL DE EQUIPO DIMA ($env:COMPUTERNAME)" -ForegroundColor Cyan
        Write-Host "  Admin: $(Test-IsAdmin) | Ventana eventos: $Days dias" -ForegroundColor Gray
        Write-Host '========================================================' -ForegroundColor Cyan
        Write-Host '  1) Ejecutar diagnostico completo (tabla en pantalla)'
        Write-Host '  2) Ejecutar diagnostico y exportar CSV + XLS'
        Write-Host '  3) Aplicar remediaciones seguras locales'
        Write-Host "  4) Backup de eventos (completo + ultimos $Days dias) y limpiar logs"
        Write-Host '  5) Todo en uno: Diagnosticar + Exportar CSV/XLS + Remediar'
        Write-Host '  0) Salir'
        Write-Host ''

        $opt = Read-Host 'Selecciona una opcion'
        switch ($opt) {
            '1' {
                $res = Invoke-FullDiagnostic -LookbackDays $Days
                Show-DiagnosticSummary -DiagResult $res
            }
            '2' {
                $res = Invoke-FullDiagnostic -LookbackDays $Days
                Show-DiagnosticSummary -DiagResult $res
                Export-BothFormats -DiagResult $res -TargetDir $OutputDir
            }
            '3' {
                $res = Invoke-FullDiagnostic -LookbackDays $Days
                Invoke-SafeRemediation -DiagResult $res -SkipPrompt:$Force
            }
            '4' {
                Invoke-EventLogBackupAndClean -KeepDays $Days -SkipPrompt:$Force
            }
            '5' {
                $res = Invoke-FullDiagnostic -LookbackDays $Days
                Show-DiagnosticSummary -DiagResult $res
                Export-BothFormats -DiagResult $res -TargetDir $OutputDir
                Invoke-SafeRemediation -DiagResult $res -SkipPrompt:$Force
            }
            '0' { return }
            default { Write-Warning 'Opcion invalida.' }
        }
    }
}

# Punto de entrada
switch ($Action) {
    'Menu' { Show-Menu }
    'Scan' {
        $res = Invoke-FullDiagnostic -LookbackDays $Days
        Show-DiagnosticSummary -DiagResult $res
    }
    'Export' {
        $res = Invoke-FullDiagnostic -LookbackDays $Days
        Show-DiagnosticSummary -DiagResult $res
        Export-BothFormats -DiagResult $res -TargetDir $OutputDir
    }
    'Fix' {
        $res = Invoke-FullDiagnostic -LookbackDays $Days
        Invoke-SafeRemediation -DiagResult $res -SkipPrompt:$Force
    }
    'BackupLogs' {
        Invoke-EventLogBackupAndClean -KeepDays $Days -SkipPrompt:$Force
    }
}
