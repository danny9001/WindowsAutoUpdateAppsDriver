# WindowsAutoUpdateAppsDriver

[EN](#en-version) · [ES](#es-version)

---

# EN VERSION

`UpdateAppsDrivers8.2.ps1` automatically updates applications, Microsoft Store apps, drivers and Windows on a Windows machine, and can schedule itself as a weekly task.

## Requirements

- Windows 10/11 or Windows Server 2019+ (Desktop Experience). Windows PowerShell 5.1 is enough to start: the script relaunches itself in PowerShell 7 and installs it if missing.
- Internet connection.
- Administrator rights for Windows Update, installing PowerShell 7/WinGet and creating the scheduled task.

## What it does

The run is organised in six numbered steps:

1. **RuckZuck (RZGet)** – checks the *machine* and *user* scopes separately and updates each app one by one.
2. **npm** – updates global npm packages (`npm outdated -g` → `npm update -g`) and verifies the result. Retries transient errors (network, locked files) up to 2 times; if npm 11+ blocks install scripts (`install-scripts ... blocked`), the affected packages are added to the user `allow-scripts` setting (merged with the existing one) and rebuilt with `npm rebuild -g`. Skipped if npm is not installed.
3. **WinGet** – lists pending upgrades in a table, then upgrades package by package (one failure never blocks the rest). Installs WinGet automatically if missing (LTSC/Server included).
4. **Microsoft Store** – `wsreset` + `winget upgrade --source msstore`. Skipped on Windows Server and in scheduled runs.
5. **Manufacturer and Intel drivers** – the computer maker's official tool (HP Image Assistant, Dell Command | Update, Lenovo LSUClient) for drivers, BIOS and firmware, then newer Intel drivers from the Intel Driver & Support Assistant catalog (SHA-1 and Intel signature checked, installed only if newer). Devices without a driver are named from pci.ids. See `CONFIGURACION-8.2.md`.
6. **Windows Update** – patches and drivers through the `PSWindowsUpdate` module.

At the end it prints a summary (successful / skipped / with problems / reboot pending) and exits with code `1` if anything failed, so the Task Scheduler shows the real status.

## Usage

```powershell
# Interactive run (asks once whether to create the weekly task)
.\UpdateAppsDrivers8.2.ps1

# Only list what is pending, install nothing
.\UpdateAppsDrivers8.2.ps1 -DryRun

# Do not ask about the scheduled task
.\UpdateAppsDrivers8.2.ps1 -SkipScheduleTask

# Detailed diagnostics: machine context, every external command with exit code and duration
.\UpdateAppsDrivers8.2.ps1 -Verbose -DryRun
```

## Parameters

| Parameter | Description |
|---|---|
| `-DryRun` | Only list pending updates; installs nothing. |
| `-SkipScheduleTask` | Never ask about the scheduled task. |
| `-ReconfigureTask` | Change day/time of an existing task (by default it is not asked again). |
| `-ScheduledRun` | Used by the scheduled task: no questions, installs WinGet if missing. |
| `-UserRun` | Used by the user task: runs **without elevation** and only updates user-scope items (WinGet user/MSIX packages, RuckZuck `--user`, Store, npm); no drivers or Windows Update. At most once per user every 7 days. |
| `-Now` | With `-UserRun`: ignore the 7-day limit. |
| `-SkipUserPass` | In a manual run as administrator, do not launch the final non-elevated pass. |
| `-SkipStore` | Skip Microsoft Store steps. |
| `-IncludePinned` | Also upgrade pinned WinGet packages (respected by default). |
| `-IncludeUnknown` | Include WinGet packages with unknown version (skipped by default). |
| `-AllowReinstall` | Allow uninstall + reinstall when WinGet reports a different install technology (off by default). |
| `-ExcludeIds` | WinGet IDs to skip, comma separated. A file `exclusiones.txt` (one ID per line, `#` for comments) next to the script is also read. |
| `-RebootPolicy` | `None` (default, only warns) or `IfPending` (reboots after 60 s if a reboot is pending). |
| `-LogRetentionDays` | Days to keep `Logs\Actualizar-*.log` (default 30). |
| `-ForceWinGetReinstall` | Reinstall WinGet even if available. |
| `-NoRelaunch` | Do not relaunch in PowerShell 7. |
| `-OutputFolder` | Folder for downloads and the `Logs` subfolder (default: script folder). |
| `-Verbose` | Detailed mode for analysis and troubleshooting (`[diag]` lines, also in the log). Same as `"Verbose": true` in the JSON, which also applies to the scheduled task. |

## Scheduled task

On the first interactive run the script offers to create a weekly task (`UpdateAppsDrivers8.2-<hash>`) that runs as SYSTEM at the day and time you choose. It runs on battery, only if the network is available, and has a 4-hour limit. Once it exists the script does not ask again; use `-ReconfigureTask` to change it. Keep the script in the same path the task points to. Tasks left by earlier versions (`DailyUpdateAppsDrivers` or actions running `UpdateAppsDrivers3/7.x/8/Silence.ps1`) are replaced: the 8.2 task is created with the same day and time, verified, and then the old tasks are deleted.

### User-scope packages (non-elevated)

WinGet refuses to update user-scope packages (e.g. `Anthropic.ClaudeCode`) from an administrator or SYSTEM context (error `0x8a15007d`). The script handles this in two ways:

- **Manual run as administrator**: after the elevated steps it launches a non-elevated pass (`-UserRun -Now`) through a temporary interactive task for the same user, mirrors its output live in the console and deletes the task. `-SkipUserPass` skips it. If the program is running (`Access is denied`) it is reported as *in use*; close it and run again.
- **Client level (automatic)**: the SYSTEM run (`-ScheduledRun`) also registers `UpdateAppsDrivers8.2-<hash>-User`, which runs non-elevated for the Users group at logon (10 min delay) and weekly, at most once per 7 days per user. Keep the script in a path readable by users (e.g. `C:\ProgramData`). Logs: `%LOCALAPPDATA%\UpdateAppsDrivers8.2\Logs`.

The single-instance lock is now released when the script ends, so running it again from the same console no longer reports *another run in progress*.

At the end of the WinGet step a table **[3.1] Result per package** lists each package with the context it ran in (`SYSTEM`, `Administrador`, `Usuario (sin elevar)`), the result (`OK`, `OMITIDO`, `EN USO`, `FALLO`, `ERROR`) and a short note.

## Logs and safety

- Transcripts and the manual recovery log are written to `Logs\` next to the script and rotated by age.
- Downloaded installers (PowerShell 7 MSI, VC++ redistributable, WinGet bundle) must carry a valid Microsoft signature; `RZGet.exe` is checked and only warns.
- Packages that publishers do not allow to be upgraded with WinGet (e.g. Android Studio) are reported as *skipped*, not as failures.

## Tests

```powershell
Get-ChildItem tests\*.Tests.ps1 | ForEach-Object { pwsh -NoProfile -File $_.FullName }
```

They extract functions from the script and mock cmdlets; they do not update anything or register real tasks.

## Archive

Earlier versions (7.1, 7.2, 8, 8.1, Silence) and scripts replaced by 8.2 (`CreateTask.ps1`, `Reinstalar-WinGet.ps1`, `Advanced-DriverDownloader*.ps1`) are kept in `archive/` for reference; they are no longer maintained. Completed OpenSpec changes are in `openspec/changes/archive/`.

## Credits

- **Author:** Daniel Landivar – danny9001@gmail.com
- **License:** CC BY-NC (Attribution-NonCommercial)
- **Editor:** Microsoft Copilot, Claude

---

# ES VERSION

`UpdateAppsDrivers8.2.ps1` actualiza automáticamente aplicaciones, apps de Microsoft Store, drivers y Windows, y puede programarse solo como tarea semanal.

## Requisitos

- Windows 10/11 o Windows Server 2019+ (con Desktop Experience). Basta Windows PowerShell 5.1 para empezar: el script se relanza en PowerShell 7 y lo instala si falta.
- Conexión a Internet.
- Permisos de administrador para Windows Update, instalar PowerShell 7/WinGet y crear la tarea programada.

## Qué hace

La ejecución se organiza en seis pasos numerados:

1. **RuckZuck (RZGet)** – revisa por separado los ámbitos *máquina* y *usuario* y actualiza cada app una por una.
2. **npm** – actualiza los paquetes globales de npm (`npm outdated -g` → `npm update -g`) y verifica el resultado. Reintenta errores transitorios (red, archivos en uso) hasta 2 veces; si npm 11+ bloquea scripts de instalación (`install-scripts ... blocked`), los paquetes afectados se añaden a `allow-scripts` del usuario (fusionado con el existente) y se reconstruyen con `npm rebuild -g`. Se omite si npm no está instalado.
3. **WinGet** – muestra los pendientes en una tabla y actualiza paquete por paquete (un fallo no bloquea al resto). Instala WinGet automáticamente si falta (incluye LTSC/Server).
4. **Microsoft Store** – `wsreset` + `winget upgrade --source msstore`. Se omite en Windows Server y en ejecuciones programadas.
5. **Drivers del fabricante e Intel** – la herramienta oficial del fabricante del equipo (HP Image Assistant, Dell Command | Update, Lenovo LSUClient) para drivers, BIOS y firmware, y luego los drivers más nuevos de Intel desde el catálogo de Intel Driver & Support Assistant (con SHA-1 y firma de Intel verificados, solo si son más nuevos). Los dispositivos sin driver se nombran con pci.ids. Ver `CONFIGURACION-8.2.md`.
6. **Windows Update** – parches y drivers mediante el módulo `PSWindowsUpdate`.

Al final imprime un resumen (correctos / omitidos / con problemas / reinicio pendiente) y termina con código `1` si algo falló, de modo que el Programador de tareas muestra el estado real.

## Uso

```powershell
# Ejecución interactiva (pregunta una vez si crear la tarea semanal)
.\UpdateAppsDrivers8.2.ps1

# Solo listar lo pendiente, sin instalar nada
.\UpdateAppsDrivers8.2.ps1 -DryRun

# No preguntar por la tarea programada
.\UpdateAppsDrivers8.2.ps1 -SkipScheduleTask

# Diagnóstico detallado: contexto del equipo, cada comando externo con código y duración
.\UpdateAppsDrivers8.2.ps1 -Verbose -DryRun
```

## Parámetros

| Parámetro | Descripción |
|---|---|
| `-DryRun` | Solo lista las actualizaciones pendientes; no instala nada. |
| `-SkipScheduleTask` | Nunca pregunta por la tarea programada. |
| `-ReconfigureTask` | Cambia día/hora de una tarea existente (por defecto no se vuelve a preguntar). |
| `-ScheduledRun` | Uso de la tarea programada: sin preguntas, instala WinGet si falta. |
| `-UserRun` | Uso de la tarea de usuario: corre **sin elevar** y solo actualiza lo de ámbito usuario (WinGet usuario/MSIX, RuckZuck `--user`, Store, npm); sin drivers ni Windows Update. Máximo una vez cada 7 días por usuario. |
| `-Now` | Con `-UserRun`: ignora el límite de 7 días. |
| `-SkipUserPass` | En una ejecución manual como administrador, no lanza al final la pasada sin elevar. |
| `-SkipStore` | Omite los pasos de Microsoft Store. |
| `-IncludePinned` | Actualiza también paquetes WinGet anclados (por defecto se respetan). |
| `-IncludeUnknown` | Incluye paquetes WinGet de versión desconocida (por defecto se omiten). |
| `-AllowReinstall` | Permite desinstalar + reinstalar cuando WinGet indica otra tecnología de instalación (desactivado por defecto). |
| `-ExcludeIds` | Ids de WinGet a omitir, separados por comas. También se lee `exclusiones.txt` (un Id por línea, `#` para comentarios) junto al script. |
| `-RebootPolicy` | `None` (por defecto, solo avisa) o `IfPending` (reinicia a los 60 s si hay reinicio pendiente). |
| `-LogRetentionDays` | Días que se conservan los `Logs\Actualizar-*.log` (por defecto 30). |
| `-ForceWinGetReinstall` | Reinstala WinGet aunque ya esté disponible. |
| `-NoRelaunch` | No relanzar en PowerShell 7. |
| `-OutputFolder` | Carpeta de descargas y de la subcarpeta `Logs` (por defecto, la del script). |
| `-Verbose` | Modo detallado para análisis y corrección (líneas `[diag]`, también en el log). Equivale a `"Verbose": true` en el JSON, que además aplica a la tarea programada. |

## Tarea programada

En la primera ejecución interactiva el script ofrece crear una tarea semanal (`UpdateAppsDrivers8.2-<hash>`) que corre como SYSTEM el día y la hora que elija. Funciona con batería, solo si hay red y tiene un límite de 4 horas. Una vez creada no vuelve a preguntar; use `-ReconfigureTask` para modificarla. Conserve el script en la misma ruta a la que apunta la tarea. Las tareas que dejaron versiones anteriores (`DailyUpdateAppsDrivers` o acciones que ejecutan `UpdateAppsDrivers3/7.x/8/Silence.ps1`) se reemplazan: se crea la tarea de la 8.2 con el mismo día y hora, se verifica y luego se eliminan las anteriores.

### Paquetes de ámbito usuario (sin elevar)

WinGet no actualiza paquetes de ámbito usuario (p. ej. `Anthropic.ClaudeCode`) desde un contexto de administrador o SYSTEM (error `0x8a15007d`). El script lo resuelve de dos formas:

- **Ejecución manual como administrador**: tras los pasos elevados lanza una pasada sin elevar (`-UserRun -Now`) mediante una tarea interactiva temporal del mismo usuario, muestra su salida en vivo en la consola y borra la tarea. `-SkipUserPass` la omite. Si el programa está abierto (`Access is denied`) se informa como *en uso*; ciérrelo y vuelva a ejecutar.
- **A nivel cliente (automático)**: la ejecución SYSTEM (`-ScheduledRun`) registra además `UpdateAppsDrivers8.2-<hash>-User`, que corre sin elevar para el grupo Usuarios al iniciar sesión (10 min de retraso) y cada semana, como máximo una vez cada 7 días por usuario. Conserve el script en una ruta legible por los usuarios (p. ej. `C:\ProgramData`). Logs: `%LOCALAPPDATA%\UpdateAppsDrivers8.2\Logs`.

El bloqueo de instancia única ahora se libera al terminar, por lo que volver a ejecutar desde la misma consola ya no informa *otra ejecución en curso*.

Al final del paso WinGet se muestra la tabla **[3.1] Resultado por paquete**: cada paquete con el contexto en que corrió (`SYSTEM`, `Administrador`, `Usuario (sin elevar)`), el resultado (`OK`, `OMITIDO`, `EN USO`, `FALLO`, `ERROR`) y una nota breve.

## Logs y seguridad

- Los transcripts y el log de recuperación manual se guardan en `Logs\` junto al script y se rotan por antigüedad.
- Los instaladores descargados (MSI de PowerShell 7, VC++ redistributable, bundle de WinGet) deben tener firma válida de Microsoft; `RZGet.exe` se verifica y solo avisa.
- Los paquetes que el editor no permite actualizar con WinGet (p. ej. Android Studio) se reportan como *omitidos*, no como fallos.

## Pruebas

```powershell
Get-ChildItem tests\*.Tests.ps1 | ForEach-Object { pwsh -NoProfile -File $_.FullName }
```

Extraen funciones del script y simulan cmdlets; no actualizan nada ni registran tareas reales.

## Archivo

Las versiones anteriores (7.1, 7.2, 8, 8.1, Silence) y los scripts reemplazados por 8.2 (`CreateTask.ps1`, `Reinstalar-WinGet.ps1`, `Advanced-DriverDownloader*.ps1`) se conservan en `archive/` como referencia; ya no se mantienen. Los changes OpenSpec terminados están en `openspec/changes/archive/`.

## Créditos

- **Autor:** Daniel Landivar – danny9001@gmail.com
- **Licencia:** CC BY-NC (Reconocimiento-NoComercial)
- **Editor:** Microsoft Copilot, Claude
