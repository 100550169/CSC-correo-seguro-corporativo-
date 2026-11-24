# crear_acceso_directo.ps1 - Crea en el escritorio el acceso directo "CSC - Correo Seguro"
# con el icono de la aplicación. Ejecutar una vez en cada equipo:
#     powershell -ExecutionPolicy Bypass -File tools\crear_acceso_directo.ps1
$root = Split-Path -Parent $PSScriptRoot
$lnk = Join-Path ([Environment]::GetFolderPath('Desktop')) "CSC - Correo Seguro.lnk"
$s = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
$s.TargetPath = Join-Path $root "tools\iniciar_csc.bat"
$s.WorkingDirectory = $root
$s.IconLocation = (Join-Path $root "assets\csc.ico") + ",0"
$s.Description = "Arranca CSC (Correo Seguro Corporativo) y abre el navegador"
$s.WindowStyle = 7   # ventana del servidor minimizada
$s.Save()
Write-Output "Acceso directo creado: $lnk"
