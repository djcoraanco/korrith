<#
phfinal-merge.ps1
Uso: ejecutar desde la raíz del repo UNA VEZ que ya hayas ejecutado:
  cd phpfinal
  composer create-project --prefer-dist laravel/laravel .

El script copia los archivos de esqueleto que ya existen en `php/` hacia `phpfinal/` sin tocar `phpfinal/vendor`.
#>

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$src = Join-Path $Root 'php'
$dst = Join-Path $Root 'phpfinal'

if (-not (Test-Path $dst)) {
    Write-Error "No existe la carpeta 'phpfinal'. Ejecuta 'composer create-project' en 'phpfinal' primero."
    exit 1
}

if (-not (Test-Path $src)) {
    Write-Error "No existe la carpeta 'php' con el esqueleto. Si olvidaste el esqueleto, ajusta el script o copia manualmente." 
    exit 1
}

Write-Host "Copiando esqueleto desde 'php' -> 'phpfinal' (no sobrescribiendo vendor)..."

function RobocopyCopy($s,$d){
    if (-not (Test-Path $s)) { return }
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d | Out-Null }
    $cmd = "robocopy `"$s`" `"$d`" /E /COPYALL /R:1 /W:1 /NFL /NDL"
    cmd /c $cmd | Write-Host
}

RobocopyCopy "$src\app" "$dst\app"
RobocopyCopy "$src\routes" "$dst\routes"
RobocopyCopy "$src\database" "$dst\database"
RobocopyCopy "$src\wp-plugin" "$dst\wp-plugin"

# Copiar archivos sueltos
$files = @('PLAN.md','README.md','.env.example')
foreach ($f in $files){
    $s = Join-Path $src $f
    $d = Join-Path $dst $f
    if (Test-Path $s){ Copy-Item $s $d -Force }
}

Write-Host "Hecho. Entra a 'phpfinal' y ejecuta 'php artisan migrate' y otros pasos de configuración." -ForegroundColor Green
