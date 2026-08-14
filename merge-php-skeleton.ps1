<#
merge-php-skeleton.ps1
Uso: ejecutar desde la raíz del repositorio (PowerShell) para crear un proyecto Laravel
en `php/` sin perder los archivos de esqueleto existentes.
#>

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

if (-not (Test-Path .\php)) {
    Write-Error "No existe la carpeta 'php' en $Root"
    exit 1
}

# Renombrar la carpeta actual a php_skel
$skel = "php_skel"
if (Test-Path $skel) {
    Write-Host "El folder $skel ya existe. Abortando para evitar sobrescrituras." -ForegroundColor Yellow
    exit 1
}

Write-Host "Renombrando 'php' a 'php_skel'..."
Move-Item .\php .\$skel

# Crear nuevo proyecto Laravel en 'php'
Write-Host "Creando nuevo proyecto Laravel en 'php'..."
composer create-project --prefer-dist laravel/laravel php

if ($LASTEXITCODE -ne 0) {
    Write-Error "composer create-project falló (código $LASTEXITCODE). Restaurando esqueleto..."
    Move-Item .\$skel .\php
    exit 1
}

# Copiar archivos del esqueleto en el nuevo proyecto (sin sobrescribir vendor ni vendor-files)
Write-Host "Copiando archivos del esqueleto a la nueva instalación..."

# Helper function para copiar con robocopy
function RobocopyCopy($src, $dst) {
    if (-not (Test-Path $src)) { return }
    if (-not (Test-Path $dst)) { New-Item -ItemType Directory -Path $dst | Out-Null }
    $cmd = "robocopy `"$src`" `"$dst`" /E /COPYALL /R:2 /W:2"
    Write-Host $cmd
    cmd /c $cmd | Write-Host
}

RobocopyCopy "$Root\$skel\app" "$Root\php\app"
RobocopyCopy "$Root\$skel\routes" "$Root\php\routes"
RobocopyCopy "$Root\$skel\database" "$Root\php\database"
RobocopyCopy "$Root\$skel\wp-plugin" "$Root\php\wp-plugin"

# Copiar ficheros sueltos
$filesToCopy = @('PLAN.md','README.md','.env.example')
foreach ($f in $filesToCopy) {
    $src = Join-Path $Root $skel\$f
    $dst = Join-Path $Root "php\$f"
    if (Test-Path $src) { Copy-Item $src $dst -Force }
}

# Composer install y generar key
Set-Location "$Root\php"
Write-Host "Ejecutando composer install en php/ ..."
composer install

Write-Host "Generando APP_KEY..."
php artisan key:generate

Write-Host "Limpieza: eliminando carpeta temporal $skel"
Set-Location $Root
Remove-Item -Recurse -Force $skel

Write-Host "Listo. Ejecuta 'php artisan migrate' y configura .env según sea necesario." -ForegroundColor Green
