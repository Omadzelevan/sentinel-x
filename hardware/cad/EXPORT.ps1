param(
    [string]$OpenScad = "C:\Program Files\OpenSCAD\openscad.exe",
    [string]$Source = "$PSScriptRoot\sentinel_x_enclosure.scad",
    [string]$OutDir = "$PSScriptRoot\stl"
)

    $env:QT_QPA_PLATFORM = "offscreen"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$parts = @(
    "front_shell","rear_shell","mount_frame","display_bezel","button_caps",
    "battery_cover","expansion_cover","antenna_support","desk_stand","exploded"
)

foreach ($part in $parts) {
    $out = Join-Path $OutDir ("sentinel_x_" + $part + ".stl")
    $temp = Join-Path $PSScriptRoot ("export_" + $part + ".scad")
    $sourceText = Get-Content -Raw $Source
    $sourceText = $sourceText -replace 'part\s*=\s*"[^"]*";', ('part = "' + $part + '";')
    [IO.File]::WriteAllText($temp, $sourceText, [Text.UTF8Encoding]::new($false))
    Write-Host "Exporting $part"
    & $OpenScad --render -o $out $temp
    if ($LASTEXITCODE -ne 0) { throw "OpenSCAD export failed for $part" }
    Start-Sleep -Seconds 2
    if (-not (Test-Path $out)) { throw "Missing output: $out" }
    Remove-Item -Force $temp
}
