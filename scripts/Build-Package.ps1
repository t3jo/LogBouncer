# Builds publish\LogBouncer-<version>.zip: the service, the app, logbouncer, and the scripts to install them.
# Beside it: LogBouncer-<version>.zip.sha256, to publish with the release. No administrator rights needed.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$package = Join-Path $root 'publish\package'
[xml]$props = Get-Content (Join-Path $root 'Directory.Build.props')
$version = "$($props.Project.PropertyGroup.Version)".Trim()

function Assert-NoPrivatePath([string[]]$files) {
    # A DLL normally holds the full path of its debug information, and with it the folders and perhaps the name of whoever built it.
    foreach ($file in $files) {
        $bytes = [IO.File]::ReadAllBytes($file)
        foreach ($encoding in [Text.Encoding]::GetEncoding(28591), [Text.Encoding]::Unicode) {
            foreach ($path in $root, $env:USERPROFILE) {
                # From both offsets, because UTF-16 text can begin at an odd one.
                foreach ($offset in 0, 1) {
                    if ($encoding.GetString($bytes, $offset, $bytes.Length - $offset).IndexOf($path, [StringComparison]::OrdinalIgnoreCase) -ge 0) { throw "$file holds a path of this computer. It must not be published." }
                }
            }
        }
    }
}

if (Test-Path $package) { Remove-Item $package -Recurse -Force }
# An older Release build could hold what this one leaves out.
foreach ($project in Get-ChildItem (Join-Path $root 'src') -Directory) {
    foreach ($folder in 'bin\Release', 'obj\Release') { if (Test-Path "$($project.FullName)\$folder") { Remove-Item "$($project.FullName)\$folder" -Recurse -Force } }
}
New-Item -ItemType Directory $package | Out-Null
foreach ($project in 'LogBouncer.Service', 'LogBouncer.App', 'LogBouncer.Cli') {
    & dotnet publish (Join-Path $root "src\$project") -p:PublishProfile=Release -p:DebugType=none "-p:PublishDir=$package\" --nologo -v quiet
    if ($LASTEXITCODE -ne 0) { throw "Publishing $project failed." }
}
# The programs hold these compressed, so they are checked before.
$built = @(Get-ChildItem (Join-Path $root 'src\*\bin\Release') -Recurse -Filter 'LogBouncer*.dll' | ForEach-Object { $_.FullName })
if ($built.Count -lt 5) { throw 'The built DLLs were not found, so they could not be checked for private paths.' }
Assert-NoPrivatePath $built

foreach ($script in 'Install.ps1', 'Uninstall.ps1', 'Remove-AllBans.ps1', 'Test-OpenConnection.ps1') { Copy-Item (Join-Path $PSScriptRoot $script) $package }
Copy-Item (Join-Path $root 'README.md'), (Join-Path $root 'THIRD-PARTY-NOTICES.txt'), (Join-Path $root 'LICENSE.txt') $package
New-Item -ItemType Directory (Join-Path $package 'licenses') | Out-Null
Copy-Item (Join-Path $root 'licenses\*') (Join-Path $package 'licenses')

# Install.ps1 compares these, because a damaged copy fails in ways that are hard to understand. They don't protect against
# somebody who changes the zip: compare its own SHA-256 with the one on the release page for that.
$sums = Get-ChildItem $package -File -Recurse | Sort-Object FullName | ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash)  $($_.FullName.Substring($package.Length + 1))" }
[IO.File]::WriteAllLines((Join-Path $package 'checksums.txt'), $sums)

$zip = Join-Path $root "publish\LogBouncer-$version.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive (Join-Path $package '*') $zip
[IO.File]::WriteAllText("$zip.sha256", "$((Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant())  $(Split-Path $zip -Leaf)`n")
Get-ChildItem $package | Select-Object Name, Length | Format-Table | Out-String | Write-Host
Write-Host "Package: $zip"
