# Draws src\LogBouncer.App\Assets\app.ico (16 to 256 px, PNG-compressed entries).
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\make-icon.ps1
# Needs Windows PowerShell 5.1 (System.Drawing). Drawn on a 32-unit grid and scaled.
# The shape of the kangaroo comes from Assets\roo.svg. The Settings page shows the icon too.

param([string]$Out = (Join-Path $PSScriptRoot '..\src\LogBouncer.App\Assets\app.ico'))

Add-Type -AssemblyName System.Drawing
$ErrorActionPreference = 'Stop'

$sizes = 16, 24, 32, 48, 64, 256

$tileTop = [System.Drawing.Color]::FromArgb(255, 43, 136, 216)
$tileBottom = [System.Drawing.Color]::FromArgb(255, 15, 84, 160)

function New-RoundedRect([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = 2 * $r
    $p.AddArc($x, $y, $d, $d, 180, 90)
    $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    return , $p
}

# The path of roo.svg. System.Drawing can't read SVG, but the drawing only uses M, C, L and Z with absolute numbers.
function Read-Kangaroo {
    [xml]$svg = Get-Content (Join-Path $PSScriptRoot '..\src\LogBouncer.App\Assets\roo.svg') -Raw
    $tokens = [regex]::Matches($svg.svg.path.d, '[A-Za-z]|-?[0-9.]+') | ForEach-Object { $_.Value }
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $command = ''; $x = 0; $y = 0; $i = 0
    while ($i -lt $tokens.Count) {
        if ($tokens[$i] -match '^[A-Za-z]$') { $command = $tokens[$i]; $i++ }
        if ($command -ceq 'Z') { $p.CloseFigure(); continue }
        $count = switch -CaseSensitive ($command) { 'M' { 2 } 'L' { 2 } 'C' { 6 } default { throw "roo.svg: '$command' isn't supported here." } }
        $n = $tokens[$i..($i + $count - 1)] | ForEach-Object { [single]::Parse($_, [Globalization.CultureInfo]::InvariantCulture) }
        $i += $count
        if ($command -ceq 'M') { $p.StartFigure() }
        if ($command -ceq 'L') { $p.AddLine([single]$x, [single]$y, $n[0], $n[1]) }
        if ($command -ceq 'C') { $p.AddBezier([single]$x, [single]$y, $n[0], $n[1], $n[2], $n[3], $n[4], $n[5]) }
        $x = $n[-2]; $y = $n[-1]
    }
    return , $p
}

function New-Pen([System.Drawing.Color]$color, [single]$width) {
    $pen = New-Object System.Drawing.Pen $color, $width
    $pen.StartCap = $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    return $pen
}

function New-IconPng([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)
    $s = $size / 32.0
    $g.ScaleTransform($s, $s)
    $small = $size -le 24

    # Everything is drawn on a full square first; the tile is cut out of it at the end, which keeps its edge smooth.
    $rect = New-Object System.Drawing.RectangleF 0, 0, 32, 32
    $tileBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, $tileTop, $tileBottom, 90.0
    $g.FillRectangle($tileBrush, $rect)

    # The bouncer. At 16 and 24 px only head, ears and shoulders, which run out of the tile at the bottom.
    $roo = Read-Kangaroo
    if ($small) { $scale, $left, $top = 0.07, -31.5, -0.4 } else { $scale, $left, $top = 0.0295, 0.6, 2.2 }
    $matrix = New-Object System.Drawing.Drawing2D.Matrix ([single]$scale), 0, 0, ([single]$scale), ([single]$left), ([single]$top)
    $roo.Transform($matrix)
    $g.FillPath([System.Drawing.Brushes]::White, $roo)
    if (-not $small) {

        # The rope he stands behind, with a blue edge where it crosses him.
        $red = [System.Drawing.Color]::FromArgb(255, 196, 43, 28)
        $rope = New-Object System.Drawing.Drawing2D.GraphicsPath
        $rope.AddBezier([single]-1, [single]15.4, [single]7, [single]25.6, [single]20, [single]25.4, [single]26.6, [single]18.6)
        $g.DrawPath((New-Pen $tileBottom 4.2), $rope)
        $g.DrawPath((New-Pen $red 2.4), $rope)
        $g.DrawLine((New-Pen $tileBottom 4.0), [single]26.6, [single]18, [single]26.6, [single]28)
        $g.DrawLine((New-Pen ([System.Drawing.Color]::White) 2.0), [single]26.6, [single]18, [single]26.6, [single]28)
        $g.FillEllipse([System.Drawing.Brushes]::White, [single]24.7, [single]14.7, [single]3.8, [single]3.8)
    }

    $g.Dispose()

    $icon = New-Object System.Drawing.Bitmap $size, $size
    $g = [System.Drawing.Graphics]::FromImage($icon)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.FillPath((New-Object System.Drawing.TextureBrush $bmp), (New-RoundedRect $s $s (30 * $s) (30 * $s) (6.5 * $s)))
    $g.Dispose()
    $bmp.Dispose()

    $ms = New-Object System.IO.MemoryStream
    $icon.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $icon.Dispose()
    return , $ms.ToArray()
}

$images = foreach ($size in $sizes) { , (New-IconPng $size) }

$dir = Split-Path -Parent $Out
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
$fs = [System.IO.File]::Create($Out)
$w = New-Object System.IO.BinaryWriter $fs
$w.Write([UInt16]0); $w.Write([UInt16]1); $w.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $dim = if ($sizes[$i] -ge 256) { 0 } else { $sizes[$i] }
    $w.Write([byte]$dim); $w.Write([byte]$dim); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([UInt16]1); $w.Write([UInt16]32)
    $w.Write([UInt32]$images[$i].Length); $w.Write([UInt32]$offset)
    $offset += $images[$i].Length
}
foreach ($img in $images) { $w.Write($img) }
$w.Dispose()
Write-Output "Wrote $Out"
