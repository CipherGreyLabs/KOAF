param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Destination
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$image = [Drawing.Image]::FromFile((Resolve-Path -LiteralPath $Source).Path)
try {
    foreach ($asset in @{'StoreLogo'=50; 'Square150x150Logo'=150; 'Square44x44Logo'=44; 'StoreIcon'=300}.GetEnumerator()) {
        $canvas = [Drawing.Bitmap]::new($asset.Value, $asset.Value)
        $graphics = [Drawing.Graphics]::FromImage($canvas)
        try {
            $graphics.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
            $graphics.DrawImage($image, 0, 0, $asset.Value, $asset.Value)
            $canvas.Save((Join-Path $Destination "$($asset.Key).png"), [Drawing.Imaging.ImageFormat]::Png)
        }
        finally {
            $graphics.Dispose()
            $canvas.Dispose()
        }
    }
}
finally {
    $image.Dispose()
}
