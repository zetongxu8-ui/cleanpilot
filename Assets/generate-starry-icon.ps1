param(
    [Parameter(Mandatory = $true)][string]$OutputPng
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

function New-RoundedRectanglePath([System.Drawing.RectangleF]$rect, [float]$radius) {
    $path = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $diameter = $radius * 2
    $path.AddArc($rect.X, $rect.Y, $diameter, $diameter, 180, 90)
    $path.AddArc($rect.Right - $diameter, $rect.Y, $diameter, $diameter, 270, 90)
    $path.AddArc($rect.Right - $diameter, $rect.Bottom - $diameter, $diameter, $diameter, 0, 90)
    $path.AddArc($rect.X, $rect.Bottom - $diameter, $diameter, $diameter, 90, 90)
    $path.CloseFigure()
    return $path
}

$size = 1024
$bitmap = [System.Drawing.Bitmap]::new($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$graphics = [System.Drawing.Graphics]::FromImage($bitmap)
try {
    $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $graphics.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $graphics.Clear([System.Drawing.Color]::Transparent)

    $tileRect = [System.Drawing.RectangleF]::new(76, 76, 872, 872)
    $tilePath = New-RoundedRectanglePath $tileRect 118
    try {
        $background = [System.Drawing.Drawing2D.LinearGradientBrush]::new(
            [System.Drawing.PointF]::new(110, 110),
            [System.Drawing.PointF]::new(900, 930),
            [System.Drawing.ColorTranslator]::FromHtml("#172A50"),
            [System.Drawing.ColorTranslator]::FromHtml("#080E21"))
        try { $graphics.FillPath($background, $tilePath) } finally { $background.Dispose() }
        $edgePen = [System.Drawing.Pen]::new([System.Drawing.ColorTranslator]::FromHtml("#2E416C"), 7)
        try { $graphics.DrawPath($edgePen, $tilePath) } finally { $edgePen.Dispose() }
    } finally { $tilePath.Dispose() }

    $stars = @(
        @(214, 230, 8, "#9FAFDD"), @(810, 220, 5, "#6E86BE"), @(738, 778, 7, "#8D78AC"),
        @(250, 760, 5, "#BBC4E2"), @(850, 565, 4, "#8296C8"), @(560, 190, 4, "#B4BEDC")
    )
    foreach ($star in $stars) {
        $brush = [System.Drawing.SolidBrush]::new([System.Drawing.ColorTranslator]::FromHtml($star[3]))
        try { $graphics.FillEllipse($brush, [float]$star[0], [float]$star[1], [float]$star[2], [float]$star[2]) } finally { $brush.Dispose() }
    }

    $orbitShadow = [System.Drawing.Pen]::new([System.Drawing.ColorTranslator]::FromHtml("#26385F"), 82)
    $orbitShadow.StartCap = $orbitShadow.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $orbit = [System.Drawing.Pen]::new([System.Drawing.ColorTranslator]::FromHtml("#7896D0"), 66)
    $orbit.StartCap = $orbit.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    try {
        $arcRect = [System.Drawing.RectangleF]::new(224, 220, 578, 578)
        $graphics.DrawArc($orbitShadow, $arcRect, 145, 238)
        $graphics.DrawArc($orbit, $arcRect, 145, 238)
    } finally { $orbitShadow.Dispose(); $orbit.Dispose() }

    $checkPath = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $checkPath.AddLines([System.Drawing.PointF[]]@(
        [System.Drawing.PointF]::new(348, 584),
        [System.Drawing.PointF]::new(492, 720),
        [System.Drawing.PointF]::new(770, 408)))
    $checkShadow = [System.Drawing.Pen]::new([System.Drawing.ColorTranslator]::FromHtml("#293A63"), 104)
    $checkShadow.StartCap = $checkShadow.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $checkShadow.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $check = [System.Drawing.Pen]::new([System.Drawing.ColorTranslator]::FromHtml("#A8B6E5"), 82)
    $check.StartCap = $check.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $check.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    try { $graphics.DrawPath($checkShadow, $checkPath); $graphics.DrawPath($check, $checkPath) }
    finally { $checkShadow.Dispose(); $check.Dispose(); $checkPath.Dispose() }

    $sparkBrush = [System.Drawing.SolidBrush]::new([System.Drawing.ColorTranslator]::FromHtml("#91C2D5"))
    $violetBrush = [System.Drawing.SolidBrush]::new([System.Drawing.ColorTranslator]::FromHtml("#9B8FC0"))
    try {
        $graphics.FillEllipse($sparkBrush, 278, 618, 42, 42)
        $graphics.FillEllipse($violetBrush, 324, 666, 26, 26)
        $graphics.FillEllipse($sparkBrush, 252, 678, 18, 18)
    } finally { $sparkBrush.Dispose(); $violetBrush.Dispose() }

    $bitmap.Save($OutputPng, [System.Drawing.Imaging.ImageFormat]::Png)
}
finally {
    $graphics.Dispose()
    $bitmap.Dispose()
}
