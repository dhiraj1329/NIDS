$ErrorActionPreference = 'Stop'
$root = 'C:\Users\User\Desktop\IDS'
$renderPath = Join-Path $root '.presentation_build\rendered'
New-Item -ItemType Directory -Path $renderPath -Force | Out-Null
$powerpoint = New-Object -ComObject PowerPoint.Application
try {
    $deck = $powerpoint.Presentations.Open((Join-Path $root 'NetShield_Project_Presentation.pptx'), $true, $false, $false)
    $deck.Export($renderPath, 'PNG', 1600, 900)
    $overflow = @()
    foreach ($slide in $deck.Slides) {
        foreach ($shape in $slide.Shapes) {
            if ($shape.HasTextFrame -eq -1 -and $shape.TextFrame.HasText -eq -1) {
                if ($shape.TextFrame2.TextRange.BoundHeight -gt ($shape.Height + 3)) {
                    $overflow += [pscustomobject]@{Slide=$slide.SlideIndex; Shape=$shape.Name; Text=$shape.TextFrame.TextRange.Text; Bound=$shape.TextFrame2.TextRange.BoundHeight; Height=$shape.Height}
                }
            }
        }
    }
    $overflow | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $root '.presentation_build\text_overflow.json')
    Write-Output ('PowerPoint opened and rendered ' + $deck.Slides.Count + ' slides. Text overflow count: ' + $overflow.Count)
    $deck.Close()
} finally {
    $powerpoint.Quit()
}
