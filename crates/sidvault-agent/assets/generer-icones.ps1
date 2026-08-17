#Requires -Version 5.1
<#
.SYNOPSIS
    Dérive les deux icônes de barre système de l'agent depuis `logo.png`.

.DESCRIPTION
    L'agent embarque ses icônes dans son binaire (`include_bytes!`) plutôt que
    de convertir `logo.png` à la compilation : un script de construction qui
    décoderait un PNG obligerait ce crate à lier un décodeur d'image, pour un
    résultat qui ne change qu'à la main. Ce script est donc lancé
    **délibérément**, quand le logo change, et son résultat est versionné à
    côté de lui.

    Ce qu'il fait, dans l'ordre :

    1. recadre `logo.png` (677x369, fond transparent) sur son carré central,
       où vit l'emblème circulaire ;
    2. le réduit en 16, 20, 24, 32 et 48 pixels de côté, en bicubique de
       qualité ;
    3. écrit `tray-unlocked.ico`, la version en couleurs ;
    4. écrit `tray-locked.ico`, la même en niveaux de gris et atténuée, pour
       que l'état verrouillé se distingue d'un coup d'œil sans dépendre de
       l'infobulle.

    Les `.ico` produits sont au format classique : en-tête ICONDIR, une entrée
    ICONDIRENTRY par taille, et pour chaque image un BITMAPINFOHEADER 32 bits
    par canal alpha suivi de son masque AND vide — jamais une charge PNG, dont
    `CreateIconFromResourceEx` ne garantit pas la prise en charge.

.EXAMPLE
    .\generer-icones.ps1
#>

[CmdletBinding()]
param(
    [string] $Logo,
    [string] $Sortie
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Drawing

$racine = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Logo) { $Logo = Join-Path $racine '..\..\..\logo.png' }
if (-not $Sortie) { $Sortie = $racine }

$Logo = (Resolve-Path $Logo).Path
$Sortie = (Resolve-Path $Sortie).Path

$COTES = @(16, 20, 24, 32, 48)

# Recadre sur le carré centré : l'emblème occupe toute la hauteur, le reste de
# la largeur est transparent et ne porte aucune information.
function Get-CarreCentre {
    param([System.Drawing.Bitmap] $Source)

    $cote = [Math]::Min($Source.Width, $Source.Height)
    $x = [int](($Source.Width - $cote) / 2)
    $y = [int](($Source.Height - $cote) / 2)
    $rect = New-Object System.Drawing.Rectangle($x, $y, $cote, $cote)
    $Source.Clone($rect, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
}

function New-Vignette {
    param(
        [System.Drawing.Bitmap] $Carre,
        [int] $Cote,
        [switch] $Grisee
    )

    $bmp = New-Object System.Drawing.Bitmap($Cote, $Cote, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.DrawImage($Carre, (New-Object System.Drawing.Rectangle(0, 0, $Cote, $Cote)))
    }
    finally {
        $g.Dispose()
    }

    if ($Grisee) {
        for ($y = 0; $y -lt $Cote; $y++) {
            for ($x = 0; $x -lt $Cote; $x++) {
                $c = $bmp.GetPixel($x, $y)
                $lum = [int]([Math]::Round((0.299 * $c.R + 0.587 * $c.G + 0.114 * $c.B) * 0.85))
                if ($lum -gt 255) { $lum = 255 }
                $a = [int]([Math]::Round($c.A * 0.55))
                $bmp.SetPixel($x, $y, [System.Drawing.Color]::FromArgb($a, $lum, $lum, $lum))
            }
        }
    }

    $bmp
}

# Image d'icône telle que `CreateIconFromResourceEx` l'attend :
# BITMAPINFOHEADER de hauteur doublée, pixels BGRA de bas en haut, puis masque
# AND vide — la transparence est portée par le canal alpha.
function Get-OctetsImage {
    param([System.Drawing.Bitmap] $Image)

    $w = $Image.Width
    $h = $Image.Height
    $tailleXor = $w * $h * 4
    $octetsLigneMasque = [int]([Math]::Floor(($w + 31) / 32) * 4)
    $tailleMasque = $octetsLigneMasque * $h

    $flux = New-Object System.IO.MemoryStream
    $ecrivain = New-Object System.IO.BinaryWriter($flux)
    try {
        $ecrivain.Write([UInt32] 40)
        $ecrivain.Write([Int32] $w)
        $ecrivain.Write([Int32] ($h * 2))
        $ecrivain.Write([UInt16] 1)
        $ecrivain.Write([UInt16] 32)
        $ecrivain.Write([UInt32] 0)
        $ecrivain.Write([UInt32] ($tailleXor + $tailleMasque))
        $ecrivain.Write([Int32] 0)
        $ecrivain.Write([Int32] 0)
        $ecrivain.Write([UInt32] 0)
        $ecrivain.Write([UInt32] 0)

        for ($y = $h - 1; $y -ge 0; $y--) {
            for ($x = 0; $x -lt $w; $x++) {
                $c = $Image.GetPixel($x, $y)
                $ecrivain.Write([byte] $c.B)
                $ecrivain.Write([byte] $c.G)
                $ecrivain.Write([byte] $c.R)
                $ecrivain.Write([byte] $c.A)
            }
        }

        $ecrivain.Write((New-Object 'byte[]' $tailleMasque))
        $ecrivain.Flush()
        $octets = $flux.ToArray()
    }
    finally {
        $ecrivain.Dispose()
        $flux.Dispose()
    }
    # `-NoEnumerate` est indispensable : sans lui PowerShell déroule le tableau
    # d'octets en autant de valeurs distinctes, et l'appelant ne reçoit plus un
    # `byte[]` mais un `Object[]` que `BinaryWriter.Write` n'écrit pas.
    Write-Output -NoEnumerate $octets
}

function Write-Ico {
    param(
        [System.Drawing.Bitmap[]] $Images,
        [string] $Chemin
    )

    $blobs = @()
    foreach ($img in $Images) {
        [byte[]] $blob = Get-OctetsImage -Image $img
        $blobs += , $blob
    }

    $flux = New-Object System.IO.MemoryStream
    $ecrivain = New-Object System.IO.BinaryWriter($flux)
    try {
        $ecrivain.Write([UInt16] 0)
        $ecrivain.Write([UInt16] 1)
        $ecrivain.Write([UInt16] $Images.Count)

        $decalage = 6 + 16 * $Images.Count
        for ($i = 0; $i -lt $Images.Count; $i++) {
            $cote = $Images[$i].Width
            $octetCote = if ($cote -ge 256) { 0 } else { $cote }
            $ecrivain.Write([byte] $octetCote)
            $ecrivain.Write([byte] $octetCote)
            $ecrivain.Write([byte] 0)
            $ecrivain.Write([byte] 0)
            $ecrivain.Write([UInt16] 1)
            $ecrivain.Write([UInt16] 32)
            $ecrivain.Write([UInt32] $blobs[$i].Length)
            $ecrivain.Write([UInt32] $decalage)
            $decalage += $blobs[$i].Length
        }
        foreach ($b in $blobs) { $ecrivain.Write([byte[]] $b, 0, $b.Length) }
        $ecrivain.Flush()
        [System.IO.File]::WriteAllBytes($Chemin, $flux.ToArray())
    }
    finally {
        $ecrivain.Dispose()
        $flux.Dispose()
    }
    Write-Host ("{0} : {1} octets, {2} tailles" -f (Split-Path -Leaf $Chemin), (Get-Item $Chemin).Length, $Images.Count)
}

$source = New-Object System.Drawing.Bitmap($Logo)
try {
    $carre = Get-CarreCentre -Source $source
    try {
        foreach ($variante in @(@{ Nom = 'tray-unlocked.ico'; Grisee = $false }, @{ Nom = 'tray-locked.ico'; Grisee = $true })) {
            $vignettes = @()
            try {
                foreach ($cote in $COTES) {
                    $vignettes += New-Vignette -Carre $carre -Cote $cote -Grisee:$variante.Grisee
                }
                Write-Ico -Images $vignettes -Chemin (Join-Path $Sortie $variante.Nom)
            }
            finally {
                foreach ($v in $vignettes) { $v.Dispose() }
            }
        }
    }
    finally {
        $carre.Dispose()
    }
}
finally {
    $source.Dispose()
}
