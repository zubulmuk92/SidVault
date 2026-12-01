#Requires -Version 5.1
<#
.SYNOPSIS
    Rejoue en local toutes les vérifications que faisait la CI, et s'arrête au
    premier échec.
.DESCRIPTION
    Les workflows GitHub sont désactivés : plus rien ne vérifie le code hors
    de ce poste. Ce script reprend, dans le même ordre, ce que faisaient les
    jobs `test`, `extension` et `supply-chain` de `.github/workflows/ci.yml` :

      1. cargo fmt --all --check
      2. cargo clippy --all-targets --all-features -- -D warnings
      3. cargo build --workspace --all-features
      4. cargo test --workspace --all-features
      5. npm test (extension\)
      6. cargo deny check

    Le build précède les tests pour la même raison qu'en CI : les tests de
    bout en bout lancent les vrais binaires du workspace et ne les compilent
    pas eux-mêmes (`crates/sidvault-agent/tests/support/mod.rs`).

    **Ce qui n'est pas repris** : le fuzzing hebdomadaire. Il exige Rust
    nightly et cinq minutes par cible, ce qui n'a pas sa place avant un push.
    Il se lance à la main, comme le faisait la CI :
    `cargo +nightly fuzz run <cible> -- -max_total_time=300`.

    Aucune étape n'écrit en dehors de `target\` : le script ne formate rien,
    ne corrige rien et ne pousse rien. Il dit ce qui casse.
.PARAMETER SansDeny
    Saute `cargo deny check`. Il interroge la base d'avis de sécurité en
    ligne : hors connexion, il échouerait pour une raison qui n'est pas le
    code. Le résumé dit que l'étape a été sautée.
.PARAMETER InstallerCrochet
    Installe un crochet git `pre-push` qui lance ce script avant chaque
    push, puis s'arrête sans rien vérifier. Un push dont la vérification
    échoue est alors refusé ; `git push --no-verify` reste possible, en
    connaissance de cause.
.EXAMPLE
    .\scripts\verifier.ps1
.EXAMPLE
    .\scripts\verifier.ps1 -SansDeny
.EXAMPLE
    .\scripts\verifier.ps1 -InstallerCrochet
#>
[CmdletBinding()]
param(
    [switch]$SansDeny,
    [switch]$InstallerCrochet
)

$ErrorActionPreference = 'Stop'
$Racine = Split-Path -Path $PSScriptRoot -Parent

if ($InstallerCrochet) {
    $dossierCrochets = Join-Path -Path $Racine -ChildPath '.git\hooks'
    if (-not (Test-Path -LiteralPath $dossierCrochets -PathType Container)) {
        throw "Dossier des crochets git introuvable : $dossierCrochets"
    }
    $crochet = Join-Path -Path $dossierCrochets -ChildPath 'pre-push'
    # Git pour Windows exécute ses crochets avec son propre sh : le crochet
    # est donc un script sh qui délègue à PowerShell, avec des fins de ligne
    # LF, sans quoi sh lit « \r » comme partie de la commande.
    $contenu = "#!/bin/sh`n# Installé par scripts/verifier.ps1 -InstallerCrochet.`nexec powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/verifier.ps1`n"
    [System.IO.File]::WriteAllText($crochet, $contenu, (New-Object System.Text.UTF8Encoding $false))
    Write-Host "Crochet pre-push installé : $crochet"
    Write-Host 'Chaque push lancera désormais la vérification complète.'
    return
}

$etapes = @(
    @{ Nom = 'Formatage (cargo fmt)'; Dossier = $Racine; Commande = 'cargo'; Arguments = @('fmt', '--all', '--check') },
    @{ Nom = 'Lints (cargo clippy)'; Dossier = $Racine; Commande = 'cargo'; Arguments = @('clippy', '--all-targets', '--all-features', '--', '-D', 'warnings') },
    @{ Nom = 'Compilation (cargo build)'; Dossier = $Racine; Commande = 'cargo'; Arguments = @('build', '--workspace', '--all-features') },
    @{ Nom = 'Tests Rust (cargo test)'; Dossier = $Racine; Commande = 'cargo'; Arguments = @('test', '--workspace', '--all-features') },
    @{ Nom = 'Tests de l''extension (npm test)'; Dossier = (Join-Path -Path $Racine -ChildPath 'extension'); Commande = 'npm'; Arguments = @('test') },
    @{ Nom = 'Dépendances (cargo deny)'; Dossier = $Racine; Commande = 'cargo'; Arguments = @('deny', 'check'); Deny = $true }
)

$bilan = New-Object System.Collections.Generic.List[object]
$echec = $null

foreach ($etape in $etapes) {
    if ($etape.Deny -and $SansDeny) {
        $bilan.Add([pscustomobject]@{ Etape = $etape.Nom; Resultat = 'sautée'; Duree = '' })
        continue
    }
    if ($etape.Deny -and -not (Get-Command -Name 'cargo-deny' -ErrorAction SilentlyContinue)) {
        $bilan.Add([pscustomobject]@{ Etape = $etape.Nom; Resultat = 'ÉCHEC'; Duree = '' })
        $echec = "$($etape.Nom) : cargo-deny n'est pas installé (cargo install cargo-deny --locked), ou relancer avec -SansDeny."
        break
    }

    Write-Host ''
    Write-Host "==> $($etape.Nom)" -ForegroundColor Cyan
    $debut = Get-Date
    Push-Location -LiteralPath $etape.Dossier
    try {
        # `npm` est un script `.cmd` sous Windows : le passer par `cmd /c`
        # garantit que son code de sortie remonte jusqu'à `$LASTEXITCODE`.
        if ($etape.Commande -eq 'npm') {
            & cmd.exe /c npm @($etape.Arguments)
        } else {
            & $etape.Commande @($etape.Arguments)
        }
        $code = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    $duree = '{0:N0} s' -f ((Get-Date) - $debut).TotalSeconds

    if ($code -ne 0) {
        $bilan.Add([pscustomobject]@{ Etape = $etape.Nom; Resultat = 'ÉCHEC'; Duree = $duree })
        $echec = "$($etape.Nom) a échoué (code $code)."
        break
    }
    $bilan.Add([pscustomobject]@{ Etape = $etape.Nom; Resultat = 'ok'; Duree = $duree })
}

Write-Host ''
Write-Host '==> Bilan' -ForegroundColor Cyan
$bilan | Format-Table -AutoSize | Out-String | Write-Host

if ($null -ne $echec) {
    Write-Host $echec -ForegroundColor Red
    exit 1
}
Write-Host 'Toutes les vérifications passent.' -ForegroundColor Green
exit 0
