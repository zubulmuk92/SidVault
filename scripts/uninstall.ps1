#Requires -Version 5.1
<#
.SYNOPSIS
    Désinstalle SidVault pour l'utilisateur courant. Ne supprime jamais le
    coffre.

.DESCRIPTION
    Arrête l'agent, supprime le raccourci de démarrage, retire la déclaration du
    relais de native messaging auprès de Chrome et d'Edge, retire le préfixe du
    PATH de l'utilisateur et efface le répertoire d'installation.

    Le coffre, son fichier-clé et ses sauvegardes vivent ailleurs, dans
    %LOCALAPPDATA%\SidVault\, et ce script **refuse** de les toucher : les
    supprimer détruirait irrémédiablement les mots de passe de
    l'utilisateur. Leur chemin est affiché à la fin pour qu'il en décide
    lui-même, délibérément (docs\design.md §7.5).

.PARAMETER Prefix
    Répertoire d'installation à supprimer. Défaut : %ProgramFiles%\SidVault —
    le même que install.ps1 depuis que cette installation exige des droits
    administrateur (voir install.ps1). Une installation antérieure sous
    %LOCALAPPDATA%\Programs\SidVault se désinstalle sans droits élevés en
    passant ce chemin explicitement.

.EXAMPLE
    .\scripts\uninstall.ps1 -WhatIf

.EXAMPLE
    .\scripts\uninstall.ps1

.NOTES
    Toute étape qui modifie la machine passe par ShouldProcess : « -WhatIf »
    montre la désinstallation complète sans rien changer.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Prefix = (Join-Path -Path $env:ProgramFiles -ChildPath 'SidVault')
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$NomRaccourci = 'SidVault Agent.lnk'
$NomProcessusAgent = 'sidvault-agent'

# Voir install.ps1 : le même nom d'hôte et les mêmes racines de registre, en
# portée utilisateur seulement. Ce script ne touche jamais à HKEY_LOCAL_MACHINE,
# n'y ayant rien écrit.
$NomHoteNatif = 'ch.sidvault.proxy'
$RacinesHoteNatif = @(
    @{ Navigateur = 'Chrome'; Cle = 'HKCU:\Software\Google\Chrome\NativeMessagingHosts' },
    @{ Navigateur = 'Edge'; Cle = 'HKCU:\Software\Microsoft\Edge\NativeMessagingHosts' }
)

# Les fonctions utilitaires sont volontairement dupliquées depuis
# install.ps1 : chacun des deux scripts doit fonctionner seul, copié à côté
# d'une installation, sans dépendre de la présence de l'autre ni du dépôt.

function Write-Titre {
    param([Parameter(Mandatory = $true)][string]$Texte)
    Write-Host ''
    Write-Host $Texte -ForegroundColor Cyan
}

function Write-Etape {
    param([Parameter(Mandatory = $true)][string]$Texte)
    Write-Host "  $Texte"
}

function Write-Avertissement {
    param([Parameter(Mandatory = $true)][string]$Texte)
    Write-Host "  ! $Texte" -ForegroundColor Yellow
}

# Voir install.ps1 : même normalisation, pour que le retrait du PATH
# reconnaisse l'entrée quelles que soient sa casse, sa barre finale, ses
# variables d'environnement ou sa forme courte 8.3.
function Get-CheminComparable {
    param([string]$Chemin)
    if ([string]::IsNullOrWhiteSpace($Chemin)) { return '' }
    $net = [Environment]::ExpandEnvironmentVariables($Chemin.Trim().Trim('"'))
    try {
        $net = (Get-Item -LiteralPath $net -ErrorAction Stop).FullName
    }
    catch {
        # Chemin absent — la comparaison textuelle est la seule possible.
    }
    return $net.TrimEnd('\').ToLowerInvariant()
}

# Voir install.ps1 : lecture brute, sans développer les variables, pour ne
# pas figer en dur les entrées des autres outils en réécrivant la valeur.
function Get-PathUtilisateur {
    $cle = Get-Item -LiteralPath 'HKCU:\Environment'
    $valeur = $cle.GetValue(
        'Path',
        '',
        [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($null -eq $valeur) { return '' }
    return [string]$valeur
}

# Voir install.ps1 : test symétrique, pour attraper aussi bien un préfixe
# placé *dans* le dossier du coffre qu'un préfixe qui le *contient*.
function Test-CheminEnConflit {
    param(
        [Parameter(Mandatory = $true)][string]$Premier,
        [Parameter(Mandatory = $true)][string]$Second
    )
    $a = Get-CheminComparable -Chemin $Premier
    $b = Get-CheminComparable -Chemin $Second
    if ($a -eq $b) { return $true }
    if ($a.StartsWith($b + '\')) { return $true }
    if ($b.StartsWith($a + '\')) { return $true }
    return $false
}

# --------------------------------------------------------------------------
# Contexte
# --------------------------------------------------------------------------
$Prefix = [System.IO.Path]::GetFullPath(
    [System.IO.Path]::Combine((Get-Location).ProviderPath, $Prefix))

# Élévation exigée seulement si nécessaire : un préfixe sous %ProgramFiles%
# (le défaut depuis install.ps1) ne se supprime pas sans droits
# administrateur, mais une installation antérieure sous %LOCALAPPDATA% n'en a
# jamais eu besoin — l'exiger sans condition punirait ce cas pour rien.
$ProgramFilesComparable = [System.IO.Path]::GetFullPath($env:ProgramFiles).TrimEnd('\').ToLowerInvariant()
$PrefixComparable = $Prefix.TrimEnd('\').ToLowerInvariant()
$SousProgramFiles = $PrefixComparable -eq $ProgramFilesComparable -or
    $PrefixComparable.StartsWith($ProgramFilesComparable + '\')
if ($SousProgramFiles) {
    $identite = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identite)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host ''
        Write-Host "  ARRÊT : « $Prefix » est sous %ProgramFiles% et exige des droits administrateur." -ForegroundColor Red
        Write-Host '  Relancez ce script depuis un PowerShell « Exécuter en tant qu''administrateur ».' -ForegroundColor Red
        Write-Host ''
        exit 1
    }
}

$DossierCoffre = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'SidVault'
$dossierDemarrage = [Environment]::GetFolderPath('Startup')
$cheminRaccourci = Join-Path -Path $dossierDemarrage -ChildPath $NomRaccourci

Write-Titre 'Désinstallation de SidVault'
Write-Etape "Préfixe : $Prefix"
Write-Etape "Coffre  : $DossierCoffre (conservé — voir la fin de ce script)"

# --------------------------------------------------------------------------
# Garde-fou : le coffre n'est pas un candidat à la suppression.
#
# Un préfixe qui désignerait le dossier du coffre, ou un dossier qui le
# contient, transformerait cette désinstallation en perte définitive de tous
# les mots de passe. On s'arrête avant d'avoir rien fait, plutôt que de
# demander confirmation : il n'existe aucune réponse « oui » raisonnable.
# --------------------------------------------------------------------------
if (Test-CheminEnConflit -Premier $Prefix -Second $DossierCoffre) {
    Write-Host ''
    Write-Host "  REFUS : « $Prefix » est le dossier du coffre, le contient, ou s'y trouve." -ForegroundColor Red
    Write-Host "  Ce dossier renferme vault.svault, son fichier-clé et ses sauvegardes." -ForegroundColor Red
    Write-Host '  Aucune désinstallation ne les supprime. Rien n''a été modifié.' -ForegroundColor Red
    Write-Host ''
    Write-Etape "Chemin du coffre : $DossierCoffre"
    exit 1
}

# --------------------------------------------------------------------------
# 1. Arrêt de l'agent
#
# En premier : le raccourci et l'exécutable ne peuvent pas être retirés
# proprement tant que l'image tourne, et un agent survivant garderait la clé
# de coffre en mémoire après la désinstallation.
# --------------------------------------------------------------------------
Write-Titre '1. Arrêt de l''agent'
$processus = @(Get-Process -Name $NomProcessusAgent -ErrorAction SilentlyContinue)
if ($processus.Count -eq 0) {
    Write-Etape 'Aucun agent en cours d''exécution.'
}
else {
    $comparable = Get-CheminComparable -Chemin $Prefix
    $ailleurs = 0
    foreach ($p in $processus) {
        $chemin = $null
        try { $chemin = $p.Path } catch { $chemin = $null }
        $dossier = ''
        if ($null -ne $chemin) {
            $dossier = Get-CheminComparable -Chemin (Split-Path -Path $chemin -Parent)
        }
        if ($dossier -ne $comparable) { $ailleurs++; continue }
        if ($PSCmdlet.ShouldProcess("sidvault-agent (PID $($p.Id))", 'Arrêter le processus')) {
            Stop-Process -Id $p.Id -Force
            Write-Etape "Agent arrêté (PID $($p.Id))."
        }
    }
    if ($ailleurs -gt 0) {
        Write-Avertissement "$ailleurs agent(s) tournent hors de ce préfixe : laissés en place."
    }
}

# --------------------------------------------------------------------------
# 2. Raccourci de démarrage
# --------------------------------------------------------------------------
Write-Titre '2. Démarrage à l''ouverture de session'
if (Test-Path -LiteralPath $cheminRaccourci -PathType Leaf) {
    if ($PSCmdlet.ShouldProcess($cheminRaccourci, 'Supprimer le raccourci de démarrage')) {
        Remove-Item -LiteralPath $cheminRaccourci -Force
        Write-Etape "Raccourci supprimé : $cheminRaccourci"
    }
}
else {
    Write-Etape "Aucun raccourci à supprimer ($cheminRaccourci)."
}

# --------------------------------------------------------------------------
# 3. Déclaration du relais auprès des navigateurs
#
# Seule la clé « ch.sidvault.proxy » est supprimée, jamais son parent
# « NativeMessagingHosts » : d'autres applications y déclarent leurs propres
# hôtes, et emporter le parent les casserait toutes.
#
# Le fichier manifeste, lui, vit dans le préfixe et disparaît avec lui à l'étape
# suivante : il n'a pas de traitement particulier ici.
# --------------------------------------------------------------------------
Write-Titre '3. Relais navigateur (native messaging)'
foreach ($racine in $RacinesHoteNatif) {
    $cle = Join-Path -Path $racine.Cle -ChildPath $NomHoteNatif
    if (Test-Path -LiteralPath $cle) {
        if ($PSCmdlet.ShouldProcess($cle, "Supprimer la déclaration $($racine.Navigateur)")) {
            Remove-Item -LiteralPath $cle -Force
            Write-Etape "Clé supprimée : $cle"
        }
    }
    else {
        Write-Etape "Aucune clé à supprimer ($cle)."
    }
}

# --------------------------------------------------------------------------
# 4. PATH utilisateur
# --------------------------------------------------------------------------
Write-Titre '4. PATH de l''utilisateur'
$pathUtilisateur = Get-PathUtilisateur
$cible = Get-CheminComparable -Chemin $Prefix
$conservees = New-Object System.Collections.ArrayList
$retirees = 0
foreach ($entree in $pathUtilisateur.Split(';')) {
    if ([string]::IsNullOrWhiteSpace($entree)) { continue }
    if ((Get-CheminComparable -Chemin $entree) -eq $cible) { $retirees++; continue }
    [void]$conservees.Add($entree)
}
if ($retirees -eq 0) {
    Write-Etape 'Le préfixe n''est pas dans le PATH utilisateur : rien à faire.'
}
else {
    if ($PSCmdlet.ShouldProcess('PATH de l''utilisateur (HKCU:\Environment)', "Retirer $Prefix")) {
        # REG_EXPAND_SZ, comme la valeur d'origine : voir Get-PathUtilisateur.
        Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'Path' `
            -Value ($conservees -join ';') -Type ExpandString
        Write-Etape "Retiré du PATH utilisateur : $Prefix ($retirees entrée(s))."
    }
}

# --------------------------------------------------------------------------
# 5. Répertoire d'installation
# --------------------------------------------------------------------------
Write-Titre '5. Répertoire d''installation'
if (-not (Test-Path -LiteralPath $Prefix -PathType Container)) {
    Write-Etape "Déjà absent : $Prefix"
}
else {
    # Une suppression récursive mérite une preuve qu'il s'agit bien d'une
    # installation de SidVault et non d'un répertoire désigné par erreur.
    $temoin = Join-Path -Path $Prefix -ChildPath 'sidvault.exe'
    $temoinAgent = Join-Path -Path $Prefix -ChildPath 'sidvault-agent.exe'
    $estInstallation = (Test-Path -LiteralPath $temoin -PathType Leaf) -or
                       (Test-Path -LiteralPath $temoinAgent -PathType Leaf)
    if (-not $estInstallation) {
        Write-Avertissement "« $Prefix » ne contient ni sidvault.exe ni sidvault-agent.exe : non supprimé."
        Write-Avertissement 'Vérifiez le chemin, ou supprimez ce répertoire vous-même.'
    }
    elseif ($PSCmdlet.ShouldProcess($Prefix, 'Supprimer le répertoire d''installation')) {
        try {
            Remove-Item -LiteralPath $Prefix -Recurse -Force
            Write-Etape "Répertoire supprimé : $Prefix"
        }
        catch [System.UnauthorizedAccessException] {
            # Un processus tient encore un fichier du répertoire : le dire, et
            # ne pas laisser une trace d'appel PowerShell à décoder.
            Write-Avertissement "Répertoire non supprimé : un processus utilise encore un de ses fichiers."
            Write-Avertissement 'Fermez sidvault-agent (Get-Process sidvault-agent) puis relancez ce script.'
        }
    }
}

# --------------------------------------------------------------------------
# 6. Le coffre reste
# --------------------------------------------------------------------------
Write-Titre '6. Vos données'
Write-Host '  Le coffre n''est pas supprimé, et aucune option de ce script ne le supprime.' -ForegroundColor Green
Write-Etape "Dossier : $DossierCoffre"
if (Test-Path -LiteralPath $DossierCoffre -PathType Container) {
    foreach ($nom in @('vault.svault', 'vault.keyfile')) {
        $f = Join-Path -Path $DossierCoffre -ChildPath $nom
        if (Test-Path -LiteralPath $f -PathType Leaf) { Write-Etape "  - $nom" }
    }
    $backups = Join-Path -Path $DossierCoffre -ChildPath 'backups'
    if (Test-Path -LiteralPath $backups -PathType Container) {
        $n = @(Get-ChildItem -LiteralPath $backups -Filter '*.svault' -File -ErrorAction SilentlyContinue).Count
        Write-Etape "  - backups\ ($n sauvegarde(s))"
    }
}
else {
    Write-Etape '  (ce dossier n''existe pas sur cette machine)'
}
Write-Host ''
Write-Host '  Pour réinstaller plus tard, le coffre sera retrouvé tel quel.'
Write-Host '  Pour le supprimer définitivement, faites-le vous-même, en connaissance de cause :'
Write-Host "      Remove-Item -Recurse `"$DossierCoffre`""
Write-Host '  Sans le fichier-clé ET le mot de passe maître, un coffre est irrécupérable.'

if ($WhatIfPreference) {
    Write-Host ''
    Write-Avertissement 'Exécution en -WhatIf : rien n''a été modifié.'
}
