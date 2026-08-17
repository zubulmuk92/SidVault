#Requires -Version 5.1
<#
.SYNOPSIS
    Installe SidVault pour l'utilisateur courant, sans droits administrateur.

.DESCRIPTION
    Copie « sidvault.exe », « sidvault-agent.exe », « sidvault-ui.exe » et la
    licence dans un préfixe d'installation, ajoute ce préfixe au PATH de
    l'utilisateur, et inscrit l'agent au démarrage de session par un raccourci
    dans le dossier Démarrage.

    Rien n'est écrit hors du profil de l'utilisateur : ni le PATH machine, ni
    HKEY_LOCAL_MACHINE, ni « Program Files ». Aucun appel réseau.

    Le coffre lui-même (%LOCALAPPDATA%\SidVault\) n'est jamais touché par ce
    script : l'installation ne crée pas de coffre, ne le déplace pas et ne le
    lit pas. « sidvault init » s'en charge, sur décision de l'utilisateur.

.PARAMETER Prefix
    Répertoire d'installation. Défaut : %LOCALAPPDATA%\Programs\SidVault.
    Un préfixe temporaire permet d'essayer ce script sans rien installer
    d'utilisable ailleurs.

.PARAMETER SkipBuild
    N'appelle pas « cargo build --release » : les exécutables de
    « target\release\ » sont réutilisés tels quels.

.EXAMPLE
    .\scripts\install.ps1

.EXAMPLE
    .\scripts\install.ps1 -Prefix "$env:TEMP\essai-sidvault" -SkipBuild -WhatIf

.NOTES
    Toute étape qui modifie la machine passe par ShouldProcess : « -WhatIf »
    montre l'installation complète sans rien changer.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Prefix = (Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Programs\SidVault'),

    [Parameter()]
    [switch]$SkipBuild
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# --------------------------------------------------------------------------
# Ce que l'on copie, et ce que l'on ne copie surtout pas.
#
# « sidvault-devtest.exe » et « sidvault-testclient.exe » sont des binaires de
# développement et restent dans « target\release\ ».
#
# Pour le second, ce n'est pas une question de propreté mais de sécurité :
# l'agent construit son manifeste de confiance en balayant son propre
# répertoire (crates\sidvault-agent\src\manifest.rs, DevManifest::scan) et le
# nom de fichier « sidvault-testclient.exe » y est associé en dur à la classe
# Terminal — la classe qui a le droit de porter le mot de passe maître. Le
# livrer dans le préfixe d'installation élargirait donc la racine de confiance
# de l'agent à un binaire de test, sans aucun bénéfice pour l'utilisateur.
# --------------------------------------------------------------------------
#
# « sidvault-ui.exe » doit en revanche être installé, et précisément **à côté**
# de l'agent : ce même manifeste n'accorde la classe Renderer qu'aux binaires
# situés sous la racine de confiance de l'agent, c'est-à-dire son propre
# répertoire. Une fenêtre laissée dans `target\release` serait refusée par
# l'agent installé.
$BinairesInstalles = @('sidvault.exe', 'sidvault-agent.exe', 'sidvault-ui.exe')

$NomRaccourci = 'SidVault Agent.lnk'

# Nom du processus agent (sans extension), tel que Get-Process l'attend.
$NomProcessusAgent = 'sidvault-agent'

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

# Arrête l'installation sur un message lisible. Préféré à « throw » pour les
# refus prévisibles : la trace d'appel PowerShell n'apprend rien à
# l'utilisateur et noie la seule ligne qui lui dit quoi faire.
function Stop-Installation {
    param([Parameter(Mandatory = $true)][string]$Raison)
    Write-Host ''
    Write-Host "  ARRÊT : $Raison" -ForegroundColor Red
    Write-Host ''
    exit 1
}

# Forme comparable d'un chemin : sans espaces ni guillemets superflus, sans
# barre oblique inverse finale, sans distinction de casse. Windows traite
# « C:\Foo », « C:\foo\ » et « "C:\Foo" » comme le même répertoire dans le
# PATH ; sans cette normalisation, l'installation deviendrait non idempotente
# à la première divergence de casse.
#
# Deux réécritures de plus sont nécessaires, chacune pour un cas rencontré :
#
# - développer les variables d'environnement, car une entrée de PATH écrite
#   « %LOCALAPPDATA%\Programs\SidVault » désigne bien le préfixe par défaut et
#   ne doit pas être dupliquée ;
# - déplier les noms courts 8.3, car Process.Path rend parfois
#   « C:\Users\PORTAB~1\... ». Sans ce dépliage, un agent lancé depuis le
#   préfixe passe pour un agent étranger, n'est pas arrêté, et la copie de son
#   exécutable échoue en accès refusé. Le fournisseur de système de fichiers
#   de PowerShell fait ce dépliage pour un chemin qui existe.
function Get-CheminComparable {
    param([string]$Chemin)
    if ([string]::IsNullOrWhiteSpace($Chemin)) { return '' }
    $net = [Environment]::ExpandEnvironmentVariables($Chemin.Trim().Trim('"'))
    try {
        $net = (Get-Item -LiteralPath $net -ErrorAction Stop).FullName
    }
    catch {
        # Chemin absent — préfixe pas encore créé, entrée de PATH périmée :
        # la comparaison textuelle est alors la seule possible.
    }
    return $net.TrimEnd('\').ToLowerInvariant()
}

# Lit le PATH utilisateur **sans développer** les variables qu'il contient.
#
# [Environment]::GetEnvironmentVariable(...,'User') rendrait « %USERPROFILE% »
# déjà développé, et le réécrire figerait en dur des entrées qui étaient
# volontairement relatives — au passage, [Environment]::SetEnvironmentVariable
# convertit aussi la valeur en REG_SZ, ce qui casse définitivement les entrées
# à variables des autres outils. On passe donc par le registre, en demandant
# explicitement la valeur brute, et on la réécrit en REG_EXPAND_SZ.
function Get-PathUtilisateur {
    $cle = Get-Item -LiteralPath 'HKCU:\Environment'
    $valeur = $cle.GetValue(
        'Path',
        '',
        [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($null -eq $valeur) { return '' }
    return [string]$valeur
}

# Deux chemins sont en conflit s'ils désignent le même répertoire ou si l'un
# contient l'autre. Le test est symétrique à dessein : un préfixe placé *dans*
# le dossier du coffre et un préfixe qui le *contient* sont tous deux
# inacceptables, le second parce que la désinstallation emporterait alors le
# coffre avec le reste.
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

function Test-PrefixeDansPath {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Prefixe
    )
    $cible = Get-CheminComparable -Chemin $Prefixe
    foreach ($entree in $Path.Split(';')) {
        if ((Get-CheminComparable -Chemin $entree) -eq $cible) { return $true }
    }
    return $false
}

# Écrit un raccourci .lnk vers l'agent. Isolé dans une fonction pour que ce
# chemin de code — le seul du script à passer par COM — soit exerçable sur un
# fichier temporaire, sans écrire dans le dossier Démarrage de personne.
# La décision de l'appeler, elle, reste soumise à ShouldProcess côté appelant.
function New-RaccourciAgent {
    param(
        [Parameter(Mandatory = $true)][string]$Chemin,
        [Parameter(Mandatory = $true)][string]$Cible,
        [Parameter(Mandatory = $true)][string]$Repertoire
    )
    $shell = New-Object -ComObject WScript.Shell
    try {
        $raccourci = $shell.CreateShortcut($Chemin)
        $raccourci.TargetPath = $Cible
        $raccourci.WorkingDirectory = $Repertoire
        $raccourci.Description = 'Agent résident SidVault — démarre verrouillé'
        # 1 = fenêtre normale, et c'est délibéré.
        #
        # Ce raccourci portait « 7 » (réduite), pour éviter une fenêtre console
        # en pleine figure à chaque ouverture de session. L'agent ferme
        # désormais lui-même la console que Windows lui crée quand il est
        # lancé autrement que depuis un terminal : il n'y a plus de fenêtre à
        # réduire.
        #
        # Surtout, « 7 » était devenu nuisible. Windows ignore le `nCmdShow` du
        # premier `ShowWindow` d'un processus et applique l'état d'affichage
        # que son lanceur a fourni — celui de ce raccourci. La première fenêtre
        # que l'agent crée étant sa fenêtre de déverrouillage native, elle
        # apparaissait réduite : on cliquait « Déverrouiller… » dans
        # l'interface et rien ne semblait se produire. L'agent se protège
        # maintenant aussi de ce cas, mais rien ne justifie de le provoquer.
        $raccourci.WindowStyle = 1
        $raccourci.Save()
    }
    finally {
        # Le nettoyage ne doit jamais lever à son tour : une exception jetée
        # depuis un finally masquerait l'erreur d'origine, la seule qui
        # renseigne l'utilisateur.
        if ($null -ne $shell -and
            [System.Runtime.InteropServices.Marshal]::IsComObject($shell)) {
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        }
    }
}

# Arrête l'agent lancé depuis ce préfixe. Nécessaire avant la copie : Windows
# verrouille l'image d'un exécutable en cours d'exécution, une mise à jour
# échouerait sinon avec un accès refusé.
#
# On ne s'en prend qu'aux processus dont l'image est bien dans ce préfixe : un
# agent lancé depuis « target\release\ » pendant le développement, ou depuis
# une autre installation, ne concerne pas ce script.
function Stop-AgentDuPrefixe {
    param([Parameter(Mandatory = $true)][string]$Prefixe)

    $processus = @(Get-Process -Name $NomProcessusAgent -ErrorAction SilentlyContinue)
    if ($processus.Count -eq 0) { return }

    $comparable = Get-CheminComparable -Chemin $Prefixe
    $ailleurs = 0
    foreach ($p in $processus) {
        $chemin = $null
        try { $chemin = $p.Path } catch { $chemin = $null }
        if ($null -eq $chemin) { $ailleurs++; continue }
        $dossier = Get-CheminComparable -Chemin (Split-Path -Path $chemin -Parent)
        if ($dossier -ne $comparable) { $ailleurs++; continue }
        if ($PSCmdlet.ShouldProcess("sidvault-agent (PID $($p.Id))", 'Arrêter le processus')) {
            Stop-Process -Id $p.Id -Force
            Write-Etape "Agent arrêté (PID $($p.Id)) pour libérer l'exécutable."
        }
    }
    if ($ailleurs -gt 0) {
        Write-Avertissement "$ailleurs agent(s) tournent hors de ce préfixe : laissés en place."
    }
}

# --------------------------------------------------------------------------
# Contexte
# --------------------------------------------------------------------------
$RacineDepot = Split-Path -Path $PSScriptRoot -Parent
$DossierRelease = Join-Path -Path $RacineDepot -ChildPath 'target\release'
$Licence = Join-Path -Path $RacineDepot -ChildPath 'LICENSE'

# Chemin absolu, même si le préfixe n'existe pas encore : Resolve-Path
# échouerait sur un répertoire absent, GetFullPath non.
$Prefix = [System.IO.Path]::GetFullPath(
    [System.IO.Path]::Combine((Get-Location).ProviderPath, $Prefix))

$DossierCoffre = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'SidVault'

Write-Titre 'Installation de SidVault'
Write-Etape "Dépôt      : $RacineDepot"
Write-Etape "Préfixe    : $Prefix"
Write-Etape "Coffre     : $DossierCoffre (jamais modifié par ce script)"

# Un préfixe d'installation mêlé au dossier du coffre ferait de la
# désinstallation une destruction de données : on refuse d'emblée.
if (Test-CheminEnConflit -Premier $Prefix -Second $DossierCoffre) {
    Stop-Installation ("« $Prefix » est le dossier du coffre, le contient, ou s'y trouve. " +
        "Choisissez un répertoire distinct : la désinstallation efface le préfixe, " +
        "jamais le coffre.")
}

# --------------------------------------------------------------------------
# 1. Construction
# --------------------------------------------------------------------------
Write-Titre '1. Construction des binaires'
if ($SkipBuild) {
    Write-Etape 'Ignorée (-SkipBuild) : les binaires existants sont réutilisés.'
}
else {
    if ($PSCmdlet.ShouldProcess($RacineDepot, 'cargo build --release')) {
        Push-Location -LiteralPath $RacineDepot
        try {
            & cargo build --release
            $codeCargo = $LASTEXITCODE
        }
        finally {
            Pop-Location
        }
        if ($codeCargo -ne 0) {
            Stop-Installation "« cargo build --release » a échoué (code $codeCargo). Rien n'a été installé."
        }
        Write-Etape 'cargo build --release : terminé.'
    }
}

# --------------------------------------------------------------------------
# 2. Vérification des sources de la copie
# --------------------------------------------------------------------------
$aCopier = New-Object System.Collections.ArrayList
foreach ($nom in $BinairesInstalles) {
    $source = Join-Path -Path $DossierRelease -ChildPath $nom
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        Stop-Installation ("exécutable introuvable : $source. Relancez sans -SkipBuild, " +
            'ou lancez « cargo build --release » vous-même.')
    }
    [void]$aCopier.Add($source)
}
# La GPL impose que la licence accompagne le programme distribué : elle est
# copiée à côté des exécutables, pas laissée dans le dépôt.
if (-not (Test-Path -LiteralPath $Licence -PathType Leaf)) {
    Stop-Installation ("licence introuvable : $Licence. La GPL exige qu'elle accompagne " +
        'le programme : rien n''est installé sans elle.')
}
[void]$aCopier.Add($Licence)

# --------------------------------------------------------------------------
# 3. Copie dans le préfixe
# --------------------------------------------------------------------------
Write-Titre '2. Copie dans le préfixe'
Stop-AgentDuPrefixe -Prefixe $Prefix

if (-not (Test-Path -LiteralPath $Prefix -PathType Container)) {
    if ($PSCmdlet.ShouldProcess($Prefix, 'Créer le répertoire')) {
        [void](New-Item -ItemType Directory -Path $Prefix -Force)
        Write-Etape "Répertoire créé : $Prefix"
    }
}
else {
    Write-Etape 'Répertoire déjà présent.'
}

foreach ($source in $aCopier) {
    $nom = Split-Path -Path $source -Leaf
    $destination = Join-Path -Path $Prefix -ChildPath $nom
    if ($PSCmdlet.ShouldProcess($destination, "Copier $nom")) {
        try {
            Copy-Item -LiteralPath $source -Destination $destination -Force
        }
        catch [System.UnauthorizedAccessException] {
            # Cas concret : un agent tourne encore depuis un autre répertoire
            # et Windows verrouille l'image de son exécutable.
            Stop-Installation ("copie de $nom refusée — un processus utilise ce fichier. " +
                'Fermez sidvault-agent (Get-Process sidvault-agent) puis relancez.')
        }
        Write-Etape "Copié : $nom"
    }
}
Write-Etape 'Non copiés (binaires de développement) : sidvault-devtest.exe, sidvault-testclient.exe'

# --------------------------------------------------------------------------
# 4. PATH utilisateur
# --------------------------------------------------------------------------
Write-Titre '3. PATH de l''utilisateur'
$pathUtilisateur = Get-PathUtilisateur
$pathModifie = $false
$pathDejaPresent = Test-PrefixeDansPath -Path $pathUtilisateur -Prefixe $Prefix
if ($pathDejaPresent) {
    Write-Etape 'Déjà présent : rien à faire (relancer ce script ne duplique pas l''entrée).'
}
else {
    if ($PSCmdlet.ShouldProcess('PATH de l''utilisateur (HKCU:\Environment)', "Ajouter $Prefix")) {
        if ([string]::IsNullOrWhiteSpace($pathUtilisateur)) {
            $nouveauPath = $Prefix
        }
        else {
            $nouveauPath = $pathUtilisateur.TrimEnd(';') + ';' + $Prefix
        }
        # REG_EXPAND_SZ, comme la valeur d'origine : voir Get-PathUtilisateur.
        Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'Path' `
            -Value $nouveauPath -Type ExpandString
        $pathModifie = $true
        Write-Etape "Ajouté au PATH utilisateur : $Prefix"
        Write-Etape 'Le PATH machine n''est pas touché (il exigerait des droits administrateur).'
    }
}

# --------------------------------------------------------------------------
# 5. Démarrage automatique de l'agent
#
# Mécanisme retenu : un raccourci dans le dossier Démarrage de
# l'utilisateur — ni clé de registre « Run », ni tâche planifiée.
#
# C'est le seul des trois qu'un utilisateur peut voir, vérifier et supprimer
# depuis l'Explorateur, sans éditeur de registre ni planificateur de tâches.
# Pour un gestionnaire de mots de passe, qu'un élément lancé à l'ouverture de
# session reste trouvable par son propriétaire compte plus que l'élégance du
# mécanisme : un démarrage automatique que l'on ne sait pas inspecter est
# exactement ce qu'un logiciel malveillant cherche à imiter.
#
# Comme les deux autres, il n'exige aucun droit administrateur et ne vaut que
# pour l'utilisateur courant.
# --------------------------------------------------------------------------
Write-Titre '4. Démarrage de l''agent à l''ouverture de session'
$dossierDemarrage = [Environment]::GetFolderPath('Startup')
$cheminRaccourci = Join-Path -Path $dossierDemarrage -ChildPath $NomRaccourci
$cibleAgent = Join-Path -Path $Prefix -ChildPath 'sidvault-agent.exe'

if ($PSCmdlet.ShouldProcess($cheminRaccourci, "Créer le raccourci vers $cibleAgent")) {
    New-RaccourciAgent -Chemin $cheminRaccourci -Cible $cibleAgent -Repertoire $Prefix
    Write-Etape "Raccourci écrit : $cheminRaccourci"
    Write-Etape 'Visible dans l''Explorateur via shell:startup — supprimable à la main.'
}

# --------------------------------------------------------------------------
# 6. Récapitulatif
# --------------------------------------------------------------------------
Write-Titre 'Récapitulatif'
Write-Etape "Exécutables et LICENSE   : $Prefix"
Write-Etape "Raccourci de démarrage   : $cheminRaccourci"
if ($pathDejaPresent) {
    $etatPath = 'inchangé, le préfixe y était déjà'
}
elseif ($pathModifie) {
    $etatPath = 'entrée ajoutée'
}
else {
    $etatPath = 'entrée à ajouter'
}
Write-Etape "PATH utilisateur         : $etatPath"
Write-Etape "Coffre                   : $DossierCoffre — intact, non lu, non créé"
Write-Etape 'Aucun appel réseau, aucune écriture hors du profil utilisateur.'

if ($WhatIfPreference) {
    Write-Host ''
    Write-Avertissement 'Exécution en -WhatIf : rien n''a été modifié.'
}
else {
    $dansSession = Test-PrefixeDansPath -Path "$env:Path" -Prefixe $Prefix
    Write-Host ''
    if ($dansSession) {
        Write-Host '  Le PATH de ce terminal contient déjà le préfixe : « sidvault » est utilisable ici.' -ForegroundColor Green
    }
    else {
        Write-Avertissement 'Ouvrez un nouveau terminal pour que le PATH prenne effet ; « sidvault » ne sera pas trouvé dans celui-ci.'
    }
    Write-Host ''
    Write-Host "  L'agent démarrera à la prochaine ouverture de session. Pour le lancer tout de suite :"
    Write-Host "      Start-Process -FilePath `"$cibleAgent`""
    Write-Host '  Il démarre toujours verrouillé : le mot de passe maître est redemandé.'
    Write-Host ''
    Write-Host '  Premier usage : sidvault init — puis copiez le fichier-clé hors de cette machine.'
}
