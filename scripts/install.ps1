#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installe SidVault pour l'utilisateur courant. Exige des droits
    administrateur — voir pourquoi ci-dessous.

.DESCRIPTION
    Copie « sidvault.exe », « sidvault-agent.exe », « sidvault-ui.exe »,
    « sidvault-proxy.exe » et la licence dans un préfixe d'installation, ajoute
    ce préfixe au PATH de l'utilisateur, inscrit l'agent au démarrage de session
    par un raccourci dans le dossier Démarrage, et déclare le relais de native
    messaging auprès de Chrome et d'Edge.

    **Pourquoi des droits administrateur, alors que ce n'était pas le cas
    avant.** L'agent n'accorde sa confiance qu'aux binaires situés sous sa
    propre racine (`crates/sidvault-agent/src/manifest.rs`) : le nom du client
    ne compte pas, seule son empreinte SHA-256 une fois localisé sous cette
    racine. Tant que le préfixe d'installation restait inscriptible par
    l'utilisateur (`%LOCALAPPDATA%`), n'importe quel programme tournant sous ce
    même compte pouvait y déposer un faux client ou lancer le vrai relais pour
    se faire passer pour l'extension — un test d'intrusion mené sur ce projet a
    prouvé ce second vecteur avec un mot de passe réellement exfiltré. Installer
    sous `%ProgramFiles%`, inscriptible aux seuls administrateurs, restaure la
    garantie que la vérification par empreinte est censée offrir. C'est
    l'arbitrage que `docs/design.md` §5.2 laissait délibérément ouvert ; il est
    tranché ici, dans ce sens, après ce test.

    Le PATH modifié reste celui de l'**utilisateur** (`HKCU:\Environment`), pas
    celui de la machine : les droits administrateur ne servent qu'à écrire sous
    `%ProgramFiles%`, rien de plus n'est élevé.

    Le coffre lui-même (%LOCALAPPDATA%\SidVault\) n'est jamais touché par ce
    script : l'installation ne crée pas de coffre, ne le déplace pas et ne le
    lit pas. « sidvault init » s'en charge, sur décision de l'utilisateur.

.PARAMETER Prefix
    Répertoire d'installation. Défaut : %ProgramFiles%\SidVault — inscriptible
    aux seuls administrateurs, ce qui est la propriété de sécurité que ce
    script existe pour garantir. Le changer pour un répertoire inscriptible
    par l'utilisateur (comme l'ancien défaut, %LOCALAPPDATA%\Programs\SidVault)
    annule cette garantie ; ce script ne l'interdit pas techniquement — il
    faut bien pouvoir l'essayer dans un préfixe temporaire — mais c'est un
    choix à faire en connaissance de cause, pas un raccourci sans
    conséquence.

.PARAMETER SkipBuild
    N'appelle pas « cargo build --release » : les exécutables de
    « target\release\ » sont réutilisés tels quels.

.PARAMETER ExtensionId
    Identifiant que VOTRE navigateur a attribué à l'extension SidVault, lu dans
    chrome://extensions ou edge://extensions après l'avoir chargée non
    empaquetée. Acceptés : l'identifiant nu (32 lettres) ou l'origine complète
    « chrome-extension://<identifiant>/ ». Plusieurs valeurs sont acceptées, par
    exemple une par navigateur.

    Il n'y a rien à coder en dur : cet identifiant dépend du chemin
    d'installation et change si l'extension est supprimée puis rechargée
    (docs\extension.md §2).

    Les origines déjà autorisées par une installation précédente sont
    **conservées**, et celles passées ici s'y ajoutent : réinstaller des
    binaires corrigés ne casse donc pas une extension qui fonctionnait.
    Une première installation sans cet argument écrit une liste VIDE, ce que le
    script dit — c'est la direction sûre, une liste vide refusant tout là où une
    liste permissive laisserait passer n'importe quelle extension.

.PARAMETER RemplacerExtensions
    Repart d'une liste d'autorisation vide au lieu de conserver les origines
    déjà installées. À employer pour révoquer une extension dont l'identifiant a
    changé, ou pour repartir proprement. Vider la liste devient ainsi une
    intention explicite, jamais un effet de bord d'une réinstallation.

.EXAMPLE
    .\scripts\install.ps1

.EXAMPLE
    .\scripts\install.ps1 -ExtensionId abcdefghijklmnopabcdefghijklmnop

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
    [string]$Prefix = (Join-Path -Path $env:ProgramFiles -ChildPath 'SidVault'),

    [Parameter()]
    [switch]$SkipBuild,

    [Parameter()]
    [string[]]$ExtensionId = @(),

    [Parameter()]
    [switch]$RemplacerExtensions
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
#
# « sidvault-proxy.exe » pour la même raison, et plus strictement encore : le
# manifeste ne lui accorde la classe Browser — la seule à qui FillCredential
# soit ouvert — que sous cette même racine. Un relais installé ailleurs se
# ferait fermer la connexion sans réponse, et le remplissage automatique
# échouerait sans que rien ne dise pourquoi.
$BinairesInstalles = @(
    'sidvault.exe',
    'sidvault-agent.exe',
    'sidvault-ui.exe',
    'sidvault-proxy.exe'
)

$NomRaccourci = 'SidVault Agent.lnk'

# Nom d'hôte de native messaging du relais. C'est le nom que l'extension appelle
# (extension\src\commun\protocole.js, HOTE_NATIF), celui du fichier manifeste et
# celui de la clé de registre : les trois doivent coïncider exactement.
$NomHoteNatif = 'ch.sidvault.proxy'

# Où déclarer l'hôte natif. **Portée utilisateur uniquement** : HKCU, jamais
# HKLM. Déclarer un hôte pour toute la machine exigerait des droits
# administrateur et vaudrait pour tous les comptes, alors que le coffre, l'agent
# et son pipe sont scopés par utilisateur.
$RacinesHoteNatif = @(
    @{ Navigateur = 'Chrome'; Cle = 'HKCU:\Software\Google\Chrome\NativeMessagingHosts' },
    @{ Navigateur = 'Edge'; Cle = 'HKCU:\Software\Microsoft\Edge\NativeMessagingHosts' }
)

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
#   « %ProgramFiles%\SidVault » désigne bien le préfixe par défaut et ne doit
#   pas être dupliquée ;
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

# Normalise une valeur de -ExtensionId en origine complète, ou rend $null si la
# valeur n'est pas un identifiant d'extension exploitable.
#
# Fonction pure, isolée pour être vérifiable sans rien écrire. Le refus est net :
# une valeur douteuse n'entre pas dans une liste d'autorisation. En particulier
# « * » n'y entre pas — le relais rejette d'ailleurs la liste entière s'il y
# trouve un joker (crates\sidvault-proxy\src\origine.rs).
function Get-OrigineExtension {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Valeur)

    $net = $Valeur.Trim()
    if ($net.StartsWith('chrome-extension://')) {
        $net = $net.Substring('chrome-extension://'.Length)
    }
    $net = $net.TrimEnd('/')
    # Chrome et Edge attribuent 32 lettres de « a » à « p », toujours en
    # minuscules. Tout le reste est refusé plutôt qu'accommodé.
    if ($net -cmatch '^[a-p]{32}$') {
        return "chrome-extension://$net/"
    }
    return $null
}

# Rend le texte du manifeste d'hôte natif.
#
# Fonction **pure** : elle ne touche à rien, ce qui permet de vérifier sa sortie
# — y compris en la donnant à lire au relais lui-même — sans écrire dans le
# registre ni dans le dossier Démarrage de personne.
#
# Le JSON est construit par ConvertTo-Json, jamais par concaténation : le chemin
# de l'exécutable contient des barres obliques inverses, qui doivent être
# échappées. Le tableau des origines est passé en [string[]] pour qu'une liste
# d'un seul élément reste un tableau après conversion.
function Get-ManifesteHoteNatifJson {
    param(
        [Parameter(Mandatory = $true)][string]$Nom,
        [Parameter(Mandatory = $true)][string]$CheminProxy,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Origines
    )

    $document = [ordered]@{
        name             = $Nom
        description      = 'Relais SidVault entre l''extension navigateur et l''agent local'
        path             = $CheminProxy
        type             = 'stdio'
        allowed_origins  = [string[]]$Origines
    }
    return ($document | ConvertTo-Json -Depth 3)
}

# Écrit un fichier texte en UTF-8 sans BOM — utilisé pour le manifeste
# d'hôte natif et pour le manifeste d'empreintes.
#
# **UTF-8 sans BOM** : un BOM en tête d'un manifeste de native messaging fait
# échouer son analyse par le navigateur ; côté manifeste d'empreintes, c'est
# `toml` (crates/sidvault-agent/src/manifest.rs) qui le lirait comme un
# octet en trop en tête du fichier. `Out-File` comme `Set-Content` ajoutent
# un BOM ou changent d'encodage selon la version de PowerShell — d'où cet
# appel direct à `System.IO.File`.
function New-FichierTexteUtf8SansBom {
    param(
        [Parameter(Mandatory = $true)][string]$Chemin,
        [Parameter(Mandatory = $true)][string]$Contenu
    )
    $sansBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Chemin, $Contenu, $sansBom)
}

# Rend le texte du manifeste d'empreintes installé, à la racine de confiance
# (docs/j2a-spec.md §4.2.1, jalon J5). Lu par
# `crates/sidvault-agent/src/manifest.rs::ClientManifest::load_installed`,
# qui valide chaque entrée contre la même correspondance nom → classe que ce
# script applique ici — un manifeste qui s'en écarterait serait rejeté au
# démarrage de l'agent plutôt que silencieusement toléré.
#
# Fonction **pure** : $Empreintes est déjà calculé par l'appelant (hachage
# SHA-256 des binaires réellement copiés dans le préfixe, pas les sources en
# `target\release`), ce qui permet de vérifier la sortie avant écriture.
function Get-ManifesteEmpreintesToml {
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Empreintes
    )
    # Seuls les trois clients du produit — jamais « sidvault-agent.exe »,
    # qui n'est pas lui-même un client de son propre pipe, et jamais
    # « sidvault-testclient.exe », qui n'existe qu'en mode développement
    # (docs/j2a-spec.md §4.2.1 : « le mode installé n'a pas de "quatrième
    # client" à connaître »).
    $classeParNom = [ordered]@{
        'sidvault.exe'       = 'terminal'
        'sidvault-ui.exe'    = 'renderer'
        'sidvault-proxy.exe' = 'browser'
    }
    $lignes = New-Object System.Collections.Generic.List[string]
    foreach ($nom in $classeParNom.Keys) {
        if (-not $Empreintes.Contains($nom)) {
            throw "empreinte manquante pour $nom : erreur interne du script d'installation"
        }
        [void]$lignes.Add('[[client]]')
        [void]$lignes.Add("filename = `"$nom`"")
        [void]$lignes.Add("fingerprint = `"$($Empreintes[$nom])`"")
        [void]$lignes.Add("class = `"$($classeParNom[$nom])`"")
        [void]$lignes.Add('')
    }
    return ($lignes -join "`n")
}

# Inscrit la clé de registre qui désigne le manifeste au navigateur.
#
# La valeur par défaut de la clé porte le chemin du fichier manifeste : c'est
# ainsi que Chrome et Edge trouvent un hôte natif.
function Set-CleHoteNatif {
    param(
        [Parameter(Mandatory = $true)][string]$Racine,
        [Parameter(Mandatory = $true)][string]$Nom,
        [Parameter(Mandatory = $true)][string]$CheminManifeste
    )
    $cle = Join-Path -Path $Racine -ChildPath $Nom
    if (-not (Test-Path -LiteralPath $cle)) {
        [void](New-Item -Path $cle -Force)
    }
    Set-ItemProperty -LiteralPath $cle -Name '(default)' -Value $CheminManifeste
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
# Migration depuis l'ancien préfixe par défaut (%LOCALAPPDATA%\Programs\SidVault)
#
# Un agent qui y tourne encore concurrence le nouveau pour le même mutex
# d'instance unique et le même nom de pipe (crates\sidvault-agent\src\run.rs) :
# le nouvel agent installé sous %ProgramFiles% refuserait alors de démarrer,
# une instance étant déjà là. Et le binaire laissé sur place reste un vestige
# de la racine de confiance inscriptible par l'utilisateur que cette
# installation existe pour fermer — pas dangereux en lui-même (un agent ne
# fait confiance qu'à ce qui vit sous *sa propre* racine), mais sans raison de
# rester.
# --------------------------------------------------------------------------
$AncienPrefixParDefaut = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Programs\SidVault'
if ((-not (Test-CheminEnConflit -Premier $Prefix -Second $AncienPrefixParDefaut)) -and
    (Test-Path -LiteralPath (Join-Path -Path $AncienPrefixParDefaut -ChildPath 'sidvault-agent.exe') -PathType Leaf)) {
    Write-Avertissement "Une installation antérieure existe sous l'ancien préfixe par défaut :"
    Write-Avertissement "    $AncienPrefixParDefaut"
    Write-Avertissement 'Un agent qui y tourne encore empêcherait le nouveau de démarrer (même mutex).'
    Write-Avertissement 'Désinstallez-la avant de continuer :'
    Write-Avertissement "    .\scripts\uninstall.ps1 -Prefix `"$AncienPrefixParDefaut`""
}

# Les identifiants d'extension sont validés **avant** la première écriture : une
# faute de frappe doit arrêter le script, pas produire une liste d'autorisation
# à moitié juste.
# Les origines deja autorisees sont **reprises**, pas ecrasees.
#
# Ce script construisait cette liste uniquement depuis -ExtensionId. Le relancer
# sans cet argument -- pour reinstaller des binaires corriges, par exemple --
# reecrivait donc une liste VIDE, et le relais refusait ensuite toute extension.
# La panne etait silencieuse et sans rapport apparent avec la commande tapee :
# on reinstallait l'agent, et le remplissage automatique cessait de fonctionner.
#
# Une reinstallation ne doit pas detruire une configuration qui marchait. Les
# origines presentes dans le manifeste d'hote sont donc relues et conservees, et
# -ExtensionId ajoute a cette liste. Pour repartir de zero, il faut le demander
# explicitement avec -RemplacerExtensions : vider est alors une intention, jamais
# un effet de bord.
$OriginesExtension = @()
if (-not $RemplacerExtensions) {
    $manifesteExistant = Join-Path -Path $Prefix -ChildPath "$NomHoteNatif.json"
    if (Test-Path -LiteralPath $manifesteExistant) {
        try {
            $dejaLa = (Get-Content -LiteralPath $manifesteExistant -Raw |
                ConvertFrom-Json).allowed_origins
            foreach ($origine in $dejaLa) {
                $net = Get-OrigineExtension -Valeur $origine
                if ($null -ne $net -and $OriginesExtension -notcontains $net) {
                    $OriginesExtension += $net
                }
            }
        }
        catch {
            # Manifeste illisible ou malforme : on ne devine pas son contenu, et
            # on ne s'arrete pas pour autant -- il va etre reecrit juste apres.
            Write-Avertissement ('Manifeste d''hote existant illisible : ses origines ' +
                'ne peuvent pas etre reprises. Repassez -ExtensionId si besoin.')
        }
    }
    if ($OriginesExtension.Count -gt 0) {
        Write-Etape "Extensions : $($OriginesExtension.Count) origine(s) reprise(s) de l'installation existante"
    }
}
foreach ($valeur in $ExtensionId) {
    $origine = Get-OrigineExtension -Valeur $valeur
    if ($null -eq $origine) {
        Stop-Installation ("« $valeur » n'est pas un identifiant d'extension. Attendu : " +
            '32 lettres de « a » à « p », ou « chrome-extension://<identifiant>/ ». ' +
            'Relevez-le dans chrome://extensions ou edge://extensions.')
    }
    if ($OriginesExtension -notcontains $origine) {
        $OriginesExtension += $origine
    }
}
if ($OriginesExtension.Count -gt 0) {
    Write-Etape "Extensions : $($OriginesExtension.Count) origine(s) autorisée(s)"
}
else {
    Write-Etape 'Extensions : aucune origine autorisée (-ExtensionId non fourni)'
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
# 3b. Manifeste d'empreintes — ce qui fait passer l'agent en mode installé
#
# docs/j2a-spec.md §4.2.1 : dès que ce fichier existe à cette racine et que
# l'agent tourne lui-même depuis cette racine, il prévaut sur le manifeste de
# développement reconstruit par balayage. C'est la pièce que J2a-J4 ne
# pouvaient pas produire faute d'installeur — la voici.
#
# Hachage des binaires **déjà copiés** dans $Prefix, pas des sources en
# target\release : c'est ce qui atterrit réellement dans la racine de
# confiance qui doit être décrit, un copié corrompu ou substitué en cours de
# route serait sinon décrit par un hachage qui ne lui correspond plus.
# --------------------------------------------------------------------------
Write-Titre '3b. Manifeste d''empreintes'
$cheminManifesteEmpreintes = Join-Path -Path $Prefix -ChildPath 'clients.manifest.toml'
if ($PSCmdlet.ShouldProcess($cheminManifesteEmpreintes, 'Écrire le manifeste d''empreintes')) {
    # Le hachage doit rester **dans** ce bloc : sous « -WhatIf », la copie de
    # l'étape précédente ne s'est pas produite (elle est elle-même derrière
    # son propre ShouldProcess), donc les binaires n'existent pas encore sous
    # $Prefix lors d'une exécution à blanc — un « -WhatIf » ne doit jamais
    # échouer sur un fichier qu'il n'a lui-même pas créé.
    $empreintesClients = [ordered]@{}
    foreach ($nom in 'sidvault.exe', 'sidvault-ui.exe', 'sidvault-proxy.exe') {
        $cheminClient = Join-Path -Path $Prefix -ChildPath $nom
        $empreintesClients[$nom] = (Get-FileHash -LiteralPath $cheminClient -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $manifesteEmpreintesToml = Get-ManifesteEmpreintesToml -Empreintes $empreintesClients
    New-FichierTexteUtf8SansBom -Chemin $cheminManifesteEmpreintes -Contenu $manifesteEmpreintesToml
    Write-Etape "Manifeste d'empreintes écrit : $cheminManifesteEmpreintes"
    Write-Etape 'L''agent installé démarrera désormais en mode installé, pas développement.'
}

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
# Cette étape précise n'exigerait pas elle-même de droits administrateur
# — seule la copie des exécutables sous %ProgramFiles% (étape 2) le fait — et
# ne vaut que pour l'utilisateur courant, quelle que soit la portée du reste
# du script.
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
# 6. Hôte de native messaging du relais
#
# Deux écritures, et deux seulement : un fichier manifeste à côté des
# exécutables, et une clé de registre par navigateur qui le désigne. Les deux
# sont de portée utilisateur.
#
# Le manifeste vit dans le préfixe et non dans %APPDATA% pour une raison de
# sécurité, pas de rangement : c'est **la liste d'autorisation** que le relais
# relit à chaque lancement (crates\sidvault-proxy\src\origine.rs), et elle doit
# se trouver là où l'agent exige que vivent ses clients de confiance. La
# désinstallation l'emporte avec le préfixe, sans clause particulière.
# --------------------------------------------------------------------------
Write-Titre '5. Relais navigateur (native messaging)'
$cheminManifesteHote = Join-Path -Path $Prefix -ChildPath "$NomHoteNatif.json"
$cibleProxy = Join-Path -Path $Prefix -ChildPath 'sidvault-proxy.exe'
$manifesteHoteJson = Get-ManifesteHoteNatifJson -Nom $NomHoteNatif `
    -CheminProxy $cibleProxy -Origines $OriginesExtension

if ($PSCmdlet.ShouldProcess($cheminManifesteHote, 'Écrire le manifeste d''hôte natif')) {
    New-FichierTexteUtf8SansBom -Chemin $cheminManifesteHote -Contenu $manifesteHoteJson
    Write-Etape "Manifeste écrit : $cheminManifesteHote"
}
foreach ($racine in $RacinesHoteNatif) {
    $cle = Join-Path -Path $racine.Cle -ChildPath $NomHoteNatif
    if ($PSCmdlet.ShouldProcess($cle, "Déclarer l'hôte natif pour $($racine.Navigateur)")) {
        Set-CleHoteNatif -Racine $racine.Cle -Nom $NomHoteNatif `
            -CheminManifeste $cheminManifesteHote
        Write-Etape "Clé écrite : $cle"
    }
}
Write-Etape 'Portée utilisateur (HKCU), pas HKEY_LOCAL_MACHINE — cette étape-ci n''exige pas elle-même de droits administrateur.'
if ($OriginesExtension.Count -eq 0) {
    Write-Avertissement 'Liste d''autorisation VIDE : le relais refusera toute extension.'
    Write-Avertissement 'Chargez l''extension, relevez son identifiant, puis relancez avec :'
    Write-Avertissement '    .\scripts\install.ps1 -ExtensionId <identifiant>'
}

# --------------------------------------------------------------------------
# 7. Récapitulatif
# --------------------------------------------------------------------------
Write-Titre 'Récapitulatif'
Write-Etape "Exécutables et LICENSE   : $Prefix"
Write-Etape "Raccourci de démarrage   : $cheminRaccourci"
Write-Etape "Manifeste d'hôte natif   : $cheminManifesteHote"
Write-Etape "Clés de registre         : $($RacinesHoteNatif.Count) (HKCU, Chrome et Edge)"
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
    Write-Host ''
    if ($OriginesExtension.Count -eq 0) {
        Write-Host '  Extension navigateur : chargez-la non empaquetée, relevez son identifiant,'
        Write-Host '  puis relancez ce script avec -ExtensionId. Sans cela, rien n''est rempli.'
        Write-Host '  Marche à suivre complète : docs\extension.md'
    }
    else {
        Write-Host '  Extension navigateur : rechargez-la, puis rouvrez le navigateur pour qu''il'
        Write-Host '  relise sa liste d''hôtes natifs. Détails : docs\extension.md'
    }
}
