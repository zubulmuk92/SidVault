; Installeur SidVault — script Inno Setup 6.
;
; Ce que ce fichier ne fait pas, et qui est un choix : il ne demande pas
; l'identifiant de l'extension. Celui d'une extension chargée non empaquetée
; est dérivé de son chemin et n'existe donc pas encore au moment d'installer
; (docs/extension.md §2). C'est « sidvault declarer-extension », lancée depuis
; la fenêtre SidVault, qui s'en charge après coup.
;
; Il n'écrit rien non plus dans la ruche de l'utilisateur courant. Un
; installeur élevé y écrirait celle de l'administrateur qui a validé l'invite
; UAC, pas celle de l'utilisateur qui installe — voir
; docs/conception/specs/2026-09-01-installeur-exe-design.md §4.3. D'où
; HKEY_LOCAL_MACHINE pour les clés de native messaging, le PATH machine, et
; le dossier Démarrage commun.

#ifndef Version
  #define Version "0.0.0-dev"
#endif

#define MonNom "SidVault"
#define MonEditeur "SidVault"
#define MonUrl "https://github.com/zubulmuk92/SidVault"
#define NomManifeste "ch.sidvault.proxy.json"
; Le manifeste d'empreintes des clients, lu par l'agent au démarrage :
; crates/sidvault-agent/src/manifest.rs, INSTALLED_MANIFEST_FILENAME.
#define NomManifesteEmpreintes "clients.manifest.toml"
#define CleChrome "Software\Google\Chrome\NativeMessagingHosts\ch.sidvault.proxy"
#define CleEdge "Software\Microsoft\Edge\NativeMessagingHosts\ch.sidvault.proxy"

[Setup]
; Stable pour toujours : c'est lui qui fait reconnaître une version déjà
; installée, donc une mise à jour plutôt qu'une seconde installation.
AppId={{3F7A9C21-6B4E-4D18-9A52-1C8E0D6F4B37}
AppName={#MonNom}
AppVersion={#Version}
AppPublisher={#MonEditeur}
AppPublisherURL={#MonUrl}
AppSupportURL={#MonUrl}/issues
VersionInfoVersion={#Version}

; Pas de page de sélection du répertoire. Laisser choisir un dossier
; inscriptible par le compte de l'utilisateur annulerait la garantie que
; l'agent tire de %ProgramFiles% (docs/design.md §5.2) — et aucun
; avertissement d'installeur n'est lu. « install.ps1 -Prefix » reste
; disponible pour qui veut essayer ailleurs en connaissance de cause.
DefaultDirName={autopf}\{#MonNom}
DisableDirPage=yes
DisableProgramGroupPage=yes
UsePreviousAppDir=yes

; Élévation exigée, pour la même raison.
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=

ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0

; Fait diffuser WM_SETTINGCHANGE : le PATH ajouté vaut sans fermer la session.
ChangesEnvironment=yes

LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=SidVault-{#Version}-installeur
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Files]
Source: "..\target\release\sidvault.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\sidvault-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\sidvault-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\sidvault-proxy.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
; Le dossier de l'extension, pour qu'il n'y ait pas de dépôt à cloner.
;
; `Excludes` n'est pas du rangement. Sans lui, `recursesubdirs` embarque tout
; ce qui traîne dans `extension\` : sur l'exécuteur de CI, un dépôt frais, ce
; ne sont que `tests\` et `package.json`, sans conséquence. Depuis une machine
; de développement où un `npm ci` est passé, c'est `node_modules\` — un arbre
; de dépendances arbitraire — qui partirait dans l'extension que le navigateur
; charge. La liste est celle de ce qui sert à *développer* l'extension et
; jamais à l'exécuter : le navigateur ne lit que `manifest.json`, `src\` et
; `icones\`.
;
; Chaque dossier est exclu sous ses deux formes — le nom nu, qui vaut pour le
; répertoire lui-même, et la forme avec barre oblique inverse, qui vaut pour
; le chemin relatif de son contenu. Redondant si Inno Setup exclut bien un
; répertoire entier par son seul nom ; sans effet dans ce cas, et la garantie
; que `node_modules\` ne passe pas dans le cas contraire. Un motif qui ne
; correspond à rien ne coûte rien, un `node_modules\` embarqué coûterait cher.
Source: "..\extension\*"; DestDir: "{app}\extension"; Excludes: "node_modules,node_modules\*,tests,tests\*,package.json,package-lock.json"; Flags: ignoreversion recursesubdirs createallsubdirs

[Dirs]
Name: "{app}"

[Registry]
; Les deux clés que Chromium lit pour trouver un hôte de messagerie native.
; Opera n'en a pas : constaté en usage, il relit celle de Chrome
; (crates/sidvault-proxy/src/parent.rs, NAVIGATEURS_CONNUS).
Root: HKLM; Subkey: "{#CleChrome}"; ValueType: string; ValueName: ""; ValueData: "{app}\{#NomManifeste}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "{#CleEdge}"; ValueType: string; ValueName: ""; ValueData: "{app}\{#NomManifeste}"; Flags: uninsdeletekey

[Icons]
Name: "{group}\SidVault"; Filename: "{app}\sidvault-ui.exe"
; L'agent démarre pour chaque session, et c'est la bonne sémantique : son tube
; est nommé d'après le SID de l'utilisateur (docs/j2a-spec.md §4.1) et le
; coffre vit dans %LOCALAPPDATA%. Chaque utilisateur obtient donc son agent,
; servant son coffre.
Name: "{commonstartup}\SidVault Agent"; Filename: "{app}\sidvault-agent.exe"

[Run]
; L'agent n'a plus d'entrée ici : il démarre depuis [Code], à la fin du bloc
; ssPostInstall — voir DemarrerLAgent() et le commentaire de CurStepChanged,
; qui établit contre les sources d'Inno Setup pourquoi une entrée [Run] sans
; `postinstall` se serait exécutée trop tôt pour ce qu'elle a besoin de
; trouver déjà en place.
;
; `postinstall` implique `runasoriginaluser` : l'entrée ci-dessous n'a donc
; pas besoin du drapeau séparément. Sans lui — ou sans `postinstall` — elle
; hériterait du jeton élevé de l'installeur, et la fenêtre tournerait en
; administrateur plutôt que sous le compte de l'utilisateur qui installe.
Filename: "{app}\sidvault-ui.exe"; Description: "Ouvrir SidVault"; Flags: postinstall nowait skipifsilent

[Code]
{ ------------------------------------------------------------------ }
{ Manifeste d'hôte natif                                             }
{ ------------------------------------------------------------------ }

{ Écrit avec une liste d'autorisation VIDE, et c'est la direction sûre : une
  liste vide refuse tout, là où une liste permissive laisserait passer
  n'importe quelle extension. Le diagnostic de la fenêtre le dit déjà en
  propres termes, et « sidvault declarer-extension » la remplit. }
procedure EcrireManifeste();
var
  Lignes: TArrayOfString;
  CheminRelais: String;
begin
  { JSON exige des barres obliques inverses doublées dans une chaîne. }
  CheminRelais := ExpandConstant('{app}\sidvault-proxy.exe');
  StringChangeEx(CheminRelais, '\', '\\', True);

  SetArrayLength(Lignes, 7);
  Lignes[0] := '{';
  Lignes[1] := '  "name": "ch.sidvault.proxy",';
  Lignes[2] := '  "description": "Relais SidVault entre l''extension et l''agent",';
  Lignes[3] := '  "path": "' + CheminRelais + '",';
  Lignes[4] := '  "type": "stdio",';
  Lignes[5] := '  "allowed_origins": []';
  Lignes[6] := '}';

  { **Sans BOM**, et c'est la seule forme qui fonctionne. `serde_json` ne
    saute pas une marque d'ordre des octets : les trois lecteurs de ce fichier
    dans le projet — crates/sidvault-proxy/src/origine.rs,
    crates/sidvault-ui/src/diagnostic.rs et
    crates/sidvault-cli/src/commands/extension.rs — analysent son texte tel
    quel et le déclarent invalide. Avec un BOM, le relais refusait donc tout
    appel, le diagnostic ne pouvait jamais confirmer d'origine, et « sidvault
    declarer-extension » répondait « manifeste d'hôte natif inutilisable (ce
    n'est pas du JSON) … Réinstallez SidVault » — la réinstallation
    reproduisant le BOM. `scripts/install.ps1` documente déjà exactement ce
    point (`New-FichierTexteUtf8SansBom`) ; c'est le chemin `.exe` qui l'avait
    perdu. D'où `SaveStringsToUTF8FileWithoutBOM`, qu'Inno Setup offre
    justement parce que `SaveStringsToUTF8File` en écrit un.

    Un test l'interdit désormais côté projet :
    crates/sidvault-ui/tests/accord_installeur.rs. }
  if not SaveStringsToUTF8FileWithoutBOM(ExpandConstant('{app}\{#NomManifeste}'), Lignes, False) then
    RaiseException('Le manifeste d''hôte natif n''a pas pu être écrit.');
end;

{ ------------------------------------------------------------------ }
{ Manifeste d'empreintes des clients                                 }
{ ------------------------------------------------------------------ }

{ **Ce fichier est ce qui sépare une racine de confiance d'un avertissement.**
  `crates/sidvault-agent/src/manifest.rs` (`resolve`) retombe en mode
  développement dès que `clients.manifest.toml` manque à la racine installée.
  En mode développement le manifeste est reconstruit par balayage du
  répertoire **à chaque démarrage** : l'épinglage SHA-256 que la spec §1
  qualifie de non négociable n'y protège plus rien — un `sidvault-proxy.exe`
  remplacé y serait accepté, là où le mode installé le refuserait — et
  `KNOWN_CLIENTS` y accorde en plus la classe `Terminal` à
  `sidvault-testclient.exe`. Sans ce fichier, `sidvault-ui` affiche par
  ailleurs « Cet agent tourne contre un manifeste d'empreintes de
  développement… » sur son écran d'accueil : la première chose qu'un inconnu
  verrait après avoir installé la release officielle.

  **Et il y a un cas plus pressant qu'un message.** Le préfixe par défaut de
  `scripts/install.ps1` et le `DefaultDirName` ci-dessus désignent le **même**
  répertoire. Qui avait installé depuis les sources puis lançait cet
  installeur par-dessus conservait l'**ancien** `clients.manifest.toml`, dont
  les empreintes décrivent les binaires précédents : `resolve` choisissait
  alors le mode installé, aucune empreinte ne correspondait plus, et l'agent
  refusait tous ses clients sans que rien ne désigne la cause. Réécrire ce
  fichier à chaque installation règle les deux cas d'un seul geste.

  **Format** : exactement celui que `ClientManifest::load_installed` valide,
  et rien d'approchant. Une entrée `[[client]]` par client, trois champs —
  `filename`, `fingerprint` (64 caractères hexadécimaux **minuscules**),
  `class` — et les trois clients du produit seuls : jamais
  `sidvault-agent.exe`, qui n'est pas client de son propre tube, et jamais
  `sidvault-testclient.exe`, que le mode installé n'a pas à connaître
  (`docs/j2a-spec.md` §4.2.1). Une entrée portant un nom inconnu, une classe
  qui ne correspond pas au nom, ou une empreinte mal formée fait rejeter le
  manifeste **entier** au démarrage de l'agent.

  **Toute anomalie lève une exception plutôt que d'écrire un fichier
  approximatif.** L'asymétrie est voulue : un manifeste absent est la
  direction *permissive* (retour au mode développement), alors qu'une
  installation qui s'arrête en nommant la cause ne laisse rien de faux
  derrière elle. }

{ Empreinte SHA-256 d'un binaire installé, en minuscules, ou une exception. }
function EmpreinteClientInstalle(const NomFichier: String): String;
var
  Chemin: String;
begin
  Chemin := ExpandConstant('{app}\') + NomFichier;
  if not FileExists(Chemin) then
    RaiseException('Le manifeste d''empreintes ne peut pas être écrit : ' +
      NomFichier + ' est introuvable dans le répertoire d''installation.');

  { Minuscules **imposées**, pas supposées : `load_installed` refuse une
    empreinte portant une seule majuscule, et la casse rendue par
    `GetSHA256OfFile` n'est pas une propriété que ce projet contrôle. }
  Result := Lowercase(GetSHA256OfFile(Chemin));

  { Le format exige 64 caractères. Contrôlé plutôt que supposé pour la même
    raison que ci-dessus — et parce qu'un fichier rejeté au démarrage de
    l'agent est un dépannage bien plus obscur qu'une installation qui échoue
    en nommant le binaire fautif. }
  if Length(Result) <> 64 then
    RaiseException('Le manifeste d''empreintes ne peut pas être écrit : ' +
      'l''empreinte SHA-256 de ' + NomFichier + ' n''a pas la longueur attendue.');
end;

procedure EcrireManifesteEmpreintes();
var
  Noms: TArrayOfString;
  Classes: TArrayOfString;
  Lignes: TArrayOfString;
  I: Integer;
  Base: Integer;
begin
  { La correspondance nom → classe est celle d'`INSTALLED_CLIENTS` dans
    manifest.rs, et celle que `Get-ManifesteEmpreintesToml` applique dans
    `scripts/install.ps1`. Les trois doivent s'accorder ; l'agent rejette le
    manifeste si l'une s'en écarte. }
  SetArrayLength(Noms, 3);
  SetArrayLength(Classes, 3);
  Noms[0] := 'sidvault.exe';       Classes[0] := 'terminal';
  Noms[1] := 'sidvault-ui.exe';    Classes[1] := 'renderer';
  Noms[2] := 'sidvault-proxy.exe'; Classes[2] := 'browser';

  SetArrayLength(Lignes, 15);
  for I := 0 to 2 do
  begin
    Base := I * 5;
    Lignes[Base]     := '[[client]]';
    Lignes[Base + 1] := 'filename = "' + Noms[I] + '"';
    Lignes[Base + 2] := 'fingerprint = "' + EmpreinteClientInstalle(Noms[I]) + '"';
    Lignes[Base + 3] := 'class = "' + Classes[I] + '"';
    Lignes[Base + 4] := '';
  end;

  { Sans BOM ici aussi : le lecteur est `toml` côté Rust, qui verrait un BOM
    comme un octet en trop en tête du fichier — le même piège que pour le
    manifeste d'hôte natif ci-dessus, et le même que `scripts/install.ps1`
    documente pour ces deux fichiers-là. }
  if not SaveStringsToUTF8FileWithoutBOM(
       ExpandConstant('{app}\{#NomManifesteEmpreintes}'), Lignes, False) then
    RaiseException('Le manifeste d''empreintes des clients n''a pas pu être écrit.');
end;

{ ------------------------------------------------------------------ }
{ PATH machine                                                       }
{ ------------------------------------------------------------------ }

const
  CleEnvironnement = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

function PathContient(const Path, Repertoire: String): Boolean;
begin
  Result := Pos(';' + Lowercase(Repertoire) + ';', ';' + Lowercase(Path) + ';') > 0;
end;

procedure AjouterAuPath();
var
  Path: String;
  Repertoire: String;
begin
  Repertoire := ExpandConstant('{app}');

  { **Abandonner, jamais supposer un PATH vide.** La valeur `Path` de cette
    clé existe sur toute installation de Windows : un échec de lecture ne dit
    donc pas « il n'y a pas de PATH », il dit « la lecture a échoué » — clé
    verrouillée par une stratégie, valeur d'un autre type, ruche endommagée.
    Traiter cet échec comme une chaîne vide faisait ensuite écrire
    `Path + Repertoire`, c'est-à-dire **remplacer le PATH machine par une
    entrée unique** : la destruction d'un réglage qui ne nous appartient pas,
    pour le confort d'appeler `sidvault` sans son chemin. Le message plutôt
    que le silence, parce qu'une commande introuvable est sinon inexplicable. }
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, CleEnvironnement, 'Path', Path) then
  begin
    MsgBox('Le PATH de la machine n''a pas pu être lu : il n''a donc pas été modifié, et ' +
           'SidVault est installé sans que « sidvault » soit appelable par son seul nom. ' +
           'Utilisez son chemin complet dans ' + Repertoire + ', ou ajoutez ce dossier au ' +
           'PATH vous-même. Le reste de l''installation est en place.',
           mbError, MB_OK);
    Exit;
  end;

  { Idempotent : réinstaller ne doit pas empiler des doublons. }
  if PathContient(Path, Repertoire) then
    Exit;
  if (Path <> '') and (Copy(Path, Length(Path), 1) <> ';') then
    Path := Path + ';';
  RegWriteExpandStringValue(HKEY_LOCAL_MACHINE, CleEnvironnement, 'Path', Path + Repertoire);
end;

procedure RetirerDuPath();
var
  Path: String;
  Repertoire: String;
  Avant: String;
  PathBorne: String;
begin
  Repertoire := ExpandConstant('{app}');
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, CleEnvironnement, 'Path', Path) then
    Exit;
  Avant := Path;

  { Borner le PATH par un ';' de part et d'autre ramène les trois positions
    possibles de Repertoire (début, milieu, fin de la liste) à un seul
    remplacement ancré des deux côtés — la même idée que PathContient
    ci-dessus. Sans ancrage à droite, une entrée qui commence seulement par
    le même préfixe (« ...\SidVaultExtra ») verrait ce préfixe tranché au
    lieu du dossier de SidVault, fusionnant ce qui restait avec l'entrée
    précédente : une corruption silencieuse d'un PATH qui ne nous
    appartient pas. }
  PathBorne := ';' + Path + ';';
  StringChangeEx(PathBorne, ';' + Repertoire + ';', ';', True);

  { Retirer les deux bornes ajoutées ci-dessus. La première a pu s'effacer
    d'elle-même si Repertoire était l'unique entrée du PATH — d'où la garde
    avant la seconde suppression. }
  Path := PathBorne;
  Delete(Path, 1, 1);
  if Length(Path) > 0 then
    Delete(Path, Length(Path), 1);

  if Path <> Avant then
    RegWriteExpandStringValue(HKEY_LOCAL_MACHINE, CleEnvironnement, 'Path', Path);
end;

{ ------------------------------------------------------------------ }
{ Arrêt de l'agent                                                   }
{ ------------------------------------------------------------------ }

{ L'agent tient son propre exécutable ouvert, et Windows refuse de supprimer
  un fichier image en cours d'exécution : l'arrêter n'est pas une politesse,
  c'est ce qui rend la désinstallation possible. L'agent d'une AUTRE session
  ouverte reste hors de portée — d'où le message plutôt qu'un succès qui n'en
  serait pas un. }
function ArreterLAgent(): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\taskkill.exe'),
    '/IM sidvault-agent.exe /F', '', SW_HIDE, ewWaitUntilTerminated, Code);
  { Code 128 : aucun processus de ce nom. C'est un succès, pas un échec. }
  if Result then
    Result := (Code = 0) or (Code = 128);
end;

{ ------------------------------------------------------------------ }
{ Démarrage de l'agent                                               }
{ ------------------------------------------------------------------ }

{ Démarre l'agent une fois les deux manifestes et le PATH en place — voir le
  commentaire de CurStepChanged ci-dessous, qui explique pourquoi ceci n'est
  plus une entrée [Run].

  `ExecAsOriginalUser`, pas `Exec` : ce code tourne avec le jeton élevé de
  l'installeur, et un `Exec` ordinaire lancerait donc l'agent en
  administrateur — servant le %LOCALAPPDATA% et le tube nommé d'après le SID
  de l'administrateur qui a validé l'invite UAC, pas ceux de l'utilisateur qui
  installe. Ce serait le défaut que la spec §4.3
  (docs/conception/specs/2026-09-01-installeur-exe-design.md) existe pour
  éviter, réintroduit ici même : la fenêtre que l'entrée [Run] ci-dessus ouvre
  tourne bien sous le compte de l'utilisateur, via `postinstall` (qui implique
  `runasoriginaluser`), et ne trouverait donc jamais un agent démarré en
  administrateur.

  `ewNoWait` : l'agent est un processus résident, pas un outil ponctuel que
  l'installeur devrait attendre.

  Contrairement à une entrée [Run], ce code s'exécute aussi bien en
  installation silencieuse — qui a autant besoin de son agent qu'une autre.

  Un échec ici n'est pas fatal, et ne doit pas l'être : le raccourci de
  le dossier de démarrage commun démarre l'agent à l'ouverture de session suivante de toute
  façon. Le signaler suit donc le même principe que l'échec de lecture du
  PATH plus haut — un message plutôt qu'un arrêt de l'installation. }
procedure DemarrerLAgent();
var
  Code: Integer;
begin
  if not ExecAsOriginalUser(ExpandConstant('{app}\sidvault-agent.exe'), '', '',
       SW_SHOWNORMAL, ewNoWait, Code) then
    MsgBox('L''agent SidVault n''a pas pu être démarré immédiatement. Il le sera à la ' +
           'prochaine ouverture de session, via son raccourci de démarrage. Le reste de ' +
           'l''installation est en place.', mbInformation, MB_OK);
end;

{ ------------------------------------------------------------------ }
{ Points d'accroche d'Inno Setup                                     }
{ ------------------------------------------------------------------ }

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    ArreterLAgent();
  { L'ordre réel de TMainForm.Install, vérifié dans les sources d'Inno Setup
    (jrsoftware/issrc — Projects/Src/Setup.MainForm.pas sur la branche `main`,
    Projects/Main.pas sur `is-6_2_2`, le même ordre dans les deux) : les
    fichiers sont copiés, puis ProcessRunEntries exécute les entrées [Run]
    **sans** `postinstall`, puis seulement SetStep(ssPostInstall, True) est
    appelé — et ProcessPostInstallRunEntries, qui exécute les entrées **avec**
    `postinstall`, vient plus tard encore. `ssPostInstall` ne précède donc pas
    les entrées [Run] : il suit celles qui n'ont pas `postinstall`, et ne
    précède que celles qui l'ont. Le commentaire qui occupait cet endroit
    affirmait l'inverse.

    C'est pour ça que l'agent n'a plus d'entrée [Run] : une entrée sans
    `postinstall` se serait exécutée avant ce bloc, donc avant que les deux
    manifestes ci-dessous n'existent. `crates/sidvault-agent/src/run.rs`
    résout le manifeste une seule fois au démarrage et le garde pour toute la
    durée du processus : un agent lancé à ce moment-là serait resté en mode
    développement — ou, sur une mise à jour par-dessus une installation
    existante, avec l'ancien manifeste, dont les empreintes ne correspondent
    plus aux binaires que [Files] vient de remplacer — jusqu'à son prochain
    redémarrage. DemarrerLAgent() s'exécute donc depuis ce bloc, après les
    deux manifestes et le PATH. L'entrée [Run] de la fenêtre, elle, porte
    `postinstall` et s'exécute donc bien après ce bloc, dans
    ProcessPostInstallRunEntries. }
  if CurStep = ssPostInstall then
  begin
    EcrireManifeste();
    EcrireManifesteEmpreintes();
    AjouterAuPath();
    DemarrerLAgent();
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    if not ArreterLAgent() then
      MsgBox('L''agent SidVault n''a pas pu être arrêté. S''il tourne dans une autre session ' +
             'ouverte, fermez-la (ou redémarrez) puis relancez la désinstallation, sinon des ' +
             'fichiers resteront en place.', mbError, MB_OK);
    RetirerDuPath();
    { Les deux fichiers écrits par [Code] : Inno Setup ne les a pas installés
      lui-même et ne les connaît donc pas.

      Le manifeste d'empreintes doit partir, et pas seulement par propreté :
      survivant à la désinstallation, il ferait passer en mode installé un
      agent réinstallé plus tard au même endroit — ou, pire, un agent installé
      depuis les sources — en décrivant des binaires qui n'existent plus.
      L'agent refuserait alors tous ses clients sans que rien ne désigne la
      cause. }
    DeleteFile(ExpandConstant('{app}\{#NomManifeste}'));
    DeleteFile(ExpandConstant('{app}\{#NomManifesteEmpreintes}'));
  end;

  { Le coffre n'est jamais touché : le supprimer détruirait irrémédiablement
    les mots de passe de l'utilisateur (docs/design.md §7.5). Son chemin est
    dit, pour qu'il en décide lui-même.

    La constante n'est délibérément pas développée : `%LOCALAPPDATA%` est
    écrit en toutes lettres, à coller dans l'Explorateur. Un installeur qui
    développe ce chemin est un installeur qui sait où vit le coffre, et le
    test `l_installeur_ne_touche_pas_au_coffre` interdit qu'il le sache. }
  if CurUninstallStep = usPostUninstall then
    MsgBox('SidVault est désinstallé.' + #13#10#13#10 +
           'Votre coffre n''a pas été touché. Il reste dans le dossier ' +
           'SidVault de vos données d''application locales — ' +
           '%LOCALAPPDATA%\SidVault, à coller dans l''Explorateur.' + #13#10#13#10 +
           'Supprimez ce dossier vous-même si, et seulement si, vous voulez ' +
           'détruire définitivement les mots de passe qu''il contient.',
           mbInformation, MB_OK);
end;
