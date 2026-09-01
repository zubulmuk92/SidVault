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
Source: "..\extension\*"; DestDir: "{app}\extension"; Flags: ignoreversion recursesubdirs createallsubdirs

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

  if not SaveStringsToUTF8File(ExpandConstant('{app}\{#NomManifeste}'), Lignes, False) then
    RaiseException('Le manifeste d''hôte natif n''a pas pu être écrit.');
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
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, CleEnvironnement, 'Path', Path) then
    Path := '';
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
{ Points d'accroche d'Inno Setup                                     }
{ ------------------------------------------------------------------ }

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    ArreterLAgent();
  if CurStep = ssPostInstall then
  begin
    EcrireManifeste();
    AjouterAuPath();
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
    DeleteFile(ExpandConstant('{app}\{#NomManifeste}'));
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
