# Builds reproductibles

`docs/design.md` §12 promet des « builds reproductibles, permettant de
vérifier que le binaire publié correspond au code publié ». Ce document est
la procédure — vérifiée, pas seulement promise.

## Ce qui a été vérifié

Trois compilations de `sidvault.exe` depuis le même commit, sur la même
machine :

| Variation | Empreinte SHA-256 |
|---|---|
| `CARGO_TARGET_DIR` A | `dd6a265535ddad2bd41171156aef36988c490c4f555321ea7a80300283bdf15a` |
| `CARGO_TARGET_DIR` B (répertoire de sortie différent) | `dd6a265535ddad2bd41171156aef36988c490c4f555321ea7a80300283bdf15a` |
| Dépôt copié à un chemin absolu totalement différent | `dd6a265535ddad2bd41171156aef36988c490c4f555321ea7a80300283bdf15a` |

Les trois empreintes sont **identiques**. Sans le réglage ci-dessous, elles ne
le sont pas : environ vingt octets diffèrent d'une compilation à l'autre —
l'horodatage du PE et le GUID de débogage (PDB) que le lieur MSVC tire au
hasard à chaque lien, tout le reste du binaire étant déjà déterministe.

## Ce qui rend cela vrai

`.cargo/config.toml`, commis à la racine du dépôt, passe `/Brepro` au lieur :

```toml
[target.x86_64-pc-windows-msvc]
rustflags = ["-C", "link-arg=/Brepro"]
```

`/Brepro` demande au lieur MSVC de dériver l'horodatage et le GUID de PDB du
contenu du binaire plutôt que d'un compteur ou d'un aléa. Rien d'autre n'a
été nécessaire : `rust-toolchain.toml` fixe déjà la version du compilateur
(`1.97`), et `Cargo.lock` est déjà commis — les deux préconditions
habituelles d'un build reproductible que ce projet avait déjà.

## Ce que la promesse ne couvre pas

**L'installeur `.exe` n'est pas reproductible octet pour octet.** Inno Setup
incorpore un horodatage dans sa sortie : deux constructions du même commit,
à quelques secondes d'écart, produisent deux fichiers `SidVault-<version>-installeur.exe`
qui diffèrent de quelques octets. Ce n'est pas un défaut à corriger — c'est
un comportement d'Inno Setup lui-même, hors du contrôle de ce projet.

La promesse porte sur les **binaires**, c'est-à-dire sur ce qui s'exécute
réellement une fois l'installeur passé. `/Brepro` est réglé une seule fois
dans `.cargo/config.toml`, pour toute la cible `x86_64-pc-windows-msvc` : ce
n'est pas un réglage choisi binaire par binaire, il s'applique de la même
façon aux quatre exécutables publiés. Mais la mesure de la section précédente
— trois compilations, même empreinte — n'a été effectuée que sur
`sidvault.exe`. Rien n'indique que les trois autres se comporteraient
différemment puisqu'ils partagent le même lieur et le même réglage, mais
« rien n'indique le contraire » n'est pas « vérifié » : ne lisez pas cette
page comme si `sidvault-agent.exe`, `sidvault-ui.exe` et `sidvault-proxy.exe`
avaient chacun été reconstruits deux fois et comparés.

C'est précisément pour que la vérification reste praticable malgré cette
limite que chaque release publie, à côté de l'installeur, l'archive des
quatre binaires nus et `SHA256SUMS.txt` — voir la procédure ci-dessous.

## Vérifier les binaires d'une release

```powershell
git clone https://github.com/zubulmuk92/SidVault.git
cd SidVault
git checkout <tag-de-la-version-publiée>
cargo build --release
Get-FileHash target\release\sidvault.exe, target\release\sidvault-agent.exe, `
  target\release\sidvault-ui.exe, target\release\sidvault-proxy.exe -Algorithm SHA256
```

Comparez chaque empreinte à la ligne correspondante de `SHA256SUMS.txt`,
téléchargé depuis la même release. `.cargo/config.toml` étant commis dans le
dépôt, `/Brepro` s'applique sans rien configurer à la main.

**Un piège, si vous vérifiez plutôt les fichiers déjà téléchargés que ceux
que vous venez de recompiler.** `SHA256SUMS.txt` nomme les quatre binaires
par leur nom de fichier nu (`sidvault.exe`, `sidvault-agent.exe`, …), mais
ces quatre fichiers ne sont publiés **qu'à l'intérieur** de l'archive
`SidVault-<version>-binaires-x86_64.zip` — ils n'existent pas tels quels dans
votre dossier de téléchargements.

`sha256sum` n'existe pas sous Windows PowerShell — l'environnement que ce
document, comme `docs/installation.md`, suppose partout ailleurs. Voici
l'équivalent en PowerShell : une ligne de `SHA256SUMS.txt` par entrée
(`<empreinte><deux espaces><nom de fichier>`), le fichier nommé haché à son
tour, et un verdict qui distingue explicitement le fichier absent :

```powershell
Get-Content SHA256SUMS.txt | ForEach-Object {
  $empreinte, $fichier = $_ -split '  ', 2
  if (-not (Test-Path $fichier)) {
    "MANQUANT   $fichier"
  } elseif ((Get-FileHash $fichier -Algorithm SHA256).Hash -ieq $empreinte) {
    "OK         $fichier"
  } else {
    "ECHEC      $fichier"
  }
}
```

Lancé directement à côté du `.zip` encore fermé, ce script rend `OK` pour
l'installeur et l'archive elle-même, et **`MANQUANT` pour les quatre
binaires** qu'elle nomme — précisément le cas annoncé ci-dessus, pas une
release cassée. **Extrayez d'abord l'archive à côté de `SHA256SUMS.txt`**,
puis relancez : les six lignes du fichier (installeur, archive, quatre
binaires) rendent alors toutes `OK`.

Si vous disposez de Git Bash ou de WSL, la forme `sha256sum -c
SHA256SUMS.txt` fait la même vérification en une commande — mais ce n'est
pas ce que ce document ni `docs/installation.md` supposent disponible par
défaut, d'où la forme PowerShell ci-dessus en premier.

Cette forme-là fonctionne parce que `SHA256SUMS.txt` est publié en **LF, sans
BOM** : `sha256sum -c` ne retire pas le retour chariot d'une fin de ligne
CRLF et déclarerait chaque fichier absent, sur une release pourtant saine.
C'est le workflow qui s'en charge (`.github/workflows/release.yml`, étape
« Archiver les binaires et calculer les empreintes »), pas vous. La forme
PowerShell, elle, s'accommode des deux — ce n'est donc pas d'elle que venait
la contrainte.

## Ce que ceci ne couvre pas encore

- **`sidvault-ui.exe`** lie Tauri et WebView2 Loader ; leur propre
  déterminisme n'a pas été audité au-delà de l'observation que le lieur MSVC
  reste le même.
- **Compilation croisée depuis une autre plateforme hôte** (compiler sous
  Linux pour Windows, par exemple) n'a pas été testée. La vérification
  ci-dessus suppose une compilation native sous Windows, comme
  `docs/installation.md` la décrit déjà.
