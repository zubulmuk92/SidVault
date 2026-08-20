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

## Vérifier un binaire publié

```powershell
git clone https://github.com/zubulmuk92/SidVault.git
cd SidVault
git checkout <tag-ou-commit-de-la-version-publiée>
cargo build --release
Get-FileHash target\release\sidvault.exe -Algorithm SHA256
```

L'empreinte doit correspondre à celle publiée avec la version. `.cargo/config.toml`
étant commis dans le dépôt, `/Brepro` s'applique sans rien configurer à la
main.

## Ce que ceci ne couvre pas encore

- **Aucune empreinte de référence n'est publiée aujourd'hui.** Ce projet n'a
  pas encore de version taguée ni de mécanisme de publication de binaires
  (`docs/design.md` §14 le liste comme non tranché). Cette procédure devient
  utile le jour où une version est publiée avec son empreinte SHA-256 à côté.
- **`sidvault-agent.exe`, `sidvault-ui.exe` et `sidvault-proxy.exe`** n'ont
  été vérifiés qu'indirectement : ils partagent la même chaîne d'outils et le
  même réglage de lieur que `sidvault.exe`, mais chacun n'a pas été
  individuellement reconstruit deux fois pour cette page. À refaire avant de
  s'appuyer dessus pour une publication.
- **`sidvault-ui.exe`** lie Tauri et WebView2 Loader ; leur propre
  déterminisme n'a pas été audité au-delà de l'observation que le lieur MSVC
  reste le même.
- **Compilation croisée depuis une autre plateforme hôte** (compiler sous
  Linux pour Windows, par exemple) n'a pas été testée. La vérification
  ci-dessus suppose une compilation native sous Windows, comme
  `docs/installation.md` la décrit déjà.
