//! Point d'entrée de la fenêtre SidVault.
//!
//! `windows_subsystem = "windows"` hors débogage : sans cela, lancer cette
//! application depuis l'explorateur ferait apparaître une console noire à côté de
//! la fenêtre. En débogage la console reste, elle porte les messages du moteur de
//! rendu — jamais un secret, ce processus n'écrivant aucun journal
//! (`docs/design.md` §8).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    sidvault_ui::run();
}
