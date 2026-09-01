/*
 * Le logo SidVault, encodé en clair dans ce fichier.
 *
 * Script classique chargé avant `contenu.js` dans le même monde isolé — même
 * organisation que `modele-champs.js` et `generateur-mdp.js`, pour la même
 * raison : un script de contenu ne peut pas être un module ES. Fichier séparé
 * plutôt que constante au milieu de `contenu.js` : c'est de la donnée opaque,
 * et six kilooctets de base64 au milieu du script rendraient sa lecture
 * pénible pour toujours.
 *
 * # Pourquoi une `data:` URI, et pas la ressource de l'extension
 *
 * Servir `icones/sidvault-48.png` depuis `chrome-extension://…` exigerait de
 * la déclarer dans `web_accessible_resources`, ce que le manifeste ne fait
 * pour **aucune** ressource aujourd'hui. Ce n'est pas un oubli : une
 * ressource accessible aux pages est une ressource que n'importe quelle page
 * peut sonder pour savoir que SidVault est installé — une empreinte offerte à
 * qui la demande, sur toutes les pages https, pour un gain purement
 * cosmétique. `use_dynamic_url` atténuerait la sonde par URL fixe sans
 * supprimer la surface. Encodé ici, le logo ne coûte aucune permission et
 * n'ajoute rien à ce que la page peut observer.
 *
 * # Ce que ça ne garantit pas
 *
 * Une page dont la politique de sécurité de contenu restreint `img-src` sans
 * autoriser `data:` peut refuser de charger cette image. `contenu.js` ne s'y
 * fie donc pas : il écoute l'échec du chargement et retombe sur le cadenas
 * **dessiné** en nœuds SVG, qui n'est pas une ressource chargée et qu'aucune
 * politique ne peut empêcher d'apparaître.
 *
 * La variante 48 px, et pas 16 : l'icône s'affiche entre 20 et 24 px CSS,
 * donc jusqu'à 48 px réels sur un écran à densité double.
 */

globalThis.SidVaultMarque = Object.freeze({
  /** Le logo, prêt à poser dans l'attribut `src` d'une image. */
  PNG_48:
    "data:image/png;base64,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" +
    "N5eKDf8q0lgoFmkpExvRWnyIFGbKKo04THaO9kU5NuTj8UMpXn8l93Hkr+QE8R9/HuXGlRGu52fj1XFefGo3CwNBlsdidDYG" +
    "KBfrKREbkKocSOU2NpWqqJDrEattbNykHC7U9Buz+rGtmlKJ/icirY0SiU7IS7nezeZyPT3bgnz9cIz5fg/PntvJrdc+jv4n" +
    "Tgjic9x4eZTrL+dnI8eNl0ZYnoxzbMTPmckq9CodIqWTcomJolIVWxUGRCobRVuUM4Va/tesXVspKa3UfyTW2CiT6iiuzDti" +
    "xKo30b8jwMnRMK89c4C3bk0K0c47kV8L1/KRzzvx8rBgeafeuj7FN483caQnRH3MQVmZnqJSLcUiDRUqA5UyKxs2yfsLNfzW" +
    "rFy5/v7irdrnJBo7IqVJWNzri9Ws2yhHr1Qy1F3HC5dGherz/huHeO/NWd59Y5r335rhg7dmeP/2NDevTnDx3EGyVX7KSxQ8" +
    "8piczRUayuUGpGobJeX6H61fL4kUjv275NObihWtpSL9D/M5KqwFsZ71JRoeWSempEyF3e4km4mze1ctPQez9BxooLOjhppU" +
    "BL3eyvoiOY9ulFGUF64wINZY810WxaXq82sfLnmwcMDfCw88UPJ3m0oUI6Uiw4/EKgdidV6EWUitdcUKVm+QsGqdmFWP5U3C" +
    "I+skrN4kZUOZilJZPsctSPP7jNTI5q2qS2vWVeoLx/iD8OCDZfds2qxoLSpVX95Srv1xucws/CdSrLIgUpmpVP7sZ3XebIiU" +
    "VsrEBoq3at7dXKIcX7dOWlb4zj8aDzxQ/JU1GyX6fIptLlVPby5RnS0qVV7YvFV1tqhMOVdUqu7eWCwPrl5Xsf7OO+/888Lv" +
    "/4k/8UfgPwCWz/zcg69bUAAAAABJRU5ErkJggg==",
});
