# Rapport d'analyse statique — UnCrackable Level 1

## Informations générales

| Champ | Valeur |
|---|---|
| **Date d'analyse** | 08/03/2026 |
| **Analyste** | Étudiant — Lab OWASP MAS |
| **APK analysé** | `UnCrackable-Level1.apk` |
| **Version** | 1.0 (versionCode: 1) |
| **Provenance** | OWASP MAS Crackmes — https://mas.owasp.org/crackmes/Android/ |
| **Hash SHA-256** | `1DA8BF57D266109F9A07C01BF7111A1975CE01F190B9D914BCD3AE3DBEF96F21` |
| **Outils utilisés** | JADX GUI v1.5.4, dex2jar v2.4, JD-GUI v1.6.6 |

---

## Résumé exécutif

Cette analyse statique a révélé **6 vulnérabilités potentielles** dans l'application UnCrackable Level 1.  
Les principales préoccupations concernent une **clé AES codée en dur**, une **vérification du secret côté client**, et un **mécanisme anti-tampering contournable**.  
Le niveau de risque global est évalué comme **Élevé**.

Actions prioritaires recommandées :
1. Déplacer la vérification du secret vers un serveur backend
2. Ne jamais stocker de clés cryptographiques dans le code source
3. Remplacer les checks root/debug Java par des solutions natives (NDK / Play Integrity API)

---

## Étapes réalisées

### Task 1 — Préparation du workspace
> 📸 Captures : `creeavecCD.png` · `Hexa.png` · `app.png`

![Création du dossier de travail](creeavecCD.png)
*Création du dossier `C:\APK-Analysis` et navigation dans PowerShell*

![Vérification hexadécimale](Hexa.png)
*Vérification des magic bytes `PK (50 4B)` — confirme que l'APK est une archive ZIP valide*

![Structure APK et Hash SHA-256](app.png)
*Liste des fichiers de l'APK et calcul du hash SHA-256 pour traçabilité*

**Résultats obtenus :**
- Dossier de travail `C:\APK-Analysis` créé
- Magic bytes `50 4B` confirmés → APK valide
- Structure APK identifiée : `AndroidManifest.xml`, `classes.dex`, `META-INF/`, `res/`
- Hash SHA-256 noté : `1DA8BF57D266109F9A07C01BF7111A1975CE01F190B9D914BCD3AE3DBEF96F21`

---

### Task 2 — Obtention de l'APK

APK téléchargé depuis le dépôt officiel OWASP MAS.  
Provenance documentée, taille vérifiée, hash calculé.

---

### Task 3 — Exploration avec JADX GUI
> 📸 Captures : `jdx.png` · `mainActivity.png` · `keyChifred.png` · `manifest.png`

![Ouverture de l'APK dans JADX](jdx.png)
*Ouverture de `UnCrackable-Level1.apk` via JADX GUI — File > Open file*

![Analyse de MainActivity](mainActivity.png)
*Code décompilé de `MainActivity` — détection des checks root/debug et de la méthode `verify()`*

![Classe a.java avec clé AES](keyChifred.png)
*Classe `a.java` — clé AES `8d127684cbc37c17616d806cf50473cc` et message chiffré en Base64 visibles en clair*

![AndroidManifest.xml](manifest.png)
*Analyse du manifeste — `allowBackup=true`, `minSdkVersion=19`, composant exporté implicitement*

---

### Task 4 — Recherche d'informations sensibles
> 📸 Capture : `Cherchre.png`

![Recherche globale dans JADX](Cherchre.png)
*Recherche du terme `log` dans JADX — 21 résultats trouvés dans `MainActivity`*

**Recherches effectuées :**

| Terme recherché | Résultat |
|---|---|
| `http://` / `https://` | Aucune URL externe trouvée |
| `token`, `api_key`, `secret` | Aucun token/clé d'API externe |
| `key` | Clé AES `8d127684...` trouvée dans `a.java` |
| `DEBUG`, `log` | 21 occurrences dans `MainActivity` |
| `password` | Aucun mot de passe en clair |

---

### Task 5 — Conversion DEX → JAR avec dex2jar
> 📸 Capture : `dextools.png`

![Conversion DEX vers JAR](dextools.png)
*Extraction de `classes.dex` et conversion en `app.jar` (5969 bytes) avec dex2jar v2.4*

**Commandes exécutées :**
```powershell
# Extraction du DEX
$zip = [System.IO.Compression.ZipFile]::OpenRead("C:\APK-Analysis\UnCrackable-Level1.apk")
$dex = $zip.Entries | Where-Object { $_.Name -like "classes*.dex" }

# Conversion DEX → JAR
.\d2j-dex2jar.bat "C:\APK-Analysis\classes.dex" -o "C:\APK-Analysis\app.jar"
```

**Résultat :** `app.jar` généré avec succès — `5969 bytes`

---

### Task 6 — Comparaison JADX vs JD-GUI
> 📸 Capture : `jdGui.png`

![JD-GUI avec app.jar](jdGui.png)
*JD-GUI affichant `MainActivity.class` depuis `app.jar` — structure limitée aux classes Java*

**Tableau comparatif :**

| Aspect | JADX GUI | JD-GUI |
|---|---|---|
| **Structure affichée** | AndroidManifest, ressources, res/, code source complet | Uniquement les classes Java (.class) |
| **IDs de ressources** | `R.layout.activity_main` (nom lisible) | `2130903040` (ID brut illisible) |
| **Nommage des paramètres** | `str`, `bundle` (naturel) | `paramString`, `paramBundle` (générique) |
| **Accès au manifeste** | ✅ Oui, directement | ❌ Non disponible |
| **Ressources XML** | ✅ Accessibles | ❌ Non accessibles |

**Conclusion :** JADX est nettement plus adapté pour l'analyse Android car il décode les ressources, résout les IDs et affiche le manifeste. JD-GUI reste utile uniquement pour une analyse Java pure sur des fichiers JAR.

---

### Déchiffrement du secret
> 📸 Capture : `keyAnswer.png`

![Résultat du déchiffrement AES](keyAnswer.png)
*Déchiffrement AES-ECB en PowerShell — secret `I want to believe` récupéré en clair*

**Méthode :** Déchiffrement AES-ECB avec la clé extraite du code source  
**Résultat :** `I want to believe`

---

## Constats détaillés

### Constat #1 — `android:allowBackup="true"`
**Sévérité : 🟡 Moyenne**  
**Description :** L'attribut `allowBackup` est activé dans le manifeste. N'importe qui avec un accès USB peut extraire les données de l'application via `adb backup` sans déverrouillage.  
**Localisation :** `AndroidManifest.xml` → tag `<application>`  
**Impact potentiel :** Vol de données locales (préférences, bases de données, tokens stockés) via sauvegarde ADB.  
**Remédiation :** Définir `android:allowBackup="false"` dans le manifeste.

---

### Constat #2 — `minSdkVersion` trop ancien (API 19)
**Sévérité : 🟡 Faible**  
**Description :** L'application supporte Android 4.4 KitKat (2013), une version avec de nombreuses vulnérabilités connues et non corrigées.  
**Localisation :** `AndroidManifest.xml` → `<uses-sdk android:minSdkVersion="19"/>`  
**Impact potentiel :** Exposition aux vulnérabilités connues des anciennes versions Android.  
**Remédiation :** Augmenter `minSdkVersion` à 26 minimum (Android 8.0).

---

### Constat #3 — Composant exporté implicitement via `intent-filter`
**Sévérité : 🟡 Faible**  
**Description :** `MainActivity` possède un `intent-filter` sans attribut `android:exported` explicite. Sur les versions antérieures à Android 12, cela implique `exported=true` automatiquement.  
**Localisation :** `AndroidManifest.xml` → `<activity android:name="sg.vantagepoint.uncrackable1.MainActivity">`  
**Impact potentiel :** Une application malveillante peut démarrer cette activité sans permission explicite.  
**Remédiation :** Ajouter `android:exported="true"` explicitement (ou `false` si non nécessaire depuis d'autres apps).

---

### Constat #4 — Vérification du secret entièrement côté client
**Sévérité : 🔴 Élevée**  
**Description :** La logique de validation du secret est implémentée dans la méthode `a.a(String)` qui s'exécute localement sur l'appareil. Toute la logique est accessible par décompilation.  
**Localisation :** `sg.vantagepoint.uncrackable1.MainActivity` → méthode `verify(View)`  
**Impact potentiel :** N'importe quel attaquant peut retrouver le secret par analyse statique sans même lancer l'application.  
**Remédiation :** Implémenter la vérification côté serveur via une API sécurisée (HTTPS).

---

### Constat #5 — Mécanisme anti-tampering contournable
**Sévérité : 🟡 Moyenne**  
**Description :** Les détections de root (`c.a()`, `c.b()`, `c.c()`) et de mode debug (`b.a()`) sont implémentées en Java pur, facilement contournables via Frida ou en patchant l'APK directement.  
**Localisation :** `sg.vantagepoint.uncrackable1.MainActivity` → méthode `onCreate(Bundle)` — classes `b` et `c`  
**Impact potentiel :** Un attaquant peut bypasser toutes les protections et analyser l'application sur un appareil rooté.  
**Remédiation :** Utiliser des solutions de protection natives (NDK), Play Integrity API, ou des solutions tierces certifiées.

---

### Constat #6 — Clé AES et secret codés en dur dans le code source
**Sévérité : 🔴 Élevée**  
**Description :** La clé AES (`8d127684cbc37c17616d806cf50473cc`) et le message chiffré en Base64 (`5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=`) sont directement dans le code source de la classe `a.java`. Le secret `I want to believe` est récupérable en quelques minutes par simple décompilation.  
**Localisation :** `sg.vantagepoint.uncrackable1.a` → méthode `a(String str)`  
**Impact potentiel :** Récupération immédiate du secret sans exécuter l'application. La protection cryptographique est complètement inutile.  
**Remédiation :** Ne jamais stocker de clés cryptographiques dans le code. Utiliser Android Keystore System ou une vérification côté serveur.

---

## Annexes

### Permissions demandées
Aucune permission `uses-permission` déclarée dans le manifeste.

### Composants exportés
- `sg.vantagepoint.uncrackable1.MainActivity` — exportée implicitement via `intent-filter` (action `MAIN`, category `LAUNCHER`)

### Récapitulatif des constats

| # | Constat | Sévérité |
|---|---|---|
| 1 | `allowBackup=true` activé | 🟡 Moyenne |
| 2 | `minSdkVersion=19` trop ancien | 🟡 Faible |
| 3 | Composant exporté implicitement | 🟡 Faible |
| 4 | Vérification du secret côté client | 🔴 Élevée |
| 5 | Anti-root/debug contournable en Java | 🟡 Moyenne |
| 6 | Clé AES + secret codés en dur | 🔴 Élevée |

---

*Rapport généré dans le cadre du lab d'analyse statique Android — OWASP UnCrackable Level 1*
