# RUML Industry – Kanban Task Management

Webová aplikace pro správu výrobních zakázek a sledování průběhu zakázek ve výrobě.  
Vytvořena jako praktická část bakalářské práce.

## Technologie

| Vrstva | Technologie |
|---|---|
| Frontend | Vanilla JS (ES modules), Tailwind CSS |
| Databáze | Firebase Firestore (real-time) |
| Hosting | Firebase Hosting |
| Push notifikace | [ntfy.sh](https://ntfy.sh) |

## Funkce

- Kanban board se čtyřmi fázemi (Informace → Výroba → Doprava → Expedice)
- Drag & drop přesouvání zakázek
- Systém rolí a PIN autentizace
- Andon systém – okamžité push notifikace při nahlášení problému
- Dashboard se statistikami průběžných dob zpracování
- Responzivní design (mobil, tablet, desktop)

## Lokální spuštění

### Předpoklady

- [Firebase CLI](https://firebase.google.com/docs/cli): `npm install -g firebase-tools`
- Vlastní Firebase projekt ([console.firebase.google.com](https://console.firebase.google.com))

### Kroky

```bash
# 1. Klonuj repozitář
git clone https://github.com/TVOJE_UZIVATELSKE_JMENO/NAZEV_REPO.git
cd NAZEV_REPO

# 2. Nastav konfiguraci
cp firebase/config.example.js firebase/config.js
# Otevři firebase/config.js a vyplň hodnoty z Firebase Console

# 3. Přihlas se do Firebase
firebase login

# 4. Propoj s projektem
firebase use --add

# 5. Nasaď
firebase deploy
```

## Konfigurace

Citlivé hodnoty (Firebase API klíče, ntfy topic) jsou uloženy v souboru `firebase/config.js`,  
který je záměrně vyloučen z repozitáře (`.gitignore`). Šablona se vzorovými hodnotami  
je dostupná v `firebase/config.example.js`.

## Struktura projektu

```
├── firebase/               # Zdrojový kód webové aplikace
│   ├── index.html          # HTML struktura
│   ├── main.js             # Aplikační logika (JS ES module)
│   ├── style.css           # Vlastní styly
│   ├── config.example.js   # Šablona konfigurace (zkopíruj jako config.js)
│   └── img/                # Loga
├── firestore.rules         # Bezpečnostní pravidla Firestore
├── firestore.indexes.json  # Indexy Firestore
└── firebase.json           # Konfigurace Firebase Hosting
```
