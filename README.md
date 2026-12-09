# 🗳️ Hackney Santé — Élections (Urne)

Application de vote simple, inspirée de Belenios, à déployer en une commande avec Docker.

## Fonctionnement

1. L'admin crée un scrutin (une ou plusieurs questions à choix unique).
2. Il colle la liste des e-mails des électeurs : chacun reçoit un **lien personnel à usage unique**, par e-mail (si SMTP est configuré) ou via un CSV à transmettre soi-même.
3. Il ouvre le scrutin. Chaque électeur vote une fois et reçoit un **code reçu** (ex. `1A2B-3C4D-5E6F`).
4. À la clôture, les **résultats** et l'**urne** (tous les bulletins avec leur code reçu) sont publiés. Chaque électeur peut vérifier que son bulletin a été compté avec les bons choix.

### Anonymat et sécurité

- Le bulletin est stocké **sans lien avec l'électeur** : pas d'identifiant, pas d'horodatage, clé aléatoire, table sans `rowid`. L'ordre d'insertion ne révèle donc rien.
- Le serveur ne garde que l'empreinte SHA-256 des liens. Une fuite de la base ne permet pas de voter.
- Un seul vote par lien, garanti par une transaction (testé avec des envois simultanés).
- Il n'y a pas de résultats partiels, même pour l'admin, avant la clôture.
- La liste d'émargement indique qui a voté, jamais pour quoi.
- Protection CSRF, cookies `HttpOnly`/`SameSite`, conteneur non-root.

**Limite à connaître :** contrairement à Belenios, il n'y a pas de chiffrement de bout en bout. Une personne ayant un accès root au serveur *pendant* le vote pourrait en théorie modifier le code pour relier votes et électeurs. Le système reçu + urne publique permet de détecter un bulletin modifié ou supprimé, mais pas un bulletin ajouté pour un électeur qui n'a pas voté (la liste d'émargement permet de le repérer). C'est adapté aux associations, clubs et votes internes, pas aux élections à valeur légale (CSE…).

## Comptes administrateurs

- Le compte **principal** est défini dans `.env` : `ADMIN_USERNAME` (par défaut `admin`) et `ADMIN_PASSWORD`. C'est un super-administrateur qui ne peut pas être supprimé depuis l'interface.
- Depuis **Administrateurs** (page d'accueil de l'admin), un super-administrateur peut créer d'autres comptes, réinitialiser leur mot de passe, changer leur rôle ou les supprimer.
- **Admin** : crée et gère les scrutins. **Super-admin** : en plus, gère les comptes.
- Chacun change son propre mot de passe via **👤 son nom** en haut de la page.
- Les mots de passe sont stockés hachés (jamais en clair), avec un minimum de 10 caractères.

## Déploiement (Docker Compose)

```bash
cp .env.example .env
nano .env               # ADMIN_PASSWORD et BASE_URL au minimum
docker compose up -d --build
```

L'appli écoute sur le port `8081` (le 8080 est souvent pris, par Jenkins par exemple), et l'admin se trouve sur `http://<ip-du-serveur>:8081/admin`.
Les données (SQLite) sont dans le volume Docker `urne-data`.

### Accès depuis Internet (pour que les électeurs puissent voter)

Mettez l'appli derrière un reverse proxy HTTPS et réglez `BASE_URL` sur l'adresse publique :

- **Cloudflare Tunnel** : rien à ouvrir sur la box (`cloudflared tunnel` → `http://localhost:8080`)
- **Caddy** : `vote.mondomaine.com { reverse_proxy localhost:8080 }` (certificat automatique)
- **Nginx Proxy Manager / Traefik** si vous en avez déjà un

N'exposez jamais l'appli en HTTP simple sur Internet : les liens de vote circuleraient en clair.

### Sauvegarde

```bash
docker run --rm -v urne_urne-data:/data -v "$PWD":/backup alpine \
  sh -c "cp /data/vote.db /backup/vote-$(date +%F).db"
```
(Le nom du volume dépend du dossier du projet : `docker volume ls`.)

### Mise à jour

```bash
docker compose up -d --build
```

## Développement local

```bash
pip install -r requirements.txt
DATA_DIR=./data ADMIN_PASSWORD=test python app.py   # http://localhost:8080/admin
```

## Pages

| URL | Rôle |
|---|---|
| `/admin` | Gestion des scrutins (mot de passe) |
| `/vote/<jeton>` | Bulletin de vote de l'électeur |
| `/e/<id>/resultats` | Résultats (publics après clôture) |
| `/e/<id>/urne` | Urne publique + vérification du reçu |
| `/healthz` | Sonde de santé |
