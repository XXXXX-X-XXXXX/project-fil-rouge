# Dossier d'Architecture Technique (DAT)

**Projet :** Infrastructure Réseau Sécurisée (Blue/Purple Team)  
**Auteurs :** DESBANS Martin & PARIS-TAN Sacha (B1 Cybersécurité - Ynov)  


---

## 1. Topologie et Architecture Réseau

L'infrastructure repose sur un modèle de sécurité périmétrique classique avec segmentation en zones de confiance. Ce partitionnement permet d'appliquer le principe de **Défense en Profondeur**, isolant les services exposés des ressources internes critiques.

### 1.1. Plan d'Adressage et Interfaces

| Zone | Réseau (CIDR) | VM Associée | IP Interface | Rôle et Description |
| :--- | :--- | :--- | :--- | :--- |
| **WAN** | `192.168.64.0/24` | VM1 (Routeur) | `192.168.64.10` (DHCP) | Réseau public (Internet simulé). Point d'entrée de l'infrastructure. |
| **LAN** | `192.168.10.0/24` | VM3 (Logs) | `192.168.10.10` (Statique) | Réseau interne de confiance. Héberge les services de supervision et d'administration. |
| **DMZ** | `192.168.20.0/24` | VM2 (Serveur Web) | `192.168.20.86` (DHCP) | Zone démilitarisée (exposée). Accessible depuis le WAN mais strictement isolée du LAN. |
| **VPN** | `10.8.0.0/24` | Client Admin | `10.8.0.2/32` | Réseau d'interconnexion virtuel pour l'administration sécurisée à distance. |

---

## 2. Configuration du Routeur Central (Passerelle)

Le routeur (VM1) agit comme point de convergence des différents segments réseau. La fonction de routage IPv4 (`ip_forward`) y est activée pour permettre l'acheminement des paquets entre les interfaces.

### 2.1. Configuration des Interfaces (Netplan)
L'interface WAN (`enp0s1`) récupère son adresse dynamiquement. Les interfaces LAN (`enp0s2`) et DMZ (`enp0s3`) disposent d'adresses IP statiques afin d'agir comme passerelles par défaut fiables pour leurs segments respectifs.

**Fichier :** `/etc/netplan/50-cloud-init.yaml`
```yaml
network:
  version: 2
  ethernets:
    enp0s1:
      dhcp4: true
    enp0s2:
      dhcp4: no
      addresses: [192.168.10.1/24]
    enp0s3:
      dhcp4: no
      addresses: [192.168.20.1/24]
```

### 2.2. Service d'Adressage Dynamique (Dnsmasq)
Le service Dnsmasq est configuré pour attribuer automatiquement les baux IP et les informations de routage (passerelle) aux machines connectées sur le LAN et la DMZ.

**Fichier :** `/etc/dnsmasq.conf`
```ini
interface=enp0s2
interface=enp0s3
bind-interfaces

# Définition du scope LAN
dhcp-range=enp0s2,192.168.10.50,192.168.10.100,255.255.255.0,12h
dhcp-option=enp0s2,3,192.168.10.1

# Définition du scope DMZ
dhcp-range=enp0s3,192.168.20.50,192.168.20.100,255.255.255.0,12h
dhcp-option=enp0s3,3,192.168.20.1
```

---

## 3. Matrice de Filtrage et Sécurité Périmétrique (Iptables)

La sécurité inter-zones est gérée par `iptables` en mode stateful (suivi des connexions). L'architecture applique le principe du moindre privilège : la politique par défaut de la chaîne FORWARD est définie sur `DROP`.

### 3.1. Accès Sortant (Outbound) et Translation d'Adresses (NAT)
Ces règles permettent aux hôtes des réseaux privés (LAN/DMZ) d'initier des connexions vers Internet, tout en masquant leur adresse IP locale.

```bash
# Activation du Source NAT (Masquerading) vers le WAN
sudo iptables -t nat -A POSTROUTING -o enp0s1 -j MASQUERADE

# Autorisation du trafic sortant initié depuis les réseaux internes
sudo iptables -A FORWARD -i enp0s2 -o enp0s1 -j ACCEPT # LAN vers WAN
sudo iptables -A FORWARD -i enp0s3 -o enp0s1 -j ACCEPT # DMZ vers WAN
sudo iptables -A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT
```

### 3.2. Règles d'Isolation Inter-Zones
Pour prévenir les mouvements latéraux en cas de compromission, la DMZ ne possède aucun droit d'accès vers le réseau interne.

```bash
# Autorisation d'accès du LAN vers la DMZ (pour supervision et administration)
sudo iptables -A FORWARD -i enp0s2 -o enp0s3 -j ACCEPT

# Interdiction stricte des flux initiés de la DMZ vers le LAN (Anti-Pivoting)
sudo iptables -A FORWARD -i enp0s3 -o enp0s2 -j DROP
```

---

## 4. Zone Exposée (DMZ) et Publication de Services

Le serveur Web (VM2) est isolé dans la DMZ. Afin de rendre son service accessible depuis l'extérieur tout en maintenant la politique de blocage par défaut, une redirection de port (Destination NAT) est configurée sur le routeur.

### 4.1. Port Forwarding (HTTPS)
Les requêtes entrantes sur le port 443 public du routeur sont interceptées et transférées vers l'adresse IP privée du serveur Web.

```bash
# Translation d'adresse de destination (DNAT) pour le flux Web sécurisé
sudo iptables -t nat -A PREROUTING -i enp0s1 -p tcp --dport 443 -j DNAT --to-destination 192.168.20.86:443

# Autorisation de ce flux spécifique à traverser le pare-feu
sudo iptables -A FORWARD -i enp0s1 -o enp0s3 -p tcp -d 192.168.20.86 --dport 443 -j ACCEPT
```

---

## 5. Système de Détection (SIEM) et Prévention d'Intrusion (IPS)

Afin d'assurer une traçabilité complète et de répondre aux attaques par force brute de manière autonome, un pipeline de journalisation centralisé et une remédiation active ont été déployés.

### 5.1. Centralisation des Événements (Rsyslog)
Les journaux d'authentification du serveur exposé sont déportés en temps réel vers le serveur de logs situé dans la zone de confiance (LAN).

- **Sur le serveur source (VM2) :** Transfert des logs d'authentification via UDP.  
  Fichier `/etc/rsyslog.d/99-forward.conf` : `auth,authpriv.* @192.168.10.10:514`
- **Sur le Pare-feu (VM1) :** Création d'une exception granulaire (Pinholing) pour autoriser exclusivement ce flux de la DMZ vers le LAN.  
  ```bash
  sudo iptables -I FORWARD 1 -i enp0s3 -o enp0s2 -p udp -s 192.168.20.86 -d 192.168.10.10 --dport 514 -j ACCEPT
  ```
- **Sur le Serveur de Logs (VM3) :** Activation de la réception UDP sur le port 514 dans `/etc/rsyslog.conf`.

### 5.2. Automatisation de la Détection (Scripting Bash)
Un script exécuté sur le serveur de logs (VM3) analyse le flux `auth.log` en direct pour identifier les schémas d'attaque et extraire les informations de la menace (IP, Utilisateur cible, Géolocalisation).

```bash
#!/bin/bash
LOG_FILE="/var/log/auth.log"
tail -fn0 $LOG_FILE | while read line ; do
    if echo "$line" | grep -qE "Failed password|Invalid user"; then
        IP=$(echo "$line" | grep -oE "\b([0-9]{1,3}\.){3}[0-9]{1,3}\b" | head -1)
        USER=$(echo "$line" | awk '{for(i=1;i<=NF;i++) if($i=="for" || $i=="user") {print $(i+1); break}}')
        PAYS=$(geoiplookup $IP | awk -F': ' '{print $2}')
        echo "🚨 [ALERTE INTRUSION] Tentative échouée sur le compte '$USER' depuis $IP ($PAYS)"
    fi
done
```

### 5.3. Prévention Active (Fail2Ban)
En complément de la supervision, le service Fail2Ban (VM2) agit comme IPS (Intrusion Prevention System) local. Après 3 échecs d'authentification, l'IP source est automatiquement bannie des règles de filtrage locales de la machine.

**Fichier :** `/etc/fail2ban/jail.local`
```ini
[DEFAULT]
bantime = 1h
findtime = 10m
maxretry = 3
ignoreip = 127.0.0.1/8 ::1 192.168.10.0/24 192.168.20.0/24 # Whitelist des subnets d'administration

[sshd]
enabled = true
```

---

## 6. Administration Sécurisée et Accès Distant (VPN WireGuard)

Afin de respecter les standards d'architecture Zero Trust, le port SSH n'est plus exposé sur l'interface publique WAN. L'accès aux équipements internes requiert l'établissement préalable d'un tunnel VPN chiffré de bout en bout.

### 6.1. Configuration du Serveur VPN (VM1)
L'interface virtuelle `wg0` est instanciée sur le routeur central, écoutant sur un port UDP non standard. L'authentification repose sur un échange de clés cryptographiques.

**Fichier :** `/etc/wireguard/wg0.conf`
```ini
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = <CLE_PRIVEE_SERVEUR>

[Peer]
PublicKey = <CLE_PUBLIQUE_CLIENT>
AllowedIPs = 10.8.0.2/32
```

### 6.2. Intégration du Tunnel au Matriçage Réseau (VM1)
L'ouverture du flux d'établissement du tunnel et le routage du trafic déchiffré sont intégrés aux règles du pare-feu.

```bash
# Autorisation du flux de contrôle WireGuard depuis le WAN
sudo iptables -A INPUT -i enp0s1 -p udp --dport 51820 -j ACCEPT

# Autorisation de transit pour le trafic issu du tunnel vers les réseaux internes
sudo iptables -A FORWARD -i wg0 -j ACCEPT
sudo iptables -A FORWARD -o wg0 -j ACCEPT
```
