import pickle
import time
import threading
import os
import socket
import struct
import ctypes
import subprocess
import pandas as pd
import psutil
from scapy.all import sniff, TCP, IP, Raw
import paho.mqtt.client as mqtt

# ================= CONFIGURATION =================
# Version COMPLETE : gere a la fois
#  - un attaquant EXTERNE (ex: le telephone) -> identifie par IP, bloque au
#    pare-feu Windows.
#  - un attaquant LOCAL (lance sur CE MEME PC, meme IP que Node-RED) ->
#    impossible a isoler par IP, donc identifie par PROCESSUS (psutil) et
#    arrete directement.
# Les deux mecanismes tournent en parallele, independamment : on peut donc
# lancer une attaque depuis le telephone ET depuis le PC en meme temps, les
# deux sont detectees et neutralisees chacune par le bon moyen.
MODEL_FILE = 'model.pkl'
BROKER_IP = "VOTRE_IP_BROKER"     # IP du PC (Broker / Node-RED) -- JAMAIS bloquee/tuee
TOPIC_ALERTE = "coffre/alerte"

# Identifiants MQTT pour CE script. Necessaires des que le broker a
# allow_anonymous false (voir mon_config.conf + mosquitto_passwd). Laisse a
# None tant que le broker accepte les connexions anonymes.
MQTT_USERNAME = None   # ex: "detect_ia"
MQTT_PASSWORD = None   # ex: "VOTRE_MOT_DE_PASSE_MQTT"

INTERFACE = ["Wi-Fi", "Loopback Pseudo-Interface 1"]

SEUIL_SYN_ATTAQUANT = 15          # SYN/s par IP (verif IA, 1s) pour la detection EXTERNE
SEUIL_SYN_RAPIDE = 6              # SYN sur 0.15s par IP pour la detection EXTERNE rapide
SEUIL_CONNEXIONS_PROCESSUS = 5    # connexions simultanees vers :1883 pour la detection LOCALE

# ----- Detection BRUTE-FORCE (rafale de PUBLISH sur coffre/commande) -----
# Un brute-force sur le mot de passe se voit DANS LE CONTENU des paquets
# (des PUBLISH repetes vers le meme topic), pas dans les flags TCP comme un
# SYN flood. DEUX fenetres, comme pour le SYN flood :
#  - une fenetre RAPIDE (0.15s) pour un flood tres violent (beaucoup de
#    tentatives par seconde) ;
#  - une fenetre LENTE (2s) pour un brute-force a un rythme "raisonnable"
#    (quelques tentatives par seconde), qui ne declenche JAMAIS la fenetre
#    rapide car trop peu de paquets tombent dans une tranche de 0.15s, mais
#    qui est clairement anormal sur 2s (Node-RED, en usage normal, ne publie
#    pas plusieurs commandes par seconde sur ce topic).
TOPIC_SURVEILLE_BRUTEFORCE = "coffre/commande"
SEUIL_PUBLISH_RAPIDE = 3          # tentatives sur 0.15s -> flood tres rapide
FENETRE_PUBLISH_LENTE_S = 1
SEUIL_PUBLISH_LENT = 3            # tentatives sur 1s (>= 3/s) -> brute-force "normal"

NB_SECONDES_NORMAL_POUR_FIN = 1
INTERVALLE_DETECTION_RAPIDE_S = 0.15

# IPs qu'on ne doit jamais bloquer, quoi qu'il arrive (le broker lui-meme,
# et le loopback). Ca evite de se tirer une balle dans le pied si jamais le
# trafic local apparait sous une de ces adresses.
IPS_PROTEGEES = {BROKER_IP, "127.0.0.1"}

# Duree de blocage d'une IP attaquante AU PARE-FEU. Volontairement temporaire
# (comme le verrouillage du mot de passe cote ESP32) : utile pour enchainer
# plusieurs essais de demo/test sans avoir a retirer la regle a la main a
# chaque fois. Un vrai deploiement en production choisirait probablement un
# blocage permanent ou une duree beaucoup plus longue.
DUREE_BLOCAGE_IP_S = 60
INTERVALLE_VERIF_DEBLOCAGE_S = 5
# =================================================

compteur = {
    'syn': 0, 'synack': 0, 'rst': 0, 'fin': 0, 'ack': 0, 'len': 0
}
compteur_par_ip = {}      # pour identifier un attaquant EXTERNE
syn_rapide_par_ip = {}    # idem, fenetre rapide (0.15s)
publish_rapide_par_ip = {}  # tentatives de mot de passe (PUBLISH) par IP, fenetre 0.15s
publish_lent_par_ip = {}    # idem, fenetre 2s (detecte un rythme plus "raisonnable")

lock = threading.Lock()

ips_bloquees = set()
heure_blocage_ip = {}  # ip -> timestamp (time.time()) du blocage, pour le deblocage automatique
pids_neutralises = set()

en_alerte = False
secondes_normales_consecutives = 0

FEATURES_NAMES = [
    'tcp.connection.syn',
    'tcp.connection.synack',
    'tcp.connection.rst',
    'tcp.connection.fin',
    'tcp.flags.ack',
    'tcp.len'
]
# =================================================

print("1. Chargement du modele IA...")
with open(MODEL_FILE, 'rb') as f:
    model = pickle.load(f)
print("   Modele IA charge avec succes.")

print("2. Connexion au broker MQTT...")
client = mqtt.Client(callback_api_version=mqtt.CallbackAPIVersion.VERSION2)
if MQTT_USERNAME:
    client.username_pw_set(MQTT_USERNAME, MQTT_PASSWORD)
client.connect(BROKER_IP, 1883, 60)
client.loop_start()
print(f"   Connecte au broker MQTT : {BROKER_IP}")

MON_PID = os.getpid()


def extraire_topic_publish(payload):
    """Parse minimaliste d'un paquet MQTT PUBLISH (cote fil, sans lib MQTT) :
    verifie le type de paquet (PUBLISH = 0x3_), saute la longueur restante
    (varint) puis lit le topic dans l'en-tete variable. Retourne None si ce
    n'est pas un PUBLISH exploitable (paquet tronque, autre type, etc.) --
    suffisant pour notre cas (petits paquets, un seul segment TCP)."""
    if len(payload) < 2 or (payload[0] & 0xF0) != 0x30:
        return None

    i = 1
    multiplicateur = 1
    longueur_restante = 0
    while i < len(payload):
        octet = payload[i]
        longueur_restante += (octet & 0x7F) * multiplicateur
        i += 1
        if not (octet & 0x80):
            break
        multiplicateur *= 128
        if multiplicateur > 128 ** 3:
            return None

    if i + 2 > len(payload):
        return None

    longueur_topic = (payload[i] << 8) | payload[i + 1]
    debut_topic = i + 2
    fin_topic = debut_topic + longueur_topic
    if fin_topic > len(payload):
        return None

    try:
        return payload[debut_topic:fin_topic].decode("utf-8", errors="ignore")
    except Exception:
        return None


# ================= CAPTURE DES PAQUETS =================
def analyser_paquet(packet):
    global compteur, compteur_par_ip, syn_rapide_par_ip, publish_rapide_par_ip, publish_lent_par_ip

    if TCP not in packet or IP not in packet:
        return

    src_ip = packet[IP].src
    flags = int(packet[TCP].flags)

    with lock:
        is_syn = bool(flags & 0x02) and not bool(flags & 0x10)

        if is_syn:
            compteur['syn'] += 1
            compteur_par_ip[src_ip] = compteur_par_ip.get(src_ip, 0) + 1
            syn_rapide_par_ip[src_ip] = syn_rapide_par_ip.get(src_ip, 0) + 1
        if (flags & 0x12) == 0x12:
            compteur['synack'] += 1
        if flags & 0x04:
            compteur['rst'] += 1
        if flags & 0x01:
            compteur['fin'] += 1
        if flags & 0x10:
            compteur['ack'] += 1
        compteur['len'] += len(bytes(packet[TCP].payload))

        # ----- Detection brute-force : rafale de PUBLISH sur coffre/commande -----
        if packet.haslayer(Raw):
            topic = extraire_topic_publish(bytes(packet[Raw].load))
            if topic == TOPIC_SURVEILLE_BRUTEFORCE:
                publish_rapide_par_ip[src_ip] = publish_rapide_par_ip.get(src_ip, 0) + 1
                publish_lent_par_ip[src_ip] = publish_lent_par_ip.get(src_ip, 0) + 1


# ================= CONTRE-MESURE : ATTAQUANT EXTERNE (par IP) =================
def ip_deja_bloquee(ip):
    """Verifie l'existence de la regle via PowerShell (Get-NetFirewallRule)
    en imprimant NOUS-MEMES un jeton fixe (EXISTE/ABSENTE) : on evite ainsi
    de dependre du texte de sortie de 'netsh show rule', qui est traduit
    selon la langue de Windows (en francais, "No rules match" n'apparait
    jamais -> la fonction croyait a tort qu'une regle existait DEJA et
    bloquer_ip() ne creait alors JAMAIS la vraie regle pare-feu)."""
    nom_regle = f"BLOCK_ATTAQUE_{ip}"
    commande = (
        'powershell -NoProfile -Command '
        f"\"if (Get-NetFirewallRule -DisplayName '{nom_regle}' -ErrorAction SilentlyContinue) "
        "{ Write-Output EXISTE } else { Write-Output ABSENTE }\""
    )
    result = subprocess.run(commande, shell=True, capture_output=True, text=True)
    return "EXISTE" in result.stdout


def bloquer_ip(ip):
    if ip is None or ip in IPS_PROTEGEES or ip in ips_bloquees:
        return
    if ip_deja_bloquee(ip):
        ips_bloquees.add(ip)
        heure_blocage_ip[ip] = time.time()
        return

    print(f"[EXTERNE] BLOCAGE DE L'IP ATTAQUANTE : {ip} (pour {DUREE_BLOCAGE_IP_S}s)")
    command = (
        f'netsh advfirewall firewall add rule '
        f'name="BLOCK_ATTAQUE_{ip}" dir=in action=block remoteip={ip}'
    )
    result = os.system(command)
    if result == 0:
        print(f"   IP {ip} bloquee avec succes.")
        ips_bloquees.add(ip)
        heure_blocage_ip[ip] = time.time()
    else:
        print("   Echec du blocage. Verifie que le terminal est en mode Administrateur.")


def debloquer_ip(ip):
    """Retire la regle pare-feu et libere l'IP : elle redevient une
    attaquante potentielle normale (sera re-detectee et re-bloquee si elle
    recommence)."""
    print(f"[EXTERNE] DEBLOCAGE DE L'IP {ip} (fin des {DUREE_BLOCAGE_IP_S}s de blocage)")
    command = f'netsh advfirewall firewall delete rule name="BLOCK_ATTAQUE_{ip}"'
    os.system(command)
    ips_bloquees.discard(ip)
    heure_blocage_ip.pop(ip, None)


# MIB_TCPROW : structure Windows (iphlpapi) decrivant une ligne de la table
# TCP. Utilisee ici avec SetTcpEntry pour forcer la fermeture d'une
# connexion DEJA ETABLIE, ce que le pare-feu seul ne peut pas faire (voir
# neutraliser_connexion_etablie ci-dessous).
class MIB_TCPROW(ctypes.Structure):
    _fields_ = [
        ("dwState", ctypes.c_ulong),
        ("dwLocalAddr", ctypes.c_ulong),
        ("dwLocalPort", ctypes.c_ulong),
        ("dwRemoteAddr", ctypes.c_ulong),
        ("dwRemotePort", ctypes.c_ulong),
    ]


MIB_TCP_STATE_DELETE_TCB = 12


def neutraliser_connexion_etablie(ip):
    """Bloquer l'IP au pare-feu n'empeche que les NOUVELLES connexions : une
    session MQTT deja ouverte (cas du brute-force, une seule connexion pour
    toutes les tentatives) continue de passer. On ferme donc explicitement,
    via l'API Windows SetTcpEntry, toute connexion ETABLIE entre ce PC et
    cette IP sur le port 1883 -- sans toucher au processus mosquitto
    lui-meme ni aux autres connexions (ESP32/Node-RED) qui restent actives."""
    try:
        connexions = psutil.net_connections(kind='tcp')
    except Exception as e:
        print(f"[BRUTEFORCE] Impossible de lister les connexions : {e}")
        return

    ferme_au_moins_une = False
    for c in connexions:
        if (c.laddr and c.raddr and c.laddr.port == 1883 and
                c.raddr.ip == ip and c.status == 'ESTABLISHED'):
            row = MIB_TCPROW()
            row.dwState = MIB_TCP_STATE_DELETE_TCB
            row.dwLocalAddr = struct.unpack("=I", socket.inet_aton(c.laddr.ip))[0]
            row.dwLocalPort = socket.htons(c.laddr.port)
            row.dwRemoteAddr = struct.unpack("=I", socket.inet_aton(c.raddr.ip))[0]
            row.dwRemotePort = socket.htons(c.raddr.port)
            resultat = ctypes.windll.iphlpapi.SetTcpEntry(ctypes.byref(row))
            if resultat == 0:
                print(f"[BRUTEFORCE] Connexion {c.laddr.ip}:{c.laddr.port} <-> "
                      f"{c.raddr.ip}:{c.raddr.port} fermee de force.")
                ferme_au_moins_une = True
            else:
                print(f"[BRUTEFORCE] Echec de fermeture forcee (code {resultat}) -- "
                      f"verifie que le terminal est en mode Administrateur.")

    if not ferme_au_moins_une:
        print(f"[BRUTEFORCE] Aucune connexion ETABLISHED trouvee pour {ip} "
              f"(peut-etre deja fermee ou vue sous un autre etat).")


def identifier_ips_attaquantes(compteur_ip, seuil):
    """Retourne TOUTES les IP qui depassent le seuil (sauf le broker/localhost
    et les IP deja bloquees), pas seulement la pire. Indispensable des qu'il
    y a PLUSIEURS attaquants externes en meme temps (ex: telephone + PC d'un
    collegue) : sans exclure les IP deja bloquees, une IP deja neutralisee
    mais encore visible dans la capture (paquets rejetes par le pare-feu
    APRES avoir ete captures par Npcap) pouvait rester "la pire" indefiniment
    et empecher de jamais traiter les autres attaquants."""
    candidats = {
        ip: n for ip, n in compteur_ip.items()
        if ip not in IPS_PROTEGEES and ip not in ips_bloquees and n >= seuil
    }
    return list(candidats.keys())


# ================= CONTRE-MESURE : ATTAQUANT LOCAL (par PID) =================
def identifier_pid_attaquant():
    compteurs_par_pid = {}
    try:
        connexions = psutil.net_connections(kind='tcp')
    except Exception as e:
        print(f"[LOCAL] Impossible de lister les connexions (Administrateur ?) : {e}")
        return None

    for c in connexions:
        if c.raddr and c.raddr.port == 1883 and c.pid and c.pid != MON_PID:
            compteurs_par_pid[c.pid] = compteurs_par_pid.get(c.pid, 0) + 1

    if not compteurs_par_pid:
        return None

    pid_max = max(compteurs_par_pid, key=compteurs_par_pid.get)
    if compteurs_par_pid[pid_max] >= SEUIL_CONNEXIONS_PROCESSUS:
        return pid_max
    return None


def neutraliser_processus(pid):
    if pid is None or pid in pids_neutralises:
        return
    try:
        p = psutil.Process(pid)
        nom = p.name()
        print(f"[LOCAL] PROCESSUS ATTAQUANT IDENTIFIE : PID {pid} ({nom}) -> arret force")
        p.terminate()
        try:
            p.wait(timeout=2)
        except psutil.TimeoutExpired:
            p.kill()
        print(f"   Processus {pid} ({nom}) arrete.")
        pids_neutralises.add(pid)
    except psutil.NoSuchProcess:
        pids_neutralises.add(pid)
    except Exception as e:
        print(f"   Echec de l'arret du processus {pid} : {e}")


def declencher_alerte(source, ips_candidates=None):
    """Passe en etat d'alerte (LED orange ON) si besoin, puis applique LES
    DEUX contre-mesures en parallele : blocage de TOUTES les IP externes
    attaquantes detectees ET arret du processus local attaquant. Les deux
    sont sans effet si rien a bloquer/tuer."""
    global en_alerte, secondes_normales_consecutives

    if not en_alerte:
        print(f"ATTAQUE DETECTEE ! (detection {source}) -> LED orange ON")
        client.publish(TOPIC_ALERTE, "ALERTE_DDOS", qos=1)
        en_alerte = True

    secondes_normales_consecutives = 0

    for ip in (ips_candidates or []):
        bloquer_ip(ip)

    pid_attaquant = identifier_pid_attaquant()
    if pid_attaquant:
        neutraliser_processus(pid_attaquant)


def purger_connexions_ip_bloquees():
    """Filet de securite independant de toute logique de comptage : une IP
    deja dans ips_bloquees n'a AUCUNE raison legitime d'avoir une connexion
    ETABLISHED vers le port 1883. Si elle en a une malgre tout (ex : la
    regle pare-feu n'etait pas encore propagee au moment exact d'une
    reconnexion), on la coupe directement, a chaque cycle rapide, sans
    dependre du seuil de PUBLISH ni du filtre d'identifier_ips_attaquantes()
    (qui exclut volontairement les IP deja bloquees pour ne pas spammer les
    alertes -- ce filet de securite compense cette exclusion)."""
    if not ips_bloquees:
        return
    try:
        connexions = psutil.net_connections(kind='tcp')
    except Exception:
        return
    for c in connexions:
        if (c.laddr and c.raddr and c.laddr.port == 1883 and
                c.raddr.ip in ips_bloquees and c.status == 'ESTABLISHED'):
            print(f"[BRUTEFORCE] Reconnexion detectee depuis une IP deja bloquee "
                  f"({c.raddr.ip}) -> coupure immediate.")
            neutraliser_connexion_etablie(c.raddr.ip)


# ================= DETECTION RAPIDE (quasi instantanee) =================
def boucle_detection_rapide():
    """Verifie TOUTES les 0.15s a la fois le cas EXTERNE (par IP, via les
    paquets captures) ET le cas LOCAL (par PID, via psutil -- independant de
    la capture reseau, donc ca marche meme si l'interface loopback n'est pas
    trouvee). Avant, seul le cas externe etait verifie ici ; le cas local
    attendait la boucle IA (1 fois par seconde), ce qui laissait jusqu'a 1s
    a une attaque locale pour agir avant d'etre neutralisee."""
    global syn_rapide_par_ip, publish_rapide_par_ip
    while True:
        time.sleep(INTERVALLE_DETECTION_RAPIDE_S)

        purger_connexions_ip_bloquees()

        with lock:
            ips_candidates = identifier_ips_attaquantes(syn_rapide_par_ip, SEUIL_SYN_RAPIDE)
            syn_rapide_par_ip = {}

            ips_bruteforce = identifier_ips_attaquantes(publish_rapide_par_ip, SEUIL_PUBLISH_RAPIDE)
            publish_rapide_par_ip = {}

        if ips_bruteforce:
            # ORDRE IMPORTANT : on bloque D'ABORD l'IP au pare-feu (empeche
            # toute RECONNEXION), PUIS seulement on coupe la connexion deja
            # etablie. Dans l'autre sens, un client MQTT qui se reconnecte
            # automatiquement (comportement par defaut de paho-mqtt) peut
            # rouvrir une connexion dans la fenetre de temps ou la regle
            # pare-feu n'est pas encore active.
            for ip in ips_bruteforce:
                bloquer_ip(ip)
            for ip in ips_bruteforce:
                neutraliser_connexion_etablie(ip)
                # Un 2e passage, apres une courte pause, rattrape le cas ou
                # le client aurait reussi a se reconnecter dans le tout
                # petit interval avant que la regle pare-feu ne soit pleinement
                # active.
                time.sleep(0.2)
                neutraliser_connexion_etablie(ip)
            ips_candidates = list(set(ips_candidates) | set(ips_bruteforce))

        pid_candidate = identifier_pid_attaquant()

        if (ips_candidates or pid_candidate) and not en_alerte:
            declencher_alerte("rapide", ips_candidates)
        elif ips_candidates:
            # Deja en alerte, mais une NOUVELLE IP attaquante externe vient
            # d'etre vue (ex: un 2e ou 3e attaquant demarre pendant que le
            # 1er est deja bloque) -> la bloquer tout de suite.
            for ip in ips_candidates:
                bloquer_ip(ip)
        if pid_candidate and en_alerte:
            # Deja en alerte, mais un NOUVEAU processus local vient d'etre
            # detecte (ex: l'attaquant local a redemarre) -> le neutraliser
            # tout de suite sans attendre la prochaine levee/declenchement.
            neutraliser_processus(pid_candidate)


# ================= DEBLOCAGE AUTOMATIQUE DES IP (fin de peine) =================
def boucle_deblocage_automatique():
    """Toutes les quelques secondes, retire la regle pare-feu de toute IP
    dont la duree de blocage (DUREE_BLOCAGE_IP_S) est ecoulee. Permet
    d'enchainer plusieurs tentatives d'attaque/demo sans devoir supprimer
    les regles a la main entre deux essais."""
    while True:
        time.sleep(INTERVALLE_VERIF_DEBLOCAGE_S)
        maintenant = time.time()
        for ip in list(heure_blocage_ip.keys()):
            if maintenant - heure_blocage_ip[ip] >= DUREE_BLOCAGE_IP_S:
                debloquer_ip(ip)


# ================= DETECTION BRUTE-FORCE A RYTHME MODERE (fenetre 2s) =================
def boucle_detection_bruteforce_lente():
    """Complement de boucle_detection_rapide() : une attaque qui envoie
    seulement 3 a 10 tentatives par seconde ne declenche JAMAIS le seuil
    rapide (0.15s), car trop peu de paquets tombent dans une fenetre aussi
    courte. Sur 2 secondes en revanche, le total devient nettement anormal
    par rapport a un usage normal de Node-RED (qui ne publie pas plusieurs
    commandes par seconde sur ce topic)."""
    global publish_lent_par_ip
    while True:
        time.sleep(FENETRE_PUBLISH_LENTE_S)

        with lock:
            ips_bruteforce = identifier_ips_attaquantes(publish_lent_par_ip, SEUIL_PUBLISH_LENT)
            publish_lent_par_ip = {}

        if not ips_bruteforce:
            continue

        # Meme ordre que dans la boucle rapide : pare-feu D'ABORD, puis
        # coupure de la connexion existante.
        for ip in ips_bruteforce:
            bloquer_ip(ip)
        for ip in ips_bruteforce:
            neutraliser_connexion_etablie(ip)
            time.sleep(0.2)
            neutraliser_connexion_etablie(ip)

        if not en_alerte:
            declencher_alerte("bruteforce", ips_bruteforce)


# ================= DETECTION IA =================
def boucle_detection():
    global compteur, compteur_par_ip, en_alerte, secondes_normales_consecutives

    while True:
        time.sleep(1)

        with lock:
            donnees = compteur.copy()
            ips_attaquantes = identifier_ips_attaquantes(compteur_par_ip, SEUIL_SYN_ATTAQUANT)
            compteur = {'syn': 0, 'synack': 0, 'rst': 0, 'fin': 0, 'ack': 0, 'len': 0}
            compteur_par_ip = {}

        features_df = pd.DataFrame([{
            'tcp.connection.syn': donnees['syn'],
            'tcp.connection.synack': donnees['synack'],
            'tcp.connection.rst': donnees['rst'],
            'tcp.connection.fin': donnees['fin'],
            'tcp.flags.ack': donnees['ack'],
            'tcp.len': donnees['len']
        }], columns=FEATURES_NAMES)

        try:
            prediction = model.predict(features_df)[0]

            if prediction == 1:
                print(f"ATTAQUE DETECTEE (IA) ! (SYN: {donnees['syn']}, RST: {donnees['rst']})")
                declencher_alerte("IA", ips_attaquantes)

            else:
                print(f"Trafic normal. (SYN: {donnees['syn']}, RST: {donnees['rst']})")

                if en_alerte:
                    secondes_normales_consecutives += 1
                    if secondes_normales_consecutives >= NB_SECONDES_NORMAL_POUR_FIN:
                        print("Trafic revenu a la normale : levee de l'alerte.")
                        client.publish(TOPIC_ALERTE, "FIN_ALERTE", qos=1)
                        en_alerte = False
                        secondes_normales_consecutives = 0

        except Exception as e:
            print(f"Erreur pendant la prediction : {e}")


# ================= DEMARRAGE =================
thread = threading.Thread(target=boucle_detection, daemon=True)
thread.start()

thread_rapide = threading.Thread(target=boucle_detection_rapide, daemon=True)
thread_rapide.start()

thread_bruteforce_lent = threading.Thread(target=boucle_detection_bruteforce_lente, daemon=True)
thread_bruteforce_lent.start()

thread_deblocage = threading.Thread(target=boucle_deblocage_automatique, daemon=True)
thread_deblocage.start()

print("\n3. Capture du trafic en cours...")
print("Appuie sur Ctrl+C pour arreter.")

try:
    try:
        sniff(prn=analyser_paquet, store=False, iface=INTERFACE, filter="tcp")
    except KeyboardInterrupt:
        raise
    except Exception as e:
        print(f"Avertissement : impossible de sniffer {INTERFACE} ({e}).")
        print("Repli sur l'interface 'Wi-Fi' seule.")
        sniff(prn=analyser_paquet, store=False, iface="Wi-Fi", filter="tcp")
except KeyboardInterrupt:
    print("\nArret de la capture.")
except Exception as e:
    print(f"Erreur de capture reseau : {e}")
finally:
    client.loop_stop()
    client.disconnect()
    print("Programme termine.")