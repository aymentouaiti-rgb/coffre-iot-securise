import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import pickle
import os
import glob

# ================= CONFIGURATION =================
# Dossiers (pas les fichiers !) -- adaptez ces chemins a l'emplacement ou
# vous avez telecharge le dataset Edge-IIoTset sur votre machine.
PATH_NORMAL_DIR = r"CHEMIN_VERS_DATASET\Edge-IIoTset dataset\Normal traffic\Distance"  # Dossier Distance
PATH_ATTACK_DIR = r"CHEMIN_VERS_DATASET\Edge-IIoTset dataset\Attack traffic"  # Dossier Attaque

# Les 6 caractéristiques
FEATURES = [
    'tcp.connection.syn',
    'tcp.connection.synack',
    'tcp.connection.rst',
    'tcp.connection.fin',
    'tcp.flags.ack',
    'tcp.len'
]
# =================================================

print("1. Recherche des fichiers CSV...")

# Chercher le fichier normal (n'importe quel CSV dans le dossier Distance)
normal_files = glob.glob(os.path.join(PATH_NORMAL_DIR, "*.csv"))
if not normal_files:
    print(f"❌ ERREUR : Aucun CSV trouvé dans {PATH_NORMAL_DIR}")
    print("   Vérifie que le dossier 'Distance' contient bien un fichier .csv")
    exit()
FILE_NORMAL = normal_files[0]
print(f"   - Fichier Normal trouvé : {os.path.basename(FILE_NORMAL)}")

# Chercher le fichier attaque (DDoS_TCP_SYN_Flood)
attack_files = glob.glob(os.path.join(PATH_ATTACK_DIR, "*DDoS_TCP_SYN_Flood*"))
if not attack_files:
    print(f"❌ ERREUR : Aucun fichier DDoS_TCP_SYN_Flood trouvé dans {PATH_ATTACK_DIR}")
    print("   Fichiers disponibles :")
    for f in os.listdir(PATH_ATTACK_DIR):
        if f.endswith('.csv'):
            print(f"      - {f}")
    exit()
FILE_ATTACK = attack_files[0]
print(f"   - Fichier Attaque trouvé : {os.path.basename(FILE_ATTACK)}")

# --- Chargement ---
print("\n2. Chargement des données...")
df_normal = pd.read_csv(FILE_NORMAL)
df_attack = pd.read_csv(FILE_ATTACK)

print(f"   - Trafic normal : {len(df_normal)} lignes")
print(f"   - Attaque SYN Flood : {len(df_attack)} lignes")

# Ajouter le label (0 = normal, 1 = attaque)
df_normal['Label'] = 0
df_attack['Label'] = 1

# Fusionner
df = pd.concat([df_normal, df_attack], ignore_index=True)

# Garder uniquement les features + le label
df = df[FEATURES + ['Label']].fillna(0)

print(f"\n3. Données fusionnées : {len(df)} lignes au total.")

# Séparer X et y
X = df[FEATURES]
y = df['Label']

# Diviser en train (80%) et test (20%)
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

print("\n4. Entraînement du modèle Random Forest...")
model = RandomForestClassifier(n_estimators=50, max_depth=10, random_state=42)
model.fit(X_train, y_train)

print("\n5. Évaluation du modèle...")
y_pred = model.predict(X_test)
print("\n--- Matrice de confusion ---")
print(confusion_matrix(y_test, y_pred))
print("\n--- Rapport de classification ---")
print(classification_report(y_test, y_pred))

# Sauvegarder le modèle
print("\n6. Sauvegarde du modèle dans 'model.pkl'...")
with open('model.pkl', 'wb') as f:
    pickle.dump(model, f)

print("\n✅ Entraînement terminé ! Le modèle est prêt.")