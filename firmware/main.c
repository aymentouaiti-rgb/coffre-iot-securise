// =====================================================================
//  main_defense.c  --  VERSION SECURISEE (contre-mesures)
//  - MQTT sur TLS (mqtts://...:8883)   -> Wireshark ne voit que du chiffre
//  - Verrouillage du mot de passe apres 3 echecs (MQTT et clavier)
//  - Logique des LEDs :
//      Verte = ferme (allumee en permanence sauf ouverture)
//      Rouge = ouvert (allumee pendant l'ouverture)
//      Orange = feedback d'erreur (clignote 3 fois) / alerte DDoS
//  + INTERFACE : publie l'etat sur coffre/etat, gere la commande FERMER
//  + OUVERTURE 5s AUTO-FERMEE, mais INTERRUPTIBLE par le bouton FERMER
//    (auto-fermeture NON bloquante : le gestionnaire MQTT n'est plus fige 5s)
// =====================================================================
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "mqtt_client.h"
#include "driver/gpio.h"
#include "driver/ledc.h"
#include "esp_timer.h"
#include "esp_rom_sys.h"


// ================= CONFIGURATION =================
// ATTENTION : valeurs d'exemple. Remplacez-les par les votres avant
// toute compilation/deploiement (ne jamais commiter de vrais secrets).
#define WIFI_SSID "VOTRE_SSID_WIFI"
#define WIFI_PASS "VOTRE_MOT_DE_PASSE_WIFI"
#define MQTT_BROKER_URI "mqtts://VOTRE_IP_BROKER:8883"   // TLS (port 8883)


#define MQTT_USERNAME "esp32_coffre"
#define MQTT_PASSWORD "VOTRE_MOT_DE_PASSE_MQTT"


#define MOT_DE_PASSE_SECRET  "VOTRE_CODE_SECRET"   // canal MQTT
#define MOT_DE_PASSE_CLAVIER "VOTRE_CODE_SECRET"   // canal clavier (colonne 23)
#define TOUCHE_VALIDER 'D'
#define TOUCHE_EFFACER 'C'


// ----- SECURISE : verrouillage apres 3 echecs (MQTT et clavier) -----
#define SEUIL_ECHECS_MOT_DE_PASSE 3    // MQTT : blocage apres 3 echecs
#define SEUIL_ECHECS_CLAVIER      3    // clavier : blocage apres 3 echecs
#define DUREE_BLOCAGE_MS          (30 * 1000)
#define DUREE_BLOCAGE_CLAVIER_MS  (30 * 1000)

// Duree pendant laquelle le coffre reste ouvert avant auto-fermeture.
#define DUREE_OUVERTURE_MS        (5 * 1000)
// =================================================


// ================= CERTIFICAT CA (TLS) =================
// ATTENTION : remplacez ce certificat par VOTRE propre certificat CA
// (celui utilise pour generer les certificats de votre broker Mosquitto).
// Ne jamais reutiliser un certificat venant d'un depot public tiers.
static const char *ca_cert_pem =
"-----BEGIN CERTIFICATE-----\n"
"VOTRE_CERTIFICAT_CA_EN_BASE64_ICI\n"
"-----END CERTIFICATE-----\n";
// ======================================================


// --- PINS ---
#define LED_VERTE_PIN 4
#define LED_ROUGE_PIN 5
#define LED_ORANGE_PIN 15
#define SERVO_PIN 18


// --- CLAVIER MATRICIEL 4x4 ---
#define NB_LIGNES_CLAVIER 4
#define NB_COLONNES_CLAVIER 4
#define TAILLE_SAISIE_CLAVIER 16


static const int PINS_LIGNES_CLAVIER[NB_LIGNES_CLAVIER]     = {32, 33, 25, 26};
static const int PINS_COLONNES_CLAVIER[NB_COLONNES_CLAVIER] = {27, 14, 13, 23};


static const char TOUCHES_CLAVIER[NB_LIGNES_CLAVIER][NB_COLONNES_CLAVIER] = {
   {'1', '2', '3', 'A'},
   {'4', '5', '6', 'B'},
   {'7', '8', '9', 'C'},
   {'*', '0', '#', 'D'},
};


static int compteur_echecs_clavier = 0;
static int64_t fin_verrouillage_clavier_ms = 0;


#define ANGLE_INITIAL 0
#define ANGLE_OUVERTURE 90


static const char *TAG = "COFFRE";
static volatile int etat_alerte = 0;
#define PERIODE_CLIGNOTEMENT_MS 300


static int compteur_echecs_mdp = 0;
static int64_t fin_verrouillage_ms = 0;

// --- INTERFACE : handle MQTT global pour publier l'etat du coffre ---
static esp_mqtt_client_handle_t client_mqtt = NULL;

// --- AUTO-FERMETURE NON BLOQUANTE ---
// coffre_ouvert : vrai tant que le coffre est ouvert.
// fin_ouverture_ms : instant (ms) ou l'auto-fermeture doit se declencher.
// Une tache dediee surveille ces variables : le gestionnaire MQTT n'est
// donc JAMAIS bloque, et le bouton FERMER peut refermer avant les 5s.
static volatile bool coffre_ouvert = false;
static volatile int64_t fin_ouverture_ms = 0;


// Publie l'etat du coffre (retain actif, pour que l'interface affiche le
// bon etat des son ouverture).
static void publier_etat(const char *etat)
{
   if (client_mqtt) {
       esp_mqtt_client_publish(client_mqtt, "coffre/etat", etat, 0, 1, 1);
   }
}


// Fonction pour faire clignoter l'orange (feedback d'erreur)
static void clignoter_orange(int nb_clignotements)
{
   for (int i = 0; i < nb_clignotements; i++) {
       gpio_set_level(LED_ORANGE_PIN, 1);
       vTaskDelay(pdMS_TO_TICKS(150));
       gpio_set_level(LED_ORANGE_PIN, 0);
       vTaskDelay(pdMS_TO_TICKS(150));
   }
}


void set_servo_angle(int angle)
{
   int pulsewidth = 500 + (angle * 2000 / 180);
   uint32_t duty = (pulsewidth * 8192) / 20000;
   ledc_set_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0, duty);
   ledc_update_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0);
}


// Ouverture NON bloquante : ouvre, allume la bonne LED, publie OUVERT, puis
// arme l'auto-fermeture dans DUREE_OUVERTURE_MS. Le coffre peut etre referme
// avant par le bouton FERMER.
static void ouvrir_coffre(void)
{
   ESP_LOGI(TAG, "MOT DE PASSE CORRECT ! Coffre ouvert (5s ou FERMER)");
   gpio_set_level(LED_VERTE_PIN, 0);   // plus ferme
   gpio_set_level(LED_ROUGE_PIN, 1);   // ouvert
   set_servo_angle(ANGLE_OUVERTURE);
   publier_etat("OUVERT");

   fin_ouverture_ms = (esp_timer_get_time() / 1000) + DUREE_OUVERTURE_MS;
   coffre_ouvert = true;
}


// Fermeture (appelee par le bouton FERMER ou par l'auto-fermeture).
static void fermer_coffre(void)
{
   if (!coffre_ouvert) {
       return;   // deja ferme, rien a faire
   }
   ESP_LOGI(TAG, "Fermeture du coffre.");
   coffre_ouvert = false;
   set_servo_angle(ANGLE_INITIAL);
   gpio_set_level(LED_ROUGE_PIN, 0);   // plus ouvert
   gpio_set_level(LED_VERTE_PIN, 1);   // ferme
   publier_etat("FERME");
}


// Tache dediee a l'auto-fermeture : referme le coffre quand les 5s sont
// ecoulees. Tourne en continu, sans bloquer quoi que ce soit d'autre.
static void tache_auto_fermeture(void *pvParameters)
{
   while (1) {
       if (coffre_ouvert) {
           int64_t maintenant_ms = esp_timer_get_time() / 1000;
           if (maintenant_ms >= fin_ouverture_ms) {
               ESP_LOGI(TAG, "Auto-fermeture (5s ecoulees).");
               fermer_coffre();
           }
       }
       vTaskDelay(pdMS_TO_TICKS(100));
   }
}


// ================= GESTION MQTT =================
static void mqtt_event_handler(void *handler_args, esp_event_base_t base,
                              int32_t event_id, void *event_data)
{
   esp_mqtt_event_handle_t event = event_data;
   switch ((esp_mqtt_event_id_t)event_id) {
       case MQTT_EVENT_CONNECTED:
           ESP_LOGI(TAG, "Connecte au Broker MQTT (TLS) !");
           client_mqtt = event->client;
           esp_mqtt_client_subscribe(event->client, "coffre/commande", 0);
           esp_mqtt_client_subscribe(event->client, "coffre/alerte", 0);
           publier_etat("FERME");                       // etat initial
           break;
       case MQTT_EVENT_DATA:
           ESP_LOGI(TAG, "Message recu sur %.*s: %.*s",
                    event->topic_len, event->topic, event->data_len, event->data);
           if (strncmp(event->topic, "coffre/alerte", event->topic_len) == 0) {
               if (strncmp(event->data, "ALERTE_DDOS", event->data_len) == 0) {
                   if (!etat_alerte) ESP_LOGW(TAG, "ALERTE DDOS RECUE !");
                   etat_alerte = 1;
               } else if (strncmp(event->data, "FIN_ALERTE", event->data_len) == 0) {
                   ESP_LOGI(TAG, "FIN DE L'ALERTE.");
                   etat_alerte = 0;
                   gpio_set_level(LED_ORANGE_PIN, 0);
               }
           } else if (strncmp(event->topic, "coffre/commande", event->topic_len) == 0) {
               int64_t maintenant_ms = esp_timer_get_time() / 1000;
               if (maintenant_ms < fin_verrouillage_ms) {
                   ESP_LOGW(TAG, "COMMANDE IGNOREE : COFFRE VERROUILLE (MQTT)");
                   clignoter_orange(3);
                   return;
               }
               // Commande FERMER (bouton de l'interface) : a traiter AVANT la
               // comparaison du mot de passe, sinon "FERMER" serait compte
               // comme un mauvais code. Referme immediatement (interrompt les 5s).
               if (event->data_len == strlen("FERMER") &&
                   memcmp(event->data, "FERMER", strlen("FERMER")) == 0) {
                   ESP_LOGI(TAG, "Commande FERMER recue");
                   fermer_coffre();
                   return;
               }
               if (event->data_len == strlen(MOT_DE_PASSE_SECRET) &&
                   memcmp(event->data, MOT_DE_PASSE_SECRET, strlen(MOT_DE_PASSE_SECRET)) == 0) {
                   compteur_echecs_mdp = 0;
                   ouvrir_coffre();
               } else {
                   compteur_echecs_mdp++;
                   ESP_LOGW(TAG, "MOT DE PASSE MQTT INCORRECT ! (echec %d/%d)",
                            compteur_echecs_mdp, SEUIL_ECHECS_MOT_DE_PASSE);

                   // La Verte reste allumee (ferme), la Rouge eteinte, l'Orange clignote 3 fois
                   gpio_set_level(LED_VERTE_PIN, 1);
                   gpio_set_level(LED_ROUGE_PIN, 0);
                   clignoter_orange(3);

                   if (compteur_echecs_mdp >= SEUIL_ECHECS_MOT_DE_PASSE) {
                       fin_verrouillage_ms = maintenant_ms + DUREE_BLOCAGE_MS;
                       compteur_echecs_mdp = 0;
                       ESP_LOGE(TAG, "TROP D'ECHECS MQTT : COFFRE VERROUILLE 30s");
                   }
               }
           }
           break;
       default: break;
   }
}


static void tache_led_orange(void *pvParameters)
{
   bool led_on = false;
   while (1) {
       if (etat_alerte) {
           led_on = !led_on;
           gpio_set_level(LED_ORANGE_PIN, led_on ? 1 : 0);
           vTaskDelay(pdMS_TO_TICKS(PERIODE_CLIGNOTEMENT_MS));
       } else {
           if (led_on) { led_on = false; gpio_set_level(LED_ORANGE_PIN, 0); }
           vTaskDelay(pdMS_TO_TICKS(100));
       }
   }
}


// ================= CLAVIER =================
static void init_clavier(void)
{
   for (int i = 0; i < NB_LIGNES_CLAVIER; i++) {
       gpio_set_direction(PINS_LIGNES_CLAVIER[i], GPIO_MODE_OUTPUT);
       gpio_set_level(PINS_LIGNES_CLAVIER[i], 1);
   }
   for (int j = 0; j < NB_COLONNES_CLAVIER; j++) {
       gpio_set_direction(PINS_COLONNES_CLAVIER[j], GPIO_MODE_INPUT);
       gpio_set_pull_mode(PINS_COLONNES_CLAVIER[j], GPIO_PULLUP_ONLY);
   }
}


static char scanner_clavier(void)
{
   char touche = 0;
   for (int i = 0; i < NB_LIGNES_CLAVIER; i++) {
       for (int k = 0; k < NB_LIGNES_CLAVIER; k++)
           gpio_set_level(PINS_LIGNES_CLAVIER[k], (k == i) ? 0 : 1);
       esp_rom_delay_us(1000);
       for (int j = 0; j < NB_COLONNES_CLAVIER; j++) {
           if (gpio_get_level(PINS_COLONNES_CLAVIER[j]) == 0) {
               touche = TOUCHES_CLAVIER[i][j];
               break;
           }
       }
       if (touche != 0) break;
   }
   for (int k = 0; k < NB_LIGNES_CLAVIER; k++)
       gpio_set_level(PINS_LIGNES_CLAVIER[k], 1);
   return touche;
}


static void traiter_code_clavier(const char *code_saisi)
{
   int64_t maintenant_ms = esp_timer_get_time() / 1000;
   if (maintenant_ms < fin_verrouillage_clavier_ms) {
       ESP_LOGW(TAG, "CLAVIER IGNORE : VERROUILLE");
       clignoter_orange(3);
       return;
   }
   if (strcmp(code_saisi, MOT_DE_PASSE_CLAVIER) == 0) {
       compteur_echecs_clavier = 0;
       ouvrir_coffre();
   } else {
       compteur_echecs_clavier++;
       ESP_LOGW(TAG, "CLAVIER : CODE INCORRECT ! (echec %d/%d)",
                compteur_echecs_clavier, SEUIL_ECHECS_CLAVIER);

       // La Verte reste allumee (ferme), la Rouge eteinte, l'Orange clignote 3 fois
       gpio_set_level(LED_VERTE_PIN, 1);
       gpio_set_level(LED_ROUGE_PIN, 0);
       clignoter_orange(3);

       if (compteur_echecs_clavier >= SEUIL_ECHECS_CLAVIER) {
           fin_verrouillage_clavier_ms = maintenant_ms + DUREE_BLOCAGE_CLAVIER_MS;
           compteur_echecs_clavier = 0;
           ESP_LOGE(TAG, "CLAVIER : TROP D'ECHECS, VERROUILLE 30s");
       }
   }
}


static void tache_clavier(void *pvParameters)
{
   char saisie[TAILLE_SAISIE_CLAVIER + 1] = {0};
   int longueur_saisie = 0;
   char derniere_touche = 0;
   init_clavier();
   while (1) {
       char touche = scanner_clavier();
       if (touche != 0 && touche != derniere_touche) {
           if (touche == TOUCHE_VALIDER) {          // 'D' valide
               saisie[longueur_saisie] = '\0';
               ESP_LOGI(TAG, "CLAVIER : validation (code = %s)", saisie);
               traiter_code_clavier(saisie);
               longueur_saisie = 0; saisie[0] = '\0';
           } else if (touche == TOUCHE_EFFACER) {   // 'C' efface
               ESP_LOGI(TAG, "CLAVIER : saisie effacee");
               longueur_saisie = 0; saisie[0] = '\0';
           } else if (longueur_saisie < TAILLE_SAISIE_CLAVIER) {
               saisie[longueur_saisie++] = touche;
           }
       }
       derniere_touche = touche;
       vTaskDelay(pdMS_TO_TICKS(50));
   }
}


// ================= WIFI =================
static void wifi_event_handler(void *arg, esp_event_base_t event_base,
                              int32_t event_id, void *event_data)
{
   if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
       esp_wifi_connect();
   } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
       esp_wifi_connect();
       ESP_LOGI(TAG, "Reconnexion Wi-Fi...");
   } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
       ESP_LOGI(TAG, "Wi-Fi connecte !");
   }
}


// ================= MAIN =================
void app_main(void)
{
   esp_err_t ret = nvs_flash_init();
   if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
       ESP_ERROR_CHECK(nvs_flash_erase());
       ret = nvs_flash_init();
   }
   ESP_ERROR_CHECK(ret);


   gpio_set_direction(LED_VERTE_PIN, GPIO_MODE_OUTPUT);
   gpio_set_direction(LED_ROUGE_PIN, GPIO_MODE_OUTPUT);
   gpio_set_direction(LED_ORANGE_PIN, GPIO_MODE_OUTPUT);


   // Etat initial : Verte allumee (ferme), Rouge et Orange eteintes
   gpio_set_level(LED_VERTE_PIN, 1);
   gpio_set_level(LED_ROUGE_PIN, 0);
   gpio_set_level(LED_ORANGE_PIN, 0);


   ledc_timer_config_t ledc_timer = {
       .speed_mode = LEDC_LOW_SPEED_MODE, .timer_num = LEDC_TIMER_0,
       .duty_resolution = LEDC_TIMER_13_BIT, .freq_hz = 50, .clk_cfg = LEDC_AUTO_CLK
   };
   ESP_ERROR_CHECK(ledc_timer_config(&ledc_timer));
   ledc_channel_config_t ledc_channel = {
       .speed_mode = LEDC_LOW_SPEED_MODE, .channel = LEDC_CHANNEL_0,
       .timer_sel = LEDC_TIMER_0, .intr_type = LEDC_INTR_DISABLE,
       .gpio_num = SERVO_PIN, .duty = 0, .hpoint = 0
   };
   ESP_ERROR_CHECK(ledc_channel_config(&ledc_channel));
   set_servo_angle(ANGLE_INITIAL);


   xTaskCreate(tache_led_orange, "led_orange", 2048, NULL, 5, NULL);
   xTaskCreate(tache_clavier, "clavier", 3072, NULL, 5, NULL);
   xTaskCreate(tache_auto_fermeture, "auto_ferm", 2048, NULL, 5, NULL);


   ESP_ERROR_CHECK(esp_netif_init());
   ESP_ERROR_CHECK(esp_event_loop_create_default());
   esp_netif_create_default_wifi_sta();
   wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
   ESP_ERROR_CHECK(esp_wifi_init(&cfg));
   ESP_ERROR_CHECK(esp_event_handler_instance_register(
       WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL, NULL));
   ESP_ERROR_CHECK(esp_event_handler_instance_register(
       IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL, NULL));
   wifi_config_t wifi_config = { .sta = { .ssid = WIFI_SSID, .password = WIFI_PASS } };
   ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
   ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
   ESP_ERROR_CHECK(esp_wifi_start());


   // ===== MQTT sur TLS : trafic chiffre, illisible par Wireshark =====
   esp_mqtt_client_config_t mqtt_cfg = {
       .broker.address.uri = MQTT_BROKER_URI,                 // mqtts://...:8883
       .credentials.username = MQTT_USERNAME,
       .credentials.authentication.password = MQTT_PASSWORD,
       .broker.verification.certificate = ca_cert_pem,       // certificat CA (TLS)
       .broker.verification.skip_cert_common_name_check = true,
   };
   esp_mqtt_client_handle_t client = esp_mqtt_client_init(&mqtt_cfg);
   ESP_ERROR_CHECK(esp_mqtt_client_register_event(
       client, ESP_EVENT_ANY_ID, mqtt_event_handler, NULL));
   ESP_ERROR_CHECK(esp_mqtt_client_start(client));
}