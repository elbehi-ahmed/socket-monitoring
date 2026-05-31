"""
Client de Monitoring Réseau - Agent Local
Architecture Client-Serveur TCP
"""
import socket
import time
import logging
import random

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] [AGENT] %(message)s',
    datefmt='%H:%M:%S'
)

# --- CHANGEMENT : T=10s par défaut ---
server_port=5555
server_ip='127.0.0.1'
interval = 1

def get_cpu_percent():
    try:
        import psutil
        return psutil.cpu_percent(interval=1)
    except ImportError:
        return round(random.uniform(5.0, 95.0), 2)

def get_ram_mb():
    try:
        import psutil
        mem = psutil.virtual_memory()
        return round(mem.used / (1024 * 1024), 2)
    except ImportError:
        return round(random.uniform(512.0, 8192.0), 2)

def send_message(sock, message):
    sock.sendall((message + "\n").encode('utf-8'))
    response = sock.recv(1024).decode('utf-8').strip()
    return response

def run_agent(agent_id, hostname, server_host, server_port, interval):
    logging.info(f"Démarrage de l'agent '{agent_id}' sur '{hostname}'")
    logging.info(f"Connexion à {server_host}:{server_port} | Intervalle : {interval}s")

    try:
        # Utilisation du try...finally pour assurer le BYE
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((server_host, server_port))
        logging.info("Connecté au serveur.")

        # ── 1. Enregistrement ────────────────────────────
        hello_msg = f"HELLO {agent_id} {hostname}"
        response  = send_message(sock, hello_msg)
        logging.info(f"HELLO → {response}")

        if response != "OK":
            logging.error(f"Erreur d'enregistrement : {response}. Arrêt.")
            sock.close()
            return

        try:
            # ── 2. Envoi périodique des rapports ─────────────
            while True:
                cpu       = get_cpu_percent()
                ram       = get_ram_mb()
                timestamp = int(time.time())

                report_msg = f"REPORT {agent_id} {timestamp} {cpu} {ram}"
                response   = send_message(sock, report_msg)
                logging.info(f"REPORT CPU={cpu}% RAM={ram}MB → {response}")
                
                # Si le serveur renvoie une erreur (strike), on s'arrête
                if response.startswith("ERROR"):
                    logging.error(f"Le serveur a rejeté le rapport : {response}")
                    break

                time.sleep(interval)
        except KeyboardInterrupt:
            logging.info("Interruption manuelle. Tentative de déconnexion propre...")
        finally:
            # ── 3. Déconnexion propre ────────────────────────
            try:
                response = send_message(sock, f"BYE {agent_id}")
                logging.info(f"BYE → {response}")
            except Exception as e:
                pass # Le serveur a peut-être déjà fermé la connexion
            sock.close()

    except ConnectionRefusedError:
        logging.error(f"Impossible de se connecter à {server_host}:{server_port}.")
    except Exception as e:
        logging.error(f"Erreur inattendue : {e}")

# --- CHANGEMENT : Remplacement de argparse par input() ---
def main():
    print("=== Configuration de l'Agent de Monitoring ===")
    agent_id = input("Identifiant de l'agent [agent1] : ").strip() or "agent1"
    host_name = input("Nom de la machine [PC-LAB] : ").strip() or "PC-LAB"
    

    print("\n--- Démarrage ---")
    run_agent(agent_id, host_name, server_ip, server_port, interval)

if __name__ == "__main__":
    main()