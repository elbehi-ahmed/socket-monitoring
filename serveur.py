"""
Serveur de Monitoring Réseau - Collecteur Central
Architecture Client-Serveur TCP
Sécurisé Anti-DoS (Tolérance 3 erreurs, Ban 1 minute, 1 Connexion/IP)
"""

import socket
import threading
import time
import logging
import collections

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] [SERVEUR] %(message)s',
    datefmt='%H:%M:%S'
)

HOST = '0.0.0.0'
PORT = 5555

T                  = 10
INACTIVITY_TIMEOUT = 3 * T

RATE_LIMIT          = 5
RATE_LIMIT_INTERVAL = 10
MAX_VIOLATIONS      = 3
BAN_DURATION        = 60
TOLERANCE_TS        = 10

agents_lock = threading.Lock()
agents = {}

security_lock   = threading.Lock()
connected_ips   = set()
ip_violations   = collections.defaultdict(int)
blacklist       = {}
client_requests = collections.defaultdict(list)

last_alert     = {}
ALERT_COOLDOWN = 300

stop_event = threading.Event()

# ─────────────────────────────────────────────
# Utilitaires
# ─────────────────────────────────────────────

def add_violation(ip):
    ip_violations[ip] += 1
    if ip_violations[ip] > MAX_VIOLATIONS:
        blacklist[ip] = time.time() + BAN_DURATION
        logging.warning(f"[SECURITE] IP {ip} bannie pour {BAN_DURATION}s.")
        return True
    return False

def is_rate_limited(client_ip):
    now = time.time()
    client_requests[client_ip] = [
        r for r in client_requests[client_ip] if now - r < RATE_LIMIT_INTERVAL
    ]
    if len(client_requests[client_ip]) >= RATE_LIMIT:
        return True
    client_requests[client_ip].append(now)
    return False

def send_alert_email(agent_id, cpu_pct):
    now = time.time()
    if now - last_alert.get(agent_id, 0) < ALERT_COOLDOWN:
        return
    last_alert[agent_id] = now
    logging.info(f"Alerte email (simulée) pour {agent_id} (CPU={cpu_pct:.2f}%)")

# ─────────────────────────────────────────────
# Thread statistiques
# ─────────────────────────────────────────────

def print_statistics():
    """
    stop_event.wait(T) :
      - retourne False après T secondes  → on affiche les stats normalement
      - retourne True  immédiatement     → arrêt demandé, on sort sans afficher
    """
    while True:
        triggered = stop_event.wait(timeout=T)
        if triggered:
            break

        with agents_lock:
            now      = time.time()
            inactifs = [aid for aid, info in agents.items()
                        if now - info['last_seen'] > INACTIVITY_TIMEOUT]
            for aid in inactifs:
                try:
                    agents[aid]['conn'].close()
                except Exception:
                        pass
                del agents[aid]
                logging.info(f"Agent {aid} supprimé (inactif > {INACTIVITY_TIMEOUT}s).")
            count    = len(agents)
            avg_cpu  = sum(a['cpu'] for a in agents.values()) / count if count else 0.0
            avg_ram  = sum(a['ram'] for a in agents.values()) / count if count else 0.0
            snapshot = list(agents.items())

        logging.info("=" * 50)
        logging.info("  STATISTIQUES GLOBALES")
        logging.info(f"  Agents actifs : {count}")
        logging.info(f"  CPU moyen     : {avg_cpu:.2f}%")
        logging.info(f"  RAM moyenne   : {avg_ram:.2f} MB")
        for aid, info in snapshot:
            logging.info(f"    → {aid} @ {info['hostname']} | CPU: {info['cpu']}% | RAM: {info['ram']} MB")
        logging.info("=" * 50)

    logging.info("Thread statistiques arrêté.")

# ─────────────────────────────────────────────
# Traitement des messages
# ─────────────────────────────────────────────

def process_message(message, addr,conn):
    parts = message.strip().split()
    if not parts:
        return "ERROR message vide"
    cmd = parts[0].upper()

    if cmd == "HELLO":
        if len(parts) != 3:
            return "ERROR format invalide. Attendu: HELLO <agent_id> <hostname>"
        agent_id, hostname = parts[1], parts[2]
        with agents_lock:
            if agent_id in agents:
                return "ERROR agent déjà connecté"
            agents[agent_id] = {
                'hostname': hostname,
                'cpu': 0.0,
                'ram': 0.0,
                'last_seen': time.time(),
                'conn':conn
            }
        return "OK"

    elif cmd == "REPORT":
        if len(parts) != 5:
            return "ERROR format invalide. Attendu: REPORT <agent_id> <timestamp> <cpu_pct> <ram_mb>"
        agent_id = parts[1]
        try:
            ts  = int(parts[2])
            cpu = float(parts[3])
            ram = float(parts[4])
        except ValueError:
            return "ERROR valeurs numériques invalides"
        if abs(time.time() - ts) > TOLERANCE_TS:
            return f"ERROR timestamp invalide (tolérance {TOLERANCE_TS}s)"
        if not (0 <= cpu <= 100):
            return "ERROR cpu_pct doit être entre 0 et 100"
        if ram < 0:
            return "ERROR ram_mb doit être >= 0"
        with agents_lock:
            if agent_id not in agents:
                return "ERROR agent non enregistré. Envoyez HELLO d'abord"
            agents[agent_id].update({'cpu': cpu, 'ram': ram, 'last_seen': time.time()})
        if cpu > 95.0:
            threading.Thread(target=send_alert_email, args=(agent_id, cpu), daemon=True).start()
        return "OK"

    elif cmd == "BYE":
        if len(parts) != 2:
            return "ERROR format invalide. Attendu: BYE <agent_id>"
        with agents_lock:
            agents.pop(parts[1], None)
        return "OK"

    else:
        return f"ERROR commande inconnue '{cmd}'"

# ─────────────────────────────────────────────
# Gestion d'un client
# ─────────────────────────────────────────────

def handle_client(conn, addr):
    client_ip = addr[0]
    current_agent_id = None

    with security_lock:
        if client_ip in blacklist:
            if time.time() < blacklist[client_ip]:
                conn.close()
                return
            del blacklist[client_ip]
            ip_violations[client_ip] = 0
            logging.info(f"[SECURITE] Fin du ban pour {client_ip}.")

    with security_lock:
        if client_ip in connected_ips:
            add_violation(client_ip)
            try:
                conn.sendall(b"ERROR Une seule connexion autorisee par machine\n")
            except Exception:
                pass
            conn.close()
            return
        connected_ips.add(client_ip)

    logging.info(f"Nouvelle connexion de {addr}")
    try:
        buffer = ""
        stop = False

        while not stop_event.is_set() and not stop:
            data = conn.recv(1024).decode('utf-8')
            buffer += data

            if not data:
                break

            with security_lock:
                if is_rate_limited(client_ip):
                    conn.sendall(b"ERROR depassement du taux limite\n")
                    add_violation(client_ip)
                    stop = True
                    break

            while '\n' in buffer:
                msg, buffer = buffer.split('\n', 1)
                msg = msg.strip()

                response = process_message(msg, addr, conn)
                conn.sendall((response + "\n").encode('utf-8'))

                if msg.upper().startswith("HELLO") and response == "OK":
                    parts = msg.split()
                    if len(parts) >= 2:
                        current_agent_id = parts[1]

                if response.startswith("ERROR"):
                    with security_lock:
                        add_violation(client_ip)
                    stop = True
                    break

    except ConnectionResetError:
        logging.warning(f"Connexion réinitialisée par {addr}")
    except Exception as e:
        if not stop_event.is_set():
            logging.error(f"Erreur client {addr}: {e}")
    finally:
        with security_lock:
            connected_ips.discard(client_ip)
            if current_agent_id and current_agent_id in agents:
                del agents[current_agent_id]
                logging.info(f"Agent retiré : {current_agent_id}")

        conn.close()
        logging.info(f"Connexion fermée : {addr}")

# ─────────────────────────────────────────────
# Point d'entrée
# ─────────────────────────────────────────────

def main():
    logging.info(f"Démarrage du serveur sur {HOST}:{PORT}")
    logging.info(f"T={T}s | Timeout inactivité={INACTIVITY_TIMEOUT}s | Tolérance TS={TOLERANCE_TS}s")

    stats_thread = threading.Thread(target=print_statistics, daemon=True)
    stats_thread.start()

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((HOST, PORT))
    server_sock.listen(10)
    server_sock.settimeout(1.0)
    logging.info("Serveur en écoute... (Ctrl+C pour arrêter)")

    try:
        while not stop_event.is_set():
            try:
                conn, addr = server_sock.accept()
                threading.Thread(
                    target=handle_client, args=(conn, addr), daemon=True
                ).start()
            except socket.timeout:
                # NE PAS faire 'continue' ici — c'est là que le KeyboardInterrupt
                # était levé dans l'ancienne version. On fait 'pass' et on
                # reboucle naturellement sur 'while not stop_event.is_set()'.
                pass
            except OSError:
                break  # Socket fermée pendant l'arrêt → normal

    except KeyboardInterrupt:
        logging.info("Ctrl+C reçu.")

    finally:
        # GARANTI dans tous les cas (Ctrl+C Spyder, Ctrl+C terminal, exception)
        logging.info("Arrêt en cours...")
        stop_event.set()              # Réveille immédiatement le thread stats
        server_sock.close()           # Libère le port
        stats_thread.join(timeout=3)  # Attend la fin du thread (max 3s)
        logging.info("Serveur arrêté proprement.")

if __name__ == "__main__":
    main()
