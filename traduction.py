# Traduit la saisie de l'administrateur en faits pour le moteur

def lire_ports(texte):
    """'22, 80' -> {22, 80}"""
    ports = {int(p) for p in texte.split(",") if p.strip()}
    if any(p < 1 or p > 65535 for p in ports):
        raise ValueError("port hors limites")
    return ports


def lire_version(texte):
    """'2.4.49' -> (2, 4, 49) ; champ vide -> None"""
    texte = texte.strip()
    if not texte:
        return None
    return tuple(int(x) for x in texte.split("."))


def traduire(s):
    faits = []
    ouverts = lire_ports(s["ports_ouverts"])
    necessaires = lire_ports(s["ports_necessaires"])
    port_ssh = int(s["port_ssh"])

    for p in (21, 23, 3306):
        if p in ouverts:
            faits.append(f"port_{p}_ouvert")
    if ouverts - necessaires:
        faits.append("port_inutile_ouvert")
    if port_ssh in ouverts:
        faits.append("port_ssh_ouvert")

    web = lire_version(s["version_web"])
    if web and s["serveur_web"] == "apache":
        if web < (2, 4, 51):
            faits.append("apache_inferieur_2_4_51")
        elif web < (2, 4, 72):
            faits.append("apache_2_4_51_a_2_4_71")
    if web and s["serveur_web"] == "nginx":
        # deux branches : 1.30.x (stable) et 1.31.x (mainline)
        if web < (1, 30, 7) or (1, 31) <= web < (1, 31, 9):
            faits.append("nginx_inferieur_1_30_7")
        elif web < (1, 30, 9) or (1, 31) <= web < (1, 31, 11):
            faits.append("nginx_1_30_7_ou_1_30_8")

    ssh = lire_version(s["version_ssh"])
    if ssh:
        if ssh < (8, 5):
            faits.append("openssh_inferieur_8_5")
        elif ssh < (9, 8):
            faits.append("openssh_8_5_a_9_7")

    mysql = lire_version(s["version_mysql"])
    if mysql and mysql < (8, 4):
        faits.append("mysql_inferieur_8_4")

    if s["serveur_web"] != "aucun" and not s["https"]:
        faits.append("web_sans_https")
    if s["certificat"] == "expire":
        faits.append("certificat_expire")
    if s["auth_ssh"] == "mot_de_passe":
        faits.append("auth_mot_de_passe")
    if s["protocole_ssh"] == "1":
        faits.append("protocole_ssh_1")

    for nom in ("root_login", "fichier_777", "cle_privee_accessible", "logs_accessibles"):
        if s[nom]:
            faits.append(nom)
    return faits