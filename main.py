R = [
    # Ports
    [['port_21_ouvert'], 'protocole_non_chiffre'],
    [['port_23_ouvert'], 'protocole_non_chiffre'],
    [['protocole_non_chiffre'], 'configuration_dangereuse'],
    [['port_3306_ouvert'], 'base_exposee'],
    [['base_exposee'], 'vulnerabilite_critique'],
    [['port_inutile_ouvert'], 'configuration_dangereuse'],

    # SSH
    [['port_ssh_ouvert'], 'ssh_expose'],
    [['ssh_expose', 'auth_mot_de_passe'], 'configuration_dangereuse'],
    [['root_login'], 'configuration_dangereuse'],
    [['ssh_expose', 'root_login', 'auth_mot_de_passe'], 'vulnerabilite_critique'],
    [['protocole_ssh_1'], 'vulnerabilite_critique'],

    # Versions
    [['apache_inferieur_2_4_51'], 'vulnerabilite_critique'],
    [['apache_2_4_51_a_2_4_71'], 'configuration_dangereuse'],
    [['nginx_inferieur_1_30_7'], 'vulnerabilite_critique'],
    [['nginx_1_30_7_ou_1_30_8'], 'configuration_dangereuse'],
    [['openssh_8_5_a_9_7'], 'vulnerabilite_critique'],
    [['openssh_inferieur_8_5'], 'configuration_dangereuse'],
    [['mysql_inferieur_8_4'], 'configuration_dangereuse'],

    # SSL/TLS
    [['web_sans_https'], 'configuration_dangereuse'],
    [['certificat_expire'], 'configuration_dangereuse'],

    # Permissions
    [['fichier_777'], 'vulnerabilite_critique'],
    [['cle_privee_accessible'], 'vulnerabilite_critique'],
    [['logs_accessibles'], 'configuration_dangereuse'],
]

actions = {
    'port_21_ouvert': 'Remplacer FTP par SFTP',
    'port_23_ouvert': 'Remplacer Telnet par SSH',
    'port_3306_ouvert': 'Fermer le port 3306 au réseau',
    'port_inutile_ouvert': 'Fermer le port inutile',
    'auth_mot_de_passe': "Forcer l'authentification par clé",
    'root_login': 'Désactiver le root login',
    'protocole_ssh_1': 'Passer au protocole SSH 2',
    'apache_inferieur_2_4_51': 'Mettre à jour Apache',
    'apache_2_4_51_a_2_4_71': 'Mettre à jour Apache',
    'nginx_inferieur_1_30_7': 'Mettre à jour Nginx',
    'nginx_1_30_7_ou_1_30_8': 'Mettre à jour Nginx',
    'openssh_8_5_a_9_7': 'Mettre à jour OpenSSH',
    'openssh_inferieur_8_5': 'Mettre à jour OpenSSH',
    'mysql_inferieur_8_4': 'Mettre à jour MySQL',
    'web_sans_https': 'Activer HTTPS',
    'certificat_expire': 'Renouveler le certificat SSL',
    'fichier_777': 'Restreindre les permissions du fichier',
    'cle_privee_accessible': "Restreindre l'accès à la clé (600)",
    'logs_accessibles': "Restreindre l'accès aux logs",
}


def satisfaisable(r, faits):
    return all(c in faits for c in r[0])


def chainage_avant(faits_initiaux, R):
    faits = list(faits_initiaux)
    utilisees = []
    nouveau = True
    while nouveau:
        nouveau = False
        for i, r in enumerate(R, start=1):
            if i not in utilisees and satisfaisable(r, faits):
                utilisees.append(i)
                nouveau = True
                if r[1] not in faits:
                    faits.append(r[1])
    return faits, utilisees


def prouver(faits_initiaux, R, H):
    if H in faits_initiaux:
        return True
    for r in R:
        if r[1] == H and all(prouver(faits_initiaux, R, c) for c in r[0]):
            return True
    return False


def diagnostiquer(faits_initiaux):
    faits, utilisees = chainage_avant(faits_initiaux, R)

    if 'vulnerabilite_critique' in faits:
        print("Niveau : VULNÉRABILITÉ CRITIQUE")
    elif 'configuration_dangereuse' in faits:
        print("Niveau : CONFIGURATION DANGEREUSE")
    else:
        print("Niveau : CONFIGURATION ACCEPTABLE")

    print("\nRaisonnement :")
    for i in utilisees:
        conditions, conclusion = R[i - 1]
        print(f"  R{i} : SI {' ET '.join(conditions)} ALORS {conclusion}")

    print("\nActions recommandées :")
    for f in faits_initiaux:
        if f in actions:
            print("  -", actions[f])


if __name__ == "__main__":
    faits_test = ['port_ssh_ouvert', 'auth_mot_de_passe', 'fichier_777']
    diagnostiquer(faits_test)

    print("\nChaînage arrière :")
    for H in ['vulnerabilite_critique', 'base_exposee']:
        if prouver(faits_test, R, H):
            print(" ", H, ": prouvé")
        else:
            print(" ", H, ": non prouvé")