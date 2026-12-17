import io
import tkinter as tk
from tkinter import ttk, messagebox
from contextlib import redirect_stdout

from main import diagnostiquer, prouver, R
from traduction import traduire

fenetre = tk.Tk()
fenetre.title("Système expert : vulnérabilités serveur")
champs = {}


def ajouter(nom, libelle, widget, variable):
    ligne = len(champs)
    tk.Label(fenetre, text=libelle).grid(row=ligne, column=0, sticky="w", padx=10)
    widget.grid(row=ligne, column=1, sticky="w", padx=10, pady=1)
    champs[nom] = variable


def texte(nom, libelle, defaut=""):
    v = tk.StringVar(value=defaut)
    ajouter(nom, libelle, tk.Entry(fenetre, textvariable=v, width=30), v)


def liste(nom, libelle, valeurs):
    v = tk.StringVar(value=valeurs[0])
    ajouter(nom, libelle, ttk.Combobox(fenetre, textvariable=v, values=valeurs,
                                       state="readonly", width=27), v)


def case(nom, libelle):
    v = tk.BooleanVar()
    ajouter(nom, libelle, tk.Checkbutton(fenetre, variable=v), v)


texte("ports_ouverts", "Ports ouverts (ex : 22, 80)")
texte("ports_necessaires", "Ports nécessaires")
liste("serveur_web", "Serveur web", ["aucun", "apache", "nginx"])
texte("version_web", "Version web (ex : 2.4.49)")
texte("version_ssh", "Version OpenSSH (ex : 7.4)")
texte("version_mysql", "Version MySQL (ex : 5.7)")
case("https", "HTTPS actif")
liste("certificat", "Certificat", ["absent", "valide", "expire"])
texte("port_ssh", "Port SSH", "22")
liste("auth_ssh", "Authentification SSH", ["cle", "mot_de_passe"])
liste("protocole_ssh", "Protocole SSH", ["2", "1"])
case("root_login", "Root login autorisé")
case("fichier_777", "Fichier en 777")
case("cle_privee_accessible", "Clé privée accessible")
case("logs_accessibles", "Logs accessibles")

resultat = tk.Text(fenetre, width=80, height=18)


def analyser():
    try:
        faits = traduire({nom: v.get() for nom, v in champs.items()})
    except ValueError:
        messagebox.showerror("Saisie invalide",
                             "Vérifiez les ports (22, 80) et les versions (2.4.49).")
        return
    sortie = io.StringIO()
    with redirect_stdout(sortie):
        diagnostiquer(faits)
        print("\nChaînage arrière :")
        for H in ['vulnerabilite_critique', 'configuration_dangereuse']:
            reponse = "prouvé" if prouver(faits, R, H) else "non prouvé"
            print(" ", H, ":", reponse)
    resultat.delete("1.0", tk.END)
    resultat.insert(tk.END, sortie.getvalue())


ligne = len(champs)
tk.Button(fenetre, text="Analyser", command=analyser).grid(
    row=ligne, column=0, columnspan=2, pady=8)
resultat.grid(row=ligne + 1, column=0, columnspan=2, padx=10, pady=10)

fenetre.mainloop()