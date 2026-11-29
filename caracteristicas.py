"""Características que usa el modelo de ML.

Solo se mira el DOMINIO REGISTRADO (por ejemplo "unam" + "mx" en
https://www.unam.mx/noticias). En el dataset PhiUSIIL todas las URLs
legítimas son páginas de inicio "https://www.<dominio>": ninguna trae ruta,
subdominio ni http. Si el modelo viera esas partes aprendería que "tener
ruta" o "no usar https" significa estafa. Esas partes se revisan con reglas
en senales.py.
"""
import math
import re
from collections import Counter
from urllib.parse import urlparse

import tldextract

PALABRAS_SOSPECHOSAS = ["login", "verify", "secure", "account", "update",
                        "banco", "premio", "gratis", "bloqueada", "urgente"]

# Terminaciones baratas que se usan mucho en campañas de phishing
TLD_SOSPECHOSOS = {"xyz", "top", "club", "online", "site", "icu", "buzz", "tk", "ml",
                   "ga", "cf", "gq", "work", "live", "click", "link", "rest", "fit",
                   "cyou", "monster", "sbs", "cfd", "shop", "store", "vip", "loan"}

VOCALES = set("aeiou")


def entropia(texto):
    """Entropía de Shannon: qué tan 'aleatorio' se ve un texto (k8x2qz da alto)."""
    if not texto:
        return 0.0
    total = len(texto)
    return -sum(n / total * math.log2(n / total) for n in Counter(texto).values())


def _host(url):
    url = url.strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", url, flags=re.IGNORECASE):
        url = "http://" + url
    return (urlparse(url).hostname or "").lower()


def extraer_caracteristicas(url):
    host = _host(url)
    es_ip = bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))
    ext = tldextract.extract(host)
    nombre = host if es_ip else ext.domain        # "unam", "g00gle-login"
    tld = ext.suffix.rsplit(".", 1)[-1] if ext.suffix else ""
    letras = [c for c in nombre if c.isalpha()]

    return {
        "usa_ip": int(es_ip),
        "longitud_nombre": len(nombre),
        "num_guiones": nombre.count("-"),
        "num_digitos": sum(c.isdigit() for c in nombre),
        "proporcion_vocales": round(sum(c in VOCALES for c in letras) / len(letras), 4)
                              if letras else 0.0,
        "entropia_nombre": round(entropia(nombre), 4),
        "tld_sospechoso": int(tld in TLD_SOSPECHOSOS),
        "longitud_tld": len(ext.suffix),
        "palabras_sospechosas": sum(p in nombre for p in PALABRAS_SOSPECHOSAS),
    }


def cargar_modelo(ruta="modelo.joblib"):
    """Carga el modelo y avisa si se entrenó con otras características."""
    import joblib
    modelo = joblib.load(ruta)
    esperadas = list(extraer_caracteristicas("http://ejemplo.com"))
    entrenadas = list(getattr(modelo, "feature_names_in_", []))
    if entrenadas != esperadas:
        raise SystemExit(f"{ruta} se entrenó con otras características. "
                         "Vuelve a entrenarlo con: python entrenar.py")
    return modelo


if __name__ == "__main__":
    for u in ["https://www.google.com",
              "http://192.168.1.5/login-verify-account.php",
              "http://banco-seguro-premio-gratis.xyz/update"]:
        print(u)
        print(extraer_caracteristicas(u))
        print()
