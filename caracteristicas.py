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


def entropia(texto):
    """Entropía de Shannon: qué tan 'aleatorio' se ve un texto (k8x2qz.top da alto)."""
    if not texto:
        return 0.0
    total = len(texto)
    return -sum(n / total * math.log2(n / total) for n in Counter(texto).values())


def extraer_caracteristicas(url):
    # Quitamos el "www." para que el modelo no use ese atajo
    url = re.sub(r"^(https?://)www\.", r"\1", url.strip(), flags=re.IGNORECASE)

    parsed = urlparse(url)
    ext = tldextract.extract(url)
    dominio = parsed.hostname or ""   # sin puerto ni usuario
    ultimo_tld = ext.suffix.rsplit(".", 1)[-1].lower() if ext.suffix else ""

    return {
        "longitud_url": len(url),
        "usa_https": int(parsed.scheme == "https"),
        "usa_ip": int(bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", dominio))),
        "num_guiones": dominio.count("-"),
        "num_subdominios": len(ext.subdomain.split(".")) if ext.subdomain else 0,
        "tiene_arroba": int("@" in url),
        "num_puntos": url.count("."),
        "palabras_sospechosas": sum(p in url.lower() for p in PALABRAS_SOSPECHOSAS),
        "entropia_dominio": round(entropia(ext.domain.lower()), 4),
        "tld_sospechoso": int(ultimo_tld in TLD_SOSPECHOSOS),
        "num_digitos": sum(c.isdigit() for c in url),
        "profundidad_ruta": len([p for p in parsed.path.split("/") if p]),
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
