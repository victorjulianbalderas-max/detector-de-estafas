"""Señales de alerta basadas en reglas que complementan al modelo de ML.

Cada señal es un diccionario con:
    codigo:   identificador corto (p. ej. "imitacion")
    gravedad: "alta" o "media"
    mensaje:  explicación en español para mostrar al usuario
"""
import re
import unicodedata
from datetime import datetime, timezone
from urllib.parse import urlparse

import tldextract

DOMINIOS_CONFIABLES = {"google.com", "github.com", "bbva.mx", "mercadolibre.com.mx",
                       "microsoft.com", "apple.com", "amazon.com", "wikipedia.org",
                       "uat.edu.mx", "ibm.com"}

ACORTADORES = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
               "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id",
               "t.ly", "bl.ink", "lnkd.in", "adf.ly", "shorte.st", "acortar.link"}

# Letras de otros alfabetos que se ven igual que letras latinas
HOMOGLIFOS = {
    # cirílico
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "к": "k",
    "м": "m", "т": "t", "в": "b", "н": "h", "ԛ": "q", "ԝ": "w",
    # griego
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k",
    "ε": "e", "υ": "u",
}

# Sustituciones típicas para disfrazar una marca (g00gle, paypa1, rn -> m)
SUSTITUCIONES = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"),
                 ("4", "a"), ("5", "s"), ("7", "t"), ("@", "a"), ("$", "s")]

# Servicios donde cualquiera crea un sitio gratis en un subdominio.
# Son legítimos, pero muy usados para alojar páginas de phishing.
HOSTING_GRATUITO = {"firebaseapp.com", "web.app", "godaddysites.com", "weebly.com",
                    "wixsite.com", "000webhostapp.com", "github.io", "vercel.app",
                    "netlify.app", "pages.dev", "blogspot.com",
                    "glitch.me", "herokuapp.com", "ipfs.io", "infura-ipfs.io",
                    "cloudflare-ipfs.com", "ngrok.io", "ngrok-free.app", "replit.app",
                    "webflow.io", "square.site", "mystrikingly.com", "framer.app"}

PALABRAS_RUTA = ["login", "signin", "verify", "verificar", "secure", "account", "cuenta",
                 "update", "actualizar", "password", "contrasena", "banco", "premio",
                 "gratis", "bloqueada", "urgente", "wallet", "confirm", "confirmar"]

DIAS_DOMINIO_NUEVO = 30
DIAS_DOMINIO_RECIENTE = 180


def _host(url):
    """Devuelve el nombre de host en minúsculas, decodificando punycode."""
    if not re.match(r"^[a-z][a-z0-9+.-]*://", url.strip(), flags=re.IGNORECASE):
        url = "http://" + url.strip()
    host = urlparse(url).hostname or ""
    partes = []
    for etiqueta in host.split("."):
        if etiqueta.startswith("xn--"):
            try:
                etiqueta = etiqueta.encode("ascii").decode("idna")
            except UnicodeError:
                pass
        partes.append(etiqueta)
    return ".".join(partes)


def _dominio_registrado(host):
    ext = tldextract.extract(host)
    if not ext.suffix:
        return ext.domain
    return f"{ext.domain}.{ext.suffix}"


def esqueleto(texto):
    """Reduce un texto a su 'forma visual' latina para comparar marcas."""
    texto = "".join(HOMOGLIFOS.get(c, c) for c in texto.lower())
    # Quita acentos y diacríticos (á -> a, ö -> o)
    texto = "".join(c for c in unicodedata.normalize("NFKD", texto)
                    if not unicodedata.combining(c))
    for falso, real in SUSTITUCIONES:
        texto = texto.replace(falso, real)
    return texto


def distancia(a, b):
    """Distancia de edición (Damerau-Levenshtein restringida).

    Cuenta inserciones, borrados, sustituciones e intercambios de dos letras
    vecinas (bbva -> bbav) como un solo cambio.
    """
    filas = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        filas[i][0] = i
    for j in range(len(b) + 1):
        filas[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            costo = 0 if a[i - 1] == b[j - 1] else 1
            filas[i][j] = min(filas[i - 1][j] + 1,
                              filas[i][j - 1] + 1,
                              filas[i - 1][j - 1] + costo)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                filas[i][j] = min(filas[i][j], filas[i - 2][j - 2] + 1)
    return filas[len(a)][len(b)]


def _se_parece(token, marca):
    """¿El token es la marca disfrazada o con un error de dedo?"""
    if token == marca:
        return True
    t = esqueleto(token)
    if t == marca:
        return True
    if len(marca) < 4:          # marcas cortas (ibm, uat): solo coincidencia exacta
        return False
    tolerancia = 1 if len(marca) < 8 else 2
    return distancia(t, marca) <= tolerancia


def es_confiable(url):
    return _dominio_registrado(_host(url)) in DOMINIOS_CONFIABLES


def detectar_imitacion(url):
    """Busca si la URL se hace pasar por un dominio confiable."""
    host = _host(url)
    registrado = _dominio_registrado(host)
    if registrado in DOMINIOS_CONFIABLES:
        return None
    nombre = tldextract.extract(host).domain
    tokens = [t for t in re.split(r"[.\-_]", host) if t]
    for confiable in sorted(DOMINIOS_CONFIABLES):
        marca = tldextract.extract(confiable).domain
        if nombre == marca:
            # Mismo nombre con otra terminación (bbva.com, google.com.mx):
            # puede ser la marca en otro país o una copia, no lo sabemos.
            return {"codigo": "otra_terminacion", "gravedad": "media",
                    "mensaje": f"El dominio {registrado} usa el nombre de {confiable} "
                               "pero con otra terminación. Verifica que sea el sitio oficial."}
        if any(_se_parece(t, marca) for t in tokens):
            return {"codigo": "imitacion", "gravedad": "alta",
                    "mensaje": f"El dominio real es {registrado}, pero se parece a "
                               f"{confiable}. Podría estar haciéndose pasar por esa marca."}
    return None


def detectar_punycode(url):
    """Detecta dominios internacionalizados y letras de otros alfabetos."""
    if not re.match(r"^[a-z][a-z0-9+.-]*://", url.strip(), flags=re.IGNORECASE):
        url = "http://" + url.strip()
    host_crudo = urlparse(url).hostname or ""
    host = _host(url)
    usa_punycode = "xn--" in host_crudo
    letras_raras = {c for c in host if c in HOMOGLIFOS}
    tiene_latinas = bool(re.search(r"[a-z]", host))

    if letras_raras and tiene_latinas:
        return {"codigo": "homoglifos", "gravedad": "alta",
                "mensaje": "El dominio mezcla letras latinas con letras de otro alfabeto "
                           "que se ven idénticas (por ejemplo una 'о' cirílica). "
                           "Es un truco común para imitar sitios reales."}
    if usa_punycode or any(ord(c) > 127 for c in host):
        return {"codigo": "punycode", "gravedad": "media",
                "mensaje": "El dominio usa caracteres especiales o internacionales "
                           f"({host}). Revisa con cuidado que sea el sitio que esperas."}
    return None


def detectar_acortador(url):
    if _dominio_registrado(_host(url)) in ACORTADORES:
        return {"codigo": "acortador", "gravedad": "media",
                "mensaje": "Es un enlace acortado: esconde la dirección real a la que "
                           "te lleva. No lo abras si no confías en quien te lo mandó."}
    return None


def _partes(url):
    url = url.strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", url, flags=re.IGNORECASE):
        url = "http://" + url
    return urlparse(url)


def detectar_arroba(url):
    """http://bbva.mx@evil.xyz lleva a evil.xyz: lo de antes de la @ se ignora."""
    p = _partes(url)
    if "@" in p.netloc:
        return {"codigo": "arroba", "gravedad": "alta",
                "mensaje": f"La dirección tiene una '@': el navegador ignora lo que va antes "
                           f"y en realidad te lleva a {p.hostname}."}
    return None


def detectar_ip(url):
    host = _partes(url).hostname or ""
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) or ":" in host:
        return {"codigo": "ip", "gravedad": "media",
                "mensaje": "La dirección usa números (una IP) en lugar de un nombre de "
                           "dominio. Los sitios serios casi nunca hacen eso."}
    return None


def detectar_hosting_gratuito(url):
    host = _host(url)
    for servicio in HOSTING_GRATUITO:
        if host.endswith("." + servicio):
            return {"codigo": "hosting_gratuito", "gravedad": "media",
                    "mensaje": f"La página está alojada en {servicio}, donde cualquiera puede "
                               "crear un sitio gratis. Muchas estafas se esconden ahí."}
    return None


def detectar_muchos_subdominios(url):
    sub = tldextract.extract(_host(url)).subdomain
    partes = [s for s in sub.split(".") if s and s != "www"]
    if len(partes) >= 3:
        return {"codigo": "muchos_subdominios", "gravedad": "media",
                "mensaje": f"La dirección tiene {len(partes)} subdominios encadenados; se usa "
                           "para que una URL larga parezca de otro sitio."}
    return None


def detectar_palabras_ruta(url):
    """Palabras de 'gancho' en la ruta o en los subdominios (no en el dominio)."""
    p = _partes(url)
    sub = tldextract.extract(_host(url)).subdomain
    texto = f"{sub} {p.path} {p.query}".lower()
    encontradas = [w for w in PALABRAS_RUTA if w in texto]
    if len(encontradas) >= 2:
        return {"codigo": "palabras_gancho", "gravedad": "media",
                "mensaje": "La dirección incluye varias palabras típicas de estafa "
                           f"({', '.join(encontradas[:4])})."}
    return None


def _fecha_creacion(dominio, timeout):
    import whois  # paquete python-whois
    datos = whois.whois(dominio, quiet=True, timeout=timeout)
    fecha = datos.get("creation_date")
    if isinstance(fecha, list):
        fechas = [f for f in fecha if isinstance(f, datetime)]
        fecha = min(fechas) if fechas else None
    return fecha if isinstance(fecha, datetime) else None


def edad_dominio_dias(url, timeout=5, consultar=None):
    """Días desde que se registró el dominio, o None si no se pudo saber."""
    host = _host(url)
    if not host or re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", host):
        return None
    consultar = consultar or _fecha_creacion
    try:
        fecha = consultar(_dominio_registrado(host), timeout)
    except Exception:
        return None
    if fecha is None:
        return None
    if fecha.tzinfo is None:
        fecha = fecha.replace(tzinfo=timezone.utc)
    return max((datetime.now(timezone.utc) - fecha).days, 0)


def detectar_dominio_nuevo(dias):
    if dias is None:
        return None
    if dias < DIAS_DOMINIO_NUEVO:
        return {"codigo": "dominio_nuevo", "gravedad": "alta",
                "mensaje": f"El dominio se registró hace solo {dias} días. "
                           "Las páginas de estafa suelen usar dominios recién creados."}
    if dias < DIAS_DOMINIO_RECIENTE:
        return {"codigo": "dominio_reciente", "gravedad": "media",
                "mensaje": f"El dominio tiene {dias} días de antigüedad, es bastante nuevo."}
    return None


def revisar(url, usar_whois=True, consultar_whois=None):
    """Corre todas las reglas y devuelve (confiable, lista_de_señales, dias)."""
    confiable = es_confiable(url)
    senales = [s for s in (detectar_arroba(url),
                           detectar_imitacion(url),
                           detectar_punycode(url),
                           detectar_acortador(url),
                           detectar_ip(url),
                           detectar_hosting_gratuito(url),
                           detectar_muchos_subdominios(url),
                           detectar_palabras_ruta(url)) if s]
    dias = None
    if usar_whois and not confiable:
        dias = edad_dominio_dias(url, consultar=consultar_whois)
        s = detectar_dominio_nuevo(dias)
        if s:
            senales.append(s)
    return confiable, senales, dias


def decidir_veredicto(prob, confiable=False, senales=()):
    """Combina la probabilidad del modelo con las señales de reglas."""
    gravedades = {s["gravedad"] for s in senales}
    if confiable:
        return "SEGURA (dominio confiable)"
    if "alta" in gravedades or prob >= 0.7:
        return "PELIGROSA"
    if "media" in gravedades or prob >= 0.4:
        return "SOSPECHOSA"
    return "PARECE SEGURA"
