from datetime import datetime, timedelta, timezone

import pytest

from senales import (decidir_veredicto, detectar_acortador, detectar_arroba,
                     detectar_dominio_nuevo, detectar_hosting_gratuito, detectar_imitacion,
                     detectar_ip, detectar_muchos_subdominios, detectar_palabras_ruta,
                     detectar_punycode, distancia, edad_dominio_dias, es_confiable,
                     esqueleto, revisar)


# ---------- utilidades ----------

def test_distancia():
    assert distancia("google", "google") == 0
    assert distancia("gogle", "google") == 1
    assert distancia("bbav", "bbva") == 1       # intercambio cuenta como 1
    assert distancia("", "abc") == 3


def test_esqueleto():
    assert esqueleto("g00gle") == "google"
    assert esqueleto("micr0s0ft") == "microsoft"
    assert esqueleto("arnazon") == "amazon"      # rn parece m
    assert esqueleto("gооgle") == "google"       # o cirílicas


# ---------- dominios confiables ----------

@pytest.mark.parametrize("url", [
    "https://www.google.com", "https://mail.google.com/x", "github.com",
    "https://www.bbva.mx/personas", "http://uat.edu.mx",
])
def test_confiables(url):
    assert es_confiable(url)
    assert detectar_imitacion(url) is None


def test_no_confiable_aunque_contenga_el_nombre():
    assert not es_confiable("https://google.com.evil.xyz")
    assert not es_confiable("http://google.com@evil.xyz")


# ---------- imitaciones ----------

@pytest.mark.parametrize("url, marca", [
    ("http://g00gle.com", "google.com"),
    ("http://gogle.com/login", "google.com"),
    ("http://bbva-mx.com", "bbva.mx"),
    ("http://mercadolibre.com.mx.ofertas.xyz", "mercadolibre.com.mx"),
    ("http://micros0ft-soporte.net", "microsoft.com"),
    ("http://arnazon.com", "amazon.com"),
    ("http://secure-paypal-apple.top", "apple.com"),
])
def test_detecta_imitaciones(url, marca):
    s = detectar_imitacion(url)
    assert s is not None
    assert s["codigo"] == "imitacion"
    assert s["gravedad"] == "alta"
    assert marca in s["mensaje"]


def test_misma_marca_otra_terminacion_es_aviso_medio():
    s = detectar_imitacion("https://www.bbva.com")
    assert s["codigo"] == "otra_terminacion"
    assert s["gravedad"] == "media"


@pytest.mark.parametrize("url", [
    "https://www.pineapple.com",        # contiene "apple" pero es otra palabra
    "https://gitlab.com",
    "https://raw.githubusercontent.com/x",
    "https://www.unam.mx",
    "https://es.stackoverflow.com",
])
def test_no_marca_sitios_normales(url):
    assert detectar_imitacion(url) is None


# ---------- punycode y homoglifos ----------

def test_homoglifos_cirilicos():
    s = detectar_punycode("http://gооgle.com")      # dos 'о' cirílicas
    assert s["codigo"] == "homoglifos"
    assert s["gravedad"] == "alta"


def test_homoglifos_en_punycode_tambien_imita():
    url = "http://" + "gооgle".encode("idna").decode() + ".com"
    assert url.startswith("http://xn--")
    assert detectar_punycode(url)["codigo"] == "homoglifos"
    assert detectar_imitacion(url)["codigo"] == "imitacion"


def test_dominio_internacional_legitimo_es_aviso_medio():
    s = detectar_punycode("http://españa.es")
    assert s["codigo"] == "punycode"
    assert s["gravedad"] == "media"


def test_dominio_normal_sin_punycode():
    assert detectar_punycode("https://ejemplo.com") is None


# ---------- acortadores ----------

@pytest.mark.parametrize("url", ["https://bit.ly/3abc", "tinyurl.com/xyz", "http://t.co/a"])
def test_acortadores(url):
    assert detectar_acortador(url)["codigo"] == "acortador"


def test_no_acortador():
    assert detectar_acortador("https://bitly-blog.com") is None


# ---------- reglas sobre ruta, subdominios, @ e IP ----------

def test_arroba():
    s = detectar_arroba("http://bbva.mx@evil.xyz/login")
    assert s["gravedad"] == "alta"
    assert "evil.xyz" in s["mensaje"]
    assert detectar_arroba("https://ejemplo.com/correo@x.com") is None   # @ en la ruta


def test_ip_regla():
    assert detectar_ip("http://192.168.1.5/x")["codigo"] == "ip"
    assert detectar_ip("http://[2001:db8::1]/x")["codigo"] == "ip"
    assert detectar_ip("https://ejemplo.com") is None


@pytest.mark.parametrize("url", [
    "https://metamask-usa-walet.godaddysites.com/",
    "https://caseid1008934573489.firebaseapp.com/",
    "https://x.infura-ipfs.io/ipfs/abc",
])
def test_hosting_gratuito(url):
    assert detectar_hosting_gratuito(url)["codigo"] == "hosting_gratuito"


def test_hosting_gratuito_pagina_principal_no_cuenta():
    assert detectar_hosting_gratuito("https://firebaseapp.com") is None
    assert detectar_hosting_gratuito("https://www.unam.mx") is None


def test_muchos_subdominios():
    assert detectar_muchos_subdominios("http://a.b.c.ejemplo.com")["codigo"] == "muchos_subdominios"
    assert detectar_muchos_subdominios("https://www.docs.python.org") is None
    assert detectar_muchos_subdominios("https://es.wikipedia.org") is None


def test_palabras_gancho():
    s = detectar_palabras_ruta("http://ejemplo.com/cuenta/verificar?login=1")
    assert s["codigo"] == "palabras_gancho"
    # una sola palabra no basta (github.com/login, tienda.com/cuenta)
    assert detectar_palabras_ruta("https://tienda.com/cuenta") is None
    # en el nombre del dominio no cuenta: eso lo ve el modelo
    assert detectar_palabras_ruta("http://login-verify.com/") is None


# ---------- WHOIS (sin red: se simula la consulta) ----------

def _consulta_falsa(dias):
    def consultar(dominio, timeout):
        return datetime.now(timezone.utc) - timedelta(days=dias)
    return consultar


def test_edad_dominio():
    assert edad_dominio_dias("http://nuevo.xyz", consultar=_consulta_falsa(5)) == 5


def test_edad_dominio_fecha_sin_zona_horaria():
    def consultar(dominio, timeout):
        return datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=10)
    assert edad_dominio_dias("http://x.com", consultar=consultar) in (9, 10)


def test_edad_dominio_error_devuelve_none():
    def falla(dominio, timeout):
        raise TimeoutError
    assert edad_dominio_dias("http://x.com", consultar=falla) is None


def test_edad_dominio_ip_no_consulta():
    def no_llamar(dominio, timeout):
        raise AssertionError("no debía consultar WHOIS para una IP")
    assert edad_dominio_dias("http://192.168.1.5/x", consultar=no_llamar) is None


@pytest.mark.parametrize("dias, codigo", [
    (3, "dominio_nuevo"), (100, "dominio_reciente"), (2000, None), (None, None),
])
def test_dominio_nuevo(dias, codigo):
    s = detectar_dominio_nuevo(dias)
    assert (s["codigo"] if s else None) == codigo


def test_revisar_no_consulta_whois_para_confiables():
    def no_llamar(dominio, timeout):
        raise AssertionError("no debía consultar WHOIS")
    confiable, senales, dias = revisar("https://google.com", consultar_whois=no_llamar)
    assert confiable and senales == [] and dias is None


def test_revisar_junta_senales():
    confiable, senales, dias = revisar("http://g00gle-login.xyz",
                                       consultar_whois=_consulta_falsa(2))
    codigos = {s["codigo"] for s in senales}
    assert not confiable
    assert codigos == {"imitacion", "dominio_nuevo"}
    assert dias == 2


# ---------- veredicto ----------

ALTA = {"codigo": "x", "gravedad": "alta", "mensaje": ""}
MEDIA = {"codigo": "y", "gravedad": "media", "mensaje": ""}


@pytest.mark.parametrize("prob, confiable, senales, esperado", [
    (0.9, True, [], "SEGURA (dominio confiable)"),
    (0.9, False, [], "PELIGROSA"),
    (0.5, False, [], "SOSPECHOSA"),
    (0.1, False, [], "PARECE SEGURA"),
    (0.1, False, [ALTA], "PELIGROSA"),
    (0.1, False, [MEDIA], "SOSPECHOSA"),
    (0.8, False, [MEDIA], "PELIGROSA"),
])
def test_veredicto(prob, confiable, senales, esperado):
    assert decidir_veredicto(prob, confiable, senales) == esperado
