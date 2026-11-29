import pytest

from caracteristicas import entropia, extraer_caracteristicas


def test_devuelve_todas_las_caracteristicas():
    c = extraer_caracteristicas("https://www.google.com")
    assert list(c) == ["usa_ip", "longitud_nombre", "num_guiones", "num_digitos",
                       "proporcion_vocales", "entropia_nombre", "tld_sospechoso",
                       "longitud_tld", "palabras_sospechosas"]


@pytest.mark.parametrize("otra", [
    "https://google.com",
    "http://www.google.com",                    # sin https
    "google.com",                               # sin esquema
    "https://www.google.com/search?q=hola",     # con ruta y query
    "https://mail.google.com",                  # con subdominio
    "https://www.google.com:443/",              # con puerto
])
def test_solo_importa_el_dominio_registrado(otra):
    # El dataset no tiene legítimas con ruta, subdominio ni http:
    # esas partes no deben cambiar lo que ve el modelo.
    assert extraer_caracteristicas(otra) == extraer_caracteristicas("https://www.google.com")


def test_ip():
    c = extraer_caracteristicas("http://192.168.1.5/login")
    assert c["usa_ip"] == 1
    assert extraer_caracteristicas("http://10.0.0.1:8080/x")["usa_ip"] == 1
    assert extraer_caracteristicas("https://ejemplo.com")["usa_ip"] == 0


def test_nombre_del_dominio():
    c = extraer_caracteristicas("http://banco-seguro-premio-gratis.xyz/update")
    assert c["longitud_nombre"] == len("banco-seguro-premio-gratis")
    assert c["num_guiones"] == 3
    assert c["palabras_sospechosas"] == 3        # banco, premio, gratis (update está en la ruta)
    assert c["tld_sospechoso"] == 1


@pytest.mark.parametrize("url, esperado", [
    ("http://ofertas.xyz", 1),
    ("http://ofertas.top", 1),
    ("http://ofertas.com", 0),
    ("http://ofertas.com.mx", 0),
])
def test_tld_sospechoso(url, esperado):
    assert extraer_caracteristicas(url)["tld_sospechoso"] == esperado


def test_longitud_tld():
    assert extraer_caracteristicas("https://unam.mx")["longitud_tld"] == 2
    assert extraer_caracteristicas("https://bbva.com.mx")["longitud_tld"] == 6


def test_digitos_y_vocales():
    c = extraer_caracteristicas("http://k8x2qz9w.top")
    assert c["num_digitos"] == 3
    assert c["proporcion_vocales"] == 0
    assert extraer_caracteristicas("http://aeiou.com")["proporcion_vocales"] == 1


def test_entropia():
    assert entropia("") == 0
    assert entropia("aaaa") == 0
    assert entropia("ab") == pytest.approx(1.0)
    assert entropia("x7k2qz9w") > entropia("google")
