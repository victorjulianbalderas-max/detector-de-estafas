import pytest

from caracteristicas import entropia, extraer_caracteristicas


def test_devuelve_todas_las_caracteristicas():
    c = extraer_caracteristicas("https://www.google.com")
    assert list(c) == ["longitud_url", "usa_https", "usa_ip", "num_guiones",
                       "num_subdominios", "tiene_arroba", "num_puntos",
                       "palabras_sospechosas", "entropia_dominio", "tld_sospechoso",
                       "num_digitos", "profundidad_ruta"]


def test_quita_www():
    con = extraer_caracteristicas("https://www.google.com")
    sin = extraer_caracteristicas("https://google.com")
    assert con == sin


def test_https_e_ip():
    c = extraer_caracteristicas("http://192.168.1.5/login")
    assert c["usa_https"] == 0
    assert c["usa_ip"] == 1
    assert extraer_caracteristicas("https://ejemplo.com")["usa_https"] == 1


def test_ip_con_puerto():
    assert extraer_caracteristicas("http://10.0.0.1:8080/x")["usa_ip"] == 1


def test_palabras_sospechosas():
    c = extraer_caracteristicas("http://banco-seguro-premio-gratis.xyz/update")
    assert c["palabras_sospechosas"] == 4   # banco, premio, gratis, update
    assert c["num_guiones"] == 3


@pytest.mark.parametrize("url, esperado", [
    ("http://ofertas.xyz", 1),
    ("http://ofertas.top", 1),
    ("http://ofertas.com", 0),
    ("http://ofertas.com.mx", 0),
])
def test_tld_sospechoso(url, esperado):
    assert extraer_caracteristicas(url)["tld_sospechoso"] == esperado


def test_digitos_y_profundidad():
    c = extraer_caracteristicas("http://ejemplo.com/a/b/c123/")
    assert c["num_digitos"] == 3
    assert c["profundidad_ruta"] == 3
    assert extraer_caracteristicas("http://ejemplo.com")["profundidad_ruta"] == 0


def test_entropia():
    assert entropia("") == 0
    assert entropia("aaaa") == 0
    assert entropia("ab") == pytest.approx(1.0)
    # un dominio aleatorio tiene más entropía que una palabra normal
    assert entropia("x7k2qz9w") > entropia("google")
