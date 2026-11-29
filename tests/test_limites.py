from datetime import date, timedelta

from limites import Limites


class Reloj:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_limite_por_minuto():
    reloj = Reloj()
    lim = Limites(por_minuto=3, reloj=reloj)
    assert [lim.permitir("1.1.1.1") for _ in range(4)] == [True, True, True, False]
    assert lim.permitir("2.2.2.2")          # otra persona no se ve afectada
    reloj.t += 60
    assert lim.permitir("1.1.1.1")          # pasado el minuto vuelve a poder


def test_limite_diario_de_explicaciones():
    dia = [date(2026, 11, 29)]
    lim = Limites(explicaciones_por_dia=2, hoy=lambda: dia[0])
    assert [lim.usar_explicacion() for _ in range(3)] == [True, True, False]
    dia[0] += timedelta(days=1)
    assert lim.usar_explicacion()           # al día siguiente se reinicia
