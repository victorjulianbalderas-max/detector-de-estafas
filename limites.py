"""Límites de uso para la página pública.

- Por persona (IP): máximo N análisis por minuto.
- Global por día: máximo M explicaciones de watsonx, para no gastar toda la
  cuota del plan gratuito. Pasado el límite se sigue dando el veredicto,
  solo que sin la explicación del LLM.

Se guardan en memoria: si el servidor se reinicia, los contadores vuelven a 0.
Funciona con un solo proceso de gunicorn (como está configurado en render.yaml).
"""
import threading
import time
from collections import defaultdict, deque
from datetime import date


class Limites:
    def __init__(self, por_minuto=10, explicaciones_por_dia=200, reloj=time.time,
                 hoy=date.today):
        self.por_minuto = por_minuto
        self.explicaciones_por_dia = explicaciones_por_dia
        self._reloj = reloj
        self._hoy = hoy
        self._peticiones = defaultdict(deque)
        self._dia = None
        self._explicaciones = 0
        self._candado = threading.Lock()

    def permitir(self, ip):
        """True si esta IP todavía puede hacer un análisis en este minuto."""
        ahora = self._reloj()
        with self._candado:
            cola = self._peticiones[ip]
            while cola and ahora - cola[0] >= 60:
                cola.popleft()
            if len(cola) >= self.por_minuto:
                return False
            cola.append(ahora)
            # Limpieza ocasional para que el diccionario no crezca sin fin
            if len(self._peticiones) > 10000:
                for k in [k for k, v in self._peticiones.items()
                          if not v or ahora - v[-1] >= 60]:
                    del self._peticiones[k]
            return True

    def usar_explicacion(self):
        """True (y cuenta una) si todavía quedan explicaciones de watsonx hoy."""
        with self._candado:
            hoy = self._hoy()
            if hoy != self._dia:
                self._dia = hoy
                self._explicaciones = 0
            if self._explicaciones >= self.explicaciones_por_dia:
                return False
            self._explicaciones += 1
            return True
