import json
import sys
import warnings
import pandas as pd
from ibm_watsonx_ai import Credentials
from ibm_watsonx_ai.foundation_models import ModelInference
from caracteristicas import extraer_caracteristicas, cargar_modelo
from senales import revisar, decidir_veredicto

warnings.filterwarnings("ignore")

PROJECT_ID = "936b10d5-26de-4896-899c-13d69a46d77d"
URL_SERVICIO = "https://us-south.ml.cloud.ibm.com"
MODELO_ID = "ibm/granite-4-h-small"

clasificador = cargar_modelo()

with open("apikey.json") as f:
    datos = json.load(f)
API_KEY = datos.get("apikey") or datos.get("apiKey")

llm = ModelInference(model_id=MODELO_ID,
                     credentials=Credentials(url=URL_SERVICIO, api_key=API_KEY),
                     project_id=PROJECT_ID)


def analizar(url):
    # Agente 1: extrae características de la URL
    caracteristicas = extraer_caracteristicas(url)

    # Agente 2: el modelo de ML calcula la probabilidad de phishing
    prob = clasificador.predict_proba(pd.DataFrame([caracteristicas]))[0][1]

    # Agente 3: reglas (dominios confiables, imitaciones, punycode,
    # acortadores y antigüedad del dominio por WHOIS)
    confiable, senales, dias = revisar(url)
    veredicto = decidir_veredicto(prob, confiable, senales)

    # Agente 4: el LLM explica el resultado
    prompt = f"""Eres un asistente de ciberseguridad que ayuda a personas sin conocimientos técnicos.
Analizaste esta dirección web sin abrirla, solo por su texto:

URL: {url}
Probabilidad de phishing según el modelo: {prob:.0%}
Dominio en la lista de confiables: {"sí" if confiable else "no"}
Antigüedad del dominio: {f"{dias} días" if dias is not None else "desconocida"}
Señales de alerta: {json.dumps([s["mensaje"] for s in senales], ensure_ascii=False) if senales else "ninguna"}
Veredicto: {veredicto}
Características detectadas: {json.dumps(caracteristicas, ensure_ascii=False)}

Explica en español, en máximo 4 frases cortas, por qué se llegó a ese veredicto y qué debería hacer el usuario.
Si hay señales de alerta, menciónalas primero porque pesan más que la probabilidad.
Usa solo los datos de arriba. No menciones la reputación del dominio, el contenido de la página ni nada que no aparezca en los datos. Una URL corta no es una señal de peligro por sí sola. Aclara que el análisis se basó en la dirección y, si se conoce, en la fecha de registro del dominio."""

    respuesta = llm.chat(messages=[{"role": "user", "content": prompt}],
                         params={"max_tokens": 300})
    explicacion = respuesta["choices"][0]["message"]["content"]
    return prob, veredicto, explicacion, senales


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")   # para URLs con letras no latinas en Windows
    url = sys.argv[1] if len(sys.argv) > 1 else input("URL: ")
    prob, veredicto, explicacion, senales = analizar(url)
    print(f"\nURL: {url}")
    print(f"Probabilidad de phishing: {prob:.0%}")
    print(f"Veredicto: {veredicto}")
    for s in senales:
        print(f"  [{s['gravedad']}] {s['mensaje']}")
    print(f"\nExplicación:\n{explicacion}")