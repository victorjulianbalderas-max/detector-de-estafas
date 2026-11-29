import sys
import pandas as pd
from caracteristicas import extraer_caracteristicas, cargar_modelo
from senales import decidir_veredicto

modelo = cargar_modelo()

def analizar_url(url):
    X = pd.DataFrame([extraer_caracteristicas(url)])
    prob = modelo.predict_proba(X)[0][1]
    return prob, decidir_veredicto(prob)

if __name__ == "__main__":
    url = sys.argv[1] if len(sys.argv) > 1 else input("URL: ")
    prob, veredicto = analizar_url(url)
    print(f"\nURL: {url}")
    print(f"Probabilidad de phishing: {prob:.0%}")
    print(f"Veredicto: {veredicto}")
