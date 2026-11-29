import pandas as pd
import joblib
import tldextract
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import classification_report
from caracteristicas import extraer_caracteristicas

COL_URL = "URL"
COL_ETIQUETA = "label"
ETIQUETA_PHISHING = 0   # en PhiUSIIL: 0 = phishing, 1 = legítima
MUESTRA = 60000

df = pd.read_csv("dataset.csv")
df = df[[COL_URL, COL_ETIQUETA]].dropna()
df = df.sample(min(MUESTRA, len(df)), random_state=42)

print("Extrayendo características...")
X = pd.DataFrame([extraer_caracteristicas(u) for u in df[COL_URL]])
y = (df[COL_ETIQUETA].values == ETIQUETA_PHISHING).astype(int)  # 1 = phishing

# Separamos por dominio registrado: si el mismo dominio (p. ej. firebaseapp.com)
# cae en entrenamiento y en prueba, el resultado sale inflado.
grupos = [tldextract.extract(u).top_domain_under_public_suffix or u for u in df[COL_URL]]
entreno, prueba = next(GroupShuffleSplit(test_size=0.2, random_state=42)
                       .split(X, y, groups=grupos))

modelo = RandomForestClassifier(n_estimators=200, min_samples_leaf=5,
                                random_state=42, n_jobs=-1)
modelo.fit(X.iloc[entreno], y[entreno])

print(classification_report(y[prueba], modelo.predict(X.iloc[prueba]),
                            target_names=["legítima", "phishing"]))
joblib.dump(modelo, "modelo.joblib", compress=3)   # comprimido para poder subirlo a GitHub
print("Modelo guardado en modelo.joblib")
