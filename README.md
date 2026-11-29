# Detector de estafas web (IA agéntica)

Proyecto del curso de IA agéntica de IBM SkillsBuild. Recibe una URL, la analiza sin abrir la página y dice si parece phishing o estafa. Al final, watsonx.ai explica el resultado en español con palabras sencillas.

## Cómo funciona

El análisis pasa por cuatro pasos:

1. `caracteristicas.py` saca datos del nombre del dominio: longitud, guiones, dígitos, proporción de vocales, entropía (qué tan aleatorio se ve, como `k8x2qz9w`) y si la terminación es de las que más usan los estafadores (`.xyz`, `.top`, `.online`...).
2. Un Random Forest entrenado con esos datos (`entrenar.py`) da la probabilidad de que sea phishing.
3. `senales.py` revisa reglas que el modelo no puede aprender del dataset:
   - dominios que imitan a uno confiable (`g00gle.com`, `bbva-mx.com`, `mercadolibre.com.mx.ofertas.xyz`)
   - letras de otros alfabetos que se ven iguales a las latinas, como una "о" cirílica, y dominios en punycode
   - enlaces acortados (bit.ly, tinyurl...)
   - una `@` antes del dominio, que hace que el navegador lleve a otro sitio
   - IP en lugar de nombre, hosting gratuito (firebaseapp, godaddysites...), muchos subdominios seguidos
   - palabras como "verificar" o "cuenta" en la ruta
   - antigüedad del dominio consultada por WHOIS (un dominio de pocos días es mala señal)
4. watsonx.ai (modelo Granite) recibe todo lo anterior y escribe la explicación.

Las señales pesan más que el modelo. Una señal grave deja la URL como PELIGROSA aunque la probabilidad sea baja, y una media la deja como SOSPECHOSA.

### Por qué el modelo solo mira el dominio

En el dataset PhiUSIIL todas las URLs legítimas tienen la forma `https://www.dominio.com`, sin ruta, sin subdominios y siempre con https. La primera versión del modelo usaba la URL completa y sacaba 98 % de exactitud, pero había aprendido atajos: cualquier página con ruta (por ejemplo `unam.mx/noticias` o un video de YouTube) le parecía phishing al 100 %.

Por eso ahora el modelo solo ve el dominio registrado, y la ruta y los subdominios se revisan con reglas. La exactitud real bajó a 69 % (separando entrenamiento y prueba por dominio para que no se repitan), pero ya no marca como estafa a sitios normales.

## Requisitos

- Python 3.13
- Cuenta de IBM Cloud con watsonx.ai y un servicio de Watson Machine Learning asociado al proyecto

## Instalación

```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Credenciales

1. En IBM Cloud entra a Administrar > Acceso (IAM) > Claves de API, crea una clave y descárgala como `apikey.json` en esta carpeta.
2. Si tu proyecto de watsonx es otro, cambia `PROJECT_ID` en `agente.py` o define la variable de entorno `WATSONX_PROJECT_ID`.

`apikey.json` está en `.gitignore` para que nunca se suba a GitHub. En un servidor la clave se pasa con la variable `WATSONX_APIKEY`.

Si watsonx no responde (sin cuota, clave vencida, sin internet), el programa da igual el veredicto y las señales, solo que sin la explicación.

## Uso

Desde la terminal:

```
python agente.py "http://bbva-mx.com/verificar-cuenta"
```

Con la página web:

```
python app.py
```

y abre http://127.0.0.1:5000 en el navegador.

## Entrenar el modelo otra vez

El repositorio ya trae `modelo.joblib`. Para volver a entrenarlo, descarga el dataset PhiUSIIL Phishing URL del repositorio UCI Machine Learning, guárdalo como `dataset.csv` en esta carpeta y corre:

```
python entrenar.py
```

## Tests

```
python -m pytest
```

Hay 72 tests para las características, las reglas, el veredicto y los límites de uso. Los de WHOIS simulan la consulta, así que no necesitan internet.

## Publicarlo en Render

El archivo `render.yaml` ya tiene la configuración para el plan gratuito de Render. En render.com elige New > Blueprint, selecciona este repositorio y pega tu clave de IBM en `WATSONX_APIKEY`.

Como la página queda pública, `limites.py` pone dos topes para no gastar la cuota de watsonx: 10 análisis por persona por minuto y 200 explicaciones al día entre todos. Se cambian con las variables `LIMITE_POR_MINUTO` y `LIMITE_DIARIO_IA`. En el plan gratuito el servicio se duerme después de 15 minutos sin visitas y tarda cerca de un minuto en despertar.

## Limitaciones

- Solo analiza la dirección y la fecha de registro del dominio, no el contenido de la página.
- La lista de dominios confiables es fija y corta (`DOMINIOS_CONFIABLES` en `senales.py`).
- El modelo detecta cerca de un tercio del phishing por sí solo; la mayor parte de los casos los atrapan las reglas.
- Una estafa en un dominio con nombre normal, antiguo y sin señales raras puede pasar como segura.
