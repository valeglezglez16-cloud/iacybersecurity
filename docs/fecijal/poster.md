# Campos del póster — IACIBERSECURITY

## LEMA O FRASE CORTA

**Opción recomendada:**

```
Un escáner de seguridad que mide sus propios errores
```

Alternativas:

```
Solo reporta lo que puede demostrar
```

```
Detectar no basta: corroborar, corregir y verificar el cierre
```

La primera es la que recomiendo: es corta, intriga, y es literalmente
lo que ninguna herramienta del sector hace.

---

## DESCRIPCIÓN DEL PROYECTO (máx. 1200 caracteres)

```
Las herramientas que auditan la seguridad de un sitio web reportan
muchas fallas que no existen. El informe llega con decenas de
hallazgos mezclados, reales y falsos, y sin un experto que los separe
no sirve de nada.

IACIBERSECURITY cierra el ciclo completo: detecta la vulnerabilidad,
la corrobora con un control negativo antes de reportarla, genera la
corrección con un modelo de lenguaje, la aplica y vuelve a atacar para
comprobar que quedó cerrada.

El control negativo es la idea central: repetir la misma prueba con un
valor inofensivo. Si el criterio también se activa, no estaba midiendo
lo que afirmaba, y el hallazgo se descarta.

Para medir su propio desempeño incluye objetivos cuyas
vulnerabilidades son conocidas de antemano, lo que permite calcular su
matriz de confusión: algo que las herramientas comerciales no
publican.

Sobre 72 escenarios: 100 % de detección, 100 % de mitigación tras el
parche y cero falsos positivos. El 98.6 % de las correcciones las
generó el modelo. Durante el desarrollo se identificaron y corrigieron
255 falsos positivos del propio sistema, cada uno con su causa y su
medición.
```

---

## CON QUÉ LO HICIERON

```
Python, Flask, Streamlit, SQLite, Llama 3.3, Groq, pytest, OWASP Top 10, MITRE ATT&CK, Sigma, TLS/DNS
```

Once etiquetas. Si el póster las corta, quita las tres últimas: las
primeras ocho son las que un evaluador reconoce de inmediato.

---

## Nota sobre la imagen del proyecto

Piden JPG/PNG/GIF/WEBP, máximo 4 MB. Lo que mejor funciona en un
póster de feria no es un logo: es **una captura del panel mostrando el
ciclo**, con los doce ataques en rojo antes del parche y en verde
después. Se entiende sin leer nada.

Si prefieres algo más abstracto, la segunda mejor opción es la matriz
de confusión: cuatro celdas, con el cero grande en la casilla de
falsos positivos.
