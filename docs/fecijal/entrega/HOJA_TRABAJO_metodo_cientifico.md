# Hoja de trabajo

El método científico aplicado al tríptico
{: .sub}

**Equipo:** Israel Valeriano González González · Haziel González Casas · Asesor: Pedro Ulises Martínez Rangel
**Título del proyecto:** IACYBERSECURITY — un escáner que ataca, corrige y comprueba, y mide sus propios errores
**Tipo de proyecto:** ☐ Ciencias&nbsp;&nbsp;&nbsp;**☑ Ingenierías** · FECIJAL 2026 · Sistemas informáticos · Folio JAL-SI-2500
{: .meta}

## 1. El proyecto en el método científico

### 1 · Observación

Las herramientas que auditan páginas web entregan hallazgos reales y falsos mezclados, y ninguna vuelve a atacar para comprobar que la corrección sirvió. El problema no es una opinión: las tres herramientas líderes del sector tienen, cada una, una función dedicada a contenerlo.

### 2 · Problema / pregunta

¿Puede una herramienta reportar **solo lo que demuestra**, corregirlo con inteligencia artificial y comprobar que la corrección funciona sin romper la aplicación?

### 3 · Meta de ingeniería *(en ingenierías sustituye a la hipótesis)*

Construir una herramienta que recorra el ciclo completo —atacar, corroborar, corregir y verificar— sobre aplicaciones web propias, y que reporte únicamente lo que puede sostener con evidencia.

**Criterios de éxito, fijados antes de medir:**

| Criterio | Umbral | Obtenido |
|---|---|---|
| Detección sobre el objetivo vulnerable | ≥ 80 % | 100 % |
| Falsos positivos sobre el objetivo corregido | 0 | 0 |
| Mitigación verificada tras el parche | ≥ 80 % | 100 % |
| Preservación funcional tras el parche | 100 % | 100 % |
| Detección por vector | < 5 s | 0.67 s |
| Análisis y corrección por vulnerabilidad | < 20 s | 24.7 a 40.7 s — **no cumplido** |
| Costo de operación | $0 | $0 |

> El cero de falsos positivos se exige **junto con** un mínimo de detección. Por separado, cada criterio se cumple sin servir de nada: un detector que no reporta nada tiene cero falsos positivos, y uno que reporta todo tiene detección máxima con un informe inservible.

### 4 · Experimentación / metodología

Se escribieron **dos aplicaciones web propias con doce vulnerabilidades sembradas a propósito**. Como se sabe exactamente dónde está cada una, se puede calcular no solo lo que el sistema acierta, sino lo que se inventa y lo que se le escapa.

**72 escenarios** = 2 objetivos × 12 vectores × 3 repeticiones. Fase A: se ataca el objetivo vulnerable. Se aplican los doce parches. Fase B: se vuelve a atacar y se ejecuta una batería funcional de cinco puntos. Entre fases se limpian los datos, porque un comentario guardado durante el ataque sobrevive a la corrección y falsearía la medición.

### 5 · Análisis de datos / resultados

Matriz de confusión del ciclo: **VP 72 · FP 0 · FN 0 · VN 72**. Otros dos barridos con verdad conocida: rutas y archivos, 41 aciertos y 0 falsos; dominio y correo, 48 aciertos y 0 falsos. Contra código ajeno (OWASP PyGoat): 2 corroborados, 0 falsos. Repetido desde cero en un equipo limpio, las tres tasas no variaron y el tiempo de ataque cambió 0.8 %.

### 6 · Conclusiones

1. El ciclo cerrado funciona: las doce se detectaron, se corrigieron y se comprobó que quedaron cerradas **sin romper la aplicación**.
2. El cero de falsos positivos se sostiene porque hay con qué medirlo, y es el resultado de haber corregido **255 falsos positivos propios**, no de un criterio indulgente.
3. La aportación es trasladable: el control negativo sirve para cualquier detector que deba decidir si algo pertenece a una categoría.
4. Un criterio incumplido también es un resultado, y por eso el umbral de 20 s se reporta aunque no se cumpliera.

## 2. Cada sección en su panel

| Panel 1 (frente) | Panel 2 (centro) | Panel 3 (atrás) |
|---|---|---|
| ☑ Introducción | ☑ Objetivos | ☑ Resultados |
| ☑ Antecedentes | ☑ Metodología | ☑ Conclusiones |
| ☑ Meta de ingeniería | ☑ Creatividad e innovación | ☑ Referencias bibliográficas |
| ☑ Justificación | | |

*En ingenierías la pregunta y la justificación van en el panel 1 junto a la meta; los objetivos pasan al panel 2.*
{: .nota}

## 3. Un dato que respalda los resultados

**Cero falsos positivos sobre 72 escenarios de verdad conocida**, junto a la detección del 100 %. Se muestra con la **matriz de confusión** (figura 2 del tríptico), que pone las cuatro casillas a la vista: 72 aciertos donde hay falla, 72 donde ya no la hay, y ninguna inventada ni escapada. Al lado, las tres tasas frente al umbral que se fijó antes de medir.
