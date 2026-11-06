# Cartel científico — IACYBERSECURITY

FECIJAL 2026 · JAL-SI-2500 · Sistemas informáticos
CETI Plantel Río Santiago
Israel Valeriano González González · Haziel González Casas
Asesor: Pedro Ulises Martínez Rangel

> **Este archivo es el contenido; la maqueta vive en `cartel_cientifico.html`.**
> Si se cambia uno hay que cambiar el otro. El tamaño está puesto en
> 90 × 120 cm y lo define el taller del 6 de noviembre: se ajusta en la
> regla `@page` del HTML y el resto escala con ella.

---

## Encabezado

**IACYBERSECURITY**
Un escáner de seguridad que mide sus propios errores

## Columna 1

**Problema.** Las herramientas de auditoría entregan hallazgos reales y falsos mezclados. Quien recibe el informe tiene que reproducir cada uno a mano. Y el ciclo termina ahí: nadie vuelve a atacar el sistema corregido para comprobar que sigue cerrado.

**Pregunta.** ¿Puede una herramienta reportar sólo lo que demuestra, corregirlo con inteligencia artificial y comprobar que la corrección funciona?

**Método.** Cuatro pasos:

1. **Atacar.** Doce vectores del OWASP Top 10, como peticiones HTTP reales contra aplicaciones propias.
2. **Corroborar.** Se repite el ataque con un valor inofensivo. Si el criterio también se activa, el hallazgo se descarta.
3. **Corregir.** Un modelo de lenguaje propone el parche; un catálogo local lo sustituye si no pasa las validaciones.
4. **Verificar.** Se vuelve a atacar y se comprueba que la aplicación sigue funcionando.

## Columna 2

**Resultados.** Detección 100 %, mitigación tras el parche 100 %, falsos positivos 0, funcionalidad preservada 100 %, detección por vector 0.67 s.

Sobre 72 escenarios (2 objetivos × 12 vectores × 3 repeticiones). Matrices de confusión: ciclo VP 72 · FP 0 · FN 0 · VN 72; rutas VP 41 · FP 0; dominio VP 48 · FP 0. Código ajeno (OWASP PyGoat): 2 confirmados, 0 falsos.

**No depende del equipo.** Instalación desde cero en un entorno nuevo, sin privilegios de administrador: las tres tasas se reprodujeron sin variación y el tiempo de ataque cambió 0.8 %.

**Lo que no se cumplió.** El análisis con inteligencia artificial tardó de 24.7 a 40.7 s frente a un límite de 20 s. La causa es el límite de tokens por minuto de la cuenta gratuita, no el cómputo: la detección, que no llama al modelo, tarda 0.67 s. Se reporta porque el umbral se fijó antes de medir.

## Columna 3

**La aportación.** Lo valioso no es la herramienta: es el criterio para decidir qué reportar. El control negativo sirve para cualquier detector que deba decidir si algo pertenece a una categoría.

**255 errores propios.** Falsos positivos encontrados en nuestro propio sistema, con su causa y su cifra antes y después. Cada uno dejó una prueba que impide que el criterio vuelva a relajarse. Un cero sin historia no distingue una medición rigurosa de un escenario cómodo.

**Derechos y costo.** Costo de desarrollo: $0, con herramientas libres y una computadora común. Los datos del laboratorio son ficticios y el registro advierte de no usar contraseñas reales. El motor rechaza todo objetivo que no sea local: el acceso no autorizado es delito (Código Penal Federal, arts. 211 bis 1 y ss.). Marco de datos personales: LFPDPPP (DOF 20/03/2025).

**Limitaciones.** El recorrido no ejecuta JavaScript y el sistema no inicia sesión por sí mismo. La sensibilidad contra código ajeno no está medida. La evaluación con especialistas y con usuarios sin formación técnica está diseñada y pendiente de aplicar.

## Banda inferior

**En palabras sencillas.** Una tienda en línea guarda los correos, las contraseñas y los pedidos de sus clientes, y basta un error pequeño en el código para que un desconocido entre y se los lleve.

Las herramientas que hoy revisan las páginas funcionan como una alarma demasiado sensible: suenan con todo, mezclan avisos falsos con los reales y nunca comprueban que el arreglo sirvió.

Esto trabaja como un cerrajero honesto. Intenta abrir la puerta con los trucos de un ladrón, pero sólo en un local que es nuestro. Si abre, prueba otra vez con una llave de juguete: si también abre, la falla era del detector y no la reporta. Cuando es real, cambia la cerradura, guarda la vieja y vuelve a intentar entrar. Sólo termina cuando el truco ya no funciona y la tienda sigue atendiendo.

**El sistema.** Captura del panel de control durante el ciclo completo (`docs/capturas/50_panel_principal.png`). Todo corre en el equipo de quien lo usa: no hay servidor, ni cuenta, ni datos que salgan de ahí.

---

## Lo que falta

- **Código QR.** Depende de si el repositorio se hace público. Es la única casilla marcada como pendiente en el cartel.
- **Tamaño definitivo.** Lo define el taller del 6 de noviembre.

## Cómo regenerarlo

```
chrome --headless=new --no-pdf-header-footer --print-to-pdf=cartel_cientifico.pdf cartel_cientifico.html
```

Comprobar después: una sola página, 900 × 1200 mm, cero bloques fuera de página y la imagen incrustada.
