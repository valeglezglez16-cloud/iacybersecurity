# -*- coding: utf-8 -*-
"""Contenido del cartel/triptico de FECIJAL 2026.

Fuente unica: de aqui lo toman cartel.py (el cartel que se entrega) y
construir.py (la version sobre la plantilla del taller). No duplicar el
texto en ningun otro archivo -- la deriva entre la maqueta y el contenido
ya costo cara una vez en este proyecto.

Version corta (06/11/2026). La primera redaccion llenaba las tres columnas
de prosa y el checklist del taller pide lo contrario: "la informacion es
breve, clara y atractiva (sintesis, no texto completo)". Se recorto
alrededor del 40 % y lo que se quito no se perdio: paso a las graficas
--los doce vectores, la cobertura del ciclo y los 255 falsos positivos
propios--, que es donde un dato se lee de un vistazo y una lista de doce
nombres separados por comas no se lee nunca.

Marcas de linea (las interpretan cartel.py y construir.py, no se imprimen):
  '>>' al inicio  -> frase de entrada en negrita hasta el primer punto
  '*'  al inicio  -> vineta
  '1'..'9'        -> lista numerada
  '.'  al inicio  -> entrada de bibliografia (sangria francesa)
  '~'  solo       -> parrafo en blanco de separacion
"""

TITULO = "IACYBERSECURITY"
LEMA = "Un escáner que ataca, corrige y comprueba — y mide sus propios errores"

# Sin el nombre ni el logotipo de la institucion de procedencia: el checklist
# del taller del 6 de noviembre lo prohibe expresamente. El folio identifica
# al proyecto.
CREDITOS = (
    "FECIJAL 2026  ·  Ingenierías  ·  Sistemas informáticos  ·  Folio JAL-SI-2500\n"
    "Israel Valeriano González González  y  Haziel González Casas"
    "  ·  Asesor: Pedro Ulises Martínez Rangel"
)

# Banda de cifras bajo el encabezado: (dato, que es)
CIFRAS = [
    ("100 %", "detección sobre 72 escenarios"),
    ("0", "falsos positivos"),
    ("100 %", "mitigación verificada reatacando"),
    ("255", "falsos positivos propios corregidos"),
    ("$0", "costo de operación"),
]

# Los doce vectores, para la rejilla de la figura 2. Tres palabras como
# mucho: en una rejilla se leen de un vistazo; en una frase con comas,
# como estaban antes, no se leen nunca.
VECTORES = [
    "Inyección SQL", "XSS reflejado", "XSS almacenado",
    "Ejecución remota por carga", "Referencia directa insegura",
    "Recorrido de rutas", "Inyección de comandos",
    "Divulgación de información", "Petición del lado del servidor",
    "Inyección de plantillas", "Redirección abierta",
    "Petición entre sitios",
]

# Cobertura del ciclo. Fuente: los trabajos y herramientas revisados en el
# protocolo; no se afirma nada que no este ahi.
#   'si' / 'no' / 'parcial'
COBERTURA = {
    "columnas": ["Atacar", "Corroborar", "Corregir", "Verificar"],
    "filas": [
        ("Escáneres de uso general", ["si", "parcial", "no", "no"]),
        ("Modelos de lenguaje", ["si", "no", "si", "no"]),
        ("IACYBERSECURITY", ["si", "si", "si", "si"]),
    ],
}

# Falsos positivos de la propia herramienta, por modulo. Medido y
# documentado en el protocolo.
FALSOS_PROPIOS = [
    ("Descubrimiento de rutas", 94, 0),
    ("Subdominios", 82, 3),
    ("Auditoría genérica", 81, 6),
    ("Reconocimiento externo", 7, 0),
]

SECCIONES = {

"INTRODUCCIÓN": """Una tienda en línea guarda los correos, las contraseñas y los pedidos de sus clientes. Basta un error pequeño en el código para que un desconocido entre y se los lleve.
~
Las herramientas que hoy las revisan funcionan como una alarma demasiado sensible: suenan con todo, mezclan avisos falsos con los reales y nunca comprueban que el arreglo sirvió.
~
IACYBERSECURITY cierra el ciclo completo sobre aplicaciones web propias: ataca, descarta sus propias falsas alarmas, corrige con inteligencia artificial y vuelve a atacar para comprobar que la falla quedó cerrada.""",

"ANTECEDENTES": """>>Herramientas consolidadas. Detectan, pero no explican la causa dentro del código, no generan el parche y no vuelven a atacar. Su límite está documentado desde 2004: una solicitud de patente de ese año dice que los falsos positivos hacen prácticamente imposible saber el nivel real de seguridad.
~
>>Modelos de lenguaje. Se usan para atacar (Deng et al., 2024; Xu et al., 2024) y para reparar (Pearce et al., 2023; Fu et al., 2023). Zhou et al. (2025) describen el intercambio: el análisis estático detecta poco con pocos falsos positivos; los modelos detectan más con más falsos positivos.
~
>>El hueco. No se encontró un trabajo que integre, en una sola herramienta de bajo costo, el objetivo vulnerable, el ataque, la explicación en español y la verificación del parche.""",

"META DE INGENIERÍA": """Construir una herramienta que recorra el ciclo completo —atacar, corroborar, corregir y verificar— sobre aplicaciones web propias, y que reporte únicamente lo que puede sostener con evidencia.
~
>>Criterios de éxito, fijados antes de medir.
*Detección sobre el objetivo vulnerable ≥ 80 %
*Falsos positivos sobre el objetivo corregido = 0
*Mitigación verificada tras el parche ≥ 80 %
*Preservación funcional tras el parche = 100 %
*Detección por vector < 5 s; análisis y corrección < 20 s
*Herramientas gratuitas, sin privilegios de administrador
~
El cero de falsos positivos se exige junto con un mínimo de detección: por separado, un detector que no reporta nada también tiene cero falsos positivos.""",

"JUSTIFICACIÓN": """>>Magnitud. 104.9 millones de personas usan internet en México, el 86.1 % de la población de seis años o más (INEGI, 2026). Verizon (2025), sobre 12 195 brechas confirmadas, ubicó la explotación de vulnerabilidades como vía de entrada en el 20 % de los casos, un 34 % más que el año anterior.
~
>>Deber legal. Quien guarda datos de otras personas está obligado a protegerlos y a comprobar que las medidas funcionan. Un comercio pequeño rara vez puede pagar una auditoría que se lo verifique.
~
>>Aportación. Lo valioso no es la herramienta, sino el criterio con que decide qué reportar: ¿el criterio se activó por lo que afirma medir, o se activa con cualquier cosa?""",

"OBJETIVOS": """>>General. Desarrollar un sistema que integre pruebas de penetración e inteligencia artificial para detectar y reparar vulnerabilidades en aplicaciones web de Python y Flask, con fines de aprendizaje, capaz de atacar un objetivo propio, explicar cada hallazgo en español y proponer parches verificables.
~
>>Específicos.
1Construir dos aplicaciones web propias con doce vulnerabilidades sembradas, de verdad conocida.
2Construir un motor que ejecute pruebas reales de las doce.
3Integrar un modelo que genere la explicación en español, la categoría OWASP, la puntuación CVSS y el parche.
4Desarrollar un tablero que aplique los parches con respaldo automático del archivo original.
5Registrar cada incidencia con su carga útil, su corrección y su sello de tiempo.
6Validar comparando el objetivo antes y después de cada parche.
7Evaluar la comprensión y la usabilidad con especialistas y con personas sin formación técnica.""",

"METODOLOGÍA_1": """Enfoque mixto de alcance experimental: cada prueba tiene un resultado objetivo —la vulnerabilidad se explota o no, se mitiga o no— y compara el estado del objetivo antes y después.""",

"METODOLOGÍA_2": """>>Verdad conocida. Dos aplicaciones web propias con doce vulnerabilidades sembradas a propósito. Como se sabe dónde está cada una, se puede medir no solo lo que el sistema acierta, sino lo que se inventa y lo que se le escapa.
~
>>La medición. 72 escenarios: 2 objetivos × 12 vectores × 3 repeticiones. Fase A sobre el objetivo vulnerable; se aplican los doce parches; fase B sobre el corregido, más una batería funcional de cinco puntos. Entre fases se limpian los datos, porque un comentario guardado durante el ataque sobrevive a la corrección y falsearía la medición.
~
>>Materiales. Python, Flask, Streamlit, SQLite y la interfaz de Groq. Costo $0, sin privilegios de administrador. Acompañan al código 982 pruebas automatizadas, y todo corre contra 127.0.0.1.""",

"CREATIVIDAD E INNOVACIÓN": """>>El control negativo. Cada hallazgo se repite con un valor inofensivo en el mismo campo. Si el criterio también se activa sin ataque, el hallazgo se descarta: no medía lo que afirmaba medir. Es el control de un experimento aplicado a un criterio de software, y no apareció en ninguna de las fichas de patente revisadas.
~
>>Medir el error propio. El sistema no se juzga solo por lo que encuentra, sino por lo que se inventa. Cada falso positivo corregido dejó una prueba automatizada que impide que ese criterio vuelva a relajarse.
~
>>La IA opina, no decide. El modelo propone el parche y lo explica en español, pero nunca cambia un veredicto: verificar es observar el efecto en el objetivo, y el modelo no toca el objetivo. Si su parche no pasa las validaciones, entra el del catálogo local y el informe dice cuál se aplicó.""",

"RESULTADOS": """Las 72 vulnerabilidades presentes se detectaron y se cerraron, sin reportar ninguna falsa. Los cinco puntos de la batería funcional siguieron respondiendo tras los doce parches: cerrar la falla no costó el servicio.
~
>>Otros dos barridos con verdad conocida. Rutas y archivos expuestos: 41 aciertos, 0 falsos. Dominio y correo: 48 aciertos, 0 falsos.
~
>>Contra código ajeno. Sobre OWASP PyGoat, que no escribimos: 3 hallazgos, 2 corroborados y 1 refutado por su control negativo. La sensibilidad no está medida.
~
>>No depende del equipo. Instalado desde cero en un entorno nuevo y sin privilegios de administrador, las tres tasas se reprodujeron sin variación y el tiempo de ataque cambió 0.8 %.""",

"CONCLUSIONES": """1El ciclo cerrado funciona. Las doce se detectaron, se corrigieron y se comprobó que quedaron cerradas sin romper la aplicación, en los dos objetivos y en las tres repeticiones.
2El cero se sostiene porque hay con qué medirlo. Se obtuvo sobre un banco de verdad conocida y se mantuvo contra código ajeno. Es el resultado de corregir 255 falsos positivos propios, no de un criterio indulgente.
3La aportación es trasladable. El control negativo no depende de la seguridad web: sirve para cualquier detector que deba decidir si algo pertenece a una categoría.
4Un criterio incumplido también es un resultado. El umbral de 20 s se fijó antes de medir y se reporta incumplido.
5Límites declarados. El recorrido no ejecuta JavaScript y el sistema no inicia sesión solo. La sensibilidad frente a código ajeno no está medida. La evaluación con especialistas y con personas sin formación técnica está diseñada y pendiente de aplicar.""",

"REFERENCIAS BIBLIOGRÁFICAS": """.Deng, G., Liu, Y., Mayoral-Vilches, V., Liu, P., Li, Y., Xu, Y., Zhang, T., Liu, Y., Pinzger, M., y Rass, S. (2024). PentestGPT: Evaluating and harnessing large language models for automated penetration testing. 33rd USENIX Security Symposium, 847-864.
.FIRST.org. (2019). Common Vulnerability Scoring System version 3.1: Specification document.
.Fu, M., Tantithamthavorn, C., Nguyen, V., y Le, T. (2023). ChatGPT for vulnerability detection, classification, and repair: How far are we? APSEC 2023. IEEE.
.Happe, A., y Cito, J. (2023). Getting pwn'd by AI: Penetration testing with large language models. ESEC/FSE 23, 2082-2086. ACM.
.Instituto Nacional de Estadística y Geografía. (2026). Encuesta Nacional sobre Disponibilidad y Uso de Tecnologías de la Información en los Hogares (ENDUTIH) 2025.
.Ley Federal de Protección de Datos Personales en Posesión de los Particulares. (2025). Diario Oficial de la Federación, 20 de marzo de 2025.
.MITRE Corporation. (2026). ATT&CK Enterprise Matrix. https://attack.mitre.org/
.OWASP Foundation. (2020). Web Security Testing Guide (v4.2).
.OWASP Foundation. (2021). OWASP Top 10: 2021. https://owasp.org/Top10/
.Pearce, H., Tan, B., Ahmad, B., Karri, R., y Dolan-Gavitt, B. (2023). Examining zero-shot vulnerability repair with large language models. IEEE Symposium on Security and Privacy, 2339-2356.
.Verizon. (2025). 2025 Data Breach Investigations Report.
.Xu, J., Stokes, J. W., McDonald, G., Bai, X., Marshall, D., Wang, S., Swaminathan, A., y Li, Z. (2024). AutoAttacker: A large language model guided system to implement automatic cyber-attacks. arXiv.
.Zhou, X., Cao, S., Sun, X., y Lo, D. (2025). Large language model for vulnerability detection and repair: Literature review and the road ahead. ACM TOSEM, 34(5), Art. 145.
~
Lista completa de 37 fuentes en el protocolo de investigación del proyecto.""",
}

# nombre de archivo, relacion ancho/alto, pie con su acreditacion
FIGURAS = {
    "fig1": ("fig1_ciclo.png", 2.997,
             "Figura 1. Ciclo de trabajo del sistema. Fuente: elaboración propia."),
    "fig2": ("fig2_resultados.png", 2.093,
             "Figura 2. Matriz de confusión y criterios de éxito, sobre 72 escenarios. "
             "Fuente: elaboración propia."),
}
