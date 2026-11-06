# -*- coding: utf-8 -*-
"""Contenido del triptico FECIJAL 2026.

Fuente unica: de aqui lo toma construir.py. No duplicar el texto en ningun
otro archivo -- la deriva entre la maqueta y el contenido ya costo cara una
vez en este proyecto.

Marcas de linea (las interpreta construir.py, no se imprimen):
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

SECCIONES = {

"INTRODUCCIÓN": """Una tienda en línea guarda los correos, las contraseñas y los pedidos de sus clientes. Basta un error pequeño en el código para que un desconocido entre y se los lleve.
~
Las herramientas que hoy revisan páginas web funcionan como una alarma demasiado sensible: suenan con todo, mezclan avisos falsos con los reales y nunca comprueban que el arreglo sirvió. Quien recibe el informe tiene que reproducir cada aviso a mano para saber cuáles eran ciertos.
~
IACYBERSECURITY cierra el ciclo completo sobre aplicaciones web propias: ataca, descarta sus propias falsas alarmas, corrige con inteligencia artificial y vuelve a atacar para comprobar que la falla quedó cerrada y que la página sigue funcionando.""",

"ANTECEDENTES": """>>Herramientas consolidadas. Los escáneres de uso general detectan vulnerabilidades, pero no explican su causa dentro del código, no generan parches y no vuelven a atacar. Su limitación está documentada desde 2004: una solicitud de patente de ese año señala que los falsos positivos hacen prácticamente imposible determinar el nivel real de seguridad.
~
>>Modelos de lenguaje en seguridad. PentestGPT (Deng et al., 2024) y AutoAttacker (Xu et al., 2024) los usan para atacar; Pearce et al. (2023) y Fu et al. (2023), para reparar. La revisión de Zhou et al. (2025) describe el intercambio que define el problema: el análisis estático detecta poco con pocos falsos positivos, y los modelos detectan más con más falsos positivos.
~
>>El hueco. En la búsqueda bibliográfica no se encontró un trabajo que integre, en una sola herramienta de bajo costo, el objetivo vulnerable, el motor de ataque, la explicación en español y la verificación del parche. Y los sistemas del sector coinciden en un punto: la confianza del modelo no es prueba.""",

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
El cero de falsos positivos se exige junto con un mínimo de detección porque cada criterio, por separado, puede cumplirse sin servir de nada: un detector que no reporta nada tiene cero falsos positivos, y uno que reporta todo tiene detección máxima con un informe inservible.""",

"JUSTIFICACIÓN": """>>Magnitud. La ENDUTIH 2025 estimó 104.9 millones de personas usuarias de internet en México, el 86.1 % de la población de seis años o más (INEGI, 2026). Verizon (2025), sobre 12 195 brechas confirmadas, ubicó la explotación de vulnerabilidades como vía de entrada en el 20 % de los casos, con un aumento del 34 % respecto al año anterior.
~
>>Deber legal. Quien guarda datos de otras personas está obligado a protegerlos con medidas técnicas y a comprobar que funcionan. Un comercio pequeño rara vez puede pagar una auditoría que se lo verifique.
~
>>Aportación metodológica. Lo valioso no es la herramienta, sino el criterio con que decide qué reportar. El control negativo responde a una pregunta que le sirve a cualquier detector: ¿el criterio se activó por lo que afirma medir, o se activa con cualquier cosa?""",

"OBJETIVOS": """>>General. Desarrollar un sistema automatizado que integre pruebas de penetración e inteligencia artificial para detectar y reparar vulnerabilidades en aplicaciones web construidas con Python y Flask, con fines de aprendizaje, capaz de ejecutar ataques controlados sobre un objetivo propio, explicar cada hallazgo en español y proponer parches verificables.
~
>>Específicos.
1Construir dos aplicaciones web propias con vulnerabilidades intencionales, que sirvan de banco de pruebas de verdad conocida.
2Construir un motor que ejecute pruebas reales de las doce vulnerabilidades del catálogo: inyección SQL, XSS reflejado y almacenado, ejecución remota por carga de archivos, referencia directa insegura a objetos, recorrido de rutas, inyección de comandos, divulgación de información, falsificación de petición del lado del servidor, inyección de plantillas, redirección abierta y falsificación de petición entre sitios.
3Integrar un modelo de lenguaje que genere la explicación en español, la categoría OWASP, la puntuación CVSS y el parche.
4Desarrollar un tablero para ejecutar los ataques y aplicar los parches con respaldo automático del archivo original.
5Registrar cada incidencia en una base de datos con su carga útil, su corrección y su sello de tiempo.
6Validar comparando el estado del objetivo antes y después de cada parche.
7Evaluar la comprensión y la usabilidad con especialistas y con personas sin formación técnica.""",

# La metodologia va partida en dos: la figura del ciclo se intercala.
"METODOLOGÍA_1": """Enfoque mixto con predominio del desarrollo tecnológico y alcance experimental: cada prueba tiene un resultado objetivo —la vulnerabilidad se explota o no, se mitiga o no— y compara el estado del objetivo antes y después de cada intervención.""",

"METODOLOGÍA_2": """>>Banco de pruebas de verdad conocida. Se escribieron dos aplicaciones web propias con doce vulnerabilidades sembradas a propósito. Como se sabe exactamente dónde está cada una, se puede calcular no solo lo que el sistema acierta, sino lo que se inventa y lo que se le escapa. Sin esa verdad conocida no hay forma de medir el error propio.
~
>>Diseño de la medición. 72 escenarios: 2 objetivos × 12 vectores × 3 repeticiones. En la fase A se ataca el objetivo vulnerable; se aplican los doce parches; en la fase B se vuelve a atacar y se ejecuta una batería funcional de cinco puntos. Entre fases se limpian los datos, porque un comentario guardado durante el ataque sobrevive a la corrección y falsearía la medición.
~
>>Materiales. Python, Flask, Streamlit, SQLite y la interfaz de Groq con los modelos gpt-oss y Llama 3.3. Costo de operación: $0. Acompañan al código 982 pruebas automatizadas. Todo corre contra 127.0.0.1 y el motor rechaza cualquier objetivo que no sea local.""",

"CREATIVIDAD E INNOVACIÓN": """>>El control negativo. Cada hallazgo se repite con un valor inofensivo en el mismo campo. Si el criterio también se activa sin ataque, el hallazgo se descarta: no medía lo que afirmaba medir. Es el control de un experimento, aplicado a un criterio de software. En la búsqueda de patentes no apareció en ninguna de las fichas revisadas.
~
>>Medir el error propio. El sistema no se juzga solo por lo que encuentra, sino por lo que se inventa. Durante el desarrollo se detectaron y corrigieron 255 falsos positivos de la propia herramienta, cada uno con su causa, su cifra antes y después, y una prueba automatizada que impide que el criterio vuelva a relajarse.
~
Un ejemplo medido: buscar rutas ocultas suponiendo que «si no da error, existe» producía 94 falsos positivos contra una página que responde a cualquier dirección. Calibrando primero con rutas inventadas al azar, bajó a 0.
~
>>La IA opina, no decide. El modelo propone el parche y lo explica en español, pero nunca cambia un veredicto: un modelo de lenguaje no puede verificar una explotación, porque verificar es observar el efecto en el objetivo. Si su parche no pasa las validaciones entra el del catálogo local, y el informe dice cuál de los dos se aplicó.""",

# El parrafo con las cifras gruesas (72 detectadas, 72 cerradas, 0 falsas) se
# quito a proposito: lo dice la figura 2, que esta justo encima. Aqui va solo
# lo que la figura no puede mostrar.
"RESULTADOS": """Los cinco puntos de la batería funcional siguieron respondiendo tras los doce parches: cerrar la falla no costó el servicio.
~
>>Otros dos barridos con verdad conocida. Rutas y archivos expuestos: 41 aciertos, 0 falsos. Dominio y correo: 48 aciertos, 0 falsos.
~
>>Contra código ajeno. Sobre OWASP PyGoat, que no escribimos, se reportaron 3 hallazgos: 2 corroborados —laboratorios de XSS del propio proyecto— y 1 refutado por su control negativo. La sensibilidad no está medida.
~
>>No depende del equipo. Instalado desde cero en un entorno nuevo y sin privilegios de administrador, las tres tasas se reprodujeron sin variación y el tiempo de ataque cambió 0.8 %.
~
>>Lo que no se cumplió. El análisis con IA tardó de 24.7 a 40.7 s frente al umbral de 20 s. La causa es el límite de tokens por minuto de la cuenta gratuita, no el cómputo: la detección, que no llama al modelo, tarda 0.67 s.""",

"CONCLUSIONES": """1El ciclo cerrado funciona. Las doce vulnerabilidades se detectaron, se corrigieron y se comprobó que quedaron cerradas sin romper la aplicación, en los dos objetivos y en las tres repeticiones.
2El cero de falsos positivos se sostiene porque hay con qué medirlo. Se obtuvo sobre un banco de verdad conocida y se mantuvo contra código que no escribimos. Es el resultado de haber corregido 255 falsos positivos propios, no de un criterio indulgente.
3La aportación es trasladable. El control negativo no depende de la seguridad web: sirve para cualquier detector que deba decidir si algo pertenece a una categoría.
4Un criterio incumplido también es un resultado. El umbral de 20 s se fijó antes de medir y se reporta incumplido. Un criterio que solo se informa cuando se cumple deja de ser un criterio.
5Límites declarados. El recorrido no ejecuta JavaScript y el sistema no inicia sesión por sí mismo. La sensibilidad frente a código ajeno no está medida. La evaluación con especialistas y con personas sin formación técnica está diseñada y pendiente de aplicar.""",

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
