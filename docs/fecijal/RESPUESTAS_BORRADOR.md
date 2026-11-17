# Respuestas — borrador

Sin cuidar redacción, como quedamos.

---

## 1. §8.4 — Habilidades

**1.1 ¿Qué sentí justo ahí?**

Risa, o sea, "no manches, fue eso". Doce caracteres en un formulario y
ya estaba adentro, sin contraseña, al primer intento.

La risa me duró como dos segundos. Luego me cayó el veinte de que ese
formulario de login lo había escrito yo la semana anterior y yo pensaba
que estaba bien. No es que hubiera hecho algo mal por descuido: lo hice
como sé hacerlo, y así de fácil se rompe.

**1.2 ¿De dónde me venía la idea de que era difícil?**

Dos cosas, y creo que la segunda pesa más.

Lo primero es lo de todos, películas y series. El hacker es alguien
tecleando rapidísimo en una pantalla negra con letras verdes haciendo
algo que nadie entiende. De ahí te queda que para romper un sistema
necesitas un conocimiento raro, medio secreto, que tú no vas a tener.

Lo segundo es la escuela, y eso es lo que de verdad me lo instaló. En
clase te enseñan a construir, nunca a romper. Lo único que importa es
que el programa funcione. Y el usuario que prueba el programa eres tú,
así que tú escribes lo que el programa espera. Nunca ves el otro lado.
Y lo que no ves se siente difícil.

O sea que yo pensaba dos cosas: que la seguridad era de
especialistas, y que lo que yo escribo no es blanco de nadie. Las dos
falsas.

**1.3 ¿Cambió cómo programo?**

Sí, y es concreto.

Ahora, cada vez que escribo algo que recibe datos, la primera pregunta
que me hago es de dónde viene ese dato y quién lo escribió. Antes
daba por hecho que en el campo "usuario" va un usuario. Ya no.

En la práctica: consultas parametrizadas siempre, nunca concatenar;
escapar lo que sale a la pantalla; validar la entrada con una
expresión regular en vez de confiar; y no meter nada del usuario en
una ruta de archivo sin limpiarla.

Y algo que no esperaba: esa misma pregunta —quién escribió ese byte—
es la que después me sirvió para los falsos positivos. Es la misma
pregunta de los dos lados. Cuando programas, para no confiar en lo que
entra. Cuando auditas, para no concluir de lo que sale.

**1.4 El día que me quedé trabado**

Estaba intentando que el sistema distinguiera si dos respuestas del
servidor eran la misma página de error o páginas distintas. Sin eso el
descubrimiento de rutas no sirve: si no puedo separar la página de "no
encontrado" de una página real, entonces cualquier ruta parece que
existe.

feroxbuster, que es una herramienta buena y usada por todos, eso lo
resuelve con simhash y un umbral de distancia de 3 sobre 64 bits. Lo
implementé igualito y no funcionaba. Y no fallaba feo, que hubiera
sido más fácil: daba resultados que se veían razonables hasta que los
revisaba uno por uno.

Ahí me atoré en serio. Como estaba usando el criterio de una
herramienta que sí funciona, di por hecho que el error era mío, y me
pasé un buen rato releyendo mi propio código buscando un bug que no
estaba ahí. Creo que es lo peor que te puede pasar depurando: buscar
en el único lugar donde el error no está.

**1.5 ¿Cómo salí?**

Dejé de buscar el bug y medí.

Agarré dos páginas de error idénticas salvo por la ruta pedida, que
por lógica tendrían que dar distancia casi cero, y la distancia me
salió 8. Casi el triple del umbral. Con ese número la explicación
salió sola: simhash está hecho para documentos grandes, donde un
cambio chico mueve pocos bits. Una página de error no es un documento
grande, y la ruta es una parte importante de lo que trae, así que
cambiarla mueve muchos bits.

No era un error mío. Era un umbral correcto, pero para otro contexto.

Lo cambié por dos pasos: primero normalizo el texto que varía (la ruta
probada, los números largos, el hexadecimal) y después comparo con
similitud de Jaccard, que aguanta cualquier longitud.

Lo que me llevé de ahí: que un umbral publicado por una herramienta
reconocida vale para su caso, no para todos. Y que cuando algo no
funciona y no sé por qué, medir el caso concreto me da la respuesta
más rápido que volver a leer el código.

(Me volvió a pasar parecido después, con una recursión infinita: la
batería completa de pruebas estaba rota y mis 832 pruebas seguían
pasando en verde, porque ninguna exigía que la herramienta saliera de
verdad a la red. Eso solo se vio apuntando a un objetivo real.)

**1.6 Lo que sé hacer hoy y no sabía en mayo**

- [x] Escribir código que otros puedan leer — 170 módulos, una pestaña
      del panel por archivo, y el catálogo como fuente única: agregar
      una vulnerabilidad se hace en un solo lugar
- [x] Probar mi código en serio — 832 pruebas, incluidas unas que
      levantan el CMS, le aplican los 12 parches y comprueban que los
      ataques ya no funcionan
- [x] Medir en vez de suponer — tres arneses que cualquiera puede
      correr por línea de comandos y sacar las mismas matrices que
      reporto
- [x] Leer RFCs y normas en inglés — RFC 7208 (SPF), 7505 (null MX),
      8446 (TLS 1.3), 8460 y 8461 (TLS-RPT y MTA-STS), la guía WSTG de
      OWASP, y las fichas de MITRE ATT&CK, CAPEC y D3FEND
- [x] Usar Git de verdad — 42 revisiones fechadas, cada una con su
      motivo; la bitácora salió del historial, no la escribí al final
- [x] Depurar algo que falla sin saber por qué — lo de simhash, y lo
      de la recursión con todas las pruebas en verde
- [x] Diseñar en módulos — motor, reconocimiento, verificación,
      remediación y panel van por separado, y los módulos que agregué
      después no pueden alterar el ciclo de los 12 vectores
- [x] Darme cuenta de cuándo mi propio resultado está mal — 255 falsos
      positivos encontrados en mi propio sistema

Y estas que agrego, porque las aprendí aquí y no venían en la lista:

- [x] Diseñar una medición, no nada más un programa. Escribir el
      detector es la mitad. La otra mitad es construir contra qué
      comparar.
- [x] Leer los criterios de las herramientas del sector y adaptarlos.
      La calibración con rutas aleatorias la tomé de ffuf, el filtrado
      por similitud de feroxbuster, los matchers compuestos de Nuclei,
      los criterios de TLS de sslyze y testssl.sh. Adaptarlos, no
      copiarlos, que para eso me sirvió lo del umbral.
- [x] Trabajar contra los límites reales de un servicio de afuera.
      Tres límites distintos de la cuota gratuita del modelo, cada uno
      con remedio distinto, y dos de ellos llegan con el mismo código
      de error.
- [x] Escribir para que otro entienda por qué, no nada más qué. Cada
      criterio endurecido está documentado con el falso positivo que
      lo provocó y la cifra.
- [x] Automatizar mi propia disciplina. Hay pruebas cuyo único trabajo
      es impedir que alguien relaje un criterio en silencio. Ese
      alguien soy yo dentro de dos meses.

---

## 2. §4.1 — El problema técnico

**2.1 ¿Qué hace mal una herramienta de auditoría automatizada?**

Usa criterios que se activan con respuestas que no son lo que el
criterio dice medir. El problema no está en el ataque, está en cómo se
lee la respuesta.

Casos que yo mismo tuve:

- Dar por hecho que una ruta existe porque el servidor no contestó
  404. Contra un sitio con ruta catch-all, que responde 200 a
  cualquier cosa, la lista entera de rutas "existe". A mí eso me dio
  94 falsos positivos.
- Leer el cuerpo de un redireccionamiento como si fuera salida de la
  aplicación. Flask ahí escribe la URL que le pediste, con el payload
  adentro. Me dio 37 hallazgos de inyección de comandos en un endpoint
  que nada más redirige.
- Buscar el marcador de XSS en una respuesta que no es HTML. Un
  endpoint que devuelve JSON lo tenía porque una petición anterior
  había registrado un usuario con ese nombre. Otros 37 falsos.
- Contar subdominios sin revisar si la zona tiene comodín DNS. Con
  `*.dominio` cualquier nombre resuelve: reporté 82 y existían 3.
- Leer los métodos peligrosos de la cabecera `Allow` de un 405, que es
  justo la lista de lo que el servidor rechaza.

Todos son el mismo error de fondo: leer como salida de la aplicación
algo que no lo era.

Y que el problema existe no es cosa mía: está escrito en las propias
herramientas líderes, en forma de funciones hechas para contenerlo.
ffuf tiene calibración automática, feroxbuster filtrado por similitud,
Nuclei matchers compuestos. Tres herramientas distintas, cada una con
una función dedicada al mismo problema.

**2.2 ¿Qué tiene que hacer quien recibe un informe así?**

Reproducir a mano cada hallazgo antes de poder usar cualquiera, porque
si están mezclados ninguno vale por sí solo. O sea que necesita a
alguien que sepa reproducir un ataque, y tiempo proporcional a cuántos
hallazgos traiga.

Un informe que tienes que verificar completo antes de usarlo no hace
el trabajo: te lo pasa a ti. Y cuando son muchos, lo que pasa en la
práctica es que se deja de leer.

**2.3 ¿Qué no hace ninguna después de reportar?**

No comprueba que la corrección cierre la vulnerabilidad que reportó.
El ciclo se acaba en el informe. De ahí en adelante, "ya quedó
arreglado" es una afirmación del que aplicó el parche, no una medición
sobre el objetivo. Nadie vuelve a lanzar el mismo ataque contra el
sistema ya corregido para ver si todavía funciona.

**2.4 ¿Por qué ninguna publica su tasa de error?**

Porque para calcularla necesitas un objetivo del que sepas la verdad:
qué vulnerabilidades tiene y, sobre todo, cuáles NO tiene. Sin eso no
hay con qué armar la matriz de confusión. Contra un sistema real, un
falso positivo y un hallazgo que nadie ha confirmado se ven igualitos,
y un falso negativo no se ve nunca.

Ellas auditan sistemas de terceros, que no enseñan su verdad. No es
que no quieran publicar el número: en su escenario no existe el dato
con el que se saca.

---

## 3. §2 — Producto, proceso o servicio

**3.1 ¿Qué entrego?**

Un producto: software que se instala y corre en la máquina del
usuario.

Le entrego el repositorio completo, con los dos objetivos vulnerables,
el motor de ataque, los módulos de reconocimiento, el panel y los tres
arneses de medición. Lo clona, instala las dependencias con pip y lo
lanza con `python start.py`. De ahí en adelante todo pasa en su
equipo: los objetivos se levantan en 127.0.0.1, el panel en el 8501 y
la base de datos es un archivo local.

**3.2 ¿Por qué no es servicio?**

Porque no hay nada mío hospedado a lo que se conecte. No hay servidor
mío, ni cuenta, ni suscripción, ni datos que salgan de su máquina. Lo
único que sale a internet es la llamada a la API del modelo, y es
opcional: sin internet el sistema se degrada de forma controlada y
sigue trabajando con el catálogo local de correcciones (eso es el
RNF-03). Si yo apago mi computadora, la suya sigue auditando igual.

Y tampoco es proceso, aunque sí haya un método atrás. El ciclo
—detectar, corroborar, corregir, verificar— es la aportación de método
y lo digo en el §5, pero un método escrito no audita solo, hay que
ejecutarlo. Lo que entrego es el software que lo implementa y que ya
está medido.

---

## 4. §5 — Utilidad metodológica

**4.1 ¿El control negativo serviría para un detector de otra cosa?**

Sí, para cualquiera. No tiene nada de seguridad informática, es el
control de un experimento aplicado a un criterio de software.

La idea completa cabe en una frase: repites la misma prueba con un
valor inofensivo, y si el criterio también se activa, no estaba
midiendo lo que decía, así que el hallazgo se tira.

Eso vale igual para fraude, para spam, para detectar una falla en un
motor, para lo que sea que decida "esto que estoy viendo es X". La
pregunta que contesta es siempre la misma: ¿se activó por lo que dice
medir, o se activa con cualquier cosa?

Y hay un detalle del orden que también es general: el control va antes
que la reproducibilidad. Un hallazgo que se repite 3 de 3 se ve
sólido, pero si su control también dispara 3 de 3, eso no es
reproducible, es un criterio roto. Un criterio roto se repite con la
misma estabilidad que uno bueno.

**4.2 ¿Qué se lleva alguien que nunca use mi código?**

Tres cosas, y ninguna necesita el software:

1. El control negativo, y que va antes que la reproducibilidad.
2. Que la verdad conocida se puede construir, y que hacen falta los
   dos modos: el que sí tiene lo que buscas y el que no. Si mides solo
   contra el limpio, un detector que no reporte nada saca cero falsos
   positivos y se ve perfecto siendo inútil.
3. Que un arnés construido contra el objetivo propio mide lo que el
   objetivo propio tiene. Mis tres matrices dan 1.000 y aun así la
   primera medición contra código ajeno encontró seis defectos que
   ninguna veía.

No aporto un escáner. Aporto una forma de saber si un detector —el mío
o el de quien sea— está midiendo lo que dice que mide.

---

## 5. §8.3 — Condiciones de prueba

**5.1 ¿Por qué dos objetivos y no uno?**

Para que ningún criterio dependiera de cómo escribí yo un archivo. Las
mismas 12 vulnerabilidades están en dos aplicaciones distintas, con
estructura, variables y APIs diferentes, y cada corrección tiene que
encajar en el contexto de la suya.

Un vector que funciona en los dos está atacando la vulnerabilidad. Uno
que solo funciona en uno estaba pegado a mi forma de programar, no a
la falla, y ese criterio no sirve fuera de ahí. Con un solo objetivo
no hay manera de notar la diferencia.

Y lo que me deja saber un objetivo mío que uno real no: la verdad. Sé
cuántas vulnerabilidades hay, dónde están, y sobre todo que fuera de
esas 12 no hay ninguna más. Por eso puedo contar falsos positivos y
falsos negativos. En un objetivo real, un hallazgo sin confirmar y un
falso positivo se ven idénticos.

**5.2 ¿Por qué los dos modos del objetivo de control?**

Porque miden errores opuestos y con uno solo no alcanza.

En modo limpio el objetivo no expone nada, así que todo lo que el
sistema reporte es falso positivo. En modo expuesto sí sirve de verdad
un .env, un .git/HEAD y un backup.sql, así que todo lo que no reporte
es falso negativo.

Con nada más el limpio, un detector que nunca reportara nada sacaría
cero falsos positivos y puntuación perfecta siendo completamente
inútil. Medir solo los falsos positivos premia al ciego. Es la misma
razón por la que en el §4.2 pido cero falsos positivos junto con un
mínimo de detección: los dos a la vez, o cualquiera de los dos se
cumple haciendo trampa.

Y el limpio no es amable, está hecho como el peor caso: ruta catch-all
que responde 200 a todo, `Allow` que anuncia lo que rechaza, banner
con CVE conocidos, formulario de login en todas las páginas, un
traceback citado en el contenido y un 403 ante cualquier parámetro.
Versiones anteriores de mi propio sistema sacaron decenas de falsos
positivos ahí.

**5.3 ¿Por qué zonas DNS inventadas y no un dominio real?**

Porque lo que hay que medir no se puede contratar. Para hacerlo de
verdad tendría que registrar un dominio, ponerle comodín DNS, dejar
abierta la transferencia de zona, colgarle un CNAME a un bucket sin
reclamar y exponer Redis y MySQL a internet. O sea, montar en
producción exactamente lo que el sistema enseña a detectar, y dejarlo
ahí todo el tiempo que dure la medición.

Inyectando las respuestas del resolver corre el mismo código de
análisis, nada más con la red simulada. No hay una versión "de prueba"
del criterio, es el de siempre recibiendo respuestas controladas.

Y son cuatro zonas, no dos, porque hay cuatro clases de falla:

- limpia (bien configurada y con comodín) → todo hallazgo es falso
  positivo
- expuesta (sin SPF/DMARC, CNAME colgando, AXFR abierto) → lo que
  falte es falso negativo
- rota → el registro está publicado y no se puede evaluar
- caduca → lo que se rompe solo con el paso del tiempo

La rota es la que más tardé en ver que faltaba, y es el caso más común
en un dominio real: el registro está ahí y no funciona. Es peor que la
ausencia, porque el que lo publicó se cree protegido. Un SPF que
obliga al que recibe a devolver PermError deja al dominio como si no
tuviera SPF, nada más que nadie lo va a revisar.

Con las cuatro se ejercen 32 de 32 criterios. Antes de meter las dos
últimas, 13 de esos 32 no los ejercía ninguna zona: subían los
verdaderos negativos sin que nadie comprobara si sabían detectar, y si
uno hubiera estado roto la matriz igual habría salido perfecta. Ya hay
una prueba que lo impide.

**5.4 ¿Por qué necesitaba PyGoat?**

Porque los tres arneses los hice yo, contra objetivos que escribí yo,
y eso mide lo que yo esperaba encontrar. Mis objetivos están hechos
como mi herramienta espera que estén.

PyGoat no. Es de OWASP, está en Django y lo escribió gente que no sabe
que mi sistema existe. Y en la primera corrida salieron seis defectos
míos que las tres matrices no detectaban:

1. No sabía autenticarse. PyGoat redirige todo al login, y el barrido
   gastó 11 mil peticiones auditando una sola página. No estaba
   auditando la aplicación, estaba auditando su puerta.
2. Era un escáner de puro GET, y 43 de las 46 entradas de PyGoat son
   POST.
3. El recorrido solo seguía enlaces `<a href>`, y la navegación de
   PyGoat la hace JavaScript: recorrió 51 páginas y encontró cero
   formularios en una aplicación llena de formularios.
4. El cuerpo del POST le pisaba el token anti-CSRF, así que Django
   rechazaba todo con 403. No se probaba nada y el informe salía
   limpio.
5. Los formularios se barrían después de corroborar, así que sus
   hallazgos llegaban al informe sin veredicto. Justo lo que mi propia
   regla prohíbe.
6. La corroboración verificaba por GET lo que se había hallado por
   POST. Eso no lo refuta, lo deja sin reproducir, y lo no corroborado
   no entra al informe. O sea que el hallazgo se perdía en silencio.

Ninguno era sutil. Uno gastaba once mil peticiones. Y ninguno se veía
con 1.000 de precisión y sensibilidad en las tres matrices.

---

## 6. §9.1 — Qué significan los resultados

**6.1 Un informe con cero falsos positivos, ¿qué le cambia a quien lo recibe?**

Cambia quién hace el trabajo de verificar.

Antes: llegan N hallazgos, ninguno vale solo, y para actuar sobre
cualquiera hay que reproducirlo a mano. Eso pide a alguien que sepa
hacerlo y tiempo proporcional a cuántos sean. En la práctica es una de
dos: o contratas a alguien que lo revise, o el informe no se usa.

Ahora: cada hallazgo llega con su control negativo, su
reproducibilidad y su veredicto, y lo que no está corroborado no entra
al informe. La regla es dura: sin veredicto no se reporta. Quien lo
recibe puede priorizar por severidad y ponerse a corregir, sin
reproducir nada primero.

Y algo que importa igual: lo refutado no se borra. Se queda en el
informe con su veredicto, para que se vea qué se descartó y por qué.
Un informe que nada más enseña lo que acertó no se puede auditar.

Eso sí, hay que decirlo con su alcance: el cero es sobre mis
escenarios de verdad conocida. No es una promesa de cero falsos
positivos contra cualquier sistema del mundo. Es una medición, no una
garantía.

**6.2 La IA hizo el 98.6 % de los parches y la mitigación siguió en 100 %. ¿Qué demuestra?**

Demuestra algo más chiquito que "la IA sirve", y me conviene decirlo
chiquito porque así sí lo puedo defender:

Que una corrección generada automáticamente cierra la vulnerabilidad
igual de bien que una hecha a mano, y que el sistema aguanta que el
modelo falle. El 1.4 % que falta es una de 72, una respuesta que no se
pudo interpretar y que el catálogo local resolvió sin cortar el ciclo.
Que exista ese 1.4 % no es el defecto, es la prueba de que el respaldo
sirve.

Lo que NO demuestra, y hay que decirlo:

- son 12 vulnerabilidades conocidas del OWASP Top 10, de las que hay
  toneladas de literatura; no es código nuevo para el modelo
- al modelo no le mando el archivo, le mando el bloque vulnerable ya
  localizado, o sea que el trabajo de encontrar dónde está la falla no
  lo hace él
- ningún parche se escribe sin pasar tres validaciones: que el fix
  compile, que conserve las firmas `def` del bloque que reemplaza, y
  que el archivo completo compile; si alguna falla, se borra el
  respaldo y el archivo queda intacto

O sea que lo que medí es el ciclo con el modelo adentro, no el modelo.
El 100 % de mitigación es del sistema, y parte de ese sistema son las
validaciones que atrapan lo que el modelo hace mal.

**6.3 El tiempo de análisis no cumplió (24.74 s contra 20 s)**

Por qué pasó: la cuenta gratuita del modelo limita los tokens por
minuto, y el sistema espera antes de cada petición para no pasarse.
Esa espera, no el cómputo, es la que se come el tiempo. Reintentar no
arregla ir demasiado rápido, nada más lo reparte, así que la espera es
a propósito.

La prueba de que es eso: el tiempo de detección, que no toca la API,
dio 0.65 segundos contra un umbral de 5. Mismo sistema, misma máquina,
misma corrida. Lo único que cambia es si hay una llamada de afuera de
por medio.

Ya hice algo para bajarlo: mandar nada más el bloque vulnerable en vez
del archivo completo bajó el consumo de 6,190 a 365 tokens, 95 %
menos. Lo que queda es de la cuota, no del diseño. Con cuenta de pago
o un modelo local seguramente cambia, pero mientras no lo mida no lo
afirmo.

Por qué lo reporto: porque ese umbral lo puse yo antes de medir. Un
criterio que solo se reporta cuando se cumple no es un criterio, es
publicidad. Y no es un detalle suelto: todo el documento se sostiene
sobre cifras que yo mismo medí en un sistema que yo mismo construí. Si
escondo la única que salió mal, las otras cinco dejan de valer, porque
el que lee ya no tiene motivo para creer que están completas.
Reportarla me cuesta una casilla en "No". Esconderla me cuesta el
documento entero.

**6.4 Los 255 falsos positivos míos, ¿por qué los pongo?**

Porque no son el error, son el resultado.

Uno: son la evidencia de que el problema existe. Mi tesis es que las
herramientas de auditoría producen falsos positivos suficientes para
inutilizar sus informes. Puedo citar a otros diciéndolo, pero lo más
fuerte que tengo es haberlo pagado en mi propio código: 94 en un
módulo, 79 en otro, 75 en otro, 7 en otro, cada uno con su causa y su
medición antes y después. Eso ya no es una opinión sobre herramientas
ajenas.

Dos: sin ellos el cero no significa nada. "Cero falsos positivos" solo
vale si se sabe que hubo 255 y qué se hizo para quitarlos. Un cero sin
historia se lee como objetivo cómodo o medición floja. Es cero porque
se midió y se corrigió, no porque nunca hubiera nada.

Tres: porque es exactamente lo que critico. Un informe de seguridad
que nada más cuenta los aciertos es el problema que estoy atacando. Si
yo hago eso en mi propio documento, mi documento se contradice solo.

Y una cuarta, práctica: cada uno de esos 255 dejó una prueba
automatizada que impide que el criterio se vuelva a relajar. No son
errores que pasaron, son criterios que hoy están blindados.

---

## 7. §9.2 — Comparación con ZAP y Burp

**7.1 ¿Cuál de los cuatro pasos me distingue de verdad?**

Verificar el cierre. Y no porque sea el más difícil, sino porque es el
único cuyo resultado no depende de mi criterio.

Los otros tres terminan en una afirmación mía: detecté esto, lo
corroboré así, propongo esta corrección. El cuarto termina en una
medición sobre el objetivo ya modificado: se vuelve a lanzar el mismo
ataque y o funciona o no funciona. Ahí no hay nada que interpretar.

Además es el único paso que no se puede dar sin haber dado los otros
tres. Para verificar el cierre tienes que haber detectado, haber
corroborado que valía la pena y haber aplicado la corrección. Por eso
marca la diferencia de ciclo: ZAP y Burp pueden volver a escanear,
pero ellas no generaron el parche, así que no pueden verificar el
cierre de una corrección que no hicieron.

Un matiz que prefiero decir yo: el paso que más aporta como método es
la corroboración con control negativo, porque eso es lo que alguien se
lleva sin mi código. El que distingue al sistema es que los cuatro
pasos están en la misma herramienta y el último mide en vez de
afirmar.

**7.2 ¿Por qué yo sí puedo publicar mi tasa de error y ellas no?**

Porque yo construí el objetivo.

La tasa de error nada más se calcula contra verdad conocida: hay que
saber de antemano qué tiene el objetivo y qué no tiene. Ellas auditan
sistemas de terceros, que no enseñan eso. No es que no quieran
publicar el número, es que en su escenario no existe el dato con el
que se saca.

Mi objetivo y mi detector se construyeron juntos, así que sé
exactamente qué hay y qué no hay. Y publico los tres arneses que
reproducen la medición por línea de comandos, para que nadie tenga que
creerme.

El precio de poder hacerlo también va en el documento: mi cifra vale
para mis escenarios y no es una medida de generalización. Por eso la
de PyGoat va aparte y por eso el recall contra código ajeno sigue
declarado como pendiente.

**7.3 ¿En qué son mejores ellas?**

En varias cosas, y no le voy a dar la vuelta:

- Cobertura: cubren cientos de clases de vulnerabilidad sobre decenas
  de tecnologías. Yo cubro 12 vectores escritos a mano contra
  endpoints concretos, y contra una aplicación que no sea la mía esos
  12 devuelven 404. Por eso el barrido activo usa el fuzzer genérico y
  no los vectores.
- Recorrido: su spider ejecuta JavaScript. El mío nada más sigue
  enlaces `<a href>`, y contra PyGoat eso fue recorrer 51 páginas sin
  encontrar un solo formulario. Lo tengo declarado fuera de alcance.
- Autenticación: manejan sesiones, flujos de login, tokens. El mío no
  inicia sesión solo, hay que pasarle las cookies de una sesión ya
  abierta.
- Protocolos: WebSocket, GraphQL, HTTP/2, APIs con esquema. Yo trabajo
  sobre HTTP con formularios y parámetros.
- Escala: están pensadas para sitios grandes. Yo gasté 11,125
  peticiones para auditar 60 páginas.
- Madurez y ecosistema: extensiones, comunidad, integración en CI,
  años de uso en producción.
- Y una que pesa: su código lo ha revisado muchísima gente durante
  años. El mío lo medí yo.

Para decirlo de una vez: no compito con ellas en cobertura ni debería
pretenderlo. Lo que hago distinto es lo que pasa con cada hallazgo
después de encontrarlo.

---

## 8. §10 — Conclusiones

**8.1 ¿En qué área impacta?**

Economía, por el costo de acceso.

Una auditoría de seguridad profesional cuesta lo que cuesta un
especialista varios días, y eso la deja fuera del alcance de la
mayoría de las organizaciones chicas. Lo que pasa en la práctica es
que el que no puede pagarla no audita menos: no audita nada.

El sistema cambia tres cosas de esa cuenta:

1. corre nada más con herramientas gratuitas o de código abierto, sin
   inversión de dinero
2. corre sin permisos de administrador, en Windows y en Linux, en el
   equipo que la organización ya tiene
3. y lo más importante: entrega un informe donde cada hallazgo ya
   viene corroborado, así que no hay que pagar además a un
   especialista que separe lo real de lo falso

Ese tercer punto es el costo escondido, y es la razón por la que las
herramientas gratuitas tampoco resuelven hoy el problema.

O sea que el impacto económico no es que la auditoría salga más
barata: es que puede auditar el que hoy no audita.

**8.2 ¿A quién le cambia algo?**

- Al que desarrolla solo y no tiene con qué revisar su código antes de
  publicarlo. Hoy su alternativa es un escáner cuyo informe no puede
  interpretar, o nada.
- A la organización chica que no puede pagar una auditoría: un negocio
  con tienda en línea, un despacho, una escuela.
- Al que construye detectores de cualquier cosa, aunque no le interese
  la seguridad web, porque el control negativo y la verdad conocida se
  llevan sin mi código.
- Al plantel, que tiene un laboratorio donde se puede atacar
  legalmente (el sistema rechaza cualquier objetivo que no sea local
  sin autorización explícita) y ver el ciclo completo, no nada más la
  parte del ataque.

**8.3 Tres matrices en 1.000 y PyGoat encontró seis defectos. ¿Qué aprendí?**

Que una medición puede estar bien hecha y ser estrecha al mismo
tiempo, y que lo segundo no se ve desde adentro.

Las tres matrices no estaban infladas. Los números son reales, los
arneses los puede correr cualquiera y el objetivo de control está
hecho como el peor caso, no como uno cómodo. Y aun así no podían ver
los seis defectos, porque todas medían contra objetivos que escribí
yo. Y los escribí, sin darme cuenta, como mi herramienta esperaba
encontrarlos.

El error no estaba en cómo medí. Estaba en contra qué.

Tres cosas me llevo de ahí:

1. Un arnés construido contra el objetivo propio mide lo que el
   objetivo propio tiene. Medir con rigor no basta si mides siempre
   contra lo mismo.
2. La primera medición contra algo ajeno vale más que la décima contra
   lo mío. Una sola corrida contra PyGoat encontró seis defectos; 42
   revisiones contra mis objetivos no encontraron ninguno de esos
   seis.
3. Un resultado perfecto debería darme desconfianza, no gusto. 1.000
   de precisión y sensibilidad en tres escenarios distintos era la
   señal de que los tres escenarios se parecían demasiado entre sí. Lo
   leí como logro y era una advertencia.

Y no es una conclusión de seguridad informática. Le sirve a cualquiera
que mida algo que él mismo construyó.

**8.4 ¿Qué haría distinto?**

Cuatro cosas, en orden de lo que más me habría ahorrado:

1. Medir contra código ajeno desde el principio, no al final. Los seis
   defectos de PyGoat habrían salido en junio y no en septiembre. Cada
   uno estuvo meses en el código mientras yo veía matrices perfectas.
2. Construir el arnés antes que el detector. El arnés llegó hasta la
   revisión 13; los criterios de las primeras doce los escribí sin
   nada que los midiera, y ahí es donde se metieron varios de los 255
   falsos positivos. Un detector sin arnés es una opinión.
3. Hacer el objetivo de control hostil desde el día uno. El mío era
   amable, no reproducía las trampas de un sitio real, y eso escondió
   7 falsos positivos hasta que se las agregué. Un objetivo de control
   cómodo no mide, tranquiliza.
4. Escribir cada criterio en un solo lugar desde el principio. El
   fuzzer se quedó con la versión vieja de dos criterios que yo ya
   había endurecido en otro módulo. Y lo peor de tener el criterio
   duplicado: relajar una de las dos copias no movía la matriz, porque
   la otra lo tapaba. Un criterio duplicado es un criterio que no se
   puede medir.

**8.5 ¿Qué queda pendiente?**

Lo principal, y es una limitación de verdad, no un adorno: la tasa de
recall contra código ajeno sigue sin medirse. Contra PyGoat saqué 2
confirmados y 0 falsos positivos, pero PyGoat tiene más laboratorios
de los que encontré, y uno de los hallazgos quedó refutado y podría
ser un falso negativo. Decir "2 de 2" sería contar nada más los
aciertos, que es justo lo que le critico a los demás. Para tener una
cifra de recall hay que inventariar todo lo que PyGoat expone por HTTP
y contar lo que NO encontré.

Lo demás:

- el recorrido no ejecuta JavaScript, así que lo que solo se alcanza
  por navegación dinámica queda sin auditar; fingir que se cubre sería
  peor que declararlo
- el sistema no inicia sesión solo, hay que pasarle una sesión ya
  autenticada; adivinar el formulario de login de cada aplicación
  sería otra fuente de falsos positivos
- el tiempo de análisis (24.74 s) depende de la cuota gratuita del
  modelo, y con cuenta de pago o modelo local hay que volver a medirlo
- los criterios de TLS que exigen sondear suite por suite
  (renegociación, CRIME, grapado OCSP) los dejé fuera a propósito:
  cuestan varios handshakes más y no tengo con qué medir si reportan
  de más
- la consulta a IMPI, Espacenet y WIPO Patentscope

---

## 9. §3.4 — Patentes

**9.1 ¿Ya consulté IMPI?**

No, todavía no. Va como pendiente declarado.

Lo que sí revisé, el 30 de septiembre de 2026: Google Patents, Justia
Patents y USPTO, con los términos *automated vulnerability scanning*,
*false positive reduction security*, *automated patch generation* y
*automated remediation vulnerability*. Faltan IMPI, Espacenet y WIPO
Patentscope.

De lo que encontré, por si sirve para el párrafo: hay dos líneas
separadas. Una de reducción de falsos positivos (US 11,803,646, US
11,568,057, US 2022/0100868 A1), que trabajan DESPUÉS del escaneo
filtrando y triando resultados ya producidos. Y otra de generación
automática de parches (US 8,037,529, US 10,372,915 B2, US 2009/0144827
A1, US 2025/0021663 A1). En las fichas que vi no aparecen integradas
en un mismo ciclo, y ninguna menciona el control negativo ni verificar
el cierre reatacando.

Dos cosas que hay que decir:

- US 2004/0078384 A1 ya planteaba en 2004 que los falsos positivos
  hacen "prácticamente imposible" saber el nivel real de seguridad de
  una red. Eso no me quita nada: confirma que el problema que ataco
  está reconocido desde hace veinte años en la propia literatura de
  patentes. Y decir que la observación es mía sería fácil de
  desmentir.
- Lo anterior lo saqué de los RESÚMENES, no de las reivindicaciones
  completas. Una patente puede cubrir en sus claims algo que su
  resumen no menciona. Así que la afirmación tiene que ir con su
  alcance: "en las fichas consultadas", no "ninguna patente".

---

## 10. §1 — Resumen

**10.1 El proyecto en 40 segundos**

Las herramientas que auditan seguridad web reportan un montón de
fallas que no existen. El informe llega con decenas de hallazgos
mezclados, reales y falsos, y sin un experto que los separe no sirve
de nada.

Lo mío cierra un ciclo que ninguna cierra completo: detecta la
vulnerabilidad lanzando el ataque de verdad; la corrobora con un
control negativo, que es repetir la misma prueba con un valor
inofensivo, y si el criterio también se activa es que no estaba
midiendo lo que decía; genera la corrección con un modelo de lenguaje
y la aplica con respaldo; y vuelve a atacar para comprobar que quedó
cerrada.

Y se mide a sí mismo. Como yo construí los objetivos, sé exactamente
qué vulnerabilidades tienen y cuáles no, y con eso publico mi propia
matriz de confusión. Eso las herramientas comerciales no lo publican,
porque auditan sistemas ajenos que no enseñan su verdad.

Medido: 72 escenarios, 100 % de detección y 100 % de mitigación, cero
falsos positivos, y 255 falsos positivos míos que encontré y corregí
durante el desarrollo. Esos 255 son la mitad del trabajo: el cero solo
significa algo porque se sabe de dónde viene.

Y corre gratis, sin permisos de administrador, en la computadora que
ya tienes.

---

*(Nota para mí: revisar 1.1, 1.2 y 1.3 antes de mandarlo — son lo
único que no sale de un archivo del proyecto.)*
