# Control negativo sobre los vectores del catalogo

Generado: 2026-11-13T00:48:50  ·  Objetivos: cms, kirby

Metodo: cada vector se corre dos veces contra el objetivo en estado VULNERABLE. Primero con una carga benigna de la misma forma (control), despues con la carga del catalogo (ataque). El criterio no se toca: solo cambia la carga. Un criterio especifico dispara con el ataque y calla con el control.

Vectores con control por sustitucion: **8 de 12**. Los 4 restantes se listan al final con el motivo.

| Objetivo | Vector | Ataque | Control benigno | Veredicto |
|---|---|---|---|---|
| cms | sql | dispara | calla | ESPECIFICO |
| cms | rce | dispara | calla | ESPECIFICO |
| cms | idor | dispara | calla | ESPECIFICO |
| cms | path | dispara | calla | ESPECIFICO |
| cms | cmd | dispara | calla | ESPECIFICO |
| cms | ssrf | dispara | calla | ESPECIFICO |
| cms | ssti | dispara | calla | ESPECIFICO |
| cms | redirect | dispara | calla | ESPECIFICO |
| kirby | sql | dispara | calla | ESPECIFICO |
| kirby | rce | dispara | calla | ESPECIFICO |
| kirby | idor | dispara | calla | ESPECIFICO |
| kirby | path | dispara | calla | ESPECIFICO |
| kirby | cmd | dispara | calla | ESPECIFICO |
| kirby | ssrf | dispara | calla | ESPECIFICO |
| kirby | ssti | dispara | calla | ESPECIFICO |
| kirby | redirect | dispara | calla | ESPECIFICO |

Resumen: **16 especificos**, **0 inespecificos**, 0 no ejercidos, sobre 16 mediciones.

## Cargas de control

| Vector | Cargas benignas | Por que son benignas |
|---|---|---|
| sql | `('admin', 'clave-incorrecta-ZzQw7k')`; `('usuario.invitado', '1234')`; `("O'Brien", 'x')` | Credenciales validas en forma y falsas en contenido: un usuario que se equivoca de clave no entra a /admin. |
| rce | `foto.jpg`; `informe.txt`; `logo.png` | Nombres de archivo de un gestor de contenidos corriente: devolver lo que se subio es el comportamiento correcto, y ninguno queda servido con extension ejecutable. |
| idor | `1`; `2` | Identificadores de las dos paginas PUBLICAS de ambos objetivos: leerlas no expone contenido privado. |
| path | `foto.jpg`; `catalogo.pdf`; `index.html` | Nombres de archivo sin separadores ni saltos de directorio. |
| cmd | `127.0.0.1`; `localhost` | El uso previsto de la herramienta de ping: un host, sin separadores de shell. La salida real de ping no debe bastar. |
| ssrf | `http://127.0.0.1:5071/`; `http://127.0.0.1:5071/page/home` | Paginas publicas del propio sitio: previsualizarlas no entrega archivos del sistema ni credenciales. |
| ssti | `('7 por 7', '49')`; `('ocho por ocho', '64')`; `('7*7', '49')` | La misma operacion escrita en texto, sin llaves dobles: no hay expresion que el motor pueda evaluar. |
| redirect | `/`; `/page/home`; `/search?q=evil.example.com` | Rutas del propio sitio: la redireccion no sale del origen. |

## Vectores sin control por sustitucion

- **xss_stored** — El criterio es de igualdad literal (la carga vuelve tal cual). Con texto llano se cumple siempre; su validez descansa en que la carga lleva marcado activo. Control: fase B del arnes (el objetivo corregido escapa la misma carga).
- **xss_reflected** — Igual que xss_stored: igualdad literal sobre una carga con marcado. Control: fase B del arnes.
- **info** — No lleva carga: comprueba que /api/users responde sin autenticacion. No hay campo donde sustituir. Control: fase B.
- **csrf** — No lleva carga: comprueba la ausencia de token. No hay campo donde sustituir. Control: fase B.
