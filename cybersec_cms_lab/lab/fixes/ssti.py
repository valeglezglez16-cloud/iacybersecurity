    template = request.args.get('template', 'Hola {{ name }}')
    name = request.args.get('name', 'visitante')
    # FIX: mostrar el template como texto plano escapado. Nunca evaluar
    # Jinja2 con input del usuario; eso permite leer config y ejecutar
    # Python via filtros.
    from markupsafe import escape as _esc
    # El marcador {{ name }} se sustituye ANTES de separar las llaves.
    # Al reves —como estaba— la separacion convertia el marcador en
    # `{ { name } }`, la sustitucion ya no lo encontraba y la plantilla
    # por defecto dejaba de saludar: el vector quedaba cerrado y la
    # funcion legitima rota, con los cinco endpoints respondiendo 200.
    # Lo encontro `lab.functional` (flujo `vista-previa-nombre`). El
    # valor de `name` entra escapado y despues pasa por la misma
    # separacion de llaves; nada de esto se evalua como Jinja2.
    safe = str(_esc(template)).replace(
        str(_esc('{{ name }}')), str(_esc(name)))
    safe = safe.replace('{{', '{ {').replace('}}', '} }')
    return f"<h2>Vista previa</h2><pre>{safe}</pre>"
