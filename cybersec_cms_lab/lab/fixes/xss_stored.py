    # FIX: escapar el contenido antes de almacenarlo. La plantilla lo
    # pinta con |safe, asi que el marcado tiene que llegar ya inerte.
    #
    # Antes esto intentaba `bleach.clean(...)` y caia a `html.escape`
    # con un `except ImportError`. Dos problemas: bleach no estaba
    # declarado en requirements.txt, asi que la rama "buena" no corria
    # NUNCA; y si alguien lo instalaba, el fix cambiaba de
    # comportamiento solo (bleach con strip=True BORRA el marcado,
    # escape lo convierte en texto). Una correccion cuyo resultado
    # depende de lo que haya instalado en la maquina no es medible.
    #
    # Para un campo de comentarios que no admite HTML, escapar es la
    # respuesta correcta y completa; bleach sirve para cuando SI se
    # quieren permitir algunas etiquetas, que no es el caso.
    import html as _html
    safe_content = _html.escape(content)
    comment = Comment(
        page_id=page_id,
        author_name=author_name,
        author_email=author_email,
        content=safe_content,
        is_approved=True
    )
