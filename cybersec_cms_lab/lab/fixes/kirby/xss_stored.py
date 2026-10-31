    name = request.form.get('author_name', '')
    email = request.form.get('author_email', '')
    content = request.form.get('content', '')
    # FIX: escapar el contenido antes de almacenarlo. Un solo camino:
    # el intento con bleach no corria nunca (no estaba declarado) y, de
    # instalarse, cambiaba el comportamiento del fix sin avisar.
    import html as _html
    content = _html.escape(content)
    conn = db()
    conn.execute(
        "INSERT INTO comment (page_id,author_name,author_email,content,created_at) "
        "VALUES (?,?,?,?,?)",
        (page_id, name, email, content, datetime.now().isoformat()))
