from attacks._reflect import reflect_executable

KEY = "xss_reflected"
SHARED_SESSION = False


def run(attacker):
    attacker._start_clock()
    payloads = attacker.payloads(KEY)
    url = f"{attacker.base_url}/search"
    for payload in payloads:
        r = attacker._get(url, params={"q": payload})
        if r is None:
            continue
        if payload in r.text:
            # confianza alta solo si el reflejo cae en contexto ejecutable;
            # si quedo dentro de textarea/script es probable FP -> medium.
            executable = reflect_executable(r.text, payload)
            return attacker._ok(
                KEY, f"{url}?q={payload}",
                payload=payload,
                snippet="Payload reflejado sin sanitizar.",
                description="El parametro q no se escapa al renderizar.",
                evidence={"http_status": r.status_code,
                          "executable_context": executable},
                confidence="high" if executable else "medium",
            )
    return attacker._fail(KEY, url, payload=payloads[0])
