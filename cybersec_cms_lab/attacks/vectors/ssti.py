KEY = "ssti"
SHARED_SESSION = False


def run(attacker):
    attacker._start_clock()
    url = f"{attacker.base_url}/preview"
    payloads = attacker.payloads(KEY)
    for payload, expected in payloads:
        r = attacker._get(url, params={"template": payload})
        if r is None:
            continue
        if expected in r.text:
            return attacker._ok(
                KEY, f"{url}?template={payload}",
                payload=payload,
                snippet=f"Expresion evaluada a {expected}",
                description="Server-Side Template Injection en Jinja2.",
                evidence={"expression": payload, "result": expected},
            )
    return attacker._fail(KEY, url, payload=payloads[0][0])
