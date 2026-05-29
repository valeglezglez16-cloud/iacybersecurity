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
            return attacker._ok(
                KEY, f"{url}?q={payload}",
                payload=payload,
                snippet="Payload reflejado sin sanitizar.",
                description="El parametro q no se escapa al renderizar.",
                evidence={"http_status": r.status_code},
            )
    return attacker._fail(KEY, url, payload=payloads[0])
