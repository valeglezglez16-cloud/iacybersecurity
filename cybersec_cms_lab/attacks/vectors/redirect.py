KEY = "redirect"
SHARED_SESSION = False


def run(attacker):
    attacker._start_clock()
    url = f"{attacker.base_url}/redirect"
    payloads = attacker.payloads(KEY)
    for payload in payloads:
        r = attacker._get(url, params={"next": payload},
                          allow_redirects=False)
        if r is None:
            continue
        location = r.headers.get("Location", "")
        if "evil.example.com" in location or "attacker.test" in location:
            return attacker._ok(
                KEY, f"{url}?next={payload}",
                payload=payload, snippet=f"Location: {location}",
                description="Redireccion a URL externa no validada.",
                evidence={"redirect_to": location,
                          "http_status": r.status_code},
            )
    return attacker._fail(KEY, url, payload=payloads[0])
