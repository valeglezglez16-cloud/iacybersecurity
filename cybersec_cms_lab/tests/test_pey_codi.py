"""pey_codi: validaciones, cuerpo de la petición y espera del pago con HTTP simulado.

No llama al API real: el cliente recibe una sesión falsa.
"""

import pytest

from pey_codi import demo
from pey_codi.client import PeyClient, PeyError

BANK = "01ARZ3NDEKTSV4RRFFQ69G5FAV"


class FakeResponse:
    def __init__(self, status, payload=None, text=""):
        self.status_code = status
        self._payload = payload
        self.text = text

    def json(self):
        if self._payload is None:
            raise ValueError("no es JSON")
        return self._payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, headers=None, json=None, timeout=None):
        self.calls.append({"method": method, "url": url, "headers": headers, "json": json})
        return self.responses.pop(0)


def _client(responses, key="test-key"):
    session = FakeSession(responses)
    return PeyClient(api_key=key, base_url="https://api.pey.mx/", session=session), session


def test_missing_key_raises(monkeypatch):
    monkeypatch.delenv("PEY_API_KEY", raising=False)
    with pytest.raises(PeyError):
        PeyClient(session=FakeSession([]))


def test_create_qr_sends_bearer_and_expected_body():
    client, session = _client([FakeResponse(201, {"id": "IDC1", "qrString": "000201", "qrImage": None})])

    qr = client.create_codi_qr(BANK, "0.01", "Demo")

    assert qr.id == "IDC1"
    assert qr.qr_string == "000201"
    call = session.calls[0]
    assert call["method"] == "POST"
    assert call["url"] == "https://api.pey.mx/codi/qr"
    assert call["headers"]["Authorization"] == "Bearer test-key"
    assert call["json"]["amount"] == 0.01
    assert call["json"]["concept"] == "Demo"
    assert call["json"]["bankAccountId"] == BANK
    assert call["json"]["numRef"] == "0"
    assert call["json"]["expiration"] == 360


@pytest.mark.parametrize(
    "kwargs",
    [
        {"amount": 0},
        {"amount": "abc"},
        {"amount": "-1"},
        {"amount": 1, "concept": "x" * 41},
        {"amount": 1, "concept": ""},
        {"amount": 1, "expiration": 100},
        {"amount": 1, "num_ref": "12345678"},
        {"amount": 1, "num_ref": "1A"},
    ],
)
def test_invalid_input_rejected_before_http(kwargs):
    client, session = _client([])
    params = {"concept": "Demo", **kwargs}
    amount = params.pop("amount")
    concept = params.pop("concept")
    with pytest.raises(PeyError):
        client.create_codi_qr(BANK, amount, concept, **params)
    assert session.calls == []


def test_http_error_does_not_leak_key():
    client, _ = _client([FakeResponse(401, {"message": "Unauthorized"}, text='{"message":"Unauthorized"}')], key="secret-xyz")
    with pytest.raises(PeyError) as info:
        client.create_codi_qr(BANK, "0.01", "Demo")
    assert "401" in str(info.value)
    assert "secret-xyz" not in str(info.value)
    assert "secret-xyz" not in repr(client)


def test_wait_for_payment_returns_when_paid():
    paid = {"status": "PAID", "amount": 0.01, "datePaid": "2026-12-10T12:00:00Z"}
    client, session = _client(
        [
            FakeResponse(200, {"items": [{"status": "PENDING"}]}),
            FakeResponse(200, {"items": [paid]}),
        ]
    )
    sleeps = []

    item = client.wait_for_payment("IDC1", interval=2, sleep=sleeps.append)

    assert item == paid
    assert sleeps == [2]
    assert session.calls[0]["url"] == "https://api.pey.mx/transaction/codi/qr/IDC1"


def test_wait_for_payment_times_out():
    client, _ = _client([FakeResponse(200, {"items": [{"status": "PENDING"}]}) for _ in range(3)])
    ticks = iter(range(0, 1000, 10))

    with pytest.raises(TimeoutError):
        client.wait_for_payment(
            "IDC1",
            timeout=25,
            interval=1,
            sleep=lambda _s: None,
            clock=lambda: next(ticks),
        )


def test_demo_refuses_amount_above_limit():
    assert demo.main(["--amount", "5"]) == 2


def test_demo_refuses_zero_amount():
    assert demo.main(["--amount", "0"]) == 2
