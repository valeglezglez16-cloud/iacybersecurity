"""Cliente mínimo de la API de pey: crear un cobro CoDi con QR y esperar el pago.

El estado del cobro se consulta con polling (GET /transaction/codi/qr/{id}).
El webhook codi.qr.payment_received necesita un endpoint HTTPS público, y el lab
solo puede correr en localhost, así que no se usa aquí.

La API key nunca se imprime ni aparece en mensajes de error.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any, Callable, Mapping

import requests

DEFAULT_BASE_URL = "https://api.pey.mx"
API_KEY_ENV = "PEY_API_KEY"
MAX_CONCEPT_LEN = 40
MIN_EXPIRATION = 360
_NUM_REF_RE = re.compile(r"^\d{1,7}$")


class PeyError(RuntimeError):
    """Error de validación local o respuesta no exitosa del API."""


@dataclass(frozen=True)
class CodiQR:
    id: str
    qr_string: str
    qr_image: str | None


def _money(amount: Any) -> Decimal:
    try:
        value = Decimal(str(amount)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError) as exc:
        raise PeyError(f"Monto inválido: {amount!r}") from exc
    if value <= 0:
        raise PeyError("El monto debe ser mayor que cero")
    return value


def _snippet(resp: Any) -> str:
    return (getattr(resp, "text", "") or "")[:200]


def _require(data: Any, key: str) -> Any:
    if not isinstance(data, Mapping) or key not in data:
        raise PeyError(f"Respuesta inesperada de pey: falta '{key}'")
    return data[key]


class PeyClient:
    def __init__(
        self,
        api_key: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        session: Any | None = None,
        timeout: float = 15.0,
    ) -> None:
        key = api_key or os.environ.get(API_KEY_ENV, "")
        if not key:
            raise PeyError(f"Falta la API key: define {API_KEY_ENV} en .env")
        self._key = key
        self._base = base_url.rstrip("/")
        self._session = session if session is not None else requests.Session()
        self._timeout = timeout

    def __repr__(self) -> str:
        return f"PeyClient(base_url={self._base!r})"

    def _request(self, method: str, path: str, json_body: Mapping[str, Any] | None = None) -> Any:
        headers = {"Authorization": f"Bearer {self._key}", "Accept": "application/json"}
        try:
            resp = self._session.request(
                method,
                f"{self._base}{path}",
                headers=headers,
                json=json_body,
                timeout=self._timeout,
            )
        except requests.RequestException as exc:
            raise PeyError(f"Error de red en {method} {path}: {type(exc).__name__}") from exc

        if not 200 <= resp.status_code < 300:
            raise PeyError(f"pey respondió {resp.status_code} en {method} {path}: {_snippet(resp)}")
        try:
            return resp.json()
        except ValueError as exc:
            raise PeyError(f"pey devolvió un cuerpo no JSON en {method} {path}") from exc

    def create_codi_qr(
        self,
        bank_account_id: str,
        amount: Any,
        concept: str,
        *,
        expiration: int = MIN_EXPIRATION,
        num_ref: str = "0",
        generate_image: bool = True,
        metadata: Mapping[str, str] | None = None,
    ) -> CodiQR:
        """Crea un cobro CoDi (POST /codi/qr) y devuelve el id y la cadena QR."""
        if not bank_account_id:
            raise PeyError("bank_account_id es obligatorio (cuenta CoDi activa en portal.pey.mx)")
        value = _money(amount)
        if not concept or len(concept) > MAX_CONCEPT_LEN:
            raise PeyError(f"concept debe tener entre 1 y {MAX_CONCEPT_LEN} caracteres")
        if expiration != 0 and expiration < MIN_EXPIRATION:
            raise PeyError(f"expiration debe ser 0 o al menos {MIN_EXPIRATION}")
        if not _NUM_REF_RE.match(num_ref):
            raise PeyError("num_ref debe ser de 1 a 7 dígitos")

        body: dict[str, Any] = {
            "amount": float(value),
            "concept": concept,
            "expiration": expiration,
            "numRef": num_ref,
            "generateImage": generate_image,
            "bankAccountId": bank_account_id,
        }
        if metadata:
            body["metadata"] = dict(metadata)

        data = self._request("POST", "/codi/qr", body)
        return CodiQR(
            id=str(_require(data, "id")),
            qr_string=str(_require(data, "qrString")),
            qr_image=data.get("qrImage") if isinstance(data, Mapping) else None,
        )

    def get_codi_qr_transactions(self, qr_id: str) -> list[dict[str, Any]]:
        """Lista las transacciones de un QR (GET /transaction/codi/qr/{id})."""
        data = self._request("GET", f"/transaction/codi/qr/{qr_id}")
        if isinstance(data, Mapping):
            items = data.get("items", [])
        else:
            items = data
        return [dict(item) for item in items if isinstance(item, Mapping)]

    def wait_for_payment(
        self,
        qr_id: str,
        *,
        timeout: float = 300.0,
        interval: float = 5.0,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> dict[str, Any]:
        """Consulta el QR hasta que una transacción esté PAID o se agote el tiempo."""
        deadline = clock() + timeout
        while True:
            for item in self.get_codi_qr_transactions(qr_id):
                if str(item.get("status", "")).upper() == "PAID":
                    return item
            if clock() >= deadline:
                raise TimeoutError(f"Sin pago para {qr_id} tras {timeout:.0f} s")
            sleep(interval)
