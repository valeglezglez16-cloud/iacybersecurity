"""Demo de punta a punta: crea un cobro CoDi de prueba y espera el pago.

Uso:
    python -m pey_codi.demo --amount 0.01 --wait 300 [--qr-png qr.png]

Requiere en .env:
    PEY_API_KEY=...            (creada en portal.pey.mx > Desarrollador)
    PEY_BANK_ACCOUNT_ID=...    (ULID de la cuenta CoDi activa en portal.pey.mx > Finanzas)

El monto está limitado a MAX_DEMO_AMOUNT para no mover dinero real por error.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import sys
from decimal import Decimal, InvalidOperation
from pathlib import Path

from dotenv import load_dotenv

from pey_codi.client import PeyClient, PeyError

MAX_DEMO_AMOUNT = Decimal("1.00")
DEFAULT_CONCEPT = "Demo IACIBERSECURITY"


def _save_qr_png(qr_image: str, path: Path) -> None:
    payload = re.sub(r"^data:image/[\w.+-]+;base64,", "", qr_image)
    path.write_bytes(base64.b64decode(payload))


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Cobro CoDi de prueba con pey")
    parser.add_argument("--amount", default="0.01", help="monto en MXN (máx. 1.00)")
    parser.add_argument("--concept", default=DEFAULT_CONCEPT, help="concepto (máx. 40 caracteres)")
    parser.add_argument("--wait", type=float, default=300.0, help="segundos máximos esperando el pago")
    parser.add_argument("--interval", type=float, default=5.0, help="segundos entre consultas")
    parser.add_argument("--qr-png", type=Path, default=None, help="guarda la imagen del QR en este archivo")
    args = parser.parse_args(argv)

    try:
        amount = Decimal(args.amount)
    except InvalidOperation:
        print(f"Monto inválido: {args.amount}", file=sys.stderr)
        return 2
    if amount <= 0 or amount > MAX_DEMO_AMOUNT:
        print(f"El monto de la demo debe estar entre 0.01 y {MAX_DEMO_AMOUNT} MXN", file=sys.stderr)
        return 2

    bank_account_id = os.environ.get("PEY_BANK_ACCOUNT_ID", "")
    if not bank_account_id:
        print("Falta PEY_BANK_ACCOUNT_ID en .env", file=sys.stderr)
        return 2

    try:
        client = PeyClient()
        qr = client.create_codi_qr(
            bank_account_id,
            amount,
            args.concept,
            generate_image=args.qr_png is not None,
        )
    except PeyError as exc:
        print(f"No se pudo crear el cobro: {exc}", file=sys.stderr)
        return 1

    print(f"Cobro creado: {qr.id}")
    print(f"Cadena QR: {qr.qr_string}")
    if args.qr_png is not None and qr.qr_image:
        _save_qr_png(qr.qr_image, args.qr_png)
        print(f"QR guardado en {args.qr_png}")

    print(f"Esperando pago (hasta {args.wait:.0f} s)...")
    try:
        item = client.wait_for_payment(qr.id, timeout=args.wait, interval=args.interval)
    except (TimeoutError, PeyError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    print(f"Pagado: {item.get('amount')} MXN, fecha {item.get('datePaid')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
