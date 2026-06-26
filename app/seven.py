import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

import httpx
from fastapi import HTTPException, Request

from app.config import normalize_phone


@dataclass(frozen=True)
class InboundSms:
    sender: str
    recipient: str
    text: str


def verify_webhook_signature(secret: str, body: bytes, headers: dict[str, str]) -> None:
    if not secret:
        return

    signature = headers.get("x-signature", "")
    timestamp = headers.get("x-timestamp", "")
    nonce = headers.get("x-nonce", "")
    if not signature or not timestamp or not nonce:
        raise HTTPException(status_code=401, detail="missing webhook signature")

    payload = timestamp.encode() + b"." + nonce.encode() + b"." + body
    expected = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    supplied = signature.removeprefix("sha256=").strip()
    if not hmac.compare_digest(expected, supplied):
        raise HTTPException(status_code=401, detail="invalid webhook signature")


async def parse_inbound_sms(request: Request, max_body_bytes: int) -> tuple[InboundSms, bytes]:
    body = await request.body()
    if len(body) > max_body_bytes:
        raise HTTPException(status_code=413, detail="payload too large")

    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        payload: dict[str, Any] = json.loads(body.decode("utf-8") or "{}")
    else:
        form = await request.form()
        payload = dict(form)

    sender = first_present(payload, "from", "sender", "originator", "msisdn")
    recipient = first_present(payload, "to", "recipient", "receiver")
    text = first_present(payload, "text", "message", "body")

    if not sender or not text:
        raise HTTPException(status_code=400, detail="missing sender or text")

    return InboundSms(sender=normalize_phone(sender), recipient=recipient or "", text=text.strip()), body


def first_present(payload: dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = payload.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


async def send_sms_reply(api_key: str, sender: str, to: str, text: str) -> None:
    if not api_key or not sender or not to:
        return

    async with httpx.AsyncClient(timeout=15.0) as client:
        await client.post(
            "https://gateway.seven.io/api/sms",
            headers={"X-Api-Key": api_key},
            data={"from": sender, "to": to, "text": text},
        )
