from __future__ import annotations

import os
import json
import threading
from typing import Any

import flet as ft
import httpx
import uvicorn
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import Response
from jose import JWTError, jwe
from jose.exceptions import JWEError
from jose.utils import base64url_encode
from pydantic import BaseModel, ConfigDict, Field


class MessageSignatureRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    header: dict[str, Any]
    body: dict[str, Any]
    signing_key_pem: str = Field(alias="signingKeyPEM", min_length=1)


class MessageEncryptionRequest(MessageSignatureRequest):
    jwks_url: str = Field(alias="jwksUrl", min_length=1)


api = FastAPI(
    title="O3 Utility Server",
    version="1.0.0",
)


def encode_ps256(claims: dict[str, Any], key_pem: str, key_id: str) -> str:
    """Create a compact PS256 JWS.

    python-jose 3.5 does not expose PS256 in its supported algorithms, so its
    base64url helper is used for JWS serialization and cryptography performs
    the standards-compliant RSA-PSS signature.
    """
    header = {"alg": "PS256", "kid": key_id}
    encoded_header = base64url_encode(
        json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    encoded_claims = base64url_encode(
        json.dumps(claims, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    signing_input = b".".join((encoded_header, encoded_claims))

    private_key = serialization.load_pem_private_key(
        key_pem.encode("utf-8"),
        password=None,
    )
    signature = private_key.sign(
        signing_input,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256().digest_size),
        hashes.SHA256(),
    )
    return b".".join((signing_input, base64url_encode(signature))).decode("ascii")


@api.get("/o3/v1.0/message-signature", response_class=Response)
async def create_message_signature(
    request: MessageSignatureRequest = Body(...),
) -> Response:
    """Sign the supplied JWT header and claims using the supplied private key."""
    algorithm = request.header.get("alg")
    key_id = request.header.get("kid")

    if algorithm != "PS256":
        raise HTTPException(
            status_code=400,
            detail="header.alg must be PS256",
        )
    if not isinstance(key_id, str) or not key_id:
        raise HTTPException(
            status_code=400,
            detail="header.kid must be a non-empty string",
        )

    try:
        return Response(
            content=encode_ps256(
                request.body,
                request.signing_key_pem,
                key_id,
            ),
            media_type="application/jwt",
        )
    except (JWTError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Unable to sign JWT: {exc}",
        ) from exc


async def get_encryption_key(jwks_url: str) -> tuple[dict[str, Any], str | None]:
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(jwks_url)
            response.raise_for_status()
            jwks = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Unable to fetch JWKS: {exc}",
        ) from exc

    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list):
        raise HTTPException(status_code=400, detail="JWKS response must contain a keys array")

    encryption_keys = [
        key
        for key in keys
        if isinstance(key, dict)
        and key.get("kty") == "RSA"
        and isinstance(key.get("n"), str)
        and isinstance(key.get("e"), str)
        and (
            key.get("use") == "enc"
            or (
                isinstance(key.get("key_ops"), list)
                and "encrypt" in key["key_ops"]
            )
        )
    ]
    if not encryption_keys:
        encryption_keys = [
            key
            for key in keys
            if isinstance(key, dict)
            and key.get("kty") == "RSA"
            and isinstance(key.get("n"), str)
            and isinstance(key.get("e"), str)
        ]
    if not encryption_keys:
        raise HTTPException(status_code=400, detail="JWKS contains no usable RSA encryption key")

    key = encryption_keys[0]
    return key, key.get("kid") if isinstance(key.get("kid"), str) else None


@api.get("/o3/v1.0/message-encryption", response_class=Response)
async def create_message_encryption(
    request: MessageEncryptionRequest = Body(...),
) -> Response:
    """Sign the claims and encrypt the resulting JWT as a compact JWE."""
    algorithm = request.header.get("alg")
    signing_key_id = request.header.get("kid")
    if algorithm != "PS256":
        raise HTTPException(status_code=400, detail="header.alg must be PS256")
    if not isinstance(signing_key_id, str) or not signing_key_id:
        raise HTTPException(status_code=400, detail="header.kid must be a non-empty string")

    try:
        signed_jwt = encode_ps256(request.body, request.signing_key_pem, signing_key_id)
        encryption_key, encryption_key_id = await get_encryption_key(request.jwks_url)
        return Response(
            content=jwe.encrypt(
                signed_jwt,
                encryption_key,
                algorithm="RSA-OAEP-256",
                encryption="A256GCM",
                kid=encryption_key_id,
                cty="JWT",
            ),
        )
    except (JWTError, JWEError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Unable to create encrypted JWT: {exc}",
        ) from exc


def start_api_server(host: str, port: int) -> uvicorn.Server:
    # The default dictConfig formatter is not reliably available in a frozen
    # PyInstaller application.
    config = uvicorn.Config(api, host=host, port=port, log_config=None)
    server = uvicorn.Server(config)
    threading.Thread(target=server.run, daemon=True, name="uvicorn-server").start()
    return server


def main(page: ft.Page) -> None:
    host = os.getenv("OUTILS_HOST", "127.0.0.1")
    port = int(os.getenv("OUTILS_PORT", "9000"))
    server = start_api_server(host, port)

    page.title = "O3 Utility Server"
    page.window.width = 500
    page.window.height = 320
    page.window.resizable = False
    page.window.maximizable = False
    page.padding = 30

    page.add(
        ft.Column(
            [
                ft.Column(
                    [
                        ft.Text(
                            "O3 Utility Server",
                            size=22,
                            weight=ft.FontWeight.BOLD,
                        ),
                        ft.Text(f"Listening at http://{host}:{port}"),
                        ft.Text("GET /o3/v1.0/message-signature", selectable=True),
                        ft.Text("GET /o3/v1.0/message-encryption", selectable=True),
                        ft.Text("CBUAE Postman collection?"),
                        ft.Text("Replace {{rs}} with ""http://localhost:9000 in O3 Utils.")
                    ],
                    spacing=8,
                    horizontal_alignment=ft.CrossAxisAlignment.START,
                ),
                ft.Row(
                    [
                        ft.Text("Built with \u2764 by Aditya"),
                    ],
                    alignment=ft.MainAxisAlignment.CENTER,
                    spacing=0,
                ),
            ],
            expand=True,
            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
            horizontal_alignment=ft.CrossAxisAlignment.START,
        ),
    )

    def stop_server(_: Any) -> None:
        server.should_exit = True

    page.on_close = stop_server


if __name__ == "__main__":
    ft.run(main)