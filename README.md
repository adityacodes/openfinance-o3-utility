# O3 Utility Server

This Flet desktop app starts a local FastAPI server and signs the supplied
Postman request body as a compact PS256 JWT with `python-jose` and
`cryptography`.

## Features

- **PS256 message signing** (`GET /o3/v1.0/message-signature`) — Signs request claims using `signingKeyPEM` with RSA-PSS (`SHA-256`, 32-byte salt length) via `cryptography` and serializes the compact JWS using `python-jose`'s base64url helper. Returns raw `application/jwt`.
- **Signed & encrypted JWE messages** (`GET /o3/v1.0/message-encryption`) — Signs the payload with PS256, fetches a JWKS from `jwksUrl`, selects an RSA encryption key (preferring `use: "enc"` or `key_ops: ["encrypt"]`, falling back to any valid RSA key), and returns a raw compact JWE using `RSA-OAEP-256` and `A256GCM` (`cty: "JWT"`).
- **Postman-compatible endpoints** — Intentionally accepts JSON request bodies on `GET` requests to match Open Finance / CBUAE Postman collections without requiring changes to HTTP methods.
- **Desktop app with embedded server** — Flet window displaying the active host/port and copyable endpoint paths, running FastAPI/Uvicorn in a background thread that shuts down cleanly when the window closes.
- **Request validation & error reporting** — Validates `header.alg` (`PS256`), non-empty `header.kid`, `signingKeyPEM`, `jwksUrl`, and JWKS structure, returning clear HTTP `400` responses on failure.
- **Configurable bind address** — Override the default `127.0.0.1:9000` listener with the `OUTILS_HOST` and `OUTILS_PORT` environment variables.
- **Standalone Windows packaging** — Ready to bundle with `flet pack` or PyInstaller (`o3.spec`), including PyInstaller-safe Uvicorn logging (`log_config=None`) and custom app icon (`app.ico`).

## Run from the virtual environment

```powershell
.\.venv\Scripts\python.exe app.py
```

The desktop window starts the API at `http://127.0.0.1:9000`.

The endpoint accepts the request body from Postman at:

```text
GET http://127.0.0.1:9000/o3/v1.0/message-signature
```

Although GET requests usually do not contain a body, this endpoint intentionally
accepts one to match the supplied Postman request.

The encrypted endpoint accepts the second request body at:

```text
GET http://127.0.0.1:9000/o3/v1.0/message-encryption
```

It signs the body with `signingKeyPEM`, fetches an RSA encryption key from
`jwksUrl`, and returns a raw compact JWE using `RSA-OAEP-256` and `A256GCM`.
The signature endpoint uses `application/jwt`; the encryption endpoint returns
the token without a JSON wrapper.

## Quick setup & build (virtual environment)

1. **Create and activate a virtual environment** (Windows PowerShell):

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

2. **Install dependencies** (including Flet's packager):

   ```powershell
   python -m pip install --upgrade pip
   python -m pip install -r requirements.txt
   ```

3. **Run the utility**:

   ```powershell
   python app.py
   ```

4. **Build the Windows executable**:

   ```powershell
   flet pack app.py --name o3 --icon app.ico --onedir --add-data "app.svg:."
   ```

   Or build directly with the included PyInstaller spec file (remove the stale `version=` line in `o3.spec` if that temp file no longer exists on your machine):

   ```powershell
   pyinstaller o3.spec
   ```

   The output executable is written to `dist\o3\o3.exe` (keep the entire `dist\o3` folder together when using `--onedir`). `app.svg` is included as the application logo source and `app.ico` is used for the Windows executable icon.

Set `OUTILS_HOST` and `OUTILS_PORT` before launching to change the bind
address or port (defaults: `127.0.0.1` and `9000`).

> Using an old Postman collection? Replace `{{rs}}` with
> `http://localhost:9000`.
