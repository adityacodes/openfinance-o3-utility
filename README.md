# O3 Utility Server

A local desktop utility server (available in both **Python / Flet** and **Go / Win32**) that exposes Open Finance-compatible endpoints to sign and encrypt Postman request payloads.

## Features

- **PS256 message signing** (`GET /o3/v1.0/message-signature`) — Signs request claims using `signingKeyPEM` with RSA-PSS (`SHA-256`, 32-byte salt length) via `cryptography` and serializes the compact JWS using `python-jose`'s base64url helper. Returns raw `application/jwt`.
- **Signed & encrypted JWE messages** (`GET /o3/v1.0/message-encryption`) — Signs the payload with PS256, fetches a JWKS from `jwksUrl`, selects an RSA encryption key (preferring `use: "enc"` or `key_ops: ["encrypt"]`, falling back to any valid RSA key), and returns a raw compact JWE using `RSA-OAEP-256` and `A256GCM` (`cty: "JWT"`).
- **Postman-compatible endpoints** — Intentionally accepts JSON request bodies on `GET` requests to match Open Finance / CBUAE Postman collections without requiring changes to HTTP methods.
- **Desktop app with embedded server** — Flet window displaying the active host/port and copyable endpoint paths, running FastAPI/Uvicorn in a background thread that shuts down cleanly when the window closes.
- **Request validation & error reporting** — Validates `header.alg` (`PS256`), non-empty `header.kid`, `signingKeyPEM`, `jwksUrl`, and JWKS structure, returning clear HTTP `400` responses on failure.
- **Configurable bind address** — Override the default `127.0.0.1:9000` listener with the `OUTILS_HOST` and `OUTILS_PORT` environment variables.
- **Two implementations** — Choose between the Python (`python/app.py`, Flet + FastAPI) app or the lightweight standalone Go (`go/`, Win32 GUI + `net/http` + `jwx/v3`) binary (~9 MB, no runtime required).
- **Standalone Windows packaging** — Bundle the Python app with `flet pack` or PyInstaller (`o3.spec`), or compile the Go app directly with `go build`.

## Run from the virtual environment

```powershell
.\.venv\Scripts\python.exe python\app.py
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

## Repository structure

```text
.
├── .gitignore
├── README.md
├── python/             # Python implementation (Flet + FastAPI)
│   ├── app.py          # Flet desktop app & FastAPI endpoints
│   ├── o3.spec         # PyInstaller spec for the Python build
│   ├── requirements.txt
│   ├── app.ico         # Windows executable icon
│   └── app.svg         # Application logo source
└── go/                 # Go implementation (Win32 GUI + net/http + jwx/v3)
    ├── main.go         # Entry point, HTTP server lifecycle & env config
    ├── api.go          # HTTP handlers & JWKS lookup
    ├── crypto.go       # PS256 signing & compact JWE encryption
    ├── crypto_test.go  # Endpoint round-trip tests
    ├── gui_windows.go  # Native Windows status window
    ├── go.mod
    └── go.sum
```

## Quick setup & build (Python / virtual environment)

1. **Create and activate a virtual environment** (Windows PowerShell, from repo root):

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

2. **Install dependencies**:

   ```powershell
   python -m pip install --upgrade pip
   python -m pip install -r python\requirements.txt
   ```

3. **Run the utility**:

   ```powershell
   python python\app.py
   ```

4. **Build the Windows executable**:

   From inside the `python/` directory:

   ```powershell
   cd python
   flet pack app.py --name O3 --icon app.ico --onedir --add-data "app.svg:."
   ```

   Or build directly with the included PyInstaller spec file (produces a single-file `python\dist\O3-Utility-Python.exe`):

   ```powershell
   cd python
   pyinstaller o3.spec
   ```

   When using `flet pack --onedir`, keep the entire `python\dist\O3` folder together. `app.svg` is included as the application logo source and `app.ico` is used for the Windows executable icon.

## Quick setup & build (Go)

The `go/` directory contains a native Windows implementation built on `net/http`, `github.com/lestrrat-go/jwx/v3`, and the Win32 API (requires **Go 1.27+**). It produces a single small executable with no external runtime.

1. **Run tests**:

   ```powershell
   cd go
   go test -v ./...
   ```

2. **Run from source**:

   ```powershell
   go run .
   ```

3. **Build the Windows executable** (GUI subsystem, no console window):

   ```powershell
   go build -ldflags "-H windowsgui" -o O3-Utility-Go.exe .
   ```

> **Note:** The Go implementation also normalizes escaped newlines (`\n`, `\r\n`) and single-line PEM strings in `signingKeyPEM`, and accepts both `camelCase` (`signingKeyPEM`, `jwksUrl`) and `snake_case` (`signing_key_pem`, `jwks_url`) JSON fields.

Set `OUTILS_HOST` and `OUTILS_PORT` before launching either implementation to change the bind address or port (defaults: `127.0.0.1` and `9000`).

> Using an old Postman collection? Replace `{{rs}}` with
> `http://localhost:9000`.
