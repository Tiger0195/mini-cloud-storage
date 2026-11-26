# SkySync Mini Cloud Storage

A FastAPI mini cloud-storage platform with a dark dashboard, Argon2 passwords, JWT access/refresh tokens, resumable chunk uploads, SHA-256 verification, deduplicated object storage, share links, RBAC, audit logging, and rate limiting.

## Run locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --reload
```

Open <http://127.0.0.1:8000>. OpenAPI is at <http://127.0.0.1:8000/docs>.

## Features

- Register, login, logout, access-token refresh
- User-owned files and administrator audit role
- 500 MB upload limit; 5 GB per-user quota
- Chunk uploads, resume status, chunk SHA-256 checksums, full-file checksum verification
- Content-hash deduplication and 5 GB local content-addressed object storage demo
- Download/delete, file search, pagination, sorting
- Time-limited, revocable share URLs
- SQLite/WAL metadata, local object storage, safe filename handling
- Idempotency keys and a basic IP rate limiter

## Production networking and deployment notes

- DNS resolves a human-readable domain to public IP addresses (normally via A/AAAA records and sometimes CNAME aliases).
- A domain name is not an IP address; a public IP is Internet-routable; private IPs are only reachable inside a network. A web server handles HTTP, while a hosting platform supplies infrastructure.
- HTTPS normally uses TCP for a reliable connection, TLS for authentication and encryption, and HTTP for request semantics. HTTP sends application data over that connection while HTTPS wraps it in TLS.
- CORS is enforced by browsers. Configure the backend's allowed origins explicitly for cross-origin frontend/API calls.
- `413` means the payload is too large; `429` means the caller is rate limited; `500` is an unexpected server failure; `502` means a gateway received an invalid upstream response; `504` means the gateway timed out.
- Reverse proxies and gateways impose body-size limits, upload timeouts, and connection limits. Serverless platforms additionally impose execution duration and memory limits.
- For production scale, issue short-lived signed URLs to upload directly to S3/Azure Blob/GCS. This avoids proxy/serverless request limits and long-running HTTP processes.
- Store secrets in a secret manager or environment variables, never in source or frontend bundles. Add health checks, centralized logs, metrics, TLS, database backups, and secret rotation.
- SQLite and local disk are suitable for an assignment/local demo, not durable multi-instance production. Replace them with PostgreSQL and S3/Azure/GCS for horizontally scalable production deployment.

## Environment

Copy `.env.example` to `.env` and set a strong `SECRET_KEY`. Never commit real secrets. Set `APP_ENV=production` to reject the default development key at startup.

## Tests

```powershell
pytest -q
```
