# PrivPrint
FastAPI + Redis backend, canvas print-only viewer at /v/<id>, phone web app at /app.
Env vars: REDIS_URL (Upstash rediss:// URL), BASE_URL (your public https URL).
Redis keys: k:<id> AES key (TTL = expiry), s:<id> TOTP seed (TTL = expiry), d:<id> meta hash,
ev:<id> audit list, ss:<sid> viewer session (15 min), f:<id> failed code counter.
