# Built from the folder above, because the checking program comes from rust/:
#   docker compose build        (or: docker build -f server/Dockerfile . )

# 1. Our own programs: they check the cards here exactly as the app does on a phone.
FROM rust:1.101.0-slim-trixie@sha256:80ef3a39857119e38e07dec5b547e64e0834a0454a94786fd3b4addf82d18f97 AS programs
WORKDIR /build
COPY rust/ .
# One after the other and without the last bit of speed: a small server has little memory.
ENV CARGO_BUILD_JOBS=2 CARGO_PROFILE_RELEASE_LTO=off
RUN cargo build --release --locked --no-default-features --bin a2_rules --bin a7_sync --bin ai1_advisor \
 && mkdir /out && cp target/release/a2_rules target/release/a7_sync target/release/ai1_advisor /out/

# 2. The server.
FROM python:3.13.18-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
WORKDIR /server
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 A2_RULES=/usr/local/bin/a2_rules \
    CARDS_FILE=/server/repo/cards.json TESTS_FILE=/server/repo/cases_signs.json
COPY server/requirements.txt .
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r requirements.txt
COPY --from=programs /out/ /usr/local/bin/
COPY rust/data/cards.json rust/tests/phone/cases_signs.json repo/
COPY server/app/ app/
# An ordinary user who owns nothing here.
USER 10001:10001
EXPOSE 8000
# One process: it counts requests in its memory. Only Caddy can reach it, and says from where a request comes.
CMD ["uvicorn", "--factory", "app.main:create", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-server-header", \
     "--log-level", "warning", "--proxy-headers", "--forwarded-allow-ips", "*", "--timeout-keep-alive", "30", "--limit-concurrency", "500"]
