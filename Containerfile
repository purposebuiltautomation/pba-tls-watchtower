# Multi-stage reproducible zero-Hex-dep Elixir 1.18 / Erlang OTP 27 build
FROM docker.io/library/elixir:1.18-otp-27-alpine AS build

WORKDIR /app
ENV MIX_ENV=prod

COPY mix.exs .formatter.exs ./
COPY config ./config
COPY lib ./lib

RUN mix compile --warnings-as-errors && \
    mix release pba_tls_watchtower

# Minimal non-root Alpine 3.25 runtime image
FROM docker.io/library/alpine:3.25 AS runtime

RUN apk add --no-cache libstdc++ openssl ncurses-libs ca-certificates && \
    update-ca-certificates && \
    addgroup -S -g 10001 watchtower && \
    adduser -S -u 10001 -G watchtower -h /app -s /sbin/nologin watchtower && \
    mkdir -p /app && \
    chown -R watchtower:watchtower /app

WORKDIR /app
COPY --from=build --chown=watchtower:watchtower /app/_build/prod/rel/pba_tls_watchtower ./

ENV HOME=/tmp \
    RELEASE_TMP=/tmp \
    RELEASE_DISTRIBUTION=none \
    ERL_FLAGS="+S 2:2 +SDcpu 2:2 +SDio 4 +A 2" \
    PBA_BIND_HOST=0.0.0.0 \
    PBA_PORT=8080 \
    PBA_DEMO_FAULT_PROBE=true

USER 10001:10001
EXPOSE 8080

ENTRYPOINT ["/app/bin/pba_tls_watchtower"]
CMD ["start"]
