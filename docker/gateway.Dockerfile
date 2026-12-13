FROM debian:12-slim AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        libssl-dev \
        nlohmann-json3-dev \
        python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt ./CMakeLists.txt
COPY gateway ./gateway

RUN cmake -S . -B build \
        -DCMAKE_BUILD_TYPE=Release \
        -DCLOUDSHIELD_FETCH_NLOHMANN_JSON=OFF \
    && cmake --build build --target cloudshield -j"$(nproc)"

FROM debian:12-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin cloudshield

WORKDIR /app
COPY --from=build /src/build/gateway/cloudshield /usr/local/bin/cloudshield

USER cloudshield
EXPOSE 8080

STOPSIGNAL SIGTERM

ENTRYPOINT ["cloudshield"]
CMD ["--listen-address", "0.0.0.0", "--listen-port", "8080", "--backend-address", "backend", "--backend-port", "3000", "--auth-mode", "api-key", "--auth-protected-routes", "/api/", "--auth-public-routes", "/health", "--metrics-path", "/metrics", "--log-output", "stdout"]
