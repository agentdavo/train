# Local, disposable demo. Mount an optional fare snapshot at run time.
FROM docker.io/library/debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libc6-dev libssl-dev libsqlite3-dev zlib1g-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY rail_main.c rail_*.h ./
RUN set -eu; \
    mkdir -p /rootfs/data; \
    gcc -std=c11 -Os -DRAIL_DEF=static -DRAIL_NO_3D -DRAIL_NO_TESTS \
        -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion \
        -Wcast-qual -Wvla -fno-common -fstack-protector-strong -s \
        rail_main.c -o /rootfs/rail -lssl -lcrypto -lsqlite3 -lz -lpthread; \
    ldd /rootfs/rail | awk '{for (i=1;i<=NF;i++) if ($i ~ /^\//) print $i}' \
        | xargs cp -L --parents -t /rootfs; \
    cp --parents /etc/ssl/certs/ca-certificates.crt /rootfs

FROM scratch
COPY --from=build /rootfs/ /
USER 65534:65534
ENTRYPOINT ["/rail"]
CMD ["--role=cluster","--bind=127.0.0.1","--port=8081","--rpc-port=9401","--workers=2","--uk-8dc","--dev"]
