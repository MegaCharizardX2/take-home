FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.24@sha256:b06f2e2c1335c73a9a528db388690cf5190e2d93d1352bfe962ddd2cfc21b968 AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=readonly GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/tasky . \
 && go build -trimpath -ldflags="-s -w" -o /out/check-panel-marker-access ./cmd/check-panel-marker-access \
 && go build -trimpath -ldflags="-s -w" -o /out/backup-reader ./cmd/backup-reader

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS release
# Alpine 3.24.4 is still the newest base, but its busybox and OpenSSL packages
# carry HIGH CVEs (CVE-2026-140044, CVE-2026-107494, CVE-2026-124709,
# CVE-2026-120666). Pull the fixed builds; the minimum versions make the build
# fail instead of silently shipping the vulnerable ones. Drop this once a
# patched Alpine base is released.
RUN apk add --no-cache --upgrade \
        "busybox>=1.37.0-r32" "busybox-binsh>=1.37.0-r32" \
        "libcrypto3>=3.5.10-r0" "libssl3>=3.5.10-r0"
WORKDIR /app
COPY --from=build --chmod=0555 /out/tasky /out/check-panel-marker-access /out/backup-reader /app/
COPY --from=build /src/assets /app/assets
COPY --chmod=0444 wizexercise.txt /app/wizexercise.txt
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s CMD ["/bin/busybox", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
ENTRYPOINT ["/app/tasky"]
