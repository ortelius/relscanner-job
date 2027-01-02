# ---------- Build stage ----------
FROM public.ecr.aws/amazonlinux/amazonlinux:2027.0.20261218.3-minimal@sha256:21c2cc24ccb6ffc74bf134bf53db08b23f16c38bc8d95b070e47e94a666b06cd AS build

ENV GO_VERSION=1.27.3
ENV PATH=/usr/local/go/bin:$PATH

WORKDIR /app

RUN microdnf install -y \
      git \
      tar \
      gzip

RUN GO_ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/') && \
    curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz" -o /tmp/go.tar.gz && \
    tar -C /usr/local -xzf /tmp/go.tar.gz && \
    rm -f /tmp/go.tar.gz && \
    go version      

COPY . /app

RUN go mod tidy && \
    go build -o main . 

# ---------- Runtime stage ----------
FROM public.ecr.aws/amazonlinux/amazonlinux:2027.0.20261218.3-minimal@sha256:21c2cc24ccb6ffc74bf134bf53db08b23f16c38bc8d95b070e47e94a666b06cd

WORKDIR /app

ENV CDXGEN_VERSION=v13.5.0

RUN microdnf update -y && \
    microdnf install -y \
      ca-certificates \
      git \
      python3 \
      tar \
      gzip \
    && microdnf clean all \
    && rm -rf /var/cache/dnf /var/cache/yum

RUN ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/') && \
    ASSET="cdxgen-linux-${ARCH}" && \
    BASE_URL="https://github.com/cdxgen/cdxgen/releases/download/${CDXGEN_VERSION}" && \
    cd /tmp && \
    curl -fsSLO "${BASE_URL}/${ASSET}" && \
    curl -fsSLO "${BASE_URL}/${ASSET}.sha256" && \
    sha256sum -c "${ASSET}.sha256" && \
    install -m 0755 "${ASSET}" /usr/local/bin/cdxgen && \
    cdxgen --version && \
    rm -rf "${ASSET}" "${ASSET}.sha256" /tmp/caxa

ENV UV_VERSION=0.14.0

RUN ASSET="uv-$(uname -m)-unknown-linux-gnu" && \
    BASE_URL="https://github.com/astral-sh/uv/releases/download/${UV_VERSION}" && \
    cd /tmp && \
    curl -fsSLO "${BASE_URL}/${ASSET}.tar.gz" && \
    curl -fsSLO "${BASE_URL}/${ASSET}.tar.gz.sha256" && \
    sha256sum -c "${ASSET}.tar.gz.sha256" && \
    tar -xzf "${ASSET}.tar.gz" && \
    install -m 0755 "${ASSET}/uv" /usr/local/bin/uv && \
    uv --version && \
    rm -rf "${ASSET}" "${ASSET}.tar.gz" "${ASSET}.tar.gz.sha256"

COPY --from=build /app/main /app/main

ENV ARANGO_HOST=localhost
ENV ARANGO_USER=root
ENV ARANGO_PASS=rootpassword
ENV ARANGO_PORT=8529
ENV GITHUB_APP_ID=2695570
ENV GITHUB_CLIENT_ID=Iv23liVE3QJYlS6BGQRa

EXPOSE 8080

ENTRYPOINT ["/app/main", "process-workflow"]