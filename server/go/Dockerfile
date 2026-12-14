FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
# Release number comes from backend/VERSION; commit and build time are optional
# build args (docker build --build-arg COMMIT=$(git rev-parse --short HEAD) ...).
ARG COMMIT=""
ARG BUILD_TIME=""
RUN VERSION="$(cat VERSION)" && \
    PKG=github.com/mood810/hostkit/server/go/internal/version && \
    LDFLAGS="-s -w -X ${PKG}.Version=${VERSION} -X ${PKG}.Commit=${COMMIT} -X ${PKG}.BuildTime=${BUILD_TIME}" && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="${LDFLAGS}" -o /out/hostkit-api ./cmd/api
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/hostkit-api /hostkit-api
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/hostkit-api"]
