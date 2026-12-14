FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/hostkit-agent ./cmd/agent
FROM alpine:3.21
RUN apk add --no-cache ca-certificates coreutils
COPY --from=build /out/hostkit-agent /usr/local/bin/hostkit-agent
ENTRYPOINT ["/usr/local/bin/hostkit-agent"]
