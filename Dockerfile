# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/ssecs3proxy ./cmd/ssecs3proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ssecs3proxy /ssecs3proxy
ENV SSECS3PROXY_TLS_SELF_SIGNED=true
EXPOSE 8080 9090
USER nonroot:nonroot
ENTRYPOINT ["/ssecs3proxy"]
