FROM golang:1.22-alpine AS builder

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/tasknexus-tunnel .

FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata \
  && adduser -D -H -u 10001 -s /sbin/nologin appuser

COPY --from=builder /out/tasknexus-tunnel /usr/local/bin/tasknexus-tunnel

USER 10001:10001

EXPOSE 8090 8791

ENTRYPOINT ["/usr/local/bin/tasknexus-tunnel"]
CMD ["agent", "--managed"]
