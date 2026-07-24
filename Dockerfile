# Builder stage
FROM golang:1.24-alpine AS builder
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download 2>/dev/null || true
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/server ./cmd/server/
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/client ./cmd/client/
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/mcp ./cmd/mcp/

# Runtime stage
FROM alpine:3.20
RUN addgroup -S app && adduser -S app -G app
COPY --from=builder /out/server /out/client /out/mcp /app/
COPY configs/ /app/configs/
COPY testdata/ /app/testdata/
RUN chown -R app:app /app
USER app
WORKDIR /app
EXPOSE 8080
ENTRYPOINT ["/app/server"]
