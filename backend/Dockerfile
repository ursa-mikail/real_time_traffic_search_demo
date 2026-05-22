FROM golang:1.22-alpine AS builder

RUN apk add --no-cache git libpcap-dev linux-headers gcc musl-dev

WORKDIR /app
COPY go.mod go.sum* ./
RUN go mod download || true

COPY . .
RUN go mod tidy
RUN CGO_ENABLED=1 GOOS=linux go build -ldflags="-w -s" -o netsniff ./cmd/server

FROM alpine:3.19
RUN apk add --no-cache libpcap ca-certificates tzdata
WORKDIR /app
COPY --from=builder /app/netsniff .
EXPOSE 8080
CMD ["./netsniff"]
