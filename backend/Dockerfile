FROM golang:1.26-alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /cyberguard-server ./cmd/server

FROM alpine:3.21

RUN apk add --no-cache ca-certificates nmap tzdata

WORKDIR /app
COPY --from=builder /cyberguard-server /app/cyberguard-server
COPY .env.example /app/.env.example

RUN mkdir -p /app/data /app/uploads/reports

ENV PORT=8080
ENV APP_ENV=production
ENV DB_PATH=/app/data/cyberguard.db
ENV UPLOAD_DIR=/app/uploads
ENV NMAP_ENABLED=true

EXPOSE 8080

CMD ["/app/cyberguard-server"]
