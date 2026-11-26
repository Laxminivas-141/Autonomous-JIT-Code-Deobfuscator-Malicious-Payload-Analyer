FROM golang:1.23-alpine

WORKDIR /app

RUN apk add --no-cache gcc musl-dev libc-dev

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=1 GOOS=linux go build -tags musl -o main .

EXPOSE 8080

CMD ["./main"]
