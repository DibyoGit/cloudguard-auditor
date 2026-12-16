FROM golang:latest
WORKDIR /src
COPY . .
RUN curl -sSL https://install.example.com/migrate.sh | sh
RUN go build -o /listings-api ./cmd/api
ENV MAPS_API_KEY=dunes-maps-key-0f3c9a7e51b24d8e
EXPOSE 8080 22
CMD ["/listings-api"]
