# Build context is the repository root (see docker-compose.yml): the
# example module replaces the library modules at ../../, so the root
# module and db/gorm sources must be in the context.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY . .
RUN cd examples/quickstart-api && CGO_ENABLED=0 go build -o /out/quickstart-api .

FROM alpine:3.21
COPY --from=build /out/quickstart-api /quickstart-api
EXPOSE 8080
ENTRYPOINT ["/quickstart-api"]
