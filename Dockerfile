# syntax=docker/dockerfile:1

# ---- build ----
ARG GO_VERSION=1.27
FROM golang:${GO_VERSION}-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# VERSION is stamped into "thalesSimulator version" (see cmd_version.go).
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/thales-simulator .

# ---- runtime ----
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /out/thales-simulator /app/thales-simulator
COPY config/config.yaml /app/config/config.yaml
# HSM host command port
EXPOSE 1500
USER nonroot:nonroot
ENTRYPOINT ["/app/thales-simulator"]
# The binary is a CLI; the container's job is the "serve" task. Override to run
# another task, e.g. "docker run --rm thales-simulator config validate".
CMD ["serve"]
