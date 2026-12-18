# Running stage 1

The service is a single Python file with no third-party dependencies (standard library only).

## Build

    docker build -t exposure-stage-1 .

## Run

    docker run --rm -p 8080:8080 exposure-stage-1

The container listens on `PORT` (default `8080`) and answers `GET /health` as soon as it is up.

## Check it is alive

    curl -sS http://127.0.0.1:8080/health

## Without Docker

    python3 app.py 8080
