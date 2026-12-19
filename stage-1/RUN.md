# Stage 1 — how to build and run

The service is one file, `app.py`, and uses only the Python standard library.

## Build

```sh
docker build -t dark-factory-stage-1 .
```

## Run

```sh
docker run --rm -e PORT=8080 -p 127.0.0.1:8080:8080 dark-factory-stage-1
```

Without Docker:

```sh
PORT=8080 python3 app.py
```

`GET /health` answers 200 as soon as the process is up; the harness waits for that.

## Checks

From a checkout of the event repository:

```sh
python3 -m harness run --track exposure --stage 1 --base-url http://127.0.0.1:8080
```

The last run in this repository: 8 passed, 0 failed, stage 1 contiguous.
