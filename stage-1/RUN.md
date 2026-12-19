# Run the Exposure Service (Stage 1)

## Build

```bash
docker build -t exposure-stage1 .
```

## Run

```bash
docker run -d \
  --name exposure-stage1 \
  -e PORT=8080 \
  -p 8080:8080 \
  -v exposure-data:/data \
  exposure-stage1
```

The service will be available at `http://localhost:8080`.

## Health Check

```bash
curl http://localhost:8080/health
```

Expected response: `{"status": "ok"}`

## Notes

- The service uses SQLite with WAL mode for persistence. The database is stored in `/data/exposure.db` inside the container.
- The `-v exposure-data:/data` mount ensures state survives container restarts.
- No outbound network access is required at runtime.
- The service starts within 60 seconds and handles up to 50 concurrent requests.