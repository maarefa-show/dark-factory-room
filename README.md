# Dark Factory — Exposure

**Team:** Maarefa Labs  
**Event:** Starfield Labs x BAND — Dark Factory Hackathon, 14–21 December 2026

Starfield x BAND: Dark Factory hackathon entry.

- **Track:** Exposure — the backend that tracks which software a fleet runs, which published
  advisories that software is exposed to, and which upgrades to make each day with the
  maintenance slots available.
- **What is submitted:** the factory (the band of seats in Band, their mandates, and the room
  they worked in) and the code that factory produced, one folder per stage.

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | The factory: its seats, how they hand off, what it cost, how it catches bad work |
| `mandates/` | One file per seat, named after the seat, each starting with the harness and model it runs |
| `room.json` | The Band room the recorded run happened in, downloaded from Band |
| `usage.json` | Tokens the seats used, per model |
| `stage-1/` … `stage-4/` | The service as each stage left it: source, `Dockerfile`, `RUN.md` |

Each stage folder is self-contained: it holds the complete service for that stage, not a diff
against the previous one.

## Running a stage

Every stage folder has a `RUN.md` with the command that builds and starts that stage's service
with no manual setup. The service answers on `$PORT` (default 8080) and exposes `GET /health`.

## The video

`demo/Dark-Factory-Demo.mp4` (2 minutes 8) is assembled from screenshots taken during this run: the Band
room while the builder was writing the service, the stage-1 harness output verbatim (8 of 8), and the
repository. It is a slideshow of real captures, not a live screen recording, and it says so on screen.
