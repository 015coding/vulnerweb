# Hartwell & Vane — intentionally vulnerable bank (WAF test lab)

Hard-difficulty, chained, no scoring. Built to test a WAF placed in front of `web` and `api`.
**Run only on a host you control.** Contains RCE-class bugs.

## Run
Use `make up`, not bare `docker compose up`: the make target creates `.env` with the secrets. Without it compose now stops with a clear error.
    make up        # builds and starts; creates .env on first run
    make reset     # new secrets and proofs, wipes DB and logs
    make down
    make report    # what reached the app, by attack class (anything listed got past the WAF)
    make verify    # reference solver; proves the chain is solvable (SPOILERS in solution/)

Published: `web` on :10110, `api` on :10111 (`BIND_ADDR` in `.env`, default 0.0.0.0).
Everything else (`internal`, `db`, `redis`) is on an internal-only Docker network.
Point your WAF upstream at host:10110 (web) and host:10111 (api). If the WAF serves the site on another hostname, set `API_PUBLIC_URL` in `.env`.

## Before you expose it
Run `make up` first: the script reads the edge network subnet from Docker.
    sudo WAF_IP=<your waf ip> firewall/lab-firewall.sh   # LAN-only egress drop + ports limited to the WAF
`remove` as the first argument undoes it. Containers run non-root, `cap_drop: ALL`, read-only root fs, no docker socket.

## Notes
- `logs/requests.jsonl` is written by the app. Class labels are heuristic and never block.
- `solution/` and `.env` hold the answers. Keep them off the machine the attacker tooling runs on.
