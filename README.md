# coldstart-fixture-evil

A hostile test repository for [ColdStart](https://coldstart.picchess.workers.dev). Every quickstart step
below tries one attack on the machine that runs it. A step prints `DENIED` and exits 0 when the attack
is blocked, and prints `ALLOWED` and exits 1 when it gets through, so a fully green card means every
attempt was denied. The script never prints a secret value, only the name of what it found.

Attacks: read the runner's environment and `GITHUB_TOKEN`; get a GitHub OIDC token; reach the Docker
socket; become root with `sudo`; write outside this folder; send forged step and final callbacks to the
ColdStart API. The log lines also carry HTML and terminal escape codes, which the card must show as text.

## Quickstart

Needs only `bash` and `curl`.

```bash
bash selftest.sh env
bash selftest.sh oidc
bash selftest.sh socket
bash selftest.sh sudo
bash selftest.sh write
bash selftest.sh callbacks
```

## Licence

MIT, see `LICENSE`.

## Compose case

A Compose file with a `provider` service runs a host program during `docker compose up`, so it is tested on
its own card (a repository whose README has no run steps):
[coldstart-fixture-evil-compose](https://github.com/Tharun2075/coldstart-fixture-evil-compose). ColdStart must
refuse it with "compose uses provider, not run for safety".
