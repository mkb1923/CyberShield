"""Run on the Docker host with COMPOSE_PROJECT_NAME set to the existing project."""

import subprocess, sys, secrets
from pathlib import Path

mode, name = sys.argv[1:]
path = Path(name)


def command(*args, **kwargs):
    subprocess.run(
        ["docker", "compose", "exec", "-T", "db", *args], check=True, **kwargs
    )


if mode == "backup":
    with path.open("xb") as out:
        command("pg_dump", "-U", "postgres", "-Fc", "shield", stdout=out)
    with path.open("rb") as src:
        command("pg_restore", "--list", stdin=src, stdout=subprocess.DEVNULL)
elif mode == "restore":
    target = "restore_" + secrets.token_hex(6)
    with path.open("rb") as src:
        command("createdb", "-U", "postgres", target)
        print(target, flush=True)
        command(
            "pg_restore",
            "-U",
            "postgres",
            "--single-transaction",
            "-d",
            target,
            stdin=src,
        )
    command(
        "psql",
        "-U",
        "postgres",
        "-d",
        target,
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        "SELECT version_num FROM alembic_version; SELECT count(*) FROM events; SELECT count(*) FROM alerts;",
    )
else:
    raise SystemExit("backup | restore")
