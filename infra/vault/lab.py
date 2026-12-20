"""Disposable Vault AppRole security demonstration."""

import json
import os
import secrets
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import httpx


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def assess():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    address = f"http://127.0.0.1:{port}"
    root_token = secrets.token_urlsafe(32)

    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("VAULT_")
    }

    environment["VAULT_DEV_ROOT_TOKEN_ID"] = root_token

    with tempfile.TemporaryFile() as log:
        server = subprocess.Popen(
            [
                "vault",
                "server",
                "-dev",
                "-dev-no-store-token",
                f"-dev-listen-address=127.0.0.1:{port}",
            ],
            env=environment,
            stdout=log,
            stderr=log,
        )

        try:
            with httpx.Client(
                base_url=address,
                timeout=5,
                trust_env=False,
                follow_redirects=False,
            ) as client:
                for _ in range(60):
                    require(
                        server.poll() is None,
                        "Vault development server exited",
                    )

                    try:
                        health = client.get("/v1/sys/health")

                        if health.status_code == 200:
                            break
                    except httpx.RequestError:
                        pass

                    time.sleep(1)
                else:
                    raise RuntimeError("Vault readiness timeout")

                print("PASS: Disposable Vault server ready")

                root = {"X-Vault-Token": root_token}

                identity = client.get(
                    "/v1/auth/token/lookup-self",
                    headers=root,
                )
                identity.raise_for_status()

                require(
                    "root" in identity.json()["data"]["policies"],
                    "Unexpected Vault identity",
                )

                def admin(method, path, payload=None):
                    response = client.request(
                        method,
                        path,
                        headers=root,
                        json=payload,
                    )
                    response.raise_for_status()
                    return response

                policy = Path("infra/vault/cloudops-reader.hcl").read_text()

                admin(
                    "POST",
                    "/v1/sys/policies/acl/cloudops-reader",
                    {"policy": policy},
                )

                for name in ("example", "private"):
                    admin(
                        "POST",
                        f"/v1/secret/data/cloudops/{name}",
                        {"data": {"value": "synthetic-demo"}},
                    )

                admin(
                    "POST",
                    "/v1/sys/auth/approle",
                    {"type": "approle"},
                )

                role = "/v1/auth/approle/role/cloudops"

                admin(
                    "POST",
                    role,
                    {
                        "bind_secret_id": True,
                        "token_policies": ["cloudops-reader"],
                        "token_no_default_policy": True,
                        "token_type": "batch",
                        "token_ttl": "2m",
                        "token_max_ttl": "2m",
                        "secret_id_num_uses": 1,
                        "secret_id_ttl": "2m",
                    },
                )

                role_id = admin("GET", role + "/role-id").json()["data"]["role_id"]

                secret_id = admin("POST", role + "/secret-id").json()["data"][
                    "secret_id"
                ]

                credentials = {
                    "role_id": role_id,
                    "secret_id": secret_id,
                }

                login = client.post(
                    "/v1/auth/approle/login",
                    json=credentials,
                )
                login.raise_for_status()

                auth = login.json()["auth"]

                require(
                    set(auth["policies"]) == {"cloudops-reader"},
                    "Unexpected machine identity permissions",
                )

                require(
                    0 < auth["lease_duration"] <= 120,
                    "Unexpected token lifetime",
                )

                machine = {
                    "X-Vault-Token": auth["client_token"],
                }

                print("PASS: Short-lived AppRole machine identity")

                allowed = client.get(
                    "/v1/secret/data/cloudops/example",
                    headers=machine,
                )

                require(
                    allowed.status_code == 200
                    and allowed.json()["data"]["data"]["value"] == "synthetic-demo",
                    "Authorized read failed",
                )

                print("PASS: Authorized secret read")

                denied = client.get(
                    "/v1/secret/data/cloudops/private",
                    headers=machine,
                )

                require(
                    denied.status_code == 403,
                    "Unauthorized read not denied",
                )

                print("PASS: Unauthorized secret read denied")

                denied = client.post(
                    "/v1/secret/data/cloudops/example",
                    headers=machine,
                    json={"data": {"value": "invalid-change"}},
                )

                require(
                    denied.status_code == 403,
                    "Unauthorized write not denied",
                )

                print("PASS: Unauthorized secret write denied")

                repeated = client.post(
                    "/v1/auth/approle/login",
                    json=credentials,
                )

                require(
                    repeated.status_code in {400, 403},
                    "Single-use secret ID accepted twice",
                )

                print("PASS: Reuse of machine credential denied")

                report = {
                    "vault_version": health.json()["version"],
                    "authentication": "AppRole",
                    "secrets_engine": "KV v2",
                    "authorized_read": True,
                    "unauthorized_read_denied": True,
                    "unauthorized_write_denied": True,
                    "credential_reuse_denied": True,
                    "token_lifetime_seconds": auth["lease_duration"],
                    "development_mode": True,
                    "production_release_authorized": False,
                }

                output = Path("artifacts/vault-lab/vault-assessment.json")

                output.write_text(json.dumps(report, indent=2) + "\n")

                print(json.dumps(report, indent=2))

        finally:
            server.terminate()

            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()

            print("PASS: Disposable Vault server terminated")


if __name__ == "__main__":
    assess()
