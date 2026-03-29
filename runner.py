#!/usr/bin/env python3
"""Runner helpers for mongo-stig-audit.

Supports three execution modes:
  docker  — executes the MongoDB shell via `docker exec`
  kubectl — executes the MongoDB shell via `kubectl exec`
  direct  — executes the MongoDB shell directly on the local host

Auto-detects the available shell: `mongosh` (MongoDB 6.0+) or legacy
`mongo` (MongoDB <6.0). Falls back to `mongosh` if detection fails.
"""
import json
import re
import shlex
import subprocess
from urllib.parse import quote_plus
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class MongoRunner:
    mode: str = "docker"
    container: Optional[str] = None
    pod: Optional[str] = None
    namespace: str = "default"
    host: str = "127.0.0.1"
    port: int = 27017
    username: Optional[str] = None
    password: Optional[str] = None
    auth_db: str = "admin"
    tls: bool = False
    verbose: bool = False
    last_error: Optional[str] = None
    command_log: list[dict] = field(default_factory=list)
    _shell_type: Optional[str] = None  # 'mongo' or 'mongosh', detected on first use

    def _connection_string(self) -> str:
        """Build a MongoDB connection string."""
        if self.username and self.password:
            creds = f"{quote_plus(self.username)}:{quote_plus(self.password)}@"
        else:
            creds = ""
        host = self.host
        port = f":{self.port}" if self.port else ""
        query = "?tls=true" if self.tls else ""
        return f"mongodb://{creds}{host}{port}/{self.auth_db}{query}"

    def exec(self, command: list[str]) -> subprocess.CompletedProcess:
        if self.verbose:
            print("[runner]", shlex.join(command))
        try:
            res = subprocess.run(command, capture_output=True, text=True, timeout=30)
        except subprocess.TimeoutExpired:
            self.last_error = "Command timed out"
            self.command_log.append(
                {"command": shlex.join(command), "returncode": -1, "stdout": "", "stderr": "timeout"}
            )
            return subprocess.CompletedProcess(command, -1, "", "timeout")
        except FileNotFoundError as exc:
            self.last_error = str(exc)
            self.command_log.append(
                {"command": shlex.join(command), "returncode": 127, "stdout": "", "stderr": str(exc)}
            )
            return subprocess.CompletedProcess(command, 127, "", str(exc))
        self.last_error = res.stderr.strip() or None if res.returncode != 0 else None
        self.command_log.append({
            "command": shlex.join(command),
            "returncode": res.returncode,
            "stdout": res.stdout.strip()[:2000],
            "stderr": res.stderr.strip()[:500],
        })
        return res

    def _detect_shell(self) -> str:
        """Detect which MongoDB shell is available: 'mongo' or 'mongosh'."""
        if self._shell_type:
            return self._shell_type
        
        # Try mongosh first (modern MongoDB >=6.0)
        if self.mode == "direct":
            test_cmd = ["mongosh", "--version"]
        elif self.mode == "docker":
            if not self.container:
                raise ValueError("--container is required for docker mode")
            test_cmd = ["docker", "exec", self.container, "sh", "-c", "command -v mongosh"]
        elif self.mode == "kubectl":
            if not self.pod:
                raise ValueError("--pod is required for kubectl mode")
            test_cmd = ["kubectl", "exec", "-n", self.namespace, self.pod, "--",
                       "sh", "-c", "command -v mongosh"]
        else:
            raise ValueError(f"Unsupported mode: {self.mode!r}")
        
        res = self.exec(test_cmd)
        if res.returncode == 0:
            self._shell_type = "mongosh"
            return "mongosh"
        
        # Fall back to legacy mongo shell (MongoDB <6.0)
        if self.mode == "direct":
            test_cmd = ["mongo", "--version"]
        elif self.mode == "docker":
            test_cmd = ["docker", "exec", self.container, "sh", "-c", "command -v mongo"]
        elif self.mode == "kubectl":
            test_cmd = ["kubectl", "exec", "-n", self.namespace, self.pod, "--",
                       "sh", "-c", "command -v mongo"]
        
        res = self.exec(test_cmd)
        if res.returncode == 0:
            self._shell_type = "mongo"
            return "mongo"
        
        # Default to mongosh if detection fails
        self._shell_type = "mongosh"
        return "mongosh"

    def mongosh_eval(self, db: str, script: str) -> subprocess.CompletedProcess:
        """Run a mongo/mongosh --eval script against a specific database."""
        shell = self._detect_shell()
        conn = self._connection_string().replace(f"/{self.auth_db}", f"/{db}")
        
        # Build shell-specific command
        if shell == "mongosh":
            # Modern mongosh (MongoDB 6.0+)
            shell_args = [conn, "--quiet", "--json=relaxed", "--eval", script]
        else:
            # Legacy mongo shell (MongoDB <6.0)
            shell_args = [conn, "--quiet", "--eval", script]
        
        if self.mode == "direct":
            cmd = [shell] + shell_args
        elif self.mode == "docker":
            if not self.container:
                raise ValueError("--container is required for docker mode")
            cmd = ["docker", "exec", self.container, shell] + shell_args
        elif self.mode == "kubectl":
            if not self.pod:
                raise ValueError("--pod is required for kubectl mode")
            cmd = ["kubectl", "exec", "-n", self.namespace, self.pod, "--", shell] + shell_args
        else:
            raise ValueError(f"Unsupported mode: {self.mode!r}")
        return self.exec(cmd)

    def admin_command(self, script: str) -> Optional[dict]:
        """Run a mongosh eval against the admin database, return parsed JSON or None."""
        res = self.mongosh_eval("admin", script)
        if res.returncode != 0:
            return None
        stdout = res.stdout.strip()
        # Try parsing full stdout first (handles multi-line pretty-printed JSON from mongosh)
        try:
            return json.loads(stdout)
        except (json.JSONDecodeError, ValueError):
            pass
        # Fall back: strip non-JSON warning lines then retry (handles mixed warning+JSON output)
        try:
            lines = [l for l in res.stdout.splitlines() if l.strip().startswith("{") or l.strip().startswith("[")]
            text = "\n".join(lines)
            if text:
                return json.loads(text)
        except (json.JSONDecodeError, ValueError):
            pass
        return {"_raw": stdout, "_returncode": res.returncode}

    def get_cmd_line_opts(self) -> dict:
        """Return parsed getCmdLineOpts result."""
        result = self.admin_command("db.adminCommand({getCmdLineOpts: 1})")
        if result is None:
            return {}
        return result

    def get_server_status(self) -> dict:
        """Return parsed serverStatus."""
        result = self.admin_command("db.serverStatus()")
        if result is None:
            return {}
        return result

    def get_version(self) -> Optional[str]:
        """Return MongoDB server version string."""
        res = self.mongosh_eval("admin", "db.version()")
        if res.returncode != 0:
            return None
        raw = res.stdout.strip().strip('"').strip("'")
        m = re.search(r"(\d+\.\d+\.\d+)", raw)
        return m.group(1) if m else raw or None

    def get_users(self) -> list[dict]:
        """Return list of all users from admin database."""
        result = self.admin_command("db.getUsers({showCredentials: true})")
        if result is None:
            return []
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            users = result.get("users", [])
            if isinstance(users, list):
                return users
        return []

    def get_roles(self) -> list[dict]:
        """Return list of all custom roles."""
        result = self.admin_command("db.getRoles({showBuiltinRoles: false})")
        if result is None:
            return []
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            roles = result.get("roles", [])
            if isinstance(roles, list):
                return roles
        return []

    def get_replica_set_config(self) -> dict:
        """Return replica set configuration."""
        result = self.admin_command("rs.conf()")
        if result is None:
            return {}
        return result

    def test_connection(self) -> bool:
        """Test if we can connect to MongoDB."""
        res = self.mongosh_eval("admin", "db.runCommand({ping: 1})")
        return res.returncode == 0 and ("ok" in res.stdout.lower() or "1" in res.stdout)

    def container_inspect(self) -> dict:
        """Return parsed `docker inspect` data for the configured container, or {}."""
        if self.mode != "docker" or not self.container:
            return {}
        res = self.exec(["docker", "inspect", self.container])
        if res.returncode != 0:
            return {}
        try:
            data = json.loads(res.stdout)
            return data[0] if isinstance(data, list) and data else {}
        except (json.JSONDecodeError, IndexError):
            return {}

    def pod_inspect(self) -> dict:
        """Return parsed `kubectl get pod -o json` for the configured pod, or {}."""
        if self.mode != "kubectl" or not self.pod:
            return {}
        res = self.exec(
            ["kubectl", "get", "pod", "-n", self.namespace, self.pod, "-o", "json"]
        )
        if res.returncode != 0:
            return {}
        try:
            return json.loads(res.stdout)
        except json.JSONDecodeError:
            return {}

    def snapshot(self) -> dict:
        """Capture a runtime snapshot of the MongoDB instance."""
        container_meta = None
        if self.mode == "docker":
            container_meta = self.container_inspect() or None
        elif self.mode == "kubectl":
            container_meta = self.pod_inspect() or None

        return {
            "cmd_line_opts": self.get_cmd_line_opts(),
            "server_status": self.get_server_status(),
            "version": self.get_version(),
            "command_log_tail": self.command_log[-10:],
            "last_error": self.last_error,
            "container_meta": container_meta,
        }
