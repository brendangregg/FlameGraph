"""Live suite: Host and eBPF recordings endpoints against the Linux VM lab (lane L, 2026-12-18).

Skipped unless MYFLAMES_LIVE_LAB=1. Needs the Linux VM lab kit (`bin/lx`, local/windows-lab) with the DB VMs running:
one MySQL VM (default u2404-my84) and one MariaDB VM with Performance Schema on (default r9-ma114). The kit folder is
MYFLAMES_LX_DIR (default ../myflames/local/windows-lab/lx next to this checkout); the guest forwards are held with
`ssh -F <lx>/ssh_config -L` (loopback only), so nothing listens beyond this machine.

Per VM, through a backend started the way live_remote_service.py does (throwaway HOME, vault backend): saves a database
connection (the lab monitor account, password read from the kit's secrets folder and never printed) and an SSH
connection (user ops, lab key), trusts the host key, links Remote management, then calls and checks (HTTP 200, parsed
data):
- /api/remote/host with open true, then open false (the open session is reused, no new sign-in);
- /api/live/health: the host family is present with diagnostics;
- /api/live/report: host findings are present;
- /api/remote/trace/readiness, plan, run and get for cpu_profile (10 s), the recording ending done with stacks.

Run: MYFLAMES_LIVE_LAB=1 python3 -m unittest discover -s test/live -p live_host_ebpf.py -v
"""
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO)

# Resolved at import time from the checkout's parent, so a throwaway HOME does not move it.
LX = os.environ.get("MYFLAMES_LX_DIR") or os.path.join(
    os.path.dirname(REPO), "myflames", "local", "windows-lab", "lx")
VMS = (
    (os.environ.get("MYFLAMES_LX_MYSQL_VM", "u2404-my84"), "mysql"),
    (os.environ.get("MYFLAMES_LX_MARIADB_VM", "r9-ma114"), "mariadb"),
)
DB_USER = "monitor"


def _free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def setUpModule():
    if os.environ.get("MYFLAMES_LIVE_LAB") != "1":
        raise unittest.SkipTest("set MYFLAMES_LIVE_LAB=1 to run against the Linux VM lab")
    for name in ("ssh_config", "id_ed25519", os.path.join("secrets", "monitor.pw")):
        if not os.path.exists(os.path.join(LX, name)):
            raise unittest.SkipTest("Linux VM lab kit missing %s under %s" % (name, LX))


class HostEbpfLiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.mkdtemp(prefix="mf-live-host-ebpf-")
        cls.tunnels = []
        cls.server = cls.thread = cls.env = None
        with open(os.path.join(LX, "secrets", "monitor.pw"), encoding="utf-8") as handle:
            cls.db_password = handle.read().strip()
        try:
            os.chmod(cls.home, 0o700)
            cls.vm = {}
            for name, engine in VMS:
                ssh_port, db_port = _free_port(), _free_port()
                tunnel = subprocess.Popen(
                    ["ssh", "-F", os.path.join(LX, "ssh_config"), "-N", "-o", "ExitOnForwardFailure=yes",
                     "-L", "127.0.0.1:%d:127.0.0.1:22" % ssh_port, "-L", "127.0.0.1:%d:127.0.0.1:3306" % db_port,
                     "lx-" + name], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                cls.tunnels.append(tunnel)
                cls._wait_port(ssh_port, tunnel)
                cls._wait_port(db_port, tunnel)
                cls.vm[name] = {"engine": engine, "ssh_port": ssh_port, "db_port": db_port}
            cls.env = mock.patch.dict(os.environ, {
                "HOME": cls.home, "USERPROFILE": cls.home, "MYFLAMES_SECRET_BACKEND": "vault",
                "MYFLAMES_SSH_HOME": cls.home})
            cls.env.start()
            os.environ.pop("MYFLAMES_VAULT_PASSPHRASE", None)
            from myflames.ui import WorkspaceServer
            cls.server = WorkspaceServer(0)
            cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
            cls.thread.start()
            for name, info in cls.vm.items():
                ssh = cls._ok("/api/ssh/connections/save", {"connection": {
                    "name": "host-ebpf-" + name, "host": "127.0.0.1", "port": info["ssh_port"], "user": "ops",
                    "auth": "key", "key_path": os.path.join(LX, "id_ed25519"), "remote_dir": "", "local_dir": ""}}
                )["connection"]
                scan = cls._ok("/api/ssh/hostkey/scan", {"id": ssh["id"]})
                trusted = cls._ok("/api/ssh/hostkey/trust", {"token": scan["token"]})
                if not trusted.get("trusted"):
                    raise AssertionError("host key not trusted for %s" % name)
                info["ssh"] = ssh
                info["profile"] = cls._ok("/api/profiles/save", {
                    "id": None, "value": {"name": "host-ebpf-" + name, "host": "127.0.0.1",
                                          "port": info["db_port"], "user": DB_USER, "ssl_mode": "PREFERRED",
                                          "ssl_ca": "", "type": "development", "read_only": False},
                    "password": cls.db_password, "remember_password": True})
                from myflames.workspace_store import ENDPOINT_FIELDS
                profile = info["profile"]
                value = {k: profile.get(k) for k in ENDPOINT_FIELDS if profile.get(k) not in (None, "")}
                value.update(profile_id=profile["id"], password="")
                info["conn"] = value
                saved = cls._ok("/api/remote/access/save", {
                    "profile_id": profile["id"], "ssh_connection_id": ssh["id"], "unit": None,
                    "expect_revision": None})
                if not saved["access"]["valid"]:
                    raise AssertionError("Remote management link not valid for %s" % name)
        except BaseException:
            cls._cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        cls._cleanup()

    @classmethod
    def _wait_port(cls, port, tunnel):
        deadline = time.time() + 45
        while time.time() < deadline:
            if tunnel.poll() is not None:
                raise AssertionError("ssh tunnel ended: %s" % tunnel.stderr.read().decode("utf-8", "replace")[:300])
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return
            except OSError:
                time.sleep(0.5)
        raise AssertionError("tunnel port %d never opened" % port)

    @classmethod
    def _cleanup(cls):
        try:
            if cls.server is not None:
                cls.server.shutdown()
                cls.server.server_close()
            if cls.thread is not None:
                cls.thread.join(timeout=5)
            try:
                from myflames import sftp_api
                sftp_api.close_sessions()
            except Exception:
                pass
        finally:
            if cls.env is not None:
                cls.env.stop()
            for tunnel in cls.tunnels:
                tunnel.terminate()
            shutil.rmtree(cls.home, ignore_errors=True)

    @classmethod
    def _post(cls, path, payload, timeout=300):
        conn = http.client.HTTPConnection(*cls.server.server_address, timeout=timeout)
        try:
            conn.request("POST", path, body=json.dumps(payload), headers={
                "Content-Type": "application/json", "X-Myflames-Token": cls.server.token,
                "Origin": cls.server.origin, "Cookie": cls.server.cookie_name + "=" + cls.server.session_secret})
            response = conn.getresponse()
            raw = response.read().decode("utf-8")
        finally:
            conn.close()
        if cls.db_password in raw:
            raise AssertionError("%s leaked the database password" % path)
        return response.status, json.loads(raw)

    @classmethod
    def _ok(cls, path, payload, timeout=300):
        status, body = cls._post(path, payload, timeout)
        if status != 200:
            raise AssertionError("%s returned %d: %s" % (path, status, json.dumps(body)[:400]))
        return body

    def _load(self, info, seconds):
        """Keep the server busy (BENCHMARK burns CPU in one connection thread), so a CPU profile has samples."""
        from myflames.connector import MySQLConnection
        conn = MySQLConnection("127.0.0.1", info["db_port"], user=DB_USER, password=self.db_password,
                               query_timeout=seconds + 60)
        stop = time.time() + seconds

        def burn():
            while time.time() < stop:
                try:
                    conn.query_rows("SELECT BENCHMARK(20000000, SHA2('x', 256))")
                except Exception:
                    return
        threads = [threading.Thread(target=burn, daemon=True) for _ in range(2)]
        for thread in threads:
            thread.start()
        return threads

    # The tests run in name order: the host read opens the SSH session the later ones reuse.
    def test_1_host_open_then_closed(self):
        for name, info in self.vm.items():
            with self.subTest(vm=name, engine=info["engine"]):
                opened = self._ok("/api/remote/host", {"connection": info["conn"], "interval": 5, "open": True})
                self.assertEqual(set(opened), {"host", "family", "readiness"})
                host = opened["host"]
                self.assertEqual(host["schema"], "host-1.0")
                self.assertEqual(opened["family"]["family"], "host")
                self.assertTrue(opened["family"]["diagnostics"])
                self.assertEqual(opened["readiness"]["state"], "ready", opened["readiness"].get("reason"))
                again = self._ok("/api/remote/host", {"connection": info["conn"], "interval": 5, "open": False})
                self.assertEqual(again["host"]["schema"], "host-1.0")
                self.assertEqual(again["family"]["family"], "host")

    def test_2_health_has_the_host_family(self):
        for name, info in self.vm.items():
            with self.subTest(vm=name, engine=info["engine"]):
                report = self._ok("/api/live/health", {"connection": info["conn"], "interval": 5})
                host = report.get("host")
                self.assertIsInstance(host, dict)
                self.assertEqual(host.get("family"), "host", host)
                self.assertTrue(host["diagnostics"])
                self.assertTrue(host["metrics"])

    def test_3_report_has_host_findings(self):
        for name, info in self.vm.items():
            with self.subTest(vm=name, engine=info["engine"]):
                report = self._ok("/api/live/report", {"connection": info["conn"], "interval": 5})
                findings = [f for f in report.get("findings") or [] if f.get("family") == "host"]
                self.assertTrue(findings, "no host findings in the Full analysis report")
                self.assertTrue(any(f.get("id", "").startswith("host.") for f in findings))
                self.assertNotIn("host.session", [f.get("id") for f in findings])

    def test_4_cpu_profile_plan_run_get(self):
        for name, info in self.vm.items():
            with self.subTest(vm=name, engine=info["engine"]):
                ready = self._ok("/api/remote/trace/readiness", {"connection": info["conn"]})
                self.assertEqual(ready["state"], "ready", ready.get("reason"))
                plan = self._ok("/api/remote/trace/plan", {
                    "connection": info["conn"], "catalog_id": "cpu_profile", "options": {"seconds": 10}})
                self.assertEqual(plan["catalog_id"], "cpu_profile")
                self.assertIn("interval:s:10", plan["program"])
                started = self._ok("/api/remote/trace/run", {"token": plan["token"]})
                recording = started["recording_id"]
                self._load(info, plan["duration_s"])
                deadline = time.time() + plan["duration_s"] + plan["kill_budget_s"] + 30
                got = {}
                while time.time() < deadline:
                    got = self._ok("/api/remote/trace/get", {"recording_id": recording})
                    if got["state"] in ("done", "failed", "cancelled"):
                        break
                    time.sleep(3)
                self.assertEqual(got.get("state"), "done", json.dumps(got)[:600])
                result = got["result"]
                self.assertEqual(result["kind"], "stacks")
                self.assertGreater(result["total"], 0)
                self.assertTrue(result["stacks"])
                self.assertIsInstance(result["early_stop_ratio"], float)
                listed = self._ok("/api/remote/trace/list", {"connection": info["conn"]})
                self.assertIn(recording, json.dumps(listed))


if __name__ == "__main__":
    unittest.main()
