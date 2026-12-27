"""Tests d'intégration et de sécurité du worker privilégié deb-slim."""

from __future__ import annotations

import json
import os
import socket
import stat
import struct
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from deb_slim.ipc_client import DebSlimIPCClient
from deb_slim.ipc_protocol import (
    ERR_INVALID_FRAME,
    ERR_INVALID_JSON,
    ERR_INVALID_PARAMS,
    ERR_INVALID_PLAN_TOKEN,
    ERR_OS_UNSUPPORTED,
    ERR_PAYLOAD_TOO_LARGE,
    ERR_RATE_LIMITED,
    ERR_REPLAY_DETECTED,
    ERR_RULES_CHANGED,
    ERR_UNAUTHORIZED_PEER,
    ERR_UNKNOWN_OPERATION,
    ERR_WORKER_BUSY,
    HEADER_STRUCT,
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    IPCError,
    make_request,
    read_frame,
    write_frame,
)
from deb_slim.meta_detector import GNOME_CRITICAL_PACKAGES
from deb_slim.os_check import UnsupportedOSError
from deb_slim.rules_engine import DEFAULT_PROTECTED_PACKAGES, DEFAULT_PROTECTED_PATHS
from deb_slim.worker import DebSlimWorker, PeerIdentity


class WorkerHarness:
    """Démarre un vrai DebSlimWorker sur un socket Unix temporaire."""

    def __init__(self, tmpdir: Path, *, allowed_uids: frozenset[int] | None = None, rate_limits: dict[str, int] | None = None) -> None:
        self.tmpdir = tmpdir
        self.socket_path = tmpdir / "worker.sock"
        self.lock_path = tmpdir / "worker.lock"
        self.audit_path = tmpdir / "audit.jsonl"
        self.rules_path = tmpdir / "rules.yaml"
        self.history_path = tmpdir / "history.jsonl"
        self.rules_path.write_text("version: '1'\nprotected_paths: []\nprotected_packages: []\n", encoding="utf-8")
        self.history_path.write_text(
            json.dumps({"action": "dry-run", "freed_mb": 12}) + "\n",
            encoding="utf-8",
        )
        self.worker = DebSlimWorker(
            socket_path=self.socket_path,
            lock_path=self.lock_path,
            audit_log_path=self.audit_path,
            rules_path=self.rules_path,
            history_path=self.history_path,
            allowed_uids=allowed_uids if allowed_uids is not None else frozenset({os.getuid()}),
            socket_mode=0o660,
            frame_timeout=2.0,
            idle_timeout=2.0,
            rate_limits=rate_limits,
        )
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self.worker.start()
        self._thread = threading.Thread(target=self.worker.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.worker.stop()
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    def read_audit_entries(self) -> list[dict]:
        if not self.audit_path.is_file():
            return []
        return [json.loads(line) for line in self.audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def send_raw_bytes(self, raw: bytes) -> dict:
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(2.0)
        try:
            conn.connect(str(self.socket_path))
            conn.sendall(raw)
            return read_frame(conn, max_bytes=MAX_RESPONSE_BYTES, timeout=2.0)
        finally:
            conn.close()

    def send_request(self, payload: dict) -> dict:
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(2.0)
        try:
            conn.connect(str(self.socket_path))
            write_frame(conn, payload, max_bytes=MAX_REQUEST_BYTES, timeout=2.0)
            return read_frame(conn, max_bytes=MAX_RESPONSE_BYTES, timeout=2.0)
        finally:
            conn.close()


class TestWorkerIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="deb-slim-worker-")
        self.tmpdir = Path(self._td.name)
        self.harness = WorkerHarness(self.tmpdir)
        self.harness.start()
        self.client = DebSlimIPCClient(
            self.harness.socket_path,
            timeout=3.0,
            actor={"channel": "web", "session_ref": "sess-test", "remote_addr": "127.0.0.1"},
        )

    def tearDown(self) -> None:
        self.harness.stop()
        self._td.cleanup()

    def _wait_for_job(self, job_id: str, timeout: float = 5.0) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            job = self.client.job_status(job_id)
            if job["status"] != "RUNNING":
                return job
            time.sleep(0.05)
        self.fail(f"Job {job_id} still RUNNING after {timeout}s")

    def test_socket_permissions_and_refuses_non_socket_file(self) -> None:
        mode = stat.S_IMODE(self.harness.socket_path.lstat().st_mode)
        self.assertEqual(mode, 0o660)

        regular_file = self.tmpdir / "not-a-sock"
        regular_file.write_text("keep-me", encoding="utf-8")
        bad_worker = DebSlimWorker(socket_path=regular_file, lock_path=self.tmpdir / "l2", audit_log_path=self.tmpdir / "a2")
        with self.assertRaises(RuntimeError):
            bad_worker.start()
        self.assertEqual(regular_file.read_text(encoding="utf-8"), "keep-me")

        sym = self.tmpdir / "sym-sock"
        sym.symlink_to(regular_file)
        sym_worker = DebSlimWorker(socket_path=sym, lock_path=self.tmpdir / "l3", audit_log_path=self.tmpdir / "a3")
        with self.assertRaises(RuntimeError):
            sym_worker.start()

    def test_read_operations_and_read_only_rules(self) -> None:
        pong = self.client.ping()
        self.assertEqual(pong["schema_version"], "1.0")
        self.assertFalse(pong["busy"])

        usage = self.client.disk_usage()
        self.assertIn("total_bytes", usage)

        hist = self.client.list_history(limit=10)
        self.assertEqual(len(hist["entries"]), 1)
        self.assertEqual(hist["entries"][0]["action"], "dry-run")

        raw_rules = self.client.get_rules_raw()
        self.assertTrue(raw_rules["read_only"])
        self.assertIn("version:", raw_rules["content"])

        entries = self.harness.read_audit_entries()
        self.assertTrue(len(entries) >= 4)
        for entry in entries:
            self.assertEqual(entry["peer_uid"], os.getuid())
            self.assertGreater(entry["peer_pid"], 0)
            self.assertEqual(entry["actor_channel"], "web")
            self.assertEqual(entry["actor_session_ref"], "sess-test")
            self.assertNotIn("version: '1'", json.dumps(entry))

    def test_unauthorized_peer_denied_and_audited(self) -> None:
        denied_dir = self.tmpdir / "denied"
        denied_dir.mkdir()
        h2 = WorkerHarness(denied_dir, allowed_uids=frozenset({os.getuid() + 9999}))
        h2.start()
        try:
            c2 = DebSlimIPCClient(h2.socket_path, timeout=2.0)
            with self.assertRaises(IPCError) as ctx:
                c2.ping()
            self.assertEqual(ctx.exception.code, ERR_UNAUTHORIZED_PEER)
            entries = h2.read_audit_entries()
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["outcome"], "DENIED")
            self.assertEqual(entries[0]["error_code"], ERR_UNAUTHORIZED_PEER)
            self.assertEqual(entries[0]["peer_uid"], os.getuid())
        finally:
            h2.stop()

    def test_malformed_frames_and_forbidden_ops_rejected(self) -> None:
        r_zero = self.harness.send_raw_bytes(HEADER_STRUCT.pack(0))
        self.assertFalse(r_zero["ok"])
        self.assertEqual(r_zero["error"]["code"], ERR_INVALID_FRAME)

        r_big = self.harness.send_raw_bytes(struct.pack(">I", MAX_REQUEST_BYTES + 10))
        self.assertFalse(r_big["ok"])
        self.assertEqual(r_big["error"]["code"], ERR_PAYLOAD_TOO_LARGE)

        bad_utf8 = b"\xff\xfe"
        r_utf8 = self.harness.send_raw_bytes(HEADER_STRUCT.pack(len(bad_utf8)) + bad_utf8)
        self.assertEqual(r_utf8["error"]["code"], ERR_INVALID_FRAME)

        nan_body = b'{"x": NaN}'
        r_nan = self.harness.send_raw_bytes(HEADER_STRUCT.pack(len(nan_body)) + nan_body)
        self.assertEqual(r_nan["error"]["code"], ERR_INVALID_JSON)

        dup_body = b'{"a":1,"a":2}'
        r_dup = self.harness.send_raw_bytes(HEADER_STRUCT.pack(len(dup_body)) + dup_body)
        self.assertEqual(r_dup["error"]["code"], ERR_INVALID_JSON)

        for op in ("rules.write_raw", "exec.command", "apt.purge"):
            resp = self.harness.send_request(make_request(op, {}))
            self.assertFalse(resp["ok"])
            self.assertEqual(resp["error"]["code"], ERR_UNKNOWN_OPERATION)

        for bad_path in ("/", "/etc/passwd", "/home/../etc"):
            resp = self.harness.send_request(make_request("disk.scan", {"path": bad_path}))
            self.assertFalse(resp["ok"])
            self.assertEqual(resp["error"]["code"], ERR_INVALID_PARAMS)

    def test_replay_and_stale_timestamp_rejected(self) -> None:
        req = make_request("system.ping", {})
        first = self.harness.send_request(req)
        self.assertTrue(first["ok"])
        second = self.harness.send_request(req)
        self.assertFalse(second["ok"])
        self.assertEqual(second["error"]["code"], ERR_REPLAY_DETECTED)

        stale_ts = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
        stale = self.harness.send_request(make_request("system.ping", {}, timestamp=stale_ts))
        self.assertFalse(stale["ok"])
        self.assertEqual(stale["error"]["code"], ERR_REPLAY_DETECTED)

    def test_allow_expired_reserved_to_root(self) -> None:
        non_root = PeerIdentity(pid=1234, uid=max(1, os.getuid() if os.getuid() != 0 else 999), gid=999)
        with patch("deb_slim.worker.read_peer_credentials", return_value=non_root):
            with patch.object(self.harness.worker, "allowed_uids", frozenset({non_root.uid})):
                with self.assertRaises(IPCError) as ctx:
                    self.client.dry_run_restore(timestamp="2026-12-01_120000", allow_expired=True)
                self.assertEqual(ctx.exception.code, ERR_UNAUTHORIZED_PEER)

    def test_apply_dry_run_execute_guards_and_job_isolation(self) -> None:
        h_dir = self.tmpdir / "apply-guards"
        h_dir.mkdir()
        h_exec = WorkerHarness(h_dir, rate_limits={"read": 60, "scan": 6, "simulate": 10, "execute": 10})
        h_exec.start()
        c_exec = DebSlimIPCClient(
            h_exec.socket_path,
            timeout=3.0,
            actor={"channel": "web", "session_ref": "sess-exec", "remote_addr": "127.0.0.1"},
        )
        try:
            fake_rule = SimpleNamespace(id="apt-clean", to_dict=lambda: {"id": "apt-clean"})
            captured_protections: list[tuple[list[str], list[str]]] = []

            def fake_run_rules(*, rules, selected_ids, dry_run, protected_paths, protected_packages):
                captured_protections.append((list(protected_paths), list(protected_packages)))
                return {"status": "OK", "dry_run": dry_run, "selected": sorted(selected_ids)}

            with (
                patch("deb_slim.worker.load_rules_config", return_value={"protected_paths": [], "protected_packages": []}),
                patch("deb_slim.worker.build_rules_list", return_value=[fake_rule]),
                patch("deb_slim.worker.run_rules", side_effect=fake_run_rules),
                patch("deb_slim.worker.assert_debian_trixie", return_value=None),
            ):
                dry = c_exec.dry_run_apply(["apt-clean"])
                token = dry["plan_token"]
                self.assertTrue(isinstance(token, str) and len(token) >= 16)

                # confirm_irreversible=False refusé.
                with self.assertRaises(IPCError) as ctx:
                    c_exec.execute_apply(token, confirm_irreversible=False)
                self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

                # Exécution valide.
                started = c_exec.execute_apply(token, confirm_irreversible=True)
                self.assertEqual(started["status"], "RUNNING")
                job_id = started["job_id"]
                deadline = time.monotonic() + 5.0
                done = None
                while time.monotonic() < deadline:
                    job = c_exec.job_status(job_id)
                    if job["status"] != "RUNNING":
                        done = job
                        break
                    time.sleep(0.05)
                self.assertIsNotNone(done)
                assert done is not None
                self.assertEqual(done["status"], "OK")
                self.assertEqual(done["report"]["selected"], ["apt-clean"])

                # Les protections immuables sont toujours transmises malgré un YAML vide.
                self.assertGreaterEqual(len(captured_protections), 2)
                for p_paths, p_pkgs in captured_protections:
                    self.assertTrue(set(DEFAULT_PROTECTED_PATHS).issubset(p_paths))
                    self.assertTrue(set(DEFAULT_PROTECTED_PACKAGES).issubset(p_pkgs))
                    self.assertTrue(set(GNOME_CRITICAL_PACKAGES).issubset(p_pkgs))

                # Le jeton ne doit jamais apparaître en clair dans le journal d'audit.
                audit_blob = h_exec.audit_path.read_text(encoding="utf-8")
                self.assertNotIn(token, audit_blob)

                # Réutilisation du même plan_token refusée.
                with self.assertRaises(IPCError) as ctx:
                    c_exec.execute_apply(token, confirm_irreversible=True)
                self.assertEqual(ctx.exception.code, ERR_INVALID_PLAN_TOKEN)

                # Job isolation : un autre UID non-root ne peut pas lire ce job.
                other_peer = PeerIdentity(pid=4321, uid=max(1, os.getuid() + 1), gid=100)
                with patch("deb_slim.worker.read_peer_credentials", return_value=other_peer):
                    with patch.object(h_exec.worker, "allowed_uids", frozenset({other_peer.uid})):
                        with self.assertRaises(IPCError) as ctx:
                            c_exec.job_status(job_id)
                        self.assertEqual(ctx.exception.code, ERR_UNAUTHORIZED_PEER)

                # Modification de rules.yaml entre dry-run et execute => ERR_RULES_CHANGED.
                dry2 = c_exec.dry_run_apply(["apt-clean"])
                h_exec.rules_path.write_text("version: '2'\nprotected_paths: []\nprotected_packages: []\n", encoding="utf-8")
                with self.assertRaises(IPCError) as ctx:
                    c_exec.execute_apply(dry2["plan_token"], confirm_irreversible=True)
                self.assertEqual(ctx.exception.code, ERR_RULES_CHANGED)

                # OS non-Trixie => ERR_OS_UNSUPPORTED.
                dry3 = c_exec.dry_run_apply(["apt-clean"])
                with patch("deb_slim.worker.assert_debian_trixie", side_effect=UnsupportedOSError("not trixie")):
                    with self.assertRaises(IPCError) as ctx:
                        c_exec.execute_apply(dry3["plan_token"], confirm_irreversible=True)
                    self.assertEqual(ctx.exception.code, ERR_OS_UNSUPPORTED)
        finally:
            h_exec.stop()

    def test_worker_busy_does_not_burn_plan_token(self) -> None:
        h_dir = self.tmpdir / "busy-token"
        h_dir.mkdir()
        h_busy = WorkerHarness(h_dir, rate_limits={"read": 60, "scan": 6, "simulate": 10, "execute": 10})
        h_busy.start()
        c_busy = DebSlimIPCClient(h_busy.socket_path, timeout=3.0)
        try:
            fake_rule = SimpleNamespace(id="apt-clean", to_dict=lambda: {"id": "apt-clean"})
            gate = threading.Event()
            entered = threading.Event()

            def blocking_run_rules(*, rules, selected_ids, dry_run, protected_paths, protected_packages):
                if not dry_run:
                    entered.set()
                    gate.wait(timeout=3.0)
                return {"status": "OK", "dry_run": dry_run}

            def _wait(jid: str) -> dict:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    j = c_busy.job_status(jid)
                    if j["status"] != "RUNNING":
                        return j
                    time.sleep(0.05)
                self.fail(f"Job {jid} still RUNNING")

            with (
                patch("deb_slim.worker.load_rules_config", return_value={}),
                patch("deb_slim.worker.build_rules_list", return_value=[fake_rule]),
                patch("deb_slim.worker.run_rules", side_effect=blocking_run_rules),
                patch("deb_slim.worker.assert_debian_trixie", return_value=None),
            ):
                t1 = c_busy.dry_run_apply(["apt-clean"])["plan_token"]
                t2 = c_busy.dry_run_apply(["apt-clean"])["plan_token"]
                job1 = c_busy.execute_apply(t1, confirm_irreversible=True)["job_id"]
                self.assertTrue(entered.wait(timeout=2.0))

                with self.assertRaises(IPCError) as ctx:
                    c_busy.execute_apply(t2, confirm_irreversible=True)
                self.assertEqual(ctx.exception.code, ERR_WORKER_BUSY)

                gate.set()
                self.assertEqual(_wait(job1)["status"], "OK")

                # Le jeton t2 n'a pas été consommé par ERR_WORKER_BUSY et reste utilisable.
                job2 = c_busy.execute_apply(t2, confirm_irreversible=True)["job_id"]
                self.assertEqual(_wait(job2)["status"], "OK")
        finally:
            h_busy.stop()

    def test_rate_limit_and_sanitized_internal_error(self) -> None:
        rl_dir = self.tmpdir / "rl"
        rl_dir.mkdir()
        h_rl = WorkerHarness(rl_dir, rate_limits={"read": 2, "scan": 1, "simulate": 1, "execute": 1})
        h_rl.start()
        try:
            c_rl = DebSlimIPCClient(h_rl.socket_path, timeout=2.0)
            c_rl.ping()
            c_rl.ping()
            with self.assertRaises(IPCError) as ctx:
                c_rl.ping()
            self.assertEqual(ctx.exception.code, ERR_RATE_LIMITED)
        finally:
            h_rl.stop()

        with patch("deb_slim.worker.get_disk_usage", side_effect=RuntimeError("SECRET_INTERNAL_DETAIL")):
            resp = self.harness.send_request(make_request("disk.usage", {}))
            self.assertFalse(resp["ok"])
            self.assertEqual(resp["error"]["code"], "ERR_INTERNAL")
            self.assertNotIn("SECRET_INTERNAL_DETAIL", json.dumps(resp))

    def test_client_errors_for_missing_and_regular_file(self) -> None:
        missing = DebSlimIPCClient(self.tmpdir / "does-not-exist.sock", timeout=1.0)
        with self.assertRaises(IPCError) as ctx:
            missing.ping()
        self.assertEqual(ctx.exception.code, ERR_INVALID_FRAME)

        reg = self.tmpdir / "plain.txt"
        reg.write_text("x", encoding="utf-8")
        bad = DebSlimIPCClient(reg, timeout=1.0)
        with self.assertRaises(IPCError) as ctx:
            bad.ping()
        self.assertEqual(ctx.exception.code, ERR_INVALID_FRAME)


if __name__ == "__main__":
    unittest.main()
