"""Tests unitaires du protocole IPC v1.0 de deb-slim-worker."""

from __future__ import annotations

import json
import socket
import struct
import tempfile
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from deb_slim.ipc_protocol import (
    ERR_INVALID_FRAME,
    ERR_INVALID_JSON,
    ERR_INVALID_PARAMS,
    ERR_INVALID_PLAN_TOKEN,
    ERR_PAYLOAD_TOO_LARGE,
    ERR_RATE_LIMITED,
    ERR_REPLAY_DETECTED,
    ERR_RULES_CHANGED,
    ERR_SCHEMA_VERSION,
    ERR_UNKNOWN_OPERATION,
    HEADER_STRUCT,
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    IPCError,
    PlanTokenManager,
    ReplayCache,
    encode_frame,
    make_request,
    merge_immutable_protections,
    parse_strict_json,
    read_frame,
    validate_ipc_scan_path,
    validate_operation_params,
    validate_request,
    write_frame,
)
from deb_slim.meta_detector import GNOME_CRITICAL_PACKAGES
from deb_slim.rules_engine import DEFAULT_PROTECTED_PACKAGES, DEFAULT_PROTECTED_PATHS


class TestStrictJsonAndFraming(unittest.TestCase):
    def test_roundtrip_frame_via_socketpair(self) -> None:
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            payload = make_request("system.ping", {})
            write_frame(a, payload, max_bytes=MAX_REQUEST_BYTES, timeout=2.0)
            received = read_frame(b, max_bytes=MAX_REQUEST_BYTES, timeout=2.0)
            self.assertEqual(received["operation"], "system.ping")
            self.assertEqual(received["request_id"], payload["request_id"])
        finally:
            a.close()
            b.close()

    def test_zero_length_frame_rejected(self) -> None:
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            a.sendall(HEADER_STRUCT.pack(0))
            with self.assertRaises(IPCError) as ctx:
                read_frame(b, max_bytes=MAX_REQUEST_BYTES, timeout=2.0)
            self.assertEqual(ctx.exception.code, ERR_INVALID_FRAME)
        finally:
            a.close()
            b.close()

    def test_truncated_header_and_body_rejected(self) -> None:
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            a.sendall(b"\x00\x01")
            a.close()
            with self.assertRaises(IPCError) as ctx:
                read_frame(b, max_bytes=MAX_REQUEST_BYTES, timeout=2.0)
            self.assertEqual(ctx.exception.code, ERR_INVALID_FRAME)
        finally:
            b.close()

        a2, b2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            a2.sendall(HEADER_STRUCT.pack(20) + b'{"a":1}')
            a2.close()
            with self.assertRaises(IPCError) as ctx:
                read_frame(b2, max_bytes=MAX_REQUEST_BYTES, timeout=2.0)
            self.assertEqual(ctx.exception.code, ERR_INVALID_FRAME)
        finally:
            b2.close()

    def test_oversized_request_and_response_rejected(self) -> None:
        oversized_req = {"blob": "x" * (MAX_REQUEST_BYTES + 10)}
        with self.assertRaises(IPCError) as ctx:
            encode_frame(oversized_req, max_bytes=MAX_REQUEST_BYTES)
        self.assertEqual(ctx.exception.code, ERR_PAYLOAD_TOO_LARGE)

        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            a.sendall(struct.pack(">I", MAX_REQUEST_BYTES + 1))
            with self.assertRaises(IPCError) as ctx:
                read_frame(b, max_bytes=MAX_REQUEST_BYTES, timeout=2.0)
            self.assertEqual(ctx.exception.code, ERR_PAYLOAD_TOO_LARGE)
        finally:
            a.close()
            b.close()

        oversized_resp = {"blob": "y" * (MAX_RESPONSE_BYTES + 10)}
        with self.assertRaises(IPCError) as ctx:
            encode_frame(oversized_resp, max_bytes=MAX_RESPONSE_BYTES)
        self.assertEqual(ctx.exception.code, ERR_PAYLOAD_TOO_LARGE)

    def test_strict_json_rejects_malicious_inputs(self) -> None:
        with self.assertRaises(IPCError) as ctx:
            parse_strict_json(b"\xff\xfe\xfd")
        self.assertEqual(ctx.exception.code, ERR_INVALID_FRAME)

        for raw in (
            b'{"v": NaN}',
            b'{"v": Infinity}',
            b'{"v": -Infinity}',
            b'{"a": 1, "a": 2}',
            b'{"a": "hi\\u0000bye"}',
            b'["not", "a", "dict"]',
            b'"scalar"',
            b"{broken",
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(IPCError) as ctx:
                    parse_strict_json(raw)
                self.assertEqual(ctx.exception.code, ERR_INVALID_JSON)


class TestRequestAndParamsValidation(unittest.TestCase):
    def test_schema_version_and_unknown_top_level_field(self) -> None:
        req = make_request("system.ping", {})
        req["schema_version"] = "2.0"
        with self.assertRaises(IPCError) as ctx:
            validate_request(req)
        self.assertEqual(ctx.exception.code, ERR_SCHEMA_VERSION)

        req2 = make_request("system.ping", {})
        req2["sudo"] = True
        with self.assertRaises(IPCError) as ctx:
            validate_request(req2)
        self.assertEqual(ctx.exception.code, ERR_INVALID_JSON)

    def test_uuid_and_timestamp_freshness(self) -> None:
        req = make_request("system.ping", {}, request_id="not-a-uuid")
        with self.assertRaises(IPCError) as ctx:
            validate_request(req)
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        uuid1 = str(uuid.uuid1())
        req_v1 = make_request("system.ping", {}, request_id=uuid1)
        with self.assertRaises(IPCError) as ctx:
            validate_request(req_v1)
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        now = datetime.now(timezone.utc)
        for delta in (timedelta(seconds=-120), timedelta(seconds=120)):
            stale = make_request("system.ping", {}, timestamp=(now + delta).isoformat())
            with self.assertRaises(IPCError) as ctx:
                validate_request(stale, now=now)
            self.assertEqual(ctx.exception.code, ERR_REPLAY_DETECTED)

    def test_unknown_and_arbitrary_operations_rejected(self) -> None:
        for op in ("rules.write_raw", "exec.command", "fs.delete", "apt.remove", "shell.run", ""):
            req = make_request(op, {})
            with self.subTest(op=op):
                with self.assertRaises(IPCError) as ctx:
                    validate_request(req)
                self.assertEqual(ctx.exception.code, ERR_UNKNOWN_OPERATION)

    def test_extra_keys_and_bool_as_int_rejected(self) -> None:
        with self.assertRaises(IPCError) as ctx:
            validate_operation_params("system.ping", {"cmd": "id"})
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        with self.assertRaises(IPCError) as ctx:
            validate_operation_params("history.list", {"limit": True})
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        with self.assertRaises(IPCError) as ctx:
            validate_operation_params("history.list", {"limit": 0})
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        with self.assertRaises(IPCError) as ctx:
            validate_operation_params("history.list", {"limit": 201})
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        with self.assertRaises(IPCError) as ctx:
            validate_operation_params("disk.top_home", {"limit": 25})
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        with self.assertRaises(IPCError) as ctx:
            validate_operation_params("disk.scan", {"path": "/home", "max_depth": 5})
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        with self.assertRaises(IPCError) as ctx:
            validate_operation_params("disk.scan", {"path": "/home", "max_depth": False})
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

    def test_apply_and_restore_param_guards(self) -> None:
        with self.assertRaises(IPCError):
            validate_operation_params("apply.dry_run", {"selected_ids": []})
        with self.assertRaises(IPCError):
            validate_operation_params("apply.dry_run", {"selected_ids": [f"r-{i}" for i in range(65)]})
        with self.assertRaises(IPCError):
            validate_operation_params("apply.dry_run", {"selected_ids": ["../evil"]})
        with self.assertRaises(IPCError):
            validate_operation_params("apply.dry_run", {"selected_ids": ["apt;id"]})

        deduped = validate_operation_params("apply.dry_run", {"selected_ids": ["z-rule", "a-rule", "z-rule"]})
        self.assertEqual(deduped["selected_ids"], ["a-rule", "z-rule"])

        with self.assertRaises(IPCError):
            validate_operation_params("restore.dry_run", {"timestamp": "../../etc/passwd"})

        with self.assertRaises(IPCError) as ctx:
            validate_operation_params("apply.execute", {"plan_token": "x" * 32, "confirm_irreversible": False})
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        with self.assertRaises(IPCError) as ctx:
            validate_operation_params("apply.execute", {"plan_token": "short", "confirm_irreversible": True})
        self.assertEqual(ctx.exception.code, ERR_INVALID_PLAN_TOKEN)

        with self.assertRaises(IPCError) as ctx:
            validate_operation_params("apply.execute", {"plan_token": "tok\n" + "a" * 20, "confirm_irreversible": True})
        self.assertEqual(ctx.exception.code, ERR_INVALID_PLAN_TOKEN)

    def test_scan_path_allowlist_and_symlink_escape(self) -> None:
        for ok_path in ("/home", "/home/alice", "/usr", "/var", "/opt"):
            self.assertEqual(validate_ipc_scan_path(ok_path), Path(ok_path).resolve(strict=False))

        for bad_path in (
            "/",
            "/etc",
            "/etc/passwd",
            "/root",
            "/boot",
            "/proc",
            "/sys",
            "/dev",
            "/run",
            "relative/path",
            "/home/../etc",
            "/home/alice\x00/x",
            "",
        ):
            with self.subTest(bad_path=bad_path):
                with self.assertRaises(IPCError) as ctx:
                    validate_ipc_scan_path(bad_path)
                self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        # Symlink sous /home pointant vers /etc doit être refusé.
        with tempfile.TemporaryDirectory(prefix="deb-slim-sym-") as td:
            link = Path(td) / "escape"
            link.symlink_to("/etc")
            with self.assertRaises(IPCError) as ctx:
                validate_ipc_scan_path(str(link))
            self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)


class TestReplayTokensAndProtections(unittest.TestCase):
    def test_replay_cache_ttl_and_saturation(self) -> None:
        cache = ReplayCache(ttl_seconds=10.0, max_entries=2)
        cache.check_and_record(100, "id-1", now=100.0)
        with self.assertRaises(IPCError) as ctx:
            cache.check_and_record(100, "id-1", now=101.0)
        self.assertEqual(ctx.exception.code, ERR_REPLAY_DETECTED)

        # Autre UID autorisé avec le même request_id.
        cache.check_and_record(101, "id-1", now=101.0)
        # Cache plein (2 entrées).
        with self.assertRaises(IPCError) as ctx:
            cache.check_and_record(102, "id-2", now=102.0)
        self.assertEqual(ctx.exception.code, ERR_RATE_LIMITED)

        # Expiration après TTL.
        cache.check_and_record(100, "id-1", now=115.0)

    def test_plan_token_lifecycle_and_tampering(self) -> None:
        mgr = PlanTokenManager(ttl_seconds=60.0)
        tok, _ = mgr.issue(
            target_operation="apply.execute",
            peer_uid=999,
            rules_sha256="sha-v1",
            plan_params={"selected_ids": ["apt-clean"]},
            now=1000.0,
        )

        # Mauvaise opération.
        with self.assertRaises(IPCError) as ctx:
            mgr.verify_and_consume(tok, expected_operation="restore.execute", peer_uid=999, current_rules_sha256="sha-v1", now=1001.0)
        self.assertEqual(ctx.exception.code, ERR_INVALID_PLAN_TOKEN)

        # Mauvais UID.
        with self.assertRaises(IPCError) as ctx:
            mgr.verify_and_consume(tok, expected_operation="apply.execute", peer_uid=1000, current_rules_sha256="sha-v1", now=1001.0)
        self.assertEqual(ctx.exception.code, ERR_INVALID_PLAN_TOKEN)

        # Signature altérée.
        tampered = tok[:-1] + ("A" if tok[-1] != "A" else "B")
        with self.assertRaises(IPCError) as ctx:
            mgr.verify_and_consume(tampered, expected_operation="apply.execute", peer_uid=999, current_rules_sha256="sha-v1", now=1001.0)
        self.assertEqual(ctx.exception.code, ERR_INVALID_PLAN_TOKEN)

        # Règles modifiées depuis le dry-run.
        with self.assertRaises(IPCError) as ctx:
            mgr.verify_and_consume(tok, expected_operation="apply.execute", peer_uid=999, current_rules_sha256="sha-v2", now=1001.0)
        self.assertEqual(ctx.exception.code, ERR_RULES_CHANGED)

        # Expiré.
        with self.assertRaises(IPCError) as ctx:
            mgr.verify_and_consume(tok, expected_operation="apply.execute", peer_uid=999, current_rules_sha256="sha-v1", now=1061.0)
        self.assertEqual(ctx.exception.code, ERR_INVALID_PLAN_TOKEN)

        # Consommation valide (une seule fois).
        claims = mgr.verify_and_consume(tok, expected_operation="apply.execute", peer_uid=999, current_rules_sha256="sha-v1", now=1010.0)
        self.assertEqual(claims["plan_params"]["selected_ids"], ["apt-clean"])

        # Réutilisation interdite.
        with self.assertRaises(IPCError) as ctx:
            mgr.verify_and_consume(tok, expected_operation="apply.execute", peer_uid=999, current_rules_sha256="sha-v1", now=1011.0)
        self.assertEqual(ctx.exception.code, ERR_INVALID_PLAN_TOKEN)

    def test_merge_immutable_protections_cannot_be_stripped(self) -> None:
        paths, pkgs = merge_immutable_protections({"protected_paths": ["/srv/keep"], "protected_packages": ["my-app"]})
        for p in DEFAULT_PROTECTED_PATHS:
            self.assertIn(p, paths)
        self.assertIn("/srv/keep", paths)
        for pkg in (*DEFAULT_PROTECTED_PACKAGES, *GNOME_CRITICAL_PACKAGES):
            self.assertIn(pkg, pkgs)
        self.assertIn("my-app", pkgs)

        # Même avec YAML vide, toutes les protections codées en dur restent présentes.
        empty_paths, empty_pkgs = merge_immutable_protections({})
        self.assertEqual(set(DEFAULT_PROTECTED_PATHS).issubset(empty_paths), True)
        self.assertEqual(set(GNOME_CRITICAL_PACKAGES).issubset(empty_pkgs), True)

    def test_actor_and_invalid_json_encoding(self) -> None:
        req = make_request("system.ping", {}, actor={"channel": "web", "session_ref": "sess1", "remote_addr": "127.0.0.1"})
        validated = validate_request(req)
        self.assertEqual(validated["actor"]["channel"], "web")

        bad_actor = make_request("system.ping", {}, actor={"channel": "evil"})
        with self.assertRaises(IPCError) as ctx:
            validate_request(bad_actor)
        self.assertEqual(ctx.exception.code, ERR_INVALID_PARAMS)

        # Vérifie que parse_strict_json accepte bien un JSON valide UTF-8.
        parsed = parse_strict_json(json.dumps({"ok": True}).encode("utf-8"))
        self.assertTrue(parsed["ok"])


if __name__ == "__main__":
    unittest.main()
