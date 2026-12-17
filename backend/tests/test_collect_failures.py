"""Regression probes with in-memory SQLite and simulated remote commands.

Run in the PR backend container: python -m unittest discover -s tests -v
"""

import asyncio
import json
import unittest
from contextlib import ExitStack
from unittest.mock import Mock, patch

from paramiko import AuthenticationException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import hosts
from app.collector import ssh_collect as sc, winrm_collect as wc
from app.core.collect_errors import record_collect_error
from app.core.database import ActivityLog, Base, Host, HostLicense, Setting
import app.main as main


class CollectFailureTests(unittest.TestCase):
    def run_collection(self, method, failures):
        engine = create_engine(
            "sqlite:///:memory:", poolclass=StaticPool,
            connect_args={"check_same_thread": False},
        )
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine, expire_on_commit=False)
        db = sessions()
        self.addCleanup(db.close)
        host = Host(hostname="PROBE", so_type="windows", is_legacy=False)
        db.add(host)
        db.add(Setting(category="winrm", key="password", value="probe-secret"))
        record_collect_error(host, "auth_failed", "previous failure", "manual")
        db.commit()
        host_id = host.id
        cfg = {"username": "synthetic", "password": "probe-secret", "search": ""}
        session = Mock()
        session.run_ps.return_value.status_code = 0
        calls = []
        scripts = {
            wc._ps_hardware(): "hardware",
            wc._ps_windows_license(): "windows",
            wc._ps_office_license(): "office",
        }

        def run_ps(_session, script, **kwargs):
            step = scripts.get(script)
            calls.append(step)
            if step in failures:
                raise failures[step]
            if step in ("windows", "office"):
                return json.dumps({"product": step, "license_status": "licensed"})
            return "{}"

        def ssh_run(_client, script, **kwargs):
            if script == "uname -s":
                return "Linux"
            if script == sc.bash_hardware() and "hardware" in failures:
                raise failures["hardware"]
            return "{}"

        async def consume(response):
            return [json.loads(event.removeprefix("data: "))
                    async for event in response.body_iterator]

        with ExitStack() as stack:
            for module, name, kwargs in (
                (wc, "_get_settings", {"return_value": cfg}),
                (wc, "_connect", {"return_value": session}),
                (wc, "require_host_identity", {"return_value": host.hostname}),
                (wc, "resolve_ips", {"return_value": []}),
                (wc, "_run_ps", {"side_effect": run_ps}),
                (wc, "_run_ps_with_timeout", {"side_effect": run_ps}),
                (wc, "scan_host_patches", {"return_value": {}}),
                (sc, "get_ssh_settings", {"return_value": cfg}),
                (sc, "ssh_connect", {"return_value": Mock()}),
                (sc, "ssh_run", {"side_effect": ssh_run}),
                (main, "_get_collect_settings", {"return_value": cfg}),
                (main, "SessionLocal", {"side_effect": sessions}),
            ):
                stack.enter_context(patch.object(module, name, **kwargs))
            if method == "auto":
                main._run_auto_collect()
                events = []
            else:
                collect = (hosts._collect_stream_winrm if method == "winrm"
                           else hosts._collect_stream_linux)
                events = asyncio.run(consume(collect(host_id, host, db)))

        db.expire_all()
        host = db.get(Host, host_id)
        error = json.loads(host.last_collect_error) if host.last_collect_error else None
        log = db.query(ActivityLog).order_by(ActivityLog.id.desc()).first()
        products = {row.product for row in db.query(HostLicense).all()}
        return host, error, json.loads(log.details), events, products, calls

    def test_license_script_failures_are_not_success(self):
        for method in ("winrm", "auto"):
            for labels in (("windows",), ("office",), ("windows", "office")):
                for exception, category in (
                    (TimeoutError("probe-secret"), "conn_timeout"),
                    (ValueError("probe-secret"), "unexpected"),
                ):
                    with self.subTest(method=method, labels=labels, category=category):
                        host, error, details, events, products, calls = self.run_collection(
                            method, {label: exception for label in labels},
                        )
                        self.assertEqual(error["category"], category)
                        self.assertIn("licenses", error["message"])
                        self.assertNotIn("probe-secret", error["message"])
                        self.assertIn("***", error["message"])
                        self.assertIsNotNone(host.last_collect_error_at)
                        self.assertEqual(products, {"windows", "office"} - set(labels))
                        self.assertEqual(calls.count("windows"), 1)
                        self.assertEqual(calls.count("office"), 1)
                        if method == "auto":
                            self.assertEqual(details, {
                                "collected": 0, "offline": 0, "errors": 1,
                                "failures": [{"hostname": "PROBE", "category": category}],
                            })
                        else:
                            self.assertFalse(events[-1]["success"])
                            self.assertEqual(events[-1]["stats"], {"success": 4, "fail": 1})
                            self.assertEqual(details["fail"], 1)
                            self.assertTrue(any(e["type"] == "step_fail" and
                                                e.get("step") == "licenses" for e in events))
                            self.assertFalse(any(e["type"] == "step_ok" and
                                                 e.get("step") == "licenses" for e in events))

    def test_post_connect_error_categories(self):
        for method in ("winrm", "ssh", "auto"):
            for exception, category in (
                (TimeoutError("synthetic failure"), "conn_timeout"),
                (ConnectionRefusedError("synthetic failure"), "conn_refused"),
                (AuthenticationException("synthetic failure"), "auth_failed"),
                (ValueError("synthetic failure"), "unexpected"),
            ):
                with self.subTest(method=method, category=category):
                    _, error, details, events, _, _ = self.run_collection(
                        method, {"hardware": exception},
                    )
                    self.assertEqual(error["category"], category)
                    if method == "auto":
                        self.assertEqual(details["collected"], 0)
                        self.assertEqual(details["errors"], 1)
                        self.assertEqual(details["failures"][0]["category"], category)
                    else:
                        self.assertFalse(events[-1]["success"])

    def test_full_success_clears_previous_error(self):
        for method in ("winrm", "ssh", "auto"):
            with self.subTest(method=method):
                host, error, details, events, _, _ = self.run_collection(method, {})
                self.assertIsNone(error)
                self.assertIsNone(host.last_collect_error_at)
                if method == "auto":
                    self.assertEqual(details, {"collected": 1, "offline": 0, "errors": 0})
                else:
                    self.assertTrue(events[-1]["success"])


if __name__ == "__main__":
    unittest.main()
