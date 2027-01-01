"""Sparring: the seal, the grading, the difficulty, and staying in its box.

No docker, no network, no model: the range is mocked.
"""
import json
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import arguslib.spar as SP

GW = "172.23.0.1"


class Tmp(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)
        self.execs = []
        for target, val in (("SPAR_DIR", self.dir),
                            ("range_info", lambda: {"ip": "172.23.0.2", "gateway": GW}),
                            ("range_exec", lambda c, timeout=30: self.execs.append(c) or ""),
                            ("ssh_attempt", lambda *a: None),
                            ("http_get", lambda *a: 404),
                            ("wazuh_findings", lambda *a, **k: None),
                            ("wazuh_cfg", lambda: {})):       # never your real Wazuh
            p = mock.patch.object(SP, target, val)
            p.start()
            self.addCleanup(p.stop)

    def round(self, drill, level=1, seed=1):
        rec = SP.start(600, drill, level, rng=random.Random(seed), spawn=False)
        return rec["id"], SP.load_plan(rec["id"])


class TestDrills(unittest.TestCase):
    def test_every_drill_and_level_builds_a_valid_plan(self):
        for d in SP.DRILL_FN:
            for lvl in (1, 2, 3):
                p = SP.build_plan(d, lvl, 1800, random.Random(lvl))
                attack = [s for s in p["steps"] if not s.get("noise")]
                self.assertEqual(bool(attack), d != "none", (d, lvl))
                self.assertTrue(all(0 <= s["at"] <= 1800 for s in p["steps"]), (d, lvl))
                if attack:
                    self.assertTrue(p["details"], (d, lvl))

    def test_noise_grows_with_level(self):
        n = [sum(s.get("noise", False) for s in SP.build_plan("web", l, 1800, random.Random(0))["steps"])
             for l in (1, 2, 3)]
        self.assertEqual(n, sorted(n))
        self.assertEqual(n[0], 0)

    def test_attacks_only_use_the_bait_address_and_undo_themselves(self):
        for d in ("new-user", "cron", "ssh-key"):
            for lvl in (1, 2, 3):
                p = SP.build_plan(d, lvl, 1800, random.Random(lvl))
                self.assertTrue(p["cleanup"], (d, lvl))
                cmds = " ".join(s["cmd"] for s in p["steps"] if s["kind"] == "exec")
                for ip in __import__("re").findall(r"\d+\.\d+\.\d+\.\d+", cmds):
                    self.assertEqual(ip, SP.BAIT_IP)

    def test_fake_ssh_keys_are_well_formed(self):
        import base64
        k = SP._pubkey(random.Random(3), "x@y").split()
        blob = base64.b64decode(k[1])
        self.assertEqual(blob[4:15], b"ssh-ed25519")
        self.assertEqual(len(blob), 4 + 11 + 4 + 32)

    def test_immediate_attack_starts_in_seconds(self):
        p = SP.build_plan("ssh-guess", 3, 1800, random.Random(0), immediate=True)
        first = min(s["at"] for s in p["steps"] if not s.get("noise"))
        self.assertLess(first, 5)

    def test_unknown_drill_refused(self):
        with self.assertRaises(SP.SparError):
            SP.build_plan("rm-rf", 1, 600, random.Random(0))


class TestSeal(Tmp):
    def test_round_trip(self):
        rid, plan = self.round("cron")
        self.assertEqual(SP.current_round()["id"], rid)
        self.assertEqual((self.dir / "rounds" / f"{rid}.json").stat().st_mode & 0o777, 0o600)

    def test_tampered_plan_is_refused_and_never_runs(self):
        rid, _ = self.round("cron")
        f = self.dir / "rounds" / f"{rid}.json"
        plan = json.loads(f.read_text())
        plan["steps"][0]["cmd"] = "touch /pwned"
        f.write_text(json.dumps(plan))
        with self.assertRaises(SP.SparError) as e:
            SP.run_round(rid, sleep=lambda s: None)
        self.assertIn("SEAL BROKEN", str(e.exception))
        self.assertEqual(self.execs, [])
        with self.assertRaises(SP.SparError):
            SP.answer("cron", "", "")

    def test_one_round_at_a_time(self):
        self.round("web")
        with self.assertRaises(SP.SparError):
            self.round("cron")

    def test_bad_round_id_refused(self):
        with self.assertRaises(SP.SparError):
            SP.load_plan("../../etc/passwd")


class TestRoundFlow(Tmp):
    def play(self, drill, what, detail, level=1, when_shift=60):
        rid, plan = self.round(drill, level)
        t = [plan["created"]]
        SP.run_round(rid, sleep=lambda s: t.__setitem__(0, t[0] + s), clock=lambda: t[0])
        attack = [r for r in SP.runlog(rid) if not r["noise"]]
        when = time.strftime("%H:%M:%S", time.localtime(attack[0]["t"] + when_shift)) if attack else ""
        return SP.answer(what, when, detail, now=t[0] + 300)

    def test_perfect_answer(self):
        r = self.play("ssh-guess", "ssh-guess", f"guesses from {GW}")
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["detail_hit"], GW)
        self.assertGreater(r["ttd"], 0)

    def test_partial_credit(self):
        r = self.play("new-user", "new-user", "no idea", when_shift=400)
        self.assertEqual(r["points"], {"what": 50, "when": 10, "detail": 0})

    def test_wrong_category(self):
        r = self.play("cron", "ssh-key", "/etc/cron.d/backdoor")
        self.assertEqual(r["points"]["what"], 0)
        self.assertEqual(r["points"]["detail"], 15)   # right file, wrong story: half
        self.assertEqual(r["points"]["when"], 10)

    def test_cleanup_runs_after_grading(self):
        self.play("new-user", "new-user", "hacker")
        self.assertTrue(any(c.startswith("userdel") for c in self.execs))

    def test_quiet_round(self):
        self.assertEqual(self.play("none", "none", "")["score"], 100)
        SP.history()  # history readable
        r = self.play("none", "ssh-guess", GW)
        self.assertEqual(r["score"], 0)

    def test_waits_for_wazuh_before_calling_a_gap(self):
        rid, plan = self.round("web", 1)
        t = [plan["created"]]
        SP.run_round(rid, sleep=lambda s: t.__setitem__(0, t[0] + s), clock=lambda: t[0])
        last = SP.runlog(rid)[-1]["t"]
        naps, calls = [], []
        with mock.patch.object(SP, "wazuh_findings", lambda *a, **k: calls.append(1) or []), \
             mock.patch.object(SP, "wazuh_cfg", lambda: {"wazuh_indexer_container": "i"}), \
             mock.patch.object(SP.time, "time", lambda: last + 10):
            SP.answer("web", "", GW, now=last + 10, sleep=naps.append)
        self.assertEqual(naps, [SP.WAZUH_SETTLE - 10])
        self.assertEqual(calls, [1])

    def test_failed_drill_does_not_count_or_clean_up(self):
        rid, plan = self.round("new-user", 2)
        t = [plan["created"]]
        with mock.patch.object(SP, "range_exec", side_effect=SP.SparError("user exists")):
            SP.run_round(rid, sleep=lambda s: t.__setitem__(0, t[0] + s), clock=lambda: t[0])
        r = SP.answer("new-user", "", "x", now=t[0] + 300)
        self.assertIn("user exists", r["void"])
        self.assertEqual(self.execs, [])                 # no userdel of someone else's account
        self.assertIsNone(SP.current_round())
        self.assertEqual(SP.stats()["rounds"], 0)

    def test_drills_check_before_they_change_anything(self):
        for d, guard in (("new-user", "! id "), ("cron", "[ ! -e "), ("cron", "! crontab -l")):
            cmds = [s["cmd"] for lvl in (1, 2, 3)
                    for s in SP.build_plan(d, lvl, 600, random.Random(lvl))["steps"] if s["kind"] == "exec"]
            self.assertTrue(any(c.startswith(guard) for c in cmds), (d, guard))
        debian = {"root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news",
                  "uucp", "proxy", "www-data", "backup", "list", "irc", "_apt", "nobody",
                  "sshd", "messagebus", "deploy", "wazuh"}
        for lvl in (1, 2, 3):
            for seed in range(20):
                name = SP.drill_new_user(lvl, random.Random(seed))["details"][0]
                self.assertNotIn(name, debian)

    def test_answering_before_the_attack(self):
        rid, plan = self.round("web", 1)
        r = SP.answer("web", "", GW, now=plan["created"] + 1)
        self.assertTrue(r["early"])
        self.assertIsNone(SP.current_round())

    def test_history_drives_difficulty(self):
        for _ in range(2):
            r = self.play("web", "web", GW)
        self.assertEqual(r["next_level"], 2)
        self.assertEqual(SP.skill_table()["web"]["level"], 2)
        r = self.play("web", "none", "", level=2)
        self.assertEqual(r["next_level"], 1)

    def test_stats(self):
        self.play("web", "web", GW)
        self.play("cron", "none", "")
        st = SP.stats()
        self.assertEqual((st["rounds"], st["caught"]), (2, 1))
        self.assertIn("web", st["by_drill"])


class TestChoose(unittest.TestCase):
    def test_weak_spots_come_up_more(self):
        hs = [{"event": "graded", "drill": "web", "score": 10, "next_level": 1},
              {"event": "graded", "drill": "cron", "score": 100, "next_level": 1}]
        for d in ("new-user", "ssh-guess", "ssh-key"):
            hs.append({"event": "graded", "drill": d, "score": 100, "next_level": 1})
        rng = random.Random(5)
        picks = [SP.choose(rng, hs)[0] for _ in range(2000)]
        self.assertGreater(picks.count("web"), 2 * picks.count("cron"))
        self.assertGreater(picks.count("none"), 0)

    def test_every_drill_before_any_repeat(self):
        rng = random.Random(3)
        hs, seen = [], []
        for _ in range(len(SP.DRILLS)):
            d = SP.choose(rng, hs)[0]
            seen.append(d)
            hs.append({"event": "graded", "drill": d, "score": 10, "next_level": 1})
        self.assertEqual(sorted(seen), sorted(SP.DRILLS))

    def test_never_the_same_drill_twice_in_a_row(self):
        hs = [{"event": "graded", "drill": d, "score": 100, "next_level": 1}
              for d in SP.DRILLS if d != "ssh-key"]
        hs.append({"event": "graded", "drill": "ssh-key", "score": 0, "next_level": 1})
        rng = random.Random(9)
        self.assertNotIn("ssh-key", {SP.choose(rng, hs)[0] for _ in range(500)})

    def test_new_player_gets_no_quiet_rounds(self):
        rng = random.Random(1)
        self.assertNotIn("none", {SP.choose(rng, [])[0] for _ in range(500)})

    def test_level_rules(self):
        self.assertEqual(SP.next_level(1, [90, 85]), 2)
        self.assertEqual(SP.next_level(3, [90, 85]), 3)
        self.assertEqual(SP.next_level(2, [30]), 1)
        self.assertEqual(SP.next_level(2, [70]), 2)


class TestParsing(unittest.TestCase):
    def test_times(self):
        ref = time.mktime((2026, 12, 31, 14, 52, 0, 0, 0, -1))
        for txt, want in (("14:52", 0), ("2:52pm", 0), ("14:55:30", 210), ("14:52 ", 0)):
            self.assertEqual(SP.parse_when(txt, ref) - ref, want, txt)
        for bad in ("", "noon", "25:00", "14:61"):
            self.assertIsNone(SP.parse_when(bad, ref), bad)

    def test_just_after_midnight(self):
        ref = time.mktime((2026, 12, 31, 23, 59, 0, 0, 0, -1))
        self.assertEqual(SP.parse_when("00:01", ref) - ref, 120)


class TestBoundaries(unittest.TestCase):
    def test_refuses_an_unlabelled_container(self):
        info = [{"Config": {"Labels": {}}, "State": {"Running": True},
                 "NetworkSettings": {"Networks": {}}}]
        with mock.patch.object(SP, "docker",
                               return_value=mock.Mock(returncode=0, stdout=json.dumps(info))):
            with self.assertRaises(SP.SparError) as e:
                SP.range_info()
        self.assertIn("not labelled", str(e.exception))

    def test_wazuh_password_never_in_argv(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as f:
            f.write("WAZUH_INDEXER_ADMIN_PASSWORD=s3cret-pw\n")
        self.addCleanup(Path(f.name).unlink)
        seen = {}

        def fake(*args, input=None, timeout=60):
            seen["args"], seen["input"] = args, input
            return mock.Mock(returncode=0, stdout=json.dumps({"hits": {"hits": [{"_source": {
                "@timestamp": "t", "event": {"original": "line"},
                "wazuh": {"rule": {"title": "Failed authentication attempt - deploy",
                                   "level": "low"}}}}]}}))
        cfg = {"wazuh_indexer_container": "idx", "wazuh_credentials": f.name}
        with mock.patch.object(SP, "docker", fake):
            out = SP.wazuh_findings(0, 1, cfg)
        self.assertNotIn("s3cret-pw", " ".join(seen["args"]))
        self.assertIn("s3cret-pw", seen["input"])
        self.assertEqual(SP.summarize_findings(out), [(1, "low", "Failed authentication attempt")])

    def test_event_time_parsing(self):
        t = SP._event_time({"@timestamp": "2026-12-31T20:55:32.450870129Z",
                            "event": {"start": "2026-12-31T20:55:28.563Z"}})
        self.assertAlmostEqual(t % 60, 28.563, places=2)
        fim = {"event": {"original": json.dumps({"data": {"event": {"created": "2026-12-31T20:56:26.314Z"}}})}}
        self.assertAlmostEqual(SP._event_time(fim) % 60, 26.314, places=2)
        self.assertEqual(SP._event_time({}), 0.0)

    def test_late_indexed_old_events_are_dropped(self):
        old = {"@timestamp": "2026-12-31T21:00:30Z", "event": {"start": "2026-12-31T20:00:00Z"},
               "wazuh": {"rule": {"title": "old", "level": "low"}}}
        new = {"@timestamp": "2026-12-31T21:00:30Z", "event": {"start": "2026-12-31T21:00:20Z"},
               "wazuh": {"rule": {"title": "new", "level": "low"}}}
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as f:
            f.write("WAZUH_INDEXER_ADMIN_PASSWORD=x\n")
        self.addCleanup(Path(f.name).unlink)
        body = json.dumps({"hits": {"hits": [{"_source": old}, {"_source": new}]}})
        t0 = SP._event_time(new) - 5
        with mock.patch.object(SP, "docker", return_value=mock.Mock(returncode=0, stdout=body)):
            out = SP.wazuh_findings(t0, t0 + 60, {"wazuh_indexer_container": "i",
                                                  "wazuh_credentials": f.name})
        self.assertEqual([o["title"] for o in out], ["new"])

    def test_no_wazuh_configured_is_fine(self):
        self.assertIsNone(SP.wazuh_findings(0, 1, {}))

    def test_stop_runner_only_kills_its_own_runner(self):
        with tempfile.TemporaryDirectory() as d, \
             mock.patch.object(SP, "SPAR_DIR", Path(d)), \
             mock.patch.object(SP.os, "killpg") as kill:
            (Path(d) / "rounds").mkdir()
            (Path(d) / "rounds" / "20261231-120000-abcd.pid").write_text(str(SP.os.getpid()))
            SP.stop_runner("20261231-120000-abcd")       # our pid is not a spar runner
        kill.assert_not_called()


if __name__ == "__main__":
    unittest.main()
