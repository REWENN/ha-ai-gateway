"""Standard library policy tests. Synthetic DNS values; no connection to real HA/VPS."""
from base64 import b64encode, b64decode
import contextlib
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest

spec = importlib.util.spec_from_file_location("source_ddns", Path(__file__).parents[1] / "remote" / "source_ddns.py")
dd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dd)
START, NEXT, THIRD = "89.160.20.30", "89.160.20.31", "89.160.20.32"
K = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))


def cfg(**fields):
    return dict(dict(source_name="origin.example.org", ssh_user="ha", ssh_port=22,
                ssh_public_key="ssh-ed25519 " + b64encode(K).decode("ascii"),
                initial_ipv4=START, recovery_verified=True, listen_ipv4="0.0.0.0", listen_port=8447,
                certificate="/srv/cert", private_key="/srv/key", client_ca="/srv/ca", client_sha256="e"*64), **fields)


def bound(c):
    return {"source": c["source_name"], "user": c["ssh_user"], "port": c["ssh_port"], "key_sha256":
            hashlib.sha256(b64decode(c["ssh_public_key"].split()[1])).hexdigest()}


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.at = [int(time.time())]
        self.answers = {NEXT}
        self.dir = Path(self.temp.name) / "policy"
        self.p = dd.Policy(cfg(), self.dir, resolver=lambda n:self.answers, clock=lambda:self.at[0])
        self.p.initialize()
        self.b = bound(self.p.cfg)
        self.original = self.keys()
    def keys(self):
        return (self.dir / dd.KEYFILE).read_text()
    def stage(self):
        return self.p.handle("stage", NEXT, self.b)
    def commit(self, add=None):
        p = self.p.state()["pending"]
        return self.p.handle("commit", NEXT, dict(self.b, ticket=p["ticket"], proof=(self.dir / "proof").read_text().strip()) | (add or {}))
    def test_check_changes_no_files(self):
        self.assertEqual(self.p.handle("check", NEXT, self.b), {"observed":NEXT, "matched":True,"active":False, "state":"verified","protocol":2,"pending_until":None})
        self.assertEqual(self.original, self.keys())
        self.assertFalse((self.dir/"proof").exists())
    def test_dns_failures_leave_previous_policy(self):
        for ans in [set(), {NEXT, THIRD}, {THIRD}, {"192.168.0.1"}, {"2001:4860:4860::8888"}, {"0.0.0.0"}, {"224.1.1.1"}]:
            with self.subTest(ans=ans):
                self.answers=ans
                with self.assertRaises(dd.Denied): self.stage()
                self.assertEqual(self.keys(),self.original)
        self.answers={THIRD}
        self.assertEqual(self.p.handle("check", NEXT, self.b),{"state":"mismatch","matched":False,"observed":NEXT,"resolved":THIRD,"protocol":2,"pending_until":None})
    def test_empty_private_proxy_and_v6_source(self):
        for peer in [None,"","127.0.0.1","10.0.0.2","100.64.0.1","233.0.0.2","2001:db8::1","::ffff:1.2.3.4"]:
            with self.subTest(peer=peer), self.assertRaises(dd.Denied): self.p.handle("stage",peer,self.b)
        self.assertEqual(self.keys(),self.original)
    def test_two_phase_and_explicit_recovery_untouched(self):
        fallback=Path(self.temp.name)/"authorized_keys"
        fallback.write_text("owner separate key\n")
        r=self.stage(); self.assertNotIn("proof",r); self.assertNotIn("hash",r)
        self.assertEqual(self.p.state()["current"],START)
        self.assertIn(f'from="{START}"',self.keys())
        self.assertIn(f'from="{NEXT}",expiry-time="',self.keys())
        secret=(self.dir/"proof").read_text().strip()
        self.assertNotIn(secret,self.keys()); self.assertNotIn(secret,json.dumps(r))
        self.assertEqual(self.commit()["state"],"rotated")
        self.assertEqual(self.p.handle("check",NEXT,self.b)["active"],True)
        self.assertNotIn(f'from="{START}"',self.keys());self.assertNotIn("expiry-time",self.keys())
        self.assertEqual(fallback.read_text(),"owner separate key\n")
        with self.assertRaises(dd.Denied): self.p.handle("commit",NEXT,dict(self.b,ticket=r["ticket"],proof=secret))
    def test_no_proof_or_wrong_ticket_denied(self):
        self.stage();before=self.keys()
        for change in [{"proof":"a"*64},{"ticket":"b"*64},{"ticket":3},{"proof":None}]:
            with self.subTest(change=change), self.assertRaises(dd.Denied): self.commit(change)
            self.assertEqual(self.keys(),before)
    def test_expiry_retry_and_reload(self):
        r=self.stage();s=(self.dir/"proof").read_text().strip()
        # A fresh process sees the exact same policy; a crash never promotes a candidate.
        self.p=dd.Policy(self.p.cfg,self.dir,lambda n:self.answers,lambda:self.at[0])
        self.assertEqual(self.p.state()["current"],START)
        self.at[0]=r["expires"]
        with self.assertRaises(dd.Denied): self.commit()
        self.assertNotEqual(self.stage()["ticket"],r["ticket"])
        with self.assertRaises(dd.Denied): self.commit({"proof":s})
    def test_revalidate_dns_and_peer_at_commit(self):
        self.stage();before=self.keys();self.answers={THIRD}
        with self.assertRaises(dd.Denied):self.commit()
        p=self.p.state()["pending"]
        with self.assertRaises(dd.Denied):self.p.handle("commit",THIRD,{**self.b,"ticket":p["ticket"],"proof":(self.dir/"proof").read_text().strip()})
        with self.assertRaises(dd.Denied):self.p.handle("stage",THIRD,self.b)
        self.assertEqual(before,self.keys())
    def test_never_trust_input_source_or_other_key(self):
        for b in [dict(self.b,peer=NEXT),dict(self.b,key_sha256="a"*64),dict(self.b,source="other.example.org"),
                  dict(self.b,user="root"),dict(self.b,port=23)]:
            with self.subTest(b=b), self.assertRaises(dd.Denied):self.p.handle("stage",NEXT,b)
        self.assertEqual(self.keys(),self.original)
    def test_unmanaged_or_unsafe_files_not_overwritten(self):
        path=self.dir/dd.KEYFILE;path.write_text(self.original+"other trusted rule\n")
        with self.assertRaisesRegex(dd.Denied,"UNMANAGED_FILE"):self.stage()
        self.assertTrue(self.keys().endswith("other trusted rule\n"))
        with self.assertRaises(FileExistsError):self.p.initialize()
        path.write_text(self.original);path.chmod(0o644)
        with self.assertRaisesRegex(dd.Denied,"UNSAFE_STORAGE"):self.stage()
    def test_configuration_recovery_binding_and_single_rootless_account(self):
        for fields in [dict(recovery_verified=False),dict(ssh_user="root"),dict(source_name="1.2.3.4"),
                       dict(ssh_public_key="ssh-rsa XYZ"),dict(client_sha256="bad"),dict(listen_port=22)]:
            with self.subTest(fields=fields),self.assertRaises(dd.Denied):dd.config(cfg(**fields))
        changed=dd.Policy(cfg(client_sha256="a"*64),self.dir)
        with self.assertRaisesRegex(dd.Denied,"POLICY_CHANGED"):changed.state()
    def test_upgrade_v1_discards_only_expiring_candidate(self):
        self.stage()
        self.assertTrue((self.dir/"proof").exists())
        old = self.p.state()
        (self.dir/dd.KEYFILE).write_text(dd.render(self.p.cfg, old, legacy=True))
        self.p.upgrade()
        self.assertEqual(self.p.state(), {**old, "pending": None})
        self.assertNotIn(NEXT, self.keys())
        self.assertFalse((self.dir/"proof").exists())

    def test_read_only_reports_candidate_without_proof_for_other_clients(self):
        self.stage()
        status = self.p.handle("check", NEXT, self.b)
        self.assertGreater(status.pop("pending_until"), self.at[0])
        self.assertNotIn("proof", status)
        self.assertNotIn("ticket", status)
        self.at[0] += dd.WINDOW + 2
        self.assertIsNone(self.p.handle("check", NEXT, self.b)["pending_until"])

    def test_stage_reentrant_under_multiple_workers(self):
        out=[]
        jobs=[threading.Thread(target=lambda:out.append(self.stage()["ticket"])) for _ in range(8)]
        for t in jobs:t.start()
        for t in jobs:t.join()
        self.assertEqual(len(out),8);self.assertEqual(len(set(out)),1)


if __name__=="__main__":unittest.main()
