"""Integration: loopback-only mTLS, real OpenSSH server/client and actual HA Gateway DDNS client.
A test-only address validator and resolver model a public IP change using 127.0.0.2 -> 127.0.0.1.
No network namespaces, root privileges, firewall writes, production config or external endpoints.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from source_ddns_test import cfg, dd

HERE=Path(__file__).resolve().parents[1]
def run(*a, **kw):
    return sp.run(list(map(str,a)), text=True, capture_output=True, check=True, **kw)
def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]
def issue(d, name, purpose):
    path=d/name
    run("openssl","req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-noenc",
        "-subj",f"/CN={name}","-keyout",str(path)+".key","-out",str(path)+".csr")
    ext=d/(name+".ext");ext.write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage="+purpose+
        ("\nsubjectAltName=IP:127.0.0.1\n" if purpose=="serverAuth" else "\n"))
    run("openssl","x509","-req","-in",str(path)+".csr","-CA",d/"ca.crt","-CAkey",d/"ca.key","-CAcreateserial",
        "-days","1","-extfile",ext,"-out",str(path)+".crt")
def only_loopback(value):
    if value not in ("127.0.0.1","127.0.0.2","127.0.0.3"):
        raise ValueError("fixture cannot access a non-loopback source")
    return value

class Loopback(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        d=self.d=Path(self.temp.name);self.user=pwd.getpwuid(os.getuid()).pw_name
        if self.user=="root":self.skipTest("use unprivileged user for this disposable sshd test")
        patcher=patch.object(dd,"global4",only_loopback);patcher.start();self.addCleanup(patcher.stop)
        self.sshport=port()
        for name in ("server","lab","fallback"):
            run("ssh-keygen","-q","-t","ed25519","-N","","-f",d/(name+".key"))
        # Relocate the proof file for the fixture; real sshd still enforces the original command.
        for name in ("PROOF_COMMAND", "LEGACY_PROOF"):
            value=getattr(dd,name).replace('"$HOME/.haig-ddns/proof"',str(d/".haig-ddns"/"proof"))
            patcher=patch.object(dd,name,value);patcher.start();self.addCleanup(patcher.stop)
        key=(d/"lab.key.pub").read_text().split()
        fallback=(d/"fallback.key.pub").read_text().strip()
        (d/"fallback-auth").write_text('restrict,from="127.0.0.3" '+fallback+'\n')
        hostkey=(d/"server.key.pub").read_text().strip()
        (d/"known_hosts").write_text(f"[127.0.0.1]:{self.sshport} {hostkey}\n")
        (d/"sshd_config").write_text(f"""Port {self.sshport}
ListenAddress 127.0.0.1
HostKey {d}/server.key
PidFile {d}/pid
UsePAM no
StrictModes no
AuthorizedKeysFile {d}/.haig-ddns/authorized_keys {d}/fallback-auth
PasswordAuthentication no
KbdInteractiveAuthentication no
""")
        run("openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-noenc","-days","1",
            "-subj","/CN=HAIG fixture CA","-addext","basicConstraints=critical,CA:TRUE","-keyout",d/"ca.key","-out",d/"ca.crt")
        for name,purpose in [("web","serverAuth"),("client","clientAuth"),("other","clientAuth")]:issue(d,name,purpose)
        fp=hashlib.sha256(ssl.PEM_cert_to_DER_cert((d/"client.crt").read_text())).hexdigest()
        self.source=["127.0.0.1"]
        c=cfg(ssh_user=self.user,ssh_port=self.sshport,ssh_public_key=" ".join(key[:2]),client_sha256=fp,
            initial_ipv4="127.0.0.2")
        self.policy=dd.Policy(c,d/".haig-ddns",lambda _:set(self.source));self.policy.initialize()
        server_cert=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server_cert.minimum_version=ssl.TLSVersion.TLSv1_3
        server_cert.verify_mode=ssl.CERT_REQUIRED;server_cert.load_verify_locations(cafile=d/"ca.crt")
        server_cert.load_cert_chain(d/"web.crt",d/"web.key")
        self.server=dd.Server(("127.0.0.1",0),self.policy,server_cert)
        th=threading.Thread(target=self.server.serve_forever,daemon=True);th.start()
        self.addCleanup(self.server.server_close);self.addCleanup(self.server.shutdown)
        f=d/"source-ddns"/"lab";f.mkdir(parents=True)
        for src,dst in (("client.crt","client.crt"),("client.key","client.key"),("ca.crt","server-ca.crt")):
            shutil.copyfile(d/src,f/dst)
        (f/"client.key").chmod(0o600)
        self.p=sp.Popen([shutil.which("sshd") or "/usr/sbin/sshd","-D","-e","-f",str(d/"sshd_config")],
                        stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        self.addCleanup(self.stop)
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1",self.sshport),timeout=.1):break
            except OSError:time.sleep(.02)
        self.keyhash=hashlib.sha256(__import__("base64").b64decode(key[1])).hexdigest()

    def stop(self):
        self.p.terminate();self.p.wait(3)
    def ssh(self,src,key,cmd="true"):
        return sp.run(["ssh","-4","-F","none","-b",src,"-o","StrictHostKeyChecking=yes","-o","BatchMode=yes","-o",
            "UserKnownHostsFile="+str(self.d/"known_hosts"),"-o","IdentitiesOnly=yes","-i",str(self.d/(key+".key")),
            "-p",str(self.sshport),self.user+"@127.0.0.1",cmd],capture_output=True,text=True,timeout=5)
    def gw(self,act):
        # The production client is unmodified: actual app SSH command, pinning and mTLS with real certificates.
        js='''import {sync,readIdentity} from './ai_gateway/source-ddns.mjs';
        const [dir,port,helper,user,op]=process.argv.slice(1);
        const t={id:'lab',ssh:{host:'127.0.0.1',user,port:Number(port)},keyDir:dir,shared:true,
          sourceDdns:{source:'origin.example.org',mode:'manual',port:Number(helper)}};
        try{console.log(JSON.stringify(await sync(t,op,()=>true,{identity:t=>readIdentity(t,dir)})))}
        catch(e){console.log(JSON.stringify({error:e.reason||'unavailable'}))}
        '''
        return json.loads(run("node","--input-type=module","-e",js,self.d,self.sshport,self.server.server_port,self.user,act,cwd=HERE).stdout)
    def https(self,cert,path="check",headers={},protocol=2):
        ctx=ssl.create_default_context(cafile=self.d/"ca.crt")
        if cert:ctx.load_cert_chain(self.d/(cert+".crt"),self.d/(cert+".key"))
        con=http.client.HTTPSConnection("127.0.0.1",self.server.server_port,context=ctx,timeout=3)
        try:
            con.request("POST",f"/v{protocol}/"+path,json.dumps({"source":"origin.example.org","port":self.sshport,"user":self.user,
                "key_sha256":self.keyhash}),headers)
            res=con.getresponse();return res.status,json.loads(res.read())
        finally:con.close()
    def test_real_rotation_and_fallback(self):
        d=self.d/".haig-ddns";fallback=(self.d/"fallback-auth").read_bytes()
        self.assertEqual(self.ssh("127.0.0.2","lab").returncode,0)
        self.assertEqual(self.ssh("127.0.0.3","fallback").returncode,0)
        self.assertNotEqual(self.ssh("127.0.0.1","lab").returncode,0)
        self.assertEqual(self.gw("check")["active"],False)
        code,stage=self.https("client","stage");self.assertEqual((code,stage["state"]),(200,"candidate"))
        check=self.ssh("127.0.0.1","lab","id -un");self.assertEqual(check.returncode,84);self.assertEqual(check.stdout,"")
        proof=self.ssh("127.0.0.1","lab","haig-ddns-proof-v2");self.assertEqual(proof.returncode,0)
        self.assertEqual(proof.stdout.splitlines()[0],"HAIG_DDNS_PROOF/2")
        self.assertNotIn(proof.stdout.splitlines()[2],json.dumps(stage))
        self.assertEqual(self.gw("sync"),{"state":"rotated","observed":"127.0.0.1"})
        self.assertEqual(self.gw("sync")["state"],"unchanged")
        self.assertFalse((d/"proof").exists())
        self.assertNotEqual(self.ssh("127.0.0.2","lab").returncode,0)
        self.assertEqual(self.ssh("127.0.0.1","lab").returncode,0)
        self.assertEqual(self.ssh("127.0.0.3","fallback").returncode,0)
        self.assertEqual(fallback,(self.d/"fallback-auth").read_bytes())
    def ordinary(self, enabled=True):
        # A separate Node invocation bypasses the in-memory Gatekeeper on purpose:
        # another worker/race still receives no normal result while the key is proof-only.
        js="""import {runSSH} from './ai_gateway/ssh.mjs';
        import {remote} from './ai_gateway/changes.mjs';
        import {runCommand} from './ai_gateway/session.mjs';
        const [dir,port,user,enabled]=process.argv.slice(1);
        const t={id:'lab',ssh:{host:'127.0.0.1',user,port:Number(port),actions:['failed','cpu']},keyDir:dir,shared:true};
        if(enabled==='yes')t.sourceDdns={mode:'manual',source:'origin.example.org',port:8447};
        const safe=fn=>Promise.resolve().then(fn).then(value=>({value}),e=>({error:e.code||e.message}));
        const [diagnostic,named,shell]=await Promise.all([
          safe(()=>runSSH(t,'failed',{dir})),
          safe(()=>remote(t,dir,{phase:'preview',kind:'read',name:'test'})),
          safe(()=>runCommand(t,dir+'/lab.key','id -un',new AbortController().signal,2000))
        ]);
        console.log(JSON.stringify({diagnostic,named,shell}));
        """
        return json.loads(run("node","--input-type=module","-e",js,self.d,self.sshport,self.user,
                              "yes" if enabled else "no",cwd=HERE).stdout)

    def test_ordinary_operations_across_workers_reject_candidate_and_old_proof(self):
        _,stage=self.https("client","stage")
        self.assertEqual(stage["state"],"candidate")
        expected={"diagnostic":{"error":"SSH_DDNS_PROTOCOL"},"named":{"error":"SSH_DDNS_PROTOCOL"},
                  "shell":{"value":{"state":"unknown","error":"VERIFY_MANUALLY"}}}
        self.assertEqual(self.ordinary(),expected)
        # Reproduce only the old protocol's legitimate reply shape on loopback.
        # The result defense must hold even if a second worker did not load a DDNS card.
        old=self.policy.state()
        path=self.d/".haig-ddns"
        (path/"proof").write_text("f"*64+"\n")
        (path/dd.KEYFILE).write_text(dd.render(self.policy.cfg,old,legacy=True))
        self.assertEqual(self.ordinary(enabled=False),expected)
        self.policy.upgrade()
        self.assertEqual(self.policy.state()["current"],"127.0.0.2")
        self.assertNotIn("f"*64,json.dumps(expected))

    def test_normal_ssh_over_ipv4_preserves_exit_84_and_redacts_a_damaged_receipt(self):
        self.assertEqual(self.gw("sync")["state"],"rotated")
        (self.d/"known_hosts").write_text(f"[localhost]:{self.sshport} "+(self.d/"server.key.pub").read_text())
        js="""import {runSSH} from './ai_gateway/ssh.mjs';
        import {runCommand} from './ai_gateway/session.mjs';
        const [dir,port,user]=process.argv.slice(1);
        const t={id:'lab',ssh:{host:'localhost',user,port:Number(port),actions:['cpu']},keyDir:dir,shared:true,
          sourceDdns:{mode:'manual',source:'origin.example.org',port:8447}};
        const run=text=>runCommand(t,dir+'/lab.key',text,new AbortController().signal,2000);
        const d=await runSSH(t,'cpu',{dir});
        const r=await run("printf 'normal stdout'; printf 'normal stderr' >&2; exit 84");
        const u=await run("printf 'fixture result; %s' 'haig-proof-v2-"+'e'.repeat(64)+"'");
        console.log(JSON.stringify({d,r,u}));
        """
        r=json.loads(run("node","--input-type=module","-e",js,self.d,self.sshport,self.user,cwd=HERE).stdout)
        self.assertEqual(r["d"]["issues"],[])
        self.assertTrue(r["r"].pop("stderr").endswith("normal stderr"))
        self.assertEqual(r["r"],{"state":"failed","exit":84,"stdout":"normal stdout"})
        self.assertEqual(r["u"],{"state":"unknown","error":"VERIFY_MANUALLY"})
        self.assertNotIn("haig-proof",json.dumps(r))

    def test_real_failed_hostkey_and_ttl_expiry(self):
        # Bad SSH host key: candidate must never commit even with a valid helper cert.
        (self.d/"known_hosts").write_text("fixture intentionally mismatched\n")
        self.assertEqual(self.gw("sync"),{"error":"SSH_PROOF_FAILED"})
        self.assertEqual(self.policy.state()["current"],"127.0.0.2")
        d=self.d/".haig-ddns"
        # Shorten a fixture-only deadline. Actual OpenSSH must enforce expiry even if helper is offline.
        state=self.policy.state();state["pending"]["expires"]=int(time.time())-10;self.policy.store(state)
        (self.d/"known_hosts").write_text(f"[127.0.0.1]:{self.sshport} "+(self.d/"server.key.pub").read_text())
        self.assertNotEqual(self.ssh("127.0.0.1","lab").returncode,0)
        self.assertEqual(self.ssh("127.0.0.2","lab").returncode,0)
    def test_auth_forwarding_proxy_and_missing_dns(self):
        before=(self.d/".haig-ddns"/dd.KEYFILE).read_bytes()
        self.assertEqual(self.https("other"),(403,{"error":"CLIENT_DENIED"}))
        self.assertEqual(self.https("client","stage",protocol=1),(403,{"error":"BAD_REQUEST"}))
        self.assertEqual(self.https("client",headers={"X-Forwarded-For":"127.0.0.9"}),(403,{"error":"BAD_REQUEST"}))
        with self.assertRaises((OSError,ssl.SSLError,http.client.HTTPException)):self.https(None)
        self.source[0]="127.0.0.3"
        self.assertEqual(self.gw("check")["state"],"mismatch")
        self.assertEqual(self.gw("sync"),{"error":"DNS_MISMATCH"})
        self.source.clear();self.assertEqual(self.gw("sync"),{"error":"DNS_UNAVAILABLE"})
        self.assertEqual(before,(self.d/".haig-ddns"/dd.KEYFILE).read_bytes())


if __name__=="__main__":unittest.main()
