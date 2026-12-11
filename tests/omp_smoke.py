"""Drive two real /checkpoint commands without a provider, original profile or network.

python3 tests/omp_smoke.py [new-private-directory-for-test-packages]
"""
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time
import uuid


def sandbox():
    code = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as scratch:
        if len(sys.argv)>2: raise SystemExit(__doc__)
        output = Path(sys.argv[1]).absolute() if len(sys.argv)==2 else Path(scratch)/'proof'
        output.mkdir(mode=0o700)
        subprocess.run(['bwrap','--unshare-all','--die-with-parent','--ro-bind','/usr','/usr',
            '--symlink','usr/bin','/bin','--symlink','usr/lib','/lib','--symlink','usr/lib64','/lib64',
            '--dev','/dev','--proc','/proc','--tmpfs','/tmp','--dir','/tmp/home',
            '--ro-bind',str(code),'/code','--ro-bind',shutil.which('omp'),'/omp',
            '--bind',str(output),'/return','--chdir','/tmp','--clearenv','--setenv','PATH','/usr/bin:/bin',
            '--setenv','HOME','/tmp/home','--setenv','PI_CODING_AGENT_DIR','/tmp/agent',
            '--setenv','CHKPT_STORE','/tmp/state','--setenv','PYTHONDONTWRITEBYTECODE','1',
            '/usr/bin/python3','/code/tests/omp_smoke.py','--inside'],check=True,timeout=90)


def run():
    sid=str(uuid.uuid4()); cwd=Path('/tmp/explicit-project'); cwd.mkdir(); os.chdir(cwd)
    def cmd(*args): return subprocess.check_output(list(map(str,args)),text=True)
    cmd('git','init','--template=','-q'); src=Path('/code/README.md').read_bytes()
    (cwd/'guide.md').write_bytes(src); (cwd/'guide.md').chmod(0o644); cmd('git','add','--','guide.md')
    cli='/code/chkpt'; cmd(cli,'enroll',sid,'--root',cwd)
    with tempfile.TemporaryFile() as errs, subprocess.Popen(['/omp','--mode','rpc','--model','openai/gpt-5.2',
            '--offline','--no-extensions','-e','/code/extension.js','--no-context-files','--no-rules',
            '--no-skills','--no-lsp','--session-id',sid],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=errs) as p:
        buf=bytearray()
        def send(frame): p.stdin.write(json.dumps(frame).encode()+b'\n'); p.stdin.flush()
        def frame(deadline):
            while b'\n' not in buf:
                rem=deadline-time.monotonic()
                if rem<=0 or not select.select([p.stdout],[],[],rem)[0]: raise RuntimeError('RPC timeout')
                block=os.read(p.stdout.fileno(),65536)
                if not block: raise RuntimeError('RPC closed without a receipt')
                buf.extend(block)
            line,_,rest=buf.partition(b'\n'); buf[:]=rest
            return json.loads(line)
        try:
            send({'id':'commands','type':'get_available_commands'}); deadline=time.monotonic()+14
            while True:
                r=frame(deadline)
                if r.get('id')=='commands' and r.get('type')=='response':
                    assert any(c['name']=='checkpoint' and c['source']=='extension' for c in r['data']['commands']), 'extension command not active; no prompt sent'
                    break
            pinned=[]
            for n in (1,2):
                if n==2:
                    (cwd/'guide.md').unlink()
                    subprocess.run(['/bin/sh','-c','cat /code/extension.js > generator-output.js && chmod 755 generator-output.js'],check=True)
                prior=set(Path('/tmp/state/checkpoints').glob('*/*/checkpoint.tar'))
                send({'id':str(n),'type':'prompt','message':f'/checkpoint independent-save-{n}'})
                deadline=time.monotonic()+23; notice=None; local=False
                while not (notice and local):
                    r=frame(deadline)
                    if r.get('type')=='agent_start': raise AssertionError('unexpected model turn')
                    if r.get('method')=='notify':
                        if r.get('notifyType')=='error': raise RuntimeError(r.get('message','checkpoint failed'))
                        if 'SHA-256:' in r.get('message',''): notice=r['message']
                    if r.get('id')==str(n):
                        if r.get('success') is False: raise RuntimeError(str(r.get('error','RPC command failed')))
                        if r.get('agentInvoked') is False or (r.get('data') or {}).get('agentInvoked') is False: local=True
                saved,=set(Path('/tmp/state/checkpoints').glob('*/*/checkpoint.tar'))-prior
                sha=hashlib.file_digest(saved.open('rb'),'sha256').hexdigest(); assert str(saved) in notice and sha in notice
                out=Path('/return')/str(n); out.mkdir(mode=0o700); shutil.copyfile(saved,out/'checkpoint.tar'); (out/'receipt').write_text(sha+'\n')
                restored=Path('/tmp')/f'restored-{n}'; cmd(cli,'restore',saved,sha,restored)
                row=json.loads((restored/'session.jsonl').read_bytes().splitlines()[-1]); assert row['id']==saved.parent.name and row['customType']=='chkpt.files.v1'; assert row['data']['label']==f'independent-save-{n}'
                project=restored/'project'
                if n==1: assert (project/'guide.md').read_bytes()==src and not (project/'generator-output.js').exists()
                else: assert not (project/'guide.md').exists() and (project/'generator-output.js').read_bytes()==Path('/code/extension.js').read_bytes() and (project/'generator-output.js').stat().st_mode & 0o100
                cmd('/omp','render',restored/'session.jsonl','--quiet'); pinned.append(row['id']); print(f'save {n}: event {row["id"]}; accepted independent SHA {sha}; native render passed',flush=True)
            assert pinned[0]!=pinned[1]
            p.stdin.close();assert p.wait(timeout=6)==0
        finally:
            if p.poll() is None:p.kill()


if __name__=='__main__':
    if sys.argv[1:]==['--inside']: run()
    else:sandbox()
