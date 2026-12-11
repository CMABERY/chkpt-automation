import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid

CLI = Path(__file__).resolve().parents[1] / 'chkpt'


class CheckpointRoundTrip(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path = Path(t.name)
        self.store = self.path / 'state'
        self.project = self.path / 'project'
        self.project.mkdir()
        self.sid = str(uuid.uuid4())
        self.journal = self.path / 'source.jsonl'
        self.append({'type':'session','id':self.sid,'version':3,'cwd':str(self.project),'timestamp':'2026-01-01T00:00:00Z'})
        self.append({'type':'custom','id':'10000000','parentId':None,'customType':'baseline','data':{}})

    def append(self,row):
        with self.journal.open('a') as f: f.write(json.dumps(row)+'\n')

    def invoke(self,*args,ok=True):
        p = subprocess.run([CLI,*map(str,args)],capture_output=True,text=True,cwd=self.project,
                           env={**os.environ,'CHKPT_STORE':str(self.store)})
        if not ok:
            self.assertNotEqual(p.returncode,0)
            return
        self.assertEqual(p.returncode,0,p.stderr)
        return json.loads(p.stdout)

    def save(self,event,parent):
        staged=self.invoke('prepare',self.sid)
        self.append({'type':'custom','id':event,'parentId':parent,'customType':'chkpt.files.v1','data':{**staged,'label':'save'}})
        ret=self.invoke('seal',self.sid,staged['capture_id'],self.journal,event)
        self.assertEqual(ret['event_id'],event)
        self.assertEqual(ret['parent_id'],parent)
        archive=Path(ret['archive']); self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(),ret['sha256'])
        return ret

    def test_multiple_distinct_sources_and_history(self):
        self.invoke('enroll',self.sid,'--root',self.project)
        first=self.project/'one.bin'; first.write_bytes(b'old\0');first.chmod(0o644)
        a=self.save('20000000','10000000'); first.unlink()
        new=self.project/'shell-generated';new.write_bytes(b'new\0\xff');new.chmod(0o755)
        b=self.save('30000000','20000000');new.write_bytes(b'after')
        self.append({'type':'custom','id':'40000000','parentId':'30000000','customType':'later-note','data':{}})
        for checkpoint,file,content,absent in [(a,'one.bin',b'old\0','shell-generated'),(b,'shell-generated',b'new\0\xff','one.bin')]:
            dest=self.path/checkpoint['event_id']
            self.invoke('restore',checkpoint['archive'],checkpoint['sha256'],dest)
            self.assertEqual((dest/'project'/file).read_bytes(),content)
            self.assertFalse((dest/'project'/absent).exists())
            lines=(dest/'session.jsonl').read_bytes().splitlines()
            self.assertEqual(json.loads(lines[-1])['id'],checkpoint['event_id'])
            self.assertEqual(hashlib.sha256((dest/'session.jsonl').read_bytes()).hexdigest(),checkpoint['journal_sha256'])
            self.invoke('restore',checkpoint['archive'],checkpoint['sha256'],dest,ok=False)
        self.invoke('restore',a['archive'],'0'*64,self.path/'bad',ok=False)
        self.assertFalse((self.path/'bad').exists())
        self.assertEqual(new.read_bytes(),b'after')

    def test_wrong_binding_and_invalid_registration_fail_closed(self):
        self.invoke('prepare',self.sid,ok=False)
        for forbidden in ('/',Path.home(),'/tmp',Path.home()/'tmp'):
            self.invoke('enroll',self.sid,'--root',forbidden,ok=False)
        self.invoke('enroll',self.sid)
        p=self.invoke('prepare',self.sid)
        self.append({'type':'custom','customType':'chkpt.files.v1','id':'aaaaaaaa','parentId':'10000000',
                     'data':{'capture_id':p['capture_id'],'files_sha256':'0'*64,'label':'wrong'}})
        self.invoke('seal',self.sid,p['capture_id'],self.journal,'aaaaaaaa',ok=False)
        self.assertFalse((self.store/'checkpoints'/self.sid/'aaaaaaaa').exists())

    def test_alias_and_internal_output_cannot_become_inputs(self):
        link = self.path/'alias'; link.symlink_to(self.project, target_is_directory=True)
        self.invoke('enroll', self.sid, '--root', link, ok=False)
        self.invoke('enroll', self.sid)
        config = self.store/'enrolled'/(self.sid+'.json')
        self.invoke('enroll', self.sid, '--artifact', 'internal', config,
                    hashlib.sha256(config.read_bytes()).hexdigest(), ok=False)

    def test_root_identity_change_is_not_silently_recaptured(self):
        self.invoke('enroll',self.sid,'--root',self.project)
        self.project.rename(self.path/'old-project');self.project.mkdir()
        self.invoke('prepare',self.sid,ok=False)


if __name__ == '__main__': unittest.main()
