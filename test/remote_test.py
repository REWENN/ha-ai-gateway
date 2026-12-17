import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

if 'ops' not in globals():
    spec = importlib.util.spec_from_file_location('ops', Path(__file__).resolve().parents[1]/'remote'/'operations.py')
    ops = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ops)


class OperationTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.note = Path(d.name)/'note.txt'
        self.note.write_text('old')
        self.policy = {'files': {'note': str(self.note)}, 'commands': {'verify': ['/usr/bin/test','-s',str(self.note)]}}

    def preview(self, kind, name='note', **extra):
        req = dict(kind=kind, name=name, phase='preview', **extra)
        result = ops.process(self.policy, req)
        return dict(req, digest=result['digest'], phase='execute')

    def test_roundtrip(self):
        commit = self.preview('replace', text='new')
        self.assertEqual(self.note.read_text(), 'old')
        ops.process(self.policy, commit)
        self.assertEqual(self.note.read_text(), 'new')
        ops.process(self.policy, self.preview('rollback'))
        self.assertEqual(self.note.read_text(), 'old')

    def test_command(self):
        self.assertTrue(ops.process(self.policy, self.preview('command','verify'))['applied'])
        with self.assertRaises(ops.Refused):
            self.preview('command','other')

    def test_compare_and_swap(self):
        req = self.preview('replace', text='new')
        self.note.write_text('external change')
        with self.assertRaises(ops.Refused):
            ops.process(self.policy, req)
        self.assertEqual(self.note.read_text(), 'external change')

    def test_symlink(self):
        self.note.unlink()
        self.note.symlink_to(self.note.parent/'other')
        with self.assertRaises(ops.Refused):
            self.preview('replace', text='new')


if __name__ == '__main__':
    unittest.main()
