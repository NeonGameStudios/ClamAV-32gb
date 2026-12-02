"""Small controls for the experimental engine-load database observation."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import largefile_ram_database_observation as db


class DatabaseObservationTests(unittest.TestCase):
    def test_option_binding_rejects_ambiguous_database_selection(self):
        path = Path('/database')
        self.assertTrue(db.validate_options(path, 'a' * 64, 4096, ['--database=/database'], True))
        self.assertFalse(db.validate_options(None, None, None, [], False))
        for args in ([], ['--dat=/database'], ['--database=/other'],
                     ['--database=/database', '--database=/database']):
            with self.subTest(args=args), self.assertRaises(ValueError):
                db.validate_options(path, 'a' * 64, 4096, args, True)
        with self.assertRaises(ValueError):
            db.validate_options(path, 'a' * 64, 4096, ['--database=/database'], False)

    def test_bytes_membership_and_order_are_bound(self):
        if os.geteuid() != 0:
            self.skipTest('root-owned source fixture required')
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(db, '_readonly_mount'):
            path = Path(temp); (path/'one.ndb').write_bytes(b'first')
            a = db.observe(path, byte_limit=32, check=lambda: None)
            self.assertEqual((a['files'], a['bytes']), (1, 5))
            self.assertEqual(a, db.observe(path, byte_limit=32, check=lambda: None))
            (path/'one.ndb').write_bytes(b'other')
            b = db.observe(path, byte_limit=32, check=lambda: None)
            self.assertNotEqual(a['sha256'], b['sha256'])
            (path/'two.ndb').write_bytes(b'next')
            self.assertNotEqual(b['sha256'], db.observe(path, byte_limit=32, check=lambda: None)['sha256'])
            with self.assertRaisesRegex(RuntimeError, 'byte limit'):
                db.observe(path, byte_limit=2, check=lambda: None)

    def test_symlink_and_mutation_during_observation_refused(self):
        if os.geteuid() != 0:
            self.skipTest('root-owned source fixture required')
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(db, '_readonly_mount'):
            path = Path(temp); file = path/'one.ndb'; file.write_bytes(b'first')
            (path/'link.ndb').symlink_to(file)
            with self.assertRaisesRegex(RuntimeError, 'protected regular'):
                db.observe(path, byte_limit=64, check=lambda: None)
            (path/'link.ndb').unlink()
            calls = 0
            def change():
                nonlocal calls
                calls += 1
                if calls == 2:
                    file.write_bytes(b'changed')
            with self.assertRaisesRegex(RuntimeError, 'changed'):
                db.observe(path, byte_limit=64, check=change)

    def test_mount_check_rejects_writable_or_nested_mount(self):
        from io import StringIO
        for rows in ('1 0 0:1 / /database rw - tmpfs tmpfs rw\n',
                     '1 0 0:1 / /database ro - tmpfs tmpfs rw\n2 1 0:2 / /database/child ro - tmpfs tmpfs rw\n'):
            with self.subTest(rows=rows), mock.patch('builtins.open', return_value=StringIO(rows)):
                with self.assertRaisesRegex(RuntimeError, 'read-only mount'):
                    db._readonly_mount(Path('/database'))
        with mock.patch('builtins.open', return_value=StringIO('1 0 0:1 / /database ro - tmpfs tmpfs rw\n')):
            db._readonly_mount(Path('/database'))


if __name__ == '__main__':
    unittest.main()
