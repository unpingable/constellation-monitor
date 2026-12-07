#!/usr/bin/env python3
"""Source fixture for the NQ launcher sandbox; never invokes systemd-run."""
import pathlib
import shlex
import subprocess
import unittest

WRAPPER = pathlib.Path(__file__).with_name('nq-ops-as-nq')


def controls(argv):
    result = {}
    for argument in argv:
        if argument.startswith('--property='):
            key, value = argument[len('--property='):].split('=', 1)
            if key in result:
                raise ValueError('duplicate control: ' + key)
            result[key] = value
    return result


class NqOpsWrapperTests(unittest.TestCase):
    def test_shell_syntax_and_exact_nq_actor_command_forwarding(self):
        subprocess.run(['/bin/sh', '-n', str(WRAPPER)], check=True)
        source = WRAPPER.read_text()
        self.assertIn('-- /usr/bin/nq "$@"', source)
        launcher = source[source.index('\nexec ') + 1:]
        argv = shlex.split(launcher.replace('\\\n', ''), comments=True)
        self.assertEqual(argv[:2], ['exec', '/usr/bin/systemd-run'])
        self.assertEqual(argv[-3:], ['--', '/usr/bin/nq', '$@'])
        self.assertTrue({'--quiet', '--wait', '--pipe', '--collect'} <= set(argv))
        properties = controls(argv)
        self.assertEqual(properties['User'], 'nq')
        self.assertEqual(properties['Group'], 'nq')
        self.assertEqual(properties['ReadWritePaths'], '/var/lib/nq-ops /run/nq-ops')
        self.assertEqual(properties['CapabilityBoundingSet'], 'CAP_SETUID CAP_SETGID CAP_CHOWN CAP_KILL')
        self.assertEqual(properties['AmbientCapabilities'], properties['CapabilityBoundingSet'])


if __name__ == '__main__':
    unittest.main()
