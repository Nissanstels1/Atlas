from contextlib import nullcontext
from test_35 import atlas, state, patch, unittest

class UpdateActions(unittest.TestCase):
    def test_queue_without_video_trial(self):
        for op in ('check_update', 'install_update'):
            with self.subTest(operation=op), patch.object(atlas, 'locked', return_value=nullcontext()), patch.object(atlas, 'active_job', return_value={}), patch.object(atlas, 'state', return_value=state()), patch.object(atlas.subprocess, 'Popen') as launch, patch.object(atlas, 'process_identity', return_value='test'), patch.object(atlas, 'atomic') as save:
                launch.return_value.pid = 42
                reply = atlas.dispatch('action', dict(operation=op, id=''))
                self.assertTrue(reply['ok'])
                self.assertRegex(reply['job'], r'^[0-9a-f]{16}$')
                self.assertEqual(launch.call_args.args[0][-2:], ['worker', reply['job']])
                self.assertEqual(save.call_args.args[1]['operation'], op)
