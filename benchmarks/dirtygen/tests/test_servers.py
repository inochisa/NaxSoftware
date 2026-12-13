import argparse
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock

from tools.campaigns import servers
from tools.shared.input_files import read
from tools.campaigns.execute import execute


class ServerTest(unittest.TestCase):
    def test_connect_error_names_environment_socket_and_log(self):
        config = {'id': 'h1', 'socket': '/tmp/not-running.sock', 'state': '/tmp/h1'}
        channel = MagicMock()
        channel.connect.side_effect = FileNotFoundError(2, 'No such file or directory')
        with patch.object(servers.socket, 'socket', return_value=channel):
            with self.assertRaises(RuntimeError) as raised:
                servers.connect(config)
        for text in ('SERVER_UNREACHABLE', 'h1', '/tmp/not-running.sock', '/tmp/h1/server.log'):
            self.assertIn(text, str(raised.exception))
        channel.close.assert_called_once()

    def test_run_connection_failure_includes_recovery_commands(self):
        plan = {'runtime': {}, 'servers': [{'id': 'h1'}]}
        argv = ['servers', 'run', '--plan', '/tmp/example plan.yaml', '--environment', 'h1',
                '--', '--name', 'task']
        with patch.object(servers.sys, 'argv', argv), patch.object(servers, 'read', return_value=plan), \
             patch.object(servers, 'run', side_effect=RuntimeError('[SERVER_UNREACHABLE] missing socket')):
            with self.assertRaises(RuntimeError) as raised:
                servers.main()
        for text in ("start --plan '/tmp/example plan.yaml'", 'status --plan', '--rerun', 'READY'):
            self.assertIn(text, str(raised.exception))

    def test_arguments_roundtrip_without_shell_splitting(self):
        for value in ('a b', '$(whoami)', '\t\n', '中文'):
            self.assertEqual(servers.decoded(servers.encoded(value)).decode(), value)

    def test_eof_is_not_success(self):
        with self.assertRaisesRegex(RuntimeError, 'UNKNOWN'):
            servers.response(io.BytesIO())

    def test_error_frame_is_not_console_or_pass(self):
        with self.assertRaisesRegex(RuntimeError, 'bad environment'):
            servers.response(io.BytesIO(('ERROR\t' + servers.encoded('bad environment') + '\n').encode()))

    def test_pid_start_time_prevents_reuse(self):
        self.assertFalse(servers.alive({'pid': os.getpid(), 'start_ticks': '-1'}))

    def test_existing_socket_is_never_unlinked(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'socket'
            path.touch()
            with self.assertRaisesRegex(RuntimeError, 'Socket already exists'):
                servers.start({'socket': str(path), 'state': directory}, {})
            self.assertTrue(path.exists())

    def test_start_invokes_mill_with_isolated_output_without_classpath_file(self):
        with tempfile.TemporaryDirectory() as directory:
            config = {'id': 'h1', 'state': directory, 'socket': directory + '/s.sock',
                      'argv': ['--cpu-count', '1'], 'env': {'MILL_OUTPUT_DIR': directory + '/mill-out'}}
            common = {'launcher': ['bash', '/usr/bin/mill', '--no-server', 'Test[2.13.12].runMain',
                                   'vexiiriscv.tester.TestBenchServer'],
                      'cwd': directory, 'startup_timeout_seconds': 5}
            process = MagicMock(pid=os.getpid())
            process.poll.return_value = None
            with patch.object(servers.subprocess, 'Popen', return_value=process) as launch, \
                 patch.object(servers, 'control', return_value=['STATUS', 'one', 'READY', '0']):
                servers.start(config, common)
            actual = launch.call_args.args[0]
            self.assertEqual(actual[:len(common['launcher'])], common['launcher'])
            self.assertNotIn('-cp', actual)
            self.assertEqual(launch.call_args.kwargs['env']['MILL_OUTPUT_DIR'], directory + '/mill-out')
            record = json.loads((Path(directory) / 'server.json').read_text())
            self.assertEqual(record['argv'], actual)

    def test_stop_does_not_kill_on_timeout(self):
        with tempfile.TemporaryDirectory() as directory:
            config = {'id': 'test', 'state': directory}
            (Path(directory) / 'server.json').write_text(json.dumps({'instance': 'one', 'config': config}))
            with patch.object(servers, 'alive', return_value=True), \
                 patch.object(servers, 'control', return_value=['STATUS', 'one', 'READY', '1']), \
                 patch.object(servers.os, 'killpg') as kill:
                with self.assertRaises(TimeoutError):
                    servers.stop(config, 0)
                kill.assert_not_called()

    def test_unlimited_stop_drains(self):
        with tempfile.TemporaryDirectory() as directory:
            config = {'id': 'test', 'state': directory}
            (Path(directory) / 'server.json').write_text(json.dumps({'instance': 'one', 'config': config}))
            with patch.object(servers, 'alive', side_effect=[True, True, False]), \
                 patch.object(servers, 'control', return_value=['STATUS', 'one', 'READY', '1']), \
                 patch.object(servers.time, 'sleep'), patch.object(servers.time, 'monotonic') as clock:
                servers.stop(config, None)
                clock.assert_not_called()

    def test_cli_wall_limits(self):
        self.assertIsNone(servers.wall_timeout('none'))
        self.assertEqual(servers.wall_timeout('0.5'), 0.5)
        for value in ('nan', 'inf', '-1', '0'):
            with self.assertRaises(argparse.ArgumentTypeError):
                servers.wall_timeout(value)

    def test_stop_refuses_other_instance(self):
        with tempfile.TemporaryDirectory() as directory:
            config = {'id': 'test', 'state': directory}
            (Path(directory) / 'server.json').write_text(json.dumps({'instance': 'one', 'config': config}))
            with patch.object(servers, 'alive', return_value=True), \
                 patch.object(servers, 'control', return_value=['STATUS', 'two', 'READY', '0']):
                with self.assertRaisesRegex(RuntimeError, 'ownership'):
                    servers.stop(config, 1)

    def test_run_requires_terminal_and_preserves_log_bytes(self):
        for flag, filename in (('--with-rvls-log', 'tracer.log'), ('--mc-access-audit-trace', 'audit-trace.log')):
            with self.subTest(trace=filename):
                self.check_terminal_trace(flag, filename)

    def check_terminal_trace(self, flag, filename):
        argv = ['--name', 'task', flag]
        for terminal, expected, has_trace in ((b'DONE\tPASS\t\n', 0, True), (b'DONE\tFAIL\t\n', 1, True),
                                              (b'DONE\tFAIL\t\n', 1, False), (b'DONE\tPASS\t\n', 0, False),
                                              (b'', None, False)):
            with self.subTest(terminal=terminal, has_trace=has_trace), tempfile.TemporaryDirectory() as directory:
                config = {'id': 'test', 'state': directory,
                          'env': {'SPINALSIM_WORKSPACE': directory + '/sim'}}
                trace = Path(directory) / 'sim/TestBenchDut/task' / filename
                trace.parent.mkdir(parents=True)
                if has_trace:
                    trace.write_text('physical lifecycle evidence\n')
                destination = Path(directory) / 'runs/task' / filename
                (Path(directory) / 'server.json').write_text(json.dumps({'config': config, 'runtime': {}, 'instance': 'one'}))
                payload = b'ACCEPTED\tone\tdGFzaw==\nLOG\taGVsbG8K\n' + terminal
                channel = MagicMock()
                channel.__enter__.return_value = channel
                channel.makefile.return_value = io.BytesIO(payload)
                stdout = MagicMock()
                stdout.buffer = io.BytesIO()
                with patch.object(servers, 'alive', return_value=True), \
                     patch.object(servers, 'control', return_value=['STATUS', 'one', 'READY', '0']), \
                     patch.object(servers, 'connect', return_value=channel), \
                     patch.object(servers.sys, 'stdout', stdout):
                    if expected is None:
                        with self.assertRaisesRegex(RuntimeError, 'UNKNOWN'):
                            servers.run(config, {}, ['--name', 'task'], 10)
                    elif expected == 0 and not has_trace:
                        with self.assertRaises(FileNotFoundError):
                            servers.run(config, {}, argv, None, destination)
                    else:
                        self.assertEqual(servers.run(config, {}, argv, None, destination), expected)
                        self.assertEqual(destination.exists(), has_trace)
                        if has_trace:
                            self.assertEqual(destination.read_text(), 'physical lifecycle evidence\n')
                        self.assertFalse(trace.exists())
                        self.assertIn(b"\tnone\t", channel.sendall.call_args.args[0])
                    self.assertEqual(stdout.buffer.getvalue(), b'hello\n')

    def test_existing_trace_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / 'tracer.log'
            trace.write_text('previous evidence')
            with patch.object(servers, 'control') as control:
                with self.assertRaises(FileExistsError):
                    servers.run({}, {}, ['--name', 'task'], 10, trace)
                control.assert_not_called()
            self.assertEqual(trace.read_text(), 'previous evidence')

    def test_plans_share_models_by_environment_and_persist_traces(self):
        base = Path(__file__).resolve().parents[1] / 'experiments/plans'
        environments, names = {}, set()
        count = full_traces = audit_traces = 0
        runtimes = {}
        for path in base.glob('*/execution.yaml'):
            plan = read(path)['execution']
            servers_path = path.with_name('servers.yaml')
            config = read(servers_path)
            if path.parent.name not in ('mc-repeat-gate', 'mc-repeat-architecture'):
                self.assertIn(str(servers_path), plan['configuration_files'])
            local = {item['id']: item for item in config['servers']}
            for key, item in local.items():
                self.assertEqual(environments.setdefault(key, item), item)
                self.assertEqual(runtimes.setdefault(key, config["runtime"]), config["runtime"])
            for task in plan['tasks']:
                count += 1
                a = task['argv']
                self.assertEqual(a[:4], ['python3', '-m', 'tools.campaigns.servers', 'run'])
                self.assertIn(a[a.index('--environment') + 1], local)
                self.assertEqual(a[a.index('--plan') + 1], str(servers_path))
                name = a[a.index('--name') + 1]
                self.assertNotIn(name, names)
                names.add(name)
                self.assertNotIn('--with-wave', a)
                self.assertEqual(task['env'], {})
                compact = '--mc-access-audit-trace' in a
                full = '--with-rvls-log' in a
                if compact or full:
                    self.assertFalse(compact and full)
                    full_traces += full
                    audit_traces += compact
                    filename = 'audit-trace.log' if compact else 'tracer.log'
                    self.assertEqual(a[a.index('--trace-output') + 1], task['output'] + '/' + filename)
                else:
                    self.assertNotIn('--trace-output', a)
            lifecycle = path.with_name('lifecycles.yaml')
            if lifecycle.exists():
                outputs = {task['output'] + '/tracer.log' for task in plan['tasks']}
                for row in read(lifecycle)['traces']:
                    self.assertIn(row['trace'], outputs)
        self.assertEqual((count, full_traces, audit_traces, len(environments)), (1082, 164, 80, 11))
        for field in ('MILL_OUTPUT_DIR', 'SPINALSIM_WORKSPACE'):
            self.assertEqual(len({c['env'][field] for c in environments.values()}), len(environments))

    def test_perf_mc_environment_mapping(self):
        base = Path(__file__).resolve().parents[1] / 'experiments/plans/perf-mc-architecture'
        configs = {s['id']: s for s in read(base / 'servers.yaml')['servers']}
        runtime = read(base / 'servers.yaml')['runtime']
        self.assertEqual(runtime['launcher'][0], 'bash')
        self.assertIn('Test[2.13.12].runMain', runtime['launcher'])
        self.assertNotIn('classpath_file', runtime)
        self.assertNotIn('java', runtime)
        self.assertEqual(len({c['env']['MILL_OUTPUT_DIR'] for c in configs.values()}), len(configs))
        self.assertEqual(len({c['env']['SPINALSIM_WORKSPACE'] for c in configs.values()}), len(configs))
        plan = read(base / 'execution.yaml')['execution']
        self.assertEqual(len(plan['tasks']), 144)
        counts = dict.fromkeys(configs, 0)
        for task in plan['tasks']:
            argv = task['argv']
            environment = argv[argv.index('--environment') + 1]
            counts[environment] += 1
            self.assertNotIn('SPINALSIM_WORKSPACE', task['env'])
            self.assertNotIn('--with-wave', argv)
            self.assertNotIn('--with-rvls-log', argv)
            self.assertGreater(task['timeout_seconds'], int(argv[argv.index('--timeout') + 1]))
        self.assertEqual(set(counts.values()), {48})
        for config in configs.values():
            self.assertNotIn(config['state'], plan['restart_paths'])

    def test_resume_rejects_changed_server_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'server.yaml').write_text('threads: 2\n')
            control = root / 'control.json'
            control.write_text('{"jobs": 0}')
            plan = {'stage': 'run', 'configuration_files': ['server.yaml'], 'tasks': [
                {'id': 'one', 'argv': ['true'], 'cwd': '.', 'env': {},
                 'timeout_seconds': 10, 'output': 'one'}]}
            state = execute(plan, root, root / 'state', control=control)
            self.assertEqual(state['status'], 'paused')
            (root / 'server.yaml').write_text('threads: 4\n')
            with self.assertRaisesRegex(ValueError, 'RESUME_REJECTED'):
                execute(plan, root, root / 'state', control=control, resume=True)


if __name__ == '__main__':
    unittest.main()
