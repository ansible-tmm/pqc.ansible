# GNU General Public License v3.0+

"""Exercise the localhost play, including artifact publication before failure."""

import json
import os
from pathlib import Path
import subprocess


def test_assurance_gates(tmp_path):
    root = Path(__file__).resolve().parents[2]
    collection = tmp_path / 'ansible_collections/pqc/ansible'
    collection.parent.mkdir(parents=True)
    collection.symlink_to(root, target_is_directory=True)
    baseline, current = tmp_path / 'before', tmp_path / 'after'
    for directory in (baseline, current):
        directory.mkdir()
        (directory / 'profile-report.json').write_text('{"hosts": [], "verdicts": []}')
        (directory / 'db.cbom.json').write_text(json.dumps({
            'bomFormat': 'CycloneDX',
            'components': [] if directory == current else [{
                'name': 'ML-KEM-768',
                'cryptoProperties': {
                    'assetType': 'algorithm', 'algorithmProperties': {'primitive': 'kem'},
                },
            }],
        }))

    def run(gate=None):
        variables = {'pqc_baseline_dir': str(baseline), 'pqc_current_dir': str(current)}
        if gate:
            variables['pqc_drift_gate'] = gate
        return subprocess.run(
            ['ansible-playbook', '-i', 'localhost,', 'playbooks/compare_posture.yml',
             '-e', json.dumps(variables)],
            cwd=root,
            env=dict(os.environ, ANSIBLE_COLLECTIONS_PATH=str(tmp_path),
                     ANSIBLE_SHOW_CUSTOM_STATS='true', ANSIBLE_NOCOLOR='true'),
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )

    for mode in (None, 'report', 'regressions'):
        result = run(mode)
        assert result.returncode == (2 if mode == 'regressions' else 0), result.stdout
        stats = result.stdout.split('CUSTOM STATS')[-1]
        assert 'CUSTOM STATS' in result.stdout and 'pqc_assurance' in stats, result.stdout
        assert 'pqc_loss' in stats and 'ML-KEM-768' not in stats
        report = json.loads((current / 'drift.json').read_text())
        assert report['regressions'][0]['baseline'] == ['ML-KEM-768']
        assert not (baseline / 'drift.json').exists()

    (current / 'db.cbom.json').rename(current / 'other.cbom.json')
    result = run('report')
    assert result.returncode == 2 and 'No matching CBOM' in result.stdout, result.stdout
