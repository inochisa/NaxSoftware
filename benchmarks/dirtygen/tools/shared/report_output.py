"""Explicit replacement of generated reports, never of simulation inputs."""
import json
from pathlib import Path
import tempfile
import uuid


def write_report(path, document, *, overwrite=False):
    path = Path(path)
    text = json.dumps(document, indent=2) + "\n"
    if not overwrite:
        with path.open('x') as stream:
            stream.write(text)
        return
    if path.is_symlink():
        raise ValueError(f"Refusing to replace symlink: {path}")
    with tempfile.TemporaryDirectory(prefix='.report-', dir=path.parent) as temporary:
        staged = Path(temporary) / 'report.json'
        staged.write_text(text)
        staged.replace(path)


def analyze_output(analyze, plan, root, output, *, overwrite=False):
    output = Path(output)
    if output.exists() and not overwrite:
        raise FileExistsError(f"Report exists: {output}; use --overwrite to regenerate")
    if output.is_symlink() or (output.exists() and not output.is_dir()):
        raise ValueError(f"Not a regular report directory: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.analysis-', dir=output.parent) as temporary:
        staged = Path(temporary) / 'report'
        result = analyze(plan, root, staged)
        backup = None
        if output.exists():
            if not overwrite:
                raise FileExistsError(output)
            # Keep the previous complete report; do not mix stale optional CSVs into the new one.
            backup = output.with_name(output.name + '.previous-' + uuid.uuid4().hex)
            output.rename(backup)
        try:
            staged.rename(output)
        except OSError:
            if backup is not None:
                backup.rename(output)
            raise
        if backup is not None:
            print(f"Previous report preserved: {backup}")
        return result
