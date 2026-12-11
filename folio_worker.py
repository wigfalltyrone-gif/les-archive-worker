#!/usr/bin/env python3
# Polls the Folio file queue: scans each upload, converts clean files to .les,
# proves the round trip, and records the result. Reuses the codec and Gateway
# code from worker.py. Does not edit worker.py.
import fcntl, os, shutil, subprocess, sys, tempfile, time
from datetime import datetime, timezone
from pathlib import Path
import worker as w

FOLIO_URL = 'https://ygorfbmfoaizishyzojj.supabase.co/functions/v1/essynce-folio-les-gateway'
SIZE_LIMIT = 8 * 1048576


class FolioGateway(w.Gateway):
    def __init__(self):
        self.url = FOLIO_URL
        self.token = (Path(os.environ['CREDENTIALS_DIRECTORY']) / 'worker-token').read_text().strip()
        if len(self.token) != 64 or any(c not in '0123456789abcdef' for c in self.token):
            raise w.Failure('WORKER_TOKEN_INVALID')


def scan(b, src):
    """Fail closed: anything other than a clean ClamAV result holds the file."""
    out = {'verdict': 'assessment_error', 'source_sha256': src['content_sha256'], 'source_bytes': src['byte_size'],
           'scanner_engine': None, 'detection_version': None, 'error_code': None,
           'assessed_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
    exe = shutil.which('clamdscan') or shutil.which('clamscan')
    if not exe:
        out['verdict'] = 'unscannable'
        out['error_code'] = 'SCANNER_NOT_INSTALLED'
        return out
    out['scanner_engine'] = os.path.basename(exe)
    try:
        ver = subprocess.run([shutil.which('clamscan') or exe, '--version'], capture_output=True, text=True, timeout=30)
        out['detection_version'] = (ver.stdout.strip().splitlines() or [''])[0][:100] or None
    except Exception:
        pass
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / 'upload.bin'
        p.write_bytes(b)
        os.chmod(d, 0o755)
        os.chmod(p, 0o644)
        cmd = [exe, '--no-summary'] + (['--fdpass'] if exe.endswith('clamdscan') else []) + [str(p)]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
        except subprocess.TimeoutExpired:
            out['error_code'] = 'SCAN_TIMEOUT'
            return out
    if r.returncode == 0:
        out['verdict'] = 'no_threat_detected'
    elif r.returncode == 1:
        out['verdict'] = 'threat_detected'
    else:
        out['error_code'] = 'SCAN_ERROR_' + str(r.returncode)[:6]
    return out


def process(gw, job):
    proof = {'id': job['id'], 'lease': job['lease']}
    ctx = gw.call('context', proof)
    src = ctx['source']
    b = gw.call('source', proof, raw=True)
    if len(b) != src['byte_size'] or w.sha(b) != src['content_sha256']:
        raise w.Failure('SOURCE_INTEGRITY_FAILED')
    security = scan(b, src)
    finish = dict(proof)
    finish['security'] = security
    finish['artifact'] = None
    stage = 'start'
    if security['verdict'] != 'no_threat_detected':
        w.log('folio_scan_hold', job=job['id'], verdict=security['verdict'])
    elif len(b) > SIZE_LIMIT:
        finish['fallback_reason'] = 'ENGINE_LIMIT_ORIGINAL_RETAINED'
    else:
        try:
            name = os.path.basename(src.get('file_name') or 'file.bin')[:200] or 'file.bin'
            stage = 'encode'
            t0 = time.perf_counter()
            a = w.codec('encode', b, name, src.get('media_type') or 'application/octet-stream')
            encoding_ms = (time.perf_counter() - t0) * 1000
            stage = 'decode'
            t1 = time.perf_counter()
            restored = w.codec('decode', a)
            stage = 'verify_restoration'
            if restored != b or w.sha(restored) != src['content_sha256']:
                raise w.Failure('RESTORATION_MISMATCH')
            verification_ms = (time.perf_counter() - t1) * 1000
            stage = 'artifact_upload_readback'
            receipt = gw.call('artifact', a, headers={'x-les-job': job['id'], 'x-les-lease': job['lease']})
            if receipt['artifact_sha256'] != w.sha(a) or receipt['artifact_bytes'] != len(a):
                raise w.Failure('ARTIFACT_READBACK_MISMATCH')
            finish['artifact'] = {'artifact_sha256': receipt['artifact_sha256'], 'artifact_bytes': receipt['artifact_bytes'],
                                  'encoding_ms': round(encoding_ms, 3), 'verification_ms': round(verification_ms, 3)}
        except Exception as error:
            finish['artifact'] = None
            finish['fallback_reason'] = 'LES_PROCESSING_FAILED'
            code = str(error) if isinstance(error, w.Failure) else type(error).__name__
            w.log('folio_codec_fallback', job=job['id'], stage=stage, code=code)
    gw.call('finish', finish)
    w.log('folio_job_finished', job=job['id'], verdict=security['verdict'], les=finish['artifact'] is not None)
    return finish.get('fallback_reason') == 'LES_PROCESSING_FAILED'


def main():
    if os.geteuid() == 0:
        raise w.Failure('NONROOT_WORKER_REQUIRED')
    lock = open('/var/lib/les/folio-worker.lock', 'a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    gw = FolioGateway()
    w.log('folio_worker_started')
    failures = 0
    while True:
        job = None
        try:
            job = gw.call('claim', {}).get('job')
            if job:
                failed = process(gw, job)
                failures = failures + 1 if failed else 0
                if failures >= 3:
                    w.log('folio_circuit_open_manual_restart_required')
                    while True:
                        time.sleep(3600)
            else:
                time.sleep(10)
        except Exception as e:
            code = str(e) if isinstance(e, w.Failure) else 'WORKER_ERROR'
            w.log('folio_job_failed', job=job.get('id') if job else None, code=code)
            if job:
                try:
                    gw.call('fail', {'id': job['id'], 'lease': job['lease'], 'code': code})
                except Exception:
                    pass
            failures += 1
            if failures >= 3:
                w.log('folio_circuit_open_manual_restart_required')
                while True:
                    time.sleep(3600)
            time.sleep(15)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        w.log('folio_startup_failed')
        sys.exit(1)
