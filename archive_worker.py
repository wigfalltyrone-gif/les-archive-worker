#!/usr/bin/env python3
# Polls the team-archive queue and converts private archive PDFs to .les.
# Reuses the proven codec and Gateway code from worker.py. Does not edit worker.py.
import fcntl, os, sys, time
from pathlib import Path
import worker as w

ARCHIVE_URL = 'https://ygorfbmfoaizishyzojj.supabase.co/functions/v1/essynce-team-archive-worker-v1'
ENGINE_BUILD = '0.1.0'
FORMAT_VERSION = 'Native-1.0'
SIZE_LIMIT = 8 * 1048576


class ArchiveGateway(w.Gateway):
    def __init__(self):
        self.url = ARCHIVE_URL
        self.token = (Path(os.environ['CREDENTIALS_DIRECTORY']) / 'worker-token').read_text().strip()
        if len(self.token) != 64 or any(c not in '0123456789abcdef' for c in self.token):
            raise w.Failure('WORKER_TOKEN_INVALID')


def process_archive(gw, job):
    proof = {'id': job['id'], 'lease': job['lease']}
    ctx = gw.call('context', proof)
    src = ctx['source']
    b = gw.call('source', proof, raw=True)
    if len(b) != src['byte_size'] or w.sha(b) != src['content_sha256']:
        raise w.Failure('SOURCE_INTEGRITY_FAILED')
    finish = dict(proof)
    finish['artifact'] = None
    stage = 'start'
    if len(b) > SIZE_LIMIT:
        finish['fallback_reason'] = 'ENGINE_LIMIT_ORIGINAL_RETAINED'
    else:
        try:
            stage = 'encode'
            a = w.codec('encode', b, 'former-member-archive.pdf', src.get('media_type') or 'application/pdf')
            stage = 'decode'
            restored = w.codec('decode', a)
            stage = 'verify_restoration'
            if restored != b or w.sha(restored) != src['content_sha256']:
                raise w.Failure('RESTORATION_MISMATCH')
            stage = 'artifact_upload_readback'
            receipt = gw.call('artifact', a, headers={'x-les-job': job['id'], 'x-les-lease': job['lease']})
            if receipt['artifact_sha256'] != w.sha(a) or receipt['artifact_bytes'] != len(a):
                raise w.Failure('ARTIFACT_READBACK_MISMATCH')
            finish['artifact'] = {'sha256': receipt['artifact_sha256'], 'bytes': receipt['artifact_bytes'],
                                  'engine_build': ENGINE_BUILD, 'format_version': FORMAT_VERSION}
        except Exception as error:
            finish['artifact'] = None
            finish['fallback_reason'] = 'LES_PROCESSING_FAILED'
            code = str(error) if isinstance(error, w.Failure) else type(error).__name__
            w.log('archive_codec_fallback', job=job['id'], stage=stage, code=code)
    gw.call('finish', finish)
    w.log('archive_job_finished', job=job['id'], les=finish['artifact'] is not None)
    return finish.get('fallback_reason') == 'LES_PROCESSING_FAILED'


def main():
    if os.geteuid() == 0:
        raise w.Failure('NONROOT_WORKER_REQUIRED')
    lock = open('/var/lib/les/archive-worker.lock', 'a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    gw = ArchiveGateway()
    w.log('archive_worker_started')
    failures = 0
    while True:
        job = None
        try:
            job = gw.call('claim', {}).get('job')
            if job:
                failed = process_archive(gw, job)
                failures = failures + 1 if failed else 0
                if failures >= 3:
                    w.log('archive_circuit_open_manual_restart_required')
                    while True:
                        time.sleep(3600)
            else:
                time.sleep(10)
        except Exception as e:
            code = str(e) if isinstance(e, w.Failure) else 'WORKER_ERROR'
            w.log('archive_job_failed', job=job.get('id') if job else None, code=code)
            if job:
                try:
                    gw.call('fail', {'id': job['id'], 'lease': job['lease'], 'code': code})
                except Exception:
                    pass
            failures += 1
            if failures >= 3:
                w.log('archive_circuit_open_manual_restart_required')
                while True:
                    time.sleep(3600)
            time.sleep(15)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        w.log('archive_startup_failed')
        sys.exit(1)
