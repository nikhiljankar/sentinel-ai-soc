#!/usr/bin/env python3
"""Create an isolated real-service fixture. Only remove fixtures created here."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
RUNNER = 'localhost/sentinel-real-test-runner:local'
LABEL = 'sentinel.isolated-test'


def run(args, **kw):
    return subprocess.run(args, check=True, **kw)


def podman(*args, **kw):
    return run(['podman', *map(str, args)], **kw)


def secret(path, value):
    path.write_text(value)
    path.chmod(0o600)


def create():
    os.umask(0o077)
    state = Path(tempfile.mkdtemp(prefix='sentinel-real-test-')).resolve()
    print('Isolated fixture:', state, flush=True)
    (state / 'marker').write_text('sentinel-real-test-v1\n')
    tls = state / 'tls'
    tls.mkdir()
    password = {key: 'Aa1!' + secrets.token_hex(24) for key in ('admin', 'pg', 'owner', 'app', 'writer')}
    for key, value in password.items():
        secret(state / (key + '.secret'), value)
    quiet = {'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL}
    run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(state / 'ca.key'),
         '-out', str(tls / 'ca.pem'), '-days', '2', '-subj', '/CN=sentinel-test-ca'], **quiet)
    for identity, usage in (('broker', 'serverAuth'), ('search', 'serverAuth'), ('client', 'clientAuth')):
        csr = state / (identity + '.csr')
        run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(tls / (identity + '.key')),
             '-out', str(csr), '-subj', '/CN=' + identity], **quiet)
        ext = state / (identity + '.ext')
        ext.write_text('subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=' + usage + '\n')
        run(['openssl', 'x509', '-req', '-in', str(csr), '-CA', str(tls / 'ca.pem'), '-CAkey', str(state / 'ca.key'),
             '-CAcreateserial', '-out', str(tls / (identity + '.pem')), '-days', '2', '-extfile', str(ext)], **quiet)
    # The private fixture directory gates access; container service accounts need read access inside their mounts.
    tls.chmod(0o755)
    for file in tls.iterdir(): file.chmod(0o644)
    (state / 'writer.secret').chmod(0o644)
    config = state / 'redpanda.yaml'
    config.write_text('''redpanda:
  data_directory: /var/lib/redpanda/data
  node_id: 0
  empty_seed_starts_cluster: true
  rpc_server: {address: 127.0.0.1, port: 33145}
  kafka_api:
    - {name: secure, address: 127.0.0.1, port: 9093}
  advertised_kafka_api:
    - {name: secure, address: 127.0.0.1, port: 9093}
  kafka_api_tls:
    - name: secure
      enabled: true
      require_client_auth: true
      truststore_file: /tls/ca.pem
      cert_file: /tls/broker.pem
      key_file: /tls/broker.key
''')
    config.chmod(0o644)
    search_env = state / 'search.env'
    secret(search_env, 'OPENSEARCH_INITIAL_ADMIN_PASSWORD=' + password['admin'] + '\n')
    db_env = state / 'db.env'
    secret(db_env, '\n'.join(['POSTGRES_USER=postgres', 'POSTGRES_DB=sentinel',
                              'POSTGRES_PASSWORD=' + password['pg'], 'SENTINEL_OWNER_PASSWORD=' + password['owner'],
                              'SENTINEL_APP_PASSWORD=' + password['app']]) + '\n')
    pod = podman('pod', 'create', '--network', 'none', '--label', LABEL + '=true', capture_output=True, text=True).stdout.strip()
    secret(state / 'pod.id', pod)
    def container(name, *args):
        ident = podman('run', '-d', '--pod', pod, *args, capture_output=True, text=True).stdout.strip()
        secret(state / (name + '.id'), ident)
    container('broker', '-v', f'{tls}:/tls:ro', '-v', f'{config}:/qualification/redpanda.yaml:ro',
              '--entrypoint', '/opt/redpanda/bin/redpanda', 'docker.io/redpandadata/redpanda:v26.2.6',
              '--redpanda-cfg', '/qualification/redpanda.yaml', '--smp', '1', '--memory', '512M',
              '--reserve-memory', '0M', '--overprovisioned')
    container('search', '--env-file', search_env, '-e', 'discovery.type=single-node',
              '-e', 'OPENSEARCH_JAVA_OPTS=-Xms512m -Xmx512m', '-e', 'plugins.security.ssl.http.pemcert_filepath=local-tls/search.pem',
              '-e', 'plugins.security.ssl.http.pemkey_filepath=local-tls/search.key',
              '-e', 'plugins.security.ssl.http.pemtrustedcas_filepath=local-tls/ca.pem',
              '-v', f'{tls}:/usr/share/opensearch/config/local-tls:ro', 'docker.io/opensearchproject/opensearch:3.9.0')
    container('db', '--env-file', db_env, '-v', f'{ROOT}/infra/postgres/init/00-sentinel-roles.sh:/docker-entrypoint-initdb.d/00-sentinel-roles.sh:ro',
              'docker.io/library/postgres:16.16-alpine')
    return state


def checked_state(path):
    state = Path(path).resolve(strict=True)
    if state.parent != Path(tempfile.gettempdir()).resolve() or not state.name.startswith('sentinel-real-test-'):
        raise SystemExit('Refusing unrecognized fixture path')
    if (state / 'marker').read_text() != 'sentinel-real-test-v1\n':
        raise SystemExit('Refusing unrecognized fixture marker')
    pod = (state / 'pod.id').read_text().strip()
    label = podman('pod', 'inspect', '--format', '{{ index .Labels "sentinel.isolated-test" }}', pod,
                   capture_output=True, text=True).stdout.strip()
    if label != 'true': raise SystemExit('Refusing unrecognized pod')
    return state, pod


def provision(state):
    admin = (state / 'admin.secret').read_text()
    search = (state / 'search.id').read_text().strip()
    def call(path, body=None):
        lines = ['silent', 'show-error', 'output = /dev/null', 'write-out = "%{http_code}"',
                 'cacert = config/local-tls/ca.pem', f'user = "admin:{admin}"',
                 f'url = "https://127.0.0.1:9200{path}"']
        if body is not None:
            lines += ['request = "PUT"', 'header = "Content-Type: application/json"',
                      'data = ' + json.dumps(json.dumps(body, separators=(',', ':')))]
        result = subprocess.run(['podman', 'exec', '-i', search, 'curl', '--config', '-'],
                                input='\n'.join(lines) + '\n', capture_output=True, text=True, timeout=10)
        return result.stdout.strip() if result.returncode == 0 else ''
    deadline = time.monotonic() + 150
    while call('/_plugins/_security/authinfo') != '200':
        if time.monotonic() >= deadline: raise SystemExit('OpenSearch did not become ready')
        time.sleep(2)
    items = [('internalusers/sentinel_archive', {'password': (state / 'writer.secret').read_text()}),
             ('roles/sentinel_archive', {'cluster_permissions': ['cluster_composite_ops'], 'index_permissions': [
                 {'index_patterns': ['batch12-pipeline-*'], 'allowed_actions': ['crud', 'create_index', 'manage']}]}),
             ('rolesmapping/sentinel_archive', {'users': ['sentinel_archive']})]
    for endpoint, body in items:
        if call('/_plugins/_security/api/' + endpoint, body) not in ('200', '201'):
            raise SystemExit('Search test-role provisioning failed: ' + endpoint)


def test(state, pod):
    provision(state)
    env = os.environ.copy()
    test_env = {'PYTEST_DISABLE_PLUGIN_AUTOLOAD': '1', 'SENTINEL_REAL_NATIVE_CLIENTS': '1',
                'SENTINEL_TRANSPORT_PROFILE': 'deployment', 'SENTINEL_KAFKA_BOOTSTRAP_SERVERS': '127.0.0.1:9093',
                'SENTINEL_KAFKA_TLS_CA': '/tls/ca.pem', 'SENTINEL_KAFKA_TLS_CERT': '/tls/client.pem',
                'SENTINEL_KAFKA_TLS_KEY': '/tls/client.key', 'SENTINEL_OPENSEARCH_URL': 'https://127.0.0.1:9200',
                'SENTINEL_OPENSEARCH_USERNAME': 'sentinel_archive', 'SENTINEL_OPENSEARCH_PASSWORD_FILE': '/writer-secret',
                'SENTINEL_OPENSEARCH_TLS_CA': '/tls/ca.pem', 'SENTINEL_TEST_SEARCH_OPERATOR_USERNAME': 'admin',
                'SENTINEL_TEST_SEARCH_OPERATOR_PASSWORD': (state / 'admin.secret').read_text()}
    for name, user, key in (('SENTINEL_POSTGRES_DSN', 'postgres', 'pg'),
                            ('SENTINEL_REAL_POSTGRES_OWNER_DSN', 'sentinel_owner', 'owner'),
                            ('SENTINEL_REAL_POSTGRES_APP_DSN', 'sentinel_app', 'app')):
        test_env[name] = f'host=127.0.0.1 port=5432 dbname=sentinel user={user} password=' + (state / (key + '.secret')).read_text()
    env.update(test_env)
    mounts = ['-v', f'{state}/tls:/tls:ro', '-v', f'{state}/writer.secret:/writer-secret:ro',
              '-v', f'{ROOT}:/app:ro']
    common = ['run', '--rm', '--pod', pod, '--read-only', '--cap-drop', 'all', '--security-opt', 'no-new-privileges',
              '--tmpfs', '/tmp:rw,nosuid,nodev,mode=1777', *mounts]
    for key in test_env: common += ['-e', key]
    podman(*common, RUNNER, 'python', 'tools/wait_analyst_test_services.py', env=env)
    podman(*common, RUNNER, 'python', '-m', 'pytest', '-q', '-p', 'no:cacheprovider',
           'tests/test_real_infrastructure.py::test_native_tenant_authorized_analyst_search', env=env)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['create-and-test', 'test', 'start', 'stop', 'destroy'])
    parser.add_argument('--state')
    parser.add_argument('--confirm', default='')
    args = parser.parse_args()
    if args.action == 'create-and-test':
        podman('build', '-f', ROOT / 'tools/test-stack.Dockerfile', '-t', RUNNER, ROOT)
        state = create()
        state, pod = checked_state(state)
        test(state, pod)
    else:
        if not args.state: raise SystemExit('--state is required')
        state, pod = checked_state(args.state)
        if args.action == 'test': test(state, pod)
        elif args.action == 'start': podman('pod', 'start', pod)
        elif args.action == 'stop': podman('pod', 'stop', pod)
        else:
            if args.confirm != state.name: raise SystemExit('Pass --confirm with the fixture directory name to remove its pod and generated secrets')
            for service in ('broker', 'search', 'db'):
                container_id = (state / (service + '.id')).read_text().strip()
                parent = podman('inspect', '--format', '{{.Pod}}', container_id, capture_output=True, text=True).stdout.strip()
                if parent != pod: raise SystemExit('Refusing to remove a container outside the selected pod')
            for service in ('broker', 'search', 'db'):
                podman('rm', '-f', '-v', (state / (service + '.id')).read_text().strip())
            podman('pod', 'rm', '-f', pod)
            shutil.rmtree(state)
            print('Removed the selected isolated pod and its generated fixture files')


if __name__ == '__main__': main()
