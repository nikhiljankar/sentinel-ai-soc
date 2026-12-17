"""Bounded readiness probe for explicitly configured isolated analyst-search tests.

Never print DSNs, credentials, certificate contents, or exception strings.
"""
import base64
import json
import os
import ssl
import sys
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None


def probe_postgres(env):
    import psycopg
    with psycopg.connect(env['SENTINEL_POSTGRES_DSN'], connect_timeout=2) as connection:
        with connection.cursor() as cursor:
            cursor.execute('SELECT 1')
            return cursor.fetchone()[0] == 1


def probe_search(env):
    endpoint = urlsplit(env['SENTINEL_OPENSEARCH_URL'])
    if endpoint.scheme != 'https' or not endpoint.hostname or endpoint.username or endpoint.password or endpoint.path not in ('', '/') or endpoint.query or endpoint.fragment:
        raise ValueError('invalid search endpoint')
    context = ssl.create_default_context(cafile=env['SENTINEL_OPENSEARCH_TLS_CA'])
    auth = (env['SENTINEL_TEST_SEARCH_OPERATOR_USERNAME'] + ':' + env['SENTINEL_TEST_SEARCH_OPERATOR_PASSWORD']).encode()
    request = Request(env['SENTINEL_OPENSEARCH_URL'].rstrip('/') + '/_cluster/health?wait_for_status=yellow&timeout=2s',
                      headers={'Authorization': 'Basic ' + base64.b64encode(auth).decode()})
    with build_opener(HTTPSHandler(context=context), _NoRedirect()).open(request, timeout=4) as response:
        payload = response.read(65537)
    if len(payload) > 65536:
        return False
    health = json.loads(payload)
    return health.get('status') in ('yellow', 'green') and health.get('timed_out') is False


def probe_broker(env):
    from confluent_kafka.admin import AdminClient
    client = AdminClient({'bootstrap.servers': env['SENTINEL_KAFKA_BOOTSTRAP_SERVERS'],
                          'security.protocol': 'SSL', 'ssl.ca.location': env['SENTINEL_KAFKA_TLS_CA'],
                          'ssl.certificate.location': env['SENTINEL_KAFKA_TLS_CERT'],
                          'ssl.key.location': env['SENTINEL_KAFKA_TLS_KEY'],
                          'ssl.endpoint.identification.algorithm': 'https',
                          'enable.ssl.certificate.verification': True})
    return bool(client.list_topics(timeout=3).brokers)


def wait(env, timeout=90):
    probes = {'postgresql': probe_postgres, 'opensearch': probe_search, 'redpanda': probe_broker}
    deadline = time.monotonic() + timeout
    while True:
        pending = []
        for name, probe in probes.items():
            try:
                if not probe(env):
                    pending.append(name)
            except Exception:
                pending.append(name)
        if not pending:
            print('Isolated PostgreSQL, OpenSearch, and Redpanda are ready')
            return True
        if time.monotonic() >= deadline:
            print('Readiness deadline exceeded: ' + ', '.join(pending), file=sys.stderr)
            return False
        time.sleep(2)


if __name__ == '__main__':
    if os.environ.get('SENTINEL_REAL_NATIVE_CLIENTS') != '1':
        raise SystemExit('Readiness probe is limited to explicitly enabled native tests')
    raise SystemExit(0 if wait(os.environ) else 1)
