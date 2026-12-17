"""Optional readiness of the configured tenant-restricted search path."""
from contextlib import closing
import os
import re

from backend.analyst_search import access

_TENANT = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}')


def check():
    tenant = os.environ.get('SENTINEL_ANALYST_SEARCH_READINESS_TENANT')
    if tenant is None:
        return False
    if not _TENANT.fullmatch(tenant):
        raise ValueError('Invalid search readiness configuration')
    client, index = access.open_reader(tenant)
    with closing(client):
        result = client.search(index=index,
                               body={'size': 0, 'query': {'match_none': {}},
                                     'track_total_hits': False, 'timeout': '2s'},
                               params={'allow_partial_search_results': 'false'})
    if (result.get('timed_out') is not False or result.get('terminated_early')
            or result.get('_shards', {}).get('failed') != 0):
        raise RuntimeError('Search readiness response incomplete')
    return True
