"""Compile a SentiQL pipeline to the existing authorized analyst search plan."""

from backend.analyst_search.query import SearchRequest
from backend.analyst_search.sentiql.aggregation import compile_aggregation
from backend.analyst_search.sentiql.parser import Aggregate, parse
from backend.analyst_search.sentiql.semantics import analyze


def compile_query(source, *, reference, page_size, cursor=None):
    tree = parse(source)
    for stage, operation in enumerate(tree.operations):
        if isinstance(operation, Aggregate):
            return compile_aggregation(tree, stage, reference, cursor)
    fields = analyze(tree, reference)
    return SearchRequest.model_validate({
        **fields, "limit": page_size, "cursor": cursor,
    })
