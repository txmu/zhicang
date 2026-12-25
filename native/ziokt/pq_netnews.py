"""Publisher proofs for Content Fabric Netnews articles and withdrawals."""
from .content_fabric import MESSAGE
from .pq_policy import digest, require
from .pq_services import verify_compact_proof
from .protocol import encoded

ARTICLE_FIELDS = ('message_id', 'newsgroups', 'subject', 'body', 'from', 'references')


def article_payload(article, origin, owner, visibility, expires):
    return encoded({
        'schema': 'ziokt.netnews-publish.v1',
        'origin': origin,
        'owner': owner,
        'visibility': visibility,
        'expires': expires,
        'article': {field: article[field] for field in ARTICLE_FIELDS},
        'attachments': article.get('attachments', []),
    })


def withdrawal_payload(article, origin, owner, record, visibility):
    return encoded({
        'schema': 'ziokt.netnews-withdraw.v1',
        'origin': origin,
        'owner': owner,
        'record': record,
        'visibility': visibility,
        'article': digest(article_payload(article, origin, owner, visibility, article['pq_expires'])),
    })


def authorization(authority, attestation, owner, operation, payload):
    try:
        require(authority is not None, 'native Netnews is not enabled')
        verify_compact_proof(authority, attestation, owner, operation, payload)
    except (ValueError, TypeError, KeyError):
        if authority is not None:
            authority.report('rejected')
        raise


def verify_post(authority, article, origin, owner, visibility, expires):
    require(type(article) is dict and set(ARTICLE_FIELDS) <= article.keys()
            and article.get('from') == owner and 'provenance' not in article
            and article.get('path') == [origin]
            and isinstance(article.get('message_id'), str)
            and MESSAGE.fullmatch(article['message_id'])
            and type(expires) is int and 0 < expires < 2**53 and article.get('pq_expires') == expires,
            'invalid native Netnews article')
    authorization(authority, article.get('publisher_pq'), owner, 'publish',
                  article_payload(article, origin, owner, visibility, expires))


def verify_withdrawal(authority, attestation, prior, origin, owner, record, visibility):
    require(prior.get('publisher_pq') is not None, 'original native Netnews article required')
    authorization(authority, attestation, owner, 'withdraw',
                  withdrawal_payload(prior, origin, owner, record, visibility))
