"""Policy-keyed ML-DSA-65 co-signatures for Community records."""
import base64
import re
from .protocol import encoded, ProtocolError


def failure(detail):
    raise ProtocolError('COMMUNITY_PQ_REJECTED',detail)


def signature(private, purpose, value):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    if not isinstance(private,MLDSA65PrivateKey):
        failure('ML-DSA-65 private key required')
    return base64.b64encode(private.sign(message(purpose,value))).decode('ascii')


def message(purpose,value):
    return b'Ziokt/Community/ML-DSA-65/v1\0'+purpose.encode('ascii')+b'\0'+encoded(value)


def verify(public, purpose, value, proof):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    if (type(public) is not str or not re.fullmatch('[0-9a-f]{3904}',public)
            or type(proof) is not str or len(proof)!=4412):
        failure('canonical native member key and signature required')
    try:
        sig=base64.b64decode(proof,validate=True)
        if len(sig)!=3309 or base64.b64encode(sig).decode('ascii')!=proof:
            failure('invalid native signature representation')
        MLDSA65PublicKey.from_public_bytes(bytes.fromhex(public)).verify(sig,message(purpose,value))
    except (InvalidSignature,ValueError) as exc:
        raise ProtocolError('COMMUNITY_PQ_REJECTED','native signature failed') from exc


def policy_check(document, owner):
    grants=document.get('pq_members')
    sig=document.get('pq_policy_sig')
    if 'pq_members' not in document and 'pq_policy_sig' not in document:
        return
    if (type(grants) is not dict or set(grants)!=set(document['members'])
            or any(type(key) is not str or not re.fullmatch('[a-f0-9]{3904}',key) for key in grants.values())
            or len(set(grants.values()))!=len(grants)):
        failure('each member requires a distinct PQ key')
    verify(grants[owner],'policy',{k:v for k,v in document.items() if k!='pq_policy_sig'},sig)


def compatible(previous, current, owner):
    old=previous.get('pq_members',{}).get(owner)
    new=current.get('pq_members',{}).get(owner)
    if old!=new:
        failure('community mode and PQ owner root are pinned; create a separate root for a new authority')



def mail_context(community, recipient, message_id):
    from .pq_policy import digest
    return digest(b'Ziokt/Community/Mail/v1\0'+encoded([community,recipient,message_id]))


def seal_mail(community, recipient, public, pin, subject, text):
    import secrets
    from .pq_policy import Policy, seal
    from .community import PUBLIC
    if not isinstance(recipient,str) or not PUBLIC.fullmatch(recipient) or any(
            type(value) is not str for value in (subject,text)):
        failure('exact PQ mailbox recipient and message required')
    body = encoded({'subject':subject,'text':text})
    if len(body) > 1536:
        failure('PQ mailbox message exceeds byte budget')
    identity=secrets.token_hex(16)
    return {'to':recipient,'message_id':identity,'ciphertext':seal(Policy(community,1,'PQ Standard'),'community',
            mail_context(community,recipient,identity),public,pin,body)}


def validate_mail(community, body):
    from .community import PUBLIC, exact
    exact(body,{'to','message_id','ciphertext'},'INVALID_MAIL')
    if (not isinstance(body['to'],str) or not PUBLIC.fullmatch(body['to'])
            or not isinstance(body['message_id'],str) or not re.fullmatch('[0-9a-f]{32}',body['message_id'])):
        failure('invalid PQ mailbox recipient or message ID')
    envelope=body['ciphertext']
    exact(envelope,{'header','nonce','ciphertext'},'INVALID_MAIL')
    header=envelope['header']
    exact(header,{'schema','network','scope','object','kem','recipient','encapsulation'},'INVALID_MAIL')
    if (header['schema']!='ziokt.pq-private-object.v1' or header['network']!=community
            or header['scope']!='community' or header['kem']!=768
            or header['object']!=mail_context(community,body['to'],body['message_id'])):
        failure('PQ mailbox encryption context differs')
    for field,value,pattern in (
            ('nonce',envelope['nonce'],'[0-9a-f]{24}'),
            ('recipient',header['recipient'],'[0-9a-f]{96}'),
            ('encapsulation',header['encapsulation'],'[0-9a-f]{2176}'),
            ('ciphertext',envelope['ciphertext'],'(?:[0-9a-f]{2}){16,1552}')):
        if not isinstance(value,str) or not re.fullmatch(pattern,value):
            failure('invalid PQ mailbox '+field)


def open_mail(community, recipient, private, body):
    from .pq_policy import Policy, open_object
    from .protocol import strict_json
    from cryptography.exceptions import InvalidTag
    validate_mail(community,body)
    if body['to'] != recipient:
        failure('wrong PQ mailbox recipient')
    try:
        return strict_json(open_object(Policy(community,1,'PQ Standard'),'community',
                           body['ciphertext']['header']['object'],private,body['ciphertext']),1536)
    except (InvalidTag,ValueError) as exc:
        raise ProtocolError('INVALID_MAIL','PQ mailbox decryption failed') from exc
