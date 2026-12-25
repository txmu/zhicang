"""Existing native CLI commands routed through certified mode when provisioned."""
import time
from .native_certified import NativeClient,require

def pq(a,load):
    c=NativeClient.configured();at=int(time.time());op=a.op
    if op=='configure':raise ValueError('configure the pinned verifier in the independent governance policy, not a local election database')
    if op in ('get','audit','open'):
        with c.read('constitutional') as e:
            if op=='get':return e.pq_anonymous.get(a.ballot)
            if op=='audit':return e.pq_anonymous.export_audit(a.ballot)
            e.pq_anonymous._event_time=at
            try:
                bid=e.open_pq_ballot(**load(a.request));manifest=e.pq_anonymous.get(bid)[0]
            finally:e.pq_anonymous._event_time=None
        return {'id':c.submit('constitutional','pq-open',{'manifest':manifest},at=at)}
    if op=='bind':return c.submit('constitutional','pq-elector-binding',load(a.request),at=at)
    args={'bid':a.ballot};kind={'enroll':'pq-enrollment','freeze':'pq-freeze','commit':'pq-commit','reveal':'pq-reveal','tally':'pq-tally'}[op]
    if op in ('enroll','commit','reveal'):
        req=load(a.request);require(isinstance(req,dict) and 'bid' not in req,'invalid ballot request');args.update(req)
    if op=='commit':
        from pathlib import Path
        proof=Path(a.proof);require(proof.stat().st_size<=10*1024**2 and 'proof_hex' not in args and 'proof' not in args,'invalid proof file');args['proof_hex']=proof.read_bytes().hex()
    r=c.submit('constitutional',kind,args,at=at);return {'accepted':True} if op in ('enroll','commit','reveal') else r

def federation(a):
    from .protocol import secure_read,strict_json
    from .cli import write_exclusive
    from .federation_bundle import MAX_BUNDLE_BYTES
    from .protocol import encoded
    c=NativeClient.configured();op=a.federation_action
    require(a.network==c.p['network'],'configured governance network differs')
    if op in ('bundle-import','checkpoint-apply'):raise ValueError('certified governance restores verified complete ledger history, not mutable legacy snapshots')
    if op=='exit-receipt':
        receipt=strict_json(secure_read(a.receipt));require(type(receipt) is dict and set(receipt)=={'category','disposition','evidence_sha256','member_proof','steward_proof','steward_cid'},'invalid exit receipt fields')
        return c.submit('federation','union-settlement',{'union_id':a.union_id,'community_id':a.community_id,**receipt})
    with c.read('federation') as e:
        if op=='exit-status':return e.union.get_exit_settlement(a.union_id,a.community_id)
        bundle=e.union.export_union_bundle(a.union_id);require(len(encoded(bundle))<MAX_BUNDLE_BYTES,'bundle exceeds budget');write_exclusive(a.output,bundle);return {'union_id':a.union_id,'bundle_digest':bundle['bundle_digest']}

def rsa(a,read,private_key):
    from .anonymous_voting import anonymous_enrollment_statement
    c=NativeClient.configured();op=a.anonymous_action;at=int(time.time())
    require(c.p['generation'] not in ('N','O','F'),'legacy RSA election writes forbidden in native PQ generation')
    if op=='adopt':return c.submit('constitutional','anonymous-adopt',{'pinned_manifest':read(a.manifest)},at=at)
    if op=='open':
        pub=read(a.issuer_public);require(isinstance(pub,dict) and set(pub)=={'issuer_key'},'issuer public-key file required')
        result=c.submit('constitutional','ballot-open',{'community_id':a.community,'category':a.category,'title':a.title,'payload':read(a.mandate) if a.mandate else None,'seed':a.seed,'anonymous_issuer_key':pub['issuer_key'],'issuer_only':a.issuer_only},at=at);return result['anonymous_manifest']
    if op=='enroll':
        req=read(a.request);require(isinstance(req,dict) and set(req)=={'statement','proof'} and isinstance(req['statement'],dict),'signed enrollment request required')
        s=req['statement'];mid=s.get('member_id');blinded=s.get('blinded_request')
        # Generate the credential only inside a scratch replay, with issuer's
        # local private key. Do not return it to the voter before finality.
        with c.read('constitutional') as e:
            manifest=e.anonymous_ballot_manifest(a.ballot);require(s==anonymous_enrollment_statement(manifest,mid,blinded),'request differs from ballot')
            response=e.issue_anonymous_credential(a.ballot,mid,blinded,req['proof'],private_key(a.issuer_key),now=at)
        return c.submit('constitutional','anonymous-issue',{'ballot_id':a.ballot,'member_id':mid,'blinded_request':blinded,'member_proof':req['proof'],'blind_signature':response['blind_signature']},at=at)
    if op in ('manifest','audit'):
        with c.read('constitutional') as e:
            return e.anonymous_ballot_manifest(a.ballot) if op=='manifest' else e.export_anonymous_audit(a.ballot)
    with c.read('constitutional') as e:e.anonymous_ballot_manifest(a.ballot)
    kind={'commit':'anonymous-commit','reveal':'anonymous-reveal','tally':'anonymous-tally','cancel':'anonymous-cancel'}[op];args={'ballot_id':a.ballot}
    if op in ('commit','reveal'):args['commitment' if op=='commit' else 'reveal']=read(a.request)
    return c.submit('constitutional',kind,args,at=at)
