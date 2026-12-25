"""Experimental N/O anonymous qualification via the existing hash-only Boron MPC ring.
No RSA or conventional public-key credential is used at ballot submission.
Enrollment is ML-DSA-65 authenticated against an independently pinned roster.
Requires real native boron-pq-ring executable and independent review before production.
"""
import hashlib, json, sqlite3, struct, subprocess, tempfile, time, os
from pathlib import Path
from .governance_finality import canon, digest, crypt, record

def require(ok,msg):
    if not ok: raise ValueError(msg)
def hx(s,n):
    require(isinstance(s,str) and len(s)==n*2 and s==s.lower(),'bad hex')
    b=bytes.fromhex(s); require(len(b)==n,'bad length'); return b

def derive(domain,secret):
    require(len(domain)==len(secret)==32,'32-byte domain and secret required')
    v=hashlib.shake_256(b'BRNXOF02'+domain+secret).digest(128)
    return v[:64].hex(),v[64:].hex()
def domain(manifest): return hashlib.sha256(b'Ziokt/PQ-election/v1\0'+canon(manifest)).digest()
def statement(manifest,ring,tag,commitment):
    require(len(ring) in (16,32,64) and ring==sorted(set(ring)), 'canonical ring of 16/32/64 enrolled members required')
    tx=hashlib.sha256(b'Ziokt/PQ-election/commit/v1\0'+canon({'ring':ring,'commitment':commitment})).digest()
    hx(commitment,32)
    return b'BRNRNG02'+domain(manifest)+tx+struct.pack('<QB',1,len(ring))+b''.join(hx(k,64) for k in ring)+hx(tag,64)
def validate_manifest(m):
    fields={'generation','network','community','nonce','payload','roster','start','enroll_end','commit_end','reveal_end','quorum_pct','threshold_pct','verifier_sha256','category','rule'}
    require(isinstance(m,dict) and set(m) in (fields,fields|{'profile'}),'exact manifest required')
    profile=m.get('profile','experimental-pq-ring-v1')
    require(profile in ('experimental-pq-ring-v1','experimental-pq-ring-v2'),'unknown profile')
    require(m['generation'] in ('N','O','F') and all(isinstance(m[k],str) and 0<len(m[k])<=256 for k in ('network','community','category')),'invalid election context')
    hx(m['nonce'],32);hx(m['verifier_sha256'],32)
    from .constitutional_democracy import validate_democracy_mode_rule,validate_constitutional_clause
    validate_democracy_mode_rule(m['rule']);validate_constitutional_clause(m['payload'])
    require(m['rule'].get('ballot_privacy')=='anonymous','anonymous charter required')
    mode=m['rule']['mode'];allowed=('direct_democracy','representative_council','sortition_jury') if profile.endswith('v1') else ('direct_democracy','representative_council','sortition_jury','quadratic_voting','consensus_with_fallback')
    require(mode in allowed,'unsupported mode')
    times=('start','enroll_end','commit_end','reveal_end');require(all(type(m[k]) is int for k in times) and 0<=m['start']<m['enroll_end']<m['commit_end']<m['reveal_end'],'invalid time windows')
    for a,b,k in zip(times,times[1:],('enrollment_window_seconds','commit_window_seconds','reveal_window_seconds')):require(m[b]-m[a]==m['rule'][k],'window does not match charter')
    roster=m['roster'];require(isinstance(roster,dict) and (len(roster) in (16,32,64) if profile.endswith('v1') else 2<=len(roster)<=64),'unsupported electorate size')
    require(all(isinstance(k,str) and k and isinstance(v,str) for k,v in roster.items()),'invalid electorate')
    from .governance_finality import policy_check
    # Electoral roster is not a consensus committee. Validate distinct canonical
    # ML-DSA keys directly for 2-3 member ballots as well.
    seen=set()
    for pem in roster.values():
        r=subprocess.run(['openssl','pkey','-pubin','-text','-noout'],input=pem.encode(),capture_output=True,timeout=10)
        d=subprocess.run(['openssl','pkey','-pubin','-outform','DER'],input=pem.encode(),capture_output=True,timeout=10)
        require(r.returncode==d.returncode==0 and b'ML-DSA-65' in r.stdout.upper() and d.stdout not in seen,'invalid or repeated PQ key');seen.add(d.stdout)
    require(type(m['quorum_pct']) is int and m['quorum_pct']==m['rule'].get('quorum_pct',20) and type(m['threshold_pct']) is int and m['threshold_pct']==m['rule'].get('pass_threshold_pct',50),'manifest thresholds differ from charter')
    return profile

def padded_ring(manifest,keys):
    keys=sorted(keys);require(len(keys)==len(set(keys)) and len(keys)>=2,'at least two distinct enrolled keys required')
    if manifest.get('profile','experimental-pq-ring-v1').endswith('v1'):
        require(len(keys)==len(manifest['roster']) and len(keys) in (16,32,64),'legacy ring incomplete');return keys
    require(len(keys)<=len(manifest['roster'])<=64,'invalid enrollment count')
    # No known secret is generated for padding entries. Security depends on
    # preimage resistance of the existing derivation and needs independent review.
    target=next(n for n in (16,32,64) if n>=len(keys));i=0;used=set(keys)
    while len(used)<target:
        pad=hashlib.shake_256(b'Ziokt/PQ-election/padding/v2\0'+domain(manifest)+struct.pack('<I',i)).hexdigest(64);i+=1
        used.add(pad)
    return sorted(used)

def opening(manifest,choice,salt,weight=1):
    require(choice in ('yes','no','abstain','block'),'invalid choice');hx(salt,32)
    require(type(weight) is int and weight>=1,'invalid vote weight')
    if manifest['rule']['mode']=='quadratic_voting':require(weight*weight<=manifest['rule'].get('voice_credits_per_member',100),'quadratic credits exceeded')
    else:require(weight==1,'single vote required')
    body={'domain':domain(manifest).hex(),'choice':choice,'salt':salt}
    if manifest.get('profile','experimental-pq-ring-v1').endswith('v2'):body['weight']=weight
    return digest(body)

def result_for(m,bid,votes):
    from .constitutional_democracy import tally_effective_votes
    counts={c:0 for c in ('yes','no','abstain','block')}
    for choice,weight in votes:counts[choice]+=1
    profile=m.get('profile','experimental-pq-ring-v1')
    if profile.endswith('v1'):
        q=sum(counts.values())*100>=m['quorum_pct']*len(m['roster']);dec=counts['yes']+counts['no']+counts['block'];passed=q and dec>0 and counts['yes']>0 and (counts['yes']*100>=m['threshold_pct']*dec if m['threshold_pct']!=50 else counts['yes']>counts['no']+counts['block'])
        return {'id':bid,'counts':counts,'status':'passed' if passed else 'rejected','execution_authorized':False,'profile':profile}
    r=tally_effective_votes(bid,m['rule'],len(m['roster']),votes)
    return {'id':bid,'counts':counts,'status':r['status'],'tally':r,'execution_authorized':False,'profile':profile}

def native(binary,pin,st,proof=None,secret=None):
    binary=Path(binary).resolve(strict=True);raw=binary.read_bytes();require(hashlib.sha256(raw).hexdigest()==pin,'unpinned proof executable')
    with tempfile.TemporaryDirectory() as t:
        d=Path(t); executable=d/'verifier';executable.write_bytes(raw);executable.chmod(0o500); (d/'st').write_bytes(st)
        if secret is not None:
            require(len(secret)==32,'invalid secret'); (d/'secret').write_bytes(secret);(d/'secret').chmod(0o600)
            args=['prove',str(d/'st'),str(d/'secret'),str(d/'proof')]
        else:
            n=st[80]; expected=8+438*(408+128+8*(600+14*n-1));require(isinstance(proof,bytes) and len(proof)==expected,'invalid proof length')
            (d/'proof').write_bytes(proof);args=['verify',str(d/'st'),str(d/'proof')]
        r=subprocess.run([str(executable),*args],capture_output=True,timeout=120)
        require(r.returncode==0,'native proof rejected')
        return (d/'proof').read_bytes() if secret is not None else True

class PQAnonymousElections:
    def __init__(self,db):
        self.db=db
        self._event_time=None
        self.generation='F'
        db.executescript('''CREATE TABLE IF NOT EXISTS pq_elections (id TEXT PRIMARY KEY, manifest TEXT NOT NULL, ring TEXT, result TEXT);
        CREATE TABLE IF NOT EXISTS pq_enrolled (id TEXT, member TEXT, ring_key TEXT, proof TEXT, PRIMARY KEY(id,member), UNIQUE(id,ring_key));
        CREATE TABLE IF NOT EXISTS pq_verifier_config (id INTEGER PRIMARY KEY CHECK(id=1), path TEXT NOT NULL, pin TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS pq_ballots (id TEXT, tag TEXT, commitment TEXT, proof BLOB, choice TEXT, salt TEXT, PRIMARY KEY(id,tag));''')
        db.execute('CREATE TABLE IF NOT EXISTS pq_elector_bindings (community TEXT,member TEXT,network TEXT,epoch INTEGER,revision INTEGER,pem TEXT,PRIMARY KEY(community,member))');db.commit()
        if 'weight' not in {r[1] for r in db.execute('PRAGMA table_info(pq_ballots)')}:db.execute('ALTER TABLE pq_ballots ADD COLUMN weight INTEGER NOT NULL DEFAULT 1');db.commit()
    def clock(self):
        return int(time.time()) if self._event_time is None else self._event_time

    def configure_policy_pin(self,pin):
        """Called only by the certified replay engine with its trusted policy.
        The canonical state contains a digest, never a host-specific executable path.
        The executable is resolved independently on every proof verification.
        """
        hx(pin,32)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            require(not self.db.execute('SELECT 1 FROM pq_elections').fetchone(),'cannot change verifier after opening')
            self.db.execute('INSERT INTO pq_verifier_config VALUES (1,?,?)',('sha256:'+pin,pin))

    def local_verifier(self):
        path,pin=self.verifier()
        if path=='sha256:'+pin:
            root=os.environ.get('ZIOKT_PQ_VERIFIER_DIR')
            require(root,'local verifier directory required by certified PQ policy')
            path=Path(root).absolute()/pin
            require(not any(p.is_symlink() for p in (path,*path.parents)) and path.is_file(),'local pinned verifier unavailable')
        return str(path),pin

    def bind_elector(self, statement, native_proof, pq_signature, previous_signature=None):
        from .federated_declaration import verify_declaration_proof
        require(set(statement)=={'schema','generation','network','community','member','epoch','revision','pem'} and statement['schema']=='ziokt.pq-elector-binding.v1' and statement['generation']==self.generation,'binding domain mismatch')
        s=statement;require(type(s['epoch']) is int and type(s['revision']) is int and s['epoch']>=1 and s['revision']>=1,'invalid revision')
        require(verify_declaration_proof(s,native_proof)==s['member'],'native member signature rejected')
        require(native_proof['identity']['network']==s['network'],'native network mismatch')
        pem=s['pem'];r=subprocess.run(['openssl','pkey','-pubin','-text','-noout'],input=pem.encode(),capture_output=True,timeout=10)
        require(r.returncode==0 and b'ML-DSA-65' in r.stdout.upper() and crypt(pem,canon(s),pq_signature),'invalid PQ proof of possession')
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            row=self.db.execute("SELECT identity_json FROM community_members WHERE community_id=? AND member_id=? AND status='active'",(s['community'],s['member'])).fetchone();require(row and json.loads(row[0])==native_proof['identity'],'active native identity required')
            epoch=self.db.execute('SELECT epoch FROM democracy_membership_epoch WHERE community_id=? AND member_id=?',(s['community'],s['member'])).fetchone();require(s['epoch']==(epoch[0] if epoch else 1),'membership epoch mismatch')
            previous=self.db.execute('SELECT revision,pem,network FROM pq_elector_bindings WHERE community=? AND member=?',(s['community'],s['member'])).fetchone()
            require(s['revision']==(previous[0]+1 if previous else 1),'binding revision must be consecutive')
            if previous:require(previous[2]==s['network'] and previous_signature and crypt(previous[1],canon(s),previous_signature),'old PQ key must authorize rotation')
            self.db.execute('INSERT OR REPLACE INTO pq_elector_bindings VALUES (?,?,?,?,?,?)',(s['community'],s['member'],s['network'],s['epoch'],s['revision'],pem))
            record(self.db,'pq-elector-binding',{'statement':s,'native_proof':native_proof,'pq_signature':pq_signature,'previous_signature':previous_signature,'at':self.clock()})
        return {'member':s['member'],'revision':s['revision'],'epoch':s['epoch']}

    def verify_native_roster(self,m):
        from .constitutional_democracy import select_sortition_panel
        row=self.db.execute('SELECT charter_json FROM democracy_charters WHERE community_id=?',(m['community'],)).fetchone();require(row,'native charter required')
        rules=json.loads(row[0])['rules_by_category'];require(m['rule']==rules.get(m['category'],rules['default']),'charter differs')
        mode=m['rule']['mode'];eligible=[r[0] for r in self.db.execute("SELECT member_id FROM community_members WHERE community_id=? AND status='active' AND (?!='representative_council' OR role='representative') ORDER BY member_id",(m['community'],mode))]
        if mode=='representative_council' and m['rule'].get('require_term'):
            from .personnel import representative_ids
            eligible=sorted(representative_ids(self.db,m['community'],m['category'],m['rule'],m['start']))
        if mode=='sortition_jury':
            seed=m['payload'].get('jury_seed');require(seed,'explicit jury seed required');eligible=select_sortition_panel(eligible,seed,m['rule'].get('panel_size',5))
        require(set(eligible)==set(m['roster']),'incorrect native electorate')
        for mid,pem in m['roster'].items():
            binding=self.db.execute('SELECT network,epoch,pem FROM pq_elector_bindings WHERE community=? AND member=?',(m['community'],mid)).fetchone()
            epoch=self.db.execute('SELECT epoch FROM democracy_membership_epoch WHERE community_id=? AND member_id=?',(m['community'],mid)).fetchone()
            require(binding==(m['network'],epoch[0] if epoch else 1,pem),'missing or stale native/PQ key binding')

    def configure_verifier(self,binary,pin):
        hx(pin,32);path=Path(binary).resolve(strict=True)
        require(hashlib.sha256(path.read_bytes()).hexdigest()==pin,'verification key pin mismatch')
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            if self.db.execute('SELECT 1 FROM pq_elections LIMIT 1').fetchone() or self.db.execute("SELECT 1 FROM pq_verifier_config WHERE path LIKE 'sha256:%'").fetchone():
                raise ValueError('verifier cannot be changed after opening an election in this state domain')
            self.db.execute('INSERT OR REPLACE INTO pq_verifier_config VALUES (1,?,?)',(str(path),pin))

    def verifier(self):
        row=self.db.execute('SELECT path,pin FROM pq_verifier_config WHERE id=1').fetchone()
        require(row,'independently configured native verifier required')
        return row

    def open(self,manifest):
        validate_manifest(manifest);require(manifest['generation']==self.generation,'wrong generation')
        require(manifest['verifier_sha256']==self.verifier()[1],'manifest verifier differs from trusted configuration')
        bid=domain(manifest).hex()
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            require(manifest.get('profile')=='experimental-pq-ring-v2','legacy creation disabled; use v2')
            require(manifest['verifier_sha256']==self.verifier()[1],'verifier changed')
            now=self.clock();require(now-30<=manifest['start']<=now and now<manifest['enroll_end'],'stale or future election opening')
            self.verify_native_roster(manifest)
            self.db.execute('INSERT INTO pq_elections VALUES (?,?,NULL,NULL)',(bid,canon(manifest).decode()));record(self.db,'pq-open',{'id':bid,'manifest':manifest,'at':now})
        return bid
    def get(self,bid):
        r=self.db.execute('SELECT manifest,ring,result FROM pq_elections WHERE id=?',(bid,)).fetchone();require(r,'unknown ballot');return tuple(json.loads(x) if x is not None else None for x in r)
    def enroll(self,bid,member,key,signature):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE'); m,ring,_=self.get(bid);now=self.clock()
            require(m['start']<=now<m['enroll_end'] and ring is None,'enrollment closed');hx(key,64)
            msg=canon({'schema':'ziokt.pq-election-enroll.v1','id':bid,'member':member,'key':key})
            require(member in m['roster'] and crypt(m['roster'][member],msg,signature),'PQ enrollment signature rejected')
            self.db.execute('INSERT INTO pq_enrolled VALUES (?,?,?,?)',(bid,member,key,signature))
            record(self.db,'pq-enrollment',{'id':bid,'member':member,'key':key,'signature':signature,'at':now})
    def freeze(self,bid):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE');m,ring,_=self.get(bid)
            now=self.clock();require(m['enroll_end']<=now<m['commit_end'],'not commit window')
            if ring is not None:return ring
            ring=[r[0] for r in self.db.execute('SELECT ring_key FROM pq_enrolled WHERE id=? ORDER BY ring_key',(bid,))]
            ring=padded_ring(m,ring)
            self.db.execute('UPDATE pq_elections SET ring=? WHERE id=?',(canon(ring).decode(),bid));record(self.db,'pq-freeze',{'id':bid,'ring':ring,'at':now})
            return ring
    def commit(self,bid,tag,commitment,proof,binary=None,pin=None):
        m,ring,_=self.get(bid);require(ring is not None,'roster not frozen');require(m['enroll_end']<=self.clock()<m['commit_end'],'not commit window')
        trusted_binary,trusted_pin=self.local_verifier();require(m['verifier_sha256']==trusted_pin,'verification policy mismatch')
        require(binary is None and pin is None,'caller-selected verifier forbidden')
        native(trusted_binary,trusted_pin,statement(m,ring,tag,commitment),proof=proof)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE');current,current_ring,_=self.get(bid);require(current==m and current_ring==ring and self.local_verifier()==(trusted_binary,trusted_pin),'state or verifier changed')
            now=self.clock();require(m['enroll_end']<=now<m['commit_end'],'commit window closed')
            enrolled=self.db.execute('SELECT COUNT(*) FROM pq_enrolled WHERE id=?',(bid,)).fetchone()[0];count=self.db.execute('SELECT COUNT(*) FROM pq_ballots WHERE id=?',(bid,)).fetchone()[0];require(count<enrolled,'enrolled ballot capacity exhausted')
            self.db.execute('INSERT INTO pq_ballots (id,tag,commitment,proof,choice,salt) VALUES (?,?,?,?,NULL,NULL)',(bid,tag,commitment,proof));record(self.db,'pq-commit',{'id':bid,'tag':tag,'commitment':commitment,'proof_sha256':hashlib.sha256(proof).hexdigest(),'at':now})
    def reveal(self,bid,tag,choice,salt,weight=1):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE');m,_,_=self.get(bid);now=self.clock();require(m['commit_end']<=now<m['reveal_end'],'not reveal window')
            r=self.db.execute('UPDATE pq_ballots SET choice=?,salt=?,weight=? WHERE id=? AND tag=? AND commitment=? AND choice IS NULL',(choice,salt,weight,bid,tag,opening(m,choice,salt,weight)));require(r.rowcount==1,'invalid or duplicate reveal');record(self.db,'pq-reveal',{'id':bid,'tag':tag,'choice':choice,'salt':salt,'weight':weight,'at':now})
    def tally(self,bid):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE');m,ring,result=self.get(bid);now=self.clock();require(now>=m['reveal_end'],'not closed')
            if result is not None:return result
            require(ring is not None,'never frozen');votes=list(self.db.execute('SELECT choice,weight FROM pq_ballots WHERE id=? AND choice IS NOT NULL',(bid,)));result=result_for(m,bid,votes)
            self.db.execute('UPDATE pq_elections SET result=? WHERE id=?',(canon(result).decode(),bid));record(self.db,'pq-tally',{'result':result,'at':now});return result

    def export_audit(self,bid):
        m,ring,result=self.get(bid)
        return {'id':bid,'manifest':m,'ring':ring,'result':result,
                'enrolled':[list(r) for r in self.db.execute('SELECT member,ring_key,proof FROM pq_enrolled WHERE id=? ORDER BY member',(bid,))],
                'votes':[[tag,c,proof.hex(),choice,salt]+([weight] if m.get('profile','').endswith('v2') else []) for tag,c,proof,choice,salt,weight in self.db.execute('SELECT tag,commitment,proof,choice,salt,weight FROM pq_ballots WHERE id=? ORDER BY tag',(bid,))]}

def verify_audit(audit,binary,pin):
    m=audit['manifest'];profile=validate_manifest(m);bid=domain(m).hex();require(bid==audit['id'] and m['verifier_sha256']==pin,'manifest or verifier pin mismatch')
    roster=m['roster'];members=set();keys=set()
    for member,key,sig in audit['enrolled']:
        hx(key,64);require(member in roster and member not in members and key not in keys,'invalid enrollment')
        require(crypt(roster[member],canon({'schema':'ziokt.pq-election-enroll.v1','id':bid,'member':member,'key':key}),sig),'bad enrollment proof');members.add(member);keys.add(key)
    ring=audit['ring'];require(ring==padded_ring(m,keys),'invalid frozen electorate')
    seen=set();votes=[]
    for row in audit['votes']:
        require(len(row)==(6 if profile.endswith('v2') else 5),'invalid audit vote shape');tag,c,p,choice,salt=row[:5];weight=row[5] if len(row)==6 else 1
        require(tag not in seen,'duplicate nullifier');seen.add(tag)
        native(binary,pin,statement(m,ring,tag,c),proof=bytes.fromhex(p))
        if choice is not None:
            require(opening(m,choice,salt,weight)==c,'invalid reveal');votes.append((choice,weight))
        else:require(salt is None and weight==1,'invalid unrevealed vote')
    require(len(seen)<=len(members),'more ballots than enrolled members')
    expected=result_for(m,bid,votes);require(audit['result']==expected,'incorrect tally');return expected
