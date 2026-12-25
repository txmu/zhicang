"""Native encrypted Ziokt mail envelopes and an idempotent ciphertext-only inbox."""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
from contextlib import closing
from pathlib import Path
import re
import secrets
import sqlite3
import time

from .pq_cli import load_private, read_json, write_json
from .pq_policy import digest, identifier, keys, open_object, require, seal, sign
from .pq_services import ServicePolicy, private_database
from .protocol import encoded, secure_read, strict_json

MAX_MAIL = capacity("PQ_MAIL_MAX_MAIL", 2 * 1024 * 1024)
SCHEMA = 'ziokt.pq-mail.v1'
TTL = 7 * 86400


def content(subject, body, attachments):
    require(type(subject) is str and len(subject) <= 512 and type(body) is str, 'invalid message text')
    require(type(attachments) is list and len(attachments) <= 16, 'invalid attachment list')
    for item in attachments:
        require(type(item) is dict and set(item) == {'name','data'}
                and type(item['name']) is str and 0 < len(item['name']) <= 128 and
                not any(x in item['name'] for x in ('/', '\\', '\0'))
                and type(item['data']) is str and len(item['data']) <= MAX_MAIL
                and re.fullmatch(r'(?:[a-f0-9]{2})*', item['data']), 'invalid inline attachment')
    out = {'subject':subject,'body':body,'attachments':attachments}
    require(len(encoded(out)) <= MAX_MAIL, 'message exceeds private payload budget')
    return out


class NativeMail:
    def __init__(self, config):
        require(type(config) is dict and set(config) == {'network','state','policy','mailboxes'},
                'native mail requires network, state, policy and mailbox directory')
        self.network = identifier(config['network'])
        self.policy = ServicePolicy(config['policy'], self.network, 'mail')
        state = Path(config['state'])
        require(state.is_absolute(), 'absolute native mail database path required')
        self.state = state
        self.mailboxes = config['mailboxes']
        require(type(self.mailboxes) is dict and len(self.mailboxes) <= 4096, 'invalid mailbox directory')
        for mailbox, entry in self.mailboxes.items():
            identifier(mailbox)
            require(type(entry) is dict and set(entry) == {'key','pin'} and Path(entry['key']).is_absolute()
                    and type(entry['pin']) is str and re.fullmatch('[a-f0-9]{96}', entry['pin']),
                    'mailbox requires a locally pinned KEM key')
        with closing(self._connect()) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS pq_mail (id TEXT PRIMARY KEY, recipient TEXT, digest TEXT, '
                       'envelope BLOB, received INTEGER)')

    def _connect(self):
        return private_database(self.state)

    def prepare(self, sender, recipient, subject, body, attachments, pq_private, classical_private, *, now=None):
        now = int(time.time()) if now is None else now
        policy, revoked = self.policy.store.current()
        credential = self.policy.lookup(sender)
        require(sender not in revoked and credential.valid_from <= now < credential.expires,
                'sender not active')
        require(recipient in self.mailboxes, 'missing recipient KEM grant')
        entry = self.mailboxes[recipient]
        _, _, kem = keys()
        public = getattr(kem, f'MLKEM{policy.suite()[1]}PublicKey').from_public_bytes(
            secure_read(Path(entry['key']),2048,private=None))
        msgid = secrets.token_hex(32)
        message = {'schema':SCHEMA,'id':msgid,'network':self.network,'from':sender,
                   'to':recipient,'timestamp':now,'encrypted':seal(
                       policy,'mail',msgid,public,entry['pin'],encoded(content(subject,body,attachments)))}
        return {'message':message,'proof':sign(policy,credential,'deliver',encoded(message),pq_private,classical_private)}

    def accept(self, envelope, *, now=None):
        now = int(time.time()) if now is None else now
        try:
            require(type(envelope) is dict and set(envelope) == {'message','proof'}, 'invalid native mail envelope')
            msg = envelope['message']
            require(type(msg) is dict and set(msg) == {'schema','id','network','from','to','timestamp','encrypted'}
                    and msg['schema'] == SCHEMA and msg['network'] == self.network
                    and type(msg['id']) is str and re.fullmatch('[a-f0-9]{64}',msg['id'])
                    and type(msg['timestamp']) is int and now-TTL <= msg['timestamp'] <= now+60,
                    'native mail outside its domain or acceptance window')
            recipient = self.mailboxes.get(identifier(msg['to']))
            crypt = msg['encrypted']
            require(recipient and type(crypt) is dict and set(crypt) == {'header','nonce','ciphertext'}
                    and type(crypt['header']) is dict, 'missing native mail ciphertext or registered recipient')
            header = crypt['header']
            active, revoked = self.policy.store.current()
            levels = {768:1088,1024:1568}
            kem = active.suite()[1]
            from .pq_policy import from_hex
            require(set(header) == {'schema','network','scope','object','kem','recipient','encapsulation'}
                    and (header['schema'],header['network'],header['scope'],header['object'],header['kem'],header['recipient'])
                    == ('ziokt.pq-private-object.v1',self.network,'mail',msg['id'],kem,recipient['pin'])
                    and len(from_hex(header['encapsulation'],1568)) == levels[kem]
                    and len(from_hex(crypt['nonce'],12)) == 12
                    and len(from_hex(crypt['ciphertext'],MAX_MAIL+16)) >= 16, 'message ciphertext policy mismatch')
            raw = encoded(envelope)
            require(len(raw) <= MAX_MAIL*2+32768, 'message exceeds envelope budget')
            self.policy.authorize(msg['from'],'deliver',encoded(msg),envelope['proof'],now,snapshot=(active,revoked))
            commitment = digest(raw)
            with closing(self._connect()) as db, db:
                db.execute('BEGIN IMMEDIATE')
                old = db.execute('SELECT digest FROM pq_mail WHERE id=?',(msg['id'],)).fetchone()
                require(not old or old[0] == commitment, 'conflicting mail message identity')
                if not old:
                    db.execute('INSERT INTO pq_mail VALUES(?,?,?,?,?)',(msg['id'],msg['to'],commitment,raw,now))
        except (TypeError, ValueError, KeyError):
            self.policy.report('rejected')
            raise
        if not old:
            self.policy.report('encrypted')
        return {'id':msg['id'],'duplicate':bool(old)}

    def open(self, msgid, private):
        require(type(msgid) is str and re.fullmatch('[a-f0-9]{64}',msgid), 'invalid message identity')
        with closing(self._connect()) as db:
            row = db.execute('SELECT digest,envelope FROM pq_mail WHERE id=?',(msgid,)).fetchone()
        require(row and digest(row[1]) == row[0], 'unknown or corrupted accepted mail')
        envelope = strict_json(row[1],MAX_MAIL*2+32768,string_limit=MAX_MAIL*2+32)
        encrypted = envelope['message']['encrypted']
        from .pq_policy import Policy
        profile = {768:'PQ Standard',1024:'PQ High'}.get(encrypted['header']['kem'])
        raw = open_object(Policy(self.network,1,profile),'mail',msgid,private,encrypted)
        value = strict_json(raw,MAX_MAIL,string_limit=MAX_MAIL)
        return content(value['subject'],value['body'],value['attachments'])


def register(sub):
    for operation, fields in (
        ('pq-prepare',('input','key','output')),
        ('pq-receive',('input',)),
        ('pq-open',('key','output')),
    ):
        command = sub.add_parser(operation,help='native signed and encrypted Ziokt mail')
        for field in fields:
            command.add_argument('--'+field,type=Path,required=True)
        if operation == 'pq-prepare':
            command.add_argument('--sender',required=True)
            command.add_argument('--recipient',required=True)
        elif operation == 'pq-open':
            command.add_argument('--id',required=True)


def execute(args, config):
    mailbox = NativeMail(config)
    if args.mail_action == 'pq-prepare':
        data = read_json(args.input, MAX_MAIL)
        pair = read_json(args.key,private=True)
        pq = load_private(pair['pq'].encode())
        ed = load_private(pair['classical'].encode()) if pair['classical'] else None
        envelope = mailbox.prepare(args.sender,args.recipient,data['subject'],data['body'],
                                   data.get('attachments',[]),pq,ed)
        write_json(args.output,envelope)
        return {'id':envelope['message']['id']}
    if args.mail_action == 'pq-receive':
        return mailbox.accept(read_json(args.input,MAX_MAIL*2+32768))
    private = load_private(secure_read(args.key,16384))
    write_json(args.output,mailbox.open(args.id,private))
    return {'id':args.id}
