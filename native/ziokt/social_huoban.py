"""Opt-in Python board, trusted MCP account mapping; not an Internet login service."""
import secrets
from .ufs_protocols import native
class LocalBoard:
    def __init__(self,accounts):
        native()
        from dcpm_huoban import EnhancedHuoBanMessageBoard
        self.board=EnhancedHuoBanMessageBoard()
        if not isinstance(accounts,dict) or not 1<=len(accounts)<=64 or len(set(accounts.values()))!=len(accounts):raise ValueError('explicit unique board accounts')
        for name in accounts.values():self.board.register_user(name,secrets.token_urlsafe(32))
        self.accounts=dict(accounts)
    def call(self,current,owner,action,args):
        name=current.get(owner)
        if name is None or self.accounts.get(owner)!=name:raise PermissionError('native board delegation missing or changed; restart required')
        user=self.board.users[name]
        self.board._member(user)
        if action=='list':
            rows=self.board.messages+list(self.board.view_private_messages(user))
            return {'items':[{'id':m.id,'author':m.user.name,'text':m.text,'timestamp':m.time.isoformat()} for m in sorted(rows,key=lambda m:m.time)[-16:]],'local_only':True}
        if action=='profile':return {'profile':dict(user.profile)}
        if action=='profile.update':return {'profile':self.board.update_profile(user,**args)}
        if action=='post':m=self.board.post_message(user,args['text']);self.board.messages[:]=self.board.messages[-256:];self.board.private_messages[name]=self.board.private_messages.get(name,[])[-256:];return {'id':m.id,'posted':True}
        if action=='private':
            recipient=self.board.users[args['target']];m=self.board.send_private_message(user,recipient,args['text']);self.board.private_messages[recipient.name]=self.board.private_messages[recipient.name][-256:];return {'id':m.id,'posted':True}
        raise ValueError('unknown operation')
