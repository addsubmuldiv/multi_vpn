from dataclasses import dataclass,asdict,field
import ipaddress,json,pathlib,sys,threading,uuid,os
from .affinity import SharedAdapter

@dataclass
class Profile:
    name:str='新连接'
    host:str=''
    port:int=443
    username:str=''
    pin:str=''
    id:str=field(default_factory=lambda:uuid.uuid4().hex)
    legacy_udp:bool=True
    mtu:int=1400
    auto_mtu:bool=False

def config_dir():
    if os.environ.get('MULTIVPN_DATA_DIR'):
        p=pathlib.Path(os.environ['MULTIVPN_DATA_DIR']);p.mkdir(parents=True,exist_ok=True);return p
    if sys.platform=='win32':base=pathlib.Path(os.environ.get('APPDATA',pathlib.Path.home()))
    else:base=pathlib.Path.home()/'Library'/'Application Support'
    p=base/'MultiVPN';p.mkdir(parents=True,exist_ok=True);return p

class Store:
    def __init__(self):self.path=config_dir()/'profiles.json'
    def load(self):
        if not self.path.exists():return []
        return [Profile(**p) for p in json.loads(self.path.read_text(encoding='utf-8'))]
    def save(self,profiles):
        temp=self.path.with_suffix('.tmp')
        temp.write_text(json.dumps([asdict(p) for p in profiles],ensure_ascii=False,indent=2),encoding='utf-8')
        temp.replace(self.path)
    def password(self,profile):
        import keyring
        return keyring.get_password('MultiVPN',profile.id) or ''
    def save_password(self,profile,password):
        import keyring
        keyring.set_password('MultiVPN',profile.id,password)
    def delete_password(self,profile):
        import keyring
        try:keyring.delete_password('MultiVPN',profile.id)
        except keyring.errors.PasswordDeleteError:pass

class RouteRegistry:
    def __init__(self):
        self.lock=threading.Lock();self.active={};self.host_only=set()
        self.groups={}
    def acquire(self,owner,routes,*,host_only=False,gateway=None):
        networks=[ipaddress.IPv4Network(r) for r in routes]
        if not networks:raise RuntimeError('网关未下发可用内网路由')
        if host_only and any(n.prefixlen!=32 for n in networks):raise ValueError('仅支持单个主机地址')
        if any(n.prefixlen==0 for n in networks):raise RuntimeError('首版仅支持内网分流，不接管默认路由')
        with self.lock:
            group=None
            for other,existing in self.active.items():
                if other==owner:continue
                # Only explicitly selected hosts may override a wider route.
                if host_only or other in self.host_only:
                    if set(networks).intersection(existing):raise RuntimeError('目标 IP 已由另一条 VPN 单独接管')
                elif gateway and self.groups.get(other,(None,))[0]==gateway and networks==existing:
                    group=self.groups[other][1]
                elif any(a.overlaps(b) for a in networks for b in existing):
                    raise RuntimeError('与另一条 VPN 网段重叠，请使用「指定 IP 连接」')
            self.active[owner]=networks
            if host_only:self.host_only.add(owner)
            else:self.host_only.discard(owner)
            if gateway and not host_only:
                group=group or SharedAdapter()
                self.groups[owner]=(gateway,group)
                return group
    def release(self,owner):
        with self.lock:
            self.active.pop(owner,None)
            self.host_only.discard(owner)
            self.groups.pop(owner,None)
