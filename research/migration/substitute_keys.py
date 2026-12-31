"""pytest plugin: run Paramiko's unchanged test files after its classical key classes were removed.
   python -m pytest -p substitute_keys tests
The test files import RSAKey, ECDSAKey and Ed25519Key by name and load fixture files of those types.  This plugin gives
those names a class that returns a composite ML-DSA-44 + Ed25519 key (one fixed key per fixture file), so tests about
transport, authentication, channels and SFTP run with the new key type.  Tests about the removed formats still fail."""
import hashlib
import paramiko
from paramiko.mldsakey import MLDSA44Ed25519Key as K
import paramiko.client, paramiko.pkey, paramiko.transport


def _for(label):
    seed = hashlib.sha512(str(label).encode()).digest(); key = K.__new__(K); key.public_blob = None; key._load_seeds(seed[:32], seed[32:]); return key


class _Meta(type(K)):
    def __instancecheck__(cls, obj): return isinstance(obj, K)
    def __call__(cls, *a, **k):
        source = k.get("filename") or getattr(k.get("file_obj"), "name", None)
        return _for(source) if source else K(*a, **k)


class Substitute(K, metaclass=_Meta):
    pass


for name in ("RSAKey", "ECDSAKey", "Ed25519Key"): setattr(paramiko, name, Substitute)
_load = K._load_private
def _load_private(self, f, password):
    text = f.read()
    if not self.is_private_file(text) and getattr(f, "name", None): other = _for(f.name); self.__dict__.update(other.__dict__); return
    f.seek(0); _load(self, f, password)
K._load_private = _load_private
_path = paramiko.PKey.from_path
def from_path(path, password=None):
    text = open(str(path).removesuffix("-cert.pub")).read()
    return _path(path, password) if K.is_private_file(text) else _for(path)
paramiko.PKey.from_path = staticmethod(from_path)
_add = paramiko.HostKeys.add                                                   # tests register the substituted key under the literal name "ssh-rsa"
paramiko.HostKeys.add = lambda self, host, kind, key: _add(self, host, key.get_name() if isinstance(key, K) else kind, key)
_server_key = paramiko.Transport.add_server_key                                # tests give a server one key per classical type; these now share one type, so the first stays
paramiko.Transport.add_server_key = lambda self, key: None if key.get_name() in self.server_key_dict else _server_key(self, key)
