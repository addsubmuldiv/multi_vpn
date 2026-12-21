from collections import deque
import ipaddress
import struct
import pytest

from multi_vpn.model import Profile, RouteRegistry
from multi_vpn.wire import checksum, icmp_echo

A, B, SERVER = '192.0.2.240', '192.0.2.241', '203.0.113.248'
GATEWAY = ('vpn.test', 443, 'pin')
ROUTES = [SERVER + '/32']


def tcp(src, dst, sport=50000, dport=22, flags=2, seq=123, ack=0, payload=b''):
    addresses = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed
    body = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + payload
    pseudo = addresses + struct.pack('!HH', 6, len(body))
    body = body[:16] + struct.pack('!H', checksum(pseudo + body)) + body[18:]
    head = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(body), 1, 0x4000, 64, 6, 0) + addresses
    return head[:10] + struct.pack('!H', checksum(head)) + head[12:] + body


class Adapter:
    name, index, closed = 'test', 1, False

    def __init__(self):
        self.tx, self.rx = deque(), []

    def read(self):
        return self.tx.popleft() if self.tx else None

    def write(self, packet):
        self.rx.append(packet)
        return True

    def close(self):
        self.closed = True


def pair():
    device = Adapter()
    registry = RouteRegistry()
    def connect(vip):
        profile = Profile(username=vip)
        group = registry.acquire(profile.id, ROUTES, gateway=GATEWAY)
        return group.attach(profile, vip, 1400, [], lambda: device, lambda msg: None)
    return device, connect(A), connect(B)


@pytest.mark.parametrize('reject', [True, False])
def test_retransmission_learns_service_and_preserves_stream(reject):
    dev, a, b = pair()
    syn = tcp(A, SERVER)
    dev.tx.append(syn)
    assert a.read() == syn and b.read() is None
    if reject:
        a.write(tcp(SERVER, A, 22, 50000, 20, 0, 124))
        assert not dev.rx
    dev.tx.append(syn)
    assert a.read() is None and b.read() == tcp(B, SERVER)
    a.write(tcp(SERVER, A, 22, 50000, 18, 700, 124))
    b.write(tcp(SERVER, B, 22, 50000, 18, 700, 125))
    assert not dev.rx
    b.write(tcp(SERVER, B, 22, 50000, 18, 700, 124))
    assert dev.rx == [tcp(SERVER, A, 22, 50000, 18, 700, 124)]
    dev.tx.extend([tcp(A, SERVER, 50001), tcp(A, SERVER, 50002, 443)])
    assert a.read() == tcp(A, SERVER, 50002, 443)
    assert b.read() == tcp(B, SERVER, 50001)
    a.close()
    assert not dev.closed
    dev.tx.append(tcp(A, SERVER, flags=24, seq=124, ack=701, payload=b'hello'))
    assert b.read() == tcp(B, SERVER, flags=24, seq=124, ack=701, payload=b'hello')
    b.write(tcp(SERVER, B, 22, 50000, 24, 701, 129, b'ok'))
    assert dev.rx[-1] == tcp(SERVER, A, 22, 50000, 24, 701, 129, b'ok')
    dev.tx.append(icmp_echo(A, SERVER))
    assert b.read() == icmp_echo(B, SERVER)
    b.close()
    assert dev.closed


def test_disconnect_never_replays_established_data_to_other_account():
    dev, a, b = pair()
    dev.tx.extend([tcp(A, SERVER)] * 2)
    assert a.read() and a.read() is None and b.read()
    b.write(tcp(SERVER, B, 22, 50000, 18, 700, 124))
    b.close()
    dev.tx.extend([tcp(A, SERVER, flags=24, payload=b'private'), tcp(A, SERVER, 50001)])
    assert a.read() == tcp(A, SERVER, 50001)


def test_isolation_and_config_mismatch():
    registry = RouteRegistry()
    group = registry.acquire('one', ROUTES, gateway=GATEWAY)
    for gateway in (('vpn.test', 444, 'pin'), ('other', 443, 'pin'), ('vpn.test', 443, 'other')):
        with pytest.raises(RuntimeError):
            registry.acquire('two', ROUTES, gateway=gateway)
    with pytest.raises(RuntimeError):
        registry.acquire('two', ['203.0.113.0/24'], gateway=GATEWAY)
    port = group.attach(Profile(username='a'), A, 1400, [], Adapter, print)
    for user, mtu, dns in (('a', 1400, []), ('b', 1300, []), ('b', 1400, [B])):
        with pytest.raises(RuntimeError):
            group.attach(Profile(username=user), B, mtu, dns, Adapter, print)
    port.close()


def test_expired_preference_does_not_migrate_existing_stream():
    dev, a, b = pair()
    a.group.clock = lambda: 1
    dev.tx.extend([tcp(A, SERVER)] * 2)
    assert a.read() and a.read() is None and b.read()
    b.write(tcp(SERVER, B, 22, 50000, 18, 700, 124))
    a.group.clock = lambda: 602
    dev.tx.extend([tcp(A, SERVER, flags=16), tcp(A, SERVER, 50001)])
    assert a.read() == tcp(A, SERVER, 50001)
    assert b.read() == tcp(B, SERVER, flags=16)


def test_bad_checksum_and_both_refusals_do_not_teach_preference():
    dev, a, b = pair()
    dev.tx.extend([tcp(A, SERVER)] * 2)
    assert a.read() and a.read() is None and b.read()
    reply = tcp(SERVER, B, 22, 50000, 18, 700, 124)
    b.write(reply[:-1] + b'\x01')
    assert not dev.rx
    b.write(tcp(SERVER, B, 22, 50000, 20, 0, 124))
    assert dev.rx == [tcp(SERVER, A, 22, 50000, 20, 0, 124)]
    dev.tx.append(tcp(A, SERVER, 50001))
    assert a.read() == tcp(A, SERVER, 50001)


def test_before_join_and_fast_open_stay_on_original_account():
    dev, a, b = pair()
    existing = tcp(A, SERVER, flags=24, payload=b'existing')
    tfo = tcp(A, SERVER, 50001, payload=b'early')
    dev.tx.extend([existing, tfo, tcp(A, SERVER, 50001)])
    assert a.read() == existing
    assert a.read() == tfo
    assert a.read() == tcp(A, SERVER, 50001)
    assert b.read() is None
