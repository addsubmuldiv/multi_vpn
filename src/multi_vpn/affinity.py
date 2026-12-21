"""One OS adapter, independent authenticated tunnels, TCP handshake affinity."""
from collections import OrderedDict, deque
from dataclasses import dataclass
import ipaddress
import struct
import threading
import time

from .wire import checksum

SYN, RST, ACK = 2, 4, 16


def _translate(packet, offset, address):
    """Replace one IPv4 address and adjust transport pseudo-header checksums."""
    old = packet[offset:offset+4]
    if old == address:
        return packet
    ihl = (packet[0] & 15) * 4
    result = bytearray(packet)
    result[offset:offset+4] = address
    result[10:12] = b'\0\0'
    struct.pack_into('!H', result, 10, checksum(result[:ihl]))
    if packet[9] in (6, 17) and not int.from_bytes(packet[6:8], 'big') & 0x1fff:
        pos = ihl + (16 if packet[9] == 6 else 6)
        if len(packet) < pos + 2:
            return None
        value = int.from_bytes(packet[pos:pos+2], 'big')
        if value or packet[9] == 6:
            # RFC 1624, using the two changed 16-bit words.
            total = (value ^ 65535) + 131070 - sum(struct.unpack('!HH', old)) + sum(struct.unpack('!HH', address))
            while total >> 16:
                total = (total & 65535) + (total >> 16)
            value = total ^ 65535
            struct.pack_into('!H', result, pos, value or (65535 if packet[9] == 17 else 0))
    return bytes(result)


@dataclass
class Flow:
    owner: int
    seq: int
    attempted: set
    last: float
    payload: int = 0
    established: bool = False
    closing: bool = False


class TunnelPort:
    """Adapter view owned by one Session. Only the first live port reads the OS."""
    def __init__(self, group, number, vip, username, notify):
        self.group = group
        self.number = number
        self.vip = ipaddress.IPv4Address(vip).packed
        self.username = username
        self.notify = notify
        self.queue = deque()
        self.name = group.adapter.name
        self.index = group.adapter.index

    @property
    def read_waitable(self):
        # Secondary sessions use the existing short polling fallback. Never
        # let two threads consume the same Wintun notification.
        if not self.number:
            return getattr(self.group.adapter, 'read_waitable', None)

    def acknowledge_read(self):
        callback = getattr(self.group.adapter, 'acknowledge_read', None)
        if callback:
            return callback()

    def read(self):
        return self.group.read(self)

    def write(self, packet):
        return self.group.write(self, packet)

    def close(self):
        self.group.detach(self)


class SharedAdapter:
    def __init__(self, clock=time.monotonic):
        self.lock = threading.Lock()
        self.clock = clock
        self.ports = {}
        self.adapter = None
        self.serial = 0
        self.flows = OrderedDict()
        self.learned = OrderedDict()

    def attach(self, profile, vip, mtu, dns, factory, notify):
        with self.lock:
            if not self.ports:
                self.local = ipaddress.IPv4Address(vip).packed
                self.mtu, self.dns = mtu, tuple(dns)
                self.adapter = factory()
                self.serial = 0
            else:
                if any(p.username == profile.username for p in self.ports.values()):
                    raise RuntimeError('该网关的同一账号已连接')
                if self.mtu != mtu or self.dns != tuple(dns):
                    raise RuntimeError('同网段自动分流要求两个连接的 MTU 和 DNS 一致')
            port = TunnelPort(self, self.serial, vip, profile.username, notify)
            self.ports[self.serial] = port
            self.serial += 1
            if len(self.ports) > 1:
                for member in self.ports.values():
                    member.notify('同网关多账号已启用 TCP 自动分流')
            return port

    def detach(self, port):
        with self.lock:
            if self.ports.pop(port.number, None) is None:
                return
            port.queue.clear()
            for key, (owner, _) in list(self.learned.items()):
                if owner == port.number:
                    del self.learned[key]
            if not self.ports:
                self.flows.clear()
                self.adapter.close()
                self.adapter = None
            elif len(self.ports) == 1:
                next(iter(self.ports.values())).notify('同网关仅剩当前账号，后续新连接使用当前账号')

    def read(self, port):
        with self.lock:
            if port.queue:
                return port.queue.popleft()
            first = next(iter(self.ports))
            if port.number != first:
                return None
            if self.serial == 1:
                return self.adapter.read()
            for _ in range(32):
                packet = self.adapter.read()
                if packet is None:
                    return None
                if len(packet) < 20 or packet[0] >> 4 != 4 or packet[12:16] != self.local:
                    continue
                owner = first
                if packet[9] == 6:
                    owner = self._outbound(packet, first)
                target = self.ports.get(owner)
                if target is None:
                    continue
                packet = _translate(packet, 12, target.vip)
                if packet is None:
                    continue
                if target is port:
                    return packet
                if len(target.queue) < 1024:
                    target.queue.append(packet)
            return None

    def write(self, port, packet):
        with self.lock:
            if self.serial == 1:
                return self.adapter.write(packet)
            if len(packet) < 20 or packet[16:20] != port.vip:
                return True
            if packet[9] == 6:
                if not self._inbound(packet, port):
                    return True
            elif port.number != next(iter(self.ports)):
                return True
            packet = _translate(packet, 16, self.local)
            return True if packet is None else self.adapter.write(packet)

    @staticmethod
    def _tcp(packet, incoming):
        offset = (packet[0] & 15) * 4
        if offset < 20 or len(packet) < offset + 20 or int.from_bytes(packet[6:8], 'big') & 0x3fff:
            return None
        src, dst, seq, ack, size, flags = struct.unpack_from('!HHIIBB', packet, offset)
        end = offset + (size >> 4) * 4
        if end < offset + 20 or end > len(packet):
            return None
        key = (packet[12:16], src, dst) if incoming else (packet[16:20], dst, src)
        return key, seq, ack, flags, len(packet) - end

    def _outbound(self, packet, first):
        fields = self._tcp(packet, False)
        if not fields:
            return None
        key, seq, _, flags, payload = fields
        now = self.clock()
        flow = self.flows.get(key)
        if flags & (SYN | ACK | RST) == SYN:
            if flow is None or flow.seq != seq or flow.closing or now - flow.last > 120:
                # A new SYN is the only event that may create a binding.
                if len(self.flows) >= 32768:
                    for old_key, old in list(self.flows.items()):
                        if (old.closing or not old.established) and now - old.last > 120:
                            del self.flows[old_key]
                if len(self.flows) >= 32768 and key not in self.flows:
                    return None
                preferred, until = self.learned.get(key[:2], (first, 0))
                owner = preferred if until > now and preferred in self.ports else first
                flow = Flow(owner, seq, {owner}, now, payload)
                self.flows[key] = flow
            elif not flow.established and not payload and not flow.payload:
                # Let the OS decide the retransmission interval. Never copy
                # application data or a TCP Fast Open payload to another account.
                other = next((n for n in self.ports if n not in flow.attempted), None)
                if other is not None:
                    flow.owner = other
                    flow.attempted.add(other)
                elif flow.owner not in self.ports:
                    flow.owner = first
        if flow is None:
            # Existing sockets predating the second login belong to port zero.
            return 0
        flow.last = now
        if flags & (1 | RST):
            flow.closing = True
        self.flows.move_to_end(key)
        return flow.owner

    def _inbound(self, packet, port):
        fields = self._tcp(packet, True)
        if not fields:
            return False
        key, _, ack, flags, _ = fields
        flow = self.flows.get(key)
        if flow is None:
            return port.number == 0
        if port.number != flow.owner:
            return False
        now = self.clock()
        if not flow.established:
            if not flags & ACK or (ack - flow.seq - 1) & 0xffffffff not in (0, flow.payload):
                return False
            if flags & RST:
                # Suppress the first refusal only when another route is available.
                return bool(flow.payload) or not any(n not in flow.attempted for n in self.ports)
            if not flags & SYN:
                return False
            offset = (packet[0] & 15) * 4
            pseudo = packet[12:20] + struct.pack('!HH', 6, len(packet)-offset)
            if checksum(packet[:offset]) or checksum(pseudo + packet[offset:]):
                return False
            flow.established = True
            old = self.learned.get(key[:2])
            self.learned[key[:2]] = (port.number, now + 600)
            self.learned.move_to_end(key[:2])
            if len(self.learned) > 4096:
                self.learned.popitem(last=False)
            if len(self.ports) > 1 and (not old or old[0] != port.number or old[1] <= now):
                port.notify(f'自动分流：{ipaddress.IPv4Address(key[0])}:{key[1]} 握手成功，优先使用此账号')
        flow.last = now
        if flags & (1 | RST):
            flow.closing = True
        self.flows.move_to_end(key)
        return True
