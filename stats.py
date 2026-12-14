
"""stats.py: count what the packets show, and write the summary at the end of a capture.

Done for you: Stats.__init__(), scans() and report(). Yours: TODO 5, Stats.add(). Run "python check.py"
after it.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone

from packets import ACK, FIN, RST, SYN, Packet

FLAG_ORDER = ['SYN', 'SYN-ACK', 'RST', 'FIN']


def size_text(n: int) -> str:
    """1234 gives '1.2 KB'."""
    if n < 1024:
        return f'{n:,} bytes'
    return f'{n / 1024:,.1f} KB' if n < 1024 ** 2 else f'{n / 1024 ** 2:,.1f} MB'


def port_list(ports: list[int], show: int = 6) -> str:
    text = ', '.join(str(p) for p in ports[:show])
    return text + (f' and {len(ports) - show} more' if len(ports) > show else '')


class Stats:
    def __init__(self):
        self.packets = 0
        self.bytes = 0
        self.first = None
        self.last = None
        self.links = Counter()
        self.vlans = Counter()
        self.protocols = Counter()
        self.talkers = Counter()
        self.ports = Counter()
        self.flags = Counter()
        self.unusual = Counter()
        self.syn_ports = defaultdict(set)

    # TODO 5: count each packet
    def add(self, p: Packet) -> None:
        """Count one decoded packet and update the capture statistics."""

        # Total packet count and total bytes
        self.packets += 1
        self.bytes += p.length

        # Keep the earliest and latest packet times
        if self.first is None or p.time < self.first:
            self.first = p.time

        if self.last is None or p.time > self.last:
            self.last = p.time

        # Count the type of frame
        self.links[p.link] += 1

        # Count VLAN tags when present
        if p.eth is not None and p.eth.vlan is not None:
            self.vlans[p.eth.vlan] += 1

        # Count IPv4 protocols and bytes sent by each source
        if p.ip is not None:
            self.protocols[p.kind] += 1
            self.talkers[p.ip.src] += p.length

            if not p.ip.checksum_ok:
                self.unusual['IPv4 checksum wrong'] += 1

            if p.ip.more_fragments or p.ip.frag_offset != 0:
                self.unusual['fragment'] += 1

        # Count packets that were not fully captured
        if p.captured < p.length:
            self.unusual['cut short'] += 1

        # Count malformed packets
        if p.error:
            self.unusual['malformed'] += 1

        # Count TCP and UDP service ports
        transport = p.tcp if p.tcp is not None else p.udp

        if transport is not None:
            service_port = min(transport.src_port, transport.dst_port)
            self.ports[(p.kind, service_port)] += 1

        # Count TCP flags and detect possible port scans
        if p.tcp is not None:
            flags = p.tcp.flags

            if flags & SYN:
                if flags & ACK:
                    self.flags['SYN-ACK'] += 1
                else:
                    self.flags['SYN'] += 1

                    if p.ip is not None:
                        self.syn_ports[(p.ip.src, p.ip.dst)].add(
                            p.tcp.dst_port
                        )

            if flags & RST:
                self.flags['RST'] += 1

            if flags & FIN:
                self.flags['FIN'] += 1

    def scans(self, min_ports: int = 10) -> list[tuple[str, str, list[int]]]:
        """(source, destination, ports) for each source that sent bare SYNs to at least min_ports different
        ports of one destination: the mark of a port scan. A browser opens many connections too, but to one
        or two ports. Most ports first."""
        found = [(src, dst, sorted(ports)) for (src, dst), ports in self.syn_ports.items()
                 if len(ports) >= min_ports]
        return sorted(found, key=lambda s: (-len(s[2]), s[0], s[1]))

    def report(self, names: dict | None = None, top: int = 5, read: int | None = None,
               matching: str = '') -> str:
        """The summary, as lines of text. names maps addresses to names learned from DNS answers."""
        names = names or {}
        title = 'Summary' + (f' of the packets that match {matching}' if matching else '')
        if not self.packets:
            return f'{title}\n  Packets    none' + (f' of {read:,} read' if read else '')
        lines = [title,
                 f'  Packets    {self.packets:,}' + (f' of {read:,} read' if read and read != self.packets else '')
                 + f', {size_text(self.bytes)} on the wire, over {self.last - self.first:,.1f} seconds',
                 f'  Started    {datetime.fromtimestamp(self.first, timezone.utc):%Y-%m-%d %H:%M:%S} UTC',
                 '  Carrying   ' + ', '.join(f'{name} {n}' for name, n in self.links.most_common())]
        if self.vlans:
            lines.append('  VLANs      ' + ', '.join(f'VLAN {v}: {n}' for v, n in sorted(self.vlans.items())))
        if self.protocols:
            lines.append('  In IPv4    ' + ', '.join(f'{name} {n}' for name, n in self.protocols.most_common()))
        if self.ports:
            lines.append('  Top ports  ' + ', '.join(f'{port}/{kind} {n}'
                                                     for (kind, port), n in self.ports.most_common(top)))
        if self.flags:
            lines.append('  TCP flags  ' + ', '.join(f'{f} {self.flags[f]}' for f in FLAG_ORDER if self.flags[f]))
        if self.talkers:
            lines.append('  Top talkers, by bytes sent')
            for addr, n in self.talkers.most_common(top):
                lines.append(f'    {addr:<16}{size_text(n):>10}  {names.get(addr, "")}'.rstrip())
        lines.append('  Unusual    ' + (', '.join(f'{what} {n}' for what, n in self.unusual.most_common())
                                        or 'nothing'))
        for src, dst, ports in self.scans():
            lines.append(f'  Port scan? {src} sent SYNs to {len(ports)} ports of {dst}: {port_list(ports)}')
        return '\n'.join(lines)
