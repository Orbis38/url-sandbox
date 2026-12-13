'''
    __G__ = "(G)bd249ce4"
    box -> sniffer
'''

from scapy.all import Ether, conf, get_if_hwaddr, AsyncSniffer
from binascii import hexlify
from netifaces import ifaddresses, AF_INET, AF_LINK
from multiprocessing import Process, Event
from datetime import datetime
from json import JSONEncoder, dumps as jdumps, loads as jloads
from threading import Lock, Event as ThreadEvent


class ComplexEncoder(JSONEncoder):
    '''
    this will be used to encode objects
    '''

    def default(self, obj):
        '''
        override default
        '''
        if not isinstance(obj, str):
            return str(obj)
        return JSONEncoder.default(self, obj)


class QSniffer():
    def __init__(self, parsed=None, filter=None, interface=None, analyzer_db=None):
        self.current_ip = ifaddresses(interface)[AF_INET][0]['addr'].encode('utf-8')
        self.current_mac = ifaddresses(interface)[AF_LINK][0]['addr'].encode('utf-8')
        self.filter = filter
        self.interface = interface
        self.method = "ALL"
        self.task = parsed['task']
        self.logs = analyzer_db.table('sniffer_table')
        self.pending = []
        self.stop_event = Event()

    def flush_packets(self):
        with self.pending_lock:
            packets, self.pending = self.pending, []
        if packets:
            # one JSON round trip per batch (it turns scapy field objects into plain values)
            try:
                rows = jloads(jdumps(packets, cls=ComplexEncoder))
            except (TypeError, ValueError):
                rows = []
                for packet in packets:  # keep every packet that can be encoded
                    try:
                        rows.append(jloads(jdumps(packet, cls=ComplexEncoder)))
                    except (TypeError, ValueError):
                        pass
            self.logs.insert_multiple(rows)

    def add_packet(self, packet):
        with self.pending_lock:
            self.pending.append(packet)
            if len(self.pending) >= 128:
                self.flush_event.set()

    def get_layers(self, packet):
        try:
            yield packet.name
            while packet.payload:
                packet = packet.payload
                yield packet.name
        except BaseException:
            pass

    def scapy_sniffer_main(self):
        _q_s = self
        self.pending_lock = Lock()
        self.flush_event = ThreadEvent()

        # the interface MAC never changes during a capture: look it up once, not per packet
        own_mac = get_if_hwaddr(conf.iface).lower()

        def capture_logic(packet):
            hex_payloads, _fields = {}, {}
            _layers = list(self.get_layers(packet))

            try:
                if _q_s.method == "ALL":
                    # only incoming packets - hmmmm
                    received = False
                    if packet.haslayer(Ether) and packet[Ether].dst == own_mac:
                        if packet[Ether].src != own_mac:
                            for layer in _layers:
                                try:
                                    _fields[layer] = packet[layer].fields
                                    if "load" in _fields[layer]:
                                        hex_payloads[layer] = hexlify(_fields[layer]["load"])
                                        received = True
                                except Exception as e:
                                    pass
                            _q_s.add_packet({'type': 'received', 'time': datetime.now().isoformat(), 'ip': _q_s.current_ip, 'mac': _q_s.current_mac, 'layers': _layers, 'fields': _fields, "payload": hex_payloads})
                    if not received and packet.haslayer(Ether) and packet[Ether].src == own_mac:
                        for layer in _layers:
                            try:
                                _fields[layer] = packet[layer].fields
                                if "load" in _fields[layer]:
                                    hex_payloads[layer] = hexlify(_fields[layer]["load"])
                            except Exception as e:
                                pass
                        _q_s.add_packet({'type': 'sent', 'time': datetime.now().isoformat(), 'ip': _q_s.current_ip, 'mac': _q_s.current_mac, 'layers': _layers, 'fields': _fields, "payload": hex_payloads})
            except BaseException:
                pass

        # an empty filter means everything: passing None skips compiling it, which would need
        # libpcap or tcpdump in the image
        capture = AsyncSniffer(filter=self.filter or None, iface=self.interface, prn=capture_logic, store=False)
        capture.start()
        try:
            while not self.stop_event.is_set():
                self.flush_event.wait(timeout=1)
                self.flush_event.clear()
                self.flush_packets()
        finally:
            if capture.running:
                capture.stop()
            self.flush_packets()

    def run_sniffer(self, process=False):
        if process:
            self.sniffer = Process(name='QBSniffer', target=self.scapy_sniffer_main)
            self.sniffer.start()
        else:
            self.scapy_sniffer_main()

    def kill_sniffer(self, process=False):
        if process:
            self.stop_event.set()
            self.sniffer.join(timeout=3)
            if self.sniffer.is_alive():
                try:
                    # the sniffer runs as root while this process may have dropped privileges
                    self.sniffer.terminate()
                    self.sniffer.join(timeout=3)
                except OSError:
                    pass
