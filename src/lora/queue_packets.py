import threading
from queue import Empty, Queue

from core.packet import Packet


class SendedPacketsBroadcaster:
    def __init__(self):
        self.stop_flag = threading.Event()
        self.sended_pkts: Queue[Packet] = Queue()
        self.subscribers: dict[tuple[int, int], Queue[Packet]] = {}

        self.worker_thread = threading.Thread(target=self.worker, daemon=True)
        self.worker_thread.start()

    def push(self, pkt: Packet):
        self.sended_pkts.put_nowait(pkt)

    def subscribe(self, user_id: int, session_id: int) -> Queue[Packet]:
        queue: Queue[Packet] = Queue()
        key = user_id, session_id
        if key in self.subscribers:
            raise KeyError("Ключ существует")
        
        self.subscribers[key] = queue
        return queue
    
    def unsubscribe(self, user_id: int, session_id: int):
        key = user_id, session_id
        if key not in self.subscribers:
            raise KeyError("Ключа не существует")

        del self.subscribers[key]

    def stop_worker(self):
        self.stop_flag.set()
    
    def worker(self):
        while not self.stop_flag.is_set():
            try:
                pkt = self.sended_pkts.get(timeout=4)
                key = pkt.user_id, pkt.session_id
                queue = self.subscribers.get(key)
                if queue:
                    queue.put_nowait(pkt)
            except Empty:
                pass


received_packets: Queue[Packet] = Queue()
send_packets: Queue[Packet] = Queue()
sended_packets_broadcaster = SendedPacketsBroadcaster()
