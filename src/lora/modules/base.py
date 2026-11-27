from dataclasses import dataclass
from core.packet import Packet



@dataclass
class LoRaConfig:
    sf: int | None = None
    bw: float | None = None
    cr: int | None = None
    
    # У некоторых модулей может быть за ранее предустановленные комбинации sf/bw/cr, данный параметр позволяет его менять
    level_air_rate: int | None = None
    
    freq: float | None = None
    power_dbm: int | None = None


class LoRaModuleBase:
    def read_packet(self) -> Packet | None:
        raise NotImplementedError

    def send_packet(self, packet: Packet) -> bool:
        raise NotImplementedError
    
    def detect_receive_packet(self) -> bool:
        raise NotImplementedError

    def configure(self, config: LoRaConfig) -> None:
        raise NotImplementedError
