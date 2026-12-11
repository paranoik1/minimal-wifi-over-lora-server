from dataclasses import dataclass
from core.packet import Packet



@dataclass
class LoRaConfig:
    sf: int | None = None
    # Bandwidth - в кГц
    bw: float | None = None
    # Coding Rate - принимает значение (знаменательно - числитель, 8 -4 = 1 (соответствует cr - 4/8))
    cr: int | None = None

    # Не все модули могут его менять
    preambule_length: int | None = None 
    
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

    def wait_transmit(self, length_payload_transmiting: int) -> None:
        raise NotImplementedError
