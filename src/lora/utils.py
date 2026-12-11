import math

def calculate_time_on_air(
    sf: int, 
    bw: int, 
    preamble_length: int, 
    payload_len: int, 
    cr: int, 
    crc: int = 1, 
    implicit_header: int = 0, 
    de: int = 0
) -> float:
    """
    Рассчитывает время нахождения пакета в эфире (Time on Air) для LoRa.
    
    :param sf: Spreading Factor (например, 7-12)
    :param bw: Bandwidth в кГц (например, 125, 250, 500)
    :param preamble_length: Длина преамбулы в символах (обычно 8)
    :param payload_len: Размер полезной нагрузки (PL) в байтах
    :param cr: Coding Rate (1 для 4/5, 2 для 4/6, 3 для 4/7, 4 для 4/8)
    :param crc: Наличие CRC (1 - включен, 0 - выключен)
    :param implicit_header: Implicit Header (1 - включен, 0 - выключен)
    :param de: Low Data Rate Optimize (1 - включен, 0 - выключен). 
               Обычно DE=1, если SF >= 11 и BW == 125.
    :return: Время в секундах
    """
    
    # Переводим BW из кГц в Гц для получения времени в секундах
    bw_hz = bw * 1000
    
    # Время одного символа (T_sym)
    t_sym = (2 ** sf) / bw_hz
    
    # Время преамбулы (T_preamble)
    t_preamble = (preamble_length + 4.25) * t_sym
    
    # Расчет количества символов полезной нагрузки (n_payload)
    # Формула: 8 + max(ceil((8PL - 4SF + 28 + 16CRC - 20IH) / (4(SF - 2DE))) * (CR + 4), 0)
    numerator = 8 * payload_len - 4 * sf + 28 + 16 * crc - 20 * implicit_header
    denominator = 4 * (sf - 2 * de)
    
    # Считаем часть в скобках
    if numerator < 0:
        # Если числитель отрицательный, max(..., 0) сделает результат 0
        payload_symbols_part = 0
    else:
        payload_symbols_part = math.ceil(numerator / denominator) * (cr + 4)
        
    n_payload = 8 + max(payload_symbols_part, 0)
    
    # Общее время в эфире
    t_air = t_preamble + n_payload * t_sym
    
    return t_air
