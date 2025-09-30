import os
import requests
import pyshark
import re
import ipaddress
import base64
import math
from collections import Counter, defaultdict
from dotenv import load_dotenv
from langchain_openai import ChatOpenAI
from langchain.agents import AgentExecutor, create_react_agent
from langchain_community.tools import DuckDuckGoSearchRun
from langchain_core.tools import tool
from langchain import hub
import numpy as np
from scipy.stats import entropy


load_dotenv()
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

if not OPENROUTER_API_KEY or not VIRUSTOTAL_API_KEY:
    raise ValueError("Не найдены переменные окружения OPENROUTER_API_KEY или VIRUSTOTAL_API_KEY")


llm = ChatOpenAI(
    model="x-ai/grok-4-fast:free", 
    openai_api_key=OPENROUTER_API_KEY,
    openai_api_base="https://openrouter.ai/api/v1",
    temperature=0,
)

#  инструменты для агента 

@tool
def analyze_pcapng(file_path: str) -> str:
    """
    Проводит комплексный анализ pcapng файла, извлекая IoC из открытого и шифрованного трафика.
    Ищет: HTTP/DNS IoC, метаданные TLS (JA3, SNI) и информацию о прочих TCP/UDP соединениях.
    """
    print(f"🔎 Комплексный анализ файла: {file_path}...")
    iocs = defaultdict(set)
    try:
        cap = pyshark.FileCapture(file_path, override_prefs={'ssl.keylog_file': ''})
        for packet in cap:
            if 'DNS' in packet and hasattr(packet.dns, 'qry_name'): iocs["domains"].add(packet.dns.qry_name)
            if 'HTTP' in packet and hasattr(packet.http, 'request_method'):
                if hasattr(packet.http, 'host'): iocs["domains"].add(packet.http.host)
                if hasattr(packet.http, 'user_agent'): iocs["user_agents"].add(packet.http.user_agent)
            if 'TLS' in packet and hasattr(packet.tls, 'handshake_type'):
                if hasattr(packet.tls, 'ja3'): iocs["tls_ja3_hashes"].add(packet.tls.ja3)
                if hasattr(packet.tls, 'handshake_extensions_server_name'): iocs["domains"].add(packet.tls.handshake_extensions_server_name)
            if 'IP' in packet:
                dst_ip = packet.ip.dst
                if not ipaddress.ip_address(dst_ip).is_private:
                    iocs["public_ips"].add(dst_ip)
                    if 'TCP' in packet: iocs["network_connections"].add(f"TCP -> {dst_ip}:{packet.tcp.dstport}")
                    elif 'UDP' in packet: iocs["network_connections"].add(f"UDP -> {dst_ip}:{packet.udp.dstport}")
        cap.close()
    except Exception as e: return f"Произошла ошибка при анализе файла: {e}"
    if not iocs: return "Значимых сетевых индикаторов не найдено."
    report = "Результаты комплексного анализа трафика:\n"
    if iocs["user_agents"]: report += f"\n[+] HTTP User-Agents: {', '.join(iocs['user_agents'])}"
    if iocs["domains"]: report += f"\n[+] Обнаруженные домены (из DNS, HTTP, TLS SNI): {', '.join(iocs['domains'])}"
    if iocs["public_ips"]: report += f"\n[+] Публичные IP-адреса: {', '.join(iocs['public_ips'])}"
    if iocs["tls_ja3_hashes"]: report += f"\n\n[!!!] Ключевая улика - TLS (JA3) Fingerprints: {', '.join(iocs['tls_ja3_hashes'])}"
    if iocs["network_connections"]: report += f"\n\n[+] Общие сетевые соединения (протокол -> IP:порт): {', '.join(sorted(list(iocs['network_connections'])[:10]))}"
    return report

@tool
def detect_beaconing_traffic(file_path: str) -> str:
    """
    Анализирует временные метки пакетов для обнаружения ритмичного, периодического трафика (beaconing),
    что является сильным индикатором C2-коммуникаций вредоносного ПО (RAT, бэкдоры).
    """
    print("🚦 Поиск C2-маячков (beaconing)...")
    conversations = defaultdict(list)
    try:
        cap = pyshark.FileCapture(file_path)
        for packet in cap:
            if 'IP' in packet and not ipaddress.ip_address(packet.ip.dst).is_private:
                conv_key = f"{packet.ip.src} -> {packet.ip.dst}:{packet[packet.transport_layer].dstport} ({packet.transport_layer})"
                conversations[conv_key].append(float(packet.sniff_timestamp))
        cap.close()
    except Exception as e: return f"Ошибка при анализе на маячки: {e}"
    potential_beacons = []
    for conv, timestamps in conversations.items():
        if len(timestamps) > 5:
            intervals = np.diff(timestamps)
            median_interval = np.median(intervals)
            if median_interval > 1:
                consistent_intervals = np.sum(np.isclose(intervals, median_interval, rtol=0.15))
                if consistent_intervals / len(intervals) > 0.6:
                    potential_beacons.append(f"Обнаружен C2-маячок! Разговор: {conv}. Периодичность: ~{median_interval:.2f} сек. Сигналов: {len(timestamps)}.")
    if not potential_beacons: return "Ритмичного C2-трафика (маячков) не обнаружено."
    return "\n".join(potential_beacons)

@tool
def analyze_dns_anomalies(file_path: str) -> str:
    """
    Анализирует DNS трафик на аномалии: домены с высокой энтропией (признак DGA) и DNS-туннелирование.
    """
    print("🌐 Анализ DNS-аномалий (DGA, туннелирование)...")
    anomalies = []
    queries = defaultdict(int)
    high_entropy_domains = set()

    def shannon_entropy(s):
        if not s: return 0
        p, lns = Counter(s), float(len(s))
        return -sum(count/lns * math.log(count/lns, 2) for count in p.values())

    try:
        cap = pyshark.FileCapture(file_path, display_filter="dns")
        for packet in cap:
            if hasattr(packet.dns, 'qry_name') and packet.dns.qry_name:
                domain = packet.dns.qry_name
                queries[packet.dns.qry_type] += 1
                # Проверка на DGA по энтропии доменного имени
                # Нормальные домены ~2.5-3.5, DGA > 4.0
                if shannon_entropy(domain.split('.')[0]) > 4.2:
                    high_entropy_domains.add(domain)
        cap.close()
    except Exception as e: return f"Ошибка при анализе DNS: {e}"

    if high_entropy_domains:
        anomalies.append(f"Обнаружены домены с высокой энтропией (подозрение на DGA): {', '.join(list(high_entropy_domains)[:5])}")
    # Проверка на DNS-туннелирование по большому кол-ву TXT/CNAME запросов
    if queries.get('TXT', 0) > 20 or queries.get('CNAME', 0) > 50:
         anomalies.append(f"Подозрительно большое количество DNS-запросов (TXT: {queries.get('TXT', 0)}, CNAME: {queries.get('CNAME', 0)}), возможно DNS-туннелирование.")

    if not anomalies: return "Значимых DNS-аномалий не обнаружено."
    return "\n".join(anomalies)

@tool
def analyze_payload_entropy(file_path: str) -> str:
    """
    Анализирует энтропию полезной нагрузки (payload) в TCP/UDP разговорах.
    Высокая энтропия (>7.5) - сильный признак зашифрованного или сжатого трафика, характерного для C2-каналов.
    """
    print(" Анализ энтропии полезной нагрузки...")
    conversations = defaultdict(bytes)
    try:
        cap = pyshark.FileCapture(file_path)
        for packet in cap:
            if 'IP' in packet and hasattr(packet, 'transport_layer') and hasattr(packet[packet.transport_layer], 'payload'):
                conv_key = f"{packet.ip.src}:{packet[packet.transport_layer].srcport} -> {packet.ip.dst}:{packet[packet.transport_layer].dstport} ({packet.transport_layer})"
                # Собираем payload в байты
                payload_hex = packet[packet.transport_layer].payload.replace(':', '')
                conversations[conv_key] += bytes.fromhex(payload_hex)
        cap.close()
    except Exception as e: return f"Ошибка при анализе энтропии: {e}"

    high_entropy_convs = []
    for conv, data in conversations.items():
        if len(data) > 100: # Анализируем только разговоры с достаточным количеством данных
            pk = np.array([x for x in data])
            # Используем scipy.stats.entropy, которая быстрее для массивов
            ent = entropy(np.bincount(pk, minlength=256) / len(pk), base=2)
            if ent > 7.5:
                high_entropy_convs.append(f"Обнаружен зашифрованный канал! Разговор: {conv}. Энтропия: {ent:.2f}/8.0. Байт: {len(data)}.")

    if not high_entropy_convs: return "Каналов с аномально высокой энтропией не обнаружено."
    return "\n".join(high_entropy_convs)


@tool
def check_virustotal(entity: str) -> str:
    """Проверяет IP, URL или домен через VirusTotal и возвращает отчет."""
    print(f"Проверка на VirusTotal: {entity}...")
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    entity_type = ""
    url = ""
    try:
        ipaddress.ip_address(entity)
        entity_type = "ip_address"
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{entity}"
    except ValueError:
        if re.match(r"^(https?://)", entity):
            entity_type = "url"
            url_id = base64.urlsafe_b64encode(entity.encode()).decode().strip("=")
            url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        elif "." in entity:
            entity_type = "domain"
            url = f"https://www.virustotal.com/api/v3/domains/{entity}"
        else: return "Ошибка: Не удалось определить тип сущности (IP, домен или URL)."
    try:
        res = requests.get(url, headers=headers)
        res.raise_for_status()
        data = res.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        malicious = stats.get('malicious', 0)
        suspicious = stats.get('suspicious', 0)
        score = f"💀 VirusTotal отчет для '{entity}' ({entity_type}):\nЗловредные: {malicious}, Подозрительные: {suspicious}"
        if malicious > 0 or suspicious > 0: return score + "\n🔴 ОБНАРУЖЕНА УГРОЗА!"
        else: return score + "\n🟢 Угроз не обнаружено."
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 404: return f"Отчет для '{entity}' не найден на VirusTotal."
        return f"Ошибка HTTP запроса к VirusTotal: {e.response.status_code} {e.response.text}"
    except Exception as e: return f"Произошла ошибка при работе с VirusTotal: {e}"


# тул для поиска в интернете
duckduckgo_search = DuckDuckGoSearchRun()

# Все доступные инструменты
tools = [
    analyze_pcapng,
    detect_beaconing_traffic,
    analyze_dns_anomalies,
    analyze_payload_entropy,
    check_virustotal,
    duckduckgo_search
]

prompt = hub.pull("hwchase17/react")

agent = create_react_agent(llm, tools, prompt)

agent_executor = AgentExecutor(
    agent=agent,
    tools=tools,
    verbose=True,
    handle_parsing_errors=True # Важный параметр для самокоррекции агента
)


if __name__ == "__main__":
    pcap_path = "H:\data_projects\virus_scan\synscan.pcapng"

    input_prompt = f"""
Ты — элитный SOC-аналитик (Tier 3), специализирующийся на threat hunting. Твоя задача — провести исчерпывающее расследование сетевого дампа '{pcap_path}' для обнаружения скрытых и продвинутых угроз. Действуй по следующему протоколу:

**Этап 1: Комплексная разведка.**
- Запусти `analyze_pcapng` для сбора базовых IoC (IP, домены, JA3).
- Параллельно запусти `analyze_dns_anomalies`. Ищи признаки DGA (домены со случайными именами) или DNS-туннелирования.

**Этап 2: Поведенческий анализ (Поиск C2).**
- Независимо от результатов, запусти `detect_beaconing_traffic`. Это твой главный инструмент для поиска "сердцебиения" вредоносов (RAT, бэкдоры).

**Этап 3: Глубинная проверка улик.**
- Если `detect_beaconing_traffic` или `analyze_pcapng` выявили подозрительный разговор (на нестандартном порту или с ритмичной активностью), немедленно используй `analyze_payload_entropy` для этого разговора. Высокая энтропия (>7.5) подтвердит наличие зашифрованного канала.
- Проверь все найденные публичные IP и подозрительные домены через `check_virustotal`.
- Используй `duckduckgo_search` для поиска контекста по странным портам, доменам DGA или хэшам JA3.

**Этап 4: Итоговый вердикт.**
- Собери все доказательства воедино. Сформулируй четкий и обоснованный вывод. Даже если VirusTotal чист, комбинация C2-маячка и высокой энтропии является достаточным доказательством компрометации.
"""

    result = agent_executor.invoke({"input": input_prompt})
    
    print("\n\n Итоговый результат ")
    print(result["output"])
    