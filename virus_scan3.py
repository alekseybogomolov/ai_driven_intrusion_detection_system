import os
import requests
import pyshark
import re
import ipaddress
import base64
import math
import hashlib
import subprocess
import tempfile
import shutil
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
def extract_files_from_pcap(file_path: str) -> str:
    """
    Извлекает файлы (HTTP, SMB, FTP и др.) из pcapng-файла с помощью tshark.
    Возвращает отчет, а затем надежно удаляет временные файлы.
    """
    print(f"📂 Извлечение файлов из {file_path}...")
    
    output_dir = "" 
    try:
        output_dir = tempfile.mkdtemp()
        tshark_path = r"C:\Program Files\Wireshark\tshark.exe"

    
        safe_file_path = file_path.replace('\\', '/')
        safe_output_dir = output_dir.replace('\\', '/')
        
        
        export_argument = f"http,smb,ftp,imf,tftp,{safe_output_dir}"
        
        command = [
            tshark_path,
            "-r", safe_file_path,
            "--export-objects", export_argument 
        ]

        if not os.path.exists(tshark_path):
            return f"TOOL FAILED: tshark не найден по пути '{tshark_path}'."
        
        
        result = subprocess.run(command, check=True, capture_output=True, text=True, encoding='utf-8', errors='ignore')
        
        extracted_files = os.listdir(output_dir)
        if not extracted_files:
            return "Файлов для извлечения в трафике не найдено."
        
        report = (f"Успешно извлечено {len(extracted_files)} файлов в директорию '{output_dir}'.\n"
                  f"Список файлов: {', '.join(extracted_files)}")
        return report

    except subprocess.CalledProcessError as e:
        return f"TOOL FAILED: Ошибка при выполнении tshark. Файлы не были извлечены. Детали ошибки: {e.stderr}"
    except Exception as e:
        return f"TOOL FAILED: Неизвестная ошибка при извлечении файлов. Файлы не были извлечены. Детали: {e}"
        
    finally:
        if output_dir and os.path.isdir(output_dir):
            print(f"🧹 Очистка временной директории: {output_dir}")
            shutil.rmtree(output_dir)


@tool
def check_virustotal(entity: str) -> str:
    """
    Проверяет IP, домен, URL или ЛОКАЛЬНЫЙ ПУТЬ К ФАЙЛУ через VirusTotal.
    Для файла вычисляет SHA256 хэш и проверяет его.
    """
    print(f"🦠 Проверка на VirusTotal: {entity}...")
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

   
    if os.path.isfile(entity):
        try:
            sha256_hash = hashlib.sha256()
            with open(entity, "rb") as f:
                # Читаем файл по частям, чтобы не загружать память
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            file_hash = sha256_hash.hexdigest()
            
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            entity_type = f"файл ({os.path.basename(entity)})"
        except Exception as e:
            return f"Ошибка при хэшировании файла {entity}: {e}"
    
    else:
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
            else:
                return "Ошибка: Не удалось определить тип сущности (IP, домен, URL или файл)."

    
    try:
        res = requests.get(url, headers=headers)
        res.raise_for_status()
        data = res.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        malicious = stats.get('malicious', 0)
        suspicious = stats.get('suspicious', 0)
        score = f"💀 VirusTotal отчет для '{entity}' (тип: {entity_type}):\nЗловредные: {malicious}, Подозрительные: {suspicious}"
        if malicious > 0 or suspicious > 0:
            return score + "\n🔴 ОБНАРУЖЕНА УГРОЗА!"
        else:
            return score + "\n🟢 Угроз не обнаружено."
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 404:
            return f"Отчет для '{entity}' не найден на VirusTotal (возможно, хэш файла еще не известен)."
        return f"Ошибка HTTP запроса к VirusTotal: {e.response.status_code} {e.response.text}"
    except Exception as e:
        return f"Произошла ошибка при работе с VirusTotal: {e}"

duckduckgo_search = DuckDuckGoSearchRun()




tools = [
    analyze_pcapng,
    detect_beaconing_traffic,
    analyze_dns_anomalies,
    analyze_payload_entropy,
    extract_files_from_pcap, 
    check_virustotal,
    duckduckgo_search
]

prompt = hub.pull("hwchase17/react")
agent = create_react_agent(llm, tools, prompt)
agent_executor = AgentExecutor(
    agent=agent,
    tools=tools,
    verbose=True,
    handle_parsing_errors=True
)


if __name__ == "__main__":
    pcap_path = r"H:\data_projects\virus_scan\capture-Bridge2-Sep 27 14-36-02.pcapng"

   
    input_prompt = f"""
Ты — элитный SOC-аналитик (Tier 3), специализирующийся на threat hunting. 
Твоя задача — провести исчерпывающее расследование сетевого дампа '{pcap_path}' для обнаружения скрытых и продвинутых угроз. 
Ничего не придумываей, всегда опирайся на полученные данные. Не придумывай действий, которых ты не проводил.  Действуй по следующему протоколу:

**Этап 1: Комплексная разведка.**
- Запусти `analyze_pcapng` для сбора базовых IoC.
- Запусти `analyze_dns_anomalies` для поиска DGA или туннелирования.

**Этап 2: Поведенческий анализ (Поиск C2).**
- Запусти `detect_beaconing_traffic` для поиска "сердцебиения" вредоносов.

**Этап 3: Форензика Файлов (НОВЫЙ ШАГ).**
- Запусти `extract_files_from_pcap`, чтобы извлечь любые передаваемые по сети файлы.
- Если были извлечены **исполняемые файлы** (`.exe`, `.dll`, `.bat`, `.ps1`) или **подозрительные документы** (`.docm`, `.xlsm`), немедленно проверь **каждый из них**, передавая полный путь к файлу в инструмент `check_virustotal`.

**Этап 4: Глубинная проверка улик.**
- Если обнаружен подозрительный разговор, используй `analyze_payload_entropy` для проверки на шифрование.
- Проверь все найденные публичные IP и домены через `check_virustotal`.
- Используй `duckduckgo_search` для поиска контекста по любым странным артефактам.

**Этап 5: Итоговый вердикт.**
- Собери все доказательства воедино и сформулируй четкий и обоснованный вывод.
"""

    result = agent_executor.invoke({"input": input_prompt})
    
    print("\n\n--- Итоговый результат ---")
    print(result["output"])