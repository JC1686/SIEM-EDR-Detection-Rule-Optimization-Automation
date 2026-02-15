import re
import json
import pandas as pd
from datetime import datetime, timedelta
from collections import defaultdict, Counter
import geoip2.database
from dateutil.parser import parse as parse_date

# -------------------------------
# CONFIG
# -------------------------------
GEOIP_DB_PATH = "GeoLite2-City.mmdb"          # Update this path
INPUT_FILE = "sample_logs.json"               # or .csv - your log file
OUTPUT_ENRICHED = "enriched_logs.json"
OUTPUT_ALERTS = "alerts.txt"

# DNS beaconing thresholds (tune these!)
BEACON_INTERVAL_SEC = 60                      # expected average period
BEACON_JITTER_PCT = 0.25                      # allowed deviation (e.g. 25% = 45-75s)
MIN_BEACON_COUNT = 8                          # min queries to same domain to consider

# Lateral movement thresholds
LATERAL_CONN_THRESHOLD = 10                   # connections to unique internal hosts in 5 min
LATERAL_TIME_WINDOW_MIN = 5

# Regex patterns (customize for your log format)
# Example: assume JSON logs or common formats like Zeek/Apache/Windows
PATTERNS = {
    'ip_src': r'(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
    'ip_dst': r'(?P<dst_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
    'domain': r'(query|dns\.query|host)=?(?P<domain>[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})',
    'timestamp': r'(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)',
    'protocol': r'(?P<proto>dns|smb|rdp|winrm|kerberos|tcp/445|tcp/3389)',
    'user': r'(user|username|account)=?(?P<user>[^,\s]+)',
}

# Simple internal network (RFC1918 + your ranges)
INTERNAL_NETWORKS = [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    # "your.company.range/24"
]

def is_internal_ip(ip: str) -> bool:
    from ipaddress import ip_address, ip_network
    try:
        ip_obj = ip_address(ip)
        return any(ip_obj in ip_network(net) for net in INTERNAL_NETWORKS)
    except:
        return False

# -------------------------------
# GeoIP Enrichment
# -------------------------------
geo_reader = None
try:
    geo_reader = geoip2.database.Reader(GEOIP_DB_PATH)
except Exception as e:
    print(f"GeoIP DB load failed: {e}. Skipping GeoIP enrichment.")

def enrich_geoip(ip: str) -> dict:
    if not geo_reader or not ip:
        return {}
    try:
        response = geo_reader.city(ip)
        return {
            "country": response.country.iso_code,
            "city": response.city.name,
            "lat": response.location.latitude,
            "lon": response.location.longitude,
            "asn": response.traits.autonomous_system_number,
            "org": response.traits.autonomous_system_organization
        }
    except:
        return {}

# -------------------------------
# Main Parser + Enricher
# -------------------------------
def parse_and_enrich_log_line(line: str) -> dict | None:
    try:
        # Try JSON first
        data = json.loads(line.strip())
    except:
        # Fallback: regex parse
        data = {}
        for key, pat in PATTERNS.items():
            m = re.search(pat, line, re.IGNORECASE)
            if m:
                data[key] = m.group(key) if key != 'timestamp' else parse_date(m.group('ts'), fuzzy=True)

    if not data.get('ts'):
        data['ts'] = datetime.utcnow()  # fallback

    enriched = data.copy()

    # Enrich IPs
    for ip_key in ['src_ip', 'dst_ip']:
        ip = enriched.get(ip_key)
        if ip:
            enriched[f"{ip_key}_geo"] = enrich_geoip(ip)
            enriched[f"{ip_key}_internal"] = is_internal_ip(ip)

    # Simple baseline: count per user/src_ip (in real script → load historical baseline)
    # Here just flag if user appears "unusual" (dummy check)
    if 'user' in enriched and enriched['user'] in {"admin", "administrator"}:
        enriched['suspicious_user'] = True

    return enriched

# -------------------------------
# Beaconing Detection (simple periodic check)
# -------------------------------
def detect_dns_beaconing(df: pd.DataFrame) -> list:
    alerts = []
    if 'domain' not in df.columns or 'src_ip' not in df.columns or 'ts' not in df.columns:
        return alerts

    grouped = df[df['proto'].str.lower() == 'dns'].groupby(['src_ip', 'domain'])
    
    for (src_ip, domain), group in grouped:
        if len(group) < MIN_BEACON_COUNT:
            continue
        
        group = group.sort_values('ts')
        diffs = group['ts'].diff().dt.total_seconds().dropna()
        
        if len(diffs) < 3:
            continue
        
        mean_interval = diffs.mean()
        std_interval = diffs.std()
        
        # Low variance + interval close to expected beacon
        if (std_interval / mean_interval < BEACON_JITTER_PCT and
            abs(mean_interval - BEACON_INTERVAL_SEC) < BEACON_INTERVAL_SEC * 0.4):
            
            alerts.append({
                "type": "DNS_BEACONING_SUSPECT",
                "src_ip": src_ip,
                "domain": domain,
                "count": len(group),
                "avg_interval_sec": round(mean_interval, 2),
                "std_dev": round(std_interval, 2),
                "first_seen": group['ts'].min(),
                "last_seen": group['ts'].max()
            })
    
    return alerts

# -------------------------------
# Basic Lateral Movement Detection
# -------------------------------
def detect_lateral_movement(df: pd.DataFrame) -> list:
    alerts = []
    if 'src_ip' not in df.columns or 'dst_ip' not in df.columns or 'ts' not in df.columns:
        return alerts

    lateral_protos = ['smb', 'rdp', 'winrm', 'tcp/445', 'tcp/3389']
    df_lat = df[df['proto'].str.lower().str.contains('|'.join(lateral_protos), na=False)]

    if df_lat.empty:
        return alerts

    df_lat = df_lat[df_lat['dst_ip'].apply(is_internal_ip)]
    
    window = timedelta(minutes=LATERAL_TIME_WINDOW_MIN)
    grouped = df_lat.groupby('src_ip')
    
    for src_ip, group in grouped:
        group = group.sort_values('ts')
        for i in range(len(group)):
            window_end = group.iloc[i]['ts'] + window
            in_window = group[(group['ts'] >= group.iloc[i]['ts']) & (group['ts'] <= window_end)]
            unique_dsts = in_window['dst_ip'].nunique()
            
            if unique_dsts >= LATERAL_CONN_THRESHOLD:
                alerts.append({
                    "type": "LATERAL_MOVEMENT_SUSPECT",
                    "src_ip": src_ip,
                    "unique_dst_count": unique_dsts,
                    "time_window_min": LATERAL_TIME_WINDOW_MIN,
                    "start": group.iloc[i]['ts'],
                    "protocols": in_window['proto'].unique().tolist()
                })
                break  # avoid duplicate alerts per src in short burst
    
    return alerts

# -------------------------------
# MAIN
# -------------------------------
def main():
    print("Loading logs...")
    logs = []
    
    with open(INPUT_FILE, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            enriched = parse_and_enrich_log_line(line.strip())
            if enriched:
                logs.append(enriched)

    if not logs:
        print("No valid logs parsed.")
        return

    df = pd.DataFrame(logs)
    df['ts'] = pd.to_datetime(df['ts'], errors='coerce', utc=True)
    df = df.dropna(subset=['ts'])

    print(f"Processed {len(df)} log entries.")

    # Save enriched logs
    df.to_json(OUTPUT_ENRICHED, orient='records', lines=True, date_format='iso')
    print(f"Enriched logs saved → {OUTPUT_ENRICHED}")

    # Detection
    beacon_alerts = detect_dns_beaconing(df)
    lateral_alerts = detect_lateral_movement(df)
    all_alerts = beacon_alerts + lateral_alerts

    if all_alerts:
        with open(OUTPUT_ALERTS, 'w') as f:
            for alert in all_alerts:
                f.write(json.dumps(alert, default=str) + "\n")
        print(f"{len(all_alerts)} alerts saved → {OUTPUT_ALERTS}")
    else:
        print("No suspicious patterns detected with current thresholds.")

if __name__ == "__main__":
    main()
