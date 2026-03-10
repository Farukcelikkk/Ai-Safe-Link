import whois
from datetime import datetime
import re
import socket
import requests # Tek bir import yeterli
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

# --- BÖLÜM 1: DIŞ VERİ KAYNAKLARI (BLACKLIST) ---
PHISHTANK_DATABASE = set()

def load_phishtank_data():
    global PHISHTANK_DATABASE
    print("Bilgi: Kara liste veritabanı güncelleniyor...")
    try:
        url = "https://openphish.com/feed.txt"
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            links = response.text.splitlines()
            PHISHTANK_DATABASE = set(links)
            print(f"Başarılı: {len(PHISHTANK_DATABASE)} adet taze zararlı link yüklendi.")
    except Exception as e:
        print(f"Bağlantı Hatası: {e}")

load_phishtank_data()

# --- BÖLÜM 2: IP VE COĞRAFİ ANALİZ ---
def get_ip_info(url):
    try:
        # Domain ayıklama (Siber güvenlik için regex veya basit split)
        clean_url = url.replace("https://", "").replace("http://", "").split("/")[0]
        
        # DNS Sorgusu
        ip_address = socket.gethostbyname(clean_url)
        
        # Geo-IP Sorgusu
        geo_url = f"http://ip-api.com/json/{ip_address}"
        response = requests.get(geo_url, timeout=5).json()
        
        if response.get("status") == "success":
            return {
                "ip": ip_address,
                "country": response.get("country"),
                "city": response.get("city"),
                "isp": response.get("isp"),
                "proxy": response.get("proxy", False)
            }
        return {"ip": ip_address, "error": "Geo-bilgi alınamadı"}
    except:
        return {"error": "IP/DNS sorgusu başarısız."}

# --- BÖLÜM 3: YAPAY ZEKA (ML) ---
train_links = [
    "google.com", "apple.com", "microsoft.com", "github.com", "wikipedia.org",
    "secure-login-bank.com", "verify-account-update.net", "free-gift-card.top",
    "login-facebook-secure.com", "update-your-password-now.io"
]
labels = [0, 0, 0, 0, 0, 1, 1, 1, 1, 1]

vectorizer = TfidfVectorizer(analyzer='char', ngram_range=(3, 5))
X = vectorizer.fit_transform(train_links)
model = LogisticRegression()
model.fit(X, labels)

# --- BÖLÜM 4: ANA ANALİZ MOTORU ---
def calculate_heuristic_score(url, age_days):
    h_score = 0
    findings = []
    
    if age_days is None:
        h_score += 20
        findings.append("Domain kayıt bilgileri gizli.")
    elif age_days < 180:
        h_score += 40
        findings.append("Domain çok yeni.")

    suspicious = ['login', 'verify', 'bank', 'secure', 'update']
    for word in suspicious:
        if word in url.lower():
            h_score += 30
            findings.append(f"Riskli kelime tespit edildi: {word}")
            
    return min(h_score, 100), findings

def check_link_safety(url):
    # 0. KARA LİSTE KONTROLÜ
    if url in PHISHTANK_DATABASE or url.strip("/") in PHISHTANK_DATABASE:
        return {
            "final_risk_score": 100.0,
            "verdict": "KESİNLİKLE TEHLİKELİ",
            "findings": ["KRİTİK: Küresel kara listede tespit edildi!"]
        }

    # 1. IP VE COĞRAFİ KONUM ANALİZİ (YENİ ENTEGRASYON)
    ip_data = get_ip_info(url)

    # 2. YAŞ ANALİZİ
    age_days = None
    try:
        domain_info = whois.whois(url)
        creation_date = domain_info.creation_date
        if isinstance(creation_date, list): creation_date = creation_date[0]
        if creation_date: age_days = (datetime.now() - creation_date).days
    except: pass

    # 3. KURAL BAZLI PUAN
    h_score, findings = calculate_heuristic_score(url, age_days)
    
    # Mühendislik Dokunuşu: Eğer site Proxy/VPN ise riski artır
    if ip_data.get("proxy") is True:
        h_score += 30
        findings.append("UYARI: Sunucu bir Proxy/VPN arkasına gizlenmiş.")

    # 4. AI TAHMİNİ
    test_x = vectorizer.transform([url])
    ai_score = model.predict_proba(test_x)[0][1] * 100

    # 5. HİBRİT HESAPLAMA
    final_score = (h_score * 0.6) + (ai_score * 0.4)

    return {
        "url": url,
        "final_risk_score": round(final_score, 2),
        "ai_prediction_score": round(ai_score, 2),
        "heuristic_score": h_score,
        "ip_details": ip_data, # IP bilgilerini rapora dahil ettik
        "findings": findings,
        "verdict": "TEHLİKELİ" if final_score > 50 else "GÜVENLİ"
    }