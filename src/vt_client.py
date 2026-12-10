import base64
import os
from typing import Dict, Any, List
import requests
from dotenv import load_dotenv

load_dotenv()

VT_BASE_URL = "https://www.virustotal.com/api/v3"

def _url_to_vt_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").strip("=")

def consultar_url_vt(url: str, api_key: str) -> Dict[str, Any]:
    url_id = _url_to_vt_id(url)
    headers = {"x-apikey": api_key}
    resp = requests.get(f"{VT_BASE_URL}/urls/{url_id}", headers=headers, timeout=15)

    if resp.status_code == 200:
        stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "url": url,
            "estado": "Analizado",
            "maliciosos": stats.get("malicious", 0),
            "sospechosos": stats.get("suspicious", 0),
            "inofensivos": stats.get("harmless", 0),
        }
    elif resp.status_code == 404:
        return {"url": url, "estado": "No registrado previamente en VT", "maliciosos": 0, "sospechosos": 0}
    else:
        return {"url": url, "estado": f"Error HTTP {resp.status_code}", "maliciosos": 0, "sospechosos": 0}

def consultar_hash_vt(sha256: str, nombre: str, api_key: str) -> Dict[str, Any]:
    headers = {"x-apikey": api_key}
    resp = requests.get(f"{VT_BASE_URL}/files/{sha256}", headers=headers, timeout=15)

    if resp.status_code == 200:
        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "archivo": nombre,
            "sha256": sha256,
            "estado": "Analizado",
            "maliciosos": stats.get("malicious", 0),
            "sospechosos": stats.get("suspicious", 0),
            "etiqueta_popular": attrs.get("popular_threat_classification", {}).get("suggested_threat_label", "N/A"),
        }
    elif resp.status_code == 404:
        return {"archivo": nombre, "sha256": sha256, "estado": "Hash desconocido en VT", "maliciosos": 0, "sospechosos": 0}
    else:
        return {"archivo": nombre, "sha256": sha256, "estado": f"Error HTTP {resp.status_code}", "maliciosos": 0, "sospechosos": 0}

def enriquecer_con_virustotal(urls: List[str], adjuntos: List[Dict[str, Any]]) -> Dict[str, Any]:
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "")
    if not api_key or api_key == "TU_VIRUSTOTAL_API_KEY_AQUI":
        return {"aviso": "VIRUSTOTAL_API_KEY no configurada; omitiendo consultas externas.", "urls": [], "adjuntos": []}

    # Limitar a 3 URLs para respetar el rate-limit gratuito (4 req/min)
    resultados_urls = [consultar_url_vt(u, api_key) for u in urls[:3]]
    resultados_adjuntos = [consultar_hash_vt(a["sha256"], a["nombre"], api_key) for a in adjuntos[:2]]

    return {
        "urls": resultados_urls,
        "adjuntos": resultados_adjuntos
    }
