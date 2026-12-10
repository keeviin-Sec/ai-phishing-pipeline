import email
import hashlib
import re
from email import policy
from email.parser import BytesParser, Parser
from typing import Dict, Any, List
from bs4 import BeautifulSoup

URL_REGEX = re.compile(r'https?://[^\s<>"\'\)]+')

def extraer_urls_de_texto_y_html(texto: str, html: str) -> List[str]:
    urls = set()
    if texto:
        urls.update(URL_REGEX.findall(texto))
    if html:
        urls.update(URL_REGEX.findall(html))
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all("a", href=True):
            href = tag["href"].strip()
            if href.startswith(("http://", "https://")):
                urls.add(href)
    return sorted(list(urls))

def parsear_correo_eml(ruta_archivo: str) -> Dict[str, Any]:
    with open(ruta_archivo, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)
    return _extraer_datos_mensaje(msg)

def parsear_correo_texto(contenido_crudo: str) -> Dict[str, Any]:
    msg = Parser(policy=policy.default).parsestr(contenido_crudo)
    return _extraer_datos_mensaje(msg)

def _extraer_datos_mensaje(msg: email.message.EmailMessage) -> Dict[str, Any]:
    cuerpo_texto = ""
    cuerpo_html = ""
    adjuntos: List[Dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_disposition = str(part.get("Content-Disposition", ""))
            content_type = part.get_content_type()

            if "attachment" in content_disposition or part.get_filename():
                payload = part.get_payload(decode=True) or b""
                sha256 = hashlib.sha256(payload).hexdigest()
                adjuntos.append({
                    "nombre": part.get_filename() or "sin_nombre",
                    "tipo_mime": content_type,
                    "tamano_bytes": len(payload),
                    "sha256": sha256
                })
            elif content_type == "text/plain":
                cuerpo_texto += part.get_content() + "\n"
            elif content_type == "text/html":
                cuerpo_html += part.get_content() + "\n"
    else:
        content_type = msg.get_content_type()
        if content_type == "text/html":
            cuerpo_html = msg.get_content()
        else:
            cuerpo_texto = msg.get_content()

    # Si solo viene HTML, extraer texto legible para el análisis semántico
    texto_limpio = cuerpo_texto.strip()
    if not texto_limpio and cuerpo_html:
        texto_limpio = BeautifulSoup(cuerpo_html, "html.parser").get_text(separator=" ", strip=True)

    urls = extraer_urls_de_texto_y_html(cuerpo_texto, cuerpo_html)

    return {
        "headers": {
            "from": str(msg.get("From", "N/A")),
            "reply_to": str(msg.get("Reply-To", "N/A")),
            "return_path": str(msg.get("Return-Path", "N/A")),
            "to": str(msg.get("To", "N/A")),
            "subject": str(msg.get("Subject", "Sin asunto")),
            "date": str(msg.get("Date", "N/A")),
            "authentication_results": str(msg.get("Authentication-Results", "No presente")),
            "received_spf": str(msg.get("Received-SPF", "No presente")),
        },
        "cuerpo_texto": texto_limpio[:4000],  # Acotar para optimizar tokens
        "urls_extraidas": urls,
        "adjuntos": adjuntos,
    }
