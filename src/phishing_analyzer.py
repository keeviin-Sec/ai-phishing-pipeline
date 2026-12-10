import json
import os
from typing import List, Literal, Dict, Any
from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel, Field
from config.prompts import PHISHING_SYSTEM_PROMPT
from src.email_parser import parsear_correo_eml, parsear_correo_texto
from src.vt_client import enriquecer_con_virustotal

load_dotenv()

class VeredictoPhishing(BaseModel):
    veredicto: Literal["Phishing Confirmado", "Sospechoso / Spam", "Legítimo"] = Field(description="Clasificación final del correo")
    puntaje_riesgo: int = Field(description="Puntuación de riesgo de 0 (seguro) a 100 (malicioso crítico)")
    marca_suplantada: str = Field(description="Nombre de la empresa/entidad suplantada o 'Ninguna'")
    estado_autenticacion: str = Field(description="Resumen técnico de SPF, DKIM, DMARC y coherencia From vs Reply-To")
    razones_principales: List[str] = Field(description="Lista de 3 a 5 hallazgos concretos que justifican el veredicto")
    iocs_para_bloquear: List[str] = Field(description="Lista de dominios, URLs, IPs, correos remitentes o hashes SHA-256 a bloquear en Firewall/SEG")
    acciones_recomendadas: List[str] = Field(description="Pasos de contención para el equipo SOC y el usuario")

def evaluar_correo(datos_correo: Dict[str, Any]) -> Dict[str, Any]:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or api_key == "TU_GEMINI_API_KEY_AQUI":
        raise ValueError("Falta configurar GEMINI_API_KEY en el archivo .env")

    # 1. Enriquecimiento externo con VirusTotal
    vt_resultados = enriquecer_con_virustotal(
        datos_correo.get("urls_extraidas", []),
        datos_correo.get("adjuntos", [])
    )

    # 2. Preparar contexto completo para Gemini
    contexto_analisis = {
        "encabezados": datos_correo["headers"],
        "cuerpo_texto": datos_correo["cuerpo_texto"],
        "urls_extraidas": datos_correo["urls_extraidas"],
        "adjuntos": datos_correo["adjuntos"],
        "threat_intelligence_virustotal": vt_resultados,
    }

    client = genai.Client(api_key=api_key)
    prompt = f"""
    Analiza la siguiente evidencia técnica y de reputación de un correo electrónico y emite el veredicto SOC estructurado:

    {json.dumps(contexto_analisis, indent=2, ensure_ascii=False)}
    """

    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=prompt,
        config=types.GenerateContentConfig(
            system_instruction=PHISHING_SYSTEM_PROMPT,
            response_mime_type="application/json",
            response_schema=VeredictoPhishing,
            temperature=0.1,
        ),
    )

    veredicto = VeredictoPhishing.model_validate_json(response.text)
    return {
        "telemetria": contexto_analisis,
        "veredicto": veredicto
    }

if __name__ == "__main__":
    print("[*] Analizando muestra de phishing (samples/phishing_santander.eml)...")
    datos = parsear_correo_eml("samples/phishing_santander.eml")
    resultado = evaluar_correo(datos)
    v = resultado["veredicto"]
    print(f"\n=== VEREDICTO: {v.veredicto.upper()} (Riesgo: {v.puntaje_riesgo}/100) ===")
    print(f"Marca suplantada: {v.marca_suplantada}")
    print(f"Autenticación: {v.estado_autenticacion}")
    print("\nRazones:")
    for r in v.razones_principales:
        print(f"  - {r}")
