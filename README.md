[Correo Sospechoso (.eml / Texto / Webhook n8n)]
                       │
                       ▼
       [1. Parser Técnico de Correo]
       ├── Encabezados: SPF, DKIM, DMARC, Spoofing (From vs Reply-To)
       ├── Artefactos: Extracción de URLs, Dominios e IPs
       └── Adjuntos: Cálculo de Hash SHA-256 sin ejecutar el archivo
                       │
                       ▼
       [2. Threat Intelligence (VirusTotal API v3)]
       └── Consulta reputación de URLs y Hashes maliciosos
                       │
                       ▼
       [3. Análisis Semántico de Ingeniería Social (Gemini)]
       └── Evalúa urgencia, suplantación de marca y coherencia técnica
                       │
                       ▼
       [4. Veredicto SOC + Exportación de IoCs]
       └── Clasificación (Phishing / Sospechoso / Legítimo) + Reporte
