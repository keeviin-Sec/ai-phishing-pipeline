AI-Assisted Anti-Phishing Pipeline (VirusTotal + Gemini + n8n)

Pipeline automatizado de análisis forense de correo electrónico y respuesta a incidentes (SOAR / Email Security) diseñado para equipos SOC L1/L2. Extrae metadatos críticos y artefactos de correos sospechosos (.eml o encabezados crudos), enriquece URLs y hashes de adjuntos en tiempo real mediante VirusTotal API v3, evalúa tácticas de ingeniería social con Google Gemini (Structured Outputs / Pydantic) y genera un veredicto accionable con Indicadores de Compromiso (IoCs) listos para bloqueo.

Arquitectura del Pipeline

[Correo Sospechoso (.eml / Raw / Webhook n8n)]
                       │
                       ▼
       [1. src/email_parser.py]   ──► Extracción forense: SPF, DKIM, DMARC,
                       │              Spoofing (From vs Reply-To), URLs y SHA-256
                       ▼
       [2. src/vt_client.py]      ──► Threat Intelligence en tiempo real
                       │              (Reputación de URLs y Hashes en VirusTotal v3)
                       ▼
       [3. src/phishing_analyzer.py] ► Análisis semántico + Veredicto Pydantic
                       │              (Urgencia, suplantación, Risk Score 0-100)
                       ▼
          [4. app.py / n8n]       ──► Dashboard Streamlit + Exportación de IoCs (.md)


Capacidades Principales

Análisis Forense de Encabezados: Evalúa registros de autenticación (Authentication-Results, SPF, DKIM, DMARC) y detecta discrepancias de suplantación (spoofing) entre From, Reply-To y Return-Path.

Extracción Segura de Artefactos: Analiza cuerpos en texto plano y HTML (BeautifulSoup4) para extraer enlaces ocultos en etiquetas <a href> y calcula el hash SHA-256 de archivos adjuntos en memoria sin ejecutar ni escribir binarios en disco.

Enriquecimiento con Threat Intelligence: Consulta automáticamente cada URL y hash SHA-256 contra la API v3 de VirusTotal para obtener detecciones reales de motores antivirus y antiphishing.

Detección Semántica de Ingeniería Social: Utiliza Google Gemini con esquemas estrictos Pydantic para identificar tácticas de urgencia artificial, suplantación de marcas (typosquatting) y generar listas limpias de IoCs bloqueables.

Interoperabilidad SOAR: Incluye tanto una aplicación interactiva en Streamlit (app.py) como una plantilla de flujo importable en n8n (workflows/anti_phishing_n8n.json).

Instalación y Despliegue Local

Requisitos Previos

Python 3.10 o superior.

Una clave gratuita de Google AI Studio (GEMINI_API_KEY).

Una clave gratuita de VirusTotal (VIRUSTOTAL_API_KEY).

Pasos de Instalación

1. Clonar el repositorio
git clone https://github.com/keeviin-Sec/ai-phishing-pipeline.git
cd ai-phishing-pipeline

2. Crear y activar el entorno virtual
python3 -m venv venv
source venv/bin/activate

3. Instalar dependencias
pip install -r requirements.txt

4. Configurar variables de entorno
cp .env.example .env
Abre el archivo .env y coloca tus claves reales:
GEMINI_API_KEY=tu_clave_gemini
VIRUSTOTAL_API_KEY=tu_clave_virustotal

5. Ejecutar el dashboard interactivo en el navegador
streamlit run app.py


(Opcional) Para ejecutar una prueba rápida por línea de comandos sin interfaz gráfica:

python -m src.phishing_analyzer


Despliegue y uso local:

1. Clonar el repositorio
git clone git@github.com:keeviin-Sec/ai-phishing-pipeline.git
cd ai-phishing-pipeline

2. Crear y activar entorno virtual
python3 -m venv venv
source venv/bin/activate

3. Instalar dependencias
pip install -r requirements.txt

4. Configurar claves de API (Gemini y VirusTotal)
cp .env.example .env

recuerda editar .env con tus claves api correctas 

5. Ejecutar la interfaz web de análisis
streamlit run app.py
