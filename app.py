import os
from datetime import datetime
import streamlit as st
from src.email_parser import parsear_correo_eml, parsear_correo_texto
from src.phishing_analyzer import evaluar_correo

st.set_page_config(
    page_title="AI Anti-Phishing Pipeline",
    page_icon="🎣",
    layout="wide"
)

st.title("🎣 Pipeline Anti-Phishing Automatizado (VirusTotal + Gemini)")
st.markdown("Análisis forense de encabezados (**SPF/DKIM/DMARC**), enriquecimiento de IoCs en **VirusTotal** y detección semántica de ingeniería social.")

with st.sidebar:
    st.header("📩 Entrada de Correo")
    modo = st.radio(
        "Selecciona el origen del correo:",
        [
            "Muestra Phishing (santander.eml)",
            "Muestra Legítima (github.eml)",
            "Subir archivo .eml",
            "Pegar correo / encabezados crudos"
        ]
    )

    datos_correo = None

    if modo == "Muestra Phishing (santander.eml)":
        datos_correo = parsear_correo_eml("samples/phishing_santander.eml")
    elif modo == "Muestra Legítima (github.eml)":
        datos_correo = parsear_correo_eml("samples/correo_legitimo.eml")
    elif modo == "Subir archivo .eml":
        archivo = st.file_uploader("Sube un correo en formato .eml", type=["eml"])
        if archivo is not None:
            ruta_tmp = "samples/uploaded_mail.eml"
            with open(ruta_tmp, "wb") as f:
                f.write(archivo.getbuffer())
            datos_correo = parsear_correo_eml(ruta_tmp)
    elif modo == "Pegar correo / encabezados crudos":
        texto_raw = st.text_area("Pega aquí el correo completo (incluyendo From, Subject y cuerpo):", height=200)
        if texto_raw.strip():
            datos_correo = parsear_correo_texto(texto_raw)

    if st.button("🔍 Analizar Correo", type="primary", use_container_width=True):
        if datos_correo is None:
            st.warning("Por favor proporciona un correo válido antes de analizar.")
        else:
            with st.spinner("Extrayendo IoCs, consultando VirusTotal y evaluando con IA..."):
                try:
                    st.session_state["analisis_phishing"] = evaluar_correo(datos_correo)
                except Exception as e:
                    st.error(f"Error en el pipeline: {e}")

if "analisis_phishing" in st.session_state:
    res = st.session_state["analisis_phishing"]
    tel = res["telemetria"]
    ver = res["veredicto"]

    # Banner dinámico según veredicto
    if ver.veredicto == "Phishing Confirmado":
        st.error(f"🚨 **VEREDICTO: {ver.veredicto.upper()}** — Nivel de Riesgo: **{ver.puntaje_riesgo}/100**")
    elif ver.veredicto == "Sospechoso / Spam":
        st.warning(f"⚠️ **VEREDICTO: {ver.veredicto.upper()}** — Nivel de Riesgo: **{ver.puntaje_riesgo}/100**")
    else:
        st.success(f"✅ **VEREDICTO: {ver.veredicto.upper()}** — Nivel de Riesgo: **{ver.puntaje_riesgo}/100**")

    c1, c2, c3 = st.columns(3)
    c1.metric("🏢 Marca Suplantada", ver.marca_suplantada)
    c2.metric("🔗 URLs Analizadas", len(tel["urls_extraidas"]))
    c3.metric("📎 Adjuntos Analizados", len(tel["adjuntos"]))

    st.divider()

    col_izq, col_der = st.columns(2)

    with col_izq:
        st.subheader("🧠 Razones del Veredicto")
        for razon in ver.razones_principales:
            st.markdown(f"- {razon}")

        st.subheader("🔐 Autenticación y Encabezados")
        st.info(ver.estado_autenticacion)
        with st.expander("Ver encabezados crudos extraídos"):
            st.json(tel["encabezados"])

    with col_der:
        st.subheader("🌐 Threat Intelligence (VirusTotal)")
        vt = tel["threat_intelligence_virustotal"]
        if "aviso" in vt:
            st.warning(vt["aviso"])
        if vt.get("urls"):
            st.markdown("**Reputación de URLs:**")
            st.dataframe(vt["urls"], use_container_width=True)
        if vt.get("adjuntos"):
            st.markdown("**Reputación de Adjuntos (SHA-256):**")
            st.dataframe(vt["adjuntos"], use_container_width=True)
        if not vt.get("urls") and not vt.get("adjuntos"):
            st.write("No se detectaron URLs ni adjuntos externos en el mensaje.")

        st.subheader("🛡️ IoCs Listos para Bloqueo")
        if ver.iocs_para_bloquear:
            st.code("\n".join(ver.iocs_para_bloquear), language="text")
        else:
            st.write("Sin IoCs maliciosos para bloquear.")

    st.divider()
    st.subheader("📋 Plan de Contención Recomendado")
    for idx, accion in enumerate(ver.acciones_recomendadas, 1):
        st.markdown(f"{idx}. {accion}")

    if st.button("💾 Exportar Reporte de Phishing (.md)"):
        os.makedirs("reports", exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        ruta_rep = f"reports/PHISHING_{ts}.md"
        with open(ruta_rep, "w", encoding="utf-8") as f:
            f.write(f"# Reporte de Análisis Anti-Phishing\n\n")
            f.write(f"- **Veredicto:** {ver.veredicto} ({ver.puntaje_riesgo}/100)\n")
            f.write(f"- **Asunto:** {tel['encabezados']['subject']}\n")
            f.write(f"- **Remitente (From):** {tel['encabezados']['from']}\n")
            f.write(f"- **Marca Suplantada:** {ver.marca_suplantada}\n")
            f.write(f"- **Autenticación:** {ver.estado_autenticacion}\n\n")
            f.write("## Razones del Veredicto\n")
            for r in ver.razones_principales:
                f.write(f"- {r}\n")
            f.write("\n## IoCs para Bloqueo\n```\n" + "\n".join(ver.iocs_para_bloquear) + "\n```\n")
        st.success(f"Reporte guardado en `{ruta_rep}`")
else:
    st.markdown("👈 Selecciona una muestra de correo en el menú izquierdo y haz clic en **Analizar Correo**.")
