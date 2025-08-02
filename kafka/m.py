from kafka import KafkaConsumer
import smtplib
import json
import os
import time
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from elasticsearch import Elasticsearch
from sklearn.ensemble import IsolationForest
from sklearn.cluster import KMeans
import pandas as pd
import numpy as np
from collections import defaultdict, deque

print("Script Honeypot con IA iniciado...")

# --- Configuración general ---
EMAIL_FROM = "hsaradenisse@gmail.com"
EMAIL_TO = "hsaradenisse@gmail.com"
EMAIL_PASS = os.getenv("EMAIL_PASSWORD")

consumer = KafkaConsumer(
    'cowrie_logs',
    bootstrap_servers='kafka:9092',
    value_deserializer=lambda m: json.loads(m.decode('utf-8')),
    auto_offset_reset='earliest',
    enable_auto_commit=True,
    group_id='cowrie-alert-email'
)

es = Elasticsearch("http://elasticsearch:9200")

# --- Estructuras de ML ---
MAX_HISTORY = 1000
feature_history = deque(maxlen=MAX_HISTORY)
attempt_counter = defaultdict(int)
ip_command_history = defaultdict(list)

# Modelos
anomaly_model = IsolationForest(contamination=0.1, random_state=42)
cluster_model = KMeans(n_clusters=3, random_state=42)
model_trained = False

# --- Envío de correos ---
def send_email(subject, message):
    try:
        msg = MIMEMultipart()
        msg['From'] = EMAIL_FROM
        msg['To'] = EMAIL_TO
        msg['Subject'] = subject
        msg.attach(MIMEText(message, 'plain', 'utf-8'))

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(EMAIL_FROM, EMAIL_PASS)
            server.send_message(msg)

        print("Alerta enviada por correo.")
    except Exception as e:
        print("Error enviando correo:", e)

# --- Envío a Elasticsearch ---
def send_to_elasticsearch(index, log):
    try:
        es.index(index=index, document=log)
        print("Log enriquecido enviado a Elasticsearch.")
    except Exception as e:
        print("Error al enviar a Elasticsearch:", e)

# --- Extracción de características ---
def extract_features(log):
    return {
        "duration": float(log.get("duration", 0)),
        "input_len": len(log.get("input", "")),
        "username_len": len(log.get("username", "")) if "username" in log else 0,
        "success": 1 if log.get("eventid") == "cowrie.login.success" else 0,
        "failed": 1 if log.get("eventid") == "cowrie.login.failed" else 0
    }

# --- Entrenamiento de modelos ---
def train_models():
    global model_trained
    if len(feature_history) >= 20:
        df = pd.DataFrame(feature_history)

        # Estadísticas básicas
        print("Estadísticas generales:")
        print(df.describe())

        # Normalización
        df_norm = (df - df.mean()) / df.std()

        anomaly_model.fit(df_norm)
        cluster_model.fit(df_norm)
        model_trained = True
        print("Modelos IA entrenados con datos normalizados.")

# --- Análisis agregado por IP (cada 100 logs) ---
def analyze_ip_patterns():
    if len(feature_history) >= 100:
        df_all = pd.DataFrame(feature_history)
        ip_list = []
        for ip, cmds in ip_command_history.items():
            count = attempt_counter[ip]
            ip_list.extend([ip] * count)
        if ip_list:
            df_all['src_ip'] = ip_list[:len(df_all)]
            ip_stats = df_all.groupby('src_ip').mean()
            print("Resumen por IP:")
            print(ip_stats.sort_values(by='failed', ascending=False).head())

# --- Detección de comandos frecuentes ---
def analyze_frequent_commands():
    all_cmds = []
    for cmds in ip_command_history.values():
        all_cmds.extend(cmds)
    if all_cmds:
        cmd_series = pd.Series(all_cmds)
        top_cmds = cmd_series.value_counts().head(10)
        print("Comandos más frecuentes:")
        print(top_cmds)

# --- Procesamiento principal ---
log_count = 0
for msg in consumer:
    log = msg.value
    log_count += 1
    print("Mensaje desde Kafka recibido.")

    src_ip = log.get("src_ip", "desconocido")
    attempt_counter[src_ip] += 1
    ip_command_history[src_ip].append(log.get("input", ""))

    features = extract_features(log)
    feature_history.append(features)

    df_feat = pd.DataFrame([features])
    df_norm = (df_feat - df_feat.mean()) / df_feat.std()

    anomaly_detected = False
    cluster_id = None

    if len(feature_history) >= 20:
        train_models()
        if model_trained:
            score = anomaly_model.decision_function(df_norm)[0]
            prediction = anomaly_model.predict(df_norm)[0]
            anomaly_detected = prediction == -1
            cluster_id = int(cluster_model.predict(df_norm)[0])
            features['anomaly_score'] = float(score)
            features['cluster'] = cluster_id

            if np.any(df_feat.values > pd.DataFrame(feature_history).describe().loc['75%'].values):
                features['suspicious_values'] = True

    log["attempt_count"] = attempt_counter[src_ip]
    log["anomaly"] = anomaly_detected
    log["cluster_id"] = cluster_id
    log.update(features)

    # Evaluar alerta
    reasons = []
    if log.get("eventid") == "cowrie.login.success":
        reasons.append("Login exitoso")
    if anomaly_detected:
        reasons.append("Anomalía detectada (IA)")
    if attempt_counter[src_ip] > 5:
        reasons.append("Muchos intentos de acceso")

    if reasons:
        alert_msg = f"{' / '.join(reasons)}\n\n{json.dumps(log, indent=2)}"
        send_email("ALERTA - Cowrie con IA", alert_msg)

    send_to_elasticsearch("cowrie-logs-enriched", log)

    if log_count % 100 == 0:
        analyze_ip_patterns()
        analyze_frequent_commands()
