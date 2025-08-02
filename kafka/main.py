from kafka import KafkaConsumer
import smtplib
import json
import os
import time
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

print(" Script iniciado")

EMAIL_FROM = "hsaradenisse@gmail.com"
EMAIL_TO = "hsaradenisse@gmail.com"
EMAIL_PASS = os.getenv("EMAIL_PASSWORD")

consumer = KafkaConsumer(
    'cowrie_logs',
    bootstrap_servers='kafka:9092',
    value_deserializer=lambda m: json.loads(m.decode('utf-8')),
    auto_offset_reset='latest',
    enable_auto_commit=True,
    group_id='cowrie-alert-email'
)

print(" Kafka consumer creado, esperando mensajes...")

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

        print(" Alerta enviada por correo.")
    except Exception as e:
        print(" Error enviando correo:", e)

for msg in consumer:
    print(" Mensaje recibido, procesando...")
    log = msg.value
    print(" Recibido:", json.dumps(log, indent=2))

    if log.get("eventid") == "cowrie.login.success":
        alert_msg = f"Login exitoso detectado\n\n{json.dumps(log, indent=2)}"
        send_email("Alerta de Seguridad - Cowrie", alert_msg)