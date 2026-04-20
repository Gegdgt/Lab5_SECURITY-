from scapy.all import rdpcap, sniff, IP, TCP, UDP, Raw
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest

PCAP_FILE = "analisis_paquetes.pcap"


# =========================
# PARTE 1: Testeo de Scapy
# =========================

print("\n=== Captura / lectura de 10 paquetes ===")

# Si quieres capturar paquetes reales, usa esto:
# paquetes_test = sniff(count=10)

# Si no quieres capturar tráfico real, puedes leer los primeros 10 del pcap:
paquetes_test = rdpcap(PCAP_FILE)[:10]

for i, pkt in enumerate(paquetes_test, start=1):
    print(f"\nPaquete {i}")
    print("Tipo:", type(pkt))
    print("Longitud:", len(pkt))
    print("Contenido:")
    print(pkt.summary())


print("\n=== Columnas solicitadas: Src Address, Dst Address, Src Port, Dst Port ===")

for pkt in paquetes_test:
    src_ip = pkt[IP].src if IP in pkt else None
    dst_ip = pkt[IP].dst if IP in pkt else None

    src_port = None
    dst_port = None

    if TCP in pkt:
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
    elif UDP in pkt:
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport

    print(src_ip, dst_ip, src_port, dst_port)


# =========================
# PARTE 2: PCAP a DataFrame
# =========================

paquetes = rdpcap(PCAP_FILE)

datos = []

for i, pkt in enumerate(paquetes, start=1):
    if IP in pkt:
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        pkt_len = len(pkt)

        src_port = None
        dst_port = None
        protocol = None

        if TCP in pkt:
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            protocol = "TCP"
        elif UDP in pkt:
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
            protocol = "UDP"
        else:
            protocol = str(pkt[IP].proto)

        payload = bytes(pkt[Raw].load) if Raw in pkt else b""
        payload_len = len(payload)

        datos.append({
            "No": i,
            "Src Address": src_ip,
            "Dst Address": dst_ip,
            "Src Port": src_port,
            "Dst Port": dst_port,
            "Protocol": protocol,
            "pkt_len": pkt_len,
            "payload": payload,
            "payload_len": payload_len
        })

df = pd.DataFrame(datos)

print("\n=== DataFrame ===")
print(df.head())
print("\nTotal de paquetes:", len(df))


# =========================
# PARTE 3: Estadísticas básicas
# =========================

ip_origen_mas_frecuente = df["Src Address"].value_counts().idxmax()
ip_destino_mas_frecuente = df["Dst Address"].value_counts().idxmax()

print("\n=== Estadísticas básicas ===")
print("IP origen más frecuente:", ip_origen_mas_frecuente)
print("IP destino más frecuente:", ip_destino_mas_frecuente)

ips_comunicadas = df[df["Src Address"] == ip_origen_mas_frecuente]["Dst Address"].unique()
print("\nIPs a las que se comunica la IP origen más frecuente:")
print(ips_comunicadas)

puertos_destino = df[df["Src Address"] == ip_origen_mas_frecuente]["Dst Port"].value_counts()
print("\nPuertos destino usados por la IP origen más frecuente:")
print(puertos_destino)

puertos_origen = df[df["Dst Address"] == ip_destino_mas_frecuente]["Src Port"].value_counts()
print("\nPuertos origen usados hacia la IP destino más frecuente:")
print(puertos_origen)

print("\nPropósito de puertos:")
print("Puerto 53: DNS, usado para consultas y respuestas de resolución de nombres.")
print("Puertos como 15812 o 23903: puertos efímeros/temporales usados por clientes.")


# =========================
# PARTE 4: Z-Score normal
# =========================

media = df["payload_len"].mean()
desviacion = df["payload_len"].std()

df["z_score"] = (df["payload_len"] - media) / desviacion

anomalias_z2 = df[df["z_score"].abs() > 2]
anomalias_z3 = df[df["z_score"].abs() > 3]

print("\n=== Z-Score usando media y desviación del PCAP ===")
print("Media payload_len:", media)
print("Desviación payload_len:", desviacion)

print("\nPaquetes con |Z| > 2:")
print(anomalias_z2[["No", "Src Address", "Dst Address", "Src Port", "Dst Port", "payload_len", "z_score"]])

print("\nPaquetes con |Z| > 3:")
print(anomalias_z3[["No", "Src Address", "Dst Address", "Src Port", "Dst Port", "payload_len", "z_score"]])


# Histograma
plt.figure(figsize=(8, 5))
plt.hist(df["payload_len"], bins=15)
plt.title("Histograma de payload_len")
plt.xlabel("Tamaño del payload")
plt.ylabel("Frecuencia")
plt.tight_layout()
plt.show()


# =========================
# PARTE 4c: Z-Score con conocimiento de dominio DNS
# =========================

media_dns = 50
desviacion_dns = 15

df["z_score_dns"] = (df["payload_len"] - media_dns) / desviacion_dns

anomalias_dns = df[df["z_score_dns"].abs() > 3]

print("\n=== Z-Score usando conocimiento de dominio DNS ===")
print("Media DNS usada:", media_dns)
print("Desviación DNS usada:", desviacion_dns)

print("\nPaquetes anómalos con |Z| > 3 usando referencia DNS:")
print(anomalias_dns[["No", "Src Address", "Dst Address", "Src Port", "Dst Port", "payload_len", "z_score_dns"]])

print("\nCantidad de paquetes detectados:", len(anomalias_dns))


# =========================
# PARTE 5: Gráficas de payload
# =========================

def grafica_barras_horizontal(serie, titulo, xlabel, ylabel):
    plt.figure(figsize=(9, 5))
    serie.sort_values().plot(kind="barh")
    plt.title(titulo)
    plt.xlabel(xlabel)
    plt.ylabel(ylabel)
    plt.tight_layout()
    plt.show()


payload_por_src = df.groupby("Src Address")["payload_len"].sum()
grafica_barras_horizontal(
    payload_por_src,
    "Suma de payloads enviados por IP origen",
    "Suma de payloads",
    "IP origen"
)

payload_por_dst = df.groupby("Dst Address")["payload_len"].sum()
grafica_barras_horizontal(
    payload_por_dst,
    "Suma de payloads recibidos por IP destino",
    "Suma de payloads",
    "IP destino"
)

payload_por_sport = df.groupby("Src Port")["payload_len"].sum()
grafica_barras_horizontal(
    payload_por_sport,
    "Suma de payloads enviados por puerto origen",
    "Suma de payloads",
    "Puerto origen"
)

payload_por_dport = df.groupby("Dst Port")["payload_len"].sum()
grafica_barras_horizontal(
    payload_por_dport,
    "Suma de payloads recibidos por puerto destino",
    "Suma de payloads",
    "Puerto destino"
)


# =========================
# PARTE 6: Isolation Forest
# =========================

contamination = len(anomalias_dns) / len(df)

modelo = IsolationForest(
    contamination=contamination,
    random_state=42
)

columnas_numericas = df[["payload_len", "pkt_len"]]

df["iforest_result"] = modelo.fit_predict(columnas_numericas)

anomalias_iforest = df[df["iforest_result"] == -1]

print("\n=== Isolation Forest ===")
print("Contamination:", contamination)

print("\nPaquetes marcados como anomalías:")
print(anomalias_iforest[["No", "Src Address", "Dst Address", "Src Port", "Dst Port", "payload_len", "pkt_len"]])


# =========================
# PARTE 7: Investigación del payload
# =========================

print("\n=== Investigación del payload ===")

df_ip_frecuente = df[df["Src Address"] == ip_origen_mas_frecuente]

print("\nDataFrame con IP origen más frecuente:")
print(df_ip_frecuente[["No", "Src Address", "Dst Address", "payload_len"]].head())

agrupado_payload = df_ip_frecuente.groupby(
    ["Src Address", "Dst Address"]
)["payload_len"].sum().reset_index()

print("\nBytes intercambiados agrupados por Src Address y Dst Address:")
print(agrupado_payload)

ip_sospechosa = agrupado_payload.sort_values(
    by="payload_len",
    ascending=False
).iloc[0]["Dst Address"]

print("\nIP sospechosa:", ip_sospechosa)

conversacion = df[
    (
        (df["Src Address"] == ip_origen_mas_frecuente) &
        (df["Dst Address"] == ip_sospechosa)
    )
    |
    (
        (df["Src Address"] == ip_sospechosa) &
        (df["Dst Address"] == ip_origen_mas_frecuente)
    )
]

print("\nConversación entre IP frecuente e IP sospechosa:")
print(conversacion[["No", "Src Address", "Dst Address", "Src Port", "Dst Port", "payload_len"]])

payloads = conversacion["payload"].tolist()

print("\nContenido del primer payload en bytes:")
print(payloads[0])

print("\nPrimeros bytes del primer payload en hexadecimal:")
print(payloads[0][:80].hex())

print("\nPrimeros bytes interpretados como texto parcial:")
print(payloads[0][:120])