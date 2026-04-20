# Laboratorio #5 - Análisis de tráfico

## 1. Objetivo

El objetivo de este laboratorio es analizar una captura de tráfico de red utilizando Python, Scapy, Pandas y técnicas de detección de anomalías.  
Se busca identificar comportamientos sospechosos dentro del archivo `analisis_paquetes.pcap`, aplicando análisis estadístico, Z-Score, Isolation Forest y revisión manual del payload.

---

## 2. Testeo de la herramienta

Para verificar que Scapy funciona correctamente, se cargaron los primeros 10 paquetes del archivo PCAP y se imprimió el tipo de dato, longitud y resumen del contenido.

### Código utilizado

```python
from scapy.all import rdpcap

paquetes = rdpcap("analisis_paquetes.pcap")

for i, pkt in enumerate(paquetes[:10], start=1):
    print(f"Paquete {i}")
    print("Tipo:", type(pkt))
    print("Longitud:", len(pkt))
    print("Contenido:", pkt.summary())
````

### Resultado

Se logró leer correctamente el archivo PCAP. Los paquetes contienen tráfico de red principalmente asociado al protocolo UDP y al puerto 53, correspondiente a DNS.

---

## 3. Columnas solicitadas

Se extrajeron las siguientes columnas:

* Src Address
* Dst Address
* Src Port
* Dst Port

### Código utilizado

```python
from scapy.all import IP, TCP, UDP

for pkt in paquetes[:10]:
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
```

### Resultado general observado

La mayoría de paquetes utilizan el puerto `53`, lo que indica tráfico relacionado con DNS.

---

## 4. Conversión del PCAP a DataFrame

Se convirtió el archivo PCAP a un DataFrame para facilitar el análisis estadístico.

### Columnas principales del DataFrame

* No
* Src Address
* Dst Address
* Src Port
* Dst Port
* Protocol
* pkt_len
* payload
* payload_len

### Resultado

El archivo contiene un total de:

```text
62 paquetes
```

---

## 5. Estadísticas básicas

### a. IP origen más frecuente

La IP origen más frecuente fue:

```text
10.1.10.53
```

Esta IP aparece como origen en 31 paquetes.

---

### b. IP destino más frecuente

La IP destino más frecuente fue:

```text
10.1.10.53
```

Esta IP también aparece como destino en 31 paquetes.

---

### c. ¿A qué IPs se comunica la IP origen más frecuente?

La IP `10.1.10.53` se comunica principalmente con:

```text
84.54.22.33
75.75.75.75
```

La comunicación más fuerte ocurre con:

```text
84.54.22.33
```

---

### d. ¿A qué puertos destino se comunica la IP del inciso a?

La IP `10.1.10.53` se comunica principalmente al puerto:

```text
53
```

---

### e. ¿A qué puertos origen se comunica la IP del inciso b?

La IP destino más frecuente recibe tráfico principalmente desde el puerto:

```text
53
```

---

### f. Propósito de los puertos encontrados

El puerto más frecuente es:

```text
53
```

El puerto 53 corresponde al protocolo DNS. DNS se utiliza para traducir nombres de dominio, como `google.com`, a direcciones IP.

También aparecen puertos efímeros como:

```text
15812
23903
```

Estos puertos normalmente son usados temporalmente por clientes para iniciar conexiones hacia servicios como DNS.

---

## 6. Z-Score sobre el tamaño del payload

Se calculó el Z-Score sobre la columna `payload_len`.

### Fórmula utilizada

```text
Z = (valor - media) / desviación estándar
```

### Resultados estadísticos

```text
Media de payload_len: 481.34 bytes
Desviación estándar: 460.27 bytes
Payload mínimo: 37 bytes
Payload máximo: 1023 bytes
```

---

### a. ¿Hay paquetes con |Z| > 2 o |Z| > 3?

No se encontraron paquetes con:

```text
|Z| > 2
```

Tampoco se encontraron paquetes con:

```text
|Z| > 3
```

### Interpretación

Aunque existen paquetes con payloads grandes, el Z-Score tradicional no los detectó como anomalías porque la media y la desviación estándar fueron calculadas usando todo el PCAP.

Como hay muchos paquetes grandes dentro de la captura, estos afectan la media y la desviación estándar. Por eso, el comportamiento anómalo termina pareciendo parte normal de la distribución.

---

### b. Histograma de payload_len

La distribución de `payload_len` no es normal.

Se observan varios paquetes pequeños, cercanos a 37, 56, 77 y 89 bytes, pero también muchos paquetes grandes entre aproximadamente 900 y 1023 bytes.

### Respuesta

La distribución no es normal porque los tamaños de payload están separados en grupos. Hay tráfico pequeño, que parece más normal para DNS, y tráfico demasiado grande, que resulta sospechoso.

Por esta razón, el Z-Score tradicional no funciona bien. El Z-Score asume una distribución más cercana a una distribución normal, pero en este caso los datos están sesgados por muchos paquetes grandes.

---

### c. Z-Score usando conocimiento de dominio DNS

Para este inciso se usaron los valores dados en el laboratorio:

```text
Media DNS esperada: 50 bytes
Desviación estándar DNS esperada: 15 bytes
```

Con estos valores, se detectaron paquetes anómalos usando:

```text
|Z| > 3
```

### Resultado

Se detectaron:

```text
29 paquetes anómalos
```

Estos paquetes corresponden principalmente a la comunicación:

```text
10.1.10.53 -> 84.54.22.33
```

Los payloads detectados tienen tamaños grandes, por ejemplo:

```text
933, 947, 984, 970, 975, 1017, 980, 951, 931, 964, 1023 bytes
```

### Interpretación

Estos tamaños son demasiado grandes para una consulta DNS típica. Por lo tanto, al usar conocimiento del protocolo DNS, sí se logra detectar tráfico sospechoso.

---

### d. Importancia de conocer el protocolo analizado

Este resultado demuestra que no basta con aplicar técnicas estadísticas de forma automática.

Es importante conocer el protocolo que se está analizando, porque cada protocolo tiene comportamientos esperados. En este caso, DNS normalmente utiliza payloads pequeños. Por eso, al observar paquetes DNS con payloads cercanos a 1000 bytes, se puede considerar que el tráfico es sospechoso.

El conocimiento de dominio permite ajustar mejor los umbrales de detección y encontrar anomalías que el análisis estadístico general puede pasar por alto.

---

## 7. Gráficas de payload

### a. Suma de payloads enviados por IP origen

La IP que más payload envió fue:

```text
10.1.10.53
```

Esto indica que esta IP tiene un comportamiento relevante dentro de la captura.

---

### b. Suma de payloads recibidos por IP destino

La IP que más payload recibió fue:

```text
84.54.22.33
```

Esto confirma que la comunicación entre `10.1.10.53` y `84.54.22.33` es la más significativa en términos de bytes enviados.

---

### c. Suma de payloads enviados por puerto origen

El puerto origen más relevante fue:

```text
53
```

Esto indica que el tráfico sospechoso está asociado a DNS.

---

### d. Suma de payloads recibidos por puerto destino

El puerto destino más relevante fue:

```text
53
```

Esto refuerza que el análisis se centra en tráfico DNS.

---

## 8. Isolation Forest

Se entrenó un modelo Isolation Forest usando las columnas numéricas:

```text
payload_len
pkt_len
```

El valor de `contamination` se calculó con la siguiente fórmula:

```text
contamination = paquetes anómalos detectados en 4c / total de paquetes
```

Sustituyendo valores:

```text
contamination = 29 / 62
contamination = 0.4677
```

---

### a. ¿Qué paquetes son marcados como anomalías?

Isolation Forest marcó como anomalías 29 paquetes.

La mayoría corresponden a la conversación:

```text
10.1.10.53 -> 84.54.22.33
```

Con payloads grandes, por ejemplo:

```text
933
947
984
970
975
1017
980
951
931
964
1023
1009
1011
1007
982
989
999
941
560
```

---

### b. ¿Coinciden las anomalías con las IPs o conversaciones sospechosas?

Sí, las anomalías detectadas por Isolation Forest coinciden principalmente con la conversación sospechosa identificada por el Z-Score con conocimiento de dominio.

La conversación más sospechosa es:

```text
10.1.10.53 <-> 84.54.22.33
```

Esto confirma que el tráfico entre esas IPs tiene un comportamiento fuera de lo normal, especialmente por el tamaño de los payloads enviados mediante el puerto 53.

---

## 9. Investigación del payload

### a. DataFrame con la IP origen más frecuente

Se creó un nuevo DataFrame filtrando únicamente los paquetes donde la IP origen es:

```text
10.1.10.53
```

---

### b. Agrupación por Src Address, Dst Address y payload

Al agrupar los bytes enviados desde `10.1.10.53`, se obtuvo que la mayor cantidad de payload fue enviada hacia:

```text
84.54.22.33
```

---

### c. IP que más ha intercambiado bytes con la IP más frecuente

La IP que más ha intercambiado bytes con `10.1.10.53` fue:

```text
84.54.22.33
```

La cantidad enviada desde `10.1.10.53` hacia `84.54.22.33` fue aproximadamente:

```text
27979 bytes
```

Esto confirma que `84.54.22.33` es la IP sospechosa identificada por las técnicas automáticas.

---

### d. Conversación entre IP frecuente e IP sospechosa

Se creó un nuevo DataFrame con la conversación entre:

```text
10.1.10.53
84.54.22.33
```

La conversación contiene:

```text
58 paquetes
```

---

### e. Payloads en un array

Se extrajeron los payloads de esa conversación y se almacenaron en un array para analizarlos manualmente.

---

### f. Contenido del primer payload

Al revisar el primer payload, se observa que inicia como una consulta relacionada con DNS, pero luego aparecen datos que no corresponden normalmente a una consulta DNS.

Parte del contenido observado incluye:

```text
google.com
PNG
IHDR
IDAT
```

---

### g. Análisis manual del payload

Los primeros bytes muestran contenido relacionado con una imagen PNG.

Se encontraron cadenas como:

```text
PNG
IHDR
IDAT
IEND
```

Estos valores son característicos de archivos PNG, no de tráfico DNS normal.

### ¿Qué dato no hace sentido?

No hace sentido que dentro de tráfico DNS por el puerto 53 se esté enviando contenido de una imagen PNG.

DNS debería transportar consultas y respuestas de resolución de nombres, no fragmentos de archivos de imagen.

---

## 10. Ataque detectado

El comportamiento detectado parece ser un caso de:

```text
DNS Tunneling o exfiltración de datos mediante DNS
```

Esto significa que se está usando el protocolo DNS para transportar datos que no deberían enviarse por ese canal.

En este caso, el tráfico aparenta ser DNS porque usa el puerto 53, pero el payload contiene información relacionada con un archivo PNG.

---

## 11. Importancia de combinar técnicas automáticas con análisis manual

Las técnicas automáticas como Z-Score e Isolation Forest ayudan a identificar tráfico sospechoso de forma rápida.

Sin embargo, estas técnicas solo indican que algo es anómalo. No explican por sí solas qué está ocurriendo.

Por eso es importante revisar manualmente el payload. En este laboratorio, el análisis manual permitió confirmar que los paquetes sospechosos contenían datos de una imagen PNG dentro de tráfico DNS.

Esto demuestra que la combinación de análisis automático y revisión manual permite llegar a una conclusión más confiable sobre el tipo de ataque.

---

## 12. Conclusión

En este laboratorio se analizó una captura de tráfico de red utilizando Scapy, Pandas, Z-Score, gráficas e Isolation Forest.

Primero, se identificó que la IP más frecuente era:

```text
10.1.10.53
```

Luego, se encontró que esta IP se comunicaba principalmente con:

```text
84.54.22.33
```

El tráfico estaba asociado al puerto:

```text
53
```

correspondiente a DNS.

El Z-Score tradicional no detectó anomalías porque la distribución del payload no era normal y los paquetes grandes afectaban la media y desviación estándar.

Sin embargo, al aplicar Z-Score con conocimiento de dominio DNS, usando una media esperada de 50 bytes y desviación estándar de 15 bytes, se detectaron 29 paquetes anómalos.

Isolation Forest también identificó como sospechosos varios de estos paquetes.

Finalmente, al revisar manualmente el payload, se encontraron datos relacionados con una imagen PNG dentro del tráfico DNS. Esto permitió concluir que el tráfico corresponde posiblemente a DNS Tunneling o exfiltración de datos usando DNS.

Por lo tanto, el análisis demuestra la importancia de combinar técnicas estadísticas, modelos de detección de anomalías y revisión manual del contenido para confirmar comportamientos maliciosos en una red.
