"""Spanish offline reference. Protocol names and specification links live in help.py."""

LAYERS = {
    "2 · Data link": "2 · Enlace de datos",
    "3 · Network": "3 · Red",
    "4 · Transport": "4 · Transporte",
    "4 · Transport (above UDP)": "4 · Transporte (sobre UDP)",
    "6 · Presentation (approximate)": "6 · Presentación (aproximada)",
    "7 · Application": "7 · Aplicación",
    "7 · Application with network and link components": "7 · Aplicación con componentes de red y enlace",
    "7 · Application with transport and data-link components": (
        "7 · Aplicación con componentes de transporte y enlace"
    ),
}

# Description, header layout, fields, ports, example and security considerations.
PROTOCOLS = {
    "eth": (
        "Transporta tramas entre dispositivos de un enlace local.",
        "Destino 6 | Origen 6 | EtherType/longitud 2 | Datos | FCS 4",
        "El destino y el origen identifican los extremos del enlace. EtherType 0x0800 indica IPv4 y 0x86DD, IPv6. Cada etiqueta VLAN añade cuatro bytes.",
        "—",
        "ff ff ff ff ff ff  02 00 00 00 00 01  08 06 (cabecera ARP de difusión)",
        "Las interfaces de captura suelen omitir el FCS. La MAC de origen puede falsificarse.",
    ),
    "arp": (
        "Resuelve direcciones de protocolo a direcciones de enlace en la red local.",
        "Tipo de hardware 2 | Tipo de protocolo 2 | Tamaños de dirección 1+1 | Operación 2 | Direcciones del emisor | Direcciones del destino",
        "Ethernet con IPv4 usa el tipo de hardware 1, el protocolo 0x0800 y direcciones de 6 y 4 bytes. La operación 1 indica solicitud y la 2, respuesta.",
        "—",
        "00 01 08 00 06 04 00 01 (cabecera de solicitud Ethernet/IPv4)",
        "Las respuestas ARP carecen de autenticación integrada. Comprueba los cambios de dirección inesperados.",
    ),
    "ip": (
        "Encamina datagramas sin conexión mediante direcciones de 32 bits.",
        "Versión/IHL 1 | Campo DS 1 | Longitud 2 | ID 2 | Flags/desplazamiento 2 | TTL 1 | Protocolo 1 | Suma de comprobación 2 | Origen 4 | Destino 4 | Opciones",
        "IHL cuenta palabras de 32 bits. La longitud total incluye la cabecera. TTL disminuye en cada salto. La suma de la cabecera cubre solo sus bytes.",
        "—",
        "45 00 00 1c 12 34 00 00 40 11 (IHL 5, longitud 28, UDP)",
        "El desplazamiento de fragmento usa unidades de ocho bytes. Compara la longitud capturada con la declarada antes de leer la carga.",
    ),
    "ipv6": (
        "Encamina datagramas con direcciones de 128 bits y una cadena extensible de cabeceras.",
        "Versión/clase de tráfico/etiqueta de flujo 4 | Longitud de carga 2 | Siguiente cabecera 1 | Límite de saltos 1 | Origen 16 | Destino 16",
        "La longitud de carga excluye la cabecera fija de 40 bytes. El campo Siguiente cabecera indica una extensión o el protocolo de nivel superior.",
        "—",
        "60 00 00 00 00 08 11 40 (inicio de la cabecera fija, UDP, límite de 64 saltos)",
        "Solo el origen fragmenta. Las sumas de comprobación de nivel superior y las extensiones requieren un contexto completo.",
    ),
    "icmp": (
        "Notifica problemas de entrega en IPv4 y facilita el diagnóstico.",
        "Tipo 1 | Código 1 | Suma de comprobación 2 | Bytes específicos del tipo",
        "El tipo determina la estructura y el código precisa el motivo. Una solicitud de eco usa el tipo 8 y la respuesta el tipo 0.",
        "—",
        "08 00 f7 ff 00 00 00 00 (solicitud de eco mínima)",
        "El paquete citado puede estar truncado. Recibir el mensaje no autentica al remitente.",
    ),
    "icmpv6": (
        "Transporta errores y mensajes informativos de IPv6.",
        "Tipo 1 | Código 1 | Suma de comprobación 2 | Bytes específicos del tipo",
        "Los tipos de error son inferiores a 128. La solicitud de eco usa 128 y la respuesta 129. La suma incluye una pseudocabecera IPv6.",
        "—",
        "80 00 (tipo y código de una solicitud de eco)",
        "Packet Too Big es necesario para descubrir la MTU de ruta. Verifica el mensaje y el contexto antes de actuar.",
    ),
    "tcp": (
        "Proporciona un flujo fiable y ordenado de bytes entre dos extremos.",
        "Puertos 2+2 | Secuencia 4 | Confirmación 4 | Longitud de cabecera/flags 2 | Ventana 2 | Suma de comprobación 2 | Puntero urgente 2 | Opciones",
        "El desplazamiento de datos cuenta palabras de 32 bits. Los números de secuencia indexan bytes módulo 2³². La confirmación indica la próxima secuencia esperada.",
        "Dependen de la aplicación",
        "c0 00 01 bb 00 00 00 01 (origen 49152, destino 443, secuencia 1)",
        "Los segmentos retransmitidos o ausentes complican el reensamblado. La suma de comprobación no autentica los datos.",
    ),
    "udp": (
        "Transfiere datagramas independientes entre puertos.",
        "Puerto de origen 2 | Puerto de destino 2 | Longitud 2 | Suma de comprobación 2 | Datos",
        "La longitud incluye los ocho bytes de la cabecera. En IPv4, una suma cero indica omisión. IPv6 generalmente requiere la suma.",
        "Dependen de la aplicación",
        "00 35 c0 00 00 08 00 00 (datagrama UDP vacío sobre IPv4, sin suma de comprobación)",
        "No garantiza entrega ni orden. Correlaciona solicitudes y respuestas en la capa de aplicación.",
    ),
    "dns": (
        "Relaciona nombres con registros de recursos, como direcciones y servidores de correo.",
        "ID 2 | Flags 2 | QDCOUNT 2 | ANCOUNT 2 | NSCOUNT 2 | ARCOUNT 2 | Secciones",
        "El ID correlaciona mensajes. QR distingue respuestas de consultas. Los contadores indican cuántas entradas hay por sección. Los punteros de compresión referencian posiciones dentro del mensaje.",
        "53 UDP/TCP",
        "12 34 01 00 00 01 00 00 00 00 00 00 (cabecera DNS de una pregunta)",
        "DNSSEC y el transporte cifrado tienen objetivos distintos. Valida los límites de los contadores y punteros.",
    ),
    "dhcp": (
        "Asigna configuración IPv4 y concesiones de dirección por tiempo limitado.",
        "Cabecera BOOTP fija 236 | Cookie mágica 4 | Opciones",
        "El ID de transacción correlaciona mensajes. La opción 53 identifica el tipo de mensaje DHCP. Las opciones usan tipo, longitud y valor, con códigos especiales de relleno y fin.",
        "67 servidor / 68 cliente, UDP",
        "63 82 53 63 35 01 01 ff (cookie, opción Discover y fin)",
        "Las ofertas de origen no autorizado pueden cambiar la configuración. Comprueba el identificador de servidor, las concesiones y la red de origen.",
    ),
    "http": (
        "Transfiere solicitudes y respuestas. Este artículo resume el formato de HTTP/1.1 en la red.",
        "Línea inicial | Líneas de cabecera | Línea vacía | Cuerpo opcional",
        "Una solicitud comienza por método, destino y versión. Una respuesta empieza por la línea de estado. Content-Length y la codificación de transferencia determinan la delimitación del mensaje.",
        "80 TCP (HTTP) y 443 para HTTPS",
        "GET / HTTP/1.1\\r\\nHost: example.com\\r\\n\\r\\n",
        "Las cabeceras de delimitación contradictorias requieren atención. En HTTPS, la captura generalmente muestra registros cifrados.",
    ),
    "tls": (
        "Autentica a los interlocutores y protege los datos de aplicación en tránsito.",
        "Tipo de contenido 1 | Versión de registro heredada 2 | Longitud 2 | Fragmento",
        "La longitud excluye los cinco bytes de la cabecera. En TLS 1.3, el registro cifrado se identifica externamente como datos de aplicación y lleva el tipo real en su interior.",
        "Dependen del servicio. 443 es frecuente.",
        "16 03 03 00 2a (cabecera de un registro de negociación de 42 bytes)",
        "Los metadatos de un registro no exponen por sí solos los datos cifrados.",
    ),
    "mqtt": (
        "Publica mensajes en temas mediante un intermediario.",
        "Tipo de paquete/flags 1 | Longitud restante 1–4 | Cabecera variable | Carga",
        "La longitud restante cuenta los bytes posteriores al campo. El tipo de paquete determina los flags válidos y los demás campos.",
        "1883 TCP y 8883 con TLS",
        "c0 00 (PINGREQ)",
        "Usa controles de acceso en el intermediario y TLS cuando corresponda. El nombre del tema no identifica al emisor.",
    ),
    "coap": (
        "Permite solicitudes y respuestas en dispositivos con recursos limitados.",
        "Versión/tipo/longitud del token 1 | Código 1 | ID del mensaje 2 | Token | Opciones | Carga",
        "El ID permite deduplicar mensajes y el token correlaciona solicitudes y respuestas. Las opciones codifican diferencias entre sus números.",
        "5683 UDP y 5684 para CoAP sobre DTLS",
        "40 01 12 34 (GET confirmable con token vacío)",
        "Los mensajes sin autenticación se pueden suplantar. Usa DTLS o protección a nivel de aplicación según el caso.",
    ),
    "modbus": (
        "Intercambia datos de dispositivos y solicitudes de control mediante Modbus sobre TCP.",
        "ID de transacción 2 | ID de protocolo 2 | Longitud 2 | ID de unidad 1 | Código de función 1 | Datos",
        "La longitud MBAP cuenta el ID de unidad y la PDU. El ID de protocolo 0 identifica Modbus. El código de función determina la estructura de datos.",
        "502 TCP",
        "00 01 00 00 00 06 01 03 00 00 00 01 (lectura de un registro de retención)",
        "El Modbus TCP estándar carece de autenticación criptográfica. Separa las redes de gestión y control.",
    ),
    "bacnet": (
        "Interconecta dispositivos de automatización de edificios.",
        "Tipo de BVLC BACnet/IP 1 | Función 1 | Longitud 2 | NPDU | APDU",
        "En BACnet/IP clásico, 0x81 identifica el tipo BVLC y la longitud incluye esa cabecera. La APDU depende del servicio y del tipo de PDU.",
        "47808 UDP (BACnet/IP clásico)",
        "81 0b 00 08 01 20 ff ff (prefijo de difusión ilustrativo con NPDU incompleta)",
        "BACnet/IP clásico y BACnet Secure Connect usan modelos de confianza distintos. Un identificador de objeto visible no autentica al emisor.",
    ),
    "dnp3": (
        "Intercambia telemetría y control entre estaciones remotas y maestras.",
        "Inicio 2 | Longitud 1 | Control de enlace 1 | Destino 2 | Origen 2 | CRC 2 | Bloques de datos y CRC",
        "El prefijo de enlace usa 0x05 0x64. Las direcciones son little-endian. Cada bloque lleva su CRC, por lo que las posiciones en la trama difieren de las reensambladas.",
        "20000 TCP/UDP",
        "05 64 05 c0 01 00 00 04 (prefijo de cabecera de enlace sin CRC)",
        "El CRC detecta corrupción. Verifica aparte Secure Authentication si está configurado en la instalación.",
    ),
    "snmp": (
        "Lee y administra información estructurada de dispositivos de red.",
        "Secuencia BER de ASN.1 | Versión | Cabecera y seguridad según versión | PDU",
        "El ID correlaciona solicitudes y respuestas. Las vinculaciones de variables asocian identificadores de objetos con valores. SNMPv3 usa una envoltura distinta.",
        "161 para solicitudes y 162 para notificaciones, normalmente UDP",
        "30 … 02 01 01 … (secuencia BER con el campo de versión SNMPv2c)",
        "Las comunidades de SNMPv1/v2c pueden verse en la captura. La protección de SNMPv3 depende del nivel de seguridad.",
    ),
    "ntp": (
        "Sincroniza relojes mediante solicitudes y respuestas con marcas de tiempo.",
        "Flags/versión/modo 1 | Estrato/sondeo/precisión 3 | Retardo/dispersión raíz 8 | ID de referencia 4 | Marcas de tiempo 32",
        "El modo 3 indica una solicitud de cliente y el 4 una respuesta de servidor. Cuatro marcas permiten estimar el retardo y el desfase.",
        "123 UDP",
        "23 00 06 ec (prefijo de cabecera NTPv4 de cliente)",
        "Las respuestas de origen no autorizado pueden degradar la sincronización. Verifica la fuente de tiempo y su autenticación por separado.",
    ),
    "quic": (
        "Ofrece flujos multiplexados seguros con TLS integrado.",
        "Cabecera larga: flags 1 | Versión 4 | Longitud y CID de destino | Longitud y CID de origen | Campos específicos del tipo",
        "Las cabeceras largas y cortas tienen estructuras distintas. Los identificadores de conexión pueden sobrevivir a cambios de dirección. Los bits del número de paquete están protegidos.",
        "Puerto UDP según servicio. 443 es frecuente.",
        "c0 00 00 00 01 08 … (prefijo ilustrativo de cabecera larga de la versión 1)",
        "El contenido y los campos protegidos necesitan claves y contexto adecuados. El puerto por sí solo no confirma que se trate de QUIC.",
    ),
    "vlan": (
        "Transporta prioridad e identificadores de red local virtual en las tramas Ethernet.",
        "Identificador de protocolo de etiqueta 2 | Información de control 2 | EtherType/longitud encapsulados 2",
        "La información de control incluye tres bits de prioridad, un bit de descarte y un ID VLAN de 12 bits.",
        "—",
        "81 00 00 19 08 00 (VLAN 25 con IPv4)",
        "La etiqueta indica pertenencia lógica. Su presencia no autentica al dispositivo.",
    ),
}

GUIDES = {
    "opening-captures": (
        "Abrir capturas y sesiones",
        "Usa Archivo → Abrir captura para archivos PCAP y PCAPNG o Archivo → Abrir sesión "
        "para proyectos de Polymorph. Puedes abrirlos sin conexión. Mientras se lee un archivo, "
        "Cancelar importación conserva el espacio de trabajo actual. Si lo editas durante "
        "la importación, Polymorph vuelve a pedir confirmación antes de sustituirlo. El menú "
        "Archivo → Abrir recientes guarda las rutas de los archivos abiertos y las sesiones "
        "guardadas en este equipo. Usa Borrar archivos recientes para eliminar esas rutas.",
    ),
    "finding-packets": (
        "Buscar y filtrar paquetes",
        "Usa Búsqueda de texto para direcciones, resúmenes, comentarios y texto de los paquetes. "
        "Usa Búsqueda hexadecimal para pares de dígitos como 48 65 6c. Búsqueda por campo "
        "comprueba si existe udp.dstport o busca un valor con udp.dstport=53. El filtro de "
        "visualización de TShark admite expresiones como udp.dstport == 53. Aplicar valida "
        "la expresión y actualiza la lista. Limpiar elimina la búsqueda. Vuelve a aplicar "
        "el filtro durante una captura para incluir los paquetes que hayan llegado desde "
        "la última aplicación. Para limitar qué paquetes se registran, configura BPF "
        "por separado en Captura → Interfaces.",
    ),
}

GLOSSARY = {
    "provisioning-audit": (
        "Auditoría de configuración de red",
        "Abre Analizar → Auditoría de configuración de red. Compara las puertas de enlace y los DNS anunciados por DHCPv4 y los routers IPv6 por interfaz y VLAN. Abre los bytes de evidencia para comprobar los valores. Una vida útil IPv6 de cero registra una retirada.",
    ),
    "neighbor-audit": (
        "Auditoría de vecinos",
        "Abre una captura y selecciona Analizar → Auditoría de vecinos. Compara anuncios ARP y NDP por interfaz y VLAN y abre sus bytes originales. Un cambio también puede corresponder a una reasignación, un proxy o una conmutación por error.",
    ),
    "http-audit": (
        "Auditoría HTTP local",
        "Configura el puerto de tu servicio en 127.0.0.1. Inicia la sesión y configura el cliente con la URL de auditoría y el encabezado X-Polymorph-Audit-Token. Puedes verificar TLS hacia un servicio con certificado para localhost. Busca tramas TCP y abre Evidencia de la captura para visitar los bytes verificados de cada cabecera o cuerpo. Las vistas previas son opcionales y se guardan en memoria.",
    ),
    "encapsulation": (
        "Encapsulación",
        "Añadir cabeceras o tráileres de una capa a los datos de otra.",
    ),
    "endianness": ("Orden de bytes", "Orden de los bytes de un número de varios bytes."),
    "payload": ("Carga útil", "Datos que una capa transporta después de su propia cabecera."),
    "offset": (
        "Desplazamiento",
        "Posición respecto al inicio del búfer. El inspector empieza en cero.",
    ),
    "bitmask": (
        "Máscara de bits",
        "Patrón de bits a uno que selecciona partes de un entero. Una edición con máscara conserva los demás bits.",
    ),
    "checksum": (
        "Suma de comprobación",
        "Valor calculado para detectar cambios. Una suma IP es independiente de la integridad criptográfica.",
    ),
    "crc": ("CRC", "Código de detección de errores basado en polinomios."),
    "mtu": ("MTU", "Unidad máxima de transmisión de un enlace o ruta según el protocolo."),
    "mss": (
        "MSS",
        "Opción TCP que anuncia el tamaño máximo de datos que un extremo acepta por segmento.",
    ),
    "fragmentation": (
        "Fragmentación",
        "División de un datagrama en fragmentos para ajustarse a un límite de tamaño.",
    ),
    "sequence": (
        "Número de secuencia TCP",
        "Identifica una posición de byte en el espacio de secuencia TCP, que se reinicia módulo 2³².",
    ),
    "ack": ("Confirmación TCP", "Indica el próximo número de secuencia que espera el receptor."),
    "bpf": (
        "BPF",
        "Filtro aplicado al decidir qué tramas capturar, por ejemplo tcp port 443. Un filtro de visualización de TShark, como tcp.port == 443, se aplica después.",
    ),
    "netfilter": (
        "Netfilter",
        "Infraestructura del núcleo Linux para procesamiento de paquetes y cortafuegos.",
    ),
    "nfqueue": (
        "NFQUEUE",
        "Mecanismo de Netfilter que entrega paquetes a un proceso de usuario y recibe un veredicto.",
    ),
    "windivert": (
        "WinDivert",
        "Controlador e interfaz de usuario para capturar y desviar paquetes en Windows.",
    ),
    "pcap": (
        "PCAP",
        "Formato de tramas con marcas de tiempo y un único tipo de enlace por archivo.",
    ),
    "pcapng": (
        "PCAPNG",
        "Formato de captura por bloques que admite varias interfaces, tipos de enlace y resoluciones temporales.",
    ),
    "network": ("Orden de bytes de red", "Orden big-endian usado en muchos enteros de protocolo."),
    "dissector": (
        "Disector",
        "Decodificador que identifica capas e interpreta campos y metadatos.",
    ),
    "reassembly": (
        "Reensamblado",
        "Unión de fragmentos o segmentos. Los bytes ausentes o solapados afectan lo que puede reconstruirse.",
    ),
    "entropy": (
        "Entropía",
        "La entropía de Shannon mide la diversidad de frecuencias de los bytes. Una entropía alta por sí sola no identifica cifrado ni compresión.",
    ),
}

U16 = "2 bytes, sin signo, big-endian."
U32 = "4 bytes, sin signo, big-endian."
FIELD_HELP = {
    "eth.type": (
        U16,
        "0x0800 identifica IPv4, 0x0806 ARP y 0x86DD IPv6. Hasta 1500 indica longitud.",
    ),
    "vlan.id": (
        "12 bits, máscara 0x0FFF.",
        "El ID 0 indica una etiqueta de prioridad. El ID 4095 está reservado.",
    ),
    "ip.hdr_len": (
        "4 bits, en palabras de 32 bits.",
        "5 equivale a 20 bytes. Un valor mayor indica opciones.",
    ),
    "ip.len": (
        U16,
        "Incluye la cabecera IPv4 y los datos. Una captura más corta puede estar truncada.",
    ),
    "ip.frag_offset": (
        "13 bits, en unidades de ocho bytes.",
        "Interprétalo con el indicador de más fragmentos y el campo Identificación. Un fragmento puede carecer de cabecera de transporte.",
    ),
    "ip.src": (
        "4 bytes, dirección IPv4 en orden de bytes de red.",
        "Cambiar la dirección afecta a la suma de la cabecera IPv4 y a la pseudocabecera de TCP o UDP.",
    ),
    "ipv6.nxt": (
        "1 byte, sin signo.",
        "Identifica una extensión o un protocolo superior. 59 indica que no hay siguiente cabecera.",
    ),
    "ipv6.plen": (
        U16,
        "Incluye las extensiones. Un valor cero puede requerir interpretar un jumbograma.",
    ),
    "tcp.seq_raw": (
        U32,
        "La numeración se repite módulo 2³². SYN consume una posición antes de la carga.",
    ),
    "tcp.ack_raw": (U32, "Si ACK está activo, indica el próximo número de secuencia esperado."),
    "tcp.dstport": (
        U16,
        "Identifica la aplicación de destino. El puerto por sí solo no identifica el protocolo.",
    ),
    "udp.length": (
        U16,
        "Incluye la cabecera. Un datagrama UDP ordinario mide al menos ocho bytes.",
    ),
    "udp.checksum": (
        U16,
        "Incluye una pseudocabecera IP. Cero indica omisión en IPv4. En IPv6 normalmente se exige una suma distinta de cero.",
    ),
}
