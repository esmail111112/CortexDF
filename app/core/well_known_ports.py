"""Static reference: TCP/UDP port -> recognised service name.

This is **public IANA reference data**, not a security judgement. A port being
on this list means only "this is a standard registered service port" -- it is a
recognition aid for the investigator (so ``:443`` reads as "HTTPS" at a glance),
never a statement that a connection is safe *or* suspicious. Risk scoring is
Stage 7's job.

The list covers the common well-known (0-1023) services plus a handful of very
widely-deployed registered ports (RDP, MSSQL, PostgreSQL, ...). It is
deliberately conservative: ambiguous or rarely-seen assignments are left out so
a match is meaningful.
"""

from __future__ import annotations

from typing import Optional

__all__ = ["WELL_KNOWN_PORTS", "known_service"]

# port -> short label shown on the badge
WELL_KNOWN_PORTS: dict[int, str] = {
    7: "Echo",
    19: "CHARGEN",
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    37: "TIME",
    42: "WINS",
    43: "WHOIS",
    49: "TACACS",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    70: "Gopher",
    79: "Finger",
    80: "HTTP",
    88: "Kerberos",
    102: "MS-EXCHANGE",
    110: "POP3",
    111: "RPCBIND",
    113: "IDENT",
    119: "NNTP",
    123: "NTP",
    135: "MS-RPC",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP-TRAP",
    179: "BGP",
    194: "IRC",
    201: "AppleTalk",
    264: "BGMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    464: "Kerberos-PW",
    465: "SMTPS",
    500: "IKE/ISAKMP",
    514: "Syslog",
    515: "LPD",
    520: "RIP",
    521: "RIPng",
    546: "DHCPv6-C",
    547: "DHCPv6-S",
    548: "AFP",
    554: "RTSP",
    563: "NNTPS",
    587: "SMTP-SUB",
    593: "MS-RPC-HTTP",
    623: "IPMI",
    636: "LDAPS",
    664: "IPMI",
    691: "MS-EXCHANGE",
    860: "iSCSI",
    873: "rsync",
    902: "VMware",
    989: "FTPS-DATA",
    990: "FTPS",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS",
    1194: "OpenVPN",
    1214: "Kazaa",
    1352: "Lotus-Notes",
    1433: "MSSQL",
    1434: "MSSQL-MON",
    1521: "Oracle-DB",
    1701: "L2TP",
    1723: "PPTP",
    1725: "Steam",
    1755: "MS-Media",
    1812: "RADIUS",
    1813: "RADIUS-ACCT",
    1883: "MQTT",
    1900: "SSDP",
    2049: "NFS",
    2082: "cPanel",
    2083: "cPanel-SSL",
    2181: "ZooKeeper",
    2222: "SSH-alt",
    2375: "Docker",
    2376: "Docker-TLS",
    2379: "etcd",
    2380: "etcd",
    2483: "Oracle-DB",
    2484: "Oracle-DB-SSL",
    3128: "Squid-Proxy",
    3268: "LDAP-GC",
    3269: "LDAP-GC-SSL",
    3306: "MySQL",
    3389: "RDP",
    3478: "STUN/TURN",
    3690: "SVN",
    4444: "Metasploit",
    4500: "IPsec-NAT-T",
    5000: "UPnP",
    5044: "Logstash-Beats",
    5060: "SIP",
    5061: "SIP-TLS",
    5222: "XMPP-C",
    5269: "XMPP-S",
    5353: "mDNS",
    5355: "LLMNR",
    5432: "PostgreSQL",
    5555: "ADB",
    5601: "Kibana",
    5672: "AMQP",
    5900: "VNC",
    5938: "TeamViewer",
    5984: "CouchDB",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
    6379: "Redis",
    6443: "Kubernetes-API",
    6514: "Syslog-TLS",
    6660: "IRC",
    6661: "IRC",
    6662: "IRC",
    6663: "IRC",
    6664: "IRC",
    6665: "IRC",
    6666: "IRC",
    6667: "IRC",
    6668: "IRC",
    6669: "IRC",
    6697: "IRC-TLS",
    7001: "WebLogic",
    8000: "HTTP-alt",
    8008: "HTTP-alt",
    8080: "HTTP-Proxy",
    8081: "HTTP-alt",
    8443: "HTTPS-alt",
    8888: "HTTP-alt",
    9000: "HTTP-alt",
    9042: "Cassandra",
    9092: "Kafka",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
    9418: "Git",
    9999: "HTTP-alt",
    10000: "Webmin",
    11211: "Memcached",
    27017: "MongoDB",
    27018: "MongoDB",
    27019: "MongoDB",
    50000: "SAP",
}


def known_service(port: Optional[int | str]) -> Optional[str]:
    """Return the recognised service label for ``port``, or ``None``.

    Accepts an int or a numeric string (log fields arrive as strings). Anything
    that is not a plain integer in 1-65535 returns ``None``.
    """
    if port is None or port == "":
        return None
    try:
        value = int(str(port).strip())
    except (TypeError, ValueError):
        return None
    if not 0 < value < 65536:
        return None
    return WELL_KNOWN_PORTS.get(value)
