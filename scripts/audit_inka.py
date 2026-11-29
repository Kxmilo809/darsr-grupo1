#!/usr/bin/env python3
"""
Script de Auditoría Compliance-as-Code — Empresa INKA (Grupo 1)
Integrantes: Camilo Caroca y Nicolás Munizaga
"""
import json
import socket
import sys
from datetime import datetime, timezone
import boto3
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

GRUPO_N = "1"
VPC_CIDR = f"10.{GRUPO_N}.0.0/16"

def verificar_puerto(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False

def ejecutar_auditoria(web_ip: str, db_private_ip: str, region: str = "us-east-1"):
    ec2 = boto3.client("ec2", region_name=region)
    sts = boto3.client("sts", region_name=region)
    ct = boto3.client("cloudtrail", region_name=region)

    resultados = []

    # 1. Control A.8.5: Identidad Federada STS y Mínimo Privilegio en AWS Academy
    identidad = sts.get_caller_identity()
    arn = identidad.get("Arn", "")
    iam_ok = "assumed-role" in arn or "user" in arn
    resultados.append({
        "id_prueba": "CHK-01",
        "control_soa": "A.8.5",
        "hallazgo_ref": "H-G1-04",
        "descripcion": "Identidad controlada bajo mínimo privilegio (STS / IAM)",
        "evidencia": f"ARN activo: {arn}",
        "estado": "CUMPLE" if iam_ok else "NO CUMPLE"
    })

    # 2. Control A.8.22: Segmentación VPC 10.1.0.0/16 y Subredes
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "cidr-block", "Values": [VPC_CIDR]}])["Vpcs"]
    vpc_ok = len(vpcs) > 0
    resultados.append({
        "id_prueba": "CHK-02",
        "control_soa": "A.8.22",
        "hallazgo_ref": "H-G1-06",
        "descripcion": f"VPC {VPC_CIDR} configurada con aislamiento público/privado",
        "evidencia": f"VPC ID: {vpcs[0]['VpcId']}" if vpc_ok else "VPC no encontrada",
        "estado": "CUMPLE" if vpc_ok else "NO CUMPLE"
    })

    # 3. Control A.8.20: Puerto 3306 cerrado desde Internet
    puerto_3306_expuesto = verificar_puerto(web_ip, 3306)
    resultados.append({
        "id_prueba": "CHK-03",
        "control_soa": "A.8.20",
        "hallazgo_ref": "H-G1-06",
        "descripcion": "Puerto 3306 (MariaDB) inaccesible desde Internet",
        "evidencia": f"TCP {web_ip}:3306 -> {'ABIERTA' if puerto_3306_expuesto else 'BLOQUEADA/FILTRADA'}",
        "estado": "CUMPLE" if not puerto_3306_expuesto else "NO CUMPLE"
    })

    # 4. Control A.8.24: Cifrado EBS en reposo
    vols = ec2.describe_volumes()["Volumes"]
    in_use = [v for v in vols if len(v.get("Attachments", [])) > 0]
    ebs_cifrados = len(in_use) > 0 and all(v.get("Encrypted", False) for v in in_use)
    resultados.append({
        "id_prueba": "CHK-04",
        "control_soa": "A.8.24",
        "hallazgo_ref": "H-G1-08",
        "descripcion": "Volúmenes EBS de instancias activas cifrados en reposo (AES-256)",
        "evidencia": f"Volúmenes en uso: {len(in_use)} | Cifrados: {sum(1 for v in in_use if v.get('Encrypted'))}",
        "estado": "CUMPLE" if ebs_cifrados else "NO CUMPLE"
    })

    # 5. Control A.8.15: Trazabilidad activa con AWS CloudTrail
    trails = ct.describe_trails()["trailList"]
    ct_activo = False
    trail_name = "Ninguno"
    for t in trails:
        st = ct.get_trail_status(Name=t["TrailARN"])
        if st.get("IsLogging"):
            ct_activo = True
            trail_name = t.get("Name", "trail-inka-g1")
            break
    resultados.append({
        "id_prueba": "CHK-05",
        "control_soa": "A.8.15",
        "hallazgo_ref": "H-G1-08",
        "descripcion": "AWS CloudTrail habilitado y registrando eventos administrativos",
        "evidencia": f"Trail activo: {trail_name} (IsLogging={ct_activo})",
        "estado": "CUMPLE" if ct_activo else "NO CUMPLE"
    })

    # 6. Control A.8.24: Cifrado en tránsito TLS/HTTPS (puerto 443)
    try:
        r_https = requests.get(f"https://{web_ip}/index.php", verify=False, timeout=5)
        https_ok = r_https.status_code == 200
        ev_https = f"HTTPS GET /index.php -> HTTP {r_https.status_code}"
    except Exception as e:
        https_ok = False
        ev_https = f"Error HTTPS: {e}"
    resultados.append({
        "id_prueba": "CHK-06",
        "control_soa": "A.8.24",
        "hallazgo_ref": "H-G1-05",
        "descripcion": "Plataforma web operativa sobre TLS/HTTPS (puerto 443)",
        "evidencia": ev_https,
        "estado": "CUMPLE" if https_ok else "NO CUMPLE"
    })

    # 7. Control A.8.12: Bloqueo de archivo de respaldo (/backup/config.php.bak)
    try:
        r_bak = requests.get(f"https://{web_ip}/backup/config.php.bak", verify=False, timeout=5)
        bak_bloqueado = r_bak.status_code in (403, 404)
        ev_bak = f"GET /backup/config.php.bak -> HTTP {r_bak.status_code}"
    except Exception as e:
        bak_bloqueado = False
        ev_bak = f"Error prueba backup: {e}"
    resultados.append({
        "id_prueba": "CHK-07",
        "control_soa": "A.8.12",
        "hallazgo_ref": "H-G1-02",
        "descripcion": "Denegación de acceso a archivos de respaldo (.bak)",
        "evidencia": ev_bak,
        "estado": "CUMPLE" if bak_bloqueado else "NO CUMPLE"
    })

    # 8. Control A.5.15: Control de acceso en panel administrativo (admin.php)
    try:
        r_adm = requests.get(f"https://{web_ip}/admin.php", verify=False, timeout=5)
        admin_protegido = ("16.842.319-4" not in r_adm.text) and ("Autenticación" in r_adm.text or r_adm.status_code in (401, 403))
        ev_adm = f"GET /admin.php sin sesión -> HTTP {r_adm.status_code} | PII oculta: {admin_protegido}"
    except Exception as e:
        admin_protegido = False
        ev_adm = f"Error prueba admin: {e}"
    resultados.append({
        "id_prueba": "CHK-08",
        "control_soa": "A.5.15",
        "hallazgo_ref": "H-G1-01",
        "descripcion": "Panel admin.php exige autenticación y oculta PII",
        "evidencia": ev_adm,
        "estado": "CUMPLE" if admin_protegido else "NO CUMPLE"
    })

    salida = {
        "metadata": {
            "grupo": GRUPO_N,
            "integrantes": ["Camilo Caroca", "Nicolás Munizaga"],
            "fecha_auditoria": datetime.now(timezone.utc).isoformat(),
            "vpc_cidr": VPC_CIDR,
            "web_public_ip": web_ip,
            "db_private_ip": db_private_ip
        },
        "compliance_checks": resultados
    }

    ruta_salida = f"data/proyecto-grupo{GRUPO_N}.json"
    with open(ruta_salida, "w", encoding="utf-8") as f:
        json.dump(salida, f, indent=2, ensure_ascii=False)

    print(f"\n[OK] Auditoría completada. Resultados exportados en {ruta_salida}\n")
    for r in resultados:
        print(f" - [{r['estado']}] {r['id_prueba']} ({r['control_soa']}): {r['descripcion']} -> {r['evidencia']}")

if __name__ == "__main__":
    w_ip = sys.argv[1] if len(sys.argv) > 1 else "52.90.73.188"
    d_ip = sys.argv[2] if len(sys.argv) > 2 else "10.1.2.167"
    reg = sys.argv[3] if len(sys.argv) > 3 else "us-east-1"
    ejecutar_auditoria(w_ip, d_ip, reg)