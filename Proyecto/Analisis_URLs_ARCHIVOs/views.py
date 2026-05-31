import hashlib
import subprocess
import json
import requests
import socket
import base64
from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from Ciberseguridad import settings
import os
import subprocess
import dns.resolver
import requests
import urllib3
from concurrent.futures import ThreadPoolExecutor


urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

VT_API_KEY = settings.VirusTotal_KEY

def obtener_datos_ip_dominio(dominio):
    """ Resuelve la IP de forma nativa por DNS y busca el país vía API """
    datos = {"ip": "Desconocida", "pais": "Unknown"}
    try:
        # Resolución DNS nativa del sistema (Evita que salga Desconocida si la API externa falla)
        datos["ip"] = socket.gethostbyname(dominio)
        
        # Intento de geolocalización rápido
        res = requests.get(f"https://ipapi.co/{datos['ip']}/json/", timeout=2).json()
        datos["pais"] = res.get("country_name", "Unknown")
    except Exception as e:
        print(f"[-] Error en resolución de IP/País: {e}")
    return datos


def verificar_subdominio(subdominio):
    """Función de trabajo para un solo subdominio."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.0
    resolver.lifetime = 2.0
    
    try:
        resolver.resolve(subdominio, 'A')
        # Devolvemos una tupla (subdominio, booleano)
        return subdominio, True
    except Exception:
        # Devolvemos una tupla
        return subdominio, False
    
def sondear_http(subdominio):
    """
    Fase 2: Intenta conectar por HTTPS y HTTP.
    Devuelve una tupla (subdominio, True/False) para igualar el formato de DNS.
    """
    headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
    
    # Probamos HTTPS primero
    try:
        requests.get(f"https://{subdominio}", headers=headers, timeout=1.5, verify=False, allow_redirects=True)
        return subdominio, True
    except requests.exceptions.RequestException:
        pass 

    # Probamos HTTP puro
    try:
        requests.get(f"http://{subdominio}", headers=headers, timeout=1.5, verify=False, allow_redirects=True)
        return subdominio, True
    except requests.exceptions.RequestException:
        return subdominio, False
    


    

def ejecutar_subfinder(dominio, escaneo_profundo):
    """ 
    Ejecuta subfinder y verifica la resolución DNS usando concurrencia controlada.
    """
    env = os.environ.copy()
    env["TERM"] = "dumb"
    comando = ['subfinder', '-d', dominio, '-silent', '-no-color']

    try:
        resultado = subprocess.run(
            comando, capture_output=True, text=True, timeout=180, env=env, check=False
        )

        if resultado.returncode == 0:
            # Extraemos y limpiamos los subdominios válidos
            lineas = resultado.stdout.splitlines()
            subdominios_encontrados = [
                line.strip() for line in lineas 
                if line.strip() and not line.strip().startswith('[') and '.' in line.strip()
            ]
            
            subdominios_con_ip = []
            
            # FASE 1: FILTRO DNS (Rápido)
            with ThreadPoolExecutor(max_workers=10) as executor:
                resultados_dns = executor.map(verificar_subdominio, subdominios_encontrados)
                
                for subdominio, activo in resultados_dns:
                    if activo:
                        subdominios_con_ip.append(subdominio)

            # Si NO han pedido escaneo profundo, cortamos aquí y devolvemos los resultados de DNS
            if not escaneo_profundo:
                
                return [{"subdominio": sub, "activo": True} for sub in subdominios_con_ip]
                        
            subdominios_con_web = []
            
            # FASE 2: FILTRO HTTP (Pesado)
            with ThreadPoolExecutor(max_workers=50) as executor:
                print(f"[+] Sondeando {len(subdominios_con_ip)} subdominios con IP válida por HTTP/HTTPS...")
                resultados_http = executor.map(sondear_http, subdominios_con_ip)
                
                for sub, tiene_web in resultados_http:
                    if tiene_web:
                        # Inyectamos exactamente el formato que pide escaner.html
                        subdominios_con_web.append({
                            "subdominio": sub,
                            "activo": True
                        })
                        
            return subdominios_con_web
                                    
    except subprocess.TimeoutExpired:
        print(f"[-] Subfinder excedió el límite de tiempo.")
    except Exception as e:
        print(f"[-] Error en subfinder: {e}")
        
    return []

@login_required
def escaner_seguridad(request):
    context = {"tab_activa": "archivo"}
    
    if request.method == "POST":
        tipo_escaneo = request.POST.get("tipo_escaneo")
        
        # ==================== ESCANEO DE ARCHIVOS ====================
        if tipo_escaneo == "archivo" and request.FILES.get("archivo_subido"):
            context["tab_activa"] = "archivo"
            archivo = request.FILES["archivo_subido"]
            
            nombre = archivo.name
            peso_kb = round(archivo.size / 1024, 2)
            
            md5_hash = hashlib.md5()
            for chunk in archivo.chunks():
                md5_hash.update(chunk)
            hash_resultado = md5_hash.hexdigest()
            
            url_vt = f"https://www.virustotal.com/api/v3/files/{hash_resultado}"
            headers = {"x-apikey": VT_API_KEY}
            res = requests.get(url_vt, headers=headers)
            
            if res.status_code == 200:
                datos = res.json().get("data", {}).get("attributes", {})
                stats = datos.get("last_analysis_stats", {})
                maliciosos = stats.get("malicious", 0)
                total = maliciosos + stats.get("undetected", 0)
                nivel = "CLEAN" if maliciosos == 0 else "SUSPICIOUS" if maliciosos < 4 else "HIGH"
                
                context["resultado_archivo"] = {
                    "metadatos": {"nombre": nombre, "peso": f"{peso_kb} KB", "hash": hash_resultado},
                    "nivel_amenaza": nivel,
                    "detecciones": f"{maliciosos} / {total if total > 0 else 70}"
                }
            else:
                context["resultado_archivo"] = {
                    "metadatos": {"nombre": nombre, "peso": f"{peso_kb} KB", "hash": hash_resultado},
                    "nivel_amenaza": "UNKNOWN",
                    "detecciones": "0 / 70",
                    "nota": "El archivo no se encuentra en los registros de VirusTotal."
                }

# ==================== ESCANEO DE URLS ====================
        elif tipo_escaneo == "url" and request.POST.get("url_input"):
            context["tab_activa"] = "url"
            url_usuario = request.POST.get("url_input").strip()
            
            # 1. LIMPIEZA ESTRICTA DEL DOMINIO RAÍZ
            # Quitamos el protocolo
            dominio = url_usuario.replace("https://", "").replace("http://", "").split("/")[0]
            # Si el usuario metió www.google.com, nos quedamos solo con google.com
            if dominio.startswith("www."):
                dominio = dominio[4:]
            
            escaneo_profundo = request.POST.get("escaneo_profundo") == "yes"

            # 2. Resolver IP y País (Pasando el dominio limpio)
            geo_datos = obtener_datos_ip_dominio(dominio)
            
            # 3. VirusTotal URL v3 vía GET
            url_id = base64.urlsafe_b64encode(url_usuario.encode()).decode().strip("=")
            url_vt = f"https://www.virustotal.com/api/v3/urls/{url_id}"
            headers = {"x-apikey": VT_API_KEY}
            
            maliciosos = 0
            total_motores = 0
            nivel = "CLEAN"
            estado = "CLEAN"
            
            try:
                res_vt = requests.get(url_vt, headers=headers)
                if res_vt.status_code == 200:
                    stats = res_vt.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    maliciosos = stats.get("malicious", 0)
                    total_motores = sum(stats.values())
                    if maliciosos > 0:
                        estado = "MALICIOUS"
                        nivel = "SUSPICIOUS" if maliciosos < 3 else "HIGH"
                else:
                    # Si la URL no está registrada en VT todavía
                    nivel = "UNKNOWN"
                    estado = "UNKNOWN"
            except Exception as e:
                print(f"[-] Error al consultar VirusTotal URL: {e}")
                nivel = "ERROR"
                estado = "ERROR"

            # 4. Ejecutar Subfinder nativo
            print(f"[+] Ejecutando subfinder para {dominio}...")
            subdominios_encontrados = ejecutar_subfinder(dominio, escaneo_profundo)
            
            context["resultado_url"] = {
                "dominio": dominio,
                "ip": geo_datos["ip"],
                "pais": geo_datos["pais"],
                "estado": estado,
                "nivel_amenaza": nivel,
                "detecciones": f"{maliciosos} / {total_motores if total_motores > 0 else 92}",
                "subdominios": subdominios_encontrados
            }

    return render(request, "Analisis_URLs_ARCHIVOs/escaner.html", context)