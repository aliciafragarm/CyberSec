import hashlib
import subprocess
import json
import requests
import socket
import base64
from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from Ciberseguridad import settings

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

def ejecutar_subfinder(dominio):
    """ Ejecuta subfinder forzando la salida limpia de texto plano sin colores """
    import os
    try:
        env = os.environ.copy()
        env["TERM"] = "dumb"
        
        # Ejecutamos con -nocolo para limpiar caracteres ANSI extraños
        resultado = subprocess.run(
            ['subfinder', '-d', dominio, '-silent', '-nocolo'],
            capture_output=True, 
            text=True, 
            timeout=30,
            env=env
        )
        
        if resultado.returncode == 0:
            subdominios = []
            for line in resultado.stdout.splitlines():
                line_clean = line.strip()
                if line_clean and not line_clean.startswith('[') and '.' in line_clean:
                    subdominios.append({"subdominio": line_clean, "activo": True})
            
            print(f"[+] Subfinder ejecutado con éxito. Encontrados: {len(subdominios)}")
            return subdominios[:15] # Devolvemos el top 15 para la tabla
        else:
            print(f"[-] Subfinder devolvió código de error {resultado.returncode}. Stderr: {resultado.stderr}")
            
    except Exception as e:
        print(f"[-] Error crítico al procesar Subfinder en el backend: {e}")
        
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
            
            # 2. Resolver IP y País (Pasando el dominio limpio)
            geo_datos = obtener_datos_ip_dominio(dominio)
            
            # 3. VirusTotal URL v3 vía GET
            url_id = base64.urlsafe_b64encode(url_usuario.encode()).decode().strip("=")
            url_vt = f"https://www.virustotal.com/api/v3/urls/{url_id}"
            headers = {"x-apikey": VT_API_KEY}
            
            maliciosos, total_motores = 0, 0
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
                    nivel = "UNKNOWN"
                    estado = "UNKNOWN"
            except Exception as e:
                nivel = "ERROR"
                estado = "ERROR"

            # 4. Ejecutar Subfinder nativo (¡Ahora recibirá 'google.com' en lugar de 'www.google.com'!)
            subdominios_encontrados = ejecutar_subfinder(dominio)
            
            context["resultado_url"] = {
                "dominio": dominio,
                "ip": geo_datos["ip"],
                "pais": geo_datos["pais"],
                "estado": estado,
                "nivel_amenaza": nivel,
                "detecciones": f"{maliciosos} / {total_motores if total_motores > 0 else 92}",
                "subdominios": subdominios_encontrados
            }

    return render(request, "Escaneo_URL/escaner.html", context)