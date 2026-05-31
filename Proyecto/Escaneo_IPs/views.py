from django.shortcuts import render
from django.http import JsonResponse
import pandas as pd
import requests
import nmap3
from Ciberseguridad import settings
from django.contrib.auth.decorators import login_required
from django.utils import timezone #Para manejar el tiempo
from datetime import timedelta    #Para calcular hace cuánto se escaneó
from .models import HistorialEscaneo #Importamos el modelo de la BD
import socket #Para resolver dominio (si el usuario introduce uno en vez de IP)

@login_required

def escaner_view(request):
    if request.method == "POST":
        tipo_formulario = request.POST.get("tipo_formulario")
        
        #ESCANEO INDIVIDUAL
        if tipo_formulario == "individual":
            objetivo = request.POST.get("ip_objetivo")

            #Control de entrada vacía
            if not objetivo:
                return JsonResponse({'status': 'error', 'mensaje': 'La IP o dominio objetivo no puede estar vacío.'})

            #Si el objetivo es un dominio, lo resolvemos a una IP
            try:
                objetivo = socket.gethostbyname(objetivo)
                
            except socket.gaierror:
                #Si falla, significa que el usuario escribió algo que no existe
                return JsonResponse({
                    'status': 'error', 
                    'mensaje': f'El objetivo "{objetivo}" no es una IP válida ni un dominio real.'
                })

            tipo_escaneo = request.POST.get("scan_type")
            timing = request.POST.get("timing")

            #Lógica de puertos
            puertos_seleccionados = request.POST.get("ports")
            if puertos_seleccionados == "custom":
                puertos_finales = request.POST.get("puertos_manuales")
            else:
                puertos_finales = puertos_seleccionados

            print(f"Recibido escaneo para {objetivo} con tipo {tipo_escaneo}, timing {timing} y puertos {puertos_finales}")
            
            #Buscamos si existe un escaneo de esa IP en las últimas 2 horas
            hace_2_horas = timezone.now() - timedelta(hours=2)

            try:
                escaneo_previo = HistorialEscaneo.objects.filter(
                    direccion_ip=objetivo,
                    fecha_escaneo__gte=hace_2_horas,
                    tipo_escaneo=tipo_escaneo,
                    puertos_escaneados=puertos_finales
                ).first()
            except Exception:
                escaneo_previo = None #Continuar con escaneo si consulta a BD falla

            print(f"Buscando escaneo previo para {objetivo} desde {hace_2_horas}. Encontrado: {escaneo_previo is not None}")
            if escaneo_previo:
                print("Usando datos de otro escaneo reciente para misma IP")
                if escaneo_previo.usuario != request.user:
                    try:
                        HistorialEscaneo.objects.create(
                            usuario=request.user,
                            direccion_ip=escaneo_previo.direccion_ip,
                            dominio=escaneo_previo.dominio,
                            nivel_riesgo=escaneo_previo.nivel_riesgo,
                            tipo_escaneo=escaneo_previo.tipo_escaneo,
                            puertos_escaneados=escaneo_previo.puertos_escaneados,
                            resultados_brutos=escaneo_previo.resultados_brutos
                        )
                    except Exception:
                        pass #evitar interrupción si hay problema al guardar historial

                return JsonResponse({
                    'status': 'success', 
                    'datos': escaneo_previo.resultados_brutos, 
                    'cached': True
                })

            

            try:
                #Construir comando nmap
                args = f"-{timing}" 
                
                if tipo_escaneo == "completo":
                    args += " -sV" #Escaneo profundo de versiones
                    
                if puertos_finales and puertos_finales != "top1000":
                    args += f" -p {puertos_finales}"

                #Ejecutamos el escaneo usando nmap3
                if tipo_escaneo == "completo":
                    nm = nmap3.Nmap()
                    resultados = nm.nmap_version_detection(objetivo, args=args)
                else:
                    nm = nmap3.NmapScanTechniques()
                    resultados = nm.nmap_tcp_scan(objetivo, args=args)


                #Validar que los resultados sean un diccionario estructurado
                if not resultados or not isinstance(resultados, dict):
                    raise ValueError("El escáner no devolvió una estructura de datos válida.")
                
                #Procesamos resultados (adaptado al formato JSON de python3-nmap)
                host_ip = None
                host_data = None
                
                #Buscamos cuál de las claves es nuestro objetivo encendido.
                for key, data in resultados.items():
                    if key not in ["runtime", "stats", "task_results", "macaddress"] and isinstance(data, dict):
                        estado_host = data.get("state", {}).get("state", "")
                        if estado_host == "up":
                            host_ip = key
                            host_data = data
                            break

                #Si el equipo está up y obtuvimos datos
                if host_ip and host_data:
                    puertos_abiertos = []     #Para la tabla
                    todos_los_estados = []    #Para la gráfica con Pandas
                    
                    #Recopilamos datos de la lista de puertos de nmap3
                    lista_puertos = host_data.get('ports', [])
                    
                    for puerto_info in lista_puertos:
                        #nmap devuelve el puerto como string, lo pasamos a int
                        puerto = int(puerto_info.get('portid', 0))
                        estado = puerto_info.get('state', 'unknown')
                        todos_los_estados.append({'estado': estado})
                        
                        if estado == 'open':

                            servicio_info = puerto_info.get('service', {})
                            protocolo = servicio_info.get('name', 'Desconocido')
                            producto = servicio_info.get('product', '')
                            version = servicio_info.get('version', '')
                            extrainfo = servicio_info.get('extrainfo', '')
                            
                            version_entera = f"{producto} {version} {extrainfo}".strip()
                            
                            busqueda_cve = f"{producto} {version}".strip()
                            
                            puertos_abiertos.append({
                                'puerto': puerto,
                                'servicio': protocolo.upper(),
                                'version': version_entera if version_entera else 'Versión genérica',
                                'query_cve': busqueda_cve #oculto para usarlo en el botón de Buscar CVEs
                            })

                    total_escaneados = 1000 #por defecto es el Top 1000
                    
                    if puertos_finales and puertos_finales != "top1000":
                        if '-' in puertos_finales: #Si usuario puso "x-x"
                            try:
                                rango = puertos_finales.split('-')
                                total_escaneados = int(rango[1]) - int(rango[0]) + 1
                            except:
                                total_escaneados = 100      
                        else: #Si usuario puso x ej "80,443,22"
                            total_escaneados = len(puertos_finales.split(','))

                    #Mirar puertos omitidos en el resultado de nmap para el gráfico
                    puertos_detectados_explicitamente = len(todos_los_estados)
                    puertos_omitidos = total_escaneados - puertos_detectados_explicitamente
                    
                    #Añadir puertos omitidos a Pandas
                    if puertos_omitidos > 0:
                        todos_los_estados.extend([{'estado': 'closed / filtered'}] * puertos_omitidos)

                    #Agrupación estadística con Pandas
                    estadisticas_estados = {}
                    if todos_los_estados:
                        try:
                            df = pd.DataFrame(todos_los_estados)
                            conteo = df['estado'].value_counts()
                            estadisticas_estados = conteo.to_dict()
                        except Exception:
                            estadisticas_estados = {'Desconocido': 1}
                    else:
                        estadisticas_estados = {'Desconocido': 1}

                    #API DE ABUSEIPDB
                    datos_reputacion = {
                        'origen': 'Local/Desconocido',
                        'puntuacion': 0,
                        'reportes': 0,
                        'categorias': ['Sin datos']
                    }

                    ABUSEIPDB_API_KEY = getattr(settings, 'AbuseIPDB_KEY', None)
                    dominio_detectado = ""

                    if ABUSEIPDB_API_KEY:
                        try:
                            url_abuse = "https://api.abuseipdb.com/api/v2/check"
                            
                            headers = {
                                'Accept': 'application/json',
                                'Key': ABUSEIPDB_API_KEY
                            }
                            
                            querystring = {
                                'ipAddress': host_ip,
                                'maxAgeInDays': '90' 
                            }

                            respuesta_abuse = requests.get(url_abuse, headers=headers, params=querystring, timeout=5)

                            print(f"Codigo de respuesta {respuesta_abuse.status_code}")
                            
                            if respuesta_abuse.status_code == 200:
                                info_abuse = respuesta_abuse.json()['data']
                                
                                dominio_detectado = info_abuse.get('domain', '')
                                datos_reputacion['origen'] = info_abuse.get('countryCode', 'Desconocido')
                                
                                if not datos_reputacion['origen']: 
                                    datos_reputacion['origen'] = 'Local'

                                datos_reputacion['puntuacion'] = info_abuse.get('abuseConfidenceScore', 0)
                                datos_reputacion['reportes'] = info_abuse.get('totalReports', 0)
                                
                                if datos_reputacion['reportes'] > 0:
                                    datos_reputacion['categorias'] = ['Actividad Maliciosa']
                                    if datos_reputacion['puntuacion'] > 50:
                                        datos_reputacion['categorias'].append('Alto Riesgo')
                                else:
                                    datos_reputacion['categorias'] = ['IP Limpia']

                        except Exception as e:
                            print(f"Error al conectar con AbuseIPDB: {e}")

                    #construir el JSON final
                    datos_escaneo = {
                        'ip': host_ip,
                        'reputacion': datos_reputacion,
                        'puertos': puertos_abiertos,
                        'estadisticas': estadisticas_estados
                    }

                    score = datos_reputacion['puntuacion']
                    if score == 0:
                        nivel_riesgo_calculado = 'SEGURO'
                    elif score <= 25:
                        nivel_riesgo_calculado = 'BAJO'
                    elif score <= 50:
                        nivel_riesgo_calculado = 'MEDIO'
                    elif score <= 80:
                        nivel_riesgo_calculado = 'ALTO'
                    else:
                        nivel_riesgo_calculado = 'CRITICO'


                    try:     
                        HistorialEscaneo.objects.create(
                            usuario=request.user,
                            direccion_ip=host_ip,
                            dominio=dominio_detectado,
                            nivel_riesgo=nivel_riesgo_calculado,
                            resultados_brutos=datos_escaneo,
                            tipo_escaneo=tipo_escaneo,
                            puertos_escaneados=puertos_finales
                        )
                    except Exception:
                        pass

                    return JsonResponse({'status': 'success', 'datos': datos_escaneo})
                else:
                    return JsonResponse({'status': 'error', 'mensaje': f'No se pudo alcanzar el objetivo {objetivo}. Puede que esté apagado o bloqueando pings.'})

            except Exception as e:
                return JsonResponse({'status': 'error', 'mensaje': f'Error inesperado: {str(e)}'})

        #ESCANEO DE RANGO
        elif tipo_formulario == "rango":
            rango = request.POST.get("rango_ips")
            
            if not rango:
                return JsonResponse({'status': 'error', 'mensaje': 'El rango de IPs no puede estar vacío.'})

            try:
                nm = nmap3.NmapScanTechniques()
                #Usamos -sn para "Ping Scan" (solo saber si están vivos)
                resultados = nm.nmap_ping_scan(rango)

                if not resultados or not isinstance(resultados, dict):
                    return JsonResponse({'status': 'error', 'mensaje': 'Formato del rango inválido o error en la ejecución.'})
                
                lista_dispositivos = []
                ips_up = 0
                ips_down = 0

                for key, data in resultados.items():

                    if key in ["runtime", "stats", "task_results"] or not isinstance(data, dict):
                        continue
                    
                    estado = data.get("state", {}).get("state", "down")
                    hostname = ""
                    
                    #Intentar obtener el hostname si existe
                    hostnames = data.get("hostname", [])
                    if hostnames:
                        hostname = hostnames[0].get("name", "")

                    dispositivo = {
                        "ip": key,
                        "hostname": hostname,
                        "estado": estado,
                    }
                    
                    lista_dispositivos.append(dispositivo)
                    
                    if estado == "up":
                        ips_up += 1
                    else:
                        ips_down += 1

                total_ips = ips_up + ips_down

                if total_ips == 0:
                    return JsonResponse({'status': 'error', 'mensaje': 'No se detectaron hosts en el segmento indicado.'})

                porcentaje_up = (ips_up / total_ips * 100) if total_ips > 0 else 0
                porcentaje_down = 100 - porcentaje_up

                return JsonResponse({
                    'status': 'success',
                    'rango': rango,
                    'totales': {
                        'up': ips_up,
                        'down': ips_down,
                        'total': total_ips,
                        'porcentaje_up': porcentaje_up,
                        'porcentaje_down': porcentaje_down
                    },
                    'dispositivos': lista_dispositivos
                })

            except Exception as e:
                return JsonResponse({'status': 'error', 'mensaje': f'Error al escanear rango: {str(e)}'})
          
        else:
            return JsonResponse({'status': 'error', 'mensaje': 'Formulario desconocido.'})

    # Si es una petición GET normal (primera visita)
    return render(request, "Escaneo_IPs/escaner.html")


@login_required
def historial_escaneos_view(request):
    try:
        # Obtenemos todos los escaneos del usuario actual, ordenados por fecha (más recientes primero)
        # Gracias al related_name que pusimos en el modelo, podemos usar escaneos_realizados
        escaneos = request.user.escaneos_realizados.all()
    except Exception:
        escaneos = []
    
    return render(request, 'Escaneo_IPs/historial_escaneos.html', {
        'escaneos': escaneos
    })


@login_required
def buscar_cves_servicio(request):
    # Obtener query del JS
    query = request.GET.get("query", "")
    
    if not query:
        return JsonResponse({'status': 'error', 'mensaje': 'No se proporcionó ningún servicio para buscar.'})

    #Prevenir caída si la clave NVD no está en el entorno
    api_key = getattr(settings, 'NVD_API_KEY', None)
    if not api_key:
         return JsonResponse({'status': 'error', 'mensaje': 'Falta la API Key de la NVD en la configuración del servidor.'})

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    headers = {
        "apiKey": api_key
    }

    params = {
        "resultsPerPage": 100, #Cogemos solo los 100 primeros
        "keywordSearch": query
    }

    lista_cves = []
    
    try:
        respuesta = requests.get(url, params=params, headers=headers,timeout=10)

        # Controlar rechazo por límite de cuota sin llegar a excepciones genéricas
        if respuesta.status_code in [401, 403, 429, 503]:
            return JsonResponse({'status': 'error', 'mensaje': 'Límite de peticiones a la NVD excedido o servicio en mantenimiento. Intentar más tarde.'})

        respuesta.raise_for_status() 
        
        data = respuesta.json()
        cves_crudos = data.get("vulnerabilities", [])

        # Extraemos los datos exactamente igual que en tu Dashboard
        for item in cves_crudos:
            cve_data = item.get("cve", {})
            
            descripciones = cve_data.get("descriptions", [])
            descripcion_texto = descripciones[0].get("value") if descripciones else "Sin descripción"

            metricas = cve_data.get("metrics", {})
            score = "N/A"
            severidad = "UNKNOWN"
            
            if "cvssMetricV31" in metricas:
                cvss_data = metricas["cvssMetricV31"][0].get("cvssData", {})
                score = cvss_data.get("baseScore", "N/A")
                severidad = cvss_data.get("baseSeverity", "UNKNOWN")

            lista_cves.append({
                "id_cve": cve_data.get("id"),
                "fecha": cve_data.get("published", "")[:10],
                "titulo": f"Vulnerabilidad en {cve_data.get('id')}", 
                "descripcion": descripcion_texto,
                "score": score,
                "severidad": severidad
            })

        if lista_cves: #Solo usamos Pandas si la lista no está vacía
            
            df = pd.DataFrame(lista_cves) #Convertimos la lista en dataFrame
            df['score'] = pd.to_numeric(df['score'], errors='coerce')

            df = df.sort_values(by='score', ascending=False)

            df = df.fillna("N/A") 
            
            lista_cves_ordenada = df.to_dict('records') #convertimos el DataFrame de vuelta a una lista de diccionarios
        else:
            lista_cves_ordenada = []

        return JsonResponse({'status': 'success', 'cves': lista_cves_ordenada})

    except requests.exceptions.RequestException:
        return JsonResponse({'status': 'error', 'mensaje': 'Fallo de conexión de red al intentar contactar con la NVD.'})
    except Exception as e:
        return JsonResponse({'status': 'error', 'mensaje': f'Error procesando resultados de NVD: {str(e)}'})