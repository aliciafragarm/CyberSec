from django.shortcuts import render
from django.http import JsonResponse
import pandas as pd
import requests
import nmap3
from Ciberseguridad import settings

def escaner_view(request):
    if request.method == "POST":
        tipo_formulario = request.POST.get("tipo_formulario")
        
        # --- ESCANEO INDIVIDUAL ---
        if tipo_formulario == "individual":
            objetivo = request.POST.get("ip_objetivo")
            tipo_escaneo = request.POST.get("scan_type")
            timing = request.POST.get("timing")
            
            # Lógica de puertos
            puertos_seleccionados = request.POST.get("ports")
            if puertos_seleccionados == "custom":
                puertos_finales = request.POST.get("puertos_manuales")
            else:
                puertos_finales = puertos_seleccionados

            try:
                # 1. Construir comando nmap
                args = f"-{timing}" 
                
                if tipo_escaneo == "completo":
                    args += " -sV" # Escaneo profundo de versiones
                    
                if puertos_finales and puertos_finales != "top1000":
                    args += f" -p {puertos_finales}"

                # 2. Ejecutamos el escaneo usando nmap3
                if tipo_escaneo == "completo":
                    nm = nmap3.Nmap()
                    resultados = nm.nmap_version_detection(objetivo, args=args)
                else:
                    nm = nmap3.NmapScanTechniques()
                    resultados = nm.nmap_tcp_scan(objetivo, args=args)

                # 3. Procesamos resultados (adaptado al formato JSON de python3-nmap)
                host_ip = None
                host_data = None
                
                # Nmap3 devuelve metadatos (runtime, stats) junto a las IPs. 
                # Buscamos cuál de las claves es nuestro objetivo encendido.
                for key, data in resultados.items():
                    if key not in ["runtime", "stats", "task_results", "macaddress"] and isinstance(data, dict):
                        estado_host = data.get("state", {}).get("state", "")
                        if estado_host == "up":
                            host_ip = key
                            host_data = data
                            break

                # Si el equipo está vivo y obtuvimos datos
                if host_ip and host_data:
                    puertos_abiertos = []     # Para la tabla
                    todos_los_estados = []    # Para la gráfica con Pandas
                    
                    # Recopilamos datos de la lista de puertos de nmap3
                    lista_puertos = host_data.get('ports', [])
                    
                    for puerto_info in lista_puertos:
                        # python3-nmap devuelve el puerto como string, lo pasamos a int
                        puerto = int(puerto_info.get('portid', 0))
                        estado = puerto_info.get('state', 'unknown')
                        todos_los_estados.append({'estado': estado})
                        
                        if estado == 'open':
                            servicio_info = puerto_info.get('service', {})
                            servicio = servicio_info.get('name', 'Desconocido')
                            version = servicio_info.get('version', '')
                            
                            puertos_abiertos.append({
                                'puerto': puerto,
                                'servicio': servicio.upper(),
                                'version': version if version else 'Versión genérica'
                            })

                    total_escaneados = 1000 # Por defecto es el Top 1000
                    
                    if puertos_finales and puertos_finales != "top1000":
                        if '-' in puertos_finales: # Si el usuario puso "x-x"
                            try:
                                rango = puertos_finales.split('-')
                                total_escaneados = int(rango[1]) - int(rango[0]) + 1
                            except:
                                total_escaneados = 100      
                        else: # Si el usuario puso ej. "80,443,22"
                            total_escaneados = len(puertos_finales.split(','))

                    # Mirar puertos omitidos en el resultado de nmap para el gráfico
                    puertos_detectados_explicitamente = len(todos_los_estados)
                    puertos_omitidos = total_escaneados - puertos_detectados_explicitamente
                    
                    # Añadir puertos omitidos a Pandas
                    if puertos_omitidos > 0:
                        todos_los_estados.extend([{'estado': 'closed / filtered'}] * puertos_omitidos)

                    # Agrupación estadística con Pandas
                    estadisticas_estados = {}
                    if todos_los_estados:
                        df = pd.DataFrame(todos_los_estados)
                        conteo = df['estado'].value_counts()
                        estadisticas_estados = conteo.to_dict()
                    else:
                        estadisticas_estados = {'Desconocido': 1}

                    # API DE ABUSEIPDB
                    datos_reputacion = {
                        'origen': 'Local/Desconocido',
                        'puntuacion': 0,
                        'reportes': 0,
                        'categorias': ['Sin datos']
                    }

                    ABUSEIPDB_API_KEY = settings.AbuseIPDB_KEY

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
                        
                        if respuesta_abuse.status_code == 200:
                            info_abuse = respuesta_abuse.json()['data']
                            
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

                    # Construir el JSON final
                    datos_escaneo = {
                        'ip': host_ip,
                        'reputacion': datos_reputacion,
                        'puertos': puertos_abiertos,
                        'estadisticas': estadisticas_estados
                    }

                    return JsonResponse({'status': 'success', 'datos': datos_escaneo})
                else:
                    return JsonResponse({'status': 'error', 'mensaje': f'No se pudo alcanzar el objetivo {objetivo}. Puede que esté apagado o bloqueando pings.'})

            except Exception as e:
                return JsonResponse({'status': 'error', 'mensaje': f'Error inesperado: {str(e)}'})

        # --- ESCANEO DE RANGO (Pendiente de implementar) ---
        elif tipo_formulario == "rango":
            return JsonResponse({'status': 'error', 'mensaje': 'Escaneo de rango en construcción.'})
          
        else:
            return JsonResponse({'status': 'error', 'mensaje': 'Formulario desconocido.'})

    # Si es una petición GET normal (primera visita)
    return render(request, "Escaneo_IPs/escaner.html")