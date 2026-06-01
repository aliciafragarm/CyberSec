
from django.core.cache import cache
import requests
import pandas as pd
from datetime import datetime, timedelta, timezone #Para calcular la fecha de hace 4 meses (Máximo rango permitido por la API)
from django.shortcuts import render
from django.http import JsonResponse #Para debuggear lo que obtenemos de la API
from Ciberseguridad import settings
from django.contrib.auth.decorators import login_required

# Create your views here.

# Aquí creamos un método al que se le pasa el objeto request (Uno que genera django cada vez que se hace petición a la página)

@login_required

def index(request):

    lista_cves = cache.get('mis_cves_cacheados')


    if lista_cves is None:

        api_key = settings.NVD_API_KEY  # Accedemos a la API key que guradamos en settings.py

        
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"  # Guardamos url del API para llamadas

        headers = {
            "apiKey": api_key
        }

        fecha_actual = datetime.now(timezone.utc) # Fecha actual en UTC (API NVD lo requiere)
        
        
        hace_120_dias = fecha_actual - timedelta(days=12)  # Restamos 12 días (salen muchísimos CVEs cada día salen muchos y es mejor limitar el rango para tener los más recientes)
        
        
        
        formato_nvd = "%Y-%m-%dT%H:%M:%S.000+00:00"             #Formateamos las fechas como las requiere la API
        fecha_inicio = hace_120_dias.strftime(formato_nvd)
        fecha_fin = fecha_actual.strftime(formato_nvd)

        #Parámetros de la consulta
        params = {
            "resultsPerPage": 1000,  
            "pubStartDate": fecha_inicio,
            "pubEndDate": fecha_fin
        }

        
        
        lista_cves=[] #Lista vacía en la que guardaremos los datos filtrados de la API para ordenarlos con pandas
        
        try:
            
            respuesta = requests.get(url, params=params, headers=headers)
            respuesta.raise_for_status() # Esto nos avisa si hay un error 404 o 403
            
            data = respuesta.json()
            cves_crudos = data.get("vulnerabilities", [])

            #Extraemos los datos del JSON a una lista limpia
            for item in cves_crudos:
                cve_data = item.get("cve", {})
                
                # Extraer descripción segura
                descripciones = cve_data.get("descriptions", [])
                descripcion_texto = descripciones[0].get("value") if descripciones else "Sin descripción"

                # Extraer métricas de forma segura
                metricas = cve_data.get("metrics", {})
                score = "N/A"
                severidad = "UNKNOWN"
                
                if "cvssMetricV31" in metricas:
                    cvss_data = metricas["cvssMetricV31"][0].get("cvssData", {})
                    score = cvss_data.get("baseScore", "N/A")
                    severidad = cvss_data.get("baseSeverity", "UNKNOWN")

                lista_cves.append({
                    "id_cve": cve_data.get("id"),
                    "fecha": cve_data.get("published", "")[:10], # Fecha en formato YYYY-MM-DD
                    "titulo": f"Vulnerabilidad en {cve_data.get('id')}", 
                    "descripcion": descripcion_texto,
                    "score": score,
                    "severidad": severidad
                })
        except Exception as e:
            print(f"Error al conectar con la API: {e}")
            lista_cves = [] 
            
        if lista_cves: #solo guardamos en caché si lista no está vacía
            cache.set('mis_cves_cacheados', lista_cves, timeout=3600)    
    
    filtro_actual= request.GET.get("orden", "fecha_desc") # Obtenemos el filtro de ordenación seleccionado por el usuario (Por defecto, fecha_desc)
        

    if lista_cves: # Solo usamos Pandas si la lista no está vacía
        
        df = pd.DataFrame(lista_cves) #Convertimos la lista en dataFrame
        df['score'] = pd.to_numeric(df['score'], errors='coerce')

        df['fecha'] = pd.to_datetime(df['fecha'])


        match filtro_actual:
            case 'fecha_asc':
                df = df.sort_values(by='fecha', ascending=True)
            case 'score_desc':
                df = df.sort_values(by='score', ascending=False)
            case 'score_asc':
                df = df.sort_values(by='score', ascending=True)
            case _: 
                # El case _ es el valor por defecto (Más recientes)
                df = df.sort_values(by='fecha', ascending=False)
                
            
        df['fecha'] = df['fecha'].dt.strftime('%Y-%m-%d') #Volvemos a convertir a texto la fecha
        
        
        
        lista_cves_ordenada = df.to_dict('records') # Convertimos el DataFrame de vuelta a una lista de diccionarios
    else:
        lista_cves_ordenada = []

    
    

    context = {
        'vulnerabilidades': lista_cves_ordenada,
        'orden_actual': filtro_actual        }
    
    return render(request, "Dashboard/index.html", context)

        