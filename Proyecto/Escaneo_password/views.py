import json
import requests
from django.http import JsonResponse
from django.shortcuts import render
from django.contrib.auth.decorators import login_required

@login_required
def verificar_contrasena(request):
    if request.method == 'POST':
        try:
            #captura petición
            data = json.loads(request.body)
            prefix = data.get('prefix', '').upper()
            suffix = data.get('suffix', '').upper()

            #validar tamaño prefijo
            if len(prefix) != 5 or not suffix:
                return JsonResponse({'message': 'Parámetros criptográficos corruptos o incompletos.'}, status=400)

            url = f"https://api.pwnedpasswords.com/range/{prefix}"
            headers = {'User-Agent': 'CyberSec-Platform-Client'}
            
            #timeout por si API no responde
            response = requests.get(url, headers=headers, timeout=5)

            if response.status_code == 200:
                hashes_filtrados = response.text.splitlines()
                
                for linea in hashes_filtrados:
                    if ':' not in linea:
                        continue
                    hash_suffix, count = linea.split(':')
                    if hash_suffix == suffix:
                        return JsonResponse({'compromised': True, 'count': int(count)})
                
                return JsonResponse({'compromised': False, 'count': 0})
            
            else:
                return JsonResponse({'message': 'El servicio externo de verificación no está disponible temporalmente.'}, status=502)


        #captura de error por JSON con mal formato
        except json.JSONDecodeError:
            return JsonResponse({
                'message': 'El formato de los datos enviados no es correcto.'
            }, status=400)  

        #capturar error de red
        except requests.exceptions.RequestException:
            return JsonResponse({'message': 'El servidor no puede conectarse a internet para validar la credencial.'}, status=503)
            
        #captura genérica para cualquier otro error interno
        except Exception:
            return JsonResponse({'message': 'Ocurrió un error inesperado al procesar la verificación.'}, status=500)


    return render(request, "Escaneo_password/verificador.html")