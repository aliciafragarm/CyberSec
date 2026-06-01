from django.test import TestCase, Client, tag
from django.urls import reverse, resolve
from django.contrib.auth import get_user_model
from unittest.mock import patch, MagicMock
from .models import HistorialEscaneo
import socket
import requests

from Ciberseguridad import settings as ciber_settings


class AbuseIPDBIntegrationTestCase(TestCase):
    
    @tag('integracion')
    def test_abuseipdb_api_responde_correctamente(self):
        """
        Prueba que la API real de AbuseIPDB acepta nuestra Key
        y devuelve la estructura JSON esperada.
        """
        url = 'https://api.abuseipdb.com/api/v2/check'
        querystring = {
            'ipAddress': '8.8.8.8',
            'maxAgeInDays': '90'
        }
        headers = {
            'Accept': 'application/json',
            'Key': ciber_settings.ABUSEIPDB_KEY
        }

        respuesta = requests.get(url, headers=headers, params=querystring)

        #Verificamos la conexión
        self.assertEqual(respuesta.status_code, 200)
        
        datos_json = respuesta.json()

        #verificamos que el JSON tiene la estructura principal data
        self.assertIn('data', datos_json)
        
        #verificamos que los campos clave existen dentro de data
        data = datos_json['data']
        self.assertEqual(data['ipAddress'], '8.8.8.8')
        self.assertIn('abuseConfidenceScore', data)
        self.assertIn('countryCode', data)



User = get_user_model()

class EscaneoIPsAutenticacionURLsTest(TestCase):
  
    def setUp(self):
        self.client_anonimo = Client()

    def test_urls_resolucion(self):
        self.assertEqual(resolve(reverse('Escaneo_IPs:escaner_ip')).func.__name__, 'escaner_view')
        self.assertEqual(resolve(reverse('Escaneo_IPs:historial_escaneos')).func.__name__, 'historial_escaneos_view')
        self.assertEqual(resolve(reverse('Escaneo_IPs:buscar_cves')).func.__name__, 'buscar_cves_servicio')

    def test_login_required_redirecciones(self):
        urls_protegidas = [
            reverse('Escaneo_IPs:escaner_ip'),
            reverse('Escaneo_IPs:historial_escaneos'),
            reverse('Escaneo_IPs:buscar_cves')
        ]
        for url in urls_protegidas:
            response = self.client_anonimo.get(url)
            # Debe redirigir a la página de login
            self.assertEqual(response.status_code, 302)
            self.assertIn('login', response.url.lower())


#Test models.py
class HistorialEscaneoModelTest(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='tester', password='password123')

    def test_creacion_y_valores_por_defecto(self):
        escaneo = HistorialEscaneo.objects.create(
            usuario=self.user,
            direccion_ip='192.168.1.1'
        )
        self.assertEqual(HistorialEscaneo.objects.count(), 1)
        self.assertEqual(escaneo.nivel_riesgo, 'DESCONOCIDO')
        self.assertIsNotNone(escaneo.fecha_escaneo)
        
        self.assertEqual(self.user.escaneos_realizados.count(), 1)

    def test_str_representation(self):
        escaneo = HistorialEscaneo.objects.create(usuario=self.user, direccion_ip='10.0.0.1')
        fecha_formateada = escaneo.fecha_escaneo.strftime('%d/%m/%Y')
        texto_esperado = f"10.0.0.1 escaneada por tester el {fecha_formateada}"
        self.assertEqual(str(escaneo), texto_esperado)


class EscaneoIndividualTest(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='tester', password='password123')
        self.client.login(username='tester', password='password123')
        self.url = reverse('Escaneo_IPs:escaner_ip')
        self.datos_base = {
            'tipo_formulario': 'individual',
            'ip_objetivo': '8.8.8.8',
            'scan_type': 'rapido',
            'timing': 'T3',
            'ports': '80,443'
        }
        
        ciber_settings.ABUSEIPDB_KEY = 'fake_key'

    def test_error_usuario_ip_vacia(self):
        datos = self.datos_base.copy()
        datos['ip_objetivo'] = '' # Enviamos un string vacío
        response = self.client.post(self.url, datos, HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        
        self.assertEqual(response.json()['status'], 'error')
        self.assertIn('no puede estar vacío', response.json()['mensaje'])

    @patch('Escaneo_IPs.views.socket.gethostbyname')
    def test_error_usuario_dominio_invalido(self, mock_socket):
        mock_socket.side_effect = socket.gaierror
        datos = self.datos_base.copy()
        datos['ip_objetivo'] = 'dominio-inexistente.local'
        
        response = self.client.post(self.url, datos, HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        self.assertEqual(response.json()['status'], 'error')
        self.assertIn('no es una IP válida ni un dominio real', response.json()['mensaje'])

    @patch('Escaneo_IPs.views.requests.get')
    @patch('Escaneo_IPs.views.nmap3.NmapScanTechniques')
    @patch('Escaneo_IPs.views.socket.gethostbyname')
    def test_exito_escaneo_completo(self, mock_socket, mock_nmap, mock_requests):
        #Mock de resolución DNS
        mock_socket.return_value = '8.8.8.8'
        
        #Mock de Nmap
        mock_nmap_inst = mock_nmap.return_value
        mock_nmap_inst.nmap_tcp_scan.return_value = {
            '8.8.8.8': {
                'state': {'state': 'up'},
                'ports': [
                    {'portid': '80', 'state': 'open', 'service': {'name': 'http', 'product': 'Apache', 'version': '2.4'}}
                ]
            }
        }
        
        #Mock de AbuseIPDB
        mock_abuse = MagicMock()
        mock_abuse.status_code = 200
        mock_abuse.json.return_value = {
            'data': {'abuseConfidenceScore': 60, 'totalReports': 5, 'countryCode': 'US', 'domain': 'dns.google'}
        }
        mock_requests.return_value = mock_abuse

        response = self.client.post(self.url, self.datos_base, HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        json_data = response.json()

        #Validaciones de respuesta
        self.assertEqual(json_data['status'], 'success')
        self.assertEqual(json_data['datos']['ip'], '8.8.8.8')
        self.assertEqual(json_data['datos']['reputacion']['puntuacion'], 60)
        self.assertEqual(json_data['datos']['puertos'][0]['puerto'], 80)

        #Validación de BD
        escaneo_guardado = HistorialEscaneo.objects.first()
        self.assertIsNotNone(escaneo_guardado)
        self.assertEqual(escaneo_guardado.nivel_riesgo, 'ALTO') #60 de score = ALTO

    @patch('Escaneo_IPs.views.nmap3.NmapScanTechniques')
    @patch('Escaneo_IPs.views.socket.gethostbyname')
    def test_error_interno_nmap_invalido(self, mock_socket, mock_nmap):
        mock_socket.return_value = '8.8.8.8'
        mock_nmap_inst = mock_nmap.return_value
        mock_nmap_inst.nmap_tcp_scan.return_value = "Error fatal de nmap" #Nmap devuelve string en lugar de dict

        response = self.client.post(self.url, self.datos_base, HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        self.assertEqual(response.json()['status'], 'error')
        self.assertIn('estructura de datos válida', response.json()['mensaje'])


class EscaneoRangoTest(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='tester', password='password123')
        self.client.login(username='tester', password='password123')
        self.url = reverse('Escaneo_IPs:escaner_ip')
        self.datos_base = {
            'tipo_formulario': 'rango',
            'rango_ips': '192.168.1.0/24'
        }

    def test_error_rango_vacio(self):
        datos = self.datos_base.copy()
        datos['rango_ips'] = ''
        response = self.client.post(self.url, datos, HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        self.assertEqual(response.json()['status'], 'error')

    @patch('Escaneo_IPs.views.nmap3.NmapScanTechniques')
    def test_exito_escaneo_rango(self, mock_nmap):
        mock_nmap_inst = mock_nmap.return_value
        mock_nmap_inst.nmap_ping_scan.return_value = {
            '192.168.1.1': {'state': {'state': 'up'}},
            '192.168.1.2': {'state': {'state': 'down'}},
            'stats': {} # Simula metadatos de Nmap
        }

        response = self.client.post(self.url, self.datos_base, HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        json_data = response.json()

        self.assertEqual(json_data['status'], 'success')
        self.assertEqual(json_data['totales']['up'], 1)
        self.assertEqual(json_data['totales']['down'], 1)
        self.assertEqual(json_data['totales']['total'], 2)


class BuscarCVESTest(TestCase):
    """
    Comprueba la conexión a la National Vulnerability Database (NVD) y
    el manejo exhaustivo de excepciones de red y cuotas API.
    """
    def setUp(self):
        self.user = User.objects.create_user(username='tester', password='password123')
        self.client.login(username='tester', password='password123')
        self.url = reverse('Escaneo_IPs:buscar_cves')
        
        ciber_settings.NVD_API_KEY = 'api_key_de_prueba'

    def test_error_query_vacia(self):
        response = self.client.get(self.url)
        self.assertEqual(response.json()['status'], 'error')

    @patch('Escaneo_IPs.views.requests.get')
    def test_exito_busqueda_cve(self, mock_requests):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-TEST-123",
                        "published": "2024-01-01",
                        "descriptions": [{"value": "Vuln Test"}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}
                    }
                }
            ]
        }
        mock_requests.return_value = mock_response

        response = self.client.get(self.url, {'query': 'apache'})
        json_data = response.json()

        self.assertEqual(json_data['status'], 'success')
        self.assertEqual(len(json_data['cves']), 1)
        self.assertEqual(json_data['cves'][0]['id_cve'], 'CVE-TEST-123')

    @patch('Escaneo_IPs.views.requests.get')
    def test_error_api_limite_cuota(self, mock_requests):
        # Simula error 403 de la NVD
        mock_response = MagicMock()
        mock_response.status_code = 403
        mock_requests.return_value = mock_response

        response = self.client.get(self.url, {'query': 'ssh'})
        self.assertEqual(response.json()['status'], 'error')
        self.assertIn('Límite de peticiones', response.json()['mensaje'])

    @patch('Escaneo_IPs.views.requests.get')
    def test_error_caida_red(self, mock_requests):
        #Simula que el servidor se queda sin internet
        mock_requests.side_effect = requests.exceptions.RequestException

        response = self.client.get(self.url, {'query': 'nginx'})
        self.assertEqual(response.json()['status'], 'error')
        self.assertIn('Fallo de conexión de red', response.json()['mensaje'])


class HistorialViewTest(TestCase):
    #Comprueba el renderizado de la plantilla del historial de escaneos
    def setUp(self):
        self.user = User.objects.create_user(username='tester', password='password123')
        self.client.login(username='tester', password='password123')

    def test_historial_renderizado_correcto(self):
        HistorialEscaneo.objects.create(usuario=self.user, direccion_ip='1.1.1.1')
        
        response = self.client.get(reverse('Escaneo_IPs:historial_escaneos'))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'Escaneo_IPs/historial_escaneos.html')
        self.assertIn('escaneos', response.context)
        self.assertEqual(len(response.context['escaneos']), 1)