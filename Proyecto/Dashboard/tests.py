from django.test import Client, TestCase, tag
import requests
from django.core.cache import cache
from unittest.mock import patch
from Ciberseguridad import settings
from django.contrib.auth.models import User
from django.urls import reverse

# Create your tests here.

class NVDAPITestCase(TestCase):

    
    @tag('integracion')
    def test_nvd_api_responde_correctamente(self):

        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        headers = {"apiKey": settings.NVD_API_KEY}
        
    
        
        params = {
            "pubStartDate": "2024-01-01T00:00:00.000+00:00", #Ponemos una fecha fija para que no varíen los resultados
            "pubEndDate": "2024-01-01T23:59:59.000+00:00",
            "resultsPerPage": 3 #limitamos para no sobrecargar el test
        }


        respuesta = requests.get(url, params=params, headers=headers)

        #verificamos el contrato de la API
        self.assertEqual(respuesta.status_code, 200)
        
        datos_json = respuesta.json()


        #comprobamos que las claves principales del diccionario existen
        self.assertIn("resultsPerPage", datos_json)
        self.assertIn("totalResults", datos_json)
        self.assertIn("vulnerabilities", datos_json)
        
        #verificamos que param resultsPerPage funcionó correctamente
        self.assertEqual(datos_json["resultsPerPage"], 3)
        
        #comprobamos la estructura interna de la lista de vulnerabilidades
        vulnerabilidades = datos_json["vulnerabilities"]
        self.assertTrue(isinstance(vulnerabilidades, list)) # Debe ser una lista
        
        #si API devolvió al menos un resultado, comprobamos cómo viene por dentro
        if len(vulnerabilidades) > 0:
            primer_resultado = vulnerabilidades[0]
            self.assertIn("cve", primer_resultado)
            
            detalles_cve = primer_resultado["cve"]
            self.assertIn("id", detalles_cve)
            self.assertIn("published", detalles_cve)
            
            #el ID debe empezar por CVE-
            self.assertTrue(detalles_cve["id"].startswith("CVE-"))



class ErroresApiNvdTests(TestCase):

    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(username='test', password='123')
        self.url = reverse('Dashboard:dashboard') 
        self.client.login(username='test', password='123')

    @patch('Dashboard.views.requests.get')
    def test_manejo_error_conexion_api_caida(self, mock_get):
        
        #simular que servidores del NVD están apagados
        mock_get.side_effect = requests.exceptions.ConnectionError("Failed to establish a new connection")

        #hacemos la petición a nuestra vista
        response = self.client.get(self.url)

        
        self.assertEqual(response.status_code, 200)
        
        self.assertTemplateUsed(response, 'Dashboard/index.html')
        
        self.assertEqual(response.context['vulnerabilidades'], [])
        
        self.assertContains(response, "No se encontraron vulnerabilidades o hubo un error al conectar con la API.")



    @patch('Dashboard.views.requests.get')
    def test_manejo_error_http_403_rate_limit(self, mock_get):


        mock_respuesta = mock_get.return_value
        mock_respuesta.status_code = 403
        mock_respuesta.raise_for_status.side_effect = requests.exceptions.HTTPError("403 Client Error: Forbidden")

        #Act
        response = self.client.get(self.url)

        #Assert
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'Dashboard/index.html')
        self.assertEqual(response.context['vulnerabilidades'], [])
        self.assertContains(response, "No se encontraron vulnerabilidades o hubo un error al conectar con la API.")



    @patch('Dashboard.views.requests.get')
    def test_manejo_error_http_404_url_incorrecta(self, mock_get):
        
        mock_respuesta = mock_get.return_value
        mock_respuesta.status_code = 404
        mock_respuesta.raise_for_status.side_effect = requests.exceptions.HTTPError("404 Client Error: Not Found")

        
        response = self.client.get(self.url)

        # Assert
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'Dashboard/index.html')
        self.assertEqual(response.context['vulnerabilidades'], [])
        self.assertContains(response, "No se encontraron vulnerabilidades o hubo un error al conectar con la API.")



class TestOrdenacionPandas(TestCase):

    def setUp(self):
       
        self.client = Client()
        self.user = User.objects.create_user(username='test', password='123')
        self.url = reverse('Dashboard:dashboard')
        self.client.login(username='test', password='123')


        self.datos_desordenados = [
            {
                "id_cve": "CVE-TEST-0001",
                "fecha": "2026-05-15",
                "titulo": "Fallo genérico Medio",
                "descripcion": "Descripción dummy A",
                "score": "5.0",
                "severidad": "MEDIUM"
            },
            {
                "id_cve": "CVE-TEST-0002",
                "fecha": "2026-05-20",
                "titulo": "Fallo genérico Crítico",
                "descripcion": "Descripción dummy B",
                "score": "9.8",
                "severidad": "CRITICAL"
            },
            {
                "id_cve": "CVE-TEST-0003",
                "fecha": "2026-05-10",
                "titulo": "Fallo genérico Bajo",
                "descripcion": "Descripción dummy C",
                "score": "2.5",
                "severidad": "LOW"
            }
        ]
        

        cache.set('mis_cves_cacheados', self.datos_desordenados, timeout=3600)



    def tearDown(self):
        #Limpiamos la caché después de cada test para no contaminar los demás
        cache.delete('mis_cves_cacheados')



    def test_orden_defecto_fecha_desc(self):
        #Petición sin parámetros GET
        response = self.client.get(self.url)
        vulnerabilidades = response.context['vulnerabilidades']

        # 20 de mayo -> 15 de mayo -> 10 de mayo
        self.assertEqual(vulnerabilidades[0]['id_cve'], 'CVE-TEST-0002')
        self.assertEqual(vulnerabilidades[1]['id_cve'], 'CVE-TEST-0001')
        self.assertEqual(vulnerabilidades[2]['id_cve'], 'CVE-TEST-0003')
        self.assertEqual(response.context['orden_actual'], 'fecha_desc')


    def test_orden_fecha_asc(self):
        
        response = self.client.get(self.url, {'orden': 'fecha_asc'})
        vulnerabilidades = response.context['vulnerabilidades']

        # 10 de mayo -> 15 de mayo -> 20 de mayo
        self.assertEqual(vulnerabilidades[0]['id_cve'], 'CVE-TEST-0003')
        self.assertEqual(vulnerabilidades[1]['id_cve'], 'CVE-TEST-0001')
        self.assertEqual(vulnerabilidades[2]['id_cve'], 'CVE-TEST-0002')



    def test_orden_score_desc(self):

        response = self.client.get(self.url, {'orden': 'score_desc'})
        vulnerabilidades = response.context['vulnerabilidades']

        #9.8 -> 5.0 -> 2.5
        self.assertEqual(vulnerabilidades[0]['score'], 9.8)
        self.assertEqual(vulnerabilidades[1]['score'], 5.0)
        self.assertEqual(vulnerabilidades[2]['score'], 2.5)



    def test_orden_score_asc(self):
        # Act
        response = self.client.get(self.url, {'orden': 'score_asc'})
        vulnerabilidades = response.context['vulnerabilidades']

        # 2.5 -> 5.0 -> 9.8
        self.assertEqual(vulnerabilidades[0]['score'], 2.5)
        self.assertEqual(vulnerabilidades[1]['score'], 5.0)
        self.assertEqual(vulnerabilidades[2]['score'], 9.8)
