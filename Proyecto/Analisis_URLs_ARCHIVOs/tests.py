import base64
import hashlib
from django.test import TestCase, tag, Client
from django.urls import reverse
from django.contrib.auth.models import User
from unittest.mock import patch, MagicMock
import requests
import socket
import dns.resolver

class EscanerSeguridadViewsTests(TestCase):

    def setUp(self):
        """
        Preparamos un entorno limpio: cliente HTTP, un usuario autenticado
        y la URL correspondiente de la vista del escáner.
        """
        self.client = Client()
        self.username_prueba = 'jorge'
        self.password_prueba = 'CyberSec2026!'
        self.user = User.objects.create_user(
            username=self.username_prueba,
            password=self.password_prueba
        )
        
        # Logueamos al usuario de manera predeterminada ya que la vista requiere login
        self.client.login(username=self.username_prueba, password=self.password_prueba)
        self.url_escaner = reverse('Analisis_URLs_ARCHIVOs:escaner_url')

    # =========================================================================
    # TESTS DE ACCESO Y PROTECCIÓN
    # =========================================================================
    @tag('acceso')
    def test_acceso_denegado_a_escaner_sin_autenticacion(self):
        """
        Verifica que un usuario no autenticado sea expulsado al login.
        """
        self.client.logout() # Forzamos el cierre de sesión para este test concreto
        response = self.client.get(self.url_escaner)
        
        # Django redirige a la pantalla de login con el parámetro ?next=
        url_login_esperada = f"{reverse('usuarios:login')}?next={self.url_escaner}"
        self.assertRedirects(response, url_login_esperada)

    @tag('acceso')
    def test_carga_correcta_formulario_vacio_get(self):
        """
        Verifica que al entrar por GET se cargue la página correctamente (HTTP 200).
        """
        response = self.client.get(self.url_escaner)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'Analisis_URLs_ARCHIVOs/escaner.html')
        self.assertEqual(response.context['tab_activa'], 'archivo')


    # =========================================================================
    # TESTS DEL ESCÁNER DE ARCHIVOS (VIRUSTOTAL)
    # =========================================================================
    @tag('archivo', 'mock')
    @patch('Analisis_URLs_ARCHIVOs.views.requests.get')
    def test_escaneo_archivo_malicioso_detectado(self, mock_get):
        """
        Simula la subida de un archivo y mockea un positivo (HIGH) en VirusTotal.
        """
        # 1. Configuramos la respuesta simulada de la API de VirusTotal para un archivo peligroso
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 55,
                        "undetected": 15
                    }
                }
            }
        }
        mock_get.return_value = mock_response

        # 2. Creamos un archivo falso en memoria para enviarlo en el formulario
        from django.core.files.uploadedfile import SimpleUploadedFile
        archivo_test = SimpleUploadedFile("test_malware.exe", rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")

        datos_post = {
            'tipo_escaneo': 'archivo', #
            'archivo_subido': archivo_test #
        }

        # 3. Ejecutamos la petición POST
        response = self.client.post(self.url_escaner, datos_post)

        # 4. Verificaciones
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context['tab_activa'], 'archivo')   

        resultado = response.context['resultado_archivo']

        self.assertEqual(resultado['nivel_amenaza'], 'HIGH')
        self.assertEqual(resultado['detecciones'], '55 / 70')
        self.assertEqual(resultado['metadatos']['nombre'], 'test_malware.exe')
        
        # Verificamos que el HTML renderizado pinte el nivel de amenaza esperado
        self.assertContains(response, "HIGH")

    @tag('archivo', 'mock')
    @patch('Analisis_URLs_ARCHIVOs.views.requests.get')
    def test_escaneo_archivo_no_registrado_unknown(self, mock_get):
        """
        Simula la subida de un archivo nuevo que no existe en VirusTotal (HTTP 404).
        """
        mock_response = MagicMock()
        mock_response.status_code = 404  # Not Found en la base de datos de VT
        mock_get.return_value = mock_response

        from django.core.files.uploadedfile import SimpleUploadedFile
        archivo_limpio = SimpleUploadedFile("archivo_unico_nuevo.txt", b"Contenido completamente aleatorio 2026")

        datos_post = {
            'tipo_escaneo': 'archivo',
            'archivo_subido': archivo_limpio
        }

        response = self.client.post(self.url_escaner, datos_post)

        self.assertEqual(response.status_code, 200)
        resultado = response.context['resultado_archivo']
        self.assertEqual(resultado['nivel_amenaza'], 'UNKNOWN')
        self.assertEqual(resultado['detecciones'], '0 / 70')
        self.assertContains(response, "UNKNOWN")


    # =========================================================================
    # TESTS DEL ESCÁNER DE URLS Y SUBDOMINIOS (SUBFINDER)
    # =========================================================================
    @tag('url', 'mock')
    @patch('Analisis_URLs_ARCHIVOs.views.ejecutar_subfinder')
    @patch('Analisis_URLs_ARCHIVOs.views.obtener_datos_ip_dominio')
    @patch('Analisis_URLs_ARCHIVOs.views.requests.get')
    def test_Analisis_URLs_ARCHIVOs_exitoso_con_subdominios(self, mock_get, mock_geo, mock_subfinder):
        """
        Mockea la geolocalización, la API de URLs de VirusTotal y la respuesta de Subfinder
        para validar el flujo completo de escaneo de enlaces.
        """
        # 1. Mock de VirusTotal URL (Limpio)
        mock_vt = MagicMock()
        mock_vt.status_code = 200
        mock_vt.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "undetected": 90,
                        "harmless": 2
                    }
                }
            }
        }
        mock_get.return_value = mock_vt

        # 2. Mock de nuestra función interna de Geolocalización
        mock_geo.return_value = {
            "ip": "8.8.8.8",
            "pais": "United States"
        }

        # 3. Mock del retorno de subfinder nativo
        mock_subfinder.return_value = [
            {"subdominio": "api.google.com", "activo": True},
            {"subdominio": "dev.google.com", "activo": False}
        ]

        datos_post = {
            'tipo_escaneo': 'url',
            'url_input': 'https://www.google.com/search?q=test'
        }

        response = self.client.post(self.url_escaner, datos_post)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context['tab_activa'], 'url')
        
        resultado_url = response.context['resultado_url']
        self.assertEqual(resultado_url['dominio'], 'google.com') # Verifica la limpieza estricta de cadenas
        self.assertEqual(resultado_url['ip'], '8.8.8.8')
        self.assertEqual(resultado_url['pais'], 'United States')
        self.assertEqual(resultado_url['estado'], 'CLEAN')
        self.assertEqual(resultado_url['nivel_amenaza'], 'CLEAN')
        
        # Verificamos que la tabla de subdominios adjuntó los elementos mockeados
        self.assertEqual(len(resultado_url['subdominios']), 2)
        self.assertTrue(resultado_url['subdominios'][0]['activo'])
        self.assertFalse(resultado_url['subdominios'][1]['activo'])
        
        self.assertContains(response, "api.google.com")

    @tag('url', 'mock')
    @patch('Analisis_URLs_ARCHIVOs.views.ejecutar_subfinder')
    @patch('Analisis_URLs_ARCHIVOs.views.obtener_datos_ip_dominio')
    @patch('Analisis_URLs_ARCHIVOs.views.requests.get')
    def test_Analisis_URLs_ARCHIVOs_caida_api_virustotal(self, mock_get, mock_geo, mock_subfinder):
        """
        Verifica que si la llamada HTTP a VirusTotal falla catastróficamente (Excepción),
        la vista inicializa los valores por defecto establecidos en views.py y no se rompe.
        """
        # Forzamos una excepción de red en la llamada HTTP externa
        mock_get.side_effect = requests.exceptions.Timeout("VirusTotal API Timeout")

        mock_geo.return_value = {"ip": "127.0.0.1", "pais": "Unknown"}
        mock_subfinder.return_value = []

        datos_post = {
            'tipo_escaneo': 'url',
            'url_input': 'https://un-sitio-caido.com'
        }

        response = self.client.post(self.url_escaner, datos_post)

        # La página debe responder con éxito (HTTP 200) abstrayendo el error de fondo
        self.assertEqual(response.status_code, 200)
        resultado_url = response.context['resultado_url']
        
        self.assertEqual(resultado_url['nivel_amenaza'], 'ERROR')
        self.assertEqual(resultado_url['estado'], 'ERROR')
        self.assertEqual(resultado_url['detecciones'], '0 / 92')