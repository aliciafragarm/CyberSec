from django.test import TestCase, RequestFactory, tag
from django.urls import reverse
from django.contrib.auth.models import User
from unittest.mock import patch, MagicMock
import requests
import json
from .views import verificar_contrasena


class HIBPIntegrationTestCase(TestCase):
    
    @tag('integracion')
    def test_hibp_api_responde_correctamente(self):
        """
        Prueba que la API real de HaveIBeenPwned está levantada
        y devuelve la estructura de texto plano esperada (hashes y conteos).
        """

        prefix = "5BAA6"
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        headers = {'User-Agent': 'CyberSec-Platform-Client'}

        respuesta = requests.get(url, headers=headers)

        self.assertEqual(respuesta.status_code, 200)
        
        #comprobamos que contiene los dos puntos (de hash:conteo)
        self.assertIn(':', respuesta.text)
        
        #comprobamos que nos ha devuelto un bloque de datos (al menos 100 caracteres)
        self.assertTrue(len(respuesta.text) > 100)


class VerificarContrasenaTests(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        #Crear usuario normal para probar las vistas protegidas
        self.user = User.objects.create_user(username='tester', password='Password123!')
        self.url = reverse('Escaneo_password:verificar_contrasena')



    def test_get_view_authenticated_returns_200(self):
        #Si el usuario ya inició sesión, tiene que dejarle entrar a la pantalla del escáner
        request = self.factory.get(self.url)
        request.user = self.user
        
        response = verificar_contrasena(request)
        self.assertEqual(response.status_code, 200)

    def test_view_redirects_anonymous_user(self):
        #Si intenta entrar alguien sin loguearse, comprobar redirección a iniciar sesión
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.url.startswith('/usuarios/login/'))


    @patch('Escaneo_password.views.requests.get')
    def test_post_password_compromised_success(self, mock_requests_get):
        #Test para comprobar que detecta bien una contraseña filtrada
        #Prefijo y un sufijo de prueba
        prefix = "5BAA6"
        suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
        datos_formulario = {'prefix': prefix, 'suffix': suffix}

        #Simular lo que devolvería HaveIBeenPwned en texto plano
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.text = (
            "001D8E73A66A2B3D5D7B7B8094:12\n"
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8:23547\n"  #Esta es la que coincide exacta
            "FFA91244307B166B29BDD7334462FB:1\n"
        )
        mock_requests_get.return_value = mock_response

        request = self.factory.post(self.url, data=json.dumps(datos_formulario), content_type='application/json')
        request.user = self.user

        response = verificar_contrasena(request)
        response_data = json.loads(response.content)

        # Comprobamos que devuelve que está comprometida y el número correcto de filtraciones
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response_data['compromised'])
        self.assertEqual(response_data['count'], 23547)
        
        #COmprobar que solo mandamos los 5 caracteres del prefijo a la API por privacidad
        mock_requests_get.assert_called_once_with(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={'User-Agent': 'CyberSec-Platform-Client'},
            timeout=5
        )

    @patch('Escaneo_password.views.requests.get')
    def test_post_password_secure_success(self, mock_requests_get):
        #Test para comprobar que si la contraseña está limpia no da fallos
        prefix = "ABCDE"
        suffix = "SUFIJOQUENOESTAFILTRADONIDECOÑA"
        datos_formulario = {'prefix': prefix, 'suffix': suffix}

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.text = (
            "11111111111111111111111111111111111:5\n"
            "22222222222222222222222222222222222:42\n"
        )
        mock_requests_get.return_value = mock_response

        request = self.factory.post(self.url, data=json.dumps(datos_formulario), content_type='application/json')
        request.user = self.user

        response = verificar_contrasena(request)
        response_data = json.loads(response.content)

        #Aquí tiene que salir que no está comprometida (False) y 0 apariciones
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response_data['compromised'])
        self.assertEqual(response_data['count'], 0)


    
    def test_post_invalid_payload_returns_400(self):
        #Si se mandan datos raros o un prefijo que no tiene 5 caracteres, da error 400
        datos_formulario = {'prefix': '123', 'suffix': ''}
        
        request = self.factory.post(self.url, data=json.dumps(datos_formulario), content_type='application/json')
        request.user = self.user
        
        response = verificar_contrasena(request)
        response_data = json.loads(response.content)
        
        self.assertEqual(response.status_code, 400)
        self.assertIn('message', response_data)

    @patch('Escaneo_password.views.requests.get')
    def test_post_api_down_returns_502(self, mock_requests_get):
        #Si los servidores de HaveIBeenPwned están caídos, controlamos el fallo con un 502
        datos_formulario = {'prefix': '5BAA6', 'suffix': '1E4C9B93F3F0682250B6CF8331B7EE68FD8'}
        
        mock_response = MagicMock()
        mock_response.status_code = 500
        mock_requests_get.return_value = mock_response

        request = self.factory.post(self.url, data=json.dumps(datos_formulario), content_type='application/json')
        request.user = self.user

        response = verificar_contrasena(request)
        response_data = json.loads(response.content)

        self.assertEqual(response.status_code, 502)
        self.assertEqual(response_data['message'], 'El servicio externo de verificación no está disponible temporalmente.')

    @patch('Escaneo_password.views.requests.get')
    def test_post_no_internet_returns_503(self, mock_requests_get):
        #Si nuestra propia máquina se queda sin internet, comprobar que se devuelve un 503
        datos_formulario = {'prefix': '5BAA6', 'suffix': '1E4C9B93F3F0682250B6CF8331B7EE68FD8'}
        
        #Provocar error de timeout adrede para simular el corte de red
        mock_requests_get.side_effect = requests.exceptions.Timeout("Connection timed out")

        request = self.factory.post(self.url, data=json.dumps(datos_formulario), content_type='application/json')
        request.user = self.user

        response = verificar_contrasena(request)
        response_data = json.loads(response.content)

        self.assertEqual(response.status_code, 503)
        self.assertIn('El servidor no puede conectarse a internet para validar la credencial.', response_data['message'])




    def test_post_corrupt_json_payload_returns_400(self):
        #Si nos mandan un texto roto que no se pueda interpretar como JSON, devolvemos un 400
        texto_roto = "{'prefix': '5BAA6', mal_formado: true"
        
        request = self.factory.post(self.url, data=texto_roto, content_type='application/json')
        request.user = self.user

        response = verificar_contrasena(request)
        response_data = json.loads(response.content)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response_data['message'], 'El formato de los datos enviados no es correcto.')

    @patch('Escaneo_password.views.requests.get')
    def test_post_api_returns_malformed_line_continues_safely(self, mock_requests_get):
        #Si la API nos responde cosas raras comprobamos que el 'continue' del bucle funciona y lee la siguiente sin romperse
        datos_formulario = {'prefix': '5BAA6', 'suffix': '1E4C9B93F3F0682250B6CF8331B7EE68FD8'}

        mock_response = MagicMock()
        mock_response.status_code = 200
        #Linea corrupta + línea correcta
        mock_response.text = (
            "ESTALINEAESTAROTAYNOTIENEPUNTOS\n" 
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8:23547\n"
        )
        mock_requests_get.return_value = mock_response

        request = self.factory.post(self.url, data=json.dumps(datos_formulario), content_type='application/json')
        request.user = self.user

        response = verificar_contrasena(request)
        response_data = json.loads(response.content)

        #Tiene que saltarse la corrupta, procesar la buena y devolver éxito
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response_data['compromised'])
        self.assertEqual(response_data['count'], 23547)

    def test_unexpected_http_method_returns_html(self):
        #Si intentan usar un método raro como PUT en la URL, la vista pasa del POST y devuelve el HTML limpio
        request = self.factory.put(self.url)
        request.user = self.user

        response = verificar_contrasena(request)
        
        self.assertEqual(response.status_code, 200)
        self.assertIn('text/html', response['Content-Type'])