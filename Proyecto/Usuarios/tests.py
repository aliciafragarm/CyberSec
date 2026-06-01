from django.test import TestCase, tag, Client
from django.urls import reverse
from django.contrib.auth.models import User


class AutenticacionUsuariosTests(TestCase):

    def setUp(self):
        """
        Preparamos un entorno limpio para cada test y un cliente HTTP 
        que simulará ser el navegador web de nuestro usuario.
        """
        self.client = Client()
        
        # Creamos un usuario base en la base de datos de pruebas usando 
        # el método oficial para que el hash de la contraseña se genere bien.
        self.username_prueba = 'test'
        self.password_prueba = 'SuperSecret123!'
        self.user = User.objects.create_user(
            username=self.username_prueba,
            password=self.password_prueba
        )

    # TESTS DE REGISTRO
    @tag('registro')
    def test_registro_usuario_exitoso(self):
        """
        Verifica que enviar un formulario válido por POST crea el usuario en la BD.
        """
        datos_formulario = {
            'username': 'nuevo_test',
            'password1': 'SecurePass2026',
            'password2': 'SecurePass2026' # Confirmacion de contraseña, el nombre del campo depende de cómo lo hayas definido en tu formulario de registro. Asegúrate de usar el mismo nombre que en tu formulario.
        }

        # Act: Enviamos la petición POST a la vista de registro
        url_registro = reverse('usuarios:registro') 
        response = self.client.post(url_registro, datos_formulario)

        # Assert: 
        # 1. Comprobamos que el usuario fue redirigido al login tras registrarse (HTTP 302)
        self.assertEqual(response.status_code, 302)
    
        # 2. Comprobamos a bajo nivel en la BD que el usuario realmente existe ahora
        usuario_existe = User.objects.filter(username='nuevo_test').exists()
        self.assertTrue(usuario_existe)

    @tag('registro')
    def test_registro_usuario_con_contraseña_debil_invalida(self):
        """
        Verifica que enviar un formulario con datos inválidos no crea el usuario.
        """
        datos_formulario = {
            'username': 'test_invalido',
            'password1': '123456', # Contraseña demasiado débil
            'password2': '123456' # Confirmación
        }

        url_registro = reverse('usuarios:registro')
        response = self.client.post(url_registro, datos_formulario)

        # Assert:
        # 1. Comprobamos que el formulario se recarga con errores
        self.assertEqual(response.status_code, 200)
        
        # 2. Verificamos que el usuario no fue creado
        usuario_existe = User.objects.filter(username='test_invalido').exists()
        self.assertFalse(usuario_existe)


    @tag('registro')
    def test_registro_usuario_con_contraseña_no_coincidente(self):
        """
        Verifica que enviar un formulario con contraseñas que no coinciden no crea el usuario.
        """
        datos_formulario = {
            'username': 'test_invalido2',
            'password1': 'SecurePass2026',
            'password2': 'SecurePass2026_Diferente' # Contraseñas no coinciden
        }

        url_registro = reverse('usuarios:registro')
        response = self.client.post(url_registro, datos_formulario)

        # Assert:
        # 1. Comprobamos que el formulario se recarga con errores
        self.assertEqual(response.status_code, 200)
        
        # 2. Verificamos que el usuario no fue creado
        usuario_existe = User.objects.filter(username='test_invalido2').exists()
        self.assertFalse(usuario_existe)

    # TESTS DE LOGIN (Fallido y exitoso)
    @tag('login')
    def test_login_exitoso_crea_sesion(self):
        """
        Verifica que credenciales válidas generan una cookie de sesión correcta.
        """
        datos_login = {
            'username': self.username_prueba,
            'password': self.password_prueba
        }

        url_login = reverse('usuarios:login')
        response = self.client.post(url_login, datos_login)

        
        # 1. Suele haber una redirección al dashboard al entrar (HTTP 302)
        self.assertEqual(response.status_code, 302)
        
        # 2. Comprobación a muy bajo nivel: 
        # Verificamos que el ID del usuario se ha inyectado en el diccionario de sesión.
        # Esto confirma que Django ha validado el hash y establecido la cookie.
        self.assertTrue('_auth_user_id' in self.client.session)
        self.assertEqual(str(self.user.pk), self.client.session['_auth_user_id'])
    @tag('login')
    def test_login_fallido_contrasena_incorrecta(self):
        """
        Verifica que una contraseña errónea es rechazada y no da acceso.
        """
        datos_login = {
            'username': self.username_prueba,
            'password': 'ContraseñaEquivocada'
        }

        url_login = reverse('usuarios:login')
        response = self.client.post(url_login, datos_login)

        # Assert:
        # 1. La página suele devolver un HTTP 200 recargando el formulario con un error
        self.assertEqual(response.status_code, 200)
        
        # 2. Verificamos que la sesión está vacía (no se autenticó a nadie)
        self.assertFalse('sessionid' in self.client.session)
        
        # 3. Comprobamos que el HTML contiene un mensaje de error visual para el usuario
        self.assertContains(response, "Usuario o contraseña incorrectos.")

    
    # TESTS DE GESTIÓN Y PROTECCIÓN (CONTROL DE ACCESO)
    @tag('acceso')
    def test_acceso_denegado_a_zona_privada_sin_login(self):
        """
        Verifica que una ruta protegida (@login_required) expulsa a usuarios no identificados.
        """
        # Intentamos entrar al Dashboard sin habernos logueado antes
        url_protegida = reverse('Dashboard:dashboard')
        response = self.client.get(url_protegida)

        # Assert:
        # Django redirige a los usuarios no logueados a la pantalla de login.
        # Usamos assertRedirects que comprueba tanto el código 302 como la URL destino.
        url_login_esperada = f"{reverse('usuarios:login')}?next={url_protegida}"
        self.assertRedirects(response, url_login_esperada)


    @tag('logout')
    def test_logout_destruye_sesion(self):
        """
        Verifica que el logout elimina la cookie de sesión y redirige al login.
        """
        # Primero, hacemos login para establecer la sesión
        self.client.login(username=self.username_prueba, password=self.password_prueba)

        # Ahora hacemos logout
        url_logout = reverse('usuarios:logout')
        response = self.client.post(url_logout)

        
        # 1. Comprobamos que se redirige al login tras el logout
        self.assertEqual(response.status_code, 302)
        
        # 2. Verificamos que la sesión ha sido destruida (no hay cookie de sesión)
        self.assertFalse('sessionid' in self.client.session)    