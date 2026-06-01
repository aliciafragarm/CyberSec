from django.urls import path
from . import views

app_name = 'Escaneo_password'

urlpatterns = [
    path('', views.verificar_contrasena, name='verificar_contrasena'),
]
