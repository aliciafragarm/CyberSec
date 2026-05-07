from django.urls import path

from . import views

app_name = "Escaneo_IPs"
urlpatterns = [
    path('', views.escaner_view, name='escaner_ip'),
    path('historial/', views.historial_escaneos_view, name='historial_escaneos'),
    path('buscar-cves/', views.buscar_cves_servicio, name='buscar_cves'),
]