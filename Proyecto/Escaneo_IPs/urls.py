from django.urls import path

from . import views

app_name = "Escaneo_IPs"
urlpatterns = [
    path('', views.escaner_view, name='escaner_ip'),
]