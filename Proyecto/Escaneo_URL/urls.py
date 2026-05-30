from django.urls import path
from . import views

app_name = 'Escaneo_URL'

urlpatterns = [
    path('', views.escaner_seguridad, name='escaner_url'),
]