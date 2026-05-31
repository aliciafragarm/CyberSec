from django.urls import path
from . import views

app_name = 'Analisis_URLs_ARCHIVOs'

urlpatterns = [
    path('', views.escaner_seguridad, name='escaner_url'),
]