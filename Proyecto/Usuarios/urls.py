# Usuarios/urls.py
from django.urls import path
from django.contrib.auth import views as auth_views

from . import views

app_name = "usuarios"

urlpatterns = [
    path('login/', auth_views.LoginView.as_view(
        template_name='Usuarios/login.html',
        next_page='Dashboard:dashboard',
    ), name='login'),
    path('registro/', views.registro_view, name='registro'),
]