# Usuarios/urls.py
from django.urls import path
from django.contrib.auth import views as auth_views

app_name = "usuarios"

urlpatterns = [
    path('login/', auth_views.LoginView.as_view(
        template_name='Usuarios/login.html',
        next_page='dashboard',
    ), name='login'),
]