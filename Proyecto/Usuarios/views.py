# Usuarios/views.py
from django.shortcuts import render
from django.contrib.auth.views import LoginView
from .forms import LoginFormPersonalizado

class LoginPersonalizadoView(LoginView):
    template_name = 'usuarios/template/login.html'
    authentication_form = LoginFormPersonalizado