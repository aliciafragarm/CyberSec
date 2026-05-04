# Usuarios/forms.py
from django import forms
from django.contrib.auth.forms import AuthenticationForm

class LoginFormPersonalizado(AuthenticationForm):
    username = forms.CharField(widget=forms.TextInput(attrs={
        'class': 'form-input', 
        'placeholder': 'usuario@ejemplo.com'
    }))
    password = forms.CharField(widget=forms.PasswordInput(attrs={
        'class': 'form-input', 
        'placeholder': '••••••••'
    }))