# Usuarios/views.py
from django.shortcuts import render
from django.contrib.auth.views import LoginView
from .forms import LoginFormPersonalizado
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth import login, logout
from django.shortcuts import redirect 

class LoginPersonalizadoView(LoginView):
    template_name = 'usuarios/template/login.html'
    authentication_form = LoginFormPersonalizado


def registro_view(request):
    # Si el usuario ya está logueado, no tiene sentido que se registre
    if request.user.is_authenticated:
        return redirect('Dashboard:dashboard')

    if request.method == 'POST':
        form = UserCreationForm(request.POST)
        if form.is_valid():
            usuario = form.save()
            login(request, usuario) # Logueo automático
            return redirect('Dashboard:dashboard')
    else:
        form = UserCreationForm()
        
    
    return render(request, 'Usuarios/registro.html', {'form': form})