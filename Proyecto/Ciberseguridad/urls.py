"""
URL configuration for Ciberseguridad project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/4.2/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.contrib import admin
from django.urls import include, path
from django.shortcuts import redirect 

urlpatterns = [
    path('admin/', admin.site.urls),
    path('dashboard/', include('Dashboard.urls')),
    path('usuarios/', include('Usuarios.urls')),
    path('', lambda request: redirect('Dashboard:dashboard')), 
    path('escaner-ip/', include('Escaneo_IPs.urls')),
    path('escaner-url/', include('Analisis_URLs_ARCHIVOs.urls')),
    path('verificar-contrasena/', include('Escaneo_password.urls')),
]
