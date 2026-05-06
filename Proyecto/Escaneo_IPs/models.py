from django.db import models
from django.conf import settings
from django.contrib import admin

# Create your models here.
class HistorialEscaneo(models.Model):
    # Definimos unas opciones fijas para el riesgo (así mantenemos la BBDD limpia)
    OPCIONES_RIESGO = [
        ('SEGURO', 'Seguro / Limpio'),
        ('BAJO', 'Riesgo Bajo'),
        ('MEDIO', 'Riesgo Medio'),
        ('ALTO', 'Riesgo Alto'),
        ('CRITICO', 'Riesgo Crítico'),
        ('DESCONOCIDO', 'Desconocido')
    ]

    #Si se borra el usuario, se borran sus escaneos
    usuario = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='escaneos_realizados')
    
    #La IP (Django valida automáticamente que tenga un formato IPv4 correcto)
    direccion_ip = models.GenericIPAddressField()
    dominio = models.CharField(max_length=255, blank=True, null=True) #El dominio es opcional, por eso blank=True
    
    #La fecha exacta (auto_now_add=True hace que se ponga sola en el momento de crearse)
    fecha_escaneo = models.DateTimeField(auto_now_add=True)
    
    #Detalles del escaneo para mostrar en el perfil
    nivel_riesgo = models.CharField(max_length=20, choices=OPCIONES_RIESGO, default='DESCONOCIDO')

    tipo_escaneo = models.CharField(max_length=50, blank=True, null=True) #Para guardar el tipo de escaneo (Rápido o de servicios)

    puertos_escaneados = models.CharField(max_length=50, blank=True, null=True) #Para guardar el número de puertos
    
    resultados_brutos = models.JSONField(null=True, blank=True)

    class Meta:
        # Esto hace que, por defecto, cuando pidas el historial, Django te lo dé ordenado
        # del más nuevo al más antiguo (gracias al guion '-')
        ordering = ['-fecha_escaneo']

    def __str__(self):
        return f"{self.direccion_ip} escaneada por {self.usuario.username} el {self.fecha_escaneo.strftime('%d/%m/%Y')}"
    
    
admin.site.register(HistorialEscaneo)
