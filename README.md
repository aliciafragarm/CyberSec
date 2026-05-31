[//]: # (TeamName: Your App Name)
[//]: # (Member1: Jorge Ruiz Vazquez::jorge.ruiz.vazquez@udc.es)
[//]: # (Member2: Jorge Luaces Roura::jorge.roura@udc.es)
[//]: # (Member3: Alicia Fraga Rama::alicia.fraga.rama@udc.es)
[//]: # (Teacher: AR)
<!-- Si quereis hacerle un logo (con IA o como prefirais) ya es lucirse y queda muy bien :) -->
<img src="https://raw.githubusercontent.com/enjeck/libre-logos/refs/heads/main/src/images/logos/svg/2-split-circle.svg" align="right" style="width: 250px; height: 250px;"/>

# CyberSec
Una web que agrupe varias de las funcionalidades más útiles en cuanto a la seguridad informática personal:
- Listado de los más críticos y recientes CVEs (información registrada sobre vulnerabilidades de seguridad conocidas) de la National Vulnerability Database
- Escaneo de IPs a través de Nmap y AbuseIPDB
- Análisis de URLs potencialmente maliciosas (por implementar)
- Análisis de archivos potencialmente maliciosos (por implementar)
- Comprobación de exposición de contraseñas (por implementar)

---

## Integrantes Grupo
- Jorge Ruiz Vazquez <jorge.ruiz.vazquez@udc.es>
- Jorge Luaces Roura <jorge.roura@udc.es>
- Alicia Fraga Rama <alicia.fraga.rama@udc.es>

---

## Cómo ejecutar
### Prerrequisitos y máquina(s) de desarrollo/prueba:
- Sistema Operativo: `Ubuntu 24.04` (Máquina Host). *Nota: La aplicación corre en un contenedor aislado (`python:3.12.3`) que usa debian.*
- Versión de Docker: `Docker version 29.1.3, build 29.1.3-0ubuntu3~24.04.2`
- Cualquier otra información de relevancia: `Se recomienda la creación de un superusuario para manejo de usuarios desde /admin.`

### Secuencia de comandos (docker) para descargar y lanzar la aplicación:
- `sudo apt update && sudo apt install docker.io docker-compose-v2`
- `sudo docker compose up --build`
---

## Problemas conocidos
- La API de Virustotal tiene un límite de 4 peticiones por minuto y 500 al día. Esta limitación puede generar una espera infinita por los datos si se hacen peticiones de análisis muy seguidas en el escaneo de URLs/Archivos.
- Si un dominio cuenta con un gran número de subdominios recopilados por la herramienta subfinder, el proceso de validación de lo mismos por medio de DNS puede ser algo largo y confundirso con el problema previamente mencionado.

---
