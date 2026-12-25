from django.apps import AppConfig


class TunnelConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "tasknexus_tunnel"
    verbose_name = "公网隧道"
