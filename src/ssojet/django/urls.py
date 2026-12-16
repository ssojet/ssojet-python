"""``path("auth/", include("ssojet.django.urls"))``"""

from __future__ import annotations

from django.urls import path

from . import views

app_name = "ssojet"

urlpatterns = [
    path("login", views.login, name="login"),
    path("callback", views.callback, name="callback"),
    path("logout", views.logout, name="logout"),
]
