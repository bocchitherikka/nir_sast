"""Routes for demo navigation, fixed-file reading and catalog search."""

from django.urls import path

from . import views

urlpatterns = [
    path("", views.home),
    path("search/", views.search),
    path("message/", views.message),
]
