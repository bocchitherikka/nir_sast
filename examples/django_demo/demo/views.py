"""Benign Django views for comparing structural and data-flow scans.

The request influences an in-memory search. The file route only reads the
bundled welcome file, with a path independent of all request data.
"""

from pathlib import Path

from django.http import HttpRequest, HttpResponse, JsonResponse

CATALOG = ("Django", "Flask", "Python", "websast")


def home(request: HttpRequest) -> HttpResponse:
    return HttpResponse(
        """<!doctype html>
<html lang="ru"><meta charset="utf-8"><title>Django demo</title>
<h1>Демонстрационное приложение Django</h1>
<form action="/search/">
  <label>Поиск по каталогу <input name="q" value="django"></label>
  <button>Искать</button>
</form>
<p><a href="/message/">Открыть демонстрационное сообщение</a></p>
</html>"""
    )


def search(request: HttpRequest) -> JsonResponse:
    query = request.GET.get("q", "")[:80].casefold()
    matches = []
    for item in CATALOG:
        if query in item.casefold():
            matches.append(item)
    return JsonResponse({"matches": matches})


def message(request: HttpRequest) -> HttpResponse:
    with open(Path(__file__).parent / "message.txt", encoding="utf-8") as file:
        return HttpResponse(file.read(), content_type="text/plain; charset=utf-8")
