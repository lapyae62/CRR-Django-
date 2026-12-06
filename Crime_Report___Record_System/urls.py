"""
Definition of urls for Crime_Report___Record_System.
"""

import os
from django.conf import settings
from django.contrib import admin
from django.http import HttpResponse
from django.urls import include, path, re_path


def spa_entry(request):
    """Serve the built React SPA index.html."""
    dist_index = os.path.join(settings.BASE_DIR, 'frontend', 'dist', 'index.html')
    if os.path.isfile(dist_index):
        with open(dist_index, 'r', encoding='utf-8') as f:
            return HttpResponse(f.read(), content_type='text/html')
    return HttpResponse(
        'Frontend bundle not found. Run "npm run build" in frontend/.',
        status=503,
        content_type='text/plain',
    )


urlpatterns = [
    path('api/', include('app.api_urls')),
    path('admin/', admin.site.urls),
    path('', spa_entry, name='spa_home'),
    re_path(r'^(?!api/|admin/|static/).*$', spa_entry, name='spa_catchall'),
]
