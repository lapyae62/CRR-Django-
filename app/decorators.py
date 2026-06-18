from functools import wraps
from django.shortcuts import redirect
from django.contrib import messages
from django.contrib.auth.decorators import login_required


def session_role_required(allowed_roles):
    def decorator(view_func):

        @wraps(view_func)
        @login_required
        def _wrapped_view(request, *args, **kwargs):

            user_role = getattr(request.user, 'rank', None)

            if user_role not in allowed_roles:
                messages.error(request, "Unauthorized access.")
                return redirect('home')

            return view_func(request, *args, **kwargs)

        return _wrapped_view

    return decorator